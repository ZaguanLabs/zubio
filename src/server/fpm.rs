//! Fixed-script, fresh-connection FastCGI adapter. No PHP source fallback.

mod headers;
mod params;
mod spool;

pub(super) use params::parameters;

use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, ReadHalf};
use tokio_util::sync::CancellationToken;

use super::{RequestContext, State, proxy, seconds};
use crate::{
    fastcgi::{Event, Options, ProtocolStatus, RequestWriter, ResponseReader},
    source::ReadRoot,
    static_files::Representation,
    streaming::Payload,
};

pub(super) struct Mapping {
    script: PathBuf,
    script_name: String,
    document_root: PathBuf,
    path_info: bool,
    authorization: bool,
    request_buffering: bool,
    root: Arc<ReadRoot>,
    filename: PathBuf,
}
impl Mapping {
    pub fn prepare(
        script: &Path,
        script_name: &str,
        document_root: Option<&Path>,
        path_info: bool,
        authorization: bool,
        request_buffering: bool,
    ) -> io::Result<Self> {
        let parent = script
            .parent()
            .ok_or_else(|| super::failure("script has no parent"))?;
        let filename: PathBuf = script
            .file_name()
            .ok_or_else(|| super::failure("script has no filename"))?
            .into();
        let root = Arc::new(ReadRoot::new(parent)?);
        let document_root = document_root.unwrap_or(parent);
        let _ = ReadRoot::new(document_root)?;
        if !root.open(&filename)?.metadata()?.is_file() {
            return Err(super::failure("script is not a regular file"));
        }
        Ok(Self {
            script: script.into(),
            script_name: script_name.into(),
            document_root: document_root.into(),
            path_info,
            authorization,
            request_buffering,
            root,
            filename,
        })
    }
    fn path_info<'a>(&self, target: &'a str) -> Result<&'a str, StatusCode> {
        if target == self.script_name {
            return Ok("");
        }
        target
            .strip_prefix(&self.script_name)
            .filter(|tail| self.path_info && tail.starts_with('/'))
            .ok_or(StatusCode::NOT_FOUND)
    }
}

#[derive(Debug)]
struct Failure(StatusCode);
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FastCGI exchange failed")
    }
}
impl std::error::Error for Failure {}
fn failed(status: StatusCode) -> io::Error {
    io::Error::other(Failure(status))
}
fn status(error: &io::Error) -> StatusCode {
    if error.kind() == io::ErrorKind::TimedOut {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<Failure>())
            .map_or(StatusCode::BAD_GATEWAY, |e| e.0)
    }
}

enum Input {
    Live(proxy::Upload),
    Spool(spool::Spool),
}

struct Writing {
    abort: tokio::task::AbortHandle,
    error: Arc<AtomicU16>,
    failed: CancellationToken,
    ended: CancellationToken,
    stderr: AtomicU64,
    request_id: u64,
}
impl Drop for Writing {
    fn drop(&mut self) {
        self.abort.abort();
        let bytes = self.stderr.load(Ordering::Relaxed);
        if bytes > 0 {
            tracing::warn!(target: "zubio", event = "fpm_stderr", request_id = self.request_id, bytes);
        }
    }
}

async fn write_input<W: AsyncWrite + Unpin>(
    mut writer: RequestWriter<W>,
    params: Vec<(String, Vec<u8>)>,
    length: u64,
    input: Input,
    state: Arc<State>,
) -> io::Result<()> {
    let pairs: Vec<_> = params
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    writer.start(&pairs, length).await?;
    match input {
        Input::Live(mut input) => {
            while let Some(frame) = tokio::time::timeout(
                seconds(state.limits.progress_timeout_seconds),
                input.frame(),
            )
            .await?
            {
                let bytes = frame?
                    .into_data()
                    .map_err(|_| super::failure("FastCGI input frame rejected"))?;
                writer.write(&bytes).await?;
            }
        }
        Input::Spool(mut input) => loop {
            let (next, bytes) = input.chunk(&state).await.map_err(failed)?;
            input = next;
            if bytes.is_empty() {
                break;
            }
            writer.write(&bytes).await?;
        },
    }
    writer.finish().await
}

async fn next(
    reader: &mut ResponseReader<ReadHalf<proxy::Tracked>>,
    writing: &Writing,
) -> io::Result<Event> {
    let event = tokio::select! {
        biased;
        event = reader.next() => event?.ok_or_else(|| super::failure("FastCGI terminal record missing"))?,
        _ = writing.failed.cancelled() => return Err(failed(StatusCode::from_u16(writing.error.load(Ordering::Acquire)).unwrap_or(StatusCode::BAD_GATEWAY))),
    };
    if let Event::StderrBytes(bytes) = event {
        writing.stderr.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    Ok(event)
}

fn terminal(event: Event) -> io::Result<()> {
    match event {
        Event::End {
            application_status: 0,
            protocol_status: ProtocolStatus::Complete,
        } => Ok(()),
        Event::End {
            protocol_status: ProtocolStatus::Overloaded,
            ..
        } => Err(failed(StatusCode::SERVICE_UNAVAILABLE)),
        _ => Err(failed(StatusCode::BAD_GATEWAY)),
    }
}

struct Output {
    reader: ResponseReader<ReadHalf<proxy::Tracked>>,
    writing: Writing,
    initial: VecDeque<Bytes>,
    expected: Option<u64>,
    received: u64,
    complete: bool,
    pool: Arc<proxy::Pool>,
}
impl Output {
    async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        if self.complete {
            return Ok(None);
        }
        loop {
            let bytes = if let Some(bytes) = self.initial.pop_front() {
                bytes
            } else {
                match next(&mut self.reader, &self.writing).await? {
                    Event::Stdout(bytes) => bytes,
                    event @ Event::End { .. } => {
                        terminal(event)?;
                        if self.expected.is_some_and(|length| length != self.received) {
                            return Err(super::failure("FastCGI output length mismatched"));
                        }
                        self.complete = true;
                        self.pool.complete_raw();
                        return Ok(None);
                    }
                    _ => continue,
                }
            };
            if bytes.is_empty() {
                continue;
            }
            self.received = self
                .received
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| super::failure("FastCGI length overflow"))?;
            if self.expected.is_some_and(|length| self.received > length) {
                return Err(super::failure("FastCGI output exceeds declared length"));
            }
            return Ok(Some(bytes));
        }
    }
}

pub(super) async fn respond(
    context: &RequestContext,
    upload: proxy::Upload,
) -> Result<Representation, StatusCode> {
    let state = &context.lease.state;
    let mapping = context
        .generation
        .fpm
        .get(&(context.site, context.route))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let root = mapping.root.clone();
    let filename = mapping.filename.clone();
    let check = state
        .blocking
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::time::timeout(
        seconds(state.limits.header_timeout_seconds),
        tokio::task::spawn_blocking(move || {
            let _check = check;
            root.open(&filename).and_then(|file| {
                if file.metadata()?.is_file() {
                    Ok(())
                } else {
                    Err(super::failure("script is not regular"))
                }
            })
        }),
    )
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::NOT_FOUND)?;
    let (length, input) = if let Some(length) = upload
        .size_hint()
        .exact()
        .filter(|_| !mapping.request_buffering)
    {
        (length, Input::Live(upload))
    } else {
        let spool = spool::Spool::collect(context, upload).await?;
        (spool.length, Input::Spool(spool))
    };
    let params = parameters(context, length)?;
    let pool = context
        .generation
        .pools
        .get(&(context.site, context.route))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
        .clone();
    let io = pool.acquire_raw(state).await?;
    let activity = io.activity();
    let (reader, writer) = tokio::io::split(io);
    let options = Options::new(
        state.limits.stream_buffer_bytes as usize,
        seconds(state.limits.progress_timeout_seconds),
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut reader = ResponseReader::new(reader, options, 65536)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    reader.share_progress(Some(activity));
    let error = Arc::new(AtomicU16::new(502));
    let failed_upload = CancellationToken::new();
    let ended = CancellationToken::new();
    let writing = {
        let error = error.clone();
        let failed_upload = failed_upload.clone();
        let ended = ended.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(failure) = write_input(
                RequestWriter::new(writer, options),
                params,
                length,
                input,
                state,
            )
            .await
            {
                error.store(status(&failure).as_u16(), Ordering::Release);
                failed_upload.cancel();
            }
            ended.cancel();
        })
        .abort_handle()
    };
    let writing = Writing {
        abort: writing,
        error,
        failed: failed_upload,
        ended,
        stderr: AtomicU64::new(0),
        request_id: context.lease.id,
    };
    let mut decoder = headers::Decoder::new(
        state.limits.header_bytes as usize,
        state.limits.header_count as usize,
    );
    let first_head = async {
        loop {
            match next(&mut reader, &writing)
                .await
                .map_err(|error| status(&error))?
            {
                Event::Stdout(bytes) => {
                    if let Some(head) = decoder.push(bytes)? {
                        return Ok(head);
                    }
                }
                event @ Event::End { .. } => {
                    terminal(event).map_err(|error| status(&error))?;
                    return Err(StatusCode::BAD_GATEWAY);
                }
                Event::StdoutEnd => return Err(StatusCode::BAD_GATEWAY),
                _ => {}
            }
        }
    };
    let deadline = async {
        writing.ended.cancelled().await;
        tokio::time::sleep(seconds(state.limits.header_timeout_seconds)).await;
    };
    let (mut head, initial) = tokio::select! { biased; head = first_head => head?, _ = deadline => return Err(StatusCode::GATEWAY_TIMEOUT) };
    reader.share_progress(None);
    let zero_body = matches!(
        head.status,
        StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
    );
    let metadata_only =
        !zero_body && (context.method == Method::HEAD || head.status == StatusCode::NOT_MODIFIED);
    let discard_head =
        context.method == Method::HEAD && !zero_body && head.status != StatusCode::NOT_MODIFIED;
    let no_body = metadata_only
        || head.status == StatusCode::NO_CONTENT
        || head.status == StatusCode::RESET_CONTENT;
    if !metadata_only && no_body && head.length.is_some_and(|length| length != 0) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let mut output = Output {
        reader,
        writing,
        initial: initial.into(),
        expected: if metadata_only { None } else { head.length },
        received: 0,
        complete: false,
        pool,
    };
    if no_body {
        tokio::time::timeout(seconds(state.limits.header_timeout_seconds), async {
            while let Some(bytes) = output.chunk().await? {
                if !discard_head || output.received > state.limits.body_bytes {
                    return Err(super::failure("FastCGI bodyless response has output"));
                }
                drop(bytes);
            }
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|error| status(&error))?;
        if metadata_only && let Some(length) = head.length {
            head.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        if head.status == StatusCode::RESET_CONTENT {
            head.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        return Ok(Representation {
            status: head.status,
            headers: head.headers,
            payload: Payload::Empty,
            close: false,
        });
    }
    let body = http_body_util::StreamBody::new(futures_util::stream::try_unfold(
        output,
        |mut output| async move {
            match output.chunk().await? {
                Some(bytes) => Ok(Some((Frame::data(bytes), output))),
                None => Ok::<_, io::Error>(None),
            }
        },
    ))
    .boxed_unsync();
    Ok(Representation {
        status: head.status,
        headers: head.headers,
        payload: Payload::Stream(body),
        close: false,
    })
}
