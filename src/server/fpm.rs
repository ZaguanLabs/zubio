//! Fixed-script, fresh-connection FastCGI adapter. No PHP source fallback.

mod admission;
mod headers;
mod params;
mod response;
mod spool;

pub(super) use admission::{PeerBuffers, Rejection};
pub(super) use params::parameters;

use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, ReadHalf, WriteHalf};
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
    front_controller: bool,
    authorization: bool,
    pub environment: Arc<crate::config::FastcgiEnvironment>,
    request_buffering: bool,
    response_buffering: Option<crate::config::FastcgiResponseBuffering>,
    root: Arc<ReadRoot>,
    filename: PathBuf,
    pub approved_scripts: Arc<std::collections::BTreeSet<String>>,
    script_root: Option<Arc<ReadRoot>>,
    pub strip_trailing_slash: bool,
    pub rewrites: Vec<crate::config::CompiledRewrite>,
}
impl Mapping {
    pub fn prepare(
        script: &Path,
        script_name: &str,
        document_root: Option<&Path>,
        path_info: bool,
        authorization: bool,
        buffering: (bool, Option<crate::config::FastcgiResponseBuffering>),
        front_controller: bool,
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
            front_controller,
            authorization,
            environment: Arc::default(),
            request_buffering: buffering.0,
            response_buffering: buffering.1,
            root,
            filename,
            approved_scripts: Arc::default(),
            script_root: None,
            strip_trailing_slash: false,
            rewrites: Vec::new(),
        })
    }
    pub fn set_rewrites(
        &mut self,
        rewrites: &[crate::config::FastcgiRewrite],
        strip_trailing_slash: bool,
    ) -> io::Result<()> {
        self.strip_trailing_slash = strip_trailing_slash;
        self.rewrites = rewrites
            .iter()
            .map(|rw| {
                rw.compile()
                    .ok_or_else(|| super::failure("invalid FastCGI rewrite template"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(())
    }
    pub fn approve_scripts(&mut self, names: &[String], root: Arc<ReadRoot>) {
        self.script_root = Some(root);
        self.approved_scripts = Arc::new(names.iter().cloned().collect());
    }
    pub fn set_environment(&mut self, environment: &crate::config::FastcgiEnvironment) {
        self.environment = Arc::new(environment.clone());
    }
    fn path_info<'a>(&self, target: &'a str) -> Result<&'a str, StatusCode> {
        if self.front_controller || target == self.script_name {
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
    Empty,
    Live(proxy::Upload),
    Spool(spool::Spool),
}

struct FpmErrorLogTarget {
    state: Arc<State>,
    table_id: u64,
    sink: super::file_log::SinkId,
    client: std::net::SocketAddr,
    vhost: String,
}

struct Writing {
    task: Option<tokio::task::JoinHandle<Option<WriteHalf<proxy::Tracked>>>>,
    error: Arc<AtomicU16>,
    failed: CancellationToken,
    ended: CancellationToken,
    stderr: AtomicU64,
    request_id: u64,
    file_error: Option<Box<FpmErrorLogTarget>>,
}
impl Drop for Writing {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let bytes = self.stderr.load(Ordering::Relaxed);
        if bytes > 0 {
            tracing::warn!(target: "zubio", event = "fpm_stderr", request_id = self.request_id, bytes);
            if let Some(target) = &self.file_error {
                let vhost = (!target.vhost.is_empty()).then_some(target.vhost.as_str());
                target.state.file_logs.emit_error(
                    target.table_id,
                    target.sink,
                    super::file_log::ErrorLevel::Warn,
                    Some(target.client),
                    vhost,
                    &format!("fpm_stderr bytes={bytes}"),
                );
            }
        }
    }
}

async fn write_input<W: AsyncWrite + Unpin>(
    mut writer: RequestWriter<W>,
    params: Vec<(String, Vec<u8>)>,
    length: u64,
    input: Input,
    state: Arc<State>,
    keep_conn: bool,
) -> io::Result<Option<W>> {
    let pairs: Vec<_> = params
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    writer.start(&pairs, length).await?;
    match input {
        Input::Empty => {}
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
    writer.finish().await?;
    Ok(if keep_conn {
        writer.into_inner_if_complete()
    } else {
        None
    })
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
    reader: Option<ResponseReader<ReadHalf<proxy::Tracked>>>,
    writing: Writing,
    initial: VecDeque<Bytes>,
    expected: Option<u64>,
    received: u64,
    complete: bool,
    keep_conn: bool,
    pool: Arc<proxy::Pool>,
}
impl Output {
    async fn try_recycle(&mut self) {
        if !self.keep_conn || self.writing.failed.is_cancelled() {
            return;
        }
        let Some(mut task) = self.writing.task.take() else {
            return;
        };
        let write_half = if self.writing.ended.is_cancelled() {
            (&mut task).await.ok().flatten()
        } else {
            match tokio::time::timeout(Duration::from_millis(5), &mut task).await {
                Ok(Ok(half)) => half,
                Ok(Err(_)) => None,
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    None
                }
            }
        };
        let Some(write_half) = write_half else {
            return;
        };
        let Some(reader) = self.reader.take() else {
            return;
        };
        let Some(read_half) = reader.into_inner_if_clean() else {
            return;
        };
        let tracked = read_half.unsplit(write_half);
        self.pool.release_raw(tracked);
    }

    async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        if self.complete {
            return Ok(None);
        }
        loop {
            let bytes = if let Some(bytes) = self.initial.pop_front() {
                bytes
            } else {
                let Some(reader) = self.reader.as_mut() else {
                    return Err(super::failure("FastCGI reader unavailable"));
                };
                match next(reader, &self.writing).await? {
                    Event::Stdout(bytes) => bytes,
                    event @ Event::End { .. } => {
                        terminal(event)?;
                        if self.expected.is_some_and(|length| length != self.received) {
                            return Err(super::failure("FastCGI output length mismatched"));
                        }
                        self.complete = true;
                        self.pool.complete_raw();
                        self.try_recycle().await;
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

async fn verify_script(context: &RequestContext, mapping: &Mapping) -> Result<(), StatusCode> {
    let state = &context.lease.state;
    let selected = context
        .resolved_script
        .as_deref()
        .or_else(|| (!mapping.approved_scripts.is_empty()).then_some(mapping.script_name.as_str()));
    let (root, filename) = if let Some(name) = selected {
        if !mapping.approved_scripts.contains(name) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        (
            mapping
                .script_root
                .clone()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
            PathBuf::from(name.trim_start_matches('/')),
        )
    } else {
        (mapping.root.clone(), mapping.filename.clone())
    };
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
    Ok(())
}

pub(super) async fn respond(
    context: &RequestContext,
    mut upload: proxy::Upload,
) -> Result<Representation, StatusCode> {
    let state = &context.lease.state;
    let mapping = context
        .generation
        .fpm
        .get(&context.route_key()?)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    verify_script(context, mapping).await?;
    let pool = context
        .generation
        .pools
        .get(&context.route_key()?)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut remaining = pool.wait_budget();
    let (length, input) = if mapping.request_buffering && upload.size_hint().exact() == Some(0) {
        // A length hint does not terminate an HTTP/2 stream. Validate actual
        // EOF before acquiring PHP, without allocating an empty disk spool.
        let deadline = tokio::time::Instant::now()
            + seconds(
                state
                    .limits
                    .spool_timeout_seconds
                    .min(context.upload_policy.max_duration_seconds),
            );
        tokio::time::timeout_at(deadline, upload.validate_buffered_end())
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        (0, Input::Empty)
    } else if let Some(length) = upload
        .size_hint()
        .exact()
        .filter(|_| !mapping.request_buffering)
    {
        (length, Input::Live(upload))
    } else {
        let spool = spool::Spool::collect(context, upload, pool, &mut remaining).await?;
        (spool.length, Input::Spool(spool))
    };
    // A queued response must not extend the lifetime of an upload we
    // already hold. Keep the spool charged throughout PHP admission.
    let admit = async {
        let buffered = match mapping.response_buffering {
            Some(options) => {
                Some(response::Buffer::new(context, options, pool, &mut remaining).await?)
            }
            None => None,
        };
        let connect = async {
            if mapping.request_buffering || remaining < pool.wait_budget() {
                // Both the upload and a peer wait can outlive the script check.
                verify_script(context, mapping).await?;
            }
            let params = parameters(context, length)?;
            let io = pool.acquire_raw(state, remaining).await?;
            Ok::<_, StatusCode>((params, io))
        };
        let (params, io) = if let Some(buffer) = &buffered {
            tokio::time::timeout_at(buffer.deadline(), connect)
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)??
        } else {
            connect.await?
        };
        Ok::<_, StatusCode>((buffered, params, io))
    };
    let (buffered, params, io) = if let Input::Spool(spool) = &input {
        tokio::time::timeout_at(spool.deadline, admit)
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)??
    } else {
        admit.await?
    };
    let keep_conn = pool.has_idle_reuse();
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
            let result = write_input(
                RequestWriter::new(writer, options).with_keep_conn(keep_conn),
                params,
                length,
                input,
                state,
                keep_conn,
            )
            .await;
            let write_half = match result {
                Ok(half) => half,
                Err(failure) => {
                    error.store(status(&failure).as_u16(), Ordering::Release);
                    failed_upload.cancel();
                    None
                }
            };
            ended.cancel();
            write_half
        })
    };
    let file_error = context
        .generation
        .file_logs
        .site_plan(context.site)
        .and_then(|plan| plan.error)
        .map(|sink| {
            Box::new(FpmErrorLogTarget {
                state: state.clone(),
                table_id: context.generation.file_logs.table_id(),
                sink,
                client: std::net::SocketAddr::new(context.client_ip, context.endpoints.peer.port()),
                vhost: context.host.clone(),
            })
        });
    let writing = Writing {
        task: Some(writing),
        error,
        failed: failed_upload,
        ended,
        stderr: AtomicU64::new(0),
        request_id: context.lease.id,
        file_error,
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
    let header = async {
        tokio::select! { biased; head = first_head => head, _ = deadline => Err(StatusCode::GATEWAY_TIMEOUT) }
    };
    let (mut head, initial) = if let Some(buffer) = &buffered {
        tokio::time::timeout_at(buffer.deadline(), header)
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)??
    } else {
        header.await?
    };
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
        reader: Some(reader),
        writing,
        initial: initial.into(),
        expected: if metadata_only { None } else { head.length },
        received: 0,
        complete: false,
        keep_conn,
        pool: pool.clone(),
    };
    if no_body {
        let drain_deadline =
            tokio::time::Instant::now() + seconds(state.limits.header_timeout_seconds);
        let drain_deadline = buffered.as_ref().map_or(drain_deadline, |buffer| {
            buffer.deadline().min(drain_deadline)
        });
        tokio::time::timeout_at(drain_deadline, async {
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
        if buffered.is_some() {
            if let Some(task) = output.writing.task.take() {
                task.abort();
                let _ = task.await;
            }
            drop(output);
        }
        if metadata_only && let Some(length) = head.length {
            head.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        if head.status == StatusCode::RESET_CONTENT {
            head.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        return Ok(Representation {
            local_error: false,
            status: head.status,
            headers: head.headers,
            payload: Payload::Empty,
            close: false,
        });
    }
    if let Some(buffer) = buffered {
        if head.length.is_some_and(|length| length > buffer.maximum()) {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let deadline = buffer.deadline();
        let collected = async {
            let mut buffer = buffer;
            while let Some(bytes) = output.chunk().await.map_err(|error| status(&error))? {
                buffer = buffer.append(context, bytes).await?;
            }
            // End both physical halves (or complete recycle) before handing the
            // buffered response to a potentially slow client reader.
            if let Some(task) = output.writing.task.take() {
                task.abort();
                let _ = task.await;
            }
            drop(output);
            buffer.finish(state).await
        };
        let (length, payload) = tokio::time::timeout_at(deadline, collected)
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)??;
        head.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        return Ok(Representation {
            local_error: false,
            status: head.status,
            headers: head.headers,
            payload,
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
        local_error: false,
        status: head.status,
        headers: head.headers,
        payload: Payload::Stream(body),
        close: false,
    })
}
