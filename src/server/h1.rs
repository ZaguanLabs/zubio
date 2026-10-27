use std::{cell::RefCell, io, rc::Rc, sync::Arc};

use actix_http::{
    ConnectionType, ServiceConfig,
    body::BodySize,
    h1::{Codec as ProtocolCodec, Message, MessageType},
};
use bytes::BytesMut;
use http::{HeaderMap, Method, StatusCode, Uri, Version, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};

use super::{Generation, RequestContext, SocketIdentity, State, empty, seconds};
use crate::static_files::Representation;

type Codec = Rc<RefCell<ProtocolCodec>>;

pub(super) async fn serve<T>(
    io: T,
    state: Arc<State>,
    peer: SocketIdentity,
    sni: Option<String>,
    generation: Arc<Generation>,
    config: ServiceConfig,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(io);
    let limits = &state.limits;
    let codec = Rc::new(RefCell::new(ProtocolCodec::new(config)));
    let mut input = BytesMut::with_capacity(8192);
    let mut first = true;
    loop {
        if state.stop.is_cancelled() || generation.retired.is_cancelled() {
            break;
        }
        if !first && input.is_empty() {
            let mut byte = [0];
            let n = tokio::select! {
                _ = state.stop.cancelled() => break,
                _ = generation.retired.cancelled() => break,
                n = tokio::time::timeout(seconds(limits.idle_timeout_seconds), reader.read(&mut byte)) => n??,
            };
            if n == 0 {
                break;
            }
            input.extend_from_slice(&byte[..n]);
        }
        first = false;
        let request = tokio::select! {
            _ = state.stop.cancelled() => break,
            _ = generation.retired.cancelled() => break,
            request = tokio::time::timeout(seconds(limits.header_timeout_seconds), head(&mut reader, &codec, &mut input, limits.header_bytes as usize)) => request,
        };
        let request = match request {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => break,
            Ok(Err(status)) => {
                state.reject_request(status, "http1");
                send(&mut writer, &codec, empty(status), true, &state, None).await?;
                break;
            }
            Err(_) => {
                state.reject_request(StatusCode::REQUEST_TIMEOUT, "http1");
                send(
                    &mut writer,
                    &codec,
                    empty(StatusCode::REQUEST_TIMEOUT),
                    true,
                    &state,
                    None,
                )
                .await?;
                break;
            }
        };
        let mut response_policy = None;
        let request = convert(&request).and_then(|(method, uri, version, headers)| {
            // Reload retires this TLS identity and persistent connection. Never
            // reuse an old handshake to access a newly assigned site name.
            if state.generation().id != generation.id {
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            RequestContext::begin(
                &state,
                (peer, sni.as_deref()),
                method,
                uri,
                version,
                headers,
                &mut response_policy,
            )
        });
        let mut context = match request {
            Ok(context) => context,
            Err(status) => {
                state.reject_request(status, "http1");
                let mut response = empty(status);
                if let Some(policy) = &response_policy {
                    let _ = policy.apply(&mut response);
                }
                send(&mut writer, &codec, response, true, &state, None).await?;
                break;
            }
        };
        let message_type = codec.borrow().message_type();
        if context.is_proxy() && super::proxy::websocket::requested(&context.headers) {
            let response = {
                let work = super::proxy::upgrade(&context);
                tokio::pin!(work);
                tokio::select! {
                    result = &mut work => result,
                    result = read_ahead(&mut reader, &mut input, limits.header_bytes as usize) => {
                        result?;
                        work.await
                    }
                }
            };
            let mut representation = match response {
                Ok(response) => response,
                Err(status) => {
                    let mut response = empty(status);
                    if status == StatusCode::UPGRADE_REQUIRED {
                        response.headers.insert(
                            header::SEC_WEBSOCKET_VERSION,
                            http::HeaderValue::from_static("13"),
                        );
                        response
                            .headers
                            .insert(header::UPGRADE, http::HeaderValue::from_static("websocket"));
                    }
                    if status == StatusCode::METHOD_NOT_ALLOWED {
                        response
                            .headers
                            .insert(header::ALLOW, http::HeaderValue::from_static("GET"));
                    }
                    response
                }
            };
            let _ = context.apply_response_headers(&mut representation);
            context.lease.status = representation.status.as_u16();
            let payload = std::mem::replace(
                &mut representation.payload,
                crate::streaming::Payload::Empty,
            );
            if let crate::streaming::Payload::Upgrade(upstream) = payload {
                send(
                    &mut writer,
                    &codec,
                    representation,
                    false,
                    &state,
                    Some(&mut context),
                )
                .await?;
                // Both halves came from this function's one split operation.
                let frontend = reader.unsplit(writer);
                let result = super::proxy::websocket::tunnel(
                    frontend,
                    upstream,
                    input.split().freeze(),
                    &mut context,
                )
                .await;
                context.lease.complete = result.is_ok();
                return result;
            }
            representation.payload = payload;
            send(
                &mut writer,
                &codec,
                representation,
                true,
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        if message_type == MessageType::Stream {
            context.lease.status = 400;
            send(
                &mut writer,
                &codec,
                empty(StatusCode::BAD_REQUEST),
                true,
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        if context.headers.contains_key(header::EXPECT) {
            let response = actix_http::Response::with_body(actix_http::StatusCode::CONTINUE, ());
            let mut output = BytesMut::new();
            codec
                .borrow_mut()
                .encode(Message::Item((response, BodySize::None)), &mut output)?;
            write(&mut writer, &output, &state).await?;
        }
        if context.is_streaming() {
            let close = !codec.borrow().keep_alive()
                || state.stop.is_cancelled()
                || generation.retired.is_cancelled();
            if exchange(
                &mut reader,
                &mut writer,
                &codec,
                &mut input,
                &state,
                &mut context,
                ExchangeBehavior {
                    has_body: message_type == MessageType::Payload,
                    close,
                },
            )
            .await?
            {
                break;
            }
            continue;
        }
        if message_type == MessageType::Payload
            && let Err(status) = read_payload(
                &mut reader,
                &codec,
                &mut input,
                &state,
                context.body_limit,
                None,
            )
            .await
        {
            context.lease.status = status.as_u16();
            send(
                &mut writer,
                &codec,
                empty(status),
                true,
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        let representation = context.representation(None).await.unwrap_or_else(empty);
        context.lease.status = representation.status.as_u16();
        let close = !codec.borrow().keep_alive()
            || state.stop.is_cancelled()
            || generation.retired.is_cancelled();
        send(
            &mut writer,
            &codec,
            representation,
            close,
            &state,
            Some(&mut context),
        )
        .await?;
        context.lease.complete = true;
        if close {
            break;
        }
    }
    // TLS close_notify and transport shutdown are bounded too.
    let _ = tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        writer.shutdown(),
    )
    .await;
    Ok(())
}

async fn head<T: AsyncRead + Unpin>(
    io: &mut T,
    codec: &Codec,
    input: &mut BytesMut,
    limit: usize,
) -> Result<Option<actix_http::Request>, StatusCode> {
    loop {
        let before = input.len();
        let decoded = codec
            .borrow_mut()
            .decode(input)
            .map_err(|error| match error {
                actix_http::error::ParseError::TooLarge => {
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
                }
                _ => StatusCode::BAD_REQUEST,
            })?;
        match decoded {
            Some(Message::Item(request)) => {
                if before.saturating_sub(input.len()) > limit {
                    return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                }
                return Ok(Some(request));
            }
            Some(Message::Chunk(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {}
        }
        if input.len() >= limit {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let mut buffer = [0; 8192];
        let count = buffer.len().min(limit - input.len());
        let n = io
            .read(&mut buffer[..count])
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(StatusCode::BAD_REQUEST)
            };
        }
        input.extend_from_slice(&buffer[..n]);
    }
}

type Head = (Method, Uri, Version, HeaderMap);
fn convert(request: &actix_http::Request) -> Result<Head, StatusCode> {
    let head = request.head();
    let method =
        Method::from_bytes(head.method.as_str().as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let uri = head
        .uri
        .to_string()
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let version = match head.version {
        actix_http::Version::HTTP_10 => Version::HTTP_10,
        actix_http::Version::HTTP_11 => Version::HTTP_11,
        _ => return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    };
    let mut headers = HeaderMap::new();
    for (name, value) in head.headers.iter() {
        headers.append(
            http::HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(|_| StatusCode::BAD_REQUEST)?,
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?,
        );
    }
    Ok((method, uri, version, headers))
}

struct ExchangeBehavior {
    has_body: bool,
    close: bool,
}
enum ExchangeOutcome {
    Sent(io::Result<bool>, bool),
    BadBody(StatusCode),
    Reset(io::Error),
}

enum InputFailure {
    Body(StatusCode),
    Reset(io::Error),
}

// Observe fatal transport reads without discarding a pipelined request. A clean
// read EOF is a valid write-half close, so the pending response still completes.
// When bounded read-ahead fills, ordinary response/queue deadlines remain active.
async fn read_ahead<R: AsyncRead + Unpin>(
    reader: &mut R,
    input: &mut BytesMut,
    limit: usize,
) -> io::Result<()> {
    let mut buffer = [0; 8192];
    while input.len() < limit {
        let count = buffer.len().min(limit - input.len());
        let count = reader.read(&mut buffer[..count]).await?;
        if count == 0 {
            break;
        }
        input.extend_from_slice(&buffer[..count]);
    }
    Ok(())
}

async fn exchange<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    codec: &Codec,
    input: &mut BytesMut,
    state: &Arc<State>,
    context: &mut RequestContext,
    behavior: ExchangeBehavior,
) -> io::Result<bool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let length = context
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .or(if behavior.has_body { None } else { Some(0) });
    let (sender, upload) = super::proxy::Upload::channel(length);
    let body_done = Arc::new(AtomicBool::new(false));
    let committed = context.lease.committed.clone();
    let body_limit = context.body_limit;
    let outcome = {
        let output = async {
            let representation = context
                .representation(Some(upload))
                .await
                .unwrap_or_else(empty);
            context.lease.status = representation.status.as_u16();
            let close =
                behavior.close || representation.close || !body_done.load(Ordering::Acquire);
            send(writer, codec, representation, close, state, Some(context)).await?;
            Ok(close)
        };
        let input = async {
            let result = if behavior.has_body {
                read_payload(reader, codec, input, state, body_limit, Some(sender)).await
            } else {
                sender.finish();
                drop(sender);
                Ok(true)
            };
            if matches!(result, Ok(true)) {
                body_done.store(true, Ordering::Release);
                read_ahead(reader, input, state.limits.header_bytes as usize)
                    .await
                    .map_err(InputFailure::Reset)?;
            }
            result.map_err(InputFailure::Body)
        };
        tokio::pin!(output);
        tokio::pin!(input);
        tokio::select! {
            result = &mut input => match result {
                Ok(complete) => ExchangeOutcome::Sent(output.await, complete),
                Err(InputFailure::Body(status)) => ExchangeOutcome::BadBody(status),
                Err(InputFailure::Reset(error)) => ExchangeOutcome::Reset(error),
            },
            result = &mut output => ExchangeOutcome::Sent(result, body_done.load(Ordering::Acquire)),
        }
    };
    match outcome {
        ExchangeOutcome::Reset(error) => Err(error),
        ExchangeOutcome::Sent(result, input_complete) => {
            let close = result?;
            context.lease.complete = true;
            Ok(close || !input_complete)
        }
        ExchangeOutcome::BadBody(status) => {
            if committed.load(Ordering::Acquire) {
                return Err(io::Error::other(
                    "request body failed after response commitment",
                ));
            }
            context.lease.status = status.as_u16();
            send(writer, codec, empty(status), true, state, Some(context)).await?;
            context.lease.complete = true;
            Ok(true)
        }
    }
}

async fn read_payload<T: AsyncRead + Unpin>(
    io: &mut T,
    codec: &Codec,
    input: &mut BytesMut,
    state: &State,
    body_limit: u64,
    sender: Option<super::proxy::UploadSender>,
) -> Result<bool, StatusCode> {
    let mut total = 0u64;
    let mut progress = tokio::time::Instant::now() + seconds(state.limits.progress_timeout_seconds);
    loop {
        let decoded = codec
            .borrow_mut()
            .decode(input)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        match decoded {
            Some(Message::Chunk(Some(chunk))) => {
                total = total
                    .checked_add(chunk.len() as u64)
                    .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
                if total > body_limit {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                if !chunk.is_empty() {
                    progress = tokio::time::Instant::now()
                        + seconds(state.limits.progress_timeout_seconds);
                    if let Some(sender) = &sender
                        && tokio::time::timeout_at(progress, sender.send(Ok(chunk)))
                            .await
                            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
                            .is_err()
                    {
                        return Ok(false);
                    }
                }
            }
            Some(Message::Chunk(None)) => {
                if let Some(sender) = &sender {
                    sender.finish();
                }
                return Ok(true);
            }
            Some(Message::Item(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {
                if input.len() >= state.limits.stream_buffer_bytes as usize {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let mut buffer = [0; 8192];
                let count = buffer
                    .len()
                    .min(state.limits.stream_buffer_bytes as usize - input.len());
                let n = tokio::time::timeout_at(progress, io.read(&mut buffer[..count]))
                    .await
                    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if n == 0 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                input.extend_from_slice(&buffer[..n]);
            }
        }
    }
}

async fn write<T: AsyncWrite + Unpin>(io: &mut T, output: &[u8], state: &State) -> io::Result<()> {
    // write_all with one deadline prevents tiny socket writes extending it.
    tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        io.write_all(output),
    )
    .await??;
    Ok(())
}

async fn send<T: AsyncWrite + Unpin>(
    io: &mut T,
    codec: &Codec,
    representation: Representation,
    close: bool,
    state: &State,
    mut context: Option<&mut RequestContext>,
) -> io::Result<()> {
    let mut representation = representation;
    let close = close || representation.close;
    let payload = std::mem::replace(
        &mut representation.payload,
        crate::streaming::Payload::Empty,
    );
    let mut body = match payload
        .prepare(
            state.limits.stream_buffer_bytes as usize,
            seconds(state.limits.progress_timeout_seconds),
        )
        .await
    {
        Ok(body) => body,
        Err(_) => {
            representation = empty(StatusCode::INTERNAL_SERVER_ERROR);
            if let Some(context) = context.as_deref_mut() {
                context.response_headers_applied = false;
                context.lease.status = 500;
            }
            crate::streaming::empty()
        }
    };
    if let Some(context) = context.as_deref_mut() {
        if context.apply_response_headers(&mut representation) {
            body = crate::streaming::empty();
        }
        context.lease.status = representation.status.as_u16();
    }
    let length = representation
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let size = length.map_or_else(
        || {
            if body.is_end_stream() {
                BodySize::None
            } else {
                BodySize::Stream
            }
        },
        BodySize::Sized,
    );
    let mut response = actix_http::Response::with_body(
        actix_http::StatusCode::from_u16(representation.status.as_u16())
            .map_err(io::Error::other)?,
        (),
    );
    if close {
        response
            .head_mut()
            .set_connection_type(ConnectionType::Close);
    }
    for (name, value) in &representation.headers {
        response.headers_mut().append(
            actix_http::header::HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(io::Error::other)?,
            actix_http::header::HeaderValue::from_bytes(value.as_bytes())
                .map_err(io::Error::other)?,
        );
    }
    let mut output = BytesMut::with_capacity(8192);
    codec
        .borrow_mut()
        .encode(Message::Item((response, size)), &mut output)?;
    if let Some(context) = context.as_deref_mut() {
        context
            .lease
            .committed
            .store(true, std::sync::atomic::Ordering::Release);
    }
    write(io, &output, state).await?;
    output.clear();
    while let Some(frame) =
        tokio::time::timeout(seconds(state.limits.progress_timeout_seconds), body.frame()).await?
    {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            let count = data.len() as u64;
            codec
                .borrow_mut()
                .encode(Message::Chunk(Some(data)), &mut output)?;
            write(io, &output, state).await?;
            output.clear();
            if let Some(context) = context.as_deref_mut() {
                let _ = context.lease.bytes.fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |bytes| Some(bytes.saturating_add(count)),
                );
            }
        }
    }
    codec
        .borrow_mut()
        .encode(Message::Chunk(None), &mut output)?;
    write(io, &output, state).await
}
