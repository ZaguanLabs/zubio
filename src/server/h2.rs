use std::{io, sync::Arc};

use bytes::Bytes;
use futures_util::future::poll_fn;
use http::{Response, StatusCode, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};

use super::{Generation, RequestContext, SocketIdentity, State, empty, failure, seconds};

pub(super) async fn serve<T>(
    io: T,
    state: Arc<State>,
    peer: SocketIdentity,
    sni: String,
    generation: Arc<Generation>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let limits = &state.limits;
    let mut builder = ::h2::server::Builder::new();
    builder
        .initial_window_size(limits.stream_buffer_bytes)
        .initial_connection_window_size(limits.stream_buffer_bytes)
        .max_header_list_size(limits.header_bytes)
        .max_concurrent_streams(limits.http2_streams_per_connection)
        .max_frame_size(16384)
        .max_send_buffer_size(limits.stream_buffer_bytes as usize)
        .max_concurrent_reset_streams(32)
        .max_local_error_reset_streams(Some(32))
        .max_pending_accept_reset_streams(32);
    let mut connection = tokio::time::timeout(
        seconds(limits.header_timeout_seconds),
        builder.handshake::<_, Bytes>(io),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut tasks = JoinSet::new();
    let mut draining = false;
    loop {
        let idle = tasks.is_empty();
        tokio::select! {
            _ = state.stop.cancelled(), if !draining => { connection.graceful_shutdown(); draining = true; }
            _ = generation.retired.cancelled(), if !draining => { connection.graceful_shutdown(); draining = true; }
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = async {
                if idle {
                    tokio::time::timeout(seconds(limits.idle_timeout_seconds), connection.accept()).await
                } else { Ok(connection.accept().await) }
            } => {
                let accepted = match accepted {
                    Ok(Some(Ok(request))) => request,
                    Ok(None) => break,
                    Ok(Some(Err(_))) | Err(_) => { connection.abrupt_shutdown(::h2::Reason::CANCEL); break; }
                };
                let (request, mut response) = accepted;
                let (head, body) = request.into_parts();
                let mut response_policy = None;
                let context = if draining || state.generation().id != generation.id { Err(StatusCode::MISDIRECTED_REQUEST) }
                    else { RequestContext::begin(&state, (peer, Some(&sni)), head.method, head.uri, head.version, head.headers, &mut response_policy) };
                match context {
                    Ok(context) => { tasks.spawn_local(stream(context, body, response, state.clone())); }
                    Err(status) => {
                        state.reject_request(status, "http2");
                        let mut representation = empty(status);
                        if let Some(policy) = &response_policy { let _ = policy.apply(&mut representation); }
                        let mut head = Response::new(());
                        *head.status_mut() = representation.status;
                        *head.headers_mut() = representation.headers;
                        let _ = response.send_response(head, true);
                        // Dropping the receive stream cancels unread request data.
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn stream(
    mut context: RequestContext,
    mut body: ::h2::RecvStream,
    mut response: ::h2::server::SendResponse<Bytes>,
    state: Arc<State>,
) -> io::Result<()> {
    if context.headers.contains_key(header::EXPECT) {
        let mut head = Response::new(());
        *head.status_mut() = StatusCode::CONTINUE;
        response
            .send_informational(head)
            .map_err(io::Error::other)?;
    }
    if context.is_streaming() {
        let length = context
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
            .or_else(|| body.is_end_stream().then_some(0));
        let (sender, upload) = super::proxy::Upload::channel(length);
        let committed = context.lease.committed.clone();
        let body_limit = context.body_limit;
        let outcome = {
            let output = async {
                let representation = tokio::select! {
                    _ = poll_fn(|cx| response.poll_reset(cx)) => {
                        return Err(failure("HTTP/2 stream closed"));
                    }
                    representation = context.representation(Some(upload)) => representation.unwrap_or_else(empty),
                };
                send_response(&mut context, &mut response, &state, representation).await
            };
            let input = read_payload(&mut body, &state, body_limit, Some(sender));
            tokio::pin!(output);
            tokio::pin!(input);
            tokio::select! {
                result = &mut input => match result {
                    Ok(_) => Ok(output.await),
                    Err(status) => Err(status),
                },
                result = &mut output => Ok(result),
            }
        };
        match outcome {
            Ok(result) => result?,
            Err(status) => {
                if committed.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(failure("request body failed after response commitment"));
                }
                send_response(&mut context, &mut response, &state, empty(status)).await?;
            }
        }
    } else {
        let representation = match read_payload(&mut body, &state, context.body_limit, None).await {
            Ok(_) => tokio::select! {
                _ = poll_fn(|cx| response.poll_reset(cx)) => {
                    return Err(failure("HTTP/2 stream closed"));
                }
                representation = context.representation(None) => representation.unwrap_or_else(empty),
            },
            Err(status) => empty(status),
        };
        send_response(&mut context, &mut response, &state, representation).await?;
    }
    context.lease.complete = true;
    Ok(())
}

async fn read_payload(
    body: &mut ::h2::RecvStream,
    state: &State,
    body_limit: u64,
    sender: Option<super::proxy::UploadSender>,
) -> Result<bool, StatusCode> {
    let mut total = 0u64;
    let mut progress = tokio::time::Instant::now() + seconds(state.limits.progress_timeout_seconds);
    loop {
        match tokio::time::timeout_at(progress, body.data()).await {
            Ok(Some(Ok(data))) => {
                if data.is_empty() {
                    continue;
                }
                total = total
                    .checked_add(data.len() as u64)
                    .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
                if total > body_limit {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let count = data.len();
                if let Some(sender) = &sender
                    && tokio::time::timeout_at(progress, sender.send(Ok(data)))
                        .await
                        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
                        .is_err()
                {
                    return Ok(false);
                }
                body.flow_control()
                    .release_capacity(count)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                progress =
                    tokio::time::Instant::now() + seconds(state.limits.progress_timeout_seconds);
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
            Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
        }
    }
    match tokio::time::timeout_at(progress, body.trailers()).await {
        Ok(Ok(Some(trailers))) if trailers.len() > state.limits.header_count as usize => {
            Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        }
        Ok(Ok(_)) => {
            if let Some(sender) = &sender {
                sender.finish();
            }
            Ok(true)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

async fn send_response(
    context: &mut RequestContext,
    response: &mut ::h2::server::SendResponse<Bytes>,
    state: &State,
    mut representation: crate::static_files::Representation,
) -> io::Result<()> {
    let payload = std::mem::replace(
        &mut representation.payload,
        crate::streaming::Payload::Empty,
    );
    let prepared = tokio::select! {
        _ = poll_fn(|cx| response.poll_reset(cx)) => {
            return Err(failure("HTTP/2 stream closed"));
        }
        prepared = payload.prepare(
            state.limits.stream_buffer_bytes as usize,
            seconds(state.limits.progress_timeout_seconds),
        ) => prepared,
    };
    let mut body = match prepared {
        Ok(body) => body,
        Err(_) => {
            representation = empty(StatusCode::INTERNAL_SERVER_ERROR);
            context.response_headers_applied = false;
            crate::streaming::empty()
        }
    };
    if context.apply_response_headers(&mut representation) {
        body = crate::streaming::empty();
    }
    context.lease.status = representation.status.as_u16();
    let mut head = Response::new(());
    *head.status_mut() = representation.status;
    *head.headers_mut() = representation.headers;
    head.headers_mut().entry(header::DATE).or_insert(
        http::HeaderValue::from_str(&httpdate::fmt_http_date(std::time::SystemTime::now()))
            .map_err(io::Error::other)?,
    );
    let no_body = body.is_end_stream();
    context
        .lease
        .committed
        .store(true, std::sync::atomic::Ordering::Release);
    let mut send = response
        .send_response(head, no_body)
        .map_err(io::Error::other)?;
    if !no_body {
        loop {
            let frame = tokio::select! {
                _ = poll_fn(|cx| send.poll_reset(cx)) => {
                    return Err(failure("HTTP/2 stream closed"));
                }
                frame = tokio::time::timeout(seconds(state.limits.progress_timeout_seconds), body.frame()) => frame?,
            };
            let Some(frame) = frame else { break };
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    send.send_reset(::h2::Reason::INTERNAL_ERROR);
                    return Err(error);
                }
            };
            let Ok(mut data) = frame.into_data() else {
                continue;
            };
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                let capacity = tokio::time::timeout(
                    seconds(state.limits.progress_timeout_seconds),
                    poll_fn(|cx| send.poll_capacity(cx)),
                )
                .await?
                .ok_or_else(|| failure("HTTP/2 stream closed"))?
                .map_err(io::Error::other)?;
                if capacity == 0 {
                    continue;
                }
                let count = capacity.min(data.len());
                send.send_data(data.split_to(count), false)
                    .map_err(io::Error::other)?;
                let _ = context.lease.bytes.fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |bytes| Some(bytes.saturating_add(count as u64)),
                );
            }
        }
        send.send_data(Bytes::new(), true)
            .map_err(io::Error::other)?;
    }
    Ok(())
}
