use std::{
    io,
    rc::Rc,
    sync::{Arc, atomic::Ordering},
};
mod deadline;
mod window;
use window::Window;

use bytes::Bytes;
use futures_util::future::poll_fn;
use http::{Response, StatusCode, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};

use super::{
    Generation, Peer, RequestContext, SocketIdentity, State, cached_http_date, empty, failure,
    seconds,
};
use crate::streaming::Payload;

// RFC 9110 §6.6.1 also covers replies generated before request admission.
fn final_head(status: StatusCode, mut headers: http::HeaderMap) -> Response<()> {
    headers.entry(header::DATE).or_insert_with(cached_http_date);
    let mut head = Response::new(());
    *head.status_mut() = status;
    *head.headers_mut() = headers;
    head
}

/// Compute an adaptive `SETTINGS_MAX_CONCURRENT_STREAMS` value for newly
/// accepted HTTP/2 connections. Below 75% global request and buffer usage,
/// advertise the full configured maximum; above 75%, quadratically scale down
/// toward `min_streams` so heavy overload sheds stream concurrency smoothly.
fn adaptive_max_streams(
    max_streams: u32,
    min_streams: u32,
    active_requests: usize,
    max_requests: u32,
    buffers_free: usize,
    buffers_total: u64,
) -> u32 {
    if min_streams == 0 || min_streams >= max_streams {
        return max_streams;
    }
    let req_util = u32::try_from(
        (active_requests as u128)
            .saturating_mul(1000)
            .checked_div(u128::from(max_requests.max(1)))
            .unwrap_or(1000)
            .min(1000),
    )
    .unwrap_or(1000);
    let buf_used = buffers_total.saturating_sub(buffers_free as u64);
    let buf_util = u32::try_from(
        u128::from(buf_used)
            .saturating_mul(1000)
            .checked_div(u128::from(buffers_total.max(1)))
            .unwrap_or(1000)
            .min(1000),
    )
    .unwrap_or(1000);
    let util = req_util.max(buf_util);
    if util <= 750 {
        return max_streams;
    }
    let rem = u64::from(1000 - util);
    let span = u64::from(max_streams - min_streams);
    let advertised = u64::from(min_streams).saturating_add(span.saturating_mul(rem * rem) / 62_500);
    u32::try_from(advertised)
        .unwrap_or(max_streams)
        .clamp(min_streams, max_streams)
}

pub(super) async fn serve<T>(
    io: T,
    state: Arc<State>,
    worker_id: u16,
    peer: SocketIdentity,
    peer_slot: Arc<Peer>,
    sni: String,
    generation: Arc<Generation>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + super::tcp::AbortClose,
{
    let limits = &state.limits;
    let window = state
        .http2_upload_budget
        .as_ref()
        .map(|_| Rc::new(Window::default()));
    let max_streams = adaptive_max_streams(
        limits.http2_streams_per_connection,
        limits.http2_min_streams_per_connection,
        state.active_requests(),
        limits.active_requests,
        state.buffers.available_permits(),
        limits.buffered_bytes,
    );
    let mut builder = ::h2::server::Builder::new();
    builder
        .initial_window_size(limits.stream_buffer_bytes)
        .initial_connection_window_size(limits.stream_buffer_bytes)
        .max_header_list_size(limits.header_bytes)
        .max_concurrent_streams(max_streams)
        .max_frame_size(16384)
        .max_send_buffer_size(limits.stream_buffer_bytes as usize)
        .max_concurrent_reset_streams(32)
        .max_local_error_reset_streams(Some(32))
        .max_pending_accept_reset_streams(32);
    let (deadline_io, glitches) = deadline::DeadlineIo::new(
        io,
        seconds(limits.header_timeout_seconds),
        limits.http2_max_glitches,
    );
    let mut connection = tokio::time::timeout(
        seconds(limits.header_timeout_seconds),
        builder.handshake::<_, Bytes>(deadline_io),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut tasks = JoinSet::new();
    let mut draining = false;
    let mut total_streams = 0u32;
    loop {
        if !draining && glitches.should_graceful_close() {
            connection.graceful_shutdown();
            draining = true;
        }
        let idle = tasks.is_empty();
        tokio::select! {
            _ = state.stop.cancelled(), if !draining => { connection.graceful_shutdown(); draining = true; }
            _ = generation.retired.cancelled(), if !draining => { connection.graceful_shutdown(); draining = true; }
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            _ = async {
                if let Some(window) = &window {
                    window.wait().await;
                }
            }, if !draining && window.as_deref().is_some_and(Window::pending) => {
                if let Some(window) = &window {
                    window.grow(&state, &mut connection);
                }
            }
            accepted = async {
                if idle {
                    tokio::time::timeout(seconds(limits.idle_timeout_seconds), connection.accept()).await
                } else { Ok(connection.accept().await) }
            } => {
                let accepted = match accepted {
                    Ok(Some(Ok(request))) => request,
                    Ok(None) => break,
                    Ok(Some(Err(_))) | Err(_) => {
                        if glitches.is_killed() {
                            state
                                .stats
                                .0
                                .http2_glitch_closes
                                .fetch_add(1, Ordering::Relaxed);
                            connection.abrupt_shutdown(::h2::Reason::ENHANCE_YOUR_CALM);
                        } else {
                            connection.abrupt_shutdown(::h2::Reason::CANCEL);
                        }
                        break;
                    }
                };
                total_streams = total_streams.saturating_add(1);
                if !draining
                    && limits.http2_max_total_streams != 0
                    && total_streams >= limits.http2_max_total_streams
                {
                    connection.graceful_shutdown();
                    draining = true;
                }
                let (request, mut response) = accepted;
                let (head, body) = request.into_parts();
                let mut response_policy = None;
                let mut rejected_log = None;
                let context = if draining || state.generation_id.0.load(Ordering::Acquire) != generation.id {
                    if generation.file_logs.has_file_logs() {
                        let vhost = crate::routing::hostname_cow(&head.headers, &head.uri, head.version).ok();
                        rejected_log = super::file_log::PendingAccess::capture_rejected(
                            &generation.file_logs,
                            None,
                            None,
                            super::file_log::RequestInfo {
                                vhost: vhost.as_deref().or(Some(sni.as_str())),
                                local_port: peer.local.port(),
                                client_ip: peer.peer.ip(),
                                client_port: peer.peer.port(),
                                method: &head.method,
                                uri: &head.uri,
                                version: head.version,
                                headers: &head.headers,
                            },
                        );
                    }
                    Err(StatusCode::MISDIRECTED_REQUEST)
                } else {
                    RequestContext::begin(
                        &state,
                        &generation,
                        &peer_slot,
                        worker_id,
                        (peer, Some(&sni)),
                        head.method,
                        head.uri,
                        head.version,
                        head.headers,
                        &mut response_policy,
                        &mut rejected_log,
                    )
                };
                match context {
                    Ok(context) => { tasks.spawn_local(stream(context, body, response, state.clone(), window.clone())); }
                    Err(status) => {
                        let mut representation = empty(status);
                        if let Some(policy) = &response_policy { let _ = policy.apply(&mut representation); }
                        // Only immutable local pages are available before admission.
                        // One shared <=16 KiB frame fits the configured H2 send bound;
                        // no task or upstream/file/buffer admission is acquired here.
                        let data = response_policy.as_ref().and_then(|policy| policy.generation.local_errors.body(policy.site, policy.head, &representation));
                        let body_bytes = data.as_ref().map_or(0, |b| b.len() as u64);
                        state.reject_request_logged(
                            representation.status,
                            "http2",
                            body_bytes,
                            rejected_log.as_deref(),
                        );
                        let head = final_head(representation.status, representation.headers);
                        if let Ok(mut send) = response.send_response(head, data.is_none())
                            && let Some(data) = data
                        {
                            send.reserve_capacity(1);
                            if send.capacity() > 0 {
                                let _ = send.send_data(data, true);
                            } else {
                                send.send_reset(::h2::Reason::CANCEL);
                            }
                        }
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
    window: Option<Rc<Window>>,
) -> io::Result<()> {
    if let Some(deadline) = context.tarpit_deadline() {
        context.lease.set_term(
            super::metrics::TermCause::Tarpit,
            super::metrics::TermPhase::Tarpit,
        );
        let generation = context.generation.clone();
        let mut representation = context.representation(None).await.unwrap_or_else(empty);
        if !body.is_end_stream() {
            representation.payload = Payload::Empty;
            representation
                .headers
                .insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
        }
        let result = tokio::select! {
            biased;
            _ = state.stop.cancelled() => return Ok(()),
            _ = generation.retired.cancelled() => return Ok(()),
            result = tokio::time::timeout_at(deadline, send_response(&mut context, &mut response, &state, representation)) => result,
        };
        context.lease.complete = matches!(result, Ok(Ok(())));
        // Dropping an unfinished h2 send handle resets the stream; the receive
        // stream is dropped on return without granting more input capacity.
        return match result {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
    }
    if context.needs_prepare_handler()
        && let Some(denial) = Box::pin(context.prepare_handler()).await
    {
        send_response(&mut context, &mut response, &state, denial).await?;
        context.lease.complete = true;
        return Ok(());
    }
    if context.headers.contains_key(header::EXPECT) {
        let mut head = Response::new(());
        *head.status_mut() = StatusCode::CONTINUE;
        response
            .send_informational(head)
            .map_err(io::Error::other)?;
    }
    if context.is_streaming() {
        let end_stream = body.is_end_stream();
        if end_stream {
            let (info_tx, mut info_rx) = tokio::sync::mpsc::channel(4);
            context.informational = Some(info_tx);
            let representation = {
                let rep = context.representation(Some(super::proxy::Upload::empty()));
                tokio::pin!(rep);
                loop {
                    tokio::select! {
                        biased;
                        _ = poll_fn(|cx| response.poll_reset(cx)) => {
                            return Err(failure("HTTP/2 stream closed"));
                        }
                        Some(links) = info_rx.recv() => {
                            let mut head = Response::new(());
                            *head.status_mut() = StatusCode::EARLY_HINTS;
                            *head.headers_mut() = links;
                            let _ = response.send_informational(head);
                        }
                        representation = &mut rep => break representation.unwrap_or_else(empty),
                    }
                }
            };
            send_response(&mut context, &mut response, &state, representation).await?;
        } else {
            let length = context
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok());
            let (sender, upload) = super::proxy::Upload::channel(length);
            let body_limit = context.body_limit;
            let upload_policy = context.upload_policy;
            let (info_tx, mut info_rx) = tokio::sync::mpsc::channel(4);
            context.informational = Some(info_tx);
            let outcome = {
                let output = async {
                    let representation = {
                        let rep = context.representation(Some(upload));
                        tokio::pin!(rep);
                        loop {
                            tokio::select! {
                                biased;
                                _ = poll_fn(|cx| response.poll_reset(cx)) => {
                                    return Err(failure("HTTP/2 stream closed"));
                                }
                                Some(links) = info_rx.recv() => {
                                    let mut head = Response::new(());
                                    *head.status_mut() = StatusCode::EARLY_HINTS;
                                    *head.headers_mut() = links;
                                    let _ = response.send_informational(head);
                                }
                                representation = &mut rep => break representation.unwrap_or_else(empty),
                            }
                        }
                    };
                    send_response(&mut context, &mut response, &state, representation).await
                };
                let input = read_payload(
                    &mut body,
                    &state,
                    body_limit,
                    upload_policy,
                    Some(sender),
                    window.as_deref(),
                );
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
                    if context.lease.is_committed() {
                        return Err(failure("request body failed after response commitment"));
                    }
                    send_response(&mut context, &mut response, &state, empty(status)).await?;
                }
            }
        }
    } else {
        let read_result = if body.is_end_stream() {
            Ok(true)
        } else {
            read_payload(
                &mut body,
                &state,
                context.body_limit,
                context.upload_policy,
                None,
                None,
            )
            .await
        };
        let representation = match read_result {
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
    policy: crate::config::UploadPolicy,
    sender: Option<super::proxy::UploadSender>,
    window: Option<&Window>,
) -> Result<bool, StatusCode> {
    let mut total = 0u64;
    let mut interest = None;
    let mut guard = super::upload::BodyAdmissionGuard::new(
        policy,
        seconds(state.limits.progress_timeout_seconds),
    );
    loop {
        match tokio::time::timeout_at(guard.deadline()?, body.data()).await {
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
                guard.record(count)?;
                if let Some(sender) = &sender {
                    let blocked = tokio::time::Instant::now();
                    let result = tokio::time::timeout_at(
                        guard.backpressure_deadline(),
                        sender.send(Ok(data)),
                    )
                    .await;
                    guard.resume(blocked.elapsed());
                    if result.map_err(|_| StatusCode::REQUEST_TIMEOUT)?.is_err() {
                        return Ok(false);
                    }
                }
                body.flow_control()
                    .release_capacity(count)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                // Only count accepted data after the bounded upload channel has
                // made progress. Never grow for a declaration or discarded body.
                if let Some(window) = window
                    && interest.is_none()
                    && total >= u64::from(state.limits.stream_buffer_bytes)
                    && window.pending()
                    && !body.is_end_stream()
                {
                    interest = Some(window.interested());
                }
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
            Err(_) => {
                let _ = guard.deadline()?;
            }
        }
    }
    match tokio::time::timeout_at(guard.backpressure_deadline(), body.trailers()).await {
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

async fn send_bytes_h2(
    send: &mut ::h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
    state: &State,
    context: &mut RequestContext,
) -> io::Result<()> {
    // Tiny positive WINDOW_UPDATEs must not renew the chunk write budget.
    let write_deadline =
        tokio::time::Instant::now() + seconds(state.limits.progress_timeout_seconds);
    while !data.is_empty() {
        if tokio::time::Instant::now() >= write_deadline {
            return Err(failure("HTTP/2 body write deadline exceeded"));
        }
        send.reserve_capacity(data.len());
        let capacity =
            tokio::time::timeout_at(write_deadline, poll_fn(|cx| send.poll_capacity(cx)))
                .await?
                .ok_or_else(|| failure("HTTP/2 stream closed"))?
                .map_err(io::Error::other)?;
        if capacity == 0 {
            continue;
        }
        let count = capacity.min(data.len());
        let chunk = data.split_to(count);
        let is_final = end_stream && data.is_empty();
        send.send_data(chunk, is_final).map_err(io::Error::other)?;
        context.lease.add_bytes(count as u64);
    }
    Ok(())
}

async fn send_response(
    context: &mut RequestContext,
    response: &mut ::h2::server::SendResponse<Bytes>,
    state: &State,
    mut representation: crate::static_files::Representation,
) -> io::Result<()> {
    let _ = context.apply_response_headers(&mut representation);
    let payload = std::mem::replace(&mut representation.payload, Payload::Empty);
    let inline = match payload {
        Payload::Empty => Some(None),
        Payload::Bytes(data) => {
            if data.is_empty() {
                Some(None)
            } else {
                Some(Some(data))
            }
        }
        other => {
            representation.payload = other;
            None
        }
    };

    if let Some(mut inline_data) = inline {
        if context.apply_response_headers(&mut representation) {
            inline_data = None;
        }
        context.lease.status = representation.status.as_u16();
        let head = final_head(representation.status, representation.headers);
        let no_body = inline_data.is_none();
        context.lease.mark_committed();
        let mut send = response
            .send_response(head, no_body)
            .map_err(io::Error::other)?;
        if let Some(data) = inline_data {
            send_bytes_h2(&mut send, data, true, state, context).await?;
        }
        return Ok(());
    }

    let payload = std::mem::replace(&mut representation.payload, Payload::Empty);
    let prepared = tokio::select! {
        _ = poll_fn(|cx| response.poll_reset(cx)) => {
            return Err(failure("HTTP/2 stream closed"));
        }
        prepared = payload.prepare(
            state.limits.stream_buffer_bytes as usize,
            seconds(state.limits.progress_timeout_seconds),
            state.blocking.clone(), state.buffers.clone(),
        ) => prepared,
    };
    let mut body = match prepared {
        Ok(body) => body,
        Err(_) => {
            representation = empty(StatusCode::INTERNAL_SERVER_ERROR);
            representation.local_error = false;
            context.response_headers_applied = false;
            crate::streaming::empty()
        }
    };
    if context.apply_response_headers(&mut representation) {
        body = crate::streaming::empty();
    }
    context.lease.status = representation.status.as_u16();
    let head = final_head(representation.status, representation.headers);
    let no_body = body.is_end_stream();
    context.lease.mark_committed();
    let mut send = response
        .send_response(head, no_body)
        .map_err(io::Error::other)?;
    if !no_body {
        let frame_timeout = context.response_timeout();
        loop {
            let frame = tokio::select! {
                _ = poll_fn(|cx| send.poll_reset(cx)) => {
                    return Err(failure("HTTP/2 stream closed"));
                }
                frame = tokio::time::timeout(frame_timeout, body.frame()) => frame?,
            };
            let Some(frame) = frame else { break };
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    send.send_reset(::h2::Reason::INTERNAL_ERROR);
                    return Err(error);
                }
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            send_bytes_h2(&mut send, data, false, state, context).await?;
        }
        send.send_data(Bytes::new(), true)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::adaptive_max_streams;

    #[test]
    fn adaptive_max_streams_stays_full_below_75_percent_and_scales_quadratically_above() {
        // Disabled when min == 0 or min >= max.
        assert_eq!(adaptive_max_streams(100, 0, 100, 100, 0, 1000), 100);
        assert_eq!(adaptive_max_streams(16, 16, 100, 100, 0, 1000), 16);

        // At or below 75% load -> full limit.
        assert_eq!(adaptive_max_streams(100, 4, 0, 100, 1000, 1000), 100);
        assert_eq!(adaptive_max_streams(100, 4, 75, 100, 250, 1000), 100);

        // Above 75%: monotonic quadratic decrease down to floor.
        let at_80 = adaptive_max_streams(100, 4, 80, 100, 1000, 1000);
        let at_88 = adaptive_max_streams(100, 4, 88, 100, 1000, 1000);
        let at_95 = adaptive_max_streams(100, 4, 95, 100, 1000, 1000);
        let at_100 = adaptive_max_streams(100, 4, 100, 100, 1000, 1000);
        assert_eq!(at_80, 65);
        assert!(at_80 > at_88 && at_88 > at_95 && at_95 > at_100);
        assert_eq!(at_100, 4);

        // Buffer pressure also triggers reduction even when active requests are low.
        assert_eq!(adaptive_max_streams(100, 4, 10, 100, 0, 1000), 4);
    }
}
