use std::{io, net::IpAddr, sync::Arc};

use bytes::Bytes;
use futures_util::future::poll_fn;
use http::{Response, StatusCode, header};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite},
    task::JoinSet,
};

use super::{Generation, RequestContext, State, empty, failure, seconds};

pub(super) async fn serve<T>(
    io: T,
    state: Arc<State>,
    peer: IpAddr,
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
                let context = if draining || state.generation().id != generation.id { Err(StatusCode::MISDIRECTED_REQUEST) }
                    else { RequestContext::begin(&state, peer, Some(&sni), head.method, head.uri, head.version, head.headers) };
                match context {
                    Ok(context) => { tasks.spawn_local(stream(context, body, response, state.clone())); }
                    Err(status) => {
                        state.reject_request(status, "http2");
                        let representation = empty(status);
                        let mut head = Response::new(());
                        *head.status_mut() = status;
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
    let mut total = 0u64;
    let mut failure_status = None;
    loop {
        match tokio::time::timeout(seconds(state.limits.progress_timeout_seconds), body.data())
            .await
        {
            Ok(Some(Ok(data))) => {
                total = total
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| failure("body length overflow"))?;
                if total > state.limits.body_bytes {
                    failure_status = Some(StatusCode::PAYLOAD_TOO_LARGE);
                    break;
                }
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(io::Error::other)?;
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => {
                failure_status = Some(StatusCode::BAD_REQUEST);
                break;
            }
            Err(_) => {
                failure_status = Some(StatusCode::REQUEST_TIMEOUT);
                break;
            }
        }
    }
    if failure_status.is_none() {
        // The protocol layer checks framing, but trailers never override policy.
        match tokio::time::timeout(
            seconds(state.limits.progress_timeout_seconds),
            body.trailers(),
        )
        .await
        {
            Ok(Ok(Some(trailers))) if trailers.len() > state.limits.header_count as usize => {
                failure_status = Some(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            }
            Ok(Ok(_)) => {}
            _ => failure_status = Some(StatusCode::BAD_REQUEST),
        }
    }
    let representation = if let Some(status) = failure_status {
        empty(status)
    } else {
        context.representation().await.unwrap_or_else(empty)
    };
    context.lease.status = representation.status.as_u16();
    let mut head = Response::new(());
    *head.status_mut() = representation.status;
    *head.headers_mut() = representation.headers;
    head.headers_mut().insert(
        header::DATE,
        http::HeaderValue::from_str(&httpdate::fmt_http_date(std::time::SystemTime::now()))
            .map_err(io::Error::other)?,
    );
    let no_body = representation.file.is_none() || representation.length == 0;
    let mut send = response
        .send_response(head, no_body)
        .map_err(io::Error::other)?;
    if let Some(file) = representation.file.filter(|_| !no_body) {
        let mut file = tokio::fs::File::from_std(file);
        file.seek(io::SeekFrom::Start(representation.offset))
            .await?;
        let mut remaining = representation.length;
        let mut buffer = vec![0; state.limits.stream_buffer_bytes as usize];
        while remaining > 0 {
            let count = buffer
                .len()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let n = tokio::time::timeout(
                seconds(state.limits.progress_timeout_seconds),
                file.read(&mut buffer[..count]),
            )
            .await??;
            if n == 0 {
                send.send_reset(::h2::Reason::INTERNAL_ERROR);
                return Err(failure("file shortened during response"));
            }
            let mut data = Bytes::copy_from_slice(&buffer[..n]);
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
                remaining -= count as u64;
                send.send_data(data.split_to(count), remaining == 0)
                    .map_err(io::Error::other)?;
                context.lease.bytes += count as u64;
            }
        }
    }
    context.lease.complete = true;
    Ok(())
}
