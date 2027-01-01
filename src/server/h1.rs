use std::{
    cell::{Cell, RefCell},
    io,
    pin::Pin,
    rc::Rc,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};

use actix_http::{
    ConnectionType, ServiceConfig,
    body::BodySize,
    h1::{Codec as ProtocolCodec, Message, MessageType},
};
use bytes::BytesMut;
use http::{HeaderMap, Method, StatusCode, Uri, Version, header};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::codec::{Decoder, Encoder};

use super::{Generation, Peer, RequestContext, SocketIdentity, State, empty, seconds};
use crate::{static_files::Representation, streaming::Payload};

type Codec = Rc<RefCell<ProtocolCodec>>;
type TlsStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// Concrete frontend transport enum eliminating dual monomorphization of HTTP/1
/// and WebSocket code across TCP and TLS streams while boxing TLS state.
pub(in crate::server) enum FrontendIo {
    Tcp(tokio::net::TcpStream),
    Tls(Box<TlsStream>),
}

impl FrontendIo {
    #[inline]
    fn try_write_fast(&mut self, buf: &[u8]) -> Option<io::Result<usize>> {
        match self {
            Self::Tcp(tcp) => Some(tcp.try_write(buf)),
            Self::Tls(_) => None,
        }
    }

    fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    fn abort_close(&self) {
        match self {
            Self::Tcp(tcp) => super::tcp::abort_close(tcp),
            Self::Tls(tls) => super::tcp::abort_close(tls.get_ref().0),
        }
    }

    /// Non-blocking single read into `input` for TCP keep-alive hot bursts.
    /// Returns `None` if TLS (not directly try-readable) or `WouldBlock`.
    fn try_read_tcp(&self, input: &mut BytesMut, limit: usize) -> Option<io::Result<usize>> {
        let Self::Tcp(tcp) = self else {
            return None;
        };
        let allowed = limit.saturating_sub(input.len());
        if allowed == 0 {
            return Some(Ok(0));
        }
        let min_spare = allowed.min(512);
        if input.capacity().saturating_sub(input.len()) < min_spare {
            input.reserve(allowed.min(2048));
        }
        // Cap spare capacity visible to `try_read_buf` using a small stack slice
        // only if spare capacity exceeds `allowed`; otherwise zero-copy directly
        // into `input`.
        let spare = input.capacity() - input.len();
        if spare <= allowed {
            match tcp.try_read_buf(input) {
                Ok(n) => Some(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) => Some(Err(e)),
            }
        } else {
            let mut tmp = [0u8; 2048];
            let cap = allowed.min(tmp.len());
            match tcp.try_read(&mut tmp[..cap]) {
                Ok(n) => {
                    input.extend_from_slice(&tmp[..n]);
                    Some(Ok(n))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) => Some(Err(e)),
            }
        }
    }

    async fn wait_readable_tcp(&self) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.readable().await,
            Self::Tls(_) => Ok(()),
        }
    }

    fn split_ref(&mut self) -> (SplitReader<'_>, SplitWriter<'_>) {
        match self {
            Self::Tcp(tcp) => {
                let (reader, writer) = tcp.split();
                (SplitReader::Tcp(reader), SplitWriter::Tcp(writer))
            }
            Self::Tls(tls) => {
                let (reader, writer) = tokio::io::split(&mut **tls);
                (SplitReader::Tls(reader), SplitWriter::Tls(writer))
            }
        }
    }
}

impl AsyncRead for FrontendIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Self::Tls(tls) => Pin::new(&mut **tls).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FrontendIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Self::Tls(tls) => Pin::new(&mut **tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_flush(cx),
            Self::Tls(tls) => Pin::new(&mut **tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Self::Tls(tls) => Pin::new(&mut **tls).poll_shutdown(cx),
        }
    }
}

enum SplitReader<'a> {
    Tcp(tokio::net::tcp::ReadHalf<'a>),
    Tls(tokio::io::ReadHalf<&'a mut TlsStream>),
}

impl AsyncRead for SplitReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
        }
    }
}

enum SplitWriter<'a> {
    Tcp(tokio::net::tcp::WriteHalf<'a>),
    Tls(tokio::io::WriteHalf<&'a mut TlsStream>),
}

impl SplitWriter<'_> {
    #[inline]
    fn try_write_fast(&mut self, buf: &[u8]) -> Option<io::Result<usize>> {
        match self {
            Self::Tcp(tcp) => Some(tcp.try_write(buf)),
            Self::Tls(_) => None,
        }
    }
}

impl AsyncWrite for SplitWriter<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_flush(cx),
            Self::Tls(tls) => Pin::new(tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Self::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}

enum ReadHalfRef<'a, 'b> {
    Full(&'a mut FrontendIo),
    Split(&'a mut SplitReader<'b>),
}

impl AsyncRead for ReadHalfRef<'_, '_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Full(io) => Pin::new(&mut **io).poll_read(cx, buf),
            Self::Split(io) => Pin::new(&mut **io).poll_read(cx, buf),
        }
    }
}

enum WriteHalfRef<'a, 'b> {
    Full(&'a mut FrontendIo),
    Split(&'a mut SplitWriter<'b>),
}

impl WriteHalfRef<'_, '_> {
    #[inline]
    fn try_write_fast(&mut self, buf: &[u8]) -> Option<io::Result<usize>> {
        match self {
            Self::Full(io) => io.try_write_fast(buf),
            Self::Split(io) => io.try_write_fast(buf),
        }
    }
}

impl AsyncWrite for WriteHalfRef<'_, '_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Full(io) => Pin::new(&mut **io).poll_write(cx, buf),
            Self::Split(io) => Pin::new(&mut **io).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Full(io) => Pin::new(&mut **io).poll_flush(cx),
            Self::Split(io) => Pin::new(&mut **io).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Full(io) => Pin::new(&mut **io).poll_shutdown(cx),
            Self::Split(io) => Pin::new(&mut **io).poll_shutdown(cx),
        }
    }
}

enum IdleTimer {
    Unarmed,
    Grace(tokio::time::Instant),
    Idle(tokio::time::Instant),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    mut io: FrontendIo,
    state: Arc<State>,
    worker_id: u16,
    peer: SocketIdentity,
    peer_slot: Arc<Peer>,
    sni: Option<String>,
    generation: Arc<Generation>,
    config: ServiceConfig,
    initial_deadline: tokio::time::Instant,
) -> io::Result<()> {
    let limits = &state.limits;
    let codec = Rc::new(RefCell::new(ProtocolCodec::new(config)));
    let mut input = BytesMut::new();
    let mut output = BytesMut::new();
    let mut first = true;
    let mut served_requests = 0u64;
    let mut previous_proxy = false;
    let header_limit = limits.header_bytes as usize;
    let stop = state.stop.cancelled();
    let retired = generation.retired.cancelled();
    let sleep = tokio::time::sleep_until(initial_deadline);
    tokio::pin!(stop);
    tokio::pin!(retired);
    tokio::pin!(sleep);
    let mut idle_timer = IdleTimer::Unarmed;
    let mut burst_active = false;
    'conn: loop {
        if state.stop.is_cancelled() || generation.retired.is_cancelled() {
            break;
        }
        if !first && input.is_empty() {
            // Hot keep-alive fast path: attempt one non-blocking read before
            // touching epoll or the Tokio timer wheel.
            let immediate = if io.is_tcp() {
                io.try_read_tcp(&mut input, header_limit)
            } else {
                None
            };
            match immediate {
                Some(Ok(0)) => break,
                Some(Ok(_)) => {
                    burst_active = true;
                }
                Some(Err(error)) => return Err(error),
                None => {
                    if io.is_tcp() {
                        // Reuse one pinned Sleep with a lazy 20 ms active-burst
                        // grace window: hot keep-alive loops pay zero clock_gettime
                        // and zero timer-wheel operations per request, while truly
                        // idle connections release all heap buffers after 20-40 ms.
                        if !matches!(idle_timer, IdleTimer::Grace(_)) {
                            let now = tokio::time::Instant::now();
                            let idle_deadline = now + seconds(limits.idle_timeout_seconds);
                            let grace =
                                (now + std::time::Duration::from_millis(20)).min(idle_deadline);
                            sleep.as_mut().reset(grace);
                            idle_timer = if grace >= idle_deadline {
                                IdleTimer::Idle(idle_deadline)
                            } else {
                                IdleTimer::Grace(idle_deadline)
                            };
                            burst_active = false;
                        }
                        loop {
                            tokio::select! {
                                biased;
                                ready = io.wait_readable_tcp() => {
                                    ready?;
                                    burst_active = true;
                                    break;
                                }
                                _ = &mut sleep => {
                                    let now = tokio::time::Instant::now();
                                    if burst_active {
                                        burst_active = false;
                                        let idle_deadline = now + seconds(limits.idle_timeout_seconds);
                                        let grace = (now + std::time::Duration::from_millis(20))
                                            .min(idle_deadline);
                                        sleep.as_mut().reset(grace);
                                        idle_timer = if grace >= idle_deadline {
                                            IdleTimer::Idle(idle_deadline)
                                        } else {
                                            IdleTimer::Grace(idle_deadline)
                                        };
                                    } else {
                                        match idle_timer {
                                            IdleTimer::Grace(idle_deadline) => {
                                                if now >= idle_deadline {
                                                    break 'conn;
                                                }
                                                if input.capacity() > 0 {
                                                    input = BytesMut::new();
                                                }
                                                if output.capacity() > 0 {
                                                    output = BytesMut::new();
                                                }
                                                sleep.as_mut().reset(idle_deadline);
                                                idle_timer = IdleTimer::Idle(idle_deadline);
                                            }
                                            IdleTimer::Idle(idle_deadline) => {
                                                if now >= idle_deadline {
                                                    break 'conn;
                                                }
                                                sleep.as_mut().reset(idle_deadline);
                                            }
                                            IdleTimer::Unarmed => break 'conn,
                                        }
                                    }
                                }
                                _ = &mut stop => break 'conn,
                                _ = &mut retired => break 'conn,
                            }
                        }
                        match io.try_read_tcp(&mut input, header_limit) {
                            Some(Ok(0)) => break,
                            Some(Ok(_)) => {}
                            Some(Err(error)) => return Err(error),
                            None => continue,
                        }
                    } else {
                        if input.is_empty() && input.capacity() > 4096 {
                            input = BytesMut::new();
                        }
                        if output.capacity() > 4096 {
                            output = BytesMut::new();
                        }
                        let idle_deadline =
                            tokio::time::Instant::now() + seconds(limits.idle_timeout_seconds);
                        sleep.as_mut().reset(idle_deadline);
                        idle_timer = IdleTimer::Unarmed;
                        let n = tokio::select! {
                            _ = &mut stop => break 'conn,
                            _ = &mut retired => break 'conn,
                            _ = &mut sleep => break 'conn,
                            n = read_limited(ReadHalfRef::Full(&mut io), &mut input, header_limit) => n?,
                        };
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
        }
        // Fast path: try decoding from already-buffered bytes synchronously
        // before touching the header-timeout timer.
        let decoded = if !input.is_empty() {
            try_decode_head(&codec, &mut input, header_limit)
        } else {
            Ok(None)
        };
        let request = match decoded {
            Ok(Some(request)) => {
                first = false;
                Ok(Ok(Some(request)))
            }
            Err(status) => {
                first = false;
                Ok(Err(status))
            }
            Ok(None) => {
                let deadline = if first {
                    initial_deadline
                } else {
                    tokio::time::Instant::now() + seconds(limits.header_timeout_seconds)
                };
                sleep.as_mut().reset(deadline);
                idle_timer = IdleTimer::Unarmed;
                first = false;
                tokio::select! {
                    _ = &mut stop => break 'conn,
                    _ = &mut retired => break 'conn,
                    _ = &mut sleep => Err(()),
                    request = head(&mut io, &codec, &mut input, header_limit) => Ok(request),
                }
            }
        };
        let request = match request {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => break,
            Ok(Err(status)) => {
                state.errors.record(
                    super::metrics::ErrorDirection::ClientRequest,
                    "http1",
                    status.as_u16(),
                    None,
                    peer.peer.ip(),
                    "malformed_request_head",
                    &input,
                );
                let pending = super::file_log::PendingAccess::capture_malformed(
                    &generation.file_logs,
                    peer.local.port(),
                    peer.peer.ip(),
                    peer.peer.port(),
                );
                state.reject_request_logged(status, "http1", 0, pending.as_deref());
                send_error(&mut io, &codec, &mut output, empty(status), &state, None).await?;
                break;
            }
            Err(_) => {
                state.errors.record(
                    super::metrics::ErrorDirection::ClientRequest,
                    "http1",
                    408,
                    None,
                    peer.peer.ip(),
                    "header_timeout",
                    &input,
                );
                let pending = super::file_log::PendingAccess::capture_malformed(
                    &generation.file_logs,
                    peer.local.port(),
                    peer.peer.ip(),
                    peer.peer.port(),
                );
                state.reject_request_logged(
                    StatusCode::REQUEST_TIMEOUT,
                    "http1",
                    0,
                    pending.as_deref(),
                );
                send_error(
                    &mut io,
                    &codec,
                    &mut output,
                    empty(StatusCode::REQUEST_TIMEOUT),
                    &state,
                    None,
                )
                .await?;
                break;
            }
        };
        let mut response_policy = None;
        let mut rejected_log = None;
        let converted = convert(request, previous_proxy);
        let request = converted.and_then(|(method, uri, version, headers)| {
            // Reload retires this TLS identity and persistent connection. Never
            // reuse an old handshake to access a newly assigned site name.
            if state.generation_id.0.load(Ordering::Acquire) != generation.id {
                if generation.file_logs.has_file_logs() {
                    let vhost = crate::routing::hostname_cow(&headers, &uri, version).ok();
                    rejected_log = super::file_log::PendingAccess::capture_rejected(
                        &generation.file_logs,
                        None,
                        None,
                        super::file_log::RequestInfo {
                            vhost: vhost.as_deref().or(sni.as_deref()),
                            local_port: peer.local.port(),
                            client_ip: peer.peer.ip(),
                            client_port: peer.peer.port(),
                            method: &method,
                            uri: &uri,
                            version,
                            headers: &headers,
                        },
                    );
                }
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            RequestContext::begin(
                &state,
                &generation,
                &peer_slot,
                worker_id,
                (peer, sni.as_deref()),
                method,
                uri,
                version,
                headers,
                &mut response_policy,
                &mut rejected_log,
            )
        });
        let mut context = match request {
            Ok(context) => context,
            Err(status) => {
                // Only immutable preloaded `local_errors` (applied via `policy.apply`
                // below) may be returned before request admission, matching HTTP/2.
                // Never run blocking disk I/O or Markdown rendering outside quotas.
                let mut response = empty(status);
                if let Some(policy) = &response_policy {
                    let _ = policy.apply(&mut response);
                }
                let body_bytes = match &response.payload {
                    Payload::Bytes(data) => data.len() as u64,
                    _ => 0,
                };
                if rejected_log.is_none() && generation.file_logs.has_file_logs() {
                    rejected_log = super::file_log::PendingAccess::capture_malformed(
                        &generation.file_logs,
                        peer.local.port(),
                        peer.peer.ip(),
                        peer.peer.port(),
                    );
                }
                state.reject_request_logged(
                    response.status,
                    "http1",
                    body_bytes,
                    rejected_log.as_deref(),
                );
                send_error(&mut io, &codec, &mut output, response, &state, None).await?;
                break;
            }
        };
        served_requests = served_requests.saturating_add(1);
        let retire_connection = context
            .http1_keepalive_requests
            .is_some_and(|n| served_requests >= u64::from(n));
        if let Some(deadline) = context.tarpit_deadline() {
            context.lease.set_term(
                super::metrics::TermCause::Tarpit,
                super::metrics::TermPhase::Tarpit,
            );
            return Box::pin(serve_tarpit(
                &mut io,
                &codec,
                &mut output,
                &state,
                &generation,
                &mut context,
                deadline,
            ))
            .await;
        }
        if context.needs_prepare_handler()
            && let Some(mut denial) = Box::pin(context.prepare_handler()).await
        {
            let _ = context.apply_response_headers(&mut denial);
            context.lease.status = denial.status.as_u16();
            send_error(
                &mut io,
                &codec,
                &mut output,
                denial,
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        let message_type = codec.borrow().message_type();
        previous_proxy = context.is_proxy();
        if previous_proxy && super::proxy::websocket::requested(&context.headers) {
            return Box::pin(serve_websocket(
                io,
                &codec,
                &mut input,
                &mut output,
                &state,
                &mut context,
                header_limit,
            ))
            .await;
        }
        if message_type == MessageType::Stream {
            context.lease.status = 400;
            send_error(
                &mut io,
                &codec,
                &mut output,
                empty(StatusCode::BAD_REQUEST),
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        if context.headers.contains_key(header::EXPECT) {
            let response = actix_http::Response::with_body(actix_http::StatusCode::CONTINUE, ());
            output.clear();
            codec
                .borrow_mut()
                .encode(Message::Item((response, BodySize::None)), &mut output)?;
            write(WriteHalfRef::Full(&mut io), &output, &state).await?;
            output.clear();
        }
        if context.is_streaming() {
            let close = retire_connection
                || !codec.borrow().keep_alive()
                || state.stop.is_cancelled()
                || generation.retired.is_cancelled();
            let (mut reader, mut writer) = io.split_ref();
            let abort_on_close = context.abort_on_close();
            if Box::pin(exchange(
                &mut reader,
                &mut writer,
                &codec,
                &mut input,
                &mut output,
                &state,
                &mut context,
                ExchangeBehavior {
                    has_body: message_type == MessageType::Payload,
                    close,
                    abort_on_close,
                },
            ))
            .await?
            {
                break;
            }
            continue;
        }
        if message_type == MessageType::Payload
            && let Err(status) = Box::pin(read_payload(
                ReadHalfRef::Full(&mut io),
                &codec,
                &mut input,
                &state,
                context.body_limit,
                context.upload_policy,
                None,
            ))
            .await
        {
            context.lease.status = status.as_u16();
            send_error(
                &mut io,
                &codec,
                &mut output,
                empty(status),
                &state,
                Some(&mut context),
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        let representation = match context.try_representation_sync() {
            Some(result) => result.unwrap_or_else(empty),
            None => Box::pin(context.representation_static())
                .await
                .unwrap_or_else(empty),
        };
        context.lease.status = representation.status.as_u16();
        let close = retire_connection
            || !codec.borrow().keep_alive()
            || state.stop.is_cancelled()
            || generation.retired.is_cancelled();
        let close = send(
            WriteHalfRef::Full(&mut io),
            &codec,
            &mut output,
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
        io.shutdown(),
    )
    .await;
    Ok(())
}

async fn serve_tarpit(
    io: &mut FrontendIo,
    codec: &Codec,
    output: &mut BytesMut,
    state: &State,
    generation: &Generation,
    context: &mut RequestContext,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    let mut representation = context.representation(None).await.unwrap_or_else(empty);
    if codec.borrow().message_type() != MessageType::None {
        representation.payload = Payload::Empty;
        representation
            .headers
            .insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
    }
    let result = {
        let (mut reader, mut writer) = io.split_ref();
        let mut byte = [0];
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => return Ok(()),
            _ = generation.retired.cancelled() => return Ok(()),
            result = tokio::time::timeout_at(deadline, send(WriteHalfRef::Split(&mut writer), codec, output, representation, true, state, Some(context))) => result.map(|inner| inner.map(|_| ())),
            // One byte or EOF cancels; never accumulate unconsumed input.
            _ = reader.read(&mut byte) => return Ok(()),
        }
    };
    context.lease.complete = matches!(result, Ok(Ok(())));
    // Request data is deliberately not consumed; close prevents reuse.
    // On tarpit deadline expiry, reset the socket to avoid TIME_WAIT buildup.
    if result.is_err() {
        io.abort_close();
    }
    match result {
        Ok(result) => result,
        Err(error) => Err(error.into()),
    }
}

async fn serve_websocket(
    mut io: FrontendIo,
    codec: &Codec,
    input: &mut BytesMut,
    output: &mut BytesMut,
    state: &State,
    context: &mut RequestContext,
    header_limit: usize,
) -> io::Result<()> {
    let response = {
        let (mut reader, _writer) = io.split_ref();
        let work = super::proxy::upgrade(context);
        tokio::pin!(work);
        tokio::select! {
            result = &mut work => result,
            result = read_ahead(&mut reader, input, header_limit, false) => {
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
    let payload = std::mem::replace(&mut representation.payload, Payload::Empty);
    if let Payload::Upgrade(upstream) = payload {
        let _ = send(
            WriteHalfRef::Full(&mut io),
            codec,
            output,
            representation,
            false,
            state,
            Some(context),
        )
        .await?;
        let result =
            super::proxy::websocket::tunnel(io, upstream, input.split().freeze(), context).await;
        context.lease.complete = result.is_ok();
        return result;
    }
    representation.payload = payload;
    let _ = send(
        WriteHalfRef::Full(&mut io),
        codec,
        output,
        representation,
        true,
        state,
        Some(context),
    )
    .await?;
    context.lease.complete = true;
    let _ = tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        io.shutdown(),
    )
    .await;
    Ok(())
}

async fn read_limited(
    mut io: ReadHalfRef<'_, '_>,
    input: &mut BytesMut,
    limit: usize,
) -> io::Result<usize> {
    let allowed = limit.saturating_sub(input.len());
    if allowed == 0 {
        return Ok(0);
    }
    let chunk = allowed.min(2048);
    if input.capacity().saturating_sub(input.len()) < chunk {
        input.reserve(chunk);
    }
    (&mut io).take(allowed as u64).read_buf(input).await
}

/// RFC 9112 §2.2: reject bare LF in HTTP/1.1 request lines and header fields
/// before handing buffered bytes to `actix-http`/`httparse`, stopping at `\r\n\r\n`
/// so pipelined request-body bytes are never inspected as headers.
#[inline]
fn reject_bare_lf_in_head(buf: &[u8], limit: usize) -> Result<(), StatusCode> {
    let scan = &buf[..buf.len().min(limit)];
    let mut i = 0;
    while i < scan.len() {
        if scan[i] == b'\n' {
            if i == 0 || scan[i - 1] != b'\r' {
                return Err(StatusCode::BAD_REQUEST);
            }
            if i >= 3 && &scan[i - 3..=i] == b"\r\n\r\n" {
                return Ok(());
            }
        }
        i += 1;
    }
    Ok(())
}

#[inline]
fn try_decode_head(
    codec: &Codec,
    input: &mut BytesMut,
    limit: usize,
) -> Result<Option<actix_http::Request>, StatusCode> {
    reject_bare_lf_in_head(input, limit)?;
    let before = input.len();
    let decoded = codec
        .borrow_mut()
        .decode(input)
        .map_err(|error| match error {
            actix_http::error::ParseError::TooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })?;
    match decoded {
        Some(Message::Item(request)) => {
            if before.saturating_sub(input.len()) > limit {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            Ok(Some(request))
        }
        Some(Message::Chunk(_)) => Err(StatusCode::BAD_REQUEST),
        None => {
            if input.len() >= limit {
                Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            } else {
                Ok(None)
            }
        }
    }
}

async fn head(
    io: &mut FrontendIo,
    codec: &Codec,
    input: &mut BytesMut,
    limit: usize,
) -> Result<Option<actix_http::Request>, StatusCode> {
    loop {
        if let Some(request) = try_decode_head(codec, input, limit)? {
            return Ok(Some(request));
        }
        let n = read_limited(ReadHalfRef::Full(io), input, limit)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(StatusCode::BAD_REQUEST)
            };
        }
    }
}

#[inline]
fn to_http_header_name(
    name: &actix_http::header::HeaderName,
) -> Result<http::HeaderName, StatusCode> {
    match name.as_str() {
        "host" => Ok(header::HOST),
        "connection" => Ok(header::CONNECTION),
        "user-agent" => Ok(header::USER_AGENT),
        "accept" => Ok(header::ACCEPT),
        "accept-encoding" => Ok(header::ACCEPT_ENCODING),
        "accept-language" => Ok(header::ACCEPT_LANGUAGE),
        "content-length" => Ok(header::CONTENT_LENGTH),
        "content-type" => Ok(header::CONTENT_TYPE),
        "cookie" => Ok(header::COOKIE),
        "authorization" => Ok(header::AUTHORIZATION),
        "cache-control" => Ok(header::CACHE_CONTROL),
        "if-none-match" => Ok(header::IF_NONE_MATCH),
        "if-modified-since" => Ok(header::IF_MODIFIED_SINCE),
        "range" => Ok(header::RANGE),
        other => {
            http::HeaderName::from_bytes(other.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)
        }
    }
}

type Head = (Method, Uri, Version, HeaderMap);
#[inline]
fn convert(mut request: actix_http::Request, previous_proxy: bool) -> Result<Head, StatusCode> {
    let head = request.head();
    let method = match head.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "DELETE" => Method::DELETE,
        "OPTIONS" => Method::OPTIONS,
        "PATCH" => Method::PATCH,
        other => Method::from_bytes(other.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?,
    };
    let uri = if head.uri.scheme().is_none() && head.uri.authority().is_none() {
        match head.uri.path_and_query().map(|pq| pq.as_str()) {
            None | Some("/") => Uri::from_static("/"),
            Some(pq) => pq.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
        }
    } else {
        head.uri
            .to_string()
            .parse()
            .map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let version = match head.version {
        actix_http::Version::HTTP_10 => Version::HTTP_10,
        actix_http::Version::HTTP_11 => Version::HTTP_11,
        _ => return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    };
    // Leave room for Host, four forwarding fields, Via and one other
    // field (e.g. Accept-Encoding) on hot proxy connections.
    // The hint never carries a site, a field or a routing decision forward.
    let minimum = if previous_proxy { 7 } else { 0 };
    let mut headers = HeaderMap::with_capacity(head.headers.len().max(minimum));
    for (name, value) in head.headers.iter() {
        let name = to_http_header_name(name)?;
        let value = match value.as_bytes() {
            b"keep-alive" => http::HeaderValue::from_static("keep-alive"),
            b"close" => http::HeaderValue::from_static("close"),
            bytes => http::HeaderValue::from_bytes(bytes).map_err(|_| StatusCode::BAD_REQUEST)?,
        };
        headers.append(name, value);
    }
    // Actix slices field values out of the input allocation. Its request
    // pool clears them on the next checkout, too late for read-ahead.
    // Release those slices as soon as the independent HTTP head exists.
    request.headers_mut().clear();
    Ok((method, uri, version, headers))
}

struct ExchangeBehavior {
    has_body: bool,
    close: bool,
    abort_on_close: bool,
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
// read EOF is a valid write-half close by default, so the pending response still
// completes unless the route opted into `abort_on_close`.
// When bounded read-ahead fills, ordinary response/queue deadlines remain active.
async fn read_ahead(
    reader: &mut SplitReader<'_>,
    input: &mut BytesMut,
    limit: usize,
    abort_on_eof: bool,
) -> io::Result<()> {
    while input.len() < limit {
        let count = read_limited(ReadHalfRef::Split(reader), input, limit).await?;
        if count == 0 {
            if abort_on_eof {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "client closed connection before response",
                ));
            }
            break;
        }
    }
    Ok(())
}

async fn write_early_hints(
    writer: &mut SplitWriter<'_>,
    links: &HeaderMap,
    state: &State,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
    for value in links.get_all(header::LINK) {
        buf.extend_from_slice(b"link: ");
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    write(WriteHalfRef::Split(writer), &buf, state).await
}

#[allow(clippy::too_many_arguments)]
async fn exchange(
    reader: &mut SplitReader<'_>,
    writer: &mut SplitWriter<'_>,
    codec: &Codec,
    input: &mut BytesMut,
    output_buf: &mut BytesMut,
    state: &Arc<State>,
    context: &mut RequestContext,
    behavior: ExchangeBehavior,
) -> io::Result<bool> {
    let (sender, upload) = if behavior.has_body {
        let length = context
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let (sender, upload) = super::proxy::Upload::channel(length);
        (Some(sender), upload)
    } else {
        (None, super::proxy::Upload::empty())
    };
    let body_done = Cell::new(!behavior.has_body);
    let body_limit = context.body_limit;
    let upload_policy = context.upload_policy;
    let mut info_rx = if context.version == Version::HTTP_11 {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        context.informational = Some(tx);
        Some(rx)
    } else {
        None
    };
    let outcome = {
        let output = async {
            let representation = {
                let rep = context.representation(Some(upload));
                tokio::pin!(rep);
                if let Some(rx) = &mut info_rx {
                    loop {
                        tokio::select! {
                            biased;
                            Some(links) = rx.recv() => {
                                write_early_hints(writer, &links, state).await?;
                            }
                            representation = &mut rep => break representation.unwrap_or_else(empty),
                        }
                    }
                } else {
                    rep.await.unwrap_or_else(empty)
                }
            };
            context.lease.status = representation.status.as_u16();
            let close = behavior.close || representation.close || !body_done.get();
            let close = send(
                WriteHalfRef::Split(writer),
                codec,
                output_buf,
                representation,
                close,
                state,
                Some(context),
            )
            .await?;
            Ok(close)
        };
        let input = async {
            let result = if let Some(sender) = sender {
                read_payload(
                    ReadHalfRef::Split(reader),
                    codec,
                    input,
                    state,
                    body_limit,
                    upload_policy,
                    Some(sender),
                )
                .await
            } else {
                Ok(true)
            };
            if matches!(result, Ok(true)) {
                body_done.set(true);
                read_ahead(
                    reader,
                    input,
                    state.limits.header_bytes as usize,
                    behavior.abort_on_close,
                )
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
            result = &mut output => ExchangeOutcome::Sent(result, body_done.get()),
        }
    };
    match outcome {
        ExchangeOutcome::Reset(error) => {
            context.lease.set_term(
                super::metrics::TermCause::ClientAbort,
                if context.lease.is_committed() {
                    super::metrics::TermPhase::Data
                } else {
                    super::metrics::TermPhase::Headers
                },
            );
            Err(error)
        }
        ExchangeOutcome::Sent(result, input_complete) => {
            let close = result?;
            context.lease.complete = true;
            Ok(close || !input_complete)
        }
        ExchangeOutcome::BadBody(status) => {
            if context.lease.is_committed() {
                return Err(io::Error::other(
                    "request body failed after response commitment",
                ));
            }
            context.lease.status = status.as_u16();
            let _ = send(
                WriteHalfRef::Split(writer),
                codec,
                output_buf,
                empty(status),
                true,
                state,
                Some(context),
            )
            .await?;
            context.lease.complete = true;
            Ok(true)
        }
    }
}

async fn read_payload(
    mut io: ReadHalfRef<'_, '_>,
    codec: &Codec,
    input: &mut BytesMut,
    state: &State,
    body_limit: u64,
    policy: crate::config::UploadPolicy,
    sender: Option<super::proxy::UploadSender>,
) -> Result<bool, StatusCode> {
    let mut total = 0u64;
    let mut wire_consumed = 0u64;
    let mut chunk_count = 0u64;
    let framing_budget = u64::from(state.limits.header_bytes);
    let mut guard = super::upload::BodyAdmissionGuard::new(
        policy,
        seconds(state.limits.progress_timeout_seconds),
    );
    let stream_limit = state.limits.stream_buffer_bytes as usize;
    loop {
        let deadline = guard.deadline()?;
        let before = input.len();
        let decoded = codec
            .borrow_mut()
            .decode(input)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let consumed = before.saturating_sub(input.len()) as u64;
        wire_consumed = wire_consumed.saturating_add(consumed);
        match decoded {
            Some(Message::Chunk(Some(chunk))) => {
                total = total
                    .checked_add(chunk.len() as u64)
                    .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
                if total > body_limit {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                if !chunk.is_empty() {
                    chunk_count = chunk_count.saturating_add(1);
                }
                let allowed_wire = total
                    .saturating_add(chunk_count.saturating_mul(16))
                    .saturating_add(framing_budget);
                if wire_consumed > allowed_wire {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if !chunk.is_empty() {
                    guard.record(chunk.len())?;
                    if let Some(sender) = &sender {
                        let blocked = tokio::time::Instant::now();
                        let result = tokio::time::timeout_at(
                            guard.backpressure_deadline(),
                            sender.send(Ok(chunk)),
                        )
                        .await;
                        guard.resume(blocked.elapsed());
                        if result.map_err(|_| StatusCode::REQUEST_TIMEOUT)?.is_err() {
                            return Ok(false);
                        }
                    }
                }
            }
            Some(Message::Chunk(None)) => {
                let allowed_wire = total
                    .saturating_add(chunk_count.saturating_mul(16))
                    .saturating_add(framing_budget);
                if wire_consumed > allowed_wire {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if let Some(sender) = &sender {
                    sender.finish();
                }
                return Ok(true);
            }
            Some(Message::Item(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {
                let allowed_wire = total
                    .saturating_add(chunk_count.saturating_mul(16))
                    .saturating_add(framing_budget);
                if wire_consumed > allowed_wire {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if input.len() >= stream_limit {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let n = match tokio::time::timeout_at(
                    deadline,
                    read_limited(
                        match &mut io {
                            ReadHalfRef::Full(io) => ReadHalfRef::Full(io),
                            ReadHalfRef::Split(io) => ReadHalfRef::Split(io),
                        },
                        input,
                        stream_limit,
                    ),
                )
                .await
                {
                    Ok(result) => result.map_err(|_| StatusCode::BAD_REQUEST)?,
                    Err(_) => {
                        let _ = guard.deadline()?;
                        continue;
                    }
                };
                if n == 0 {
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
        }
    }
}

async fn write(mut io: WriteHalfRef<'_, '_>, mut output: &[u8], state: &State) -> io::Result<()> {
    if output.is_empty() {
        return Ok(());
    }
    // Non-blocking fast path for TCP: flush response immediately without
    // registering a Tokio timer wheel entry when kernel socket buffer has room.
    while !output.is_empty() {
        match io.try_write_fast(output) {
            Some(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into writer",
                ));
            }
            Some(Ok(n)) => {
                output = &output[n..];
            }
            Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
            Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Some(Err(e)) => return Err(e),
            None => break,
        }
    }
    if output.is_empty() {
        return Ok(());
    }
    // write_all with one deadline prevents tiny socket writes extending it.
    tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        io.write_all(output),
    )
    .await??;
    Ok(())
}

#[inline]
fn to_actix_header_name(name: &http::HeaderName) -> io::Result<actix_http::header::HeaderName> {
    use actix_http::header as ah;
    match name.as_str() {
        "content-length" => Ok(ah::CONTENT_LENGTH),
        "content-type" => Ok(ah::CONTENT_TYPE),
        "cache-control" => Ok(ah::CACHE_CONTROL),
        "x-content-type-options" => Ok(ah::X_CONTENT_TYPE_OPTIONS),
        "etag" => Ok(ah::ETAG),
        "last-modified" => Ok(ah::LAST_MODIFIED),
        "accept-ranges" => Ok(ah::ACCEPT_RANGES),
        "location" => Ok(ah::LOCATION),
        "vary" => Ok(ah::VARY),
        "date" => Ok(ah::DATE),
        "connection" => Ok(ah::CONNECTION),
        other => ah::HeaderName::from_bytes(other.as_bytes()).map_err(io::Error::other),
    }
}

#[inline]
fn to_actix_header_value(value: &http::HeaderValue) -> io::Result<actix_http::header::HeaderValue> {
    use actix_http::header::HeaderValue as Ahv;
    match value.as_bytes() {
        b"0" => Ok(Ahv::from_static("0")),
        b"no-store" => Ok(Ahv::from_static("no-store")),
        b"nosniff" => Ok(Ahv::from_static("nosniff")),
        b"bytes" => Ok(Ahv::from_static("bytes")),
        b"Accept" => Ok(Ahv::from_static("Accept")),
        b"text/html; charset=utf-8" => Ok(Ahv::from_static("text/html; charset=utf-8")),
        b"text/plain; charset=utf-8" => Ok(Ahv::from_static("text/plain; charset=utf-8")),
        other => Ahv::from_bytes(other).map_err(io::Error::other),
    }
}

#[inline]
fn encode_response_head_locked(
    codec: &mut ProtocolCodec,
    representation: &Representation,
    size: BodySize,
    close: bool,
    no_chunking: bool,
    output: &mut BytesMut,
) -> io::Result<()> {
    let mut response = actix_http::Response::with_body(
        actix_http::StatusCode::from_u16(representation.status.as_u16())
            .map_err(io::Error::other)?,
        (),
    );
    if no_chunking {
        response.head_mut().no_chunking(true);
    }
    if close {
        response
            .head_mut()
            .set_connection_type(ConnectionType::Close);
    }
    let headers = response.headers_mut();
    for (name, value) in &representation.headers {
        headers.append(to_actix_header_name(name)?, to_actix_header_value(value)?);
    }
    codec.encode(Message::Item((response, size)), output)?;
    Ok(())
}

fn encode_response_head(
    codec: &Codec,
    representation: &Representation,
    size: BodySize,
    close: bool,
    no_chunking: bool,
    output: &mut BytesMut,
) -> io::Result<()> {
    encode_response_head_locked(
        &mut codec.borrow_mut(),
        representation,
        size,
        close,
        no_chunking,
        output,
    )
}

#[cold]
#[inline(never)]
async fn send_error(
    io: &mut FrontendIo,
    codec: &Codec,
    output: &mut BytesMut,
    representation: Representation,
    state: &State,
    context: Option<&mut RequestContext>,
) -> io::Result<()> {
    let _ = send(
        WriteHalfRef::Full(io),
        codec,
        output,
        representation,
        true,
        state,
        context,
    )
    .await?;
    Ok(())
}

async fn send(
    io: WriteHalfRef<'_, '_>,
    codec: &Codec,
    output: &mut BytesMut,
    mut representation: Representation,
    close: bool,
    state: &State,
    mut context: Option<&mut RequestContext>,
) -> io::Result<bool> {
    let close = close || representation.close;
    let discard_body = context
        .as_deref_mut()
        .is_some_and(|context| context.apply_response_headers(&mut representation));
    if discard_body {
        representation.payload = Payload::Empty;
    }
    let payload = std::mem::replace(&mut representation.payload, Payload::Empty);

    // Fast path for inline/empty payloads: skip UnsyncBoxBody boxing and
    // coalesce response headers + body into a single write_all syscall.
    // Only coalesce small inline payloads into the reusable per-connection
    // `output` buffer; larger `Payload::Bytes` (such as multi-MiB buffered
    // FastCGI responses) stream in bounded chunks so `output` never pins
    // unaccounted multi-MiB heap allocations across keep-alive connections.
    const INLINE_COALESCE_LIMIT: usize = 16 * 1024;
    let inline = match payload {
        Payload::Empty => Some(None),
        Payload::Bytes(data) => {
            if data.is_empty() {
                Some(None)
            } else if data.len() <= INLINE_COALESCE_LIMIT {
                Some(Some(data))
            } else {
                representation.payload = Payload::Bytes(data);
                None
            }
        }
        other => {
            representation.payload = other;
            None
        }
    };

    if let Some(inline_data) = inline {
        if let Some(context) = context.as_deref_mut() {
            context.lease.status = representation.status.as_u16();
        }
        let length = representation
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        let size = if matches!(
            representation.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        ) {
            BodySize::None
        } else {
            length.map_or_else(
                || {
                    if inline_data.is_none() {
                        BodySize::None
                    } else {
                        BodySize::Stream
                    }
                },
                BodySize::Sized,
            )
        };
        let http10 = context
            .as_deref()
            .is_some_and(|context| context.version == http::Version::HTTP_10);
        // RFC 9112 §6.1: HTTP/1.0 responses must not use Transfer-Encoding: chunked.
        // Without a known Content-Length, send raw bytes and delimit via EOF.
        let no_chunking = http10 && size == BodySize::Stream;
        let close = close || no_chunking;
        output.clear();
        let reserve = 512 + inline_data.as_ref().map_or(0, bytes::Bytes::len);
        if output.capacity() < reserve {
            output.reserve(reserve);
        }
        {
            let mut locked = codec.borrow_mut();
            encode_response_head_locked(
                &mut locked,
                &representation,
                size,
                close,
                no_chunking,
                output,
            )?;
            if let Some(context) = context.as_deref_mut() {
                context.lease.mark_committed();
            }
            if let Some(data) = inline_data {
                let count = data.len() as u64;
                locked.encode(Message::Chunk(Some(data)), output)?;
                if let Some(context) = context.as_deref_mut() {
                    context.lease.add_bytes(count);
                }
            }
            locked.encode(Message::Chunk(None), output)?;
        }
        write(io, output, state).await?;
        output.clear();
        if output.capacity() > INLINE_COALESCE_LIMIT {
            *output = BytesMut::new();
        }
        return Ok(close);
    }

    Box::pin(send_streaming(
        io,
        codec,
        output,
        representation,
        close,
        state,
        context,
    ))
    .await
}

async fn send_streaming(
    mut io: WriteHalfRef<'_, '_>,
    codec: &Codec,
    output: &mut BytesMut,
    mut representation: Representation,
    close: bool,
    state: &State,
    mut context: Option<&mut RequestContext>,
) -> io::Result<bool> {
    let payload = std::mem::replace(&mut representation.payload, Payload::Empty);
    let mut body = match payload
        .prepare(
            state.limits.stream_buffer_bytes as usize,
            seconds(state.limits.progress_timeout_seconds),
            state.blocking.clone(),
            state.buffers.clone(),
        )
        .await
    {
        Ok(body) => body,
        Err(_) => {
            representation = empty(StatusCode::INTERNAL_SERVER_ERROR);
            representation.local_error = false;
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
    // The codec preserves 304 Content-Length metadata, but its body encoder
    // must receive None too. A sized encoder would demand nonexistent bytes
    // at EOF and skip the connection's bounded TLS shutdown on that error.
    let size = if matches!(
        representation.status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        BodySize::None
    } else {
        length.map_or_else(
            || {
                if body.is_end_stream() {
                    BodySize::None
                } else {
                    BodySize::Stream
                }
            },
            BodySize::Sized,
        )
    };
    let http10 = context
        .as_deref()
        .is_some_and(|context| context.version == http::Version::HTTP_10);
    // RFC 9112 §6.1: HTTP/1.0 responses must not use Transfer-Encoding: chunked.
    // Without a known Content-Length, send raw bytes and delimit via EOF.
    let no_chunking = http10 && size == BodySize::Stream;
    let close = close || no_chunking;
    output.clear();
    if output.capacity() < 2048 {
        output.reserve(2048);
    }
    encode_response_head(codec, &representation, size, close, no_chunking, output)?;
    if let Some(context) = context.as_deref_mut() {
        context.lease.mark_committed();
    }
    write(
        match &mut io {
            WriteHalfRef::Full(io) => WriteHalfRef::Full(io),
            WriteHalfRef::Split(io) => WriteHalfRef::Split(io),
        },
        output,
        state,
    )
    .await?;
    output.clear();
    let frame_timeout = context.as_deref().map_or_else(
        || seconds(state.limits.progress_timeout_seconds),
        RequestContext::response_timeout,
    );
    let max_chunk = (state.limits.stream_buffer_bytes as usize).clamp(4096, 65_536);
    while let Some(frame) = tokio::time::timeout(frame_timeout, body.frame()).await? {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            let mut offset = 0usize;
            while offset < data.len() {
                let end = (offset + max_chunk).min(data.len());
                let slice = data.slice(offset..end);
                let count = slice.len() as u64;
                codec
                    .borrow_mut()
                    .encode(Message::Chunk(Some(slice)), output)?;
                write(
                    match &mut io {
                        WriteHalfRef::Full(io) => WriteHalfRef::Full(io),
                        WriteHalfRef::Split(io) => WriteHalfRef::Split(io),
                    },
                    output,
                    state,
                )
                .await?;
                output.clear();
                if let Some(context) = context.as_deref_mut() {
                    context.lease.add_bytes(count);
                }
                offset = end;
            }
        }
    }
    codec.borrow_mut().encode(Message::Chunk(None), output)?;
    write(io, output, state).await?;
    output.clear();
    if output.capacity() > 16 * 1024 {
        *output = BytesMut::new();
    }
    Ok(close)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn converted_headers_release_read_buffer_and_preserve_pipeline() -> io::Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut codec = ProtocolCodec::new(actix_http::ServiceConfig::default());
                let mut input = BytesMut::with_capacity(2048);
                input.extend_from_slice(
                    b"GET /first HTTP/1.1\r\nHost: a.test\r\nX-First: yes\r\n\r\n",
                );
                let next = b"GET /next HTTP/1.1\r\nHost: b.test\r\n\r\n";
                input.extend_from_slice(next);
                let Some(Message::Item(request)) =
                    codec.decode(&mut input).map_err(io::Error::other)?
                else {
                    return Err(io::Error::other("missing first request"));
                };
                let (_, _, _, first) =
                    convert(request, false).map_err(|s| io::Error::other(s.to_string()))?;
                // Reclaim the original allocation while the converted head is live.
                assert!(input.try_reclaim(2048 - next.len()));
                assert_eq!(&input[..], next);
                let Some(Message::Item(request)) =
                    codec.decode(&mut input).map_err(io::Error::other)?
                else {
                    return Err(io::Error::other("missing pipelined request"));
                };
                let (_, uri, _, second) =
                    convert(request, true).map_err(|s| io::Error::other(s.to_string()))?;
                assert!(input.try_reclaim(2048));
                assert_eq!(uri.path(), "/next");
                assert_eq!(first[header::HOST], "a.test");
                assert_eq!(first["x-first"], "yes");
                assert_eq!(second[header::HOST], "b.test");
                assert!(!second.contains_key("x-first"));
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn http10_stream_disables_chunked_and_forces_close() -> io::Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut codec = ProtocolCodec::new(actix_http::ServiceConfig::default());
                let mut req = BytesMut::from(
                    "GET / HTTP/1.0\r\nHost: example.test\r\nConnection: Keep-Alive\r\n\r\n",
                );
                let decoded = codec.decode(&mut req).map_err(io::Error::other)?;
                assert!(decoded.is_some());
                assert!(codec.keep_alive());

                let representation = Representation {
                    status: StatusCode::OK,
                    headers: http::HeaderMap::new(),
                    payload: Payload::Empty,
                    close: false,
                    local_error: false,
                };
                let mut out = BytesMut::new();
                encode_response_head_locked(
                    &mut codec,
                    &representation,
                    BodySize::Stream,
                    true,
                    true,
                    &mut out,
                )?;
                codec.encode(
                    Message::Chunk(Some(bytes::Bytes::from_static(b"hello world"))),
                    &mut out,
                )?;
                codec.encode(Message::Chunk(None), &mut out)?;

                let wire = std::str::from_utf8(&out).map_err(io::Error::other)?;
                let (head, body) = wire
                    .split_once("\r\n\r\n")
                    .ok_or_else(|| io::Error::other("missing header terminator"))?;
                let head_lower = head.to_ascii_lowercase();
                assert!(head.starts_with("HTTP/1.0 200 OK\r\n"));
                assert!(!head_lower.contains("transfer-encoding"));
                assert!(!head_lower.contains("keep-alive"));
                assert_eq!(body, "hello world");
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn large_inline_payload_streams_in_bounded_chunks_without_retaining_output_capacity()
    -> io::Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut codec = ProtocolCodec::new(actix_http::ServiceConfig::default());
                let mut req = BytesMut::from(
                    "GET /large HTTP/1.1\r\nHost: example.test\r\n\r\n",
                );
                assert!(codec.decode(&mut req).map_err(io::Error::other)?.is_some());

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let payload_bytes = vec![b'Z'; 256 * 1024];
                let expected = payload_bytes.clone();
                let reader = tokio::spawn(async move {
                    let mut client = tokio::net::TcpStream::connect(addr).await?;
                    let mut received = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut received).await?;
                    Ok::<Vec<u8>, io::Error>(received)
                });
                let (server_tcp, _) = listener.accept().await?;
                let mut server_io = FrontendIo::Tcp(server_tcp);

                let mut headers = http::HeaderMap::new();
                headers.insert(
                    header::CONTENT_LENGTH,
                    http::HeaderValue::from(payload_bytes.len()),
                );
                let representation = Representation {
                    status: StatusCode::OK,
                    headers,
                    payload: Payload::Bytes(bytes::Bytes::from(payload_bytes)),
                    close: false,
                    local_error: false,
                };
                let mut out = BytesMut::new();
                let scratch = crate::fixtures::Scratch::new().map_err(io::Error::other)?;
                let conf_path = scratch
                    .write(
                        "zubio.conf",
                        &format!(
                            "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener plain 127.0.0.1:19080\nsite example.test {{\n    origin \"http://example.test\"\n    route / {{\n        deny\n    }}\n}}\n",
                            scratch.path()
                        ),
                    )
                    .map_err(io::Error::other)?;
                let generation = Arc::new(super::super::Generation::prepare(&conf_path, 1, None)?);
                let (writer, _guard) =
                    tracing_appender::non_blocking::NonBlockingBuilder::default()
                        .finish(io::sink());
                let state = State::new(generation, writer.error_counter())?;
                let codec_cell = Rc::new(RefCell::new(codec));
                let _ = send(
                    WriteHalfRef::Full(&mut server_io),
                    &codec_cell,
                    &mut out,
                    representation,
                    false,
                    &state,
                    None,
                )
                .await?;
                drop(server_io);
                assert!(
                    out.capacity() <= 16 * 1024,
                    "output buffer retained oversized capacity: {}",
                    out.capacity()
                );
                let wire = reader.await.map_err(io::Error::other)??;
                let sep = wire
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .ok_or_else(|| io::Error::other("missing header end"))?;
                assert_eq!(&wire[sep + 4..], expected.as_slice());
                Ok(())
            })
            .await
    }
}
