//! Ordinary HTTP/1.1 WebSocket negotiation and opaque bounded tunnels.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use headers::{HeaderMapExt, SecWebsocketAccept, SecWebsocketKey};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Version, header};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::Instant,
};

use crate::{
    server::{RequestContext, h1::FrontendIo, seconds},
    streaming::TunnelIo,
};

pub(in crate::server) fn requested(headers: &HeaderMap) -> bool {
    headers.get_all(header::UPGRADE).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
        })
    })
}

pub(super) struct Negotiation {
    key: SecWebsocketKey,
    accept: SecWebsocketAccept,
    protocols: Vec<String>,
}

impl Negotiation {
    pub(super) fn request(context: &RequestContext) -> Result<Self, StatusCode> {
        if context.method != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if context.version != Version::HTTP_11 || !upgrade_headers(&context.headers) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if context.headers.contains_key(header::EXPECT) {
            return Err(StatusCode::EXPECTATION_FAILED);
        }
        if context.headers.contains_key(header::TRANSFER_ENCODING)
            || context
                .headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|value| value.parse::<u64>().ok())
                        != Some(0)
                })
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if single(&context.headers, header::SEC_WEBSOCKET_VERSION) != Some(b"13".as_slice()) {
            return Err(StatusCode::UPGRADE_REQUIRED);
        }
        let key =
            single(&context.headers, header::SEC_WEBSOCKET_KEY).ok_or(StatusCode::BAD_REQUEST)?;
        if key.len() != 24 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut decoded = [0; 16];
        if STANDARD
            .decode_slice(key, &mut decoded)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            != 16
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let key = SecWebsocketKey::from(decoded);
        let accept = SecWebsocketAccept::from(key.clone());
        let mut protocols = Vec::new();
        for value in context.headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
            for protocol in value
                .to_str()
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .split(',')
                .map(str::trim)
            {
                if protocols.len() >= 16
                    || http::HeaderName::from_bytes(protocol.as_bytes()).is_err()
                    || protocols.iter().any(|old| old == protocol)
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                protocols.push(protocol.to_owned());
            }
        }
        Ok(Self {
            key,
            accept,
            protocols,
        })
    }

    pub(super) fn apply(&self, headers: &mut HeaderMap) -> Result<(), StatusCode> {
        remove_negotiation(headers);
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        headers.typed_insert(self.key.clone());
        if !self.protocols.is_empty() {
            let mut value = HeaderValue::from_str(&self.protocols.join(", "))
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            value.set_sensitive(true);
            headers.insert(header::SEC_WEBSOCKET_PROTOCOL, value);
        }
        // No compression/extensions are negotiated; all subsequent bytes are opaque.
        Ok(())
    }

    pub(super) fn response(
        &self,
        version: Version,
        headers: &HeaderMap,
    ) -> Result<HeaderMap, StatusCode> {
        if version != Version::HTTP_11
            || !upgrade_headers(headers)
            || headers.contains_key(header::CONTENT_LENGTH)
            || headers.contains_key(header::TRANSFER_ENCODING)
            || headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
            || single(headers, header::SEC_WEBSOCKET_ACCEPT).is_none()
            || headers.typed_get::<SecWebsocketAccept>().as_ref() != Some(&self.accept)
        {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let selected = if headers.contains_key(header::SEC_WEBSOCKET_PROTOCOL) {
            let value =
                single(headers, header::SEC_WEBSOCKET_PROTOCOL).ok_or(StatusCode::BAD_GATEWAY)?;
            if !self
                .protocols
                .iter()
                .any(|protocol| protocol.as_bytes() == value)
            {
                return Err(StatusCode::BAD_GATEWAY);
            }
            Some(HeaderValue::from_bytes(value).map_err(|_| StatusCode::BAD_GATEWAY)?)
        } else {
            None
        };
        let mut headers = super::headers::sanitize(headers.clone())?;
        remove_negotiation(&mut headers);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.typed_insert(self.accept.clone());
        if let Some(selected) = selected {
            headers.insert(header::SEC_WEBSOCKET_PROTOCOL, selected);
        }
        Ok(headers)
    }
}

fn single(headers: &HeaderMap, name: http::HeaderName) -> Option<&[u8]> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value.as_bytes())
}

fn remove_negotiation(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("sec-websocket-"))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

fn upgrade_headers(headers: &HeaderMap) -> bool {
    if !single(headers, header::UPGRADE)
        .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
    {
        return false;
    }
    let mut upgrade = false;
    for value in headers.get_all(header::CONNECTION) {
        let Ok(value) = value.to_str() else {
            return false;
        };
        for token in value.split(',').map(str::trim) {
            if http::HeaderName::from_bytes(token.as_bytes()).is_err()
                || token.eq_ignore_ascii_case("close")
            {
                return false;
            }
            upgrade |= token.eq_ignore_ascii_case("upgrade");
        }
    }
    upgrade
}

struct AtomicClock {
    epoch: Instant,
    last_ns: AtomicU64,
}

impl AtomicClock {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.last_ns.store(elapsed, Ordering::Relaxed);
    }

    #[inline]
    fn last_instant(&self) -> Instant {
        self.epoch + Duration::from_nanos(self.last_ns.load(Ordering::Relaxed))
    }
}

pub(in crate::server) async fn tunnel(
    frontend: FrontendIo,
    upstream: Box<dyn TunnelIo>,
    prefetched: Bytes,
    context: &mut RequestContext,
) -> io::Result<()> {
    let activity = Arc::new(AtomicClock::new());
    let written = Arc::new(AtomicU64::new(0));
    let progress = seconds(context.lease.state.limits.progress_timeout_seconds);
    let mut frontend = Activity {
        inner: frontend,
        activity: activity.clone(),
        written: Some(written.clone()),
        write_deadline: None,
        write_stalled: false,
        timeout: progress,
    };
    let mut upstream = Activity {
        inner: upstream,
        activity: activity.clone(),
        written: None,
        write_deadline: None,
        write_stalled: false,
        timeout: progress,
    };
    if !prefetched.is_empty() {
        tokio::time::timeout(progress, upstream.write_all(&prefetched)).await??;
    }
    let capacity = context.lease.state.limits.stream_buffer_bytes as usize;
    let copying =
        tokio::io::copy_bidirectional_with_sizes(&mut frontend, &mut upstream, capacity, capacity);
    tokio::pin!(copying);
    let result = loop {
        let last = activity.last_instant();
        tokio::select! {
            result = &mut copying => break result.map(|_| ()),
            _ = tokio::time::sleep_until(last + progress) => {
                if activity.last_instant() == last {
                    break Err(io::Error::new(io::ErrorKind::TimedOut, "WebSocket made no progress"));
                }
            }
        }
    };
    context.lease.add_bytes(written.load(Ordering::Relaxed));
    result
}

struct Activity<T> {
    inner: T,
    activity: Arc<AtomicClock>,
    written: Option<Arc<AtomicU64>>,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    write_stalled: bool,
    timeout: Duration,
}
impl<T> Activity<T> {
    fn bound_write<U>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<U>>,
    ) -> Poll<io::Result<U>> {
        if result.is_pending() {
            let target = Instant::now() + self.timeout;
            let deadline = match &mut self.write_deadline {
                Some(sleep) => {
                    if !self.write_stalled {
                        sleep.as_mut().reset(target);
                    }
                    sleep
                }
                slot @ None => slot.insert(Box::pin(tokio::time::sleep_until(target))),
            };
            self.write_stalled = true;
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WebSocket write stalled",
                )));
            }
        } else {
            self.write_stalled = false;
        }
        result
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Activity<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            self.activity.touch();
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Activity<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        let result = self.bound_write(cx, result);
        if let Poll::Ready(Ok(count)) = result
            && count > 0
        {
            self.activity.touch();
            if let Some(written) = &self.written {
                written.fetch_add(count as u64, Ordering::Relaxed);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.bound_write(cx, result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.bound_write(cx, result)
    }
}
