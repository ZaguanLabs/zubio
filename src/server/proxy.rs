//! Fixed-target HTTP/1 upstreams. Transport is independent of authority/policy.

pub(in crate::server) mod headers;
mod pool;
pub(in crate::server) mod websocket;

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(super) use pool::Pool;
pub(super) use pool::Snapshot;
pub(super) use pool::Tracked;

use super::{RequestContext, seconds};
use crate::{static_files::Representation, streaming::Payload};

pub(super) async fn respond(
    context: &RequestContext,
    upload: Upload,
) -> Result<Representation, http::StatusCode> {
    respond_with(context, upload, None).await
}

pub(super) async fn upgrade(context: &RequestContext) -> Result<Representation, http::StatusCode> {
    let negotiation = websocket::Negotiation::request(context)?;
    let (sender, upload) = Upload::channel(Some(0));
    sender.finish();
    drop(sender);
    respond_with(context, upload, Some(&negotiation)).await
}

async fn respond_with(
    context: &RequestContext,
    upload: Upload,
    websocket: Option<&websocket::Negotiation>,
) -> Result<Representation, http::StatusCode> {
    use http::{Request, StatusCode, Uri, header};
    let state = &context.lease.state;
    let pool = context
        .generation
        .pools
        .get(&(context.site, context.route))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let site = context
        .generation
        .config
        .sites()
        .nth(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let origin: Uri = site
        .public_origin
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let public_authority = if let Some(authority) = &context.validated_authority {
        authority.as_str()
    } else {
        origin
            .authority()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .as_str()
    };
    let route = site
        .routes
        .get(context.route)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut target = match &route.get_ref().handler {
        crate::config::Handler::ApacheFallback { .. } => context.uri.path().to_owned(),
        crate::config::Handler::Proxy {
            request_target: crate::config::ProxyTarget::Original,
            ..
        } => context.uri.path().to_owned(),
        crate::config::Handler::Proxy {
            request_target: crate::config::ProxyTarget::Canonical,
            ..
        } => crate::routing::canonical_proxy_path(&context.target),
        _ => context.target.route_path.clone(),
    };
    if let Some(query) = context.uri.query() {
        target.push('?');
        target.push_str(query);
    }
    if target.len() > state.limits.request_target_bytes as usize {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let target: Uri = target.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let upload_state = upload.state.clone();
    let mut request = Request::new(upload);
    *request.method_mut() = context.method.clone();
    *request.uri_mut() = target;
    *request.headers_mut() = headers::request(
        context.headers.clone(),
        if context.validated_authority.is_some() {
            public_authority
        } else {
            &pool.authority
        },
        public_authority,
        context.lease.peer,
        context.secure,
        pool.options.reuse,
    )?;
    if let Some(length) = request.body().remaining {
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, http::HeaderValue::from(length));
    }
    if let Some(negotiation) = websocket {
        negotiation.apply(request.headers_mut())?;
    }
    let header_bytes = request
        .headers()
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
        })
        .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
    if request.headers().len() > state.limits.header_count as usize
        || header_bytes > state.limits.header_bytes as usize
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let bad_informational = CancellationToken::new();
    let callback_bad = bad_informational.clone();
    let count = Arc::new(std::sync::atomic::AtomicU32::new(0));
    hyper::ext::on_informational(&mut request, move |response| {
        if count.fetch_add(1, Ordering::Relaxed) >= 8
            || response.headers().contains_key(header::CONTENT_LENGTH)
            || response.headers().contains_key(header::TRANSFER_ENCODING)
        {
            callback_bad.cancel();
        }
    });
    let mut lease = pool.acquire(state).await?;
    let ready = tokio::time::timeout(seconds(state.limits.header_timeout_seconds), async {
        lease
            .sender()?
            .ready()
            .await
            .map(|_| ())
            .map_err(|_| StatusCode::BAD_GATEWAY)
    })
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?;
    if ready.is_err() {
        return Err(lease.error_status());
    }
    // This is the single send attempt. Never replay after calling send_request.
    let response = lease.sender()?.send_request(request);
    tokio::pin!(response);
    let mut response = tokio::select! {
        biased;
        _ = bad_informational.cancelled() => return Err(StatusCode::BAD_GATEWAY),
        response = &mut response => response,
        _ = upload_state.ended.cancelled() => {
            tokio::select! {
                _ = bad_informational.cancelled() => return Err(StatusCode::BAD_GATEWAY),
                response = tokio::time::timeout(seconds(state.limits.header_timeout_seconds), &mut response) => response.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?,
            }
        }
    }.map_err(|_| lease.error_status())?;
    if bad_informational.is_cancelled() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let negotiation = websocket.ok_or(StatusCode::BAD_GATEWAY)?;
        let headers = negotiation.response(response.version(), response.headers())?;
        let upgraded = tokio::time::timeout(
            seconds(state.limits.header_timeout_seconds),
            hyper::upgrade::on(&mut response),
        )
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
        lease.finish(false);
        return Ok(Representation {
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers,
            payload: Payload::Upgrade(Box::new(hyper_util::rt::TokioIo::new(upgraded))),
            close: false,
        });
    }
    let (head, mut body) = response.into_parts();
    let length = headers::framing(&head.headers, head.version)?;
    if head.status == StatusCode::NO_CONTENT
        && (length.is_some() || head.headers.contains_key(header::TRANSFER_ENCODING))
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let reusable = !headers::closes(&head.headers, head.version);
    let close = !upload_state.complete.load(Ordering::Acquire);
    let mut headers = headers::sanitize(head.headers)?;
    if head.status == StatusCode::RESET_CONTENT {
        if length.is_some_and(|length| length != 0) {
            return Err(StatusCode::BAD_GATEWAY);
        }
        while let Some(frame) =
            tokio::time::timeout(seconds(state.limits.progress_timeout_seconds), body.frame())
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        {
            let frame = frame.map_err(|_| StatusCode::BAD_GATEWAY)?;
            if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                return Err(StatusCode::BAD_GATEWAY);
            }
        }
        lease.finish(reusable && upload_state.complete.load(Ordering::Acquire));
        headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
        return Ok(Representation {
            status: head.status,
            headers,
            payload: Payload::Empty,
            close,
        });
    }
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from(length));
    }
    let body = ProxyBody {
        inner: body,
        lease: Some(lease),
        upload: upload_state,
        reusable,
    };
    Ok(Representation {
        status: head.status,
        headers,
        payload: Payload::Stream(body.boxed_unsync()),
        close,
    })
}

struct ProxyBody {
    inner: hyper::body::Incoming,
    lease: Option<pool::Lease>,
    upload: Arc<UploadState>,
    reusable: bool,
}

impl ProxyBody {
    fn finish(&mut self) {
        if let Some(lease) = self.lease.take() {
            lease.finish(self.reusable && self.upload.complete.load(Ordering::Acquire));
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        loop {
            match std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) if frame.is_data() => return Poll::Ready(Some(Ok(frame))),
                Some(Ok(_)) => continue, // Trailers never override framing/policy or leak unchecked fields.
                Some(Err(_)) => {
                    self.lease.take();
                    return Poll::Ready(Some(Err(io::Error::other("upstream body failed"))));
                }
                None => {
                    self.finish();
                    return Poll::Ready(None);
                }
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for ProxyBody {
    fn drop(&mut self) {
        if self.inner.is_end_stream() {
            self.finish();
        }
    }
}

pub(super) struct Upload {
    receiver: mpsc::Receiver<Result<Bytes, io::Error>>,
    remaining: Option<u64>,
    state: Arc<UploadState>,
}

pub(super) struct UploadState {
    complete: AtomicBool,
    framed: AtomicBool,
    ended: CancellationToken,
}

pub(super) struct UploadSender {
    inner: mpsc::Sender<Result<Bytes, io::Error>>,
    state: Arc<UploadState>,
}

impl UploadSender {
    pub(super) async fn send(
        &self,
        data: Result<Bytes, io::Error>,
    ) -> Result<(), mpsc::error::SendError<Result<Bytes, io::Error>>> {
        self.inner.send(data).await
    }

    /// Called only after the frontend validates the complete body/trailers.
    pub(super) fn finish(&self) {
        self.state.framed.store(true, Ordering::Release);
    }
}

impl Upload {
    pub(super) fn channel(length: Option<u64>) -> (UploadSender, Self) {
        let (sender, receiver) = mpsc::channel(1);
        let complete = length == Some(0);
        let state = Arc::new(UploadState {
            complete: AtomicBool::new(complete),
            framed: AtomicBool::new(false),
            ended: CancellationToken::new(),
        });
        if complete {
            state.ended.cancel();
        }
        (
            UploadSender {
                inner: sender,
                state: state.clone(),
            },
            Self {
                receiver,
                remaining: length,
                state,
            },
        )
    }
}

impl Body for Upload {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.remaining == Some(0) {
            return Poll::Ready(None);
        }
        let item = match std::task::ready!(self.receiver.poll_recv(cx)) {
            Some(Ok(bytes)) => {
                if let Some(remaining) = self.remaining {
                    let Some(next) = remaining.checked_sub(bytes.len() as u64) else {
                        return Poll::Ready(Some(Err(io::Error::other(
                            "upload exceeds declared length",
                        ))));
                    };
                    self.remaining = Some(next);
                    if next == 0 {
                        self.state.complete.store(true, Ordering::Release);
                        self.state.ended.cancel();
                    }
                }
                Some(Ok(Frame::data(bytes)))
            }
            Some(Err(error)) => Some(Err(error)),
            None if self.remaining.is_some_and(|remaining| remaining > 0) => Some(Err(
                io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete upload"),
            )),
            None if !self.state.framed.load(Ordering::Acquire) => Some(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upload ended without validated frontend framing",
            ))),
            None => {
                self.state.complete.store(true, Ordering::Release);
                self.state.ended.cancel();
                None
            }
        };
        Poll::Ready(item)
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == Some(0)
    }
    fn size_hint(&self) -> SizeHint {
        self.remaining
            .map_or_else(SizeHint::new, SizeHint::with_exact)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.state.ended.cancel();
    }
}

#[cfg(test)]
mod upload_tests {
    use super::{Bytes, Upload};
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn unknown_upload_cancellation_is_an_error_after_delivered_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let (sender, mut upload) = Upload::channel(None);
        sender.send(Ok(Bytes::from_static(b"partial"))).await?;
        drop(sender);
        assert_eq!(
            upload
                .frame()
                .await
                .ok_or("data missing")??
                .into_data()
                .map_err(|_| "data frame required")?,
            Bytes::from_static(b"partial")
        );
        match upload.frame().await {
            Some(Err(error)) => assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof),
            _ => return Err("cancelled unknown upload became a successful end of body".into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn unknown_upload_requires_a_validated_end_for_empty_and_nonempty_bodies()
    -> Result<(), Box<dyn std::error::Error>> {
        for data in [Bytes::new(), Bytes::from_static(b"complete")] {
            let (sender, mut upload) = Upload::channel(None);
            if !data.is_empty() {
                sender.send(Ok(data.clone())).await?;
            }
            sender.finish();
            drop(sender);
            if !data.is_empty() {
                assert_eq!(
                    upload
                        .frame()
                        .await
                        .ok_or("data missing")??
                        .into_data()
                        .map_err(|_| "data frame required")?,
                    data
                );
            }
            assert!(upload.frame().await.is_none());
        }
        let (sender, mut upload) = Upload::channel(None);
        drop(sender);
        assert!(matches!(upload.frame().await, Some(Err(_))));
        Ok(())
    }
}
