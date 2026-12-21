//! Opt-in, completely buffered PHP companion adapter. No native code or worker management.

use super::{RequestContext, proxy, seconds};
use crate::{static_files::Representation, streaming::Payload};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use tokio::sync::OwnedSemaphorePermit;
use zubio_php_protocol::{
    context::FrontendContext,
    protocol::{MAX_BODY, Request},
};

// Both full bodies, serialization/header work and conservative allocation/copy headroom.
// One shared reservation is acquired before allocation and follows output through delivery.
pub(crate) const RESERVATION: u32 = 4 * 1024 * 1024 + 128 * 1024;

struct Buffered {
    bytes: Vec<u8>,
    _reservation: OwnedSemaphorePermit,
    _auxiliary: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Buffered {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) async fn respond(
    context: &RequestContext,
    mut upload: proxy::Upload,
    authorization: bool,
    peer_uid: u32,
) -> Result<Representation, StatusCode> {
    let state = &context.lease.state;
    if context.headers.contains_key(header::UPGRADE) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (reservation, auxiliary) = state.auxiliary_buffer(RESERVATION)?;
    let deadline =
        tokio::time::Instant::now() + seconds(context.upload_policy.max_duration_seconds);
    let maximum = context.body_limit.min(MAX_BODY as u64);
    if upload
        .size_hint()
        .exact()
        .is_some_and(|size| size > maximum)
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let capacity = upload
        .size_hint()
        .exact()
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(MAX_BODY)
        .min(MAX_BODY);
    let mut body = Vec::with_capacity(capacity);
    let collect = async {
        while let Some(frame) = upload.frame().await {
            let bytes = frame
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .into_data()
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let length = body
                .len()
                .checked_add(bytes.len())
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
            if length as u64 > maximum {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            body.extend_from_slice(&bytes);
        }
        upload
            .validate_buffered_end()
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)
    };
    tokio::select! {
        _ = state.stop.cancelled() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        _ = context.generation.retired.cancelled() => return Err(StatusCode::MISDIRECTED_REQUEST),
        result = tokio::time::timeout_at(deadline, collect) => result.map_err(|_| StatusCode::REQUEST_TIMEOUT)??,
    }
    let site = context
        .generation
        .config
        .sites()
        .nth(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let origin: http::Uri = site
        .public_origin
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Authority is the configured origin, never an arbitrary inbound Host/forwarding value.
    // Strip untrusted forwarding, rewrite, and identity headers to match proxy/FastCGI hygiene.
    let mut headers = HeaderMap::with_capacity(context.headers.len());
    for (name, value) in &context.headers {
        let lower = name.as_str();
        if lower.contains('_')
            || lower.starts_with("x-zubio-")
            || matches!(
                lower,
                "forwarded"
                    | "x-forwarded-for"
                    | "x-forwarded-host"
                    | "x-forwarded-proto"
                    | "x-forwarded-port"
                    | "x-forwarded-prefix"
                    | "x-forwarded-server"
                    | "x-real-ip"
                    | "cf-connecting-ip"
                    | "cf-connecting-ipv6"
                    | "cf-visitor"
                    | "true-client-ip"
                    | "front-end-https"
                    | "x-original-url"
                    | "x-rewrite-url"
                    | "x-authenticated-user"
                    | "x-remote-user"
                    | "x-ssl-client-cert"
                    | "proxy"
            )
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    headers.insert(
        header::HOST,
        HeaderValue::from_str(
            origin
                .authority()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .as_str(),
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    let metadata = FrontendContext {
        secure: context.secure,
        version: context.version,
        server_name: origin
            .host()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .to_owned(),
        server_port: origin
            .port_u16()
            .unwrap_or(if origin.scheme_str() == Some("https") {
                443
            } else {
                80
            }),
        peer: std::net::SocketAddr::new(context.client_ip, context.endpoints.peer.port()),
        local_address: context.endpoints.local.ip(),
        authorization: String::new(),
        headers: vec![],
    };
    let target = match context.uri.query() {
        Some(query) => format!("{}?{query}", context.target.route_path),
        None => context.target.route_path.clone(),
    };
    let request = Request::from_http(
        &context.method,
        &target,
        &headers,
        metadata,
        body,
        authorization,
    )
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    let pool = context
        .generation
        .pools
        .get(&context.route_key()?)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let exchange = async {
        let mut socket = pool.acquire_raw(state, pool.wait_budget()).await?;
        if socket
            .private_peer_uid()
            .map_err(|_| StatusCode::BAD_GATEWAY)?
            != peer_uid
        {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let response = zubio_php_protocol::client::execute_on(&mut socket, &request)
            .await
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::TimedOut {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_GATEWAY
                }
            })?;
        // Close physical upstream and release both pool/global reservations before slow delivery.
        drop(socket);
        pool.complete_raw();
        Ok::<_, StatusCode>(response)
    };
    let response = tokio::select! {
        _ = state.stop.cancelled() => return Err(StatusCode::SERVICE_UNAVAILABLE),
        _ = context.generation.retired.cancelled() => return Err(StatusCode::MISDIRECTED_REQUEST),
        result = tokio::time::timeout(context.response_timeout(), exchange) => result.map_err(|_| StatusCode::GATEWAY_TIMEOUT)??,
    };
    let mut storage = [httparse::EMPTY_HEADER; 64];
    let httparse::Status::Complete((_, parsed)) =
        httparse::parse_headers(&response.headers, &mut storage)
            .map_err(|_| StatusCode::BAD_GATEWAY)?
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let mut headers = HeaderMap::new();
    for entry in parsed {
        headers.append(
            http::HeaderName::from_bytes(entry.name.as_bytes())
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
            HeaderValue::from_bytes(entry.value).map_err(|_| StatusCode::BAD_GATEWAY)?,
        );
    }
    let status = StatusCode::from_u16(response.status).map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !headers.contains_key(header::X_CONTENT_TYPE_OPTIONS) {
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    }
    if context.method != Method::HEAD && !matches!(status.as_u16(), 204 | 304) {
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&response.body.len().to_string())
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
        );
    }
    let payload = if response.body.is_empty() {
        Payload::Empty
    } else {
        let bytes = Bytes::from_owner(Buffered {
            bytes: response.body,
            _reservation: reservation,
            _auxiliary: auxiliary,
        });
        Payload::Stream(
            Full::new(bytes)
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
    };
    Ok(Representation {
        local_error: false,
        status,
        headers,
        payload,
        close: false,
    })
}
