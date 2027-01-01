//! Fixed-target HTTP/1 upstreams. Transport is independent of authority/policy.

pub(in crate::server) mod balancer;
pub(in crate::server) mod headers;
pub(in crate::server) mod mime;
pub(in crate::server) mod path;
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
use futures_util::FutureExt;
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
    context: &mut RequestContext,
    upload: Upload,
) -> Result<Representation, http::StatusCode> {
    respond_with(context, upload, None).await
}

pub(super) async fn upgrade(
    context: &mut RequestContext,
) -> Result<Representation, http::StatusCode> {
    let negotiation = websocket::Negotiation::request(context)?;
    respond_with(context, Upload::empty(), Some(&negotiation)).await
}

async fn respond_with(
    context: &mut RequestContext,
    upload: Upload,
    websocket: Option<&websocket::Negotiation>,
) -> Result<Representation, http::StatusCode> {
    let key = context.route_key()?;
    // Distinct destinations are selected only after Negotiation::request succeeds.
    // An invalid upgrade cannot acquire either an ordinary or alternate socket.
    let alternate = websocket.is_some()
        && (context.generation.websocket_pools.contains_key(&key)
            || context.generation.websocket_balancers.contains_key(&key));
    let (pools, balancers) = if alternate {
        (
            &context.generation.websocket_pools,
            &context.generation.websocket_balancers,
        )
    } else {
        (&context.generation.pools, &context.generation.balancers)
    };
    let state = context.lease.state.clone();
    let (attempt, group_queue_us) = match balancers.get(&key) {
        Some(group) => match group.select_ready(&state).await {
            Ok((attempt, queue_us)) => (Some(attempt), queue_us),
            Err(status) => {
                context.lease.set_term(
                    super::metrics::TermCause::Resource,
                    super::metrics::TermPhase::Queue,
                );
                return Err(status);
            }
        },
        None => (None, None),
    };
    if let Some(waited) = group_queue_us {
        context.lease.queue_us = Some(waited);
    }
    let pool = attempt
        .as_ref()
        .map(balancer::Attempt::pool)
        .or_else(|| pools.get(&key).cloned())
        .ok_or(http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let upload_state = upload.state();
    let result = respond_on(context, upload, websocket, pool, attempt.clone()).await;
    if let (Some(attempt), Err(status)) = (&attempt, &result) {
        let complete = upload_state
            .as_ref()
            .is_none_or(|state| state.complete.load(Ordering::Acquire));
        attempt.error(*status, complete);
    }
    result
}

async fn respond_on(
    context: &mut RequestContext,
    upload: Upload,
    websocket: Option<&websocket::Negotiation>,
    pool: Arc<Pool>,
    attempt: Option<balancer::Attempt>,
) -> Result<Representation, http::StatusCode> {
    use http::{Request, StatusCode, Uri, header};
    let state = context.lease.state.clone();
    let response_timeout = seconds(
        pool.options
            .response_timeout_seconds
            .unwrap_or(state.limits.header_timeout_seconds),
    );
    let site = context
        .generation
        .config
        .sites()
        .nth(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let site_meta = context
        .generation
        .sites_meta
        .get(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let (public_authority, public_authority_header) =
        if let Some(authority) = &context.validated_authority {
            (
                authority.as_str(),
                http::HeaderValue::from_str(authority)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            )
        } else {
            (
                site_meta.origin_authority.as_str(),
                site_meta.origin_authority_header.clone(),
            )
        };
    let route = site
        .routes
        .get(context.route_key()?.1)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let forwards_raw_target = matches!(
        &route.get_ref().handler,
        crate::config::Handler::ApacheFallback { .. }
            | crate::config::Handler::Proxy {
                request_target: crate::config::ProxyTarget::Original,
                ..
            }
    );
    // Reject dot segments when forwarding verbatim URIs whenever:
    // - any dot segment used percent-encoding (`%2e`/`%2E`),
    // - the site has path-dependent policies (multiple routes, url_access,
    //   query_guards, read_only exemptions, or redirects), or
    // - a non-delegated ProxyTarget::Original path touches a protected segment
    //   before dot-collapse (e.g., `/.env/../public`).
    // This prevents an upstream parser from disagreeing with Zubio's normalized
    // route/ACL/protection decision.
    if forwards_raw_target && context.target.has_dot_segments {
        let is_delegated = matches!(
            &route.get_ref().handler,
            crate::config::Handler::ApacheFallback { .. }
        );
        let has_path_policies = site.routes.len() > 1
            || !site.url_access.is_empty()
            || !site.query_guards.is_empty()
            || site.read_only.is_some()
            || site.agent_policy.is_some();
        if context.target.has_encoded_dot_segments
            || has_path_policies
            || (!is_delegated && crate::routing::raw_path_has_protected_segment(context.uri.path()))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let path_policy = context.generation.proxy_paths.get(&context.route_key()?);
    let can_reuse_uri = path_policy.is_none()
        && context.uri.scheme().is_none()
        && context.uri.authority().is_none()
        && context
            .uri
            .path_and_query()
            .is_some_and(|pq| pq.as_str().len() <= state.limits.request_target_bytes as usize)
        && (forwards_raw_target
            || (!matches!(
                &route.get_ref().handler,
                crate::config::Handler::Proxy {
                    request_target: crate::config::ProxyTarget::Canonical,
                    ..
                }
            ) && context.target.route_path == context.uri.path()));
    let target: Uri = if can_reuse_uri {
        context.uri.clone()
    } else {
        let mut target = match &route.get_ref().handler {
            crate::config::Handler::ApacheFallback { .. } => context.uri.path().to_owned(),
            crate::config::Handler::Proxy {
                request_target: crate::config::ProxyTarget::Original,
                ..
            } => context.uri.path().to_owned(),
            crate::config::Handler::Proxy {
                request_target: crate::config::ProxyTarget::Canonical,
                ..
            } => {
                if site.preserve_encoded_slashes {
                    crate::routing::canonical_proxy_path_preserving_slashes(&context.target)?
                } else {
                    crate::routing::canonical_proxy_path(&context.target)
                }
            }
            _ => context.target.route_path.clone(),
        };
        if let Some(policy) = path_policy {
            target = policy.request(
                target,
                state.limits.request_target_bytes as usize,
                &site.well_known,
            )?;
        }
        if let Some(query) = context.uri.query() {
            target.push('?');
            target.push_str(query);
        }
        if target.len() > state.limits.request_target_bytes as usize {
            return Err(StatusCode::URI_TOO_LONG);
        }
        target.parse().map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let fallback_type = path_policy.and_then(|policy| policy.mime_type(target.path()));
    context.omit_proxy_etag = path_policy.is_some_and(|policy| policy.omit_etag(target.path()));
    let upload_state = upload.state();
    let mut request_headers = std::mem::take(&mut context.headers);
    // Check the original framing before sanitization removes it. An empty
    // GET/HEAD needs no generated length (RFC 9112 §6.3). Preserve an
    // explicit zero and leave upgrade framing to the WebSocket negotiation.
    let get_or_head = matches!(context.method, http::Method::GET | http::Method::HEAD);
    let content_length = match upload.remaining() {
        Some(0)
            if get_or_head
                && upload_state.is_none()
                && !request_headers.contains_key(header::CONTENT_LENGTH)
                && !request_headers.contains_key(header::TRANSFER_ENCODING) =>
        {
            None
        }
        Some(0) => Some(http::HeaderValue::from_static("0")),
        Some(length) => Some(http::HeaderValue::from(length)),
        // Hyper would silently drop an unknown-length GET/HEAD body.
        None if get_or_head => return Err(StatusCode::BAD_REQUEST),
        None => None,
    };
    // This is now our outgoing hop count. Neither a Connection nomination
    // nor a route stripping client fields may erase it during sanitization.
    let max_forwards = if context.method == http::Method::OPTIONS {
        request_headers.remove(header::MAX_FORWARDS)
    } else {
        None
    };
    let underscore_headers = match &route.get_ref().handler {
        crate::config::Handler::Proxy {
            underscore_headers, ..
        } => *underscore_headers,
        _ => crate::config::UnderscoreHeaders::Allow,
    };
    let mut request = Request::new(upload);
    *request.method_mut() = context.method.clone();
    *request.uri_mut() = target;
    *request.headers_mut() = headers::request(
        request_headers,
        headers::RequestForward {
            authority: if context.validated_authority.is_some() {
                &public_authority_header
            } else {
                &pool.authority_header
            },
            public_authority,
            public_authority_header: &public_authority_header,
            peer: context.client_ip,
            secure: context.secure,
            reuse: pool.options.reuse,
            underscore_headers,
        },
    )?;
    let strip_authorization = match &route.get_ref().handler {
        crate::config::Handler::Proxy { authorization, .. } => match authorization {
            Some(forward) => !*forward,
            None => site.basic_auth.is_some(),
        },
        crate::config::Handler::ApacheFallback { .. } => site.basic_auth.is_some(),
        _ => false,
    };
    if strip_authorization {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    if let crate::config::Handler::Proxy {
        strip_request_headers,
        ..
    } = &route.get_ref().handler
    {
        for name in strip_request_headers {
            if let Ok(header_name) = http::HeaderName::from_bytes(name.as_bytes()) {
                request.headers_mut().remove(header_name);
            }
        }
    }
    if let crate::config::Handler::Proxy {
        client_ip_header: Some(name),
        ..
    } = &route.get_ref().handler
    {
        headers::client_ip_header(request.headers_mut(), name, context.client_ip)?;
    }
    if matches!(
        route.get_ref().handler,
        crate::config::Handler::Proxy {
            forwarded_port_header: true,
            ..
        }
    ) {
        request.headers_mut().insert(
            "x-forwarded-port",
            http::HeaderValue::from(site_meta.origin_port),
        );
    }
    if let Some(negotiation) = websocket {
        negotiation.apply(request.headers_mut())?;
    } else if let Some(length) = content_length {
        request.headers_mut().insert(header::CONTENT_LENGTH, length);
    }
    if let Some(value) = max_forwards {
        request.headers_mut().insert(header::MAX_FORWARDS, value);
    }
    // RFC 9110 §7.6.3. Append after sanitization and before the final limits.
    request
        .headers_mut()
        .append(header::VIA, headers::via(context.version)?);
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
    let count = std::sync::atomic::AtomicU32::new(0);
    let info_tx = context.informational.take();
    hyper::ext::on_informational(&mut request, move |response| {
        if count.fetch_add(1, Ordering::Relaxed) >= 8
            || response.headers().contains_key(header::CONTENT_LENGTH)
            || response.headers().contains_key(header::TRANSFER_ENCODING)
        {
            callback_bad.cancel();
            return;
        }
        if response.status() == StatusCode::EARLY_HINTS
            && let Some(tx) = &info_tx
            && let Some(links) = extract_early_hints(response.headers())
        {
            let _ = tx.try_send(links);
        }
    });
    let slowstart_ratio = attempt
        .as_ref()
        .and_then(balancer::Attempt::slowstart_ratio);
    let mut lease = match pool.acquire_with_scale(&state, slowstart_ratio).await {
        Ok(lease) => lease,
        Err(status) => {
            let (cause, phase) = match status {
                StatusCode::SERVICE_UNAVAILABLE => (
                    super::metrics::TermCause::Resource,
                    super::metrics::TermPhase::Queue,
                ),
                StatusCode::GATEWAY_TIMEOUT => (
                    super::metrics::TermCause::ServerTimeout,
                    super::metrics::TermPhase::Connect,
                ),
                _ => (
                    super::metrics::TermCause::ServerError,
                    super::metrics::TermPhase::Connect,
                ),
            };
            context.lease.set_term(cause, phase);
            return Err(status);
        }
    };
    let ready = async |lease: &mut pool::Lease| -> Result<(), StatusCode> {
        let result = if let Some(ready) = lease.sender()?.ready().now_or_never() {
            ready.map_err(|_| StatusCode::BAD_GATEWAY)
        } else {
            tokio::time::timeout(response_timeout, async {
                lease
                    .sender()?
                    .ready()
                    .await
                    .map(|_| ())
                    .map_err(|_| StatusCode::BAD_GATEWAY)
            })
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        };
        if result.is_err() {
            Err(lease.error_status())
        } else {
            Ok(())
        }
    };
    if let Err(status) = ready(&mut lease).await {
        // Recover once if an idle pooled socket closed before any request bytes
        // were transmitted. Never replay after `send_request` is invoked.
        if lease.is_reused() {
            drop(lease);
            lease = match pool.acquire_fresh(&state, slowstart_ratio).await {
                Ok(lease) => lease,
                Err(fresh_status) => {
                    context.lease.set_term(
                        if fresh_status == StatusCode::GATEWAY_TIMEOUT {
                            super::metrics::TermCause::ServerTimeout
                        } else {
                            super::metrics::TermCause::ServerError
                        },
                        super::metrics::TermPhase::Connect,
                    );
                    return Err(fresh_status);
                }
            };
            if let Err(fresh_status) = ready(&mut lease).await {
                context.lease.set_term(
                    if fresh_status == StatusCode::GATEWAY_TIMEOUT {
                        super::metrics::TermCause::ServerTimeout
                    } else {
                        super::metrics::TermCause::ServerError
                    },
                    super::metrics::TermPhase::Connect,
                );
                return Err(fresh_status);
            }
        } else {
            context.lease.set_term(
                if status == StatusCode::GATEWAY_TIMEOUT {
                    super::metrics::TermCause::ServerTimeout
                } else {
                    super::metrics::TermCause::ServerError
                },
                super::metrics::TermPhase::Connect,
            );
            return Err(status);
        }
    }
    if let Some(pool_wait) = lease.queue_us() {
        context.lease.queue_us = Some(
            context
                .lease
                .queue_us
                .unwrap_or(0)
                .saturating_add(pool_wait),
        );
    }
    context.lease.connect_us = lease.connect_us();
    // This is the single send attempt. Never replay after calling send_request.
    if let Some(attempt) = &attempt {
        attempt.sent();
    }
    let ttfb_started = tokio::time::Instant::now();
    let response = lease.sender()?.send_request(request);
    tokio::pin!(response);
    let mut response = if let Some(upload_state) = &upload_state {
        tokio::select! {
            biased;
            _ = bad_informational.cancelled() => {
                context.lease.set_term(super::metrics::TermCause::ServerError, super::metrics::TermPhase::Headers);
                state.errors.record(
                    super::metrics::ErrorDirection::UpstreamResponse,
                    "http1",
                    502,
                    Some(context.site),
                    context.client_ip,
                    "invalid_informational_response",
                    pool.authority.as_bytes(),
                );
                return Err(StatusCode::BAD_GATEWAY);
            }
            response = &mut response => response,
            _ = upload_state.ended.cancelled() => {
                tokio::select! {
                    _ = bad_informational.cancelled() => {
                        context.lease.set_term(super::metrics::TermCause::ServerError, super::metrics::TermPhase::Headers);
                        state.errors.record(
                            super::metrics::ErrorDirection::UpstreamResponse,
                            "http1",
                            502,
                            Some(context.site),
                            context.client_ip,
                            "invalid_informational_response",
                            pool.authority.as_bytes(),
                        );
                        return Err(StatusCode::BAD_GATEWAY);
                    }
                    response = tokio::time::timeout(response_timeout, &mut response) => match response {
                        Ok(r) => r,
                        Err(_) => {
                            context.lease.set_term(super::metrics::TermCause::ServerTimeout, super::metrics::TermPhase::Headers);
                            return Err(StatusCode::GATEWAY_TIMEOUT);
                        }
                    },
                }
            }
        }
        .map_err(|_| {
            let status = lease.error_status();
            context.lease.set_term(
                if status == StatusCode::GATEWAY_TIMEOUT {
                    super::metrics::TermCause::ServerTimeout
                } else {
                    super::metrics::TermCause::ServerError
                },
                super::metrics::TermPhase::Headers,
            );
            status
        })?
    } else {
        tokio::select! {
            biased;
            _ = bad_informational.cancelled() => {
                context.lease.set_term(super::metrics::TermCause::ServerError, super::metrics::TermPhase::Headers);
                state.errors.record(
                    super::metrics::ErrorDirection::UpstreamResponse,
                    "http1",
                    502,
                    Some(context.site),
                    context.client_ip,
                    "invalid_informational_response",
                    pool.authority.as_bytes(),
                );
                return Err(StatusCode::BAD_GATEWAY);
            }
            response = tokio::time::timeout(response_timeout, &mut response) => match response {
                Ok(r) => r,
                Err(_) => {
                    context.lease.set_term(super::metrics::TermCause::ServerTimeout, super::metrics::TermPhase::Headers);
                    return Err(StatusCode::GATEWAY_TIMEOUT);
                }
            },
        }
        .map_err(|_| {
            let status = lease.error_status();
            context.lease.set_term(
                if status == StatusCode::GATEWAY_TIMEOUT {
                    super::metrics::TermCause::ServerTimeout
                } else {
                    super::metrics::TermCause::ServerError
                },
                super::metrics::TermPhase::Headers,
            );
            status
        })?
    };
    let ttfb_us = u64::try_from(ttfb_started.elapsed().as_micros()).unwrap_or(u64::MAX);
    pool.record_ttfb(ttfb_us);
    context.lease.ttfb_us = Some(ttfb_us);
    if let Some(attempt) = &attempt {
        attempt.received();
        attempt.status(response.status());
    }
    if bad_informational.is_cancelled() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let negotiation = websocket.ok_or(StatusCode::BAD_GATEWAY)?;
        let mut headers = negotiation.response(response.version(), response.headers())?;
        if let Some(policy) = path_policy {
            policy.response(&mut headers, state.limits.header_bytes as usize)?;
        }
        let upgraded = tokio::time::timeout(
            seconds(state.limits.header_timeout_seconds),
            hyper::upgrade::on(&mut response),
        )
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
        lease.finish(false);
        return Ok(Representation {
            local_error: false,
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers,
            payload: Payload::Upgrade(Box::new(hyper_util::rt::TokioIo::new(upgraded))),
            close: false,
        });
    }
    let (head, mut body) = response.into_parts();
    let length = match headers::framing(&head.headers, head.version) {
        Ok(length) => length,
        Err(status) => {
            context.lease.set_term(
                super::metrics::TermCause::ServerError,
                super::metrics::TermPhase::Headers,
            );
            state.errors.record(
                super::metrics::ErrorDirection::UpstreamResponse,
                "http1",
                status.as_u16(),
                Some(context.site),
                context.client_ip,
                "ambiguous_response_framing",
                format!(
                    "status={} authority={}",
                    head.status.as_u16(),
                    pool.authority
                )
                .as_bytes(),
            );
            return Err(status);
        }
    };
    if head.status == StatusCode::NO_CONTENT
        && (length.is_some() || head.headers.contains_key(header::TRANSFER_ENCODING))
    {
        context.lease.set_term(
            super::metrics::TermCause::ServerError,
            super::metrics::TermPhase::Headers,
        );
        state.errors.record(
            super::metrics::ErrorDirection::UpstreamResponse,
            "http1",
            502,
            Some(context.site),
            context.client_ip,
            "forbidden_204_payload_headers",
            pool.authority.as_bytes(),
        );
        return Err(StatusCode::BAD_GATEWAY);
    }
    let chunked = head
        .headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .next()
        .is_some();
    let bodyless_response = matches!(
        head.status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    ) || context.method == http::Method::HEAD;
    let close_delimited = !bodyless_response && length.is_none() && !chunked;
    let reusable = !headers::closes(&head.headers, head.version) && !close_delimited;
    let upload_complete = || {
        upload_state
            .as_ref()
            .is_none_or(|state| state.complete.load(Ordering::Acquire))
    };
    let close = !upload_complete();
    let mut headers = headers::sanitize(head.headers)?;
    if let Some(policy) = path_policy {
        policy.response(&mut headers, state.limits.header_bytes as usize)?;
        if !matches!(
            head.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        ) {
            mime::apply(
                &mut headers,
                fallback_type,
                state.limits.header_bytes as usize,
                state.limits.header_count as usize,
            )?;
            policy.charset(&mut headers, state.limits.header_bytes as usize)?;
        }
    }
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
        lease.finish(reusable && upload_complete());
        headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
        return Ok(Representation {
            local_error: false,
            status: head.status,
            headers,
            payload: Payload::Empty,
            close,
        });
    }
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from(length));
    }
    if body.is_end_stream() {
        lease.finish(reusable && upload_complete());
        return Ok(Representation {
            local_error: false,
            status: head.status,
            headers,
            payload: Payload::Empty,
            close,
        });
    }
    // Non-blocking fast path: if Hyper already buffered a complete small sized body
    // with the headers, coalesce it into Payload::Bytes and release the upstream
    // connection to the pool immediately without delaying streaming responses.
    let mut prefetched = None;
    if let Some(expected) = length
        && expected > 0
        && expected <= 65_536
        && let Some(first) = body.frame().now_or_never()
    {
        match first {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if data.len() as u64 == expected
                        && (body.is_end_stream()
                            || matches!(body.frame().now_or_never(), Some(None)))
                    {
                        lease.finish(reusable && upload_complete());
                        return Ok(Representation {
                            local_error: false,
                            status: head.status,
                            headers,
                            payload: Payload::Bytes(data),
                            close,
                        });
                    }
                    if !data.is_empty() {
                        prefetched = Some(data);
                    }
                }
            }
            Some(Err(_)) => {
                if let Some(attempt) = &attempt {
                    attempt.fail();
                }
                return Err(StatusCode::BAD_GATEWAY);
            }
            None => {
                lease.finish(reusable && upload_complete());
                return Ok(Representation {
                    local_error: false,
                    status: head.status,
                    headers,
                    payload: Payload::Empty,
                    close,
                });
            }
        }
    }
    let body = ProxyBody {
        inner: body,
        first: prefetched,
        lease: Some(lease),
        upload: upload_state,
        reusable,
        attempt,
    };
    Ok(Representation {
        local_error: false,
        status: head.status,
        headers,
        payload: Payload::Stream(body.boxed_unsync()),
        close,
    })
}

/// Extract validated `Link` headers from an upstream `103 Early Hints`
/// informational response, strictly bounded to at most 16 fields and 8 KiB.
/// Non-`Link` headers are dropped so hop-by-hop or untrusted fields never leak.
fn extract_early_hints(headers: &http::HeaderMap) -> Option<http::HeaderMap> {
    const MAX_LINKS: usize = 16;
    const MAX_BYTES: usize = 8192;
    let mut out = http::HeaderMap::new();
    let mut total = 0usize;
    for value in headers.get_all(http::header::LINK) {
        if out.len() >= MAX_LINKS {
            break;
        }
        let len = value.as_bytes().len();
        if len == 0 || total.saturating_add(len) > MAX_BYTES {
            continue;
        }
        // Reject CTL bytes in forwarded Link headers.
        if value
            .as_bytes()
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            continue;
        }
        total = total.saturating_add(len);
        out.append(http::header::LINK, value.clone());
    }
    (!out.is_empty()).then_some(out)
}

struct ProxyBody {
    inner: hyper::body::Incoming,
    first: Option<Bytes>,
    lease: Option<pool::Lease>,
    upload: Option<Arc<UploadState>>,
    reusable: bool,
    attempt: Option<balancer::Attempt>,
}

impl ProxyBody {
    fn finish(&mut self) {
        if let Some(lease) = self.lease.take() {
            let complete = self
                .upload
                .as_ref()
                .is_none_or(|state| state.complete.load(Ordering::Acquire));
            lease.finish(self.reusable && complete);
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
        if let Some(data) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        loop {
            match std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) if frame.is_data() => return Poll::Ready(Some(Ok(frame))),
                Some(Ok(_)) => continue, // Trailers never override framing/policy or leak unchecked fields.
                Some(Err(_)) => {
                    if let Some(attempt) = &self.attempt {
                        attempt.fail();
                    }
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
        self.first.is_none() && self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        if let Some(first) = &self.first {
            let inner = self.inner.size_hint();
            let extra = first.len() as u64;
            let mut hint = SizeHint::new();
            hint.set_lower(inner.lower().saturating_add(extra));
            if let Some(upper) = inner.upper() {
                hint.set_upper(upper.saturating_add(extra));
            }
            hint
        } else {
            self.inner.size_hint()
        }
    }
}

impl Drop for ProxyBody {
    fn drop(&mut self) {
        if self.first.is_none() && self.inner.is_end_stream() {
            self.finish();
        }
    }
}

struct ChannelUpload {
    receiver: mpsc::Receiver<Result<Bytes, io::Error>>,
    remaining: Option<u64>,
    state: Arc<UploadState>,
}

pub(super) struct Upload {
    inner: Option<ChannelUpload>,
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
    /// Zero-allocation empty upload for requests with validated 0-byte body.
    pub(super) fn empty() -> Self {
        Self { inner: None }
    }

    pub(super) fn remaining(&self) -> Option<u64> {
        match &self.inner {
            Some(inner) => inner.remaining,
            None => Some(0),
        }
    }

    fn state(&self) -> Option<Arc<UploadState>> {
        self.inner.as_ref().map(|inner| inner.state.clone())
    }

    /// Buffered callers must validate frontend framing even after a known byte
    /// count reaches zero and Body::poll_frame can report early EOF.
    pub(super) async fn validate_buffered_end(&mut self) -> io::Result<()> {
        let Some(inner) = &mut self.inner else {
            return Ok(());
        };
        if inner.remaining.is_some_and(|remaining| remaining != 0) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete buffered upload",
            ));
        }
        while let Some(bytes) = inner.receiver.recv().await {
            if !bytes?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "buffered upload exceeds declared length",
                ));
            }
        }
        if !inner.state.framed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffered upload ended without validated frontend framing",
            ));
        }
        Ok(())
    }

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
                inner: Some(ChannelUpload {
                    receiver,
                    remaining: length,
                    state,
                }),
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
        let Some(inner) = &mut self.inner else {
            return Poll::Ready(None);
        };
        if inner.remaining == Some(0) {
            return Poll::Ready(None);
        }
        let item = match std::task::ready!(inner.receiver.poll_recv(cx)) {
            Some(Ok(bytes)) => {
                if let Some(remaining) = inner.remaining {
                    let Some(next) = remaining.checked_sub(bytes.len() as u64) else {
                        return Poll::Ready(Some(Err(io::Error::other(
                            "upload exceeds declared length",
                        ))));
                    };
                    inner.remaining = Some(next);
                    if next == 0 {
                        inner.state.complete.store(true, Ordering::Release);
                        inner.state.ended.cancel();
                    }
                }
                Some(Ok(Frame::data(bytes)))
            }
            Some(Err(error)) => Some(Err(error)),
            None if inner.remaining.is_some_and(|remaining| remaining > 0) => Some(Err(
                io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete upload"),
            )),
            None if !inner.state.framed.load(Ordering::Acquire) => Some(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upload ended without validated frontend framing",
            ))),
            None => {
                inner.state.complete.store(true, Ordering::Release);
                inner.state.ended.cancel();
                None
            }
        };
        Poll::Ready(item)
    }

    fn is_end_stream(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|inner| inner.remaining == Some(0))
    }
    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Some(inner) => inner
                .remaining
                .map_or_else(SizeHint::new, SizeHint::with_exact),
            None => SizeHint::with_exact(0),
        }
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if let Some(inner) = &self.inner {
            inner.state.ended.cancel();
        }
    }
}

#[cfg(test)]
mod upload_tests {
    use super::{Bytes, Upload};
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn buffered_known_lengths_wait_for_validated_frontend_framing()
    -> Result<(), Box<dyn std::error::Error>> {
        for data in [Bytes::new(), Bytes::from_static(b"complete")] {
            let (sender, mut upload) = Upload::channel(Some(data.len() as u64));
            if !data.is_empty() {
                sender.send(Ok(data.clone())).await?;
                let frame = upload.frame().await.ok_or("data missing")??;
                assert_eq!(frame.into_data().map_err(|_| "data required")?, data);
            }
            assert!(upload.frame().await.is_none());
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(20),
                    upload.validate_buffered_end()
                )
                .await
                .is_err()
            );
            sender.finish();
            drop(sender);
            upload.validate_buffered_end().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn buffered_end_rejects_cancellation_extra_data_and_channel_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let (sender, mut upload) = Upload::channel(Some(0));
        drop(sender);
        assert_eq!(
            upload
                .validate_buffered_end()
                .await
                .err()
                .ok_or("cancellation accepted")?
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        let (sender, mut upload) = Upload::channel(Some(0));
        sender.send(Ok(Bytes::from_static(b"extra"))).await?;
        sender.finish();
        drop(sender);
        assert_eq!(
            upload
                .validate_buffered_end()
                .await
                .err()
                .ok_or("excess accepted")?
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let (sender, mut upload) = Upload::channel(Some(0));
        sender
            .send(Err(std::io::Error::other("failed frontend")))
            .await?;
        sender.finish();
        drop(sender);
        assert!(upload.validate_buffered_end().await.is_err());
        Ok(())
    }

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
