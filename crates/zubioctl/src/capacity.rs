//! Base reservations for a hypothetical instant. No filesystem or server access.
use crate::config::Limits;
use serde::Serialize;
use std::{fmt, io};

/// Never infer live limits from the candidate configuration on disk.
pub fn diagnose(status: &serde_json::Value, mut out: impl io::Write) -> io::Result<()> {
    let counts = status["admission_rejections"].as_object().ok_or_else(|| {
        io::Error::other("daemon does not report admission reasons, check the installed version")
    })?;
    writeln!(
        out,
        "Admission failures since daemon start (compare successive snapshots)"
    )?;
    let mut any = false;
    let common = [
        ("connections", "frontend socket limit"),
        ("per_peer_connections", "socket limit for one peer"),
        ("connection_buffers", "shared buffers at socket acceptance"),
        ("handshakes", "global TLS handshake limit"),
        ("per_peer_handshakes", "TLS handshake limit for one peer"),
        ("active_requests", "global request limit"),
        ("per_peer_requests", "request limit for one peer"),
        ("site_requests", "active request limit for one site"),
        ("request_buffers", "shared buffers at request admission"),
        ("upstream_connections", "global upstream socket limit"),
        ("upstream_buffers", "shared buffers at upstream dial"),
        ("handoff_rejected", "frontend worker queues"),
    ];
    let fpm = [
        (
            "per_peer_spool_uploads",
            "FastCGI upload slots for one peer",
        ),
        (
            "per_peer_fpm_buffered_responses",
            "FastCGI response slots for one peer",
        ),
        ("spool_uploads", "global FastCGI upload slots"),
        ("fpm_buffered_responses", "global FastCGI response slots"),
        ("spool_bytes", "shared FastCGI spool bytes"),
        (
            "fpm_buffers",
            "shared memory for FastCGI response buffering",
        ),
    ];
    // Older daemons report only the original admission counters.
    let fpm = match (
        status.get("per_peer_spool_uploads"),
        status.get("per_peer_fpm_buffered_responses"),
    ) {
        (None, None) if !fpm.iter().any(|(key, _)| counts.contains_key(*key)) => {
            writeln!(out, "This daemon does not report FastCGI buffer admission.")?;
            &[][..]
        }
        (Some(uploads), Some(responses)) if uploads.is_u64() && responses.is_u64() => {
            writeln!(
                out,
                "FastCGI limits per peer are {uploads} spooled uploads and {responses} buffered responses."
            )?;
            &fpm[..]
        }
        _ => return Err(io::Error::other("missing or invalid FastCGI peer limits")),
    };
    for (name, resource) in common.into_iter().chain(fpm.iter().copied()) {
        let value = if name == "handoff_rejected" {
            status.get(name)
        } else {
            counts.get(name)
        };
        let count = value
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| io::Error::other("missing or invalid admission counter"))?;
        if count > 0 {
            any = true;
            writeln!(out, "{count:>10}  {resource} ({name})")?;
        }
    }
    if let Some(rate_count) = counts
        .get("per_peer_request_rate")
        .and_then(serde_json::Value::as_u64)
        .filter(|&v| v > 0)
    {
        any = true;
        writeln!(
            out,
            "{rate_count:>10}  request rate limit for one peer (per_peer_request_rate)"
        )?;
    }
    if !any {
        writeln!(out, "No failures at the monitored admission steps.")?;
    }
    if status["status_truncated"] == true {
        writeln!(
            out,
            "The daemon omitted some status details. Admission counters are complete."
        )?;
    }
    if let Some(skipped) = status["http2_upload_growth_skipped"]
        .as_u64()
        .filter(|v| *v > 0)
    {
        writeln!(
            out,
            "Kept the initial HTTP/2 window {skipped} times due to budget or pending settings. This does not reject the upload."
        )?;
    }
    writeln!(
        out,
        "Use status for current reservations, individual pool queues and application-independent readiness."
    )
}

#[derive(Debug, Serialize)]
pub struct Capacity {
    pub buffered_bytes: u64,
    pub socket_bytes: u64,
    pub request_bytes: u64,
    pub http2_upload_extra_bytes: u64,
    pub http2_upload_budget_bytes: u64,
    pub idle_client_ceiling: u64,
    pub idle_client_limit: &'static str,
    pub single_request_client_ceiling: u64,
    pub single_request_client_limit: &'static str,
    pub single_proxy_client_ceiling: u64,
    pub single_proxy_client_limit: &'static str,
}

impl Capacity {
    pub fn from_limits(limits: &Limits) -> Self {
        let socket = u64::from(limits.socket_reservation());
        let request = u64::from(limits.request_reservation());
        let buffered = limits.buffered_bytes;
        // Name the first limit reached. Prefer the earlier admission check on ties.
        let tighter = |first: (u64, &'static str), next: (u64, &'static str)| {
            if first.0 <= next.0 { first } else { next }
        };
        let clients = (u64::from(limits.connections), "connections");
        let active = tighter(
            clients,
            (u64::from(limits.active_requests), "active_requests"),
        );
        let proxy = tighter(
            active,
            (
                u64::from(limits.upstream_connections),
                "upstream_connections",
            ),
        );
        let ceiling = |bytes| (buffered.checked_div(bytes).unwrap_or(0), "buffered_bytes");
        let (idle_client_ceiling, idle_client_limit) = tighter(clients, ceiling(socket));
        let (single_request_client_ceiling, single_request_client_limit) =
            tighter(active, ceiling(socket + request));
        let (single_proxy_client_ceiling, single_proxy_client_limit) =
            tighter(proxy, ceiling(2 * socket + request));
        Self {
            buffered_bytes: buffered,
            socket_bytes: socket,
            request_bytes: request,
            http2_upload_extra_bytes: u64::from(limits.http2_upload_reservation()),
            http2_upload_budget_bytes: limits.http2_upload_budget_bytes,
            idle_client_ceiling,
            idle_client_limit,
            single_request_client_ceiling,
            single_request_client_limit,
            single_proxy_client_ceiling,
            single_proxy_client_limit,
        }
    }
}

impl fmt::Display for Capacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Shared buffer budget  {} bytes", self.buffered_bytes)?;
        writeln!(
            f,
            "Base reservations     {} bytes per socket + {} bytes per active request",
            self.socket_bytes, self.request_bytes
        )?;
        writeln!(
            f,
            "Idle clients          {} (limited by {})\nActive clients        {} (limited by {})\nProxied clients       {} (limited by {})",
            self.idle_client_ceiling,
            self.idle_client_limit,
            self.single_request_client_ceiling,
            self.single_request_client_limit,
            self.single_proxy_client_ceiling,
            self.single_proxy_client_limit
        )?;
        if self.http2_upload_extra_bytes != 0 {
            writeln!(
                f,
                "HTTP/2 growth         {} extra bytes per connection, {} bytes shared",
                self.http2_upload_extra_bytes, self.http2_upload_budget_bytes
            )?;
        }
        writeln!(
            f,
            "Ceilings assume base windows, one request per active client and one upstream per proxy request."
        )?;
        writeln!(
            f,
            "Peer and route limits, extra buffers, spool storage and process memory are excluded."
        )
    }
}

#[derive(Debug, Serialize)]
pub struct Estimate {
    pub capacity: Capacity,
    pub clients: u32,
    pub requests: u32,
    pub upstreams: u32,
    pub grown_http2: u32,
    pub base_bytes: u64,
    pub http2_upload_bytes: u64,
    pub total_bytes: u64,
    pub remaining_bytes: u64,
    pub shortfall_bytes: u64,
    pub exceeded: Vec<&'static str>,
}

impl Estimate {
    pub fn new(
        limits: &Limits,
        clients: u32,
        requests: u32,
        upstreams: u32,
        grown_http2: u32,
    ) -> Self {
        let capacity = Capacity::from_limits(limits);
        // Even the largest validated stream and header sizes times four
        // u32 counts fit in u64. Widen before adding the socket counts.
        let base_bytes = (u64::from(clients) + u64::from(upstreams)) * capacity.socket_bytes
            + u64::from(requests) * capacity.request_bytes;
        let http2_upload_bytes = u64::from(grown_http2) * capacity.http2_upload_extra_bytes;
        let total_bytes = base_bytes + http2_upload_bytes;
        let mut exceeded = Vec::new();
        for (over, name) in [
            (clients > limits.connections, "connections"),
            (requests > limits.active_requests, "active_requests"),
            (
                upstreams > limits.upstream_connections,
                "upstream_connections",
            ),
            (grown_http2 > clients, "clients"),
            (
                grown_http2 > 0 && capacity.http2_upload_extra_bytes == 0,
                "http2_upload_window_bytes",
            ),
            (
                http2_upload_bytes > limits.http2_upload_budget_bytes,
                "http2_upload_budget_bytes",
            ),
            (total_bytes > limits.buffered_bytes, "buffered_bytes"),
        ] {
            if over {
                exceeded.push(name);
            }
        }
        Self {
            capacity,
            clients,
            requests,
            upstreams,
            grown_http2,
            base_bytes,
            http2_upload_bytes,
            total_bytes,
            remaining_bytes: limits.buffered_bytes.saturating_sub(total_bytes),
            shortfall_bytes: total_bytes.saturating_sub(limits.buffered_bytes),
            exceeded,
        }
    }
}

impl fmt::Display for Estimate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.capacity)?;
        writeln!(
            f,
            "Scenario              {} clients, {} active requests, {} upstream sockets",
            self.clients, self.requests, self.upstreams
        )?;
        writeln!(f, "Base demand           {} bytes", self.base_bytes)?;
        if self.grown_http2 > 0 {
            writeln!(
                f,
                "HTTP/2 growth demand  {} bytes for {} connections",
                self.http2_upload_bytes, self.grown_http2
            )?;
            writeln!(f, "Total demand          {} bytes", self.total_bytes)?;
        }
        if self.shortfall_bytes > 0 {
            writeln!(f, "Buffer deficit        {} bytes", self.shortfall_bytes)?;
        } else {
            writeln!(f, "Buffer headroom       {} bytes", self.remaining_bytes)?;
        }
        if !self.exceeded.is_empty() {
            writeln!(f, "Exceeded limits       {}", self.exceeded.join(", "))?;
        }
        Ok(())
    }
}
