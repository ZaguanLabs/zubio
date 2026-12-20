//! Read-only local deployment diagnostics. No listener or upstream is contacted.

use crate::{
    config::{self, Endpoint, Handler, Limits},
    diagnostic::Diagnostic,
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const EXPIRY_WARNING_SECONDS: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Serialize)]
pub struct Report {
    pub report_version: u32,
    pub local_checks_passed: bool,
    pub service_health_checked: bool,
    pub effective_uid: u32,
    pub effective_gid: u32,
    pub diagnostics: Vec<Diagnostic>,
    pub observations: Vec<Observation>,
    pub limits: Option<Limits>,
    pub resources: Option<Resources>,
    pub certificates: Vec<Certificate>,
    pub upstreams: Vec<Upstream>,
}

#[derive(Debug, Serialize)]
pub struct Observation {
    pub code: &'static str,
    pub message: &'static str,
    pub site: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Resources {
    pub capacity: crate::capacity::Capacity,
    /// None means unlimited, matching the reviewed OS API.
    pub nofile_soft: Option<u64>,
    pub nofile_hard: Option<u64>,
    /// Configured envelopes plus fixed overhead; not a measured maximum.
    pub fd_planning_estimate: u64,
    pub runtime_available_bytes: Option<u64>,
    pub runtime_available_inodes: Option<u64>,
    pub spool_available_bytes: Option<u64>,
    pub spool_available_inodes: Option<u64>,
    pub blocking_tasks: u32,
    pub frontend_workers: u32,
    pub wireguard_upstreams: usize,
    pub tunnel_check_capacity: usize,
    pub tunnel_probe_reserved_ceiling_bytes: u64,
    pub tarpit_buffer_reservation_per_stream: Option<u32>,
    pub worker_queue_capacity: u32,
    pub thread_planning_estimate: u32,
    pub http_routes: u64,
    pub fastcgi_routes: u64,
    pub static_roots: u64,
    pub static_fallback_routes: u64,
    pub configured_route_pool_connections: u64,
    pub balancer_routes: u64,
    pub configured_balancer_pool_connections: u64,
    pub log_files: usize,
}

#[derive(Debug, Serialize)]
pub struct Certificate {
    pub site: usize,
    /// Latest not-before and earliest not-after across the supplied chain.
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

#[derive(Debug, Serialize)]
pub struct Upstream {
    pub upstream: usize,
    pub transport: &'static str,
    pub socket_metadata_present: Option<bool>,
    pub effective_write_access: Option<bool>,
    pub owner_uid: Option<u32>,
    pub owner_gid: Option<u32>,
    pub mode: Option<u32>,
}

impl Report {
    fn note(&mut self, code: &'static str, message: &'static str, site: Option<usize>) {
        self.observations.push(Observation {
            code,
            message,
            site,
        });
    }
}

/// Inspect under the caller's identity and mount namespace. Warnings do not
/// turn a valid local check into failure or imply that a service is healthy.
pub fn inspect(path: &Path) -> Report {
    let mut report = Report {
        report_version: 1,
        local_checks_passed: false,
        service_health_checked: false,
        effective_uid: rustix::process::geteuid().as_raw(),
        effective_gid: rustix::process::getegid().as_raw(),
        diagnostics: vec![],
        observations: vec![],
        limits: None,
        resources: None,
        certificates: vec![],
        upstreams: vec![],
    };
    let config = match config::load(path) {
        Ok(config) => config,
        Err(diagnostics) => {
            report.diagnostics = diagnostics;
            return report;
        }
    };
    report.diagnostics = config.preflight().err().unwrap_or_default();
    report.local_checks_passed = report.diagnostics.is_empty();
    report.limits = Some(config.limits().clone());
    if report.effective_uid == 0 {
        report.note("W_ROOT_IDENTITY", "repeat checks as the non-root service user; root access does not establish service-user access", None);
    }
    report.note("I_LOCAL_ONLY", "no binds, connections, control commands or writes were attempted; use private status and application checks for running-service health", None);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    for (site, configured) in config.sites().enumerate() {
        if let Some(tls) = &configured.tls {
            match certificate_window(&tls.certificate, tls.chain_certificate.as_deref()) {
                Some((not_before_unix, not_after_unix)) => {
                    report.certificates.push(Certificate {
                        site,
                        not_before_unix,
                        not_after_unix,
                    });
                    if now.is_some_and(|now| {
                        not_after_unix <= now.saturating_add(EXPIRY_WARNING_SECONDS)
                    }) {
                        report.note("W_CERTIFICATE_EXPIRY", "certificate chain expires within 30 days or has expired; check renewal ownership and rehearse atomic reload", Some(site));
                    }
                }
                None => report.note(
                    "W_CERTIFICATE_DATES",
                    "certificate dates could not be inspected; resolve the TLS preflight finding",
                    Some(site),
                ),
            }
        }
    }
    if now.is_none() {
        report.note(
            "W_CLOCK",
            "current time cannot be represented; certificate-expiry warning is unavailable",
            None,
        );
    }
    for (upstream, configured) in config.upstreams().enumerate() {
        let mut entry = Upstream {
            upstream,
            transport: "tcp",
            socket_metadata_present: None,
            effective_write_access: None,
            owner_uid: None,
            owner_gid: None,
            mode: None,
        };
        if let Endpoint::Unix { path } = &configured.endpoint {
            entry.transport = "unix";
            let meta = std::fs::metadata(path)
                .ok()
                .filter(|m| m.file_type().is_socket());
            entry.socket_metadata_present = Some(meta.is_some());
            entry.effective_write_access =
                Some(config::effective_access(path, rustix::fs::Access::WRITE_OK));
            if let Some(meta) = meta {
                entry.owner_uid = Some(meta.uid());
                entry.owner_gid = Some(meta.gid());
                entry.mode = Some(meta.mode() & 0o7777);
            }
        }
        report.upstreams.push(entry);
    }
    let limits = config.limits();
    let mut http_routes = 0u64;
    let mut fastcgi_routes = 0u64;
    let mut static_roots = 0u64;
    let mut static_fallback_routes = 0u64;
    let mut configured_route_pool_connections = 0u64;
    let mut balancer_routes = 0u64;
    for site in config.sites() {
        for route in &site.routes {
            static_roots += u64::from(route.get_ref().handler.static_root().is_some());
            static_fallback_routes += u64::from(matches!(
                route.get_ref().handler,
                Handler::Fastcgi {
                    static_fallback: Some(_),
                    ..
                }
            ));
            let upstream = match &route.get_ref().handler {
                Handler::Proxy { upstream, .. } | Handler::ApacheFallback { upstream, .. } => {
                    http_routes += 1;
                    Some(upstream)
                }
                Handler::Fastcgi { upstream, .. } => {
                    fastcgi_routes += 1;
                    Some(upstream)
                }
                _ => None,
            };
            let websocket_upstream = match &route.get_ref().handler {
                Handler::Proxy {
                    websocket_upstream, ..
                } => websocket_upstream.as_ref(),
                _ => None,
            };
            for name in upstream.into_iter().chain(websocket_upstream) {
                if config.balancers().any(|group| group.name == *name) {
                    balancer_routes += 1;
                }
                if let Some(upstream) = config.upstreams().find(|u| u.name == *name) {
                    configured_route_pool_connections += u64::from(upstream.pool.connections);
                }
            }
        }
    }
    let member_names: BTreeSet<_> = config
        .balancers()
        .flat_map(|group| group.members.iter().map(|member| member.upstream.as_str()))
        .collect();
    let configured_balancer_pool_connections = config
        .upstreams()
        .filter(|upstream| member_names.contains(upstream.name.as_str()))
        .map(|upstream| u64::from(upstream.pool.connections))
        .sum();
    // Validated counts/scalars and the 1 MiB input bound keep these sums finite.
    // Include a file per active request, spool files and fixed runtime overhead.
    let wireguard_upstreams = config.upstreams().filter(|u| u.tunnel.is_some()).count();
    let tunnel_check_capacity = if wireguard_upstreams == 0 {
        0
    } else {
        zubio::config::UpstreamTunnel::check_capacity(config.runtime().blocking_tasks)
    };
    let log_files = config.unique_log_files();
    let fd_planning_estimate = u64::from(limits.connections)
        + tunnel_check_capacity as u64
        + u64::from(limits.upstream_connections)
        + u64::from(limits.active_requests)
        + u64::from(limits.spool_uploads)
        + u64::from(limits.fpm_buffered_responses)
        + static_roots
        + fastcgi_routes
        + config.listeners().count() as u64
        + log_files as u64
        + 64;
    let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    if nofile
        .current
        .is_some_and(|limit| limit < fd_planning_estimate)
    {
        report.note("W_NOFILE_BUDGET", "soft NOFILE is below the configured FD planning estimate; lower admission budgets or provision a reviewed service limit", None);
    }
    if configured_route_pool_connections > u64::from(limits.upstream_connections) {
        report.note("I_SHARED_UPSTREAM_BUDGET", "per-route pool maxima exceed shared global admission; simultaneous route demand may receive capacity errors", None);
    }
    let filesystem = rustix::fs::statvfs(&config.runtime().directory).ok();
    let runtime_available_bytes = filesystem
        .as_ref()
        .and_then(|s| s.f_bavail.checked_mul(s.f_frsize));
    let runtime_available_inodes = filesystem.as_ref().map(|s| s.f_favail);
    if runtime_available_bytes.is_none() {
        report.note("W_RUNTIME_CAPACITY", "runtime filesystem capacity is unavailable; inspect the runtime mount as the service user", None);
    }
    let spool_filesystem = rustix::fs::statvfs(config.runtime().spool_directory()).ok();
    let spool_available_bytes = spool_filesystem
        .as_ref()
        .and_then(|s| s.f_bavail.checked_mul(s.f_frsize));
    let spool_available_inodes = spool_filesystem.as_ref().map(|s| s.f_favail);
    if fastcgi_routes != 0 {
        if spool_available_bytes.is_some_and(|bytes| bytes < limits.spool_bytes)
            || spool_available_inodes == Some(0)
        {
            report.note("W_SPOOL_CAPACITY", "spool filesystem has less available space than the configured shared upload/response quota or no free inodes; capacity is shared and can change", None);
        }
        report.note("I_SPOOL_STARTUP_CHECK", "anonymous temporary-file support is tested at server startup; doctor creates no files and cannot prove that operation will succeed", None);
    }
    if log_files != 0 {
        let log_capacity_issue = config.log_directories().iter().any(|dir| {
            let Ok(fs) = rustix::fs::statvfs(dir) else {
                return true;
            };
            fs.f_bavail == 0 || fs.f_favail == 0
        });
        if log_capacity_issue {
            report.note(
                "W_LOG_CAPACITY",
                "one or more configured log filesystems are unavailable or have no free blocks or inodes; inspect log mounts as the service user",
                None,
            );
        }
    }
    report.resources = Some(Resources {
        capacity: crate::capacity::Capacity::from_limits(limits),
        nofile_soft: nofile.current,
        nofile_hard: nofile.maximum,
        fd_planning_estimate,
        runtime_available_bytes,
        runtime_available_inodes,
        spool_available_bytes,
        spool_available_inodes,
        blocking_tasks: config.runtime().blocking_tasks,
        frontend_workers: config.runtime().frontend_workers,
        wireguard_upstreams,
        tunnel_check_capacity,
        tunnel_probe_reserved_ceiling_bytes: tunnel_check_capacity as u64
            * u64::from(zubio::config::UpstreamTunnel::probe_buffer_bytes()),
        tarpit_buffer_reservation_per_stream: (config.limits().tarpit.concurrency != 0)
            .then(|| zubio::config::TarpitLimits::reservation(config.limits()))
            .flatten(),
        worker_queue_capacity: config.runtime().worker_queue_capacity,
        thread_planning_estimate: config.runtime().frontend_workers * 2
            + config.runtime().blocking_tasks
            + 4,
        http_routes,
        fastcgi_routes,
        static_roots,
        static_fallback_routes,
        configured_route_pool_connections,
        balancer_routes,
        configured_balancer_pool_connections,
        log_files,
    });
    report
}

fn certificate_window(path: &Path, chain: Option<&Path>) -> Option<(i64, i64)> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use x509_parser::prelude::{FromDer, X509Certificate};
    let mut window: Option<(i64, i64)> = None;
    let mut remaining = 1_048_576u64;
    for path in std::iter::once(path).chain(chain) {
        let pem = crate::source::read_bounded(path, remaining).ok()?;
        remaining = remaining.checked_sub(pem.len() as u64)?;
        let mut count = 0;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.ok()?;
            let (rest, cert) = X509Certificate::from_der(cert.as_ref()).ok()?;
            if !rest.is_empty() {
                return None;
            }
            count += 1;
            let start = cert.validity().not_before.timestamp();
            let end = cert.validity().not_after.timestamp();
            window = Some(window.map_or((start, end), |(a, b)| (a.max(start), b.min(end))));
        }
        if count == 0 {
            return None;
        }
    }
    window
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "local preflight: {}; effective UID/GID: {}/{}",
            if self.local_checks_passed {
                "passed"
            } else {
                "failed"
            },
            self.effective_uid,
            self.effective_gid
        )?;
        for diagnostic in &self.diagnostics {
            writeln!(f, "{diagnostic}")?;
        }
        for observation in &self.observations {
            write!(f, "{}", observation.code)?;
            if let Some(site) = observation.site {
                write!(f, " sites[{site}]")?;
            }
            writeln!(f, ": {}", observation.message)?;
        }
        if let Some(resources) = &self.resources {
            write!(f, "{}", resources.capacity)?;
            writeln!(
                f,
                "NOFILE soft/hard: {:?}/{:?}; FD planning estimate: {} (None means unlimited)",
                resources.nofile_soft, resources.nofile_hard, resources.fd_planning_estimate
            )?;
            writeln!(
                f,
                "runtime available bytes/inodes: {:?}/{:?}",
                resources.runtime_available_bytes, resources.runtime_available_inodes
            )?;
        }
        for cert in &self.certificates {
            writeln!(
                f,
                "sites[{}]: chain validity Unix seconds {}..{}",
                cert.site, cert.not_before_unix, cert.not_after_unix
            )?;
        }
        for upstream in &self.upstreams {
            write!(
                f,
                "upstreams[{}]: {}",
                upstream.upstream, upstream.transport
            )?;
            if let Some(present) = upstream.socket_metadata_present {
                write!(
                    f,
                    "; socket present: {present}; effective write access: {:?}; owner UID/GID: {:?}/{:?}",
                    upstream.effective_write_access, upstream.owner_uid, upstream.owner_gid
                )?;
                if let Some(mode) = upstream.mode {
                    write!(f, "; mode: {mode:04o}")?;
                }
            }
            writeln!(f, "; connection not attempted")?;
        }
        if let Some(limits) = &self.limits {
            writeln!(
                f,
                "configured connections/requests/upstreams: {}/{}/{}; spool quota: {} bytes",
                limits.connections,
                limits.active_requests,
                limits.upstream_connections,
                limits.spool_bytes
            )?;
        }
        Ok(())
    }
}
