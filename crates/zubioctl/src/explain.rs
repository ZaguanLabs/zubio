//! Finite offline comparisons. No request headers, request bodies or live probes.
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::IpAddr,
    path::{Path, PathBuf},
};
use zubio::{
    config::{self, Handler, Limits, ValidatedConfig},
    server::selection::Table,
};

pub fn load(path: &Path) -> io::Result<ValidatedConfig> {
    config::load(path)
        .map_err(|_| io::Error::other("configuration rejected, use check for diagnostics"))
}

fn get() -> String {
    "GET".to_owned()
}

#[derive(clap::Args, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[arg(long)]
    listener: String,
    #[arg(long)]
    host: String,
    /// Origin-form path, optionally including a synthetic query.
    #[arg(long)]
    target: String,
    #[arg(long, default_value = "GET")]
    #[serde(default = "get")]
    method: String,
    /// Physical client address. No forwarded identity is assumed.
    #[arg(long)]
    peer: IpAddr,
}

#[derive(Serialize, PartialEq, Eq)]
pub struct Decision {
    listener: String,
    site: Option<String>,
    route: Option<String>,
    handler: &'static str,
    blocked_by: Option<&'static str>,
    local_status: Option<u16>,
    upstream: Option<String>,
    redirect_base: Option<String>,
    file_candidate: Option<PathBuf>,
    script: Option<PathBuf>,
    restricted: bool,
    cache_policy: String,
    body_limit: u64,
    site_request_limit: Option<u32>,
    socket_bytes: u32,
    ordinary_request_bytes: u32,
    upstream_socket_bytes: u32,
    runtime_checks: Vec<&'static str>,
}

impl Request {
    pub fn explain(&self, table: &Table<'_>, limits: &Limits) -> io::Result<Decision> {
        if self.listener.is_empty()
            || self.listener.len() > 128
            || self.method.len() > 64
            || !config::valid_authority(&self.host)
            || self.target.len() > 65536
            || !self.target.starts_with('/')
            || self.target.contains('#')
            || self.peer.is_unspecified()
        {
            return Err(io::Error::other("invalid synthetic request"));
        }
        let mut result = Decision {
            listener: self.listener.clone(),
            site: None,
            route: None,
            handler: "none",
            blocked_by: None,
            local_status: None,
            upstream: None,
            redirect_base: None,
            file_candidate: None,
            script: None,
            restricted: false,
            cache_policy: "no-store".to_owned(),
            body_limit: limits.body_bytes,
            site_request_limit: None,
            socket_bytes: limits.socket_reservation(),
            ordinary_request_bytes: limits.request_reservation(),
            upstream_socket_bytes: 0,
            runtime_checks: Vec::new(),
        };
        let selected = match table.select(
            &self.listener,
            &self.host,
            &self.method,
            &self.target,
            self.peer,
        ) {
            Ok(value) => value,
            Err(error) => {
                if error.reason == "listener missing" {
                    result.blocked_by = Some(error.reason);
                    return Ok(result);
                }
                result.blocked_by = Some(error.reason);
                result.local_status = Some(error.status);
                return Ok(result);
            }
        };
        let site = selected.site;
        result.site = site.names.first().cloned();
        result.site_request_limit = site.limits.active_requests;
        result.restricted = selected.private;
        result.body_limit = selected
            .route
            .and_then(|r| r.body_bytes)
            .or(site.limits.body_bytes)
            .unwrap_or(limits.body_bytes);
        result.route = selected.route.map(|r| {
            if let Some(exact) = &r.exact {
                format!("exact {exact}")
            } else {
                format!(
                    "{:?} {}",
                    r.prefix_match,
                    r.prefix.as_deref().unwrap_or_default()
                )
            }
        });
        if let Some(denial) = selected.denial {
            result.blocked_by = Some(denial.reason);
            result.local_status = Some(denial.status);
        }
        if site.read_only.is_some() {
            result
                .runtime_checks
                .push("read-only marker and exemptions");
        }
        if selected.agent {
            result.handler = "agent policy";
            return Ok(result);
        }
        let Some(route) = selected.route else {
            return Ok(result);
        };
        let mut cache = "no-store";
        result.handler = match &route.handler {
            Handler::Deny => "deny",
            Handler::Status { status } => {
                result.local_status.get_or_insert(*status);
                "status"
            }
            Handler::Redirect {
                status, location, ..
            } => {
                result.local_status.get_or_insert(*status);
                result.redirect_base = location.split(['?', '#']).next().map(str::to_owned);
                "redirect"
            }
            Handler::Tarpit { .. } => {
                result
                    .runtime_checks
                    .push("separate tarpit budget and reputation");
                "tarpit"
            }
            Handler::BalancerManager { .. } => "balancer manager",
            Handler::ServerStatus => "server status",
            Handler::Static {
                root,
                asset_manifest,
                file,
                strip_prefix,
                cache_control,
                representation,
                ..
            } => {
                if asset_manifest.is_some() {
                    result
                        .runtime_checks
                        .push("manifest identity and content encoding");
                }
                cache = if representation.cache_control {
                    cache_control
                } else {
                    "omitted"
                };
                let path = if *strip_prefix {
                    selected
                        .path
                        .strip_prefix(route.prefix.as_deref().unwrap_or_default())
                } else {
                    Some(selected.path.as_str())
                };
                result.file_candidate = path
                    .map(|path| root.join(file.as_deref().unwrap_or(path.trim_start_matches('/'))));
                result
                    .runtime_checks
                    .push("file existence, index, representation and resolved access");
                "static"
            }
            Handler::Proxy { upstream, .. } | Handler::ApacheFallback { upstream, .. } => {
                cache = "upstream";
                result.upstream = Some(upstream.clone());
                result
                    .runtime_checks
                    .push("upstream selection and response");
                if matches!(route.handler, Handler::Proxy { .. }) {
                    "proxy"
                } else {
                    "apache_fallback"
                }
            }
            Handler::Fastcgi {
                upstream,
                script,
                static_fallback,
                rewrites,
                ..
            } => {
                cache = "application";
                result.script = Some(script.clone());
                result.upstream = Some(upstream.clone());
                if static_fallback.is_some() || !rewrites.is_empty() {
                    result
                        .runtime_checks
                        .push("static fallback, rewrite and script selection");
                }
                result.runtime_checks.push("FastCGI response");
                "fastcgi"
            }
            #[allow(unreachable_patterns)]
            _ => {
                result.runtime_checks.push("experimental handler");
                "experimental"
            }
        };
        if result.upstream.is_some() {
            result.upstream_socket_bytes = limits.socket_reservation();
        }
        if !result.restricted && result.blocked_by.is_none() {
            result.cache_policy = if site
                .response_headers
                .iter()
                .chain(&route.response_headers)
                .any(|h| h.name.eq_ignore_ascii_case("cache-control"))
            {
                result.runtime_checks.push("response header rules");
                "response-dependent".to_owned()
            } else {
                cache.to_owned()
            };
        }
        Ok(result)
    }
}

#[derive(Serialize)]
struct Change {
    case: usize,
    flags: Vec<&'static str>,
    before: Decision,
    after: Decision,
}

#[derive(Serialize)]
pub struct Comparison {
    cases_checked: usize,
    restart_required: Vec<&'static str>,
    changes: Vec<Change>,
}

impl Comparison {
    pub fn changed(&self) -> bool {
        !self.changes.is_empty() || !self.restart_required.is_empty()
    }
}

pub fn compare(current: &Path, candidate: &Path, cases: &Path) -> io::Result<Comparison> {
    let bytes = zubio::shared::read_bounded(cases, 256 * 1024)?;
    let requests: Vec<Request> = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::other("invalid case file, expected a JSON array of synthetic requests")
    })?;
    if !(1..=256).contains(&requests.len()) {
        return Err(io::Error::other("supply 1 to 256 cases"));
    }
    let old = load(current)?;
    let new = load(candidate)?;
    let mut restart_required = Vec::new();
    if old.runtime() != new.runtime() {
        restart_required.push("runtime");
    }
    if old.limits() != new.limits() {
        restart_required.push("limits");
    }
    if !old.same_site_budgets(&new) {
        restart_required.push("site request limits");
    }
    if !old.listeners().eq(new.listeners()) {
        restart_required.push("listeners");
    }
    let previous = Table::new(&old);
    let next = Table::new(&new);
    let mut changes = Vec::new();
    for (index, request) in requests.iter().enumerate() {
        let before = request.explain(&previous, old.limits())?;
        let after = request.explain(&next, new.limits())?;
        if before == after {
            continue;
        }
        let mut flags = Vec::new();
        let blocked =
            |d: &Decision| d.blocked_by.is_some() || d.local_status.is_some_and(|s| s >= 400);
        if blocked(&before) && !blocked(&after) {
            flags.push("previously blocked");
        }
        if before.restricted && !after.restricted {
            flags.push("restriction removed");
        }
        if before.script != after.script {
            flags.push("script changed");
        }
        if before.cache_policy != after.cache_policy {
            flags.push("cache policy changed");
        }
        if before.handler == "static" && after.upstream.is_some() {
            flags.push("static to upstream");
        }
        changes.push(Change {
            case: index + 1,
            flags,
            before,
            after,
        });
    }
    Ok(Comparison {
        cases_checked: requests.len(),
        restart_required,
        changes,
    })
}
