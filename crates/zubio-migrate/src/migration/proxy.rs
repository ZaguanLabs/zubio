mod access;
mod admin_transport;
mod authorization_environment;
mod balancers;
mod body_limits;
mod charset;
mod client_ip;
mod early_redirect;
mod encoded_slashes;
mod environment;
mod error_responses;
mod host_redirects;
mod http_pool;
pub(super) use http_pool::Proof as HttpPoolProof;
mod https_redirects;
mod inactive_cgi;
mod inactive_content;
mod inactive_method_directories;
mod inactive_php;
mod inactive_representation;
mod logging;
mod markdown;
mod mime;
mod module_metadata;
mod names;
mod paths;
mod php;
mod protected_files;
mod protocols;
mod proxy_aliases;
mod read_only;
mod redirects;
mod request_headers;
mod response_headers;
mod retired_packages;
mod root_denial;
pub(super) use retired_packages::plan as retired_package_plan;
mod service;
mod shadowed_proxy;
mod shadowed_redirects;
mod site_charset;
mod sni;
mod ssi_metadata;
mod static_files;
mod tls_assets;
mod tls_lifecycle;
mod tls_security;
mod tuning;
mod tunnels;
mod url_local;
mod web_admin;
mod websocket;

use super::{Fallback, Issue, Selection};
use crate::{
    config::{self, Endpoint},
    discovery::{Disposition, Report, Rule, SourceKind},
};
use http::Uri;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

pub(super) struct Plan {
    pub scope: usize,
    pub cohort: String,
    pub certificate: Option<(PathBuf, PathBuf)>,
    pub chain_certificate: Option<PathBuf>,
    http_protocols: Option<protocols::Plan>,
    client_ip: Option<config::ClientIp>,
    client_ip_rules: BTreeSet<usize>,
    names: Vec<String>,
    origin: String,
    handler: HandlerPlan,
    access: config::Access,
    pub access_rules: BTreeSet<usize>,
    url_local: Option<url_local::Plan>,
    response_headers: Vec<config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
    pub file_rules: BTreeSet<usize>,
    redirects: Vec<redirects::Plan>,
    slash_rules: BTreeSet<usize>,
    body_limit: Option<body_limits::Plan>,
    request_headers: Option<request_headers::Plan>,
    environment: Option<environment::Plan>,
    charset: Option<charset::Plan>,
    site_charset: Option<site_charset::Plan>,
    mime: Option<mime::Plan>,
    ssi_metadata: Option<ssi_metadata::Plan>,
    tls_security: Option<tls_security::Plan>,
    encoded_slashes: Option<encoded_slashes::Plan>,
    native_error_rules: BTreeSet<usize>,
    error_documents: Vec<config::ErrorDocument>,
    error_document_rules: BTreeSet<usize>,
    location_header_rules: BTreeSet<usize>,
    protected_dir_guards: Vec<url_local::Guard>,
    well_known: Vec<String>,
    retired_packages: Option<retired_packages::Plan>,
    php: Vec<php::Plan>,
    php_application: Option<php::application::Plan>,
    proxies: Vec<paths::Plan>,
    proxy_aliases: Option<proxy_aliases::Plan>,
    web_admin: Option<web_admin::Plan>,
    admin_transport: Option<admin_transport::Plan>,
    header_limit: Option<tuning::HeaderLimitPlan>,
    proxy_tuning: Option<tuning::ProxyTuningPlan>,
    options_preflight: Option<tuning::OptionsPreflightPlan>,
    proxy_allowlist: Option<tuning::ProxyAllowlistPlan>,
    compression_rules: BTreeSet<usize>,
    internal_recursion_rules: BTreeSet<usize>,
    query_guards: Vec<config::QueryGuard>,
    private_metadata_rules: BTreeSet<usize>,
    private_metadata_headers: BTreeSet<String>,
    read_only: Option<read_only::Plan>,
    tunnels: tunnels::Map,
}

enum HandlerPlan {
    Absent,
    Denied,
    Proxy {
        endpoint: Endpoint,
        authority: String,
        authority_policy: config::ProxyAuthority,
        original: bool,
        fallback: bool,
        pool: config::Pool,
    },
    Static(Box<static_files::Plan>),
    Redirect(redirects::Plan),
}

pub(super) fn mapped_admin_transport_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    admin_transport::plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_read_only_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    read_only::plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}
pub(super) fn validate_admin_transport(
    plan: &Plan,
    limits: Option<&config::Limits>,
) -> Result<(), Issue> {
    let effective = limits.cloned().unwrap_or_default();
    if let Some(transport) = &plan.admin_transport {
        transport.validate(plan.scope, &effective)?;
    }
    if let Some(header_limit) = &plan.header_limit {
        header_limit.validate(plan.scope, &effective)?;
    }
    Ok(())
}

pub(super) fn mapped_header_limit_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::header_limit_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_proxy_tuning_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::proxy_tuning_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_options_preflight_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::options_preflight_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_proxy_allowlist_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::proxy_allowlist_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_compression_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::compression_rules(source, scope, ids, selection).unwrap_or_default()
}

pub(super) fn mapped_internal_recursion_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::internal_recursion_rules(source, scope, ids, selection).unwrap_or_default()
}

pub(super) fn mapped_error_document_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    error_responses::static_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_location_header_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::location_headers_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_v2_redirect_rules(
    source: &Report,
    _scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.redirect_policy.as_deref() != Some(redirects::V2_POLICY) {
        return BTreeSet::new();
    }
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            !redirects::supports(source, r) && redirects::apache_v2_target(source, r).is_some()
        })
        .map(|r| r.id)
        .collect()
}

pub(super) fn inactive_unused_static_proxy_tls_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.inactive_upstream_tls_policy.as_deref() != Some("zubio_unused_upstream_tls_v1")
        || source.source_kind != SourceKind::Apache
        || selection.files.is_none()
    {
        return BTreeSet::new();
    }
    // Verify every ProxyPass in scope targets plaintext http:// or ws:// (no https/wss upstream TLS).
    let has_tls_proxy = ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        name(source, r) == "proxypass"
            && args(source, r.id).get(1).is_some_and(|target| {
                target.starts_with("https://") || target.starts_with("wss://")
            })
    });
    if has_tls_proxy {
        return BTreeSet::new();
    }
    inactive_upstream_tls_declarations(source, scope, ids)
}

fn strip_static_overlays(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Vec<usize> {
    let loc_rules = mapped_location_header_rules(source, scope, ids, selection);
    let err_rules = mapped_error_document_rules(source, scope, ids, selection);
    let alias_v2 = selection
        .files
        .as_ref()
        .is_some_and(|f| f.alias_policy.as_deref() == Some(static_files::ALIAS_V2));
    ids.iter()
        .copied()
        .filter(|id| {
            !loc_rules.contains(id)
                && !err_rules.contains(id)
                && (!alias_v2
                    || !rule(source, *id).is_some_and(|r| {
                        matches!(
                            name(source, r).as_str(),
                            "proxypass"
                                | "proxypassreverse"
                                | "redirect"
                                | "redirectmatch"
                                | "redirectpermanent"
                                | "redirecttemp"
                        )
                    }))
        })
        .collect()
}

pub(super) fn mapped_standalone_balancer_metadata_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    web_admin::standalone_private_metadata(source, scope, ids, selection)
        .map(|(rules, _)| rules)
        .unwrap_or_default()
}

pub(super) fn mapped_websocket_location_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    tuning::websocket_location_plan(source, scope, ids, selection.websocket_policy.as_deref())
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_proxy_alias_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    proxy_aliases::plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_v2_response_header_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.response_header_policy.as_deref() != Some(response_headers::V2_POLICY) {
        return BTreeSet::new();
    }
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            !response_headers::supports(source, r)
                && response_headers::supports_v2(source, r)
                && (r.parent.is_none() || r.parent == Some(scope))
        })
        .map(|r| r.id)
        .collect()
}

pub(super) fn inactive_log_flag_rules(
    source: &Report,
    ids: &[usize],
    selection: &Selection,
    journal_logging: bool,
) -> BTreeSet<usize> {
    if selection.log_flag_policy.as_deref() != Some(tuning::LOG_URI_FLAGS_POLICY)
        || !journal_logging
    {
        return BTreeSet::new();
    }
    early_redirect::unconsumed_uri_flags(source, ids, journal_logging).unwrap_or_default()
}

pub(super) fn apply_default_body_limit(plan: &mut Plan, bytes: u64) {
    if plan.body_limit.is_none() {
        plan.body_limit = Some(body_limits::Plan {
            bytes,
            rules: BTreeSet::new(),
        });
    }
}

struct MergedUrlGuard {
    prefix: String,
    all_denied: bool,
    kind: &'static str,
    insensitive: bool,
    rules: BTreeSet<usize>,
}

impl Plan {
    fn merged_url_access(&self) -> Vec<MergedUrlGuard> {
        let mut merged: Vec<MergedUrlGuard> = Vec::new();
        if let Some(policy) = &self.url_local {
            for guard in &policy.guards {
                if let Some(existing) = merged.iter_mut().find(|g| {
                    g.prefix == guard.prefix
                        && g.all_denied == guard.all_denied
                        && g.kind == guard.kind
                        && g.insensitive == guard.insensitive
                }) {
                    existing.rules.extend(&guard.rules);
                } else {
                    merged.push(MergedUrlGuard {
                        prefix: guard.prefix.clone(),
                        all_denied: guard.all_denied,
                        kind: guard.kind,
                        insensitive: guard.insensitive,
                        rules: guard.rules.clone(),
                    });
                }
            }
        }
        if let Some(application) = &self.php_application {
            for guard in &application.guards {
                if let Some(existing) = merged.iter_mut().find(|g| {
                    g.prefix == guard.prefix
                        && g.all_denied
                        && g.kind == guard.kind
                        && g.insensitive == guard.insensitive
                }) {
                    existing.rules.insert(guard.rule);
                } else {
                    merged.push(MergedUrlGuard {
                        prefix: guard.prefix.clone(),
                        all_denied: true,
                        kind: guard.kind,
                        insensitive: guard.insensitive,
                        rules: BTreeSet::from([guard.rule]),
                    });
                }
            }
        }
        if let HandlerPlan::Static(files) = &self.handler
            && let Some(policy) = &files.access_files
        {
            for guard in &policy.url_guards {
                if let Some(existing) = merged.iter_mut().find(|g| {
                    g.prefix == guard.prefix
                        && g.all_denied == guard.all_denied
                        && g.kind == guard.kind
                        && g.insensitive == guard.insensitive
                }) {
                    existing.rules.extend(&guard.rules);
                } else {
                    merged.push(MergedUrlGuard {
                        prefix: guard.prefix.clone(),
                        all_denied: guard.all_denied,
                        kind: guard.kind,
                        insensitive: guard.insensitive,
                        rules: guard.rules.clone(),
                    });
                }
            }
        }
        for guard in &self.protected_dir_guards {
            if let Some(existing) = merged.iter_mut().find(|g| {
                g.prefix == guard.prefix
                    && g.all_denied == guard.all_denied
                    && g.kind == guard.kind
                    && g.insensitive == guard.insensitive
            }) {
                existing.rules.extend(&guard.rules);
            } else {
                merged.push(MergedUrlGuard {
                    prefix: guard.prefix.clone(),
                    all_denied: guard.all_denied,
                    kind: guard.kind,
                    insensitive: guard.insensitive,
                    rules: guard.rules.clone(),
                });
            }
        }
        merged
    }
    fn route_count(&self) -> usize {
        self.root_count()
            + self.redirects.len()
            + self.php.len()
            + self.proxies.len()
            + self.proxy_aliases.as_ref().map_or(0, |p| p.mounts.len())
            + self.web_admin.as_ref().map_or(0, |p| p.routes.len())
            + match &self.handler {
                HandlerPlan::Static(files) => {
                    files.aliases.len()
                        + files
                            .access_files
                            .as_ref()
                            .map_or(0, |p| p.directories.len())
                }
                _ => 0,
            }
    }
    fn root_count(&self) -> usize {
        usize::from(!matches!(self.handler, HandlerPlan::Absent))
    }
    pub(super) fn generated(&self, index: usize, rule: usize) -> Vec<String> {
        let mut result = Vec::new();
        if self
            .php_application
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule))
        {
            result.push(format!("sites[{index}].routes[0].handler"));
        }
        for (guard_index, guard) in self.merged_url_access().iter().enumerate() {
            if guard.rules.contains(&rule) {
                result.push(format!("sites[{index}].url_access[{guard_index}]"));
            }
        }
        if let Some(policy) = &self.read_only
            && policy.rules.contains(&rule)
        {
            result.push(format!(
                "sites[{index}].{}",
                if rule == policy.error_rule {
                    "local_errors"
                } else {
                    "read_only"
                }
            ));
        }
        if let Some(packages) = &self.retired_packages {
            for (offset, id) in packages.aliases.keys().enumerate() {
                if *id == rule {
                    // Retirement routes are emitted last, after every application route.
                    let base = self.route_count();
                    result.push(format!("sites[{index}].routes[{}].handler", base + offset));
                }
            }
        }
        if let Some(policy) = &self.site_charset
            && policy.rules.contains(&rule)
        {
            result.push(if policy.label.is_some() {
                format!("sites[{index}].default_charset")
            } else {
                format!("sites[{index}]")
            });
        }
        if self
            .encoded_slashes
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule))
        {
            result.push(format!("sites[{index}].preserve_encoded_slashes"));
        }
        if self
            .header_limit
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule))
        {
            result.push("limits.header_bytes".into());
        }
        if let Some(tuning) = &self.proxy_tuning
            && tuning.rules.contains(&rule)
        {
            result.push(if tuning.keepalive_rules.contains(&rule) {
                format!("sites[{index}].limits.http1_keepalive_requests")
            } else {
                format!("sites[{index}]")
            });
        }
        if self
            .options_preflight
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule))
        {
            result.push(format!("sites[{index}].routes[0].handler"));
        }
        if let Some(allowlist) = &self.proxy_allowlist
            && allowlist.rules.contains(&rule)
        {
            result.push(if allowlist.body_rules.contains(&rule) {
                format!("sites[{index}].limits.body_bytes")
            } else {
                format!("sites[{index}]")
            });
        }
        if self.compression_rules.contains(&rule) || self.internal_recursion_rules.contains(&rule) {
            result.push(format!("sites[{index}]"));
        }
        if self.private_metadata_rules.contains(&rule) {
            result.push(format!("sites[{index}].response_headers"));
        }
        if let Some(field) = self.tls_security.as_ref().and_then(|p| p.fields.get(&rule)) {
            result.push(format!("sites[{index}].tls.crypto.{field}"));
        }
        if self.native_error_rules.contains(&rule) {
            // Built-in error handling belongs to the selected site; no custom
            // ErrorDocument route or fictitious native schema field is emitted.
            result.push(format!("sites[{index}]"));
        }
        if self.error_document_rules.contains(&rule) {
            result.push(format!("sites[{index}].error_documents"));
        }
        if self.location_header_rules.contains(&rule) {
            result.push(format!("sites[{index}]"));
        }
        if self.ssi_metadata.as_ref().is_some_and(|p| p.rule == rule) {
            result.push(format!(
                "sites[{index}].routes[0].handler.omit_etag_extensions"
            ));
        }
        if self
            .http_protocols
            .as_ref()
            .is_some_and(|p| p.rules.contains(&rule))
        {
            result.push(if self.certificate.is_some() {
                format!("sites[{index}].tls.http_protocols")
            } else {
                format!("sites[{index}]")
            });
        }
        if self.mime.as_ref().is_some_and(|m| m.rules.contains(&rule)) {
            result.push(format!("sites[{index}].routes[0].handler.mime_table"));
        }
        if let Some(charset) = &self.charset
            && charset.rules.contains(&rule)
        {
            result.push(if charset.label.is_some() {
                format!("sites[{index}].routes[0].handler.default_charset")
            } else {
                format!("sites[{index}].routes[0].handler")
            });
        }
        if self
            .environment
            .as_ref()
            .is_some_and(|env| env.rules.contains(&rule))
        {
            // This exact reference selects the emitted upstream/pool. The
            // environment is not passed as headers or application variables.
            result.push(format!("sites[{index}].routes[0].handler.upstream"));
        }
        if let Some(headers) = &self.request_headers {
            if headers.derived_rules.contains(&rule) {
                result.push(format!(
                    "sites[{index}].routes[0].handler{}",
                    if headers.client_ip_header.is_some() {
                        ".client_ip_header"
                    } else {
                        ""
                    }
                ));
            }
            if headers.host_rules.contains(&rule) {
                result.push(format!("sites[{index}].routes[0].handler.upstream"));
                result.push(format!("sites[{index}].routes[0].handler.authority_policy"));
            }
            if headers.forwarded_host_rules.contains(&rule) {
                result.push(format!("sites[{index}].public_origin"));
                result.push(format!("sites[{index}].routes[0].handler.authority_policy"));
            }
            if headers.proto_rules.contains(&rule) {
                result.push(format!("sites[{index}].routes[0].handler"));
            }
            if headers.port_rules.contains(&rule) {
                result.push(format!(
                    "sites[{index}].routes[0].handler.forwarded_port_header"
                ));
            }
        }
        if self
            .body_limit
            .as_ref()
            .is_some_and(|body| body.rules.contains(&rule))
        {
            result.push(format!("sites[{index}].limits.body_bytes"));
        }
        if self.slash_rules.contains(&rule) {
            result.push(format!("sites[{index}].merge_slashes"));
        }
        let root = format!("sites[{index}].routes[0]");
        let auth_rule =
            matches!(&self.handler, HandlerPlan::Static(files) if files.auth_rules.contains(&rule));
        let cgi_rule =
            matches!(&self.handler, HandlerPlan::Static(files) if files.cgi_rules.contains(&rule));
        let protected_directory_rule = matches!(&self.handler,HandlerPlan::Static(files) if files.protected_directory_rules.contains(&rule));
        let binary_fallback_rule = matches!(&self.handler,HandlerPlan::Static(files) if files.binary_fallback_rules.contains(&rule));
        let disabled_ssi_rule = matches!(&self.handler,HandlerPlan::Static(files) if files.disabled_ssi_rules.contains(&rule));
        let separator_rule = matches!(&self.handler,HandlerPlan::Static(files) if files.separator_rules.contains(&rule));
        if separator_rule {
            result.push(format!("sites[{index}].preserve_encoded_slashes"));
        }
        if disabled_ssi_rule {
            result.push(format!("{root}.handler.representation"));
        }
        if binary_fallback_rule {
            result.push(format!("{root}.handler.representation.default_type"));
        }
        if protected_directory_rule {
            result.push(format!("sites[{index}]"));
        }
        if cgi_rule {
            result.push(format!("{root}.handler.representation.deny_cgi_sources"));
        }
        if auth_rule {
            result.push(format!("sites[{index}].basic_auth"));
        }
        if self.client_ip_rules.contains(&rule) {
            result.push(format!("sites[{index}].client_ip"));
        }
        if self.root_count() != 0 && self.access_rules.contains(&rule) {
            result.push(format!("{root}.access"));
        }
        if self.root_count() != 0 && self.header_rules.contains(&rule) {
            result.push(format!("{root}.response_headers"));
        }
        if self.file_rules.contains(&rule)
            && !auth_rule
            && !cgi_rule
            && !protected_directory_rule
            && !binary_fallback_rule
            && !disabled_ssi_rule
            && !separator_rule
            || matches!(&self.handler, HandlerPlan::Redirect(plan) if plan.rules.contains(&rule))
        {
            result.push(format!("{root}.handler"));
        }
        if let HandlerPlan::Static(files) = &self.handler
            && let Some(policy) = &files.access_files
        {
            for route in 1..=policy.directories.len() {
                if self.file_rules.contains(&rule) && !auth_rule && !protected_directory_rule {
                    result.push(format!("sites[{index}].routes[{route}].handler"));
                }
                if self.header_rules.contains(&rule) {
                    result.push(format!("sites[{index}].routes[{route}].response_headers"));
                }
            }
        }
        if let HandlerPlan::Static(files) = &self.handler {
            for (route, mount) in files.aliases.iter().enumerate() {
                let base = format!(
                    "sites[{index}].routes[{}]",
                    route
                        + self.root_count()
                        + self.redirects.len()
                        + self.php.len()
                        + self.proxies.len()
                );
                if mount.rules.contains(&rule) {
                    result.push(format!("{base}.handler"));
                }
                if mount.header_rules.contains(&rule) {
                    result.push(format!("{base}.response_headers"));
                }
            }
        }
        for (route, plan) in self.redirects.iter().enumerate() {
            if !plan.rules.contains(&rule) && !plan.header_rules.contains(&rule) {
                continue;
            }
            let base = format!("sites[{index}].routes[{}]", route + self.root_count());
            if plan.rules.contains(&rule) {
                result.push(format!("{base}.handler"));
                if !plan.hosts.is_empty() {
                    result.push(format!("{base}.hosts"));
                }
            }
            if plan.header_rules.contains(&rule) {
                result.push(format!("{base}.response_headers"));
            }
        }
        for (route, plan) in self.php.iter().enumerate() {
            let base = format!(
                "sites[{index}].routes[{}]",
                route + self.redirects.len() + self.root_count()
            );
            if plan.rules.contains(&rule) {
                result.push(format!("{base}.handler"));
            }
            if plan.header_rules.contains(&rule) {
                result.push(format!("{base}.response_headers"));
            }
            if plan.access_rules.contains(&rule) {
                result.push(format!("{base}.access"));
            }
        }
        for (route, plan) in self.proxies.iter().enumerate() {
            let base = format!(
                "sites[{index}].routes[{}]",
                route + self.root_count() + self.redirects.len() + self.php.len()
            );
            if plan.rules.contains(&rule) {
                result.push(format!("{base}.handler"));
            }
            if plan.header_rules.contains(&rule) {
                result.push(format!("{base}.response_headers"));
            }
            if plan.access_rules.contains(&rule) {
                result.push(format!("{base}.access"));
            }
        }
        if let Some(aliases) = &self.proxy_aliases {
            for (route, mount) in aliases.mounts.iter().enumerate() {
                let base = format!(
                    "sites[{index}].routes[{}]",
                    route
                        + self.root_count()
                        + self.redirects.len()
                        + self.php.len()
                        + self.proxies.len()
                );
                if mount.rules.contains(&rule) {
                    result.push(format!("{base}.handler"));
                }
                if mount.header_rules.contains(&rule) {
                    result.push(format!("{base}.response_headers"));
                }
            }
        }
        if let Some(transport) = &self.admin_transport
            && transport.rules.contains(&rule)
        {
            result.push(if transport.keepalive_rules.contains(&rule) {
                format!("sites[{index}].limits.http1_keepalive_requests")
            } else {
                format!("sites[{index}]")
            });
        }
        if let Some(admin) = &self.web_admin {
            if admin.private_rules.contains(&rule) {
                result.push(format!("sites[{index}].response_headers"));
            }
            let base = self.route_count() - admin.routes.len();
            for (offset, route) in admin.routes.iter().enumerate() {
                if route.rules.contains(&rule) {
                    result.push(format!("sites[{index}].routes[{}].handler", base + offset));
                }
                if route.access_rules.contains(&rule) {
                    result.push(format!("sites[{index}].routes[{}].access", base + offset));
                }
            }
        }
        if self.php_application.is_some() {
            for generated in &mut result {
                *generated = generated.replace(
                    ".routes[0].handler.representation",
                    ".routes[0].handler.static_fallback.representation",
                );
            }
        }
        if result.is_empty() {
            result.push(format!("sites[{index}]"));
        }
        result
    }

    pub(super) fn redirect_count(&self) -> usize {
        self.redirects.len() + usize::from(matches!(self.handler, HandlerPlan::Redirect(_)))
    }
    pub(super) fn php_count(&self) -> usize {
        self.php.len()
    }

    pub(super) fn php_application_count(&self) -> usize {
        self.php_application.as_ref().map_or(0, |p| p.names.len())
    }
    pub(super) fn alias_count(&self) -> usize {
        match &self.handler {
            HandlerPlan::Static(files) => files.aliases.len(),
            _ => 0,
        }
    }
    pub(super) fn access_evaluations(&self, site: usize) -> Vec<super::AccessEvaluation> {
        let mut rows = match &self.handler {
            HandlerPlan::Static(files) => files
                .access_files
                .as_ref()
                .map_or_else(Vec::new, |policy| policy.evaluations(self.scope, site)),
            _ => vec![],
        };
        if self.php_application.is_some() {
            for row in &mut rows {
                if row.code == "S_ACCESS_FILE_METADATA" {
                    for generated in &mut row.generated {
                        *generated =
                            generated.replace(".handler.index", ".handler.static_fallback.index");
                    }
                }
            }
        }
        rows
    }
    pub(super) fn access_rule_count(&self) -> usize {
        match &self.handler {
            HandlerPlan::Static(files) => files.access_files.as_ref().map_or(0, |p| p.rule_count()),
            _ => 0,
        }
    }
    pub(super) fn mime_entries(&self, shared_static_mime: bool) -> usize {
        let inline_len = |m: &BTreeMap<String, String>| {
            if shared_static_mime && static_files::shared_mime_table_name(m).is_some() {
                0
            } else {
                m.len()
            }
        };
        let proxy_alias_mimes: usize = self.proxy_aliases.as_ref().map_or(0, |p| {
            p.mounts
                .iter()
                .map(|m| inline_len(&m.files.mime_types))
                .sum()
        });
        let static_mimes = match &self.handler {
            HandlerPlan::Static(files) => inline_len(&files.mime_types)
                .saturating_mul(
                    1 + files
                        .access_files
                        .as_ref()
                        .map_or(0, |p| p.directories.len()),
                )
                .saturating_add(
                    files
                        .aliases
                        .iter()
                        .map(|mount| inline_len(&mount.files.mime_types))
                        .sum(),
                ),
            _ => 0,
        };
        static_mimes.saturating_add(proxy_alias_mimes)
    }
    pub(super) fn shared_mime_tables(
        &self,
        shared_static_mime: bool,
    ) -> Vec<(String, std::sync::Arc<BTreeMap<String, String>>)> {
        let mut out = Vec::new();
        if let Some(m) = &self.mime {
            out.push((m.name.clone(), m.types.clone()));
        }
        if !shared_static_mime {
            return out;
        }
        let mut push_static = |m: &BTreeMap<String, String>| {
            if let Some(name) = static_files::shared_mime_table_name(m)
                && !out.iter().any(|(existing, _)| existing == &name)
            {
                out.push((name, std::sync::Arc::new(m.clone())));
            }
        };
        if let Some(pa) = &self.proxy_aliases {
            for mount in &pa.mounts {
                push_static(&mount.files.mime_types);
            }
        }
        if let HandlerPlan::Static(files) = &self.handler {
            push_static(&files.mime_types);
            for mount in &files.aliases {
                push_static(&mount.files.mime_types);
            }
        }
        out
    }
}

fn args(source: &Report, id: usize) -> &[String] {
    id.checked_sub(1)
        .and_then(|i| source.captured.get(i))
        .filter(|c| c.id == id)
        .map_or(&[], |c| c.arguments.as_slice())
}
fn rule(source: &Report, id: usize) -> Option<&Rule> {
    id.checked_sub(1)
        .and_then(|i| source.rules.get(i))
        .filter(|r| r.id == id)
}
fn name(source: &Report, rule: &Rule) -> String {
    if source.source_kind == SourceKind::Apache {
        rule.directive.to_ascii_lowercase()
    } else {
        source
            .captured
            .get(rule.id.saturating_sub(1))
            .filter(|c| c.id == rule.id)
            .map_or_else(|| rule.directive.clone(), |c| c.directive.clone())
    }
}
fn parent_name(source: &Report, r: &Rule) -> Option<String> {
    r.parent
        .and_then(|id| rule(source, id))
        .map(|r| name(source, r))
}

pub(super) fn compiled_module(source: &Report, r: &Rule) -> bool {
    module_metadata::supports(source, r)
}

pub(super) fn journal_logging(source: &Report, r: &Rule) -> bool {
    logging::supports(source, r)
}

pub(super) fn native_service(source: &Report, r: &Rule) -> bool {
    service::supports(source, r)
}

pub(super) fn native_sni_rule(source: &Report) -> Option<usize> {
    sni::rule(source)
}

pub(super) use protocols::{Contract as HttpProtocolContract, supports as http_protocol_rule};

pub(super) use tls_lifecycle::{Plan as TlsLifecycle, plan as tls_lifecycle};

pub(super) fn protected_file_rules(source: &Report) -> BTreeSet<usize> {
    protected_files::rules(source)
}

pub(super) fn evaluate(source: &Report, r: &Rule) -> (Disposition, &'static str, &'static str) {
    if matches!(
        r.code,
        "S_MODULE_TRUE" | "S_MODULE_FALSE" | "S_DIRECTIVE_TRUE" | "S_DIRECTIVE_FALSE"
    ) {
        return (Disposition::Supported, r.code, r.reason);
    }
    if service::trace_disabled(source, r) {
        return (
            Disposition::Supported,
            "S_NATIVE_METHOD_POLICY",
            "literal TraceEnable Off is enforced by mandatory shared native TRACE rejection before authentication, body buffering and upstream dispatch; case variants are rejected too and source error formatting may differ",
        );
    }
    if matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE") && php::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PHP_SUBSET",
            "explicit PHP entry or known CGI parameter symbol; exact mapping, inherited arrays, approved scripts, safe parameter policy and native preflight remain required",
        );
    }
    if matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && https_redirects::canonical_setting(source, r)
    {
        return (
            Disposition::Supported,
            "S_CANONICAL_NAME_POLICY",
            "literal canonical-name preference; handler authority, parameter and filesystem representation checks remain mandatory",
        );
    }
    if matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        && (websocket::supports(source, r)
            || https_redirects::supports(source, r)
            || host_redirects::supports(source, r))
    {
        return (
            Disposition::Supported,
            "S_REWRITE_COMPONENT",
            "recognized bounded native rewrite component; explicit contract, complete condition sequence, phase and target checks remain required",
        );
    }
    if !matches!(r.code, "R_BEHAVIOR" | "I_INCLUDE" | "E_UNSUPPORTED") {
        return (Disposition::Blocking, r.code, r.reason);
    }
    if r.code == "I_INCLUDE" {
        return (
            Disposition::Supported,
            "S_INCLUDE",
            "literal include expansion retains occurrence order and caller scope",
        );
    }
    if access::supports(source, r) {
        return (
            Disposition::Supported,
            "S_ACCESS_SUBSET",
            "literal source address policy; effective context, inheritance, ordered decisions and native network budgets are checked before output",
        );
    }
    if client_ip::supports(source, r) {
        return (
            Disposition::Supported,
            "S_REMOTEIP_SUBSET",
            "literal trusted-proxy identity policy; source-bound network assets and explicit native policy are required before output",
        );
    }
    if paths::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PROXY_PATH_SUBSET",
            "literal proxy path or reverse mapping; explicit path policy, ordering, private targets and complete context checks remain mandatory",
        );
    }
    if balancers::supports(source, r) {
        return (
            Disposition::Supported,
            "S_BALANCER_SUBSET",
            "literal local balancer declaration; explicit native scheduling, complete member/health options and source scope checks are required before output",
        );
    }
    if response_headers::supports(source, r) {
        return (
            Disposition::Supported,
            "S_RESPONSE_HEADERS",
            "literal response-header policy; table semantics, status selection, inheritance and native budgets are checked before output",
        );
    }
    if markdown::supports(source, r) {
        return (
            Disposition::Supported,
            "S_MARKDOWN_SUBSET",
            "literal Markdown handler/template declaration; explicit bounded CommonMark replacement or proven whole-root filesystem inactivity is required, with Discount output and application differences independently qualified",
        );
    }
    if charset::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PROXY_CHARSET_COMPONENT",
            "literal default charset; explicit root HTTP proxy contract and effective scope checks are required; MIME fallback and all other representation policy remain independent",
        );
    }
    if static_files::supports(source, r) {
        return (
            Disposition::Supported,
            "S_STATIC_SUBSET",
            "literal static-file declaration; root mapping, MIME/index inheritance, override/symlink policy and effective site checks are required before output",
        );
    }
    if environment::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PROXY_ENV_COMPONENT",
            "presence-based proxy transport flag; explicit root HTTP environment contract, complete flag combination and bounded native streaming/pool replacement require qualification",
        );
    }
    if request_headers::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PROXY_IDENTITY_COMPONENT",
            "literal Host/forwarding identity header; the selected root HTTP identity contract, complete field combination and matching public origin are required; fixed Host needs its own opt-in and client aliases are discarded before native reconstruction",
        );
    }
    if body_limits::supports(source, r) {
        return (
            Disposition::Supported,
            "S_BODY_LIMIT_COMPONENT",
            "literal request-body limit; explicit finite effective site admission contract, context/inheritance checks and native global budget are required; early rejection and error metadata may differ",
        );
    }
    if redirects::supports(source, r) {
        return (
            Disposition::Supported,
            "S_REDIRECT_SUBSET",
            "literal redirect or location; target/query behavior, early-response phases and effective route order require complete site checks",
        );
    }
    let a = args(source, r.id);
    let n = name(source, r);
    let p = parent_name(source, r);
    let apache_scope = r.parent.is_none() || p.as_deref() == Some("virtualhost");
    let nginx_scope = matches!(p.as_deref(), Some("http" | "server" | "location"));
    let supported = match (source.source_kind, n.as_str(), r.block) {
        (SourceKind::Apache, "virtualhost", true) => r.parent.is_none() && a.len() == 1,
        (SourceKind::Nginx, "http" | "events", true) => r.parent.is_none() && a.is_empty(),
        (SourceKind::Nginx, "server", true) => p.as_deref() == Some("http") && a.is_empty(),
        (SourceKind::Nginx, "location", true) => p.as_deref() == Some("server") && a == ["/"],
        (SourceKind::Apache, "listen", false) => {
            r.parent.is_none() && apache_listen_key(a).is_some()
        }
        (SourceKind::Apache, "serverroot", false) => r.parent.is_none() && a.len() == 1,
        (SourceKind::Apache, "servername", false) => apache_scope && a.len() == 1,
        (SourceKind::Apache, "serveralias", false) => {
            p.as_deref() == Some("virtualhost") && !a.is_empty()
        }
        (SourceKind::Apache, "proxyrequests", false) => {
            apache_scope && a.len() == 1 && a[0].eq_ignore_ascii_case("off")
        }
        (SourceKind::Apache, "proxypreservehost", false) => {
            apache_scope
                && a.len() == 1
                && matches!(a[0].to_ascii_lowercase().as_str(), "on" | "off")
        }
        (SourceKind::Apache, "proxypass", false) => {
            p.as_deref() == Some("virtualhost")
                && (2..=3).contains(&a.len())
                && a[0] == "/"
                && apache_reuse(a).is_some()
        }
        (SourceKind::Apache, "sslengine", false) => {
            apache_scope
                && a.len() == 1
                && matches!(a[0].to_ascii_lowercase().as_str(), "on" | "off")
        }
        (
            SourceKind::Apache,
            "sslcertificatefile" | "sslcertificatekeyfile" | "sslcertificatechainfile",
            false,
        ) => apache_scope && a.len() == 1,
        (SourceKind::Nginx, "listen", false) => {
            p.as_deref() == Some("server")
                && (1..=3).contains(&a.len())
                && a.iter()
                    .skip(1)
                    .all(|v| matches!(v.as_str(), "ssl" | "default_server"))
                && a.iter().skip(1).collect::<BTreeSet<_>>().len() == a.len() - 1
        }
        (SourceKind::Nginx, "server_name", false) => {
            p.as_deref() == Some("server") && !a.is_empty()
        }
        (SourceKind::Nginx, "proxy_pass", false) => {
            p.as_deref() == Some("location") && a.len() == 1
        }
        (SourceKind::Nginx, "proxy_http_version", false) => nginx_scope && a == ["1.1"],
        (
            SourceKind::Nginx,
            "proxy_buffering"
            | "proxy_request_buffering"
            | "proxy_next_upstream"
            | "proxy_redirect",
            false,
        ) => nginx_scope && a == ["off"],
        (SourceKind::Nginx, "proxy_set_header", false) => {
            nginx_scope
                && a.len() == 2
                && (a[0].eq_ignore_ascii_case("host") && config::valid_authority(&a[1])
                    || a[0].eq_ignore_ascii_case("connection")
                        && a[1].eq_ignore_ascii_case("close"))
        }
        (SourceKind::Nginx, "ssl_certificate" | "ssl_certificate_key", false) => {
            matches!(p.as_deref(), Some("http" | "server")) && a.len() == 1
        }
        (SourceKind::Nginx, "worker_processes", false) => {
            r.parent.is_none()
                && a.len() == 1
                && (a[0] == "auto" || a[0].parse::<u16>().is_ok_and(|n| n > 0))
        }
        (SourceKind::Nginx, "worker_connections", false) => {
            p.as_deref() == Some("events")
                && a.len() == 1
                && a[0].parse::<u32>().is_ok_and(|n| n > 0)
        }
        _ => false,
    };
    if supported {
        (
            Disposition::Supported,
            "S_PROXY_SUBSET",
            "known fixed-root proxy declaration or explicit operational policy replaced by the selected bounded frontend profile; effective-site checks still apply",
        )
    } else {
        (
            Disposition::Blocking,
            "E_UNMAPPED_RULE",
            "directive, arguments or context has no qualified mapping in the fixed-root HTTP proxy subset",
        )
    }
}

fn issue(scope: usize, rule: Option<usize>, code: &'static str, reason: &'static str) -> Issue {
    Issue {
        code,
        scope: Some(scope),
        rule,
        reason,
    }
}

fn scalar<'a>(
    source: &'a Report,
    scope: usize,
    ids: &[usize],
    key: &str,
    levels: &[Option<usize>],
) -> Result<Option<&'a Rule>, Issue> {
    let mut effective = None;
    for level in levels {
        let mut found = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == *level && name(source, r) == key);
        if let Some(r) = found.next() {
            if found.next().is_some() {
                return Err(issue(
                    scope,
                    Some(r.id),
                    "E_DUPLICATE_POLICY",
                    "repeated scalar policy at one scope is not resolved by guessing precedence",
                ));
            }
            effective = Some(r);
        }
    }
    Ok(effective)
}

fn scalar_identical<'a>(
    source: &'a Report,
    scope: usize,
    ids: &[usize],
    key: &str,
    levels: &[Option<usize>],
) -> Result<Option<&'a Rule>, Issue> {
    let mut effective = None;
    for level in levels {
        let mut found = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == *level && name(source, r) == key);
        if let Some(first) = found.next() {
            let first_args = args(source, first.id);
            for duplicate in found {
                let dup_args = args(source, duplicate.id);
                let identical = first_args.len() == dup_args.len()
                    && first_args
                        .iter()
                        .zip(dup_args)
                        .all(|(a, b)| a.eq_ignore_ascii_case(b));
                if !identical {
                    return Err(issue(
                        scope,
                        Some(first.id),
                        "E_DUPLICATE_POLICY",
                        "repeated scalar policy at one scope is not resolved by guessing precedence",
                    ));
                }
            }
            effective = Some(first);
        }
    }
    Ok(effective)
}

fn value<'a>(source: &'a Report, r: Option<&Rule>) -> Option<&'a str> {
    r.and_then(|r| args(source, r.id).first().map(String::as_str))
}

pub(super) fn names(source: &Report, scope: usize) -> Result<Vec<String>, Issue> {
    names::literal(source, scope)
}

pub(super) fn ownership_issues(
    source: &Report,
    scopes: &[usize],
    ordered: &BTreeSet<usize>,
) -> Vec<Issue> {
    names::ownership(source, scopes, ordered)
}

pub(super) fn mapped_tls_security_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    let tls = scalar(source, scope, ids, "sslengine", &[None, Some(scope)])
        .ok()
        .flatten()
        .and_then(|r| args(source, r.id).first())
        .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    tls_security::plan(
        source,
        scope,
        ids,
        selection.tls_security_policy.as_deref(),
        tls,
    )
    .ok()
    .flatten()
    .map(|p| p.fields.into_keys().collect())
    .unwrap_or_default()
}

/// Qualify uniform defaults independently of the selected content handler.
pub(super) fn mapped_site_charset_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    site_charset::plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn mapped_web_admin_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    let Ok(Some(mut admin)) = web_admin::plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !admin.rules.contains(id) && !admin.private_rules.contains(id))
        .collect();
    let Ok(proxies) = paths::plan(
        source,
        scope,
        &content,
        selection.balancer_policy.as_deref(),
        selection.websocket_policy.as_deref(),
        selection.proxy_reverse_policy.as_deref(),
    ) else {
        return BTreeSet::new();
    };
    if admin.bind(source, scope, &content, &proxies).is_err() {
        return BTreeSet::new();
    }
    admin.rules.extend(admin.private_rules);
    admin.rules
}

/// Active per-owner mapping requires the full unchanged root proxy proof.
pub(super) fn mapped_encoded_slash_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    encoded_slashes::plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

/// Resolve only literal source address cohorts; no DNS or activation inference.
pub(super) fn ownership_address(source: &Report, scope: usize) -> Option<String> {
    let site = rule(source, scope)?;
    if !matches!(site.code, "R_BEHAVIOR" | "R_APACHE_SECTION_SUFFIX") {
        return None;
    }
    match source.source_kind {
        SourceKind::Apache => apache_address(source, scope).ok(),
        SourceKind::Nginx => {
            let http = rule(source, site.parent?)?;
            if http.directive != "http" || http.parent.is_some() {
                return None;
            }
            let mut declarations = source
                .rules
                .iter()
                .filter(|r| r.parent == Some(scope) && name(source, r) == "listen");
            let listen = declarations.next()?;
            let values = args(source, listen.id);
            if declarations.next().is_some()
                || listen.code != "R_BEHAVIOR"
                || !(1..=3).contains(&values.len())
                || values
                    .iter()
                    .skip(1)
                    .any(|v| !matches!(v.as_str(), "ssl" | "default_server"))
                || values.iter().skip(1).collect::<BTreeSet<_>>().len() != values.len() - 1
            {
                return None;
            }
            listen_key(values.first()?)
        }
    }
}

fn apache_address(source: &Report, scope: usize) -> Result<String, Issue> {
    let fail = |reason| issue(scope, Some(scope), "E_SOURCE_LISTENER", reason);
    let site = rule(source, scope).ok_or_else(|| fail("missing source VirtualHost"))?;
    let values = args(source, scope);
    values
        .first()
        .filter(|_| values.len() == 1)
        .and_then(|v| virtual_host_key(v))
        .filter(|_| {
            site.parent.is_none() && matches!(site.code, "R_BEHAVIOR" | "R_APACHE_SECTION_SUFFIX")
        })
        .ok_or_else(|| fail("require one unconditional top-level literal VirtualHost address/port"))
}

fn virtual_host_key(value: &str) -> Option<String> {
    // A port-only Listen is valid; a VirtualHost requires an address too.
    let (host, port) = value.rsplit_once(':')?;
    if host.eq_ignore_ascii_case("_default_") {
        listen_key(&format!("*:{port}"))
    } else {
        listen_key(value)
    }
}

fn apache_listener(source: &Report, scope: usize) -> Result<(String, String), Issue> {
    let address = apache_address(source, scope)?;
    let fail = |reason| issue(scope, Some(scope), "E_SOURCE_LISTENER", reason);
    if rule(source, scope).is_none_or(|site| site.code != "R_BEHAVIOR") {
        return Err(fail(
            "legacy source section requires separate review before listener conversion",
        ));
    }
    let mut matching = source
        .rules
        .iter()
        .filter(|r| r.parent.is_none() && name(source, r) == "listen")
        .filter(|r| {
            args(source, r.id)
                .first()
                .and_then(|v| listen_key(v))
                .is_some_and(|listen| {
                    listen.rsplit(':').next() == address.rsplit(':').next()
                        && (listen.starts_with("*:")
                            || address.starts_with("*:")
                            || listen == address)
                })
        });
    let declaration = matching.next().filter(|_| matching.next().is_none())
        .ok_or_else(|| fail("source VirtualHost must resolve to exactly one unconditional literal Listen cohort"))?;
    let listen = apache_listen_key(args(source, declaration.id))
        .filter(|_| declaration.code == "R_BEHAVIOR")
        .ok_or_else(|| {
            fail("selected Listen requires an unconditional literal HTTP or HTTPS declaration")
        })?;
    Ok((listen, address))
}

pub(super) fn mapped_static_cgi_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .and_then(|(files, content)| {
                static_files::cgi_rules(source, scope, &content, &files).ok()
            })
            .unwrap_or_default();
    }
    let Some(files) = selection.files.as_ref() else {
        return BTreeSet::new();
    };
    let Ok(protected) = static_files::protected_directory_rules(source, scope, ids, files) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !protected.contains(id))
        .collect();
    static_files::cgi_rules(source, scope, &content, files).unwrap_or_default()
}

pub(super) fn mapped_static_protected_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .and_then(|(files, content)| {
                static_files::protected_directory_rules(source, scope, &content, &files).ok()
            })
            .unwrap_or_default();
    }
    selection
        .files
        .as_ref()
        .and_then(|files| static_files::protected_directory_rules(source, scope, ids, files).ok())
        .unwrap_or_default()
}

pub(super) fn mapped_static_php_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return BTreeSet::new();
    }
    selection
        .files
        .as_ref()
        .and_then(|files| static_files::retired_php_rules(source, scope, ids, files).ok())
        .unwrap_or_default()
}

pub(super) fn mapped_php_application_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    let mut files = selection.files.clone();
    php::application::plan(source, scope, ids, selection.php.as_ref(), files.as_mut())
        .ok()
        .flatten()
        .map(|p| p.rules)
        .unwrap_or_default()
}

pub(super) fn php_application_policy() -> &'static str {
    php::application::POLICY
}

/// A metadata-only view after the complete explicit application handler proof.
/// Its CGI captures stay active on PHP and never enter static env inactivity.
fn application_file_view(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Option<(super::StaticDeployment, Vec<usize>)> {
    if selection.php.as_ref()?.parameter_policy != php::application::POLICY {
        return None;
    }
    let mut files = selection.files.clone()?;
    let protected = protected_files::rules(source);
    let loc_rules = mapped_location_header_rules(source, scope, ids, selection);
    let err_rules = mapped_error_document_rules(source, scope, ids, selection);
    let url_view: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !loc_rules.contains(id))
        .collect();
    let url = match selection.url_local_policy.as_deref() {
        None => None,
        Some("zubio_php_url_local_v1") => {
            Some(url_local::static_plan(source, scope, &url_view).ok()?)
        }
        Some("zubio_php_url_deny_v1") => {
            Some(url_local::static_plan_with_deny(source, scope, &url_view).ok()?)
        }
        _ => return None,
    };
    let charset = site_charset::plan(source, scope, ids, selection).ok()?;
    let recursion = tuning::internal_recursion_rules(source, scope, ids, selection).ok()?;
    let v2_redirects = selection.redirect_policy.as_deref() == Some(redirects::V2_POLICY);
    let mapped_paths = selection.proxy_policy.as_deref() == Some("zubio_proxy_paths_v1");
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !protected.contains(id)
                && url.as_ref().is_none_or(|p| !p.rules.contains(id))
                && charset.as_ref().is_none_or(|p| !p.rules.contains(id))
                && !recursion.contains(id)
                && !loc_rules.contains(id)
                && !err_rules.contains(id)
                && !rule(source, *id).is_some_and(|r| {
                    let n = name(source, r);
                    (v2_redirects
                        && matches!(
                            n.as_str(),
                            "redirect" | "redirectmatch" | "redirectpermanent" | "redirecttemp"
                        ))
                        || (mapped_paths && matches!(n.as_str(), "proxypass" | "proxypassreverse"))
                        || (selection.body_policy.is_some() && n == "limitrequestbody")
                })
        })
        .collect();
    let application = php::application::plan(
        source,
        scope,
        &content,
        selection.php.as_ref(),
        Some(&mut files),
    )
    .ok()??;
    let content = content
        .into_iter()
        .filter(|id| !application.projected.contains(id))
        .collect();
    Some((files, content))
}

pub(super) fn mapped_static_nofollow_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .map(|(files, content)| {
                static_files::mapped_nofollow_rules(source, scope, &content, &files)
            })
            .unwrap_or_default();
    }
    let url = url_local_plan(source, scope, ids, selection).ok().flatten();
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    selection
        .files
        .as_ref()
        .map(|f| static_files::mapped_nofollow_rules(source, scope, &content, f))
        .unwrap_or_default()
}

pub(super) fn mapped_static_binary_fallback_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .and_then(|(files, content)| {
                static_files::binary_fallback_rules(source, scope, &content, &files).ok()
            })
            .unwrap_or_default();
    }
    selection
        .files
        .as_ref()
        .and_then(|files| static_files::binary_fallback_rules(source, scope, ids, files).ok())
        .unwrap_or_default()
}

pub(super) fn mapped_static_ssi_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .and_then(|(files, content)| {
                static_files::plan(source, scope, &content, &[None, Some(scope)], files).ok()
            })
            .map(|(plan, _)| plan.disabled_ssi_rules)
            .unwrap_or_default();
    }
    let Some(files) = selection.files.as_ref().filter(|f| f.ssi_policy.is_some()) else {
        return BTreeSet::new();
    };
    let Ok(url) = url_local_plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    static_files::plan(source, scope, &content, &[None, Some(scope)], files.clone())
        .map(|(plan, _)| plan.disabled_ssi_rules)
        .unwrap_or_default()
}

pub(super) fn mapped_static_separator_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return BTreeSet::new();
    }
    let Some(files) = selection
        .files
        .as_ref()
        .filter(|f| f.encoded_slash_policy.is_some())
    else {
        return BTreeSet::new();
    };
    let Ok(url) = url_local_plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    static_files::plan(source, scope, &content, &[None, Some(scope)], files.clone())
        .map(|(plan, _)| plan.separator_rules)
        .unwrap_or_default()
}

pub(super) fn inactive_static_upstream_tls_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    qualified: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return BTreeSet::new();
    }
    let Some(files) = selection
        .files
        .as_ref()
        .filter(|f| f.upstream_tls_policy.is_some())
    else {
        return BTreeSet::new();
    };
    let Ok(url) = url_local_plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    let mut additional = qualified.clone();
    additional.extend(mapped_site_charset_rules(
        source, scope, &content, selection,
    ));
    additional.extend(mapped_tls_security_rules(
        source, scope, &content, selection,
    ));
    static_files::inactive_upstream_tls_rules(source, scope, &content, files, &additional)
        .unwrap_or_default()
}

pub(super) fn inactive_static_authorization_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    qualified: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return BTreeSet::new();
    }
    let Some(files) = selection
        .files
        .as_ref()
        .filter(|f| f.authorization_policy.is_some())
    else {
        return BTreeSet::new();
    };
    let Ok(url) = url_local_plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    let mut additional = qualified.clone();
    additional.extend(mapped_site_charset_rules(
        source, scope, &content, selection,
    ));
    additional.extend(mapped_tls_security_rules(
        source, scope, &content, selection,
    ));
    additional.extend(mapped_v2_redirect_rules(source, scope, &content, selection));
    additional.extend(mapped_v2_response_header_rules(
        source, scope, &content, selection,
    ));
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    static_files::inactive_authorization_rules(
        source,
        scope,
        &content,
        files,
        &additional,
        v2_headers,
    )
    .unwrap_or_default()
}

pub(super) fn inactive_static_content_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .and_then(|(files, content)| {
                static_files::inactive_content_rules(source, scope, &content, &files).ok()
            })
            .unwrap_or_default();
    }
    if selection.files.is_none() {
        return BTreeSet::new();
    }
    let Ok(url) = url_local_plan(source, scope, ids, selection) else {
        return BTreeSet::new();
    };
    let content: Vec<_> = strip_static_overlays(source, scope, ids, selection)
        .into_iter()
        .filter(|id| url.as_ref().is_none_or(|p| !p.rules.contains(id)))
        .collect();
    selection
        .files
        .as_ref()
        .and_then(|files| static_files::inactive_content_rules(source, scope, &content, files).ok())
        .unwrap_or_default()
}

pub(super) struct Proofs {
    pub http_pool: Option<HttpPoolProof>,
    pub denial: bool,
    pub authorization: bool,
    pub early_redirect: bool,
    pub shadowed_proxy: bool,
    pub retired_packages: Option<retired_packages::Plan>,
}

pub(super) fn project_http_pool(
    source: &mut Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<HttpPoolProof>, Issue> {
    let proof = http_pool::qualify(source, scope, ids, selection)?;
    if let Some(proof) = &proof {
        http_pool::project(source, proof);
    }
    Ok(proof)
}

pub(super) struct DenialRules {
    pub active: BTreeSet<usize>,
    pub late: BTreeSet<usize>,
}

pub(super) fn root_denial_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<DenialRules>, Issue> {
    root_denial::proof(source, scope, ids, selection).map(|p| {
        p.map(|p| DenialRules {
            active: p.active,
            late: p.late,
        })
    })
}

fn denied_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    http_protocol_contract: Option<HttpProtocolContract>,
    retired_packages: Option<retired_packages::Plan>,
) -> Result<Plan, Issue> {
    let fail = |reason| issue(scope, Some(scope), "E_ROOT_DENIAL_SCOPE", reason);
    let facts = root_denial::proof(source, scope, ids, selection)?
        .ok_or_else(|| fail("missing root denial proof"))?;
    let (listen, address) = apache_listener(source, scope)?;
    let levels = [None, Some(scope)];
    if value(source, scalar(source, scope, ids, "sslengine", &levels)?)
        .is_some_and(|v| v.eq_ignore_ascii_case("on"))
    {
        return Err(fail("plaintext root denial cannot discard source TLS"));
    }
    let (client_ip, client_ip_rules) =
        client_ip::plan(source, scope, ids, selection.client_ip_policy.as_deref())?;
    let (response_headers, header_rules) = response_headers::plan(source, scope, ids, &levels)?;
    let origin = selection.public_origin.clone();
    let parsed = origin
        .parse::<Uri>()
        .map_err(|_| fail("invalid public origin"))?;
    names::validate_origin(source, scope, &parsed)?;
    Ok(Plan {
        scope,
        cohort: format!("{listen}|{address}"),
        certificate: None,
        chain_certificate: None,
        http_protocols: if let Some(contract) = http_protocol_contract {
            Some(protocols::plan(source, scope, ids, false, contract)?)
        } else {
            None
        },
        client_ip,
        client_ip_rules,
        names: names::selected(
            source,
            scope,
            selection.name_policy.as_deref() == Some("zubio_ordered_names_v1"),
        )?,
        origin,
        handler: HandlerPlan::Denied,
        access: config::Access {
            allow: Some(vec![]),
            deny: vec![],
        },
        access_rules: facts.active,
        url_local: None,
        response_headers,
        header_rules,
        file_rules: BTreeSet::new(),
        redirects: vec![],
        slash_rules: BTreeSet::new(),
        body_limit: None,
        request_headers: None,
        environment: None,
        charset: None,
        site_charset: None,
        mime: None,
        ssi_metadata: None,
        tls_security: None,
        encoded_slashes: None,
        native_error_rules: BTreeSet::new(),
        error_documents: vec![],
        error_document_rules: BTreeSet::new(),
        location_header_rules: BTreeSet::new(),
        protected_dir_guards: vec![],
        well_known: vec![],
        retired_packages,
        php: vec![],
        php_application: None,
        proxies: vec![],
        proxy_aliases: None,
        web_admin: None,
        admin_transport: None,
        header_limit: None,
        proxy_tuning: None,
        options_preflight: None,
        proxy_allowlist: None,
        compression_rules: BTreeSet::new(),
        internal_recursion_rules: BTreeSet::new(),
        query_guards: vec![],
        private_metadata_rules: BTreeSet::new(),
        private_metadata_headers: BTreeSet::new(),
        read_only: None,
        tunnels: tunnels::Map::new(),
    })
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: Selection,
    http_protocols: Option<HttpProtocolContract>,
    proofs: Proofs,
) -> Result<Plan, Vec<Issue>> {
    build_plan(source, scope, ids, selection, http_protocols, proofs).map_err(|issue| vec![issue])
}

#[derive(Default)]
pub(super) struct RedirectFacts {
    pub late: BTreeSet<usize>,
    pub captures: BTreeSet<usize>,
    pub shadowed: BTreeSet<usize>,
    pub errors: BTreeSet<usize>,
    pub environment: BTreeSet<usize>,
}

pub(super) fn inactive_early_redirect_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    journal_logging: bool,
) -> Result<RedirectFacts, Issue> {
    early_redirect::rules(source, scope, ids, selection, journal_logging)
}

pub(super) fn inactive_proxy_authorization_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    inactive: &BTreeSet<usize>,
    protected: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let v2 =
        selection.proxy_authorization_policy.as_deref() == Some("zubio_proxy_authorization_v2");
    if selection.proxy_authorization_policy.as_deref() != Some("zubio_proxy_authorization_v1")
        && !v2
    {
        return BTreeSet::new();
    }
    let active: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !inactive.contains(id) && !protected.contains(id))
        .collect();
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    if qualified_admin_namespace(source, scope, &active, selection) {
        let Some(projected) = web_admin::projected(source, scope, &active, selection) else {
            return BTreeSet::new();
        };
        return authorization_environment::rules_with_options(
            source,
            &projected,
            &BTreeSet::new(),
            v2_headers,
        );
    }
    let qualified = if v2 {
        qualified_closed_proxy_namespace(source, scope, &active, selection)
    } else {
        qualified_unchanged_root_http(source, scope, &active, selection)
    };
    if qualified {
        let mut identity = BTreeSet::new();
        if matches!(
            selection.request_header_policy.as_deref(),
            Some(
                request_headers::DERIVED_POLICY
                    | request_headers::CLIENT_IP_POLICY
                    | request_headers::XFF_POLICY
                    | request_headers::DOCS_IDENTITY_POLICY
            )
        ) {
            let Some(headers) = derived_identity_plan(source, scope, &active, selection) else {
                return BTreeSet::new();
            };
            identity.extend(headers.derived_rules);
        }
        let mut check_ids = active;
        if v2 {
            identity.extend(mapped_compression_rules(
                source, scope, &check_ids, selection,
            ));
            identity.extend(mapped_standalone_balancer_metadata_rules(
                source, scope, &check_ids, selection,
            ));
            let alias_rules = mapped_proxy_alias_rules(source, scope, &check_ids, selection);
            if !alias_rules.is_empty() {
                check_ids.retain(|id| !alias_rules.contains(id));
            }
        }
        authorization_environment::rules_with_options(source, &check_ids, &identity, v2_headers)
    } else {
        BTreeSet::new()
    }
}

fn derived_identity_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Option<request_headers::Plan> {
    if !matches!(
        selection.request_header_policy.as_deref(),
        Some(
            request_headers::DERIVED_POLICY
                | request_headers::CLIENT_IP_POLICY
                | request_headers::XFF_POLICY
                | request_headers::DOCS_IDENTITY_POLICY
        )
    ) {
        return None;
    }
    let origin = selection.public_origin.parse().ok()?;
    let qualified = match selection.request_header_policy.as_deref() {
        Some(request_headers::XFF_POLICY | request_headers::DOCS_IDENTITY_POLICY) => {
            qualified_closed_proxy_namespace(source, scope, ids, selection)
        }
        _ => qualified_unchanged_root_http(source, scope, ids, selection),
    };
    request_headers::plan(
        source,
        scope,
        ids,
        selection.request_header_policy.as_deref(),
        &origin,
        qualified,
    )
    .ok()
    .flatten()
}

pub(super) fn mapped_derived_identity_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    derived_identity_plan(source, scope, ids, selection)
        .map_or_else(BTreeSet::new, |p| p.derived_rules)
}

pub(super) fn mapped_url_local_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    url_local_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map_or_else(BTreeSet::new, |p| p.rules)
}

pub(super) fn mapped_ssi_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    ssi_plan(source, scope, ids, selection)
        .ok()
        .flatten()
        .map_or_else(BTreeSet::new, |p| BTreeSet::from([p.rule]))
}

fn ssi_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<ssi_metadata::Plan>, Issue> {
    let Some(policy) = selection.ssi_metadata_policy.as_deref() else {
        return Ok(None);
    };
    if policy == "zubio_web_admin_ssi_metadata_v1" {
        if selection.web_admin_policy.as_deref() != Some("zubio_native_web_admin_v1") {
            return Err(issue(
                scope,
                Some(scope),
                "E_SSI_METADATA_CONTRACT",
                "administration SSI metadata requires the independent closed administration namespace",
            ));
        }
        let projected=if ids.iter().filter_map(|id|rule(source,*id)).any(|r|r.parent==Some(scope) && r.block && name(source,r)=="location" && matches!(args(source,r.id),[p] if matches!(p.as_str(),"/balancer-manager"|"/server-status"))) {
            web_admin::project(source,scope,ids,selection)?
        } else { ids.to_vec() };
        return ssi_metadata::plan(source, scope, &projected).map(Some);
    }
    if policy == "zubio_disabled_ssi_metadata_v2" {
        if !qualified_closed_proxy_namespace(source, scope, ids, selection) {
            return Err(issue(
                scope,
                Some(scope),
                "E_SSI_METADATA_CONTRACT",
                "zubio_disabled_ssi_metadata_v2 requires a qualified closed native Apache proxy namespace",
            ));
        }
        let projected = proxy_route_ids(source, scope, ids, selection).ok_or_else(|| {
            issue(
                scope,
                Some(scope),
                "E_SSI_METADATA_SCOPE",
                "complete proxy projection is required before SSI metadata qualification",
            )
        })?;
        return ssi_metadata::plan(source, scope, &projected).map(Some);
    }
    if policy != "zubio_disabled_ssi_metadata_v1"
        || !qualified_unchanged_root_http(source, scope, ids, selection)
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_SSI_METADATA_CONTRACT",
            "zubio_disabled_ssi_metadata_v1 requires one unchanged whole-root Apache HTTP proxy without file/PHP, redirects, rewrites, balancing or upgrades",
        ));
    }
    let projected = proxy_route_ids(source, scope, ids, selection).ok_or_else(|| {
        issue(
            scope,
            Some(scope),
            "E_SSI_METADATA_SCOPE",
            "complete root proxy/guard projection is required before SSI metadata qualification",
        )
    })?;
    ssi_metadata::plan(source, scope, &projected).map(Some)
}

fn url_local_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<url_local::Plan>, Issue> {
    let Some(policy) = selection.url_local_policy.as_deref() else {
        return Ok(None);
    };
    if policy == "zubio_web_admin_url_local_v1" {
        if selection.web_admin_policy.as_deref() != Some("zubio_native_web_admin_v1") {
            return Err(issue(
                scope,
                Some(scope),
                "E_URL_LOCAL_CONTRACT",
                "web-administration URL guards require the independent native administration contract",
            ));
        }
        // Mapping is also called before handler sections have been projected.
        let admin = if ids.iter().filter_map(|id|rule(source,*id)).any(|r| {
            r.block && r.parent==Some(scope) && name(source,r)=="location"
                && matches!(args(source,r.id),[p] if matches!(p.as_str(),"/balancer-manager"|"/server-status"))
        }) { web_admin::plan(source,scope,ids,selection)? } else {None};
        let content: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| {
                !admin
                    .as_ref()
                    .is_some_and(|p| p.rules.contains(id) || p.private_rules.contains(id))
            })
            .collect();
        return url_local::plan(source, scope, &content).map(Some);
    }
    if policy == "zubio_static_url_local_v1" {
        let loc_rules = mapped_location_header_rules(source, scope, ids, selection);
        let url_view: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !loc_rules.contains(id))
            .collect();
        let plan = url_local::static_plan(source, scope, &url_view)?;
        let content: Vec<_> = url_view
            .iter()
            .copied()
            .filter(|id| !plan.rules.contains(id))
            .collect();
        if selection.mode != super::Mode::Native
            || selection.php.is_some()
            || !selection.proxy_tunnels.is_empty()
            || !selection
                .files
                .as_ref()
                .is_some_and(|f| static_files::url_local_namespace(source, scope, &content, f))
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_URL_LOCAL_CONTRACT",
                "zubio_static_url_local_v1 requires one unchanged no-follow static root without aliases, PHP, proxy, redirects or other routing handlers; physical authorization and all independent policy still require complete conversion",
            ));
        }
        return Ok(Some(plan));
    }
    if policy == "zubio_php_url_local_v1" || policy == "zubio_php_url_deny_v1" {
        let loc_rules = mapped_location_header_rules(source, scope, ids, selection);
        let url_view: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !loc_rules.contains(id))
            .collect();
        let plan = if policy == "zubio_php_url_deny_v1" {
            url_local::static_plan_with_deny(source, scope, &url_view)?
        } else {
            url_local::static_plan(source, scope, &url_view)?
        };
        let content: Vec<_> = url_view
            .iter()
            .copied()
            .filter(|id| !plan.rules.contains(id))
            .collect();
        let mut files = selection.files.clone();
        if selection.mode != super::Mode::Native
            || !selection.proxy_tunnels.is_empty()
            || php::application::plan(
                source,
                scope,
                &content,
                selection.php.as_ref(),
                files.as_mut(),
            )?
            .is_none()
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_URL_LOCAL_CONTRACT",
                "PHP URL-local guards require the complete unchanged-root zubio_fastcgi_filesmatch_v1 application contract; other authorization and handler gates remain independent",
            ));
        }
        return Ok(Some(plan));
    }
    if policy == "zubio_proxy_url_local_v2" {
        let mut stripped = BTreeSet::new();
        if let Ok(Some(allow)) = tuning::proxy_allowlist_plan(source, scope, ids, selection) {
            stripped.extend(allow.rules);
        }
        if let Ok(Some(ws_loc)) = tuning::websocket_location_plan(
            source,
            scope,
            ids,
            selection.websocket_policy.as_deref(),
        ) {
            stripped.extend(ws_loc.rules);
        }
        if let Ok(Some(aliases)) = proxy_aliases::plan(source, scope, ids, selection) {
            stripped.extend(aliases.rules);
        }
        let url_view: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !stripped.contains(id))
            .collect();
        let plan = url_local::plan(source, scope, &url_view)?;
        let content_ids: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !plan.rules.contains(id))
            .collect();
        if !qualified_closed_proxy_namespace(source, scope, &content_ids, selection) {
            return Err(issue(
                scope,
                Some(scope),
                "E_URL_LOCAL_CONTRACT",
                "zubio_proxy_url_local_v2 requires a qualified closed native Apache proxy namespace",
            ));
        }
        return Ok(Some(plan));
    }
    if policy != "zubio_url_local_v1" {
        return Err(issue(
            scope,
            Some(scope),
            "E_URL_LOCAL_CONTRACT",
            "unknown URL-local policy; require zubio_url_local_v1",
        ));
    }
    let plan = url_local::plan(source, scope, ids)?;
    let content_ids: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !plan.rules.contains(id))
        .collect();
    if !qualified_unchanged_root_http(source, scope, &content_ids, selection) {
        return Err(issue(
            scope,
            Some(scope),
            "E_URL_LOCAL_CONTRACT",
            "zubio_url_local_v1 requires one unchanged whole-root Apache HTTP proxy without redirects, rewrites, balancing, upgrades, file/PHP or mixed handlers",
        ));
    }
    Ok(Some(plan))
}

fn qualified_admin_namespace(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> bool {
    selection.web_admin_policy.as_deref() == Some("zubio_native_web_admin_v1")
        && apache_listener(source, scope).is_ok()
        && web_admin::projected(source, scope, ids, selection).is_some()
}

pub(super) fn inactive_filesystem_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_root_proxy(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        let alias_rules = mapped_proxy_alias_rules(source, scope, ids, selection);
        static_files::inactive_for_root_proxy(source, ids)
            .into_iter()
            .filter(|id| !alias_rules.contains(id))
            .collect()
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_static_directory_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if selection.php.is_some() {
        return application_file_view(source, scope, ids, selection)
            .map(|(files, content)| {
                static_files::inactive_for_root(source, scope, &content, &files)
            })
            .unwrap_or_default();
    }
    static_files::inactive_for_tree(source, scope, ids, selection)
}

pub(super) fn inactive_proxy_translation_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        let alias_rules = mapped_proxy_alias_rules(source, scope, ids, selection);
        static_files::inactive_proxy_translation(source, ids)
            .into_iter()
            .filter(|id| !alias_rules.contains(id))
            .collect()
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_proxy_content_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        inactive_content::rules(source, ids)
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_proxy_cgi_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        inactive_cgi::rules(source, ids)
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_proxy_representation_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        inactive_representation::rules(source, ids)
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_proxy_php_handler_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection)
    {
        inactive_php::rules(source, ids)
    } else {
        BTreeSet::new()
    }
}

pub(super) fn inactive_proxy_method_directory_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
    inactive: &BTreeSet<usize>,
    protected: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let rules = inactive_method_directories::rules(source, ids);
    if rules.is_empty() {
        return rules;
    }
    if qualified_admin_namespace(source, scope, ids, selection) {
        return rules;
    }
    let mut content_ids: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !rules.contains(id) && !inactive.contains(id) && !protected.contains(id))
        .collect();
    if let Some(policy) = selection.url_local_policy.as_deref() {
        if !matches!(policy, "zubio_url_local_v1" | "zubio_proxy_url_local_v2") {
            return BTreeSet::new();
        }
        let mut stripped = BTreeSet::new();
        if let Ok(Some(allow)) =
            tuning::proxy_allowlist_plan(source, scope, &content_ids, selection)
        {
            stripped.extend(allow.rules);
        }
        if let Ok(Some(ws_loc)) = tuning::websocket_location_plan(
            source,
            scope,
            &content_ids,
            selection.websocket_policy.as_deref(),
        ) {
            stripped.extend(ws_loc.rules);
        }
        if let Ok(Some(aliases)) = proxy_aliases::plan(source, scope, &content_ids, selection) {
            stripped.extend(aliases.rules);
        }
        let url_view: Vec<_> = content_ids
            .iter()
            .copied()
            .filter(|id| !stripped.contains(id))
            .collect();
        let Ok(guards) = url_local::plan(source, scope, &url_view) else {
            return BTreeSet::new();
        };
        content_ids.retain(|id| !guards.rules.contains(id));
    }
    if qualified_unchanged_root_http(source, scope, &content_ids, selection)
        || qualified_closed_proxy_namespace(source, scope, &content_ids, selection)
    {
        rules
    } else {
        BTreeSet::new()
    }
}

fn url_route_ids<'a>(
    source: &Report,
    scope: usize,
    ids: &'a [usize],
    selection: &Selection,
) -> Option<std::borrow::Cow<'a, [usize]>> {
    match selection.url_local_policy.as_deref() {
        None => Some(std::borrow::Cow::Borrowed(ids)),
        Some("zubio_url_local_v1") => {
            let rules = url_local::routing_rules(source, scope, ids)?;
            Some(if rules.is_empty() {
                std::borrow::Cow::Borrowed(ids)
            } else {
                std::borrow::Cow::Owned(
                    ids.iter()
                        .copied()
                        .filter(|id| !rules.contains(id))
                        .collect(),
                )
            })
        }
        Some("zubio_proxy_url_local_v2") => {
            let mut stripped = BTreeSet::new();
            if let Ok(Some(allow)) = tuning::proxy_allowlist_plan(source, scope, ids, selection) {
                stripped.extend(allow.rules);
            }
            if let Ok(Some(ws_loc)) = tuning::websocket_location_plan(
                source,
                scope,
                ids,
                selection.websocket_policy.as_deref(),
            ) {
                stripped.extend(ws_loc.rules);
            }
            let url_view: Vec<_> = ids
                .iter()
                .copied()
                .filter(|id| !stripped.contains(id))
                .collect();
            let rules = url_local::routing_rules(source, scope, &url_view)?;
            Some(if rules.is_empty() {
                std::borrow::Cow::Borrowed(ids)
            } else {
                std::borrow::Cow::Owned(
                    ids.iter()
                        .copied()
                        .filter(|id| !rules.contains(id))
                        .collect(),
                )
            })
        }
        Some(_) => None,
    }
}

pub(super) fn inactive_shadowed_proxy_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    shadowed_proxy::rules(source, scope, ids, selection)
}

fn proxy_route_ids<'a>(
    source: &Report,
    scope: usize,
    ids: &'a [usize],
    selection: &Selection,
) -> Option<std::borrow::Cow<'a, [usize]>> {
    if selection.web_admin_policy.is_some() {
        return web_admin::projected(source, scope, ids, selection).map(std::borrow::Cow::Owned);
    }
    let mut projected = url_route_ids(source, scope, ids, selection)?;
    if selection.read_only_policy.is_some() {
        let guard = read_only::plan(source, scope, &projected, selection).ok()??;
        projected = std::borrow::Cow::Owned(
            projected
                .iter()
                .copied()
                .filter(|id| !guard.rules.contains(id))
                .collect(),
        );
    }
    if selection.options_preflight_policy.is_some() {
        let preflight =
            tuning::options_preflight_plan(source, scope, &projected, selection).ok()??;
        projected = std::borrow::Cow::Owned(
            projected
                .iter()
                .copied()
                .filter(|id| !preflight.rules.contains(id))
                .collect(),
        );
    }
    if selection.proxy_allowlist_policy.is_some() {
        let allowlist =
            tuning::proxy_allowlist_plan(source, scope, &projected, selection).ok()??;
        projected = std::borrow::Cow::Owned(
            projected
                .iter()
                .copied()
                .filter(|id| !allowlist.rules.contains(id))
                .collect(),
        );
    }
    if selection.compression_policy.is_some() {
        let comp = tuning::compression_rules(source, scope, &projected, selection).ok()?;
        projected = std::borrow::Cow::Owned(
            projected
                .iter()
                .copied()
                .filter(|id| !comp.contains(id))
                .collect(),
        );
    }
    if selection.balancer_metadata_policy.is_some() {
        let (meta_rules, _) =
            web_admin::standalone_private_metadata(source, scope, &projected, selection).ok()?;
        if !meta_rules.is_empty() {
            projected = std::borrow::Cow::Owned(
                projected
                    .iter()
                    .copied()
                    .filter(|id| !meta_rules.contains(id))
                    .collect(),
            );
        }
    }
    if selection.proxy_alias_policy.is_some() || !selection.proxy_aliases.is_empty() {
        let alias_plan = proxy_aliases::plan(source, scope, &projected, selection).ok()??;
        projected = std::borrow::Cow::Owned(
            projected
                .iter()
                .copied()
                .filter(|id| !alias_plan.rules.contains(id))
                .collect(),
        );
    }
    let has_shadow_candidate = match selection.proxy_shadow_policy.as_deref() {
        Some(shadowed_proxy::POLICY) => projected
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| name(source, r) == "proxypassmatch"),
        Some(shadowed_proxy::REDIRECT_POLICY) => projected
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| {
                matches!(
                    name(source, r).as_str(),
                    "redirect" | "redirectpermanent" | "redirecttemp" | "redirectmatch"
                )
            }),
        _ => false,
    };
    if !has_shadow_candidate {
        return Some(projected);
    }
    let shadowed = shadowed_proxy::rules(source, scope, &projected, selection).ok()?;
    Some(std::borrow::Cow::Owned(
        projected
            .iter()
            .copied()
            .filter(|id| !shadowed.contains(id))
            .collect(),
    ))
}

fn qualified_closed_proxy_namespace(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> bool {
    if qualified_unchanged_root_http(source, scope, ids, selection)
        || qualified_admin_namespace(source, scope, ids, selection)
    {
        return true;
    }
    if source.source_kind != SourceKind::Apache
        || selection.mode != super::Mode::Native
        || selection.files.is_some()
        || selection.php.is_some()
        || apache_listener(source, scope).is_err()
    {
        return false;
    }
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    let Some(projected) = proxy_route_ids(source, scope, ids, selection) else {
        return false;
    };
    let ids_slice = projected.as_ref();
    let Ok(site_names) = names::selected(
        source,
        scope,
        selection.name_policy.as_deref() == Some("zubio_ordered_names_v1"),
    ) else {
        return false;
    };
    let Ok(rewrites) = rewrite_redirects(
        source,
        scope,
        ids_slice,
        selection.redirect_rewrite_policy.as_deref(),
        &site_names,
        v2_headers,
    ) else {
        return false;
    };
    if rewrites.iter().any(|r| r.hosts.is_empty()) {
        return false;
    }
    let content = content_ids(ids_slice, &rewrites);
    if !redirects::plan_with_policy(source, scope, &content, v2_headers).is_ok_and(|r| r.is_empty())
    {
        return false;
    }
    if selection.proxy_allowlist_policy.is_some() {
        let Ok(Some(allowlist)) = tuning::proxy_allowlist_plan(source, scope, ids, selection)
        else {
            return false;
        };
        let Ok(mut proxies) = paths::plan_with_options(
            source,
            scope,
            &content,
            selection.balancer_policy.as_deref(),
            selection.websocket_policy.as_deref(),
            selection.proxy_reverse_policy.as_deref(),
            v2_headers,
        ) else {
            return false;
        };
        return allowlist.verify_proxies(scope, &mut proxies).is_ok();
    }
    if selection.proxy_policy.as_deref() == Some("zubio_proxy_paths_v1") {
        let Ok(proxies) = paths::plan_with_options(
            source,
            scope,
            &content,
            selection.balancer_policy.as_deref(),
            selection.websocket_policy.as_deref(),
            selection.proxy_reverse_policy.as_deref(),
            v2_headers,
        ) else {
            return false;
        };
        return proxies.len() == 1 && proxies[0].root_any_http() && !proxies[0].target_url_is_ws();
    }
    false
}

fn qualified_unchanged_root_http(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> bool {
    let Some(projected) = proxy_route_ids(source, scope, ids, selection) else {
        return false;
    };
    let ids = projected.as_ref();
    if selection.files.is_some()
        || selection.php.is_some()
        || selection
            .proxy_policy
            .as_deref()
            .is_some_and(|policy| policy != "zubio_proxy_paths_v1")
        || ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| matches!(name(source, r).as_str(), "rewritecond" | "rewriterule"))
        || !qualified_root_proxy_ids(source, scope, ids, selection)
    {
        return false;
    }
    // Keep this result narrower than directory-walk inactivity: one unchanged
    // HTTP root mapping, with no balancing, upgrade, or other proxy routes.
    if selection.proxy_policy.as_deref() == Some("zubio_proxy_paths_v1")
        && !paths::plan(
            source,
            scope,
            ids,
            selection.balancer_policy.as_deref(),
            selection.websocket_policy.as_deref(),
            selection.proxy_reverse_policy.as_deref(),
        )
        .is_ok_and(|plans| plans.len() == 1 && plans[0].unchanged_root_http())
    {
        return false;
    }
    true
}

/// This result depends on accepting only HTTP/WS connection targets, including
/// every balancer member and Upgrade destination. Response-only reverse URLs
/// never become endpoints. TLS proxy support must re-establish this property
/// before using these inactive policy results.
fn qualified_root_proxy(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> bool {
    let Some(projected) = proxy_route_ids(source, scope, ids, selection) else {
        return false;
    };
    qualified_root_proxy_ids(source, scope, &projected, selection)
}

fn qualified_root_proxy_ids(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> bool {
    let Ok(names) = names::selected(
        source,
        scope,
        selection.name_policy.as_deref() == Some("zubio_ordered_names_v1"),
    ) else {
        return false;
    };
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    let Ok(rewrites) = rewrite_redirects(
        source,
        scope,
        ids,
        selection.redirect_rewrite_policy.as_deref(),
        &names,
        v2_headers,
    ) else {
        return false;
    };
    let content_ids = content_ids(ids, &rewrites);
    if source.source_kind != SourceKind::Apache
        || apache_listener(source, scope).is_err()
        || rewrites.iter().any(|r| r.hosts.is_empty())
        || if selection.proxy_policy.as_deref() == Some("zubio_proxy_paths_v1") {
            !paths::plan_with_options(
                source,
                scope,
                &content_ids,
                selection.balancer_policy.as_deref(),
                selection.websocket_policy.as_deref(),
                selection.proxy_reverse_policy.as_deref(),
                v2_headers,
            )
            .is_ok_and(|plans| plans.iter().any(|plan| plan.path == "/"))
        } else {
            proxy_handler(source, scope, ids, &[None, Some(scope)]).is_err()
        }
        || !redirects::plan_with_policy(source, scope, ids, v2_headers)
            .is_ok_and(|redirects| redirects.is_empty())
    {
        return false;
    }
    true
}

pub(super) fn inactive_proxy_tls_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> BTreeSet<usize> {
    if !(qualified_root_proxy(source, scope, ids, selection)
        || qualified_closed_proxy_namespace(source, scope, ids, selection))
    {
        return BTreeSet::new();
    }
    inactive_upstream_tls_declarations(source, scope, ids)
}

fn inactive_upstream_tls_declarations(
    source: &Report,
    scope: usize,
    ids: &[usize],
) -> BTreeSet<usize> {
    ids.iter()
        .copied()
        .filter(|id| {
            rule(source, *id).is_some_and(|r| {
                if r.block
                    || !(r.parent.is_none() || r.parent == Some(scope))
                    || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                {
                    return false;
                }
                let [value] = args(source, r.id) else {
                    return false;
                };
                match name(source, r).as_str() {
                    "sslproxyengine" => {
                        value.eq_ignore_ascii_case("on") || value.eq_ignore_ascii_case("off")
                    }
                    "sslproxyverify" => value.eq_ignore_ascii_case("none"),
                    "sslproxycheckpeercn" | "sslproxycheckpeername" => {
                        value.eq_ignore_ascii_case("off")
                    }
                    _ => false,
                }
            })
        })
        .collect()
}

fn rewrite_redirects(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    names: &[String],
    v2_headers: bool,
) -> Result<Vec<redirects::Plan>, Issue> {
    if policy == Some(host_redirects::POLICY) {
        host_redirects::plan(source, scope, ids, names, v2_headers)
    } else {
        https_redirects::plan(source, scope, ids, policy, names, v2_headers)
            .map(|plan| plan.into_iter().collect())
    }
}

/// Only complete, explicitly qualified templates may leave the upstream planner.
/// Their source identities remain active on the generated redirect routes.
fn content_ids(ids: &[usize], rewrites: &[redirects::Plan]) -> Vec<usize> {
    let claimed: BTreeSet<_> = rewrites
        .iter()
        .flat_map(|r| r.rules.iter().copied())
        .collect();
    ids.iter()
        .copied()
        .filter(|id| !claimed.contains(id))
        .collect()
}

pub(super) fn inactive_redirect_filesystem_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    ordered_names: bool,
    rewrite_policy: Option<&str>,
    v2_headers: bool,
) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache || apache_listener(source, scope).is_err() {
        return BTreeSet::new();
    }
    let Ok(names) = names::selected(source, scope, ordered_names) else {
        return BTreeSet::new();
    };
    let Ok(mut redirects) = redirects::plan_with_policy(source, scope, ids, v2_headers) else {
        return BTreeSet::new();
    };
    match rewrite_redirects(source, scope, ids, rewrite_policy, &names, v2_headers) {
        Ok(rewrites) => redirects.extend(rewrites),
        Err(_) => return BTreeSet::new(),
    }
    let Some(root) = redirects
        .iter()
        .find(|r| r.hosts.is_empty() && !r.exact && r.path == "/")
    else {
        return BTreeSet::new();
    };
    // Qualified mod_alias root redirects return from translate_name before
    // map_to_storage and MIME/index processing. Unknown policy still blocks.
    static_files::inactive_for_root_redirect(source, ids)
        .difference(&root.rules)
        .copied()
        .collect()
}

fn build_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: Selection,
    http_protocol_contract: Option<HttpProtocolContract>,
    proofs: Proofs,
) -> Result<Plan, Issue> {
    let read_only = read_only::plan(source, scope, ids, &selection)?;
    let mut selection = selection;
    if read_only.is_some() {
        selection.read_only_policy = None;
    }
    let handler_view = ids
        .iter()
        .copied()
        .filter(|id| !read_only.as_ref().is_some_and(|p| p.rules.contains(id)))
        .collect::<Vec<_>>();
    let ids = handler_view.as_slice();
    let Proofs {
        denial,
        http_pool,
        authorization: authorization_qualified,
        early_redirect: early_redirect_qualified,
        shadowed_proxy: shadowed_proxy_qualified,
        retired_packages,
    } = proofs;
    if selection.denial_policy.is_some() {
        if !denial {
            return Err(issue(
                scope,
                Some(scope),
                "E_ROOT_DENIAL_SCOPE",
                "the complete original source root-denial proof did not qualify",
            ));
        }
        return denied_plan(
            source,
            scope,
            ids,
            &selection,
            http_protocol_contract,
            retired_packages,
        );
    }
    if let Some(policy) = selection.proxy_shadow_policy.as_deref()
        && (!shadowed_proxy::supported_policy(policy) || !shadowed_proxy_qualified)
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_PROXY_SHADOW_SCOPE",
            "explicit shadowed proxy conversion requires a complete independently qualified ordered root-proxy proof",
        ));
    }
    if selection.retired_package_routes.is_some() && retired_packages.is_none() {
        return Err(issue(
            scope,
            Some(scope),
            "E_PACKAGE_RETIREMENT_SCOPE",
            "complete source-bound package retirement proof is required",
        ));
    }
    let package_view: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !retired_packages
                .as_ref()
                .is_some_and(|p| p.aliases.contains_key(id) || p.inactive.contains(id))
        })
        .collect();
    let ids = package_view.as_slice();
    let site_charset = site_charset::plan(source, scope, ids, &selection)?;
    let charset_content_ids = site_charset.as_ref().map(|p| {
        ids.iter()
            .copied()
            .filter(|id| !p.rules.contains(id))
            .collect::<Vec<_>>()
    });
    let ids = charset_content_ids.as_deref().unwrap_or(ids);
    let mut static_error_docs = None;
    if let Some(policy) = selection.error_response_policy.as_deref() {
        if policy == error_responses::STATIC_POLICY {
            static_error_docs = error_responses::static_plan(source, scope, ids, &selection)?;
        } else {
            if policy != error_responses::POLICY || source.source_kind != SourceKind::Apache {
                return Err(issue(
                    scope,
                    Some(scope),
                    "E_ERROR_RESPONSE_CONTRACT",
                    "native error replacement requires Apache-only zubio_redirect_errors_v1",
                ));
            }
            if !selection
                .redirect_phase_policy
                .as_deref()
                .is_some_and(early_redirect::policy)
                || !early_redirect_qualified
            {
                return Err(issue(
                    scope,
                    Some(scope),
                    "E_ERROR_RESPONSE_SCOPE",
                    "native error replacement requires a complete explicit literal early root-redirect proof",
                ));
            }
        }
    }
    let native_error_rules = error_responses::rules(source, scope, ids, &selection)?;
    let (error_documents, error_document_rules) = match static_error_docs {
        Some(plan) => (plan.documents, plan.rules),
        None => (Vec::new(), BTreeSet::new()),
    };
    let error_content_ids = (!native_error_rules.is_empty() || !error_document_rules.is_empty())
        .then(|| {
            ids.iter()
                .copied()
                .filter(|id| !native_error_rules.contains(id) && !error_document_rules.contains(id))
                .collect::<Vec<_>>()
        });
    let ids = error_content_ids.as_deref().unwrap_or(ids);
    if let Some(policy) = selection.redirect_shadow_policy.as_deref() {
        if !shadowed_redirects::supported_policy(policy) || source.source_kind != SourceKind::Apache
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_REDIRECT_SHADOW_CONTRACT",
                "shadowed redirect conversion requires Apache-only zubio_shadowed_redirect_v1",
            ));
        }
        let phase_ok = match policy {
            shadowed_redirects::POLICY => {
                selection.redirect_phase_policy.as_deref() == Some(early_redirect::POLICY)
            }
            shadowed_redirects::HTTPS_REWRITE_POLICY
            | shadowed_redirects::ALIAS_BY_REWRITE_POLICY => matches!(
                selection.redirect_phase_policy.as_deref(),
                Some(early_redirect::HTTPS_POLICY | early_redirect::HTTPS_V2_POLICY)
            ),
            _ => false,
        };
        if !phase_ok || !early_redirect_qualified {
            return Err(issue(
                scope,
                Some(scope),
                "E_REDIRECT_SHADOW_SCOPE",
                "shadowed redirects need a complete explicit early root-redirect phase proof",
            ));
        }
    }
    if let Some(policy) = selection.redirect_phase_policy.as_deref() {
        if !early_redirect::policy(policy) || source.source_kind != SourceKind::Apache {
            return Err(issue(
                scope,
                Some(scope),
                "E_EARLY_REDIRECT_CONTRACT",
                "early redirect phase conversion requires Apache-only zubio_early_redirect_v1",
            ));
        }
        if !early_redirect_qualified {
            return Err(issue(
                scope,
                Some(scope),
                "E_EARLY_REDIRECT_SCOPE",
                "complete literal root-redirect phase proof did not qualify; inherited or competing policy cannot be omitted",
            ));
        }
    }
    if let Some(policy) = selection.proxy_authorization_policy.as_deref() {
        let auth_v2 = policy == "zubio_proxy_authorization_v2";
        if (policy != "zubio_proxy_authorization_v1" && !auth_v2)
            || source.source_kind != SourceKind::Apache
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_PROXY_AUTHORIZATION_CONTRACT",
                "proxy Authorization conversion requires Apache-only zubio_proxy_authorization_v1",
            ));
        }
        let scope_ok = if auth_v2 {
            qualified_closed_proxy_namespace(source, scope, ids, &selection)
        } else {
            qualified_unchanged_root_http(source, scope, ids, &selection)
                || qualified_admin_namespace(source, scope, ids, &selection)
        };
        if !authorization_qualified || !scope_ok {
            return Err(issue(
                scope,
                Some(scope),
                "E_PROXY_AUTHORIZATION_SCOPE",
                "require complete literal Authorization captures with no possible environment consumer, disabled SSI parsing, and one unchanged whole-root HTTP proxy",
            ));
        }
    }
    if selection
        .php
        .as_ref()
        .is_some_and(|p| p.parameter_policy != php::application::POLICY)
        && selection
            .files
            .as_ref()
            .is_some_and(|f| f.cgi_policy.is_some())
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_STATIC_CGI_SCOPE",
            "disabled static CGI conversion cannot change a mixed PHP namespace",
        ));
    }
    if selection
        .php
        .as_ref()
        .is_some_and(|p| p.parameter_policy != php::application::POLICY)
        && selection
            .files
            .as_ref()
            .is_some_and(|f| f.protected_directory_policy.is_some())
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_STATIC_PROTECTED_DIRECTORY_SCOPE",
            "protected physical-directory conversion requires one static namespace without mixed PHP",
        ));
    }
    if selection.php.is_some()
        && selection
            .files
            .as_ref()
            .is_some_and(|f| f.php_policy.is_some())
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_STATIC_PHP_RETIREMENT_SCOPE",
            "PHP retirement cannot change a mixed PHP namespace; application sites must retain explicit native PHP mappings",
        ));
    }
    let header_limit = tuning::header_limit_plan(source, scope, ids, &selection)?;
    let proxy_tuning = tuning::proxy_tuning_plan(source, scope, ids, &selection)?;
    let admin_transport = if proxy_tuning.is_some() {
        None
    } else {
        admin_transport::plan(source, scope, ids, &selection)?
    };
    let options_preflight = tuning::options_preflight_plan(source, scope, ids, &selection)?;
    let proxy_allowlist = tuning::proxy_allowlist_plan(source, scope, ids, &selection)?;
    let compression_rules = tuning::compression_rules(source, scope, ids, &selection)?;
    let internal_recursion_rules =
        tuning::internal_recursion_rules(source, scope, ids, &selection)?;
    let location_headers = tuning::location_headers_plan(source, scope, ids, &selection)?;
    let (private_metadata_rules, private_metadata_headers) =
        web_admin::standalone_private_metadata(source, scope, ids, &selection)?;
    let proxy_aliases = proxy_aliases::plan(source, scope, ids, &selection)?;
    let mut web_admin = web_admin::plan(source, scope, ids, &selection)?;
    if web_admin.is_some() {
        web_admin::project(source, scope, ids, &selection)?;
    }
    let encoded_slashes = encoded_slashes::plan(source, scope, ids, &selection)?;
    let ssi_metadata = ssi_plan(source, scope, ids, &selection)?;
    let url_local = url_local_plan(source, scope, ids, &selection)?;
    let extra_projected: Vec<_> =
        ids.iter()
            .copied()
            .filter(|id| {
                !web_admin.as_ref().is_some_and(|admin| {
                    admin.rules.contains(id) || admin.private_rules.contains(id)
                }) && !url_local.as_ref().is_some_and(|p| p.rules.contains(id))
                    && !options_preflight
                        .as_ref()
                        .is_some_and(|p| p.rules.contains(id))
                    && !proxy_allowlist
                        .as_ref()
                        .is_some_and(|p| p.rules.contains(id))
                    && !proxy_aliases.as_ref().is_some_and(|p| p.rules.contains(id))
                    && !location_headers
                        .as_ref()
                        .is_some_and(|p| p.rules.contains(id))
                    && !compression_rules.contains(id)
                    && !internal_recursion_rules.contains(id)
                    && !private_metadata_rules.contains(id)
            })
            .collect();
    let ids = extra_projected.as_slice();
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    if selection
        .response_header_policy
        .as_deref()
        .is_some_and(|p| p != response_headers::V2_POLICY)
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_HEADER_CONTRACT",
            "unknown response_header_policy; require zubio_response_headers_v2",
        ));
    }
    let Selection {
        public_origin: origin,
        tls: tls_deployment,
        tls_security_policy,
        mut files,
        redirect_policy,
        redirect_rewrite_policy,
        php: php_deployment,
        client_ip_policy,
        proxy_policy,
        proxy_reverse_policy,
        proxy_charset_policy,
        proxy_mime_policy,
        body_policy,
        site_body_bytes,
        request_header_policy,
        proxy_environment_policy,
        balancer_policy,
        websocket_policy,
        proxy_tunnels,
        name_policy,
        ..
    } = selection;
    let alias_v2 = files
        .as_ref()
        .is_some_and(|f| f.alias_policy.as_deref() == Some(static_files::ALIAS_V2));
    let mut php_application =
        php::application::plan(source, scope, ids, php_deployment.as_ref(), files.as_mut())?;
    let application_content_ids;
    let ids = if let Some(application) = &php_application {
        application_content_ids = ids
            .iter()
            .copied()
            .filter(|id| !application.projected.contains(id))
            .collect::<Vec<_>>();
        application_content_ids.as_slice()
    } else {
        ids
    };
    let (client_ip, client_ip_rules) =
        client_ip::plan(source, scope, ids, client_ip_policy.as_deref())?;
    let site_names = names::selected(
        source,
        scope,
        name_policy.as_deref() == Some("zubio_ordered_names_v1"),
    )?;
    let mut rewrite_redirect = rewrite_redirects(
        source,
        scope,
        ids,
        redirect_rewrite_policy.as_deref(),
        &site_names,
        v2_headers,
    )?;
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let mapped_paths = proxy_policy.as_deref() == Some("zubio_proxy_paths_v1");
    if proxy_policy.is_some() && (!mapped_paths || source.source_kind != SourceKind::Apache) {
        return Err(fail(
            "E_PROXY_CONTRACT",
            "proxy path mapping requires explicit Apache zubio_proxy_paths_v1 policy",
        ));
    }
    if proxy_reverse_policy.is_some() && !mapped_paths {
        return Err(fail(
            "E_PROXY_REVERSE_CONTRACT",
            "reverse aliases require the explicit Apache proxy path policy and zubio_proxy_reverse_aliases_v1 contract",
        ));
    }
    if rewrite_redirect.iter().any(|r| r.hosts.is_empty())
        && (proxy_policy.is_some() || balancer_policy.is_some() || websocket_policy.is_some())
    {
        return Err(fail(
            "E_HTTPS_REDIRECT_REWRITE",
            "HTTPS redirects cannot discard proxy or upgrade contracts",
        ));
    }
    if !mapped_paths
        && ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| name(source, r) == "proxypassreverse")
    {
        return Err(fail(
            "E_PROXY_CONTRACT",
            "reverse response mapping requires explicit zubio_proxy_paths_v1 policy",
        ));
    }
    if (balancer_policy.is_some() || websocket_policy.is_some()) && !mapped_paths {
        return Err(fail(
            "E_BALANCER_CONTRACT",
            "balancer policy requires the explicit native proxy path policy",
        ));
    }
    if !mapped_paths
        && ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| balancers::supports(source, r))
    {
        return Err(fail(
            "E_BALANCER_CONTRACT",
            "source group worker state requires explicit native proxy/balancer mapping and cannot be discarded",
        ));
    }
    if !mapped_paths
        && rewrite_redirect.is_empty()
        && ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| websocket::supports(source, r))
    {
        return Err(fail(
            "E_WEBSOCKET_CONTRACT",
            "Upgrade rewrite mapping requires explicit proxy path and WebSocket policies",
        ));
    }
    let content_ids = content_ids(ids, &rewrite_redirect);
    let mut proxies = if mapped_paths {
        paths::plan_with_options(
            source,
            scope,
            &content_ids,
            balancer_policy.as_deref(),
            websocket_policy.as_deref(),
            proxy_reverse_policy.as_deref(),
            v2_headers,
        )?
    } else {
        vec![]
    };
    if let Some(pool) = http_pool {
        if !pool.v2 {
            let Some((&rule_id, opts)) = pool.rules.iter().next() else {
                return Err(fail("E_HTTP_POOL_SCOPE", "missing HTTP pool proof"));
            };
            if proxies.len() != 1 || !proxies[0].set_literal_pool(opts.pool.clone()) {
                return Err(issue(
                    scope,
                    Some(rule_id),
                    "E_HTTP_POOL_SCOPE",
                    "literal worker policy has no single unchanged non-upgrade root HTTP mapping",
                ));
            }
        } else {
            let mut matched = 0usize;
            for proxy in &mut proxies {
                if let Some(opts) = pool.rules.get(&proxy.pass_rule) {
                    proxy.apply_pool_options(opts);
                    matched += 1;
                }
            }
            if matched != pool.rules.len() {
                return Err(fail(
                    "E_HTTP_POOL_SCOPE",
                    "literal HTTP pool options could not bind to every qualified ProxyPass route",
                ));
            }
        }
    }
    if let Some(allowlist) = &proxy_allowlist {
        allowlist.verify_proxies(scope, &mut proxies)?;
    }
    if let Some(transport) = &admin_transport {
        for proxy in &mut proxies {
            proxy.inherit_balanced_response_timeout(transport.proxy_seconds);
        }
    }
    if let Some(seconds) = proxy_tuning.as_ref().and_then(|p| p.proxy_seconds) {
        for proxy in &mut proxies {
            proxy.inherit_response_timeout(seconds);
        }
    }
    if let Some(admin) = &mut web_admin {
        admin.bind(source, scope, ids, &proxies)?;
    }
    let r = rule(source, scope)
        .ok_or_else(|| fail("E_SITE_SCOPE", "source site occurrence is missing"))?;
    let (levels, cohort, tls) = match source.source_kind {
        SourceKind::Apache => {
            let (listen, address) = apache_listener(source, scope)?;
            let levels = vec![None, Some(scope)];
            let tls = value(source, scalar(source, scope, ids, "sslengine", &levels)?)
                .is_some_and(|v| v.eq_ignore_ascii_case("on"));
            (levels, format!("{listen}|{address}"), tls)
        }
        SourceKind::Nginx => {
            let http = r
                .parent
                .filter(|id| rule(source, *id).is_some_and(|r| name(source, r) == "http"))
                .ok_or_else(|| {
                    fail("E_SITE_SCOPE", "server must be a direct HTTP context child")
                })?;
            let location = redirects::root_location(source, scope, ids)?;
            let listen =
                scalar(source, scope, ids, "listen", &[Some(scope)])?.ok_or_else(|| {
                    fail(
                        "E_SOURCE_LISTENER",
                        "require one explicit server-local listen",
                    )
                })?;
            let a = args(source, listen.id);
            let cohort = a.first().and_then(|v| listen_key(v)).ok_or_else(|| {
                fail(
                    "E_SOURCE_LISTENER",
                    "listen needs a numeric address or explicit port",
                )
            })?;
            (
                [None, Some(http), Some(scope)]
                    .into_iter()
                    .chain(location.map(Some))
                    .collect::<Vec<_>>(),
                cohort,
                a.iter().skip(1).any(|v| v == "ssl"),
            )
        }
    };
    let http_protocols = if let Some(contract) = http_protocol_contract {
        Some(protocols::plan(source, scope, ids, tls, contract)?)
    } else {
        None
    };
    let (cert_key, key_key) = if source.source_kind == SourceKind::Apache {
        ("sslcertificatefile", "sslcertificatekeyfile")
    } else {
        ("ssl_certificate", "ssl_certificate_key")
    };
    let tls_security = tls_security::plan(source, scope, ids, tls_security_policy.as_deref(), tls)?;
    let cert = value(source, scalar(source, scope, ids, cert_key, &levels)?);
    let key = value(source, scalar(source, scope, ids, key_key, &levels)?);
    let certificate = match (tls, cert, key) {
        (true, Some(cert), Some(key))
            if Path::new(cert).is_absolute() && Path::new(key).is_absolute() =>
        {
            Some((cert.into(), key.into()))
        }
        (false, None, None) => None,
        _ => {
            return Err(fail(
                "E_TLS_MAPPING",
                "require a complete literal absolute certificate/key pair only for an enabled TLS site",
            ));
        }
    };
    let chain_certificate = if source.source_kind == SourceKind::Apache {
        value(
            source,
            scalar(source, scope, ids, "sslcertificatechainfile", &levels)?,
        )
    } else {
        None
    };
    if chain_certificate.is_some_and(|chain| !tls || !Path::new(chain).is_absolute()) {
        return Err(fail(
            "E_TLS_MAPPING",
            "a separate chain requires enabled TLS and an explicit absolute path",
        ));
    }
    let chain_certificate = chain_certificate.map(PathBuf::from);
    let tls_assets::Assets {
        certificate,
        chain_certificate,
    } = tls_assets::map(
        source,
        scope,
        certificate,
        chain_certificate,
        tls_deployment,
    )?;
    let origin_uri = origin
        .parse::<Uri>()
        .map_err(|_| fail("E_PUBLIC_ORIGIN", "invalid explicit public origin"))?;
    if origin_uri.scheme_str() != Some(if tls { "https" } else { "http" }) {
        return Err(fail(
            "E_PUBLIC_ORIGIN",
            "explicit public origin scheme must match source TLS policy",
        ));
    }
    names::validate_origin(source, scope, &origin_uri)?;
    let v2_redirects = redirect_policy.as_deref() == Some(redirects::V2_POLICY);
    let mut redirects = redirects::plan_with_options(source, scope, ids, v2_headers, v2_redirects)?;
    redirects.append(&mut rewrite_redirect);
    if (!redirects.is_empty() || redirect_policy.is_some())
        && !matches!(
            redirect_policy.as_deref(),
            Some("zubio_redirect_v1" | redirects::V2_POLICY)
        )
    {
        return Err(fail(
            "E_REDIRECT_CONTRACT",
            "literal redirect conversion requires explicit zubio_redirect_v1 policy for native empty bodies, bounded output and strict namespace guards",
        ));
    }
    let root_redirect = redirects
        .iter()
        .position(|r| r.hosts.is_empty() && !r.exact && r.path == "/")
        .map(|i| redirects.remove(i));
    if web_admin.is_some() && (root_redirect.is_some() || !redirects.is_empty()) {
        return Err(fail(
            "E_WEB_ADMIN_NAMESPACE",
            "administration cannot be combined with competing source redirects",
        ));
    }
    let ws_loc_rules =
        tuning::websocket_location_plan(source, scope, ids, websocket_policy.as_deref())
            .ok()
            .flatten()
            .map(|p| p.rules)
            .unwrap_or_default();
    let access_ids: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !ws_loc_rules.contains(id))
        .collect();
    let (mut access, access_rules) = access::plan(source, scope, &access_ids, &levels)?;
    let root_http_charset = files.is_none()
        && php_deployment.is_none()
        && root_redirect.is_none()
        && redirects.is_empty()
        && if mapped_paths {
            proxies.len() == 1 && proxies[0].fixed_root_http()
        } else {
            proxy_handler(source, scope, ids, &levels).is_ok()
        };
    let charset = charset::plan(
        source,
        scope,
        ids,
        proxy_charset_policy.as_deref(),
        root_http_charset,
    )?;
    let unchanged_root = !mapped_paths
        || proxies
            .first()
            .is_some_and(paths::Plan::unchanged_root_http);
    let closed_proxy_v2 = files.is_none()
        && php_deployment.is_none()
        && root_redirect.is_none()
        && redirects.iter().all(|r| !r.hosts.is_empty())
        && (proxy_allowlist.is_some()
            || (mapped_paths
                && proxies.len() == 1
                && proxies[0].root_any_http()
                && !proxies[0].target_url_is_ws()));
    let mime = mime::plan(
        source,
        scope,
        ids,
        proxy_mime_policy.as_deref(),
        if proxy_mime_policy.as_deref() == Some("zubio_web_admin_mime_v1") {
            web_admin.is_some() && proxies.len() == 1 && proxies[0].root_balanced_namespace()
        } else if proxy_mime_policy.as_deref() == Some("zubio_proxy_mime_v2") {
            closed_proxy_v2
        } else {
            root_http_charset && unchanged_root
        },
    )?;
    let mut protected_dir_guards = Vec::new();
    let (mut handler, file_rules) = if let Some(root) = root_redirect {
        if files.is_some()
            || static_files::present(
                source,
                &ids.iter()
                    .copied()
                    .filter(|id| !root.rules.contains(id))
                    .collect::<Vec<_>>(),
            )
            || ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .any(|r| matches!(name(source, r).as_str(), "proxy_pass" | "proxypass"))
        {
            return Err(fail(
                "E_REDIRECT_HANDLER",
                "a whole-site redirect cannot discard file/proxy declarations or an explicit files deployment; remove unresolved content policy",
            ));
        }
        (HandlerPlan::Redirect(root), BTreeSet::new())
    } else if let Some(files) = files {
        if origin_uri
            .host()
            .is_none_or(|host| !host.eq_ignore_ascii_case(&site_names[0]))
            || origin_uri.port_u16().is_some()
        {
            return Err(fail(
                "E_STATIC_ORIGIN",
                "canonical static redirects require the primary source name and protocol-default public port",
            ));
        }
        if proxies.iter().any(|plan| plan.path == "/")
            || !mapped_paths
                && ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .any(|r| matches!(name(source, r).as_str(), "proxypass" | "proxy_pass"))
        {
            return Err(fail(
                "E_STATIC_HANDLER",
                "a static root cannot also select a proxy handler",
            ));
        }
        // Only independently qualified proxy translations leave the filesystem
        // planning view. Keep all other declarations (including headers, access,
        // contexts and unclaimed translations) and the original report intact.
        let alias_v2 = files.alias_policy.as_deref() == Some(static_files::ALIAS_V2);
        let php_app_mixed =
            php_application.is_some() && (!proxies.is_empty() || !redirects.is_empty());
        let file_ids = ((files.alias_policy.as_deref() == Some("zubio_alias_directories_v1")
            && !proxies.is_empty())
            || alias_v2
            || php_app_mixed)
            .then(|| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        !rule(source, *id).is_some_and(|r| {
                            (matches!(name(source, r).as_str(), "proxypass" | "proxypassreverse")
                                && proxies.iter().any(|proxy| proxy.rules.contains(id)))
                                || ((alias_v2 || php_app_mixed)
                                    && matches!(
                                        name(source, r).as_str(),
                                        "redirect"
                                            | "redirectmatch"
                                            | "redirectpermanent"
                                            | "redirecttemp"
                                    )
                                    && redirects.iter().any(|redir| redir.rules.contains(id)))
                        })
                    })
                    .collect::<Vec<_>>()
            });
        protected_dir_guards = static_files::protected_directory_guards(
            source,
            scope,
            file_ids.as_deref().unwrap_or(ids),
            &files,
        );
        let (plan, rules) = static_files::plan(
            source,
            scope,
            file_ids.as_deref().unwrap_or(ids),
            &levels,
            files,
        )?;
        if !plan.aliases.is_empty()
            && ((php_deployment.is_some() && !(alias_v2 && php_application.is_some()))
                || (!alias_v2 && !redirects.is_empty()))
        {
            return Err(fail(
                "E_ALIAS_PHASE",
                "directory alias conversion requires a static namespace without PHP or early redirect routes",
            ));
        }
        if plan.aliases.iter().any(|alias| {
            let base = alias.path.trim_end_matches('/');
            proxies.iter().any(|proxy| {
                if alias_v2
                    && !alias.exact
                    && proxy.path.len() > alias.path.len()
                    && crate::routing::path_prefix(&proxy.path, &alias.path)
                {
                    // Proxy prefix is strictly more specific than the directory alias:
                    // Apache mod_proxy and Zubio longest-prefix agree identically.
                    return false;
                }
                if alias_v2 && alias.exact {
                    return crate::routing::path_prefix(&alias.path, &proxy.path);
                }
                // Both source mappings use component boundaries. Keep the
                // bare directory redirect in the alias namespace as well.
                crate::routing::path_prefix(base, &proxy.path)
                    || crate::routing::path_prefix(proxy.path.trim_end_matches('/'), base)
            })
        }) {
            return Err(fail(
                "E_ALIAS_PROXY_ORDER",
                "directory alias and proxy component namespaces must be disjoint; overlapping source phases require separate conversion",
            ));
        }
        if let Some(policy) = &plan.access_files {
            if php_deployment.is_some() && php_application.is_none()
                || !policy.directories.is_empty() && php_application.is_some()
                || (!policy.static_htaccess
                    && !policy.php_htaccess
                    && (!proxies.is_empty() || !redirects.is_empty()))
            {
                return Err(fail(
                    "E_ACCESS_FILE_PHASE",
                    "access snapshots require one static namespace without PHP, proxy or early redirect handlers",
                ));
            }
            if !policy.static_htaccess && !policy.php_htaccess {
                access = config::Access {
                    allow: policy.root.allow.clone(),
                    deny: policy.root.deny.clone(),
                };
            }
        }
        if plan.basic_auth.is_some()
            && (!proxies.is_empty() || redirects.iter().any(|r| !r.hosts.is_empty()))
        {
            return Err(fail(
                "E_AUTH_CONTRACT",
                "directory authentication cannot be promoted across proxy or early host-redirect phases without a qualified source identity policy",
            ));
        }
        (HandlerPlan::Static(Box::new(plan)), rules)
    } else {
        let file_ids = ids
            .iter()
            .copied()
            .filter(|id| !charset.as_ref().is_some_and(|p| p.rules.contains(id)))
            .filter(|id| !mime.as_ref().is_some_and(|p| p.rules.contains(id)))
            .collect::<Vec<_>>();
        if static_files::present(source, &file_ids) {
            return Err(fail(
                "E_STATIC_CONTRACT",
                "remaining file or representation policy cannot be discarded by this proxy mapping; static serving requires an explicit files contract",
            ));
        }
        if mapped_paths {
            if proxy_allowlist.is_none() && !proxies.iter().any(|plan| plan.path == "/") {
                return Err(fail(
                    "E_STATIC_CONTRACT",
                    "partial proxy mappings require an explicit static root for the remaining namespace",
                ));
            }
            (HandlerPlan::Absent, BTreeSet::new())
        } else {
            (proxy_handler(source, scope, ids, &levels)?, BTreeSet::new())
        }
    };
    let (mut response_headers, header_rules) = match &mut handler {
        HandlerPlan::Redirect(root) => (
            std::mem::take(&mut root.response_headers),
            std::mem::take(&mut root.header_rules),
        ),
        HandlerPlan::Static(files) => response_headers::plan_with_policy(
            source,
            scope,
            ids,
            &files.policy_levels,
            v2_headers,
        )?,
        _ => response_headers::plan_with_policy(source, scope, ids, &levels, v2_headers)?,
    };
    let mut query_guards = Vec::new();
    let mut well_known = Vec::new();
    if let HandlerPlan::Static(files) = &mut handler
        && let Some(policy) = &mut files.access_files
    {
        if policy.static_htaccess {
            query_guards = std::mem::take(&mut policy.query_guards);
            for mut redir in std::mem::take(&mut policy.redirects) {
                if redir.response_headers.is_empty() && !response_headers.is_empty() {
                    redir.response_headers = response_headers
                        .iter()
                        .map(|h| config::ResponseHeader {
                            name: h.name.clone(),
                            operation: h.operation,
                            value: h.value.clone(),
                            statuses: h.statuses.clone(),
                        })
                        .collect();
                }
                redirects.push(redir);
            }
        }
        if policy.php_htaccess {
            well_known.extend(std::mem::take(&mut policy.well_known));
            for h in std::mem::take(&mut policy.extra_response_headers) {
                if !response_headers
                    .iter()
                    .any(|existing| existing.name.eq_ignore_ascii_case(&h.name))
                {
                    response_headers.push(h);
                }
            }
            if let Some(app) = &mut php_application {
                if policy.strip_trailing_slash {
                    app.strip_trailing_slash = true;
                }
                if policy.front_controller {
                    app.front_controller = true;
                }
                app.rewrites
                    .extend(std::mem::take(&mut policy.fastcgi_rewrites));
                if !policy.extra_env.is_empty() {
                    let mut merged: BTreeMap<String, String> = app
                        .environment
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    for (k, v) in std::mem::take(&mut policy.extra_env) {
                        merged.insert(k, v);
                    }
                    app.environment = config::FastcgiEnvironment::from(merged);
                }
            }
        }
    }
    if php_deployment.is_some()
        && matches!(&handler, HandlerPlan::Static(files) if files.basic_auth.is_some())
    {
        return Err(fail(
            "E_AUTH_CONTRACT",
            "authenticated PHP conversion requires a separately qualified CGI identity policy",
        ));
    }
    let php = if let Some(app) = &php_application {
        let static_htaccess = matches!(
            &handler,
            HandlerPlan::Static(files)
                if files.access_files.as_ref().is_some_and(|p| p.static_htaccess)
        );
        let allowed_redirects = redirects.is_empty()
            || (v2_redirects
                && redirects.iter().all(|r| {
                    r.exact
                        || (static_htaccess
                            && r.path != "/"
                            && !app
                                .names
                                .iter()
                                .any(|script| crate::routing::path_prefix(script, &r.path)))
                }));
        let allowed_proxies =
            proxies.is_empty() || (mapped_paths && !proxies.iter().any(|p| p.path == "/"));
        if !allowed_proxies
            || !allowed_redirects
            || !matches!(
                &handler,
                HandlerPlan::Static(files)
                    if (files.aliases.is_empty() || alias_v2)
                        && files.basic_auth.is_none()
                        && files.access_files.as_ref().is_none_or(|p| p.directories.is_empty())
            )
        {
            return Err(fail(
                "E_PHP_APPLICATION",
                "a PHP application requires one qualified whole-root static namespace without other handlers, unconfigured aliases, authentication or access-file snapshots",
            ));
        }
        Vec::new()
    } else {
        php::plan(
            source,
            scope,
            ids,
            match &handler {
                HandlerPlan::Static(files) => Some(files),
                _ => None,
            },
            &origin,
            php_deployment,
        )?
    };
    let mut location_header_rules = BTreeSet::new();
    if let Some(loc_plan) = location_headers {
        location_header_rules = loc_plan.rules;
        for loc in &loc_plan.locations {
            for proxy in &mut proxies {
                if crate::routing::path_prefix(&proxy.path, &loc.prefix) {
                    proxy.append_headers(&loc.headers, &loc.header_rules);
                }
            }
            if let HandlerPlan::Static(files) = &mut handler {
                for mount in &mut files.aliases {
                    if crate::routing::path_prefix(&mount.path, &loc.prefix) {
                        for h in &loc.headers {
                            mount.response_headers.push(config::ResponseHeader {
                                name: h.name.clone(),
                                operation: h.operation,
                                value: h.value.clone(),
                                statuses: h.statuses.clone(),
                            });
                        }
                        mount.header_rules.extend(&loc.header_rules);
                    }
                }
            }
        }
    }
    if proxies.iter().any(|proxy| {
        redirects.iter().any(|redirect| {
            redirect.hosts.is_empty()
                && if redirect.exact {
                    crate::routing::path_prefix(&redirect.path, &proxy.path)
                } else {
                    redirect.path.starts_with(&proxy.path) || proxy.path.starts_with(&redirect.path)
                }
        }) || php
            .iter()
            .any(|entry| entry.path.starts_with(&proxy.path) || proxy.path.starts_with(&entry.path))
    }) {
        return Err(fail(
            "E_PROXY_ORDER",
            "proxy mappings overlap redirect/PHP policy whose source phase ordering has not been qualified",
        ));
    }
    for (index, entry) in php.iter().enumerate() {
        if redirects.iter().any(|r| {
            source.source_kind == SourceKind::Apache
                && !r.exact
                && crate::routing::path_prefix(&entry.path, &r.path)
                || r.path == entry.path
        }) || php[index + 1..]
            .iter()
            .any(|other| other.path == entry.path)
        {
            return Err(fail(
                "E_PHP_ORDER",
                "PHP entries overlap a redirect or duplicate another entry; source handler phases and order cannot be replaced by native exact precedence",
            ));
        }
    }
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        (response_headers::supports(source, r) || (v2_headers && response_headers::supports_v2(source, r)))
            && !header_rules.contains(&r.id)
            && !redirects
                .iter()
                .any(|plan| plan.header_rules.contains(&r.id))
            && !php.iter().any(|plan| plan.header_rules.contains(&r.id))
            && !proxies.iter().any(|plan| plan.header_rules.contains(&r.id))
            && !proxy_aliases
                .as_ref()
                .is_some_and(|p| p.mounts.iter().any(|m| m.header_rules.contains(&r.id)))
            && !matches!(&handler, HandlerPlan::Static(files) if files.aliases.iter().any(|mount| mount.header_rules.contains(&r.id)))
    }) {
        return Err(fail(
            "E_HEADER_SCOPE",
            "a recognized response header has no effective native route; unresolved contexts cannot be discarded",
        ));
    }
    let tunnels = tunnels::plan(source.source_kind, scope, proxy_tunnels, &handler, &proxies)?;
    let mut body_limit =
        body_limits::plan(source, scope, ids, body_policy.as_deref(), site_body_bytes)?;
    if let Some(allowlist) = &proxy_allowlist {
        if body_limit.is_some() {
            return Err(fail(
                "E_BODY_LIMIT_PHASE",
                "allowlist body limit cannot be combined with a separate body_policy",
            ));
        }
        body_limit = Some(body_limits::Plan {
            bytes: allowlist.body_bytes,
            rules: allowlist.body_rules.clone(),
        });
    }
    if body_limit.is_some()
        && (matches!(handler, HandlerPlan::Redirect(_))
            || (!redirects.is_empty() && (!v2_redirects || redirects.iter().any(|r| !r.exact))))
    {
        return Err(fail(
            "E_BODY_LIMIT_PHASE",
            "request-body limit conversion cannot move admission across early redirect phases",
        ));
    }
    let root_http = matches!(
        handler,
        HandlerPlan::Proxy {
            fallback: false,
            ..
        }
    ) && proxies.is_empty()
        || matches!(handler, HandlerPlan::Absent)
            && proxies.len() == 1
            && proxies[0].fixed_root_http();
    let root_http_ws = matches!(handler, HandlerPlan::Absent)
        && proxies.len() == 1
        && proxies[0].root_http_with_optional_ws();
    let request_header_eligible = match request_header_policy.as_deref() {
        Some(request_headers::IDENTITY_V2_POLICY | request_headers::DOCS_IDENTITY_POLICY) => {
            (root_http || root_http_ws) && redirects.is_empty() && php.is_empty()
        }
        Some(request_headers::XFF_POLICY) => {
            (closed_proxy_v2 || root_http || root_http_ws) && php.is_empty()
        }
        _ => {
            root_http
                && redirects.is_empty()
                && php.is_empty()
                && (!matches!(
                    request_header_policy.as_deref(),
                    Some(
                        request_headers::FIXED_HOST_POLICY
                            | request_headers::DERIVED_POLICY
                            | request_headers::CLIENT_IP_POLICY
                    )
                ) || unchanged_root)
        }
    };
    let request_headers = request_headers::plan(
        source,
        scope,
        ids,
        request_header_policy.as_deref(),
        &origin_uri,
        request_header_eligible,
    )?;
    if let Some(fixed_host) = request_headers
        .as_ref()
        .and_then(|p| p.fixed_host.as_deref())
    {
        match &mut handler {
            HandlerPlan::Proxy {
                authority,
                authority_policy,
                fallback: false,
                ..
            } => {
                *authority = fixed_host.to_owned();
                *authority_policy = config::ProxyAuthority::Configured;
            }
            HandlerPlan::Absent if proxies.len() == 1 && proxies[0].set_fixed_host(fixed_host) => {}
            _ => {
                return Err(fail(
                    "E_REQUEST_HEADER_SCOPE",
                    "fixed Host has no single qualified native root HTTP upstream",
                ));
            }
        }
    }
    if proxy_reverse_policy.is_some() && !(root_http && redirects.is_empty() && php.is_empty()) {
        return Err(fail(
            "E_PROXY_REVERSE_CONTRACT",
            "reverse aliases require one fixed root HTTP proxy without mixed file/PHP/upgrade/redirect phases",
        ));
    }
    let env_eligible = match proxy_environment_policy.as_deref() {
        Some("zubio_web_admin_environment_v1") => {
            web_admin.is_some() && proxies.len() == 1 && proxies[0].root_balanced_namespace()
        }
        Some(environment::MODERN_HTTP11_POLICY) => {
            (root_http || root_http_ws) && redirects.is_empty() && php.is_empty()
        }
        _ => {
            (root_http
                || (root_http_ws
                    && websocket_policy.as_deref() == Some(tuning::WS_LOCATION_POLICY)))
                && redirects.is_empty()
                && php.is_empty()
        }
    };
    let environment = environment::plan(
        source,
        scope,
        ids,
        proxy_environment_policy.as_deref(),
        env_eligible,
    )?;
    if environment.as_ref().is_some_and(|env| env.close) {
        if let HandlerPlan::Proxy { pool, .. } = &mut handler {
            *pool = closed_pool();
        } else {
            for proxy in &mut proxies {
                proxy.close_pool();
            }
        }
    }
    if let Some(seconds) = proxy_tuning.as_ref().and_then(|p| p.proxy_seconds)
        && let HandlerPlan::Proxy { pool, .. } = &mut handler
    {
        pool.response_timeout_seconds.get_or_insert(seconds);
    }
    Ok(Plan {
        scope,
        cohort,
        certificate,
        chain_certificate,
        http_protocols,
        client_ip,
        client_ip_rules,
        names: site_names,
        origin,
        handler,
        access,
        access_rules,
        url_local,
        response_headers,
        header_rules,
        file_rules,
        redirects,
        php,
        php_application,
        proxies,
        proxy_aliases,
        web_admin,
        admin_transport,
        header_limit,
        proxy_tuning,
        options_preflight,
        proxy_allowlist,
        compression_rules,
        internal_recursion_rules,
        query_guards,
        private_metadata_rules,
        private_metadata_headers,
        read_only,
        tunnels,
        body_limit,
        request_headers,
        environment,
        charset,
        site_charset,
        mime,
        ssi_metadata,
        tls_security,
        encoded_slashes,
        native_error_rules,
        error_documents,
        error_document_rules,
        location_header_rules,
        protected_dir_guards,
        well_known,
        retired_packages,
        slash_rules: ids
            .iter()
            .copied()
            .filter(|id| {
                rule(source, *id).is_some_and(|r| {
                    matches!(name(source, r).as_str(), "mergeslashes" | "merge_slashes")
                })
            })
            .collect(),
    })
}

fn proxy_handler(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
) -> Result<HandlerPlan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let (endpoint, authority, original, authority_policy, pool) = match source.source_kind {
        SourceKind::Apache => {
            if value(source, scalar(source, scope, ids, "proxyrequests", levels)?)
                .is_some_and(|v| !v.eq_ignore_ascii_case("off"))
            {
                return Err(fail(
                    "E_PROXY_POLICY",
                    "forward proxy activation is not a native reverse-proxy mapping",
                ));
            }
            let authority_policy = match value(
                source,
                scalar(source, scope, ids, "proxypreservehost", levels)?,
            ) {
                None => config::ProxyAuthority::Configured,
                Some(v) if v.eq_ignore_ascii_case("off") => config::ProxyAuthority::Configured,
                Some(v) if v.eq_ignore_ascii_case("on") => config::ProxyAuthority::ValidatedRequest,
                _ => {
                    return Err(fail(
                        "E_PROXY_POLICY",
                        "unresolved effective Host preservation policy",
                    ));
                }
            };
            let pass =
                scalar(source, scope, ids, "proxypass", &[Some(scope)])?.ok_or_else(|| {
                    fail(
                        "E_PROXY_ROUTE",
                        "require one fixed root ProxyPass with a qualified reuse policy",
                    )
                })?;
            let a = args(source, pass.id);
            if !(2..=3).contains(&a.len()) || a[0] != "/" || apache_reuse(a).is_none() {
                return Err(fail(
                    "E_PROXY_ROUTE",
                    "non-root mappings, ordering, options and reuse policies remain blocked",
                ));
            }
            let (endpoint,authority)=apache_target(&a[1]).ok_or_else(||fail("E_PROXY_TARGET","require root HTTP URL with private numeric TCP address or explicit Unix path and authority; no credentials/URI replacement"))?;
            let pool = if apache_reuse(a) == Some(false) {
                closed_pool()
            } else {
                config::Pool::default()
            };
            (endpoint, authority, false, authority_policy, pool)
        }
        SourceKind::Nginx => {
            for (key, expected) in [
                ("proxy_http_version", "1.1"),
                ("proxy_buffering", "off"),
                ("proxy_request_buffering", "off"),
                ("proxy_next_upstream", "off"),
                ("proxy_redirect", "off"),
            ] {
                if value(source, scalar(source, scope, ids, key, levels)?) != Some(expected) {
                    return Err(fail(
                        "E_PROXY_POLICY",
                        "require explicit HTTP/1.1, buffering/request-buffering off, next-upstream off and redirect rewriting off",
                    ));
                }
            }
            let mut headers = vec![];
            for level in levels {
                let local: Vec<_> = ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.parent == *level && name(source, r) == "proxy_set_header")
                    .collect();
                if !local.is_empty() {
                    headers = local;
                }
            }
            let (mut host, mut connection) = (None, None);
            for r in headers {
                let a = args(source, r.id);
                if a.len() != 2 {
                    return Err(fail(
                        "E_PROXY_HEADERS",
                        "malformed effective proxy header array",
                    ));
                }
                let slot = if a[0].eq_ignore_ascii_case("host") {
                    &mut host
                } else if a[0].eq_ignore_ascii_case("connection") {
                    &mut connection
                } else {
                    return Err(fail("E_PROXY_HEADERS", "unmapped effective proxy header"));
                };
                if slot.replace(a[1].clone()).is_some() {
                    return Err(fail(
                        "E_PROXY_HEADERS",
                        "duplicate effective proxy header name",
                    ));
                }
            }
            let authority=host.filter(|v|config::valid_authority(v)).ok_or_else(||fail("E_PROXY_HEADERS","require an effective literal Host and Connection close at the same inherited header-array level"))?;
            if connection.as_deref() != Some("close") {
                return Err(fail(
                    "E_PROXY_HEADERS",
                    "require explicit Connection close; direct URL backend reuse is disabled",
                ));
            }
            let location = levels
                .last()
                .copied()
                .flatten()
                .ok_or_else(|| fail("E_PROXY_ROUTE", "root location is missing"))?;
            let pass =
                scalar(source, scope, ids, "proxy_pass", &[Some(location)])?.ok_or_else(|| {
                    fail(
                        "E_PROXY_ROUTE",
                        "root location requires a direct fixed proxy_pass",
                    )
                })?;
            let endpoint=value(source,Some(pass)).and_then(nginx_target).ok_or_else(||fail("E_PROXY_TARGET","require a URI-less HTTP private numeric TCP or pathname Unix URL; groups/DNS/URI replacement are blocked"))?;
            (
                endpoint,
                authority,
                true,
                config::ProxyAuthority::Configured,
                closed_pool(),
            )
        }
    };
    Ok(HandlerPlan::Proxy {
        endpoint,
        authority,
        authority_policy,
        original,
        fallback: false,
        pool,
    })
}

fn apache_reuse(values: &[String]) -> Option<bool> {
    match values {
        [_, _] => Some(true),
        [_, _, option] if option.eq_ignore_ascii_case("disablereuse=off") => Some(true),
        [_, _, option] if option.eq_ignore_ascii_case("disablereuse=on") => Some(false),
        _ => None,
    }
}

pub(super) fn closed_pool() -> config::Pool {
    config::Pool {
        reuse: false,
        idle_connections: 0,
        ..config::Pool::default()
    }
}

pub(super) fn retained_rules(source: &Report) -> BTreeSet<usize> {
    use crate::discovery::Intent;
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    let mut blocked = BTreeSet::new();
    for r in &source.rules {
        let n = name(source, r);
        let critical = matches!(r.intent, Intent::Names | Intent::Tls | Intent::Include)
            || matches!(
                n.as_str(),
                "virtualhost"
                    | "serverroot"
                    | "define"
                    | "undefine"
                    | "use"
                    | "macro"
                    | "traceenable"
            )
            || n.starts_with("ssl");
        let incompatible_identity = n.starts_with("remoteip")
            && (!matches!(
                n.as_str(),
                "remoteipheader"
                    | "remoteipinternalproxy"
                    | "remoteiptrustedproxy"
                    | "remoteipinternalproxylist"
                    | "remoteiptrustedproxylist"
            ) || n == "remoteipheader"
                && (args(source, r.id).len() != 1
                    || !args(source, r.id)[0].eq_ignore_ascii_case("X-Forwarded-For")));
        if critical || incompatible_identity {
            blocked.insert(r.id);
            let mut parent = r.parent;
            for _ in 0..32 {
                let Some(id) = parent else {
                    break;
                };
                blocked.insert(id);
                parent = rule(source, id).and_then(|r| r.parent);
            }
        }
    }
    source
        .rules
        .iter()
        .filter(|r| !blocked.contains(&r.id))
        .map(|r| r.id)
        .collect()
}

pub(super) fn fallback_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    origin: String,
    contract: Fallback,
) -> Result<Plan, Vec<Issue>> {
    fallback_inner(source, scope, ids, origin, contract).map_err(|error| vec![error])
}

fn fallback_inner(
    source: &Report,
    scope: usize,
    ids: &[usize],
    origin: String,
    contract: Fallback,
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail(
            "E_FALLBACK_SOURCE",
            "nginx policy cannot be called retained by Apache without a separate qualified mapping",
        ));
    }
    if contract.authority_policy != "validated_request"
        || contract.https_policy != "trusted_forwarded"
        || contract.client_ip_policy != "trusted_forwarded"
        || contract.application_policy != "retained_apache"
    {
        return Err(fail(
            "E_FALLBACK_CONTRACT",
            "declare validated request authority, trusted forwarded HTTPS/client IP and complete retained Apache application policy",
        ));
    }
    let site = rule(source, scope).ok_or_else(|| fail("E_SITE_SCOPE", "missing source site"))?;
    if site.parent.is_some() || site.code != "R_BEHAVIOR" {
        return Err(fail(
            "E_FALLBACK_IDENTITY",
            "fallback requires an unconditional top-level literal source virtual host",
        ));
    }
    let (listen, address) = apache_listener(source, scope)?;
    let levels = [None, Some(scope)];
    let tls_rule = scalar(source, scope, ids, "sslengine", &levels)?;
    let tls = match value(source, tls_rule)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("off") => false,
        Some("on") => true,
        _ => return Err(fail("E_TLS_MAPPING", "unresolved effective TLS activation")),
    };
    let cert = value(
        source,
        scalar(source, scope, ids, "sslcertificatefile", &levels)?,
    );
    let key = value(
        source,
        scalar(source, scope, ids, "sslcertificatekeyfile", &levels)?,
    );
    let certificate = match (tls, cert, key) {
        (true, Some(cert), Some(key))
            if Path::new(cert).is_absolute() && Path::new(key).is_absolute() =>
        {
            Some((cert.into(), key.into()))
        }
        (false, None, None) => None,
        _ => {
            return Err(fail(
                "E_TLS_MAPPING",
                "require complete source TLS references matching the selected frontend",
            ));
        }
    };
    let chain_certificate = value(
        source,
        scalar(source, scope, ids, "sslcertificatechainfile", &levels)?,
    );
    if chain_certificate.is_some_and(|chain| !tls || !Path::new(chain).is_absolute()) {
        return Err(fail(
            "E_TLS_MAPPING",
            "a separate chain requires enabled TLS and an explicit absolute path",
        ));
    }
    let chain_certificate = chain_certificate.map(PathBuf::from);
    let parsed = origin
        .parse::<Uri>()
        .map_err(|_| fail("E_PUBLIC_ORIGIN", "invalid fallback public origin"))?;
    if parsed.scheme_str() != Some(if tls { "https" } else { "http" }) {
        return Err(fail(
            "E_PUBLIC_ORIGIN",
            "fallback public scheme must match resolved source TLS activation",
        ));
    }
    names::validate_origin(source, scope, &parsed)?;
    let authority = parsed
        .authority()
        .ok_or_else(|| fail("E_PUBLIC_ORIGIN", "fallback public authority is required"))?
        .as_str()
        .to_owned();
    Ok(Plan {
        scope,
        cohort: format!("{listen}|{address}"),
        certificate,
        chain_certificate,
        http_protocols: None,
        client_ip: None,
        client_ip_rules: BTreeSet::new(),
        names: names(source, scope)?,
        origin,
        handler: HandlerPlan::Proxy {
            endpoint: contract.endpoint,
            authority,
            authority_policy: config::ProxyAuthority::ValidatedRequest,
            original: true,
            fallback: true,
            pool: contract.pool,
        },
        access: config::Access::default(),
        access_rules: BTreeSet::new(),
        url_local: None,
        response_headers: vec![],
        header_rules: BTreeSet::new(),
        file_rules: BTreeSet::new(),
        redirects: vec![],
        php: vec![],
        php_application: None,
        proxies: vec![],
        proxy_aliases: None,
        web_admin: None,
        admin_transport: None,
        header_limit: None,
        proxy_tuning: None,
        options_preflight: None,
        proxy_allowlist: None,
        compression_rules: BTreeSet::new(),
        internal_recursion_rules: BTreeSet::new(),
        query_guards: vec![],
        private_metadata_rules: BTreeSet::new(),
        private_metadata_headers: BTreeSet::new(),
        read_only: None,
        tunnels: tunnels::Map::new(),
        slash_rules: BTreeSet::new(),
        body_limit: None,
        request_headers: None,
        environment: None,
        charset: None,
        site_charset: None,
        mime: None,
        ssi_metadata: None,
        tls_security: None,
        encoded_slashes: None,
        native_error_rules: BTreeSet::new(),
        error_documents: vec![],
        error_document_rules: BTreeSet::new(),
        location_header_rules: BTreeSet::new(),
        protected_dir_guards: vec![],
        well_known: vec![],
        retired_packages: None,
    })
}

fn apache_listen_key(values: &[String]) -> Option<String> {
    // These labels select HTTP handling/accept policy, not an SSLEngine value.
    // Effective TLS and certificate references are qualified separately.
    match values {
        [address] => listen_key(address),
        [address, protocol]
            if protocol.eq_ignore_ascii_case("http") || protocol.eq_ignore_ascii_case("https") =>
        {
            listen_key(address)
        }
        _ => None,
    }
}

fn listen_key(value: &str) -> Option<String> {
    let port = value.strip_prefix("*:").unwrap_or(value);
    if port.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port) = port.parse::<u16>()
        && port > 0
    {
        Some(format!("*:{port}"))
    } else {
        value
            .parse::<SocketAddr>()
            .ok()
            .filter(|a| a.port() > 0 && !matches!(a, SocketAddr::V6(v6) if v6.scope_id() != 0))
            .map(|a| match a {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() => format!("*:{}", v4.port()),
                _ => a.to_string(),
            })
    }
}

pub(super) fn structure(source: &Report) -> Vec<Issue> {
    if source.source_kind != SourceKind::Nginx {
        return vec![];
    }
    let mut issues = Vec::new();
    for key in ["http", "events"] {
        if source
            .rules
            .iter()
            .filter(|r| r.parent.is_none() && r.block && r.directive == key)
            .count()
            != 1
        {
            issues.push(Issue { code: "E_SOURCE_STRUCTURE", scope: None, rule: None,
                reason: "nginx requires exactly one top-level HTTP and events context in this subset" });
        }
    }
    for key in ["worker_processes", "worker_connections"] {
        if source.rules.iter().filter(|r| r.directive == key).count() > 1 {
            issues.push(Issue {
                code: "E_SOURCE_STRUCTURE",
                scope: None,
                rule: None,
                reason: "duplicate operational scalars leave source validity unresolved",
            });
        }
    }
    let mut defaults = BTreeSet::new();
    for r in source.rules.iter().filter(|r| r.directive == "listen") {
        let a = args(source, r.id);
        if a.iter().any(|a| a == "default_server")
            && let Some(key) = a.first().and_then(|a| listen_key(a))
            && !defaults.insert(key)
        {
            issues.push(Issue {
                code: "E_SOURCE_STRUCTURE",
                scope: None,
                rule: Some(r.id),
                reason: "duplicate source default-server declarations require resolution",
            });
        }
    }
    issues
}

fn http_target(value: &str, suffix: &str) -> Option<(Option<SocketAddr>, String)> {
    let rest = value.strip_prefix("http://")?;
    let uri = value.parse::<Uri>().ok()?;
    let authority = uri.authority()?;
    if !config::valid_authority(authority.as_str())
        || rest.strip_prefix(authority.as_str())? != suffix
    {
        return None;
    }
    let host = authority.host();
    let port = match authority.as_str().strip_prefix(host)? {
        "" => 80,
        suffix => {
            let p = suffix.strip_prefix(':')?;
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u16>().ok().filter(|p| *p > 0)?
        }
    };
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    Some((
        ip.map(|ip| SocketAddr::new(ip, port)),
        authority.as_str().into(),
    ))
}
fn apache_target(value: &str) -> Option<(Endpoint, String)> {
    let canonical_authority = |authority: String| -> Option<String> {
        let parsed = authority.parse::<http::uri::Authority>().ok()?;
        let host = parsed.host().to_ascii_lowercase();
        let port = parsed.port_u16().unwrap_or(80);
        Some(if port == 80 {
            host
        } else {
            format!("{host}:{port}")
        })
    };
    if let Some(unix) = value.strip_prefix("unix:") {
        let (path, url) = unix.split_once('|')?;
        if !Path::new(path).is_absolute() {
            return None;
        }
        let (_, authority) = http_target(url, "/")?;
        Some((
            Endpoint::Unix { path: path.into() },
            canonical_authority(authority)?,
        ))
    } else {
        let (address, authority) = http_target(value, "/")?;
        Some((
            Endpoint::Tcp { address: address? },
            canonical_authority(authority)?,
        ))
    }
}
fn nginx_target(value: &str) -> Option<Endpoint> {
    if let Some(path) = value.strip_prefix("http://unix:") {
        if !Path::new(path).is_absolute() || path.contains([':', '?', '#', '|']) {
            return None;
        }
        Some(Endpoint::Unix { path: path.into() })
    } else {
        let (address, _) = http_target(value, "")?;
        Some(Endpoint::Tcp { address: address? })
    }
}

pub(super) struct RuntimeTarget<'a> {
    pub directory: &'a Path,
    pub spool_directory: Option<&'a Path>,
    pub frontend_workers: Option<u32>,
    pub acme_http01: Option<&'a super::AcmeHttp01Deployment>,
}

pub(super) fn acme_http01_eligible(plan: &Plan) -> bool {
    matches!(&plan.handler, HandlerPlan::Redirect(r) if !r.status_only)
        && plan.certificate.is_none()
        && plan.redirects.is_empty()
        && plan.php.is_empty()
        && plan.proxies.is_empty()
        && plan.retired_packages.is_none()
        && plan.url_local.is_none()
        && plan.access.allow.is_none()
        && plan.access.deny.is_empty()
}

pub(super) fn emit(
    runtime: RuntimeTarget<'_>,
    listeners: &[config::Listener],
    bindings: Option<&BTreeMap<usize, String>>,
    limits: Option<&config::Limits>,
    journal_logging: bool,
    shared_static_mime: bool,
    plans: &[Plan],
) -> io::Result<String> {
    let directory = runtime
        .directory
        .to_str()
        .ok_or_else(|| io::Error::other("runtime path must be UTF-8"))?;
    let mut text = format!(
        "# Generated staging candidate; review report/provenance and qualify applications before activation.\nschema 1\n\nruntime {{\n    directory {}\n",
        config::quote(directory),
    );
    if let Some(path) = runtime.spool_directory {
        let value = path
            .to_str()
            .ok_or_else(|| io::Error::other("spool path must be UTF-8"))?;
        text.push_str(&format!("    spool_directory {}\n", config::quote(value)));
    }
    if let Some(workers) = runtime.frontend_workers {
        text.push_str(&format!("    frontend_workers {workers}\n"));
    }
    text.push_str("}\n");
    if journal_logging {
        text.push_str("\nlogging {\n    access true\n}\n");
    }
    if !listeners.is_empty() {
        text.push('\n');
    }
    for listener in listeners {
        let https = if listener.https { " https" } else { "" };
        text.push_str(&format!(
            "listener {} {}{https}\n",
            config::quote(&listener.name),
            listener.address
        ));
    }
    if let Some(limits) = limits {
        text.push('\n');
        numeric_table(&mut text, 0, "limits", limits)?;
    }
    let mut emitted_mime: BTreeMap<String, std::sync::Arc<BTreeMap<String, String>>> =
        BTreeMap::new();
    for plan in plans {
        for (table_name, types) in plan.shared_mime_tables(shared_static_mime) {
            if let Some(previous) = emitted_mime.get(&table_name) {
                if previous != &types {
                    return Err(io::Error::other("conflicting MIME identity"));
                }
                continue;
            }
            text.push_str(&format!("\nmime_table {} {{\n", config::quote(&table_name)));
            for (ext, kind) in types.iter() {
                text.push_str(&format!(
                    "    {} {}\n",
                    config::quote(ext),
                    config::quote(kind)
                ));
            }
            text.push_str("}\n");
            emitted_mime.insert(table_name, types);
        }
    }
    for plan in plans {
        let HandlerPlan::Proxy {
            endpoint,
            authority,
            pool,
            ..
        } = &plan.handler
        else {
            continue;
        };
        text.push_str(&format!(
            "\nupstream \"source_{}\" http {{\n    authority {}\n",
            plan.scope,
            config::quote(authority)
        ));
        emit_endpoint(&mut text, endpoint)?;
        numeric_table(&mut text, 4, "pool", pool)?;
        tunnels::emit(&mut text, endpoint, &plan.tunnels)?;
        text.push_str("}\n");
    }
    for plan in plans {
        if let Some(application) = &plan.php_application {
            text.push_str(&format!(
                "\nupstream \"php_application_{}\" fastcgi {{\n",
                plan.scope
            ));
            emit_endpoint(&mut text, &application.endpoint)?;
            numeric_table(&mut text, 4, "pool", &closed_pool())?;
            text.push_str("}\n");
        }
        for (index, entry) in plan.php.iter().enumerate() {
            text.push_str(&format!(
                "\nupstream \"php_{}_{index}\" fastcgi {{\n",
                plan.scope
            ));
            emit_endpoint(&mut text, &entry.endpoint)?;
            numeric_table(&mut text, 4, "pool", &closed_pool())?;
            text.push_str("}\n");
        }
    }
    let mut emitted_groups = BTreeSet::new();
    for plan in plans {
        for (index, entry) in plan.proxies.iter().enumerate() {
            paths::emit_upstream(
                &mut text,
                entry,
                &format!("path_{}_{index}", plan.scope),
                &mut emitted_groups,
                &plan.tunnels,
            )?;
        }
    }
    for plan in plans {
        let names = plan
            .names
            .iter()
            .map(|n| config::quote(n))
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(&format!(
            "\nsite {names} {{\n    origin {}\n    merge_slashes {}\n",
            config::quote(&plan.origin),
            !matches!(plan.handler, HandlerPlan::Proxy { fallback: true, .. })
        ));
        let acme = runtime
            .acme_http01
            .filter(|p| p.scopes.contains(&plan.scope));
        let mut wk_entries: Vec<&str> = Vec::new();
        if acme.is_some() {
            wk_entries.push(super::acme_http01::PREFIX);
        }
        for p in &plan.well_known {
            if !wk_entries.contains(&p.as_str()) {
                wk_entries.push(p.as_str());
            }
        }
        if !wk_entries.is_empty() {
            let quoted = wk_entries
                .into_iter()
                .map(config::quote)
                .collect::<Vec<_>>()
                .join(" ");
            text.push_str(&format!("    well_known {quoted}\n"));
        }
        if let Some(es) = &plan.encoded_slashes {
            text.push_str(&format!("    preserve_encoded_slashes {}\n", es.preserve));
        } else if matches!(&plan.handler, HandlerPlan::Static(files) if !files.separator_rules.is_empty())
        {
            text.push_str("    preserve_encoded_slashes false\n");
        }
        let mut private_headers = BTreeSet::new();
        if let Some(admin) = &plan.web_admin {
            private_headers.extend(admin.private_headers.iter().cloned());
        }
        private_headers.extend(plan.private_metadata_headers.iter().cloned());
        if !private_headers.is_empty() {
            let headers: Vec<_> = private_headers
                .iter()
                .map(|name| config::ResponseHeader {
                    name: name.clone(),
                    operation: config::HeaderOperation::Remove,
                    value: None,
                    statuses: None,
                })
                .collect();
            emit_headers(&mut text, 4, &headers, true)?;
        }
        if let Some(label) = plan.site_charset.as_ref().and_then(|p| p.label.as_deref()) {
            text.push_str(&format!("    default_charset {}\n", config::quote(label)));
        }
        if let Some(policy) = &plan.read_only {
            let marker = policy
                .guard
                .marker
                .to_str()
                .ok_or_else(|| io::Error::other("marker must be UTF-8"))?;
            if policy.guard.exempt_paths.is_empty() {
                text.push_str(&format!("    read_only {}\n", config::quote(marker)));
            } else {
                let exempt = policy
                    .guard
                    .exempt_paths
                    .iter()
                    .map(|p| config::quote(p))
                    .collect::<Vec<_>>()
                    .join(" ");
                text.push_str(&format!(
                    "    read_only {} {{\n        exempt_paths {exempt}\n    }}\n",
                    config::quote(marker)
                ));
            }
            text.push_str(&format!(
                "    local_error 503 {} {}\n",
                config::quote(&policy.page.content_type),
                config::quote(&policy.page.body)
            ));
        }
        for doc in &plan.error_documents {
            text.push_str(&format!(
                "    error_document {} {}\n",
                doc.status,
                config::quote(&doc.path)
            ));
        }
        for guard in &plan.query_guards {
            let params = guard
                .require_all_params
                .iter()
                .map(|p| config::quote(p))
                .collect::<Vec<_>>()
                .join(" ");
            text.push_str(&format!(
                "    query_guard {} {} {params}\n",
                guard.status,
                config::quote(&guard.exact_path),
            ));
        }
        for guard in plan.merged_url_access() {
            if guard.all_denied {
                text.push_str(&format!(
                    "    url_access {} all_denied {{\n        match_kind {}\n        case_insensitive {}\n    }}\n",
                    config::quote(&guard.prefix),
                    guard.kind,
                    guard.insensitive
                ));
            } else {
                text.push_str(&format!(
                    "    url_access {} local\n",
                    config::quote(&guard.prefix)
                ));
            }
        }
        if let Some(bindings) = bindings {
            let name = bindings
                .get(&plan.scope)
                .ok_or_else(|| io::Error::other("listener binding missing"))?;
            text.push_str(&format!("    listeners {}\n", config::quote(name)));
        }
        if let Some(policy) = &plan.client_ip {
            let networks = policy
                .trusted_proxies
                .iter()
                .map(|net| net.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            text.push_str(&format!(
                "    client_ip {} {networks}\n",
                policy.header.as_str()
            ));
        }
        if let HandlerPlan::Static(files) = &plan.handler
            && let Some(auth) = &files.basic_auth
        {
            let user_file = auth
                .user_file
                .to_str()
                .ok_or_else(|| io::Error::other("authentication path must be UTF-8"))?;
            text.push_str(&format!(
                "    basic_auth {{\n        realm {}\n        user_file {}\n    }}\n",
                config::quote(&auth.realm),
                config::quote(user_file)
            ));
        }
        let keepalive_requests = plan
            .admin_transport
            .as_ref()
            .map(|t| t.requests)
            .or_else(|| plan.proxy_tuning.as_ref().and_then(|t| t.requests));
        if plan.body_limit.is_some() || keepalive_requests.is_some() {
            text.push_str("    limits {\n");
            if let Some(body) = &plan.body_limit {
                text.push_str(&format!("        body_bytes {}\n", body.bytes));
            }
            if let Some(requests) = keepalive_requests {
                text.push_str(&format!("        http1_keepalive_requests {requests}\n"));
            }
            text.push_str("    }\n");
        }
        if let Some((cert, key)) = &plan.certificate {
            let cert_str = cert
                .to_str()
                .ok_or_else(|| io::Error::other("certificate path must be UTF-8"))?;
            let key_str = key
                .to_str()
                .ok_or_else(|| io::Error::other("key path must be UTF-8"))?;
            text.push_str(&format!(
                "    tls {{\n        certificate {}\n        key {}\n",
                config::quote(cert_str),
                config::quote(key_str)
            ));
            if let Some(chain) = &plan.chain_certificate {
                let chain_str = chain
                    .to_str()
                    .ok_or_else(|| io::Error::other("chain path must be UTF-8"))?;
                text.push_str(&format!(
                    "        chain_certificate {}\n",
                    config::quote(chain_str)
                ));
            }
            if let Some(policy) = &plan.http_protocols {
                text.push_str(&format!("        http_protocols {}\n", policy.value()));
            }
            if let Some(policy) = &plan.tls_security {
                let suites = policy
                    .crypto
                    .cipher_suites
                    .iter()
                    .map(|c| c.name())
                    .collect::<Vec<_>>()
                    .join(" ");
                text.push_str(&format!(
                    "        crypto {{\n            versions {}\n            prefer_server_ciphers {}\n",
                    policy.crypto.versions.name(),
                    policy.crypto.prefer_server_ciphers
                ));
                if suites.is_empty() {
                    text.push_str("            cipher_suites\n");
                } else {
                    text.push_str(&format!("            cipher_suites {suites}\n"));
                }
                text.push_str("        }\n");
            }
            text.push_str("    }\n");
        }
        if plan.root_count() != 0 {
            text.push_str("\n    route \"/\" {\n");
            emit_headers(
                &mut text,
                8,
                &plan.response_headers,
                !plan.header_rules.is_empty() || !plan.response_headers.is_empty(),
            )?;
            emit_access(
                &mut text,
                &plan.access,
                !plan.access_rules.is_empty()
                    || (plan.php_application.is_none()
                        && matches!(&plan.handler, HandlerPlan::Static(files) if files.access_files.is_some())),
            )?;
            match &plan.handler {
                HandlerPlan::Absent => {}
                HandlerPlan::Denied => text.push_str("        deny\n"),
                HandlerPlan::Static(files) => {
                    text.push_str(&if let Some(application) = &plan.php_application {
                        php::application::emit(
                            application,
                            files,
                            &format!("php_application_{}", plan.scope),
                            shared_static_mime,
                        )?
                    } else {
                        static_files::emit(files, false, shared_static_mime)?
                    })
                }
                HandlerPlan::Redirect(redirect) => {
                    text.push_str(&redirects::emit_handler(redirect)?)
                }
                HandlerPlan::Proxy {
                    original,
                    fallback,
                    authority_policy,
                    ..
                } => {
                    let kind = if *fallback {
                        "apache_fallback"
                    } else {
                        "proxy"
                    };
                    text.push_str(&format!(
                        "        {kind} \"source_{}\" {{\n            websocket false\n",
                        plan.scope
                    ));
                    if !fallback {
                        if plan.ssi_metadata.is_some() {
                            text.push_str("            omit_etag_extensions \"shtml\"\n");
                        }
                        if let Some(mime) = &plan.mime {
                            text.push_str(&format!(
                                "            mime_table {}\n",
                                config::quote(&mime.name)
                            ));
                        }
                        if let Some(label) = plan.charset.as_ref().and_then(|p| p.label.as_deref())
                        {
                            text.push_str(&format!(
                                "            default_charset {}\n",
                                config::quote(label)
                            ));
                        }
                        if let Some(name) = plan
                            .request_headers
                            .as_ref()
                            .and_then(|p| p.client_ip_header.as_deref())
                        {
                            text.push_str(&format!(
                                "            client_ip_header {}\n",
                                config::quote(name)
                            ));
                        }
                        if plan
                            .request_headers
                            .as_ref()
                            .is_some_and(|headers| !headers.port_rules.is_empty())
                        {
                            text.push_str("            forwarded_port_header true\n");
                        }
                        if let Some(headers) = &plan.request_headers
                            && !headers.strip_request_headers.is_empty()
                        {
                            let stripped = headers
                                .strip_request_headers
                                .iter()
                                .map(|h| config::quote(h))
                                .collect::<Vec<_>>()
                                .join(" ");
                            text.push_str(&format!(
                                "            strip_request_headers {stripped}\n"
                            ));
                        }
                        text.push_str(&format!(
                            "            request_target {}\n            authority_policy {}\n",
                            if *original { "original" } else { "canonical" },
                            if *authority_policy == config::ProxyAuthority::ValidatedRequest {
                                "validated_request"
                            } else {
                                "configured"
                            }
                        ));
                    }
                    text.push_str("        }\n");
                }
            }
            text.push_str("    }\n");
        }
        for redirect in &plan.redirects {
            let directive = if redirect.exact { "exact" } else { "route" };
            text.push_str(&format!(
                "\n    {directive} {} {{\n",
                config::quote(&redirect.path)
            ));
            if !redirect.hosts.is_empty() {
                let hosts = redirect
                    .hosts
                    .iter()
                    .map(|h| config::quote(h))
                    .collect::<Vec<_>>()
                    .join(" ");
                text.push_str(&format!("        hosts {hosts}\n"));
            }
            emit_headers(
                &mut text,
                8,
                &redirect.response_headers,
                !redirect.header_rules.is_empty() || !redirect.response_headers.is_empty(),
            )?;
            text.push_str(&redirects::emit_handler(redirect)?);
            text.push_str("    }\n");
        }
        for (index, entry) in plan.php.iter().enumerate() {
            text.push_str(&format!("\n    exact {} {{\n", config::quote(&entry.path)));
            emit_headers(
                &mut text,
                8,
                &entry.response_headers,
                !entry.header_rules.is_empty(),
            )?;
            emit_access(&mut text, &entry.access, !entry.access_rules.is_empty())?;
            text.push_str(&php::emit_handler(
                entry,
                &format!("php_{}_{index}", plan.scope),
            )?);
            text.push_str("    }\n");
        }
        if plan.options_preflight.is_some() {
            text.push_str("\n    route \"/\" {\n        methods \"OPTIONS\"\n");
            emit_headers(
                &mut text,
                8,
                &plan.response_headers,
                !plan.header_rules.is_empty() || !plan.response_headers.is_empty(),
            )?;
            emit_access(&mut text, &plan.access, !plan.access_rules.is_empty())?;
            text.push_str("        status 200\n    }\n");
        }
        let strip_headers = plan
            .request_headers
            .as_ref()
            .map(|h| h.strip_request_headers.as_slice())
            .unwrap_or(&[]);
        let site_proxy_options = paths::SiteProxyOptions {
            omit_shtml_etag: plan.ssi_metadata.is_some(),
            mime_table: plan.mime.as_ref().map(|m| m.name.as_str()),
            default_charset: plan.charset.as_ref().and_then(|p| p.label.as_deref()),
            client_ip_header: plan
                .request_headers
                .as_ref()
                .and_then(|p| p.client_ip_header.as_deref()),
            forwarded_port_header: plan
                .request_headers
                .as_ref()
                .is_some_and(|headers| !headers.port_rules.is_empty()),
            strip_request_headers: strip_headers,
        };
        for (index, entry) in plan.proxies.iter().enumerate() {
            paths::emit_route(
                &mut text,
                entry,
                &format!("path_{}_{index}", plan.scope),
                &site_proxy_options,
            )?;
        }
        if let Some(aliases) = &plan.proxy_aliases {
            for mount in &aliases.mounts {
                text.push_str(&format!("\n    route {} {{\n", config::quote(&mount.path)));
                emit_headers(
                    &mut text,
                    8,
                    &mount.response_headers,
                    !mount.header_rules.is_empty(),
                )?;
                emit_access(&mut text, &plan.access, !plan.access_rules.is_empty())?;
                text.push_str(&static_files::emit(&mount.files, true, shared_static_mime)?);
                text.push_str("    }\n");
            }
        }
        if let HandlerPlan::Static(files) = &plan.handler {
            for denied_prefix in &files.sealed_denied_prefixes {
                text.push_str(&format!(
                    "\n    route {} {{\n        deny\n    }}\n",
                    config::quote(denied_prefix)
                ));
            }
            for mount in &files.aliases {
                let directive = if mount.exact { "exact" } else { "route" };
                text.push_str(&format!(
                    "\n    {directive} {} {{\n",
                    config::quote(&mount.path)
                ));
                emit_headers(
                    &mut text,
                    8,
                    &mount.response_headers,
                    !mount.header_rules.is_empty(),
                )?;
                emit_access(&mut text, &plan.access, !plan.access_rules.is_empty())?;
                text.push_str(&static_files::emit_with_file(
                    &mount.files,
                    !mount.exact,
                    mount.file.as_deref(),
                    shared_static_mime,
                )?);
                text.push_str("    }\n");
            }
        }
        if let HandlerPlan::Static(files) = &plan.handler
            && let Some(policy) = &files.access_files
        {
            for directory in &policy.directories {
                text.push_str(&format!(
                    "\n    route {} {{\n",
                    config::quote(&directory.path)
                ));
                emit_headers(
                    &mut text,
                    8,
                    &plan.response_headers,
                    !plan.header_rules.is_empty() || !plan.response_headers.is_empty(),
                )?;
                emit_access(&mut text, &directory.access, true)?;
                text.push_str(&static_files::emit(files, false, shared_static_mime)?);
                text.push_str("    }\n");
            }
        }
        if let Some(admin) = &plan.web_admin {
            admin.emit(&mut text)?;
        }
        if let Some(packages) = &plan.retired_packages {
            for prefix in packages.aliases.values() {
                text.push_str(&format!(
                    "\n    route {} {{\n        deny\n    }}\n",
                    config::quote(prefix)
                ));
            }
        }
        if let Some(acme) = acme {
            // Appending preserves every existing source provenance index. The
            // more specific prefix wins over the sole root redirect.
            let root = acme
                .root
                .to_str()
                .ok_or_else(|| io::Error::other("challenge root must be UTF-8"))?;
            text.push_str(&format!(
                "\n    route {} {{\n        static {} {{\n            index\n            strip_prefix true\n            cache_control \"no-store\"\n            representation {{\n                default_type \"text/plain\"\n            }}\n        }}\n    }}\n",
                config::quote(super::acme_http01::PREFIX),
                config::quote(root)
            ));
        }
        text.push_str("}\n");
    }
    Ok(text)
}

fn emit_endpoint(text: &mut String, endpoint: &Endpoint) -> io::Result<()> {
    match endpoint {
        Endpoint::Tcp { address } => text.push_str(&format!("    tcp {address}\n")),
        Endpoint::Unix { path } => {
            let value = path
                .to_str()
                .ok_or_else(|| io::Error::other("socket path must be UTF-8"))?;
            text.push_str(&format!("    unix {}\n", config::quote(value)));
        }
        Endpoint::Host { host, port } => {
            text.push_str(&format!("    host {} {port}\n", config::quote(host)));
        }
    }
    Ok(())
}

fn emit_access(text: &mut String, access: &config::Access, declared: bool) -> io::Result<()> {
    if !declared && access.allow.is_none() && access.deny.is_empty() {
        return Ok(());
    }
    text.push_str("        access {\n");
    if let Some(nets) = &access.allow {
        if nets.is_empty() {
            text.push_str("            allow\n");
        } else {
            let list = nets
                .iter()
                .map(|net| net.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            text.push_str(&format!("            allow {list}\n"));
        }
    }
    if !access.deny.is_empty() {
        let list = access
            .deny
            .iter()
            .map(|net| net.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(&format!("            deny {list}\n"));
    }
    text.push_str("        }\n");
    Ok(())
}

fn emit_headers(
    text: &mut String,
    indent: usize,
    rules: &[config::ResponseHeader],
    declared: bool,
) -> io::Result<()> {
    if !declared {
        return Ok(());
    }
    let pad = " ".repeat(indent);
    for rule in rules {
        let operation = match rule.operation {
            config::HeaderOperation::Set => "set",
            config::HeaderOperation::Add => "add",
            config::HeaderOperation::Prepend => "prepend",
            config::HeaderOperation::Remove => "remove",
        };
        text.push_str(&format!(
            "{pad}header {operation} {}",
            config::quote(&rule.name)
        ));
        if let Some(value) = &rule.value {
            text.push_str(&format!(" {}", config::quote(value)));
        }
        if let Some(statuses) = &rule.statuses {
            text.push_str(" statuses");
            for code in statuses {
                text.push_str(&format!(" {code}"));
            }
        }
        text.push('\n');
    }
    Ok(())
}

fn numeric_table<T: serde::Serialize>(
    text: &mut String,
    indent: usize,
    name: &str,
    data: &T,
) -> io::Result<()> {
    let value = serde_json::to_value(data).map_err(io::Error::other)?;
    let object = value
        .as_object()
        .ok_or_else(|| io::Error::other("expected numeric configuration table"))?;
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    text.push_str(&format!("{pad}{name} {{\n"));
    for (key, value) in object {
        if !key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(io::Error::other("invalid numeric configuration field"));
        }
        match value {
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {
                text.push_str(&format!("{inner}{key} {value}\n"))
            }
            serde_json::Value::Object(_) | serde_json::Value::Null => {}
            _ => return Err(io::Error::other("invalid numeric configuration field")),
        }
    }
    for (key, value) in object {
        if value.is_object() {
            numeric_table(text, indent + 4, key, value)?;
        }
    }
    text.push_str(&format!("{pad}}}\n"));
    Ok(())
}
