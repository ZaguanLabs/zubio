//! Standalone server-level Apache TLS-relay compiler (zero VirtualHosts).
//!
//! Strictly compiles a closed-world single-server Apache HTTPS relay configuration
//! (such as fidelity's `tls-relay.conf`) into a native Zubio configuration with
//! verified `Endpoint::Host` + `UpstreamTls`, method/body/IP guards, credential
//! and forwarding header stripping, and a default-deny root route.

use super::{Compilation, Deployment, Evaluation, Site, hash};
use crate::{
    config,
    discovery::{Report as Source, Rule, SourceKind},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    net::IpAddr,
    path::{Path, PathBuf},
};

pub(super) const POLICY: &str = "zubio_standalone_tls_relay_v1";

const ALLOWED_MODULES: &[&str] = &[
    "mpm_event_module",
    "unixd_module",
    "authz_core_module",
    "authz_host_module",
    "log_config_module",
    "proxy_module",
    "proxy_http_module",
    "ssl_module",
    "headers_module",
    "reqtimeout_module",
];

struct ParsedPass {
    rule_id: usize,
    prefix: String,
    host: String,
    port: u16,
    upstream_path: String,
    connect_timeout: u32,
    response_timeout: u32,
    idle_connections: u32,
}

struct RelayRoute {
    prefix: String,
    upstream_host: String,
    upstream_port: u16,
    upstream_path: String,
    connect_timeout: u32,
    response_timeout: u32,
    idle_connections: u32,
    methods: Vec<String>,
    allow_cidrs: Vec<String>,
    zero_body: bool,
    strip_headers: Vec<String>,
    reverse: Vec<(String, String)>,
}

fn rule_args(source: &Source, id: usize) -> &[String] {
    id.checked_sub(1)
        .and_then(|i| source.captured.get(i))
        .filter(|c| c.id == id)
        .map_or(&[], |c| c.arguments.as_slice())
}

fn rule_by_id(source: &Source, id: usize) -> Option<&Rule> {
    id.checked_sub(1)
        .and_then(|i| source.rules.get(i))
        .filter(|r| r.id == id)
}

fn parse_cidr_or_ip(token: &str) -> Option<String> {
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        });
    }
    let (addr, bits) = token.split_once('/')?;
    let ip = addr.parse::<IpAddr>().ok()?;
    let prefix: u8 = bits.parse().ok()?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (1..=max)
        .contains(&prefix)
        .then(|| format!("{ip}/{prefix}"))
}

fn parse_https_target(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path_tail) = rest.split_once('/')?;
    if authority.contains('@') || path_tail.contains(['?', '#']) {
        return None;
    }
    let (host, port) = if let Some((h, p)) = authority.split_once(':') {
        let port: u16 = p.parse().ok()?;
        if port == 0 {
            return None;
        }
        (h, port)
    } else {
        (authority, 443)
    };
    if !config::valid_hostname(host)
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    let path = format!("/{path_tail}");
    if !config::valid_redirect_prefix(&path) {
        return None;
    }
    Some((host.to_ascii_lowercase(), port, path))
}

fn parse_reverse_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let (authority, path_tail) = rest.split_once('/')?;
    if authority.contains('@') || path_tail.contains(['?', '#']) {
        return None;
    }
    if !config::valid_authority(authority) {
        return None;
    }
    let path = format!("/{path_tail}");
    if !config::valid_redirect_prefix(&path) {
        return None;
    }
    Some(format!("{scheme}://{authority}{path}"))
}

fn parse_header_max_timeout(arg: &str) -> Option<u32> {
    let value = arg.strip_prefix("header=")?;
    let range = value.split(',').next()?;
    let max_part = range.split_once('-').map_or(range, |(_, hi)| hi);
    let secs: u32 = max_part.parse().ok()?;
    (1..=300).contains(&secs).then_some(secs)
}

fn parse_body_reqtimeout(arg: &str) -> bool {
    let Some(value) = arg.strip_prefix("body=") else {
        return false;
    };
    let head = value.split(',').next().unwrap_or("");
    let secs_part = head.split_once('-').map_or(head, |(_, hi)| hi);
    secs_part
        .parse::<u32>()
        .is_ok_and(|s| (1..=3600).contains(&s))
}

#[allow(clippy::too_many_lines)]
pub(super) fn compile(
    mut result: Compilation,
    source: &Source,
    deployment: &Deployment,
    schema_only: bool,
) -> Compilation {
    let fail =
        |res: &mut Compilation, code: &'static str, rule: Option<usize>, reason: &'static str| {
            res.problem(code, Some(0), rule, reason);
        };

    if source.source_kind != SourceKind::Apache {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "zubio_standalone_tls_relay_v1 requires an Apache source",
        );
        return result;
    }
    if deployment.sites.len() != 1 {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "zubio_standalone_tls_relay_v1 requires exactly one site selection with scope = 0",
        );
        return result;
    }
    let selection = &deployment.sites[0];
    if selection.scope != 0
        || selection.mode != super::Mode::Native
        || selection.fallback.is_some()
        || selection.tls.is_some()
        || selection.files.is_some()
        || selection.php.is_some()
    {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "standalone TLS relay selection must be native scope 0 without TLS termination, static files or PHP",
        );
        return result;
    }
    let Some(target_listeners) = deployment.listeners.as_ref().filter(|l| l.len() == 1) else {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "standalone TLS relay requires exactly one explicit plaintext listener",
        );
        return result;
    };
    let listener = &target_listeners[0];
    if listener.https || selection.listener.as_deref() != Some(listener.name.as_str()) {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "standalone TLS relay listener must be plaintext and bound by the scope-0 selection",
        );
        return result;
    }
    let journal_logging = deployment.logging_policy.as_deref() == Some("zubio_journal_v1");
    if !journal_logging || deployment.service_policy.as_deref() != Some("zubio_service_v1") {
        fail(
            &mut result,
            "E_RELAY_CONTRACT",
            None,
            "standalone TLS relay requires logging_policy = zubio_journal_v1 and service_policy = zubio_service_v1",
        );
        return result;
    }

    let all_rule_ids: Vec<usize> = source.rules.iter().map(|r| r.id).collect();
    result.report.sites.push(Site {
        scope: 0,
        selected: true,
        candidate: false,
        native_handler_plan: false,
        mode: Some(super::Mode::Native),
        retained_rule_ids: vec![],
        inactive_rule_ids: vec![],
        rule_ids: all_rule_ids.clone(),
        issue_ids: vec![],
    });
    for r in &source.rules {
        result.report.rules.push(Evaluation {
            rule: r.id,
            disposition: r.disposition,
            code: r.code,
            reason: r.reason,
            affected_scopes: vec![0],
            retained_scopes: vec![],
            inactive_scopes: vec![],
            inactive_reason: None,
            inactive_reasons: BTreeMap::new(),
            mapped_scopes: vec![],
            generated: vec![],
        });
    }

    let mut listen_addr: Option<std::net::SocketAddr> = None;
    let mut server_name: Option<String> = None;
    let mut server_origin: Option<String> = None;
    let mut trace_off = false;
    let mut proxy_requests_off = false;
    let mut proxy_add_headers_off = false;
    let mut proxy_preserve_host_off = false;
    let mut ssl_proxy_engine = false;
    let mut ssl_proxy_protocol_ok = false;
    let mut ssl_proxy_verify = false;
    let mut ssl_proxy_check_name = false;
    let mut ssl_proxy_check_expire = false;
    let mut ssl_proxy_ca: Option<PathBuf> = None;
    let mut root_location_denied = false;
    let mut default_proxy_timeout: u32 = 30;
    let mut limits = deployment.limits.clone().unwrap_or_default();

    let mut loc_blocks: BTreeMap<String, usize> = BTreeMap::new();
    let mut loc_methods: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut loc_cidrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut loc_zero_cl: BTreeSet<String> = BTreeSet::new();
    let mut loc_zero_te: BTreeSet<String> = BTreeSet::new();
    let mut loc_unset_headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut proxy_passes: Vec<ParsedPass> = Vec::new();
    let mut proxy_reverses: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();

    let mut mapped: BTreeMap<usize, String> = BTreeMap::new();
    let mut inactive: BTreeSet<usize> = BTreeSet::new();

    // First pass: validate structure and classify top-level and block rules.
    let mut denied_root_dir_id: Option<usize> = None;
    let mut denied_root_loc_id: Option<usize> = None;
    let mut require_all_parents: BTreeMap<usize, String> = BTreeMap::new();

    for r in &source.rules {
        let dir = r.directive.to_ascii_lowercase();
        let a = rule_args(source, r.id);
        if r.parent.is_none() {
            if r.block {
                match dir.as_str() {
                    "directory" if a == ["/"] => {
                        denied_root_dir_id = Some(r.id);
                        inactive.insert(r.id);
                    }
                    "location" if a == ["/"] => {
                        denied_root_loc_id = Some(r.id);
                        mapped.insert(r.id, "sites[0].routes[root].handler".into());
                    }
                    "location"
                        if a.len() == 1 && config::valid_redirect_prefix(&a[0]) && a[0] != "/" =>
                    {
                        let prefix = a[0].clone();
                        if loc_blocks.insert(prefix, r.id).is_some() {
                            fail(
                                &mut result,
                                "E_RELAY_RULE",
                                Some(r.id),
                                "duplicate Location block in standalone relay",
                            );
                            return result;
                        }
                        mapped.insert(r.id, "sites[0].routes[0]".into());
                    }
                    _ => {
                        fail(
                            &mut result,
                            "E_RELAY_RULE",
                            Some(r.id),
                            "unsupported top-level block in standalone TLS relay",
                        );
                        return result;
                    }
                }
                continue;
            }
            match dir.as_str() {
                "serverroot" | "pidfile" | "defaultruntimedir" | "user" | "group" => {
                    if a.len() != 1 {
                        fail(
                            &mut result,
                            "E_RELAY_RULE",
                            Some(r.id),
                            "malformed service identity/runtime directive",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "runtime.directory".into());
                }
                "loadmodule" => {
                    if a.len() != 2 || !ALLOWED_MODULES.contains(&a[0].as_str()) {
                        fail(
                            &mut result,
                            "E_RELAY_MODULE",
                            Some(r.id),
                            "unreviewed LoadModule in standalone TLS relay",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "runtime".into());
                }
                "listen" => {
                    let [addr_str] = a else {
                        fail(
                            &mut result,
                            "E_RELAY_LISTEN",
                            Some(r.id),
                            "Listen requires one literal IP:port",
                        );
                        return result;
                    };
                    let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
                        fail(
                            &mut result,
                            "E_RELAY_LISTEN",
                            Some(r.id),
                            "Listen must be an explicit IP:port",
                        );
                        return result;
                    };
                    if listen_addr.replace(addr).is_some() {
                        fail(
                            &mut result,
                            "E_RELAY_LISTEN",
                            Some(r.id),
                            "duplicate Listen directive in standalone relay",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "listeners[0]".into());
                }
                "servername" => {
                    let [sn] = a else {
                        fail(
                            &mut result,
                            "E_RELAY_NAME",
                            Some(r.id),
                            "ServerName requires one literal origin or host",
                        );
                        return result;
                    };
                    let rest = sn.strip_prefix("http://").unwrap_or(sn.as_str());
                    let host = rest.split_once(':').map_or(rest, |(h, _)| h);
                    if !config::valid_hostname(host) {
                        fail(
                            &mut result,
                            "E_RELAY_NAME",
                            Some(r.id),
                            "ServerName host is invalid",
                        );
                        return result;
                    }
                    server_name = Some(host.to_ascii_lowercase());
                    server_origin = Some(if sn.starts_with("http://") {
                        sn.clone()
                    } else {
                        format!("http://{sn}")
                    });
                    mapped.insert(r.id, "sites[0].names".into());
                }
                "servertokens" if matches!(a, [v] if v.eq_ignore_ascii_case("prod")) => {
                    mapped.insert(r.id, "runtime".into());
                }
                "serversignature" if matches!(a, [v] if v.eq_ignore_ascii_case("off")) => {
                    mapped.insert(r.id, "runtime".into());
                }
                "traceenable" if matches!(a, [v] if v.eq_ignore_ascii_case("off")) => {
                    trace_off = true;
                    mapped.insert(r.id, "runtime".into());
                }
                "usecanonicalname" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    mapped.insert(r.id, "sites[0].origin".into());
                }
                "timeout" => {
                    if !matches!(a, [v] if v.parse::<u32>().is_ok_and(|n| (1..=3600).contains(&n)))
                    {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "invalid Timeout value",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "limits".into());
                }
                "proxytimeout" => {
                    let Some(secs) = (match a {
                        [v] => v.parse::<u32>().ok().filter(|n| (1..=3600).contains(n)),
                        _ => None,
                    }) else {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "invalid ProxyTimeout value",
                        );
                        return result;
                    };
                    default_proxy_timeout = secs;
                    mapped.insert(r.id, "upstreams[0].pool.response_timeout_seconds".into());
                }
                "requestreadtimeout" => {
                    let mut header_ok = false;
                    let mut body_ok = false;
                    for tok in a {
                        if let Some(secs) = parse_header_max_timeout(tok) {
                            limits.header_timeout_seconds = secs;
                            header_ok = true;
                        } else if parse_body_reqtimeout(tok) {
                            body_ok = true;
                        } else {
                            fail(
                                &mut result,
                                "E_RELAY_LIMIT",
                                Some(r.id),
                                "unsupported RequestReadTimeout operand",
                            );
                            return result;
                        }
                    }
                    if !header_ok && !body_ok {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "empty RequestReadTimeout",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "limits.header_timeout_seconds".into());
                }
                "limitrequestbody" => {
                    let Some(bytes) = (match a {
                        [v] => v.parse::<u64>().ok().filter(|n| *n >= 1),
                        _ => None,
                    }) else {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "invalid LimitRequestBody",
                        );
                        return result;
                    };
                    limits.body_bytes = bytes;
                    mapped.insert(r.id, "limits.body_bytes".into());
                }
                "limitrequestfields" => {
                    let Some(count) = (match a {
                        [v] => v.parse::<u32>().ok().filter(|n| (1..=96).contains(n)),
                        _ => None,
                    }) else {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "LimitRequestFields must be 1..=96",
                        );
                        return result;
                    };
                    limits.header_count = count;
                    mapped.insert(r.id, "limits.header_count".into());
                }
                "limitrequestfieldsize" => {
                    let Some(bytes) = (match a {
                        [v] => v
                            .parse::<u32>()
                            .ok()
                            .filter(|n| (1024..=524_288).contains(n)),
                        _ => None,
                    }) else {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "LimitRequestFieldSize must be 1024..=524288",
                        );
                        return result;
                    };
                    limits.header_bytes = bytes;
                    if limits.request_target_bytes > bytes {
                        limits.request_target_bytes = bytes;
                    }
                    mapped.insert(r.id, "limits.header_bytes".into());
                }
                "keepalive" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    mapped.insert(r.id, "limits".into());
                }
                "keepalivetimeout" => {
                    let Some(secs) = (match a {
                        [v] => v.parse::<u32>().ok().filter(|n| (1..=3600).contains(n)),
                        _ => None,
                    }) else {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "invalid KeepAliveTimeout",
                        );
                        return result;
                    };
                    limits.idle_timeout_seconds = secs;
                    mapped.insert(r.id, "limits.idle_timeout_seconds".into());
                }
                "maxkeepaliverequests"
                | "serverlimit"
                | "startservers"
                | "threadlimit"
                | "threadsperchild"
                | "minsparethreads"
                | "maxsparethreads"
                | "maxrequestworkers"
                | "maxconnectionsperchild" => {
                    if !matches!(a, [v] if v.parse::<u32>().is_ok_and(|n| n > 0)) {
                        fail(
                            &mut result,
                            "E_RELAY_LIMIT",
                            Some(r.id),
                            "invalid MPM/process limit",
                        );
                        return result;
                    }
                    mapped.insert(r.id, "limits".into());
                }
                "errorlog" | "loglevel" | "logformat" | "customlog" => {
                    mapped.insert(r.id, "logging.access".into());
                }
                "documentroot" => {
                    if !matches!(a, [p] if Path::new(p).is_absolute()) {
                        fail(
                            &mut result,
                            "E_RELAY_RULE",
                            Some(r.id),
                            "DocumentRoot must be absolute",
                        );
                        return result;
                    }
                    inactive.insert(r.id);
                }
                "proxyrequests" if matches!(a, [v] if v.eq_ignore_ascii_case("off")) => {
                    proxy_requests_off = true;
                    mapped.insert(r.id, "sites[0].routes[0].handler".into());
                }
                "proxyaddheaders" if matches!(a, [v] if v.eq_ignore_ascii_case("off")) => {
                    proxy_add_headers_off = true;
                    mapped.insert(
                        r.id,
                        "sites[0].routes[0].handler.strip_request_headers".into(),
                    );
                }
                "proxypreservehost" if matches!(a, [v] if v.eq_ignore_ascii_case("off")) => {
                    proxy_preserve_host_off = true;
                    mapped.insert(r.id, "sites[0].routes[0].handler.authority_policy".into());
                }
                "sslproxyengine" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    ssl_proxy_engine = true;
                    mapped.insert(r.id, "upstreams[0].tls".into());
                }
                "sslproxyprotocol" => {
                    let normalized: Vec<String> =
                        a.iter().map(|s| s.to_ascii_lowercase()).collect();
                    let ok = normalized == ["-all", "+tlsv1.2", "+tlsv1.3"]
                        || normalized == ["-all", "+tlsv1.3", "+tlsv1.2"]
                        || normalized == ["-all", "+tlsv1.3"];
                    if !ok {
                        fail(
                            &mut result,
                            "E_RELAY_TLS",
                            Some(r.id),
                            "SSLProxyProtocol must restrict to TLS 1.2/1.3",
                        );
                        return result;
                    }
                    ssl_proxy_protocol_ok = true;
                    mapped.insert(r.id, "upstreams[0].tls".into());
                }
                "sslproxyverify" if matches!(a, [v] if v.eq_ignore_ascii_case("require")) => {
                    ssl_proxy_verify = true;
                    mapped.insert(r.id, "upstreams[0].tls".into());
                }
                "sslproxyverifydepth" if matches!(a, [v] if v.parse::<u32>().is_ok_and(|n| (1..=10).contains(&n))) =>
                {
                    mapped.insert(r.id, "upstreams[0].tls".into());
                }
                "sslproxycheckpeername" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    ssl_proxy_check_name = true;
                    mapped.insert(r.id, "upstreams[0].tls.server_name".into());
                }
                "sslproxycheckpeerexpire" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    ssl_proxy_check_expire = true;
                    mapped.insert(r.id, "upstreams[0].tls".into());
                }
                "sslproxycacertificatefile" => {
                    let [ca_str] = a else {
                        fail(
                            &mut result,
                            "E_RELAY_TLS",
                            Some(r.id),
                            "SSLProxyCACertificateFile requires one absolute path",
                        );
                        return result;
                    };
                    let ca = PathBuf::from(ca_str);
                    if !ca.is_absolute() {
                        fail(
                            &mut result,
                            "E_RELAY_TLS",
                            Some(r.id),
                            "SSLProxyCACertificateFile must be absolute",
                        );
                        return result;
                    }
                    ssl_proxy_ca = Some(ca);
                    mapped.insert(r.id, "upstreams[0].tls.ca_certificate".into());
                }
                "proxypass" => {
                    if a.len() < 2 {
                        fail(
                            &mut result,
                            "E_RELAY_PROXY",
                            Some(r.id),
                            "ProxyPass requires prefix and HTTPS target",
                        );
                        return result;
                    }
                    let prefix = &a[0];
                    if !config::valid_redirect_prefix(prefix) || prefix == "/" {
                        fail(
                            &mut result,
                            "E_RELAY_PROXY",
                            Some(r.id),
                            "ProxyPass prefix must be a non-root canonical path",
                        );
                        return result;
                    }
                    let Some((host, port, up_path)) = parse_https_target(&a[1]) else {
                        fail(
                            &mut result,
                            "E_RELAY_PROXY",
                            Some(r.id),
                            "ProxyPass target must be a literal HTTPS public hostname URL",
                        );
                        return result;
                    };
                    let mut conn_to: u32 = 5;
                    let mut resp_to: u32 = default_proxy_timeout;
                    let mut max_idle: u32 = 16;
                    for opt in &a[2..] {
                        let Some((k, v)) = opt.split_once('=') else {
                            fail(
                                &mut result,
                                "E_RELAY_PROXY",
                                Some(r.id),
                                "unsupported ProxyPass option",
                            );
                            return result;
                        };
                        let Ok(val) = v.parse::<u32>() else {
                            fail(
                                &mut result,
                                "E_RELAY_PROXY",
                                Some(r.id),
                                "invalid numeric ProxyPass option",
                            );
                            return result;
                        };
                        match k.to_ascii_lowercase().as_str() {
                            "connectiontimeout" if (1..=300).contains(&val) => conn_to = val,
                            "timeout" if (1..=3600).contains(&val) => resp_to = val,
                            "max" if (1..=1024).contains(&val) => max_idle = val,
                            _ => {
                                fail(
                                    &mut result,
                                    "E_RELAY_PROXY",
                                    Some(r.id),
                                    "unsupported ProxyPass option",
                                );
                                return result;
                            }
                        }
                    }
                    proxy_passes.push(ParsedPass {
                        rule_id: r.id,
                        prefix: prefix.clone(),
                        host,
                        port,
                        upstream_path: up_path,
                        connect_timeout: conn_to,
                        response_timeout: resp_to,
                        idle_connections: max_idle,
                    });
                    mapped.insert(r.id, "sites[0].routes[0].handler".into());
                }
                "proxypassreverse" => {
                    let [prefix, target] = a else {
                        fail(
                            &mut result,
                            "E_RELAY_PROXY",
                            Some(r.id),
                            "ProxyPassReverse requires prefix and literal URL",
                        );
                        return result;
                    };
                    let Some(rev) = parse_reverse_url(target) else {
                        fail(
                            &mut result,
                            "E_RELAY_PROXY",
                            Some(r.id),
                            "invalid ProxyPassReverse URL",
                        );
                        return result;
                    };
                    proxy_reverses
                        .entry(prefix.clone())
                        .or_default()
                        .push((r.id, rev));
                    mapped.insert(r.id, "sites[0].routes[0].handler.reverse".into());
                }
                _ => {
                    fail(
                        &mut result,
                        "E_RELAY_RULE",
                        Some(r.id),
                        "unrecognized top-level directive in standalone TLS relay",
                    );
                    return result;
                }
            }
        } else if r.parent == denied_root_dir_id {
            match dir.as_str() {
                "allowoverride" if matches!(a, [v] if v.eq_ignore_ascii_case("none")) => {
                    inactive.insert(r.id);
                }
                "require"
                    if a.len() == 2
                        && a[0].eq_ignore_ascii_case("all")
                        && a[1].eq_ignore_ascii_case("denied") =>
                {
                    inactive.insert(r.id);
                }
                _ => {
                    fail(
                        &mut result,
                        "E_RELAY_RULE",
                        Some(r.id),
                        "unexpected directive inside <Directory />",
                    );
                    return result;
                }
            }
        } else if r.parent == denied_root_loc_id {
            if dir == "require"
                && a.len() == 2
                && a[0].eq_ignore_ascii_case("all")
                && a[1].eq_ignore_ascii_case("denied")
            {
                root_location_denied = true;
                mapped.insert(r.id, "sites[0].routes[root].handler".into());
            } else {
                fail(
                    &mut result,
                    "E_RELAY_RULE",
                    Some(r.id),
                    "unexpected directive inside <Location />",
                );
                return result;
            }
        } else if let Some(prefix) = loc_blocks
            .iter()
            .find_map(|(p, id)| (Some(*id) == r.parent).then(|| p.clone()))
        {
            if r.block && dir == "requireall" && a.is_empty() {
                require_all_parents.insert(r.id, prefix);
                mapped.insert(r.id, "sites[0].routes[0]".into());
            } else if !r.block
                && dir == "requestheader"
                && a.len() == 2
                && a[0].eq_ignore_ascii_case("unset")
            {
                let hdr = a[1].to_ascii_lowercase();
                if http::HeaderName::from_bytes(hdr.as_bytes()).is_err() {
                    fail(
                        &mut result,
                        "E_RELAY_HEADER",
                        Some(r.id),
                        "invalid RequestHeader unset header name",
                    );
                    return result;
                }
                loc_unset_headers.entry(prefix).or_default().push(hdr);
                mapped.insert(
                    r.id,
                    "sites[0].routes[0].handler.strip_request_headers".into(),
                );
            } else {
                fail(
                    &mut result,
                    "E_RELAY_RULE",
                    Some(r.id),
                    "unsupported directive inside relay <Location>",
                );
                return result;
            }
        } else if let Some(prefix) = r
            .parent
            .and_then(|pid| require_all_parents.get(&pid).cloned())
        {
            if r.block || dir != "require" || a.is_empty() {
                fail(
                    &mut result,
                    "E_RELAY_RULE",
                    Some(r.id),
                    "unsupported directive inside <RequireAll>",
                );
                return result;
            }
            match a[0].to_ascii_lowercase().as_str() {
                "ip" if a.len() >= 2 => {
                    if loc_cidrs.contains_key(&prefix) {
                        fail(
                            &mut result,
                            "E_RELAY_ACCESS",
                            Some(r.id),
                            "multiple Require ip lines inside <RequireAll> require intersection, not union",
                        );
                        return result;
                    }
                    let entry = loc_cidrs.entry(prefix.clone()).or_default();
                    for tok in &a[1..] {
                        let Some(cidr) = parse_cidr_or_ip(tok) else {
                            fail(
                                &mut result,
                                "E_RELAY_ACCESS",
                                Some(r.id),
                                "invalid Require ip address/CIDR",
                            );
                            return result;
                        };
                        entry.push(cidr);
                    }
                    mapped.insert(r.id, "sites[0].routes[0].access".into());
                }
                "method" if a.len() >= 2 => {
                    if loc_methods.contains_key(&prefix) {
                        fail(
                            &mut result,
                            "E_RELAY_METHOD",
                            Some(r.id),
                            "multiple Require method lines inside <RequireAll> require intersection, not union",
                        );
                        return result;
                    }
                    let entry = loc_methods.entry(prefix.clone()).or_default();
                    for m in &a[1..] {
                        let upper = m.to_ascii_uppercase();
                        if !matches!(
                            upper.as_str(),
                            "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
                        ) {
                            fail(
                                &mut result,
                                "E_RELAY_METHOD",
                                Some(r.id),
                                "unsupported HTTP method in Require method",
                            );
                            return result;
                        }
                        entry.push(upper);
                    }
                    mapped.insert(r.id, "sites[0].routes[0].methods".into());
                }
                "expr" if a.len() == 2 => {
                    let expr = a[1].trim();
                    if expr == "-z req('Content-Length') || req('Content-Length') == '0'" {
                        loc_zero_cl.insert(prefix);
                        mapped.insert(r.id, "sites[0].routes[0].body_bytes".into());
                    } else if expr == "-z req('Transfer-Encoding')" {
                        loc_zero_te.insert(prefix);
                        mapped.insert(r.id, "sites[0].routes[0].body_bytes".into());
                    } else {
                        fail(
                            &mut result,
                            "E_RELAY_EXPR",
                            Some(r.id),
                            "unrecognized Require expr in standalone TLS relay",
                        );
                        return result;
                    }
                }
                _ => {
                    fail(
                        &mut result,
                        "E_RELAY_RULE",
                        Some(r.id),
                        "unsupported Require provider inside <RequireAll>",
                    );
                    return result;
                }
            }
        } else {
            let _ = rule_by_id(source, r.id);
            fail(
                &mut result,
                "E_RELAY_RULE",
                Some(r.id),
                "unsupported nested directive in standalone TLS relay",
            );
            return result;
        }
    }

    // Verify all mandatory security invariants.
    if listen_addr != Some(listener.address) {
        fail(
            &mut result,
            "E_RELAY_LISTEN",
            None,
            "Apache Listen address must match the configured target listener",
        );
        return result;
    }
    let (Some(site_name), Some(origin)) = (server_name, server_origin) else {
        fail(
            &mut result,
            "E_RELAY_NAME",
            None,
            "standalone TLS relay requires ServerName",
        );
        return result;
    };
    if origin != selection.public_origin {
        fail(
            &mut result,
            "E_RELAY_NAME",
            None,
            "selection public_origin must match ServerName",
        );
        return result;
    }
    if !trace_off
        || !proxy_requests_off
        || !proxy_preserve_host_off
        || !root_location_denied
        || !ssl_proxy_engine
        || !ssl_proxy_protocol_ok
        || !ssl_proxy_verify
        || !ssl_proxy_check_name
        || !ssl_proxy_check_expire
        || ssl_proxy_ca.is_none()
        || proxy_passes.is_empty()
    {
        fail(
            &mut result,
            "E_RELAY_SECURITY",
            None,
            "standalone TLS relay requires TraceEnable Off, ProxyRequests Off, ProxyPreserveHost Off, <Location /> Require all denied, full SSLProxy verification and at least one ProxyPass",
        );
        return result;
    }
    let Some(ca_cert) = ssl_proxy_ca else {
        return result;
    };

    let mut routes: Vec<RelayRoute> = Vec::new();
    for pass in proxy_passes {
        let ParsedPass {
            rule_id: pass_id,
            prefix,
            host,
            port,
            upstream_path: up_path,
            connect_timeout: conn_to,
            response_timeout: resp_to,
            idle_connections: max_idle,
        } = pass;
        if loc_blocks.remove(&prefix).is_none() {
            fail(
                &mut result,
                "E_RELAY_ROUTE",
                Some(pass_id),
                "every relay ProxyPass prefix requires a matching guarded <Location> block",
            );
            return result;
        }
        let allow_cidrs = loc_cidrs.remove(&prefix).unwrap_or_default();
        let methods = loc_methods.remove(&prefix).unwrap_or_default();
        if allow_cidrs.is_empty() || methods.is_empty() {
            fail(
                &mut result,
                "E_RELAY_ROUTE",
                Some(pass_id),
                "relay <Location> requires explicit Require ip and Require method",
            );
            return result;
        }
        let has_cl = loc_zero_cl.contains(&prefix);
        let has_te = loc_zero_te.contains(&prefix);
        if has_cl != has_te {
            fail(
                &mut result,
                "E_RELAY_EXPR",
                Some(pass_id),
                "zero-body relay guard requires both Content-Length and Transfer-Encoding checks",
            );
            return result;
        }
        let mut strip_headers = loc_unset_headers.remove(&prefix).unwrap_or_default();
        if proxy_add_headers_off {
            for h in [
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
                "forwarded",
            ] {
                if !strip_headers.iter().any(|existing| existing == h) {
                    strip_headers.push(h.to_owned());
                }
            }
        }
        let reverse = proxy_reverses
            .remove(&prefix)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, url)| (url, prefix.clone()))
            .collect();
        routes.push(RelayRoute {
            prefix,
            upstream_host: host,
            upstream_port: port,
            upstream_path: up_path,
            connect_timeout: conn_to,
            response_timeout: resp_to,
            idle_connections: max_idle,
            methods,
            allow_cidrs,
            zero_body: has_cl && has_te,
            strip_headers,
            reverse,
        });
    }
    if !loc_blocks.is_empty() {
        fail(
            &mut result,
            "E_RELAY_ROUTE",
            None,
            "unmatched <Location> block in standalone TLS relay",
        );
        return result;
    }
    if !proxy_reverses.is_empty() {
        fail(
            &mut result,
            "E_RELAY_ROUTE",
            None,
            "unmatched ProxyPassReverse prefix",
        );
        return result;
    }

    // Emit native Zubio config.
    let Some(runtime_dir) = deployment.runtime_directory.to_str() else {
        fail(
            &mut result,
            "E_GENERATE",
            None,
            "non-UTF8 runtime directory",
        );
        return result;
    };
    let Some(ca_str) = ca_cert.to_str() else {
        fail(
            &mut result,
            "E_GENERATE",
            None,
            "non-UTF8 CA certificate path",
        );
        return result;
    };

    let mut text = String::new();
    let _ = writeln!(
        &mut text,
        "# Generated standalone TLS-relay candidate; review report/provenance before activation."
    );
    let _ = writeln!(&mut text, "schema 1\n");
    let _ = writeln!(&mut text, "runtime {{");
    let _ = writeln!(&mut text, "    directory {}", config::quote(runtime_dir));
    if let Some(workers) = deployment.frontend_workers {
        let _ = writeln!(&mut text, "    frontend_workers {workers}");
    }
    let _ = writeln!(&mut text, "}}\n");
    let _ = writeln!(&mut text, "logging {{\n    access true\n}}\n");
    let _ = writeln!(
        &mut text,
        "listener {} {}\n",
        config::quote(&listener.name),
        listener.address
    );
    let _ = writeln!(&mut text, "limits {{");
    let _ = writeln!(&mut text, "    body_bytes {}", limits.body_bytes);
    let _ = writeln!(&mut text, "    header_bytes {}", limits.header_bytes);
    let _ = writeln!(&mut text, "    header_count {}", limits.header_count);
    let _ = writeln!(
        &mut text,
        "    request_target_bytes {}",
        limits.request_target_bytes
    );
    let _ = writeln!(
        &mut text,
        "    header_timeout_seconds {}",
        limits.header_timeout_seconds
    );
    let _ = writeln!(
        &mut text,
        "    idle_timeout_seconds {}",
        limits.idle_timeout_seconds
    );
    let _ = writeln!(&mut text, "}}\n");

    for (idx, route) in routes.iter().enumerate() {
        let _ = writeln!(&mut text, "upstream \"relay_{idx}\" http {{");
        let _ = writeln!(
            &mut text,
            "    authority {}",
            config::quote(&route.upstream_host)
        );
        let _ = writeln!(
            &mut text,
            "    host {} {}",
            config::quote(&route.upstream_host),
            route.upstream_port
        );
        let _ = writeln!(&mut text, "    tls {{");
        let _ = writeln!(
            &mut text,
            "        server_name {}",
            config::quote(&route.upstream_host)
        );
        let _ = writeln!(
            &mut text,
            "        ca_certificate {}",
            config::quote(ca_str)
        );
        let _ = writeln!(&mut text, "    }}");
        let _ = writeln!(&mut text, "    pool {{");
        let _ = writeln!(
            &mut text,
            "        connect_timeout_seconds {}",
            route.connect_timeout
        );
        let _ = writeln!(
            &mut text,
            "        response_timeout_seconds {}",
            route.response_timeout
        );
        let _ = writeln!(
            &mut text,
            "        idle_connections {}",
            route.idle_connections
        );
        let _ = writeln!(&mut text, "    }}");
        let _ = writeln!(&mut text, "}}\n");
    }

    let _ = writeln!(&mut text, "site {} {{", config::quote(&site_name));
    let _ = writeln!(&mut text, "    origin {}", config::quote(&origin));
    let _ = writeln!(&mut text, "    listeners {}", config::quote(&listener.name));
    for (idx, route) in routes.iter().enumerate() {
        let route_keyword = if route.prefix.ends_with('/') {
            "route literal"
        } else {
            "route"
        };
        let _ = writeln!(
            &mut text,
            "\n    {route_keyword} {} {{",
            config::quote(&route.prefix)
        );
        let methods = route
            .methods
            .iter()
            .map(|m| config::quote(m))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(&mut text, "        methods {methods}");
        if route.zero_body {
            let _ = writeln!(&mut text, "        body_bytes 0");
        }
        let _ = writeln!(&mut text, "        access {{");
        let cidrs = route.allow_cidrs.join(" ");
        let _ = writeln!(&mut text, "            allow {cidrs}");
        let _ = writeln!(&mut text, "        }}");
        let _ = writeln!(&mut text, "        proxy \"relay_{idx}\" {{");
        let _ = writeln!(&mut text, "            authority_policy configured");
        if !route.strip_headers.is_empty() {
            let stripped = route
                .strip_headers
                .iter()
                .map(|h| config::quote(h))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(&mut text, "            strip_request_headers {stripped}");
        }
        let _ = writeln!(&mut text, "            request_target canonical");
        let _ = writeln!(
            &mut text,
            "            path_prefix {}",
            config::quote(&route.upstream_path)
        );
        for (from, to) in &route.reverse {
            let _ = writeln!(
                &mut text,
                "            reverse {} {}",
                config::quote(from),
                config::quote(to)
            );
        }
        let _ = writeln!(&mut text, "        }}");
        let _ = writeln!(&mut text, "    }}");
    }
    let _ = writeln!(&mut text, "\n    route \"/\" {{\n        deny\n    }}");
    let _ = writeln!(&mut text, "}}");

    result.report.policy_differences.push(
        "explicit Apache-only zubio_standalone_tls_relay_v1 compiles a zero-VirtualHost HTTPS relay into a native Zubio site with verified Endpoint::Host + UpstreamTls (enforcing public-IP SSRF/DNS-rebinding protection), route method/zero-body/IP guards, credential and forwarding header stripping (ProxyAddHeaders Off) and default-deny root routing",
    );
    if schema_only {
        result.report.policy_differences.push(
            "--schema-only validated native configuration schema offline without local filesystem/TLS/socket preflight; run zubioctl check on the target host before activation",
        );
    }

    let check = config::parse(Path::new("zubio.conf"), &text).and_then(|native| {
        if schema_only {
            Ok(())
        } else {
            native.preflight()
        }
    });
    match check {
        Ok(()) => {
            result.report.candidate_sha256 = Some(hash(text.as_bytes()));
            result.report.candidate_ready = true;
            result.candidate = Some(text);
            if let Some(site) = result.report.sites.first_mut() {
                site.candidate = true;
                site.native_handler_plan = true;
                site.inactive_rule_ids = inactive.iter().copied().collect();
            }
            for eval in &mut result.report.rules {
                if inactive.contains(&eval.rule) {
                    eval.inactive(0, "qualified_standalone_relay_root_filesystem_denied");
                } else if let Some(gen_path) = mapped.get(&eval.rule) {
                    eval.mapped_scopes.push(0);
                    eval.generated.push(gen_path.clone());
                }
            }
        }
        Err(diagnostics) => {
            result.report.native_diagnostics = diagnostics;
            fail(
                &mut result,
                "E_NATIVE_PREFLIGHT",
                None,
                "generated standalone relay configuration failed schema or local preflight; no candidate file is emitted",
            );
        }
    }
    result.report.compatible =
        result.report.issues.is_empty() && result.report.sites.iter().all(|s| s.candidate);
    result
}
