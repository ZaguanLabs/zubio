mod access;
mod names;
mod php;
mod redirects;
mod response_headers;
mod static_files;

use super::{Fallback, Issue, PhpDeployment, StaticDeployment};
use crate::{
    config::{self, Endpoint},
    discovery::{Disposition, Report, Rule, SourceKind},
};
use http::Uri;
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

pub(super) struct Plan {
    pub scope: usize,
    pub cohort: String,
    pub certificate: Option<(PathBuf, PathBuf)>,
    names: Vec<String>,
    origin: String,
    handler: HandlerPlan,
    access: config::Access,
    pub access_rules: BTreeSet<usize>,
    response_headers: Vec<config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
    pub file_rules: BTreeSet<usize>,
    redirects: Vec<redirects::Plan>,
    slash_rules: BTreeSet<usize>,
    php: Vec<php::Plan>,
}

enum HandlerPlan {
    Proxy {
        endpoint: Endpoint,
        authority: String,
        authority_policy: config::ProxyAuthority,
        original: bool,
        fallback: bool,
        pool: config::Pool,
    },
    Static(static_files::Plan),
    Redirect(redirects::Plan),
}

impl Plan {
    pub(super) fn generated(&self, index: usize, rule: usize) -> Vec<String> {
        let mut result = Vec::new();
        if self.slash_rules.contains(&rule) {
            result.push(format!("sites[{index}].merge_slashes"));
        }
        let root = format!("sites[{index}].routes[0]");
        if self.access_rules.contains(&rule) {
            result.push(format!("{root}.access"));
        }
        if self.header_rules.contains(&rule) {
            result.push(format!("{root}.response_headers"));
        }
        if self.file_rules.contains(&rule)
            || matches!(&self.handler, HandlerPlan::Redirect(plan) if plan.rules.contains(&rule))
        {
            result.push(format!("{root}.handler"));
        }
        for (route, plan) in self.redirects.iter().enumerate() {
            if !plan.rules.contains(&rule) && !plan.header_rules.contains(&rule) {
                continue;
            }
            let base = format!("sites[{index}].routes[{}]", route + 1);
            if plan.rules.contains(&rule) {
                result.push(format!("{base}.handler"));
            }
            if plan.header_rules.contains(&rule) {
                result.push(format!("{base}.response_headers"));
            }
        }
        for (route, plan) in self.php.iter().enumerate() {
            let base = format!(
                "sites[{index}].routes[{}]",
                route + self.redirects.len() + 1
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
    pub(super) fn mime_entries(&self) -> usize {
        match &self.handler {
            HandlerPlan::Static(files) => files.mime_types.len(),
            _ => 0,
        }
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

pub(super) fn evaluate(source: &Report, r: &Rule) -> (Disposition, &'static str, &'static str) {
    if matches!(r.code, "S_MODULE_TRUE" | "S_MODULE_FALSE") {
        return (Disposition::Supported, r.code, r.reason);
    }
    if matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE") && php::supports(source, r) {
        return (
            Disposition::Supported,
            "S_PHP_SUBSET",
            "explicit PHP entry or known CGI parameter symbol; exact mapping, inherited arrays, approved scripts, safe parameter policy and native preflight remain required",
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
    if response_headers::supports(source, r) {
        return (
            Disposition::Supported,
            "S_RESPONSE_HEADERS",
            "literal response-header policy; table semantics, status selection, inheritance and native budgets are checked before output",
        );
    }
    if static_files::supports(source, r) {
        return (
            Disposition::Supported,
            "S_STATIC_SUBSET",
            "literal static-file declaration; root mapping, MIME/index inheritance, override/symlink policy and effective site checks are required before output",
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
        (SourceKind::Apache, "sslcertificatefile" | "sslcertificatekeyfile", false) => {
            apache_scope && a.len() == 1
        }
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

fn value<'a>(source: &'a Report, r: Option<&Rule>) -> Option<&'a str> {
    r.and_then(|r| args(source, r.id).first().map(String::as_str))
}

pub(super) fn names(source: &Report, scope: usize) -> Result<Vec<String>, Issue> {
    names::literal(source, scope)
}

pub(super) fn ownership_issues(source: &Report, scopes: &[usize]) -> Vec<Issue> {
    names::ownership(source, scopes)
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

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    origin: String,
    files: Option<StaticDeployment>,
    redirect_policy: Option<String>,
    php: Option<PhpDeployment>,
) -> Result<Plan, Vec<Issue>> {
    build_plan(source, scope, ids, origin, files, redirect_policy, php).map_err(|issue| vec![issue])
}

pub(super) fn inactive_filesystem_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache
        || apache_listener(source, scope).is_err()
        || names(source, scope).is_err()
        || proxy_handler(source, scope, ids, &[None, Some(scope)]).is_err()
        || !redirects::plan(source, scope, ids).is_ok_and(|redirects| redirects.is_empty())
    {
        return BTreeSet::new();
    }
    static_files::inactive_for_root_proxy(source, ids)
}

fn build_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    origin: String,
    files: Option<StaticDeployment>,
    redirect_policy: Option<String>,
    php_deployment: Option<PhpDeployment>,
) -> Result<Plan, Issue> {
    let site_names = names(source, scope)?;
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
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
    let (cert_key, key_key) = if source.source_kind == SourceKind::Apache {
        ("sslcertificatefile", "sslcertificatekeyfile")
    } else {
        ("ssl_certificate", "ssl_certificate_key")
    };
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
    let mut redirects = redirects::plan(source, scope, ids)?;
    if (!redirects.is_empty() || redirect_policy.is_some())
        && redirect_policy.as_deref() != Some("zubio_redirect_v1")
    {
        return Err(fail(
            "E_REDIRECT_CONTRACT",
            "literal redirect conversion requires explicit zubio_redirect_v1 policy for native empty bodies, bounded output and strict namespace guards",
        ));
    }
    let root_redirect = redirects
        .iter()
        .position(|r| !r.exact && r.path == "/")
        .map(|i| redirects.remove(i));
    let (access, access_rules) = access::plan(source, scope, ids, &levels)?;
    let (mut handler, file_rules) = if let Some(root) = root_redirect {
        if files.is_some()
            || static_files::present(source, ids)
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
        if ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| matches!(name(source, r).as_str(), "proxypass" | "proxy_pass"))
        {
            return Err(fail(
                "E_STATIC_HANDLER",
                "a static root cannot also select a proxy handler",
            ));
        }
        let (plan, rules) = static_files::plan(source, scope, ids, &levels, files)?;
        (HandlerPlan::Static(plan), rules)
    } else {
        if static_files::present(source, ids) {
            return Err(fail(
                "E_STATIC_CONTRACT",
                "remaining file or representation policy cannot be discarded by this proxy mapping; static serving requires an explicit files contract",
            ));
        }
        (proxy_handler(source, scope, ids, &levels)?, BTreeSet::new())
    };
    let (response_headers, header_rules) = match &mut handler {
        HandlerPlan::Redirect(root) => (
            std::mem::take(&mut root.response_headers),
            std::mem::take(&mut root.header_rules),
        ),
        HandlerPlan::Static(files) => {
            response_headers::plan(source, scope, ids, &files.policy_levels)?
        }
        _ => response_headers::plan(source, scope, ids, &levels)?,
    };
    let php = php::plan(
        source,
        scope,
        ids,
        match &handler {
            HandlerPlan::Static(files) => Some(files),
            _ => None,
        },
        &origin,
        php_deployment,
    )?;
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
        response_headers::supports(source, r)
            && !header_rules.contains(&r.id)
            && !redirects
                .iter()
                .any(|plan| plan.header_rules.contains(&r.id))
            && !php.iter().any(|plan| plan.header_rules.contains(&r.id))
    }) {
        return Err(fail(
            "E_HEADER_SCOPE",
            "a recognized response header has no effective native route; unresolved contexts cannot be discarded",
        ));
    }
    Ok(Plan {
        scope,
        cohort,
        certificate,
        names: site_names,
        origin,
        handler,
        access,
        access_rules,
        response_headers,
        header_rules,
        file_rules,
        redirects,
        php,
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
                "virtualhost" | "serverroot" | "define" | "undefine" | "use" | "macro"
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
        response_headers: vec![],
        header_rules: BTreeSet::new(),
        file_rules: BTreeSet::new(),
        redirects: vec![],
        php: vec![],
        slash_rules: BTreeSet::new(),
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

pub(super) fn emit(
    runtime: &Path,
    listener: SocketAddr,
    limits: Option<&config::Limits>,
    plans: &[Plan],
) -> io::Result<String> {
    let q = |s: &str| serde_json::to_string(s).map_err(io::Error::other);
    let runtime = runtime
        .to_str()
        .ok_or_else(|| io::Error::other("runtime path must be UTF-8"))?;
    let mut text = format!(
        "# Generated staging candidate; review report/provenance and qualify applications before activation.\nschema_version = 1\n[runtime]\ndirectory = {}\n[[listeners]]\nname = \"migration\"\naddress = {}\nhttps = {}\n",
        q(runtime)?,
        q(&listener.to_string())?,
        plans.first().is_some_and(|p| p.certificate.is_some())
    );
    if let Some(limits) = limits {
        numeric_table(&mut text, "limits", limits)?;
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
        text.push_str(&format!("\n[[upstreams]]\nname = \"source_{}\"\nprotocol = \"http\"\nauthority = {}\n[upstreams.endpoint]\n", plan.scope, q(authority)?));
        match endpoint {
            Endpoint::Tcp { address } => text.push_str(&format!(
                "transport = \"tcp\"\naddress = {}\n",
                q(&address.to_string())?
            )),
            Endpoint::Unix { path } => text.push_str(&format!(
                "transport = \"unix\"\npath = {}\n",
                q(path
                    .to_str()
                    .ok_or_else(|| io::Error::other("Unix path must be UTF-8"))?)?
            )),
        }
        numeric_table(&mut text, "upstreams.pool", pool)?;
    }
    for plan in plans {
        for (index, entry) in plan.php.iter().enumerate() {
            text.push_str(&format!("\n[[upstreams]]\nname = \"php_{}_{index}\"\nprotocol = \"fastcgi\"\n[upstreams.endpoint]\n",plan.scope));
            emit_endpoint(&mut text, &entry.endpoint)?;
            numeric_table(&mut text, "upstreams.pool", &closed_pool())?;
        }
    }
    for plan in plans {
        let names = plan
            .names
            .iter()
            .map(|n| q(n))
            .collect::<io::Result<Vec<_>>>()?
            .join(", ");
        text.push_str(&format!(
            "\n[[sites]]\nnames = [{names}]\npublic_origin = {}\nmerge_slashes = {}\n",
            q(&plan.origin)?,
            !matches!(plan.handler, HandlerPlan::Proxy { fallback: true, .. })
        ));
        if let Some((cert, key)) = &plan.certificate {
            text.push_str(&format!(
                "[sites.tls]\ncertificate = {}\nkey = {}\n",
                q(cert
                    .to_str()
                    .ok_or_else(|| io::Error::other("certificate path must be UTF-8"))?)?,
                q(key
                    .to_str()
                    .ok_or_else(|| io::Error::other("key path must be UTF-8"))?)?
            ));
        }
        text.push_str("[[sites.routes]]\nprefix = \"/\"\n");
        emit_headers(
            &mut text,
            &plan.response_headers,
            !plan.header_rules.is_empty(),
        )?;
        if !plan.access_rules.is_empty()
            || plan.access.allow.is_some()
            || !plan.access.deny.is_empty()
        {
            text.push_str("[sites.routes.access]\n");
            for (key, nets) in [
                ("allow", plan.access.allow.as_ref()),
                ("deny", Some(&plan.access.deny)),
            ] {
                if let Some(nets) = nets {
                    let nets = nets
                        .iter()
                        .map(|n| q(&n.to_string()))
                        .collect::<io::Result<Vec<_>>>()?
                        .join(", ");
                    text.push_str(&format!("{key} = [{nets}]\n"));
                }
            }
        }
        match &plan.handler {
            HandlerPlan::Static(files) => text.push_str(&static_files::emit(files)?),
            HandlerPlan::Redirect(redirect) => text.push_str(&redirects::emit_handler(redirect)?),
            HandlerPlan::Proxy {
                original,
                fallback,
                authority_policy,
                ..
            } => {
                text.push_str(&format!("[sites.routes.handler]\nkind = \"{}\"\nupstream = \"source_{}\"\nwebsocket = false\n",if *fallback {"apache_fallback"}else{"proxy"},plan.scope));
                if !fallback {
                    text.push_str(&format!(
                        "request_target = \"{}\"\nauthority_policy = \"{}\"\n",
                        if *original { "original" } else { "canonical" },
                        if *authority_policy == config::ProxyAuthority::ValidatedRequest {
                            "validated_request"
                        } else {
                            "configured"
                        }
                    ));
                }
            }
        }
        for redirect in &plan.redirects {
            text.push_str(&format!(
                "[[sites.routes]]\n{} = {}\n",
                if redirect.exact { "exact" } else { "prefix" },
                q(&redirect.path)?
            ));
            emit_headers(
                &mut text,
                &redirect.response_headers,
                !redirect.header_rules.is_empty(),
            )?;
            text.push_str(&redirects::emit_handler(redirect)?);
        }
        for (index, entry) in plan.php.iter().enumerate() {
            text.push_str(&format!("[[sites.routes]]\nexact = {}\n", q(&entry.path)?));
            emit_headers(
                &mut text,
                &entry.response_headers,
                !entry.header_rules.is_empty(),
            )?;
            emit_access(&mut text, &entry.access, !entry.access_rules.is_empty())?;
            text.push_str(&php::emit_handler(
                entry,
                &format!("php_{}_{index}", plan.scope),
            )?);
        }
    }
    Ok(text)
}

fn emit_endpoint(text: &mut String, endpoint: &Endpoint) -> io::Result<()> {
    let q = |s: &str| serde_json::to_string(s).map_err(io::Error::other);
    match endpoint {
        Endpoint::Tcp { address } => text.push_str(&format!(
            "transport = \"tcp\"\naddress = {}\n",
            q(&address.to_string())?
        )),
        Endpoint::Unix { path } => text.push_str(&format!(
            "transport = \"unix\"\npath = {}\n",
            q(path
                .to_str()
                .ok_or_else(|| io::Error::other("socket path must be UTF-8"))?)?
        )),
    }
    Ok(())
}

fn emit_access(text: &mut String, access: &config::Access, declared: bool) -> io::Result<()> {
    if !declared && access.allow.is_none() && access.deny.is_empty() {
        return Ok(());
    }
    let q = |s: &str| serde_json::to_string(s).map_err(io::Error::other);
    text.push_str("[sites.routes.access]\n");
    for (key, nets) in [
        ("allow", access.allow.as_ref()),
        ("deny", Some(&access.deny)),
    ] {
        if let Some(nets) = nets {
            text.push_str(&format!(
                "{key} = [{}]\n",
                nets.iter()
                    .map(|net| q(&net.to_string()))
                    .collect::<io::Result<Vec<_>>>()?
                    .join(", ")
            ));
        }
    }
    Ok(())
}

fn emit_headers(
    text: &mut String,
    rules: &[config::ResponseHeader],
    declared: bool,
) -> io::Result<()> {
    if !declared {
        return Ok(());
    }
    let q = |s: &str| serde_json::to_string(s).map_err(io::Error::other);
    text.push_str("response_headers = [\n");
    for rule in rules {
        let operation = match rule.operation {
            config::HeaderOperation::Set => "set",
            config::HeaderOperation::Add => "add",
            config::HeaderOperation::Prepend => "prepend",
            config::HeaderOperation::Remove => "remove",
        };
        text.push_str(&format!(
            "  {{ name = {}, operation = {}",
            q(&rule.name)?,
            q(operation)?
        ));
        if let Some(value) = &rule.value {
            text.push_str(&format!(", value = {}", q(value)?));
        }
        if let Some(statuses) = &rule.statuses {
            text.push_str(&format!(
                ", statuses = [{}]",
                statuses
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        text.push_str(" },\n");
    }
    text.push_str("]\n");
    Ok(())
}

fn numeric_table<T: serde::Serialize>(text: &mut String, table: &str, data: &T) -> io::Result<()> {
    let value = serde_json::to_value(data).map_err(io::Error::other)?;
    let object = value
        .as_object()
        .ok_or_else(|| io::Error::other("expected numeric configuration table"))?;
    text.push_str(&format!("[{table}]\n"));
    for (key, value) in object {
        if !matches!(
            value,
            serde_json::Value::Number(_) | serde_json::Value::Bool(_)
        ) || !key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(io::Error::other("invalid numeric configuration field"));
        }
        text.push_str(&format!("{key} = {value}\n"));
    }
    Ok(())
}
