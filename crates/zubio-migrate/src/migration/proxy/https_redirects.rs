//! Exact root redirect templates; no general expression/regex execution.
use super::{args, issue, name, parent_name, redirects, response_headers, rule, scalar, value};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::collections::BTreeSet;

pub(super) const REQUEST_PATH: &str = r"\s(/[^\s?]*)";

enum Rewrite<'a> {
    HttpsOff,
    Capture { origin: &'a str, status: u16 },
    ServerName,
}

fn rewrite(a: &[String]) -> Option<Rewrite<'_>> {
    let [pattern, target, flags] = a else {
        return None;
    };
    if pattern == "(.*)"
        && target == "https://%{SERVER_NAME}$1"
        && (flags.eq_ignore_ascii_case("[R,L]") || flags.eq_ignore_ascii_case("[L,R]"))
    {
        return Some(Rewrite::HttpsOff);
    }
    if pattern == "^"
        && target == "https://%{SERVER_NAME}%{REQUEST_URI}"
        && flags.eq_ignore_ascii_case("[END,NE,R=permanent]")
    {
        return Some(Rewrite::ServerName);
    }
    if pattern != "^" {
        return None;
    }
    let status = if flags.eq_ignore_ascii_case("[R=301,L,NE]") {
        301
    } else if flags.eq_ignore_ascii_case("[R=308,L,NE]") {
        308
    } else {
        return None;
    };
    let origin = target.strip_suffix("%1")?;
    let uri: http::Uri = origin.parse().ok()?;
    let authority = uri.authority()?;
    (uri.scheme_str() == Some("https")
        && config::valid_authority(authority.as_str())
        && origin == format!("https://{authority}")
        && config::valid_redirect(&format!("{origin}/")))
    .then_some(Rewrite::Capture { origin, status })
}

pub(super) fn capture(a: &[String]) -> Option<(&str, u16)> {
    match rewrite(a)? {
        Rewrite::Capture { origin, status } => Some((origin, status)),
        _ => None,
    }
}

pub(super) fn canonical_setting(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && name(source, r) == "usecanonicalname"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("off"))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || r.block
        || parent_name(source, r).as_deref() != Some("virtualhost")
    {
        return false;
    }
    match (name(source, r).as_str(), args(source, r.id)) {
        ("rewriteengine", [v]) => v.eq_ignore_ascii_case("on"),
        ("rewritecond", [field, pattern]) => {
            (field == "%{HTTPS}" && pattern == "off")
                || (field == "%{THE_REQUEST}" && pattern == REQUEST_PATH)
                || (field == "%{SERVER_NAME}"
                    && pattern
                        .strip_prefix('=')
                        .is_some_and(config::valid_hostname))
        }
        ("rewriterule", a) => rewrite(a).is_some(),
        _ => false,
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    site_names: &[String],
    v2_headers: bool,
) -> Result<Option<redirects::Plan>, Issue> {
    let interested = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .any(|r| supports(source, r) && name(source, r) != "rewriteengine");
    if !interested && policy.is_none() {
        return Ok(None);
    }
    let fail = |reason| issue(scope, None, "E_HTTPS_REDIRECT_REWRITE", reason);
    if source.source_kind != SourceKind::Apache || policy != Some("zubio_https_redirect_v1") {
        return Err(issue(
            scope,
            None,
            "E_HTTPS_REDIRECT_CONTRACT",
            "HTTPS rewrite conversion requires explicit Apache zubio_https_redirect_v1; arbitrary rewrites are not evaluated",
        ));
    }
    let nodes: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            matches!(
                name(source, r).as_str(),
                "rewriteengine"
                    | "rewritecond"
                    | "rewriterule"
                    | "rewriteoptions"
                    | "rewritemap"
                    | "rewritebase"
            )
        })
        .collect();
    if nodes.len() != 3
        || nodes
            .iter()
            .any(|r| r.parent != Some(scope) || !supports(source, r))
    {
        return Err(fail(
            "require one local RewriteEngine On, one condition and one exact root redirect template; extra, inherited or partial rewrites remain blocking",
        ));
    }
    let sequence: Vec<_> = nodes
        .iter()
        .filter(|r| name(source, r) != "rewriteengine")
        .collect();
    if sequence.len() != 2
        || name(source, sequence[0]) != "rewritecond"
        || name(source, sequence[1]) != "rewriterule"
    {
        return Err(fail(
            "the sole condition must precede its root redirect rule",
        ));
    }
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        matches!(
            name(source, r).as_str(),
            "proxypass"
                | "proxypassreverse"
                | "proxy_pass"
                | "redirect"
                | "redirectpermanent"
                | "redirecttemp"
        )
    }) {
        return Err(fail(
            "mixed proxy/literal redirect phases cannot be replaced by this root rewrite",
        ));
    }
    let levels = [None, Some(scope)];
    let ssl = scalar(source, scope, ids, "sslengine", &levels)?;
    let secure = match value(source, ssl) {
        None => false,
        Some(v) if v.eq_ignore_ascii_case("off") => false,
        Some(v) if v.eq_ignore_ascii_case("on") => true,
        _ => return Err(fail("SSLEngine needs a literal On/Off policy")),
    };
    let canonical = scalar(source, scope, ids, "usecanonicalname", &levels)?;
    let name_policy = match value(source, canonical) {
        None => config::RedirectAuthority::ValidatedName,
        Some(v) if v.eq_ignore_ascii_case("off") => config::RedirectAuthority::ValidatedName,
        Some(v) if v.eq_ignore_ascii_case("on") => config::RedirectAuthority::Configured,
        _ => {
            return Err(fail(
                "UseCanonicalName needs a literal On/Off policy; reverse-DNS or unknown canonical identity is unsupported",
            ));
        }
    };
    let canonical_name = site_names
        .first()
        .filter(|name| config::valid_hostname(name))
        .ok_or_else(|| fail("one validated primary DNS name is required"))?;
    let condition = args(source, sequence[0].id);
    let (location, status, authority_policy) = match rewrite(args(source, sequence[1].id)) {
        Some(Rewrite::HttpsOff) if !secure && condition == ["%{HTTPS}", "off"] => {
            (format!("https://{canonical_name}/"), 302, name_policy)
        }
        Some(Rewrite::Capture { origin, status })
            if condition == ["%{THE_REQUEST}", REQUEST_PATH] =>
        {
            (
                format!("{origin}/"),
                status,
                config::RedirectAuthority::Configured,
            )
        }
        Some(Rewrite::ServerName) if !secure && condition[0] == "%{SERVER_NAME}" => {
            let expected = condition[1].strip_prefix('=').unwrap_or("");
            let covered = if name_policy == config::RedirectAuthority::Configured {
                canonical_name == expected
            } else {
                site_names.iter().all(|name| name == expected)
            };
            if !covered {
                return Err(fail(
                    "SERVER_NAME equality does not cover every selected site name",
                ));
            }
            (format!("https://{canonical_name}/"), 301, name_policy)
        }
        _ => {
            return Err(fail(
                "condition/template pairing, transport or complete site-name coverage is unsupported",
            ));
        }
    };
    let mut rules: BTreeSet<_> = nodes.iter().map(|r| r.id).collect();
    rules.extend(canonical.map(|r| r.id));
    rules.extend(ssl.map(|r| r.id));
    let (response_headers, header_rules) =
        response_headers::plan_with_policy(source, scope, ids, &levels, v2_headers)?;
    Ok(Some(redirects::Plan {
        hosts: Vec::new(),
        exact: false,
        path: "/".into(),
        location,
        authority_policy,
        status,
        status_only: false,
        append_path: true,
        query: config::RedirectQuery::PreserveIfAbsent,
        rules,
        response_headers,
        header_rules,
    }))
}
