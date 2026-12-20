use super::{Issue, args, issue, name, parent_name, response_headers, rule, scalar};
use crate::{
    config::{self, RedirectQuery, ResponseHeader},
    discovery::{Report, Rule, SourceKind},
};
use std::collections::BTreeSet;

pub(super) struct Plan {
    pub hosts: Vec<String>,
    pub exact: bool,
    pub path: String,
    pub location: String,
    pub authority_policy: config::RedirectAuthority,
    pub status: u16,
    pub status_only: bool,
    pub append_path: bool,
    pub query: RedirectQuery,
    pub rules: BTreeSet<usize>,
    pub response_headers: Vec<ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

fn status_only_code(text: &str) -> Option<u16> {
    let code = match text.to_ascii_lowercase().as_str() {
        "gone" => 410,
        _ => text.parse().ok()?,
    };
    [403, 404, 410, 503].contains(&code).then_some(code)
}

pub(super) fn apache_status_only<'a>(source: &'a Report, r: &Rule) -> Option<(u16, &'a str)> {
    if r.block || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return None;
    }
    if name(source, r) != "redirect" {
        return None;
    }
    let [code, path] = args(source, r.id) else {
        return None;
    };
    let code = status_only_code(code)?;
    config::valid_redirect_prefix(path).then_some((code, path))
}

fn status(text: &str) -> Option<u16> {
    let code = match text.to_ascii_lowercase().as_str() {
        "permanent" => 301,
        "temp" => 302,
        "seeother" => 303,
        _ => text.parse().ok()?,
    };
    [301, 302, 303, 307, 308].contains(&code).then_some(code)
}

pub(super) fn apache_target<'a>(source: &'a Report, r: &Rule) -> Option<(u16, &'a str, &'a str)> {
    if r.block || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return None;
    }
    let a = args(source, r.id);
    let (code, path, target) = match (name(source, r).as_str(), a) {
        ("redirect", [path, target]) => (302, path, target),
        ("redirect", [code, path, target]) => (status(code)?, path, target),
        ("redirectpermanent", [path, target]) => (301, path, target),
        ("redirecttemp", [path, target]) => (302, path, target),
        _ => return None,
    };
    (config::valid_redirect_prefix(path)
        && config::redirect_append_target(target)
        && !target.contains('$'))
    .then_some((code, path, target))
}

fn nginx_target<'a>(source: &'a Report, r: &Rule) -> Option<(u16, &'a str)> {
    if r.block
        || name(source, r) != "return"
        || !matches!(
            parent_name(source, r).as_deref(),
            Some("server" | "location")
        )
    {
        return None;
    }
    let (code, target) = match args(source, r.id) {
        [target] => (302, target),
        [code, target] if code.bytes().all(|b| b.is_ascii_digit()) => (status(code)?, target),
        _ => return None,
    };
    (config::valid_redirect(target)
        && (target.starts_with("http://") || target.starts_with("https://"))
        && !target.contains('$'))
    .then_some((code, target))
}

fn location<'a>(source: &'a Report, r: &Rule) -> Option<(bool, &'a str)> {
    if !r.block
        || name(source, r) != "location"
        || parent_name(source, r).as_deref() != Some("server")
    {
        return None;
    }
    let (exact, path) = match args(source, r.id) {
        [path] if path.ends_with('/') => (false, path),
        [equal, path] if equal == "=" => (true, path),
        _ => return None,
    };
    config::valid_redirect_prefix(path).then_some((exact, path))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if !r.block
        && match source.source_kind {
            SourceKind::Apache => {
                name(source, r) == "mergeslashes"
                    && (r.parent.is_none()
                        || parent_name(source, r).as_deref() == Some("virtualhost"))
                    && matches!(args(source,r.id), [v] if v.eq_ignore_ascii_case("on"))
            }
            SourceKind::Nginx => {
                name(source, r) == "merge_slashes"
                    && matches!(parent_name(source, r).as_deref(), Some("http" | "server"))
                    && args(source, r.id) == ["on"]
            }
        }
    {
        return true;
    }
    match source.source_kind {
        SourceKind::Apache => {
            apache_target(source, r).is_some() || apache_status_only(source, r).is_some()
        }
        SourceKind::Nginx => nginx_target(source, r).is_some() || location(source, r).is_some(),
    }
}

/// The root handler remains unique. Other literal locations must terminate in
/// redirects, so they cannot conceal a second content handler or regex order.
pub(super) fn root_location(
    source: &Report,
    scope: usize,
    ids: &[usize],
) -> Result<Option<usize>, Issue> {
    let locations: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(scope) && r.block && name(source, r) == "location")
        .collect();
    let server_return = scalar(source, scope, ids, "return", &[Some(scope)])?;
    if locations.len() > 161 {
        return Err(issue(
            scope,
            Some(scope),
            "E_ROUTE_BUDGET",
            "a site may contain at most one root, 128 redirect and 32 PHP locations",
        ));
    }
    if server_return.is_some() {
        if !locations.is_empty() {
            return Err(issue(
                scope,
                server_return.map(|r| r.id),
                "E_REDIRECT_PHASE",
                "a server-level return cannot be combined with locations; early selection/header inheritance must not be guessed",
            ));
        }
        return Ok(None);
    }
    let roots: Vec<_> = locations
        .iter()
        .filter(|r| args(source, r.id) == ["/"])
        .collect();
    if roots.len() != 1
        || locations.iter().any(|r| {
            args(source, r.id) != ["/"]
                && super::php::location(source, r).is_none()
                && (location(source, r).is_none()
                    || !ids
                        .iter()
                        .filter_map(|id| rule(source, *id))
                        .any(|child| child.parent == Some(r.id) && name(source, child) == "return"))
        })
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_PROXY_ROUTE",
            "require one root prefix location; additional locations must be qualified literal redirects or approved exact PHP entries",
        ));
    }
    Ok(Some(roots[0].id))
}

pub(super) const V2_POLICY: &str = "zubio_redirect_v2";

pub(super) fn apache_v2_target<'a>(
    source: &'a Report,
    r: &Rule,
) -> Option<(bool, u16, String, &'a str)> {
    if r.block || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return None;
    }
    let a = args(source, r.id);
    match (name(source, r).as_str(), a) {
        ("redirectmatch", [code, pattern, target]) => {
            let status_code = status(code)?;
            let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
            if !inner.starts_with('/')
                || inner.len() > 1024
                || !inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
                || !config::valid_redirect_prefix(inner)
                || !config::valid_redirect(target)
                || target.contains('$')
            {
                return None;
            }
            Some((true, status_code, inner.to_owned(), target))
        }
        ("redirect", [code, path, target]) if target.starts_with('/') => {
            let status_code = status(code)?;
            if config::valid_redirect_prefix(path)
                && config::valid_redirect(target)
                && !target.contains('$')
            {
                Some((true, status_code, path.clone(), target))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Vec<Plan>, Issue> {
    plan_with_options(source, scope, ids, false, false)
}

pub(super) fn plan_with_policy(
    source: &Report,
    scope: usize,
    ids: &[usize],
    v2_headers: bool,
) -> Result<Vec<Plan>, Issue> {
    plan_with_options(source, scope, ids, v2_headers, false)
}

pub(super) fn plan_with_options(
    source: &Report,
    scope: usize,
    ids: &[usize],
    v2_headers: bool,
    v2_redirects: bool,
) -> Result<Vec<Plan>, Issue> {
    let mut result = Vec::new();
    let mut bytes = 0usize;
    let fail = |id, code, reason| issue(scope, Some(id), code, reason);
    let mut add = |r: &Rule,
                   exact: bool,
                   path: &str,
                   status: u16,
                   target: Option<&str>,
                   header_levels: &[Option<usize>]|
     -> Result<(), Issue> {
        bytes = bytes.saturating_add(target.map_or(0, str::len));
        if result.len() >= 128 || bytes > 65536 || ids.len() > 4096 {
            return Err(fail(
                r.id,
                "E_REDIRECT_BUDGET",
                "redirect sites support at most 128 redirects, 65536 literal target bytes and 4096 associated rule occurrences",
            ));
        }
        let (response_headers, header_rules) =
            response_headers::plan_with_policy(source, scope, ids, header_levels, v2_headers)?;
        let mut rules = BTreeSet::from([r.id]);
        if source.source_kind == SourceKind::Nginx
            && let Some(parent) = r.parent.and_then(|id| rule(source, id))
            && name(source, parent) == "location"
        {
            rules.insert(parent.id);
            for child in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|child| child.parent == Some(parent.id))
            {
                if child.id != r.id
                    && !header_rules.contains(&child.id)
                    && child.code != "I_INCLUDE"
                {
                    return Err(fail(
                        child.id,
                        "E_REDIRECT_CONTEXT",
                        "a redirect location may contain only one literal return, qualified literal response headers and resolved includes",
                    ));
                }
            }
        }
        result.push(Plan {
            hosts: Vec::new(),
            authority_policy: config::RedirectAuthority::Configured,
            exact,
            path: path.into(),
            location: target.unwrap_or_default().into(),
            status,
            status_only: target.is_none(),
            append_path: source.source_kind == SourceKind::Apache && !exact,
            query: if source.source_kind == SourceKind::Apache {
                RedirectQuery::PreserveIfAbsent
            } else {
                RedirectQuery::Discard
            },
            rules,
            response_headers,
            header_rules,
        });
        Ok(())
    };
    match source.source_kind {
        SourceKind::Apache => {
            for level in [Some(scope), None] {
                for r in ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.parent == level)
                {
                    if let Some((code, path, target)) = apache_target(source, r) {
                        add(r, false, path, code, Some(target), &[None, Some(scope)])?;
                    } else if let Some((code, path)) = apache_status_only(source, r) {
                        add(r, false, path, code, None, &[None, Some(scope)])?;
                    } else if v2_redirects
                        && let Some((exact, code, path, target)) = apache_v2_target(source, r)
                    {
                        add(r, exact, &path, code, Some(target), &[None, Some(scope)])?;
                    }
                }
            }
        }
        SourceKind::Nginx => {
            let http = rule(source, scope).and_then(|r| r.parent);
            if let Some(r) = scalar(source, scope, ids, "return", &[Some(scope)])? {
                let (code, target) = nginx_target(source, r).ok_or_else(|| {
                    fail(
                        r.id,
                        "E_REDIRECT_TARGET",
                        "return requires a qualified literal absolute HTTP(S) redirect",
                    )
                })?;
                add(
                    r,
                    false,
                    "/",
                    code,
                    Some(target),
                    &[None, http, Some(scope)],
                )?;
            } else {
                for loc in ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.block && r.parent == Some(scope) && name(source, r) == "location")
                {
                    let Some(r) = scalar(source, scope, ids, "return", &[Some(loc.id)])? else {
                        continue;
                    };
                    let (exact, path) = location(source, loc).ok_or_else(|| {
                        fail(
                            loc.id,
                            "E_REDIRECT_MATCH",
                            "redirect locations require literal exact or slash-ending prefix paths",
                        )
                    })?;
                    let (code, target) = nginx_target(source, r).ok_or_else(|| {
                        fail(
                            r.id,
                            "E_REDIRECT_TARGET",
                            "return requires a qualified literal absolute HTTP(S) redirect",
                        )
                    })?;
                    add(
                        r,
                        exact,
                        path,
                        code,
                        Some(target),
                        &[None, http, Some(scope), Some(loc.id)],
                    )?;
                }
            }
        }
    }
    {
        let key = if source.source_kind == SourceKind::Apache {
            "mergeslashes"
        } else {
            "merge_slashes"
        };
        let http = rule(source, scope).and_then(|r| r.parent);
        let levels = if source.source_kind == SourceKind::Apache {
            vec![None, Some(scope)]
        } else {
            vec![None, http, Some(scope)]
        };
        let _ = scalar(source, scope, ids, key, &levels)?;
    }
    if !result.is_empty() {
        if ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| super::access::supports(source, r))
        {
            return Err(fail(
                scope,
                "E_REDIRECT_ACCESS",
                "early redirects and access declarations require explicit phase qualification; no access policy may be dropped or applied at a different phase",
            ));
        }
        if source.source_kind == SourceKind::Apache {
            let proxy_passes: Vec<_> = ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| name(source, r) == "proxypass")
                .collect();
            if !proxy_passes.is_empty() {
                let disjoint = v2_redirects
                    && result.iter().all(|redir| {
                        redir.exact
                            && proxy_passes.iter().all(|pp| {
                                args(source, pp.id)
                                    .first()
                                    .is_some_and(|p| !crate::routing::path_prefix(&redir.path, p))
                            })
                    });
                if !disjoint {
                    return Err(fail(
                        scope,
                        "E_REDIRECT_PHASE",
                        "Apache Redirect plus ProxyPass hook ordering remains unresolved; use a qualified single content policy",
                    ));
                }
            }
            for (index, earlier) in result.iter().enumerate() {
                if !earlier.exact
                    && result[index + 1..]
                        .iter()
                        .any(|later| crate::routing::path_prefix(&later.path, &earlier.path))
                {
                    return Err(fail(
                        scope,
                        "E_REDIRECT_ORDER",
                        "an earlier Apache redirect masks a later prefix; first-match order cannot be replaced by longest-prefix routing",
                    ));
                }
            }
        }
        if result.iter().enumerate().any(|(i, a)| {
            result[i + 1..]
                .iter()
                .any(|b| a.exact == b.exact && a.path == b.path)
        }) {
            return Err(fail(
                scope,
                "E_REDIRECT_MATCH",
                "duplicate redirect matchers leave source validity or precedence unresolved",
            ));
        }
    }
    Ok(result)
}

pub(super) fn emit_handler(plan: &Plan) -> std::io::Result<String> {
    if plan.status_only {
        return Ok(format!("        status {}\n", plan.status));
    }
    let target = config::quote(&plan.location);
    Ok(format!(
        "        redirect {} {target} {{\n            authority_policy {}\n            append_path {}\n            query {}\n        }}\n",
        plan.status,
        match plan.authority_policy {
            config::RedirectAuthority::Configured => "configured",
            config::RedirectAuthority::ValidatedName => "validated_name",
        },
        plan.append_path,
        match plan.query {
            RedirectQuery::Discard => "discard",
            RedirectQuery::PreserveIfAbsent => "preserve_if_absent",
        }
    ))
}
