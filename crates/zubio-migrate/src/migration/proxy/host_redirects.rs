//! A literal host redirect, optionally followed by one whole-site fallback.
use super::{
    args, https_redirects, issue, name, parent_name, redirects, response_headers, rule, scalar,
    value,
};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_host_redirect_v1";

fn host_condition(a: &[String]) -> Option<(String, u16)> {
    let [field, pattern, flags] = a else {
        return None;
    };
    if field != "%{HTTP_HOST}" || !flags.eq_ignore_ascii_case("[NC]") {
        return None;
    }
    let (body, port) = if let Some(body) = pattern.strip_suffix("(?::80)?$") {
        (body, 80)
    } else {
        (pattern.strip_suffix("(?::443)?$")?, 443)
    };
    let encoded = body.strip_prefix('^')?;
    let host = encoded.replace(r"\.", ".");
    (config::valid_hostname(&host) && encoded == host.replace('.', r"\.")).then_some((host, port))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && parent_name(source, r).as_deref() == Some("virtualhost")
        && name(source, r) == "rewritecond"
        && host_condition(args(source, r.id)).is_some()
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    names: &[String],
    v2_headers: bool,
) -> Result<Vec<redirects::Plan>, Issue> {
    let fail = |reason| issue(scope, None, "E_HOST_REDIRECT_REWRITE", reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail("host redirect templates require an Apache source"));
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
    if !matches!(nodes.len(), 4 | 6) || nodes.iter().any(|r| r.parent != Some(scope) || r.block) {
        return Err(fail(
            "require one local host/capture redirect, optionally followed by one unconditional capture redirect; extra/inherited rewrites remain blocking",
        ));
    }
    let engines: Vec<_> = nodes
        .iter()
        .filter(|r| name(source, r) == "rewriteengine")
        .collect();
    if engines.len() != 1
        || !matches!(args(source,engines[0].id),[v] if v.eq_ignore_ascii_case("on"))
    {
        return Err(fail("require exactly one local RewriteEngine On"));
    }
    let sequence: Vec<_> = nodes
        .iter()
        .filter(|r| name(source, r) != "rewriteengine")
        .collect();
    let expected = [
        "rewritecond",
        "rewritecond",
        "rewriterule",
        "rewritecond",
        "rewriterule",
    ];
    if sequence
        .iter()
        .zip(expected)
        .any(|(r, expected)| name(source, r) != expected)
    {
        return Err(fail(
            "literal host and THE_REQUEST conditions must precede their redirect; only the final capture may be unconditional",
        ));
    }
    let (host, port) = host_condition(args(source,sequence[0].id))
        .ok_or_else(||fail("require one anchored escaped literal HTTP_HOST with optional standard port and NC flag"))?;
    if !names.iter().any(|owner| owner.eq_ignore_ascii_case(&host)) {
        return Err(fail(
            "the conditional host must be an explicitly owned literal site name",
        ));
    }
    let levels = [None, Some(scope)];
    let ssl = scalar(source, scope, ids, "sslengine", &levels)?;
    let secure = match value(source, ssl) {
        None => false,
        Some(v) if v.eq_ignore_ascii_case("off") => false,
        Some(v) if v.eq_ignore_ascii_case("on") => true,
        _ => return Err(fail("require a literal On/Off transport policy")),
    };
    if port != if secure { 443 } else { 80 } {
        return Err(fail(
            "the conditional port must agree with the site's source transport",
        ));
    }
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        matches!(
            name(source, r).as_str(),
            "redirect" | "redirectpermanent" | "redirecttemp"
        )
    }) {
        return Err(fail(
            "literal Redirect and conditional rewrites cannot share this qualified template",
        ));
    }
    let mut plans = Vec::new();
    for (condition, redirect, hosts) in std::iter::once((sequence[1], sequence[2], vec![host]))
        .chain((sequence.len() == 5).then(|| (sequence[3], sequence[4], Vec::new())))
    {
        if args(source, condition.id) != ["%{THE_REQUEST}", https_redirects::REQUEST_PATH] {
            return Err(fail("require the exact bounded THE_REQUEST path capture"));
        }
        let (origin, status) =
            https_redirects::capture(args(source, redirect.id)).ok_or_else(|| {
                fail("require an exact literal HTTPS-origin capture target with 301/308, L and NE")
            })?;
        let mut rules: BTreeSet<_> = [engines[0].id, condition.id, redirect.id]
            .into_iter()
            .collect();
        if !hosts.is_empty() {
            rules.insert(sequence[0].id);
        }
        let (response_headers, header_rules) =
            response_headers::plan_with_policy(source, scope, ids, &levels, v2_headers)?;
        plans.push(redirects::Plan {
            hosts,
            exact: false,
            path: "/".into(),
            location: format!("{origin}/"),
            authority_policy: config::RedirectAuthority::Configured,
            status,
            status_only: false,
            append_path: true,
            query: config::RedirectQuery::PreserveIfAbsent,
            rules,
            response_headers,
            header_rules,
        });
    }
    Ok(plans)
}
