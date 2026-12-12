//! One explicit root Upgrade rewrite; no general regular-expression engine.
use super::{args, balancers, issue, name, parent_name, paths, rule};
use crate::{
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::collections::BTreeSet;

pub(super) struct Plan {
    pub target: String,
    pub rules: BTreeSet<usize>,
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
        ("rewritecond", [field, pattern, flags]) => {
            flags.eq_ignore_ascii_case("[NC]")
                && ((field.eq_ignore_ascii_case("%{HTTP:Upgrade}") && pattern == "websocket")
                    || (field.eq_ignore_ascii_case("%{HTTP:Connection}") && pattern == "upgrade"))
        }
        ("rewriterule", [pattern, destination, flags]) => {
            matches!(pattern.as_str(), "^/(.*)$" | "^/?(.*)")
                && (flags.eq_ignore_ascii_case("[P,L]") || flags.eq_ignore_ascii_case("[L,P]"))
                && target(destination).is_some()
        }
        _ => false,
    }
}

fn target(destination: &str) -> Option<String> {
    let root = destination.strip_suffix("$1")?;
    if !root.ends_with('/') {
        return None;
    }
    if balancers::identifier(root).is_some() {
        return Some(root.to_owned());
    }
    paths::target(root).filter(|(_, _, path, ws)| *ws && path == "/")?;
    Some(root.to_owned())
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
) -> Result<Option<Plan>, Issue> {
    let rules: Vec<_> = ids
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
    if rules.is_empty() && policy.is_none() {
        return Ok(None);
    }
    let fail = |reason| issue(scope, None, "E_WEBSOCKET_REWRITE", reason);
    if policy != Some("zubio_websocket_rewrite_v1") {
        return Err(issue(
            scope,
            None,
            "E_WEBSOCKET_CONTRACT",
            "Upgrade rewrites require explicit zubio_websocket_rewrite_v1; arbitrary rewrite behavior cannot be discarded",
        ));
    }
    if rules.len() != 4
        || rules
            .iter()
            .any(|r| r.parent != Some(scope) || !supports(source, r))
    {
        return Err(fail(
            "require one site-local RewriteEngine On, exactly two Upgrade/Connection conditions and one root WebSocket proxy rule; inherited, extra and unsupported rewrites remain blocking",
        ));
    }
    let engines: Vec<_> = rules
        .iter()
        .filter(|r| name(source, r) == "rewriteengine")
        .collect();
    let sequence: Vec<_> = rules
        .iter()
        .filter(|r| name(source, r) != "rewriteengine")
        .collect();
    if engines.len() != 1
        || sequence.len() != 3
        || name(source, sequence[0]) != "rewritecond"
        || name(source, sequence[1]) != "rewritecond"
        || name(source, sequence[2]) != "rewriterule"
    {
        return Err(fail(
            "Upgrade conditions must immediately precede their sole rewrite rule",
        ));
    }
    let fields: BTreeSet<_> = sequence[..2]
        .iter()
        .map(|r| args(source, r.id)[0].to_ascii_lowercase())
        .collect();
    if fields
        != BTreeSet::from([
            "%{http:upgrade}".to_owned(),
            "%{http:connection}".to_owned(),
        ])
    {
        return Err(fail(
            "both Upgrade websocket and Connection upgrade conditions are required",
        ));
    }
    Ok(Some(Plan {
        target: target(&args(source, sequence[2].id)[1])
            .ok_or_else(|| fail("literal root WS/group destination required"))?,
        rules: rules.iter().map(|r| r.id).collect(),
    }))
}
