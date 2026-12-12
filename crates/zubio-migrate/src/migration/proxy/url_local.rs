//! Site-bound URL authorization for an unchanged whole-root HTTP proxy.
use super::{Issue, args, issue, name, parent_name, rule};
use crate::{
    discovery::{Report, SourceKind},
    routing::path_prefix,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Guard {
    pub prefix: String,
    pub rules: BTreeSet<usize>,
}

pub(super) struct Plan {
    pub guards: Vec<Guard>,
    pub rules: BTreeSet<usize>,
}

pub(super) fn plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Plan, Issue> {
    sections(source, scope, ids, true)
}

/// Physical authorization stays active for the independent static converter.
/// Native admission intersects these URL guards with its resulting permissions.
pub(super) fn static_plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Plan, Issue> {
    let plan = sections(source, scope, ids, false)?;
    if plan.guards.is_empty() {
        return Err(issue(
            scope,
            Some(scope),
            "E_URL_LOCAL_SCOPE",
            "static URL-local conversion requires an explicit complete Location section",
        ));
    }
    Ok(plan)
}

/// Only project complete routing-neutral sections for a separate proxy-shape proof.
/// Other authorization remains active and is checked by plan() before output.
pub(super) fn routing_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
) -> Option<BTreeSet<usize>> {
    sections(source, scope, ids, false).ok().map(|p| p.rules)
}

fn sections(
    source: &Report,
    scope: usize,
    ids: &[usize],
    authorization: bool,
) -> Result<Plan, Issue> {
    let fail = |id, reason| issue(scope, Some(id), "E_URL_LOCAL_SCOPE", reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail(scope, "URL-local conversion requires Apache source"));
    }
    let mut sections = BTreeMap::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if !matches!(name(source, r).as_str(), "location" | "locationmatch") {
            continue;
        }
        let a = args(source, r.id);
        if sections.len() == 32
            || !r.block
            || name(source, r) != "location"
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none()
                || (r.parent == Some(scope)
                    && parent_name(source, r).as_deref() == Some("virtualhost")))
            || a.len() != 1
            || a[0].len() > 1024
            || !crate::config::valid_redirect_prefix(&a[0])
        {
            return Err(fail(
                r.id,
                "require at most 32 ordinary global/vhost literal canonical Location prefixes; regex, nested and conditional contexts remain blocked",
            ));
        }
        sections.insert(
            r.id,
            Guard {
                prefix: a[0].clone(),
                rules: BTreeSet::from([r.id]),
            },
        );
    }
    if sections.is_empty() && authorization {
        return Err(fail(
            scope,
            "URL-local policy requires at least one explicit Location section",
        ));
    }
    let mut required = BTreeSet::new();
    let mut merging = BTreeSet::new();
    // One indexed pass over direct children; unknown/extra children fail the whole policy.
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if sections.contains_key(&r.id) {
            continue;
        }
        let n = name(source, r);
        if let Some(guard) = r.parent.and_then(|p| sections.get_mut(&p)) {
            let parent = r.parent.unwrap_or(0);
            let a = args(source, r.id);
            if r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !match n.as_str() {
                    "require" => a == ["local"] && required.insert(parent),
                    "authmerging" => {
                        matches!(a,[v] if v.eq_ignore_ascii_case("off")) && merging.insert(parent)
                    }
                    _ => false,
                }
            {
                return Err(fail(
                    r.id,
                    "Location must contain exactly one Require local and at most one AuthMerging Off, with no other children",
                ));
            }
            guard.rules.insert(r.id);
        } else if authorization
            && (n.starts_with("auth")
                || n.starts_with("require")
                || matches!(
                    n.as_str(),
                    "satisfy"
                        | "order"
                        | "allow"
                        | "deny"
                        | "limit"
                        | "limitexcept"
                        | "if"
                        | "elseif"
                        | "else"
                ))
        {
            return Err(fail(
                r.id,
                "other active authorization or request-conditional contexts prevent URL-local merge qualification",
            ));
        }
    }
    let guards: Vec<_> = sections.into_values().collect();
    for (index, guard) in guards.iter().enumerate() {
        if !required.contains(
            guard
                .rules
                .first()
                .ok_or_else(|| fail(scope, "missing Location provenance"))?,
        ) {
            return Err(fail(
                scope,
                "each Location requires exactly one explicit Require local",
            ));
        }
        if guards[..index].iter().any(|other| {
            path_prefix(&guard.prefix, &other.prefix) || path_prefix(&other.prefix, &guard.prefix)
        }) {
            return Err(fail(
                scope,
                "overlapping or duplicate Location prefixes require independent authorization merge qualification",
            ));
        }
    }
    let rules = guards
        .iter()
        .flat_map(|g| g.rules.iter().copied())
        .collect();
    Ok(Plan { guards, rules })
}
