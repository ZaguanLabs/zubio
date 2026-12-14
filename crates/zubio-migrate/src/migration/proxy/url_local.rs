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
    pub all_denied: bool,
    pub kind: &'static str,
    pub insensitive: bool,
}

pub(super) struct Plan {
    pub guards: Vec<Guard>,
    pub rules: BTreeSet<usize>,
}

pub(super) fn plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Plan, Issue> {
    sections(source, scope, ids, true, false)
}

/// Physical authorization stays active for the independent static converter.
/// Native admission intersects these URL guards with its resulting permissions.
pub(super) fn static_plan(source: &Report, scope: usize, ids: &[usize]) -> Result<Plan, Issue> {
    let plan = sections(source, scope, ids, false, false)?;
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

pub(super) fn static_plan_with_deny(
    source: &Report,
    scope: usize,
    ids: &[usize],
) -> Result<Plan, Issue> {
    let plan = sections(source, scope, ids, false, true)?;
    if plan.guards.is_empty() {
        return Err(issue(
            scope,
            Some(scope),
            "E_URL_LOCAL_SCOPE",
            "URL deny conversion requires at least one explicit Location or LocationMatch section",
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
    sections(source, scope, ids, false, false)
        .ok()
        .map(|p| p.rules)
}

fn parse_location_match(pattern: &str) -> Option<(Vec<String>, &'static str, bool)> {
    let (insensitive, body) = if let Some(rest) = pattern.strip_prefix("(?i)") {
        (true, rest)
    } else {
        (false, pattern)
    };
    if matches!(body, r"(?:^|/)\." | r"(^|/)\.") {
        // Hidden-segment matching is case-invariant and native schema requires case_insensitive=false.
        return Some((vec!["/".to_owned()], "hidden_segments", false));
    }
    if let Some(inner) = body
        .strip_prefix("^/")
        .and_then(|p| p.strip_suffix("(?:/|$)"))
    {
        let words = super::php::application::rewrite::finite(inner)?;
        let paths: Vec<_> = words.into_iter().map(|s| format!("/{s}")).collect();
        return (!paths.is_empty()).then_some((paths, "prefix", insensitive));
    }
    if let Some(inner) = body.strip_prefix("^/").and_then(|p| p.strip_suffix('$')) {
        let words = super::php::application::rewrite::finite(inner)?;
        let paths: Vec<_> = words.into_iter().map(|s| format!("/{s}")).collect();
        return (!paths.is_empty()).then_some((paths, "exact", insensitive));
    }
    None
}

struct Section {
    guards: Vec<Guard>,
    all_denied: bool,
    rules: BTreeSet<usize>,
}

fn sections(
    source: &Report,
    scope: usize,
    ids: &[usize],
    authorization: bool,
    allow_deny_match: bool,
) -> Result<Plan, Issue> {
    let fail = |id, reason| issue(scope, Some(id), "E_URL_LOCAL_SCOPE", reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail(scope, "URL-local conversion requires Apache source"));
    }
    let mut sections = BTreeMap::new();
    let mut total_guards = 0usize;
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let directive = name(source, r);
        if !matches!(directive.as_str(), "location" | "locationmatch") {
            continue;
        }
        let a = args(source, r.id);
        if directive == "locationmatch" && allow_deny_match {
            if !r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || r.parent != Some(scope)
                || parent_name(source, r).as_deref() != Some("virtualhost")
                || a.len() != 1
                || a[0].len() > 1024
            {
                return Err(fail(
                    r.id,
                    "LocationMatch deny conversion requires site-local unconditional bounded patterns",
                ));
            }
            let Some((paths, kind, insensitive)) = parse_location_match(&a[0]) else {
                return Err(fail(
                    r.id,
                    "LocationMatch pattern exceeds the bounded finite-language deny grammar",
                ));
            };
            if total_guards + paths.len() > 32
                || paths
                    .iter()
                    .any(|p| !crate::config::valid_redirect_prefix(p))
            {
                return Err(fail(
                    r.id,
                    "LocationMatch expanded guards exceed budget or canonical prefix rules",
                ));
            }
            total_guards += paths.len();
            let guards = paths
                .into_iter()
                .map(|prefix| Guard {
                    prefix,
                    rules: BTreeSet::from([r.id]),
                    all_denied: true,
                    kind,
                    insensitive,
                })
                .collect();
            sections.insert(
                r.id,
                Section {
                    guards,
                    all_denied: true,
                    rules: BTreeSet::from([r.id]),
                },
            );
            continue;
        }
        if total_guards >= 32
            || !r.block
            || directive != "location"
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
        total_guards += 1;
        sections.insert(
            r.id,
            Section {
                guards: vec![Guard {
                    prefix: a[0].clone(),
                    rules: BTreeSet::from([r.id]),
                    all_denied: false,
                    kind: "prefix",
                    insensitive: false,
                }],
                all_denied: false,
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
        if let Some(section) = r.parent.and_then(|p| sections.get_mut(&p)) {
            let parent = r.parent.unwrap_or(0);
            let a = args(source, r.id);
            let valid_require = if section.all_denied {
                a == ["all", "denied"]
            } else {
                a == ["local"]
            };
            if r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || !match n.as_str() {
                    "require" => valid_require && required.insert(parent),
                    "authmerging" => {
                        matches!(a,[v] if v.eq_ignore_ascii_case("off")) && merging.insert(parent)
                    }
                    _ => false,
                }
            {
                return Err(fail(
                    r.id,
                    "Location must contain exactly one matching Require and at most one AuthMerging Off, with no other children",
                ));
            }
            section.rules.insert(r.id);
            for guard in &mut section.guards {
                guard.rules.insert(r.id);
            }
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
    let mut guards = Vec::new();
    let mut rules = BTreeSet::new();
    let mut seen_tuples = BTreeSet::new();
    for (section_id, section) in sections {
        if !required.contains(&section_id) {
            return Err(fail(
                scope,
                "each Location/LocationMatch requires exactly one explicit Require",
            ));
        }
        rules.extend(section.rules);
        for guard in section.guards {
            if !seen_tuples.insert((
                guard.prefix.clone(),
                guard.all_denied,
                guard.kind,
                guard.insensitive,
            )) {
                return Err(fail(
                    scope,
                    "duplicate URL guard selectors require independent qualification",
                ));
            }
            guards.push(guard);
        }
    }
    let local_guards: Vec<_> = guards.iter().filter(|g| !g.all_denied).collect();
    for (index, guard) in local_guards.iter().enumerate() {
        if local_guards[..index].iter().any(|other| {
            path_prefix(&guard.prefix, &other.prefix) || path_prefix(&other.prefix, &guard.prefix)
        }) {
            return Err(fail(
                scope,
                "overlapping or duplicate Location prefixes require independent authorization merge qualification",
            ));
        }
    }
    Ok(Plan { guards, rules })
}
