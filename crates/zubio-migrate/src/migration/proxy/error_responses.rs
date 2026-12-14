//! Explicit replacement of redirect-only custom errors by bounded native errors.
use super::{Issue, Selection, args, issue, name, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_redirect_errors_v1";
pub(super) const STATIC_POLICY: &str = "zubio_static_error_documents_v1";

pub(super) struct StaticPlan {
    pub documents: Vec<crate::config::ErrorDocument>,
    pub rules: BTreeSet<usize>,
}

pub(super) fn static_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<StaticPlan>, Issue> {
    if selection.error_response_policy.as_deref() != Some(STATIC_POLICY) {
        return Ok(None);
    }
    let fail = |id, reason| issue(scope, Some(id), "E_ERROR_RESPONSE_SCOPE", reason);
    if source.source_kind != SourceKind::Apache || ids.len() > 4096 {
        return Err(fail(
            scope,
            "static error documents require Apache-only zubio_static_error_documents_v1",
        ));
    }
    let mut rules = BTreeSet::new();
    let mut by_level_status = BTreeSet::new();
    let mut effective = std::collections::BTreeMap::<u16, String>::new();
    for level in [None, Some(scope)] {
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == level && name(source, r) == "errordocument")
        {
            if rules.len() >= 16
                || r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            {
                return Err(fail(
                    r.id,
                    "ErrorDocument requires unconditional global/vhost scope and bounded count",
                ));
            }
            let [status_str, uri] = args(source, r.id) else {
                return Err(fail(
                    r.id,
                    "ErrorDocument requires status code and local URI path",
                ));
            };
            let Ok(status) = status_str.parse::<u16>() else {
                return Err(fail(r.id, "invalid ErrorDocument status code"));
            };
            if !(400..=599).contains(&status)
                || status == 503
                || uri.len() > 1024
                || !crate::config::valid_redirect_prefix(uri)
                || !by_level_status.insert((r.parent, status))
            {
                return Err(fail(
                    r.id,
                    "ErrorDocument requires unique 4xx/5xx (excluding 503) status and canonical local path",
                ));
            }
            effective.insert(status, uri.clone());
            rules.insert(r.id);
        }
    }
    // Check no stray ErrorDocument at other levels
    if ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .any(|r| name(source, r) == "errordocument" && !rules.contains(&r.id))
    {
        return Err(fail(
            scope,
            "ErrorDocument declarations outside global/vhost scope remain unsupported",
        ));
    }
    if effective.is_empty() || effective.len() > 8 {
        return Err(fail(
            scope,
            "zubio_static_error_documents_v1 requires 1..=8 effective ErrorDocument entries",
        ));
    }
    let documents = effective
        .into_iter()
        .map(|(status, path)| crate::config::ErrorDocument { status, path })
        .collect();
    Ok(Some(StaticPlan { documents, rules }))
}

pub(super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = selection.error_response_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    if policy == STATIC_POLICY {
        return Ok(BTreeSet::new());
    }
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_ERROR_RESPONSE_SCOPE",
            "require 1..4 ordinary global/vhost ErrorDocument 403/404 declarations to bounded canonical local URIs, without duplicate statuses at a level; other error/handler policies remain blocked",
        )
    };
    if policy != POLICY || source.source_kind != SourceKind::Apache || ids.len() > 4096 {
        return Err(fail());
    }
    let mut selected = BTreeSet::new();
    let mut statuses = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "errordocument")
    {
        if selected.len() == 4
            || r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || r.parent == Some(scope))
        {
            return Err(fail());
        }
        let a = args(source, r.id);
        let [status, uri] = a else {
            return Err(fail());
        };
        if !matches!(status.as_str(), "403" | "404")
            || uri.len() > 1024
            || !crate::config::valid_redirect_prefix(uri)
            || !statuses.insert((r.parent, status.as_str()))
        {
            return Err(fail());
        }
        selected.insert(r.id);
    }
    if selected.is_empty() {
        return Err(fail());
    }
    Ok(selected)
}
