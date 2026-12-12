//! Explicit replacement of redirect-only custom errors by bounded native errors.
use super::{Issue, Selection, args, issue, name, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_redirect_errors_v1";

pub(super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = selection.error_response_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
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
