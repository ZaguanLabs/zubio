//! Encoded separators are confined to one proven unchanged HTTP proxy namespace.
use super::{
    Issue, Selection, args, issue, name, parent_name, qualified_unchanged_root_http, rule,
};
use crate::discovery::{Report, SourceKind};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<BTreeSet<usize>>, Issue> {
    let Some(policy) = selection.encoded_slash_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if policy != "zubio_encoded_slashes_v1" || source.source_kind != SourceKind::Apache {
        return Err(fail(
            "E_ENCODED_SLASH_CONTRACT",
            "encoded-slash conversion requires Apache-only zubio_encoded_slashes_v1",
        ));
    }
    if !qualified_unchanged_root_http(source, scope, ids, selection) {
        return Err(fail(
            "E_ENCODED_SLASH_SCOPE",
            "encoded slashes require one unchanged fixed root HTTP proxy without files, PHP, balancing, upgrades or competing routes",
        ));
    }
    let mut rows = BTreeMap::new();
    let mut mapped = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "allowencodedslashes")
    {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none()
                || r.parent == Some(scope)
                    && parent_name(source, r).as_deref() == Some("virtualhost"))
            || !matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("NoDecode") || v.eq_ignore_ascii_case("Off"))
            || rows.insert(r.parent, r).is_some()
        {
            return Err(fail(
                "E_ENCODED_SLASH_SCOPE",
                "require unique ordinary global/vhost NoDecode or overridden Off declarations; On, malformed, conditional and narrower policies remain unsupported",
            ));
        }
        mapped.insert(r.id);
    }
    if !rows
        .get(&Some(scope))
        .or_else(|| rows.get(&None))
        .is_some_and(|r| matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("NoDecode")))
    {
        return Err(fail(
            "E_ENCODED_SLASH_SCOPE",
            "require explicit effective AllowEncodedSlashes NoDecode; missing and disabled policy cannot opt in",
        ));
    }
    Ok(Some(mapped))
}
