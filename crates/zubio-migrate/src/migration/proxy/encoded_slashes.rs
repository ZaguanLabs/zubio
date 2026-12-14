//! Encoded separators are confined to proven unchanged HTTP proxy namespaces or explicit redirect rejection.
use super::{
    Issue, Selection, args, issue, name, parent_name, qualified_closed_proxy_namespace,
    qualified_unchanged_root_http, rule,
};
use crate::discovery::{Report, SourceKind};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const V1_POLICY: &str = "zubio_encoded_slashes_v1";
pub(super) const V2_POLICY: &str = "zubio_encoded_slashes_v2";
pub(super) const REDIRECT_REJECT_POLICY: &str = "zubio_redirect_encoded_slash_reject_v1";

pub(super) struct Plan {
    pub rules: BTreeSet<usize>,
    pub preserve: bool,
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = selection.encoded_slash_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if !matches!(policy, V1_POLICY | V2_POLICY | REDIRECT_REJECT_POLICY)
        || source.source_kind != SourceKind::Apache
    {
        return Err(fail(
            "E_ENCODED_SLASH_CONTRACT",
            "encoded-slash conversion requires Apache-only zubio_encoded_slashes_v1",
        ));
    }
    let preserve = match policy {
        V1_POLICY => {
            if !qualified_unchanged_root_http(source, scope, ids, selection) {
                return Err(fail(
                    "E_ENCODED_SLASH_SCOPE",
                    "encoded slashes require one unchanged fixed root HTTP proxy without files, PHP, balancing, upgrades or competing routes",
                ));
            }
            true
        }
        V2_POLICY => {
            if !qualified_closed_proxy_namespace(source, scope, ids, selection)
                || selection.proxy_allowlist_policy.is_some()
                || selection.options_preflight_policy.is_some()
            {
                return Err(fail(
                    "E_ENCODED_SLASH_SCOPE",
                    "zubio_encoded_slashes_v2 requires one unchanged whole-root HTTP proxy (direct, balanced, or with WebSocket/nocanon)",
                ));
            }
            true
        }
        REDIRECT_REJECT_POLICY => {
            if selection.redirect_policy.as_deref() != Some("zubio_redirect_v1")
                || selection.redirect_phase_policy.is_none()
                || selection.files.is_some()
                || selection.php.is_some()
            {
                return Err(fail(
                    "E_ENCODED_SLASH_SCOPE",
                    "zubio_redirect_encoded_slash_reject_v1 requires a qualified early-redirect-only site",
                ));
            }
            false
        }
        _ => unreachable!(),
    };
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
    Ok(Some(Plan {
        rules: mapped,
        preserve,
    }))
}
