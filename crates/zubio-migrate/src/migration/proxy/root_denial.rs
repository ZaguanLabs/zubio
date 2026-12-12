//! Explicit, fail-closed replacement of an unconditional whole-site denial.
use super::{
    Issue, Selection, args, authorization_environment, inactive_cgi, inactive_content,
    inactive_method_directories, inactive_php, inactive_representation, issue, name, rule,
    static_files, url_local,
};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_root_denial_v1";
pub(super) struct Facts {
    pub active: BTreeSet<usize>,
    pub late: BTreeSet<usize>,
}

pub(super) fn proof(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Facts>, Issue> {
    let Some(policy) = selection.denial_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_ROOT_DENIAL_SCOPE", reason);
    if selection
        .redirect_policy
        .as_deref()
        .is_some_and(|v| v != "zubio_redirect_v1")
    {
        return Err(fail(
            scope,
            "unknown redirect contract cannot be ignored by root denial",
        ));
    }
    if policy != POLICY
        || source.source_kind != SourceKind::Apache
        || !selection.public_origin.starts_with("http://")
        || selection.tls.is_some()
        || selection.files.is_some()
        || selection.php.is_some()
        || selection.proxy_policy.is_some()
        || selection.proxy_pool_policy.is_some()
        || selection.web_admin_policy.is_some()
        || selection.redirect_phase_policy.is_some()
        || selection.redirect_rewrite_policy.is_some()
        || selection.balancer_policy.is_some()
        || selection.websocket_policy.is_some()
        || selection.tls_security_policy.is_some()
        || selection.encoded_slash_policy.is_some()
        || selection.redirect_shadow_policy.is_some()
        || selection.error_response_policy.is_some()
        || selection.url_local_policy.is_some()
        || selection.proxy_shadow_policy.is_some()
        || selection.proxy_reverse_policy.is_some()
        || selection.proxy_charset_policy.is_some()
        || selection.site_charset_policy.is_some()
        || selection.proxy_mime_policy.is_some()
        || selection.body_policy.is_some()
        || selection.request_header_policy.is_some()
        || selection.proxy_environment_policy.is_some()
        || selection.proxy_authorization_policy.is_some()
        || selection.ssi_metadata_policy.is_some()
        || selection.balancer_metadata_policy.is_some()
        || selection.proxy_transport_policy.is_some()
        || !selection.proxy_tunnels.is_empty()
    {
        return Err(fail(
            scope,
            "root denial requires explicit Apache-only zubio_root_denial_v1, plaintext and no competing content or routing deployment",
        ));
    }
    let locations: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(scope) && r.block && name(source, r) == "location")
        .collect();
    let [location] = locations.as_slice() else {
        return Err(fail(
            scope,
            "require one ordinary vhost-local root Location",
        ));
    };
    if args(source, location.id) != ["/"]
        || !matches!(location.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
    {
        return Err(fail(
            location.id,
            "root denial needs the literal complete root namespace",
        ));
    }
    let mut active = BTreeSet::from([location.id]);
    let mut required = false;
    let mut merging = false;
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(location.id))
    {
        if r.block || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(
                r.id,
                "nested or unresolved denial policy is not replaced",
            ));
        }
        match (name(source, r).as_str(), args(source, r.id)) {
            ("require", [provider, value])
                if !required && provider == "all" && value == "denied" =>
            {
                required = true
            }
            ("authmerging", [value]) if !merging && value.eq_ignore_ascii_case("off") => {
                merging = true
            }
            _ => {
                return Err(fail(
                    r.id,
                    "root denial requires one Require all denied and default/explicit AuthMerging Off without other children",
                ));
            }
        }
        active.insert(r.id);
    }
    if !required {
        return Err(fail(
            location.id,
            "an explicit unconditional denial provider is required",
        ));
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if active.contains(&r.id) {
            continue;
        }
        let n = name(source, r);
        if n.starts_with("limitrequest")
            || n == "setenv"
            || n == "passenv"
            || n == "unsetenv"
            || n.starts_with("browsermatch")
            || n.starts_with("rewrite")
            || n.starts_with("proxy")
                && !matches!(n.as_str(), "proxyrequests" | "proxypreservehost")
            || n.starts_with("redirect")
            || n.starts_with("auth")
            || matches!(
                n.as_str(),
                "errordocument"
                    | "requestheader"
                    | "satisfy"
                    | "order"
                    | "allow"
                    | "deny"
                    | "if"
                    | "elseif"
                    | "else"
                    | "locationmatch"
            )
            || n == "location" && r.parent.is_some()
            || n == "header" && r.parent.is_some_and(|p| p != scope)
        {
            return Err(fail(
                r.id,
                "earlier translations, custom errors, authentication, merged or conditional access and physical response headers remain independently blocking",
            ));
        }
    }
    let projected: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !active.contains(id))
        .collect();
    let mut late = static_files::inactive_for_root_redirect(source, &projected);
    late.extend(static_files::inactive_proxy_translation(source, &projected));
    late.extend(inactive_content::rules(source, &projected));
    late.extend(inactive_cgi::rules(source, &projected));
    late.extend(inactive_representation::rules(source, &projected));
    late.extend(inactive_php::rules(source, &projected));
    late.extend(inactive_method_directories::rules(source, &projected));
    // Complete global Require-local URL sections precede the local root
    // replacement; unknown children and regex/conditional sections never leave.
    late.extend(
        url_local::routing_rules(source, scope, &projected).ok_or_else(|| {
            fail(
                scope,
                "inherited URL access must consist of complete literal Require-local sections",
            )
        })?,
    );
    for r in projected
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "addoutputfilter")
    {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || r.parent == Some(scope))
            || !matches!(args(source,r.id),[filter,extension] if filter=="INCLUDES" && matches!(extension.as_str(),"shtml"|".shtml"))
        {
            return Err(fail(
                r.id,
                "other output filters cannot be assumed to leave a denial unchanged",
            ));
        }
        late.insert(r.id);
    }
    let remaining: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !late.contains(id))
        .collect();
    late.extend(authorization_environment::rules(source, &remaining));
    Ok(Some(Facts { active, late }))
}
