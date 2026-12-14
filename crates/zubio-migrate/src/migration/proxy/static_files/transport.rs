//! Strict native separator admission and unused upstream TLS on static roots.
use super::{Issue, StaticDeployment, args, issue, name, parent_name, rule};
use crate::discovery::Report;
use std::collections::BTreeSet;

pub(super) fn separators(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.encoded_slash_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_ENCODED_SLASH_CONTRACT",
            "require explicit Apache-only zubio_static_encoded_slash_reject_v1 on one unchanged no-follow static root and unique ordinary global/vhost Off or NoDecode declarations; native separator rejection stays enabled, while On, unknown values and narrower contexts remain gated",
        )
    };
    if policy != "zubio_static_encoded_slash_reject_v1"
        || !super::content::single_root(source, deployment)
    {
        return Err(fail());
    }
    let mut mapped = BTreeSet::new();
    let mut scopes = BTreeSet::new();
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
            || !matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("Off") || v.eq_ignore_ascii_case("NoDecode"))
            || !scopes.insert(r.parent)
        {
            return Err(fail());
        }
        mapped.insert(r.id);
    }
    if mapped.is_empty() {
        return Err(fail());
    }
    Ok(mapped)
}

pub(in crate::migration::proxy) fn inactive_tls(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
    additional: &BTreeSet<usize>,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.upstream_tls_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_UPSTREAM_TLS_CONTRACT",
            "unused upstream TLS requires the exact complete unchanged no-follow static namespace, bounded ordinary SSLProxy engine/verification declarations and no possible upstream handler; unknown directives/contexts and other TLS fields remain gated",
        )
    };
    if policy != "zubio_unused_static_upstream_tls_v1"
        || !super::content::single_root(source, deployment)
    {
        return Err(fail());
    }
    let (plan, mut converted) =
        super::plan(source, scope, ids, &[None, Some(scope)], deployment.clone())?;
    if !super::root_matches(
        source,
        &plan.source_root.to_string_lossy(),
        &plan.root,
        super::retires_indexes_multiviews(deployment.directory_policy.as_deref()),
    ) {
        return Err(fail());
    }
    converted.extend(additional);
    converted.extend(&plan.auth_rules);
    let tls = super::super::inactive_upstream_tls_declarations(source, scope, ids);
    if tls.is_empty()
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            name(source, r).starts_with("sslproxy") && !tls.contains(&r.id)
                || !tls.contains(&r.id)
                    && !converted.contains(&r.id)
                    && !super::super::authorization_environment::capture(source, r)
                    && super::super::evaluate(source, r).0
                        != crate::migration::Disposition::Supported
        })
    {
        return Err(fail());
    }
    Ok(tls)
}
