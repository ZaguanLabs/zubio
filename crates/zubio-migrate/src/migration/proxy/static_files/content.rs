//! Explicit static content policy; never a source-module execution engine.
use super::{Issue, StaticDeployment, args, issue, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

fn ordinary_server(source: &Report, r: &Rule) -> bool {
    !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}

pub(super) fn single_root(source: &Report, deployment: &StaticDeployment) -> bool {
    source.source_kind == SourceKind::Apache
        && super::is_nofollow(deployment.directory_policy.as_deref())
        && (deployment.alias_policy.is_none() && deployment.aliases.is_empty()
            || deployment.alias_policy.as_deref() == Some(super::ALIAS_V2))
}

pub(in crate::migration::proxy) fn ssi(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.ssi_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_SSI_CONTRACT",
            "require Apache-only zubio_disabled_static_ssi_v1 on one no-follow static root with exactly one ordinary global/vhost INCLUDES .shtml filter and no other SSI/filter/cache/error-handler controls; parsing stays disabled and ordinary native static validators deliberately replace Apache's disabled-filter metadata",
        )
    };
    if policy != "zubio_disabled_static_ssi_v1" || !single_root(source, deployment) {
        return Err(fail());
    }
    let mut mapped = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let n = name(source, r);
        if n == "addoutputfilter" {
            if !mapped.is_empty()
                || !ordinary_server(source, r)
                || !matches!(args(source,r.id),[filter,ext] if filter=="INCLUDES" && matches!(ext.as_str(),"shtml"|".shtml"))
            {
                return Err(fail());
            }
            mapped.insert(r.id);
        } else if n.contains("filter")
            || n.starts_with("ssi")
            || n.starts_with("cache")
            || matches!(
                n.as_str(),
                "xbithack" | "modmimeusepathinfo" | "errordocument"
            )
        {
            return Err(fail());
        }
    }
    if mapped.is_empty() {
        return Err(fail());
    }
    Ok(mapped)
}

pub(in crate::migration::proxy) fn authorization(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
    additional: &BTreeSet<usize>,
    v2_headers: bool,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.authorization_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_AUTHORIZATION_CONTRACT",
            "static Authorization capture inactivity requires the exact complete unchanged no-follow static namespace with no possible environment consumer; unknown directives and unqualified handlers/authorization/filters remain blocking",
        )
    };
    if policy != "zubio_static_authorization_capture_v1"
        || !single_root(source, deployment)
        || deployment.inactive_content_policy.as_deref() != Some("zubio_disabled_static_content_v1")
    {
        return Err(fail());
    }
    // This independently checks all physical directory/handler/override policy,
    // including the effective disabled Includes state and the complete Basic gate.
    let inactive = inactive(source, scope, ids, deployment)?;
    let (plan, mut converted) =
        super::plan(source, scope, ids, &[None, Some(scope)], deployment.clone())?;
    converted.extend(additional);
    converted.extend(&plan.auth_rules);
    converted.extend(&inactive);
    for mount in &plan.aliases {
        converted.extend(&mount.rules);
    }
    let captures: BTreeSet<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| super::super::authorization_environment::capture(source, r))
        .map(|r| r.id)
        .collect();
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        !captures.contains(&r.id)
            && (args(source, r.id)
                .iter()
                .any(|v| super::super::authorization_environment::reference(v))
                || name(source, r) == "authname"
                    && args(source, r.id).iter().any(|v| {
                        v.contains("%{")
                            || v.contains("${")
                            || v.get(..5)
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("expr="))
                    }))
    }) {
        return Err(fail());
    }
    if captures.is_empty()
        || captures.len() > 32
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            !captures.contains(&r.id)
                && !converted.contains(&r.id)
                && super::super::evaluate(source, r).0 != crate::migration::Disposition::Supported
        })
    {
        return Err(fail());
    }
    // Qualified physical auth consumes the HTTP field directly. Options have
    // already been evaluated across the complete tree; neither enables SSI here.
    // Keep all other operands visible to the existing conservative reader veto.
    let consumers: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !inactive.contains(id)
                && !plan.auth_rules.contains(id)
                && rule(source, *id).is_none_or(|r| name(source, r) != "options")
        })
        .collect();
    let proven = super::super::authorization_environment::rules_with_options(
        source,
        &consumers,
        &BTreeSet::new(),
        v2_headers,
    );
    if proven != captures {
        return Err(fail());
    }
    Ok(proven)
}

pub(in crate::migration::proxy) fn binary_fallback(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.mime_fallback_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_BINARY_FALLBACK_CONTRACT",
            "require explicit Apache-only zubio_static_binary_fallback_v1 on one no-follow static root, bounded ordinary global/vhost MIMEMagicFile paths and no forced media type; source content sniffing is deliberately replaced by octet-stream/nosniff, not described as inactive",
        )
    };
    if policy != "zubio_static_binary_fallback_v1" || !single_root(source, deployment) {
        return Err(fail());
    }
    let mut mapped = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        match name(source, r).as_str() {
            "mimemagicfile" => {
                let valid_path = matches!(args(source,r.id),[path] if !path.is_empty()
                    && path.len() <= 8192
                    && path.strip_prefix('/').unwrap_or(path).split('/').all(|part|
                        !matches!(part,""|"."|"..") && part.bytes().all(|b|
                            b.is_ascii_alphanumeric() || matches!(b,b'.'|b'_'|b'-'))));
                if !ordinary_server(source, r) || !valid_path || mapped.len() == 32 {
                    return Err(fail());
                }
                mapped.insert(r.id);
            }
            "forcetype" if !matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("none")) => {
                return Err(fail());
            }
            _ => {}
        }
    }
    Ok(mapped)
}

pub(in crate::migration::proxy) fn inactive(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.inactive_content_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_STATIC_INACTIVE_CONTENT_CONTRACT",
            "require Apache-only zubio_disabled_static_content_v1 on one completely qualified no-follow static root without aliases, active handlers, user-directory expansion or enabled listing/SSI/CGI/negotiation; only finite autoindex decoration and exact disabled UserDir declarations are inactive",
        )
    };
    if policy != "zubio_disabled_static_content_v1" || !single_root(source, deployment) {
        return Err(fail());
    }
    let (plan, mapped) = super::plan(source, scope, ids, &[None, Some(scope)], deployment.clone())?;
    let remaining: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !mapped.contains(id))
        .collect();
    if !super::root_matches(
        source,
        &plan.source_root.to_string_lossy(),
        &plan.root,
        super::retires_indexes_multiviews(deployment.directory_policy.as_deref()),
    )
        || (deployment.alias_policy.as_deref() != Some(super::ALIAS_V2)
            && !super::directories::namespace(source, &remaining, false))
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            name(source, r) == "userdir"
                && !(ordinary_server(source, r) && args(source, r.id) == ["disabled"])
        })
    {
        return Err(fail());
    }
    let mut inactive = super::super::inactive_content::rules(source, ids);
    inactive.retain(|id| {
        rule(source, *id)
            .is_some_and(|r| !matches!(name(source, r).as_str(), "directorymatch" | "require"))
    });
    inactive.extend(
        ids.iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| {
                name(source, r) == "userdir"
                    && ordinary_server(source, r)
                    && args(source, r.id) == ["disabled"]
            })
            .map(|r| r.id),
    );
    Ok(inactive)
}
