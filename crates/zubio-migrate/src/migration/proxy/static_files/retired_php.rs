//! Explicitly retire finite source PHP execution on an unchanged static root.
use super::{Issue, StaticDeployment, args, issue, name, rule, scalar, value};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) fn index(name: &str, v2: bool) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && (name.ends_with(".php") || name.ends_with(".phar") || v2 && name.ends_with(".phtml"))
}

pub(in crate::migration::proxy) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.php_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let v2 = policy == "zubio_retired_static_php_v2";
    if source.source_kind != SourceKind::Apache
        || !matches!(
            policy,
            "zubio_retired_static_php_v1" | "zubio_retired_static_php_v2"
        )
        || ((deployment.alias_policy.is_some() || !deployment.aliases.is_empty())
            && deployment.alias_policy.as_deref() != Some(super::ALIAS_V2))
    {
        return Err(fail(
            "E_STATIC_PHP_RETIREMENT_CONTRACT",
            "require Apache-only zubio_retired_static_php_v1 for one static namespace without aliases; operators must verify and record PHP absence separately",
        ));
    }
    let root = value(
        source,
        scalar(source, scope, ids, "documentroot", &[None, Some(scope)])?,
    )
    .filter(|root| super::path(root))
    .ok_or_else(|| {
        fail(
            "E_STATIC_PHP_RETIREMENT_ROOT",
            "require one literal source document root",
        )
    })?;
    if !super::root_matches(
        source,
        root,
        &deployment.root,
        super::retires_indexes_multiviews(deployment.directory_policy.as_deref()),
    ) {
        return Err(fail(
            "E_STATIC_PHP_RETIREMENT_ROOT",
            "the source and target static root must agree; relocation needs independent application evidence",
        ));
    }
    let complete = if v2 {
        super::super::inactive_php::retirable_v2(source, ids)
    } else {
        super::super::inactive_php::rules(source, ids)
    };
    let sections: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "filesmatch" && complete.contains(&r.id))
        .collect();
    if sections.is_empty()
        || sections.len() > 32
        || sections
            .iter()
            .any(|r| !matches!(args(source,r.id),[pattern] if pattern==r"\.(php|phar)$" || v2 && matches!(pattern.as_str(),r"\.php$"|r"\.(php|phtml)$")))
    {
        return Err(fail(
            "E_STATIC_PHP_RETIREMENT_SOURCE",
            "require 1..32 complete literal ordinary global/vhost FilesMatch PHP/PHAR Unix-FPM sections with exactly one handler and no other children",
        ));
    }
    Ok(complete)
}
