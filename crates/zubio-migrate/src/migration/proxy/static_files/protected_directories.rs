//! A finite physical VCS denial mapped to the existing mandatory URL guard.
use super::{Issue, StaticDeployment, args, issue, name, rule, scalar, value};
use crate::discovery::{Report, SourceKind};
use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

pub(super) const POLICY_V2: &str = "zubio_static_protected_directories_v2";

fn parse_docroot_dirmatch(pattern: &str, docroot: &str) -> Option<Vec<String>> {
    let prefix = format!("{}/(", docroot.trim_end_matches('/'));
    let inner = pattern.strip_prefix(&prefix)?.strip_suffix(")(/|$)")?;
    let mut parts = Vec::new();
    for seg in inner.split('|') {
        if seg.is_empty()
            || seg.len() > 64
            || seg.starts_with('.')
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return None;
        }
        parts.push(format!("/{seg}"));
    }
    (!parts.is_empty() && parts.len() <= 16).then_some(parts)
}

pub(in crate::migration::proxy) fn guards(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Vec<super::super::url_local::Guard> {
    if deployment.protected_directory_policy.as_deref() != Some(POLICY_V2) {
        return Vec::new();
    }
    let Some(root) = value(
        source,
        scalar(source, scope, ids, "documentroot", &[None, Some(scope)])
            .ok()
            .flatten(),
    )
    .filter(|p| super::path(p)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "directorymatch")
    {
        if let [pat] = args(source, section.id)
            && let Some(prefixes) = parse_docroot_dirmatch(pat, root)
        {
            let mut rules = BTreeSet::from([section.id]);
            for child in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == Some(section.id))
            {
                rules.insert(child.id);
            }
            for prefix in prefixes {
                out.push(super::super::url_local::Guard {
                    prefix,
                    rules: rules.clone(),
                    all_denied: true,
                    kind: "prefix",
                    insensitive: false,
                });
            }
        }
    }
    out
}

pub(in crate::migration::proxy) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.protected_directory_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let v2 = policy == POLICY_V2;
    if source.source_kind != SourceKind::Apache
        || (!v2 && policy != "zubio_static_protected_directories_v1")
        || ((deployment.alias_policy.is_some() || !deployment.aliases.is_empty())
            && deployment.alias_policy.as_deref() != Some(super::ALIAS_V2))
        || deployment.access_policy.as_deref().is_some_and(|p| {
            p != "zubio_access_restrictive_v1"
                && p != super::htaccess_rules::STATIC_HTACCESS_POLICY
                && !super::htaccess_rules::is_php_htaccess_policy(p)
                && (p != "zubio_php_root_metadata_v1" || deployment.approved_php_indexes.is_empty())
        })
    {
        return Err(fail(
            "E_STATIC_PROTECTED_DIRECTORY_CONTRACT",
            "require Apache-only zubio_static_protected_directories_v1 for one static root with no aliases and only independently qualified restrictive access snapshots",
        ));
    }
    let root = value(
        source,
        scalar(source, scope, ids, "documentroot", &[None, Some(scope)])?,
    )
    .filter(|p| super::path(p))
    .ok_or_else(|| {
        fail(
            "E_STATIC_PROTECTED_DIRECTORY_ROOT",
            "require one literal source document root",
        )
    })?;
    if !super::root_matches(
        source,
        root,
        &deployment.root,
        super::retires_indexes_multiviews(deployment.directory_policy.as_deref()),
    ) || Path::new(root).components().any(|component|matches!(component,Component::Normal(name) if [".git",".svn",".hg"].iter().any(|v|name.eq_ignore_ascii_case(v)))) {
        return Err(fail("E_STATIC_PROTECTED_DIRECTORY_ROOT","source and target roots must agree and contain no VCS directory component; physical aliases or relocation require independent proof"));
    }
    let sections: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "directorymatch")
        .collect();
    if sections.is_empty() || sections.len() > 32 {
        return Err(fail(
            "E_STATIC_PROTECTED_DIRECTORY_SOURCE",
            "require 1..32 complete finite VCS directory denials",
        ));
    }
    let mut result = BTreeSet::new();
    for section in sections {
        let pattern_ok = match args(source, section.id) {
            [pat] if pat == r"/\.(git|svn|hg)(/|$)" => true,
            [pat] if v2 && parse_docroot_dirmatch(pat, root).is_some() => true,
            _ => false,
        };
        if !section.block
            || !(section.parent.is_none() || section.parent == Some(scope))
            || !matches!(section.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !pattern_ok
        {
            return Err(fail(
                "E_STATIC_PROTECTED_DIRECTORY_SOURCE",
                "only the exact ordinary VCS directory-denial template is covered; other regexes and contexts retain their gate",
            ));
        }
        let mut require = None;
        let mut merging = None;
        result.insert(section.id);
        for child in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(section.id))
        {
            if matches!(
                child.code,
                "S_MODULE_TRUE" | "S_MODULE_FALSE" | "S_DIRECTIVE_TRUE" | "S_DIRECTIVE_FALSE"
            ) {
                continue;
            }
            let valid = !child.block
                && matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                && match name(source, child).as_str() {
                    "require" => {
                        args(source, child.id) == ["all", "denied"]
                            && require.replace(child.id).is_none()
                    }
                    "authmerging" => {
                        matches!(args(source,child.id),[v] if v.eq_ignore_ascii_case("off"))
                            && merging.replace(child.id).is_none()
                    }
                    _ => false,
                };
            if !valid {
                return Err(fail(
                    "E_STATIC_PROTECTED_DIRECTORY_CHILD",
                    "complete deny-only sections require exactly one Require all denied and at most one AuthMerging Off; unknown children cannot be dropped",
                ));
            }
            result.insert(child.id);
        }
        if require.is_none() {
            return Err(fail(
                "E_STATIC_PROTECTED_DIRECTORY_CHILD",
                "every VCS section requires explicit Require all denied",
            ));
        }
    }
    Ok(result)
}
