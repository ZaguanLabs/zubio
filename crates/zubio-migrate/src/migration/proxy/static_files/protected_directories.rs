//! A finite physical VCS denial mapped to the existing mandatory URL guard.
use super::{Issue, StaticDeployment, args, issue, name, rule, scalar, value};
use crate::discovery::{Report, SourceKind};
use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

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
    if source.source_kind != SourceKind::Apache
        || policy != "zubio_static_protected_directories_v1"
        || deployment.alias_policy.is_some()
        || !deployment.aliases.is_empty()
        || deployment.access_policy.as_deref().is_some_and(|p| {
            p != "zubio_access_restrictive_v1"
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
    if Path::new(root)!=deployment.root || Path::new(root).components().any(|component|matches!(component,Component::Normal(name) if [".git",".svn",".hg"].iter().any(|v|name.eq_ignore_ascii_case(v)))) {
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
        if !section.block
            || !(section.parent.is_none() || section.parent == Some(scope))
            || !matches!(section.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || args(source, section.id) != [r"/\.(git|svn|hg)(/|$)"]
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
