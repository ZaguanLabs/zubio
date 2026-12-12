//! A complete, disjoint directory-alias namespace, never a generic Apache walk.
use super::{Issue, Mount, Plan, StaticDeployment, args, directory, issue, name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::{collections::BTreeSet, path::Path};

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || r.block
        || name(source, r) != "alias"
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        || !(r.parent.is_none() || super::parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return false;
    }
    let [url, destination] = args(source, r.id) else {
        return false;
    };
    let directory = match source
        .alias_targets
        .as_ref()
        .and_then(|facts| facts.kind(r.id))
    {
        Some(crate::discovery::AliasTargetKind::Directory) => true,
        Some(
            crate::discovery::AliasTargetKind::File
            | crate::discovery::AliasTargetKind::Unqualified,
        ) => false,
        None => url.ends_with('/') && destination.ends_with('/'),
    };
    url != "/"
        && directory
        && crate::config::valid_redirect_prefix(url)
        && super::path(destination)
        && url.ends_with('/') == destination.ends_with('/')
}

/// Every excluded directory remains in another destination's planning view.
/// Unrelated/unknown directories stay blocking rather than being discarded.
fn view(source: &Report, ids: &[usize], root: &Path, roots: &[&Path], alias: bool) -> Vec<usize> {
    let excluded = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            directory(source, r) && {
                let path = Path::new(&args(source, r.id)[0]);
                !root.starts_with(path)
                    && !path.starts_with(root)
                    && roots
                        .iter()
                        .any(|other| other.starts_with(path) || path.starts_with(other))
            }
        })
        .map(|r| r.id)
        .collect::<BTreeSet<_>>();
    ids.iter()
        .copied()
        .filter(|id| {
            let Some(r) = rule(source, *id) else {
                return true;
            };
            if name(source, r) == "alias" || alias && name(source, r) == "documentroot" {
                return false;
            }
            let mut current = Some(r);
            while let Some(r) = current {
                if excluded.contains(&r.id) {
                    return false;
                }
                current = r.parent.and_then(|parent| rule(source, parent));
            }
            true
        })
        .collect()
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    mut deployment: StaticDeployment,
) -> Result<(Plan, BTreeSet<usize>), Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if source.source_kind != SourceKind::Apache
        || deployment.alias_policy.as_deref() != Some("zubio_alias_directories_v1")
        || deployment.directory_policy.as_deref() != Some("zubio_directory_tree_v1")
        || deployment.aliases.is_empty()
        || deployment.aliases.len() > 32
        || deployment.access_policy.is_some()
        || deployment.basic_auth.is_some()
        || deployment.markdown_policy.is_some()
    {
        return Err(fail(
            "E_ALIAS_CONTRACT",
            "directory aliases require the Apache-only explicit alias/tree contracts, 1..32 complete mappings and disabled access-file, Basic and Markdown conversion",
        ));
    }
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        matches!(
            name(source, r).as_str(),
            "aliasmatch"
                | "scriptalias"
                | "scriptaliasmatch"
                | "location"
                | "locationmatch"
                | "files"
                | "filesmatch"
                | "directorymatch"
                | "authtype"
                | "authname"
                | "authuserfile"
                | "authbasicprovider"
                | "proxypass"
                | "proxypassmatch"
                | "rewriteengine"
                | "rewritecond"
                | "rewriterule"
                | "redirect"
                | "redirectmatch"
                | "redirectpermanent"
                | "redirecttemp"
                | "sethandler"
                | "addhandler"
                | "action"
                | "fallbackresource"
        )
    }) {
        return Err(fail(
            "E_ALIAS_PHASE",
            "directory aliases require one static namespace without script/regex mappings, other handler/URL phases or authentication merging",
        ));
    }
    let declarations = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "alias")
        .collect::<Vec<_>>();
    if declarations.len() != deployment.aliases.len()
        || declarations.iter().any(|r| !supports(source, r))
    {
        return Err(fail(
            "E_ALIAS_SOURCE",
            "every source Alias needs one unconditional literal two-argument directory mapping with matching trailing separators",
        ));
    }
    let document = super::value(
        source,
        super::scalar(source, scope, ids, "documentroot", levels)?,
    )
    .filter(|text| super::path(text))
    .ok_or_else(|| {
        fail(
            "E_STATIC_ROOT",
            "require an effective literal document root",
        )
    })?;
    let mappings = std::mem::take(&mut deployment.aliases);
    deployment.alias_policy = None;
    let mut matched = BTreeSet::new();
    let mut destinations = Vec::new();
    for mapping in &mappings {
        let mut found = declarations
            .iter()
            .copied()
            .filter(|r| args(source, r.id)[0] == mapping.path);
        let Some(declaration) = found.next().filter(|_| found.next().is_none()) else {
            return Err(fail(
                "E_ALIAS_SOURCE",
                "alias contract paths must match unique complete source declarations",
            ));
        };
        if !matched.insert(declaration.id) || !mapping.root.to_str().is_some_and(super::path) {
            return Err(fail(
                "E_ALIAS_TARGET",
                "alias target roots must be unique mappings to explicit normal absolute directories",
            ));
        }
        destinations.push(Path::new(&args(source, declaration.id)[1]));
    }
    let mut all_roots = vec![Path::new(document)];
    all_roots.extend(destinations.iter().copied());
    let mut targets = vec![deployment.root.as_path()];
    targets.extend(mappings.iter().map(|mapping| mapping.root.as_path()));
    for roots in [&all_roots, &targets] {
        for (i, root) in roots.iter().enumerate() {
            if roots[i + 1..]
                .iter()
                .any(|other| root.starts_with(other) || other.starts_with(root))
            {
                return Err(fail(
                    "E_ALIAS_OVERLAP",
                    "source and target directory roots must be pairwise disjoint; overlapping filesystem authorization is not approximated",
                ));
            }
        }
    }
    for (i, mapping) in mappings.iter().enumerate() {
        if mappings[i + 1..].iter().any(|other| {
            crate::routing::path_prefix(
                mapping.path.trim_end_matches('/'),
                other.path.trim_end_matches('/'),
            ) || crate::routing::path_prefix(
                other.path.trim_end_matches('/'),
                mapping.path.trim_end_matches('/'),
            )
        }) {
            return Err(fail(
                "E_ALIAS_OVERLAP",
                "directory alias URL prefixes must be disjoint; ordered or shadowed mappings require separate conversion",
            ));
        }
    }
    let root_view = view(source, ids, all_roots[0], &all_roots, false);
    let (mut result, mapped) =
        super::plan_root(source, scope, &root_view, levels, deployment.clone(), None)?;
    let mut mime_entries = result.mime_types.len();
    for (mapping, destination) in mappings.into_iter().zip(destinations) {
        let alias_view = view(source, ids, destination, &all_roots, true);
        let mut contract = deployment.clone();
        contract.root = mapping.root;
        let (files, mut rules) = super::plan_root(
            source,
            scope,
            &alias_view,
            levels,
            contract,
            Some(destination),
        )?;
        mime_entries = mime_entries.saturating_add(files.mime_types.len());
        if mime_entries > 16384 {
            return Err(fail(
                "E_MIME_BUDGET",
                "combined static and alias MIME mappings exceed 16384 entries",
            ));
        }
        rules.insert(
            declarations
                .iter()
                .find(|r| args(source, r.id)[0] == mapping.path)
                .ok_or_else(|| fail("E_ALIAS_SOURCE", "source alias binding is missing"))?
                .id,
        );
        let (response_headers, header_rules) =
            super::super::response_headers::plan(source, scope, &alias_view, &files.policy_levels)?;
        result.aliases.push(Mount {
            path: mapping.path,
            files: Box::new(files),
            rules,
            response_headers,
            header_rules,
        });
    }
    Ok((result, mapped))
}
