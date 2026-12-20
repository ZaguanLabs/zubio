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

fn alias_match_exact(source: &Report, r: &Rule) -> Option<(String, String)> {
    if source.source_kind != SourceKind::Apache
        || r.block
        || name(source, r) != "aliasmatch"
        || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        || !(r.parent.is_none() || super::parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return None;
    }
    let [pattern, destination] = args(source, r.id) else {
        return None;
    };
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    if !inner.starts_with('/')
        || inner.len() > 1024
        || !inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        || !crate::config::valid_redirect_prefix(inner)
        || !super::path(destination)
        || destination.ends_with('/')
    {
        return None;
    }
    Some((inner.to_owned(), destination.clone()))
}

fn is_denied_parent_dir(source: &Report, ids: &[usize], dir_id: usize) -> bool {
    let children: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(dir_id))
        .collect();
    let mut denied = false;
    let ok = children.iter().all(|c| {
        !c.block
            && matches!(c.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            && match name(source, c).as_str() {
                "require" if args(source, c.id) == ["all", "denied"] => {
                    denied = true;
                    true
                }
                "allowoverride" => {
                    matches!(args(source, c.id), [v] if v.eq_ignore_ascii_case("none"))
                }
                "allowoverridelist" => {
                    matches!(args(source, c.id), [v] if v.eq_ignore_ascii_case("none"))
                }
                "options" => super::directories::supports_options(source, c),
                _ => false,
            }
    });
    ok && denied
}

/// Every excluded directory remains in another destination's planning view.
/// Unrelated/unknown directories stay blocking rather than being discarded.
fn view(
    source: &Report,
    ids: &[usize],
    root: &Path,
    alt_root: Option<&Path>,
    roots: &[&Path],
    alias: bool,
    strip_markdown: bool,
) -> Vec<usize> {
    let matches_self = |path: &Path| {
        root.starts_with(path)
            || path.starts_with(root)
            || alt_root.is_some_and(|alt| alt.starts_with(path) || path.starts_with(alt))
    };
    let excluded = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            directory(source, r) && {
                let path = Path::new(&args(source, r.id)[0]);
                if alias {
                    // When an alias is a sealed subtree beneath DocumentRoot (protected by an
                    // explicit deny-all AllowOverride-None parent Directory), exclude DocumentRoot
                    // itself from the alias's directory view so DocumentRoot's AllowOverride All
                    // does not bleed into the AllowOverride-None alias subtree.
                    let is_enclosing_docroot = roots.first().is_some_and(|doc| {
                        (path == *doc)
                            && (root.starts_with(doc)
                                || alt_root.is_some_and(|alt| alt.starts_with(doc)))
                    });
                    is_enclosing_docroot
                        || (!matches_self(path)
                            && roots
                                .iter()
                                .any(|other| other.starts_with(path) || path.starts_with(other)))
                } else {
                    // For root_view, exclude alias directories (including any subtree alias
                    // protected by an explicit deny-all parent directory).
                    let is_strict_alias_subtree = roots.iter().skip(1).any(|other| {
                        let same_or_desc = path == *other || path.starts_with(other);
                        let is_denied_parent =
                            other.parent() == Some(path) && is_denied_parent_dir(source, ids, r.id);
                        same_or_desc || is_denied_parent
                    });
                    is_strict_alias_subtree
                        || (!matches_self(path)
                            && roots
                                .iter()
                                .any(|other| other.starts_with(path) || path.starts_with(other)))
                }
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
            if matches!(name(source, r).as_str(), "alias" | "aliasmatch")
                || alias && name(source, r) == "documentroot"
                || strip_markdown && super::super::markdown::supports(source, r)
            {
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
    let v2 = deployment.alias_policy.as_deref() == Some(super::ALIAS_V2);
    if source.source_kind != SourceKind::Apache
        || (!v2 && deployment.alias_policy.as_deref() != Some("zubio_alias_directories_v1"))
        || (!v2 && deployment.directory_policy.as_deref() != Some("zubio_directory_tree_v1"))
        || (v2
            && !matches!(
                deployment.directory_policy.as_deref(),
                Some("zubio_directory_tree_v1" | super::NOFOLLOW_V2 | super::NOFOLLOW_V3)
            ))
        || deployment.aliases.is_empty()
        || deployment.aliases.len() > 32
        || (!v2
            && (deployment.access_policy.is_some()
                || deployment.basic_auth.is_some()
                || deployment.markdown_policy.is_some()))
        || (v2 && deployment.basic_auth.is_some())
    {
        return Err(fail(
            "E_ALIAS_CONTRACT",
            "directory aliases require the Apache-only explicit alias/tree contracts, 1..32 complete mappings and disabled access-file, Basic and Markdown conversion",
        ));
    }
    let markdown = deployment.markdown_policy.as_deref() == Some("zubio_commonmark_v1");
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        let n = name(source, r);
        if v2
            && ((n == "aliasmatch" && alias_match_exact(source, r).is_some())
                || (markdown && n == "addhandler" && super::super::markdown::supports(source, r)))
        {
            return false;
        }
        matches!(
            n.as_str(),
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
    let dir_declarations = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "alias")
        .collect::<Vec<_>>();
    let file_declarations = if v2 {
        ids.iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r) == "aliasmatch")
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let total_declarations = dir_declarations.len() + file_declarations.len();
    if total_declarations != deployment.aliases.len()
        || dir_declarations.iter().any(|r| !supports(source, r))
        || file_declarations
            .iter()
            .any(|r| alias_match_exact(source, r).is_none())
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
    let allow_resolved =
        v2 && super::retires_indexes_multiviews(deployment.directory_policy.as_deref());
    let mut matched = BTreeSet::new();
    struct ResolvedMapping<'a> {
        path: String,
        target_root: std::path::PathBuf,
        source_dir: &'a Path,
        file: Option<String>,
        rule_id: usize,
    }
    let mut resolved_mappings: Vec<ResolvedMapping<'_>> = Vec::new();
    for mapping in &mappings {
        if let Some(filename) = &mapping.file {
            if !v2
                || filename.is_empty()
                || filename.contains(['/', '\\', '%', '?', '#'])
                || filename.starts_with('.')
                || !mapping.root.to_str().is_some_and(super::path)
            {
                return Err(fail(
                    "E_ALIAS_TARGET",
                    "exact file alias requires zubio_alias_directories_v2 and a plain filename under an explicit directory root",
                ));
            }
            let mut found = file_declarations
                .iter()
                .copied()
                .filter(|r| alias_match_exact(source, r).is_some_and(|(p, _)| p == mapping.path));
            let Some(declaration) = found.next().filter(|_| found.next().is_none()) else {
                return Err(fail(
                    "E_ALIAS_SOURCE",
                    "file alias contract path must match a unique AliasMatch declaration",
                ));
            };
            let (_, dest_file) = alias_match_exact(source, declaration)
                .ok_or_else(|| fail("E_ALIAS_SOURCE", "invalid AliasMatch declaration"))?;
            let dest_path = Path::new(&args(source, declaration.id)[1]);
            let Some(parent) = dest_path.parent() else {
                return Err(fail(
                    "E_ALIAS_TARGET",
                    "file alias must have a parent directory",
                ));
            };
            if dest_path.file_name().and_then(|n| n.to_str()) != Some(filename.as_str())
                || !super::root_matches(
                    source,
                    &parent.to_string_lossy(),
                    &mapping.root,
                    allow_resolved,
                )
            {
                let _ = dest_file;
                return Err(fail(
                    "E_ALIAS_TARGET",
                    "file alias target path and filename must match the source AliasMatch",
                ));
            }
            if !matched.insert(declaration.id) {
                return Err(fail("E_ALIAS_TARGET", "duplicate alias mapping"));
            }
            resolved_mappings.push(ResolvedMapping {
                path: mapping.path.clone(),
                target_root: mapping.root.clone(),
                source_dir: parent,
                file: Some(filename.clone()),
                rule_id: declaration.id,
            });
            continue;
        }
        let mut found = dir_declarations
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
        resolved_mappings.push(ResolvedMapping {
            path: mapping.path.clone(),
            target_root: mapping.root.clone(),
            source_dir: Path::new(&args(source, declaration.id)[1]),
            file: None,
            rule_id: declaration.id,
        });
    }

    let doc_root_path = Path::new(document);
    let mut all_roots: Vec<&Path> = vec![doc_root_path];
    for m in &resolved_mappings {
        all_roots.push(m.source_dir);
        if m.target_root.as_path() != m.source_dir {
            all_roots.push(m.target_root.as_path());
        }
    }

    let mut sealed_rules = BTreeSet::new();
    let mut sealed_denied_prefixes = BTreeSet::new();
    let dir_mappings: Vec<&ResolvedMapping<'_>> = resolved_mappings
        .iter()
        .filter(|m| m.file.is_none())
        .collect();
    if !v2 {
        let mut src_roots = vec![doc_root_path];
        src_roots.extend(dir_mappings.iter().map(|m| m.source_dir));
        let mut targets = vec![deployment.root.as_path()];
        targets.extend(dir_mappings.iter().map(|m| m.target_root.as_path()));
        for roots in [&src_roots, &targets] {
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
    } else {
        // Under v2, allow an alias subtree beneath DocumentRoot ONLY when its parent directory
        // has an explicit deny-all <Directory> block sealing the enclosing directory — AND emit
        // an explicit native deny route for that enclosing prefix so sibling files are never exposed.
        for m in &dir_mappings {
            let under_doc = m.source_dir.starts_with(doc_root_path)
                || m.target_root.starts_with(&deployment.root);
            if under_doc {
                let sealed = m.target_root.parent().and_then(|parent| {
                    ids.iter().filter_map(|id| rule(source, *id)).find(|r| {
                        directory(source, r)
                            && Path::new(&args(source, r.id)[0]) == parent
                            && is_denied_parent_dir(source, ids, r.id)
                    })
                });
                let Some(sealed_dir) = sealed else {
                    return Err(fail(
                        "E_ALIAS_OVERLAP",
                        "subtree alias beneath DocumentRoot requires an explicit deny-all parent Directory",
                    ));
                };
                let sealed_path = Path::new(&args(source, sealed_dir.id)[0]);
                let rel = sealed_path
                    .strip_prefix(&deployment.root)
                    .or_else(|_| sealed_path.strip_prefix(doc_root_path))
                    .ok()
                    .filter(|p| !p.as_os_str().is_empty())
                    .and_then(|p| p.to_str())
                    .map(|s| format!("/{s}"));
                let Some(sealed_prefix) =
                    rel.filter(|p| crate::config::valid_redirect_prefix(p) && p != "/")
                else {
                    return Err(fail(
                        "E_ALIAS_OVERLAP",
                        "sealed parent Directory beneath DocumentRoot must map to a canonical non-root URL prefix",
                    ));
                };
                if resolved_mappings
                    .iter()
                    .any(|other| other.path.trim_end_matches('/') == sealed_prefix)
                {
                    return Err(fail(
                        "E_ALIAS_OVERLAP",
                        "alias mount path collides with its sealed deny-all parent Directory prefix",
                    ));
                }
                sealed_denied_prefixes.insert(sealed_prefix);
                sealed_rules.insert(sealed_dir.id);
                for child in ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.parent == Some(sealed_dir.id))
                {
                    sealed_rules.insert(child.id);
                }
            }
        }
        // Directory aliases must still be pairwise disjoint from each other.
        for (i, a) in dir_mappings.iter().enumerate() {
            if dir_mappings[i + 1..].iter().any(|b| {
                a.target_root.starts_with(&b.target_root)
                    || b.target_root.starts_with(&a.target_root)
            }) {
                return Err(fail(
                    "E_ALIAS_OVERLAP",
                    "directory alias target roots must be pairwise disjoint",
                ));
            }
        }
    }
    // Never allow any alias (including AliasMatch single-file aliases) to bypass a physical
    // <DirectoryMatch> denial under DocumentRoot.
    let dirmatch_guards = super::protected_directory_guards(source, scope, ids, &deployment);
    for guard in &dirmatch_guards {
        let rel = guard.prefix.trim_start_matches('/');
        let denied_src = doc_root_path.join(rel);
        let denied_dst = deployment.root.join(rel);
        for m in &resolved_mappings {
            if m.source_dir.starts_with(&denied_src)
                || m.target_root.starts_with(&denied_dst)
                || m.source_dir.starts_with(&denied_dst)
                || m.target_root.starts_with(&denied_src)
            {
                return Err(fail(
                    "E_ALIAS_OVERLAP",
                    "alias target intersects a physical DirectoryMatch denial",
                ));
            }
        }
    }
    for (i, mapping) in dir_mappings.iter().enumerate() {
        if dir_mappings[i + 1..].iter().any(|other| {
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

    let root_alt =
        (deployment.root.as_path() != doc_root_path).then_some(deployment.root.as_path());
    let root_view = view(
        source,
        ids,
        doc_root_path,
        root_alt,
        &all_roots,
        false,
        false,
    );
    let (mut result, mut mapped) =
        super::plan_root(source, scope, &root_view, levels, deployment.clone(), None)?;
    mapped.extend(&sealed_rules);
    result.sealed_denied_prefixes = sealed_denied_prefixes.into_iter().collect();
    let mut mime_entries = result.mime_types.len();
    for m in &resolved_mappings {
        let alias_alt =
            (m.target_root.as_path() != m.source_dir).then_some(m.target_root.as_path());
        let alias_view = view(source, ids, m.source_dir, alias_alt, &all_roots, true, v2);
        let mut contract = deployment.clone();
        contract.root = m.target_root.clone();
        if v2 {
            contract.access_policy = None;
            contract.markdown_policy = None;
            contract.encoded_slash_policy = None;
            contract.ssi_policy = None;
            contract.inactive_content_policy = None;
            contract.authorization_policy = None;
            contract.upstream_tls_policy = None;
        }
        let (files, mut rules) = super::plan_root(
            source,
            scope,
            &alias_view,
            levels,
            contract,
            Some(m.source_dir),
        )?;
        mime_entries = mime_entries.saturating_add(files.mime_types.len());
        if mime_entries > 16384 {
            return Err(fail(
                "E_MIME_BUDGET",
                "combined static and alias MIME mappings exceed 16384 entries",
            ));
        }
        rules.insert(m.rule_id);
        let (response_headers, header_rules) =
            super::super::response_headers::plan(source, scope, &alias_view, &files.policy_levels)?;
        result.aliases.push(Mount {
            path: m.path.clone(),
            exact: m.file.is_some(),
            file: m.file.clone(),
            files: Box::new(files),
            rules,
            response_headers,
            header_rules,
        });
    }
    Ok((result, mapped))
}
