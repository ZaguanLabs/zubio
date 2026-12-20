//! Explicit static directory aliases excluded from a root reverse proxy via `ProxyPass <path> !`.
use super::{Issue, Selection, args, issue, name, response_headers, rule, static_files};
use crate::{
    config::{self, MimeMode, RedirectAuthority, StaticRepresentation},
    discovery::{Report, SourceKind},
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub(super) const POLICY: &str = "zubio_proxy_static_aliases_v1";

pub(super) struct Mount {
    pub path: String,
    pub files: Box<static_files::Plan>,
    pub rules: BTreeSet<usize>,
    pub response_headers: Vec<config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

pub(super) struct Plan {
    pub mounts: Vec<Mount>,
    pub rules: BTreeSet<usize>,
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    if selection.proxy_alias_policy.is_none() && selection.proxy_aliases.is_empty() {
        return Ok(None);
    }
    let fail = |id, reason| issue(scope, Some(id), "E_PROXY_ALIAS_SCOPE", reason);
    if source.source_kind != SourceKind::Apache
        || selection.proxy_alias_policy.as_deref() != Some(POLICY)
        || selection.proxy_aliases.is_empty()
        || selection.proxy_aliases.len() > 8
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
    {
        return Err(fail(
            scope,
            "proxy static aliases require Apache-only zubio_proxy_static_aliases_v1, zubio_proxy_paths_v1 and 1..=8 explicit alias entries",
        ));
    }
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(response_headers::V2_POLICY);
    let mime_types = static_files::parse_types_config(source, scope, ids, true)?;
    let mut mounts = Vec::new();
    let mut all_rules = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();

    for mapping in &selection.proxy_aliases {
        if mapping.path == "/"
            || !mapping.path.ends_with('/')
            || !config::valid_redirect_prefix(&mapping.path)
            || !seen_paths.insert(mapping.path.clone())
            || !mapping.root.to_str().is_some_and(static_files::path)
        {
            return Err(fail(
                scope,
                "proxy static alias paths must be unique canonical trailing-slash non-root prefixes with explicit absolute directory roots",
            ));
        }
        let target_root = mapping.root.as_path();

        // 1. Exact ProxyPass <path> ! exclusion.
        let exclusions: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| {
                !r.block
                    && r.parent == Some(scope)
                    && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                    && name(source, r) == "proxypass"
                    && args(source, r.id) == [mapping.path.as_str(), "!"]
            })
            .collect();
        let [exclusion] = exclusions.as_slice() else {
            return Err(fail(
                scope,
                "each proxy static alias requires exactly one matching vhost-local ProxyPass <path> ! exclusion",
            ));
        };

        // 2. Exact Alias <path> <target_root/>
        let aliases: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| {
                !r.block
                    && r.parent == Some(scope)
                    && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                    && name(source, r) == "alias"
                    && matches!(args(source, r.id), [p, dest]
                        if p == &mapping.path
                            && dest.ends_with('/')
                            && static_files::path(dest)
                            && Path::new(dest) == target_root)
            })
            .collect();
        let [alias_rule] = aliases.as_slice() else {
            return Err(fail(
                scope,
                "each proxy static alias requires exactly one matching vhost-local Alias <path> <dir/>",
            ));
        };

        // 3. Exact vhost-local <Directory target_root>
        let dirs: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| {
                static_files::directory(source, r)
                    && r.parent == Some(scope)
                    && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                    && Path::new(&args(source, r.id)[0]) == target_root
            })
            .collect();
        let [dir_rule] = dirs.as_slice() else {
            return Err(fail(
                scope,
                "each proxy static alias requires exactly one matching vhost-local <Directory>",
            ));
        };
        // Reject any descendant <Directory> restrictions beneath the alias target
        // rather than letting inactive_for_root_proxy silently discard them.
        if let Some(descendant) = ids.iter().filter_map(|id| rule(source, *id)).find(|r| {
            static_files::directory(source, r)
                && Path::new(&args(source, r.id)[0]).starts_with(target_root)
                && Path::new(&args(source, r.id)[0]) != target_root
        }) {
            return Err(fail(
                descendant.id,
                "descendant <Directory> restrictions beneath a proxy static alias are not supported",
            ));
        }

        let mut mount_rules = BTreeSet::from([exclusion.id, alias_rule.id, dir_rule.id]);
        let mut options_none = false;
        let mut override_none = false;
        let mut granted = false;
        let mut filesmatch_ids = BTreeSet::new();

        for child in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(dir_rule.id))
        {
            if !matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
                return Err(fail(
                    child.id,
                    "unresolved directive inside proxy alias Directory",
                ));
            }
            let n = name(source, child);
            let a = args(source, child.id);
            if child.block {
                // Only deny-all hidden-file <FilesMatch "^\."> is allowed (enforced natively).
                if n == "filesmatch" && a == [r"^\."] {
                    filesmatch_ids.insert(child.id);
                    mount_rules.insert(child.id);
                    continue;
                }
                return Err(fail(
                    child.id,
                    "only <FilesMatch \"^\\.\"> hidden-file deny blocks are supported inside proxy alias Directory",
                ));
            }
            match n.as_str() {
                "options" if a.len() == 1 && a[0].eq_ignore_ascii_case("none") => {
                    if options_none {
                        return Err(fail(
                            child.id,
                            "duplicate Options inside proxy alias Directory",
                        ));
                    }
                    options_none = true;
                    mount_rules.insert(child.id);
                }
                "allowoverride" if a.len() == 1 && a[0].eq_ignore_ascii_case("none") => {
                    if override_none {
                        return Err(fail(
                            child.id,
                            "duplicate AllowOverride inside proxy alias Directory",
                        ));
                    }
                    override_none = true;
                    mount_rules.insert(child.id);
                }
                "allowoverridelist" if a.len() == 1 && a[0].eq_ignore_ascii_case("none") => {
                    mount_rules.insert(child.id);
                }
                "authmerging" if a.len() == 1 && a[0].eq_ignore_ascii_case("off") => {
                    mount_rules.insert(child.id);
                }
                "require" if a == ["all", "granted"] => {
                    if granted {
                        return Err(fail(
                            child.id,
                            "duplicate Require inside proxy alias Directory",
                        ));
                    }
                    granted = true;
                    mount_rules.insert(child.id);
                }
                "header"
                    if response_headers::supports(source, child)
                        || (v2_headers && response_headers::supports_v2(source, child)) =>
                {
                    // Handled below via response_headers::plan_with_policy
                }
                _ => {
                    return Err(fail(
                        child.id,
                        "unsupported directive inside proxy alias Directory",
                    ));
                }
            }
        }
        if !options_none || !override_none || !granted {
            return Err(fail(
                dir_rule.id,
                "proxy alias Directory requires Options None, AllowOverride None and Require all granted",
            ));
        }

        // Verify every <FilesMatch "^\."> contains only `Require all denied`.
        for fm_id in filesmatch_ids {
            let children: Vec<_> = ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == Some(fm_id))
                .collect();
            let [req] = children.as_slice() else {
                return Err(fail(
                    fm_id,
                    "proxy alias hidden-file FilesMatch must contain exactly one Require all denied",
                ));
            };
            if req.block
                || !matches!(req.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || name(source, req) != "require"
                || args(source, req.id) != ["all", "denied"]
            {
                return Err(fail(
                    req.id,
                    "proxy alias hidden-file FilesMatch must contain only Require all denied",
                ));
            }
            mount_rules.insert(req.id);
        }

        let policy_levels = vec![None, Some(scope), Some(dir_rule.id)];
        let (headers, header_rules) =
            response_headers::plan_with_policy(source, scope, ids, &policy_levels, v2_headers)?;
        // Only claim Directory-local headers in all_rules so vhost-level headers stay on the proxy route too.
        let dir_header_rules: BTreeSet<usize> = header_rules
            .iter()
            .copied()
            .filter(|id| rule(source, *id).is_some_and(|r| r.parent == Some(dir_rule.id)))
            .collect();

        all_rules.extend(&mount_rules);
        all_rules.extend(&dir_header_rules);

        let files = static_files::Plan {
            policy_levels,
            root: PathBuf::from(target_root),
            source_root: PathBuf::from(target_root),
            index: vec!["index.html".to_owned()],
            mime_types: mime_types.clone(),
            representation: StaticRepresentation {
                mime_mode: MimeMode::ApacheExtensions,
                directory_redirect_status: 301,
                directory_redirect_authority: RedirectAuthority::ValidatedName,
                etag: true,
                cache_control: false,
                ..StaticRepresentation::default()
            },
            basic_auth: None,
            auth_rules: BTreeSet::new(),
            cgi_rules: BTreeSet::new(),
            protected_directory_rules: BTreeSet::new(),
            binary_fallback_rules: BTreeSet::new(),
            disabled_ssi_rules: BTreeSet::new(),
            separator_rules: BTreeSet::new(),
            access_files: None,
            aliases: vec![],
            sealed_denied_prefixes: vec![],
        };

        mounts.push(Mount {
            path: mapping.path.clone(),
            files: Box::new(files),
            rules: mount_rules,
            response_headers: headers,
            header_rules,
        });
    }

    // Ensure no unmapped `ProxyPass <x> !` exclusions remain in the vhost.
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if !r.block
            && r.parent == Some(scope)
            && name(source, r) == "proxypass"
            && matches!(args(source, r.id), [_, target] if target == "!")
            && !all_rules.contains(&r.id)
        {
            return Err(fail(
                r.id,
                "unmapped ProxyPass ! exclusion remains outside proxy_aliases",
            ));
        }
    }

    Ok(Some(Plan {
        mounts,
        rules: all_rules,
    }))
}
