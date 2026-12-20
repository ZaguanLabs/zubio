//! Explicit retirement of finite package aliases, never implicit policy deletion.
use super::{Issue, Selection, args, issue, name, rule, scalar, static_files, value};
use crate::discovery::{Report, Rule, SourceKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(crate) struct Plan {
    pub aliases: BTreeMap<usize, String>,
    pub inactive: BTreeSet<usize>,
}

fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn urls_overlap(a: &str, b: &str) -> bool {
    crate::routing::path_prefix(a.trim_end_matches('/'), b.trim_end_matches('/'))
        || crate::routing::path_prefix(b.trim_end_matches('/'), a.trim_end_matches('/'))
}
fn child(source: &Report, r: &Rule) -> bool {
    if r.block || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
        return false;
    }
    let a = args(source, r.id);
    let one = || a.len() == 1;
    match name(source, r).as_str() {
        "require" => {
            a == ["local"]
                || matches!(a, [all, v] if all == "all" && matches!(v.as_str(), "granted" | "denied"))
        }
        "allowoverride" => {
            one()
                && ["none", "all", "authconfig"]
                    .iter()
                    .any(|v| a[0].eq_ignore_ascii_case(v))
        }
        "allowoverridelist" => one() && a[0].eq_ignore_ascii_case("none"),
        "options" => {
            !a.is_empty()
                && a.len() <= 8
                && a.iter().all(|v| {
                    [
                        "none",
                        "all",
                        "indexes",
                        "multiviews",
                        "followsymlinks",
                        "symlinksifownermatch",
                        "execcgi",
                        "includes",
                        "includesnoexec",
                    ]
                    .iter()
                    .any(|known| v.trim_start_matches(['+', '-']).eq_ignore_ascii_case(known))
                })
        }
        "addhandler" => a == ["cgi-script", ".cgi"],
        "directoryindex" => {
            !a.is_empty()
                && a.len() <= 16
                && a.iter().all(|v| {
                    !v.is_empty()
                        && v.len() <= 255
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                })
        }
        "adddefaultcharset" => {
            one()
                && !a[0].is_empty()
                && a[0].len() <= 64
                && a[0]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }
        _ => false,
    }
}

pub(in crate::migration) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let Some(contract) = &selection.retired_package_routes else {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_CONTRACT",
            "missing explicit retirement contract",
        ));
    };
    let Some(files) = &selection.files else {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_CONTRACT",
            "package retirement requires an explicit native static application root",
        ));
    };
    let v2 = contract.policy == "zubio_retired_package_routes_v2";
    if source.source_kind != SourceKind::Apache
        || selection.mode != super::super::Mode::Native
        || (!v2 && contract.policy != "zubio_retired_package_routes_v1")
        || contract.aliases.is_empty()
        || contract.aliases.len() > 32
    {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_CONTRACT",
            "require Apache-only zubio_retired_package_routes_v1 and 1..32 exact global Alias/ScriptAlias mappings",
        ));
    }
    // Do not change redirect/proxy/rewrite phase precedence by inserting denials.
    let mut application_files = Some(files.clone());
    let application = super::php::application::plan(
        source,
        scope,
        ids,
        selection.php.as_ref(),
        application_files.as_mut(),
    )?;
    if selection.php.is_some() && application.is_none()
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            if application
                .as_ref()
                .is_some_and(|p| p.projected.contains(&r.id))
            {
                return false;
            }
            let n = name(source, r);
            if v2
                && matches!(
                    n.as_str(),
                    "proxypass"
                        | "aliasmatch"
                        | "redirect"
                        | "redirectmatch"
                        | "redirectpermanent"
                        | "redirecttemp"
                )
            {
                // Under v2, allow application proxy/aliasmatch/redirect routes only when
                // strictly URL-disjoint from every retired package prefix.
                let a = args(source, r.id);
                let url_path = match (n.as_str(), a) {
                    ("proxypass", [p, ..]) => Some(p.as_str()),
                    ("aliasmatch", [pat, _]) => {
                        pat.strip_prefix('^').and_then(|s| s.strip_suffix('$'))
                    }
                    ("redirectmatch", [_, pat, _]) => {
                        pat.strip_prefix('^').and_then(|s| s.strip_suffix('$'))
                    }
                    ("redirect", [_, p, _]) | ("redirectpermanent" | "redirecttemp", [p, _]) => {
                        Some(p.as_str())
                    }
                    ("redirect", [p, _]) if p.starts_with('/') => Some(p.as_str()),
                    _ => None,
                };
                if let Some(p) = url_path
                    && p.starts_with('/')
                    && p != "/"
                    && !contract.aliases.iter().any(|e| urls_overlap(p, &e.path))
                {
                    return false;
                }
            }
            matches!(
                n.as_str(),
                "proxypass"
                    | "proxypassmatch"
                    | "aliasmatch"
                    | "scriptaliasmatch"
                    | "rewriteengine"
                    | "rewritecond"
                    | "rewriterule"
                    | "redirect"
                    | "redirectmatch"
                    | "redirectpermanent"
                    | "redirecttemp"
                    | "fallbackresource"
            )
        })
    {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_PHASE",
            "retirement requires a static namespace without PHP, regex, proxy, redirect or rewrite phase competition",
        ));
    }
    let document = value(
        source,
        scalar(source, scope, ids, "documentroot", &[None, Some(scope)])?,
    )
    .filter(|p| static_files::path(p))
    .ok_or_else(|| {
        fail(
            "E_PACKAGE_RETIREMENT_ROOT",
            "require one literal source application document root",
        )
    })?;
    let mut applications = vec![Path::new(document), files.root.as_path()];
    if !files.root.to_str().is_some_and(static_files::path) {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_ROOT",
            "target application root must be a normal absolute path",
        ));
    }
    for alias in &files.aliases {
        applications.push(alias.root.as_path());
    }
    let mut result = Plan {
        aliases: BTreeMap::new(),
        inactive: BTreeSet::new(),
    };
    let mut roots = Vec::new();
    for entry in &contract.aliases {
        let Some(r) = rule(source, entry.rule).filter(|r| ids.contains(&r.id)) else {
            return Err(fail(
                "E_PACKAGE_RETIREMENT_SOURCE",
                "retirement occurrence is not owned by this site",
            ));
        };
        let a = args(source, r.id);
        if r.block
            || r.parent.is_some()
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !matches!(name(source, r).as_str(), "alias" | "scriptalias")
            || a.len() != 2
            || a[0] != entry.path
            || entry.target.to_str() != Some(a[1].as_str())
            || !static_files::path(&a[1])
            || entry.path == "/"
            || entry.path.len() > 1024
            || !crate::config::valid_redirect_prefix(&entry.path)
            || result.aliases.insert(r.id, entry.path.clone()).is_some()
        {
            return Err(fail(
                "E_PACKAGE_RETIREMENT_SOURCE",
                "retire exact unique unconditional global alias IDs, URL prefixes and normal absolute destinations; no inference or source edits",
            ));
        }
        roots.push(entry.target.as_path());
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
        matches!(name(source, r).as_str(), "alias" | "scriptalias")
            && !result.aliases.contains_key(&r.id)
    }) {
        let a = args(source, r.id);
        if a.len() != 2
            || !static_files::path(&a[1])
            || contract
                .aliases
                .iter()
                .any(|e| urls_overlap(&a[0], &e.path) || overlap(Path::new(&a[1]), &e.target))
        {
            return Err(fail(
                "E_PACKAGE_RETIREMENT_OVERLAP",
                "remaining aliases must be literal and disjoint from every retired URL and filesystem root",
            ));
        }
        applications.push(Path::new(&a[1]));
    }
    for (index, entry) in contract.aliases.iter().enumerate() {
        if contract.aliases[index + 1..]
            .iter()
            .any(|other| urls_overlap(&entry.path, &other.path))
            || files
                .aliases
                .iter()
                .any(|alias| urls_overlap(&entry.path, &alias.path))
            || applications.iter().any(|app| overlap(app, &entry.target))
            || application
                .as_ref()
                .is_some_and(|app| app.names.iter().any(|name| urls_overlap(name, &entry.path)))
        {
            return Err(fail(
                "E_PACKAGE_RETIREMENT_OVERLAP",
                "retired namespaces must be pairwise disjoint and cannot overlap source or target application roots or aliases",
            ));
        }
    }
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.block && name(source, r) == "directory")
    {
        let a = args(source, r.id);
        if a.len() != 1 || !static_files::path(&a[0]) {
            continue;
        }
        if !roots.iter().any(|root| Path::new(&a[0]).starts_with(root)) {
            continue;
        }
        if !static_files::directory(source, r) || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        {
            return Err(fail(
                "E_PACKAGE_RETIREMENT_DIRECTORY",
                "package directories must be complete ordinary literal source sections",
            ));
        }
        result.inactive.insert(r.id);
        for c in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|c| c.parent == Some(r.id))
        {
            if !child(source, c) {
                return Err(fail(
                    "E_PACKAGE_RETIREMENT_DIRECTORY",
                    "unknown or nested package-directory children retain their source gate",
                ));
            }
            result.inactive.insert(c.id);
        }
    }
    if result.inactive.len() > 256 {
        return Err(fail(
            "E_PACKAGE_RETIREMENT_BUDGET",
            "package-directory retirement exceeds 256 source occurrences",
        ));
    }
    Ok(result)
}
