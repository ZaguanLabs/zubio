//! Literal ancestor inheritance; never assume that arbitrary sections are harmless.
use super::{Issue, args, directory, issue, name, rule, scalar, value};
use crate::discovery::{Report, Rule, SourceKind};
use std::{collections::BTreeSet, path::Path};
mod disjoint;
mod options;
pub(super) use disjoint::rules as inactive_nofollow;

pub(in crate::migration::proxy) fn rewrite_enabled(
    source: &Report,
    ids: &[usize],
    levels: &[Option<usize>],
) -> bool {
    let mut state = options::State::default();
    for level in levels {
        let local: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == *level && name(source, r) == "options")
            .collect();
        if local.len() > 1
            || local.iter().any(|r| {
                r.block
                    || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                    || state.merge(args(source, r.id)).is_err()
            })
        {
            return false;
        }
    }
    state.permits_rewrite()
}

pub(super) fn supports_options(source: &Report, r: &Rule) -> bool {
    !r.block
        && name(source, r) == "options"
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && r.parent
            .and_then(|id| rule(source, id))
            .is_some_and(|parent| directory(source, parent))
        && options::valid(args(source, r.id))
}

pub(super) struct Tree {
    pub levels: Vec<Option<usize>>,
    pub authorization: usize,
    pub descendant_rules: BTreeSet<usize>,
}

pub(super) fn namespace(source: &Report, ids: &[usize], markdown: bool) -> bool {
    source.source_kind == SourceKind::Apache
        && !ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            !(markdown
                && name(source, r) == "addhandler"
                && super::super::markdown::supports(source, r))
                && matches!(
                    name(source, r).as_str(),
                    "alias"
                        | "aliasmatch"
                        | "scriptalias"
                        | "scriptaliasmatch"
                        | "proxypass"
                        | "proxypassmatch"
                        | "rewriterule"
                        | "rewritecond"
                        | "rewriteengine"
                        | "redirect"
                        | "redirectmatch"
                        | "redirectpermanent"
                        | "redirecttemp"
                        | "sethandler"
                        | "addhandler"
                        | "action"
                        | "fallbackresource"
                )
        })
}
fn root<'a>(source: &'a Report, scope: usize, ids: &[usize]) -> Option<&'a Path> {
    let selected = scalar(source, scope, ids, "documentroot", &[None, Some(scope)])
        .ok()
        .flatten()?;
    let [text] = args(source, selected.id) else {
        return None;
    };
    super::path(text).then(|| Path::new(text))
}

pub(super) fn inactive(
    source: &Report,
    scope: usize,
    ids: &[usize],
    markdown: bool,
) -> BTreeSet<usize> {
    if !namespace(source, ids, markdown) {
        return BTreeSet::new();
    }
    let Some(root) = root(source, scope, ids) else {
        return BTreeSet::new();
    };
    let disjoint = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            directory(source, r) && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") && {
                let path = Path::new(&args(source, r.id)[0]);
                !root.starts_with(path) && !path.starts_with(root)
            }
        })
        .map(|r| r.id)
        .collect::<BTreeSet<_>>();
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            disjoint.contains(&r.id)
                || !r.block
                    && r.parent.is_some_and(|p| disjoint.contains(&p))
                    && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                    && (super::supports(source, r)
                        || super::super::response_headers::supports(source, r))
        })
        .map(|r| r.id)
        .collect()
}

fn scalar_is(
    source: &Report,
    scope: usize,
    ids: &[usize],
    key: &str,
    levels: &[Option<usize>],
    expected: &str,
) -> Result<bool, Issue> {
    Ok(value(source, scalar(source, scope, ids, key, levels)?)
        .is_some_and(|v| v.eq_ignore_ascii_case(expected)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    root: &Path,
    target_root: Option<&Path>,
    access_files: bool,
    nofollow_defaults: bool,
    retire_indexes_multiviews: bool,
    markdown: bool,
) -> Result<Tree, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if !namespace(source, ids, markdown) {
        return Err(fail(
            "E_DIRECTORY_NAMESPACE",
            "literal directory inheritance requires a static document-root namespace without aliases or URL/handler translation",
        ));
    }
    let all_directories = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.block && name(source, r) == "directory")
        .collect::<Vec<&Rule>>();
    let mut directories = Vec::new();
    let mut descendant_rules = BTreeSet::new();
    let matches_root_ancestor = |p: &Path| {
        root.starts_with(p) || target_root.is_some_and(|tr| tr.starts_with(p))
    };
    let matches_root_descendant = |p: &Path| {
        (p.starts_with(root) && p != root)
            || target_root.is_some_and(|tr| p.starts_with(tr) && p != tr)
    };
    for dir in &all_directories {
        if !directory(source, dir) || !matches!(dir.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(
                "E_DIRECTORY_TREE",
                "directory inheritance requires unconditional literal absolute paths",
            ));
        }
        let path = Path::new(&args(source, dir.id)[0]);
        if matches_root_ancestor(path) {
            directories.push(*dir);
        } else if retire_indexes_multiviews && matches_root_descendant(path) {
            // Under v3 no-follow, a descendant directory with only Require all granted
            // and safe no-exec Options (Indexes/FollowSymLinks/MultiViews) is safely covered.
            let children: Vec<_> = ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == Some(dir.id))
                .collect();
            let mut local_opt = options::State::default();
            let ok = !children.is_empty()
                && children.iter().all(|c| {
                    !c.block
                        && matches!(c.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                        && match name(source, c).as_str() {
                            "require" => args(source, c.id) == ["all", "granted"],
                            "options" => {
                                supports_options(source, c)
                                    && local_opt.merge(args(source, c.id)).is_ok()
                                    && local_opt.safe_without_exec()
                            }
                            _ => false,
                        }
                });
            if !ok {
                return Err(fail(
                    "E_DIRECTORY_TREE",
                    "descendant or unresolved disjoint directories need separate policy conversion",
                ));
            }
            descendant_rules.insert(dir.id);
            descendant_rules.extend(children.iter().map(|c| c.id));
        } else {
            return Err(fail(
                "E_DIRECTORY_TREE",
                "descendant or unresolved disjoint directories need separate policy conversion",
            ));
        }
    }
    // Apache walks literal directories by depth across both scopes. Virtual
    // host declarations follow main-server declarations for the same path;
    // they do not override a deeper main-server directory merely by scope.
    directories.sort_by_key(|r| {
        (
            Path::new(&args(source, r.id)[0]).components().count(),
            r.parent.is_some(),
            r.id,
        )
    });
    if directories.len() > 256
        || !directories
            .iter()
            .any(|r| r.parent.is_none() && args(source, r.id) == ["/"])
    {
        return Err(fail(
            "E_DIRECTORY_TREE",
            "require a global Directory / baseline and at most 256 applicable directory sections",
        ));
    }
    let baseline = directories
        .iter()
        .filter(|r| args(source, r.id) == ["/"] && r.parent.is_none())
        .map(|r| Some(r.id))
        .collect::<Vec<_>>();
    let required = scalar(source, scope, ids, "require", &baseline)?.ok_or_else(|| {
        fail(
            "E_STATIC_AUTH",
            "global Directory / must explicitly deny all",
        )
    })?;
    if args(source, required.id) != ["all", "denied"] {
        return Err(fail(
            "E_STATIC_AUTH",
            "global Directory / must explicitly deny all",
        ));
    }
    let mut levels = Vec::new();
    let mut options_state = options::State::default();
    let mut index = 0;
    while index < directories.len() {
        let path = Path::new(&args(source, directories[index].id)[0]);
        while index < directories.len()
            && Path::new(&args(source, directories[index].id)[0]) == path
        {
            let dir = directories[index];
            if value(
                source,
                scalar(source, scope, ids, "authmerging", &[Some(dir.id)])?,
            )
            .is_some_and(|v| !v.eq_ignore_ascii_case("off"))
            {
                return Err(fail(
                    "E_STATIC_AUTH",
                    "directory inheritance only supports AuthMerging Off or its default",
                ));
            }
            levels.push(Some(dir.id));
            if nofollow_defaults {
                let local: Vec<_> = ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.parent == Some(dir.id) && name(source, r) == "options")
                    .collect();
                if local.len() > 1
                    || local.iter().any(|r| {
                        !supports_options(source, r)
                            || options_state.merge(args(source, r.id)).is_err()
                    })
                {
                    return Err(fail(
                        "E_DIRECTORY_OPTIONS",
                        "require at most one complete finite Options directive per applicable directory; unknown or mixed syntax cannot be inferred",
                    ));
                }
            }
            index += 1;
        }
        if !nofollow_defaults && !scalar_is(source, scope, ids, "options", &levels, "none")? {
            return Err(fail(
                "E_STATIC_OVERRIDES",
                "effective Options None is required at every directory boundary",
            ));
        }
        let at_doc_root = path == root || target_root.is_some_and(|tr| path == tr);
        if !at_doc_root || !access_files {
            for key in ["allowoverride", "allowoverridelist"] {
                let declaration = scalar(source, scope, ids, key, &levels)?;
                if !(value(source, declaration).is_some_and(|v| v.eq_ignore_ascii_case("none"))
                    || nofollow_defaults && declaration.is_none())
                {
                    return Err(fail(
                        "E_STATIC_OVERRIDES",
                        "ancestor access files must be disabled; enabled root access files require the separate capture contract",
                    ));
                }
            }
        }
    }
    let options_ok = if retire_indexes_multiviews {
        options_state.safe_without_exec()
    } else {
        options_state.safe()
    };
    if nofollow_defaults
        && (!options_ok
            || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
                name(source, r) == "options"
                    && !r.parent.is_some_and(|p| levels.contains(&Some(p)))
                    && !descendant_rules.contains(&r.id)
            }))
    {
        return Err(fail(
            "E_DIRECTORY_OPTIONS",
            "effective Indexes, Includes, ExecCGI and MultiViews must remain disabled; only literal directory-level Options and native stricter no-follow behavior are covered",
        ));
    }
    let required = scalar(source, scope, ids, "require", &levels)?.ok_or_else(|| {
        fail(
            "E_STATIC_AUTH",
            "effective document-root authorization must be explicit",
        )
    })?;
    if args(source, required.id) != ["all", "granted"]
        && args(source, required.id) != ["valid-user"]
    {
        return Err(fail(
            "E_STATIC_AUTH",
            "effective document root must grant all or use the approved Basic authentication contract",
        ));
    }
    let authorization = required.parent.ok_or_else(|| {
        fail(
            "E_STATIC_AUTH",
            "effective authorization must belong to an applicable directory",
        )
    })?;
    if args(source, required.id) == ["valid-user"]
        && ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| matches!(name(source, r).as_str(), "location" | "locationmatch"))
    {
        return Err(fail(
            "E_AUTH_CONTRACT",
            "directory Basic authentication cannot be promoted across another URL authorization phase",
        ));
    }
    Ok(Tree {
        levels,
        authorization,
        descendant_rules,
    })
}
