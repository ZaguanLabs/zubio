//! Only monotone restrictions can safely become URL-prefix admission rules.
use super::super::{Issue, args, issue, name, rule, scalar};
use crate::{config::Access, discovery::Report, migration::AccessEvaluation};
use std::{collections::BTreeSet, path::Path};

pub(in super::super) struct Plan {
    pub root: Access,
    pub directories: Vec<Directory>,
    pub index: Option<Vec<String>>,
    pub redirects: Vec<super::super::redirects::Plan>,
    pub query_guards: Vec<crate::config::QueryGuard>,
    pub url_guards: Vec<super::super::url_local::Guard>,
    pub strip_trailing_slash: bool,
    pub front_controller: bool,
    pub fastcgi_rewrites: Vec<crate::config::FastcgiRewrite>,
    pub extra_mime_types: std::collections::BTreeMap<String, String>,
    pub extra_response_headers: Vec<crate::config::ResponseHeader>,
    pub extra_env: std::collections::BTreeMap<String, String>,
    pub well_known: Vec<String>,
    pub static_htaccess: bool,
    pub php_htaccess: bool,
    pub(super) witnesses: Vec<(String, usize, usize)>,
    pub(super) metadata: Vec<(String, usize, bool)>,
    pub(super) extra_evals: Vec<AccessEvaluation>,
}
pub(in super::super) struct Directory {
    pub path: String,
    pub access: Access,
}
pub(super) fn filename(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && !matches!(text, "." | "..")
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn metadata_index(name: &str, approved: &BTreeSet<String>) -> bool {
    filename(name)
        && !name.starts_with('.')
        && !crate::routing::protected(&format!("/{name}"), &[])
        && (!crate::routing::script_source(name) || approved.contains(name))
}

impl Plan {
    pub(in super::super) fn rule_count(&self) -> usize {
        self.witnesses.len() + self.metadata.len() + self.extra_evals.len()
    }
    pub(in super::super) fn evaluations(&self, scope: usize, site: usize) -> Vec<AccessEvaluation> {
        self.witnesses
            .iter()
            .map(|(file, rule, route)| AccessEvaluation {
                scope,
                file: file.clone(),
                rule: *rule,
                code: "S_ACCESS_FILE_RESTRICTION",
                generated: vec![format!("sites[{site}].routes[{route}].access")],
            })
            .chain(
                self.metadata
                    .iter()
                    .map(|(file, rule, index)| AccessEvaluation {
                        scope,
                        file: file.clone(),
                        rule: *rule,
                        code: "S_ACCESS_FILE_METADATA",
                        generated: vec![if *index {
                            format!("sites[{site}].routes[0].handler.index")
                        } else {
                            format!("sites[{site}].routes[0].handler")
                        }],
                    }),
            )
            .chain(self.extra_evals.iter().map(|ev| AccessEvaluation {
                scope: ev.scope,
                file: ev.file.clone(),
                rule: ev.rule,
                code: ev.code,
                generated: ev.generated.clone(),
            }))
            .collect()
    }
}

fn tightens(parent: &Access, child: &Access) -> bool {
    match (&parent.allow, &child.allow) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(parents), Some(children)) => children.iter().all(|child| {
            parents.iter().any(|parent| {
                parent.prefix_len() <= child.prefix_len() && parent.contains(&child.addr())
            })
        }),
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    root: &Path,
    levels: &[Option<usize>],
    default_override_list: bool,
    metadata_indexes: Option<&BTreeSet<String>>,
) -> Result<Plan, Issue> {
    let directory = levels
        .iter()
        .rev()
        .flatten()
        .next()
        .copied()
        .unwrap_or(scope);
    let fail = |code, reason| issue(scope, Some(directory), code, reason);
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        matches!(
            name(source, r).as_str(),
            "location"
                | "locationmatch"
                | "files"
                | "filesmatch"
                | "directorymatch"
                | "if"
                | "limit"
                | "limitexcept"
                | "authtype"
                | "authname"
                | "authuserfile"
                | "authbasicprovider"
        )
    }) {
        return Err(fail(
            "E_ACCESS_FILE_SCOPE",
            "access snapshot authorization cannot be promoted across other authorization phases or Basic authentication",
        ));
    }
    let override_rule = scalar(source, scope, ids, "allowoverride", levels)?.ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_OVERRIDE",
            "require explicit document-root AllowOverride and AllowOverrideList",
        )
    })?;
    let list_rule = scalar(source, scope, ids, "allowoverridelist", levels)?;
    if list_rule.is_none() && !default_override_list {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "require explicit document-root AllowOverride and AllowOverrideList",
        ));
    }
    let [override_value] = args(source, override_rule.id) else {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "unsupported override classes or nonfatal processing",
        ));
    };
    let category = override_value.eq_ignore_ascii_case("all")
        || override_value.eq_ignore_ascii_case("authconfig");
    if metadata_indexes.is_some() && !override_value.eq_ignore_ascii_case("all") {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "root metadata snapshots require explicit AllowOverride All",
        ));
    }
    if !category && !override_value.eq_ignore_ascii_case("none") {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "unsupported override classes or nonfatal processing",
        ));
    }
    let list = list_rule.map_or(&[][..], |r| args(source, r.id));
    let list_none = list_rule.is_none() || matches!(list,[v] if v.eq_ignore_ascii_case("none"));
    if !list_none
        && (list.is_empty()
            || !list.iter().all(|v| {
                ["require", "authmerging"]
                    .iter()
                    .any(|known| v.eq_ignore_ascii_case(known))
            }))
    {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "override lists require None or explicit Require/AuthMerging names",
        ));
    }
    let file_rule = scalar(source, scope, ids, "accessfilename", &[None, Some(scope)])?;
    let file_name = if let Some(r) = file_rule {
        let [value] = args(source, r.id) else {
            return Err(fail(
                "E_ACCESS_FILE_NAME",
                "require exactly one effective literal access filename",
            ));
        };
        value.as_str()
    } else {
        ".htaccess"
    };
    if file_name != ".htaccess" {
        return Err(fail(
            "E_ACCESS_FILE_NAME",
            "the restrictive contract requires the protected .htaccess filename",
        ));
    }
    let inventory = source.access_inventory.as_ref().ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_COVERAGE",
            "require a source-bound complete access snapshot for the document root",
        )
    })?;
    if inventory.access_file_names != [file_name]
        || !inventory.roots.iter().any(|r| {
            r.root == root && r.complete && r.resolved_root.as_deref().is_none_or(|p| p == root)
        })
    {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "require matching access filename, complete root coverage and no unresolved root alias",
        ));
    }
    let mut assets = inventory
        .files
        .iter()
        .filter(|asset| {
            Path::new(&asset.source.path)
                .parent()
                .is_some_and(|p| p.starts_with(root))
        })
        .collect::<Vec<_>>();
    assets.sort_by(|a, b| {
        let a = Path::new(&a.source.path);
        let b = Path::new(&b.source.path);
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    if assets.len() > 256 {
        return Err(fail(
            "E_ACCESS_FILE_BUDGET",
            "at most 256 access assets per site are compiled",
        ));
    }
    if metadata_indexes.is_some() && assets.len() != 1 {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "root metadata conversion requires exactly one captured root access file and no descendant access files",
        ));
    }
    let mut plan = Plan {
        root: Access::default(),
        directories: vec![],
        index: None,
        redirects: vec![],
        query_guards: vec![],
        url_guards: vec![],
        strip_trailing_slash: false,
        front_controller: false,
        fastcgi_rewrites: vec![],
        extra_mime_types: std::collections::BTreeMap::new(),
        extra_response_headers: vec![],
        extra_env: std::collections::BTreeMap::new(),
        well_known: vec![],
        static_htaccess: false,
        php_htaccess: false,
        witnesses: vec![],
        metadata: vec![],
        extra_evals: vec![],
    };
    for asset in assets {
        // With both override knobs None the file is not consulted, even if malformed.
        if !category && list_none {
            continue;
        }
        if !asset.diagnostics.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_SYNTAX",
                "an active access snapshot has syntax diagnostics",
            ));
        }
        let relative = Path::new(&asset.source.path)
            .parent()
            .and_then(|p| p.strip_prefix(root).ok())
            .ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access asset is outside the logical document root",
                )
            })?;
        if let Some(approved) = metadata_indexes {
            if !relative.as_os_str().is_empty() {
                return Err(fail(
                    "E_ACCESS_FILE_PATH",
                    "metadata snapshots must belong to the exact application root",
                ));
            }
            let mut keys = BTreeSet::new();
            for captured in &asset.captured {
                let key = captured.directive.to_ascii_lowercase();
                if captured.block || !keys.insert(key.clone()) {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "root metadata must use distinct flat literal directives",
                    ));
                }
                match key.as_str() {
                    "options" if captured.arguments == ["-Indexes"] => {}
                    "directoryindex"
                        if !captured.arguments.is_empty()
                            && captured.arguments.len() <= 16
                            && captured
                                .arguments
                                .iter()
                                .all(|name| metadata_index(name, approved)) =>
                    {
                        plan.index = Some(captured.arguments.clone());
                    }
                    _ => {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "root metadata supports only Options -Indexes and a bounded literal DirectoryIndex list; rewrites, handlers, authorization, expressions and other options remain blocked",
                        ));
                    }
                }
                plan.metadata.push((
                    asset.source.path.clone(),
                    captured.id,
                    key == "directoryindex",
                ));
            }
            if keys.is_empty() {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "root metadata snapshot must contain explicit recognized metadata",
                ));
            }
            continue;
        }
        let path = if relative.as_os_str().is_empty() {
            "/".to_owned()
        } else {
            let text = relative.to_str().ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access paths must be plain ASCII directory names",
                )
            })?;
            if !text.split('/').all(|p| {
                !p.is_empty()
                    && p != "."
                    && p != ".."
                    && !p.starts_with('.')
                    && p.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            }) {
                return Err(fail(
                    "E_ACCESS_FILE_PATH",
                    "access paths must be plain ASCII directory names",
                ));
            }
            format!("/{text}")
        };
        let mut required = None;
        let mut keys = BTreeSet::new();
        for captured in &asset.captured {
            let key = captured.directive.to_ascii_lowercase();
            if captured.block
                || !keys.insert(key.clone())
                || !matches!(key.as_str(), "require" | "authmerging")
                || !category && !list.iter().any(|v| v.eq_ignore_ascii_case(&key))
            {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "active access files require one flat literal provider, optional AuthMerging Off and allowed override permissions",
                ));
            }
            if key == "authmerging" {
                if !matches!(captured.arguments.as_slice(),[v] if v.eq_ignore_ascii_case("off")) {
                    return Err(fail(
                        "E_ACCESS_FILE_MERGE",
                        "only replacement authorization with AuthMerging Off is compiled",
                    ));
                }
            } else {
                required=Some(match captured.arguments.as_slice() {
                    [all,decision] if all=="all" && decision=="granted"=>Access::default(),
                    [all,decision] if all=="all" && decision=="denied"=>Access{allow:Some(vec![]),deny:vec![]},
                    [ip,nets @ ..] if ip=="ip" && !nets.is_empty() && nets.len()<=256=>Access {
                        allow:Some(nets.iter().map(|n|super::super::access::network(n)).collect::<Option<Vec<_>>>().ok_or_else(||fail("E_ACCESS_FILE_NETWORK","require full literal IPv4/IPv6 CIDRs without DNS, expressions or mapped addresses"))?),deny:vec![],
                    },
                    _=>return Err(fail("E_ACCESS_FILE_POLICY","only one all granted/denied or bounded literal IP provider is compiled")),
                });
            }
        }
        let Some(access) = required else {
            if !keys.is_empty() {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "AuthMerging alone is outside the explicit provider contract",
                ));
            }
            continue;
        };
        let parent = plan
            .directories
            .iter()
            .filter(|p| path.starts_with(&format!("{}/", p.path)))
            .max_by_key(|p| p.path.len())
            .map_or(&plan.root, |p| &p.access);
        if !tightens(parent, &access) {
            return Err(fail(
                "E_ACCESS_FILE_WIDENING",
                "nested authorization grants cannot safely become immutable URL-prefix restrictions",
            ));
        }
        let route = if path == "/" {
            plan.root = access;
            0
        } else {
            plan.directories.push(Directory { path, access });
            plan.directories.len()
        };
        for r in &asset.rules {
            plan.witnesses
                .push((asset.source.path.clone(), r.id, route));
        }
    }
    Ok(plan)
}
