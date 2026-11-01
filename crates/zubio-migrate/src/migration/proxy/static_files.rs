use super::{Issue, args, issue, name, parent_name, rule, scalar, value};
use crate::{
    config::{MimeMode, StaticRepresentation},
    discovery::{Report, Rule, SourceKind},
    migration::StaticDeployment,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Component, Path, PathBuf},
};

pub(super) struct Plan {
    pub policy_levels: Vec<Option<usize>>,
    pub root: PathBuf,
    pub source_root: PathBuf,
    pub index: Vec<String>,
    pub mime_types: BTreeMap<String, String>,
    pub representation: StaticRepresentation,
}

fn path(text: &str) -> bool {
    let p = Path::new(text);
    p.is_absolute()
        && !text
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'*' | b'?' | b'[' | b']'))
        && !text.split('/').any(|p| matches!(p, "." | ".."))
        && p.components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
}
fn extension(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn media(text: &str, apache: bool) -> bool {
    text.len() <= 1024
        && !text.bytes().any(|b| b.is_ascii_control())
        && text.parse::<mime_guess::mime::Mime>().is_ok()
        && text.parse::<http::HeaderValue>().is_ok()
        && (!apache || !text.to_ascii_lowercase().starts_with("application/x-httpd"))
}
fn directory(source: &Report, r: &Rule) -> bool {
    r.block
        && name(source, r) == "directory"
        && args(source, r.id).len() == 1
        && path(&args(source, r.id)[0])
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}
pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    let a = args(source, r.id);
    let n = name(source, r);
    let parent = parent_name(source, r);
    match source.source_kind {
        SourceKind::Apache => {
            if directory(source, r) {
                return true;
            }
            let dir = r
                .parent
                .and_then(|id| rule(source, id))
                .is_some_and(|r| directory(source, r));
            let server = r.parent.is_none() || parent.as_deref() == Some("virtualhost");
            !r.block
                && match n.as_str() {
                    "documentroot" => server && a.len() == 1 && path(&a[0]),
                    "typesconfig" => {
                        r.parent.is_none() && a.len() == 1 && source.mime_data.contains_key(&r.id)
                    }
                    "options" | "allowoverride" | "allowoverridelist" => {
                        dir && a.len() == 1 && a[0].eq_ignore_ascii_case("none")
                    }
                    "authmerging" => dir && a.len() == 1 && a[0].eq_ignore_ascii_case("off"),
                    "require" => {
                        dir && matches!(a, [all, decision] if all == "all" && matches!(decision.as_str(), "granted" | "denied"))
                    }
                    "directoryindex" => (server || dir) && !a.is_empty() && a.len() <= 16,
                    "directoryslash" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("on")
                    }
                    "directoryindexredirect" | "acceptpathinfo" | "adddefaultcharset" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("off")
                    }
                    "fileetag" => {
                        (server || dir)
                            && (a.len() == 1 && a[0].eq_ignore_ascii_case("none")
                                || a.len() == 2
                                    && a.iter().any(|v| v.eq_ignore_ascii_case("mtime"))
                                    && a.iter().any(|v| v.eq_ignore_ascii_case("size")))
                    }
                    "addtype" => {
                        (server || dir)
                            && a.len() >= 2
                            && media(&a[0], true)
                            && a[1..].iter().all(|e| extension(e.trim_start_matches('.')))
                    }
                    "forcetype" => {
                        (server || dir)
                            && a.len() == 1
                            && (a[0].eq_ignore_ascii_case("none") || media(&a[0], true))
                    }
                    "usecanonicalname" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("on")
                    }
                    "usecanonicalphysicalport" => {
                        (server || dir) && a.len() == 1 && a[0].eq_ignore_ascii_case("off")
                    }
                    _ => false,
                }
        }
        SourceKind::Nginx => {
            let scope = matches!(parent.as_deref(), Some("http" | "server" | "location"));
            if r.block {
                return n == "types" && scope && a.is_empty();
            }
            if parent.as_deref() == Some("types") {
                return media(&name(source, r), false)
                    && !a.is_empty()
                    && a.iter().all(|e| extension(e));
            }
            scope
                && match n.as_str() {
                    "root" => a.len() == 1 && path(&a[0]),
                    "index" => !a.is_empty() && a.len() <= 16,
                    "default_type" => a.len() == 1 && media(&a[0], false),
                    "disable_symlinks" => a == ["on"],
                    "server_name_in_redirect" | "absolute_redirect" => a == ["on"],
                    "port_in_redirect" => a == ["off"],
                    "autoindex" | "charset" | "expires" => a == ["off"],
                    "etag" => matches!(a,[v] if matches!(v.as_str(),"on" | "off")),
                    _ => false,
                }
        }
    }
}

pub(super) fn present(source: &Report, ids: &[usize]) -> bool {
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .any(|r| supports(source, r))
}

/// Only known declarations in a literal filesystem context qualify. Other
/// children keep their own findings even when their parent qualifies here.
pub(super) fn inactive_for_root_proxy(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    ids.iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED"))
        .filter(|r| {
            if directory(source, r) {
                return true;
            }
            if !r.block && name(source, r) == "documentroot" && supports(source, r) {
                return true;
            }
            if r.block
                || !r
                    .parent
                    .and_then(|id| rule(source, id))
                    .is_some_and(|parent| {
                        matches!(parent.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                            && directory(source, parent)
                    })
            {
                return false;
            }
            if supports(source, r) || super::response_headers::supports(source, r) {
                return true;
            }
            let values = args(source, r.id);
            match name(source, r).as_str() {
                "allowoverride" => values.len() == 1 && values[0].eq_ignore_ascii_case("all"),
                "options" => inactive_options(values),
                _ => false,
            }
        })
        .map(|r| r.id)
        .collect()
}

fn inactive_options(values: &[String]) -> bool {
    if values.len() == 1 && values[0].eq_ignore_ascii_case("all") {
        return true;
    }
    let Some(first) = values.first() else {
        return false;
    };
    let relative = first.starts_with(['+', '-']);
    values.iter().all(|value| {
        value.starts_with(['+', '-']) == relative
            && matches!(
                value
                    .strip_prefix(['+', '-'])
                    .unwrap_or(value)
                    .to_ascii_lowercase()
                    .as_str(),
                "execcgi"
                    | "followsymlinks"
                    | "includes"
                    | "includesnoexec"
                    | "indexes"
                    | "multiviews"
                    | "symlinksifownermatch"
            )
    })
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    deployment: StaticDeployment,
) -> Result<(Plan, BTreeSet<usize>), Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if deployment.representation_policy != "zubio_static_v1" || !deployment.root.is_absolute() {
        return Err(fail(
            "E_STATIC_CONTRACT",
            "static files require an explicit absolute target root and zubio_static_v1 representation policy",
        ));
    }
    if deployment
        .root
        .canonicalize()
        .is_ok_and(|actual| actual != deployment.root)
    {
        return Err(fail(
            "E_STATIC_SYMLINKS",
            "mapped target roots must not contain symlinked components under the no-follow source policy",
        ));
    }
    let source_root = value(
        source,
        scalar(
            source,
            scope,
            ids,
            if source.source_kind == SourceKind::Apache {
                "documentroot"
            } else {
                "root"
            },
            levels,
        )?,
    )
    .filter(|p| path(p))
    .ok_or_else(|| {
        fail(
            "E_STATIC_ROOT",
            "require one effective literal source document root",
        )
    })?;
    let mut policy_levels = levels.to_vec();
    if source.source_kind == SourceKind::Apache {
        let directories: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.block && name(source, r) == "directory")
            .collect();
        let global: Vec<_> = directories
            .iter()
            .copied()
            .filter(|r| r.parent.is_none() && args(source, r.id) == ["/"])
            .collect();
        let local: Vec<_> = directories
            .iter()
            .copied()
            .filter(|r| {
                r.parent == Some(scope)
                    && args(source, r.id).len() == 1
                    && Path::new(&args(source, r.id)[0]) == Path::new(source_root)
            })
            .collect();
        if directories.len() != 2 || global.len() != 1 || local.len() != 1 {
            return Err(fail(
                "E_STATIC_DIRECTORY",
                "require one global Directory / and one site-local Directory matching DocumentRoot; other directory contexts remain unresolved",
            ));
        }
        for (r, decision) in [(global[0], "denied"), (local[0], "granted")] {
            for (key, expected) in [
                ("allowoverride", "none"),
                ("allowoverridelist", "none"),
                ("options", "none"),
            ] {
                if value(source, scalar(source, scope, ids, key, &[Some(r.id)])?)
                    .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
                {
                    return Err(fail(
                        "E_STATIC_OVERRIDES",
                        "both Directory scopes require explicit AllowOverride None, AllowOverrideList None and Options None; no live htaccess or symlink policy is inferred",
                    ));
                }
            }
            let required = scalar(source, scope, ids, "require", &[Some(r.id)])?;
            if required.is_none_or(|r| args(source, r.id) != ["all", decision]) {
                return Err(fail(
                    "E_STATIC_AUTH",
                    "global Directory / must deny all; the document-root Directory must grant all with AuthMerging Off",
                ));
            }
        }
        if value(
            source,
            scalar(source, scope, ids, "authmerging", &[Some(local[0].id)])?,
        )
        .is_none_or(|v| !v.eq_ignore_ascii_case("off"))
        {
            return Err(fail(
                "E_STATIC_AUTH",
                "document-root Directory requires explicit AuthMerging Off",
            ));
        }
        policy_levels.extend([Some(global[0].id), Some(local[0].id)]);
    } else if value(
        source,
        scalar(source, scope, ids, "disable_symlinks", levels)?,
    ) != Some("on")
    {
        return Err(fail(
            "E_STATIC_SYMLINKS",
            "require effective disable_symlinks on without skipped components",
        ));
    }
    let canonical: &[(&str, &str)] = if source.source_kind == SourceKind::Apache {
        &[
            ("usecanonicalname", "on"),
            ("usecanonicalphysicalport", "off"),
        ]
    } else {
        &[
            ("server_name_in_redirect", "on"),
            ("port_in_redirect", "off"),
            ("absolute_redirect", "on"),
        ]
    };
    for (key, expected) in canonical {
        if value(source, scalar(source, scope, ids, key, &policy_levels)?)
            .is_none_or(|v| !v.eq_ignore_ascii_case(expected))
        {
            return Err(fail(
                "E_STATIC_REDIRECT",
                "require explicit canonical-host directory redirects with protocol-default public port",
            ));
        }
    }
    let mut mapped = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| supports(source, r))
    {
        mapped.insert(r.id);
    }
    if mapped.len() > 4096 {
        return Err(fail(
            "E_STATIC_BUDGET",
            "static policy rule budget exceeded",
        ));
    }
    let index_key = if source.source_kind == SourceKind::Apache {
        "directoryindex"
    } else {
        "index"
    };
    let mut index = vec!["index.html".to_owned()];
    for level in &policy_levels {
        let local: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == *level && name(source, r) == index_key)
            .collect();
        if !local.is_empty() {
            index.clear();
            for r in local {
                let a = args(source, r.id);
                if source.source_kind == SourceKind::Apache
                    && a.len() == 1
                    && a[0].eq_ignore_ascii_case("disabled")
                {
                    index.clear();
                } else {
                    index.extend_from_slice(a);
                }
                if index.len() > 16 {
                    return Err(fail(
                        "E_STATIC_INDEX",
                        "effective index list exceeds 16 entries",
                    ));
                }
            }
        }
    }
    if index.iter().any(|i| {
        i.starts_with('.')
            || i.contains(['/', '\\', '%', '?', '#'])
            || i.is_empty()
            || crate::routing::script_source(i)
    }) {
        return Err(fail(
            "E_STATIC_INDEX",
            "indexes must be literal unprotected plain filenames; no script/front-controller or internal redirect is inferred",
        ));
    }
    let mut mime_types = BTreeMap::new();
    let mut representation = StaticRepresentation {
        mime_mode: if source.source_kind == SourceKind::Apache {
            MimeMode::ApacheExtensions
        } else {
            MimeMode::LastExtension
        },
        directory_redirect_status: 301,
        cache_control: false,
        ..StaticRepresentation::default()
    };
    if source.source_kind == SourceKind::Apache {
        let types = scalar(source, scope, ids, "typesconfig", &[None])?
            .and_then(|r| source.mime_data.get(&r.id))
            .ok_or_else(|| {
                fail(
                    "E_MIME_SOURCE",
                    "require an explicit captured TypesConfig table",
                )
            })?;
        for line in types.0.lines() {
            if line.len() > 4096 {
                return Err(fail(
                    "E_MIME_DATA",
                    "MIME data line exceeds the literal line budget",
                ));
            }
            let line = line.trim_ascii();
            if line.ends_with('\\') {
                return Err(fail(
                    "E_MIME_DATA",
                    "MIME data requires bounded literal lines without continuations",
                ));
            }
            if line.starts_with('#') {
                continue;
            }
            if line.contains(['#', '\\', '\'', '\"']) {
                return Err(fail(
                    "E_MIME_DATA",
                    "MIME data supports whole-line comments and plain unquoted tokens; inline comments/escapes remain unresolved",
                ));
            }
            let mut words = line.split_ascii_whitespace();
            let Some(kind) = words.next() else { continue };
            if !media(kind, true) {
                return Err(fail(
                    "E_MIME_DATA",
                    "MIME data contains an unsupported type or handler-related media type",
                ));
            }
            for ext in words {
                if !extension(ext) {
                    return Err(fail(
                        "E_MIME_DATA",
                        "MIME extensions must be bounded plain tokens",
                    ));
                }
                mime_types.insert(ext.to_ascii_lowercase(), kind.to_owned());
                if mime_types.len() > 4096 {
                    return Err(fail("E_MIME_BUDGET", "MIME table exceeds 4096 extensions"));
                }
            }
        }
        for level in &policy_levels {
            for r in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == *level && name(source, r) == "addtype")
            {
                if !supports(source, r) {
                    return Err(fail(
                        "E_MIME_DATA",
                        "AddType requires a supported literal media type and bounded extension list",
                    ));
                }
                let a = args(source, r.id);
                for ext in &a[1..] {
                    mime_types.insert(
                        ext.trim_start_matches('.').to_ascii_lowercase(),
                        a[0].to_ascii_lowercase(),
                    );
                }
            }
        }
        if let Some(kind) = value(
            source,
            scalar(source, scope, ids, "forcetype", &policy_levels)?,
        ) && !kind.eq_ignore_ascii_case("none")
        {
            mime_types.clear();
            representation.default_type = kind.to_owned();
        }
        representation.etag = value(
            source,
            scalar(source, scope, ids, "fileetag", &policy_levels)?,
        )
        .is_none_or(|v| !v.eq_ignore_ascii_case("none"));
        for key in [
            "directoryslash",
            "directoryindexredirect",
            "acceptpathinfo",
            "adddefaultcharset",
        ] {
            let _ = scalar(source, scope, ids, key, &policy_levels)?;
        }
    } else {
        let types=scalar(source,scope,ids,"types",levels)?.ok_or_else(||fail("E_MIME_SOURCE", "require an explicit effective types block, including an empty block for no mappings"))?;
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(types.id))
        {
            if r.code == "I_INCLUDE" {
                continue;
            }
            if !supports(source, r) {
                return Err(fail(
                    "E_MIME_DATA",
                    "types block contains unsupported MIME declarations",
                ));
            }
            for ext in args(source, r.id) {
                if mime_types
                    .insert(ext.to_ascii_lowercase(), name(source, r))
                    .is_some()
                {
                    return Err(fail(
                        "E_MIME_DATA",
                        "duplicate extensions in one nginx types table leave source validity unresolved",
                    ));
                }
            }
        }
        representation.default_type =
            value(source, scalar(source, scope, ids, "default_type", levels)?)
                .unwrap_or("text/plain")
                .to_owned();
        representation.etag =
            value(source, scalar(source, scope, ids, "etag", levels)?) != Some("off");
        for key in ["autoindex", "charset", "expires"] {
            let _ = scalar(source, scope, ids, key, levels)?;
        }
    }
    if mime_types.len() > 4096 {
        return Err(fail("E_MIME_BUDGET", "MIME table exceeds 4096 extensions"));
    }
    Ok((
        Plan {
            policy_levels,
            root: deployment.root,
            source_root: source_root.into(),
            index,
            mime_types,
            representation,
        },
        mapped,
    ))
}

pub(super) fn emit(plan: &Plan) -> io::Result<String> {
    let q = |s: &str| serde_json::to_string(s).map_err(io::Error::other);
    let mut text = format!(
        "[sites.routes.handler]\nkind = \"static\"\nroot = {}\nindex = [{}]\ncache_control = \"no-cache\"\nutf8_text = false\nrepresentation = {{ mime_mode = \"{}\", default_type = {}, directory_redirect_status = 301, etag = {}, cache_control = false }}\n[sites.routes.handler.mime_types]\n",
        q(plan
            .root
            .to_str()
            .ok_or_else(|| io::Error::other("root must be UTF-8"))?)?,
        plan.index
            .iter()
            .map(|i| q(i))
            .collect::<io::Result<Vec<_>>>()?
            .join(", "),
        if plan.representation.mime_mode == MimeMode::ApacheExtensions {
            "apache_extensions"
        } else {
            "last_extension"
        },
        q(&plan.representation.default_type)?,
        plan.representation.etag
    );
    for (ext, kind) in &plan.mime_types {
        text.push_str(&format!("{} = {}\n", q(ext)?, q(kind)?));
    }
    Ok(text)
}
