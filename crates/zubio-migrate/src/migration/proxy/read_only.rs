//! One complete, ordered, file-controlled write guard on a fixed HTTP root.
use super::{Issue, Selection, args, issue, name, paths, rule};
use crate::{
    config,
    discovery::{Report, SourceKind},
    migration::Mode,
};
use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

pub(super) const POLICY: &str = "zubio_read_only_admission_v1";
pub(super) struct Plan {
    pub rules: BTreeSet<usize>,
    pub error_rule: usize,
    pub guard: config::ReadOnly,
    pub page: config::LocalError,
}

fn literal(segment: &str) -> Option<String> {
    let mut output = String::new();
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next() == Some('.') {
            output.push('.');
        } else if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '~') {
            output.push(c);
        } else {
            return None;
        }
    }
    (!output.is_empty() && !matches!(output.as_str(), "." | "..")).then_some(output)
}

fn exemptions(pattern: &str) -> Option<Vec<String>> {
    let inner = pattern.strip_prefix("!^")?.strip_suffix('$')?;
    if !inner.starts_with('/') || inner.len() > 1024 {
        return None;
    }
    let mut paths = vec![String::new()];
    for segment in inner[1..].split('/') {
        let alternatives = if segment == "[0-9a-f-]{36}" {
            vec!["{hex36}".to_owned()]
        } else if let Some(group) = segment.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let choices = group.split('|').map(literal).collect::<Option<Vec<_>>>()?;
            if !(2..=8).contains(&choices.len()) {
                return None;
            }
            choices
        } else {
            vec![literal(segment)?]
        };
        if paths.len().checked_mul(alternatives.len())? > 32 {
            return None;
        }
        paths = paths
            .iter()
            .flat_map(|prefix| {
                alternatives
                    .iter()
                    .map(move |part| format!("{prefix}/{part}"))
            })
            .collect();
    }
    (paths
        .iter()
        .all(|p| p.len() <= 1024 && p.split('/').count() <= 33))
    .then_some(paths)
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = selection.read_only_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_READ_ONLY_SCOPE", reason);
    if policy != POLICY
        || source.source_kind != SourceKind::Apache
        || selection.mode != Mode::Native
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
        || selection.files.is_some()
        || selection.php.is_some()
        || selection.balancer_policy.is_some()
        || selection.websocket_policy.is_some()
        || selection.web_admin_policy.is_some()
        || selection.denial_policy.is_some()
        || selection.error_response_policy.is_some()
    {
        return Err(fail(
            scope,
            "read-only conversion requires the explicit Apache native fixed-root HTTP contract without files, PHP, balancing, upgrades or error replacement",
        ));
    }
    let passes = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "proxypass")
        .collect::<Vec<_>>();
    if passes.len() != 1
        || !passes.first().is_some_and(|r| {
            r.parent == Some(scope)
                && args(source, r.id).first().is_some_and(|s| s == "/")
                && args(source, r.id)
                    .get(1)
                    .and_then(|s| paths::target(s))
                    .is_some_and(|(_, _, path, ws)| path == "/" && !ws)
        })
    {
        return Err(fail(
            scope,
            "read-only conversion needs exactly one unchanged numeric private HTTP root mapping",
        ));
    }
    let rewrites = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            r.parent == Some(scope)
                && matches!(
                    name(source, r).as_str(),
                    "rewriteengine" | "rewritecond" | "rewriterule" | "rewriteoptions"
                )
        })
        .collect::<Vec<_>>();
    if !(5..=13).contains(&rewrites.len())
        || rewrites.iter().any(|r| {
            r.block
                || !matches!(
                    r.code,
                    "R_BEHAVIOR" | "E_VARIABLE" | "E_UNSUPPORTED" | "S_PROXY_SUBSET"
                )
        })
    {
        return Err(fail(
            scope,
            "require one bounded ordered vhost rewrite sequence; conditional, inherited and unknown rewrite policy remains gated",
        ));
    }
    let engine = rewrites[0];
    let file = rewrites[1];
    let methods = rewrites[2];
    let action = rewrites[rewrites.len() - 1];
    if name(source, engine) != "rewriteengine"
        || args(source, engine.id) != ["On"]
        || name(source, file) != "rewritecond"
        || name(source, methods) != "rewritecond"
        || args(source, methods.id) != ["%{REQUEST_METHOD}", "!^(GET|HEAD|OPTIONS)$"]
        || name(source, action) != "rewriterule"
        || args(source, action.id) != ["^", "-", "[R=503,L]"]
    {
        return Err(fail(
            scope,
            "read-only rewrites must enable rewriting, test one regular marker, exempt exactly GET/HEAD/OPTIONS, then return 503 with terminal L",
        ));
    }
    let [marker, test] = args(source, file.id) else {
        return Err(fail(
            file.id,
            "marker condition needs one literal file and -f",
        ));
    };
    let marker_path = Path::new(marker);
    if test != "-f"
        || !marker.starts_with('/')
        || marker.ends_with('/')
        || marker.contains("//")
        || marker.split('/').any(|part| matches!(part, "." | ".."))
        || marker.len() > 4096
        || !marker
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'%' | b'\\' | b'$' | b'{' | b'}'))
        || marker_path
            .components()
            .skip(1)
            .any(|c| !matches!(c, Component::Normal(_)))
        || marker_path.file_name().is_none()
    {
        return Err(fail(
            file.id,
            "marker must be one normal absolute literal pathname; variables, symlinks and unsafe ownership require resource qualification",
        ));
    }
    let mut exempt_paths = BTreeSet::new();
    for condition in &rewrites[3..rewrites.len() - 1] {
        let [subject, pattern] = args(source, condition.id) else {
            return Err(fail(
                condition.id,
                "path exceptions need one exact negative URI pattern without flags",
            ));
        };
        if name(source, condition) != "rewritecond" || subject != "%{REQUEST_URI}" {
            return Err(fail(
                condition.id,
                "unknown conditions cannot become read-only path exemptions",
            ));
        }
        let parsed=exemptions(pattern).ok_or_else(||fail(condition.id,"only complete anchored literal paths, whole lowercase-hex36 segments and finite whole-segment alternatives are supported"))?;
        for path in parsed {
            if !exempt_paths.insert(path) || exempt_paths.len() > 32 {
                return Err(fail(
                    condition.id,
                    "duplicate or excessive path exceptions are not inferred",
                ));
            }
        }
    }
    let errors = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "errordocument")
        .collect::<Vec<_>>();
    let [error] = errors.as_slice() else {
        return Err(fail(
            scope,
            "require exactly one site-owned inline 503 ErrorDocument; other custom errors remain gated",
        ));
    };
    let [status, body] = args(source, error.id) else {
        return Err(fail(
            error.id,
            "inline ErrorDocument needs one literal body",
        ));
    };
    if error.parent != Some(scope)
        || error.block
        || status != "503"
        || body.is_empty()
        || body.len() > 16384
        || !body
            .bytes()
            .all(|b| (b == b' ' || b.is_ascii_graphic()) && !matches!(b, b'%' | b'$' | b'\\'))
        || body.starts_with('/')
        || body.eq_ignore_ascii_case("default")
        || body.contains("://")
    {
        return Err(fail(
            error.id,
            "only a bounded printable ASCII inline 503 body is supported; URLs, local routes and default bodies remain gated",
        ));
    }
    let mut rules = rewrites.iter().map(|r| r.id).collect::<BTreeSet<_>>();
    rules.insert(error.id);
    Ok(Some(Plan {
        rules,
        error_rule: error.id,
        guard: config::ReadOnly {
            marker: marker_path.into(),
            exempt_paths: exempt_paths.into_iter().collect(),
        },
        page: config::LocalError {
            status: 503,
            content_type: "text/html; charset=iso-8859-1".to_owned(),
            body: body.clone(),
        },
    }))
}
