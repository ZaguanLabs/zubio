//! A uniform site default can cover different content handlers without guessing.
use super::{Issue, Selection, args, issue, name, parent_name, rule};
use crate::{
    config,
    discovery::{Report, SourceKind},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) struct Plan {
    pub label: Option<String>,
    pub rules: BTreeSet<usize>,
}

fn label(value: &str) -> Option<&str> {
    if value.eq_ignore_ascii_case("off") {
        None
    } else if value.eq_ignore_ascii_case("on") {
        Some("iso-8859-1")
    } else {
        Some(value)
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = selection.site_charset_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let admin = policy == "zubio_web_admin_charset_v1"
        && super::qualified_admin_namespace(source, scope, ids, selection);
    let uniform_v2 = policy == "zubio_uniform_charset_v2";
    if (!admin && !uniform_v2 && policy != "zubio_uniform_charset_v1")
        || source.source_kind != SourceKind::Apache
        || selection.proxy_charset_policy.is_some()
        || !admin && !uniform_v2 && selection.websocket_policy.is_some()
    {
        return Err(fail(
            "E_SITE_CHARSET_CONTRACT",
            "uniform charset conversion requires Apache-only zubio_uniform_charset_v1, without another charset contract or upgrade conversion",
        ));
    }
    if !admin
        && !uniform_v2
        && ids.iter().any(|id| {
            args(source, *id)
                .iter()
                .any(|v| v.starts_with("ws://") || v.starts_with("wss://"))
        })
    {
        return Err(fail(
            "E_SITE_CHARSET_SCOPE",
            "upgrade response semantics require independent charset qualification",
        ));
    }
    let mut roots = BTreeMap::new();
    let mut directories = BTreeMap::new();
    let mut rules = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "adddefaultcharset")
    {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !matches!(args(source,r.id),[v] if config::valid_charset(v))
            || rules.len() >= 128
        {
            return Err(fail(
                "E_SITE_CHARSET_SCOPE",
                "require at most 128 complete ordinary literal charset declarations",
            ));
        }
        if r.parent.is_none()
            || r.parent == Some(scope) && parent_name(source, r).as_deref() == Some("virtualhost")
        {
            if roots.insert(r.parent, r).is_some() {
                return Err(fail(
                    "E_SITE_CHARSET_SCOPE",
                    "repeated charset defaults at one scope require independent qualification",
                ));
            }
        } else {
            let directory=r.parent.and_then(|id|rule(source,id)).filter(|p|p.block && name(source,p)=="directory" && matches!(p.code,"R_BEHAVIOR"|"E_UNSUPPORTED") && (p.parent.is_none()||p.parent==Some(scope)) && matches!(args(source,p.id),[v] if Path::new(v).is_absolute() && !v.contains(['*','?','[','$','%']) && !v.chars().any(char::is_control)));
            let Some(directory) = directory else {
                return Err(fail(
                    "E_SITE_CHARSET_SCOPE",
                    "conditional, URL, regex, nested and nonliteral directory charset scopes remain unsupported",
                ));
            };
            if directories.insert(directory.id, r).is_some() {
                return Err(fail(
                    "E_SITE_CHARSET_SCOPE",
                    "repeated directory charset declarations require independent qualification",
                ));
            }
        }
        rules.insert(r.id);
    }
    let root=roots.get(&Some(scope)).or_else(||roots.get(&None)).ok_or_else(||fail("E_SITE_CHARSET_SCOPE","an explicit effective global/vhost charset is required; absent defaults cannot be inferred"))?;
    let value = label(&args(source, root.id)[0]);
    if directories
        .values()
        .any(|r| label(&args(source, r.id)[0]) != value)
    {
        return Err(fail(
            "E_SITE_CHARSET_SCOPE",
            "directory charset values must exactly match the effective site default; nonuniform response policy needs separate route conversion",
        ));
    }
    Ok(Some(Plan {
        label: value.map(str::to_owned),
        rules,
    }))
}
