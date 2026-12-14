//! Explicit captured MIME fallback; never infer filters, handlers or file access.
use super::{Issue, args, issue, name, parent_name, rule, scalar};
use crate::{
    config,
    discovery::{Report, SourceKind},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) struct Plan {
    pub name: String,
    pub types: Arc<BTreeMap<String, String>>,
    pub rules: BTreeSet<usize>,
}
pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    root_http: bool,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = policy else {
        return Ok(None);
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if !matches!(
        policy,
        "zubio_proxy_mime_v1" | "zubio_proxy_mime_v2" | "zubio_web_admin_mime_v1"
    ) || source.source_kind != SourceKind::Apache
        || !root_http
    {
        return Err(fail(
            "E_PROXY_MIME_CONTRACT",
            "MIME fallback requires Apache zubio_proxy_mime_v1 and one unchanged-root HTTP proxy without file/PHP/upgrade/redirect phases",
        ));
    }
    let rows = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| matches!(name(source, r).as_str(), "typesconfig" | "addtype"))
        .collect::<Vec<_>>();
    if rows.iter().any(|r| {
        r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    }) {
        return Err(fail(
            "E_PROXY_MIME_SCOPE",
            "MIME fallback requires complete literal server/vhost declarations; URL/filesystem/conditional or malformed MIME declarations stay blocked",
        ));
    }
    let types_rule = scalar(source, scope, ids, "typesconfig", &[None])?
        .filter(|r| matches!(args(source, r.id), [_]))
        .ok_or_else(|| {
            fail(
                "E_PROXY_MIME_SOURCE",
                "require one explicit global captured TypesConfig table",
            )
        })?;
    let data = source.mime_data.get(&types_rule.id).ok_or_else(|| {
        fail(
            "E_PROXY_MIME_SOURCE",
            "TypesConfig content was not captured",
        )
    })?;
    if rows
        .iter()
        .any(|r| name(source, r) == "typesconfig" && r.id != types_rule.id)
    {
        return Err(fail(
            "E_PROXY_MIME_SCOPE",
            "site-local or competing MIME tables require separate qualification",
        ));
    }
    let mut types = BTreeMap::new();
    for row in data.0.lines() {
        let row = row.trim_ascii();
        if row.len() > 4096
            || row.ends_with('\\')
            || (!row.starts_with('#') && row.contains(['#', '\\', '\'', '"']))
        {
            return Err(fail(
                "E_PROXY_MIME_DATA",
                "MIME data needs bounded literal unquoted lines and whole-line comments without continuations",
            ));
        }
        if row.starts_with('#') || row.is_empty() {
            continue;
        }
        let mut words = row.split_ascii_whitespace();
        let kind = words
            .next()
            .ok_or_else(|| fail("E_PROXY_MIME_DATA", "missing media type"))?;
        if !config::valid_proxy_mime_type(kind) {
            return Err(fail(
                "E_PROXY_MIME_DATA",
                "MIME fallback supports only bounded plain media types without parameters or wildcards",
            ));
        }
        for ext in words {
            let ext = ext.to_ascii_lowercase();
            if !config::valid_proxy_mime_extension(&ext) {
                return Err(fail(
                    "E_PROXY_MIME_DATA",
                    "MIME extension is not a bounded literal token",
                ));
            }
            types.insert(ext, kind.to_owned());
            if types.len() > 4096 {
                return Err(fail(
                    "E_PROXY_MIME_BUDGET",
                    "MIME table exceeds 4096 extensions",
                ));
            }
        }
    }
    for level in [None, Some(scope)] {
        let mut local = rows
            .iter()
            .copied()
            .filter(|r| r.parent == level && name(source, r) == "addtype")
            .collect::<Vec<_>>();
        local.sort_by_key(|r| r.id);
        for r in local {
            let a = args(source, r.id);
            if !(2..=33).contains(&a.len()) || !config::valid_proxy_mime_type(&a[0]) {
                return Err(fail(
                    "E_PROXY_MIME_DATA",
                    "AddType requires a plain media type and 1..32 literal extensions",
                ));
            }
            for ext in &a[1..] {
                let ext = ext.strip_prefix('.').unwrap_or(ext).to_ascii_lowercase();
                if !config::valid_proxy_mime_extension(&ext) {
                    return Err(fail(
                        "E_PROXY_MIME_DATA",
                        "AddType extensions need bounded plain tokens with at most one optional leading dot",
                    ));
                }
                types.insert(ext, a[0].to_ascii_lowercase());
                if types.len() > 4096 {
                    return Err(fail(
                        "E_PROXY_MIME_BUDGET",
                        "merged MIME table exceeds 4096 extensions",
                    ));
                }
            }
        }
    }
    let bytes = serde_json::to_vec(&types)
        .map_err(|_| fail("E_PROXY_MIME_DATA", "could not bind MIME table"))?;
    Ok(Some(Plan {
        name: super::super::hash(&bytes),
        types: Arc::new(types),
        rules: rows.iter().map(|r| r.id).collect(),
    }))
}
