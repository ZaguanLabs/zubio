//! Preserve disabled CGI as source denial, without installing an interpreter.
use super::{Issue, StaticDeployment, args, directory, issue, name, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(in crate::migration::proxy) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: &StaticDeployment,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = deployment.cgi_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if source.source_kind != SourceKind::Apache
        || policy != "zubio_disabled_static_cgi_v1"
        || deployment.access_policy.is_some()
        || deployment.alias_policy.is_some()
        || !deployment.aliases.is_empty()
        || deployment.markdown_policy.is_some()
    {
        return Err(fail(
            "E_STATIC_CGI_CONTRACT",
            "require Apache-only zubio_disabled_static_cgi_v1 for one static namespace without access-file, alias or Markdown conversion",
        ));
    }
    let rows: Vec<_> = ids.iter().filter_map(|id| rule(source, *id)).collect();
    let root: Vec<_> = rows
        .iter()
        .copied()
        .filter(|r| directory(source, r) && args(source, r.id) == ["/"])
        .collect();
    if root.len()!=1 || ["options","allowoverride","allowoverridelist"].iter().any(|key| {
        let entries: Vec<_> = rows.iter().copied().filter(|r| r.parent==Some(root[0].id) && name(source,r)==*key).collect();
        entries.len()!=1 || entries[0].block || !matches!(entries[0].code,"R_BEHAVIOR"|"E_UNSUPPORTED") || !matches!(args(source,entries[0].id),[value] if value.eq_ignore_ascii_case("none"))
    }) || rows.iter().any(|r| {
        let key=name(source,r);
        key=="directorymatch" || key=="directory" && !directory(source,r)
            || matches!(key.as_str(),"options"|"allowoverride"|"allowoverridelist") && (r.block || !matches!(r.code,"R_BEHAVIOR"|"E_UNSUPPORTED") || !matches!(args(source,r.id),[value] if value.eq_ignore_ascii_case("none")))
    }) {
        return Err(fail("E_STATIC_CGI_SCOPE", "require one literal Directory / with explicit Options None, AllowOverride None and AllowOverrideList None; all remaining option/override declarations must stay disabled and unknown directory walks retain their gate"));
    }
    let declarations: Vec<_> = rows
        .into_iter()
        .filter(|r| name(source, r) == "addhandler")
        .collect();
    if declarations.is_empty() || declarations.len()>32 || declarations.iter().any(|r| {
        let a=args(source,r.id);
        r.block || !(r.parent.is_none() || r.parent==Some(scope)) || !matches!(r.code,"R_BEHAVIOR"|"E_UNSUPPORTED") || !matches!(a,[handler,ext] if handler == "cgi-script" && ext.trim_start_matches('.').eq_ignore_ascii_case("cgi") && !ext.starts_with(".."))
    }) {
        return Err(fail("E_STATIC_CGI_SOURCE", "require 1..32 exact ordinary global/vhost AddHandler cgi-script cgi declarations; other extensions, scopes and handler edits are not removed"));
    }
    Ok(declarations.into_iter().map(|r| r.id).collect())
}
