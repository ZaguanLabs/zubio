//! Presence-based Apache transport flags, never arbitrary application environment.
use super::{Issue, args, issue, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

pub(super) struct Plan {
    pub rules: BTreeSet<usize>,
    pub close: bool,
}

fn flag(source: &Report, r: &Rule) -> Option<String> {
    let a = args(source, r.id);
    if !(1..=2).contains(&a.len())
        || a.get(1)
            .is_some_and(|v| !matches!(v.as_str(), "" | "0" | "1"))
    {
        return None;
    }
    let flag = a[0].to_ascii_lowercase();
    matches!(
        flag.as_str(),
        "proxy-sendcl"
            | "proxy-sendchunked"
            | "proxy-sendchunks"
            | "proxy-nokeepalive"
            | "proxy-initial-not-pooled"
            | "force-proxy-request-1.0"
    )
    .then_some(flag)
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && name(source, r) == "setenv"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && flag(source, r).is_some()
}

pub(super) const MODERN_HTTP11_POLICY: &str = "zubio_proxy_environment_modern_http11_v1";

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    root_http: bool,
) -> Result<Option<Plan>, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let declarations = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "setenv")
        .collect::<Vec<_>>();
    let Some(policy) = policy else {
        // A separately qualified FastCGI <Proxy> scope owns its own sendcl
        // declaration. Only this module's server/vhost rows require this opt-in.
        return if declarations.iter().any(|r| supports(source, r)) {
            Err(fail(
                "E_PROXY_ENV_CONTRACT",
                "source proxy environment flags require an explicit qualified native transport contract",
            ))
        } else {
            Ok(None)
        };
    };
    let modern_http11 = policy == MODERN_HTTP11_POLICY;
    if !matches!(
        policy,
        "zubio_proxy_environment_v1" | "zubio_web_admin_environment_v1" | MODERN_HTTP11_POLICY
    ) || source.source_kind != SourceKind::Apache
        || !root_http
    {
        return Err(fail(
            "E_PROXY_ENV_CONTRACT",
            "proxy environment conversion requires Apache-only zubio_proxy_environment_v1 and one fixed root HTTP proxy without file/PHP/upgrade/redirect phases",
        ));
    }
    if declarations.is_empty() || declarations.iter().any(|r| !supports(source, r)) {
        return Err(fail(
            "E_PROXY_ENV_SCOPE",
            "require complete literal server/vhost transport flags with empty, 0 or 1 values; application environment, filesystem, URL and conditional declarations remain blocked",
        ));
    }
    // APR tables compare keys without case. These flags test presence, including
    // empty strings and "0". With no qualified UnsetEnv/PassEnv/conditional edits,
    // merging server and vhost sets cannot remove a flag. Other environment edits
    // retain their own coverage gates; none is claimed by this contract.
    let flags = declarations
        .iter()
        .filter_map(|r| flag(source, r))
        .collect::<BTreeSet<_>>();
    if flags.contains("force-proxy-request-1.0") {
        let all_zero = modern_http11
            && declarations
                .iter()
                .filter(|r| flag(source, r).as_deref() == Some("force-proxy-request-1.0"))
                .all(|r| args(source, r.id).get(1).map(String::as_str) == Some("0"));
        if !all_zero {
            return Err(fail(
                "E_PROXY_ENV_HTTP10",
                "force-proxy-request-1.0 is enabled even with value 0; native upstream HTTP/1.1 cannot reproduce it",
            ));
        }
    }
    if flags.contains("proxy-sendcl")
        && !flags.contains("proxy-sendchunked")
        && !flags.contains("proxy-sendchunks")
    {
        return Err(fail(
            "E_PROXY_ENV_SPOOL",
            "proxy-sendcl without a chunked alias requires complete unknown-length request spooling; native bounded proxy streaming cannot reproduce it",
        ));
    }
    Ok(Some(Plan {
        rules: declarations.iter().map(|r| r.id).collect(),
        close: flags.contains("proxy-nokeepalive") || flags.contains("proxy-initial-not-pooled"),
    }))
}
