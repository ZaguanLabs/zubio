//! A finite later regex alias cannot win before an ordinary whole-root proxy.
use super::{Issue, Selection, args, issue, name, paths, redirects, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_shadowed_proxy_v1";
pub(super) const REDIRECT_POLICY: &str = "zubio_shadowed_proxy_redirect_v1";

pub(super) fn supported_policy(value: &str) -> bool {
    matches!(value, POLICY | REDIRECT_POLICY)
}

pub(super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_PROXY_SHADOW_SCOPE",
            "require one ordinary unchanged root HTTP ProxyPass before 1..32 site-local finite whole-path ProxyPassMatch captures with literal private HTTP bases and optional nocanon; competing handlers, earlier/global captures, interpolation and worker options remain blocked",
        )
    };
    let Some(policy) = selection.proxy_shadow_policy.as_deref() else {
        return Err(fail());
    };
    if source.source_kind != SourceKind::Apache
        || !supported_policy(policy)
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
        || selection.files.is_some()
        || selection.php.is_some()
        || selection.balancer_policy.is_some()
        || selection.websocket_policy.is_some()
        || selection.redirect_rewrite_policy.is_some()
        || ids.len() > 4096
    {
        return Err(fail());
    }
    let projected = super::url_route_ids(source, scope, ids, selection).ok_or_else(fail)?;
    let ids = projected.as_ref();
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        name(source, r).starts_with("rewrite")
            || matches!(
                name(source, r).as_str(),
                "proxy" | "location" | "locationmatch"
            )
    }) {
        return Err(fail());
    }
    let roots: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "proxypass")
        .collect();
    let [root] = roots.as_slice() else {
        return Err(fail());
    };
    if root.parent != Some(scope)
        || root.block
        || !paths::supports(source, root)
        || args(source, root.id).first().is_none_or(|path| path != "/")
    {
        return Err(fail());
    }
    let mut shadowed = BTreeSet::new();
    if policy == REDIRECT_POLICY {
        // In Apache 2.4, mod_proxy (APR_HOOK_FIRST) translates ProxyPass / before
        // mod_alias (APR_HOOK_MIDDLE) evaluates Redirect/RedirectMatch in the same vhost.
        for r in ids.iter().filter_map(|id| rule(source, *id)) {
            let n = name(source, r);
            if !matches!(
                n.as_str(),
                "redirect" | "redirectpermanent" | "redirecttemp" | "redirectmatch"
            ) {
                continue;
            }
            if r.block
                || r.parent != Some(scope)
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
                || shadowed.len() == 32
            {
                return Err(fail());
            }
            let a = args(source, r.id);
            let ok = if n == "redirectmatch" {
                matches!(a, [status, pattern, target]
                    if matches!(status.to_ascii_lowercase().as_str(), "permanent" | "301")
                        && pattern == "^/(.*)$"
                        && target.strip_suffix("$1").is_some_and(|base| {
                            base.ends_with('/')
                                && !base.contains(['$', '?', '#'])
                                && crate::config::redirect_append_target(base)
                        }))
            } else {
                redirects::apache_target(source, r).is_some()
            };
            if !ok {
                return Err(fail());
            }
            shadowed.insert(r.id);
        }
    } else {
        for r in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| name(source, r) == "proxypassmatch")
        {
            let a = args(source, r.id);
            if r.block
                || r.parent != Some(scope)
                || r.id <= root.id
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
                || shadowed.len() == 32
                || !(2..=3).contains(&a.len())
                || !matches!(a[0].as_str(), "/(.*)" | "^/(.*)" | "^/(.*)$")
                || a.len() == 3 && !a[2].eq_ignore_ascii_case("nocanon")
            {
                return Err(fail());
            }
            let base = a[1]
                .strip_suffix("$1")
                .filter(|base| base.ends_with('/') && !base.contains(['$', '%']))
                .ok_or_else(fail)?;
            if paths::target(base).is_none_or(|(_, _, _, websocket)| websocket) {
                return Err(fail());
            }
            shadowed.insert(r.id);
        }
    }
    if shadowed.is_empty() {
        return Err(fail());
    }
    let active: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !shadowed.contains(id))
        .collect();
    let plans = paths::plan(
        source,
        scope,
        &active,
        None,
        None,
        selection.proxy_reverse_policy.as_deref(),
    )
    .map_err(|_| fail())?;
    if !matches!(plans.as_slice(),[p] if p.unchanged_root_http())
        || !redirects::plan(source, scope, &active).is_ok_and(|p| p.is_empty())
    {
        return Err(fail());
    }
    Ok(shadowed)
}
