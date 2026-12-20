//! Finite capture redirects proven unreachable in Apache's merged alias list.
use super::{Issue, Selection, args, issue, name, redirects, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_shadowed_redirect_v1";
pub(super) const HTTPS_REWRITE_POLICY: &str = "zubio_shadowed_https_rewrite_v1";
pub(super) const ALIAS_BY_REWRITE_POLICY: &str = "zubio_shadowed_alias_by_rewrite_v1";

pub(super) fn supported_policy(value: &str) -> bool {
    matches!(
        value,
        POLICY | HTTPS_REWRITE_POLICY | ALIAS_BY_REWRITE_POLICY
    )
}

pub(super) fn rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = selection.redirect_shadow_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_REDIRECT_SHADOW_SCOPE",
            "require one ordinary literal root Redirect before 1..32 permanent ^/(.*)$ capture redirects in Apache vhost-before-global order; unknown patterns, targets, scopes and competing rules remain blocked",
        )
    };
    if !supported_policy(policy) || source.source_kind != SourceKind::Apache || ids.len() > 4096 {
        return Err(fail());
    }
    if policy == HTTPS_REWRITE_POLICY {
        // Matches:
        //   RewriteEngine On
        //   RewriteCond %{HTTPS} off
        //   RewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]
        //   RewriteCond %{SERVER_NAME} =<host>
        //   RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
        let nodes: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| {
                matches!(
                    name(source, r).as_str(),
                    "rewriteengine"
                        | "rewritecond"
                        | "rewriterule"
                        | "rewriteoptions"
                        | "rewritemap"
                        | "rewritebase"
                )
            })
            .collect();
        if nodes.len() != 5
            || nodes.iter().any(|r| {
                r.block || r.parent != Some(scope) || !super::https_redirects::supports(source, r)
            })
        {
            return Err(fail());
        }
        let first_ok = name(source, nodes[0]) == "rewriteengine"
            && name(source, nodes[1]) == "rewritecond"
            && args(source, nodes[1].id) == ["%{HTTPS}", "off"]
            && name(source, nodes[2]) == "rewriterule"
            && matches!(args(source, nodes[2].id), [p, t, f]
                if p == "(.*)" && t == "https://%{SERVER_NAME}$1"
                    && (f.eq_ignore_ascii_case("[R,L]") || f.eq_ignore_ascii_case("[L,R]")));
        let trailing_ok = name(source, nodes[3]) == "rewritecond"
            && matches!(args(source, nodes[3].id), [field, pat]
                if field == "%{SERVER_NAME}" && pat.starts_with('='))
            && name(source, nodes[4]) == "rewriterule"
            && matches!(args(source, nodes[4].id), [p, t, f]
                if p == "^" && t == "https://%{SERVER_NAME}%{REQUEST_URI}"
                    && f.eq_ignore_ascii_case("[END,NE,R=permanent]"));
        if !first_ok || !trailing_ok {
            return Err(fail());
        }
        return Ok([nodes[3].id, nodes[4].id].into_iter().collect());
    }
    if policy == ALIAS_BY_REWRITE_POLICY {
        // mod_rewrite (APR_HOOK_FIRST) runs before mod_alias Redirect/RedirectMatch (APR_HOOK_MIDDLE).
        // When an unconditional whole-root SERVER_NAME HTTPS rewrite wins, later site-local
        // Redirect / RedirectMatch directives in the same vhost are unreachable.
        let mut shadowed = BTreeSet::new();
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
            let valid = match (n.as_str(), a) {
                ("redirect", [status, path, target]) => {
                    matches!(
                        status.to_ascii_lowercase().as_str(),
                        "permanent" | "301" | "302" | "308"
                    ) && path == "/"
                        && target.starts_with("https://")
                        && !target.contains(['$', '?', '#'])
                }
                ("redirectpermanent", [path, target]) => {
                    path == "/"
                        && target.starts_with("https://")
                        && !target.contains(['$', '?', '#'])
                }
                ("redirectmatch", [status, pat, target]) => {
                    matches!(status.to_ascii_lowercase().as_str(), "permanent" | "301")
                        && pat == "^/(.*)$"
                        && target.strip_suffix("$1").is_some_and(|base| {
                            base.starts_with("https://")
                                && base.ends_with('/')
                                && !base.contains(['$', '?', '#'])
                        })
                }
                _ => false,
            };
            if !valid {
                return Err(fail());
            }
            shadowed.insert(r.id);
        }
        if shadowed.is_empty() {
            return Err(fail());
        }
        return Ok(shadowed);
    }
    let mut root = None;
    let mut captures = Vec::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let n = name(source, r);
        if !matches!(
            n.as_str(),
            "redirect" | "redirectpermanent" | "redirecttemp" | "redirectmatch"
        ) {
            continue;
        }
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || r.parent == Some(scope))
        {
            return Err(fail());
        }
        // Apache prepends the vhost redirect array to the global array. Rule
        // occurrence IDs preserve parse/include order only within each array.
        let order = (u8::from(r.parent.is_none()), r.id);
        if n == "redirectmatch" {
            let a = args(source, r.id);
            if captures.len() == 32
                || !matches!(a,[status,pattern,target]
                if matches!(status.as_str(),"permanent"|"301") && pattern=="^/(.*)$"
                        && target.strip_suffix("$1").is_some_and(|base| base.ends_with('/') && !base.contains(['$','?','#']) && crate::config::redirect_append_target(base)))
            {
                return Err(fail());
            }
            captures.push((order, r.id));
        } else if !matches!(redirects::apache_target(source, r), Some((_, "/", _)))
            || root.replace(order).is_some()
        {
            return Err(fail());
        }
    }
    let root = root.ok_or_else(fail)?;
    if captures.is_empty() || captures.iter().any(|(order, _)| *order <= root) {
        return Err(fail());
    }
    Ok(captures.into_iter().map(|(_, id)| id).collect())
}
