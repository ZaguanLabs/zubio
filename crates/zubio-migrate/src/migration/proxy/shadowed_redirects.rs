//! Finite capture redirects proven unreachable in Apache's merged alias list.
use super::{Issue, Selection, args, issue, name, redirects, rule};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) const POLICY: &str = "zubio_shadowed_redirect_v1";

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
    if policy != POLICY || source.source_kind != SourceKind::Apache || ids.len() > 4096 {
        return Err(fail());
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
