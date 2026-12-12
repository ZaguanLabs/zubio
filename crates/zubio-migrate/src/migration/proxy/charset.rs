//! Literal server/vhost default charset; MIME fallback is a separate boundary.
use super::{Issue, args, issue, name, parent_name, rule};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
};
use std::collections::BTreeSet;

pub(super) struct Plan {
    pub label: Option<String>,
    pub rules: BTreeSet<usize>,
}
fn literal(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && name(source, r) == "adddefaultcharset"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && matches!(args(source,r.id),[v] if config::valid_charset(v))
}
pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    // Off already has a separately qualified static conversion.
    literal(source, r) && !args(source, r.id)[0].eq_ignore_ascii_case("off")
}
pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    root_http: bool,
) -> Result<Option<Plan>, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let rows = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "adddefaultcharset")
        .collect::<Vec<_>>();
    let Some(policy) = policy else {
        return if rows.iter().any(|r| supports(source, r)) {
            Err(fail(
                "E_PROXY_CHARSET_CONTRACT",
                "active source default charset requires an explicit qualified native contract",
            ))
        } else {
            Ok(None)
        };
    };
    if policy != "zubio_proxy_charset_v1" || source.source_kind != SourceKind::Apache || !root_http
    {
        return Err(fail(
            "E_PROXY_CHARSET_CONTRACT",
            "charset conversion requires Apache zubio_proxy_charset_v1 and one fixed root HTTP proxy without file/PHP/upgrade/redirect phases",
        ));
    }
    if rows.is_empty() || rows.iter().any(|r| !literal(source, r)) {
        return Err(fail(
            "E_PROXY_CHARSET_SCOPE",
            "require explicit literal server/vhost charset declarations; narrower, conditional and malformed declarations remain blocked",
        ));
    }
    let effective = rows
        .iter()
        .copied()
        .filter(|r| r.parent == Some(scope))
        .max_by_key(|r| r.id)
        .or_else(|| {
            rows.iter()
                .copied()
                .filter(|r| r.parent.is_none())
                .max_by_key(|r| r.id)
        })
        .ok_or_else(|| {
            fail(
                "E_PROXY_CHARSET_SCOPE",
                "effective source charset is missing",
            )
        })?;
    let value = &args(source, effective.id)[0];
    let label = if value.eq_ignore_ascii_case("off") {
        None
    } else if value.eq_ignore_ascii_case("on") {
        Some("iso-8859-1".into())
    } else {
        Some(value.clone())
    };
    Ok(Some(Plan {
        label,
        rules: rows.iter().map(|r| r.id).collect(),
    }))
}
