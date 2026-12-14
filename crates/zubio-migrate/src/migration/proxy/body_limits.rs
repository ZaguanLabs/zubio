//! Explicit finite, site-wide body admission; never infer an Apache default.
use super::{Issue, args, issue, name, parent_name, rule};
use crate::discovery::{Report, Rule, SourceKind};
use std::collections::BTreeSet;

pub(super) struct Plan {
    pub bytes: u64,
    pub rules: BTreeSet<usize>,
}

fn bytes(source: &Report, r: &Rule) -> Option<u64> {
    let [text] = args(source, r.id) else {
        return None;
    };
    if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|n| i64::try_from(*n).is_ok())
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    source.source_kind == SourceKind::Apache
        && !r.block
        && matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        && name(source, r) == "limitrequestbody"
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
        && bytes(source, r).is_some()
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    site_body_bytes: Option<u64>,
) -> Result<Option<Plan>, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let declarations = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "limitrequestbody")
        .collect::<Vec<_>>();
    let Some(policy) = policy else {
        if !declarations.is_empty() {
            return Err(fail(
                "E_BODY_LIMIT_CONTRACT",
                "source request-body limits require an explicit native body admission contract",
            ));
        }
        if site_body_bytes.is_some() {
            return Err(fail(
                "E_BODY_LIMIT_CONTRACT",
                "site_body_bytes requires explicit body_policy = zubio_body_limit_cap_v1",
            ));
        }
        return Ok(None);
    };
    let cap_unlimited = policy == "zubio_body_limit_cap_v1";
    if !(policy == "zubio_body_limit_v1" || cap_unlimited)
        || source.source_kind != SourceKind::Apache
    {
        return Err(fail(
            "E_BODY_LIMIT_CONTRACT",
            "body conversion requires the explicit Apache-only zubio_body_limit_v1 contract",
        ));
    }
    if !cap_unlimited && site_body_bytes.is_some() {
        return Err(fail(
            "E_BODY_LIMIT_CONTRACT",
            "site_body_bytes is only permitted with zubio_body_limit_cap_v1",
        ));
    }
    if declarations.is_empty() || declarations.iter().any(|r| !supports(source, r)) {
        return Err(fail(
            "E_BODY_LIMIT_SCOPE",
            "body conversion requires literal server/vhost limits without directory, file, URL, conditional or malformed body-limit declarations",
        ));
    }
    // Apache stores this scalar at parse time: last occurrence within a scope
    // wins, then the selected vhost replaces the main-server value.
    let selected = declarations
        .iter()
        .copied()
        .filter(|r| r.parent == Some(scope))
        .max_by_key(|r| r.id)
        .or_else(|| {
            declarations
                .iter()
                .copied()
                .filter(|r| r.parent.is_none())
                .max_by_key(|r| r.id)
        })
        .ok_or_else(|| {
            fail(
                "E_BODY_LIMIT_SCOPE",
                "require an explicit effective source body limit",
            )
        })?;
    let source_bytes = bytes(source, selected).ok_or_else(|| {
        fail(
            "E_BODY_LIMIT_SCOPE",
            "require an explicit effective source body limit",
        )
    })?;
    let bytes = if source_bytes == 0 && cap_unlimited {
        site_body_bytes
            .filter(|n| *n > 0 && i64::try_from(*n).is_ok())
            .ok_or_else(|| {
                fail(
                    "E_BODY_LIMIT_UNLIMITED",
                    "zubio_body_limit_cap_v1 requires an explicit finite positive site_body_bytes replacement for LimitRequestBody 0",
                )
            })?
    } else if source_bytes == 0 {
        return Err(fail(
            "E_BODY_LIMIT_UNLIMITED",
            "an effective unlimited source body cannot be represented by finite native admission; choose and qualify an explicit source limit first",
        ));
    } else if cap_unlimited {
        return Err(fail(
            "E_BODY_LIMIT_CONTRACT",
            "zubio_body_limit_cap_v1 is only for LimitRequestBody 0; use zubio_body_limit_v1 for finite source limits",
        ));
    } else {
        source_bytes
    };
    Ok(Some(Plan {
        bytes,
        rules: declarations.iter().map(|r| r.id).collect(),
    }))
}
