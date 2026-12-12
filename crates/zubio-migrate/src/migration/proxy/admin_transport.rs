//! Explicit transport replacement for the closed native web-admin namespace.
use super::{Issue, Selection, args, issue, name, rule};
use crate::{config, discovery::Report};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const POLICY: &str = "zubio_web_admin_transport_v1";
pub(super) struct Plan {
    pub rules: BTreeSet<usize>,
    pub keepalive_rules: BTreeSet<usize>,
    pub requests: u32,
    pub proxy_seconds: u32,
    idle_seconds: u32,
    general_seconds: u32,
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = selection.proxy_transport_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_ADMIN_TRANSPORT_SCOPE", reason);
    if policy != POLICY || !super::qualified_admin_namespace(source, scope, ids, selection) {
        return Err(fail(
            scope,
            "transport replacement requires the complete explicit native web-administration namespace",
        ));
    }
    let names = [
        "keepalive",
        "keepalivetimeout",
        "maxkeepaliverequests",
        "timeout",
        "proxytimeout",
    ];
    let mut values = BTreeMap::new();
    let mut rules = BTreeSet::new();
    let mut keepalive_rules = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let n = name(source, r);
        if !names.contains(&n.as_str()) {
            continue;
        }
        // This contract intentionally requires complete vhost-local settings.
        // Inherited, conditional, duplicate and URL-scoped values remain gated.
        let [value] = args(source, r.id) else {
            return Err(fail(
                r.id,
                "transport settings require a single literal operand",
            ));
        };
        if r.block
            || r.parent != Some(scope)
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || values.contains_key(&n)
        {
            return Err(fail(
                r.id,
                "transport settings must be unique ordinary vhost-local declarations",
            ));
        }
        let number = if n == "keepalive" {
            if !value.eq_ignore_ascii_case("on") {
                return Err(fail(
                    r.id,
                    "this contract retains explicit KeepAlive On only",
                ));
            }
            1
        } else {
            let max = if n == "maxkeepaliverequests" {
                1_000_000
            } else {
                86_400
            };
            if value.is_empty() || value.len() > 7 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(fail(
                    r.id,
                    "transport settings require bounded whole seconds or a finite request count",
                ));
            }
            value
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=max).contains(n))
                .ok_or_else(|| {
                    fail(
                        r.id,
                        "zero, unlimited or oversized transport settings cannot qualify",
                    )
                })?
        };
        values.insert(n.clone(), number);
        rules.insert(r.id);
        if n == "maxkeepaliverequests" {
            keepalive_rules.insert(r.id);
        }
    }
    if values.len() != names.len() {
        return Err(fail(
            scope,
            "transport replacement requires all five explicit finite source settings",
        ));
    }
    Ok(Some(Plan {
        rules,
        keepalive_rules,
        requests: values["maxkeepaliverequests"],
        proxy_seconds: values["proxytimeout"],
        idle_seconds: values["keepalivetimeout"],
        general_seconds: values["timeout"],
    }))
}

impl Plan {
    pub(super) fn validate(&self, scope: usize, limits: &config::Limits) -> Result<(), Issue> {
        if limits.idle_timeout_seconds > self.idle_seconds.min(60)
            || limits.header_timeout_seconds > self.general_seconds.min(60)
            || limits.progress_timeout_seconds > self.general_seconds.min(60)
        {
            return Err(issue(
                scope,
                Some(scope),
                "E_ADMIN_TRANSPORT_BUDGET",
                "native frontend header, progress and idle timers must be at most 60 seconds and no longer than the corresponding source timers",
            ));
        }
        Ok(())
    }
}
