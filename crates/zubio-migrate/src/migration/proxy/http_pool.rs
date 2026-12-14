//! Literal worker settings on fixed private numeric HTTP/WS mappings.
use super::{Issue, Selection, args, issue, name, paths, rule};
use crate::{
    config,
    discovery::{Report, SourceKind},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const POLICY: &str = "zubio_literal_http_pool_v1";
pub(super) const V2_POLICY: &str = "zubio_literal_http_pool_v2";

#[derive(Clone, Debug)]
pub(crate) struct RulePoolOptions {
    pub pool: config::Pool,
    pub nocanon: bool,
    pub upgrade_websocket: bool,
}

pub(crate) struct Proof {
    pub rules: BTreeMap<usize, RulePoolOptions>,
    pub v2: bool,
}

pub(super) fn qualify(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Proof>, Issue> {
    let Some(policy) = selection.proxy_pool_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_HTTP_POOL_SCOPE", reason);
    let v2 = policy == V2_POLICY;
    if !(policy == POLICY || v2)
        || source.source_kind != SourceKind::Apache
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
        || selection.balancer_policy.is_some()
        || selection.web_admin_policy.is_some()
        || selection.denial_policy.is_some()
        || (!v2
            && (selection.files.is_some()
                || selection.php.is_some()
                || selection.websocket_policy.is_some()))
    {
        return Err(fail(
            scope,
            "literal HTTP pool conversion requires Apache-only zubio_literal_http_pool_v1 and one fixed root proxy without file/PHP, balancing or upgrades",
        ));
    }
    let passes: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "proxypass" && r.parent == Some(scope))
        .filter(|r| !matches!(args(source, r.id), [_, target] if target == "!"))
        .collect();
    if passes.is_empty()
        || (!v2 && passes.len() != 1)
        || passes.len() > 32
        || ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .any(|r| r.block && name(source, r) == "proxy")
    {
        return Err(fail(
            scope,
            "multiple mappings and worker sharing require separate pool-policy qualification",
        ));
    }
    let mut rules = BTreeMap::new();
    let mut any_meaningful = false;
    for pass in passes {
        let a = args(source, pass.id);
        let valid_target = if v2 {
            a.len() >= 2
                && a.len() <= 8
                && config::valid_redirect_prefix(&a[0])
                && paths::target(&a[1]).is_some()
        } else {
            (3..=6).contains(&a.len())
                && a[0] == "/"
                && paths::target(&a[1])
                    .is_some_and(|(_, _, path, websocket)| path == "/" && !websocket)
        };
        if pass.block
            || pass.parent != Some(scope)
            || !matches!(pass.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !valid_target
        {
            return Err(fail(
                pass.id,
                "require one ordinary root-to-root numeric private HTTP ProxyPass and no explicit worker definitions",
            ));
        }
        if a.len() == 2 {
            continue;
        }
        let mut pool = config::Pool::default();
        let mut seen = BTreeSet::new();
        let mut meaningful = false;
        let mut nocanon = false;
        let mut upgrade_websocket = false;
        for option in &a[2..] {
            if v2 && option.eq_ignore_ascii_case("nocanon") {
                if !seen.insert("nocanon".to_owned()) {
                    return Err(fail(pass.id, "duplicate worker settings are not inferred"));
                }
                nocanon = true;
                meaningful = true;
                continue;
            }
            let (key, value) = option
                .split_once('=')
                .ok_or_else(|| fail(pass.id, "pool options need literal key=value operands"))?;
            let key = key.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                return Err(fail(pass.id, "duplicate worker settings are not inferred"));
            }
            match key.as_str() {
                "disablereuse" if value.eq_ignore_ascii_case("on") => {
                    pool.reuse = false;
                    pool.idle_connections = 0;
                }
                "disablereuse" if value.eq_ignore_ascii_case("off") => {}
                "connectiontimeout" | "timeout" => {
                    meaningful = true;
                    let seconds = value
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (1..=86400).contains(n))
                        .filter(|_| {
                            !value.is_empty()
                                && value.len() <= 5
                                && value.bytes().all(|b| b.is_ascii_digit())
                        })
                        .ok_or_else(|| {
                            fail(
                                pass.id,
                                "timeouts require finite whole seconds in 1..86400; units, fractions and unlimited values remain blocked",
                            )
                        })?;
                    if key == "connectiontimeout" {
                        pool.connect_timeout_seconds = seconds;
                    } else {
                        pool.response_timeout_seconds = Some(seconds);
                    }
                }
                // Apache documents this switch as active only for AJP/FastCGI.
                // No body buffering or flush transformation is introduced for HTTP.
                "flushpackets"
                    if value.eq_ignore_ascii_case("on") || value.eq_ignore_ascii_case("off") =>
                {
                    meaningful = true;
                }
                "retry" if v2 && value == "0" => {
                    meaningful = true;
                }
                "keepalive"
                    if v2
                        && (value.eq_ignore_ascii_case("on")
                            || value.eq_ignore_ascii_case("off")) =>
                {
                    meaningful = true;
                }
                "upgrade" if v2 && value.eq_ignore_ascii_case("websocket") => {
                    upgrade_websocket = true;
                    meaningful = true;
                }
                _ => {
                    return Err(fail(
                        pass.id,
                        "unknown pool options, alternate protocols and routing/canonicalization flags remain blocked",
                    ));
                }
            }
        }
        if !v2 && !meaningful {
            return Err(fail(
                pass.id,
                "the extra contract requires explicit timeouts or a reviewed HTTP-inactive flush option",
            ));
        }
        if meaningful {
            any_meaningful = true;
            rules.insert(
                pass.id,
                RulePoolOptions {
                    pool,
                    nocanon,
                    upgrade_websocket,
                },
            );
        }
    }
    if !any_meaningful {
        return Err(fail(
            scope,
            "the extra contract requires explicit timeouts or a reviewed HTTP-inactive flush option",
        ));
    }
    Ok(Some(Proof { rules, v2 }))
}

pub(super) fn project(source: &mut Report, proof: &Proof) {
    // Preserve the original public source report. Only the private planning copy
    // uses the old two/three-operand shape; the proven pool is attached later.
    for (&rule_id, opts) in &proof.rules {
        let captured = &mut source.captured[rule_id - 1];
        captured.arguments.truncate(2);
        if !opts.pool.reuse {
            captured.arguments.push("disablereuse=on".to_owned());
        }
    }
}
