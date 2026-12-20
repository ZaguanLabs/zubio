//! Explicit bounded proxy tuning, preflight, allowlist, header-limit, compression, and WS-location policies.
use super::{Issue, Selection, args, issue, name, parent_name, paths, rule};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const HEADER_LIMIT_POLICY: &str = "zubio_header_limit_v1";
pub(super) const PROXY_TUNING_POLICY: &str = "zubio_proxy_tuning_v1";
pub(super) const OPTIONS_PREFLIGHT_POLICY: &str = "zubio_options_preflight_v1";
pub(super) const PROXY_ALLOWLIST_POLICY: &str = "zubio_proxy_allowlist_v1";
pub(super) const COMPRESSION_POLICY: &str = "zubio_omit_origin_brotli_v1";
pub(super) const WS_LOCATION_POLICY: &str = "zubio_websocket_location_v1";
pub(super) const UNUSED_UPSTREAM_TLS_POLICY: &str = "zubio_unused_upstream_tls_v1";
pub(super) const LOG_URI_FLAGS_POLICY: &str = "zubio_log_uri_flags_v1";

pub(super) struct HeaderLimitPlan {
    pub bytes: u32,
    pub rules: BTreeSet<usize>,
}

pub(super) fn header_limit_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<HeaderLimitPlan>, Issue> {
    let Some(policy) = selection.header_limit_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_HEADER_LIMIT_SCOPE", reason);
    if policy != HEADER_LIMIT_POLICY || source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "header-limit conversion requires Apache-only zubio_header_limit_v1",
        ));
    }
    let mut rules = BTreeSet::new();
    let mut max_bytes: Option<u32> = None;
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "limitrequestfieldsize")
    {
        let [value] = args(source, r.id) else {
            return Err(fail(
                r.id,
                "LimitRequestFieldSize requires a single bounded byte count",
            ));
        };
        if r.block
            || !(r.parent.is_none() || r.parent == Some(scope))
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || value.is_empty()
            || value.len() > 7
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(fail(
                r.id,
                "LimitRequestFieldSize must be an ordinary global/vhost literal byte count",
            ));
        }
        let bytes = value
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=524_288).contains(n))
            .ok_or_else(|| {
                fail(
                    r.id,
                    "LimitRequestFieldSize must be within 1..=524288 bytes",
                )
            })?;
        max_bytes = Some(max_bytes.map_or(bytes, |prev| prev.max(bytes)));
        rules.insert(r.id);
    }
    let Some(bytes) = max_bytes else {
        return Err(fail(
            scope,
            "header-limit contract requires at least one LimitRequestFieldSize declaration",
        ));
    };
    Ok(Some(HeaderLimitPlan { bytes, rules }))
}

impl HeaderLimitPlan {
    pub(super) fn validate(&self, scope: usize, limits: &config::Limits) -> Result<(), Issue> {
        if limits.header_bytes < self.bytes {
            return Err(issue(
                scope,
                Some(scope),
                "E_HEADER_LIMIT_BUDGET",
                "deployment limits.header_bytes must be at least the source LimitRequestFieldSize",
            ));
        }
        Ok(())
    }
}

pub(super) struct ProxyTuningPlan {
    pub rules: BTreeSet<usize>,
    pub keepalive_rules: BTreeSet<usize>,
    pub requests: Option<u32>,
    pub proxy_seconds: Option<u32>,
}

pub(super) fn proxy_tuning_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<ProxyTuningPlan>, Issue> {
    if selection.proxy_transport_policy.as_deref() != Some(PROXY_TUNING_POLICY) {
        return Ok(None);
    }
    let fail = |id, reason| issue(scope, Some(id), "E_PROXY_TUNING_SCOPE", reason);
    if source.source_kind != SourceKind::Apache
        || selection.files.is_some()
        || selection.php.is_some()
    {
        return Err(fail(
            scope,
            "proxy tuning conversion requires an Apache native proxy site",
        ));
    }
    let allowed = [
        "timeout",
        "proxytimeout",
        "keepalive",
        "keepalivetimeout",
        "maxkeepaliverequests",
        "proxyiobuffersize",
        "proxyreceivebuffersize",
        "h2windowsize",
    ];
    let mut values: BTreeMap<String, u32> = BTreeMap::new();
    let mut rules = BTreeSet::new();
    let mut keepalive_rules = BTreeSet::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let n = name(source, r);
        if !allowed.contains(&n.as_str()) {
            continue;
        }
        let [value] = args(source, r.id) else {
            return Err(fail(
                r.id,
                "proxy tuning directives require a single literal operand",
            ));
        };
        if r.block || r.parent != Some(scope) || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(
                r.id,
                "proxy tuning directives must be ordinary vhost-local declarations",
            ));
        }
        let parsed = if n == "keepalive" {
            if !value.eq_ignore_ascii_case("on") {
                return Err(fail(r.id, "proxy tuning retains KeepAlive On only"));
            }
            1
        } else {
            let (min, max) = match n.as_str() {
                "maxkeepaliverequests" => (1, 1_000_000),
                "proxyiobuffersize" | "proxyreceivebuffersize" => (4_096, 1_048_576),
                "h2windowsize" => (16_384, 16_777_216),
                _ => (1, 86_400),
            };
            if value.is_empty() || value.len() > 8 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(fail(
                    r.id,
                    "proxy tuning directives require bounded positive integer operands",
                ));
            }
            value
                .parse::<u32>()
                .ok()
                .filter(|v| (min..=max).contains(v))
                .ok_or_else(|| {
                    fail(
                        r.id,
                        "proxy tuning operand is outside bounded native limits",
                    )
                })?
        };
        if let Some(prev) = values.insert(n.clone(), parsed)
            && prev != parsed
        {
            return Err(fail(
                r.id,
                "conflicting duplicate proxy tuning directives at one scope",
            ));
        }
        rules.insert(r.id);
        if n == "maxkeepaliverequests" {
            keepalive_rules.insert(r.id);
        }
    }
    if rules.is_empty() {
        return Err(fail(
            scope,
            "zubio_proxy_tuning_v1 requires at least one vhost-local proxy tuning directive",
        ));
    }
    Ok(Some(ProxyTuningPlan {
        rules,
        keepalive_rules,
        requests: values.get("maxkeepaliverequests").copied(),
        proxy_seconds: values.get("proxytimeout").copied(),
    }))
}

pub(super) struct OptionsPreflightPlan {
    pub rules: BTreeSet<usize>,
}

/// Recognizes 1..=2 identical vhost-local OPTIONS 200 rewrite blocks:
///   RewriteEngine On
///   RewriteCond %{REQUEST_METHOD} OPTIONS
///   RewriteRule ^(.*)$ $1 [R=200,L]
pub(super) fn options_preflight_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<OptionsPreflightPlan>, Issue> {
    let Some(policy) = selection.options_preflight_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_OPTIONS_PREFLIGHT_SCOPE", reason);
    if policy != OPTIONS_PREFLIGHT_POLICY
        || source.source_kind != SourceKind::Apache
        || selection.files.is_some()
        || selection.php.is_some()
    {
        return Err(fail(
            scope,
            "OPTIONS preflight conversion requires Apache-only zubio_options_preflight_v1 on a proxy site",
        ));
    }
    let nodes: Vec<&Rule> = ids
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
    if !matches!(nodes.len(), 3 | 6)
        || nodes.iter().any(|r| {
            r.block
                || r.parent != Some(scope)
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        })
    {
        return Err(fail(
            scope,
            "require 1..2 exact local OPTIONS 200 preflight rewrite triplets with no other rewrites",
        ));
    }
    for chunk in nodes.chunks_exact(3) {
        let engine_ok = name(source, chunk[0]) == "rewriteengine"
            && matches!(args(source, chunk[0].id), [v] if v.eq_ignore_ascii_case("on"));
        let cond_ok = name(source, chunk[1]) == "rewritecond"
            && matches!(args(source, chunk[1].id), [field, pat] if field == "%{REQUEST_METHOD}" && pat == "OPTIONS");
        let rule_ok = name(source, chunk[2]) == "rewriterule"
            && matches!(args(source, chunk[2].id), [pat, target, flags]
                if pat == "^(.*)$" && target == "$1"
                    && (flags.eq_ignore_ascii_case("[R=200,L]") || flags.eq_ignore_ascii_case("[L,R=200]")));
        if !engine_ok || !cond_ok || !rule_ok {
            return Err(fail(
                chunk[0].id,
                "OPTIONS preflight rewrite must exactly match RewriteEngine On / RewriteCond %{REQUEST_METHOD} OPTIONS / RewriteRule ^(.*)$ $1 [R=200,L]",
            ));
        }
    }
    Ok(Some(OptionsPreflightPlan {
        rules: nodes.iter().map(|r| r.id).collect(),
    }))
}

pub(super) struct ProxyAllowlistPlan {
    pub rules: BTreeSet<usize>,
    pub body_bytes: u64,
    pub body_rules: BTreeSet<usize>,
    /// Allowed prefix paths (ending with `/`) and exact paths (anchored `$`).
    pub prefixes: BTreeSet<String>,
    pub exacts: BTreeSet<String>,
}

/// Recognizes closed allowlist proxy vhosts (e.g. license API):
///   DirectorySlash Off
///   <Location /> LimitRequestBody N; KeptBodySize N </Location>
///   RewriteEngine On
///   [RewriteCond expr "%{HTTP:Content-Length} -gt N" ; RewriteRule ^ - [R=413,L]]
///   RewriteCond %{REQUEST_URI} !^/prefix/  (or !^/exact$)  (1..=8)
///   RewriteRule ^ - [R=404,L]
pub(super) fn proxy_allowlist_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<ProxyAllowlistPlan>, Issue> {
    let Some(policy) = selection.proxy_allowlist_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_PROXY_ALLOWLIST_SCOPE", reason);
    if policy != PROXY_ALLOWLIST_POLICY
        || source.source_kind != SourceKind::Apache
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
        || selection.files.is_some()
        || selection.php.is_some()
    {
        return Err(fail(
            scope,
            "proxy allowlist conversion requires Apache-only zubio_proxy_allowlist_v1 with zubio_proxy_paths_v1",
        ));
    }
    let mut rules = BTreeSet::new();
    let mut body_rules = BTreeSet::new();

    // 1. Optional/expected DirectorySlash Off in vhost
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(scope) && name(source, r) == "directoryslash")
    {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !matches!(args(source, r.id), [v] if v.eq_ignore_ascii_case("off"))
        {
            return Err(fail(r.id, "DirectorySlash must be literal Off in vhost"));
        }
        rules.insert(r.id);
    }

    // 2. Vhost-local <Location /> containing LimitRequestBody N and KeptBodySize N
    let loc_roots: Vec<&Rule> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            r.block
                && r.parent == Some(scope)
                && name(source, r) == "location"
                && args(source, r.id) == ["/"]
        })
        .collect();
    let body_bytes = if let [loc] = loc_roots.as_slice() {
        if !matches!(loc.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(loc.id, "unresolved <Location /> block"));
        }
        let mut limit_n = None;
        let mut kept_n = None;
        for child in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(loc.id))
        {
            if child.block || !matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
                return Err(fail(
                    child.id,
                    "allowlist <Location /> may only contain literal LimitRequestBody and KeptBodySize",
                ));
            }
            let [val] = args(source, child.id) else {
                return Err(fail(child.id, "expected single positive byte count"));
            };
            let n = val
                .parse::<u64>()
                .ok()
                .filter(|v| *v > 0 && i64::try_from(*v).is_ok())
                .ok_or_else(|| fail(child.id, "positive finite byte limit required"))?;
            match name(source, child).as_str() {
                "limitrequestbody" if limit_n.replace(n).is_none() => {}
                "keptbodysize" if kept_n.replace(n).is_none() => {}
                _ => {
                    return Err(fail(
                        child.id,
                        "allowlist <Location /> may only contain unique LimitRequestBody and KeptBodySize",
                    ));
                }
            }
            rules.insert(child.id);
            body_rules.insert(child.id);
        }
        let (Some(l), Some(k)) = (limit_n, kept_n) else {
            return Err(fail(
                loc.id,
                "allowlist <Location /> requires both LimitRequestBody and KeptBodySize",
            ));
        };
        if l != k {
            return Err(fail(
                loc.id,
                "LimitRequestBody and KeptBodySize must match in allowlist <Location />",
            ));
        }
        rules.insert(loc.id);
        body_rules.insert(loc.id);
        l
    } else {
        return Err(fail(
            scope,
            "proxy allowlist requires one vhost-local <Location /> body-limit block",
        ));
    };

    // 3. Vhost-local RewriteEngine On + optional 413 Content-Length check + 404 URI allowlist
    let rewrites: Vec<&Rule> = ids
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
    if rewrites.len() < 3
        || rewrites.iter().any(|r| {
            r.block
                || r.parent != Some(scope)
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED" | "E_VARIABLE")
        })
    {
        return Err(fail(
            scope,
            "proxy allowlist requires local RewriteEngine On and bounded 413/404 allowlist rewrites",
        ));
    }
    if name(source, rewrites[0]) != "rewriteengine"
        || !matches!(args(source, rewrites[0].id), [v] if v.eq_ignore_ascii_case("on"))
    {
        return Err(fail(
            rewrites[0].id,
            "allowlist rewrites must start with RewriteEngine On",
        ));
    }
    rules.insert(rewrites[0].id);
    let mut idx = 1usize;

    // Optional Content-Length -gt N -> [R=413,L]
    let expected_expr = format!("%{{HTTP:Content-Length}} -gt {body_bytes}");
    if idx + 1 < rewrites.len()
        && name(source, rewrites[idx]) == "rewritecond"
        && args(source, rewrites[idx].id) == ["expr", expected_expr.as_str()]
        && name(source, rewrites[idx + 1]) == "rewriterule"
        && matches!(args(source, rewrites[idx + 1].id), [p, t, f]
            if p == "^" && t == "-" && (f.eq_ignore_ascii_case("[R=413,L]") || f.eq_ignore_ascii_case("[L,R=413]")))
    {
        rules.insert(rewrites[idx].id);
        rules.insert(rewrites[idx + 1].id);
        body_rules.insert(rewrites[idx].id);
        body_rules.insert(rewrites[idx + 1].id);
        idx += 2;
    }

    // Remaining must be 1..=8 `RewriteCond %{REQUEST_URI} !^...` followed by `RewriteRule ^ - [R=404,L]`
    let rest = &rewrites[idx..];
    if rest.len() < 2 || rest.len() > 9 {
        return Err(fail(
            scope,
            "allowlist requires 1..=8 URI allowlist conditions followed by a single 404 RewriteRule",
        ));
    }
    let Some((last, conds)) = rest.split_last() else {
        return Err(fail(scope, "missing allowlist 404 RewriteRule"));
    };
    if name(source, last) != "rewriterule"
        || !matches!(args(source, last.id), [p, t, f]
            if p == "^" && t == "-" && (f.eq_ignore_ascii_case("[R=404,L]") || f.eq_ignore_ascii_case("[L,R=404]")))
    {
        return Err(fail(
            last.id,
            "allowlist must terminate with RewriteRule ^ - [R=404,L]",
        ));
    }
    rules.insert(last.id);
    let mut prefixes = BTreeSet::new();
    let mut exacts = BTreeSet::new();
    for cond in conds {
        if name(source, cond) != "rewritecond" {
            return Err(fail(cond.id, "expected allowlist RewriteCond"));
        }
        let [field, pat] = args(source, cond.id) else {
            return Err(fail(
                cond.id,
                "allowlist RewriteCond requires field and literal negated path pattern",
            ));
        };
        if field != "%{REQUEST_URI}" {
            return Err(fail(
                cond.id,
                "allowlist condition must test %{REQUEST_URI}",
            ));
        }
        let Some(body) = pat.strip_prefix("!^") else {
            return Err(fail(
                cond.id,
                "allowlist condition must start with !^ literal path",
            ));
        };
        if let Some(exact) = body.strip_suffix('$') {
            if !config::valid_redirect_prefix(exact) || exact == "/" || exact.ends_with('/') {
                return Err(fail(cond.id, "invalid exact allowlist path"));
            }
            if !exact
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
            {
                return Err(fail(
                    cond.id,
                    "allowlist exact path must be a literal path without regex metacharacters",
                ));
            }
            exacts.insert(exact.to_owned());
        } else if body.ends_with('/') && body != "/" && config::valid_redirect_prefix(body) {
            if !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
            {
                return Err(fail(
                    cond.id,
                    "allowlist prefix path must be a literal path without regex metacharacters",
                ));
            }
            prefixes.insert(body.to_owned());
        } else {
            return Err(fail(
                cond.id,
                "allowlist condition must be a literal trailing-slash prefix or $-anchored exact path",
            ));
        }
        rules.insert(cond.id);
    }
    Ok(Some(ProxyAllowlistPlan {
        rules,
        body_bytes,
        body_rules,
        prefixes,
        exacts,
    }))
}

impl ProxyAllowlistPlan {
    pub(super) fn verify_proxies(
        &self,
        scope: usize,
        proxies: &mut [paths::Plan],
    ) -> Result<(), Issue> {
        let fail = |reason| issue(scope, Some(scope), "E_PROXY_ALLOWLIST_MATCH", reason);
        let mut expected_total = self.prefixes.len() + self.exacts.len();
        if proxies.len() != expected_total {
            return Err(fail(
                "allowlist conditions must match the vhost ProxyPass routes 1-to-1",
            ));
        }
        for proxy in proxies.iter_mut() {
            if self.exacts.contains(&proxy.path) {
                proxy.exact = true;
                expected_total = expected_total.saturating_sub(1);
            } else if self.prefixes.contains(&proxy.path) {
                expected_total = expected_total.saturating_sub(1);
            } else {
                return Err(fail(
                    "ProxyPass route is not covered by the declared allowlist",
                ));
            }
        }
        if expected_total != 0 {
            return Err(fail("duplicate or unmatched allowlist ProxyPass route"));
        }
        Ok(())
    }
}

pub(super) fn compression_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = selection.compression_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = |id, reason| issue(scope, Some(id), "E_COMPRESSION_SCOPE", reason);
    if policy != COMPRESSION_POLICY || source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "origin Brotli omission requires Apache-only zubio_omit_origin_brotli_v1",
        ));
    }
    let mut rules = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "addoutputfilterbytype")
    {
        let a = args(source, r.id);
        if r.block
            || !(r.parent.is_none()
                || r.parent == Some(scope)
                    && parent_name(source, r).as_deref() == Some("virtualhost"))
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || a.len() < 2
            || a.len() > 33
            || !a[0].eq_ignore_ascii_case("BROTLI_COMPRESS")
            || a[1..].iter().any(|mime| {
                let Some((t, s)) = mime.split_once('/') else {
                    return true;
                };
                t.is_empty()
                    || s.is_empty()
                    || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
            })
        {
            return Err(fail(
                r.id,
                "zubio_omit_origin_brotli_v1 covers only literal BROTLI_COMPRESS MIME filter declarations",
            ));
        }
        rules.insert(r.id);
    }
    if rules.is_empty() {
        return Err(fail(
            scope,
            "zubio_omit_origin_brotli_v1 requires at least one BROTLI_COMPRESS declaration",
        ));
    }
    Ok(rules)
}

pub(super) struct WsLocationPlan {
    pub target: String,
    pub rules: BTreeSet<usize>,
}

/// Recognizes `<Location /> ProxyPass ws://... ; [ProxyPassReverse ws://...] </Location>`
/// paired with vhost-level `ProxyPass / http://...`.
pub(super) fn websocket_location_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
) -> Result<Option<WsLocationPlan>, Issue> {
    if policy != Some(WS_LOCATION_POLICY) {
        return Ok(None);
    }
    let fail = |id, reason| issue(scope, Some(id), "E_WEBSOCKET_LOCATION", reason);
    if source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "WebSocket location policy requires an Apache source",
        ));
    }
    let locs: Vec<&Rule> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            r.block
                && r.parent == Some(scope)
                && name(source, r) == "location"
                && args(source, r.id) == ["/"]
        })
        .collect();
    let [loc] = locs.as_slice() else {
        return Err(fail(
            scope,
            "zubio_websocket_location_v1 requires exactly one vhost-local <Location /> block",
        ));
    };
    if !matches!(loc.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
        return Err(fail(loc.id, "unresolved <Location /> block"));
    }
    let mut rules = BTreeSet::from([loc.id]);
    let mut ws_pass: Option<String> = None;
    let mut ws_reverse: Option<String> = None;
    for child in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.parent == Some(loc.id))
    {
        if child.block || !matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(
                child.id,
                "WebSocket <Location /> may contain only literal ProxyPass and ProxyPassReverse",
            ));
        }
        let [url] = args(source, child.id) else {
            return Err(fail(
                child.id,
                "Location-scoped ProxyPass requires one literal ws:// URL",
            ));
        };
        let Some((_, _, path, is_ws)) = paths::target(url) else {
            return Err(fail(
                child.id,
                "WebSocket <Location /> target must be a literal private numeric ws:// root URL",
            ));
        };
        if !is_ws || path != "/" {
            return Err(fail(
                child.id,
                "WebSocket <Location /> target must be ws://<ip>:<port>/",
            ));
        }
        match name(source, child).as_str() {
            "proxypass" if ws_pass.replace(url.clone()).is_none() => {}
            "proxypassreverse" if ws_reverse.replace(url.clone()).is_none() => {}
            _ => {
                return Err(fail(
                    child.id,
                    "WebSocket <Location /> allows one ProxyPass and optional matching ProxyPassReverse",
                ));
            }
        }
        rules.insert(child.id);
    }
    let target = ws_pass.ok_or_else(|| {
        fail(
            loc.id,
            "WebSocket <Location /> requires one ws:// ProxyPass declaration",
        )
    })?;
    if ws_reverse.as_deref().is_some_and(|rev| rev != target) {
        return Err(fail(
            loc.id,
            "WebSocket <Location /> ProxyPassReverse must match its ws:// ProxyPass target",
        ));
    }
    Ok(Some(WsLocationPlan { target, rules }))
}

pub(super) const INTERNAL_RECURSION_POLICY: &str = "zubio_omit_internal_recursion_v1";

pub(super) fn internal_recursion_rules(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<BTreeSet<usize>, Issue> {
    let Some(policy) = selection.internal_recursion_policy.as_deref() else {
        return Ok(BTreeSet::new());
    };
    let fail = |id, reason| issue(scope, Some(id), "E_INTERNAL_RECURSION_SCOPE", reason);
    if policy != INTERNAL_RECURSION_POLICY || source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "internal recursion policy requires Apache-only zubio_omit_internal_recursion_v1",
        ));
    }
    let mut rules = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| name(source, r) == "limitinternalrecursion")
    {
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none() || r.parent == Some(scope))
        {
            return Err(fail(
                r.id,
                "LimitInternalRecursion requires unconditional global/vhost scope",
            ));
        }
        let valid = match args(source, r.id) {
            [limit] => limit
                .parse::<u32>()
                .ok()
                .is_some_and(|n| (1..=100).contains(&n)),
            [limit, sub] => {
                limit
                    .parse::<u32>()
                    .ok()
                    .is_some_and(|n| (1..=100).contains(&n))
                    && sub
                        .parse::<u32>()
                        .ok()
                        .is_some_and(|n| (1..=100).contains(&n))
            }
            _ => false,
        };
        if !valid {
            return Err(fail(
                r.id,
                "LimitInternalRecursion requires bounded integer limits in 1..=100",
            ));
        }
        rules.insert(r.id);
    }
    if rules.is_empty() {
        return Err(fail(
            scope,
            "zubio_omit_internal_recursion_v1 requires at least one LimitInternalRecursion directive",
        ));
    }
    Ok(rules)
}

pub(super) const LOCATION_HEADERS_POLICY: &str = "zubio_location_headers_v1";

pub(super) struct ScopedLocationHeaders {
    pub prefix: String,
    pub headers: Vec<crate::config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

pub(super) struct LocationHeadersPlan {
    pub locations: Vec<ScopedLocationHeaders>,
    pub rules: BTreeSet<usize>,
}

pub(super) fn location_headers_plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<LocationHeadersPlan>, Issue> {
    let Some(policy) = selection.location_header_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, reason| issue(scope, Some(id), "E_LOCATION_HEADERS_SCOPE", reason);
    if policy != LOCATION_HEADERS_POLICY || source.source_kind != SourceKind::Apache {
        return Err(fail(
            scope,
            "location headers require Apache-only zubio_location_headers_v1",
        ));
    }
    let tls = super::value(
        source,
        super::scalar(source, scope, ids, "sslengine", &[None, Some(scope)])?,
    )
    .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    let v2_headers =
        selection.response_header_policy.as_deref() == Some(super::response_headers::V2_POLICY);
    let mut locations = Vec::new();
    let mut all_rules = BTreeSet::new();
    for r in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.block && r.parent == Some(scope) && name(source, r) == "location")
    {
        if !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(r.id, "unresolved <Location> block"));
        }
        let [prefix] = args(source, r.id) else {
            return Err(fail(r.id, "<Location> requires one literal path prefix"));
        };
        if prefix == "/" || !config::valid_redirect_prefix(prefix) {
            return Err(fail(
                r.id,
                "zubio_location_headers_v1 requires non-root canonical literal <Location> prefixes",
            ));
        }
        let mut loc_rules = BTreeSet::from([r.id]);
        let mut has_any = false;
        for child in ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|c| c.parent == Some(r.id))
        {
            if child.block || !matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
                return Err(fail(
                    child.id,
                    "unresolved directive inside header-scoped <Location>",
                ));
            }
            match name(source, child).as_str() {
                "header"
                    if super::response_headers::supports(source, child)
                        || (v2_headers && super::response_headers::supports_v2(source, child)) =>
                {
                    loc_rules.insert(child.id);
                    has_any = true;
                }
                "requestheader"
                    if tls
                        && matches!(args(source, child.id), [op, h, val]
                            if op.eq_ignore_ascii_case("set")
                                && h.eq_ignore_ascii_case("x-forwarded-proto")
                                && val.eq_ignore_ascii_case("https")) =>
                {
                    loc_rules.insert(child.id);
                    has_any = true;
                }
                _ => {
                    return Err(fail(
                        child.id,
                        "header-scoped <Location> supports only literal response Header directives and HTTPS X-Forwarded-Proto",
                    ));
                }
            }
        }
        if !has_any {
            return Err(fail(
                r.id,
                "header-scoped <Location> must contain at least one qualified Header or X-Forwarded-Proto directive",
            ));
        }
        let (headers, header_rules) = super::response_headers::plan_with_policy(
            source,
            scope,
            ids,
            &[Some(r.id)],
            v2_headers,
        )?;
        all_rules.extend(&loc_rules);
        locations.push(ScopedLocationHeaders {
            prefix: prefix.clone(),
            headers,
            header_rules,
        });
    }
    if locations.is_empty() {
        return Err(fail(
            scope,
            "zubio_location_headers_v1 requires at least one vhost-local header <Location> block",
        ));
    }
    Ok(Some(LocationHeadersPlan {
        locations,
        rules: all_rules,
    }))
}
