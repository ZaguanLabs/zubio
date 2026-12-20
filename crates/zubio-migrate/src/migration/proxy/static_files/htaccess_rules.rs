//! Bounded compiler for static-site `.htaccess` redirect, query-guard and Matomo deny policies.
use super::super::{Issue, args, issue, name, redirects, rule, scalar, url_local};
use super::access_files::{self, Plan};
use crate::{
    config::{self, Access, QueryGuard, RedirectAuthority, RedirectQuery},
    discovery::{Report, access_files::Asset},
    migration::AccessEvaluation,
};
use std::{collections::BTreeSet, path::Path};

pub(in super::super) const STATIC_HTACCESS_POLICY: &str = "zubio_static_htaccess_v1";
pub(in super::super) const PHP_LARAVEL_POLICY: &str = "zubio_php_laravel_htaccess_v1";
pub(in super::super) const PHP_NEXTCLOUD_POLICY: &str = "zubio_php_nextcloud_htaccess_v1";
pub(in super::super) const PHP_ZREP_POLICY: &str = "zubio_php_zrep_htaccess_v1";

pub(in super::super) fn is_php_htaccess_policy(policy: &str) -> bool {
    matches!(
        policy,
        PHP_LARAVEL_POLICY | PHP_NEXTCLOUD_POLICY | PHP_ZREP_POLICY
    )
}

fn parse_literal_anchored_path(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    if inner.is_empty() || inner.starts_with('/') || inner.len() > 2048 {
        return None;
    }
    let mut out = String::with_capacity(inner.len() + 1);
    out.push('/');
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '.' => out.push('.'),
                '-' => out.push('-'),
                _ => return None,
            }
        } else if ch.is_control()
            || matches!(
                ch,
                '*' | '+' | '?' | '[' | ']' | '(' | ')' | '|' | '{' | '}' | '^' | '$' | '%' | '#'
            )
        {
            return None;
        } else {
            out.push(ch);
        }
    }
    if out.contains("//") || out.split('/').any(|p| matches!(p, "." | "..")) {
        return None;
    }
    Some(out)
}

fn parse_query_key(pattern: &str) -> Option<&str> {
    let rest = pattern.strip_prefix("(^|&)")?;
    let key = rest.strip_suffix('=')?;
    (!key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then_some(key)
}

fn parse_query_pair(pattern: &str) -> Option<(&str, &str)> {
    let (left, right) = pattern.split_once(".*")?;
    let a = parse_query_key(left)?;
    let b = parse_query_key(right)?;
    (a != b).then_some((a, b))
}

fn parse_redirect_flags(flags: &str) -> Option<(u16, bool)> {
    let inner = flags.strip_prefix('[')?.strip_suffix(']')?;
    let mut status = None;
    let mut saw_last = false;
    let mut qsa = false;
    for part in inner.split(',') {
        let p = part.trim();
        if let Some(code_str) = p.strip_prefix("R=").or_else(|| p.strip_prefix("r=")) {
            let code = code_str.parse::<u16>().ok()?;
            if !matches!(code, 301 | 302 | 307 | 308) || status.replace(code).is_some() {
                return None;
            }
        } else if p.eq_ignore_ascii_case("L") {
            saw_last = true;
        } else if p.eq_ignore_ascii_case("NC") {
            // Accepted for literal ASCII/UTF-8 paths.
        } else if p.eq_ignore_ascii_case("QSA") {
            qsa = true;
        } else {
            return None;
        }
    }
    let code = status?;
    saw_last.then_some((code, qsa))
}

fn valid_absolute_url(target: &str) -> bool {
    (target.starts_with("https://") || target.starts_with("http://"))
        && config::valid_redirect(target)
        && !target.contains('$')
}

fn is_safe_htaccess_options(arguments: &[String]) -> bool {
    !arguments.is_empty()
        && arguments.len() <= 8
        && arguments.iter().all(|v| {
            let w = v.strip_prefix(['+', '-']).unwrap_or(v);
            w.eq_ignore_ascii_case("followsymlinks")
                || w.eq_ignore_ascii_case("symlinksifownermatch")
                || v.eq_ignore_ascii_case("-indexes")
                || v.eq_ignore_ascii_case("-multiviews")
        })
}

/// Classify Matomo auto-generated `.htaccess` files cleanly without an arbitrary Apache evaluator.
enum MatomoClass {
    DenyAll,
    SafeStaticOnly,
    AllowJsNoCache,
}

fn classify_matomo(asset: &Asset) -> Option<MatomoClass> {
    let mut files_blocks = std::collections::BTreeMap::<usize, &[String]>::new();
    let mut parents = std::collections::BTreeMap::<usize, Option<usize>>::new();
    for r in &asset.rules {
        parents.insert(r.id, r.parent);
    }
    for cap in &asset.captured {
        if cap.block && cap.directive.eq_ignore_ascii_case("files") {
            files_blocks.insert(cap.id, cap.arguments.as_slice());
        }
    }
    let enclosing_files = |id: usize| -> Option<&[String]> {
        let mut cur = parents.get(&id).copied().flatten();
        while let Some(pid) = cur {
            if let Some(a) = files_blocks.get(&pid) {
                return Some(*a);
            }
            cur = parents.get(&pid).copied().flatten();
        }
        None
    };

    let mut has_files_star = false;
    let mut files_star_deny = false;
    let mut files_star_grant = false;
    let mut has_archive_php_only = false;
    let mut has_safe_ext_grant = false;
    let mut has_js_preview_header = false;
    let mut has_other_files = false;

    for cap in &asset.captured {
        let key = cap.directive.to_ascii_lowercase();
        let a = cap.arguments.as_slice();
        match key.as_str() {
            "files" => {
                if !cap.block {
                    return None;
                }
                if a == ["*"] {
                    has_files_star = true;
                } else if a == ["archive.php"] {
                    has_archive_php_only = true;
                } else if a == ["manifest.json"]
                    || a == [
                        "~",
                        r"\.(gif|ico|jpg|png|svg|js|css|htm|html|mp3|mp4|wav|ogg|avi|ttf|eot|woff|woff2)$",
                    ]
                {
                    has_safe_ext_grant = true;
                } else if a == ["~", r"^container_.*_preview\.js$"] {
                    has_js_preview_header = true;
                } else {
                    has_other_files = true;
                }
            }
            "ifmodule" => {
                if !cap.block
                    || !matches!(
                        a,
                        [m] if matches!(
                            m.as_str(),
                            "mod_version.c"
                                | "!mod_version.c"
                                | "mod_authz_core.c"
                                | "!mod_authz_core.c"
                                | "mod_mime.c"
                                | "mod_headers.c"
                        )
                    )
                {
                    return None;
                }
            }
            "ifversion" => {
                if !cap.block
                    || !matches!(a, [op, ver] if matches!(op.as_str(), "<" | ">=") && ver == "2.4")
                {
                    return None;
                }
            }
            "order" => {
                if cap.block
                    || !matches!(a, [v] if v.eq_ignore_ascii_case("deny,allow") || v.eq_ignore_ascii_case("allow,deny"))
                {
                    return None;
                }
            }
            "deny" => {
                if cap.block
                    || !matches!(a, [from, all] if from.eq_ignore_ascii_case("from") && all.eq_ignore_ascii_case("all"))
                {
                    return None;
                }
            }
            "allow" => {
                if cap.block
                    || !matches!(a, [from, all] if from.eq_ignore_ascii_case("from") && all.eq_ignore_ascii_case("all"))
                {
                    return None;
                }
            }
            "require" => {
                if cap.block {
                    return None;
                }
                let scope = enclosing_files(cap.id);
                if a == ["all", "denied"] {
                    if scope.is_none() || scope == Some(&["*".to_owned()][..]) {
                        files_star_deny = true;
                    } else {
                        return None;
                    }
                } else if a == ["all", "granted"] {
                    if scope == Some(&["*".to_owned()][..]) {
                        files_star_grant = true;
                    } else if scope.is_none() {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            "addhandler" => {
                if cap.block
                    || !matches!(a, [t, ext] if t == "text/html" && matches!(ext.as_str(), ".html" | ".htm"))
                {
                    return None;
                }
            }
            "header" => {
                if cap.block
                    || !matches!(a, [op, name, _] if op.eq_ignore_ascii_case("set") && name.eq_ignore_ascii_case("cache-control"))
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if has_other_files {
        return None;
    }
    if has_files_star && files_star_deny && !files_star_grant && !has_safe_ext_grant {
        return Some(MatomoClass::DenyAll);
    }
    if !has_files_star && has_archive_php_only && !files_star_grant {
        return Some(MatomoClass::DenyAll);
    }
    if has_files_star && files_star_deny && has_safe_ext_grant {
        return Some(MatomoClass::SafeStaticOnly);
    }
    if has_files_star && files_star_grant && !files_star_deny && has_js_preview_header {
        return Some(MatomoClass::AllowJsNoCache);
    }
    None
}

pub(super) fn compile_static(
    source: &Report,
    scope: usize,
    ids: &[usize],
    source_root: &Path,
    target_root: &Path,
    levels: &[Option<usize>],
) -> Result<Plan, Issue> {
    let directory = levels
        .iter()
        .rev()
        .flatten()
        .next()
        .copied()
        .unwrap_or(scope);
    let fail = |code, reason| issue(scope, Some(directory), code, reason);
    let override_rule = scalar(source, scope, ids, "allowoverride", levels)?.ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_OVERRIDE",
            "require explicit document-root AllowOverride",
        )
    })?;
    let [override_value] = args(source, override_rule.id) else {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "unsupported override classes or nonfatal processing",
        ));
    };
    if !override_value.eq_ignore_ascii_case("all") {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "zubio_static_htaccess_v1 requires AllowOverride All on the document root",
        ));
    }
    if let Some(list_rule) = scalar(source, scope, ids, "allowoverridelist", levels)?
        && !matches!(args(source, list_rule.id), [v] if v.eq_ignore_ascii_case("none"))
    {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "unexpected AllowOverrideList under zubio_static_htaccess_v1",
        ));
    }
    let file_name =
        if let Some(r) = scalar(source, scope, ids, "accessfilename", &[None, Some(scope)])? {
            let [value] = args(source, r.id) else {
                return Err(fail(
                    "E_ACCESS_FILE_NAME",
                    "require one literal access filename",
                ));
            };
            value.as_str()
        } else {
            ".htaccess"
        };
    if file_name != ".htaccess" {
        return Err(fail(
            "E_ACCESS_FILE_NAME",
            "zubio_static_htaccess_v1 requires the protected .htaccess filename",
        ));
    }
    let inventory = source.access_inventory.as_ref().ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_COVERAGE",
            "require a source-bound access snapshot for the document root",
        )
    })?;
    if inventory.access_file_names != [file_name] {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "access filename does not match inventory",
        ));
    }
    let coverage = inventory
        .roots
        .iter()
        .find(|r| {
            r.root == source_root
                && r.complete
                && (r.resolved_root.as_deref().is_none_or(|p| p == source_root)
                    || r.resolved_root.as_deref() == Some(target_root))
        })
        .ok_or_else(|| {
            fail(
                "E_ACCESS_FILE_COVERAGE",
                "require matching source-bound root coverage or explicit resolved_root binding",
            )
        })?;
    let asset_root = coverage.resolved_root.as_deref().unwrap_or(source_root);
    let mut assets: Vec<_> = inventory
        .files
        .iter()
        .filter(|asset| {
            Path::new(&asset.source.path)
                .parent()
                .is_some_and(|p| p.starts_with(asset_root))
        })
        .collect();
    assets.sort_by(|a, b| {
        let a = Path::new(&a.source.path);
        let b = Path::new(&b.source.path);
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    if assets.len() > 256 {
        return Err(fail(
            "E_ACCESS_FILE_BUDGET",
            "at most 256 access assets per site are compiled",
        ));
    }

    let mut plan = Plan {
        root: Access::default(),
        directories: vec![],
        index: None,
        redirects: vec![],
        query_guards: vec![],
        url_guards: vec![],
        strip_trailing_slash: false,
        front_controller: false,
        fastcgi_rewrites: vec![],
        extra_mime_types: std::collections::BTreeMap::new(),
        extra_response_headers: vec![],
        extra_env: std::collections::BTreeMap::new(),
        well_known: vec![],
        static_htaccess: true,
        php_htaccess: false,
        witnesses: vec![],
        metadata: vec![],
        extra_evals: vec![],
    };
    let mut seen_redirect_keys: BTreeSet<(bool, String)> = BTreeSet::new();

    for asset in assets {
        if !asset.diagnostics.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_SYNTAX",
                "an active access snapshot has syntax diagnostics",
            ));
        }
        let relative = Path::new(&asset.source.path)
            .parent()
            .and_then(|p| p.strip_prefix(asset_root).ok())
            .ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access asset is outside the logical document root",
                )
            })?;
        let url_prefix = if relative.as_os_str().is_empty() {
            "/".to_owned()
        } else {
            let text = relative.to_str().ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access paths must be plain ASCII directory names",
                )
            })?;
            if !text.split('/').all(|p| {
                !p.is_empty()
                    && p != "."
                    && p != ".."
                    && !p.starts_with('.')
                    && p.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            }) {
                return Err(fail(
                    "E_ACCESS_FILE_PATH",
                    "access paths must be plain ASCII directory names",
                ));
            }
            format!("/{text}")
        };

        if let Some(matomo) = classify_matomo(asset) {
            match matomo {
                MatomoClass::DenyAll => {
                    if url_prefix == "/" {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "refusing to deny the entire site root via Matomo rule",
                        ));
                    }
                    plan.url_guards.push(url_local::Guard {
                        prefix: url_prefix.clone(),
                        rules: BTreeSet::new(),
                        all_denied: true,
                        kind: "prefix",
                        insensitive: false,
                    });
                    for r in &asset.rules {
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: r.id,
                            code: "S_ACCESS_FILE_URL_DENY",
                            generated: vec!["url_access".into()],
                        });
                    }
                }
                MatomoClass::SafeStaticOnly => {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "Matomo extension allowlist (<Files \"*\"> Require all denied) cannot be approximated without dropping deny-by-default rules",
                    ));
                }
                MatomoClass::AllowJsNoCache => {
                    for r in &asset.rules {
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: r.id,
                            code: "S_ACCESS_FILE_METADATA",
                            generated: vec!["static".into()],
                        });
                    }
                }
            }
            continue;
        }

        // Rewrite-based `.htaccess`: must be flat directives.
        let mut pending_conds: Vec<(usize, &[String])> = Vec::new();
        for cap in &asset.captured {
            if cap.block {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "unsupported block directive in static .htaccess",
                ));
            }
            let key = cap.directive.to_ascii_lowercase();
            let a = cap.arguments.as_slice();
            match key.as_str() {
                "options" if is_safe_htaccess_options(a) => {
                    plan.extra_evals.push(AccessEvaluation {
                        scope,
                        file: asset.source.path.clone(),
                        rule: cap.id,
                        code: "S_ACCESS_FILE_METADATA",
                        generated: vec!["static".into()],
                    });
                }
                "rewriteengine" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {
                    plan.extra_evals.push(AccessEvaluation {
                        scope,
                        file: asset.source.path.clone(),
                        rule: cap.id,
                        code: "S_ACCESS_FILE_METADATA",
                        generated: vec!["static".into()],
                    });
                }
                "rewritecond" => {
                    pending_conds.push((cap.id, a));
                }
                "rewriterule" => {
                    let [pattern, target, flags] = a else {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "RewriteRule in static .htaccess requires pattern, target and flags",
                        ));
                    };
                    // 1. Dead leading-slash rule in a subdirectory `.htaccess` (unreachable in Apache).
                    if !relative.as_os_str().is_empty() && pattern.starts_with("^/") {
                        for (cid, _) in pending_conds.drain(..) {
                            plan.extra_evals.push(AccessEvaluation {
                                scope,
                                file: asset.source.path.clone(),
                                rule: cid,
                                code: "S_ACCESS_FILE_DEAD_RULE",
                                generated: vec![],
                            });
                        }
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cap.id,
                            code: "S_ACCESS_FILE_DEAD_RULE",
                            generated: vec![],
                        });
                        continue;
                    }
                    // 2. Query-string deny on `^/?$` -> `QueryGuard`.
                    if pattern == "^/?$"
                        && target == "-"
                        && flags.eq_ignore_ascii_case("[F,L]")
                        && !pending_conds.is_empty()
                    {
                        let guard = match pending_conds.as_slice() {
                            [(_, [var, pat, cflags])]
                                if var == "%{QUERY_STRING}"
                                    && cflags.eq_ignore_ascii_case("[NC]") =>
                            {
                                let key = parse_query_key(pat).ok_or_else(|| {
                                    fail(
                                        "E_ACCESS_FILE_POLICY",
                                        "unsupported QUERY_STRING deny pattern",
                                    )
                                })?;
                                QueryGuard {
                                    exact_path: url_prefix.clone(),
                                    require_all_params: vec![key.to_owned()],
                                    status: 403,
                                }
                            }
                            [(_, [v1, p1, f1]), (_, [v2, p2, f2])]
                                if v1 == "%{QUERY_STRING}"
                                    && v2 == "%{QUERY_STRING}"
                                    && f1.eq_ignore_ascii_case("[NC,OR]")
                                    && f2.eq_ignore_ascii_case("[NC]") =>
                            {
                                let (a1, b1) = parse_query_pair(p1).ok_or_else(|| {
                                    fail(
                                        "E_ACCESS_FILE_POLICY",
                                        "unsupported QUERY_STRING pair pattern",
                                    )
                                })?;
                                let (a2, b2) = parse_query_pair(p2).ok_or_else(|| {
                                    fail(
                                        "E_ACCESS_FILE_POLICY",
                                        "unsupported QUERY_STRING pair pattern",
                                    )
                                })?;
                                if a1 != b2 || b1 != a2 {
                                    return Err(fail(
                                        "E_ACCESS_FILE_POLICY",
                                        "two-condition QUERY_STRING OR guard must match symmetric parameter orders",
                                    ));
                                }
                                QueryGuard {
                                    exact_path: url_prefix.clone(),
                                    require_all_params: vec![a1.to_owned(), b1.to_owned()],
                                    status: 403,
                                }
                            }
                            _ => {
                                return Err(fail(
                                    "E_ACCESS_FILE_POLICY",
                                    "unsupported RewriteCond sequence for forbidden rule",
                                ));
                            }
                        };
                        if plan.query_guards.len() >= 16 {
                            return Err(fail(
                                "E_ACCESS_FILE_BUDGET",
                                "at most 16 query guards per site are compiled",
                            ));
                        }
                        plan.query_guards.push(guard);
                        for (cid, _) in pending_conds.drain(..) {
                            plan.extra_evals.push(AccessEvaluation {
                                scope,
                                file: asset.source.path.clone(),
                                rule: cid,
                                code: "S_ACCESS_FILE_QUERY_GUARD",
                                generated: vec!["query_guard".into()],
                            });
                        }
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cap.id,
                            code: "S_ACCESS_FILE_QUERY_GUARD",
                            generated: vec!["query_guard".into()],
                        });
                        continue;
                    }
                    // 3. Prefix capture redirect: `RewriteCond %{REQUEST_URI} ^/<seg>` + `RewriteRule ^<seg>/(.*) https://.../$1` or subdir `^(.*)`.
                    if let Some((status, _qsa)) = parse_redirect_flags(flags)
                        && let Some(base_target) = target.strip_suffix("$1")
                        && base_target.ends_with('/')
                        && valid_absolute_url(base_target)
                    {
                        let matched_prefix = if relative.as_os_str().is_empty() {
                            pattern
                                .strip_prefix('^')
                                .and_then(|p| p.strip_suffix("/(.*)"))
                                .filter(|seg| {
                                    !seg.is_empty()
                                        && seg.bytes().all(|b| {
                                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
                                        })
                                })
                                .map(|seg| format!("/{seg}/"))
                        } else if pattern == "^(.*)" {
                            Some(format!("{url_prefix}/"))
                        } else {
                            None
                        };
                        if let Some(prefix_path) = matched_prefix {
                            let cond_ok = match pending_conds.as_slice() {
                                [] => true,
                                [(_, [var, pat])]
                                    if var == "%{REQUEST_URI}"
                                        && pat
                                            == &format!(
                                                "^{}",
                                                prefix_path.trim_end_matches('/')
                                            ) =>
                                {
                                    true
                                }
                                _ => false,
                            };
                            if !cond_ok {
                                return Err(fail(
                                    "E_ACCESS_FILE_POLICY",
                                    "prefix RewriteRule condition does not match its prefix",
                                ));
                            }
                            if seen_redirect_keys.insert((false, prefix_path.clone())) {
                                plan.redirects.push(redirects::Plan {
                                    hosts: vec![],
                                    exact: false,
                                    path: prefix_path,
                                    location: base_target.to_owned(),
                                    authority_policy: RedirectAuthority::Configured,
                                    status,
                                    status_only: false,
                                    append_path: true,
                                    query: RedirectQuery::PreserveIfAbsent,
                                    rules: BTreeSet::new(),
                                    response_headers: vec![],
                                    header_rules: BTreeSet::new(),
                                });
                            }
                            for (cid, _) in pending_conds.drain(..) {
                                plan.extra_evals.push(AccessEvaluation {
                                    scope,
                                    file: asset.source.path.clone(),
                                    rule: cid,
                                    code: "S_ACCESS_FILE_REDIRECT",
                                    generated: vec!["redirect".into()],
                                });
                            }
                            plan.extra_evals.push(AccessEvaluation {
                                scope,
                                file: asset.source.path.clone(),
                                rule: cap.id,
                                code: "S_ACCESS_FILE_REDIRECT",
                                generated: vec!["redirect".into()],
                            });
                            continue;
                        }
                    }
                    // 4. Exact literal external redirect: `RewriteRule ^literal$ https://... [R=301,L(,NC)]`.
                    if pending_conds.is_empty()
                        && let Some((status, _qsa)) = parse_redirect_flags(flags)
                        && valid_absolute_url(target)
                        && let Some(rel_path) = parse_literal_anchored_path(pattern)
                    {
                        let full_path = if relative.as_os_str().is_empty() {
                            rel_path
                        } else {
                            format!("{url_prefix}{rel_path}")
                        };
                        if plan.redirects.len() >= 128 {
                            return Err(fail(
                                "E_ACCESS_FILE_BUDGET",
                                "static .htaccess redirects exceed 128 entries",
                            ));
                        }
                        if seen_redirect_keys.insert((true, full_path.clone())) {
                            plan.redirects.push(redirects::Plan {
                                hosts: vec![],
                                exact: true,
                                path: full_path,
                                location: target.to_owned(),
                                authority_policy: RedirectAuthority::Configured,
                                status,
                                status_only: false,
                                append_path: false,
                                query: RedirectQuery::PreserveIfAbsent,
                                rules: BTreeSet::new(),
                                response_headers: vec![],
                                header_rules: BTreeSet::new(),
                            });
                        }
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cap.id,
                            code: "S_ACCESS_FILE_REDIRECT",
                            generated: vec!["redirect".into()],
                        });
                        continue;
                    }
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported RewriteRule in static .htaccess",
                    ));
                }
                _ => {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported directive in static .htaccess",
                    ));
                }
            }
        }
        if !pending_conds.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_POLICY",
                "dangling RewriteCond without following RewriteRule in static .htaccess",
            ));
        }
    }

    // Verify no unresolved directives exist in ids (not needed here; outer verifier handles server rules).
    let _ = access_files::filename;
    let _ = name;
    let _ = rule;
    Ok(plan)
}

fn empty_php_plan() -> Plan {
    Plan {
        root: Access::default(),
        directories: vec![],
        index: None,
        redirects: vec![],
        query_guards: vec![],
        url_guards: vec![],
        strip_trailing_slash: false,
        front_controller: false,
        fastcgi_rewrites: vec![],
        extra_mime_types: std::collections::BTreeMap::new(),
        extra_response_headers: vec![],
        extra_env: std::collections::BTreeMap::new(),
        well_known: vec![],
        static_htaccess: false,
        php_htaccess: true,
        witnesses: vec![],
        metadata: vec![],
        extra_evals: vec![],
    }
}

fn collect_php_assets<'a>(
    source: &'a Report,
    scope: usize,
    ids: &[usize],
    source_root: &'a Path,
    levels: &[Option<usize>],
    allow_fileinfo_override: bool,
    require_complete: bool,
) -> Result<(&'a Path, Vec<&'a Asset>), Issue> {
    let directory = levels
        .iter()
        .rev()
        .flatten()
        .next()
        .copied()
        .unwrap_or(scope);
    let fail = |code, reason| issue(scope, Some(directory), code, reason);
    let override_rule = scalar(source, scope, ids, "allowoverride", levels)?.ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_OVERRIDE",
            "require explicit document-root AllowOverride",
        )
    })?;
    let ov_args = args(source, override_rule.id);
    let ov_ok = matches!(ov_args, [v] if v.eq_ignore_ascii_case("all"))
        || (allow_fileinfo_override
            && ov_args.len() == 2
            && ov_args[0].eq_ignore_ascii_case("fileinfo")
            && ov_args[1].eq_ignore_ascii_case("options=indexes,multiviews"));
    if !ov_ok {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "PHP .htaccess policy requires AllowOverride All (or FileInfo Options=Indexes,MultiViews for Laravel)",
        ));
    }
    if let Some(list_rule) = scalar(source, scope, ids, "allowoverridelist", levels)?
        && !matches!(args(source, list_rule.id), [v] if v.eq_ignore_ascii_case("none"))
    {
        return Err(fail(
            "E_ACCESS_FILE_OVERRIDE",
            "unexpected AllowOverrideList under PHP .htaccess policy",
        ));
    }
    let file_name =
        if let Some(r) = scalar(source, scope, ids, "accessfilename", &[None, Some(scope)])? {
            let [value] = args(source, r.id) else {
                return Err(fail(
                    "E_ACCESS_FILE_NAME",
                    "require one literal access filename",
                ));
            };
            value.as_str()
        } else {
            ".htaccess"
        };
    if file_name != ".htaccess" {
        return Err(fail(
            "E_ACCESS_FILE_NAME",
            "PHP .htaccess policy requires .htaccess",
        ));
    }
    let inventory = source.access_inventory.as_ref().ok_or_else(|| {
        fail(
            "E_ACCESS_FILE_COVERAGE",
            "require a source-bound access snapshot for the document root",
        )
    })?;
    if inventory.access_file_names != [file_name] {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "access filename does not match inventory",
        ));
    }
    let coverage = inventory
        .roots
        .iter()
        .find(|r| {
            r.root == source_root
                && (!require_complete || r.complete)
                && r.resolved_root.as_deref().is_none_or(|p| p == source_root)
        })
        .ok_or_else(|| {
            fail(
                "E_ACCESS_FILE_COVERAGE",
                "require matching source-bound root coverage",
            )
        })?;
    let asset_root = coverage.resolved_root.as_deref().unwrap_or(source_root);
    let mut assets: Vec<_> = inventory
        .files
        .iter()
        .filter(|asset| {
            Path::new(&asset.source.path)
                .parent()
                .is_some_and(|p| p.starts_with(asset_root))
        })
        .collect();
    assets.sort_by(|a, b| {
        let a = Path::new(&a.source.path);
        let b = Path::new(&b.source.path);
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    if assets.is_empty() || assets.len() > 256 {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "PHP .htaccess policy requires 1..=256 captured access assets",
        ));
    }
    for asset in &assets {
        if !asset.diagnostics.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_SYNTAX",
                "active access snapshot has syntax diagnostics",
            ));
        }
    }
    Ok((asset_root, assets))
}

fn conds_eq(conds: &[&[String]], expected: &[&[&str]]) -> bool {
    conds.len() == expected.len()
        && conds.iter().zip(expected.iter()).all(|(got, exp)| {
            got.len() == exp.len() && got.iter().zip(exp.iter()).all(|(g, e)| g == e)
        })
}

pub(super) fn compile_php_laravel(
    source: &Report,
    scope: usize,
    ids: &[usize],
    source_root: &Path,
    levels: &[Option<usize>],
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let (asset_root, assets) =
        collect_php_assets(source, scope, ids, source_root, levels, true, true)?;
    let [asset] = assets.as_slice() else {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "zubio_php_laravel_htaccess_v1 requires exactly one root public/.htaccess",
        ));
    };
    if Path::new(&asset.source.path).parent() != Some(asset_root) {
        return Err(fail(
            "E_ACCESS_FILE_PATH",
            "Laravel .htaccess must be directly in the document root",
        ));
    }
    let mut plan = empty_php_plan();
    let mut pending_conds: Vec<&[String]> = Vec::new();
    for cap in &asset.captured {
        let key = cap.directive.to_ascii_lowercase();
        let a = cap.arguments.as_slice();
        if cap.block {
            if key == "ifmodule"
                && matches!(a, [m] if matches!(m.as_str(), "mod_rewrite.c" | "mod_negotiation.c"))
            {
                plan.extra_evals.push(AccessEvaluation {
                    scope,
                    file: asset.source.path.clone(),
                    rule: cap.id,
                    code: "S_ACCESS_FILE_METADATA",
                    generated: vec!["fastcgi".into()],
                });
                continue;
            }
            return Err(fail(
                "E_ACCESS_FILE_POLICY",
                "unsupported block in Laravel .htaccess",
            ));
        }
        match key.as_str() {
            "options" if is_safe_htaccess_options(a) => {}
            "rewriteengine" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {}
            "rewritecond" => {
                pending_conds.push(a);
            }
            "rewriterule" => {
                let [pattern, target, flags] = a else {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "malformed RewriteRule in Laravel .htaccess",
                    ));
                };
                if pattern == r"^\.user\.ini$"
                    && target == "-"
                    && flags.eq_ignore_ascii_case("[F,L]")
                    && pending_conds.is_empty()
                {
                    // Covered by mandatory native protected files.
                } else if pattern == ".*"
                    && target == "-"
                    && ((conds_eq(&pending_conds, &[&["%{HTTP:Authorization}", "."]])
                        && flags == "[E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]")
                        || (conds_eq(&pending_conds, &[&["%{HTTP:x-xsrf-token}", "."]])
                            && flags == "[E=HTTP_X_XSRF_TOKEN:%{HTTP:X-XSRF-Token}]"))
                {
                    // Authorization forwarded via fastcgi.authorization=true; X-XSRF-Token forwarded natively.
                } else if pattern == "^"
                    && target == "%1"
                    && (flags.eq_ignore_ascii_case("[L,R=301]")
                        || flags.eq_ignore_ascii_case("[R=301,L]"))
                    && conds_eq(
                        &pending_conds,
                        &[
                            &["%{REQUEST_FILENAME}", "!-d"],
                            &["%{REQUEST_URI}", "(.+)/$"],
                        ],
                    )
                {
                    plan.strip_trailing_slash = true;
                } else if pattern == "^"
                    && target == "index.php"
                    && flags.eq_ignore_ascii_case("[L]")
                    && (conds_eq(
                        &pending_conds,
                        &[
                            &["%{REQUEST_FILENAME}", "!-d"],
                            &["%{REQUEST_FILENAME}", "!-f"],
                        ],
                    ) || conds_eq(
                        &pending_conds,
                        &[
                            &["%{REQUEST_FILENAME}", "!-f"],
                            &["%{REQUEST_FILENAME}", "!-d"],
                        ],
                    ))
                {
                    plan.front_controller = true;
                } else {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported RewriteRule in Laravel .htaccess",
                    ));
                }
                pending_conds.clear();
            }
            _ => {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "unsupported directive in Laravel .htaccess",
                ));
            }
        }
        plan.extra_evals.push(AccessEvaluation {
            scope,
            file: asset.source.path.clone(),
            rule: cap.id,
            code: "S_ACCESS_FILE_METADATA",
            generated: vec!["fastcgi".into()],
        });
    }
    if !pending_conds.is_empty() || !plan.front_controller {
        return Err(fail(
            "E_ACCESS_FILE_POLICY",
            "Laravel .htaccess requires complete front-controller rule without dangling conditions",
        ));
    }
    Ok(plan)
}

fn is_nextcloud_deny_htaccess(asset: &Asset) -> bool {
    let mut saw_deny = false;
    for cap in &asset.captured {
        let key = cap.directive.to_ascii_lowercase();
        let a = cap.arguments.as_slice();
        let ok = match key.as_str() {
            "ifmodule" if cap.block => matches!(
                a,
                [m] if matches!(
                    m.as_str(),
                    "mod_authz_core.c"
                        | "!mod_authz_core.c"
                        | "mod_access_compat.c"
                        | "!mod_access_compat.c"
                        | "mod_authz_host.c"
                        | "mod_autoindex.c"
                )
            ),
            "require" if !cap.block && a == ["all", "denied"] => {
                saw_deny = true;
                true
            }
            "order" if !cap.block => {
                matches!(a, [v] if v.eq_ignore_ascii_case("allow,deny") || v.eq_ignore_ascii_case("deny,allow"))
            }
            "deny" if !cap.block => {
                matches!(a, [f, all] if f.eq_ignore_ascii_case("from") && all.eq_ignore_ascii_case("all"))
            }
            "satisfy" if !cap.block => matches!(a, [v] if v.eq_ignore_ascii_case("all")),
            "indexignore" if !cap.block => a == ["*"],
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    saw_deny
}

pub(super) fn compile_php_nextcloud(
    source: &Report,
    scope: usize,
    ids: &[usize],
    source_root: &Path,
    levels: &[Option<usize>],
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let (asset_root, assets) =
        collect_php_assets(source, scope, ids, source_root, levels, false, true)?;
    let mut plan = empty_php_plan();
    let mut saw_root = false;

    for asset in assets {
        let relative = Path::new(&asset.source.path)
            .parent()
            .and_then(|p| p.strip_prefix(asset_root).ok())
            .ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access asset is outside the document root",
                )
            })?;
        if !relative.as_os_str().is_empty() {
            let rel = relative
                .to_str()
                .ok_or_else(|| fail("E_ACCESS_FILE_PATH", "non-UTF8 access path"))?;
            if !is_nextcloud_deny_htaccess(asset) {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "Nextcloud subdirectory .htaccess must be a deny-all guard",
                ));
            }
            plan.url_guards.push(url_local::Guard {
                prefix: format!("/{rel}"),
                rules: BTreeSet::new(),
                all_denied: true,
                kind: "prefix",
                insensitive: false,
            });
            for r in &asset.rules {
                plan.extra_evals.push(AccessEvaluation {
                    scope,
                    file: asset.source.path.clone(),
                    rule: r.id,
                    code: "S_ACCESS_FILE_URL_DENY",
                    generated: vec!["url_access".into()],
                });
            }
            continue;
        }
        saw_root = true;
        let mut pending_conds: Vec<&[String]> = Vec::new();
        for cap in &asset.captured {
            let key = cap.directive.to_ascii_lowercase();
            let a = cap.arguments.as_slice();
            if cap.block {
                let allowed_block = match key.as_str() {
                    "ifmodule" => matches!(
                        a,
                        [m] if matches!(
                            m.as_str(),
                            "mod_headers.c"
                                | "mod_setenvif.c"
                                | "mod_fcgid.c"
                                | "mod_proxy_fcgi.c"
                                | "mod_lsapi.c"
                                | "mod_env.c"
                                | "mod_php.c"
                                | "mod_mime.c"
                                | "mod_dir.c"
                                | "pagespeed_module"
                                | "mod_rewrite.c"
                        )
                    ),
                    "if" | "else" | "filesmatch" => true,
                    _ => false,
                };
                if !allowed_block {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported block in Nextcloud .htaccess",
                    ));
                }
                plan.extra_evals.push(AccessEvaluation {
                    scope,
                    file: asset.source.path.clone(),
                    rule: cap.id,
                    code: "S_ACCESS_FILE_METADATA",
                    generated: vec!["fastcgi".into()],
                });
                continue;
            }
            match key.as_str() {
                "setenvifnocase" | "requestheader" | "php_value" | "modpagespeed"
                | "addencoding" | "adddefaultcharset" | "errordocument" => {}
                "options" if is_safe_htaccess_options(a) => {}
                "directoryindex" if !a.is_empty() && a.len() <= 16 => {
                    plan.index = Some(a.to_vec());
                }
                "setenv" => {
                    if a == ["modHeadersAvailable", "true"] {
                        plan.extra_env
                            .insert("modHeadersAvailable".to_owned(), "true".to_owned());
                    } else if a == ["htaccessWorking", "true"] || a == ["ap_trust_cgilike_cl"] {
                        // mod_php inactive / Zubio natively trusts FastCGI Content-Length.
                    } else {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "unsupported SetEnv in Nextcloud .htaccess",
                        ));
                    }
                }
                "addtype" if a.len() >= 2 => {
                    for ext in &a[1..] {
                        plan.extra_mime_types.insert(
                            ext.trim_start_matches('.').to_ascii_lowercase(),
                            a[0].to_ascii_lowercase(),
                        );
                    }
                }
                "header" => {
                    // Emit Nextcloud's always-set security headers cleanly (skipping duplicate onsuccess unset
                    // and /login-only same-origin variant; Referrer-Policy defaults to no-referrer).
                    if let [cond, op, hname, val] = a
                        && cond.eq_ignore_ascii_case("always")
                        && op.eq_ignore_ascii_case("set")
                    {
                        if hname.eq_ignore_ascii_case("referrer-policy") && val == "same-origin" {
                            // Login-only branch; global Referrer-Policy is no-referrer (noted in policy_differences).
                        } else {
                            plan.extra_response_headers.push(config::ResponseHeader {
                                name: hname.clone(),
                                operation: config::HeaderOperation::Set,
                                value: Some(val.clone()),
                                statuses: None,
                            });
                        }
                    }
                }
                "rewriteengine" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {}
                "rewritecond" => {
                    pending_conds.push(a);
                }
                "rewriterule" => {
                    let [pattern, target, flags] = a else {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "malformed RewriteRule in Nextcloud .htaccess",
                        ));
                    };
                    if pattern == ".*"
                        && target == "-"
                        && flags == "[env=HTTP_AUTHORIZATION:%{HTTP:Authorization}]"
                    {
                        // Handled by fastcgi.authorization = true.
                    } else if pattern == "^$"
                        && target == "/remote.php/webdav/"
                        && pending_conds.as_slice()
                            == [["%{HTTP_USER_AGENT}", "DavClnt"].as_slice()]
                    {
                        // Legacy MS DavClnt workaround; noted in policy_differences.
                    } else if matches!(
                        pattern.as_str(),
                        r"^\.well-known/carddav" | r"^\.well-known/caldav"
                    ) && target == "/remote.php/dav/"
                    {
                        // Already handled by exact vhost Redirect 301 rules.
                    } else if pattern == "^remote/(.*)" && target == "remote.php" {
                        plan.fastcgi_rewrites.push(config::FastcgiRewrite {
                            pattern: "/remote/{rest}".to_owned(),
                            optional_slash: false,
                            if_missing: false,
                            script: "/remote.php".to_owned(),
                            query: vec![],
                            qsa: true,
                        });
                    } else if pattern == "^ocm-provider/?$" && target == "index.php" {
                        plan.fastcgi_rewrites.push(config::FastcgiRewrite {
                            pattern: "/ocm-provider".to_owned(),
                            optional_slash: true,
                            if_missing: false,
                            script: "/index.php".to_owned(),
                            query: vec![],
                            qsa: true,
                        });
                    } else if pattern == r"^\.well-known/(?!acme-challenge|pki-validation)"
                        && target == "/index.php"
                    {
                        plan.well_known.push("/.well-known/".to_owned());
                        plan.fastcgi_rewrites.push(config::FastcgiRewrite {
                            pattern: "/.well-known/{rest+}".to_owned(),
                            optional_slash: false,
                            if_missing: true,
                            script: "/index.php".to_owned(),
                            query: vec![],
                            qsa: true,
                        });
                    } else if pattern == "^(?:build|tests|config|lib|3rdparty|templates)/.*"
                        && target == "-"
                    {
                        for seg in ["build", "tests", "config", "lib", "3rdparty", "templates"] {
                            plan.url_guards.push(url_local::Guard {
                                prefix: format!("/{seg}"),
                                rules: BTreeSet::new(),
                                all_denied: true,
                                kind: "prefix",
                                insensitive: false,
                            });
                        }
                    } else if pattern
                        == r"^(?:\.(?!well-known)|autotest|occ|issue|indie|db_|console).*"
                        && target == "-"
                    {
                        // Leading dot outside /.well-known/ is enforced natively by protected().
                        for seg in ["autotest", "occ", "issue", "indie", "db_", "console"] {
                            plan.url_guards.push(url_local::Guard {
                                prefix: format!("/{seg}"),
                                rules: BTreeSet::new(),
                                all_denied: true,
                                kind: "literal",
                                insensitive: false,
                            });
                        }
                    } else {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "unsupported RewriteRule in Nextcloud .htaccess",
                        ));
                    }
                    pending_conds.clear();
                }
                _ => {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported directive in Nextcloud .htaccess",
                    ));
                }
            }
            plan.extra_evals.push(AccessEvaluation {
                scope,
                file: asset.source.path.clone(),
                rule: cap.id,
                code: "S_ACCESS_FILE_METADATA",
                generated: vec!["fastcgi".into()],
            });
        }
        if !pending_conds.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_POLICY",
                "dangling RewriteCond in Nextcloud .htaccess",
            ));
        }
    }
    if !saw_root {
        return Err(fail(
            "E_ACCESS_FILE_COVERAGE",
            "Nextcloud policy requires root .htaccess",
        ));
    }
    Ok(plan)
}

fn compile_zrep_rewrite(
    prefix: &str,
    pattern: &str,
    target: &str,
    if_missing: bool,
    qsa: bool,
) -> Option<config::FastcgiRewrite> {
    let (raw_script, raw_query) = match target.split_once('?') {
        Some((s, q)) => (s, Some(q)),
        None => (target, None),
    };
    let script = if raw_script.starts_with('/') {
        raw_script.to_owned()
    } else if prefix.is_empty() {
        format!("/{raw_script}")
    } else {
        format!("{prefix}/{raw_script}")
    };
    if !script.ends_with(".php") {
        return None;
    }
    let mut query = Vec::new();
    if let Some(qs) = raw_query {
        for pair in qs.split('&') {
            let (k, v) = pair.split_once('=')?;
            query.push((k.to_owned(), v.to_owned()));
        }
    }
    let (tmpl, optional_slash) = match pattern {
        "^error$" => ("/error", false),
        "^script/([^/]+)/([^/]+)/?$" => ("/script/{seg}/{seg}", true),
        "^source/([^/]+)/([^/]+)/?$" => ("/source/{seg}/{seg}", true),
        "^search/([^/]+)/?$" => ("/search/{seg}", true),
        "^verify/([^/]+)/?$" => ("/verify/{seg}", true),
        "^user/([^/]+)/?$" => ("/user/{seg}", true),
        "^documentation/([a-zA-Z0-9_-]+)/?$" => ("/documentation/{alnum}", true),
        "^documentation/?$" => ("/documentation", true),
        "^download/([^/]+)/([^/]+)/([^/]+)$" => ("/download/{seg}/{seg}/{seg}", false),
        "^blog/?$" => ("/blog", true),
        r"^blog/([0-9]{4})/([0-9]{2})/([0-9]{2})/-(\d+)-/(.+)/?$" => (
            "/blog/{digits:4}/{digits:2}/{digits:2}/-{digits}-/{rest+}",
            true,
        ),
        "^(.*)$" => ("/{rest}", false),
        "^(.+)$" => ("/{rest+}", false),
        "^script/([^/]+)/?$" => ("/script/{seg}", true),
        "^edit/([^/]+)/?$" => ("/edit/{seg}", true),
        "^stats/?$" => ("/stats", true),
        "^docs/([^/]+)/?$" => ("/docs/{seg}", true),
        "^view-issue/([^/]+)/?$" => ("/view-issue/{seg}", true),
        _ => return None,
    };
    let full_pattern = if prefix.is_empty() {
        tmpl.to_owned()
    } else {
        format!("{prefix}{tmpl}")
    };
    let rewrite = config::FastcgiRewrite {
        pattern: full_pattern,
        optional_slash,
        if_missing,
        script,
        query,
        qsa,
    };
    rewrite.valid().then_some(rewrite)
}

fn parse_zrep_flags(flags: &str) -> Option<bool> {
    let inner = flags.strip_prefix('[')?.strip_suffix(']')?;
    let mut qsa = false;
    for flag in inner.split(',') {
        let f = flag.trim();
        if f.eq_ignore_ascii_case("qsa") {
            qsa = true;
        } else if f.eq_ignore_ascii_case("l") || f.eq_ignore_ascii_case("nc") {
            continue;
        } else {
            return None;
        }
    }
    Some(qsa)
}

pub(super) fn compile_php_zrep(
    source: &Report,
    scope: usize,
    ids: &[usize],
    source_root: &Path,
    levels: &[Option<usize>],
) -> Result<Plan, Issue> {
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let (asset_root, mut assets) =
        collect_php_assets(source, scope, ids, source_root, levels, false, true)?;
    // Process deepest directories first so subdirectory .htaccess rules precede root catch-all.
    assets.sort_by(|a, b| {
        let pa = Path::new(&a.source.path);
        let pb = Path::new(&b.source.path);
        pb.components()
            .count()
            .cmp(&pa.components().count())
            .then_with(|| pa.cmp(pb))
    });
    let mut plan = empty_php_plan();
    for asset in assets {
        let relative = Path::new(&asset.source.path)
            .parent()
            .and_then(|p| p.strip_prefix(asset_root).ok())
            .ok_or_else(|| {
                fail(
                    "E_ACCESS_FILE_PATH",
                    "access asset is outside the document root",
                )
            })?;
        let prefix = if relative.as_os_str().is_empty() {
            String::new()
        } else {
            let rel = relative
                .to_str()
                .ok_or_else(|| fail("E_ACCESS_FILE_PATH", "non-UTF8 access path"))?;
            format!("/{rel}")
        };
        // Backup directories such as `/rePanel.old` are unconditionally blocked with 403
        // by Zubio's mandatory protected-resource guard before routing.
        if !prefix.is_empty() && crate::routing::protected(&format!("{prefix}/index.php"), &[]) {
            for cap in &asset.captured {
                plan.extra_evals.push(AccessEvaluation {
                    scope,
                    file: asset.source.path.clone(),
                    rule: cap.id,
                    code: "S_ACCESS_FILE_PROTECTED_OVERRIDE",
                    generated: vec![],
                });
            }
            continue;
        }
        let mut pending_conds: Vec<(usize, &[String])> = Vec::new();
        for cap in &asset.captured {
            if cap.block {
                return Err(fail(
                    "E_ACCESS_FILE_POLICY",
                    "unsupported block in zrep .htaccess",
                ));
            }
            let key = cap.directive.to_ascii_lowercase();
            let a = cap.arguments.as_slice();
            match key.as_str() {
                "options" if is_safe_htaccess_options(a) => {}
                "rewriteengine" if matches!(a, [v] if v.eq_ignore_ascii_case("on")) => {}
                "rewritebase" if prefix.is_empty() && a == ["/"] => {}
                "errordocument" if a.len() == 2 => {}
                "rewritecond" => {
                    pending_conds.push((cap.id, a));
                    continue;
                }
                "rewriterule" => {
                    let [pattern, target, flags] = a else {
                        return Err(fail(
                            "E_ACCESS_FILE_POLICY",
                            "malformed RewriteRule in zrep .htaccess",
                        ));
                    };
                    // Dead leading-slash rule in subdirectory .htaccess.
                    if !prefix.is_empty() && pattern.starts_with("^/") {
                        for (cid, _) in pending_conds.drain(..) {
                            plan.extra_evals.push(AccessEvaluation {
                                scope,
                                file: asset.source.path.clone(),
                                rule: cid,
                                code: "S_ACCESS_FILE_DEAD_RULE",
                                generated: vec![],
                            });
                        }
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cap.id,
                            code: "S_ACCESS_FILE_DEAD_RULE",
                            generated: vec![],
                        });
                        continue;
                    }
                    // `.git/config` honeypot superseded by mandatory native hidden-segment 403.
                    if pattern == r"^.*/\.git/config$" {
                        for (cid, _) in pending_conds.drain(..) {
                            plan.extra_evals.push(AccessEvaluation {
                                scope,
                                file: asset.source.path.clone(),
                                rule: cid,
                                code: "S_ACCESS_FILE_PROTECTED_OVERRIDE",
                                generated: vec![],
                            });
                        }
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cap.id,
                            code: "S_ACCESS_FILE_PROTECTED_OVERRIDE",
                            generated: vec![],
                        });
                        continue;
                    }
                    let qsa = parse_zrep_flags(flags).ok_or_else(|| {
                        fail(
                            "E_ACCESS_FILE_POLICY",
                            "unsupported RewriteRule flags in zrep .htaccess (only L/QSA/NC internal rewrites are supported)",
                        )
                    })?;
                    let if_missing = match pending_conds.as_slice() {
                        [] => false,
                        [(_, c1), (_, c2)]
                            if (*c1 == ["%{REQUEST_FILENAME}", "!-f"]
                                && *c2 == ["%{REQUEST_FILENAME}", "!-d"])
                                || (*c1 == ["%{REQUEST_FILENAME}", "!-d"]
                                    && *c2 == ["%{REQUEST_FILENAME}", "!-f"]) =>
                        {
                            true
                        }
                        _ => {
                            return Err(fail(
                                "E_ACCESS_FILE_POLICY",
                                "unsupported RewriteCond sequence in zrep .htaccess",
                            ));
                        }
                    };
                    let rewrite = compile_zrep_rewrite(&prefix, pattern, target, if_missing, qsa)
                        .ok_or_else(|| {
                        fail(
                            "E_ACCESS_FILE_POLICY",
                            "unsupported RewriteRule template in zrep .htaccess",
                        )
                    })?;
                    if plan.fastcgi_rewrites.len() >= 32 {
                        return Err(fail(
                            "E_ACCESS_FILE_BUDGET",
                            "compiled FastCGI rewrites exceed 32 rules",
                        ));
                    }
                    plan.fastcgi_rewrites.push(rewrite);
                    for (cid, _) in pending_conds.drain(..) {
                        plan.extra_evals.push(AccessEvaluation {
                            scope,
                            file: asset.source.path.clone(),
                            rule: cid,
                            code: "S_ACCESS_FILE_REWRITE",
                            generated: vec!["fastcgi.rewrites".into()],
                        });
                    }
                    plan.extra_evals.push(AccessEvaluation {
                        scope,
                        file: asset.source.path.clone(),
                        rule: cap.id,
                        code: "S_ACCESS_FILE_REWRITE",
                        generated: vec!["fastcgi.rewrites".into()],
                    });
                    continue;
                }
                _ => {
                    return Err(fail(
                        "E_ACCESS_FILE_POLICY",
                        "unsupported directive in zrep .htaccess",
                    ));
                }
            }
            plan.extra_evals.push(AccessEvaluation {
                scope,
                file: asset.source.path.clone(),
                rule: cap.id,
                code: "S_ACCESS_FILE_METADATA",
                generated: vec!["fastcgi".into()],
            });
        }
        if !pending_conds.is_empty() {
            return Err(fail(
                "E_ACCESS_FILE_POLICY",
                "dangling RewriteCond in zrep .htaccess",
            ));
        }
    }
    Ok(plan)
}
