//! Compile approved fixed PHP entry points; never discover scripts from URLs.

use super::{
    Issue, access, args, issue, name, parent_name, response_headers, rule, scalar, static_files,
    value,
};
use crate::{
    config::{self, Access, Endpoint, ResponseHeader},
    discovery::{Report, Rule, SourceKind},
    migration::{PhpDeployment, PhpEntry},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
};

pub(super) mod application;

pub(super) struct Plan {
    pub path: String,
    pub script: PathBuf,
    pub document_root: PathBuf,
    pub endpoint: Endpoint,
    pub authorization: bool,
    pub request_buffering: bool,
    pub response_buffering: Option<config::FastcgiResponseBuffering>,
    pub authority_policy: config::ProxyAuthority,
    pub server_name_policy: config::FastcgiServerName,
    pub rules: BTreeSet<usize>,
    pub access: Access,
    pub access_rules: BTreeSet<usize>,
    pub response_headers: Vec<ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

fn normal(s: &str) -> bool {
    s.len() <= 8192
        && Path::new(s).is_absolute()
        && !s
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'%' | b'?' | b'#' | b'\\' | b'$' | b'*'))
        && !s.split('/').any(|p| matches!(p, "." | ".."))
        && Path::new(s)
            .components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
}
fn url(s: &str) -> bool {
    config::valid_redirect_prefix(s) && !s.ends_with('/') && !crate::routing::protected(s, &[])
}

fn apache_path(s: &str) -> Option<String> {
    let mut source = s.strip_prefix('^')?.strip_suffix('$')?;
    let mut path = String::new();
    while !source.is_empty() {
        if let Some(rest) = source.strip_prefix("[.]") {
            path.push('.');
            source = rest;
            continue;
        }
        let c = source.chars().next()?;
        if !c.is_ascii_alphanumeric() && !matches!(c, '/' | '-' | '_' | '~') {
            return None;
        }
        path.push(c);
        source = &source[c.len_utf8()..];
    }
    url(&path).then_some(path)
}

fn nginx_endpoint(text: &str) -> Option<Endpoint> {
    if let Some(path) = text.strip_prefix("unix:") {
        normal(path).then(|| Endpoint::Unix { path: path.into() })
    } else {
        text.parse::<SocketAddr>()
            .ok()
            .filter(|a| a.port() != 0)
            .map(|address| Endpoint::Tcp { address })
    }
}
fn apache_target(text: &str, path: &str) -> Option<(Endpoint, PathBuf)> {
    let (unix, url) = if let Some(value) = text.strip_prefix("unix:") {
        let (path, url) = value.split_once('|')?;
        (Some(path), url)
    } else {
        (None, text)
    };
    let tail = url.strip_prefix("fcgi://")?;
    let (authority, base) = tail.split_once('/')?;
    if !config::valid_authority(authority) {
        return None;
    }
    let base = format!("/{base}");
    if !normal(&base)
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    {
        return None;
    }
    let endpoint = match unix {
        Some(socket) if normal(socket) => Endpoint::Unix {
            path: socket.into(),
        },
        Some(_) => return None,
        None => nginx_endpoint(authority)?,
    };
    // The qualified no-substitution form appends the complete matched URI.
    let filename = format!("{base}{path}");
    (Path::new(&filename).extension().is_some_and(|e| e == "php") && normal(&filename))
        .then_some((endpoint, filename.into()))
}

pub(super) fn location<'a>(source: &'a Report, r: &Rule) -> Option<&'a str> {
    if source.source_kind != SourceKind::Nginx
        || !r.block
        || name(source, r) != "location"
        || parent_name(source, r).as_deref() != Some("server")
    {
        return None;
    }
    let [equal, path] = args(source, r.id) else {
        return None;
    };
    (equal == "="
        && url(path)
        && source
            .rules
            .iter()
            .any(|child| child.parent == Some(r.id) && name(source, child) == "fastcgi_pass"))
    .then_some(path.as_str())
}

fn parameter(key: &str, text: &str) -> bool {
    match key {
        "QUERY_STRING" => text == "$query_string",
        "REQUEST_METHOD" => text == "$request_method",
        "CONTENT_TYPE" => text == "$content_type",
        "CONTENT_LENGTH" => text == "$content_length",
        "SCRIPT_FILENAME" => normal(text) || text == "$document_root$fastcgi_script_name",
        "SCRIPT_NAME" => url(text) || text == "$fastcgi_script_name",
        "REQUEST_URI" => text == "$request_uri",
        "DOCUMENT_URI" => matches!(text, "$document_uri" | "$uri"),
        "DOCUMENT_ROOT" => normal(text) || text == "$document_root",
        "SERVER_PROTOCOL" => text == "$server_protocol",
        "REQUEST_SCHEME" => text == "$scheme",
        "HTTPS" => text == "$https",
        "GATEWAY_INTERFACE" => text == "CGI/1.1",
        "SERVER_SOFTWARE" => text == "nginx/$nginx_version",
        "REMOTE_ADDR" => text == "$remote_addr",
        "REMOTE_PORT" => text == "$remote_port",
        "SERVER_ADDR" => text == "$server_addr",
        "SERVER_PORT" => text == "$server_port",
        "SERVER_NAME" => text == "$server_name",
        "REDIRECT_STATUS" => text == "200",
        "PATH_INFO" | "HTTP_PROXY" => text.is_empty(),
        "HTTP_AUTHORIZATION" => matches!(text, "" | "$http_authorization"),
        "HTTP_HOST" => matches!(text, "$host" | "$http_host") || config::valid_authority(text),
        _ => false,
    }
}

fn proxy_scope(source: &Report, r: &Rule) -> bool {
    r.block
        && name(source, r) == "proxy"
        && args(source, r.id) == ["*"]
        && (r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    let a = args(source, r.id);
    let n = name(source, r);
    let parent = parent_name(source, r);
    match source.source_kind {
        SourceKind::Apache => {
            if proxy_scope(source, r) {
                return true;
            }
            if r.block {
                return false;
            }
            let backend = r
                .parent
                .and_then(|id| rule(source, id))
                .is_some_and(|r| proxy_scope(source, r));
            let server = r.parent.is_none() || parent.as_deref() == Some("virtualhost");
            match n.as_str() {
                "proxypassmatch" => {
                    server
                        && matches!(a,[pattern,target,reuse] if apache_path(pattern).and_then(|p|apache_target(target,&p)).is_some() && reuse.eq_ignore_ascii_case("disablereuse=on"))
                }
                "proxyfcgibackendtype" => {
                    (server || backend) && matches!(a,[v] if v.eq_ignore_ascii_case("fpm"))
                }
                "cgipassauth" => {
                    backend
                        && matches!(a,[v] if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("off"))
                }
                "authmerging" => backend && matches!(a,[v] if v.eq_ignore_ascii_case("off")),
                "setenv" => backend && a == ["proxy-sendcl", "1"],
                "require" => {
                    backend
                        && matches!(a,[all,decision] if all=="all" && matches!(decision.as_str(),"granted" | "denied"))
                }
                _ => false,
            }
        }
        SourceKind::Nginx => {
            if r.block {
                return location(source, r).is_some();
            }
            matches!(parent.as_deref(), Some("http" | "server" | "location"))
                && match n.as_str() {
                    "fastcgi_pass" => {
                        parent.as_deref() == Some("location")
                            && matches!(a,[v] if nginx_endpoint(v).is_some())
                    }
                    "fastcgi_param" => {
                        matches!(a,[key,text] if parameter(key,text))
                            || matches!(a,[key,text,flag] if key=="HTTPS" && parameter(key,text) && flag=="if_not_empty")
                    }
                    "fastcgi_buffering"
                    | "fastcgi_next_upstream"
                    | "fastcgi_keep_conn"
                    | "fastcgi_intercept_errors"
                    | "fastcgi_ignore_client_abort" => a == ["off"],
                    "fastcgi_request_buffering" => {
                        matches!(a,[v] if matches!(v.as_str(),"on" | "off"))
                    }
                    "fastcgi_pass_request_headers" | "fastcgi_pass_request_body" => a == ["on"],
                    _ => false,
                }
        }
    }
}

fn present(source: &Report, ids: &[usize]) -> bool {
    ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        let n = name(source, r);
        n == "proxypassmatch"
            || n == "proxy" && !super::balancers::supports(source, r)
            || n.starts_with("proxyfcgi")
            || n.starts_with("fastcgi_")
    })
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    files: Option<&static_files::Plan>,
    origin: &str,
    deployment: Option<PhpDeployment>,
) -> Result<Vec<Plan>, Issue> {
    let fail = |id, code, reason| issue(scope, Some(id), code, reason);
    if deployment.is_none() && !present(source, ids) {
        return Ok(vec![]);
    }
    let deployment=deployment.ok_or_else(||fail(scope,"E_PHP_CONTRACT","PHP declarations require an explicit approved entry list and zubio_fastcgi_v1 parameter policy"))?;
    let request_identity = deployment.parameter_policy == "zubio_fastcgi_request_host_v1";
    if (deployment.parameter_policy != "zubio_fastcgi_v1" && !request_identity)
        || deployment.rewrite_policy.is_some()
        || deployment.environment_policy.is_some()
        || request_identity && source.source_kind != SourceKind::Apache
        || deployment.entries.is_empty()
        || deployment.entries.len() > 32
        || ids.len() > 4096
    {
        return Err(fail(
            scope,
            "E_PHP_CONTRACT",
            "require zubio_fastcgi_v1 or Apache zubio_fastcgi_request_host_v1, 1..32 approved PHP entries and at most 4096 associated source occurrences",
        ));
    }
    let files=files.ok_or_else(||fail(scope,"E_PHP_BASE","PHP entries require a qualified static root contract; no source default content handler is invented"))?;
    let mut approved = BTreeMap::new();
    for entry in deployment.entries {
        if !url(&entry.path)
            || !entry.script.to_str().is_some_and(normal)
            || entry.script.extension().is_none_or(|e| e != "php")
            || !entry.source_script.to_str().is_some_and(normal)
            || entry.source_script.extension().is_none_or(|e| e != "php")
            || approved.insert(entry.path.clone(), entry).is_some()
        {
            return Err(fail(
                scope,
                "E_PHP_ENTRY",
                "approved mappings need unique plain URL paths and explicit normal absolute source/target .php scripts",
            ));
        }
    }
    let mut result = Vec::new();
    match source.source_kind {
        SourceKind::Apache => {
            let backends: Vec<_> = ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| proxy_scope(source, r))
                .collect();
            if backends.len() != 1
                || ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .any(|r| r.block && name(source, r) == "location")
            {
                return Err(fail(
                    scope,
                    "E_PHP_AUTH_SCOPE",
                    "Apache PHP requires one explicit Proxy * grant scope and no unresolved Location authorization interaction",
                ));
            }
            let backend = backends[0].id;
            if args(
                source,
                scalar(source, scope, ids, "setenv", &[Some(backend)])?.map_or(0, |r| r.id),
            ) != ["proxy-sendcl", "1"]
            {
                return Err(fail(
                    backend,
                    "E_PHP_BODY_POLICY",
                    "Apache FastCGI requires SetEnv proxy-sendcl 1 in its qualified Proxy scope so unknown-length PHP uploads receive a counted CONTENT_LENGTH",
                ));
            }
            if args(
                source,
                scalar(source, scope, ids, "require", &[Some(backend)])?.map_or(0, |r| r.id),
            ) != ["all", "granted"]
                || value(
                    source,
                    scalar(source, scope, ids, "authmerging", &[Some(backend)])?,
                )
                .is_none_or(|v| !v.eq_ignore_ascii_case("off"))
            {
                return Err(fail(
                    backend,
                    "E_PHP_AUTH",
                    "Proxy * must explicitly Require all granted with AuthMerging Off; backend restrictions cannot be discarded",
                ));
            }
            let levels = [None, Some(scope), Some(backend)];
            if value(
                source,
                scalar(source, scope, ids, "proxyrequests", &levels)?,
            )
            .is_none_or(|v| !v.eq_ignore_ascii_case("off"))
                || value(
                    source,
                    scalar(source, scope, ids, "proxyfcgibackendtype", &levels)?,
                )
                .is_none_or(|v| !v.eq_ignore_ascii_case("fpm"))
            {
                return Err(fail(
                    scope,
                    "E_PHP_POLICY",
                    "Apache PHP requires explicit ProxyRequests Off and ProxyFCGIBackendType FPM",
                ));
            }
            if ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .any(|r| name(source, r) == "proxypass")
            {
                return Err(fail(
                    scope,
                    "E_PHP_ORDER",
                    "PHP entries cannot coexist with an unresolved Apache ProxyPass route",
                ));
            }
            for r in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| name(source, r) == "proxypassmatch")
            {
                let a = args(source, r.id);
                if r.parent != Some(scope) || !supports(source, r) {
                    return Err(fail(
                        r.id,
                        "E_PHP_SCOPE",
                        "require site-local exact anchored ProxyPassMatch entries without substitutions or extra flags",
                    ));
                }
                let path = apache_path(&a[0])
                    .ok_or_else(|| fail(r.id, "E_PHP_PATH", "unsupported anchored PHP path"))?;
                let entry = approved.remove(&path).ok_or_else(|| {
                    fail(
                        r.id,
                        "E_PHP_ENTRY",
                        "every source PHP path needs exactly one explicit deployment mapping",
                    )
                })?;
                let (endpoint, filename) = apache_target(&a[1], &path).ok_or_else(|| {
                    fail(
                        r.id,
                        "E_PHP_TARGET",
                        "unresolved FastCGI target or appended filename",
                    )
                })?;
                let authorization =
                    value(source, scalar(source, scope, ids, "cgipassauth", &levels)?)
                        .is_some_and(|v| v.eq_ignore_ascii_case("on"));
                if entry.source_script != filename || entry.authorization != authorization {
                    return Err(fail(
                        r.id,
                        "E_PHP_PARAMETERS",
                        "Apache source filename must match the approved implicit URI append; Authorization forwarding must match effective CGIPassAuth (default Off)",
                    ));
                }
                let mut rules = BTreeSet::from([r.id, backend]);
                for inherited in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
                    r.parent == Some(backend)
                        || matches!(
                            name(source, r).as_str(),
                            "proxyfcgibackendtype" | "cgipassauth"
                        )
                }) {
                    rules.insert(inherited.id);
                }
                result.push(finish(
                    source,
                    scope,
                    ids,
                    files,
                    entry,
                    endpoint,
                    &[None, Some(scope)],
                    rules,
                )?);
            }
        }
        SourceKind::Nginx => {
            for loc in ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| location(source, r).is_some())
            {
                let path = location(source, loc)
                    .ok_or_else(|| fail(loc.id, "E_PHP_PATH", "unsupported PHP location"))?;
                let entry = approved.remove(path).ok_or_else(|| {
                    fail(
                        loc.id,
                        "E_PHP_ENTRY",
                        "every source PHP path needs exactly one explicit deployment mapping",
                    )
                })?;
                let levels = [
                    None,
                    rule(source, scope).and_then(|r| r.parent),
                    Some(scope),
                    Some(loc.id),
                ];
                let root = value(source, scalar(source, scope, ids, "root", &levels)?);
                if root.is_none_or(|root| Path::new(root) != files.source_root) {
                    return Err(fail(
                        loc.id,
                        "E_PHP_ROOT",
                        "PHP location must resolve the same literal document root as the explicit files contract",
                    ));
                }
                let pass = scalar(source, scope, ids, "fastcgi_pass", &[Some(loc.id)])?
                    .ok_or_else(|| {
                        fail(
                            loc.id,
                            "E_PHP_TARGET",
                            "require one location-local FastCGI endpoint",
                        )
                    })?;
                let endpoint = value(source, Some(pass))
                    .and_then(nginx_endpoint)
                    .ok_or_else(|| {
                        fail(
                            pass.id,
                            "E_PHP_TARGET",
                            "require numeric TCP or pathname Unix FastCGI transport",
                        )
                    })?;
                let mut rules = BTreeSet::from([loc.id, pass.id]);
                for (key, expected, required) in [
                    ("fastcgi_buffering", "off", true),
                    ("fastcgi_request_buffering", "on", false),
                    ("fastcgi_next_upstream", "off", true),
                    ("fastcgi_keep_conn", "off", false),
                    ("fastcgi_intercept_errors", "off", false),
                    ("fastcgi_ignore_client_abort", "off", false),
                    ("fastcgi_pass_request_headers", "on", false),
                    ("fastcgi_pass_request_body", "on", false),
                ] {
                    let selected = scalar(source, scope, ids, key, &levels)?;
                    if value(source, selected).is_none_or(|v| v != expected)
                        && (required || selected.is_some())
                    {
                        return Err(fail(
                            loc.id,
                            "E_PHP_POLICY",
                            "require response streaming and no-next-upstream policy, counted request buffering, header/body forwarding and qualified no-reuse/interception/cancellation settings",
                        ));
                    }
                    for r in ids
                        .iter()
                        .filter_map(|id| rule(source, *id))
                        .filter(|r| levels.contains(&r.parent) && name(source, r) == key)
                    {
                        rules.insert(r.id);
                    }
                }
                let mut selected = Vec::new();
                for level in levels {
                    let local: Vec<_> = ids
                        .iter()
                        .filter_map(|id| rule(source, *id))
                        .filter(|r| r.parent == level && name(source, r) == "fastcgi_param")
                        .collect();
                    if !local.is_empty() {
                        selected = local;
                    }
                }
                if selected.len() > 128 {
                    return Err(fail(
                        loc.id,
                        "E_PHP_BUDGET",
                        "effective FastCGI parameters exceed 128",
                    ));
                }
                let mut params = BTreeMap::new();
                for r in selected {
                    if !supports(source, r) {
                        return Err(fail(
                            r.id,
                            "E_PHP_PARAMETERS",
                            "FastCGI parameter has no qualified literal or exact known-symbol mapping",
                        ));
                    }
                    let a = args(source, r.id);
                    if params.insert(a[0].as_str(), a[1].as_str()).is_some() {
                        return Err(fail(
                            r.id,
                            "E_PHP_PARAMETERS",
                            "duplicate CGI names cannot be reduced to a guessed value",
                        ));
                    }
                }
                for key in [
                    "QUERY_STRING",
                    "REQUEST_METHOD",
                    "CONTENT_TYPE",
                    "CONTENT_LENGTH",
                    "SCRIPT_FILENAME",
                    "SCRIPT_NAME",
                    "DOCUMENT_ROOT",
                    "REQUEST_URI",
                    "SERVER_PROTOCOL",
                    "REQUEST_SCHEME",
                    "REMOTE_ADDR",
                    "SERVER_NAME",
                    "SERVER_PORT",
                    "HTTP_PROXY",
                ] {
                    if !params.contains_key(key) {
                        return Err(fail(
                            loc.id,
                            "E_PHP_PARAMETERS",
                            "effective parameter array must include the documented CGI request/script/identity fields and suppress HTTP_PROXY; child arrays replace parents",
                        ));
                    }
                }
                let script = if params["SCRIPT_FILENAME"] == "$document_root$fastcgi_script_name" {
                    files.source_root.join(path.trim_start_matches('/'))
                } else {
                    PathBuf::from(params["SCRIPT_FILENAME"])
                };
                if script != entry.source_script
                    || !(params["SCRIPT_NAME"] == "$fastcgi_script_name"
                        || params["SCRIPT_NAME"] == path)
                    || !(params["DOCUMENT_ROOT"] == "$document_root"
                        || Path::new(params["DOCUMENT_ROOT"]) == files.source_root)
                    || params.get("HTTP_HOST").is_some_and(|host| {
                        !matches!(*host, "$host" | "$http_host")
                            && origin
                                .parse::<http::Uri>()
                                .ok()
                                .and_then(|uri| uri.authority().map(ToString::to_string))
                                .is_none_or(|authority| authority != *host)
                    })
                {
                    return Err(fail(
                        loc.id,
                        "E_PHP_PARAMETERS",
                        "resolved source script/name/root and any literal Host must match the approved mapping and public identity",
                    ));
                }
                let source_authorization = params
                    .get("HTTP_AUTHORIZATION")
                    .is_none_or(|v| *v == "$http_authorization");
                if source_authorization != entry.authorization {
                    return Err(fail(
                        loc.id,
                        "E_PHP_PARAMETERS",
                        "approved Authorization forwarding must match the effective source header policy",
                    ));
                }
                for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
                    levels.contains(&r.parent)
                        && matches!(name(source, r).as_str(), "fastcgi_param" | "root")
                }) {
                    rules.insert(r.id);
                }
                let (_, headers) = response_headers::plan(source, scope, ids, &levels)?;
                let (_, access) = access::plan(source, scope, ids, &levels)?;
                for child in ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| r.parent == Some(loc.id))
                {
                    if !rules.contains(&child.id)
                        && !headers.contains(&child.id)
                        && !access.contains(&child.id)
                        && child.code != "I_INCLUDE"
                    {
                        return Err(fail(
                            child.id,
                            "E_PHP_SCOPE",
                            "PHP location contains an unrepresented handler/context or policy",
                        ));
                    }
                }
                result.push(finish(
                    source, scope, ids, files, entry, endpoint, &levels, rules,
                )?);
            }
        }
    }
    if !approved.is_empty() || result.is_empty() {
        return Err(fail(
            scope,
            "E_PHP_ENTRY",
            "deployment PHP mappings must exactly cover resolved source entry points; no script is invented or ignored",
        ));
    }
    if request_identity {
        // ProxyPassMatch selects the proxy namespace; filesystem Directory
        // canonical-name policy is not a CGI identity override on that path.
        let levels = [None, Some(scope)];
        if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            name(source, r) == "usecanonicalname"
                && !levels.contains(&r.parent)
                && parent_name(source, r).as_deref() != Some("directory")
        }) {
            return Err(fail(
                scope,
                "E_PHP_IDENTITY",
                "CGI canonical-name overrides in other contexts are not qualified",
            ));
        }
        let canonical = scalar(source, scope, ids, "usecanonicalname", &levels)?;
        let server_name_policy = match value(source, canonical) {
            None => config::FastcgiServerName::ValidatedName,
            Some(v) if v.eq_ignore_ascii_case("off") => config::FastcgiServerName::ValidatedName,
            Some(v) if v.eq_ignore_ascii_case("on") => config::FastcgiServerName::Configured,
            _ => {
                return Err(fail(
                    scope,
                    "E_PHP_IDENTITY",
                    "CGI identity requires literal On/Off canonical-name policy; DNS or unknown identity is unsupported",
                ));
            }
        };
        for entry in &mut result {
            entry.authority_policy = config::ProxyAuthority::ValidatedRequest;
            entry.server_name_policy = server_name_policy;
            entry.rules.extend(canonical.map(|r| r.id));
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn finish(
    source: &Report,
    scope: usize,
    ids: &[usize],
    files: &static_files::Plan,
    entry: PhpEntry,
    endpoint: Endpoint,
    levels: &[Option<usize>],
    rules: BTreeSet<usize>,
) -> Result<Plan, Issue> {
    let (access, access_rules) = access::plan(source, scope, ids, levels)?;
    let (response_headers, header_rules) = response_headers::plan(source, scope, ids, levels)?;
    Ok(Plan {
        path: entry.path,
        script: entry.script,
        document_root: files.root.clone(),
        endpoint,
        authorization: entry.authorization,
        request_buffering: source.source_kind == SourceKind::Nginx,
        response_buffering: entry.response_buffering,
        authority_policy: config::ProxyAuthority::Configured,
        server_name_policy: config::FastcgiServerName::Configured,
        rules,
        access,
        access_rules,
        response_headers,
        header_rules,
    })
}

pub(super) fn emit_handler(plan: &Plan, upstream: &str) -> io::Result<String> {
    let mut text = format!(
        "        fastcgi {} {{\n            script {}\n            script_name {}\n            document_root {}\n            path_info false\n            authorization {}\n            request_buffering {}\n",
        config::quote(upstream),
        config::quote(
            plan.script
                .to_str()
                .ok_or_else(|| io::Error::other("script must be UTF-8"))?
        ),
        config::quote(&plan.path),
        config::quote(
            plan.document_root
                .to_str()
                .ok_or_else(|| io::Error::other("root must be UTF-8"))?
        ),
        plan.authorization,
        plan.request_buffering
    );
    if let Some(options) = plan.response_buffering {
        text.push_str(&format!(
            "            response_buffering {{\n                memory_bytes {}\n                max_bytes {}\n                timeout_seconds {}\n            }}\n",
            options.memory_bytes, options.max_bytes, options.timeout_seconds
        ));
    }
    if plan.authority_policy == config::ProxyAuthority::ValidatedRequest {
        text.push_str("            authority_policy validated_request\n");
    }
    if plan.server_name_policy == config::FastcgiServerName::ValidatedName {
        text.push_str("            server_name_policy validated_name\n");
    }
    text.push_str("        }\n");
    Ok(text)
}
