//! Strict typed compiler from Zubio `.conf` syntax trees into `Document`.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
};

use super::{
    Access, AccessLogFile, AccessLogFormat, AgentPolicy, BalancePolicy, Balancer, BalancerMember,
    BasicAuth, ClientIp, ClientIpHeader, Document, Endpoint, ErrorDocument, FastcgiEnvironment,
    FastcgiResponseBuffering, FastcgiRewrite, FastcgiServerName, Handler, HeaderOperation,
    HealthCheck, HealthMethod, HttpProtocols, Limits, Listener, LocalError, Logging, MarkdownHtml,
    MimeMode, Pool, PrefixMatch, ProxyAuthority, ProxyMimeTable, ProxyReverse, ProxyTarget,
    QueryGuard, ReadOnly, RedirectAuthority, RedirectQuery, ResponseHeader, Route, Runtime, Site,
    SiteAccessLog, SiteErrorLog, SiteLimits, Spanned, StaticFallback, StaticRepresentation,
    TarpitLimits, Tls, TlsCipher, TlsCrypto, TlsSessions, TlsVersions, TunnelKind,
    UnderscoreHeaders, UploadOverrides, UploadPolicy, Upstream, UpstreamProtocol, UpstreamTls,
    UpstreamTunnel, UrlAccess, UrlMatch, UrlRequirement, blocking_tasks, cache_control,
    frontend_workers, index_files, redirect_status,
    syntax::{Stmt, SyntaxError, Word, parse_ast},
    worker_queue_capacity,
};

type PResult<T> = Result<T, SyntaxError>;

#[cold]
pub(super) fn parse_document(input: &str) -> PResult<Document> {
    let stmts = parse_ast(input)?;
    let mut schema_version: Option<Spanned<u32>> = None;
    let mut runtime: Option<Runtime> = None;
    let mut logging: Option<Logging> = None;
    let mut limits: Option<Limits> = None;
    let mut listeners = Vec::new();
    let mut upstreams = Vec::new();
    let mut balancers = Vec::new();
    let mut proxy_mime_tables = Vec::new();
    let mut sites = Vec::new();

    for stmt in stmts {
        let kw = directive_name(&stmt)?;
        match kw {
            "schema" => {
                no_block(&stmt)?;
                let arg = one_arg(&stmt)?;
                let v = parse_u32(arg)?;
                set_once(
                    &mut schema_version,
                    Spanned::new(v, stmt.span.clone()),
                    &stmt,
                )?;
            }
            "runtime" => {
                no_args(&stmt)?;
                let body = require_block(&stmt)?;
                set_once(&mut runtime, parse_runtime(body)?, &stmt)?;
            }
            "logging" => {
                no_args(&stmt)?;
                let body = require_block(&stmt)?;
                set_once(&mut logging, parse_logging(body)?, &stmt)?;
            }
            "limits" => {
                no_args(&stmt)?;
                let body = require_block(&stmt)?;
                set_once(&mut limits, parse_limits(body)?, &stmt)?;
            }
            "listener" => {
                let listener = parse_listener(&stmt)?;
                listeners.push(Spanned::new(listener, stmt.span));
            }
            "mime_table" => {
                let table = parse_mime_table(&stmt)?;
                proxy_mime_tables.push(Spanned::new(table, stmt.span));
            }
            "upstream" => {
                let upstream = parse_upstream(&stmt)?;
                upstreams.push(Spanned::new(upstream, stmt.span));
            }
            "balancer" => {
                let balancer = parse_balancer(&stmt)?;
                balancers.push(Spanned::new(balancer, stmt.span));
            }
            "site" => {
                let site = parse_site(&stmt)?;
                sites.push(Spanned::new(site, stmt.span));
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown top-level directive",
                    stmt.keyword.span,
                ));
            }
        }
    }

    let schema_version = schema_version
        .ok_or_else(|| SyntaxError::new("missing required `schema` directive", 0..0))?;
    let runtime =
        runtime.ok_or_else(|| SyntaxError::new("missing required `runtime` block", 0..0))?;

    Ok(Document {
        schema_version,
        runtime,
        logging: logging.unwrap_or_default(),
        listeners,
        limits: limits.unwrap_or_default(),
        upstreams,
        balancers,
        proxy_mime_tables,
        sites,
    })
}

fn directive_name(stmt: &Stmt) -> PResult<&str> {
    if stmt.keyword.quoted {
        return Err(SyntaxError::new(
            "directive name must be unquoted",
            stmt.keyword.span.clone(),
        ));
    }
    Ok(stmt.keyword.value.as_str())
}

fn no_args(stmt: &Stmt) -> PResult<()> {
    if let Some(first) = stmt.args.first() {
        return Err(SyntaxError::new("unexpected argument", first.span.clone()));
    }
    Ok(())
}

fn no_block(stmt: &Stmt) -> PResult<()> {
    if stmt.block.is_some() {
        return Err(SyntaxError::new("unexpected block", stmt.span.clone()));
    }
    Ok(())
}

fn require_block(stmt: &Stmt) -> PResult<&[Stmt]> {
    stmt.block
        .as_deref()
        .ok_or_else(|| SyntaxError::new("expected '{ ... }' block", stmt.span.clone()))
}

fn one_arg(stmt: &Stmt) -> PResult<&Word> {
    if stmt.args.len() != 1 {
        return Err(SyntaxError::new(
            "expected exactly one argument",
            stmt.span.clone(),
        ));
    }
    Ok(&stmt.args[0])
}

fn two_args(stmt: &Stmt) -> PResult<(&Word, &Word)> {
    if stmt.args.len() != 2 {
        return Err(SyntaxError::new(
            "expected exactly two arguments",
            stmt.span.clone(),
        ));
    }
    Ok((&stmt.args[0], &stmt.args[1]))
}

fn set_once<T>(slot: &mut Option<T>, value: T, stmt: &Stmt) -> PResult<()> {
    if slot.is_some() {
        return Err(SyntaxError::new(
            "duplicate directive",
            stmt.keyword.span.clone(),
        ));
    }
    *slot = Some(value);
    Ok(())
}

fn mark_seen<'a>(seen: &mut BTreeSet<&'a str>, name: &'a str, stmt: &Stmt) -> PResult<()> {
    if !seen.insert(name) {
        return Err(SyntaxError::new(
            "duplicate directive",
            stmt.keyword.span.clone(),
        ));
    }
    Ok(())
}

fn parse_bool(word: &Word) -> PResult<bool> {
    if word.quoted {
        return Err(SyntaxError::new(
            "boolean must be unquoted true or false",
            word.span.clone(),
        ));
    }
    match word.value.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(SyntaxError::new(
            "expected true or false",
            word.span.clone(),
        )),
    }
}

fn parse_u16(word: &Word) -> PResult<u16> {
    if word.quoted {
        return Err(SyntaxError::new(
            "integer must be unquoted",
            word.span.clone(),
        ));
    }
    word.value
        .parse::<u16>()
        .map_err(|_| SyntaxError::new("invalid unsigned 16-bit integer", word.span.clone()))
}

fn parse_u32(word: &Word) -> PResult<u32> {
    if word.quoted {
        return Err(SyntaxError::new(
            "integer must be unquoted",
            word.span.clone(),
        ));
    }
    word.value
        .parse::<u32>()
        .map_err(|_| SyntaxError::new("invalid unsigned 32-bit integer", word.span.clone()))
}

fn parse_u64(word: &Word) -> PResult<u64> {
    if word.quoted {
        return Err(SyntaxError::new(
            "integer must be unquoted",
            word.span.clone(),
        ));
    }
    word.value
        .parse::<u64>()
        .map_err(|_| SyntaxError::new("invalid unsigned 64-bit integer", word.span.clone()))
}

fn parse_socket_addr(word: &Word) -> PResult<SocketAddr> {
    word.value
        .parse::<SocketAddr>()
        .map_err(|_| SyntaxError::new("invalid socket address", word.span.clone()))
}

fn parse_ip_net(word: &Word) -> PResult<ipnet::IpNet> {
    word.value
        .parse::<ipnet::IpNet>()
        .map_err(|_| SyntaxError::new("invalid CIDR network", word.span.clone()))
}

fn parse_string_list(stmt: &Stmt) -> PResult<Vec<String>> {
    no_block(stmt)?;
    Ok(stmt.args.iter().map(|w| w.value.clone()).collect())
}

fn parse_string_map(stmts: &[Stmt]) -> PResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for stmt in stmts {
        no_block(stmt)?;
        let val = one_arg(stmt)?;
        if map
            .insert(stmt.keyword.value.clone(), val.value.clone())
            .is_some()
        {
            return Err(SyntaxError::new(
                "duplicate map entry",
                stmt.keyword.span.clone(),
            ));
        }
    }
    Ok(map)
}

fn parse_runtime(stmts: &[Stmt]) -> PResult<Runtime> {
    let mut directory = None;
    let mut spool_directory = None;
    let mut blocking_tasks_val = None;
    let mut frontend_workers_val = None;
    let mut worker_queue_capacity_val = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "directory" => set_once(&mut directory, PathBuf::from(&arg.value), stmt)?,
            "spool_directory" => set_once(&mut spool_directory, PathBuf::from(&arg.value), stmt)?,
            "blocking_tasks" => set_once(&mut blocking_tasks_val, parse_u32(arg)?, stmt)?,
            "frontend_workers" => set_once(&mut frontend_workers_val, parse_u32(arg)?, stmt)?,
            "worker_queue_capacity" => {
                set_once(&mut worker_queue_capacity_val, parse_u32(arg)?, stmt)?
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in runtime block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    let directory =
        directory.ok_or_else(|| SyntaxError::new("runtime block requires `directory`", 0..0))?;
    Ok(Runtime {
        directory,
        spool_directory,
        blocking_tasks: blocking_tasks_val.unwrap_or_else(blocking_tasks),
        frontend_workers: frontend_workers_val.unwrap_or_else(frontend_workers),
        worker_queue_capacity: worker_queue_capacity_val.unwrap_or_else(worker_queue_capacity),
    })
}

fn parse_access_log_file(stmt: &Stmt, default_format: AccessLogFormat) -> PResult<AccessLogFile> {
    let path = PathBuf::from(&one_arg(stmt)?.value);
    let mut format = None;
    let mut include_query = None;
    if let Some(sub) = &stmt.block {
        let mut seen = BTreeSet::new();
        for s in sub {
            let skw = directive_name(s)?;
            no_block(s)?;
            mark_seen(&mut seen, skw, s)?;
            let arg = one_arg(s)?;
            match skw {
                "format" => {
                    if arg.quoted {
                        return Err(SyntaxError::new(
                            "access_log format must be an unquoted keyword: vcombined, combined, or common",
                            arg.span.clone(),
                        ));
                    }
                    format = Some(match arg.value.as_str() {
                        "vcombined" => AccessLogFormat::VCombined,
                        "combined" => AccessLogFormat::Combined,
                        "common" => AccessLogFormat::Common,
                        _ => {
                            return Err(SyntaxError::new(
                                "unknown access_log format; expected vcombined, combined, or common",
                                arg.span.clone(),
                            ));
                        }
                    });
                }
                "include_query" => include_query = Some(parse_bool(arg)?),
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in access_log block",
                        s.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(AccessLogFile {
        path,
        format: format.unwrap_or(default_format),
        include_query,
    })
}

fn parse_logging(stmts: &[Stmt]) -> PResult<Logging> {
    let mut logging = Logging::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        match kw {
            "access" => {
                no_block(stmt)?;
                logging.access = parse_bool(one_arg(stmt)?)?;
            }
            "access_log" => {
                logging.access_log = Some(parse_access_log_file(stmt, AccessLogFormat::VCombined)?);
            }
            "error_log" => {
                no_block(stmt)?;
                logging.error_log = Some(PathBuf::from(&one_arg(stmt)?.value));
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in logging block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(logging)
}

fn parse_listener(stmt: &Stmt) -> PResult<Listener> {
    no_block(stmt)?;
    if stmt.args.len() < 2 || stmt.args.len() > 3 {
        return Err(SyntaxError::new(
            "listener expects `<name> <address> [https]`",
            stmt.span.clone(),
        ));
    }
    let name = stmt.args[0].value.clone();
    let address = parse_socket_addr(&stmt.args[1])?;
    let https = if let Some(flag) = stmt.args.get(2) {
        if flag.quoted || flag.value != "https" {
            return Err(SyntaxError::new(
                "expected optional `https` flag",
                flag.span.clone(),
            ));
        }
        true
    } else {
        false
    };
    Ok(Listener {
        name,
        address,
        https,
    })
}

fn parse_mime_table(stmt: &Stmt) -> PResult<ProxyMimeTable> {
    let name = one_arg(stmt)?.value.clone();
    let body = require_block(stmt)?;
    let types = parse_string_map(body)?;
    Ok(ProxyMimeTable { name, types })
}

fn parse_limits(stmts: &[Stmt]) -> PResult<Limits> {
    let mut limits = Limits::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        match kw {
            "tls_sessions" => {
                no_args(stmt)?;
                limits.tls_sessions = parse_tls_sessions(require_block(stmt)?)?;
            }
            "tarpit" => {
                no_args(stmt)?;
                limits.tarpit = parse_tarpit_limits(require_block(stmt)?)?;
            }
            "upload" => {
                no_args(stmt)?;
                limits.upload = parse_upload_policy(require_block(stmt)?)?;
            }
            _ => {
                no_block(stmt)?;
                let arg = one_arg(stmt)?;
                match kw {
                    "connections" => limits.connections = parse_u32(arg)?,
                    "active_requests" => limits.active_requests = parse_u32(arg)?,
                    "upstream_connections" => limits.upstream_connections = parse_u32(arg)?,
                    "idle_pool_pressure" => limits.idle_pool_pressure = parse_bool(arg)?,
                    "per_peer_connections" => limits.per_peer_connections = parse_u32(arg)?,
                    "per_peer_requests" => limits.per_peer_requests = parse_u32(arg)?,
                    "per_peer_requests_per_second" => {
                        limits.per_peer_requests_per_second = parse_u32(arg)?
                    }
                    "per_peer_handshakes" => limits.per_peer_handshakes = parse_u32(arg)?,
                    "handshakes" => limits.handshakes = parse_u32(arg)?,
                    "http2_streams_per_connection" => {
                        limits.http2_streams_per_connection = parse_u32(arg)?
                    }
                    "http2_min_streams_per_connection" => {
                        limits.http2_min_streams_per_connection = parse_u32(arg)?
                    }
                    "http2_max_glitches" => limits.http2_max_glitches = parse_u32(arg)?,
                    "http2_max_total_streams" => limits.http2_max_total_streams = parse_u32(arg)?,
                    "http2_upload_window_bytes" => {
                        limits.http2_upload_window_bytes = parse_u32(arg)?
                    }
                    "http2_upload_budget_bytes" => {
                        limits.http2_upload_budget_bytes = parse_u64(arg)?
                    }
                    "header_bytes" => limits.header_bytes = parse_u32(arg)?,
                    "header_count" => limits.header_count = parse_u32(arg)?,
                    "request_target_bytes" => limits.request_target_bytes = parse_u32(arg)?,
                    "body_bytes" => limits.body_bytes = parse_u64(arg)?,
                    "stream_buffer_bytes" => limits.stream_buffer_bytes = parse_u32(arg)?,
                    "buffered_bytes" => limits.buffered_bytes = parse_u64(arg)?,
                    "spool_file_bytes" => limits.spool_file_bytes = parse_u32(arg)?,
                    "spool_bytes" => limits.spool_bytes = parse_u64(arg)?,
                    "spool_uploads" => limits.spool_uploads = parse_u32(arg)?,
                    "fpm_buffered_responses" => limits.fpm_buffered_responses = parse_u32(arg)?,
                    "spool_timeout_seconds" => limits.spool_timeout_seconds = parse_u32(arg)?,
                    "handshake_timeout_seconds" => {
                        limits.handshake_timeout_seconds = parse_u32(arg)?
                    }
                    "header_timeout_seconds" => limits.header_timeout_seconds = parse_u32(arg)?,
                    "progress_timeout_seconds" => limits.progress_timeout_seconds = parse_u32(arg)?,
                    "idle_timeout_seconds" => limits.idle_timeout_seconds = parse_u32(arg)?,
                    "shutdown_timeout_seconds" => limits.shutdown_timeout_seconds = parse_u32(arg)?,
                    _ => {
                        return Err(SyntaxError::new(
                            "unknown directive in limits block",
                            stmt.keyword.span.clone(),
                        ));
                    }
                }
            }
        }
    }
    if !seen.contains("per_peer_handshakes")
        && limits.handshakes > 0
        && limits.per_peer_connections > 0
    {
        limits.per_peer_handshakes = limits
            .per_peer_handshakes
            .min(limits.handshakes)
            .min(limits.per_peer_connections);
    }
    Ok(limits)
}

fn parse_tls_sessions(stmts: &[Stmt]) -> PResult<TlsSessions> {
    let mut sessions = TlsSessions::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "entries" => sessions.entries = parse_u32(arg)?,
            "bytes" => sessions.bytes = parse_u64(arg)?,
            "lifetime_seconds" => sessions.lifetime_seconds = parse_u32(arg)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in tls_sessions block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(sessions)
}

fn parse_tarpit_limits(stmts: &[Stmt]) -> PResult<TarpitLimits> {
    let mut tarpit = TarpitLimits::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "concurrency" => tarpit.concurrency = parse_u32(arg)?,
            "per_peer" => tarpit.per_peer = parse_u32(arg)?,
            "buffered_bytes" => tarpit.buffered_bytes = parse_u32(arg)?,
            "max_duration_seconds" => tarpit.max_duration_seconds = parse_u32(arg)?,
            "drip_interval_seconds" => tarpit.drip_interval_seconds = parse_u32(arg)?,
            "reputation_entries" => tarpit.reputation_entries = parse_u32(arg)?,
            "reputation_ttl_seconds" => tarpit.reputation_ttl_seconds = parse_u32(arg)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in tarpit limits block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(tarpit)
}

fn parse_upload_policy(stmts: &[Stmt]) -> PResult<UploadPolicy> {
    let mut policy = UploadPolicy::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "max_duration_seconds" => policy.max_duration_seconds = parse_u32(arg)?,
            "min_rate_bytes_per_second" => policy.min_rate_bytes_per_second = parse_u32(arg)?,
            "rate_window_seconds" => policy.rate_window_seconds = parse_u32(arg)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in upload block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_upload_overrides(stmts: &[Stmt]) -> PResult<UploadOverrides> {
    let mut overrides = UploadOverrides::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "max_duration_seconds" => overrides.max_duration_seconds = Some(parse_u32(arg)?),
            "min_rate_bytes_per_second" => {
                overrides.min_rate_bytes_per_second = Some(parse_u32(arg)?)
            }
            "rate_window_seconds" => overrides.rate_window_seconds = Some(parse_u32(arg)?),
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in upload block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(overrides)
}

fn parse_upstream(stmt: &Stmt) -> PResult<Upstream> {
    let (name_w, proto_w) = two_args(stmt)?;
    let protocol = match proto_w.value.as_str() {
        "http" => UpstreamProtocol::Http,
        "fastcgi" => UpstreamProtocol::Fastcgi,
        #[cfg(feature = "experimental-phpd")]
        "phpd" => UpstreamProtocol::Phpd,
        _ => {
            return Err(SyntaxError::new(
                "unknown upstream protocol",
                proto_w.span.clone(),
            ));
        }
    };
    let body = require_block(stmt)?;
    let mut endpoint: Option<Endpoint> = None;
    let mut authority: Option<String> = None;
    let mut tls: Option<UpstreamTls> = None;
    let mut tunnel: Option<UpstreamTunnel> = None;
    let mut pool: Option<Pool> = None;

    for child in body {
        let kw = directive_name(child)?;
        match kw {
            "tcp" => {
                no_block(child)?;
                let addr = parse_socket_addr(one_arg(child)?)?;
                set_once(&mut endpoint, Endpoint::Tcp { address: addr }, child)?;
            }
            "unix" => {
                no_block(child)?;
                let path = PathBuf::from(&one_arg(child)?.value);
                set_once(&mut endpoint, Endpoint::Unix { path }, child)?;
            }
            "host" => {
                no_block(child)?;
                let (host_w, port_w) = two_args(child)?;
                set_once(
                    &mut endpoint,
                    Endpoint::Host {
                        host: host_w.value.clone(),
                        port: parse_u16(port_w)?,
                    },
                    child,
                )?;
            }
            "authority" => {
                no_block(child)?;
                set_once(&mut authority, one_arg(child)?.value.clone(), child)?;
            }
            "tls" => {
                no_args(child)?;
                set_once(&mut tls, parse_upstream_tls(require_block(child)?)?, child)?;
            }
            "tunnel" => {
                no_block(child)?;
                let (kind_w, iface_w) = two_args(child)?;
                let kind = match kind_w.value.as_str() {
                    "wireguard" => TunnelKind::Wireguard,
                    _ => {
                        return Err(SyntaxError::new("unknown tunnel kind", kind_w.span.clone()));
                    }
                };
                set_once(
                    &mut tunnel,
                    UpstreamTunnel::new(kind, iface_w.value.clone()),
                    child,
                )?;
            }
            "pool" => {
                no_args(child)?;
                set_once(
                    &mut pool,
                    parse_pool(require_block(child)?, &protocol)?,
                    child,
                )?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in upstream block",
                    child.keyword.span.clone(),
                ));
            }
        }
    }

    let endpoint = endpoint.ok_or_else(|| {
        SyntaxError::new(
            "upstream requires a `tcp` or `unix` endpoint",
            stmt.span.clone(),
        )
    })?;
    let pool = pool.unwrap_or_else(|| {
        let mut p = Pool::default();
        if protocol != UpstreamProtocol::Http {
            p.reuse = false;
            p.idle_connections = 0;
        }
        p
    });
    Ok(Upstream {
        name: name_w.value.clone(),
        protocol,
        endpoint,
        authority,
        tls,
        tunnel,
        pool,
    })
}

fn parse_upstream_tls(stmts: &[Stmt]) -> PResult<UpstreamTls> {
    let mut server_name = None;
    let mut ca_certificate = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "server_name" => set_once(&mut server_name, arg.value.clone(), stmt)?,
            "ca_certificate" => set_once(&mut ca_certificate, PathBuf::from(&arg.value), stmt)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in upstream tls block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(UpstreamTls {
        server_name: server_name
            .ok_or_else(|| SyntaxError::new("upstream tls requires `server_name`", 0..0))?,
        ca_certificate: ca_certificate
            .ok_or_else(|| SyntaxError::new("upstream tls requires `ca_certificate`", 0..0))?,
    })
}

fn parse_pool(stmts: &[Stmt], protocol: &UpstreamProtocol) -> PResult<Pool> {
    let mut pool = Pool::default();
    if *protocol != UpstreamProtocol::Http {
        pool.reuse = false;
        pool.idle_connections = 0;
    }
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "connections" => pool.connections = parse_u32(arg)?,
            "min_connections" => pool.min_connections = Some(parse_u32(arg)?),
            "full_connections" => pool.full_connections = Some(parse_u32(arg)?),
            "idle_connections" => pool.idle_connections = parse_u32(arg)?,
            "idle_decay_seconds" => pool.idle_decay_seconds = Some(parse_u32(arg)?),
            "waiting_requests" => pool.waiting_requests = parse_u32(arg)?,
            "wait_timeout_seconds" => pool.wait_timeout_seconds = parse_u32(arg)?,
            "connect_timeout_seconds" => pool.connect_timeout_seconds = parse_u32(arg)?,
            "idle_timeout_seconds" => pool.idle_timeout_seconds = parse_u32(arg)?,
            "max_age_seconds" => pool.max_age_seconds = parse_u32(arg)?,
            "max_requests" => pool.max_requests = parse_u32(arg)?,
            "reuse" => pool.reuse = parse_bool(arg)?,
            "tcp_keepalive" => pool.tcp_keepalive = parse_bool(arg)?,
            "response_timeout_seconds" => pool.response_timeout_seconds = Some(parse_u32(arg)?),
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in pool block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(pool)
}

fn parse_balancer(stmt: &Stmt) -> PResult<Balancer> {
    let name = one_arg(stmt)?.value.clone();
    let body = require_block(stmt)?;
    let mut policy = None;
    let mut members = Vec::new();
    let mut failure_statuses = None;
    let mut retry_seconds = None;
    let mut passive_fails = None;
    let mut slowstart_seconds = None;
    let mut preserve_state_on_reload = None;
    let mut health = None;

    for child in body {
        let kw = directive_name(child)?;
        match kw {
            "policy" => {
                no_block(child)?;
                let arg = one_arg(child)?;
                let value = match arg.value.as_str() {
                    "round_robin" => BalancePolicy::RoundRobin,
                    "least_connections" => BalancePolicy::LeastConnections,
                    _ => {
                        return Err(SyntaxError::new(
                            "balancer policy must be round_robin or least_connections",
                            arg.span.clone(),
                        ));
                    }
                };
                set_once(&mut policy, value, child)?;
            }
            "member" => {
                no_block(child)?;
                let (upstream, weight, backup) = match child.args.as_slice() {
                    [u] => (u.value.clone(), 1u16, false),
                    [u, b] if !b.quoted && b.value == "backup" => (u.value.clone(), 1u16, true),
                    [u, k, w] if !k.quoted && k.value == "weight" => {
                        (u.value.clone(), parse_u16(w)?, false)
                    }
                    [u, k, w, b]
                        if !k.quoted && k.value == "weight" && !b.quoted && b.value == "backup" =>
                    {
                        (u.value.clone(), parse_u16(w)?, true)
                    }
                    [u, b, k, w]
                        if !b.quoted && b.value == "backup" && !k.quoted && k.value == "weight" =>
                    {
                        (u.value.clone(), parse_u16(w)?, true)
                    }
                    _ => {
                        return Err(SyntaxError::new(
                            "member expects `<upstream> [weight <u16>] [backup]`",
                            child.span.clone(),
                        ));
                    }
                };
                members.push(BalancerMember {
                    upstream,
                    weight,
                    backup,
                });
            }
            "failure_statuses" => {
                no_block(child)?;
                let mut codes = Vec::with_capacity(child.args.len());
                for arg in &child.args {
                    codes.push(parse_u16(arg)?);
                }
                set_once(&mut failure_statuses, codes, child)?;
            }
            "retry_seconds" => {
                no_block(child)?;
                set_once(&mut retry_seconds, parse_u32(one_arg(child)?)?, child)?;
            }
            "passive_fails" => {
                no_block(child)?;
                set_once(&mut passive_fails, parse_u16(one_arg(child)?)?, child)?;
            }
            "slowstart_seconds" => {
                no_block(child)?;
                set_once(&mut slowstart_seconds, parse_u32(one_arg(child)?)?, child)?;
            }
            "preserve_state_on_reload" => {
                no_block(child)?;
                set_once(
                    &mut preserve_state_on_reload,
                    parse_bool(one_arg(child)?)?,
                    child,
                )?;
            }
            "health" => {
                let path = one_arg(child)?.value.clone();
                let hc = parse_health_check(path, child.block.as_deref().unwrap_or(&[]))?;
                set_once(&mut health, hc, child)?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in balancer block",
                    child.keyword.span.clone(),
                ));
            }
        }
    }

    Ok(Balancer {
        name,
        policy: policy.unwrap_or_default(),
        members,
        failure_statuses: failure_statuses.unwrap_or_default(),
        retry_seconds: retry_seconds.unwrap_or(60),
        passive_fails: passive_fails.unwrap_or(3),
        slowstart_seconds: slowstart_seconds.unwrap_or(0),
        preserve_state_on_reload: preserve_state_on_reload.unwrap_or(false),
        health,
    })
}

fn parse_health_check(path: String, stmts: &[Stmt]) -> PResult<HealthCheck> {
    let mut check = HealthCheck {
        path,
        method: HealthMethod::Head,
        interval_seconds: 30,
        fast_interval_seconds: None,
        timeout_seconds: 3,
        passes: 2,
        fails: 3,
        drain_status: None,
    };
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "method" => {
                check.method = match arg.value.as_str() {
                    "HEAD" => HealthMethod::Head,
                    "GET" => HealthMethod::Get,
                    _ => {
                        return Err(SyntaxError::new(
                            "health method must be HEAD or GET",
                            arg.span.clone(),
                        ));
                    }
                };
            }
            "interval_seconds" => check.interval_seconds = parse_u32(arg)?,
            "fast_interval_seconds" => check.fast_interval_seconds = Some(parse_u32(arg)?),
            "timeout_seconds" => check.timeout_seconds = parse_u32(arg)?,
            "passes" => check.passes = parse_u16(arg)?,
            "fails" => check.fails = parse_u16(arg)?,
            "drain_status" => check.drain_status = Some(parse_u16(arg)?),
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in health block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(check)
}

fn parse_site(stmt: &Stmt) -> PResult<Site> {
    let names: Vec<String> = stmt.args.iter().map(|w| w.value.clone()).collect();
    let body = require_block(stmt)?;
    let mut public_origin = None;
    let mut listeners = None;
    let mut limits = None;
    let mut merge_slashes = None;
    let mut preserve_encoded_slashes = None;
    let mut default_charset = None;
    let mut tls = None;
    let mut agent_policy = None;
    let mut basic_auth = None;
    let mut local_errors = Vec::new();
    let mut error_documents = Vec::new();
    let mut query_guards = Vec::new();
    let mut read_only = None;
    let mut client_ip = None;
    let mut well_known = None;
    let mut access = None;
    let mut url_access = Vec::new();
    let mut response_headers = Vec::new();
    let mut access_log = None;
    let mut access_log_query = None;
    let mut error_log = None;
    let mut routes = Vec::new();

    for child in body {
        let kw = directive_name(child)?;
        match kw {
            "origin" => {
                no_block(child)?;
                set_once(&mut public_origin, one_arg(child)?.value.clone(), child)?;
            }
            "listeners" => {
                set_once(&mut listeners, parse_string_list(child)?, child)?;
            }
            "merge_slashes" => {
                no_block(child)?;
                set_once(&mut merge_slashes, parse_bool(one_arg(child)?)?, child)?;
            }
            "preserve_encoded_slashes" => {
                no_block(child)?;
                set_once(
                    &mut preserve_encoded_slashes,
                    parse_bool(one_arg(child)?)?,
                    child,
                )?;
            }
            "default_charset" => {
                no_block(child)?;
                set_once(&mut default_charset, one_arg(child)?.value.clone(), child)?;
            }
            "well_known" => {
                set_once(&mut well_known, parse_string_list(child)?, child)?;
            }
            "limits" => {
                no_args(child)?;
                set_once(
                    &mut limits,
                    parse_site_limits(require_block(child)?)?,
                    child,
                )?;
            }
            "tls" => {
                no_args(child)?;
                set_once(&mut tls, parse_tls(require_block(child)?)?, child)?;
            }
            "agent_policy" => {
                no_args(child)?;
                set_once(
                    &mut agent_policy,
                    parse_agent_policy(require_block(child)?)?,
                    child,
                )?;
            }
            "basic_auth" => {
                no_args(child)?;
                set_once(
                    &mut basic_auth,
                    parse_basic_auth(require_block(child)?)?,
                    child,
                )?;
            }
            "local_error" => {
                no_block(child)?;
                if child.args.len() != 3 {
                    return Err(SyntaxError::new(
                        "local_error expects `<status> <content_type> <body>`",
                        child.span.clone(),
                    ));
                }
                local_errors.push(LocalError {
                    status: parse_u16(&child.args[0])?,
                    content_type: child.args[1].value.clone(),
                    body: child.args[2].value.clone(),
                });
            }
            "error_document" => {
                no_block(child)?;
                let (status_w, path_w) = two_args(child)?;
                error_documents.push(ErrorDocument {
                    status: parse_u16(status_w)?,
                    path: path_w.value.clone(),
                });
            }
            "query_guard" => {
                no_block(child)?;
                if child.args.len() < 3 {
                    return Err(SyntaxError::new(
                        "query_guard expects `<status> <exact_path> <param...>`",
                        child.span.clone(),
                    ));
                }
                let status = parse_u16(&child.args[0])?;
                let exact_path = child.args[1].value.clone();
                let require_all_params = child.args[2..].iter().map(|w| w.value.clone()).collect();
                query_guards.push(QueryGuard {
                    exact_path,
                    require_all_params,
                    status,
                });
            }
            "read_only" => {
                let marker = PathBuf::from(&one_arg(child)?.value);
                let mut exempt_paths = Vec::new();
                if let Some(sub) = &child.block {
                    let mut seen = BTreeSet::new();
                    for s in sub {
                        let skw = directive_name(s)?;
                        mark_seen(&mut seen, skw, s)?;
                        match skw {
                            "exempt_paths" => exempt_paths = parse_string_list(s)?,
                            _ => {
                                return Err(SyntaxError::new(
                                    "unknown directive in read_only block",
                                    s.keyword.span.clone(),
                                ));
                            }
                        }
                    }
                }
                set_once(
                    &mut read_only,
                    ReadOnly {
                        marker,
                        exempt_paths,
                    },
                    child,
                )?;
            }
            "client_ip" => {
                no_block(child)?;
                let Some(header_w) = child.args.first() else {
                    return Err(SyntaxError::new(
                        "client_ip expects `<header> <cidr>...`",
                        child.span.clone(),
                    ));
                };
                let header = match header_w.value.as_str() {
                    "cf-connecting-ip" => ClientIpHeader::Cloudflare,
                    "x-real-ip" => ClientIpHeader::RealIp,
                    "x-forwarded-for" => ClientIpHeader::ForwardedFor,
                    _ => {
                        return Err(SyntaxError::new(
                            "unknown client_ip header",
                            header_w.span.clone(),
                        ));
                    }
                };
                let mut trusted_proxies = Vec::with_capacity(child.args.len().saturating_sub(1));
                for arg in &child.args[1..] {
                    trusted_proxies.push(parse_ip_net(arg)?);
                }
                set_once(
                    &mut client_ip,
                    ClientIp {
                        header,
                        trusted_proxies,
                    },
                    child,
                )?;
            }
            "access" => {
                no_args(child)?;
                set_once(&mut access, parse_access(require_block(child)?)?, child)?;
            }
            "url_access" => {
                url_access.push(parse_url_access(child)?);
            }
            "header" => {
                response_headers.push(parse_response_header(child)?);
            }
            "access_log" => {
                let arg = one_arg(child)?;
                let value = if !arg.quoted && arg.value == "off" {
                    no_block(child)?;
                    SiteAccessLog::Off
                } else {
                    SiteAccessLog::File(parse_access_log_file(child, AccessLogFormat::Combined)?)
                };
                set_once(&mut access_log, value, child)?;
            }
            "access_log_query" => {
                no_block(child)?;
                set_once(&mut access_log_query, parse_bool(one_arg(child)?)?, child)?;
            }
            "error_log" => {
                no_block(child)?;
                let arg = one_arg(child)?;
                let value = if !arg.quoted && arg.value == "off" {
                    SiteErrorLog::Off
                } else {
                    SiteErrorLog::File(PathBuf::from(&arg.value))
                };
                set_once(&mut error_log, value, child)?;
            }
            "route" | "exact" => {
                let route = parse_route(child)?;
                routes.push(Spanned::new(route, child.span.clone()));
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in site block",
                    child.keyword.span.clone(),
                ));
            }
        }
    }

    let public_origin = public_origin
        .ok_or_else(|| SyntaxError::new("site block requires `origin`", stmt.span.clone()))?;
    Ok(Site {
        names,
        public_origin,
        listeners,
        limits: limits.unwrap_or_default(),
        merge_slashes: merge_slashes.unwrap_or(false),
        preserve_encoded_slashes: preserve_encoded_slashes.unwrap_or(false),
        default_charset,
        tls,
        agent_policy,
        basic_auth,
        local_errors,
        error_documents,
        query_guards,
        read_only,
        client_ip,
        well_known: well_known.unwrap_or_default(),
        access: access.unwrap_or_default(),
        url_access,
        response_headers,
        access_log,
        access_log_query,
        error_log,
        routes,
    })
}

fn parse_site_limits(stmts: &[Stmt]) -> PResult<SiteLimits> {
    let mut limits = SiteLimits::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        match kw {
            "active_requests" => {
                no_block(stmt)?;
                limits.active_requests = Some(parse_u32(one_arg(stmt)?)?);
            }
            "body_bytes" => {
                no_block(stmt)?;
                limits.body_bytes = Some(parse_u64(one_arg(stmt)?)?);
            }
            "http1_keepalive_requests" => {
                no_block(stmt)?;
                limits.http1_keepalive_requests = Some(parse_u32(one_arg(stmt)?)?);
            }
            "upload" => {
                no_args(stmt)?;
                limits.upload = parse_upload_overrides(require_block(stmt)?)?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in site limits block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(limits)
}

fn parse_tls(stmts: &[Stmt]) -> PResult<Tls> {
    let mut certificate = None;
    let mut chain_certificate = None;
    let mut key = None;
    let mut http_protocols = None;
    let mut crypto = None;

    for stmt in stmts {
        let kw = directive_name(stmt)?;
        match kw {
            "certificate" => {
                no_block(stmt)?;
                set_once(&mut certificate, PathBuf::from(&one_arg(stmt)?.value), stmt)?;
            }
            "chain_certificate" => {
                no_block(stmt)?;
                set_once(
                    &mut chain_certificate,
                    PathBuf::from(&one_arg(stmt)?.value),
                    stmt,
                )?;
            }
            "key" => {
                no_block(stmt)?;
                set_once(&mut key, PathBuf::from(&one_arg(stmt)?.value), stmt)?;
            }
            "http_protocols" => {
                no_block(stmt)?;
                let arg = one_arg(stmt)?;
                let value = match arg.value.as_str() {
                    "http1" => HttpProtocols::Http1,
                    "http2_http1" => HttpProtocols::Http2Http1,
                    _ => {
                        return Err(SyntaxError::new(
                            "unknown http_protocols value",
                            arg.span.clone(),
                        ));
                    }
                };
                set_once(&mut http_protocols, value, stmt)?;
            }
            "crypto" => {
                no_args(stmt)?;
                set_once(&mut crypto, parse_tls_crypto(require_block(stmt)?)?, stmt)?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in tls block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }

    Ok(Tls {
        certificate: certificate
            .ok_or_else(|| SyntaxError::new("tls block requires `certificate`", 0..0))?,
        chain_certificate,
        key: key.ok_or_else(|| SyntaxError::new("tls block requires `key`", 0..0))?,
        http_protocols: http_protocols.unwrap_or_default(),
        crypto: crypto.unwrap_or_default(),
    })
}

fn parse_tls_crypto(stmts: &[Stmt]) -> PResult<TlsCrypto> {
    let mut crypto = TlsCrypto::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        match kw {
            "versions" => {
                let arg = one_arg(stmt)?;
                crypto.versions = match arg.value.as_str() {
                    "tls12" => TlsVersions::Tls12,
                    "tls13" => TlsVersions::Tls13,
                    "tls12_tls13" => TlsVersions::Tls12Tls13,
                    _ => {
                        return Err(SyntaxError::new(
                            "unknown tls versions value",
                            arg.span.clone(),
                        ));
                    }
                };
            }
            "cipher_suites" => {
                let mut suites = Vec::with_capacity(stmt.args.len());
                for arg in &stmt.args {
                    let suite = match arg.value.as_str() {
                        "tls13_aes256_gcm_sha384" => TlsCipher::Tls13Aes256GcmSha384,
                        "tls13_aes128_gcm_sha256" => TlsCipher::Tls13Aes128GcmSha256,
                        "tls13_chacha20_poly1305_sha256" => TlsCipher::Tls13Chacha20Poly1305Sha256,
                        "ecdhe_ecdsa_aes256_gcm_sha384" => TlsCipher::EcdheEcdsaAes256GcmSha384,
                        "ecdhe_ecdsa_aes128_gcm_sha256" => TlsCipher::EcdheEcdsaAes128GcmSha256,
                        "ecdhe_ecdsa_chacha20_poly1305_sha256" => {
                            TlsCipher::EcdheEcdsaChacha20Poly1305Sha256
                        }
                        "ecdhe_rsa_aes256_gcm_sha384" => TlsCipher::EcdheRsaAes256GcmSha384,
                        "ecdhe_rsa_aes128_gcm_sha256" => TlsCipher::EcdheRsaAes128GcmSha256,
                        "ecdhe_rsa_chacha20_poly1305_sha256" => {
                            TlsCipher::EcdheRsaChacha20Poly1305Sha256
                        }
                        _ => {
                            return Err(SyntaxError::new(
                                "unknown tls cipher suite",
                                arg.span.clone(),
                            ));
                        }
                    };
                    suites.push(suite);
                }
                crypto.cipher_suites = suites;
            }
            "prefer_server_ciphers" => {
                crypto.prefer_server_ciphers = parse_bool(one_arg(stmt)?)?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in tls crypto block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(crypto)
}

fn parse_agent_policy(stmts: &[Stmt]) -> PResult<AgentPolicy> {
    let mut title = None;
    let mut description = None;
    let mut markdown_paths = None;
    let mut documentation_paths = None;
    let mut requests_per_minute = None;
    let mut token_budget = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        match kw {
            "title" => set_once(&mut title, one_arg(stmt)?.value.clone(), stmt)?,
            "description" => set_once(&mut description, one_arg(stmt)?.value.clone(), stmt)?,
            "markdown_paths" => set_once(&mut markdown_paths, parse_string_list(stmt)?, stmt)?,
            "documentation_paths" => {
                set_once(&mut documentation_paths, parse_string_list(stmt)?, stmt)?
            }
            "requests_per_minute" => {
                set_once(&mut requests_per_minute, parse_u32(one_arg(stmt)?)?, stmt)?
            }
            "token_budget" => set_once(&mut token_budget, parse_u32(one_arg(stmt)?)?, stmt)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in agent_policy block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(AgentPolicy {
        title: title.ok_or_else(|| SyntaxError::new("agent_policy requires `title`", 0..0))?,
        description: description.unwrap_or_default(),
        markdown_paths: markdown_paths.unwrap_or_default(),
        documentation_paths: documentation_paths.unwrap_or_default(),
        requests_per_minute,
        token_budget,
    })
}

fn parse_basic_auth(stmts: &[Stmt]) -> PResult<BasicAuth> {
    let mut realm = None;
    let mut user_file = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "realm" => set_once(&mut realm, arg.value.clone(), stmt)?,
            "user_file" => set_once(&mut user_file, PathBuf::from(&arg.value), stmt)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in basic_auth block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(BasicAuth {
        realm: realm.ok_or_else(|| SyntaxError::new("basic_auth requires `realm`", 0..0))?,
        user_file: user_file
            .ok_or_else(|| SyntaxError::new("basic_auth requires `user_file`", 0..0))?,
    })
}

fn parse_access(stmts: &[Stmt]) -> PResult<Access> {
    let mut allow = None;
    let mut deny = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        let mut nets = Vec::with_capacity(stmt.args.len());
        for arg in &stmt.args {
            nets.push(parse_ip_net(arg)?);
        }
        match kw {
            "allow" => set_once(&mut allow, nets, stmt)?,
            "deny" => set_once(&mut deny, nets, stmt)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in access block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(Access {
        allow,
        deny: deny.unwrap_or_default(),
    })
}

fn parse_url_access(stmt: &Stmt) -> PResult<UrlAccess> {
    let (prefix_w, req_w) = two_args(stmt)?;
    let require = match req_w.value.as_str() {
        "local" => UrlRequirement::Local,
        "all_denied" => UrlRequirement::AllDenied,
        _ => {
            return Err(SyntaxError::new(
                "url_access requirement must be `local` or `all_denied`",
                req_w.span.clone(),
            ));
        }
    };
    let mut match_kind = UrlMatch::Prefix;
    let mut case_insensitive = false;
    if let Some(sub) = &stmt.block {
        let mut seen = BTreeSet::new();
        for s in sub {
            let skw = directive_name(s)?;
            no_block(s)?;
            mark_seen(&mut seen, skw, s)?;
            let arg = one_arg(s)?;
            match skw {
                "match_kind" => {
                    match_kind = match arg.value.as_str() {
                        "prefix" => UrlMatch::Prefix,
                        "literal" => UrlMatch::Literal,
                        "exact" => UrlMatch::Exact,
                        "hidden_segments" => UrlMatch::HiddenSegments,
                        _ => {
                            return Err(SyntaxError::new(
                                "unknown url_access match_kind",
                                arg.span.clone(),
                            ));
                        }
                    };
                }
                "case_insensitive" => case_insensitive = parse_bool(arg)?,
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in url_access block",
                        s.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(UrlAccess {
        prefix: prefix_w.value.clone(),
        require,
        match_kind,
        case_insensitive,
    })
}

fn parse_response_header(stmt: &Stmt) -> PResult<ResponseHeader> {
    no_block(stmt)?;
    let Some(op_w) = stmt.args.first() else {
        return Err(SyntaxError::new(
            "header expects `<set|add|prepend|remove> <name> ...`",
            stmt.span.clone(),
        ));
    };
    let operation = match op_w.value.as_str() {
        "set" => HeaderOperation::Set,
        "add" => HeaderOperation::Add,
        "prepend" => HeaderOperation::Prepend,
        "remove" => HeaderOperation::Remove,
        _ => {
            return Err(SyntaxError::new(
                "header operation must be set, add, prepend, or remove",
                op_w.span.clone(),
            ));
        }
    };
    let Some(name_w) = stmt.args.get(1) else {
        return Err(SyntaxError::new(
            "header requires a field name",
            stmt.span.clone(),
        ));
    };
    let (value, rest_idx) = if operation == HeaderOperation::Remove {
        (None, 2usize)
    } else {
        let Some(val_w) = stmt.args.get(2) else {
            return Err(SyntaxError::new(
                "header operation requires a value",
                stmt.span.clone(),
            ));
        };
        (Some(val_w.value.clone()), 3usize)
    };
    let statuses = if let Some(rest) = stmt.args.get(rest_idx..)
        && !rest.is_empty()
    {
        if rest[0].quoted || rest[0].value != "statuses" {
            return Err(SyntaxError::new(
                "expected optional `statuses <code...>`",
                rest[0].span.clone(),
            ));
        }
        let mut codes = Vec::with_capacity(rest.len().saturating_sub(1));
        for w in &rest[1..] {
            codes.push(parse_u16(w)?);
        }
        Some(codes)
    } else {
        None
    };
    Ok(ResponseHeader {
        name: name_w.value.clone(),
        operation,
        value,
        statuses,
    })
}

fn parse_route(stmt: &Stmt) -> PResult<Route> {
    let kw = directive_name(stmt)?;
    let (exact, prefix, prefix_match) = match kw {
        "exact" => (
            Some(one_arg(stmt)?.value.clone()),
            None,
            PrefixMatch::Segment,
        ),
        "route" => match stmt.args.as_slice() {
            [p] => (None, Some(p.value.clone()), PrefixMatch::Segment),
            [m, p] if !m.quoted && m.value == "literal" => {
                (None, Some(p.value.clone()), PrefixMatch::Literal)
            }
            _ => {
                return Err(SyntaxError::new(
                    "route expects `<prefix>` or `literal <prefix>`",
                    stmt.span.clone(),
                ));
            }
        },
        _ => {
            return Err(SyntaxError::new(
                "expected `route` or `exact`",
                stmt.keyword.span.clone(),
            ));
        }
    };
    let body = require_block(stmt)?;
    let mut hosts = None;
    let mut methods = None;
    let mut body_bytes = None;
    let mut upload = None;
    let mut access = None;
    let mut response_headers = Vec::new();
    let mut access_log_query = None;
    let mut handler: Option<Handler> = None;

    for child in body {
        let ckw = directive_name(child)?;
        match ckw {
            "hosts" => set_once(&mut hosts, parse_string_list(child)?, child)?,
            "methods" => set_once(&mut methods, parse_string_list(child)?, child)?,
            "body_bytes" => {
                no_block(child)?;
                set_once(&mut body_bytes, parse_u64(one_arg(child)?)?, child)?;
            }
            "upload" => {
                no_args(child)?;
                set_once(
                    &mut upload,
                    parse_upload_overrides(require_block(child)?)?,
                    child,
                )?;
            }
            "access" => {
                no_args(child)?;
                set_once(&mut access, parse_access(require_block(child)?)?, child)?;
            }
            "header" => response_headers.push(parse_response_header(child)?),
            "access_log_query" => {
                no_block(child)?;
                set_once(&mut access_log_query, parse_bool(one_arg(child)?)?, child)?;
            }
            "static" => set_once(&mut handler, parse_static_handler(child)?, child)?,
            "proxy" => set_once(&mut handler, parse_proxy_handler(child)?, child)?,
            "apache_fallback" => {
                set_once(&mut handler, parse_apache_fallback_handler(child)?, child)?
            }
            "fastcgi" => set_once(&mut handler, parse_fastcgi_handler(child)?, child)?,
            #[cfg(feature = "experimental-phpd")]
            "phpd" => set_once(&mut handler, parse_phpd_handler(child)?, child)?,
            "redirect" => set_once(&mut handler, parse_redirect_handler(child)?, child)?,
            "deny" => {
                no_args(child)?;
                no_block(child)?;
                set_once(&mut handler, Handler::Deny, child)?;
            }
            "status" => {
                no_block(child)?;
                let code = parse_u16(one_arg(child)?)?;
                set_once(&mut handler, Handler::Status { status: code }, child)?;
            }
            "server_status" => {
                no_args(child)?;
                no_block(child)?;
                set_once(&mut handler, Handler::ServerStatus, child)?;
            }
            "balancer_manager" => {
                let balancers = parse_string_list(child)?;
                set_once(&mut handler, Handler::BalancerManager { balancers }, child)?;
            }
            "tarpit" => set_once(&mut handler, parse_tarpit_handler(child)?, child)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in route block",
                    child.keyword.span.clone(),
                ));
            }
        }
    }

    let handler = handler
        .ok_or_else(|| SyntaxError::new("route block requires a handler", stmt.span.clone()))?;
    Ok(Route {
        exact,
        prefix,
        hosts: hosts.unwrap_or_default(),
        methods: methods.unwrap_or_default(),
        body_bytes,
        prefix_match,
        upload: upload.unwrap_or_default(),
        access: access.unwrap_or_default(),
        response_headers,
        access_log_query,
        handler,
    })
}

fn parse_static_handler(stmt: &Stmt) -> PResult<Handler> {
    let root = PathBuf::from(&one_arg(stmt)?.value);
    let mut asset_manifest = None;
    let mut file = None;
    let mut strip_prefix = None;
    let mut index = None;
    let mut mime_table = None;
    let mut mime_types = None;
    let mut cache_control_val = None;
    let mut utf8_text = None;
    let mut representation = None;

    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            match kw {
                "asset_manifest" => {
                    no_block(child)?;
                    set_once(
                        &mut asset_manifest,
                        PathBuf::from(&one_arg(child)?.value),
                        child,
                    )?;
                }
                "file" => {
                    no_block(child)?;
                    set_once(&mut file, one_arg(child)?.value.clone(), child)?;
                }
                "strip_prefix" => {
                    no_block(child)?;
                    set_once(&mut strip_prefix, parse_bool(one_arg(child)?)?, child)?;
                }
                "index" => set_once(&mut index, parse_string_list(child)?, child)?,
                "mime_table" => {
                    no_block(child)?;
                    set_once(&mut mime_table, one_arg(child)?.value.clone(), child)?;
                }
                "mime_types" => {
                    no_args(child)?;
                    set_once(
                        &mut mime_types,
                        parse_string_map(require_block(child)?)?,
                        child,
                    )?;
                }
                "cache_control" => {
                    no_block(child)?;
                    set_once(&mut cache_control_val, one_arg(child)?.value.clone(), child)?;
                }
                "utf8_text" => {
                    no_block(child)?;
                    set_once(&mut utf8_text, parse_bool(one_arg(child)?)?, child)?;
                }
                "representation" => {
                    no_args(child)?;
                    set_once(
                        &mut representation,
                        parse_static_representation(require_block(child)?)?,
                        child,
                    )?;
                }
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in static block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }

    Ok(Handler::Static {
        root,
        asset_manifest,
        file,
        strip_prefix: strip_prefix.unwrap_or(false),
        index: index.unwrap_or_else(index_files),
        mime_table,
        mime_types: mime_types.unwrap_or_default(),
        cache_control: cache_control_val.unwrap_or_else(cache_control),
        utf8_text: utf8_text.unwrap_or(false),
        representation: representation.unwrap_or_default(),
    })
}

fn parse_static_representation(stmts: &[Stmt]) -> PResult<StaticRepresentation> {
    let mut rep = StaticRepresentation::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        match kw {
            "deny_cgi_sources" => {
                no_block(stmt)?;
                rep.deny_cgi_sources = parse_bool(one_arg(stmt)?)?;
            }
            "format_query" => {
                no_block(stmt)?;
                rep.format_query = parse_bool(one_arg(stmt)?)?;
            }
            "html_to_markdown" => {
                no_block(stmt)?;
                rep.html_to_markdown = parse_bool(one_arg(stmt)?)?;
            }
            "conversion_input_bytes" => {
                no_block(stmt)?;
                rep.conversion_input_bytes = parse_u32(one_arg(stmt)?)?;
            }
            "conversion_output_bytes" => {
                no_block(stmt)?;
                rep.conversion_output_bytes = parse_u32(one_arg(stmt)?)?;
            }
            "markdown_variants" => {
                no_block(stmt)?;
                rep.markdown_variants = parse_bool(one_arg(stmt)?)?;
            }
            "markdown_html" => {
                no_args(stmt)?;
                rep.markdown_html =
                    Some(parse_markdown_html(stmt.block.as_deref().unwrap_or(&[]))?);
            }
            "mime_mode" => {
                no_block(stmt)?;
                let arg = one_arg(stmt)?;
                rep.mime_mode = match arg.value.as_str() {
                    "guess" => MimeMode::Guess,
                    "last_extension" => MimeMode::LastExtension,
                    "apache_extensions" => MimeMode::ApacheExtensions,
                    _ => {
                        return Err(SyntaxError::new("unknown mime_mode", arg.span.clone()));
                    }
                };
            }
            "default_type" => {
                no_block(stmt)?;
                rep.default_type = one_arg(stmt)?.value.clone();
            }
            "directory_redirect_status" => {
                no_block(stmt)?;
                rep.directory_redirect_status = parse_u16(one_arg(stmt)?)?;
            }
            "directory_redirect_authority" => {
                no_block(stmt)?;
                rep.directory_redirect_authority = parse_redirect_authority(one_arg(stmt)?)?;
            }
            "etag" => {
                no_block(stmt)?;
                rep.etag = parse_bool(one_arg(stmt)?)?;
            }
            "cache_control" => {
                no_block(stmt)?;
                rep.cache_control = parse_bool(one_arg(stmt)?)?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in representation block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(rep)
}

fn parse_markdown_html(stmts: &[Stmt]) -> PResult<MarkdownHtml> {
    let mut md = MarkdownHtml::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "header" => md.header = Some(PathBuf::from(&arg.value)),
            "footer" => md.footer = Some(PathBuf::from(&arg.value)),
            "max_input_bytes" => md.max_input_bytes = parse_u32(arg)?,
            "max_output_bytes" => md.max_output_bytes = parse_u32(arg)?,
            "raw_html" => md.raw_html = parse_bool(arg)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in markdown_html block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(md)
}

fn parse_proxy_authority(word: &Word) -> PResult<ProxyAuthority> {
    match word.value.as_str() {
        "configured" => Ok(ProxyAuthority::Configured),
        "validated_request" => Ok(ProxyAuthority::ValidatedRequest),
        _ => Err(SyntaxError::new(
            "authority_policy must be `configured` or `validated_request`",
            word.span.clone(),
        )),
    }
}

fn parse_redirect_authority(word: &Word) -> PResult<RedirectAuthority> {
    match word.value.as_str() {
        "configured" => Ok(RedirectAuthority::Configured),
        "validated_name" => Ok(RedirectAuthority::ValidatedName),
        _ => Err(SyntaxError::new(
            "authority_policy must be `configured` or `validated_name`",
            word.span.clone(),
        )),
    }
}

fn parse_proxy_handler(stmt: &Stmt) -> PResult<Handler> {
    let upstream = one_arg(stmt)?.value.clone();
    let mut authority_policy = None;
    let mut forwarded_port_header = None;
    let mut client_ip_header = None;
    let mut strip_request_headers = None;
    let mut default_charset = None;
    let mut mime_table = None;
    let mut omit_etag_extensions = None;
    let mut websocket = None;
    let mut websocket_upstream = None;
    let mut authorization = None;
    let mut request_target = None;
    let mut path_prefix = None;
    let mut reverse = Vec::new();
    let mut abort_on_close = None;
    let mut underscore_headers = None;

    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            match kw {
                "authority_policy" => {
                    set_once(
                        &mut authority_policy,
                        parse_proxy_authority(one_arg(child)?)?,
                        child,
                    )?;
                }
                "forwarded_port_header" => {
                    set_once(
                        &mut forwarded_port_header,
                        parse_bool(one_arg(child)?)?,
                        child,
                    )?;
                }
                "client_ip_header" => {
                    set_once(&mut client_ip_header, one_arg(child)?.value.clone(), child)?;
                }
                "strip_request_headers" => {
                    set_once(&mut strip_request_headers, parse_string_list(child)?, child)?;
                }
                "default_charset" => {
                    set_once(&mut default_charset, one_arg(child)?.value.clone(), child)?;
                }
                "mime_table" => {
                    set_once(&mut mime_table, one_arg(child)?.value.clone(), child)?;
                }
                "omit_etag_extensions" => {
                    set_once(&mut omit_etag_extensions, parse_string_list(child)?, child)?;
                }
                "websocket" => {
                    set_once(&mut websocket, parse_bool(one_arg(child)?)?, child)?;
                }
                "websocket_upstream" => {
                    set_once(
                        &mut websocket_upstream,
                        one_arg(child)?.value.clone(),
                        child,
                    )?;
                }
                "authorization" => {
                    set_once(&mut authorization, parse_bool(one_arg(child)?)?, child)?;
                }
                "request_target" => {
                    let arg = one_arg(child)?;
                    let target = match arg.value.as_str() {
                        "normalized" => ProxyTarget::Normalized,
                        "original" => ProxyTarget::Original,
                        "canonical" => ProxyTarget::Canonical,
                        _ => {
                            return Err(SyntaxError::new(
                                "unknown request_target value",
                                arg.span.clone(),
                            ));
                        }
                    };
                    set_once(&mut request_target, target, child)?;
                }
                "path_prefix" => {
                    set_once(&mut path_prefix, one_arg(child)?.value.clone(), child)?;
                }
                "reverse" => {
                    let (from, to) = two_args(child)?;
                    reverse.push(ProxyReverse {
                        from: from.value.clone(),
                        to: to.value.clone(),
                    });
                }
                "abort_on_close" => {
                    set_once(&mut abort_on_close, parse_bool(one_arg(child)?)?, child)?;
                }
                "underscore_headers" => {
                    set_once(
                        &mut underscore_headers,
                        parse_underscore_headers(one_arg(child)?)?,
                        child,
                    )?;
                }
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in proxy block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }

    Ok(Handler::Proxy {
        upstream,
        authority_policy: authority_policy.unwrap_or_default(),
        forwarded_port_header: forwarded_port_header.unwrap_or(false),
        client_ip_header,
        strip_request_headers: strip_request_headers.unwrap_or_default(),
        default_charset,
        mime_table,
        omit_etag_extensions: omit_etag_extensions.unwrap_or_default(),
        websocket: websocket.unwrap_or(false),
        websocket_upstream,
        authorization,
        request_target: request_target.unwrap_or_default(),
        path_prefix,
        reverse,
        abort_on_close: abort_on_close.unwrap_or(false),
        underscore_headers: underscore_headers.unwrap_or_default(),
    })
}

fn parse_underscore_headers(arg: &Word) -> PResult<UnderscoreHeaders> {
    match arg.value.as_str() {
        "allow" => Ok(UnderscoreHeaders::Allow),
        "strip" => Ok(UnderscoreHeaders::Strip),
        "reject" => Ok(UnderscoreHeaders::Reject),
        _ => Err(SyntaxError::new(
            "unknown underscore_headers value (expected allow, strip, or reject)",
            arg.span.clone(),
        )),
    }
}

fn parse_apache_fallback_handler(stmt: &Stmt) -> PResult<Handler> {
    let upstream = one_arg(stmt)?.value.clone();
    let mut websocket = None;
    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            match kw {
                "websocket" => set_once(&mut websocket, parse_bool(one_arg(child)?)?, child)?,
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in apache_fallback block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(Handler::ApacheFallback {
        upstream,
        websocket: websocket.unwrap_or(false),
    })
}

fn parse_fastcgi_handler(stmt: &Stmt) -> PResult<Handler> {
    let upstream = one_arg(stmt)?.value.clone();
    let body = require_block(stmt)?;
    let mut environment = None;
    let mut authority_policy = None;
    let mut server_name_policy = None;
    let mut front_controller = None;
    let mut strip_trailing_slash = None;
    let mut rewrites = Vec::new();
    let mut static_fallback = None;
    let mut approved_scripts = None;
    let mut script = None;
    let mut script_name = None;
    let mut document_root = None;
    let mut request_buffering = None;
    let mut response_buffering = None;
    let mut path_info = None;
    let mut authorization = None;
    let mut abort_on_close = None;
    let mut underscore_headers = None;

    for child in body {
        let kw = directive_name(child)?;
        match kw {
            "env" => {
                no_args(child)?;
                let map = parse_string_map(require_block(child)?)?;
                set_once(&mut environment, FastcgiEnvironment::from(map), child)?;
            }
            "authority_policy" => {
                no_block(child)?;
                set_once(
                    &mut authority_policy,
                    parse_proxy_authority(one_arg(child)?)?,
                    child,
                )?;
            }
            "server_name_policy" => {
                no_block(child)?;
                let arg = one_arg(child)?;
                let policy = match arg.value.as_str() {
                    "configured" => FastcgiServerName::Configured,
                    "validated_name" => FastcgiServerName::ValidatedName,
                    _ => {
                        return Err(SyntaxError::new(
                            "unknown server_name_policy value",
                            arg.span.clone(),
                        ));
                    }
                };
                set_once(&mut server_name_policy, policy, child)?;
            }
            "front_controller" => {
                no_block(child)?;
                set_once(&mut front_controller, parse_bool(one_arg(child)?)?, child)?;
            }
            "strip_trailing_slash" => {
                no_block(child)?;
                set_once(
                    &mut strip_trailing_slash,
                    parse_bool(one_arg(child)?)?,
                    child,
                )?;
            }
            "rewrite" => {
                rewrites.push(parse_fastcgi_rewrite(child)?);
            }
            "static_fallback" => {
                no_args(child)?;
                set_once(
                    &mut static_fallback,
                    parse_static_fallback(require_block(child)?)?,
                    child,
                )?;
            }
            "approved_scripts" => {
                set_once(&mut approved_scripts, parse_string_list(child)?, child)?;
            }
            "script" => {
                no_block(child)?;
                set_once(&mut script, PathBuf::from(&one_arg(child)?.value), child)?;
            }
            "script_name" => {
                no_block(child)?;
                set_once(&mut script_name, one_arg(child)?.value.clone(), child)?;
            }
            "document_root" => {
                no_block(child)?;
                set_once(
                    &mut document_root,
                    PathBuf::from(&one_arg(child)?.value),
                    child,
                )?;
            }
            "request_buffering" => {
                no_block(child)?;
                set_once(&mut request_buffering, parse_bool(one_arg(child)?)?, child)?;
            }
            "response_buffering" => {
                no_args(child)?;
                set_once(
                    &mut response_buffering,
                    parse_fastcgi_response_buffering(child.block.as_deref().unwrap_or(&[]))?,
                    child,
                )?;
            }
            "path_info" => {
                no_block(child)?;
                set_once(&mut path_info, parse_bool(one_arg(child)?)?, child)?;
            }
            "authorization" => {
                no_block(child)?;
                set_once(&mut authorization, parse_bool(one_arg(child)?)?, child)?;
            }
            "abort_on_close" => {
                no_block(child)?;
                set_once(&mut abort_on_close, parse_bool(one_arg(child)?)?, child)?;
            }
            "underscore_headers" => {
                no_block(child)?;
                set_once(
                    &mut underscore_headers,
                    parse_underscore_headers(one_arg(child)?)?,
                    child,
                )?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in fastcgi block",
                    child.keyword.span.clone(),
                ));
            }
        }
    }

    Ok(Handler::Fastcgi {
        upstream,
        environment: environment.unwrap_or_default(),
        authority_policy: authority_policy.unwrap_or_default(),
        server_name_policy: server_name_policy.unwrap_or_default(),
        front_controller: front_controller.unwrap_or(false),
        strip_trailing_slash: strip_trailing_slash.unwrap_or(false),
        rewrites,
        static_fallback,
        approved_scripts: approved_scripts.unwrap_or_default(),
        script: script.ok_or_else(|| {
            SyntaxError::new("fastcgi block requires `script`", stmt.span.clone())
        })?,
        script_name: script_name.ok_or_else(|| {
            SyntaxError::new("fastcgi block requires `script_name`", stmt.span.clone())
        })?,
        document_root,
        request_buffering: request_buffering.unwrap_or(false),
        response_buffering,
        path_info: path_info.unwrap_or(false),
        authorization: authorization.unwrap_or(false),
        abort_on_close: abort_on_close.unwrap_or(false),
        underscore_headers: underscore_headers.unwrap_or_default(),
    })
}

fn parse_fastcgi_rewrite(stmt: &Stmt) -> PResult<FastcgiRewrite> {
    let (pattern_w, script_w) = two_args(stmt)?;
    let mut optional_slash = None;
    let mut if_missing = None;
    let mut qsa = None;
    let mut query = Vec::new();
    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            match kw {
                "optional_slash" => {
                    set_once(&mut optional_slash, parse_bool(one_arg(child)?)?, child)?;
                }
                "if_missing" => {
                    set_once(&mut if_missing, parse_bool(one_arg(child)?)?, child)?;
                }
                "qsa" => {
                    set_once(&mut qsa, parse_bool(one_arg(child)?)?, child)?;
                }
                "query" => {
                    let (k, v) = two_args(child)?;
                    query.push((k.value.clone(), v.value.clone()));
                }
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in fastcgi rewrite block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(FastcgiRewrite {
        pattern: pattern_w.value.clone(),
        optional_slash: optional_slash.unwrap_or(false),
        if_missing: if_missing.unwrap_or(false),
        script: script_w.value.clone(),
        query,
        qsa: qsa.unwrap_or(false),
    })
}

fn parse_static_fallback(stmts: &[Stmt]) -> PResult<StaticFallback> {
    let mut index = None;
    let mut mime_table = None;
    let mut mime_types = None;
    let mut cache_control_val = None;
    let mut utf8_text = None;
    let mut representation = None;
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        match kw {
            "index" => set_once(&mut index, parse_string_list(stmt)?, stmt)?,
            "mime_table" => {
                no_block(stmt)?;
                set_once(&mut mime_table, one_arg(stmt)?.value.clone(), stmt)?;
            }
            "mime_types" => {
                no_args(stmt)?;
                set_once(
                    &mut mime_types,
                    parse_string_map(require_block(stmt)?)?,
                    stmt,
                )?;
            }
            "cache_control" => {
                no_block(stmt)?;
                set_once(&mut cache_control_val, one_arg(stmt)?.value.clone(), stmt)?;
            }
            "utf8_text" => {
                no_block(stmt)?;
                set_once(&mut utf8_text, parse_bool(one_arg(stmt)?)?, stmt)?;
            }
            "representation" => {
                no_args(stmt)?;
                set_once(
                    &mut representation,
                    parse_static_representation(require_block(stmt)?)?,
                    stmt,
                )?;
            }
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in static_fallback block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(StaticFallback {
        index: index.ok_or_else(|| SyntaxError::new("static_fallback requires `index`", 0..0))?,
        mime_table,
        mime_types: mime_types.unwrap_or_default(),
        cache_control: cache_control_val.unwrap_or_else(cache_control),
        utf8_text: utf8_text.unwrap_or(false),
        representation: representation.unwrap_or_default(),
    })
}

fn parse_fastcgi_response_buffering(stmts: &[Stmt]) -> PResult<FastcgiResponseBuffering> {
    let mut buf = FastcgiResponseBuffering::default();
    let mut seen = BTreeSet::new();
    for stmt in stmts {
        let kw = directive_name(stmt)?;
        no_block(stmt)?;
        mark_seen(&mut seen, kw, stmt)?;
        let arg = one_arg(stmt)?;
        match kw {
            "memory_bytes" => buf.memory_bytes = parse_u32(arg)?,
            "max_bytes" => buf.max_bytes = parse_u64(arg)?,
            "timeout_seconds" => buf.timeout_seconds = parse_u32(arg)?,
            _ => {
                return Err(SyntaxError::new(
                    "unknown directive in response_buffering block",
                    stmt.keyword.span.clone(),
                ));
            }
        }
    }
    Ok(buf)
}

#[cfg(feature = "experimental-phpd")]
fn parse_phpd_handler(stmt: &Stmt) -> PResult<Handler> {
    let upstream = one_arg(stmt)?.value.clone();
    let mut peer_uid = None;
    let mut authorization = None;
    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            match kw {
                "peer_uid" => set_once(&mut peer_uid, parse_u32(one_arg(child)?)?, child)?,
                "authorization" => {
                    set_once(&mut authorization, parse_bool(one_arg(child)?)?, child)?
                }
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in phpd block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(Handler::Phpd {
        upstream,
        peer_uid,
        authorization: authorization.unwrap_or(false),
    })
}

fn parse_redirect_handler(stmt: &Stmt) -> PResult<Handler> {
    let (mut status, location) = match stmt.args.as_slice() {
        [loc] => (None, loc.value.clone()),
        [code, loc] => (Some(parse_u16(code)?), loc.value.clone()),
        _ => {
            return Err(SyntaxError::new(
                "redirect expects `[<status>] <location>`",
                stmt.span.clone(),
            ));
        }
    };
    let mut authority_policy = None;
    let mut append_path = None;
    let mut query = None;

    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            let arg = one_arg(child)?;
            match kw {
                "status" => set_once(&mut status, parse_u16(arg)?, child)?,
                "authority_policy" => {
                    set_once(&mut authority_policy, parse_redirect_authority(arg)?, child)?;
                }
                "append_path" => set_once(&mut append_path, parse_bool(arg)?, child)?,
                "query" => {
                    let q = match arg.value.as_str() {
                        "discard" => RedirectQuery::Discard,
                        "preserve_if_absent" => RedirectQuery::PreserveIfAbsent,
                        _ => {
                            return Err(SyntaxError::new(
                                "redirect query must be `discard` or `preserve_if_absent`",
                                arg.span.clone(),
                            ));
                        }
                    };
                    set_once(&mut query, q, child)?;
                }
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in redirect block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }

    Ok(Handler::Redirect {
        location,
        authority_policy: authority_policy.unwrap_or_default(),
        status: status.unwrap_or_else(redirect_status),
        append_path: append_path.unwrap_or(false),
        query: query.unwrap_or_default(),
    })
}

fn parse_tarpit_handler(stmt: &Stmt) -> PResult<Handler> {
    let mut tag_peer = None;
    match stmt.args.as_slice() {
        [] => {}
        [flag] if !flag.quoted && flag.value == "tag_peer" => {
            tag_peer = Some(true);
        }
        _ => {
            return Err(SyntaxError::new(
                "tarpit accepts optional `tag_peer` or `{ tag_peer <bool> }`",
                stmt.span.clone(),
            ));
        }
    }
    if let Some(sub) = &stmt.block {
        for child in sub {
            let kw = directive_name(child)?;
            no_block(child)?;
            match kw {
                "tag_peer" => set_once(&mut tag_peer, parse_bool(one_arg(child)?)?, child)?,
                _ => {
                    return Err(SyntaxError::new(
                        "unknown directive in tarpit block",
                        child.keyword.span.clone(),
                    ));
                }
            }
        }
    }
    Ok(Handler::Tarpit {
        tag_peer: tag_peer.unwrap_or(false),
    })
}
