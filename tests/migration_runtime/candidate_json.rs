use serde_json::{Map, Value, json};
use std::path::Path;
use zubio::config::{self, *};

fn opt_str(map: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val {
        map.insert(key.into(), Value::String(v.into()));
    }
}

fn opt_path(map: &mut Map<String, Value>, key: &str, val: Option<&Path>) {
    if let Some(v) = val {
        map.insert(key.into(), Value::String(v.to_string_lossy().into_owned()));
    }
}

fn access_value(access: &Access) -> Value {
    let mut map = Map::new();
    if let Some(allow) = &access.allow {
        map.insert(
            "allow".into(),
            Value::Array(allow.iter().map(|n| Value::String(n.to_string())).collect()),
        );
    }
    map.insert(
        "deny".into(),
        Value::Array(
            access
                .deny
                .iter()
                .map(|n| Value::String(n.to_string()))
                .collect(),
        ),
    );
    Value::Object(map)
}

fn headers_value(headers: &[ResponseHeader]) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|h| {
                let mut m = Map::new();
                m.insert("name".into(), Value::String(h.name.clone()));
                m.insert(
                    "operation".into(),
                    Value::String(
                        match h.operation {
                            HeaderOperation::Set => "set",
                            HeaderOperation::Add => "add",
                            HeaderOperation::Prepend => "prepend",
                            HeaderOperation::Remove => "remove",
                        }
                        .into(),
                    ),
                );
                opt_str(&mut m, "value", h.value.as_deref());
                if let Some(statuses) = &h.statuses {
                    m.insert(
                        "statuses".into(),
                        Value::Array(statuses.iter().map(|s| json!(s)).collect()),
                    );
                }
                Value::Object(m)
            })
            .collect(),
    )
}

fn representation_value(rep: &StaticRepresentation) -> Value {
    let mut m = Map::new();
    m.insert("deny_cgi_sources".into(), json!(rep.deny_cgi_sources));
    m.insert("markdown_variants".into(), json!(rep.markdown_variants));
    if let Some(md) = &rep.markdown_html {
        let mut mm = Map::new();
        opt_path(&mut mm, "header", md.header.as_deref());
        opt_path(&mut mm, "footer", md.footer.as_deref());
        mm.insert("max_input_bytes".into(), json!(md.max_input_bytes));
        mm.insert("max_output_bytes".into(), json!(md.max_output_bytes));
        mm.insert("raw_html".into(), json!(md.raw_html));
        m.insert("markdown_html".into(), Value::Object(mm));
    }
    m.insert(
        "mime_mode".into(),
        Value::String(
            match rep.mime_mode {
                MimeMode::Guess => "guess",
                MimeMode::LastExtension => "last_extension",
                MimeMode::ApacheExtensions => "apache_extensions",
            }
            .into(),
        ),
    );
    m.insert(
        "default_type".into(),
        Value::String(rep.default_type.clone()),
    );
    m.insert(
        "directory_redirect_status".into(),
        json!(rep.directory_redirect_status),
    );
    m.insert(
        "directory_redirect_authority".into(),
        Value::String(
            match rep.directory_redirect_authority {
                RedirectAuthority::Configured => "configured",
                RedirectAuthority::ValidatedName => "validated_name",
            }
            .into(),
        ),
    );
    m.insert("etag".into(), json!(rep.etag));
    m.insert("cache_control".into(), json!(rep.cache_control));
    Value::Object(m)
}

fn handler_value(handler: &Handler) -> crate::Result<Value> {
    let mut m = Map::new();
    match handler {
        #[cfg(feature = "experimental-phpd")]
        Handler::Phpd {
            upstream,
            peer_uid,
            authorization,
        } => {
            m.insert("kind".into(), json!("phpd"));
            m.insert("upstream".into(), json!(upstream));
            if let Some(uid) = peer_uid {
                m.insert("peer_uid".into(), json!(uid));
            }
            m.insert("authorization".into(), json!(authorization));
        }
        Handler::Static {
            root,
            asset_manifest,
            file,
            strip_prefix,
            index,
            mime_table,
            mime_types,
            cache_control,
            utf8_text,
            representation,
        } => {
            m.insert("kind".into(), json!("static"));
            opt_path(&mut m, "asset_manifest", asset_manifest.as_deref());
            m.insert("root".into(), json!(root.to_string_lossy()));
            opt_str(&mut m, "file", file.as_deref());
            m.insert("strip_prefix".into(), json!(strip_prefix));
            m.insert("index".into(), json!(index));
            opt_str(&mut m, "mime_table", mime_table.as_deref());
            m.insert("mime_types".into(), json!(mime_types));
            m.insert("cache_control".into(), json!(cache_control));
            m.insert("utf8_text".into(), json!(utf8_text));
            m.insert(
                "representation".into(),
                representation_value(representation),
            );
        }
        Handler::Proxy {
            upstream,
            authority_policy,
            forwarded_port_header,
            client_ip_header,
            default_charset,
            mime_table,
            omit_etag_extensions,
            websocket,
            websocket_upstream,
            authorization,
            strip_request_headers,
            request_target,
            path_prefix,
            reverse,
            abort_on_close,
            underscore_headers,
        } => {
            m.insert("kind".into(), json!("proxy"));
            if *abort_on_close {
                m.insert("abort_on_close".into(), json!(true));
            }
            if *underscore_headers != UnderscoreHeaders::Allow {
                m.insert(
                    "underscore_headers".into(),
                    serde_json::to_value(underscore_headers)?,
                );
            }
            m.insert("upstream".into(), json!(upstream));
            if let Some(auth) = authorization {
                m.insert("authorization".into(), json!(auth));
            }
            if !strip_request_headers.is_empty() {
                m.insert("strip_request_headers".into(), json!(strip_request_headers));
            }
            m.insert(
                "authority_policy".into(),
                json!(match authority_policy {
                    ProxyAuthority::Configured => "configured",
                    ProxyAuthority::ValidatedRequest => "validated_request",
                }),
            );
            m.insert("forwarded_port_header".into(), json!(forwarded_port_header));
            opt_str(&mut m, "client_ip_header", client_ip_header.as_deref());
            opt_str(&mut m, "default_charset", default_charset.as_deref());
            opt_str(&mut m, "mime_table", mime_table.as_deref());
            if !omit_etag_extensions.is_empty() {
                m.insert("omit_etag_extensions".into(), json!(omit_etag_extensions));
            }
            m.insert("websocket".into(), json!(websocket));
            opt_str(&mut m, "websocket_upstream", websocket_upstream.as_deref());
            m.insert(
                "request_target".into(),
                json!(match request_target {
                    ProxyTarget::Normalized => "normalized",
                    ProxyTarget::Original => "original",
                    ProxyTarget::Canonical => "canonical",
                }),
            );
            opt_str(&mut m, "path_prefix", path_prefix.as_deref());
            m.insert(
                "reverse".into(),
                Value::Array(
                    reverse
                        .iter()
                        .map(|r| json!({ "from": r.from, "to": r.to }))
                        .collect(),
                ),
            );
        }
        Handler::ApacheFallback {
            upstream,
            websocket,
        } => {
            m.insert("kind".into(), json!("apache_fallback"));
            m.insert("upstream".into(), json!(upstream));
            m.insert("websocket".into(), json!(websocket));
        }
        Handler::Fastcgi {
            upstream,
            environment,
            authority_policy,
            server_name_policy,
            front_controller,
            static_fallback,
            approved_scripts,
            script,
            script_name,
            document_root,
            request_buffering,
            response_buffering,
            path_info,
            authorization,
            strip_trailing_slash,
            rewrites,
            abort_on_close,
            underscore_headers,
        } => {
            m.insert("kind".into(), json!("fastcgi"));
            if *abort_on_close {
                m.insert("abort_on_close".into(), json!(true));
            }
            if *underscore_headers != UnderscoreHeaders::Allow {
                m.insert(
                    "underscore_headers".into(),
                    serde_json::to_value(underscore_headers)?,
                );
            }
            if *strip_trailing_slash {
                m.insert("strip_trailing_slash".into(), json!(true));
            }
            if !rewrites.is_empty() {
                m.insert("rewrites".into(), json!(rewrites.len()));
            }
            m.insert("upstream".into(), json!(upstream));
            if !environment.is_empty() {
                let mut em = Map::new();
                for (k, v) in environment.iter() {
                    em.insert(k.clone(), Value::String(v.clone()));
                }
                m.insert("environment".into(), Value::Object(em));
            }
            m.insert(
                "authority_policy".into(),
                json!(match authority_policy {
                    ProxyAuthority::Configured => "configured",
                    ProxyAuthority::ValidatedRequest => "validated_request",
                }),
            );
            m.insert(
                "server_name_policy".into(),
                json!(match server_name_policy {
                    FastcgiServerName::Configured => "configured",
                    FastcgiServerName::ValidatedName => "validated_name",
                }),
            );
            m.insert("front_controller".into(), json!(front_controller));
            if let Some(fb) = static_fallback {
                let mut fbm = Map::new();
                fbm.insert("index".into(), json!(fb.index));
                opt_str(&mut fbm, "mime_table", fb.mime_table.as_deref());
                fbm.insert("mime_types".into(), json!(fb.mime_types));
                fbm.insert("cache_control".into(), json!(fb.cache_control));
                fbm.insert("utf8_text".into(), json!(fb.utf8_text));
                fbm.insert(
                    "representation".into(),
                    representation_value(&fb.representation),
                );
                m.insert("static_fallback".into(), Value::Object(fbm));
            }
            m.insert("approved_scripts".into(), json!(approved_scripts));
            m.insert("script".into(), json!(script.to_string_lossy()));
            m.insert("script_name".into(), json!(script_name));
            opt_path(&mut m, "document_root", document_root.as_deref());
            m.insert("request_buffering".into(), json!(request_buffering));
            if let Some(rb) = response_buffering {
                m.insert("response_buffering".into(), serde_json::to_value(rb)?);
            }
            m.insert("path_info".into(), json!(path_info));
            m.insert("authorization".into(), json!(authorization));
        }
        Handler::Deny => {
            m.insert("kind".into(), json!("deny"));
        }
        Handler::Status { status } => {
            m.insert("kind".into(), json!("status"));
            m.insert("status".into(), json!(status));
        }
        Handler::ServerStatus => {
            m.insert("kind".into(), json!("server_status"));
        }
        Handler::BalancerManager { balancers } => {
            m.insert("kind".into(), json!("balancer_manager"));
            m.insert("balancers".into(), json!(balancers));
        }
        Handler::Tarpit { tag_peer } => {
            m.insert("kind".into(), json!("tarpit"));
            m.insert("tag_peer".into(), json!(tag_peer));
        }
        Handler::Redirect {
            location,
            authority_policy,
            status,
            append_path,
            query,
        } => {
            m.insert("kind".into(), json!("redirect"));
            m.insert("location".into(), json!(location));
            m.insert(
                "authority_policy".into(),
                json!(match authority_policy {
                    RedirectAuthority::Configured => "configured",
                    RedirectAuthority::ValidatedName => "validated_name",
                }),
            );
            m.insert("status".into(), json!(status));
            m.insert("append_path".into(), json!(append_path));
            m.insert(
                "query".into(),
                json!(match query {
                    RedirectQuery::Discard => "discard",
                    RedirectQuery::PreserveIfAbsent => "preserve_if_absent",
                }),
            );
        }
    }
    Ok(Value::Object(m))
}

pub(crate) fn parse_candidate(text: &str) -> crate::Result<Value> {
    let cfg = config::parse(Path::new("zubio.conf"), text)
        .map_err(|d| format!("candidate config failed to parse: {d:?}"))?;
    let mut root = Map::new();
    root.insert("schema_version".into(), json!(1));
    let mut runtime = Map::new();
    runtime.insert(
        "directory".into(),
        json!(cfg.runtime().directory.to_string_lossy()),
    );
    opt_path(
        &mut runtime,
        "spool_directory",
        cfg.runtime().spool_directory.as_deref(),
    );
    runtime.insert("blocking_tasks".into(), json!(cfg.runtime().blocking_tasks));
    runtime.insert(
        "frontend_workers".into(),
        json!(cfg.runtime().frontend_workers),
    );
    runtime.insert(
        "worker_queue_capacity".into(),
        json!(cfg.runtime().worker_queue_capacity),
    );
    root.insert("runtime".into(), Value::Object(runtime));
    root.insert("logging".into(), json!({ "access": cfg.logging().access }));
    root.insert(
        "listeners".into(),
        Value::Array(
            cfg.listeners()
                .map(|l| {
                    json!({
                        "name": l.name,
                        "address": l.address.to_string(),
                        "https": l.https,
                    })
                })
                .collect(),
        ),
    );
    root.insert("limits".into(), serde_json::to_value(cfg.limits())?);
    let upstreams: Vec<Value> = cfg
        .upstreams()
        .map(|u| -> crate::Result<Value> {
            let mut m = Map::new();
            m.insert("name".into(), json!(u.name));
            m.insert(
                "protocol".into(),
                json!(match u.protocol {
                    UpstreamProtocol::Http => "http",
                    UpstreamProtocol::Fastcgi => "fastcgi",
                    #[cfg(feature = "experimental-phpd")]
                    UpstreamProtocol::Phpd => "phpd",
                }),
            );
            m.insert(
                "endpoint".into(),
                match &u.endpoint {
                    Endpoint::Tcp { address } => json!({
                        "transport": "tcp",
                        "address": address.to_string(),
                    }),
                    Endpoint::Unix { path } => json!({
                        "transport": "unix",
                        "path": path.to_string_lossy(),
                    }),
                    Endpoint::Host { host, port } => json!({
                        "transport": "host",
                        "host": host,
                        "port": port,
                    }),
                },
            );
            opt_str(&mut m, "authority", u.authority.as_deref());
            if let Some(tls) = &u.tls {
                m.insert(
                    "tls".into(),
                    json!({
                        "ca_certificate": tls.ca_certificate.to_string_lossy(),
                        "server_name": tls.server_name,
                    }),
                );
            }
            if let Some(tunnel) = &u.tunnel {
                m.insert(
                    "tunnel".into(),
                    json!({
                        "kind": match tunnel.kind {
                            TunnelKind::Wireguard => "wireguard",
                        },
                        "interface": tunnel.interface,
                    }),
                );
            }
            m.insert("pool".into(), serde_json::to_value(&u.pool)?);
            Ok(Value::Object(m))
        })
        .collect::<crate::Result<_>>()?;
    if !upstreams.is_empty() {
        root.insert("upstreams".into(), Value::Array(upstreams));
    }
    let balancers: Vec<Value> = cfg
        .balancers()
        .map(|b| {
            let mut m = Map::new();
            m.insert("name".into(), json!(b.name));
            m.insert(
                "members".into(),
                Value::Array(
                    b.members
                        .iter()
                        .map(|mem| json!({ "upstream": mem.upstream, "weight": mem.weight }))
                        .collect(),
                ),
            );
            m.insert("failure_statuses".into(), json!(b.failure_statuses));
            m.insert("retry_seconds".into(), json!(b.retry_seconds));
            if let Some(h) = &b.health {
                m.insert(
                    "health".into(),
                    json!({
                        "path": h.path,
                        "method": match h.method {
                            HealthMethod::Head => "HEAD",
                            HealthMethod::Get => "GET",
                        },
                        "interval_seconds": h.interval_seconds,
                        "timeout_seconds": h.timeout_seconds,
                        "passes": h.passes,
                        "fails": h.fails,
                    }),
                );
            }
            Value::Object(m)
        })
        .collect();
    if !balancers.is_empty() {
        root.insert("balancers".into(), Value::Array(balancers));
    }
    let mime_tables: Vec<Value> = cfg
        .proxy_mime_tables()
        .map(|t| json!({ "name": t.name, "types": t.types }))
        .collect();
    if !mime_tables.is_empty() {
        root.insert("proxy_mime_tables".into(), Value::Array(mime_tables));
    }
    let sites: Vec<Value> = cfg
        .sites()
        .map(|s| -> crate::Result<Value> {
            let mut m = Map::new();
            m.insert("names".into(), json!(s.names));
            m.insert("public_origin".into(), json!(s.public_origin));
            if let Some(ls) = &s.listeners {
                m.insert("listeners".into(), json!(ls));
            }
            if s.limits.body_bytes.is_some()
                || s.limits.active_requests.is_some()
                || s.limits.http1_keepalive_requests.is_some()
            {
                let mut lm = Map::new();
                if let Some(active) = s.limits.active_requests {
                    lm.insert("active_requests".into(), json!(active));
                }
                if let Some(b) = s.limits.body_bytes {
                    lm.insert("body_bytes".into(), json!(b));
                }
                if let Some(k) = s.limits.http1_keepalive_requests {
                    lm.insert("http1_keepalive_requests".into(), json!(k));
                }
                m.insert("limits".into(), Value::Object(lm));
            }
            m.insert("merge_slashes".into(), json!(s.merge_slashes));
            m.insert(
                "preserve_encoded_slashes".into(),
                json!(s.preserve_encoded_slashes),
            );
            opt_str(&mut m, "default_charset", s.default_charset.as_deref());
            if let Some(tls) = &s.tls {
                let mut tm = Map::new();
                tm.insert("certificate".into(), json!(tls.certificate.to_string_lossy()));
                opt_path(&mut tm, "chain_certificate", tls.chain_certificate.as_deref());
                tm.insert("key".into(), json!(tls.key.to_string_lossy()));
                tm.insert(
                    "http_protocols".into(),
                    json!(match tls.http_protocols {
                        HttpProtocols::Http1 => "http1",
                        HttpProtocols::Http2Http1 => "http2_http1",
                    }),
                );
                tm.insert(
                    "crypto".into(),
                    json!({
                        "versions": tls.crypto.versions.name(),
                        "cipher_suites": tls.crypto.cipher_suites.iter().map(|c| c.name()).collect::<Vec<_>>(),
                        "prefer_server_ciphers": tls.crypto.prefer_server_ciphers,
                    }),
                );
                m.insert("tls".into(), Value::Object(tm));
            }
            if let Some(auth) = &s.basic_auth {
                m.insert(
                    "basic_auth".into(),
                    json!({
                        "realm": auth.realm,
                        "user_file": auth.user_file.to_string_lossy(),
                    }),
                );
            }
            if !s.local_errors.is_empty() {
                m.insert(
                    "local_errors".into(),
                    Value::Array(
                        s.local_errors
                            .iter()
                            .map(|e| {
                                json!({
                                    "status": e.status,
                                    "content_type": e.content_type,
                                    "body": e.body,
                                })
                            })
                            .collect(),
                    ),
                );
            }
            if let Some(ro) = &s.read_only {
                m.insert(
                    "read_only".into(),
                    json!({
                        "marker": ro.marker.to_string_lossy(),
                        "exempt_paths": ro.exempt_paths,
                    }),
                );
            }
            if let Some(cip) = &s.client_ip {
                m.insert(
                    "client_ip".into(),
                    json!({
                        "header": cip.header.as_str(),
                        "trusted_proxies": cip.trusted_proxies.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                    }),
                );
            }
            if !s.well_known.is_empty() {
                m.insert("well_known".into(), json!(s.well_known));
            }
            if s.access.allow.is_some() || !s.access.deny.is_empty() {
                m.insert("access".into(), access_value(&s.access));
            }
            if !s.url_access.is_empty() {
                m.insert(
                    "url_access".into(),
                    Value::Array(
                        s.url_access
                            .iter()
                            .map(|u| {
                                json!({
                                    "prefix": u.prefix,
                                    "require": match u.require {
                                        UrlRequirement::Local => "local",
                                        UrlRequirement::AllDenied => "all_denied",
                                    },
                                    "match_kind": match u.match_kind {
                                        UrlMatch::Prefix => "prefix",
                                        UrlMatch::Literal => "literal",
                                        UrlMatch::Exact => "exact",
                                        UrlMatch::HiddenSegments => "hidden_segments",
                                    },
                                    "case_insensitive": u.case_insensitive,
                                })
                            })
                            .collect(),
                    ),
                );
            }
            if !s.response_headers.is_empty() {
                m.insert("response_headers".into(), headers_value(&s.response_headers));
            }
            let routes: Vec<Value> = s
                .routes
                .iter()
                .map(|r| -> crate::Result<Value> {
                    let r = r.get_ref();
                    let mut rm = Map::new();
                    opt_str(&mut rm, "exact", r.exact.as_deref());
                    opt_str(&mut rm, "prefix", r.prefix.as_deref());
                    if !r.hosts.is_empty() {
                        rm.insert("hosts".into(), json!(r.hosts));
                    }
                    rm.insert(
                        "prefix_match".into(),
                        json!(match r.prefix_match {
                            PrefixMatch::Segment => "segment",
                            PrefixMatch::Literal => "literal",
                        }),
                    );
                    rm.insert("access".into(), access_value(&r.access));
                    rm.insert("response_headers".into(), headers_value(&r.response_headers));
                    rm.insert("handler".into(), handler_value(&r.handler)?);
                    Ok(Value::Object(rm))
                })
                .collect::<crate::Result<_>>()?;
            m.insert("routes".into(), Value::Array(routes));
            Ok(Value::Object(m))
        })
        .collect::<crate::Result<_>>()?;
    root.insert("sites".into(), Value::Array(sites));
    Ok(Value::Object(root))
}
