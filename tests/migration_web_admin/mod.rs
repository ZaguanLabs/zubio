use super::*;

pub(crate) fn source(s: &common::Scratch) -> Result<String> {
    let launch = common::process_lock();
    let (cert, key) = tls_material(s, &launch)?;
    drop(launch);
    Ok(apache(&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n<Proxy balancer://cluster>\nBalancerMember http://127.0.0.1:5880/ loadfactor=3\nBalancerMember http://127.0.0.1:5881/ loadfactor=1\nProxySet lbmethod=byrequests\n</Proxy>\nProxyPassReverse / balancer://cluster/\nProxyPass /balancer-manager !\n<Location /balancer-manager>\nSetHandler balancer-manager\nRequire ip 127.0.0.1 ::1\n</Location>\n<Location /server-status>\nSetHandler server-status\nRequire ip 127.0.0.1 ::1\n</Location>"))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", "ProxyPass / balancer://cluster/"))
}
pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "https://public.test")])
        + "proxy_policy='zubio_proxy_paths_v1'\nbalancer_policy='zubio_balancer_v1'\nweb_admin_policy='zubio_native_web_admin_v1'\n"
}

#[test]
fn native_web_admin_migration_preserves_reserved_routes_ip_policy_and_source_provenance() -> Result
{
    let s = common::Scratch::new()?;
    let text = source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let original = serde_json::to_vec(&r)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    assert_eq!(serde_json::to_vec(&r)?, original);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let routes = native["sites"][0]["routes"].as_array().ok_or("routes")?;
    assert_eq!(routes.len(), 3);
    for (index, path, kind) in [
        (1, "/balancer-manager", "balancer_manager"),
        (2, "/server-status", "server_status"),
    ] {
        assert_eq!(routes[index]["prefix"].as_str(), Some(path));
        assert_eq!(routes[index]["prefix_match"].as_str(), Some("literal"));
        assert_eq!(routes[index]["handler"]["kind"].as_str(), Some(kind));
        assert_eq!(
            routes[index]["access"]["allow"].as_array().map(Vec::len),
            Some(2)
        );
    }
    assert_eq!(
        routes[1]["handler"]["balancers"][0],
        native["balancers"][0]["name"]
    );
    let first_proxy = r
        .rules
        .iter()
        .find(|r| r.directive == "ProxyPass")
        .ok_or("root proxy")?
        .id;
    for rule in r.rules.iter().filter(|rule| {
        matches!(
            rule.directive.as_str(),
            "Location" | "SetHandler" | "Require"
        ) || rule.directive == "ProxyPass" && rule.id != first_proxy
    }) {
        let row = c
            .report
            .rules
            .iter()
            .find(|row| row.rule == rule.id)
            .ok_or("missing source row")?;
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(!row.generated.is_empty());
        assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
        assert!(
            row.generated
                .iter()
                .all(|field| field.starts_with("sites[0].routes[1]")
                    || field.starts_with("sites[0].routes[2]"))
        );
    }
    assert!(
        c.report
            .policy_differences
            .iter()
            .any(|s| s.contains("CSRF"))
    );
    let missing = profile(&r, &s).replace("web_admin_policy='zubio_native_web_admin_v1'\n", "");
    assert!(
        !migration::compile(r, missing.as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn native_web_admin_migration_keeps_unknown_or_merged_authorization_and_other_namespaces_blocking()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for text in [
        base.replace("Require ip 127.0.0.1 ::1","Require all granted"),
        base.replace("Require ip 127.0.0.1 ::1","Require ip 0.0.0.0/0"),
        base.replace("Require ip 127.0.0.1 ::1","Require ip 127.0.0.1 127.0.0.1"),
        base.replace("Require ip 127.0.0.1 ::1","Require ip 127.0.0.1\nRequire ip ::1"),
        base.replace("Require ip 127.0.0.1 ::1",""),
        base.replace("Require ip 127.0.0.1 ::1","AuthMerging And\nRequire ip 127.0.0.1"),
        base.replace("SetHandler balancer-manager","SetHandler server-status"),
        base.replace("SetHandler server-status","SetHandler arbitrary-handler"),
        base.replace("SetHandler server-status","Header set X-Unknown value\nSetHandler server-status"),
        base.replace("<Location ","<LocationMatch " ).replace("</Location>","</LocationMatch>"),
        base.replace("</VirtualHost>","<Location /other>\nRequire all denied\n</Location>\n</VirtualHost>"),
        base.replace("</VirtualHost>","ProxyPass /unhandled !\n</VirtualHost>"),
        base.replace("</VirtualHost>","AuthMerging And\n</VirtualHost>"),
        base.replace("</VirtualHost>","<Proxy balancer://unused>\nBalancerMember http://127.0.0.1:5882/\n</Proxy>\n</VirtualHost>"),
        base.replace("</VirtualHost>","Redirect 302 / https://public.test/\n</VirtualHost>"),
        base.replace("</VirtualHost>","LuaHookTranslateName /unopened/code.lua handler\n</VirtualHost>"),
    ] {
        let r=inspect(&s,SourceKind::Apache,&text)?;
        let c=migration::compile(r.clone(),profile(&r,&s).as_bytes());
        assert!(!c.report.candidate_ready && c.candidate().is_none(),"accepted {text}");
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_is_explicit_https_only_and_cannot_change_file_or_php_namespaces()
-> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &source(&s)?)?;
    let base = profile(&r, &s);
    for p in [
        base.replace("zubio_native_web_admin_v1", "unknown"),
        base.replace("https://public.test", "http://public.test"),
        base.replace("proxy_policy='zubio_proxy_paths_v1'\n", ""),
        base.replace("balancer_policy='zubio_balancer_v1'\n", ""),
        base.clone() + "[sites.files]\nroot='/unopened/root'\n",
    ] {
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(!c.report.candidate_ready && c.candidate().is_none());
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_lists_only_referenced_http_and_websocket_groups() -> Result {
    let s = common::Scratch::new()?;
    let extra = "<Proxy balancer://websocket>\nBalancerMember ws://127.0.0.1:5882/ route=ws\nProxySet lbmethod=byrequests\n</Proxy>\nRewriteEngine On\nRewriteCond %{HTTP:Upgrade} websocket [NC]\nRewriteCond %{HTTP:Connection} upgrade [NC]\nRewriteRule ^/(.*)$ balancer://websocket/$1 [P,L]\n";
    let mime = s.write("source/admin.mime", "text/html html\ntext/plain txt\n")?;
    let text = (format!("TypesConfig {mime:?}\nAddDefaultCharset UTF-8\nSetEnv proxy-nokeepalive 1\nSetEnv proxy-initial-not-pooled 1\nSetEnv proxy-sendcl 1\nSetEnv proxy-sendchunked 1\n") + &source(&s)?)
        .replace("</VirtualHost>", &format!("{extra}</VirtualHost>"));
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s)
        + "websocket_policy='zubio_websocket_rewrite_v1'\nsite_charset_policy='zubio_web_admin_charset_v1'\nproxy_mime_policy='zubio_web_admin_mime_v1'\nproxy_environment_policy='zubio_web_admin_environment_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["default_charset"].as_str(),
        Some("UTF-8")
    );
    assert!(
        native["sites"][0]["routes"][0]["handler"]["mime_table"]
            .as_str()
            .is_some()
    );
    for worker in native["upstreams"].as_array().ok_or("workers")? {
        assert_eq!(worker["pool"]["reuse"].as_bool(), Some(false));
        assert_eq!(worker["pool"]["idle_connections"].as_i64(), Some(0));
    }
    let groups = native["balancers"].as_array().ok_or("groups")?;
    assert_eq!(groups.len(), 2);
    let names: std::collections::BTreeSet<_> =
        groups.iter().filter_map(|g| g["name"].as_str()).collect();
    let listed: std::collections::BTreeSet<_> =
        native["sites"][0]["routes"][1]["handler"]["balancers"]
            .as_array()
            .ok_or("admin groups")?
            .iter()
            .filter_map(|g| g.as_str())
            .collect();
    assert_eq!(names, listed);
    assert!(
        !migration::compile(
            r.clone(),
            p.replace("zubio_web_admin_charset_v1", "zubio_uniform_charset_v1")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    let different = inspect(
        &s,
        SourceKind::Apache,
        &text.replace(
            "</VirtualHost>",
            "<Location /different>\nAddDefaultCharset Off\n</Location>\n</VirtualHost>",
        ),
    )?;
    assert!(!migration::compile(different.clone(),(profile(&different,&s)+"websocket_policy='zubio_websocket_rewrite_v1'\nsite_charset_policy='zubio_web_admin_charset_v1'\n").as_bytes()).report.candidate_ready);

    assert!(
        !migration::compile(
            r,
            p.replace("websocket_policy='zubio_websocket_rewrite_v1'\n", "")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}

#[test]
fn native_web_admin_migration_preserves_disjoint_global_local_guards_and_filesystem_phase_boundaries()
-> Result {
    let s = common::Scratch::new()?;
    let guard = "<Location /local-tools>\nRequire local\nAuthMerging Off\n</Location>\n";
    let base = source(&s)?;
    let text = format!("{guard}{base}");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "url_local_policy='zubio_web_admin_url_local_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["url_access"][0]["prefix"].as_str(),
        Some("/local-tools")
    );
    assert_eq!(
        native["sites"][0]["url_access"][0]["require"].as_str(),
        Some("local")
    );
    assert_eq!(
        native["sites"][0]["routes"].as_array().map(Vec::len),
        Some(3)
    );
    assert!(
        !migration::compile(
            r,
            p.replace("url_local_policy='zubio_web_admin_url_local_v1'\n", "")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    for text in [
        text.replace("/local-tools", "/balancer-manager"),
        text.replace("/local-tools", "/"),
        text.replace("Require local", "Require all granted"),
        text.replace("AuthMerging Off", "AuthMerging Or"),
        text.replace("Require local", "Require local\nHeader set X-Unknown yes"),
        text.replace("</VirtualHost>", "ProxyPass /unowned !\n</VirtualHost>"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(
            r.clone(),
            (profile(&r, &s) + "url_local_policy='zubio_web_admin_url_local_v1'\n").as_bytes(),
        );
        assert!(!c.report.candidate_ready && c.candidate().is_none());
    }
    let physical = format!(
        "{guard}<Directory />\nAllowOverride None\nRequire all denied\n</Directory>\n{base}"
    );
    let r = inspect(&s, SourceKind::Apache, &physical)?;
    let c = migration::compile(
        r.clone(),
        (profile(&r, &s) + "url_local_policy='zubio_web_admin_url_local_v1'\n").as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let physical = r
        .rules
        .iter()
        .find(|r| r.directive == "Directory")
        .ok_or("physical section")?;
    assert!(
        c.report
            .rules
            .iter()
            .find(|r| r.rule == physical.id)
            .ok_or("physical provenance")?
            .inactive_scopes
            .contains(&scopes(&r)[0])
    );
    Ok(())
}

#[test]
fn native_web_admin_migration_private_worker_headers_are_explicit_and_remove_upstream_copies()
-> Result {
    let s = common::Scratch::new()?;
    let header = "Header always set X-Backend-Server \"%{BALANCER_WORKER_NAME}e\"\n";
    let base = source(&s)?;
    let text = base.replace("</VirtualHost>", &format!("{header}</VirtualHost>"));
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "balancer_metadata_policy='zubio_private_balancer_metadata_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let rules = native["sites"][0]["response_headers"]
        .as_array()
        .ok_or("private response policy")?;
    assert!(
        rules
            .iter()
            .any(|r| r["name"].as_str() == Some("x-backend-server")
                && r["operation"].as_str() == Some("remove"))
    );
    assert!(
        !c.candidate()
            .ok_or("candidate")?
            .contains("BALANCER_WORKER_NAME")
    );
    let id = r
        .rules
        .iter()
        .find(|r| r.directive == "Header")
        .ok_or("source header")?
        .id;
    let row = c
        .report
        .rules
        .iter()
        .find(|r| r.rule == id)
        .ok_or("header provenance")?;
    assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
    assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
    assert!(
        row.generated
            .iter()
            .any(|p| p == "sites[0].response_headers")
    );
    assert!(
        !migration::compile(
            r,
            p.replace(
                "balancer_metadata_policy='zubio_private_balancer_metadata_v1'\n",
                ""
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    for text in [
        text.replace("X-Backend-Server", "Set-Cookie"),
        text.replace("X-Backend-Server", "X-Unqualified"),
        text.replace("BALANCER_WORKER_NAME", "BALANCER_WORKER_ROUTE"),
        text.replace("Header always set", "Header set"),
        text.replace(
            "</VirtualHost>",
            "Header always set X-Backend-Server literal\n</VirtualHost>",
        ),
        base,
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(
            r.clone(),
            (profile(&r, &s) + "balancer_metadata_policy='zubio_private_balancer_metadata_v1'\n")
                .as_bytes(),
        );
        assert!(!c.report.candidate_ready && c.candidate().is_none());
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_closes_complete_physical_method_sections_without_weakening_url_access()
-> Result {
    let s = common::Scratch::new()?;
    let physical = "<Directory /srv/*/public>\nAllowOverride All\nOptions FollowSymLinks\nRequire method GET POST OPTIONS\n</Directory>\n";
    let text = format!("{physical}{}", source(&s)?);
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        c.report.candidate_ready && c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let directory = r
        .rules
        .iter()
        .find(|r| r.directive == "Directory")
        .ok_or("physical method section")?
        .id;
    assert!(
        c.report
            .rules
            .iter()
            .find(|r| r.rule == directory)
            .ok_or("directory provenance")?
            .inactive_scopes
            .contains(&scopes(&r)[0])
    );
    for text in [
        text.replace("Require method GET POST OPTIONS", "Require method TRACE"),
        text.replace("Options FollowSymLinks", "Options UnknownOption"),
        text.replace("AllowOverride All", "AllowOverrideList AuthType"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready && c.candidate().is_none());
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_authorization_captures_stay_inactive_only_without_consumers() -> Result
{
    let s = common::Scratch::new()?;
    let capture = "SetEnvIfNoCase Authorization \"(.+)\" HTTP_AUTHORIZATION=$1\n";
    let text = format!("{capture}{}", source(&s)?);
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let id = r
        .rules
        .iter()
        .find(|r| r.directive == "SetEnvIfNoCase")
        .ok_or("capture")?
        .id;
    assert!(
        c.report
            .rules
            .iter()
            .find(|r| r.rule == id)
            .ok_or("capture provenance")?
            .inactive_scopes
            .contains(&scopes(&r)[0])
    );
    for extra in [
        "Header always set X-Secret %{HTTP_AUTHORIZATION}e\n",
        "CustomLog /unopened/log combined env=HTTP_AUTHORIZATION\n",
        "Require env HTTP_AUTHORIZATION\n",
    ] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &text.replace("</VirtualHost>", &format!("{extra}</VirtualHost>")),
        )?;
        let c = migration::compile(
            r.clone(),
            (profile(&r, &s) + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n")
                .as_bytes(),
        );
        assert!(!c.report.candidate_ready && c.candidate().is_none());
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_transport_preserves_finite_h1_and_worker_limits_and_bounds_frontend_timers()
-> Result {
    let s = common::Scratch::new()?;
    let source_text=source(&s)?.replace("loadfactor=3", "loadfactor=3 timeout=17").replace("</VirtualHost>","KeepAlive On\nKeepAliveTimeout 3600\nMaxKeepAliveRequests 1000\nTimeout 3600\nProxyTimeout 3600\n</VirtualHost>");
    let r = inspect(&s, SourceKind::Apache, &source_text)?;
    let p = profile(&r, &s) + "proxy_transport_policy='zubio_web_admin_transport_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["limits"]["http1_keepalive_requests"].as_i64(),
        Some(1000)
    );
    let times: Vec<_> = native["upstreams"]
        .as_array()
        .ok_or("workers")?
        .iter()
        .map(|u| u["pool"]["response_timeout_seconds"].as_i64())
        .collect();
    assert_eq!(times, [Some(17), Some(3600)]);
    let close_text = "SetEnv proxy-nokeepalive 1\n".to_owned() + &source_text;
    let close_source = inspect(&s, SourceKind::Apache, &close_text)?;
    let close_profile = profile(&close_source, &s)
        + "proxy_transport_policy='zubio_web_admin_transport_v1'\nproxy_environment_policy='zubio_web_admin_environment_v1'\n";
    let closed = migration::compile(close_source, close_profile.as_bytes());
    assert!(closed.report.candidate_ready, "{:?}", closed.report.issues);
    let closed: serde_json::Value =
        crate::parse_candidate(closed.candidate().ok_or("closed candidate")?)?;
    let workers = closed["upstreams"].as_array().ok_or("closed workers")?;
    assert_eq!(
        workers
            .iter()
            .map(|w| w["pool"]["response_timeout_seconds"].as_i64())
            .collect::<Vec<_>>(),
        [Some(17), Some(3600)]
    );
    assert!(
        workers
            .iter()
            .all(|w| w["pool"]["reuse"].as_bool() == Some(false)
                && w["pool"]["idle_connections"].as_i64() == Some(0))
    );
    for flags in [
        "SetEnv force-proxy-request-1.0 0\n",
        "SetEnv proxy-sendcl 1\n",
    ] {
        let r = inspect(&s, SourceKind::Apache, &(flags.to_owned() + &source_text))?;
        let p = profile(&r, &s)
            + "proxy_transport_policy='zubio_web_admin_transport_v1'\nproxy_environment_policy='zubio_web_admin_environment_v1'\n";
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }

    for row in c.report.rules.iter().filter(|row| {
        r.rules.iter().any(|r| {
            r.id == row.rule
                && matches!(
                    r.directive.as_str(),
                    "KeepAlive"
                        | "KeepAliveTimeout"
                        | "MaxKeepAliveRequests"
                        | "Timeout"
                        | "ProxyTimeout"
                )
        })
    }) {
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(!row.generated.is_empty());
    }
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    let too_long = p.replace("[[sites]]", "[limits]\nidle_timeout_seconds=61\n[[sites]]");
    let bad = migration::compile(r, too_long.as_bytes());
    assert!(
        bad.report
            .issues
            .iter()
            .any(|i| i.code == "E_ADMIN_TRANSPORT_BUDGET")
    );
    for (old, new) in [
        ("KeepAlive On", "KeepAlive Off"),
        ("MaxKeepAliveRequests 1000", "MaxKeepAliveRequests 0"),
        ("ProxyTimeout 3600", "ProxyTimeout 1ms"),
        ("Timeout 3600", "Timeout 3600\nTimeout 10"),
        ("KeepAliveTimeout 3600", ""),
        (
            "ProxyTimeout 3600",
            "<Location /other>\nProxyTimeout 3600\n</Location>",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &source_text.replace(old, new))?;
        let p = profile(&r, &s) + "proxy_transport_policy='zubio_web_admin_transport_v1'\n";
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }
    Ok(())
}

#[test]
fn native_web_admin_migration_disabled_ssi_metadata_requires_the_closed_namespace_and_never_enables_execution()
-> Result {
    let s = common::Scratch::new()?;
    let text = source(&s)?.replace(
        "</VirtualHost>",
        "AddOutputFilter INCLUDES .shtml\n</VirtualHost>",
    );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "ssi_metadata_policy='zubio_web_admin_ssi_metadata_v1'\n";
    let c = migration::compile(r, p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["omit_etag_extensions"][0].as_str(),
        Some("shtml")
    );
    for text in [
        text.replace("AddOutputFilter", "Options +Includes\nAddOutputFilter"),
        text.replace("INCLUDES .shtml", "DEFLATE .shtml"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = profile(&r, &s) + "ssi_metadata_policy='zubio_web_admin_ssi_metadata_v1'\n";
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }
    Ok(())
}
