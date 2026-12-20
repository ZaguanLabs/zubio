#![forbid(unsafe_code)]

#[path = "config_application_metadata/mod.rs"]
mod application_metadata;
mod common;
mod config_approved_scripts;
mod config_client_ip_header;
mod config_encoded_slashes;
mod config_proxy_etag;
mod config_read_only;
mod config_site_charset;
mod config_static_cgi;
mod config_static_mime_tokens;
mod config_tls_crypto;
mod config_url_access;
mod config_web_admin;

#[test]
fn tls_http_protocols_default_to_dual_and_reject_unknown_policies()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090 https\nsite \"public.test\" {{\n    origin \"https://public.test\"\n    tls {{\n        certificate \"/tmp/public.pem\"\n        key \"/tmp/public.key\"\n        POLICY\n    }}\n    route / {{\n        deny\n    }}\n}}\n",
        s.path()
    );
    for (policy, expected) in [
        ("", config::HttpProtocols::Http2Http1),
        (
            "http_protocols http2_http1",
            config::HttpProtocols::Http2Http1,
        ),
        ("http_protocols http1", config::HttpProtocols::Http1),
    ] {
        let c = config::parse(Path::new("protocols.conf"), &base.replace("POLICY", policy))
            .map_err(|d| format!("{d:?}"))?;
        assert_eq!(
            c.sites()
                .next()
                .ok_or("site")?
                .tls
                .as_ref()
                .ok_or("tls")?
                .http_protocols,
            expected
        );
    }
    for policy in [
        "h2",
        "http2",
        "h2c",
        "HTTP1",
        "",
        "false",
        "\"\"",
        "h2 http/1.1",
    ] {
        assert!(
            config::parse(
                Path::new("protocols.conf"),
                &base.replace("POLICY", &format!("http_protocols {policy}"))
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn tls_session_limits_are_global_bounded_and_strict() -> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        deny\n    }}\n}}\n",
        s.path()
    );
    let parse = |limits: &str| {
        config::parse(
            Path::new("sessions.conf"),
            &format!("{base}\nlimits {{\n    tls_sessions {{\n{limits}\n    }}\n}}\n"),
        )
    };
    let config = parse("").map_err(|d| format!("{d:?}"))?;
    assert_eq!(config.limits().tls_sessions.entries, 256);
    assert_eq!(config.limits().tls_sessions.lifetime_seconds, 300);
    assert_eq!(config.limits().tls_sessions.bytes, 1048576);
    for valid in [
        "entries 0\nbytes 0",
        "entries 4096\nbytes 67108864\nlifetime_seconds 86400",
        "entries 1\nbytes 2048\nlifetime_seconds 1",
    ] {
        parse(valid).map_err(|d| format!("{d:?}"))?;
    }
    for invalid in [
        "entries 4097",
        "bytes 67108865",
        "bytes 2047",
        "lifetime_seconds 0",
        "lifetime_seconds 86401",
        "entries -1",
        "entries 1.5",
        "unknown true",
        "bytes \"4096\"",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn proxy_mime_tables_enforce_references_literal_metadata_and_shared_budgets()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream app http {{\n    authority \"backend.test\"\n    tcp 127.0.0.1:3000\n}}\n",
        s.path()
    );
    let route = "    route / {\n        proxy app {\n            request_target canonical\n            mime_table types\n        }\n    }\n";
    let table = "mime_table types {\n    txt \"text/plain\"\n}\n";
    let parse = |tables: &str, routes: &str| {
        config::parse(
            Path::new("mime.conf"),
            &format!(
                "{base}{tables}site \"public.test\" {{\n    origin \"http://public.test\"\n{routes}}}\n"
            ),
        )
    };
    parse(table, route).map_err(|e| format!("{e:?}"))?;
    for changed in [
        table.replace("txt ", "TXT "),
        table.replace("txt ", "\"/txt\" "),
        table.replace("text/plain", "text/*"),
        table.replace("text/plain", "text/plain; charset=utf8"),
        table.replace("text/plain", "text/plain x"),
        table.replace("txt ", &format!("{} ", "a".repeat(33))),
        table.replace("mime_table types", "mime_table types extra"),
    ] {
        assert!(parse(&changed, route).is_err(), "{changed}");
    }
    assert!(parse(table, &route.replace("            mime_table types\n", "")).is_err());
    assert!(
        parse(
            table,
            &route.replace("mime_table types", "mime_table missing")
        )
        .is_err()
    );
    assert!(parse(&(table.to_owned() + table), route).is_err());
    for entries in [4096, 4097] {
        let types = (0..entries)
            .map(|i| format!("    e{i} \"application/x-test\"\n"))
            .collect::<String>();
        let t = format!("mime_table types {{\n{types}}}\n");
        assert_eq!(parse(&t, route).is_ok(), entries == 4096);
    }
    for count in [4, 5] {
        let mut tables = String::new();
        let mut routes = String::new();
        for n in 0..count {
            tables.push_str(&format!("mime_table t{n} {{\n"));
            for i in 0..4096 {
                tables.push_str(&format!("    e{i} \"text/plain\"\n"));
            }
            tables.push_str("}\n");
            routes.push_str(&format!(
                "    route /p{n}/ {{\n        proxy app {{\n            request_target canonical\n            mime_table t{n}\n        }}\n    }}\n"
            ));
        }
        assert_eq!(parse(&tables, &routes).is_ok(), count == 4);
    }
    Ok(())
}

#[test]
fn proxy_default_charset_is_opt_in_and_rejects_unbounded_or_injectable_labels()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream app http {{\n    authority \"backend.test\"\n    tcp 127.0.0.1:3000\n}}\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        proxy app {{\n            POLICY\n        }}\n    }}\n}}\n",
        s.path()
    );
    config::parse(Path::new("charset.conf"), &base.replace("POLICY", ""))
        .map_err(|e| format!("{e:?}"))?;
    for label in ["UTF-8", "iso-8859-1", "windows_1252", &"a".repeat(64)] {
        config::parse(
            Path::new("charset.conf"),
            &base.replace("POLICY", &format!("default_charset {label:?}")),
        )
        .map_err(|e| format!("{e:?}"))?;
    }
    for label in [
        "",
        " UTF-8",
        "UTF 8",
        "UTF-8;evil=yes",
        "a\r\nx:y",
        "é",
        "-UTF8",
        &"a".repeat(65),
    ] {
        assert!(
            config::parse(
                Path::new("charset.conf"),
                &base.replace("POLICY", &format!("default_charset {label:?}"))
            )
            .is_err(),
            "{label:?}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_control_socket_paths_match_the_kernel_byte_limit_before_startup()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt, net::UnixListener};
    for unicode in [false, true] {
        let scratch = common::Scratch::new()?;
        // Linux sun_path holds 108 bytes including the pathname terminator.
        let max_directory_bytes = 107 - "/control.sock".len();
        let padding = max_directory_bytes - scratch.path().as_os_str().as_bytes().len() - 1;
        let name = if unicode {
            "é".to_owned() + &"x".repeat(padding - "é".len())
        } else {
            "x".repeat(padding)
        };
        let runtime = scratch.path().join(&name);
        std::fs::DirBuilder::new().mode(0o700).create(&runtime)?;
        let text = EXAMPLE.replace(
            "directory \"/run/zubio\"",
            &format!("directory {runtime:?}"),
        );
        config::parse(Path::new("socket.conf"), &text).map_err(|e| format!("{e:?}"))?;
        let _listener = UnixListener::bind(runtime.join("control.sock"))?;
        let too_long = scratch.path().join(name + "x");
        let errors = config::parse(
            Path::new("socket.conf"),
            &EXAMPLE.replace(
                "directory \"/run/zubio\"",
                &format!("directory {too_long:?}"),
            ),
        )
        .err()
        .ok_or("overlong socket path accepted")?;
        assert!(
            errors
                .iter()
                .any(|error| error.code == "E_RUNTIME" && error.message.contains("control socket"))
        );
    }
    Ok(())
}

#[test]
fn markdown_html_policy_is_opt_in_bounded_and_confines_templates()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.md", "# Test")?;
    scratch.write("public/header.html", "<main>")?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        static {root:?} {{\n            representation {{\n                markdown_html {{\n                    header \"header.html\"\n                }}\n            }}\n        }}\n    }}\n}}\n",
        scratch.path()
    );
    let parse =
        |text: &str| config::parse(Path::new("markdown.conf"), text).map_err(|e| format!("{e:?}"));
    parse(&base)?.preflight().map_err(|e| format!("{e:?}"))?;
    for value in [
        "max_input_bytes 0",
        "max_input_bytes 1048577",
        "max_input_bytes 1048576",
        "max_output_bytes 0",
        "max_output_bytes 8388609",
        "raw_html \"yes\"",
        "unknown true",
    ] {
        assert!(
            parse(&base.replace("header \"header.html\"", value)).is_err(),
            "{value}"
        );
    }
    for path in [
        "../header.html",
        "/etc/header.html",
        ".private/header.html",
        "private.env/header.html",
        "other.php",
        "folder//header.html",
    ] {
        assert!(parse(&base.replace("header.html", path)).is_err(), "{path}");
    }
    std::fs::remove_file(root.join("header.html"))?;
    std::os::unix::fs::symlink(
        scratch.path().join("outside.html"),
        root.join("header.html"),
    )?;
    assert!(parse(&base)?.preflight().is_err());
    Ok(())
}

use std::path::Path;
use zubio::config;

const EXAMPLE: &str = include_str!("../config/zubio.example.conf");

#[test]
fn static_mount_requires_an_explicit_literal_nonroot_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let base = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener web 127.0.0.1:19090\nsite \"mount.test\" {\n    origin \"http://mount.test\"\n    route /assets {\n        static \"/srv/assets\" {\n            strip_prefix true\n        }\n    }\n}\n";
    config::parse(Path::new("mount.conf"), base).map_err(|e| format!("{e:?}"))?;
    for selector in [
        "route /",
        "exact /assets",
        "route /assets//files",
        "route /asset%20files",
        "route \"/asset files\"",
        "route \"/føø\"",
        "route /assets/../private",
    ] {
        rejected(&base.replace("route /assets", selector), "E_STATIC_MOUNT");
    }
    config::parse(
        Path::new("mount.conf"),
        &base
            .replace("route /assets", "exact /assets")
            .replace("strip_prefix true", "strip_prefix false"),
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

#[test]
fn fastcgi_response_buffering_is_explicit_and_fits_shared_resource_budgets()
-> Result<(), Box<dyn std::error::Error>> {
    let base = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlimits {\n    fpm_buffered_responses 2\n}\nlistener web 127.0.0.1:19090\nupstream php fastcgi {\n    unix \"/run/php/fpm.sock\"\n    pool {\n        reuse false\n        idle_connections 0\n    }\n}\nsite \"php.test\" {\n    origin \"http://php.test\"\n    route / {\n        fastcgi php {\n            script \"/srv/app/index.php\"\n            script_name \"/index.php\"\n            BUFFERING\n        }\n    }\n}\n";
    let parse = |text: &str| config::parse(Path::new("response.conf"), text);
    let original = parse(&base.replace("BUFFERING", "")).map_err(|e| format!("{e:?}"))?;
    assert!(matches!(
        original.sites().next().ok_or("missing site")?.routes[0]
            .get_ref()
            .handler,
        config::Handler::Fastcgi {
            response_buffering: None,
            ..
        }
    ));
    let policy = base.replace("BUFFERING", "response_buffering {}");
    parse(&policy).map_err(|e| format!("{e:?}"))?;
    for invalid in [
        "memory_bytes 0",
        "memory_bytes 8388609",
        "memory_bytes 1024\nmax_bytes 1000",
        "max_bytes 0",
        "max_bytes 1073741824",
        "timeout_seconds 0",
        "timeout_seconds 3601",
    ] {
        rejected(
            &base.replace(
                "BUFFERING",
                &format!("response_buffering {{\n{invalid}\n}}"),
            ),
            "E_FPM_RESPONSE_BUFFER",
        );
    }
    rejected(
        &policy.replace("fpm_buffered_responses 2", "fpm_buffered_responses 0"),
        "E_FPM_RESPONSE_BUFFER",
    );
    rejected(
        &policy.replace("fpm_buffered_responses 2", "fpm_buffered_responses 100001"),
        "E_FPM_RESPONSE_BUFFER",
    );
    rejected(
        &policy.replace(
            "response_buffering {}",
            "response_buffering {\nunknown true\n}",
        ),
        "E_SYNTAX",
    );
    let large = policy
        .replace(
            "fpm_buffered_responses 2",
            "fpm_buffered_responses 2\n    spool_file_bytes 2147483648\n    spool_bytes 8589934592",
        )
        .replace(
            "response_buffering {}",
            "response_buffering {\n                max_bytes 6442450944\n            }",
        );
    parse(&large).map_err(|e| format!("{e:?}"))?;
    rejected(
        &large.replace("spool_file_bytes 2147483648", "spool_file_bytes 2147483649"),
        "E_SPOOL",
    );
    Ok(())
}

#[test]
fn separate_spool_storage_requires_private_confined_paths_outside_static_roots()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let scratch = common::Scratch::new()?;
    scratch.write("public/index.html", "fixture")?;
    let spool = scratch.path().join("disk-spool");
    std::fs::create_dir(&spool)?;
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700))?;
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n    spool_directory {spool:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        static {:?}\n    }}\n}}\n",
        scratch.path(),
        scratch.path().join("public")
    );
    let parse = |s: &str| config::parse(Path::new("spool.conf"), s).map_err(|e| format!("{e:?}"));
    parse(&text)?.preflight().map_err(|e| format!("{e:?}"))?;
    rejected(
        &text.replace(
            &format!("spool_directory {spool:?}"),
            "spool_directory \"relative\"",
        ),
        "E_RUNTIME",
    );
    rejected(
        &text.replace(
            &format!("spool_directory {spool:?}"),
            &format!("spool_directory {:?}", scratch.path().join("public/spool")),
        ),
        "E_SECRET_ROOT",
    );
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o755))?;
    assert!(
        parse(&text)?
            .preflight()
            .err()
            .ok_or("public spool accepted")?
            .iter()
            .any(|e| e.code == "E_SPOOL_DIRECTORY")
    );
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700))?;
    let alias = scratch.path().join("spool-alias");
    std::os::unix::fs::symlink(&spool, &alias)?;
    assert!(
        parse(&text.replace(
            &format!("spool_directory {spool:?}"),
            &format!("spool_directory {alias:?}")
        ))?
        .preflight()
        .is_err()
    );
    Ok(())
}

#[test]
fn static_root_preflight_uses_confined_resolution_and_rejects_root_aliases()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    scratch.write("public/index.html", "fixture")?;
    let root = scratch.path().join("public");
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener public 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        static {root:?}\n    }}\n}}\n",
        scratch.path()
    );
    config::parse(Path::new("root.conf"), &text)
        .map_err(|e| format!("{e:?}"))?
        .preflight()
        .map_err(|e| format!("{e:?}"))?;
    let alias = scratch.path().join("alias");
    std::os::unix::fs::symlink(&root, &alias)?;
    let changed = text.replace(
        root.to_str().ok_or("root UTF-8")?,
        alias.to_str().ok_or("alias UTF-8")?,
    );
    let parsed = config::parse(Path::new("root.conf"), &changed).map_err(|e| format!("{e:?}"))?;
    assert!(
        parsed
            .preflight()
            .err()
            .ok_or("symlink root accepted")?
            .iter()
            .any(|e| e.code == "E_RESOURCE")
    );
    Ok(())
}

#[test]
fn static_fallback_requires_an_explicit_buffered_controller_and_bounded_file_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nupstream php fastcgi {\n    unix \"/run/php/fpm.sock\"\n    pool {\n        reuse false\n        idle_connections 0\n    }\n}\nsite \"php.test\" {\n    origin \"http://php.test\"\n    route / {\n        fastcgi php {\n            script \"/srv/app/public/index.php\"\n            script_name \"/index.php\"\n            document_root \"/srv/app/public\"\n            front_controller true\n            request_buffering true\n            static_fallback {\n                index \"index.php\" \"index.html\"\n            }\n        }\n    }\n}\n";
    config::parse(Path::new("fallback.conf"), text).map_err(|e| format!("{e:?}"))?;
    for changed in [
        text.replace("front_controller true", "front_controller false"),
        text.replace("request_buffering true", "request_buffering false"),
        text.replace("            document_root \"/srv/app/public\"\n", ""),
        text.replace(
            "document_root \"/srv/app/public\"",
            "document_root \"/srv/other\"",
        ),
        text.replace("\"index.php\" \"index.html\"", "\"other.php\""),
        text.replace("\"index.php\" \"index.html\"", "\"../index.html\""),
        text.replace("\"index.php\" \"index.html\"", "\".env\""),
        text.replace(
            "index \"index.php\" \"index.html\"",
            "index\n                cache_control \"bad\\nfield\"",
        ),
        text.replace(
            "index \"index.php\" \"index.html\"",
            "index\n                mime_types {\n                    TXT \"text/plain\"\n                }",
        ),
        text.replace(
            "index \"index.php\" \"index.html\"",
            "index\n                representation {\n                    directory_redirect_status 302\n                }",
        ),
        text.replace(
            "\"index.php\" \"index.html\"",
            &vec!["\"index.html\""; 17].join(" "),
        ),
    ] {
        rejected(&changed, "E_STATIC_FALLBACK");
    }
    rejected(
        &text.replace(
            "directory \"/run/zubio\"",
            "directory \"/srv/app/public/runtime\"",
        ),
        "E_SECRET_ROOT",
    );
    rejected(
        &text.replace(
            "index \"index.php\" \"index.html\"",
            "index\n                unknown true",
        ),
        "E_SYNTAX",
    );
    rejected(
        &text.replace(
            "static_fallback {\n                index \"index.php\" \"index.html\"\n            }",
            "static_fallback {}",
        ),
        "E_SYNTAX",
    );
    Ok(())
}

#[test]
fn directory_redirect_authority_is_explicit_and_rejects_unknown_policies() {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nsite \"public.test\" \"alias.test\" {\n    origin \"http://public.test\"\n    route / {\n        static \"/srv/public\" {\n            representation {\n                directory_redirect_authority POLICY\n            }\n        }\n    }\n}\n";
    for policy in ["configured", "validated_name"] {
        let candidate = text.replace("POLICY", policy);
        assert!(config::parse(Path::new("directory.conf"), &candidate).is_ok());
        rejected(&candidate.replace(policy, "forwarded"), "E_SYNTAX");
    }
}

#[test]
fn wildcard_site_names_are_explicit_bounded_and_distinct_from_request_hostnames() {
    let text = EXAMPLE.replace(
        "site \"app.example.test\"",
        "site \"app.example.test\" \"*.example.test\"",
    );
    assert!(config::parse(Path::new("wildcard.conf"), &text).is_ok());
    assert!(!config::valid_hostname("*.example.test"));
    for pattern in [
        "*",
        "*.test",
        "**.example.test",
        "a*.example.test",
        "*.example.test.",
        "*.example..test",
        "*.example.test:443",
    ] {
        rejected(&text.replace("*.example.test", pattern), "E_HOST");
    }
    let first = (0..99)
        .map(|i| format!("\"*.a{i}.example.test\""))
        .collect::<Vec<_>>()
        .join(" ");
    let second = (0..30)
        .map(|i| format!("\"*.b{i}.example.test\""))
        .collect::<Vec<_>>()
        .join(" ");
    let oversized = EXAMPLE
        .replace(
            "site \"corex.example.test\"",
            &format!("site \"corex.example.test\" {first}"),
        )
        .replace(
            "site \"app.example.test\"",
            &format!("site \"app.example.test\" {second}"),
        );
    rejected(&oversized, "E_HOST");
    let duplicate = text.replace(
        "site \"corex.example.test\"",
        "site \"corex.example.test\" \"*.EXAMPLE.TEST\"",
    );
    rejected(&duplicate, "E_HOST");
}

#[test]
fn distinct_websocket_upstream_requires_explicit_upgrade_and_http_protocol() {
    let text = EXAMPLE.replacen(
        "proxy corex",
        "proxy corex {\n            websocket true\n            websocket_upstream app\n        }",
        1,
    );
    assert!(config::parse(Path::new("ws.conf"), &text).is_ok());
    for (from, to) in [
        ("websocket true", "websocket false"),
        ("websocket_upstream app", "websocket_upstream corex"),
        ("websocket_upstream app", "websocket_upstream missing"),
        (" http {", " fastcgi {"),
    ] {
        rejected(&text.replace(from, to), "E_WEBSOCKET_UPSTREAM");
    }
}

#[test]
fn upstream_response_and_tcp_keepalive_policy_are_explicit_and_transport_limited() {
    let text = EXAMPLE.replacen(
        "tcp 127.0.0.1:3000",
        "tcp 127.0.0.1:3000\n    pool {\n        response_timeout_seconds 3600\n        tcp_keepalive true\n    }",
        1,
    );
    assert!(config::parse(Path::new("upstream-policy.conf"), &text).is_ok());
    for timeout in [0, 86401] {
        rejected(
            &text.replace(
                "response_timeout_seconds 3600",
                &format!("response_timeout_seconds {timeout}"),
            ),
            "E_POOL_RESPONSE_TIMEOUT",
        );
    }
    let unix = EXAMPLE.replacen(
        "unix \"/run/corex/corex.sock\"",
        "unix \"/run/corex/corex.sock\"\n    pool {\n        tcp_keepalive true\n    }",
        1,
    );
    rejected(&unix, "E_POOL_TRANSPORT");
    let fastcgi = text.replace(" http {", " fastcgi {");
    rejected(&fastcgi, "E_POOL_RESPONSE_TIMEOUT");
}

#[test]
fn balancers_require_physical_http_members_and_bounded_failure_health_policy() {
    let group = "\nbalancer cluster {\n    member corex weight 3\n    member app weight 1\n    failure_statuses 500 502 503 504\n    retry_seconds 60\n    health \"/health\" {\n        method GET\n        interval_seconds 30\n        timeout_seconds 3\n        passes 2\n        fails 3\n    }\n}\n";
    let text = EXAMPLE.replacen("proxy corex", "proxy cluster", 1) + group;
    assert!(config::parse(Path::new("balanced.conf"), &text).is_ok());
    for member in [
        "",
        "member cluster",
        "member missing",
        "member corex\n    member corex",
        "member corex weight 0",
        "member corex weight 1001",
    ] {
        rejected(
            &text.replace("member corex weight 3\n    member app weight 1", member),
            "E_BALANCER_MEMBER",
        );
    }
    rejected(
        &text.replace("balancer cluster", "balancer corex"),
        "E_BALANCER_NAME",
    );
    for (from, to) in [
        ("retry_seconds 60", "retry_seconds 0"),
        ("failure_statuses 500 502 503 504", "failure_statuses 200"),
        (
            "failure_statuses 500 502 503 504",
            "failure_statuses 500 500",
        ),
    ] {
        rejected(&text.replace(from, to), "E_BALANCER_FAILURE");
    }
    for (from, to) in [
        ("health \"/health\"", "health \"http://outside.test/\""),
        ("health \"/health\"", "health \"/../private\""),
        ("health \"/health\"", "health \"/%2fprivate\""),
        ("timeout_seconds 3", "timeout_seconds 31"),
        ("passes 2", "passes 0"),
        ("fails 3", "fails 11"),
    ] {
        rejected(&text.replace(from, to), "E_BALANCER_HEALTH");
    }
    assert!(
        config::parse(
            Path::new("balanced.conf"),
            &text.replace("method GET", "method POST")
        )
        .is_err()
    );
}

#[test]
fn proxy_path_mapping_is_explicit_canonical_and_bounded() {
    let text = EXAMPLE.replacen(
        "proxy corex",
        "proxy corex {\n            request_target canonical\n            path_prefix \"/backend/\"\n            reverse \"http://127.0.0.1:3000/backend/\" \"/app/\"\n        }",
        1,
    );
    assert!(config::parse(Path::new("proxy.conf"), &text).is_ok());
    for (from, to) in [
        ("request_target canonical", "request_target original"),
        ("request_target canonical", "request_target normalized"),
        ("path_prefix \"/backend/\"", "path_prefix \"/../secret\""),
        ("path_prefix \"/backend/\"", "path_prefix \"/bad%2fpath\""),
        ("route / {", "exact / {"),
    ] {
        rejected(&text.replacen(from, to, 1), "E_PROXY_PATH");
    }
    for from in [
        "http://user@127.0.0.1:3000/backend/",
        "http://127.0.0.1:3000/backend/?x=1",
        "http://127.0.0.1:3000/backend/#part",
        "http://127.0.0.1:3000/%2f",
        "/backend/",
        "ftp://127.0.0.1/backend/",
    ] {
        rejected(
            &text.replace("http://127.0.0.1:3000/backend/", from),
            "E_PROXY_REVERSE",
        );
    }
    let literal = text.replacen("route / {", "route literal /app {", 1);
    assert!(config::parse(Path::new("literal.conf"), &literal).is_ok());
    rejected(
        &EXAMPLE.replacen("proxy corex", "deny", 1).replacen(
            "route / {",
            "route literal /app {",
            1,
        ),
        "E_PROXY_PATH",
    );
}

#[test]
fn trusted_client_ip_policy_requires_bounded_explicit_networks() {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener plain 127.0.0.1:19080\nsite \"one.test\" {\n    origin \"http://one.test\"\n    client_ip cf-connecting-ip 203.0.113.0/24 2001:db8::/32\n    route / {\n        deny\n    }\n}\n";
    assert!(config::parse(Path::new("client-ip.conf"), text).is_ok());
    for nets in [
        "",
        "0.0.0.0/0",
        "::/0",
        "203.0.113.1/24",
        "::ffff:203.0.113.0/120",
        "203.0.113.0/24 203.0.113.0/24",
    ] {
        rejected(
            &text.replace("203.0.113.0/24 2001:db8::/32", nets),
            "E_CLIENT_IP",
        );
    }
    assert!(
        config::parse(
            Path::new("client-ip.conf"),
            &text.replace("cf-connecting-ip", "authorization")
        )
        .is_err()
    );
}

#[test]
fn basic_auth_requires_explicit_secure_transport_and_private_material_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener plain 127.0.0.1:19080\nlistener secure 127.0.0.1:19443 https\nsite \"one.test\" {\n    origin \"https://one.test\"\n    listeners secure\n    basic_auth {\n        realm \"Private site\"\n        user_file \"/etc/zubio/users\"\n    }\n    tls {\n        certificate \"/etc/zubio/cert.pem\"\n        key \"/etc/zubio/key.pem\"\n    }\n    route / {\n        deny\n    }\n}\n";
    assert!(config::parse(Path::new("auth.conf"), text).is_ok());
    rejected(
        &text.replace("runtime {", "runtime {\n    blocking_tasks 1"),
        "E_BASIC_AUTH_BUDGET",
    );
    for changed in [
        text.replace("listeners secure", "listeners plain secure"),
        text.replace("    listeners secure\n", ""),
        text.replace("https://one.test", "http://one.test"),
    ] {
        rejected(&changed, "E_BASIC_AUTH_TLS");
    }
    for rule in [
        "header remove WWW-Authenticate",
        "header set www-authenticate \"wrong\" statuses 401",
    ] {
        rejected(
            &text.replace("basic_auth {", &format!("{rule}\n    basic_auth {{")),
            "E_BASIC_AUTH_HEADERS",
        );
    }
    for path in ["relative/users", "/run/zubio/users", "/etc/zubio/../users"] {
        rejected(&text.replace("/etc/zubio/users", path), "E_BASIC_AUTH");
    }
    for realm in ["", " ", "bad\\realm", "bad\"realm"] {
        rejected(
            &text.replace("realm \"Private site\"", &format!("realm {realm:?}")),
            "E_BASIC_AUTH",
        );
    }
    Ok(())
}

#[test]
fn site_names_have_listener_scoped_ownership_and_tls_requirements()
-> Result<(), Box<dyn std::error::Error>> {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nlistener private 127.0.0.1:19091\nsite \"one.test\" {\n    listeners public\n    origin \"http://one.test\"\n    route / {\n        deny\n    }\n}\nsite \"ONE.TEST\" {\n    listeners private\n    origin \"http://one.test\"\n    route / {\n        deny\n    }\n}\n";
    let config = config::parse(Path::new("bound.conf"), text).map_err(|e| format!("{e:?}"))?;
    assert_eq!(config.sites().count(), 2);
    for binding in ["", "missing", "public public"] {
        rejected(
            &text.replacen("listeners public", &format!("listeners {binding}"), 1),
            "E_SITE_LISTENERS",
        );
    }
    for binding in ["private", "public private"] {
        rejected(
            &text.replacen("listeners public", &format!("listeners {binding}"), 1),
            "E_HOST",
        );
    }
    rejected(&text.replace("    listeners public\n", ""), "E_HOST");
    rejected(
        &text.replace("site \"ONE.TEST\"", "site \"one.test\" \"ONE.TEST\""),
        "E_HOST",
    );
    let secure = text.replace(
        "listener private 127.0.0.1:19091",
        "listener private 127.0.0.1:19091 https",
    );
    rejected(&secure, "E_TLS_REQUIRED");
    let private_site = secure.find("site \"ONE.TEST\"").ok_or("site missing")?;
    assert!(config::parse(Path::new("plain-only.conf"), &secure[..private_site]).is_ok());
    Ok(())
}

#[test]
fn site_body_caps_inherit_or_reduce_the_global_ceiling() -> Result<(), Box<dyn std::error::Error>> {
    let baseline = config::parse(Path::new("default.conf"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert!(
        baseline
            .sites()
            .all(|site| site.limits.body_bytes.is_none())
    );
    for cap in [1, baseline.limits().body_bytes] {
        let text = EXAMPLE.replacen(
            "origin \"http://corex.example.test\"",
            &format!(
                "origin \"http://corex.example.test\"\n    limits {{\n        body_bytes {cap}\n    }}"
            ),
            1,
        );
        let config = config::parse(Path::new("site-limit.conf"), &text)
            .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(
            config
                .sites()
                .next()
                .ok_or("site missing")?
                .limits
                .body_bytes,
            Some(cap)
        );
    }
    for cap in [0, baseline.limits().body_bytes + 1, u64::MAX] {
        rejected(
            &EXAMPLE.replacen(
                "origin \"http://corex.example.test\"",
                &format!(
                    "origin \"http://corex.example.test\"\n    limits {{\n        body_bytes {cap}\n    }}"
                ),
                1,
            ),
            "E_SITE_BODY_LIMIT",
        );
    }
    for policy in [
        "body_bytes \"1024\"",
        "body_bytes -1",
        "body_bytes 1\n        connections 1",
    ] {
        rejected(
            &EXAMPLE.replacen(
                "origin \"http://corex.example.test\"",
                &format!(
                    "origin \"http://corex.example.test\"\n    limits {{\n        {policy}\n    }}"
                ),
                1,
            ),
            "E_SYNTAX",
        );
    }
    Ok(())
}

#[test]
fn access_logging_defaults_on_and_accepts_only_a_known_boolean_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let config = config::parse(Path::new("default.conf"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert!(config.logging().access);
    for enabled in [true, false] {
        let text = EXAMPLE.replacen(
            "runtime {",
            &format!("logging {{\n    access {enabled}\n}}\nruntime {{"),
            1,
        );
        let config = config::parse(Path::new("logging.conf"), &text)
            .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(config.logging().access, enabled);
    }
    for policy in [
        "access \"false\"",
        "access 0",
        "access false\n    unknown true",
    ] {
        rejected(
            &EXAMPLE.replacen(
                "runtime {",
                &format!("logging {{\n    {policy}\n}}\nruntime {{"),
                1,
            ),
            "E_SYNTAX",
        );
    }
    Ok(())
}

#[test]
fn apache_file_logging_config_validation_and_readonly_preflight()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    use zubio::config::{AccessLogFormat, SiteAccessLog, SiteErrorLog};

    let scratch = common::Scratch::new()?;
    let runtime = scratch.path().join("runtime");
    let logs = scratch.path().join("logs");
    let public = scratch.path().join("public");
    std::fs::create_dir(&runtime)?;
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))?;
    std::fs::create_dir(&logs)?;
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750))?;
    std::fs::create_dir(&public)?;
    scratch.write("public/index.html", "ok")?;

    let global_access = logs.join("access.log");
    let global_error = logs.join("error.log");
    let site_access = logs.join("beta.access.log");
    let site_error = logs.join("beta.error.log");

    let valid_conf = format!(
        r#"schema 1
runtime {{
    directory {runtime:?}
}}
logging {{
    access false
    access_log {global_access:?}
    error_log {global_error:?}
}}
listener plain 127.0.0.1:19180
site "alpha.test" {{
    origin "http://alpha.test"
    access_log_query true
    route /auth/ {{
        access_log_query false
        static {public:?}
    }}
    route / {{
        static {public:?}
    }}
}}
site "beta.test" {{
    origin "http://beta.test"
    access_log {site_access:?} {{
        format combined
        include_query true
    }}
    error_log {site_error:?}
    route / {{
        static {public:?}
    }}
}}
site "quiet.test" {{
    origin "http://quiet.test"
    access_log off
    error_log off
    route / {{
        static {public:?}
    }}
}}
"#
    );
    let parsed =
        config::parse(Path::new("file-logs.conf"), &valid_conf).map_err(|e| format!("{e:?}"))?;
    assert!(!parsed.logging().access);
    let global = parsed
        .logging()
        .access_log
        .as_ref()
        .ok_or("missing global access_log")?;
    assert_eq!(global.format, AccessLogFormat::VCombined);
    assert_eq!(global.include_query, None);
    assert_eq!(
        parsed.logging().error_log.as_deref(),
        Some(global_error.as_path())
    );
    assert_eq!(parsed.unique_log_files(), 4);

    let sites: Vec<_> = parsed.sites().collect();
    assert_eq!(sites[0].access_log_query, Some(true));
    assert_eq!(sites[0].routes[0].get_ref().access_log_query, Some(false));
    assert!(matches!(
        &sites[1].access_log,
        Some(SiteAccessLog::File(f)) if f.format == AccessLogFormat::Combined && f.include_query == Some(true)
    ));
    assert_eq!(
        sites[1].error_log,
        Some(SiteErrorLog::File(site_error.clone()))
    );
    assert_eq!(sites[2].access_log, Some(SiteAccessLog::Off));
    assert_eq!(sites[2].error_log, Some(SiteErrorLog::Off));

    // Read-only preflight passes AND does not create log files on disk.
    parsed.preflight().map_err(|e| format!("{e:?}"))?;
    assert!(!global_access.exists());
    assert!(!global_error.exists());
    assert!(!site_access.exists());
    assert!(!site_error.exists());

    // Pre-existing writable log file inside an administrator-owned 0555 directory passes preflight.
    let ro_dir = scratch.path().join("ro-logs");
    std::fs::create_dir(&ro_dir)?;
    let precreated = ro_dir.join("precreated.log");
    std::fs::write(&precreated, "")?;
    std::fs::set_permissions(&precreated, std::fs::Permissions::from_mode(0o640))?;
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555))?;
    let ro_conf = valid_conf.replace(
        global_access.to_str().ok_or("utf8")?,
        precreated.to_str().ok_or("utf8")?,
    );
    let ro_result = config::parse(Path::new("ro.conf"), &ro_conf)
        .map_err(|e| format!("{e:?}"))?
        .preflight();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700))?;
    ro_result.map_err(|e| format!("{e:?}"))?;

    // Reject relative/traversal paths, shared access+error, conflicting formats, contradictory off+query,
    // and log files inside document roots or runtime directories.
    rejected(
        &valid_conf.replace(global_access.to_str().ok_or("utf8")?, "relative/access.log"),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace(
            global_error.to_str().ok_or("utf8")?,
            global_access.to_str().ok_or("utf8")?,
        ),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace(
            site_access.to_str().ok_or("utf8")?,
            global_access.to_str().ok_or("utf8")?,
        ),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace(
            "access_log off",
            "access_log off\n    access_log_query true",
        ),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace(
            "include_query true\n    }",
            "include_query true\n    }\n    access_log_query false",
        ),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace(
            global_access.to_str().ok_or("utf8")?,
            public.join("leak.log").to_str().ok_or("utf8")?,
        ),
        "E_SECRET_ROOT",
    );
    rejected(
        &valid_conf.replace(
            global_access.to_str().ok_or("utf8")?,
            runtime.join("access.log").to_str().ok_or("utf8")?,
        ),
        "E_LOGGING",
    );
    rejected(
        &valid_conf.replace("format combined", "format \"combined\""),
        "E_SYNTAX",
    );
    rejected(
        &valid_conf.replace("format combined", "format custom"),
        "E_SYNTAX",
    );

    // Preflight rejects symlinks, non-writable files, and world-writable log directories.
    let target = scratch.write("outside.txt", "keep")?;
    let link = logs.join("symlink.log");
    std::os::unix::fs::symlink(&target, &link)?;
    let link_conf = valid_conf.replace(
        global_access.to_str().ok_or("utf8")?,
        link.to_str().ok_or("utf8")?,
    );
    let link_parsed =
        config::parse(Path::new("link.conf"), &link_conf).map_err(|e| format!("{e:?}"))?;
    assert!(
        link_parsed
            .preflight()
            .err()
            .is_some_and(|e| e.iter().any(|d| d.code == "E_LOG_FILE"))
    );

    let ww_dir = scratch.path().join("ww-logs");
    std::fs::create_dir(&ww_dir)?;
    std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777))?;
    let ww_conf = valid_conf.replace(
        global_access.to_str().ok_or("utf8")?,
        ww_dir.join("access.log").to_str().ok_or("utf8")?,
    );
    let ww_parsed = config::parse(Path::new("ww.conf"), &ww_conf).map_err(|e| format!("{e:?}"))?;
    let ww_err = ww_parsed.preflight().err();
    std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o700))?;
    assert!(ww_err.is_some_and(|e| e.iter().any(|d| d.code == "E_LOG_FILE")));

    Ok(())
}

#[test]
fn fastcgi_document_roots_are_explicit_accessible_directories()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let script = scratch.write("app/nested/index.php", "<?php echo 'fixture';")?;
    let root = scratch.path().join("public");
    std::fs::create_dir(&root)?;
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener public 127.0.0.1:19090\nupstream fpm fastcgi {{\n    tcp 127.0.0.1:19001\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    exact /index.php {{\n        fastcgi fpm {{\n            script {script:?}\n            script_name \"/index.php\"\n            document_root {root:?}\n            request_buffering true\n        }}\n    }}\n}}\n",
        scratch.path()
    );
    config::parse(Path::new("fpm.conf"), &text)
        .map_err(|e| format!("{e:?}"))?
        .preflight()
        .map_err(|e| format!("{e:?}"))?;
    rejected(
        &text.replace(root.to_str().ok_or("root must be UTF-8")?, "relative/root"),
        "E_SCRIPT",
    );
    let alias = scratch.path().join("root-alias");
    std::os::unix::fs::symlink(&root, &alias)?;
    let invalid = text.replace(
        root.to_str().ok_or("root must be UTF-8")?,
        alias.to_str().ok_or("alias must be UTF-8")?,
    );
    let parsed = config::parse(Path::new("fpm.conf"), &invalid).map_err(|e| format!("{e:?}"))?;
    assert!(
        parsed
            .preflight()
            .err()
            .is_some_and(|errors| errors.iter().any(|e| e.code == "E_RESOURCE"))
    );
    assert!(
        config::parse(
            Path::new("fpm.conf"),
            &text.replace("request_buffering true", "request_buffering \"unbounded\"")
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn redirects_require_bounded_safe_targets_and_explicit_suffix_policy() {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nsite \"public.test\" {\n    origin \"http://public.test\"\n    merge_slashes true\n    route /old {\n        redirect \"https://destination.test/new\" {\n            append_path true\n            query preserve_if_absent\n            status 308\n        }\n    }\n}\n";
    assert!(config::parse(Path::new("redirect.conf"), text).is_ok());
    for target in [
        "//hostile.test/path",
        "https://user@host.test/path",
        "https://destination.test",
        "/new",
        "https://destination.test/new#fragment with-space",
        "file:///private",
        "https://destination.test/new\\tail",
    ] {
        rejected(
            &text.replace("\"https://destination.test/new\"", &format!("{target:?}")),
            "E_REDIRECT",
        );
    }
    assert!(
        config::parse(
            Path::new("redirect.conf"),
            &text.replace(
                "https://destination.test/new",
                "https://destination.test/new#fragment"
            )
        )
        .is_ok()
    );
    rejected(&text.replace("route /old {", "exact /old {"), "E_REDIRECT");
    rejected(
        &text.replace("route /old {", "route /old//nested {"),
        "E_REDIRECT",
    );
    rejected(&text.replace("status 308", "status 305"), "E_REDIRECT");
    rejected(
        &text.replace(
            "https://destination.test/new",
            &format!("https://destination.test/{}", "x".repeat(8192)),
        ),
        "E_REDIRECT",
    );
    assert!(
        config::parse(
            Path::new("redirect.conf"),
            &text.replace("query preserve_if_absent", "query implicit")
        )
        .is_err()
    );
}

#[test]
fn named_redirects_require_an_explicitly_owned_absolute_target_base() {
    let text = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nsite \"public.test\" \"alias.test\" \"*.example.test\" {\n    origin \"http://public.test\"\n    route / {\n        redirect \"https://public.test:8443/new/\" {\n            authority_policy validated_name\n            append_path true\n        }\n    }\n}\n";
    assert!(config::parse(Path::new("named-redirect.conf"), text).is_ok());
    for target in [
        "https://outside.test/new/",
        "/new/",
        "https://user@public.test/new/",
        "https://*.example.test/new/",
        "file:///private",
    ] {
        rejected(
            &text.replace("https://public.test:8443/new/", target),
            "E_REDIRECT_AUTHORITY",
        );
    }
    rejected(
        &text.replace(
            "authority_policy validated_name",
            "authority_policy untrusted_header",
        ),
        "E_SYNTAX",
    );
}

#[test]
fn fixed_front_controller_mode_keeps_script_and_path_info_semantics_unambiguous() {
    let base = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener local 127.0.0.1:19080\nupstream php fastcgi {\n    tcp 127.0.0.1:19001\n    pool {\n        reuse false\n        idle_connections 0\n    }\n}\nsite \"php.test\" {\n    origin \"http://php.test\"\n    route / {\n        fastcgi php {\n            script \"/srv/app/index.php\"\n            script_name \"/index.php\"\n            front_controller true\n        }\n    }\n}\n";
    assert!(config::parse(Path::new("controller.conf"), base).is_ok());
    rejected(
        &base.replace(
            "front_controller true",
            "front_controller true\n            path_info true",
        ),
        "E_SCRIPT_MODE",
    );
    rejected(
        &base.replace("script_name \"/index.php\"", "script_name \"/\""),
        "E_SCRIPT_MODE",
    );
    rejected(
        &base.replace("front_controller true", "front_controller \"automatic\""),
        "E_SYNTAX",
    );
    assert!(
        config::parse(
            Path::new("entrypoint.conf"),
            &base.replace("            front_controller true\n", "")
        )
        .is_ok()
    );
}

#[test]
fn route_hosts_are_bounded_owned_literal_selectors_with_disjoint_duplicate_paths() {
    let make = |extra: &str| {
        format!(
            "schema 1\nruntime {{\n    directory \"/run/zubio\"\n}}\nlistener plain 127.0.0.1:19080\nsite \"one.test\" \"alias.test\" \"other.test\" \"*.example.test\" {{\n    origin \"http://one.test\"\n    route / {{\n        deny\n    }}\n    route / {{\n        hosts \"alias.test\"\n        deny\n    }}\n{extra}}}\n"
        )
    };
    let text = make("");
    let route = "    route / {\n        hosts \"alias.test\"\n        deny\n    }\n";
    assert!(config::parse(Path::new("route-hosts.conf"), &text).is_ok());
    assert!(
        config::parse(
            Path::new("route-hosts.conf"),
            &text.replace("hosts \"alias.test\"", "hosts \"ALIAS.TEST\" \"one.test\"")
        )
        .is_ok()
    );
    for hosts in [
        "\"outside.test\"",
        "\"*.example.test\"",
        "\"tenant.example.test\"",
        "\"alias.test:443\"",
        "\"alias.test.\"",
        "\"alias.test\" \"ALIAS.TEST\"",
    ] {
        rejected(
            &text.replace("hosts \"alias.test\"", &format!("hosts {hosts}")),
            "E_ROUTE_HOST",
        );
    }
    let excess = (0..65)
        .map(|_| "\"alias.test\"")
        .collect::<Vec<_>>()
        .join(" ");
    rejected(
        &text.replace("hosts \"alias.test\"", &format!("hosts {excess}")),
        "E_ROUTE_HOST",
    );
    rejected(&make(route), "E_ROUTE");
    rejected(
        &make(&route.replace(
            "hosts \"alias.test\"",
            "hosts \"other.test\" \"ALIAS.TEST\"",
        )),
        "E_ROUTE",
    );
    assert!(
        config::parse(
            Path::new("route-hosts.conf"),
            &make(&route.replace("hosts \"alias.test\"", "hosts \"other.test\""))
        )
        .is_ok()
    );
    rejected(
        &make(&route.replace("        hosts \"alias.test\"\n", "")),
        "E_ROUTE",
    );
}

#[test]
#[cfg(target_os = "linux")]
fn private_tunnel_transport_is_explicit_typed_and_requires_actual_wireguard_preflight()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener private 127.0.0.1:19080\nupstream remote http {{\n    authority \"upstream.test\"\n    tcp 10.77.0.2:19001\n    tunnel wireguard lo\n}}\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        proxy remote\n    }}\n}}\n",
        scratch.path()
    );
    let native = config::parse(Path::new("wireguard.conf"), &text).map_err(|e| format!("{e:?}"))?;
    assert!(
        native
            .preflight()
            .err()
            .is_some_and(|errors| errors.iter().any(|e| e.code == "E_UPSTREAM_TUNNEL"))
    );
    rejected(
        &text.replace("    tunnel wireguard lo\n", ""),
        "E_UPSTREAM_TRANSPORT",
    );
    for value in ["ethertap", "tls", "plaintext"] {
        rejected(
            &text.replace("tunnel wireguard lo", &format!("tunnel {value} lo")),
            "E_SYNTAX",
        );
    }
    for name in ["", ".", "..", "wg0/other", "longer-than-15-characters"] {
        rejected(
            &text.replace("tunnel wireguard lo", &format!("tunnel wireguard {name:?}")),
            "E_UPSTREAM_TUNNEL",
        );
    }
    for address in ["127.0.0.1:19001", "[::1]:19001"] {
        rejected(
            &text.replace("10.77.0.2:19001", address),
            "E_UPSTREAM_TUNNEL",
        );
    }
    rejected(
        &text.replace(
            "tunnel wireguard lo",
            "tunnel wireguard lo skip_verification",
        ),
        "E_SYNTAX",
    );
    rejected(
        &text.replace(
            "tunnel wireguard lo",
            "tunnel wireguard lo {\n        verified 1\n    }",
        ),
        "E_SYNTAX",
    );
    rejected(
        &text.replace("runtime {", "runtime {\n    blocking_tasks 1"),
        "E_UPSTREAM_TUNNEL",
    );
    rejected(
        &text.replace("tcp 10.77.0.2:19001", "unix \"/run/private.sock\""),
        "E_UPSTREAM_TUNNEL",
    );
    let extra = (0..16)
        .map(|i| {
            format!(
                "upstream extra{i} http {{\n    authority \"upstream.test\"\n    tcp 10.77.0.2:19001\n    tunnel wireguard lo\n}}\n"
            )
        })
        .collect::<String>();
    rejected(
        &text.replace(
            "site \"public.test\"",
            &format!("{extra}site \"public.test\""),
        ),
        "E_UPSTREAM_TUNNEL",
    );
    Ok(())
}

#[test]
fn apache_fallback_requires_an_exclusive_site_and_matching_public_transport() {
    let text = r#"schema 1
runtime {
    directory "/run/zubio"
}
listener public 127.0.0.1:19090
upstream apache http {
    authority "public.test"
    tcp 127.0.0.1:28080
}
site "public.test" {
    origin "http://public.test"
    route / {
        apache_fallback apache
    }
}
"#;
    assert!(config::parse(Path::new("fallback.conf"), text).is_ok());
    for invalid in [
        text.replace("route / {", "route /app {"),
        text.replace("route / {", "exact / {"),
        text.replace("authority \"public.test\"", "authority \"backend.test\""),
        text.replace(
            "origin \"http://public.test\"",
            "origin \"https://public.test\"",
        ),
        text.replace(
            "    route / {\n        apache_fallback apache\n    }",
            "    route / {\n        apache_fallback apache\n    }\n    route /native {\n        deny\n    }",
        ),
        text.replace(
            "upstream apache http {",
            "listener tls 127.0.0.1:19443 https\nupstream apache http {",
        ),
    ] {
        rejected(&invalid, "E_APACHE_FALLBACK");
    }
    rejected(
        &text.replace("127.0.0.1:28080", "127.0.0.1:19090"),
        "E_UPSTREAM_LOOP",
    );
    rejected(
        &text.replace("upstream apache http {", "upstream apache fastcgi {"),
        "E_UPSTREAM_REF",
    );
}

fn rejected(text: &str, code: &str) {
    let errors = match config::parse(Path::new("config.conf"), text) {
        Ok(_) => panic!("invalid configuration passed validation"),
        Err(errors) => errors,
    };
    assert!(
        errors.iter().any(|e| e.code == code),
        "expected {code}, got {errors:?}"
    );
}

#[test]
fn example_preserves_distinct_tcp_and_unix_endpoints() -> Result<(), Box<dyn std::error::Error>> {
    let compiled =
        config::parse(Path::new("example.conf"), EXAMPLE).map_err(|e| format!("{e:?}"))?;
    assert_eq!(compiled.upstreams().count(), 2);
    assert!(
        compiled
            .upstreams()
            .any(|u| matches!(u.endpoint, config::Endpoint::Unix { .. }))
    );
    assert!(
        compiled
            .upstreams()
            .any(|u| matches!(u.endpoint, config::Endpoint::Tcp { .. }))
    );
    assert_eq!(compiled.sites().count(), 2);
    Ok(())
}

#[test]
fn rejects_unknown_fields_at_all_security_boundaries() {
    for (old, new) in [
        ("schema 1", "schema 1\nunknown true"),
        (
            "listener local-http 127.0.0.1:8080",
            "listener local-http 127.0.0.1:8080 unsafe_mode",
        ),
        (
            "unix \"/run/corex/corex.sock\"",
            "unix \"/run/corex/corex.sock\"\n    tcp 127.0.0.1:1234",
        ),
        (
            "proxy corex",
            "proxy corex {\n            ignore_auth true\n        }",
        ),
        (
            "proxy corex",
            "proxy corex {\n            authority_policy unvalidated\n        }",
        ),
    ] {
        rejected(&EXAMPLE.replacen(old, new, 1), "E_SYNTAX");
    }
}

#[test]
fn rejects_missing_and_unknown_transport_variants() {
    rejected(
        &EXAMPLE.replace(
            "unix \"/run/corex/corex.sock\"",
            "magic \"/run/corex/corex.sock\"",
        ),
        "E_SYNTAX",
    );
    rejected(
        &EXAMPLE.replace("    unix \"/run/corex/corex.sock\"\n", ""),
        "E_SYNTAX",
    );
}

#[test]
fn enforces_private_upstream_addresses_and_nonzero_ports() {
    for address in [
        "0.0.0.0:3000",
        "8.8.8.8:80",
        "127.0.0.1:0",
        "[::]:3000",
        "[2001:4860:4860::8888]:80",
        "[::ffff:8.8.8.8]:80",
    ] {
        rejected(&EXAMPLE.replace("127.0.0.1:3000", address), "E_ENDPOINT");
    }
}

#[test]
fn rejects_direct_upstream_loops_without_confusing_remote_private_hosts()
-> Result<(), Box<dyn std::error::Error>> {
    for listener in ["127.0.0.1:8080", "0.0.0.0:8080"] {
        for target in ["127.0.0.1:8080", "[::ffff:127.0.0.1]:8080"] {
            rejected(
                &EXAMPLE
                    .replace("127.0.0.1:8080", listener)
                    .replace("127.0.0.1:3000", target),
                "E_UPSTREAM_LOOP",
            );
        }
    }
    rejected(
        &EXAMPLE
            .replace("127.0.0.1:8080", "[::]:8080")
            .replace("127.0.0.1:3000", "[::1]:8080"),
        "E_UPSTREAM_LOOP",
    );
    rejected(
        &EXAMPLE.replace("/run/corex/corex.sock", "/run/zubio/control.sock"),
        "E_UPSTREAM_LOOP",
    );
    for (listener, target) in [
        ("0.0.0.0:8080", "10.1.2.3:8080"),
        ("[::]:8080", "[fd00::2]:8080"),
        ("127.0.0.1:8080", "127.0.0.2:8080"),
        ("[::]:8080", "127.0.0.1:8080"),
    ] {
        let mut text = EXAMPLE
            .replace("127.0.0.1:8080", listener)
            .replace("127.0.0.1:3000", target);
        if target == "10.1.2.3:8080" || target == "[fd00::2]:8080" {
            text = text.replace(
                "upstream app http {",
                "upstream app http {\n    tls {\n        server_name \"app.example.test\"\n        ca_certificate \"/etc/zubio/backend-ca.pem\"\n    }",
            );
        }
        config::parse(Path::new("config.conf"), &text).map_err(|e| format!("{e:?}"))?;
    }
    Ok(())
}

#[test]
fn upload_policies_and_remote_upstream_transport_are_explicit_and_bounded()
-> Result<(), Box<dyn std::error::Error>> {
    let config = config::parse(Path::new("default.conf"), EXAMPLE).map_err(|e| format!("{e:?}"))?;
    assert_eq!(config.limits().upload.max_duration_seconds, 300);
    assert_eq!(config.limits().upload.min_rate_bytes_per_second, 1024);
    for field in [
        "max_duration_seconds 0",
        "max_duration_seconds 86401",
        "min_rate_bytes_per_second 0",
        "rate_window_seconds 0",
        "rate_window_seconds 61",
    ] {
        rejected(
            &EXAMPLE.replacen(
                "runtime {",
                &format!("limits {{\n    upload {{\n        {field}\n    }}\n}}\nruntime {{"),
                1,
            ),
            "E_UPLOAD_LIMIT",
        );
        rejected(
            &EXAMPLE.replacen(
                "origin \"http://corex.example.test\"",
                &format!(
                    "origin \"http://corex.example.test\"\n    limits {{\n        upload {{\n            {field}\n        }}\n    }}"
                ),
                1,
            ),
            "E_UPLOAD_LIMIT",
        );
        rejected(
            &EXAMPLE.replacen(
                "route / {",
                &format!("route / {{\n        upload {{\n            {field}\n        }}"),
                1,
            ),
            "E_UPLOAD_LIMIT",
        );
    }
    for address in ["10.1.2.3:3000", "[fd00::2]:3000", "[::ffff:10.1.2.3]:3000"] {
        rejected(
            &EXAMPLE.replace("127.0.0.1:3000", address),
            "E_UPSTREAM_TRANSPORT",
        );
    }
    for tls in [
        "tls {\n        server_name \"*\"\n        ca_certificate \"/ca.pem\"\n    }",
        "tls {\n        server_name \"app.test\"\n        ca_certificate \"relative.pem\"\n    }",
    ] {
        rejected(
            &EXAMPLE.replace(
                "upstream app http {",
                &format!("upstream app http {{\n    {tls}"),
            ),
            "E_UPSTREAM_TLS",
        );
    }
    rejected(
        &EXAMPLE.replace(
            "upstream corex http {",
            "upstream corex http {\n    tls {\n        server_name \"app.test\"\n        ca_certificate \"/ca.pem\"\n    }",
        ),
        "E_UPSTREAM_TLS",
    );
    Ok(())
}

#[test]
fn spool_limits_are_finite_and_fit_their_disk_budget() -> Result<(), Box<dyn std::error::Error>> {
    for limits in [
        "spool_file_bytes 0",
        "spool_file_bytes 1073741825",
        "spool_bytes 1",
        "spool_bytes 1099511627777",
        "spool_uploads 0",
        "spool_uploads 100001",
        "spool_timeout_seconds 0",
    ] {
        rejected(
            &EXAMPLE.replace(
                "runtime {",
                &format!("limits {{\n    {limits}\n}}\nruntime {{"),
            ),
            "E_SPOOL",
        );
    }
    config::parse(
        Path::new("config.conf"),
        &EXAMPLE.replace(
            "runtime {",
            "limits {\n    spool_file_bytes 1\n    spool_bytes 1\n    spool_uploads 1\n}\nruntime {",
        ),
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

#[test]
fn rejects_socket_path_traversal_nul_and_length() {
    for path in [
        "relative.sock".to_string(),
        "/run/../secret.sock".into(),
        "/run/./app.sock".into(),
        format!("/{}", "x".repeat(107)),
        "/".into(),
    ] {
        rejected(
            &EXAMPLE.replace("/run/corex/corex.sock", &path),
            "E_ENDPOINT",
        );
    }
    rejected(
        &EXAMPLE.replace("/run/corex/corex.sock", "/run/\\u0000.sock"),
        "E_ENDPOINT",
    );
}

#[test]
fn validates_authority_independently_of_transport() {
    for authority in [
        "user:pass@host.test",
        "host.test:0",
        "host.test:70000",
        "[::1]:bad",
        "/run/corex.sock",
        "host.test/path",
    ] {
        rejected(
            &EXAMPLE.replace(
                "authority \"corex.example.test\"",
                &format!("authority \"{authority}\""),
            ),
            "E_AUTHORITY",
        );
    }
}

#[test]
fn rejects_case_insensitive_site_collisions_and_partial_label_wildcards() {
    rejected(
        &EXAMPLE.replace("site \"app.example.test\"", "site \"COREX.EXAMPLE.TEST\""),
        "E_HOST",
    );
    rejected(
        &EXAMPLE.replace("site \"app.example.test\"", "site \"a*.example.test\""),
        "E_HOST",
    );
}

#[test]
fn rejects_bad_origins_without_exposing_credentials() {
    for authority in [
        "corex.example.test:+80",
        "corex.example.test:0",
        "corex.example.test:70000",
    ] {
        rejected(
            &EXAMPLE.replace("http://corex.example.test", &format!("http://{authority}")),
            "E_ORIGIN",
        );
    }
    let secret = "do-not-print-this-password";
    let text = EXAMPLE.replace(
        "http://corex.example.test",
        &format!("http://user:{secret}@corex.example.test"),
    );
    let errors = config::parse(Path::new("config.conf"), &text)
        .err()
        .unwrap_or_default();
    assert!(errors.iter().any(|e| e.code == "E_ORIGIN"));
    assert!(!format!("{errors:?}").contains(secret));
}

#[test]
fn rejects_unknown_upstreams_and_protocol_confusion() {
    rejected(
        &EXAMPLE.replace("proxy corex", "proxy missing"),
        "E_UPSTREAM_REF",
    );
    rejected(
        &EXAMPLE.replacen(" http {", " fastcgi {", 1),
        "E_UPSTREAM_REF",
    );
}

#[test]
fn rejects_ambiguous_route_matchers() {
    rejected(
        &EXAMPLE.replacen("route / {", "route / {\n        exact /", 1),
        "E_SYNTAX",
    );
    rejected(
        &EXAMPLE.replacen(
            "route / {\n        proxy corex\n    }",
            "route / {\n        proxy corex\n    }\n    route / {\n        proxy corex\n    }",
            1,
        ),
        "E_ROUTE",
    );
    for path in [
        "../private",
        "/%2e%2e",
        "/../secret",
        "/app?admin",
        "//other.test",
    ] {
        rejected(
            &EXAMPLE.replacen("route / {", &format!("route \"{path}\" {{"), 1),
            "E_ROUTE",
        );
    }
}

#[test]
fn source_networks_require_valid_canonical_separate_families() {
    for network in ["127.0.0.1/8", "::ffff:127.0.0.1/128"] {
        rejected(
            &EXAMPLE.replacen(
                "route / {",
                &format!("access {{\n        allow \"{network}\"\n    }}\n    route / {{"),
                1,
            ),
            "E_ACCESS",
        );
    }
    for network in ["127.0.0.1/33", "::1/129", "not-a-network"] {
        rejected(
            &EXAMPLE.replacen(
                "route / {",
                &format!("access {{\n        allow \"{network}\"\n    }}\n    route / {{"),
                1,
            ),
            "E_SYNTAX",
        );
    }
}

#[test]
fn rejects_contradictory_limits_and_pool_budgets() {
    rejected(
        &EXAMPLE.replace("schema 1", "schema 1\nlimits {\n    connections 1\n}"),
        "E_LIMIT_RELATION",
    );
    rejected(
        &EXAMPLE.replace(
            "unix \"/run/corex/corex.sock\"",
            "pool {\n        connections 2\n        idle_connections 3\n    }\n    unix \"/run/corex/corex.sock\"",
        ),
        "E_POOL",
    );
    rejected(
        &EXAMPLE.replace(
            "unix \"/run/corex/corex.sock\"",
            "pool {\n        reuse false\n    }\n    unix \"/run/corex/corex.sock\"",
        ),
        "E_POOL",
    );
}

#[test]
fn reports_overlapping_listeners() {
    let text = EXAMPLE.replace(
        "upstream corex http {",
        "listener collision 0.0.0.0:8080\n\nupstream corex http {",
    );
    rejected(&text, "E_LISTENER_OVERLAP");
}

#[test]
fn requires_tls_for_https_and_never_dumps_bad_source_values() {
    rejected(
        &EXAMPLE.replace(
            "listener local-http 127.0.0.1:8080",
            "listener local-http 127.0.0.1:8080 https",
        ),
        "E_TLS_REQUIRED",
    );
    let secret = "do-not-print-this-value";
    let text = EXAMPLE.replace(
        "unix \"/run/corex/corex.sock\"",
        &format!("{secret} \"/run/corex/corex.sock\""),
    );
    let errors = config::parse(Path::new("config.conf"), &text)
        .err()
        .unwrap_or_default();
    assert!(errors.iter().any(|e| e.location.line > 1));
    assert!(!format!("{errors:?}").contains(secret));
}

#[test]
fn response_header_policies_are_typed_bounded_and_cannot_change_protocol_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let make = |rules: &str| {
        EXAMPLE.replacen(
            "origin \"http://corex.example.test\"",
            &format!("origin \"http://corex.example.test\"\n    {rules}"),
            1,
        )
    };
    let good = make(
        "header set Strict-Transport-Security \"max-age=31536000\"\n    header add X-Policy literal statuses 200 304\n    header remove X-Old",
    );
    config::parse(Path::new("headers.conf"), &good).map_err(|e| format!("{e:?}"))?;
    for name in [
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "TE",
        "Upgrade",
        "Content-Type",
        "Content-Encoding",
        "Content-Range",
        "ETag",
        "Last-Modified",
        "Location",
        "Sec-WebSocket-Accept",
        "bad name",
    ] {
        let errors = config::parse(
            Path::new("headers.conf"),
            &make(&format!("header set {name:?} \"private-value\"")),
        )
        .err()
        .ok_or("accepted reserved header")?;
        assert!(errors.iter().any(|e| e.code == "E_RESPONSE_HEADERS"));
        assert!(!format!("{errors:?}").contains("private-value"));
    }
    for rule in [
        "header set X-Test",
        "header remove X-Test x",
        "header set X-Test x statuses",
        "header set X-Test x statuses 100",
        "header set X-Test x statuses 200 200",
        "header set X-Test \"x\\r\\nX-Injected: yes\"",
        "header set X-Test \" padded \"",
    ] {
        assert!(
            config::parse(Path::new("headers.conf"), &make(rule)).is_err(),
            "accepted {rule}"
        );
    }
    let rules = (0..33)
        .map(|i| format!("header add X-{i} x"))
        .collect::<Vec<_>>()
        .join("\n    ");
    assert!(config::parse(Path::new("headers.conf"), &make(&rules)).is_err());
    let large = make(&format!("header set X-Test {:?}", "x".repeat(2049)));
    assert!(config::parse(Path::new("headers.conf"), &large).is_err());
    Ok(())
}

#[test]
fn static_representation_rejects_unknown_modes_and_out_of_budget_mime_maps()
-> Result<(), Box<dyn std::error::Error>> {
    let base = EXAMPLE.replacen(
        "proxy corex",
        "static \"/srv/site\" {\n            index\n        }",
        1,
    );
    config::parse(Path::new("static.conf"), &base).map_err(|e| format!("{e:?}"))?;
    for options in [
        "mime_mode unknown",
        "directory_redirect_status 302",
        "default_type \"invalid mime\"",
        "unrecognized true",
    ] {
        assert!(
            config::parse(
                Path::new("static.conf"),
                &base.replacen(
                    "index",
                    &format!("index\n            representation {{\n                {options}\n            }}"),
                    1
                )
            )
            .is_err()
        );
    }
    let entries = (0..4097)
        .map(|i| format!("                ext{i} \"text/plain\"\n"))
        .collect::<String>();
    assert!(
        config::parse(
            Path::new("static.conf"),
            &base.replacen(
                "index",
                &format!("index\n            mime_types {{\n{entries}            }}"),
                1
            )
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn preflight_rejects_missing_roots_and_tls_material() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("absent");
    let text = EXAMPLE.replacen("proxy corex", &format!("static {root:?}"), 1);
    let config = config::parse(Path::new("config.conf"), &text).map_err(|e| format!("{e:?}"))?;
    let errors = config.preflight().err().unwrap_or_default();
    assert!(errors.iter().any(|e| e.code == "E_RESOURCE"));
    let bad = scratch.write("bad-cert.pem", "invalid certificate")?;
    let key = scratch.write("bad-key.pem", "do-not-print-key-material")?;
    let text = EXAMPLE.replacen(
        "route / {",
        &format!(
            "tls {{\n        certificate {bad:?}\n        key {key:?}\n    }}\n\n    route / {{"
        ),
        1,
    );
    let config = config::parse(Path::new("config.conf"), &text).map_err(|e| format!("{e:?}"))?;
    let errors = config.preflight().err().unwrap_or_default();
    assert!(errors.iter().any(|e| e.code == "E_TLS"));
    assert!(!format!("{errors:?}").contains("do-not-print-key-material"));
    Ok(())
}

#[test]
fn tls_preflight_accepts_matching_material_and_rejects_mismatched_keys_and_names()
-> Result<(), Box<dyn std::error::Error>> {
    use std::{
        os::unix::net::UnixListener,
        process::{Command, Stdio},
    };
    let s = common::Scratch::new()?;
    let socket = s.path().join("app.sock");
    let _listener = UnixListener::bind(&socket)?;
    for (name, domain) in [
        ("good", "corex.example.test"),
        ("other", "other.example.test"),
    ] {
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
            ])
            .arg(format!("/CN={domain}"))
            .arg("-addext")
            .arg(format!("subjectAltName=DNS:{domain}"))
            .arg("-keyout")
            .arg(s.path().join(format!("{name}.key")))
            .arg("-out")
            .arg(s.path().join(format!("{name}.pem")))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        assert!(status.success(), "openssl fixture generation failed");
    }
    let text = EXAMPLE
        .replace(
            "directory \"/run/zubio\"",
            &format!("directory {:?}", s.path()),
        )
        .replace(
            "/run/corex/corex.sock",
            socket.to_str().ok_or("non-UTF8 fixture")?,
        );
    let site_tls = |cert: &str, key: &str| {
        text.replacen(
            "route / {",
            &format!(
                "tls {{\n        certificate {:?}\n        key {:?}\n    }}\n\n    route / {{",
                s.path().join(cert),
                s.path().join(key)
            ),
            1,
        )
    };
    let config = config::parse(Path::new("config.conf"), &site_tls("good.pem", "good.key"))
        .map_err(|e| format!("{e:?}"))?;
    config.preflight().map_err(|e| format!("{e:?}"))?;
    let doctor_config = s.write("doctor.conf", &site_tls("good.pem", "good.key"))?;
    let doctor = zubioctl::doctor::inspect(&doctor_config);
    assert!(doctor.local_checks_passed, "{doctor:?}");
    assert_eq!(doctor.certificates.len(), 1);
    assert!(doctor.certificates[0].not_before_unix < doctor.certificates[0].not_after_unix);
    assert!(
        doctor
            .observations
            .iter()
            .any(|o| o.code == "W_CERTIFICATE_EXPIRY" && o.site == Some(0))
    );
    let rendered = serde_json::to_string(&doctor)?;
    assert!(!rendered.contains("corex.example.test"));
    assert!(!rendered.contains("good.key"));
    let alias = s.path().join("root-alias");
    std::os::unix::fs::symlink(s.path(), &alias)?;
    let exposed =
        site_tls("good.pem", "good.key").replacen("proxy corex", &format!("static {alias:?}"), 1);
    let exposed =
        config::parse(Path::new("exposed.conf"), &exposed).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        exposed
            .preflight()
            .err()
            .unwrap_or_default()
            .iter()
            .filter(|d| d.code == "E_RESOURCE_BOUNDARY")
            .count(),
        2
    );
    assert!(!format!("{config:?}").contains("corex.example.test"));
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o644, 0o660] {
        std::fs::set_permissions(
            s.path().join("good.key"),
            std::fs::Permissions::from_mode(mode),
        )?;
        assert!(
            config
                .preflight()
                .err()
                .unwrap_or_default()
                .iter()
                .any(|error| error.code == "E_TLS")
        );
    }
    std::fs::set_permissions(
        s.path().join("good.key"),
        std::fs::Permissions::from_mode(0o640),
    )?;
    config.preflight().map_err(|e| format!("{e:?}"))?;
    std::fs::set_permissions(
        s.path().join("good.key"),
        std::fs::Permissions::from_mode(0o600),
    )?;
    for (cert, key) in [("good.pem", "other.key"), ("other.pem", "other.key")] {
        let config = config::parse(Path::new("config.conf"), &site_tls(cert, key))
            .map_err(|e| format!("{e:?}"))?;
        assert!(
            config
                .preflight()
                .err()
                .unwrap_or_default()
                .iter()
                .any(|e| e.code == "E_TLS")
        );
    }
    Ok(())
}

#[test]
fn separate_tls_chain_is_bounded_private_and_included_in_doctor_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    common::tls_chain::generate(&scratch)?;
    let runtime = scratch.path().join("runtime");
    std::fs::create_dir(&runtime)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))?;
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener secure 127.0.0.1:19443 https\nsite \"one.test\" {{\n    origin \"https://one.test\"\n    tls {{\n        certificate {:?}\n        key {:?}\n        chain_certificate {:?}\n    }}\n    route / {{\n        deny\n    }}\n}}\n",
        scratch.path().join("runtime"),
        scratch.path().join("tls.pem"),
        scratch.path().join("tls.key"),
        scratch.path().join("chain.pem")
    );
    let parsed = config::parse(Path::new("chain.conf"), &text).map_err(|e| format!("{e:?}"))?;
    parsed.preflight().map_err(|e| format!("{e:?}"))?;
    let path = scratch.write("chain.conf", &text)?;
    let doctor = zubioctl::doctor::inspect(&path);
    assert!(doctor.local_checks_passed, "{doctor:?}");
    let leaf_only = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("chain_certificate "))
        .collect::<Vec<_>>()
        .join("\n");
    let leaf_path = scratch.write("leaf-only.conf", &leaf_only)?;
    let leaf_doctor = zubioctl::doctor::inspect(&leaf_path);
    assert!(doctor.certificates[0].not_after_unix < leaf_doctor.certificates[0].not_after_unix);
    for chain in [
        "relative.pem".to_owned(),
        scratch.path().join("tls.key").display().to_string(),
    ] {
        let changed = text.replace(
            &format!("chain_certificate {:?}", scratch.path().join("chain.pem")),
            &format!("chain_certificate {chain:?}"),
        );
        rejected(&changed, "E_TLS_PATH");
    }
    let public = scratch.path().join("chain-public");
    std::fs::create_dir(&public)?;
    std::fs::copy(scratch.path().join("chain.pem"), public.join("chain.pem"))?;
    let exposed = text
        .replace(
            &format!("chain_certificate {:?}", scratch.path().join("chain.pem")),
            &format!("chain_certificate {:?}", public.join("chain.pem")),
        )
        .replace("deny", &format!("static {public:?}"));
    rejected(&exposed, "E_SECRET_ROOT");
    let alias = scratch.path().join("public-alias");
    std::os::unix::fs::symlink(&public, &alias)?;
    let aliased = exposed.replace(&format!("static {public:?}"), &format!("static {alias:?}"));
    let parsed =
        config::parse(Path::new("exposed.conf"), &aliased).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        parsed
            .preflight()
            .err()
            .unwrap_or_default()
            .iter()
            .filter(|d| d.code == "E_RESOURCE_BOUNDARY")
            .count(),
        1
    );
    let original = std::fs::read(scratch.path().join("chain.pem"))?;
    for invalid in [Vec::new(), b"invalid chain".to_vec(), vec![b' '; 1_048_576]] {
        std::fs::write(scratch.path().join("chain.pem"), invalid)?;
        assert!(
            config::parse(Path::new("chain.conf"), &text)
                .map_err(|e| format!("{e:?}"))?
                .preflight()
                .err()
                .unwrap_or_default()
                .iter()
                .any(|d| d.code == "E_TLS")
        );
    }
    std::fs::write(scratch.path().join("chain.pem"), original)?;
    Ok(())
}

#[test]
fn frontend_worker_configuration_is_bounded_and_defaults_to_one()
-> Result<(), Box<dyn std::error::Error>> {
    let baseline = config::parse(Path::new("default.conf"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert_eq!(baseline.runtime().frontend_workers, 1);
    assert_eq!(baseline.runtime().worker_queue_capacity, 32);
    for policy in [
        "frontend_workers 0",
        "frontend_workers 65",
        "worker_queue_capacity 0",
        "worker_queue_capacity 1025",
        "frontend_workers 64\n    blocking_tasks 128",
    ] {
        rejected(
            &EXAMPLE.replacen("runtime {", &format!("runtime {{\n    {policy}"), 1),
            "E_WORKERS",
        );
    }
    for policy in [
        "frontend_workers 1\n    worker_queue_capacity 1",
        "frontend_workers 64\n    worker_queue_capacity 1024",
    ] {
        config::parse(
            Path::new("workers.conf"),
            &EXAMPLE.replacen("runtime {", &format!("runtime {{\n    {policy}"), 1),
        )
        .map_err(|errors| format!("{errors:?}"))?;
    }
    Ok(())
}

#[test]
fn tarpit_is_opt_in_with_separate_bounded_resource_and_reputation_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let baseline = config::parse(Path::new("default.conf"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert_eq!(baseline.limits().tarpit.concurrency, 0);
    let candidate = EXAMPLE.replacen(
        "    route / {\n        proxy app\n    }",
        "    route / {\n        proxy app\n    }\n    exact /trap {\n        tarpit tag_peer\n    }",
        1,
    );
    rejected(&candidate, "E_TARPIT");
    for policy in [
        "concurrency 65",
        "concurrency 257",
        "concurrency 2,per_peer 3",
        "concurrency 1,buffered_bytes 1",
        "buffered_bytes 16777217",
        "max_duration_seconds 0",
        "max_duration_seconds 601",
        "drip_interval_seconds 0",
        "concurrency 2,drip_interval_seconds 30",
        "reputation_entries 8193",
        "reputation_ttl_seconds 0",
        "reputation_ttl_seconds 3601",
    ] {
        rejected(
            &EXAMPLE.replacen(
                "runtime {",
                &format!(
                    "limits {{\n    tarpit {{\n        {}\n    }}\n}}\nruntime {{",
                    policy.replace(',', "\n        ")
                ),
                1,
            ),
            "E_TARPIT",
        );
    }
    rejected(
        &candidate.replacen(
            "runtime {",
            "limits {\n    tarpit {\n        concurrency 2\n        reputation_entries 0\n    }\n}\nruntime {",
            1,
        ),
        "E_TARPIT",
    );
    let enabled = candidate.replacen(
        "runtime {",
        "limits {\n    tarpit {\n        concurrency 2\n    }\n}\nruntime {",
        1,
    );
    config::parse(Path::new("enabled.conf"), &enabled).map_err(|errors| format!("{errors:?}"))?;
    Ok(())
}

#[test]
fn agent_policy_metadata_and_links_are_explicit_bounded_and_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let baseline =
        config::parse(Path::new("default.conf"), EXAMPLE).map_err(|e| format!("{e:?}"))?;
    assert!(baseline.sites().all(|site| site.agent_policy.is_none()));
    let with_policy = |policy: &str| {
        EXAMPLE.replacen(
            "origin \"http://app.example.test\"",
            &format!("origin \"http://app.example.test\"\n    agent_policy {{\n{policy}\n    }}"),
            1,
        )
    };
    for policy in [
        "title \"\"",
        "title \"x\"\nrequests_per_minute 0",
        "title \"x\"\ntoken_budget 1000001",
        "title \"x\"\nmarkdown_paths \"//other.test/\"",
        "title \"x\"\ndocumentation_paths \"/a/../secret\"",
        "title \"x\"\nmarkdown_paths \"/doc%2fsecret\"",
        "title \"x\"\nmarkdown_paths \"/x?secret=1\"",
        "title \"bad\\nheading\"",
        "title \"x\"\nunknown true",
    ] {
        let code = if policy.contains("unknown") {
            "E_SYNTAX"
        } else {
            "E_AGENT_POLICY"
        };
        rejected(&with_policy(policy), code);
    }
    let fallback = "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\nupstream apache http {\n    authority \"one.test\"\n    tcp 127.0.0.1:19091\n}\nsite \"one.test\" {\n    origin \"http://one.test\"\n    agent_policy {\n        title \"Docs\"\n    }\n    route / {\n        apache_fallback apache\n    }\n}\n";
    rejected(fallback, "E_AGENT_POLICY");
    config::parse(
        Path::new("agent.conf"),
        &with_policy("title \"Documentation\"\nmarkdown_paths \"/docs/index.md\""),
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

#[test]
fn generated_agent_policy_has_site_and_generation_byte_envelopes() {
    let paths = (0..32)
        .map(|_| format!("\"/docs/{}\"", "x".repeat(195)))
        .collect::<Vec<_>>()
        .join(" ");
    let mut text =
        "schema 1\nruntime {\n    directory \"/run/zubio\"\n}\nlistener public 127.0.0.1:19090\n"
            .to_owned();
    for n in 0..80 {
        text.push_str(&format!(
            "site \"s{n}.test\" {{\n    origin \"http://s{n}.test\"\n    agent_policy {{\n        title \"Docs\"\n        markdown_paths {paths}\n    }}\n    route / {{\n        static \"/srv/public\"\n    }}\n}}\n"
        ));
    }
    assert!(text.len() < 1024 * 1024);
    rejected(&text, "E_AGENT_POLICY");
    let paths = (0..64)
        .map(|_| format!("\"/docs/{}\"", "x".repeat(500)))
        .collect::<Vec<_>>()
        .join(" ");
    rejected(
        &EXAMPLE.replacen(
            "origin \"http://app.example.test\"",
            &format!(
                "origin \"http://app.example.test\"\n    agent_policy {{\n        title \"Docs\"\n        markdown_paths {paths}\n    }}"
            ),
            1,
        ),
        "E_AGENT_POLICY",
    );
}

#[cfg(not(feature = "experimental-phpd"))]
#[test]
fn experimental_php_companion_is_rejected_by_default_builds() {
    let text = include_str!("../config/zubio-phpd.experimental.conf");
    assert!(zubio::config::parse(std::path::Path::new("experimental.conf"), text).is_err());
}
