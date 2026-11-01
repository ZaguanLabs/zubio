#![forbid(unsafe_code)]

mod common;

use std::path::Path;
use zubio::config;

const EXAMPLE: &str = include_str!("../config/zubio.example.toml");

#[test]
fn site_body_caps_inherit_or_reduce_the_global_ceiling() -> Result<(), Box<dyn std::error::Error>> {
    let baseline = config::parse(Path::new("default.toml"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert!(
        baseline
            .sites()
            .all(|site| site.limits.body_bytes.is_none())
    );
    for cap in [1, baseline.limits().body_bytes] {
        let text = EXAMPLE.replacen(
            "[[sites]]",
            &format!("[[sites]]\nlimits={{body_bytes={cap}}}"),
            1,
        );
        let config = config::parse(Path::new("site-limit.toml"), &text)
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
                "[[sites]]",
                &format!("[[sites]]\nlimits={{body_bytes={cap}}}"),
                1,
            ),
            "E_SITE_BODY_LIMIT",
        );
    }
    for policy in [
        "body_bytes='1024'",
        "body_bytes=-1",
        "body_bytes=1,connections=1",
    ] {
        rejected(
            &EXAMPLE.replacen("[[sites]]", &format!("[[sites]]\nlimits={{{policy}}}"), 1),
            "E_TOML",
        );
    }
    Ok(())
}

#[test]
fn access_logging_defaults_on_and_accepts_only_a_known_boolean_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let config = config::parse(Path::new("default.toml"), EXAMPLE)
        .map_err(|errors| format!("{errors:?}"))?;
    assert!(config.logging().access);
    for enabled in [true, false] {
        let text = EXAMPLE.replacen(
            "[runtime]",
            &format!("[logging]\naccess={enabled}\n[runtime]"),
            1,
        );
        let config = config::parse(Path::new("logging.toml"), &text)
            .map_err(|errors| format!("{errors:?}"))?;
        assert_eq!(config.logging().access, enabled);
    }
    for policy in ["access='false'", "access=0", "access=false\nunknown=true"] {
        rejected(
            &EXAMPLE.replacen("[runtime]", &format!("[logging]\n{policy}\n[runtime]"), 1),
            "E_TOML",
        );
    }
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
        "schema_version=1\n[runtime]\ndirectory={:?}\n[[listeners]]\nname='public'\naddress='127.0.0.1:19090'\nhttps=false\n[[upstreams]]\nname='fpm'\nprotocol='fastcgi'\n[upstreams.endpoint]\ntransport='tcp'\naddress='127.0.0.1:19001'\n[upstreams.pool]\nreuse=false\nidle_connections=0\n[[sites]]\nnames=['public.test']\npublic_origin='http://public.test'\n[[sites.routes]]\nexact='/index.php'\n[sites.routes.handler]\nkind='fastcgi'\nupstream='fpm'\nscript={script:?}\nscript_name='/index.php'\ndocument_root={root:?}\nrequest_buffering=true\n",
        scratch.path()
    );
    config::parse(Path::new("fpm.toml"), &text)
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
    let parsed = config::parse(Path::new("fpm.toml"), &invalid).map_err(|e| format!("{e:?}"))?;
    assert!(
        parsed
            .preflight()
            .err()
            .is_some_and(|errors| errors.iter().any(|e| e.code == "E_RESOURCE"))
    );
    assert!(
        config::parse(
            Path::new("fpm.toml"),
            &text.replace("request_buffering=true", "request_buffering='unbounded'")
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn redirects_require_bounded_safe_targets_and_explicit_suffix_policy() {
    let text = "schema_version=1\n[runtime]\ndirectory='/run/zubio'\n[[listeners]]\nname='public'\naddress='127.0.0.1:19090'\nhttps=false\n[[sites]]\nnames=['public.test']\npublic_origin='http://public.test'\nmerge_slashes=true\n[[sites.routes]]\nprefix='/old'\n[sites.routes.handler]\nkind='redirect'\nlocation='https://destination.test/new'\nappend_path=true\nquery='preserve_if_absent'\nstatus=308\n";
    assert!(config::parse(Path::new("redirect.toml"), text).is_ok());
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
            &text.replace("https://destination.test/new", target),
            "E_REDIRECT",
        );
    }
    assert!(
        config::parse(
            Path::new("redirect.toml"),
            &text.replace(
                "https://destination.test/new",
                "https://destination.test/new#fragment"
            )
        )
        .is_ok()
    );
    rejected(&text.replace("prefix='/old'", "exact='/old'"), "E_REDIRECT");
    rejected(
        &text.replace("prefix='/old'", "prefix='/old//nested'"),
        "E_REDIRECT",
    );
    rejected(&text.replace("status=308", "status=305"), "E_REDIRECT");
    rejected(
        &text.replace(
            "https://destination.test/new",
            &format!("https://destination.test/{}", "x".repeat(8192)),
        ),
        "E_REDIRECT",
    );
    assert!(
        config::parse(
            Path::new("redirect.toml"),
            &text.replace("query='preserve_if_absent'", "query='implicit'")
        )
        .is_err()
    );
}

#[test]
fn apache_fallback_requires_an_exclusive_site_and_matching_public_transport() {
    let text = r#"schema_version=1
[runtime]
directory='/run/zubio'
[[listeners]]
name='public'
address='127.0.0.1:19090'
https=false
[[upstreams]]
name='apache'
protocol='http'
authority='public.test'
[upstreams.endpoint]
transport='tcp'
address='127.0.0.1:28080'
[[sites]]
names=['public.test']
public_origin='http://public.test'
[[sites.routes]]
prefix='/'
[sites.routes.handler]
kind='apache_fallback'
upstream='apache'
"#;
    assert!(config::parse(Path::new("fallback.toml"), text).is_ok());
    for invalid in [
        text.replace("prefix='/'", "prefix='/app'"),
        text.replace("prefix='/'", "exact='/'"),
        text.replace("authority='public.test'", "authority='backend.test'"),
        text.replace(
            "public_origin='http://public.test'",
            "public_origin='https://public.test'",
        ),
        format!(
            "{text}\n[[sites.routes]]\nprefix='/native'\n[sites.routes.handler]\nkind='deny'\n"
        ),
        text.replace(
            "[[upstreams]]",
            "[[listeners]]\nname='tls'\naddress='127.0.0.1:19443'\nhttps=true\n[[upstreams]]",
        ),
    ] {
        rejected(&invalid, "E_APACHE_FALLBACK");
    }
    rejected(
        &text.replace("127.0.0.1:28080", "127.0.0.1:19090"),
        "E_UPSTREAM_LOOP",
    );
    rejected(
        &text.replace("protocol='http'", "protocol='fastcgi'"),
        "E_UPSTREAM_REF",
    );
}

fn rejected(text: &str, code: &str) {
    let errors = match config::parse(Path::new("config.toml"), text) {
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
        config::parse(Path::new("example.toml"), EXAMPLE).map_err(|e| format!("{e:?}"))?;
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
        ("schema_version = 1", "schema_version = 1\nunknown = true"),
        (
            "name = \"local-http\"",
            "name = \"local-http\"\nunsafe_mode = true",
        ),
        (
            "path = \"/run/corex/corex.sock\"",
            "path = \"/run/corex/corex.sock\"\naddress = \"127.0.0.1:1234\"",
        ),
        ("kind = \"proxy\"", "kind = \"proxy\"\nignore_auth = true"),
        (
            "kind = \"proxy\"",
            "kind = \"proxy\"\nauthority_policy = \"unvalidated\"",
        ),
    ] {
        rejected(&EXAMPLE.replacen(old, new, 1), "E_TOML");
    }
}

#[test]
fn rejects_missing_and_unknown_transport_variants() {
    rejected(
        &EXAMPLE.replace("transport = \"unix\"", "transport = \"magic\""),
        "E_TOML",
    );
    rejected(&EXAMPLE.replace("transport = \"unix\"\n", ""), "E_TOML");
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
        config::parse(
            Path::new("config.toml"),
            &EXAMPLE
                .replace("127.0.0.1:8080", listener)
                .replace("127.0.0.1:3000", target),
        )
        .map_err(|e| format!("{e:?}"))?;
    }
    Ok(())
}

#[test]
fn spool_limits_are_finite_and_fit_their_disk_budget() -> Result<(), Box<dyn std::error::Error>> {
    for limits in [
        "spool_file_bytes = 0",
        "spool_file_bytes = 1073741825",
        "spool_bytes = 1",
        "spool_bytes = 1099511627777",
        "spool_uploads = 0",
        "spool_uploads = 100001",
        "spool_timeout_seconds = 0",
    ] {
        rejected(
            &EXAMPLE.replace("[runtime]", &format!("[limits]\n{limits}\n[runtime]")),
            "E_SPOOL",
        );
    }
    config::parse(
        Path::new("config.toml"),
        &EXAMPLE.replace(
            "[runtime]",
            "[limits]\nspool_file_bytes = 1\nspool_bytes = 1\nspool_uploads = 1\n[runtime]",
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
                "authority = \"corex.example.test\"",
                &format!("authority = \"{authority}\""),
            ),
            "E_AUTHORITY",
        );
    }
}

#[test]
fn rejects_case_insensitive_site_collisions_and_wildcards() {
    rejected(
        &EXAMPLE.replace(
            "names = [\"app.example.test\"]",
            "names = [\"COREX.EXAMPLE.TEST\"]",
        ),
        "E_HOST",
    );
    rejected(
        &EXAMPLE.replace(
            "names = [\"app.example.test\"]",
            "names = [\"*.example.test\"]",
        ),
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
    let errors = config::parse(Path::new("config.toml"), &text)
        .err()
        .unwrap_or_default();
    assert!(errors.iter().any(|e| e.code == "E_ORIGIN"));
    assert!(!format!("{errors:?}").contains(secret));
}

#[test]
fn rejects_unknown_upstreams_and_protocol_confusion() {
    rejected(
        &EXAMPLE.replace("upstream = \"corex\"", "upstream = \"missing\""),
        "E_UPSTREAM_REF",
    );
    rejected(
        &EXAMPLE.replacen("protocol = \"http\"", "protocol = \"fastcgi\"", 1),
        "E_UPSTREAM_REF",
    );
}

#[test]
fn rejects_ambiguous_route_matchers() {
    rejected(
        &EXAMPLE.replacen("prefix = \"/\"", "prefix = \"/\"\nexact = \"/\"", 1),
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
            &EXAMPLE.replacen("prefix = \"/\"", &format!("prefix = \"{path}\""), 1),
            "E_ROUTE",
        );
    }
}

#[test]
fn source_networks_require_valid_canonical_separate_families() {
    for network in ["127.0.0.1/8", "::ffff:127.0.0.1/128"] {
        rejected(
            &EXAMPLE.replacen(
                "[[sites.routes]]",
                &format!("[sites.access]\nallow = [\"{network}\"]\n[[sites.routes]]"),
                1,
            ),
            "E_ACCESS",
        );
    }
    for network in ["127.0.0.1/33", "::1/129", "not-a-network"] {
        rejected(
            &EXAMPLE.replacen(
                "[[sites.routes]]",
                &format!("[sites.access]\nallow = [\"{network}\"]\n[[sites.routes]]"),
                1,
            ),
            "E_TOML",
        );
    }
}

#[test]
fn rejects_contradictory_limits_and_pool_budgets() {
    rejected(
        &EXAMPLE.replace(
            "schema_version = 1",
            "schema_version = 1\n[limits]\nconnections = 1",
        ),
        "E_LIMIT_RELATION",
    );
    rejected(
        &EXAMPLE.replace(
            "[upstreams.endpoint]",
            "[upstreams.pool]\nconnections = 2\nidle_connections = 3\n[upstreams.endpoint]",
        ),
        "E_POOL",
    );
    rejected(
        &EXAMPLE.replace(
            "[upstreams.endpoint]",
            "[upstreams.pool]\nreuse = false\n[upstreams.endpoint]",
        ),
        "E_POOL",
    );
}

#[test]
fn reports_overlapping_listeners() {
    let text = EXAMPLE.replace(
        "[[upstreams]]",
        "[[listeners]]\nname = \"collision\"\naddress = \"0.0.0.0:8080\"\n\n[[upstreams]]",
    );
    rejected(&text, "E_LISTENER_OVERLAP");
}

#[test]
fn requires_tls_for_https_and_never_dumps_bad_source_values() {
    rejected(
        &EXAMPLE.replace(
            "name = \"local-http\"",
            "name = \"local-http\"\nhttps = true",
        ),
        "E_TLS_REQUIRED",
    );
    let secret = "do-not-print-this-value";
    let text = EXAMPLE.replace("transport = \"unix\"", &format!("transport = \"{secret}\""));
    let errors = config::parse(Path::new("config.toml"), &text)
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
            "public_origin = \"http://corex.example.test\"",
            &format!("public_origin = \"http://corex.example.test\"\nresponse_headers = {rules}"),
            1,
        )
    };
    let good = make(
        "[{name='Strict-Transport-Security', operation='set', value='max-age=31536000'}, {name='X-Policy', operation='add', value='literal', statuses=[200,304]}, {name='X-Old', operation='remove'}]",
    );
    config::parse(Path::new("headers.toml"), &good).map_err(|e| format!("{e:?}"))?;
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
            Path::new("headers.toml"),
            &make(&format!(
                "[{{name={name:?}, operation='set', value='private-value'}}]"
            )),
        )
        .err()
        .ok_or("accepted reserved header")?;
        assert!(errors.iter().any(|e| e.code == "E_RESPONSE_HEADERS"));
        assert!(!format!("{errors:?}").contains("private-value"));
    }
    for rule in [
        "{name='X-Test', operation='set'}",
        "{name='X-Test', operation='remove', value='x'}",
        "{name='X-Test', operation='set', value='x', statuses=[]}",
        "{name='X-Test', operation='set', value='x', statuses=[100]}",
        "{name='X-Test', operation='set', value='x', statuses=[200,200]}",
        "{name='X-Test', operation='set', value=\"x\\r\\nX-Injected: yes\"}",
        "{name='X-Test', operation='set', value=' padded '}",
    ] {
        assert!(
            config::parse(Path::new("headers.toml"), &make(&format!("[{rule}]"))).is_err(),
            "accepted {rule}"
        );
    }
    let rules = (0..33)
        .map(|i| format!("{{name='X-{i}', operation='add', value='x'}}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(config::parse(Path::new("headers.toml"), &make(&format!("[{rules}]"))).is_err());
    let large = make(&format!(
        "[{{name='X-Test', operation='set', value={:?}}}]",
        "x".repeat(2049)
    ));
    assert!(config::parse(Path::new("headers.toml"), &large).is_err());
    Ok(())
}

#[test]
fn static_representation_rejects_unknown_modes_and_out_of_budget_mime_maps()
-> Result<(), Box<dyn std::error::Error>> {
    let base = EXAMPLE.replacen(
        "kind = \"proxy\"\nupstream = \"corex\"",
        "kind = \"static\"\nroot = \"/srv/site\"\nindex = []",
        1,
    );
    config::parse(Path::new("static.toml"), &base).map_err(|e| format!("{e:?}"))?;
    for options in [
        "{mime_mode='unknown'}",
        "{directory_redirect_status=302}",
        "{default_type='invalid mime'}",
        "{unrecognized=true}",
    ] {
        assert!(
            config::parse(
                Path::new("static.toml"),
                &base.replacen(
                    "index = []",
                    &format!("index = []\nrepresentation = {options}"),
                    1
                )
            )
            .is_err()
        );
    }
    let entries = (0..4097)
        .map(|i| format!("ext{i}='text/plain'"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        config::parse(
            Path::new("static.toml"),
            &base.replacen(
                "index = []",
                &format!("index = []\nmime_types={{{entries}}}"),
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
    let text = EXAMPLE.replacen(
        "kind = \"proxy\"\nupstream = \"corex\"",
        &format!("kind = \"static\"\nroot = {:?}", root),
        1,
    );
    let config = config::parse(Path::new("config.toml"), &text).map_err(|e| format!("{e:?}"))?;
    let errors = config.preflight().err().unwrap_or_default();
    assert!(errors.iter().any(|e| e.code == "E_RESOURCE"));
    let bad = scratch.write("bad-cert.pem", "invalid certificate")?;
    let key = scratch.write("bad-key.pem", "do-not-print-key-material")?;
    let text = EXAMPLE.replacen(
        "[[sites.routes]]",
        &format!("[sites.tls]\ncertificate = {bad:?}\nkey = {key:?}\n\n[[sites.routes]]"),
        1,
    );
    let config = config::parse(Path::new("config.toml"), &text).map_err(|e| format!("{e:?}"))?;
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
            "directory = \"/run/zubio\"",
            &format!("directory = {:?}", s.path()),
        )
        .replace(
            "/run/corex/corex.sock",
            socket.to_str().ok_or("non-UTF8 fixture")?,
        );
    let site_tls = |cert: &str, key: &str| {
        text.replacen(
            "[[sites.routes]]",
            &format!(
                "[sites.tls]\ncertificate = {:?}\nkey = {:?}\n\n[[sites.routes]]",
                s.path().join(cert),
                s.path().join(key)
            ),
            1,
        )
    };
    let config = config::parse(Path::new("config.toml"), &site_tls("good.pem", "good.key"))
        .map_err(|e| format!("{e:?}"))?;
    config.preflight().map_err(|e| format!("{e:?}"))?;
    let doctor_config = s.write("doctor.toml", &site_tls("good.pem", "good.key"))?;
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
    let exposed = site_tls("good.pem", "good.key").replacen(
        "kind = \"proxy\"\nupstream = \"corex\"",
        &format!("kind = \"static\"\nroot = {alias:?}"),
        1,
    );
    let exposed =
        config::parse(Path::new("exposed.toml"), &exposed).map_err(|e| format!("{e:?}"))?;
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
        let config = config::parse(Path::new("config.toml"), &site_tls(cert, key))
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
