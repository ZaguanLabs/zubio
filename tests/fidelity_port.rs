#![forbid(unsafe_code)]
//! Regression tests for runtime and migration features added during the full
//! fidelity Apache -> native Zubio port.

mod common;

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zubio::config;
use zubio_migrate::{
    discovery::{self, Budgets, Options, SourceKind},
    migration,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Running {
    child: Child,
    #[allow(dead_code)]
    scratch: common::Scratch,
    address: SocketAddr,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn start(build: impl FnOnce(&common::Scratch, SocketAddr) -> Result<String>) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let conf_text = build(&scratch, address)?;
        let config_path = scratch.write("zubio.conf", &conf_text)?;
        let log = scratch.path().join("stderr");
        drop(reserved);
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .args(["run", "--config"])
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log)?)
            .spawn()?;
        drop(launch);
        let mut running = Self {
            child,
            scratch,
            address,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = running.child.try_wait()? {
                return Err(format!(
                    "zubio exited early ({status}): {:?}\n{}",
                    config::load(&config_path).err(),
                    fs::read_to_string(&log)?
                )
                .into());
            }
            if zubioctl::control(&config_path, false).is_ok() {
                return Ok(running);
            }
            if Instant::now() >= deadline {
                return Err("zubio startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn raw(&self, wire: &[u8]) -> Result<String> {
        let mut stream = TcpStream::connect(self.address)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(wire)?;
        let mut out = String::new();
        stream.take(131_072).read_to_string(&mut out)?;
        Ok(out)
    }
}

fn spawn_header_echo_backend() -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let mut req = Vec::new();
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&req).into_owned();
            if let Ok(mut guard) = seen_bg.lock() {
                guard.push(text);
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
        }
    });
    Ok((addr, seen))
}

fn make_dir(scratch: &common::Scratch, name: &str, mode: u32) -> Result<PathBuf> {
    let p = scratch.path().join(name);
    fs::create_dir_all(&p)?;
    fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
    Ok(p)
}

#[test]
fn route_status_methods_zero_body_and_strip_request_headers() -> Result {
    let (backend, seen) = spawn_header_echo_backend()?;
    let srv = Running::start(|scratch, addr| {
        let rt = make_dir(scratch, "run", 0o700)?;
        Ok(format!(
            "schema 1\n\
             runtime {{\n    directory {rt:?}\n}}\n\
             listener http {addr}\n\
             upstream \"be\" http {{\n    authority \"backend.test\"\n    tcp {backend}\n}}\n\
             site \"port.test\" {{\n\
                 origin \"http://port.test\"\n\
                 listeners http\n\
                 route \"/preflight\" {{\n\
                     methods \"OPTIONS\"\n\
                     status 200\n\
                 }}\n\
                 route literal \"/relay/\" {{\n\
                     methods \"GET\" \"HEAD\"\n\
                     body_bytes 0\n\
                     proxy \"be\" {{\n\
                         authority_policy configured\n\
                         strip_request_headers \"authorization\" \"proxy-authorization\" \"cookie\" \"x-forwarded-for\" \"x-forwarded-host\" \"x-forwarded-proto\" \"forwarded\"\n\
                         request_target canonical\n\
                         path_prefix \"/packages/\"\n\
                     }}\n\
                 }}\n\
                 route \"/\" {{\n\
                     status 404\n\
                 }}\n\
             }}\n"
        ))
    })?;

    // Status 404 default route
    let r = srv.raw(b"GET /missing HTTP/1.1\r\nHost: port.test\r\nConnection: close\r\n\r\n")?;
    assert!(r.starts_with("HTTP/1.1 404 "), "got: {r}");

    // Method-restricted OPTIONS preflight route
    let r =
        srv.raw(b"OPTIONS /preflight HTTP/1.1\r\nHost: port.test\r\nConnection: close\r\n\r\n")?;
    assert!(r.starts_with("HTTP/1.1 200 "), "got: {r}");
    let r = srv.raw(b"GET /preflight HTTP/1.1\r\nHost: port.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 404 "),
        "GET should not match OPTIONS route: {r}"
    );

    // Method-restricted relay rejects POST
    let r = srv.raw(b"POST /relay/pkg HTTP/1.1\r\nHost: port.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 405 ") || r.starts_with("HTTP/1.1 404 "),
        "POST must be rejected on GET/HEAD relay: {r}"
    );

    // body_bytes 0 rejects non-zero Content-Length AND chunked Transfer-Encoding
    let r = srv.raw(b"GET /relay/pkg HTTP/1.1\r\nHost: port.test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")?;
    assert!(
        r.starts_with("HTTP/1.1 413 "),
        "non-zero Content-Length must be 413: {r}"
    );
    let r = srv.raw(b"GET /relay/pkg HTTP/1.1\r\nHost: port.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n0\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 413 "),
        "chunked TE must be 413 under body_bytes 0: {r}"
    );

    // Content-Length: 0 is allowed, and all configured headers + forwarding headers are stripped
    let r = srv.raw(
        b"GET /relay/pkg HTTP/1.1\r\nHost: port.test\r\nContent-Length: 0\r\nAuthorization: Bearer secret\r\nProxy-Authorization: Basic abc\r\nCookie: s=1\r\nX-Custom: kept\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        r.starts_with("HTTP/1.1 200 "),
        "zero-body GET must succeed: {r}"
    );
    let captured = seen.lock().map_err(|_| "poison")?.join("\n");
    let lower = captured.to_ascii_lowercase();
    assert!(
        lower.contains("get /packages/pkg http/1.1"),
        "path_prefix rewrite failed: {captured}"
    );
    assert!(
        lower.contains("x-custom: kept"),
        "custom header must survive: {captured}"
    );
    for forbidden in [
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "x-forwarded-for:",
        "x-forwarded-host:",
        "x-forwarded-proto:",
        "forwarded:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "header {forbidden} leaked upstream: {captured}"
        );
    }
    Ok(())
}

#[test]
fn static_single_file_shared_mime_error_documents_query_guards_and_utf8_exact() -> Result {
    let srv = Running::start(|scratch, addr| {
        let rt = make_dir(scratch, "run", 0o700)?;
        let docroot = make_dir(scratch, "www", 0o755)?;
        let appdir = make_dir(scratch, "app", 0o755)?;
        scratch.write("www/index.html", "home")?;
        scratch.write("www/sample.customext", "custom-body")?;
        scratch.write("www/404.md", "# Custom Not Found\n")?;
        scratch.write("app/index.html", "login-spa-shell")?;
        let utf8_route = "/article/foo\u{2011}bar";
        Ok(format!(
            "schema 1\n\
             runtime {{\n    directory {rt:?}\n}}\n\
             listener http {addr}\n\
             mime_table \"shared_types\" {{\n\
                 customext \"text/x-custom\"\n\
                 html \"text/html\"\n\
             }}\n\
             site \"static.test\" {{\n\
                 origin \"http://static.test\"\n\
                 listeners http\n\
                 error_document 404 \"/404.md\"\n\
                 query_guard 403 \"/\" \"dns\"\n\
                 query_guard 403 \"/\" \"name\" \"type\"\n\
                 exact {utf8_route:?} {{\n\
                     redirect 301 \"https://target.test/clean\"\n\
                 }}\n\
                 exact \"/r3m0t3/login\" {{\n\
                     static {appdir:?} {{\n\
                         file \"index.html\"\n\
                         mime_table \"shared_types\"\n\
                     }}\n\
                 }}\n\
                 route \"/\" {{\n\
                     static {docroot:?} {{\n\
                         index \"index.html\"\n\
                         mime_table \"shared_types\"\n\
                         representation {{\n\
                             markdown_html {{\n\
                                 raw_html true\n\
                             }}\n\
                         }}\n\
                     }}\n\
                 }}\n\
             }}\n"
        ))
    })?;

    // Shared mime_table resolves customext
    let r = srv
        .raw(b"GET /sample.customext HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(r.starts_with("HTTP/1.1 200 "), "got: {r}");
    assert!(
        r.to_ascii_lowercase()
            .contains("content-type: text/x-custom"),
        "missing shared mime type: {r}"
    );

    // Single-file exact static route (AliasMatch equivalent)
    let r =
        srv.raw(b"GET /r3m0t3/login HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 200 ") && r.contains("login-spa-shell"),
        "got: {r}"
    );

    // Custom Markdown 404 ErrorDocument
    let r =
        srv.raw(b"GET /does-not-exist HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 404 ") && r.contains("Custom Not Found"),
        "expected rendered 404.md: {r}"
    );

    // Query guards block matching root queries, allow partial/other paths
    let r = srv
        .raw(b"GET /?dns=example.com HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(r.starts_with("HTTP/1.1 403 "), "expected 403 on ?dns=: {r}");
    let r = srv
        .raw(b"GET /?name=foo&type=A HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 403 "),
        "expected 403 on ?name=&type=: {r}"
    );
    let r =
        srv.raw(b"GET /?name=foo HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 200 "),
        "partial query must pass: {r}"
    );

    // Non-ASCII UTF-8 exact redirect matches percent-encoded non-ASCII bytes (upper & lower hex)
    for encoded in ["/article/foo%E2%80%91bar", "/article/foo%e2%80%91bar"] {
        let req =
            format!("GET {encoded} HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n");
        let r = srv.raw(req.as_bytes())?;
        assert!(
            r.starts_with("HTTP/1.1 301 ") && r.contains("location: https://target.test/clean"),
            "expected 301 for {encoded}, got: {r}"
        );
    }

    // ASCII encoded slash remains strictly rejected with 400; encoded dot segment never traverses
    let r = srv.raw(
        b"GET /article/foo%2Fbar HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        r.starts_with("HTTP/1.1 400 "),
        "encoded ASCII slash must remain 400: {r}"
    );
    let r = srv.raw(b"GET /article/%2e%2e/etc/passwd HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        (r.starts_with("HTTP/1.1 400 ") || r.starts_with("HTTP/1.1 404 ")) && !r.contains("root:"),
        "encoded dot segment must never traverse: {r}"
    );
    let r = srv.raw(b"GET /article/%2e%2e%2fetc/passwd HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n")?;
    assert!(
        r.starts_with("HTTP/1.1 400 "),
        "encoded slash traversal must be 400: {r}"
    );
    Ok(())
}

#[test]
fn endpoint_host_and_header_limit_schema_validation() {
    let base = |upstream: &str, limits: &str| {
        format!(
            "schema 1\n\
             runtime {{\n    directory \"/run/zubio\"\n}}\n\
             listener http 127.0.0.1:8080\n\
             {limits}\n\
             {upstream}\n\
             site \"relay.test\" {{\n\
                 origin \"http://relay.test\"\n\
                 listeners http\n\
                 route \"/\" {{\n\
                     proxy \"up\" {{\n\
                         request_target canonical\n\
                     }}\n\
                 }}\n\
             }}\n"
        )
    };

    // Valid Endpoint::Host with mandatory verified UpstreamTls + 384 KiB header_bytes
    let ok = base(
        "upstream \"up\" http {\n    authority \"www.readynas.com\"\n    host \"www.readynas.com\" 443\n    tls {\n        server_name \"www.readynas.com\"\n        ca_certificate \"/etc/pki/tls/certs/ca-bundle.crt\"\n    }\n}",
        "limits {\n    header_bytes 393216\n    stream_buffer_bytes 524288\n}",
    );
    assert!(config::parse(Path::new("ok.conf"), &ok).is_ok());

    // Endpoint::Host WITHOUT tls MUST fail
    let no_tls = base(
        "upstream \"up\" http {\n    authority \"www.readynas.com\"\n    host \"www.readynas.com\" 443\n}",
        "",
    );
    assert!(config::parse(Path::new("no_tls.conf"), &no_tls).is_err());

    // Endpoint::Host with IP literal or localhost MUST fail
    for bad_host in ["127.0.0.1", "10.0.0.1", "localhost"] {
        let bad = base(
            &format!(
                "upstream \"up\" http {{\n    authority \"{bad_host}\"\n    host \"{bad_host}\" 443\n    tls {{\n        server_name \"www.readynas.com\"\n        ca_certificate \"/etc/pki/tls/certs/ca-bundle.crt\"\n    }}\n}}"
            ),
            "",
        );
        assert!(
            config::parse(Path::new("bad_host.conf"), &bad).is_err(),
            "host {bad_host} must be rejected"
        );
    }

    // header_bytes > 524288 MUST fail
    let huge_hdr = base(
        "upstream \"up\" http {\n    authority \"www.readynas.com\"\n    host \"www.readynas.com\" 443\n    tls {\n        server_name \"www.readynas.com\"\n        ca_certificate \"/etc/pki/tls/certs/ca-bundle.crt\"\n    }\n}",
        "limits {\n    header_bytes 524289\n    stream_buffer_bytes 1048576\n}",
    );
    assert!(config::parse(Path::new("huge_hdr.conf"), &huge_hdr).is_err());
}

#[test]
fn fastcgi_rewrites_and_strip_trailing_slash_schema_validation() {
    let valid_conf = r#"
schema 1
runtime { directory "/run/zubio" }
listener http 127.0.0.1:8080
upstream "php" fastcgi {
    unix "/run/php-fpm/www.sock"
    pool {
        reuse false
        idle_connections 0
    }
}
site "app.test" {
    origin "http://app.test"
    listeners http
    route "/" {
        fastcgi "php" {
            script "/srv/www/index.php"
            script_name "/index.php"
            document_root "/srv/www"
            front_controller true
            strip_trailing_slash true
            request_buffering true
            response_buffering {
                memory_bytes 65536
                max_bytes 1048576
                timeout_seconds 30
            }
            approved_scripts "/index.php" "/script.php"
            rewrite "/script/{digits}/{seg}" "/script.php" {
                optional_slash true
                if_missing false
                qsa true
                query "id" "$1"
                query "name" "$2"
            }
            static_fallback {
                index "index.php" "index.html"
            }
        }
    }
}
"#;
    assert!(
        config::parse(Path::new("fcgi.conf"), valid_conf).is_ok(),
        "valid fastcgi rewrite config failed: {:?}",
        config::parse(Path::new("fcgi.conf"), valid_conf).err()
    );

    // Rewrite targeting an UNAPPROVED script MUST fail
    let unapproved = valid_conf.replace(
        r#"rewrite "/script/{digits}/{seg}" "/script.php""#,
        r#"rewrite "/script/{digits}/{seg}" "/evil.php""#,
    );
    assert!(config::parse(Path::new("bad_fcgi.conf"), &unapproved).is_err());

    // Rewrite referencing out-of-range capture $3 when pattern has only 2 captures MUST fail
    let bad_capture = valid_conf.replace(r#"query "name" "$2""#, r#"query "name" "$3""#);
    assert!(config::parse(Path::new("bad_cap.conf"), &bad_capture).is_err());
}

fn inspect_apache(scratch: &common::Scratch, conf_text: &str) -> Result<discovery::Report> {
    let path = scratch.write("etc/httpd/conf/httpd.conf", conf_text)?;
    let opts = Options {
        kind: SourceKind::Apache,
        source: path,
        root: None,
        snapshot_root: Some(scratch.path().to_path_buf()),
        server_root: Some(PathBuf::from("/etc/httpd")),
        budgets: Budgets::default(),
    };
    Ok(discovery::inspect(opts)?)
}

const TLS_RELAY_CONF: &str = r#"
ServerRoot "/etc/httpd"
ServerName http://10.0.0.1:18080
Listen 10.0.0.1:18080
PidFile /run/tls-relay/httpd.pid
DefaultRuntimeDir /run/tls-relay
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule log_config_module modules/mod_log_config.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule ssl_module modules/mod_ssl.so
LoadModule headers_module modules/mod_headers.so
LoadModule reqtimeout_module modules/mod_reqtimeout.so
User apache
Group apache
ServerTokens Prod
ServerSignature Off
TraceEnable Off
UseCanonicalName On
Timeout 30
ProxyTimeout 30
RequestReadTimeout header=10-20,MinRate=500 body=10,MinRate=500
LimitRequestBody 1
LimitRequestFields 50
LimitRequestFieldSize 8190
KeepAlive On
KeepAliveTimeout 2
MaxKeepAliveRequests 100
ServerLimit 2
StartServers 1
ThreadLimit 25
ThreadsPerChild 25
MinSpareThreads 25
MaxSpareThreads 50
MaxRequestWorkers 50
MaxConnectionsPerChild 10000
ErrorLog /var/log/tls-relay/error.log
LogLevel warn
LogFormat "%a %t %m %U %>s %B %D" relay
CustomLog /var/log/tls-relay/access.log relay
DocumentRoot /var/empty/tls-relay
<Directory />
    AllowOverride None
    Require all denied
</Directory>
<Location />
    Require all denied
</Location>
ProxyRequests Off
ProxyAddHeaders Off
ProxyPreserveHost Off
SSLProxyEngine On
SSLProxyProtocol -all +TLSv1.2 +TLSv1.3
SSLProxyVerify require
SSLProxyVerifyDepth 10
SSLProxyCheckPeerName On
SSLProxyCheckPeerExpire On
SSLProxyCACertificateFile /etc/pki/tls/certs/ca-bundle.crt
<Location /www.readynas.com/packages/>
    <RequireAll>
        Require ip 10.0.0.16
        Require method GET HEAD
        Require expr "-z req('Content-Length') || req('Content-Length') == '0'"
        Require expr "-z req('Transfer-Encoding')"
    </RequireAll>
    RequestHeader unset Authorization
    RequestHeader unset Proxy-Authorization
    RequestHeader unset Cookie
</Location>
ProxyPass /www.readynas.com/packages/ https://www.readynas.com/packages/ connectiontimeout=10 timeout=30 max=25
ProxyPassReverse /www.readynas.com/packages/ https://www.readynas.com/packages/
ProxyPassReverse /www.readynas.com/packages/ http://www.readynas.com/packages/
"#;

fn relay_deployment(sha256: &str) -> String {
    format!(
        "schema_version = 1\n\
         source_sha256 = {sha256:?}\n\
         frontend_policy = \"zubio_strict_v1\"\n\
         logging_policy = \"zubio_journal_v1\"\n\
         service_policy = \"zubio_service_v1\"\n\
         standalone_relay_policy = \"zubio_standalone_tls_relay_v1\"\n\
         runtime_directory = \"/run/zubio-tls-relay\"\n\
         frontend_workers = 1\n\
         [[listeners]]\n\
         name = \"tls_relay\"\n\
         address = \"10.0.0.1:18080\"\n\
         https = false\n\
         [[sites]]\n\
         scope = 0\n\
         listener = \"tls_relay\"\n\
         mode = \"native\"\n\
         public_origin = \"http://10.0.0.1:18080\"\n"
    )
}

#[test]
fn standalone_tls_relay_migration_compiles_and_fails_closed() -> Result {
    let s = common::Scratch::new()?;
    let report = inspect_apache(&s, TLS_RELAY_CONF)?;
    let dep = relay_deployment(&report.source_sha256);
    let compiled = migration::compile_schema_only(report, dep.as_bytes());
    assert!(
        compiled.report.compatible && compiled.report.issues.is_empty(),
        "relay should compile cleanly: {:?}",
        compiled.report.issues
    );
    let conf = compiled.candidate().ok_or("missing candidate")?;
    assert!(conf.contains("host \"www.readynas.com\" 443"));
    assert!(conf.contains("ca_certificate \"/etc/pki/tls/certs/ca-bundle.crt\""));
    assert!(conf.contains("methods \"GET\" \"HEAD\""));
    assert!(conf.contains("body_bytes 0"));
    assert!(conf.contains("allow 10.0.0.16/32"));
    assert!(conf.contains("x-forwarded-for"));
    assert!(conf.contains("authorization"));
    assert!(config::parse(Path::new("relay.conf"), conf).is_ok());

    // Negative fail-closed cases
    for broken in [
        TLS_RELAY_CONF.replace("SSLProxyVerify require", "SSLProxyVerify none"),
        TLS_RELAY_CONF.replace("<Location />\n    Require all denied\n</Location>", ""),
        TLS_RELAY_CONF.replace("Require expr \"-z req('Transfer-Encoding')\"", ""),
        format!("{TLS_RELAY_CONF}\nUnknownDirective foo\n"),
    ] {
        let s2 = common::Scratch::new()?;
        let rep = inspect_apache(&s2, &broken)?;
        let dep2 = relay_deployment(&rep.source_sha256);
        let c = migration::compile_schema_only(rep, dep2.as_bytes());
        assert!(
            !c.report.compatible && c.candidate().is_none(),
            "broken relay must fail closed"
        );
    }
    Ok(())
}

#[test]
fn shared_static_mime_table_policy_deduplicates_only_when_opted_in() -> Result {
    let s = common::Scratch::new()?;
    let mime_lines: String = (0..100).map(|i| format!("text/plain ext{i}\n")).collect();
    s.write("etc/mime.types", &mime_lines)?;
    let conf = r#"
ServerRoot "/etc/httpd"
Listen 127.0.0.1:80
TypesConfig /etc/mime.types
TraceEnable Off
UseCanonicalName On
UseCanonicalPhysicalPort Off
DirectoryIndex index.html
<Directory "/">
    Options None
    AllowOverride None
    AllowOverrideList None
    Require all denied
</Directory>
<VirtualHost 127.0.0.1:80>
    ServerName a.test
    DocumentRoot "/srv/a"
    <Directory "/srv/a">
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all granted
    </Directory>
</VirtualHost>
<VirtualHost 127.0.0.1:80>
    ServerName b.test
    DocumentRoot "/srv/b"
    <Directory "/srv/b">
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all granted
    </Directory>
</VirtualHost>
"#;
    let report = inspect_apache(&s, conf)?;
    let vhosts: Vec<usize> = report
        .rules
        .iter()
        .filter(|r| r.block && r.directive.eq_ignore_ascii_case("virtualhost"))
        .map(|r| r.id)
        .collect();
    assert_eq!(vhosts.len(), 2);

    let sha = report.source_sha256.clone();
    let make_dep = |extra: &str| {
        format!(
            "schema_version = 1\n\
             source_sha256 = {:?}\n\
             frontend_policy = \"zubio_strict_v1\"\n\
             {extra}\
             runtime_directory = \"/run/zubio\"\n\
             [[listeners]]\n\
             name = \"http\"\n\
             address = \"127.0.0.1:8080\"\n\
             https = false\n\
             [[sites]]\n\
             scope = {}\n\
             listener = \"http\"\n\
             mode = \"native\"\n\
             public_origin = \"http://a.test\"\n\
             [sites.files]\n\
             root = \"/srv/a\"\n\
             representation_policy = \"zubio_static_v1\"\n\
             directory_policy = \"zubio_directory_tree_v1\"\n\
             [[sites]]\n\
             scope = {}\n\
             listener = \"http\"\n\
             mode = \"native\"\n\
             public_origin = \"http://b.test\"\n\
             [sites.files]\n\
             root = \"/srv/b\"\n\
             representation_policy = \"zubio_static_v1\"\n\
             directory_policy = \"zubio_directory_tree_v1\"\n",
            sha, vhosts[0], vhosts[1]
        )
    };

    // Without opt-in policy: inline mime_types on both sites, zero top-level mime_table blocks.
    let inline = migration::compile_schema_only(report.clone(), make_dep("").as_bytes());
    let inline_conf = inline
        .candidate()
        .ok_or_else(|| format!("missing inline candidate: {:?}", inline.report.issues))?;
    assert_eq!(inline_conf.matches("mime_table \"").count(), 0);
    assert_eq!(inline_conf.matches("mime_types {").count(), 2);

    // With opt-in policy: one deduplicated top-level mime_table referenced by both static handlers.
    let shared = migration::compile_schema_only(
        report,
        make_dep("mime_table_policy = \"zubio_shared_mime_tables_v1\"\n").as_bytes(),
    );
    let shared_conf = shared.candidate().ok_or("missing shared candidate")?;
    assert_eq!(shared_conf.matches("\nmime_table \"").count(), 1);
    assert_eq!(shared_conf.matches("            mime_table \"").count(), 2);
    assert_eq!(shared_conf.matches("mime_types {").count(), 0);
    let parsed = config::parse(Path::new("shared.conf"), shared_conf)
        .map_err(|e| format!("shared mime config failed schema check: {e:?}"))?;
    let tables: BTreeMap<_, _> = parsed
        .proxy_mime_tables()
        .map(|t| (t.name.clone(), t.types.len()))
        .collect();
    assert_eq!(tables.len(), 1);
    assert_eq!(tables.values().next().copied(), Some(100));
    Ok(())
}

#[test]
fn m08_m01_m02_m13_migration_security_regressions() -> Result {
    // M-08: standalone_relay rejects unmatched extra <Location>, duplicate Require ip in <RequireAll>, and /0 CIDRs.
    let extra_loc = format!(
        "{TLS_RELAY_CONF}\n<Location /www.readynas.com/packages/admin/>\n    <RequireAll>\n        Require ip 10.0.0.1\n        Require method GET\n    </RequireAll>\n</Location>\n"
    );
    let dup_ip = TLS_RELAY_CONF.replace(
        "Require ip 10.0.0.16",
        "Require ip 10.0.0.16\n        Require ip 10.0.0.17",
    );
    let slash_zero = TLS_RELAY_CONF.replace("Require ip 10.0.0.16", "Require ip 0.0.0.0/0");
    for bad in [extra_loc, dup_ip, slash_zero] {
        let s = common::Scratch::new()?;
        let rep = inspect_apache(&s, &bad)?;
        let dep = relay_deployment(&rep.source_sha256);
        let compiled = migration::compile_schema_only(rep, dep.as_bytes());
        assert!(
            !compiled.report.compatible && compiled.candidate().is_none(),
            "unsafe standalone relay config unexpectedly compiled"
        );
    }

    // M-01: zubio_alias_directories_v2 emits an explicit deny route for the sealed parent directory beneath DocumentRoot.
    let s = common::Scratch::new()?;
    s.write("etc/mime.types", "text/plain txt\n")?;
    let alias_conf = r#"
ServerRoot "/etc/httpd"
Listen 127.0.0.1:80
TypesConfig /etc/mime.types
TraceEnable Off
UseCanonicalName On
UseCanonicalPhysicalPort Off
DirectoryIndex index.html
<Directory />
    Options None
    AllowOverride None
    AllowOverrideList None
    Require all denied
</Directory>
<VirtualHost 127.0.0.1:80>
    ServerName alias.test
    DocumentRoot /srv/site
    <Directory /srv/site>
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all granted
    </Directory>
    <Directory /srv/site/private>
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all denied
    </Directory>
    Alias /exports/ /srv/site/private/exports/
    <Directory /srv/site/private/exports>
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all granted
    </Directory>
</VirtualHost>
"#;
    let rep = inspect_apache(&s, alias_conf)?;
    let scope = rep
        .rules
        .iter()
        .find(|r| r.block && r.directive.eq_ignore_ascii_case("virtualhost"))
        .ok_or("missing vhost")?
        .id;
    let dep = format!(
        "schema_version = 1\n\
         source_sha256 = {:?}\n\
         frontend_policy = \"zubio_strict_v1\"\n\
         logging_policy = \"zubio_journal_v1\"\n\
         service_policy = \"zubio_service_v1\"\n\
         runtime_directory = \"/run/zubio\"\n\
         [[listeners]]\n\
         name = \"http\"\n\
         address = \"127.0.0.1:8080\"\n\
         https = false\n\
         [[sites]]\n\
         scope = {scope}\n\
         listener = \"http\"\n\
         mode = \"native\"\n\
         public_origin = \"http://alias.test\"\n\
         [sites.files]\n\
         root = \"/srv/site\"\n\
         representation_policy = \"zubio_static_v1\"\n\
         directory_policy = \"zubio_directory_tree_v1\"\n\
         alias_policy = \"zubio_alias_directories_v2\"\n\
         [[sites.files.aliases]]\n\
         path = \"/exports/\"\n\
         root = \"/srv/site/private/exports\"\n",
        rep.source_sha256
    );
    let compiled = migration::compile_schema_only(rep, dep.as_bytes());
    let candidate = compiled
        .candidate()
        .ok_or_else(|| format!("alias v2 failed: {:?}", compiled.report.issues))?;
    assert!(
        candidate.contains("route \"/private\" {\n        deny\n    }"),
        "M-01 regression: sealed parent /private deny route missing:\n{candidate}"
    );
    assert!(config::parse(Path::new("alias_v2.conf"), candidate).is_ok());

    // M-13: zubio_response_headers_v2 preserves declaration order (earlier global Header set cannot overwrite later vhost Header always set).
    let s2 = common::Scratch::new()?;
    s2.write("etc/mime.types", "text/plain txt\n")?;
    let hdr_conf = r#"
ServerRoot "/etc/httpd"
Listen 127.0.0.1:80
TypesConfig /etc/mime.types
TraceEnable Off
UseCanonicalName On
UseCanonicalPhysicalPort Off
DirectoryIndex index.html
<Directory />
    Options None
    AllowOverride None
    AllowOverrideList None
    Require all denied
</Directory>
Header set X-Frame-Options "SAMEORIGIN"
<VirtualHost 127.0.0.1:80>
    ServerName hdr.test
    DocumentRoot /srv/hdr
    Header always set X-Frame-Options "DENY"
    <Directory /srv/hdr>
        Options None
        AllowOverride None
        AllowOverrideList None
        Require all granted
    </Directory>
</VirtualHost>
"#;
    let rep2 = inspect_apache(&s2, hdr_conf)?;
    let scope2 = rep2
        .rules
        .iter()
        .find(|r| r.block && r.directive.eq_ignore_ascii_case("virtualhost"))
        .ok_or("missing vhost")?
        .id;
    let dep2 = format!(
        "schema_version = 1\n\
         source_sha256 = {:?}\n\
         frontend_policy = \"zubio_strict_v1\"\n\
         logging_policy = \"zubio_journal_v1\"\n\
         service_policy = \"zubio_service_v1\"\n\
         runtime_directory = \"/run/zubio\"\n\
         [[listeners]]\n\
         name = \"http\"\n\
         address = \"127.0.0.1:8080\"\n\
         https = false\n\
         [[sites]]\n\
         scope = {scope2}\n\
         listener = \"http\"\n\
         mode = \"native\"\n\
         public_origin = \"http://hdr.test\"\n\
         response_header_policy = \"zubio_response_headers_v2\"\n\
         [sites.files]\n\
         root = \"/srv/hdr\"\n\
         representation_policy = \"zubio_static_v1\"\n\
         directory_policy = \"zubio_directory_tree_v1\"\n",
        rep2.source_sha256
    );
    let compiled2 = migration::compile_schema_only(rep2, dep2.as_bytes());
    let candidate2 = compiled2
        .candidate()
        .ok_or_else(|| format!("headers v2 failed: {:?}", compiled2.report.issues))?;
    let pos_sameorigin = candidate2
        .find("SAMEORIGIN")
        .ok_or("missing SAMEORIGIN header")?;
    let pos_deny = candidate2.find("DENY").ok_or("missing DENY header")?;
    assert!(
        pos_sameorigin < pos_deny,
        "M-13 regression: earlier global Header set appeared after later vhost Header always set:\n{candidate2}"
    );
    assert!(config::parse(Path::new("hdr_v2.conf"), candidate2).is_ok());
    Ok(())
}
