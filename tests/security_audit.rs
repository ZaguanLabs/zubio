#![forbid(unsafe_code)]
mod common;

use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Running {
    child: Child,
    scratch: common::Scratch,
    config: PathBuf,
    address: SocketAddr,
    extra: Option<SocketAddr>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn start(
        tls: bool,
        with_plain: bool,
        build: impl FnOnce(&common::Scratch, SocketAddr, Option<SocketAddr>, &str) -> Result<String>,
    ) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let launch = common::process_lock();
        let main_res = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = main_res.local_addr()?;
        let extra_res = if with_plain {
            Some(common::reserve_listener("127.0.0.1:0", &launch)?)
        } else {
            None
        };
        let extra = extra_res.as_ref().map(TcpListener::local_addr).transpose()?;
        let mut tls_block = String::new();
        if tls {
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
                    "/CN=audit.test",
                    "-addext",
                    "subjectAltName=DNS:audit.test,DNS:other.test,DNS:*.wild.test",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-keyout",
                ])
                .arg(scratch.path().join("tls.key"))
                .arg("-out")
                .arg(scratch.path().join("tls.pem"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            assert!(status.success(), "openssl cert generation failed");
            fs::set_permissions(
                scratch.path().join("tls.key"),
                fs::Permissions::from_mode(0o600),
            )?;
            tls_block = format!(
                "    tls {{\n        certificate {:?}\n        key {:?}\n    }}\n",
                scratch.path().join("tls.pem"),
                scratch.path().join("tls.key"),
            );
        }
        let conf_text = build(&scratch, address, extra, &tls_block)?;
        let config = scratch.write("zubio.conf", &conf_text)?;
        let log = scratch.path().join("stderr");
        drop(main_res);
        drop(extra_res);
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .args(["run", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log)?)
            .spawn()?;
        drop(launch);
        let mut running = Self {
            child,
            scratch,
            config,
            address,
            extra,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = running.child.try_wait()? {
                return Err(format!(
                    "zubio exited early ({status}): {:?}\n{}",
                    zubio::config::load(&running.config).err(),
                    fs::read_to_string(&log)?
                )
                .into());
            }
            if zubioctl::control(&running.config, false).is_ok() {
                return Ok(running);
            }
            if Instant::now() >= deadline {
                return Err("zubio startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn raw_to(&self, addr: SocketAddr, wire: &[u8]) -> Result<String> {
        let mut stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(wire)?;
        let mut out = String::new();
        stream.take(131_072).read_to_string(&mut out)?;
        Ok(out)
    }

    fn raw(&self, wire: &[u8]) -> Result<String> {
        self.raw_to(self.address, wire)
    }
}

fn tls_connector(cert_path: &std::path::Path) -> Result<tokio_rustls::TlsConnector> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(cert_path)?)?)?;
    let cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn tls_raw_from(
    addr: SocketAddr,
    local_ip: Ipv4Addr,
    cert: &std::path::Path,
    sni: &str,
    wire: &[u8],
) -> Result<String> {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sock = tokio::net::TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(local_ip.into(), 0))?;
    let tcp = sock.connect(addr).await?;
    let mut tls = tls_connector(cert)?
        .connect(ServerName::try_from(sni.to_owned())?, tcp)
        .await?;
    tls.write_all(wire).await?;
    let mut out = String::new();
    tls.read_to_string(&mut out).await?;
    Ok(out)
}

fn status_code(response: &str) -> u16 {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn f01_per_peer_handshakes_prevents_single_ip_tls_starvation() -> Result {
    let server = Running::start(true, false, |scratch, addr, _, tls| {
        scratch.write("public/ok.txt", "healthy")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
limits {{
    connections 32
    per_peer_connections 16
    handshakes 6
    per_peer_handshakes 2
    handshake_timeout_seconds 5
}}
listener secure {addr} https
site audit.test {{
    origin "https://audit.test"
{tls}    route / {{
        static {root:?}
    }}
}}
"#,
            dir = scratch.path(),
            root = scratch.path().join("public"),
        ))
    })?;

    // Peer 127.0.0.2 opens 8 raw TCP connections and stalls before ClientHello.
    // Because per_peer_handshakes is 2 (out of global 6), it can hold at most 2 handshake slots.
    let mut stalled = Vec::new();
    for _ in 0..8 {
        let sock = tokio::net::TcpSocket::new_v4()?;
        sock.bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0))?;
        stalled.push(sock.connect(server.address).await?);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Peer 127.0.0.3 must still complete TLS handshakes and receive 200 OK cleanly.
    let resp = tls_raw_from(
        server.address,
        Ipv4Addr::new(127, 0, 0, 3),
        &server.scratch.path().join("tls.pem"),
        "audit.test",
        b"GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(status_code(&resp), 200, "unexpected response: {resp}");
    assert!(resp.ends_with("healthy"));
    drop(stalled);
    Ok(())
}

#[test]
fn f05_http1_chunk_extensions_and_trailers_are_bounded_by_header_bytes() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = accepted.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let server = Running::start(false, false, |scratch, addr, _, _| {
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
limits {{
    header_bytes 2048
    request_target_bytes 1024
    body_bytes 1024
}}
listener plain {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
}}
site audit.test {{
    origin "http://audit.test"
    route / {{
        proxy app
    }}
}}
"#,
            dir = scratch.path(),
        ))
    })?;

    // Valid small chunked upload succeeds.
    let ok = server.raw(
        b"POST /upload HTTP/1.1\r\nHost: audit.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )?;
    assert_eq!(status_code(&ok), 200, "valid chunked upload failed: {ok}");

    // Oversized chunk extension (> header_bytes=2048) with 1-byte body must be rejected (400).
    let ext = "a".repeat(4096);
    let ext_req = format!(
        "POST /upload HTTP/1.1\r\nHost: audit.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1;{ext}\r\nx\r\n0\r\n\r\n"
    );
    let ext_resp = server.raw(ext_req.as_bytes())?;
    assert_eq!(
        status_code(&ext_resp),
        400,
        "oversized chunk extension was not rejected: {ext_resp}"
    );

    // Oversized chunk trailer (> header_bytes=2048) with 0-byte body must be rejected (400).
    let trailer = "b".repeat(4096);
    let tr_req = format!(
        "POST /upload HTTP/1.1\r\nHost: audit.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\nX-Pad: {trailer}\r\n\r\n"
    );
    let tr_resp = server.raw(tr_req.as_bytes())?;
    assert_eq!(
        status_code(&tr_resp),
        400,
        "oversized chunk trailer was not rejected: {tr_resp}"
    );
    Ok(())
}

#[test]
fn f04_f03_f18_markdown_html_sanitizes_schemes_keeps_vary_and_preserves_connection_headroom()
-> Result {
    let server = Running::start(false, false, |scratch, addr, _, _| {
        scratch.write(
            "public/page.md",
            "[xss](javascript:alert(1)) [data](data:text/html,<script>) [ok](https://example.test)\n",
        )?;
        scratch.write("public/plain.txt", "ordinary")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
listener plain {addr}
site audit.test {{
    origin "http://audit.test"
    header remove Vary
    route / {{
        static {root:?} {{
            representation {{
                markdown_html {{}}
            }}
        }}
    }}
}}
"#,
            dir = scratch.path(),
            root = scratch.path().join("public"),
        ))
    })?;

    let resp = server.raw(b"GET /page.md HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(status_code(&resp), 200, "{resp}");
    let lower = resp.to_ascii_lowercase();
    assert!(!lower.contains("javascript:"), "javascript scheme leaked: {resp}");
    assert!(!lower.contains("data:text/html"), "data scheme leaked: {resp}");
    assert!(resp.contains("https://example.test"));
    assert!(
        lower.contains("content-security-policy:"),
        "missing defensive CSP: {resp}"
    );
    assert!(
        lower.contains("\r\nvary: accept\r\n"),
        "Vary: Accept must survive header remove Vary on markdown_html: {resp}"
    );

    // Ordinary non-markdown assets must NOT gain Vary: Accept.
    let plain = server.raw(b"GET /plain.txt HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(status_code(&plain), 200);
    assert!(!plain.to_ascii_lowercase().contains("\r\nvary:"));
    Ok(())
}

#[test]
fn f06_f07_client_ip_local_access_and_tarpit_behind_trusted_proxy() -> Result {
    let server = Running::start(false, false, |scratch, addr, _, _| {
        scratch.write("public/ok.txt", "public-ok")?;
        scratch.write("public/local.txt", "local-secret")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
limits {{
    tarpit {{
        concurrency 4
        per_peer 2
        max_duration_seconds 1
        drip_interval_seconds 1
        reputation_ttl_seconds 60
    }}
}}
listener plain {addr}
site audit.test {{
    origin "http://audit.test"
    client_ip x-forwarded-for 127.0.0.0/8 10.0.0.5/32
    url_access /local.txt local
    route / {{
        static {root:?}
    }}
    exact /.env {{
        tarpit tag_peer
    }}
}}
"#,
            dir = scratch.path(),
            root = scratch.path().join("public"),
        ))
    })?;

    // F-06: Untrusted LAN/Docker/WireGuard client (10.0.0.99) behind loopback proxy MUST be denied /local.txt!
    let lan_local = server.raw(
        b"GET /local.txt HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.99\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&lan_local),
        403,
        "untrusted private client bypassed Require local: {lan_local}"
    );

    // F-06: Two-hop private trusted proxy (10.0.0.5 -> 127.0.0.1) resolves 198.51.100.7 and denies /local.txt.
    let two_hop = server.raw(
        b"GET /local.txt HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.7, 10.0.0.5\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&two_hop), 403, "2-hop private proxy bypassed Require local: {two_hop}");

    // Direct loopback without XFF still passes Require local.
    let direct = server.raw(
        b"GET /local.txt HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&direct), 200, "direct local access broken: {direct}");

    // F-07: Client 198.51.100.10 hits tarpit canary /.env behind trusted proxy 127.0.0.1.
    let canary = server.raw(
        b"GET /.env HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&canary), 403);

    // Same client 198.51.100.10 is now diverted to tarpit (403) on /ok.txt.
    let diverted = server.raw(
        b"GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&diverted), 403, "tagged client was not diverted: {diverted}");

    // Different legitimate client 198.51.100.11 behind the SAME trusted proxy MUST still get 200 OK!
    let other_user = server.raw(
        b"GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.11\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&other_user),
        200,
        "tarpit canary self-DoSed other users behind proxy: {other_user}"
    );
    assert!(other_user.ends_with("public-ok"));
    Ok(())
}

#[tokio::test]
async fn f12_f15_basic_auth_eliminates_preauth_oracles_and_strips_upstream_authorization() -> Result
{
    use base64::Engine;
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let saw_auth = Arc::new(AtomicUsize::new(0));
    let saw_auth_bg = saw_auth.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            if req.contains("authorization:") {
                saw_auth_bg.fetch_add(1, Ordering::SeqCst);
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied");
        }
    });

    let server = Running::start(true, true, |scratch, addr, plain, tls| {
        let plain = plain.ok_or("plain listener missing")?;
        let runtime_dir = scratch.path().join("runtime");
        fs::create_dir_all(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        scratch.write("public/data.txt", "secret-data")?;
        let hash = bcrypt::hash_with_salt(b"audit-pass", 4, [9; 16])
            .map_err(|_| "bcrypt failed")?
            .format_for_version(bcrypt::Version::TwoY);
        let auth_dir = scratch.path().join("auth");
        fs::create_dir_all(&auth_dir)?;
        fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700))?;
        let auth_file = auth_dir.join("users.htpasswd");
        fs::write(&auth_file, format!("admin:{hash}\n"))?;
        fs::set_permissions(&auth_file, fs::Permissions::from_mode(0o600))?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {runtime_dir:?}
}}
listener secure {addr} https
listener plain {plain}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
}}
site audit.test {{
    origin "https://audit.test"
    listeners secure
    limits {{
        body_bytes 64
    }}
    basic_auth {{
        realm "Audit"
        user_file {auth_file:?}
    }}
{tls}    route /app {{
        proxy app
    }}
    exact /denied {{
        deny
    }}
    route / {{
        static {root:?}
    }}
}}
site other.test {{
    origin "https://other.test"
    listeners secure plain
{tls}    exact /denied {{
        deny
    }}
    route / {{
        static {root:?}
    }}
}}
"#,
            root = scratch.path().join("public"),
        ))
    })?;

    // F-12 (Plaintext HTTPS oracle): plaintext HTTP to HTTPS-origin site must return 421
    // BEFORE revealing /denied (403) or /missing (404) or protected /.env (403).
    let plain_addr = server.extra.ok_or("plain addr")?;
    for path in ["/denied", "/missing", "/.env", "/data.txt"] {
        let resp = server.raw_to(
            plain_addr,
            format!("GET {path} HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        assert_eq!(
            status_code(&resp),
            421,
            "plaintext request leaked status on {path}: {resp}"
        );
    }

    // F-12 (Basic Auth pre-auth oracles): unauthenticated requests to missing paths,
    // Handler::Deny, wrong method on Static, and oversized Content-Length must ALL return 401.
    let cert = server.scratch.path().join("tls.pem");
    for req in [
        "GET /does-not-exist HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
        "GET /denied HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
        "POST /data.txt HTTP/1.1\r\nHost: audit.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "POST /app HTTP/1.1\r\nHost: audit.test\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n",
    ] {
        let resp = tls_raw_from(
            server.address,
            Ipv4Addr::LOCALHOST,
            &cert,
            "audit.test",
            req.as_bytes(),
        )
        .await?;
        assert_eq!(status_code(&resp), 401, "pre-auth oracle leaked on {req:?}: {resp}");
    }

    // Authenticated requests still see real status codes AND F-15 strips Authorization upstream.
    let auth = base64::engine::general_purpose::STANDARD.encode(b"admin:audit-pass");
    let denied = tls_raw_from(
        server.address,
        Ipv4Addr::LOCALHOST,
        &cert,
        "audit.test",
        format!("GET /denied HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    assert_eq!(status_code(&denied), 403);

    let proxied = tls_raw_from(
        server.address,
        Ipv4Addr::LOCALHOST,
        &cert,
        "audit.test",
        format!("GET /app HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    assert_eq!(status_code(&proxied), 200);
    assert!(proxied.ends_with("proxied"));
    assert_eq!(
        saw_auth.load(Ordering::SeqCst),
        0,
        "Basic Auth header leaked to upstream proxy"
    );
    Ok(())
}

#[test]
fn f10_f11_raw_dot_segments_on_multi_route_original_and_read_only_websocket_blocked() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = accepted.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let server = Running::start(false, false, |scratch, addr, _, _| {
        let runtime_dir = scratch.path().join("runtime");
        fs::create_dir_all(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        let control_dir = scratch.path().join("control");
        fs::create_dir_all(&control_dir)?;
        fs::set_permissions(&control_dir, fs::Permissions::from_mode(0o700))?;
        let marker = control_dir.join("readonly");
        fs::write(&marker, "")?;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {runtime_dir:?}
}}
listener plain {addr}
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
}}
site audit.test {{
    origin "http://audit.test"
    read_only {marker:?}
    route /admin {{
        deny
    }}
    route / {{
        proxy app {{
            request_target original
            websocket true
        }}
    }}
}}
"#,
        ))
    })?;

    // F-10: /admin/../public on a multi-route ProxyTarget::Original site must be rejected (400)
    // before contacting upstream so upstream cannot disagree with Zubio's route normalization.
    let dot_resp = server.raw(
        b"GET /admin/../public HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&dot_resp),
        400,
        "raw dot segment was forwarded on multi-route original proxy: {dot_resp}"
    );

    // F-11: GET WebSocket upgrade MUST be blocked with 503 while read_only marker exists.
    let ws_resp = server.raw(
        b"GET /ws HTTP/1.1\r\nHost: audit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&ws_resp),
        503,
        "WebSocket upgrade bypassed read_only maintenance mode: {ws_resp}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "upstream was contacted despite F-10/F-11 blocks"
    );
    Ok(())
}

#[test]
fn f09_balancer_default_passive_fails_prevents_single_request_eviction() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            let n = calls_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            // Calls 0, 1 -> 500; Call 2 -> 200 (resets counter); Calls 3, 4, 5 -> 500 (evicts!)
            let resp = if n == 2 {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice()
            } else {
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".as_slice()
            };
            let _ = s.write_all(resp);
        }
    });

    let server = Running::start(false, false, |scratch, addr, _, _| {
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
listener plain {addr}
upstream m1 http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
balancer group {{
    member m1
    failure_statuses 500
    retry_seconds 60
}}
site audit.test {{
    origin "http://audit.test"
    route / {{
        proxy group
    }}
}}
"#,
            dir = scratch.path(),
        ))
    })?;

    let req = b"GET /test HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n";
    // First 2 failures must NOT evict the member (default passive_fails = 3).
    assert_eq!(status_code(&server.raw(req)?), 500);
    assert_eq!(status_code(&server.raw(req)?), 500);
    // Third request returns 200 OK and resets the consecutive failure counter!
    assert_eq!(status_code(&server.raw(req)?), 200);
    // Three consecutive 500s now evict the member -> 4th request gets 503.
    assert_eq!(status_code(&server.raw(req)?), 500);
    assert_eq!(status_code(&server.raw(req)?), 500);
    assert_eq!(status_code(&server.raw(req)?), 500);
    assert_eq!(status_code(&server.raw(req)?), 503);
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    Ok(())
}
