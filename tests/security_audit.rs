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
        let extra = extra_res
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;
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
                    "subjectAltName=DNS:audit.test,DNS:other.test,DNS:wild.test,DNS:*.wild.test,DNS:a.b.wild.test",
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
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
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
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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

    let resp =
        server.raw(b"GET /page.md HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(status_code(&resp), 200, "{resp}");
    let lower = resp.to_ascii_lowercase();
    assert!(
        !lower.contains("javascript:"),
        "javascript scheme leaked: {resp}"
    );
    assert!(
        !lower.contains("data:text/html"),
        "data scheme leaked: {resp}"
    );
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
    let plain =
        server.raw(b"GET /plain.txt HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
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
    assert_eq!(
        status_code(&two_hop),
        403,
        "2-hop private proxy bypassed Require local: {two_hop}"
    );

    // Direct loopback without XFF still passes Require local.
    let direct =
        server.raw(b"GET /local.txt HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        status_code(&direct),
        200,
        "direct local access broken: {direct}"
    );

    // F-07: Client 198.51.100.10 hits tarpit canary /.env behind trusted proxy 127.0.0.1.
    let canary = server.raw(
        b"GET /.env HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&canary), 403);

    // Same client 198.51.100.10 is now diverted to tarpit (403) on /ok.txt.
    let diverted = server.raw(
        b"GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&diverted),
        403,
        "tagged client was not diverted: {diverted}"
    );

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
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied",
            );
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
        assert_eq!(
            status_code(&resp),
            401,
            "pre-auth oracle leaked on {req:?}: {resp}"
        );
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
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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
    let dot_resp = server
        .raw(b"GET /admin/../public HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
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

fn spawn_minimal_fastcgi(
    accepted: Arc<AtomicUsize>,
    seen_scripts: Arc<std::sync::Mutex<Vec<String>>>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = listener.accept() {
            accepted.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_id = 1u16;
            let mut params_raw = Vec::new();
            loop {
                let mut hdr = [0u8; 8];
                if s.read_exact(&mut hdr).is_err() {
                    break;
                }
                let ty = hdr[1];
                req_id = u16::from_be_bytes([hdr[2], hdr[3]]);
                let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
                let pad = hdr[6] as usize;
                let mut body = vec![0u8; len + pad];
                if s.read_exact(&mut body).is_err() {
                    break;
                }
                if ty == 4 && len > 0 {
                    params_raw.extend_from_slice(&body[..len]);
                }
                if ty == 5 && len == 0 {
                    break;
                }
            }
            // Parse SCRIPT_NAME out of FCGI_PARAMS for verification.
            let mut i = 0usize;
            while i < params_raw.len() {
                let Some((nlen, adv)) = fcgi_len(&params_raw[i..]) else {
                    break;
                };
                i += adv;
                let Some((vlen, adv)) = fcgi_len(&params_raw[i..]) else {
                    break;
                };
                i += adv;
                if i + nlen + vlen > params_raw.len() {
                    break;
                }
                let k = &params_raw[i..i + nlen];
                let v = &params_raw[i + nlen..i + nlen + vlen];
                i += nlen + vlen;
                if k == b"SCRIPT_NAME" {
                    seen_scripts
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(String::from_utf8_lossy(v).into_owned());
                }
            }
            let payload =
                b"Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
            let mut out = Vec::new();
            let [id_hi, id_lo] = req_id.to_be_bytes();
            let [len_hi, len_lo] = (payload.len() as u16).to_be_bytes();
            out.extend_from_slice(&[1, 6, id_hi, id_lo, len_hi, len_lo, 0, 0]);
            out.extend_from_slice(payload);
            out.extend_from_slice(&[1, 6, id_hi, id_lo, 0, 0, 0, 0]);
            out.extend_from_slice(&[1, 3, id_hi, id_lo, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let _ = s.write_all(&out);
        }
    });
    Ok(addr)
}

fn fcgi_len(slice: &[u8]) -> Option<(usize, usize)> {
    let first = *slice.first()?;
    if first & 0x80 == 0 {
        Some((usize::from(first), 1))
    } else if slice.len() >= 4 {
        let val = u32::from_be_bytes([first & 0x7f, slice[1], slice[2], slice[3]]);
        Some((val as usize, 4))
    } else {
        None
    }
}

#[test]
fn r01_client_ip_untrusted_private_and_loopback_hops_cannot_bypass_acl_proxy_or_tarpit() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let seen_xff = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_bg = seen_xff.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("x-forwarded-for")
                {
                    seen_bg
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(v.trim().to_owned());
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let server = Running::start(false, false, |scratch, addr, _, _| {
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
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
}}
site audit.test {{
    origin "http://audit.test"
    client_ip x-forwarded-for 127.0.0.0/8
    route /admin {{
        access {{
            allow 127.0.0.1/32
        }}
        proxy app
    }}
    route /no-lan {{
        access {{
            deny 10.0.0.0/8
        }}
        proxy app
    }}
    exact /.env {{
        tarpit tag_peer
    }}
    route / {{
        proxy app
    }}
}}
site strict.test {{
    origin "http://strict.test"
    client_ip x-forwarded-for 127.0.0.1/32
    access {{
        allow 127.0.0.1/32
    }}
    route / {{
        proxy app
    }}
}}
"#,
            dir = scratch.path(),
        ))
    })?;

    // Untrusted LAN client behind loopback proxy MUST NOT bypass allow 127.0.0.1/32 or deny 10.0.0.0/8.
    let admin_lan = server.raw(
        b"GET /admin HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.99\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&admin_lan),
        403,
        "LAN client bypassed allow 127.0.0.1/32: {admin_lan}"
    );

    let denied_lan = server.raw(
        b"GET /no-lan HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.99\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&denied_lan),
        403,
        "LAN client bypassed deny 10.0.0.0/8: {denied_lan}"
    );

    // Untrusted loopback hop (127.0.0.2) behind a /32 loopback proxy MUST NOT inherit 127.0.0.1/32.
    let strict_lb = server.raw(
        b"GET / HTTP/1.1\r\nHost: strict.test\r\nX-Forwarded-For: 127.0.0.2\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&strict_lb),
        403,
        "untrusted loopback hop bypassed /32 allow: {strict_lb}"
    );

    // Public route forwards the actual LAN client IP upstream, NEVER 127.0.0.1.
    let ok_lan = server.raw(
        b"GET /public HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.99\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&ok_lan), 200, "{ok_lan}");
    {
        let recorded = seen_xff.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(recorded.as_slice(), ["10.0.0.99"]);
    }

    // Untrusted LAN client hitting canary /.env gets tagged & diverted without affecting other LAN peers.
    let canary = server.raw(
        b"GET /.env HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.88\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(status_code(&canary), 403);
    let diverted = server.raw(
        b"GET /public HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.88\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&diverted),
        403,
        "tagged LAN peer evaded tarpit: {diverted}"
    );
    let other_lan = server.raw(
        b"GET /public HTTP/1.1\r\nHost: audit.test\r\nX-Forwarded-For: 10.0.0.89\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&other_lan),
        200,
        "tarpit affected unrelated LAN peer: {other_lan}"
    );
    Ok(())
}

#[test]
fn r02_verbatim_proxy_rejects_encoded_dots_protected_precollapse_and_readonly_single_route()
-> Result {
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
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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
site multi.test {{
    origin "http://multi.test"
    route /admin {{
        deny
    }}
    route / {{
        proxy app {{
            request_target original
        }}
    }}
}}
site single.test {{
    origin "http://single.test"
    route / {{
        proxy app {{
            request_target original
        }}
    }}
}}
site ro.test {{
    origin "http://ro.test"
    read_only {marker:?} {{
        exempt_paths "/exempt"
    }}
    route / {{
        proxy app {{
            request_target original
        }}
    }}
}}
"#,
        ))
    })?;

    // Encoded dot segments on multi-route and single-route original proxies MUST be rejected.
    for (host, path) in [
        ("multi.test", "/admin/%2e%2e/public"),
        ("multi.test", "/admin/.%2e/public"),
        ("multi.test", "/admin/%2e./public"),
        ("multi.test", "/public/%2e/item"),
        ("single.test", "/%61pi/%2e%2e/public"),
        ("single.test", "/.env/../public"),
        ("single.test", "/%2eenv/../public"),
        ("single.test", "/wp-config.php/../public"),
    ] {
        let resp = server.raw(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )?;
        assert_eq!(
            status_code(&resp),
            400,
            "path {path} on {host} was not rejected: {resp}"
        );
    }

    // Single-route original proxy with read_only MUST reject dot-segment smuggling toward exempt paths.
    let ro_resp = server.raw(
        b"POST /mutating/../exempt HTTP/1.1\r\nHost: ro.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&ro_resp),
        400,
        "read_only single-route bypassed: {ro_resp}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "upstream was contacted on rejected paths"
    );

    // Plain unguarded literal dot segment on single-route original proxy still passes.
    let plain_ok = server
        .raw(b"GET /%61pi/../public HTTP/1.1\r\nHost: single.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        status_code(&plain_ok),
        200,
        "plain single-route original broke: {plain_ok}"
    );
    Ok(())
}

#[test]
fn r03_fastcgi_if_missing_rewrites_enforce_url_access_and_route_ownership() -> Result {
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen_scripts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let fcgi_addr = spawn_minimal_fastcgi(accepted.clone(), seen_scripts.clone())?;

    let server = Running::start(false, false, |scratch, addr, _, _| {
        let docroot = scratch.path().join("www");
        fs::create_dir_all(&docroot)?;
        scratch.write("www/index.php", "<?php echo 'index';")?;
        scratch.write("www/restricted.php", "<?php echo 'restricted';")?;
        scratch.write("www/denied.php", "<?php echo 'denied';")?;
        scratch.write("www/public.php", "<?php echo 'public';")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
listener plain {addr}
upstream php fastcgi {{
    tcp {fcgi_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site php.test {{
    origin "http://php.test"
    client_ip x-forwarded-for 127.0.0.0/8
    url_access /restricted.php local
    url_access /index.php local
    exact /denied.php {{
        deny
    }}
    route / {{
        fastcgi php {{
            document_root {docroot:?}
            script {index:?}
            script_name "/index.php"
            request_buffering true
            response_buffering {{
                memory_bytes 65536
                max_bytes 1048576
                timeout_seconds 5
            }}
            approved_scripts "/index.php" "/restricted.php" "/denied.php" "/public.php"
            rewrite "/go/{{seg}}" "/restricted.php" {{
                if_missing true
                query "item" "$1"
            }}
            rewrite "/hidden/{{seg}}" "/denied.php" {{
                if_missing true
                query "item" "$1"
            }}
            rewrite "/open/{{seg}}" "/public.php" {{
                if_missing true
                query "item" "$1"
            }}
            static_fallback {{
                index "index.php"
            }}
        }}
    }}
}}
"#,
            dir = scratch.path(),
            index = docroot.join("index.php"),
        ))
    })?;

    // Remote client hitting if_missing rewrite to url_access-local script MUST get 403 without hitting PHP.
    let remote_restricted = server.raw(
        b"GET /go/secret HTTP/1.1\r\nHost: php.test\r\nX-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&remote_restricted),
        403,
        "if_missing bypassed url_access: {remote_restricted}"
    );

    // Even local client hitting if_missing rewrite to a route-denied script MUST get 403.
    let route_denied =
        server.raw(b"GET /hidden/item HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        status_code(&route_denied),
        403,
        "if_missing bypassed route deny: {route_denied}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "PHP backend contacted on forbidden if_missing rewrites"
    );

    // Remote client hitting if_missing rewrite to public.php STILL succeeds even though default /index.php is local-only.
    let public_rw = server.raw(
        b"GET /open/hello HTTP/1.1\r\nHost: php.test\r\nX-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&public_rw),
        200,
        "public if_missing rewrite failed: {public_rw}"
    );
    assert_eq!(
        seen_scripts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_slice(),
        ["/public.php"]
    );
    Ok(())
}

#[tokio::test]
async fn r04_query_guards_block_encoded_valueless_php_keys_and_defer_behind_auth() -> Result {
    use base64::Engine;
    let server = Running::start(true, false, |scratch, addr, _, tls| {
        let runtime_dir = scratch.path().join("runtime");
        fs::create_dir_all(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        scratch.write("public/index.html", "root-ok")?;
        scratch.write("public/sub/index.html", "sub-ok")?;
        let hash = bcrypt::hash_with_salt(b"audit-pass", 4, [5; 16])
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
site audit.test {{
    origin "https://audit.test"
    basic_auth {{
        realm "Audit"
        user_file {auth_file:?}
    }}
    query_guard 403 "/" "dns"
    query_guard 403 "/" "my_param"
    query_guard 403 "/sub" "action"
{tls}    route / {{
        static {root:?} {{
            index "index.html"
        }}
    }}
}}
"#,
            root = scratch.path().join("public"),
        ))
    })?;

    let cert = server.scratch.path().join("tls.pem");
    // Unauthenticated probe against query_guard MUST return 401 (no pre-auth oracle).
    let unauth = tls_raw_from(
        server.address,
        Ipv4Addr::LOCALHOST,
        &cert,
        "audit.test",
        b"GET /?dns=1 HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(
        status_code(&unauth),
        401,
        "query_guard leaked pre-auth 403: {unauth}"
    );

    let auth = base64::engine::general_purpose::STANDARD.encode(b"admin:audit-pass");
    for blocked in [
        "/?%64ns=example.com",
        "/?dns",
        "/?+dns=1",
        "/?%20dns=1",
        "/?dns[]=1",
        "/?dns[k]=1",
        "/?my.param=1",
        "/?my%20param=1",
        "/?my[param=1",
        "/sub/?action=1",
        "/sub?%61ction=1",
    ] {
        let resp = tls_raw_from(
            server.address,
            Ipv4Addr::LOCALHOST,
            &cert,
            "audit.test",
            format!("GET {blocked} HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
        assert_eq!(
            status_code(&resp),
            403,
            "query_guard bypassed by {blocked}: {resp}"
        );
    }

    let allowed = tls_raw_from(
        server.address,
        Ipv4Addr::LOCALHOST,
        &cert,
        "audit.test",
        format!("GET /?safe=1 HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    assert_eq!(
        status_code(&allowed),
        200,
        "legitimate query blocked: {allowed}"
    );
    Ok(())
}

#[tokio::test]
async fn r05_tls_sni_policy_selection_uses_rfc6125_single_label_wildcard() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let server = Running::start(true, false, |scratch, addr, _, _| {
        scratch.write("wild/index.html", "wild-site")?;
        scratch.write("strict/index.html", "strict-site")?;
        let cert = scratch.path().join("tls.pem");
        let key = scratch.path().join("tls.key");
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
listener secure {addr} https
site "wild.test" "*.wild.test" {{
    origin "https://wild.test"
    tls {{
        certificate {cert:?}
        key {key:?}
        http_protocols http1
        crypto {{
            versions tls12_tls13
        }}
    }}
    route / {{
        static {wild:?} {{
            index "index.html"
        }}
    }}
}}
site "a.b.wild.test" {{
    origin "https://a.b.wild.test"
    tls {{
        certificate {cert:?}
        key {key:?}
        http_protocols http2_http1
        crypto {{
            versions tls13
        }}
    }}
    route / {{
        static {strict:?} {{
            index "index.html"
        }}
    }}
}}
"#,
            dir = scratch.path(),
            wild = scratch.path().join("wild"),
            strict = scratch.path().join("strict"),
        ))
    })?;

    let cert_path = server.scratch.path().join("tls.pem");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(&cert_path)?)?)?;

    // A TLS 1.2-only client requesting SNI `a.b.wild.test` MUST be rejected by Site 1's
    // TLS 1.3-only policy (never downgraded by Site 0's `*.wild.test` multi-label match).
    let tls12_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(server.address).await?;
    let tls12_res = tokio_rustls::TlsConnector::from(Arc::new(tls12_cfg))
        .connect(ServerName::try_from("a.b.wild.test".to_owned())?, tcp)
        .await;
    assert!(
        tls12_res.is_err(),
        "TLS 1.2 handshake unexpectedly succeeded against TLS 1.3-only a.b.wild.test"
    );

    // A TLS 1.3 client to `a.b.wild.test` succeeds and negotiates Site 1's `h2` ALPN policy.
    let mut tls13_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls13_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(server.address).await?;
    let tls13 = tokio_rustls::TlsConnector::from(Arc::new(tls13_cfg))
        .connect(ServerName::try_from("a.b.wild.test".to_owned())?, tcp)
        .await?;
    assert_eq!(
        tls13.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "a.b.wild.test did not receive Site 1's ALPN policy"
    );
    Ok(())
}

#[test]
fn r06_owns_resource_enforces_method_restricted_deny_routes_and_allows_method_static_indexes()
-> Result {
    let server = Running::start(false, false, |scratch, addr, _, _| {
        scratch.write("public/index.html", "secret-index")?;
        scratch.write("public/dir/index.html", "allowed-dir-index")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
listener plain {addr}
site audit.test {{
    origin "http://audit.test"
    exact /index.html {{
        methods GET HEAD
        deny
    }}
    route /dir {{
        methods GET HEAD
        static {root:?} {{
            index "index.html"
        }}
    }}
    route / {{
        static {root:?} {{
            index "index.html"
        }}
    }}
}}
"#,
            dir = scratch.path(),
            root = scratch.path().join("public"),
        ))
    })?;

    // Implicit directory index `/` -> `/index.html` MUST respect `exact /index.html { methods GET HEAD; deny }`.
    let denied_index =
        server.raw(b"GET / HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        status_code(&denied_index),
        403,
        "method-restricted deny on /index.html was bypassed via /: {denied_index}"
    );

    // Static route with explicit `methods GET HEAD` MUST still pass its own owns_resource check on `/dir/`.
    let ok_dir =
        server.raw(b"GET /dir/ HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        status_code(&ok_dir),
        200,
        "method-restricted static route failed own index check: {ok_dir}"
    );
    assert!(ok_dir.ends_with("allowed-dir-index"));
    Ok(())
}

#[tokio::test]
async fn r07_r09_cancelled_auth_keeps_peer_guard_and_per_peer_spool_prevents_single_ip_starvation()
-> Result {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // R-07: Cancelled TCP request mid-bcrypt keeps peer entry & auth_in_flight=1 until bcrypt finishes.
    let auth_server = Running::start(true, false, |scratch, addr, _, tls| {
        let runtime_dir = scratch.path().join("runtime");
        fs::create_dir_all(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        scratch.write("public/ok.txt", "auth-ok")?;
        // Cost 12 (~250ms) gives a reliable window to disconnect and reconnect while bcrypt is in-flight.
        let hash = bcrypt::hash_with_salt(b"real-pass", 12, [3; 16])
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
    blocking_tasks 4
}}
listener secure {addr} https
site audit.test {{
    origin "https://audit.test"
    basic_auth {{
        realm "Audit"
        user_file {auth_file:?}
    }}
{tls}    route / {{
        static {root:?}
    }}
}}
"#,
            root = scratch.path().join("public"),
        ))
    })?;

    let cert = auth_server.scratch.path().join("tls.pem");
    let bad_auth = base64::engine::general_purpose::STANDARD.encode(b"admin:wrong-pass");
    let sock = tokio::net::TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0))?;
    let tcp = sock.connect(auth_server.address).await?;
    let mut tls = tls_connector(&cert)?
        .connect(
            rustls::pki_types::ServerName::try_from("audit.test".to_owned())?,
            tcp,
        )
        .await?;
    tls.write_all(
        format!(
            "GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {bad_auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    tls.flush().await?;
    // Wait until server enters bcrypt (authentication_tasks_active == 1), then immediately abort TCP!
    let deadline = Instant::now() + Duration::from_secs(2);
    while zubioctl::control(&auth_server.config, false)?["authentication_tasks_active"] != 1 {
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(tls);
    // Immediately reconnect from the SAME IP (127.0.0.2) while bcrypt is still executing.
    // Must receive 429 Too Many Requests because Peer was not evicted and auth_in_flight is still 1.
    let second = tls_raw_from(
        auth_server.address,
        Ipv4Addr::new(127, 0, 0, 2),
        &cert,
        "audit.test",
        format!(
            "GET /ok.txt HTTP/1.1\r\nHost: audit.test\r\nAuthorization: Basic {bad_auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    assert_eq!(
        status_code(&second),
        429,
        "cancelled auth cleared peer guard early: {second}"
    );
    drop(auth_server);

    // R-09: Single IP cannot exhaust global spool_uploads=8 (per-peer cap = 2).
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fcgi_addr = spawn_minimal_fastcgi(accepted, seen)?;
    let spool_server = Running::start(false, false, |scratch, addr, _, _| {
        let docroot = scratch.path().join("www");
        fs::create_dir_all(&docroot)?;
        scratch.write("www/index.php", "<?php echo 'ok';")?;
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
}}
limits {{
    spool_uploads 8
    spool_file_bytes 4096
    spool_bytes 32768
}}
listener plain {addr}
upstream php fastcgi {{
    tcp {fcgi_addr}
    pool {{
        reuse false
        idle_connections 0
    }}
}}
site php.test {{
    origin "http://php.test"
    route / {{
        fastcgi php {{
            document_root {docroot:?}
            script {index:?}
            script_name "/index.php"
            request_buffering true
        }}
    }}
}}
"#,
            dir = scratch.path(),
            index = docroot.join("index.php"),
        ))
    })?;

    // Peer 127.0.0.2 opens 2 slow chunked uploads (hitting its per-peer cap of 2 out of 8).
    let mut held = Vec::new();
    for _ in 0..2 {
        let sock = tokio::net::TcpSocket::new_v4()?;
        sock.bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0))?;
        let mut s = sock.connect(spool_server.address).await?;
        s.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n").await?;
        held.push(s);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while zubioctl::control(&spool_server.config, false)?["spool_uploads_active"] != 2 {
        assert!(
            Instant::now() < deadline,
            "two held spool uploads did not activate"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Peer 127.0.0.2's 3rd simultaneous upload MUST be rejected with 503 (per-peer spool cap).
    let sock = tokio::net::TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0))?;
    let mut third = sock.connect(spool_server.address).await?;
    third.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest").await?;
    let mut third_resp = String::new();
    third.read_to_string(&mut third_resp).await?;
    assert_eq!(
        status_code(&third_resp),
        503,
        "single peer bypassed per-peer spool upload cap: {third_resp}"
    );

    // Peer 127.0.0.3 MUST still succeed with 200 OK using the remaining 6 global spool slots!
    let sock = tokio::net::TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 3).into(), 0))?;
    let mut other = sock.connect(spool_server.address).await?;
    other.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood").await?;
    let mut other_resp = String::new();
    other.read_to_string(&mut other_resp).await?;
    assert_eq!(
        status_code(&other_resp),
        200,
        "healthy peer starved by single attacker IP: {other_resp}"
    );
    drop(held);
    Ok(())
}

#[test]
fn d01_bare_lf_in_http1_head_rejected_while_body_lf_allowed() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let server = Running::start(false, false, |scratch, addr, _, _| {
        Ok(format!(
            r#"schema 1
runtime {{
    directory {dir:?}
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

    for bad in [
        b"GET / HTTP/1.1\nHost: audit.test\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: audit.test\nX-Smuggle: 1\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\n".as_slice(),
    ] {
        let resp = server.raw(bad)?;
        assert_eq!(status_code(&resp), 400, "bare LF was not rejected: {resp}");
    }

    // Bare LF inside request body after CRLF CRLF must remain valid.
    let ok = server.raw(
        b"POST /body HTTP/1.1\r\nHost: audit.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\na\nb\nc\nd",
    )?;
    assert_eq!(status_code(&ok), 200, "body LF wrongly rejected: {ok}");
    Ok(())
}

#[test]
fn d02_r13_proxy_rejects_chunked_get_and_never_pools_http10_or_close_delimited() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_addr = backend.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = accepted.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = backend.accept() {
            let n = accepted_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = if n < 2 {
                // HTTP/1.0 with Keep-Alive must never be pooled.
                b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok"
                    .as_slice()
            } else {
                // Close-delimited HTTP/1.1 (no Content-Length / no Transfer-Encoding) must never be pooled.
                b"HTTP/1.1 200 OK\r\n\r\nok".as_slice()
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
upstream app http {{
    authority "app.test"
    tcp {backend_addr}
    pool {{
        reuse true
        idle_connections 4
    }}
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

    // Chunked GET must be rejected (400) before contacting upstream (Hyper would silently drop body).
    let chunked_get = server.raw(
        b"GET /test HTTP/1.1\r\nHost: audit.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n0\r\n\r\n",
    )?;
    assert_eq!(
        status_code(&chunked_get),
        400,
        "chunked GET was not rejected: {chunked_get}"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // Two requests against HTTP/1.0 keep-alive backend must open 2 distinct TCP connections.
    let r1 = server.raw(b"GET /1 HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    let r2 = server.raw(b"GET /2 HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(status_code(&r1), 200);
    assert_eq!(status_code(&r2), 200);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "HTTP/1.0 connection was wrongly pooled"
    );

    // Two requests against close-delimited HTTP/1.1 backend must both succeed on fresh connections.
    let r3 = server.raw(b"GET /3 HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    let r4 = server.raw(b"GET /4 HTTP/1.1\r\nHost: audit.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(status_code(&r3), 200);
    assert_eq!(status_code(&r4), 200);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        4,
        "close-delimited HTTP/1.1 connection was wrongly pooled"
    );
    Ok(())
}

#[test]
fn r11_r17_d04_error_doc_validation_schema_auth_root_and_symlinked_control_socket() -> Result {
    // R-11: error_document must reject script sources (.php) and protected files (.env).
    for bad_path in ["/404.php", "/.env"] {
        let conf = format!(
            "schema 1\nruntime {{ directory \"/run/zubio\" }}\nlistener http 127.0.0.1:18080\n\
             site a.test {{\n    origin \"http://a.test\"\n    error_document 404 {bad_path:?}\n    \
             route / {{ static \"/srv/www\" }}\n}}\n"
        );
        let err = zubio::config::parse(std::path::Path::new("err.conf"), &conf)
            .err()
            .ok_or("expected E_ERROR_DOCUMENT")?;
        assert!(
            err.iter().any(|d| d.code == "E_ERROR_DOCUMENT"),
            "missing E_ERROR_DOCUMENT for {bad_path}: {err:?}"
        );
    }

    // R-17: --schema-only validation rejects basic_auth.user_file inside Handler::Static root.
    let auth_inside_static = r#"
schema 1
runtime { directory "/run/zubio" }
listener https 127.0.0.1:18443 https
site a.test {
    origin "https://a.test"
    tls {
        certificate "/etc/zubio/cert.pem"
        key "/etc/zubio/key.pem"
    }
    basic_auth {
        realm "Private"
        user_file "/srv/www/users.htpasswd"
    }
    route / {
        static "/srv/www"
    }
}
"#;
    let err = zubio::config::parse(std::path::Path::new("auth.conf"), auth_inside_static)
        .err()
        .ok_or("expected E_SECRET_ROOT")?;
    assert!(
        err.iter().any(|d| d.code == "E_SECRET_ROOT"),
        "missing E_SECRET_ROOT in schema validation: {err:?}"
    );

    // D-04: zubioctl::control must reject a symlinked control.sock.
    let scratch = common::Scratch::new()?;
    let rt = scratch.path().join("run");
    fs::create_dir_all(&rt)?;
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o700))?;
    let decoy = scratch.path().join("decoy.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&decoy)?;
    std::os::unix::fs::symlink(&decoy, rt.join("control.sock"))?;
    let conf = scratch.write(
        "zubio.conf",
        &format!(
            "schema 1\nruntime {{\n    directory {rt:?}\n}}\nlistener plain 127.0.0.1:18089\n\
             site a.test {{\n    origin \"http://a.test\"\n    route / {{\n        deny\n    }}\n}}\n"
        ),
    )?;
    let err = zubioctl::control(&conf, false)
        .err()
        .ok_or("symlinked control.sock should fail")?;
    assert!(
        err.to_string().contains("non-symlink"),
        "unexpected error for symlinked control socket: {err}"
    );
    Ok(())
}
