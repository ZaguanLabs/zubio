#![forbid(unsafe_code)]
mod common;

use std::{
    fs, io,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
struct Server {
    child: Child,
    scratch: common::Scratch,
    config: PathBuf,
    address: SocketAddr,
    plain: Option<SocketAddr>,
    http: TcpListener,
    fpm: TcpListener,
}
impl Server {
    fn new(tls: bool, duration: u32, ttl: u32) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let launch = common::process_lock();
        let reservation = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reservation.local_addr()?;
        let extra = if tls {
            Some(common::reserve_listener("127.0.0.1:0", &launch)?)
        } else {
            None
        };
        let plain = extra.as_ref().map(TcpListener::local_addr).transpose()?;
        let http = TcpListener::bind("127.0.0.1:0")?;
        let fpm = TcpListener::bind("127.0.0.1:0")?;
        http.set_nonblocking(true)?;
        fpm.set_nonblocking(true)?;
        scratch.write("public/data.txt", "healthy static data")?;
        scratch.write("app/index.php", "<?php /* inert fixture */")?;
        let mut certificate = String::new();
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
                    "/CN=one.test",
                    "-addext",
                    "subjectAltName=DNS:one.test,DNS:alias.test,DNS:other.test",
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
            assert!(status.success());
            certificate = format!(
                "    tls {{\n        certificate {:?}\n        key {:?}\n    }}\n",
                scratch.path().join("tls.pem"),
                scratch.path().join("tls.key")
            );
        }
        let extra_listener =
            plain.map_or_else(String::new, |address| format!("listener plain {address}\n"));
        let https_flag = if tls { " https" } else { "" };
        let config = scratch.write(
            "zubio.conf",
            &format!(
                r#"schema 1
runtime {{
    directory {directory:?}
    frontend_workers {workers}
}}
limits {{
    connections 32
    per_peer_connections 8
    handshakes 4
    active_requests 2
    per_peer_requests 2
    http2_streams_per_connection 2
    buffered_bytes 8388608
    header_timeout_seconds 1
    progress_timeout_seconds 2
    shutdown_timeout_seconds 1
    tarpit {{
        concurrency 2
        per_peer 1
        max_duration_seconds {duration}
        drip_interval_seconds 1
        reputation_ttl_seconds {ttl}
    }}
}}
listener main {address}{https_flag}
{extra_listener}
upstream http http {{
    authority "inert.test"
    tcp {http_address}
    pool {{
        connections 2
        idle_connections 2
        waiting_requests 2
    }}
}}
upstream fpm fastcgi {{
    tcp {fpm_address}
    pool {{
        reuse false
        idle_connections 0
        connections 2
        waiting_requests 2
    }}
}}
site one.test alias.test {{
    origin "{scheme}://one.test"
{certificate}    route / {{
        static {root:?}
    }}
    exact /trap {{
        tarpit
    }}
    exact /.env {{
        tarpit tag_peer
    }}
    route /.git {{
        tarpit tag_peer
    }}
    route /proxy {{
        proxy http
    }}
    route /php {{
        fastcgi fpm {{
            script {script:?}
            script_name "/index.php"
            request_buffering true
        }}
    }}
    exact /denied {{
        deny
    }}
}}
site other.test {{
    origin "{scheme}://other.test"
{certificate}    route / {{
        static {root:?}
    }}
}}
"#,
                directory = scratch.path(),
                workers = common::frontend_workers()?,
                http_address = http.local_addr()?,
                fpm_address = fpm.local_addr()?,
                root = scratch.path().join("public"),
                script = scratch.path().join("app/index.php"),
                scheme = if tls { "https" } else { "http" }
            ),
        )?;
        drop(reservation);
        drop(extra);
        let log = scratch.path().join("stderr");
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log)?)
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            scratch,
            config,
            address,
            plain,
            http,
            fpm,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "startup {status}: {:?}: {}",
                    zubio::config::load(&server.config).err(),
                    fs::read_to_string(&log)?
                )
                .into());
            }
            if zubioctl::control(&server.config, false).is_ok() {
                return Ok(server);
            }
            if Instant::now() >= deadline {
                return Err("fixture startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    async fn socket(&self, peer: u8) -> Result<tokio::net::TcpStream> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind((std::net::Ipv4Addr::new(127, 0, 0, peer), 0).into())?;
        Ok(socket.connect(self.address).await?)
    }
    async fn raw(&self, peer: u8, wire: &str) -> Result<String> {
        let mut socket = self.socket(peer).await?;
        socket.write_all(wire.as_bytes()).await?;
        response(&mut socket).await
    }
    async fn hold(&self, peer: u8, path: &str) -> Result<tokio::net::TcpStream> {
        let mut socket = self.socket(peer).await?;
        socket
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: one.test\r\n\r\n").as_bytes())
            .await?;
        assert!(head(&mut socket).await?.starts_with("HTTP/1.1 403 "));
        Ok(socket)
    }
    fn state(&self) -> Result<serde_json::Value> {
        Ok(zubioctl::control(&self.config, false)?)
    }
    async fn wait(&self, check: impl Fn(&serde_json::Value) -> bool) -> Result<serde_json::Value> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let state = self.state()?;
            if check(&state) {
                return Ok(state);
            }
            if Instant::now() >= deadline {
                return Err(format!("state did not settle: {state}").into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    fn no_backend(&self) -> Result {
        assert_eq!(
            self.http
                .accept()
                .err()
                .ok_or("unexpected HTTP backend connection")?
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            self.fpm
                .accept()
                .err()
                .ok_or("unexpected FPM backend connection")?
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let state = self.state()?;
        for key in [
            "upstream_connections",
            "spool_reserved_bytes",
            "spool_uploads_active",
            "blocking_tasks_active",
        ] {
            assert_eq!(state[key], 0, "{key}");
        }
        Ok(())
    }
    fn connector(&self) -> Result<tokio_rustls::TlsConnector> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&fs::read(
            self.scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
async fn head<T: AsyncRead + Unpin>(socket: &mut T) -> Result<String> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            if data.len() >= 32768 {
                return Err("oversized head".into());
            }
            let mut byte = [0];
            socket.read_exact(&mut byte).await?;
            data.push(byte[0]);
        }
        Ok(String::from_utf8(data)?)
    })
    .await?
}
async fn response<T: AsyncRead + Unpin>(socket: &mut T) -> Result<String> {
    let mut data = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(4),
        socket.take(65536).read_to_end(&mut data),
    )
    .await??;
    Ok(String::from_utf8(data)?)
}
fn request(method: &str, host: &str, path: &str, fields: &str) -> String {
    format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{fields}\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_caps_are_global_and_separate_from_ordinary_request_admission() -> Result {
    let server = Server::new(false, 5, 30)?;
    let first = server.hold(1, "/trap").await?;
    assert!(
        server
            .raw(1, &request("HEAD", "one.test", "/trap", ""))
            .await?
            .starts_with("HTTP/1.1 429 ")
    );
    let second = server.hold(2, "/trap").await?;
    assert!(
        server
            .raw(3, &request("GET", "one.test", "/trap", ""))
            .await?
            .starts_with("HTTP/1.1 429 ")
    );
    let state = server.state()?;
    assert_eq!(state["tarpit"]["active"], 2);
    assert_eq!(state["active_requests"], 0);
    assert!(
        state["tarpit"]["buffer_reserved_bytes"]
            .as_u64()
            .is_some_and(|v| v > 0)
    );
    let mut uploads = Vec::new();
    for peer in [1, 2] {
        let mut socket = server.socket(peer).await?;
        socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 1\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await?;
        assert!(head(&mut socket).await?.starts_with("HTTP/1.1 100 "));
        uploads.push(socket);
    }
    assert_eq!(server.state()?["active_requests"], 2);
    assert!(
        server
            .raw(3, &request("HEAD", "one.test", "/data.txt", ""))
            .await?
            .starts_with("HTTP/1.1 503 ")
    );
    drop(uploads);
    drop(first);
    drop(second);
    let state = server
        .wait(|s| s["connections"] == 0 && s["active_requests"] == 0 && s["tarpit"]["active"] == 0)
        .await?;
    assert_eq!(state["buffer_reserved_bytes"], 0);
    assert_eq!(state["tarpit"]["buffer_reserved_bytes"], 0);
    server.no_backend()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canary_tags_observed_peers_only_with_site_scope_and_no_upstream_contact() -> Result {
    let server = Server::new(false, 1, 30)?;
    assert!(
        server
            .raw(
                1,
                &request(
                    "HEAD",
                    "one.test",
                    "/.env",
                    "X-Forwarded-For: 127.0.0.2\r\n"
                )
            )
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    // Spoofed forwarding headers do not tag peer 2 or let peer 1 evade a tag.
    assert!(
        server
            .raw(2, &request("GET", "one.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    assert!(
        server
            .raw(1, &request("GET", "other.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    for path in ["/proxy/data", "/php/index.php"] {
        let wire = server
            .raw(
                1,
                &request("GET", "one.test", path, "X-Forwarded-For: 127.0.0.99\r\n"),
            )
            .await?;
        assert!(wire.starts_with("HTTP/1.1 403 "));
        assert!(wire.contains("<!-- -->"));
    }
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    assert_eq!(server.state()?["tarpit"]["reputation_entries"], 1);
    server.no_backend()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canary_ttl_expires_and_reload_drops_old_generation_reputation() -> Result {
    let server = Server::new(false, 1, 1)?;
    assert!(
        server
            .raw(1, &request("HEAD", "one.test", "/.git/config", ""))
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(
        server
            .raw(1, &request("GET", "one.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    assert!(
        server
            .raw(1, &request("HEAD", "one.test", "/.env", ""))
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    assert!(
        server
            .raw(1, &request("GET", "one.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    let state = server.state()?;
    assert_eq!(state["tarpit"]["reputation_entries"], 0);
    assert_eq!(state["tarpit"]["reputation_generation"], 2);
    server.no_backend()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodyless_drips_are_bounded_and_body_or_expect_requests_are_denied_without_drain() -> Result
{
    let server = Server::new(false, 2, 30)?;
    let text = fs::read_to_string(&server.config)?;
    fs::write(
        &server.config,
        text.replace(
            "exact /trap {",
            "exact /trap {\n        header set Cache-Control \"public,max-age=3600\"\n        header remove X-Content-Type-Options",
        ),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let started = Instant::now();
    let wire = server
        .raw(1, &request("GET", "one.test", "/trap", ""))
        .await?;
    assert!(wire.starts_with("HTTP/1.1 403 "));
    assert!(
        wire.to_ascii_lowercase()
            .contains("cache-control: no-store\r\n")
    );
    assert!(
        wire.to_ascii_lowercase()
            .contains("x-content-type-options: nosniff\r\n")
    );
    assert!(wire.matches("<!-- -->").count() <= 2);
    assert!(wire.contains("<!-- -->"));
    assert!(started.elapsed() >= Duration::from_millis(1800));
    assert!(started.elapsed() < Duration::from_secs(3));
    let started = Instant::now();
    let wire = server
        .raw(
            1,
            &request(
                "POST",
                "one.test",
                "/trap",
                "Content-Length: 100\r\nExpect: 100-continue\r\n",
            ),
        )
        .await?;
    assert!(wire.starts_with("HTTP/1.1 403 "));
    assert!(!wire.contains("100 Continue"));
    assert!(!wire.contains("<!-- -->"));
    assert!(started.elapsed() < Duration::from_secs(1));
    let wire = server
        .raw(
            1,
            &format!(
                "{}{}",
                request("HEAD", "one.test", "/trap", ""),
                request("GET", "one.test", "/data.txt", "")
            ),
        )
        .await?;
    assert_eq!(wire.matches("HTTP/1.1 ").count(), 1);
    assert!(!wire.contains("healthy static data"));
    server.no_backend()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_framing_and_plaintext_tls_mismatch_cannot_tag_a_peer() -> Result {
    let server = Server::new(false, 1, 30)?;
    for fields in [
        "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n",
        "Host: other.test\r\n",
        "Content-Length: +1\r\n",
    ] {
        let wire = server
            .raw(1, &request("GET", "one.test", "/.env", fields))
            .await?;
        assert!(wire.starts_with("HTTP/1.1 400 "));
    }
    assert_eq!(server.state()?["tarpit"]["canary_hits"], 0);
    assert!(
        server
            .raw(1, &request("GET", "one.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    let text = fs::read_to_string(&server.config)?;
    fs::write(
        &server.config,
        text.replace(
            "tarpit tag_peer",
            "access {\n            allow\n        }\n        tarpit tag_peer",
        ),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    assert!(
        server
            .raw(1, &request("HEAD", "one.test", "/.env", ""))
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    assert_eq!(server.state()?["tarpit"]["canary_hits"], 0);
    assert!(
        server
            .raw(1, &request("GET", "one.test", "/data.txt", ""))
            .await?
            .contains("healthy static data")
    );
    fs::write(
        &server.config,
        text.replace("concurrency 2", "concurrency 3"),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], false);
    assert_eq!(server.state()?["generation"], 2);
    let secure = Server::new(true, 1, 30)?;
    let mut plain =
        tokio::net::TcpStream::connect(secure.plain.ok_or("missing plaintext listener")?).await?;
    plain
        .write_all(request("HEAD", "one.test", "/.env", "").as_bytes())
        .await?;
    assert!(response(&mut plain).await?.starts_with("HTTP/1.1 421 "));
    assert_eq!(secure.state()?["tarpit"]["canary_hits"], 0);
    secure.no_backend()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_and_shutdown_cancel_tarpits_without_waiting_for_their_duration() -> Result {
    let mut server = Server::new(false, 60, 30)?;
    let mut first = server.hold(1, "/trap").await?;
    let started = Instant::now();
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    response(&mut first).await?;
    assert!(started.elapsed() < Duration::from_secs(1));
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    let mut second = server.hold(1, "/trap").await?;
    let started = Instant::now();
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&server.child),
        rustix::process::Signal::TERM,
    )?;
    response(&mut second).await?;
    while server.child.try_wait()?.is_none() {
        if started.elapsed() > Duration::from_secs(2) {
            return Err("tarpit shutdown did not finish".into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(server.child.wait()?.success());
    assert!(!server.scratch.path().join("control.sock").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_tarpit_reset_returns_quotas_and_a_healthy_stream_continues() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::new(true, 60, 30)?;
    let io = server
        .connector()?
        .connect(ServerName::try_from("one.test")?, server.socket(1).await?)
        .await?;
    let (mut client, connection) = h2::client::handshake(io).await?;
    let driver = tokio::spawn(connection);
    let (response, mut reset) = client.send_request(
        http::Request::builder()
            .uri("https://one.test/trap")
            .body(())?,
        true,
    )?;
    let mut response = tokio::time::timeout(Duration::from_secs(2), response).await??;
    assert_eq!(response.status(), 403);
    assert_eq!(
        response.body_mut().data().await.ok_or("missing drip")??,
        bytes::Bytes::from_static(b"<!-- -->")
    );
    assert_eq!(server.state()?["active_requests"], 0);
    let (healthy, _) = client.send_request(
        http::Request::builder()
            .uri("https://one.test/data.txt")
            .body(())?,
        true,
    )?;
    let mut healthy = tokio::time::timeout(Duration::from_secs(2), healthy).await??;
    assert_eq!(healthy.status(), 200);
    assert_eq!(
        healthy
            .body_mut()
            .data()
            .await
            .ok_or("missing healthy response")??,
        bytes::Bytes::from_static(b"healthy static data")
    );
    reset.send_reset(h2::Reason::CANCEL);
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    server.no_backend()?;
    driver.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_stalled_flow_control_obeys_tarpit_absolute_deadline_and_body_uploads_are_not_accepted()
-> Result {
    use rustls::pki_types::ServerName;
    let server = Server::new(true, 1, 30)?;
    let io = server
        .connector()?
        .connect(ServerName::try_from("one.test")?, server.socket(1).await?)
        .await?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, bytes::Bytes>(io)
        .await?;
    let driver = tokio::spawn(connection);
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://one.test/trap")
            .body(())?,
        true,
    )?;
    let started = Instant::now();
    let mut response = tokio::time::timeout(Duration::from_secs(2), response).await??;
    assert_eq!(response.status(), 403);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), response.body_mut().data())
            .await?
            .ok_or("missing deadline reset")?
            .is_err()
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    let (response, _upload) = client.send_request(
        http::Request::builder()
            .method("POST")
            .uri("https://one.test/trap")
            .header("content-length", "100")
            .header("expect", "100-continue")
            .body(())?,
        false,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(1), response).await??;
    assert_eq!(response.status(), 403);
    assert!(response.body().is_end_stream());
    server.wait(|s| s["tarpit"]["active"] == 0).await?;
    server.no_backend()?;
    driver.abort();
    Ok(())
}
