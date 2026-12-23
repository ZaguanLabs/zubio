#![forbid(unsafe_code)]

mod common;
#[path = "runtime_protocols/mod.rs"]
mod protocol_runtime;
mod runtime_auth_duplicates;
mod runtime_local_access;
mod runtime_mount;
mod runtime_read_only;
#[path = "runtime_sessions/mod.rs"]
mod session_runtime;
#[path = "common/tls_resumption.rs"]
mod tls_resumption;

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Server {
    child: Child,
    scratch: common::Scratch,
    config: PathBuf,
    address: SocketAddr,
    plaintext_address: Option<SocketAddr>,
    text: String,
    log: PathBuf,
}
impl Server {
    fn new(tls: bool, limits: &str) -> Result<Self> {
        Self::new_bind(tls, limits, "127.0.0.1:0")
    }
    fn new_bind(tls: bool, limits: &str, bind: &str) -> Result<Self> {
        Self::new_options(tls, limits, bind, false)
    }
    fn new_options(tls: bool, limits: &str, bind: &str, plaintext: bool) -> Result<Self> {
        Self::configured(tls, limits, bind, plaintext, |text| text)
    }
    fn configured(
        tls: bool,
        limits: &str,
        bind: &str,
        plaintext: bool,
        transform: impl FnOnce(String) -> String,
    ) -> Result<Self> {
        Self::configured_certificate(
            tls,
            limits,
            bind,
            plaintext,
            "subjectAltName=DNS:one.test,DNS:alias.test,DNS:two.test",
            transform,
        )
    }
    fn configured_certificate(
        tls: bool,
        limits: &str,
        bind: &str,
        plaintext: bool,
        certificate_names: &str,
        transform: impl FnOnce(String) -> String,
    ) -> Result<Self> {
        let scratch = common::Scratch::new()?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener(bind, &launch)?;
        let address = reserved.local_addr()?;
        let extra = if plaintext {
            Some(common::reserve_listener("127.0.0.1:0", &launch)?)
        } else {
            None
        };
        let plaintext_address = extra.as_ref().map(TcpListener::local_addr).transpose()?;
        let extra_listener = plaintext_address.map_or_else(String::new, |address| {
            format!("listener plaintext {address}\n")
        });
        let root = scratch.path().join("public");
        fs::create_dir(&root)?;
        scratch.write("public/index.html", "hello from static")?;
        scratch.write("public/folder/index.html", "directory index")?;
        scratch.write("public/data.txt", "0123456789")?;
        scratch.write("public/index.php", "private PHP source")?;
        scratch.write("public/.env", "private environment")?;
        scratch.write("public/settings.conf", "private settings")?;
        scratch.write("public/.well-known/acme-challenge/token", "challenge")?;
        scratch.write("private.txt", "outside document root")?;
        std::os::unix::fs::symlink(scratch.path().join("private.txt"), root.join("escape.txt"))?;
        let mut tls_config = String::new();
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
                    certificate_names,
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
            tls_config = format!(
                "    tls {{\n        certificate {}\n        key {}\n    }}\n",
                zubio::config::quote(&scratch.path().join("tls.pem").to_string_lossy()),
                zubio::config::quote(&scratch.path().join("tls.key").to_string_lossy()),
            );
        }
        let text = format!(
            r#"schema 1

runtime {{
    directory {directory}
    frontend_workers {workers}
}}

limits {{
    header_timeout_seconds 1
    progress_timeout_seconds 2
    idle_timeout_seconds 3
    shutdown_timeout_seconds 2
{limits}
}}

listener test {address}{https_flag}
{extra_listener}
site "one.test" "alias.test" {{
    origin "{scheme}://one.test"
    well_known "/.well-known/acme-challenge/"
{tls_config}    route / {{
        static {root} {{
            utf8_text true
        }}
    }}
    exact /denied {{
        deny
    }}
}}

site "two.test" {{
    origin "{scheme}://two.test"
{tls_config}    route / {{
        redirect "https://two.test/landing"
    }}
}}
"#,
            directory = zubio::config::quote(&scratch.path().to_string_lossy()),
            workers = common::frontend_workers()?,
            https_flag = if tls { " https" } else { "" },
            scheme = if tls { "https" } else { "http" },
            root = zubio::config::quote(&root.to_string_lossy()),
        );
        let text = transform(text);
        let config = scratch.write("zubio.conf", &text)?;
        use std::os::unix::fs::OpenOptionsExt;
        let log = scratch.path().join("startup.stderr");
        let logging = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)?;
        drop(reserved);
        drop(extra);
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            // The runtime must perform its own preflight without operator tools.
            .env("PATH", "")
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(logging)
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            scratch,
            config,
            address,
            plaintext_address,
            text,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut control_error = String::new();
        while Instant::now() < deadline {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "server exited during startup: {status}: {}",
                    fs::read_to_string(&server.log)?
                )
                .into());
            }
            match zubioctl::control(&server.config, false) {
                Ok(_) => return Ok(server),
                Err(error) => control_error = error.to_string(),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(format!(
            "server did not become ready; control: {control_error}; daemon: {}",
            fs::read_to_string(&server.log)?
        )
        .into())
    }
    fn socket(&self) -> Result<TcpStream> {
        let destination = if self.address.is_ipv6() && self.address.ip().is_unspecified() {
            SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), self.address.port())
        } else {
            self.address
        };
        let socket = TcpStream::connect(destination)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(socket)
    }
    fn raw(&self, request: &[u8]) -> Result<String> {
        let mut socket = self.socket()?;
        socket.write_all(request)?;
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes)?;
        Ok(String::from_utf8(bytes)?)
    }
    fn request(&self, method: &str, path: &str, headers: &str) -> Result<String> {
        self.raw(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n{headers}\r\n"
            )
            .as_bytes(),
        )
    }
    fn reload(&self) -> Result<bool> {
        let output = Command::new(common::tool_binary("zubioctl"))
            .args(["reload", "--config"])
            .arg(&self.config)
            .output()?;
        let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let reloaded = result["reloaded"] == true;
        assert_eq!(output.status.code(), Some(if reloaded { 0 } else { 1 }));
        Ok(reloaded)
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn enable_plaintext_https(text: String) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("listener plaintext ") {
                format!("{line} https")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[test]
fn absolute_and_sustained_upload_limits_close_progressing_static_bodies() -> Result {
    for limits in [
        "    upload {\n        max_duration_seconds 1\n        min_rate_bytes_per_second 1\n        rate_window_seconds 10\n    }",
        "    upload {\n        max_duration_seconds 5\n        min_rate_bytes_per_second 1024\n        rate_window_seconds 1\n    }",
    ] {
        let server = Server::new(false, limits)?;
        let mut socket = server.socket()?;
        socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
        let mut interim = Vec::new();
        while !interim.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte)?;
            interim.push(byte[0]);
        }
        assert!(String::from_utf8(interim)?.contains("100 Continue"));
        let start = Instant::now();
        for _ in 0..4 {
            socket.write_all(b"x")?;
            std::thread::sleep(Duration::from_millis(180));
        }
        let mut response = String::new();
        socket.read_to_string(&mut response)?;
        status(&response, 408);
        assert!(start.elapsed() < Duration::from_secs(2));
        status(&server.request("GET", "/data.txt", "")?, 200);
        assert_eq!(
            zubioctl::control(&server.config, false)?["active_requests"],
            0
        );
    }
    Ok(())
}

fn h2_connector(server: &Server) -> Result<tokio_rustls::TlsConnector> {
    tls_connector(server, b"h2")
}

fn tls_connector(server: &Server, protocol: &[u8]) -> Result<tokio_rustls::TlsConnector> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        server.scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        zubio::config::ring_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![protocol.to_vec()];
    Ok(tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        config,
    )))
}

fn authentication_file() -> Result<(common::Scratch, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let scratch = common::Scratch::new()?;
    let hash = bcrypt::hash_with_salt(b"fixture-password", 4, [9; 16])
        .map_err(|_| "fixture hash failed")?
        .format_for_version(bcrypt::Version::TwoY);
    let path = scratch.write("users", &format!("fixture:{hash}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok((scratch, path))
}

async fn tls_request(server: &Server, name: &str, request: &[u8]) -> Result<String> {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tls_connector(server, b"http/1.1")?
            .connect(
                ServerName::try_from(name.to_owned())?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        stream.write_all(request).await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok::<_, Box<dyn std::error::Error>>(response)
    })
    .await?
}

#[tokio::test]
async fn basic_auth_protects_static_proxy_uploads_and_upgrades_before_backend_acquisition() -> Result
{
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_credentials, user_file) = authentication_file()?;
    let backend = TcpListener::bind("127.0.0.1:0")?;
    backend.set_nonblocking(true)?;
    let address = backend.local_addr()?;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!(
                "upstream guarded http {{\n    authority \"backend.test\"\n    tcp {address}\n}}\n\nsite \"one.test\" \"alias.test\" {{\n    basic_auth {{\n        realm \"Protected fixture\"\n        user_file {}\n    }}",
                zubio::config::quote(&user_file.to_string_lossy()),
            ),
            1,
        )
        .replacen(
            "    route / {",
            "    exact /guarded {\n        proxy guarded {\n            websocket true\n        }\n    }\n    route / {",
            1,
        )
    })?;
    for (method, path, extra) in [
        ("GET", "/data.txt", ""),
        ("OPTIONS", "/guarded", "Max-Forwards: 0\r\n"),
        (
            "GET",
            "/guarded",
            "Content-Length: 10000\r\nExpect: 100-continue\r\n",
        ),
        (
            "GET",
            "/guarded",
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: cHJpdmF0ZWZpeHR1cmVrZXk=\r\n",
        ),
        ("GET", "/data.txt", "Authorization: Basic !!!\r\n"),
        (
            "GET",
            "/data.txt",
            "Authorization: Basic Zml4dHVyZTp3cm9uZw==\r\n",
        ),
    ] {
        let response = tls_request(
            &server,
            "one.test",
            format!(
                "{method} {path} HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n{extra}\r\n"
            )
            .as_bytes(),
        )
        .await?;
        status(&response, 401);
        assert_eq!(
            header(&response, "www-authenticate"),
            Some("Basic realm=\"Protected fixture\", charset=\"UTF-8\"")
        );
        assert_eq!(header(&response, "cache-control"), Some("no-store"));
        assert!(!response.contains("100 Continue"));
        assert!(body(&response).is_empty());
        assert!(
            matches!(backend.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
    let authorization =
        base64::engine::general_purpose::STANDARD.encode(b"fixture:fixture-password");
    let response = tls_request(&server, "one.test", format!("GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\nAuthorization: Basic {authorization}\r\n\r\n").as_bytes()).await?;
    status(&response, 200);
    assert_eq!(body(&response), "0123456789");
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    let backend = tokio::net::TcpListener::from_std(backend)?;
    let application = tokio::spawn(async move {
        let (mut stream, _) = backend.accept().await?;
        let mut buffer = [0; 4096];
        let _ = stream.read(&mut buffer).await?;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nCache-Control: public\r\nConnection: close\r\n\r\nbackend").await?;
        Ok::<_, std::io::Error>(())
    });
    let response = tls_request(&server, "one.test", format!("GET /guarded HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\nAuthorization: Basic {authorization}\r\n\r\n").as_bytes()).await?;
    status(&response, 200);
    assert_eq!(body(&response), "backend");
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    application.await??;
    let other = tls_request(
        &server,
        "two.test",
        b"GET / HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    status(&other, 308);
    let log = fs::read_to_string(&server.log)?;
    assert!(!log.contains("fixture-password") && !log.contains(&authorization));
    Ok(())
}

#[tokio::test]
async fn http2_authentication_denies_before_upload_and_allows_later_valid_streams() -> Result {
    use base64::Engine;
    use rustls::pki_types::ServerName;
    let (_credentials, user_file) = authentication_file()?;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!(
                "site \"one.test\" \"alias.test\" {{\n    basic_auth {{\n        realm \"Protected fixture\"\n        user_file {}\n    }}",
                zubio::config::quote(&user_file.to_string_lossy()),
            ),
            1,
        )
    })?;
    let socket = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    let (response, upload) = client.send_request(
        http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("expect", "100-continue")
            .header("content-length", "10000")
            .body(())?,
        false,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 401);
    assert!(response.headers().contains_key("www-authenticate"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    drop(upload);
    let authorization =
        base64::engine::general_purpose::STANDARD.encode(b"fixture:fixture-password");
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://alias.test/data.txt")
            .header("authorization", format!("Basic {authorization}"))
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let mut stream = response.into_body();
    let mut bytes = Vec::new();
    while let Some(data) = stream.data().await {
        let data = data?;
        stream.flow_control().release_capacity(data.len())?;
        bytes.extend_from_slice(&data);
    }
    assert_eq!(bytes, b"0123456789");
    drop(client);
    task.abort();
    Ok(())
}

#[tokio::test]
async fn authentication_revocations_are_immediate_while_policy_reload_stays_transactional() -> Result
{
    use base64::Engine;
    let (_credentials, user_file) = authentication_file()?;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!(
                "site \"one.test\" \"alias.test\" {{\n    basic_auth {{\n        realm \"Protected fixture\"\n        user_file {}\n    }}\n    agent_policy {{\n        title \"Private fixture metadata\"\n    }}",
                zubio::config::quote(&user_file.to_string_lossy()),
            ),
            1,
        )
    })?;
    let credentials = |password: &str| {
        base64::engine::general_purpose::STANDARD.encode(format!("fixture:{password}"))
    };
    let request = |password: &str| {
        format!(
            "GET /llms.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\nAuthorization: Basic {}\r\n\r\n",
            credentials(password)
        )
    };
    let response = tls_request(
        &server,
        "one.test",
        b"GET /llms.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    status(&response, 401);
    assert!(!response.contains("Private fixture metadata"));
    let hash = bcrypt::hash_with_salt(b"replacement-password", 4, [8; 16])
        .map_err(|_| "fixture hash failed")?
        .format_for_version(bcrypt::Version::TwoY);
    let replacement = format!("fixture:{hash}\n");
    fs::write(&user_file, &replacement)?;
    status(
        &tls_request(&server, "one.test", request("fixture-password").as_bytes()).await?,
        401,
    );
    status(
        &tls_request(
            &server,
            "one.test",
            request("replacement-password").as_bytes(),
        )
        .await?,
        200,
    );
    assert!(server.reload()?);
    status(
        &tls_request(&server, "one.test", request("fixture-password").as_bytes()).await?,
        401,
    );
    let response = tls_request(
        &server,
        "one.test",
        request("replacement-password").as_bytes(),
    )
    .await?;
    status(&response, 200);
    assert!(response.contains("Private fixture metadata"));
    fs::write(&user_file, "fixture:invalid-hash\n")?;
    assert!(!server.reload()?);
    status(
        &tls_request(
            &server,
            "one.test",
            request("replacement-password").as_bytes(),
        )
        .await?,
        503,
    );
    fs::write(&user_file, replacement)?;
    status(
        &tls_request(
            &server,
            "one.test",
            request("replacement-password").as_bytes(),
        )
        .await?,
        200,
    );
    let missing = user_file.with_file_name("missing-users");
    let broken = server
        .text
        .replace(
            user_file.to_str().ok_or("auth path missing")?,
            missing.to_str().ok_or("auth path missing")?,
        )
        .replace("Protected fixture", "Rejected realm");
    fs::write(&server.config, broken)?;
    assert!(!server.reload()?);
    status(
        &tls_request(
            &server,
            "one.test",
            request("replacement-password").as_bytes(),
        )
        .await?,
        200,
    );
    let denial = tls_request(
        &server,
        "one.test",
        b"GET /llms.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(
        header(&denial, "www-authenticate"),
        Some("Basic realm=\"Protected fixture\", charset=\"UTF-8\"")
    );
    fs::write(&server.config, &server.text)?;
    Ok(())
}

#[test]
fn uppercase_https_origin_cannot_bypass_plaintext_transport_rejection() -> Result {
    let server = Server::configured(true, "", "127.0.0.1:0", true, |text| {
        text.replace("https://", "HTTPS://")
    })?;
    let mut stream = TcpStream::connect(server.plaintext_address.ok_or("plain missing")?)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    status(&response, 421);
    assert!(!response.contains("0123456789"));
    Ok(())
}

#[tokio::test]
async fn http2_upload_deadlines_reset_only_the_expired_request() -> Result {
    use rustls::pki_types::ServerName;
    for policy in [
        "        max_duration_seconds 1\n        min_rate_bytes_per_second 1\n        rate_window_seconds 10",
        "        max_duration_seconds 5\n        min_rate_bytes_per_second 1024\n        rate_window_seconds 1",
    ] {
        let server = Server::new(true, &format!("    upload {{\n{policy}\n    }}"))?;
        let io = h2_connector(&server)?
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(io).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("content-length", "100")
            .body(())?;
        let (response, mut send) = client.send_request(request, false)?;
        for _ in 0..4 {
            send.send_data(bytes::Bytes::from_static(b"x"), false)?;
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response)
                .await??
                .status(),
            408
        );
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response)
                .await??
                .status(),
            200
        );
        task.abort();
    }
    Ok(())
}

#[test]
fn https_origin_on_a_plaintext_listener_never_dispatches_static_or_redirect_handlers() -> Result {
    let server = Server::new_options(true, "", "127.0.0.1:0", true)?;
    let address = server
        .plaintext_address
        .ok_or("plaintext fixture missing")?;
    for host in ["one.test", "two.test"] {
        let mut socket = TcpStream::connect(address)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )?;
        let mut response = String::new();
        socket.read_to_string(&mut response)?;
        status(&response, 421);
        assert!(!response.contains("hello from static"));
        assert_eq!(header(&response, "location"), None);
    }
    Ok(())
}

#[tokio::test]
async fn listener_bound_http_redirects_and_https_content_can_share_a_hostname() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", true, |text| {
        let mut text = text
            .replace(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    listeners test",
            )
            .replace(
                "site \"two.test\" {",
                "site \"two.test\" {\n    listeners test",
            );
        text.push_str("\nsite \"one.test\" \"alias.test\" {\n    listeners plaintext\n    origin \"http://one.test\"\n    route / {\n        redirect 308 \"https://one.test/\"\n    }\n}\n");
        text
    })?;
    for (host, expected) in [("one.test", 308), ("alias.test", 308), ("two.test", 404)] {
        let mut socket = TcpStream::connect(server.plaintext_address.ok_or("plain missing")?)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )?;
        let mut response = String::new();
        socket.read_to_string(&mut response)?;
        status(&response, expected);
        assert!(!response.contains("hello from static"));
        if expected == 308 {
            assert_eq!(header(&response, "location"), Some("https://one.test/"));
        }
    }
    let socket = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://alias.test/data.txt")
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    let mut receive = response.into_body();
    let mut bytes = Vec::new();
    while let Some(data) = receive.data().await {
        let data = data?;
        receive.flow_control().release_capacity(data.len())?;
        bytes.extend_from_slice(&data);
    }
    assert_eq!(bytes, b"0123456789");
    drop(client);
    task.abort();
    Ok(())
}

fn wildcard_sites(text: String) -> String {
    text.replace(
        "site \"one.test\" \"alias.test\" {",
        "site \"one.test\" \"alias.test\" \"*.example.test\" {",
    )
    .replace(
        "site \"two.test\" {",
        "site \"two.test\" \"app.example.test\" {",
    )
}

fn named_redirect_route(text: String) -> String {
    wildcard_sites(text).replace(
        "    exact /denied {\n        deny\n    }",
        "    route /redirect/ {\n        redirect 301 \"https://one.test:8443/new/\" {\n            authority_policy validated_name\n            append_path true\n            query preserve_if_absent\n        }\n    }",
    )
}

fn named_directory_redirect(text: String) -> String {
    wildcard_sites(text)
        .replacen(
            "utf8_text true",
            "utf8_text true\n            representation {\n                directory_redirect_status 301\n                directory_redirect_authority validated_name\n            }",
            1,
        )
        .replacen("://one.test\"", "://one.test:8443\"", 1)
}

#[test]
fn directory_redirects_preserve_only_matched_names_and_bound_location_size() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, named_directory_redirect)?;
    server
        .scratch
        .write("public/space folder/index.html", "fixture")?;
    for (host, path, expected) in [
        (
            "ALIAS.TEST:12345",
            "/folder?q=%252F",
            "http://alias.test:8443/folder/?q=%252F",
        ),
        (
            "a.b.example.test",
            "/space%20folder",
            "http://a.b.example.test:8443/space%20folder/",
        ),
        ("one.test", "/folder", "http://one.test:8443/folder/"),
    ] {
        for method in ["GET", "HEAD"] {
            let response=server.raw(format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: attacker.test:7777\r\nForwarded: host=attacker.test;proto=https\r\nConnection: close\r\n\r\n").as_bytes())?;
            status(&response, 301);
            assert_eq!(header(&response, "location"), Some(expected));
            assert!(body(&response).is_empty());
        }
    }
    let response=server.raw(b"GET /folder HTTP/1.1\r\nHost: outside.test\r\nX-Forwarded-Host: alias.test\r\nConnection: close\r\n\r\n")?;
    status(&response, 404);
    assert_eq!(header(&response, "location"), None);
    let response = server
        .raw(b"GET /folder HTTP/1.1\r\nHost: alias.test.:12345\r\nConnection: close\r\n\r\n")?;
    status(&response, 400);
    assert_eq!(header(&response, "location"), None);
    let response = server.request("GET", &format!("/folder?{}", "a".repeat(8184)), "")?;
    status(&response, 500);
    assert_eq!(header(&response, "location"), None);
    fs::write(
        &server.config,
        server.text.replace(
            "directory_redirect_authority validated_name",
            "directory_redirect_authority configured",
        ),
    )?;
    assert!(server.reload()?);
    let response = server
        .raw(b"GET /folder HTTP/1.1\r\nHost: alias.test:12345\r\nConnection: close\r\n\r\n")?;
    assert_eq!(
        header(&response, "location"),
        Some("http://one.test:8443/folder/")
    );
    Ok(())
}

#[tokio::test]
async fn directory_redirects_use_h2_matched_authority_and_keep_sni_isolation() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured_certificate(
        true,
        "",
        "127.0.0.1:0",
        false,
        WILDCARD_CERTIFICATE,
        named_directory_redirect,
    )?;
    let socket = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    for (authority, code, location) in [
        (
            "alias.test:12345",
            301,
            Some("https://alias.test:8443/folder/?q=%25"),
        ),
        ("two.test", 421, None),
    ] {
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri(format!("https://{authority}/folder?q=%25"))
                .header("x-forwarded-host", "attacker.test")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), code);
        assert_eq!(
            response
                .headers()
                .get("location")
                .map(|v| v.to_str())
                .transpose()?,
            location
        );
        let mut body = response.into_body();
        while let Some(bytes) = body.data().await {
            let bytes = bytes?;
            body.flow_control().release_capacity(bytes.len())?;
        }
    }
    task.abort();
    Ok(())
}

#[test]
fn named_redirects_use_only_matched_names_and_configured_ports_with_bounded_paths() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, named_redirect_route)?;
    for (host, path, expected) in [
        (
            "ALIAS.TEST:12345",
            "/redirect/a%20b?raw=%252F",
            "https://alias.test:8443/new/a%20b?raw=%252F",
        ),
        (
            "a.b.example.test:80",
            "/redirect/caf%C3%A9",
            "https://a.b.example.test:8443/new/caf%c3%a9",
        ),
        ("one.test", "/redirect/", "https://one.test:8443/new/"),
    ] {
        let response=server.raw(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: attacker.test:7777\r\nForwarded: host=attacker.test;proto=http\r\nConnection: close\r\n\r\n").as_bytes())?;
        status(&response, 301);
        assert_eq!(header(&response, "location"), Some(expected));
        assert_eq!(body(&response), "");
    }
    let rejected=server.raw(b"GET /redirect/ HTTP/1.1\r\nHost: outside.test\r\nX-Forwarded-Host: one.test\r\nConnection: close\r\n\r\n")?;
    status(&rejected, 404);
    assert!(header(&rejected, "location").is_none());
    let target_limit = zubio::config::load(&server.config)
        .map_err(|e| format!("{e:?}"))?
        .limits()
        .request_target_bytes as usize;
    let prefix = "https://one.test:8443/";
    let long_base = format!(
        "{prefix}{}",
        "a".repeat(target_limit.saturating_sub(prefix.len()))
    );
    fs::write(
        &server.config,
        server
            .text
            .replace("https://one.test:8443/new/", &long_base),
    )?;
    assert!(server.reload()?);
    let bounded =
        server.raw(b"GET /redirect/ HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")?;
    status(&bounded, 500);
    assert!(header(&bounded, "location").is_none());
    fs::write(
        &server.config,
        server.text.replace(
            "authority_policy validated_name",
            "authority_policy configured",
        ),
    )?;
    assert!(server.reload()?);
    let response = server.raw(
        b"GET /redirect/child HTTP/1.1\r\nHost: alias.test:12345\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(
        header(&response, "location"),
        Some("https://one.test:8443/new/child")
    );
    Ok(())
}

#[tokio::test]
async fn named_redirects_use_h2_authority_without_weakening_sni_ownership() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured_certificate(
        true,
        "",
        "127.0.0.1:0",
        false,
        WILDCARD_CERTIFICATE,
        named_redirect_route,
    )?;
    let socket = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    for (authority, status_code, location) in [
        (
            "alias.test:12345",
            301,
            Some("https://alias.test:8443/new/child?q=1"),
        ),
        ("two.test", 421, None),
    ] {
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri(format!("https://{authority}/redirect/child?q=1"))
                .header("x-forwarded-host", "attacker.test")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), status_code);
        assert_eq!(
            response
                .headers()
                .get("location")
                .map(|v| v.to_str())
                .transpose()?,
            location
        );
        let mut receive = response.into_body();
        while let Some(bytes) = receive.data().await {
            let bytes = bytes?;
            receive.flow_control().release_capacity(bytes.len())?;
        }
    }
    task.abort();
    Ok(())
}

#[test]
fn wildcard_http_sites_preserve_first_site_order_boundaries_and_reload() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, wildcard_sites)?;
    for host in ["app.example.test", "APP.EXAMPLE.TEST", "a.b.example.test"] {
        let response = server.raw(
            format!("GET /data.txt HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        status(&response, 200);
        assert_eq!(body(&response), "0123456789");
    }
    for host in ["example.test", "badexample.test", "a.example.test.attacker"] {
        status(
            &server.raw(
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
            )?,
            404,
        );
    }
    let chunks: Vec<_> = server.text.split("\nsite ").collect();
    assert_eq!(chunks.len(), 3);
    fs::write(
        &server.config,
        format!("{}\nsite {}\nsite {}", chunks[0], chunks[2], chunks[1]),
    )?;
    assert!(server.reload()?);
    status(
        &server.raw(b"GET / HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n")?,
        308,
    );
    status(
        &server.raw(
            b"GET /data.txt HTTP/1.1\r\nHost: other.example.test\r\nConnection: close\r\n\r\n",
        )?,
        200,
    );
    Ok(())
}

const WILDCARD_CERTIFICATE: &str = "subjectAltName=DNS:one.test,DNS:alias.test,DNS:two.test,DNS:example.test,DNS:*.example.test,DNS:zubio-name-check.spoof.test";

#[tokio::test]
async fn wildcard_tls_sni_h2_authority_and_failed_certificate_reload_remain_isolated() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured_certificate(
        true,
        "",
        "127.0.0.1:0",
        false,
        WILDCARD_CERTIFICATE,
        wildcard_sites,
    )?;
    for name in ["a.example.test", "app.example.test"] {
        let response = tls_request(
            &server,
            name,
            format!("GET /data.txt HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        status(&response, 200);
        assert_eq!(body(&response), "0123456789");
    }
    let mismatch = tls_request(
        &server,
        "a.example.test",
        b"GET / HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    status(&mismatch, 421);
    // The certificate covers the apex, but the wildcard site does not own it.
    assert!(
        tls_request(
            &server,
            "example.test",
            b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
        )
        .await
        .is_err()
    );
    let socket = h2_connector(&server)?
        .connect(
            ServerName::try_from("a.example.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    for (authority, expected) in [("b.example.test", 200), ("two.test", 421)] {
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri(format!("https://{authority}/data.txt"))
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), expected);
        let mut receive = response.into_body();
        while let Some(bytes) = receive.data().await {
            let bytes = bytes?;
            receive.flow_control().release_capacity(bytes.len())?;
        }
    }
    drop(client);
    task.abort();
    // A concrete representative SAN cannot stand in for wildcard ownership.
    fs::write(
        &server.config,
        server.text.replace("*.example.test", "*.spoof.test"),
    )?;
    assert!(!server.reload()?);
    fs::write(&server.config, &server.text)?;
    status(
        &tls_request(
            &server,
            "a.example.test",
            b"GET /data.txt HTTP/1.1\r\nHost: a.example.test\r\nConnection: close\r\n\r\n",
        )
        .await?,
        200,
    );
    Ok(())
}

#[tokio::test]
async fn wildcard_tls_sni_respects_listener_ownership() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured_certificate(
        true,
        "",
        "127.0.0.1:0",
        true,
        WILDCARD_CERTIFICATE,
        |text| {
            enable_plaintext_https(wildcard_sites(text))
                .replace(
                    "\"*.example.test\" {",
                    "\"*.example.test\" {\n    listeners test",
                )
                .replace(
                    "\"app.example.test\" {",
                    "\"app.example.test\" {\n    listeners plaintext",
                )
        },
    )?;
    let second = server.plaintext_address.ok_or("second listener missing")?;
    for (address, name, accepted) in [
        (server.address, "a.example.test", true),
        (second, "a.example.test", false),
        (second, "app.example.test", true),
        (server.address, "two.test", false),
    ] {
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            h2_connector(&server)?.connect(
                ServerName::try_from(name)?,
                tokio::net::TcpStream::connect(address).await?,
            ),
        )
        .await?;
        assert_eq!(result.is_ok(), accepted, "{address} / {name}");
    }
    Ok(())
}

#[tokio::test]
async fn tls_sni_resolution_is_limited_to_the_accepting_listener() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", true, |text| {
        enable_plaintext_https(text)
            .replace(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    listeners test",
            )
            .replace(
                "site \"two.test\" {",
                "site \"two.test\" {\n    listeners plaintext",
            )
    })?;
    let second = server
        .plaintext_address
        .ok_or("second TLS listener missing")?;
    for (address, name, accepted) in [
        (server.address, "one.test", true),
        (server.address, "two.test", false),
        (second, "two.test", true),
        (second, "one.test", false),
    ] {
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            h2_connector(&server)?.connect(
                ServerName::try_from(name)?,
                tokio::net::TcpStream::connect(address).await?,
            ),
        )
        .await?;
        assert_eq!(result.is_ok(), accepted, "{address} / {name}");
    }
    Ok(())
}

#[tokio::test]
async fn stalled_h2_header_blocks_close_even_while_a_response_is_flow_control_blocked() -> Result {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = Server::new(true, "")?;
    server
        .scratch
        .write("public/large.bin", &"x".repeat(262144))?;
    for active in [false, true] {
        let mut io = h2_connector(&server)?
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        if active {
            let block = b"\x82\x87\x04\x0a/large.bin\x01\x08one.test";
            wire.extend_from_slice(&[0, 0, u8::try_from(block.len())?, 1, 5, 0, 0, 0, 1]);
            wire.extend_from_slice(block);
        }
        let block = b"\x82\x87\x84\x01\x08one.test";
        let id = if active { 3 } else { 1 };
        wire.extend_from_slice(&[0, 0, u8::try_from(block.len())?, 1, 1, 0, 0, 0, id]);
        wire.extend_from_slice(block);
        io.write_all(&wire).await?;
        // Keep the header block making wire progress without completing it.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(180)).await;
            io.write_all(&[0, 0, 0, 9, 0, 0, 0, 0, id]).await?;
        }
        let mut response = Vec::new();
        let result =
            tokio::time::timeout(Duration::from_secs(2), io.read_to_end(&mut response)).await?;
        if let Err(error) = result {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = zubioctl::control(&server.config, false)?;
            if status["active_requests"] == 0
                && status["connections"] == 0
                && status["blocking_tasks_active"] == 0
            {
                break;
            }
            assert!(Instant::now() < deadline, "expired H2 resources retained");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    Ok(())
}

#[test]
fn access_logging_reload_preserves_diagnostics_counters_and_redaction() -> Result {
    fn event(value: &serde_json::Value) -> Option<&str> {
        value["fields"]["event"].as_str()
    }
    fn wait_events(
        server: &Server,
        ready: impl Fn(&[serde_json::Value]) -> bool,
    ) -> Result<Vec<serde_json::Value>> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = fs::read_to_string(&server.log)?;
            let values = text
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
                .map(serde_json::from_str)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if ready(&values) {
                return Ok(values);
            }
            if Instant::now() >= deadline {
                return Err("owned log queue did not reach the expected event barrier".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let server = Server::new(false, "")?;
    let request = || -> Result {
        status(
            &server.request(
                "GET",
                "/data.txt?token=query-log-secret",
                "Authorization: Bearer header-log-secret\r\nCookie: secret=cookie-log-secret\r\n",
            )?,
            200,
        );
        Ok(())
    };
    let reject = || -> Result {
        status(
            &server.raw(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: wrong\r\nConnection: close\r\n\r\n")?,
            400,
        );
        Ok(())
    };
    let access_count = |events: &[serde_json::Value]| {
        events
            .iter()
            .filter(|value| matches!(event(value), Some("request" | "request_rejected")))
            .count()
    };
    request()?;
    reject()?;
    wait_events(&server, |events| access_count(events) == 2)?;
    let off = server.text.replacen(
        "runtime {",
        "logging {\n    access false\n}\n\nruntime {",
        1,
    );
    let on = off.replace("access false", "access true");
    fs::write(&server.config, &off)?;
    assert!(server.reload()?);
    request()?;
    reject()?;
    fs::write(&server.config, &on)?;
    assert!(server.reload()?);
    let events = wait_events(&server, |events| {
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 3)
    })?;
    assert_eq!(access_count(&events), 2);
    assert!(events.iter().any(|v| event(v) == Some("ready")));
    assert!(
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 2)
    );
    request()?;
    reject()?;
    fs::write(
        &server.config,
        on.replace("access true", "access \"invalid\""),
    )?;
    assert!(server.reload().is_err());
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    control.write_all(b"reload\n")?;
    let mut reply = String::new();
    control.read_to_string(&mut reply)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["reloaded"],
        false
    );
    request()?;
    fs::write(&server.config, on)?;
    assert!(server.reload()?);
    let events = wait_events(&server, |events| {
        events
            .iter()
            .any(|v| event(v) == Some("reloaded") && v["fields"]["generation"] == 4)
    })?;
    assert_eq!(access_count(&events), 5);
    let generations = events
        .iter()
        .filter(|v| event(v) == Some("request"))
        .map(|v| {
            v["fields"]["generation"]
                .as_u64()
                .ok_or("request generation missing")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(generations, [1, 3, 3]);
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["requests"], 4);
    assert_eq!(state["completed"], 4);
    assert_eq!(state["rejected"], 3);
    let log = fs::read_to_string(&server.log)?;
    for forbidden in [
        "query-log-secret",
        "header-log-secret",
        "cookie-log-secret",
        "/data.txt",
    ] {
        assert!(!log.contains(forbidden));
    }
    Ok(())
}

#[test]
fn reset_connections_do_not_stop_listeners_or_prevent_later_requests() -> Result {
    // Leave admission capacity for the recovery request while reset tasks are
    // still releasing their leases; size the handoff queue for the burst too.
    // This targets accept-error resilience; queue shedding has separate regressions.
    let mut server = Server::configured(
        false,
        "    connections 256\n    per_peer_connections 256",
        "127.0.0.1:0",
        false,
        |text| text.replacen("runtime {", "runtime {\n    worker_queue_capacity 256", 1),
    )?;
    for _ in 0..128 {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.set_linger(Some(Duration::ZERO))?;
        socket.connect_timeout(&server.address.into(), Duration::from_secs(1))?;
        drop(socket);
    }
    assert!(server.child.try_wait()?.is_none());
    assert!(
        server
            .request("GET", "/data.txt", "")?
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(zubioctl::control(&server.config, false)?["ready"], true);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_body_caps_cover_nonstreaming_handlers_in_both_frontend_protocols() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for tls in [false, true] {
        let server = Server::new(tls, "    body_bytes 16")?;
        let text = server
            .text
            .replace(
                "    well_known ",
                "    limits {\n        body_bytes 4\n    }\n    well_known ",
            )
            .replace(
                &format!(
                    "    origin \"{}://two.test\"",
                    if tls { "https" } else { "http" }
                ),
                &format!(
                    "    origin \"{}://two.test\"\n    limits {{\n        body_bytes 12\n    }}",
                    if tls { "https" } else { "http" }
                ),
            );
        fs::write(&server.config, text)?;
        assert!(server.reload()?);
        for known in [false, true] {
            for (host, payload, expected) in [
                ("one.test", "abcdefgh", 413),
                ("alias.test", "abcdefgh", 413),
                ("two.test", "abcdefgh", 308),
                ("one.test", "abcd", 200),
                ("two.test", "abcdefghijklm", 413),
            ] {
                if tls {
                    let mut roots = rustls::RootCertStore::empty();
                    roots.add(CertificateDer::from_pem_slice(&fs::read(
                        server.scratch.path().join("tls.pem"),
                    )?)?)?;
                    let mut config = rustls::ClientConfig::builder_with_provider(
                        std::sync::Arc::new(zubio::config::ring_provider()),
                    )
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                    config.alpn_protocols = vec![b"h2".to_vec()];
                    let socket = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
                        .connect(
                            ServerName::try_from(host)?,
                            tokio::net::TcpStream::connect(server.address).await?,
                        )
                        .await?;
                    let (mut client, connection) = h2::client::handshake(socket).await?;
                    let task = tokio::spawn(connection);
                    let mut request = http::Request::builder()
                        .method("GET")
                        .uri(format!("https://{host}/data.txt"));
                    if known {
                        request = request.header("content-length", payload.len().to_string());
                    }
                    let (response, mut upload) = client.send_request(request.body(())?, false)?;
                    upload.send_data(bytes::Bytes::copy_from_slice(payload.as_bytes()), true)?;
                    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                    assert_eq!(response.status(), expected);
                    let mut body = response.into_body();
                    while let Some(data) = body.data().await {
                        let data = data?;
                        body.flow_control().release_capacity(data.len())?;
                    }
                    task.abort();
                } else {
                    let framing = if known {
                        format!("Content-Length: {}\r\n", payload.len())
                    } else {
                        "Transfer-Encoding: chunked\r\n".to_owned()
                    };
                    let body = if known {
                        payload.to_owned()
                    } else {
                        format!("{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len())
                    };
                    let response=server.raw(format!("GET /data.txt HTTP/1.1\r\nHost: {host}\r\n{framing}Connection: close\r\n\r\n{body}").as_bytes())?;
                    status(&response, expected);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn descriptor_exhaustion_recovers_without_listener_exit_or_control_spin() -> Result {
    use rustix::process::{Pid, Resource, Rlimit, getrlimit, prlimit};
    for shutdown in [false, true] {
        let mut server = Server::new(false, "    connections 256\n    per_peer_connections 256")?;
        assert!(server.child.try_wait()?.is_none());
        let pid = Pid::from_raw(server.child.id().try_into()?).ok_or("invalid child PID")?;
        // Only the owned disposable child is restricted; retain its hard limit so
        // that the original soft limit can be restored without privilege.
        let inherited = getrlimit(Resource::Nofile);
        let original = prlimit(
            Some(pid),
            Resource::Nofile,
            Rlimit {
                current: Some(64),
                maximum: inherited.maximum,
            },
        )?;
        let mut clients = Vec::new();
        for _ in 0..80 {
            clients.push(TcpStream::connect_timeout(
                &server.address,
                Duration::from_millis(200),
            )?);
        }
        let deadline = Instant::now() + Duration::from_millis(750);
        loop {
            let descriptors = fs::read_dir(format!("/proc/{}/fd", server.child.id()))?.count();
            if descriptors >= 64 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "fixture did not reach its descriptor limit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // Pending local commands force the independent control accept path to see
        // the same real EMFILE condition. Do not block on their responses here.
        let mut controls = Vec::new();
        for _ in 0..4 {
            let mut socket = std::os::unix::net::UnixStream::connect(
                server.scratch.path().join("control.sock"),
            )?;
            socket.write_all(b"status\n")?;
            controls.push(socket);
        }
        let runtime = || -> Result<u64> {
            let text = fs::read_to_string(format!("/proc/{}/schedstat", server.child.id()))?;
            Ok(text
                .split_whitespace()
                .next()
                .ok_or("missing child scheduler runtime")?
                .parse()?)
        };
        let before = runtime()?;
        std::thread::sleep(Duration::from_millis(250));
        let cpu_nanoseconds = runtime()?.saturating_sub(before);
        assert!(
            server.child.try_wait()?.is_none(),
            "resource pressure terminated the server"
        );
        assert!(
            cpu_nanoseconds < 125_000_000,
            "control/listener spun under descriptor pressure: {cpu_nanoseconds} ns"
        );
        if shutdown {
            rustix::process::kill_process(pid, rustix::process::Signal::TERM)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Some(status) = server.child.try_wait()? {
                    assert!(
                        status.success(),
                        "resource-pressure shutdown failed: {status}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "accept backoff blocked bounded shutdown"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            continue;
        }
        prlimit(Some(pid), Resource::Nofile, original)?;
        drop(clients);
        drop(controls);
        assert!(
            server
                .request("GET", "/data.txt", "")?
                .starts_with("HTTP/1.1 200")
        );
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["ready"], true);
        assert_eq!(status["listeners_under_pressure"], 0);
        assert!(
            status["accept_resource_errors"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 20),
            "{status}"
        );
        assert!(
            status["control_accept_errors"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 20),
            "{status}"
        );
    }
    Ok(())
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .split("\r\n")
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case(name) {
                Some(value.trim())
            } else {
                None
            }
        })
}
fn status(response: &str, code: u16) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {code} ")),
        "unexpected response {response:?}"
    );
}

#[tokio::test]
async fn generated_metadata_omits_builtin_banners_and_trace_does_not_authenticate() -> Result {
    let (_users, user_file) = authentication_file()?;
    let backend = TcpListener::bind("127.0.0.1:0")?;
    backend.set_nonblocking(true)?;
    let address = backend.local_addr()?;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!(
                "upstream guarded http {{\n    authority \"backend.test\"\n    tcp {address}\n}}\n\nsite \"one.test\" \"alias.test\" {{\n    basic_auth {{\n        realm \"fixture\"\n        user_file {}\n    }}",
                zubio::config::quote(&user_file.to_string_lossy()),
            ),
            1,
        )
        .replacen(
            "    route / {",
            "    exact /guarded {\n        proxy guarded\n    }\n    route / {",
            1,
        )
    })?;
    let response = tls_request(
        &server,
        "one.test",
        b"GET /guarded HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
    )
    .await?;
    status(&response, 401);
    assert!(header(&response, "www-authenticate").is_some());
    for method in ["TRACE", "trace", "TrAcE"] {
        let response = tls_request(&server, "one.test", format!("{method} /guarded HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\nAuthorization: Bearer fixture-secret\r\n\r\n").as_bytes()).await?;
        status(&response, 405);
        assert_eq!(header(&response, "server"), None);
        assert_eq!(header(&response, "x-powered-by"), None);
        assert_eq!(header(&response, "www-authenticate"), None);
        assert_eq!(
            response
                .split_once("\r\n\r\n")
                .ok_or("missing separator")?
                .1,
            ""
        );
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["authentication_tasks_active"], 0);
        assert_eq!(state["active_requests"], 0);
        assert!(matches!(backend.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
    let server = Server::new(false, "")?;
    for (method, path, code) in [
        ("GET", "/data.txt", 200),
        ("GET", "/missing", 404),
        ("TRACE", "/data.txt", 405),
    ] {
        let response = server.request(method, path, "")?;
        status(&response, code);
        assert_eq!(header(&response, "server"), None);
        assert_eq!(header(&response, "x-powered-by"), None);
    }
    Ok(())
}
fn body(response: &str) -> &str {
    response.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

#[test]
fn response_headers_cover_selected_errors_order_status_and_atomic_reload() -> Result {
    let server = Server::new(false, "")?;
    let policy = server
        .text
        .replacen(
            "    well_known \"/.well-known/acme-challenge/\"",
            "    well_known \"/.well-known/acme-challenge/\"\n    header set X-Site old\n    header add X-Order site\n    header set X-Success yes statuses 200",
            1,
        )
        .replacen(
            "    route / {",
            "    route / {\n        header add X-Order route\n        header set X-Route root",
            1,
        );
    fs::write(&server.config, &policy)?;
    assert!(server.reload()?);
    for (method, path, expected) in [
        ("GET", "/data.txt", 200),
        ("HEAD", "/data.txt", 200),
        ("GET", "/missing", 404),
        ("GET", "/.env", 403),
        ("POST", "/data.txt", 405),
    ] {
        let response = server.request(method, path, "")?;
        status(&response, expected);
        assert_eq!(header(&response, "x-site"), Some("old"));
        assert_eq!(header(&response, "x-route"), Some("root"));
        assert_eq!(
            header(&response, "x-success"),
            (expected == 200).then_some("yes")
        );
        let values = response
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-order"))
            .map(|(_, v)| v.trim())
            .collect::<Vec<_>>();
        assert_eq!(values, ["site", "route"]);
    }
    let denied = server.request("GET", "/denied", "")?;
    status(&denied, 403);
    assert_eq!(header(&denied, "x-site"), Some("old"));
    assert_eq!(header(&denied, "x-route"), None);
    let unknown =
        server.raw(b"GET / HTTP/1.1\r\nHost: unknown.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(header(&unknown, "x-site"), None);
    fs::write(
        &server.config,
        policy.replace("header set X-Site old", "header set X-Site new"),
    )?;
    assert!(server.reload()?);
    assert_eq!(
        header(&server.request("GET", "/", "")?, "x-site"),
        Some("new")
    );
    fs::write(
        &server.config,
        policy.replace("header set X-Site", "header set Content-Length"),
    )?;
    let client = server.scratch.write("control-client.conf", &policy)?;
    assert_eq!(zubioctl::control(&client, true)?["reloaded"], false);
    assert_eq!(
        header(&server.request("GET", "/", "")?, "x-site"),
        Some("new")
    );
    fs::write(
        &server.config,
        policy.replace(
            "    well_known ",
            "    access {\n        allow\n    }\n    well_known ",
        ),
    )?;
    assert!(server.reload()?);
    let denied = server.request("GET", "/data.txt", "")?;
    status(&denied, 403);
    assert_eq!(header(&denied, "x-site"), Some("old"));
    assert_eq!(header(&denied, "x-route"), None);
    Ok(())
}

#[test]
fn explicit_redirect_suffix_query_limits_and_reload_preserve_safe_locations() -> Result {
    let server = Server::new(false, "")?;
    let routes = r#"    route /old {
        header set x-redirect once
        redirect 307 "https://destination.test/new" {
            append_path true
            query preserve_if_absent
        }
    }
    route /old/special {
        redirect "https://destination.test/special?fixed=1" {
            append_path true
            query preserve_if_absent
        }
    }
    exact /fixed {
        redirect 303 "https://destination.test/fixed?owned=1"
    }
    route /large {
        redirect "https://destination.test/long-prefix" {
            append_path true
            query preserve_if_absent
        }
    }
"#;
    let text = server
        .text
        .replace(
            "    origin \"http://one.test\"",
            "    origin \"http://one.test\"\n    merge_slashes true",
        )
        .replace(
            "}\n\nsite \"two.test\" {",
            &format!("{routes}}}\n\nsite \"two.test\" {{"),
        );
    fs::write(&server.config, &text)?;
    assert!(server.reload()?);
    for method in ["GET", "HEAD", "POST"] {
        for (path, code, location) in [
            ("/old", 307, "https://destination.test/new"),
            (
                "/%6Fld/space%20name/%25/%23/%3f?q=a%26b&x=2",
                307,
                "https://destination.test/new/space%20name/%25/%23/%3f?q=a%26b&x=2",
            ),
            (
                "/old//special/child?drop=1",
                308,
                "https://destination.test/special?fixed=1/child",
            ),
            (
                "/fixed?drop=1",
                303,
                "https://destination.test/fixed?owned=1",
            ),
        ] {
            let response = server.request(method, path, "")?;
            status(&response, code);
            assert_eq!(header(&response, "location"), Some(location), "{response}");
            assert!(body(&response).is_empty());
        }
    }
    assert_eq!(
        header(&server.request("GET", "/old/x", "")?, "x-redirect"),
        Some("once")
    );
    status(&server.request("GET", "/older", "")?, 404);
    status(&server.request("GET", "/old/.env", "")?, 403);
    status(&server.request("GET", "/old%2fx", "")?, 400);
    assert_eq!(body(&server.request("GET", "/data.txt", "")?), "0123456789");
    let overflow = server.request("GET", &format!("/large/{}", "x".repeat(8165)), "")?;
    status(&overflow, 500);
    assert_eq!(header(&overflow, "location"), None);
    assert!(body(&overflow).is_empty());
    fs::write(
        &server.config,
        text.replace("preserve_if_absent", "unknown"),
    )?;
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    control.write_all(b"reload\n")?;
    let mut reply = String::new();
    control.read_to_string(&mut reply)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["reloaded"],
        false
    );
    assert_eq!(
        header(&server.request("GET", "/old/x?q=1", "")?, "location"),
        Some("https://destination.test/new/x?q=1")
    );
    Ok(())
}

#[test]
fn static_representation_modes_preserve_closed_mime_maps_disabled_etags_and_indexes() -> Result {
    let server = Server::new(false, "")?;
    server
        .scratch
        .write("public/document.html.unknown", "compound content")?;
    server
        .scratch
        .write("public/unknown.bin", "unknown content")?;
    let base = server.text.replacen(
        "utf8_text true",
        "utf8_text false\n            representation {\n                mime_mode last_extension\n                default_type \"application/x-default\"\n                directory_redirect_status 301\n                etag false\n                cache_control false\n            }\n            mime_types {\n                html \"text/html\"\n                txt \"application/x-fixture-text\"\n            }",
        1,
    );
    fs::write(&server.config, &base)?;
    assert!(server.reload()?);
    let response = server.request("GET", "/data.txt", "")?;
    status(&response, 200);
    assert_eq!(
        header(&response, "content-type"),
        Some("application/x-fixture-text")
    );
    assert_eq!(header(&response, "etag"), None);
    let modified = header(&response, "last-modified")
        .ok_or("missing modification date")?
        .to_owned();
    assert_eq!(header(&response, "cache-control"), None);
    assert_eq!(
        header(
            &server.request("GET", "/document.html.unknown", "")?,
            "content-type"
        ),
        Some("application/x-default")
    );
    let response = server.request("GET", "/folder", "X-Forwarded-Host: hostile.test\r\n")?;
    status(&response, 301);
    assert_eq!(
        header(&response, "location"),
        Some("http://one.test/folder/")
    );
    status(
        &server.request("GET", "/data.txt", "If-None-Match: *\r\n")?,
        304,
    );
    status(&server.request("GET", "/data.txt", "If-Match: *\r\n")?, 200);
    status(
        &server.request("GET", "/data.txt", "If-Match: \"unknown\"\r\n")?,
        412,
    );
    status(
        &server.request("GET", "/data.txt", "If-None-Match: \"unknown\"\r\n")?,
        200,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Modified-Since: {modified}\r\n"),
        )?,
        304,
    );
    let response = server.request("GET", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 206);
    assert_eq!(body(&response), "2345");
    fs::write(
        &server.config,
        base.replace("mime_mode last_extension", "mime_mode apache_extensions")
            .replacen("utf8_text false", "index\n            utf8_text false", 1),
    )?;
    assert!(server.reload()?);
    assert_eq!(
        header(
            &server.request("GET", "/document.html.unknown", "")?,
            "content-type"
        ),
        Some("text/html")
    );
    assert_eq!(
        header(&server.request("GET", "/unknown.bin", "")?, "content-type"),
        Some("application/x-default")
    );
    status(&server.request("GET", "/", "")?, 403);
    Ok(())
}

#[test]
fn route_guards_reject_equivalent_filesystem_aliases() -> Result {
    let server = Server::new(false, "")?;
    for path in [
        "private/secret.txt",
        "vault/inner/secret.txt",
        "reserved:name.txt",
        "private space.txt",
        "privaté.txt",
    ] {
        server
            .scratch
            .write(&format!("public/{path}"), "route-protected content")?;
    }
    let guards = format!(
        r#"    exact /private/secret.txt {{
        deny
    }}
    route /vault/inner {{
        access {{
            deny 127.0.0.0/8
        }}
        static {root}
    }}
    exact "/reserved:name.txt" {{
        deny
    }}
    exact "/private space.txt" {{
        deny
    }}
    exact "/privaté.txt" {{
        deny
    }}
    exact /data.txt {{
        deny
    }}
"#,
        root = zubio::config::quote(&server.scratch.path().join("public").to_string_lossy()),
    );
    fs::write(
        &server.config,
        server.text.replace(
            "}\n\nsite \"two.test\" {",
            &format!("{guards}}}\n\nsite \"two.test\" {{"),
        ),
    )?;
    assert!(server.reload()?);
    for path in [
        "/private/secret.txt",
        "/private//secret.txt",
        "/vault/inner/secret.txt",
        "/vault//inner/secret.txt",
        "/reserved:name.txt",
        "/reserved%3Aname.txt",
        "/reserved%3aname.txt",
        "/private%20space.txt",
        "/privat%C3%A9.txt",
        "/data.txt",
    ] {
        let response = server.request("GET", path, "")?;
        assert!(
            response.starts_with("HTTP/1.1 403 "),
            "route guard bypass: {path}: {response}"
        );
        assert!(!response.contains("route-protected content"));
    }
    // A trailing separator must retain its directory meaning at the file open.
    let response = server.request("GET", "/data.txt/", "")?;
    assert!(
        !response.starts_with("HTTP/1.1 200 "),
        "file served through a directory alias"
    );
    status(&server.request("GET", "/folder//index.html", "")?, 200);
    Ok(())
}

#[test]
fn directory_indexes_cannot_bypass_route_guards() -> Result {
    let server = Server::new(false, "")?;
    let guard = "    exact /folder/index.html {\n        deny\n    }\n";
    fs::write(
        &server.config,
        server.text.replace(
            "}\n\nsite \"two.test\" {",
            &format!("{guard}}}\n\nsite \"two.test\" {{"),
        ),
    )?;
    assert!(server.reload()?);
    status(&server.request("GET", "/folder/index.html", "")?, 403);
    status(&server.request("GET", "/folder/", "")?, 403);
    Ok(())
}

#[test]
fn route_hosts_select_only_owned_names_before_path_fallback_and_reload_transactionally() -> Result {
    let rule = "    route / {\n        hosts alias.test\n        redirect 301 \"https://one.test/\" {\n            append_path true\n            query preserve_if_absent\n        }\n    }\n";
    let server = agent_server(false, false, "", rule)?;
    for (host, expected) in [
        ("alias.test", 301),
        ("ALIAS.TEST:80", 301),
        ("one.test", 403),
        ("two.test", 308),
        ("outside.test", 404),
    ] {
        let response = server.raw(
            format!("GET /denied?x=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        status(&response, expected);
        if expected == 301 {
            assert_eq!(
                header(&response, "location"),
                Some("https://one.test/denied?x=1")
            );
        }
    }
    status(
        &server.request(
            "GET",
            "/data.txt",
            "X-Forwarded-Host: alias.test\r\nForwarded: host=alias.test\r\n",
        )?,
        200,
    );
    fs::write(
        &server.config,
        server
            .text
            .replace("hosts alias.test", "hosts outside.test"),
    )?;
    // The CLI validates its own input before contacting the daemon. Retain a
    // valid control-client document to exercise refusal of the startup path.
    let client = server
        .scratch
        .write("route-host-control.conf", &server.text)?;
    assert_eq!(zubioctl::control(&client, true)?["reloaded"], false);
    status(
        &server.raw(b"GET /data.txt HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")?,
        301,
    );
    fs::write(
        &server.config,
        server.text.replace("hosts alias.test", "hosts one.test"),
    )?;
    assert!(server.reload()?);
    status(
        &server.raw(b"GET /data.txt HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")?,
        200,
    );
    status(&server.request("GET", "/data.txt", "")?, 301);
    Ok(())
}

#[test]
fn route_hosts_follow_decoded_index_and_markdown_policy_for_the_same_name() -> Result {
    let rules = "    exact \"/reserved:name.txt\" {\n        hosts alias.test\n        deny\n    }\n    exact /folder/index.html {\n        hosts alias.test\n        deny\n    }\n    exact /page.md {\n        hosts alias.test\n        deny\n    }\n";
    let server = agent_server(false, true, "", rules)?;
    server
        .scratch
        .write("public/reserved:name.txt", "reserved fixture")?;
    server.scratch.write("public/page.html", "public HTML")?;
    server.scratch.write("public/page.md", "# Markdown")?;
    for path in [
        "/reserved:name.txt",
        "/reserved%3aname.txt",
        "/folder/",
        "/folder/index.html",
    ] {
        status(
            &server.raw(
                format!("GET {path} HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?,
            403,
        );
        status(&server.request("GET", path, "")?, 200);
    }
    let response=server.raw(b"GET /page.html HTTP/1.1\r\nHost: alias.test\r\nAccept: text/markdown\r\nConnection: close\r\n\r\n")?;
    assert_eq!(body(&response), "public HTML");
    assert_eq!(
        body(&server.request("GET", "/page.html", "Accept: text/markdown\r\n")?),
        "# Markdown"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn route_hosts_use_h2_authority_and_preserve_sni_site_isolation() -> Result {
    use rustls::pki_types::ServerName;
    let rules = "    route / {\n        hosts alias.test\n        redirect 301 \"https://one.test/\" {\n            append_path true\n        }\n    }\n";
    let server = agent_server(true, false, "", rules)?;
    let io = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(io).await?;
    let driver = tokio::spawn(connection);
    for (host, expected) in [("alias.test", 301), ("one.test", 403), ("two.test", 421)] {
        let request = http::Request::builder()
            .uri(format!("https://{host}/denied"))
            .header("x-forwarded-host", "alias.test")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status().as_u16(), expected);
        if expected == 301 {
            assert_eq!(
                response
                    .headers()
                    .get("location")
                    .ok_or("Location missing")?,
                "https://one.test/denied"
            );
        }
    }
    driver.abort();
    Ok(())
}

#[test]
fn http2_route_aliases_and_indexes_preserve_guards_and_connection_reuse() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    use std::sync::Arc;
    let server = Server::new(true, "")?;
    server
        .scratch
        .write("public/private/secret.txt", "private content")?;
    server
        .scratch
        .write("public/reserved:name.txt", "private content")?;
    let guards = format!(
        r#"    exact /private/secret.txt {{
        deny
    }}
    exact "/reserved:name.txt" {{
        deny
    }}
    exact /folder/index.html {{
        access {{
            allow
        }}
        static {root}
    }}
"#,
        root = zubio::config::quote(&server.scratch.path().join("public").to_string_lossy()),
    );
    fs::write(
        &server.config,
        server.text.replace(
            "}\n\nsite \"two.test\" {",
            &format!("{guards}}}\n\nsite \"two.test\" {{"),
        ),
    )?;
    assert!(server.reload()?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        server.scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let io = connector
                .connect(
                    ServerName::try_from("one.test")?,
                    tokio::net::TcpStream::connect(server.address).await?,
                )
                .await?;
            let (mut client, connection) = h2::client::handshake(io).await?;
            let driver = tokio::spawn(connection);
            for path in [
                "/private/secret.txt",
                "/private//secret.txt",
                "/reserved%3Aname.txt",
                "/reserved%3aname.txt",
                "/folder/index.html",
                "/folder/",
                "/folder//",
            ] {
                let request = http::Request::builder()
                    .uri(format!("https://one.test{path}"))
                    .body(())?;
                let (response, _) = client.send_request(request, true)?;
                let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                assert_eq!(response.status(), 403, "guard bypass: {path}");
                let mut dates = response.headers().get_all("date").iter();
                httpdate::parse_http_date(dates.next().ok_or("missing 403 Date")?.to_str()?)?;
                assert!(dates.next().is_none(), "duplicate Date on {path}");
            }
            let request = http::Request::builder()
                .uri("https://one.test/data.txt")
                .body(())?;
            let (response, _) = client.send_request(request, true)?;
            let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), 200);
            assert_eq!(
                response
                    .body_mut()
                    .data()
                    .await
                    .ok_or("missing healthy body")??,
                b"0123456789".as_slice()
            );
            driver.abort();
            Ok::<_, Box<dyn std::error::Error>>(())
        })
}

#[test]
fn static_files_validators_ranges_and_protected_paths() -> Result {
    let server = Server::new(false, "")?;
    for path in [
        "application.env",
        "logs/application.LOG",
        "database.sql.gz",
        "settings.save",
        ".well-known/acme-challenge/settings.env",
    ] {
        server
            .scratch
            .write(&format!("public/{path}"), "PRIVATE SENSITIVE FIXTURE")?;
    }
    let response = server.request("GET", "/data.txt", "")?;
    status(&response, 200);
    assert_eq!(body(&response), "0123456789");
    assert_eq!(
        header(&response, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    let etag = header(&response, "etag").ok_or("missing ETag")?;
    assert!(etag.starts_with("W/"));
    let modified = header(&response, "last-modified").ok_or("missing modification date")?;
    let response = server.request("HEAD", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 200);
    assert_eq!(header(&response, "content-length"), Some("10"));
    assert!(body(&response).is_empty());
    let response = server.request("GET", "/data.txt", "Range: bytes=2-5\r\n")?;
    status(&response, 206);
    assert_eq!(body(&response), "2345");
    assert_eq!(header(&response, "content-range"), Some("bytes 2-5/10"));
    status(
        &server.request("GET", "/data.txt", "Range: bytes=10-\r\n")?,
        416,
    );
    for range in ["bytes=2-1", "bytes=0-1,3-4", "bytes=18446744073709551616-"] {
        status(
            &server.request("GET", "/data.txt", &format!("Range: {range}\r\n"))?,
            200,
        );
    }
    status(
        &server.request("GET", "/data.txt", &format!("If-None-Match: {etag}\r\n"))?,
        304,
    );
    status(
        &server.request("GET", "/data.txt", &format!("If-Match: {etag}\r\n"))?,
        412,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Modified-Since: {modified}\r\n"),
        )?,
        304,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-None-Match: \"different\"\r\nIf-Modified-Since: {modified}\r\n"),
        )?,
        200,
    );
    status(
        &server.request(
            "GET",
            "/data.txt",
            &format!("If-Range: {etag}\r\nRange: bytes=2-5\r\n"),
        )?,
        200,
    );
    for path in [
        "/.env",
        "/%2eenv",
        "/settings.conf",
        "/application.env",
        "/logs/application.LOG",
        "/database.sql.gz",
        "/settings.save",
        "/application%2Eenv",
        "/.well-known/acme-challenge/settings.env",
        "/index.php",
        "/escape.txt",
        "/denied",
        "/.well-known/private",
    ] {
        status(&server.request("GET", path, "")?, 403);
    }
    for path in [
        "/../private.txt",
        "/a%2fb",
        "/a%5cb",
        "/%00",
        "/%FF",
        "/a//../data.txt",
    ] {
        status(&server.request("GET", path, "")?, 400);
    }
    assert_eq!(
        body(&server.request("GET", "/.well-known/acme-challenge/token", "")?),
        "challenge"
    );
    assert_eq!(body(&server.request("GET", "/", "")?), "hello from static");
    let response = server.request("GET", "/folder?unmodified=%25", "")?;
    status(&response, 308);
    assert_eq!(
        header(&response, "location"),
        Some("http://one.test/folder/?unmodified=%25")
    );
    assert_eq!(
        body(&server.request("GET", "/folder/", "")?),
        "directory index"
    );
    status(
        &server.raw(b"GET / HTTP/1.1\r\nHost: unknown.test\r\nConnection: close\r\n\r\n")?,
        404,
    );
    status(&server.request("POST", "/", "Content-Length: 0\r\n")?, 405);
    fs::write(
        &server.config,
        server.text.replace("            utf8_text true\n", ""),
    )?;
    assert!(server.reload()?);
    assert_eq!(
        header(&server.request("GET", "/data.txt", "")?, "content-type"),
        Some("text/plain")
    );
    fs::write(
        server.scratch.path().join("public/legacy.txt"),
        [0xe5, 0xf8, 0xe6],
    )?;
    let mut socket = server.socket()?;
    socket.write_all(b"GET /legacy.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes)?;
    let boundary = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("missing header end")?
        + 4;
    assert_eq!(&bytes[boundary..], &[0xe5, 0xf8, 0xe6]);
    let path = server.scratch.path().join("public/data.txt");
    let second = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(120);
    let modified = std::time::UNIX_EPOCH + Duration::from_secs(second);
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_times(fs::FileTimes::new().set_modified(modified + Duration::from_nanos(1)))?;
    let old = server.request("GET", "/data.txt", "")?;
    let date = header(&old, "last-modified").ok_or("missing old validator")?;
    fs::write(&path, "abcdefghij")?;
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_times(fs::FileTimes::new().set_modified(modified + Duration::from_nanos(2)))?;
    let response = server.request(
        "GET",
        "/data.txt",
        &format!("Range: bytes=2-5\r\nIf-Range: {date}\r\n"),
    )?;
    status(&response, 200);
    assert_eq!(
        body(&response),
        "abcdefghij",
        "weak dates must not combine bytes from two versions"
    );
    Ok(())
}

#[test]
fn markdown_html_rendering_preserves_raw_variants_wrappers_guards_and_reload() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "utf8_text true",
            "utf8_text true\n            index index.md\n            representation {\n                markdown_html {}\n                markdown_variants true\n            }",
            1,
        )
    })?;
    let raw = "# Fixture\n\n**bold**\n\n<script>authored</script>\n";
    server.scratch.write("public/index.md", raw)?;
    server
        .scratch
        .write("public/header.html", "<main data-wrapper='fixture'>")?;
    server.scratch.write("public/footer.html", "</main>")?;
    let configured = server.text.replace(
        "markdown_html {}",
        "markdown_html {\n                    header \"header.html\"\n                    footer \"footer.html\"\n                }",
    );
    fs::write(&server.config, &configured)?;
    assert!(server.reload()?);
    let html = server.request("GET", "/index.md", "")?;
    status(&html, 200);
    assert_eq!(
        header(&html, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(header(&html, "cache-control"), Some("no-store"));
    assert_eq!(header(&html, "vary"), Some("Accept"));
    assert!(header(&html, "etag").is_none() && header(&html, "last-modified").is_none());
    assert!(body(&html).starts_with("<main") && body(&html).ends_with("</main>"));
    assert!(
        body(&html).contains("<h1>Fixture</h1>") && body(&html).contains("<strong>bold</strong>")
    );
    assert!(!body(&html).contains("<script>"));
    assert_eq!(body(&server.request("GET", "/", "")?), body(&html));
    let head = server.request("HEAD", "/index.md", "")?;
    status(&head, 200);
    assert!(body(&head).is_empty());
    assert_eq!(
        header(&head, "content-length"),
        header(&html, "content-length")
    );
    let markdown = server.request("GET", "/index.md", "Accept: text/markdown\r\n")?;
    status(&markdown, 200);
    assert_eq!(body(&markdown), raw);
    assert_eq!(
        header(&markdown, "content-type"),
        Some("text/markdown; charset=utf-8")
    );
    let etag = header(&markdown, "etag").ok_or("raw validator")?;
    for accept in [
        "text/markdown;q=0.5,text/html;charset=utf-8;q=1",
        "text/markdown;q=1,text/html;charset=utf-8;q=1",
    ] {
        let preferred = server.request("GET", "/index.md", &format!("Accept: {accept}\r\n"))?;
        status(&preferred, 200);
        assert_eq!(
            header(&preferred, "content-type"),
            Some("text/html; charset=utf-8"),
            "{accept}"
        );
    }
    for query in ["raw", "RAW"] {
        assert_eq!(
            body(&server.request("GET", &format!("/index.md?{query}"), "")?),
            raw
        );
    }
    assert!(body(&server.request("GET", "/index.md?raw=1", "")?).contains("<h1>"));
    let ranged = server.request("GET", "/index.md", "Range: bytes=0-2\r\n")?;
    status(&ranged, 200);
    assert_eq!(body(&ranged), body(&html));
    status(
        &server.request("GET", "/index.md", &format!("If-None-Match: {etag}\r\n"))?,
        200,
    );
    status(
        &server.request("GET", "/index.md", "If-None-Match: *\r\n")?,
        304,
    );
    status(
        &server.request("GET", "/index.md", "If-Match: \"unknown\"\r\n")?,
        412,
    );
    status(&server.request("GET", "/data.txt", "")?, 200);
    server
        .scratch
        .write("public/footer.html", "</main><!-- changed -->")?;
    assert!(body(&server.request("GET", "/index.md", "")?).ends_with("<!-- changed -->"));
    fs::write(
        &server.config,
        configured.replace(
            "footer \"footer.html\"",
            "footer \"footer.html\"\n                    raw_html true",
        ),
    )?;
    assert!(server.reload()?);
    assert!(body(&server.request("GET", "/index.md", "")?).contains("<script>"));
    let guarded = configured.replace(
        "}\n\nsite \"two.test\" {",
        "    exact /index.md {\n        deny\n    }\n}\n\nsite \"two.test\" {",
    );
    fs::write(&server.config, guarded)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/", "")?, 403);
    Ok(())
}

#[test]
fn markdown_html_rejects_oversize_output_bad_encoding_and_changed_template_links() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "utf8_text true",
            "utf8_text true\n            representation {\n                markdown_html {\n                    max_input_bytes 4096\n                    max_output_bytes 4096\n                }\n            }",
            1,
        )
    })?;
    server
        .scratch
        .write("public/too-big.md", &"x".repeat(4097))?;
    status(&server.request("GET", "/too-big.md", "")?, 503);
    let ordinary = server.request("GET", "/data.txt", "")?;
    status(&ordinary, 200);
    assert!(
        header(&ordinary, "vary").is_none(),
        "ordinary assets must not gain Markdown cache partitions"
    );
    status(&server.request("GET", "/too-big.md?raw", "")?, 200);
    server
        .scratch
        .write("public/expanded.md", &"&".repeat(3500))?;
    status(&server.request("GET", "/expanded.md", "")?, 503);
    server
        .scratch
        .write("public/deep.md", &format!("{}text", "> ".repeat(70)))?;
    status(&server.request("GET", "/deep.md", "")?, 503);
    fs::write(server.scratch.path().join("public/bad.md"), [0xff])?;
    status(&server.request("GET", "/bad.md", "")?, 500);
    server.scratch.write("public/page.md", "# Good")?;
    server.scratch.write("public/header.html", "<main>")?;
    let configured = server.text.replace(
        "max_output_bytes 4096",
        "max_output_bytes 4096\n                    header \"header.html\"",
    );
    fs::write(&server.config, &configured)?;
    assert!(server.reload()?);
    fs::remove_file(server.scratch.path().join("public/header.html"))?;
    server
        .scratch
        .write("outside.html", "OUTSIDE TEMPLATE MUST NOT ESCAPE")?;
    std::os::unix::fs::symlink(
        server.scratch.path().join("outside.html"),
        server.scratch.path().join("public/header.html"),
    )?;
    let rejected = server.request("GET", "/page.md", "")?;
    status(&rejected, 500);
    assert!(!rejected.contains("OUTSIDE TEMPLATE"));
    fs::write(&server.config, configured)?;
    assert!(!server.reload()?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn markdown_html_h2_stalled_output_holds_only_its_bounded_bytes_and_releases_on_reset()
-> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "utf8_text true",
            "utf8_text true\n            representation {\n                markdown_html {}\n            }",
            1,
        )
    })?;
    let source = "# HTTP2\n\n".repeat(1000);
    server.scratch.write("public/page.md", &source)?;
    let tcp = tokio::net::TcpStream::connect(server.address).await?;
    let tls = h2_connector(&server)?
        .connect(ServerName::try_from("one.test")?, tcp)
        .await?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, bytes::Bytes>(tls)
        .await?;
    let driver = tokio::spawn(connection);
    let request = http::Request::builder()
        .uri("https://one.test/page.md")
        .body(())?;
    let (response, _) = client.send_request(request, true)?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "text/html; charset=utf-8"
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    let stalled_reserved = loop {
        let state = zubioctl::control(&server.config, false)?;
        let reserved = state["buffer_reserved_bytes"]
            .as_u64()
            .ok_or("memory counter")?;
        if reserved > 0 && state["blocking_tasks_active"] == 0 {
            // Right-sized reservation must hold the actual rendered output buffer
            // rather than pinning the entire 2 MiB max_output_bytes ceiling.
            assert!(
                reserved < 2097152,
                "stalled small Markdown response should not pin the full 2 MiB output ceiling: {reserved}"
            );
            break reserved;
        }
        assert!(
            Instant::now() < deadline,
            "rendered output did not retain its bounded reservation"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let request = http::Request::builder()
        .method("HEAD")
        .uri("https://one.test/page.md")
        .header("accept", "text/markdown")
        .body(())?;
    let (head, _) = client.send_request(request, true)?;
    let head = tokio::time::timeout(Duration::from_secs(2), head).await??;
    assert_eq!(head.status(), 200);
    assert_eq!(
        head.headers()["content-type"],
        "text/markdown; charset=utf-8"
    );
    assert_eq!(head.headers()["content-length"], source.len().to_string());
    drop(head);
    drop(response);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let state = zubioctl::control(&server.config, false)?;
        if state["active_requests"] == 0
            && state["buffer_reserved_bytes"]
                .as_u64()
                .ok_or("memory counter")?
                < stalled_reserved
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "reset Markdown stream retained response memory"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    driver.abort();
    Ok(())
}

#[test]
fn rejects_ambiguous_framing_and_keeps_only_valid_requests_alive() -> Result {
    let server = Server::new(false, "")?;
    for headers in [
        "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n",
        "Content-Length: 0\r\nContent-Length: 5\r\n",
        "Content-Length: +5\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: identity\r\n",
        "Host: two.test\r\n",
    ] {
        let response = server.raw(format!("GET / HTTP/1.1\r\nHost: one.test\r\n{headers}\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n").as_bytes())?;
        status(&response, 400);
        assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
        assert!(!response.contains("hello from static"));
    }
    let response = server.raw(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 3\r\n\r\nabcGET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    assert_eq!(response.matches("HTTP/1.1 200 ").count(), 2);
    assert_eq!(response.matches("0123456789").count(), 2);
    let response = server.raw(b"GET / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\nnot-a-chunk\r\nGET / HTTP/1.1\r\nHost: one.test\r\n\r\n")?;
    status(&response, 400);
    assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn rejects_malformed_chunk_framing_without_reinterpreting_pipelined_request_bodies() -> Result
{
    async fn exchange<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut T,
        wire: &[u8],
        split: Option<usize>,
    ) -> Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(3), async {
            if let Some(split) = split {
                stream.write_all(&wire[..split]).await?;
                stream.flush().await?;
                tokio::time::sleep(Duration::from_millis(15)).await;
                stream.write_all(&wire[split..]).await?;
            } else {
                stream.write_all(wire).await?;
            }
            let mut response = String::new();
            stream.read_to_string(&mut response).await?;
            Ok::<_, Box<dyn std::error::Error>>(response)
        })
        .await?
    }
    for tls in [false, true] {
        let server = Server::new(tls, "")?;
        for (chunks, boundary) in [
            ("0\r\n\n", "\r\n\n"),
            ("1\r\nx\r\n0\r\n\n", "\r\n\n"),
            ("0\r\nX\n", "X\n"),
            ("1\r\nx\r\n0\r\nX\n", "X\n"),
            ("0;x=\"\r\n\r\n", "\r\n\r\n"),
            ("1\r\nx\r\n0;x=\"\r\n\r\n", "\r\n\r\n"),
        ] {
            let hidden = "GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n";
            let wire = format!(
                "GET /data.txt HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}POST /front HTTP/1.1\r\nHost: one.test\r\nContent-Length: {}\r\n\r\n{hidden}",
                hidden.len()
            );
            for fragmented in [false, true] {
                let split = if fragmented {
                    Some(wire.find(boundary).ok_or("chunk boundary")? + boundary.len() - 1)
                } else {
                    None
                };
                let mut stream = tokio::net::TcpStream::connect(server.address).await?;
                let response = if tls {
                    let mut stream = tls_connector(&server, b"http/1.1")?
                        .connect(rustls::pki_types::ServerName::try_from("one.test")?, stream)
                        .await?;
                    exchange(&mut stream, wire.as_bytes(), split).await?
                } else {
                    exchange(&mut stream, wire.as_bytes(), split).await?
                };
                status(&response, 400);
                assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
                assert!(!response.contains("0123456789"));
            }
        }
        for chunks in ["1\r\nx\r\n0\r\n\r\n", "1\r\nx\r\n0;x=\"ok\"\r\n\r\n"] {
            let wire = format!(
                "GET /data.txt HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n"
            );
            let response = if tls {
                tls_request(&server, "one.test", wire.as_bytes()).await?
            } else {
                server.raw(wire.as_bytes())?
            };
            assert_eq!(response.matches("HTTP/1.1 200 ").count(), 2);
            assert_eq!(response.matches("0123456789").count(), 2);
        }
    }
    Ok(())
}

#[test]
fn partial_follow_up_requests_obey_the_header_timeout() -> Result {
    for pipelined in [false, true] {
        let server = Server::new(false, "")?;
        let mut socket = server.socket()?;
        let mut response = Vec::new();
        if pipelined {
            socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\n\r\nG")?;
        } else {
            socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\n\r\n")?;
            while !response.ends_with(b"0123456789") {
                let mut byte = [0];
                socket.read_exact(&mut byte)?;
                response.push(byte[0]);
            }
            socket.write_all(b"G")?;
        }
        let started = Instant::now();
        socket.read_to_end(&mut response)?;
        assert!(started.elapsed() < Duration::from_secs(3));
        let response = String::from_utf8(response)?;
        assert_eq!(response.matches("HTTP/1.1 200 ").count(), 1);
        assert_eq!(response.matches("HTTP/1.1 408 ").count(), 1);
    }
    Ok(())
}

#[test]
fn expectations_limits_slow_headers_and_private_status() -> Result {
    let server = Server::new(false, "    body_bytes 4")?;
    let mut socket = server.socket()?;
    socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    let mut response = [0; 1024];
    let n = socket.read(&mut response)?;
    assert!(std::str::from_utf8(&response[..n])?.starts_with("HTTP/1.1 100 Continue\r\n"));
    socket.write_all(b"body")?;
    let mut response = String::new();
    socket.read_to_string(&mut response)?;
    status(&response, 200);
    let response = server.request("GET", "/", "Content-Length: 5\r\nExpect: 100-continue\r\n")?;
    status(&response, 413);
    assert!(!response.contains("100 Continue"));
    status(&server.request("GET", "/", "Expect: magic\r\n")?, 417);
    status(&server.raw(b"GET / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n")?, 413);
    let mut slow = server.socket()?;
    slow.write_all(b"GET / HTTP/1.1\r\nHost:")?;
    let mut response = String::new();
    slow.read_to_string(&mut response)?;
    status(&response, 408);
    let stats = zubioctl::control(&server.config, false)?;
    assert_eq!(stats["ready"], true);
    assert!(stats["requests"].as_u64().unwrap_or_default() >= 2);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(server.scratch.path().join("control.sock"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn reload_publishes_whole_candidates_and_preserves_old_on_failure() -> Result {
    let server = Server::new(false, "")?;
    fs::write(
        &server.config,
        server.text.replace("        static ", "        mystery "),
    )?;
    // The CLI refuses to parse invalid input, but the running control channel
    // must also preserve its old generation when requested directly.
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    control.write_all(b"reload\n")?;
    let mut result = String::new();
    control.read_to_string(&mut result)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&result)?["reloaded"],
        false
    );
    status(&server.request("GET", "/data.txt", "")?, 200);
    let replacement = server.scratch.write("new-public/data.txt", "replacement")?;
    let new_root = replacement.parent().ok_or("missing parent")?;
    let new_text = server.text.replace(
        &format!(
            "static {}",
            zubio::config::quote(&server.scratch.path().join("public").to_string_lossy())
        ),
        &format!(
            "static {}",
            zubio::config::quote(&new_root.to_string_lossy())
        ),
    );
    fs::write(&server.config, &new_text)?;
    assert!(server.reload()?);
    assert_eq!(
        body(&server.request("GET", "/data.txt", "")?),
        "replacement"
    );
    assert_eq!(zubioctl::control(&server.config, false)?["generation"], 2);
    fs::write(
        &server.config,
        server
            .text
            .replace("idle_timeout_seconds 3", "idle_timeout_seconds 4"),
    )?;
    assert!(!server.reload()?);
    assert_eq!(
        body(&server.request("GET", "/data.txt", "")?),
        "replacement"
    );
    fs::write(&server.config, &new_text)?;
    for _ in 0..6 {
        assert!(server.reload()?, "completed generations should be released");
    }
    assert_eq!(zubioctl::control(&server.config, false)?["generation"], 8);
    Ok(())
}

#[test]
fn admission_is_bounded_and_shutdown_closes_idle_connections() -> Result {
    let mut server = Server::new(
        false,
        "    active_requests 1\n    per_peer_requests 1\n    http2_streams_per_connection 1",
    )?;
    let mut first = server.socket()?;
    first.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    let mut interim = [0; 1024];
    let count = first.read(&mut interim)?;
    assert!(std::str::from_utf8(&interim[..count])?.starts_with("HTTP/1.1 100 "));
    assert_eq!(
        zubioctl::control(&server.config, false)?["active_requests"],
        1
    );
    status(&server.request("GET", "/data.txt", "")?, 503);
    let diagnosis = Command::new(common::tool_binary("zubioctl"))
        .args(["diagnose", "--config"])
        .arg(&server.config)
        .output()?;
    assert!(diagnosis.status.success());
    let text = std::str::from_utf8(&diagnosis.stdout)?;
    assert!(
        text.contains("global request limit (active_requests)"),
        "{text}"
    );
    assert!(!text.contains("per_peer_requests"));
    first.write_all(b"body")?;
    let mut response = String::new();
    first.read_to_string(&mut response)?;
    status(&response, 200);
    let mut idle = server.socket()?;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&server.child),
        rustix::process::Signal::TERM,
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = server.child.try_wait()? {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "shutdown exceeded its deadline");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut byte = [0];
    match idle.read(&mut byte) {
        Ok(0) | Err(_) => {}
        Ok(_) => return Err("idle connection remained active".into()),
    }
    assert!(!server.scratch.path().join("control.sock").exists());
    Ok(())
}

#[test]
fn changing_forwarded_identity_cannot_bypass_physical_peer_admission() -> Result {
    let server = Server::configured(
        false,
        "    active_requests 2\n    per_peer_requests 1\n    http2_streams_per_connection 1",
        "127.0.0.1:0",
        false,
        |text| {
            text.replacen(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    client_ip cf-connecting-ip 127.0.0.0/8",
                1,
            )
        },
    )?;
    let mut first = server.socket()?;
    first.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nCF-Connecting-IP: 198.51.100.1\r\nConnection: close\r\n\r\n")?;
    let mut interim = [0; 1024];
    let count = first.read(&mut interim)?;
    assert!(std::str::from_utf8(&interim[..count])?.starts_with("HTTP/1.1 100 "));
    status(
        &server.request("GET", "/data.txt", "CF-Connecting-IP: 198.51.100.2\r\n")?,
        503,
    );
    let snapshot = zubioctl::control(&server.config, false)?;
    let rejected = &snapshot["admission_rejections"];
    assert_eq!(rejected["per_peer_requests"], 1);
    assert_eq!(rejected["active_requests"], 0);
    assert_eq!(rejected["request_buffers"], 0);
    first.write_all(b"body")?;
    let mut response = String::new();
    first.read_to_string(&mut response)?;
    status(&response, 200);
    status(
        &server.request("GET", "/data.txt", "CF-Connecting-IP: 198.51.100.2\r\n")?,
        200,
    );
    Ok(())
}

#[test]
fn configured_target_and_header_limits_are_enforced() -> Result {
    let server = Server::new(false, "    request_target_bytes 16384")?;
    let path = format!("/{}file", "directory/".repeat(900));
    // This exceeds the default 8 KiB target budget, but this configuration
    // permits it. A missing or kernel-unrepresentable resource is still 404.
    status(&server.request("GET", &path, "")?, 404);
    let path = format!("/{}file", "directory/".repeat(1700));
    status(&server.request("GET", &path, "")?, 414);
    let headers = (0..97)
        .map(|n| format!("X-Test-{n}: value\r\n"))
        .collect::<String>();
    status(&server.request("GET", "/", &headers)?, 431);
    Ok(())
}

#[test]
fn large_pool_and_balancer_status_stays_within_the_operator_response_budget() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        let upstreams = "upstream member_a http {\n    authority \"backend.test\"\n    tcp 127.0.0.1:9\n}\nupstream member_b http {\n    authority \"backend.test\"\n    tcp 127.0.0.1:9\n}\nbalancer cluster {\n    member member_a\n    member member_b\n}\n\n";
        let text = text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!("{upstreams}site \"one.test\" \"alias.test\" {{"),
            1,
        );
        let mut routes = String::new();
        for index in 0..130 {
            routes.push_str(&format!(
                "    route /direct_{index} {{\n        proxy member_a\n    }}\n"
            ));
        }
        for index in 0..32 {
            routes.push_str(&format!(
                "    route /balanced_{index} {{\n        proxy cluster\n    }}\n"
            ));
        }
        text.replacen(
            "}\n\nsite \"two.test\" {",
            &format!("{routes}}}\n\nsite \"two.test\" {{"),
            1,
        )
    })?;
    let status = zubioctl::control(&server.config, false)?;
    assert!(serde_json::to_vec(&status)?.len() <= 65_536);
    assert_eq!(status["pools_total"], 130);
    assert_eq!(status["balancers_total"], 32);
    assert_eq!(status["status_truncated"], true);
    assert_eq!(status["upstream_connections"], 0);
    assert!(
        status["pools"]
            .as_array()
            .is_some_and(|pools| pools.len() <= 128)
    );
    Ok(())
}

#[test]
fn source_guards_use_socket_peers_and_compose_without_fallthrough() -> Result {
    let server = Server::new(false, "")?;
    let site_marker = "    well_known \"/.well-known/acme-challenge/\"";
    for (policy, expected) in [
        ("        allow 127.0.0.0/8", 200),
        ("        allow", 403),
        ("        allow 10.0.0.0/8", 403),
        ("        allow 127.0.0.0/8\n        deny 127.0.0.1/32", 403),
    ] {
        let text = server.text.replace(
            site_marker,
            &format!("{site_marker}\n    access {{\n{policy}\n    }}"),
        );
        fs::write(&server.config, text)?;
        assert!(server.reload()?);
        status(
            &server.request(
                "GET",
                "/data.txt",
                "Forwarded: for=10.0.0.1\r\nX-Forwarded-For: 10.0.0.1\r\nX-Real-IP: 10.0.0.1\r\n",
            )?,
            expected,
        );
    }
    let text = server.text.replacen(
        "    route / {",
        "    route / {\n        access {\n            allow\n        }",
        1,
    );
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/data.txt", "")?, 403);
    Ok(())
}

#[test]
fn ipv6_listeners_are_explicitly_separate_from_ipv4() -> Result {
    let server = Server::new_bind(false, "", "[::]:0")?;
    status(&server.request("GET", "/data.txt", "")?, 200);
    let ipv4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, server.address.port()))?;
    drop(ipv4);
    Ok(())
}

#[test]
fn special_files_and_racing_replacements_never_expose_outside_data() -> Result {
    let server = Server::new(false, "")?;
    use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
    let fifo = server.scratch.path().join("public/pipe");
    mknodat(
        CWD,
        &fifo,
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        makedev(0, 0),
    )?;
    let before = Instant::now();
    status(&server.request("GET", "/pipe", "")?, 403);
    assert!(before.elapsed() < Duration::from_secs(2));
    fs::create_dir(server.scratch.path().join("public/empty"))?;
    status(&server.request("GET", "/empty/", "")?, 403);
    let raced = server.scratch.path().join("public/raced.txt");
    fs::write(&raced, "inside document root")?;
    let outside = server.scratch.path().join("private.txt");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let replacement = raced.with_extension("replacement");
        while !flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::remove_file(&replacement);
            if std::os::unix::fs::symlink(&outside, &replacement).is_ok() {
                let _ = fs::rename(&replacement, &raced);
            }
            let _ = fs::remove_file(&replacement);
            let _ = fs::write(&replacement, "inside document root");
            let _ = fs::rename(&replacement, &raced);
        }
    });
    let result = (|| -> Result {
        for _ in 0..100 {
            let response = server.request("GET", "/raced.txt", "")?;
            if body(&response).contains("outside document root") {
                return Err("outside file exposed".into());
            }
            if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.1 403 ") {
                return Err("unexpected race response".into());
            }
        }
        Ok(())
    })();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    thread.join().map_err(|_| "replacement worker panicked")?;
    result
}

#[test]
fn slow_readers_release_budgets_without_buffering_whole_files() -> Result {
    let server = Server::new(
        false,
        "    connections 8\n    per_peer_connections 8\n    handshakes 8\n    active_requests 4\n    per_peer_requests 4\n    http2_streams_per_connection 4\n    buffered_bytes 4194304",
    )?;
    let file = fs::File::create(server.scratch.path().join("public/large.bin"))?;
    file.set_len(512 * 1024 * 1024)?;
    let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
    let rss = || -> Result<u64> {
        let status = fs::read_to_string(proc.join("status"))?;
        let value = status
            .lines()
            .find(|line| line.starts_with("VmRSS:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or("missing RSS")?;
        Ok(value.parse::<u64>()? * 1024)
    };
    let before_rss = rss()?;
    let before_fds = fs::read_dir(proc.join("fd"))?.count();
    let mut peak_rss = before_rss;
    for _ in 0..2 {
        let mut sockets = Vec::new();
        for _ in 0..8 {
            let mut socket = server.socket()?;
            socket2::SockRef::from(&socket).set_recv_buffer_size(1024)?;
            let _ = socket.write_all(
                b"GET /large.bin HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
            );
            sockets.push(socket);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut observed_active = false;
        loop {
            let status = zubioctl::control(&server.config, false)?;
            let active = status["active_requests"]
                .as_u64()
                .ok_or("missing active counter")?;
            observed_active |= active > 0;
            assert!(active <= 4);
            assert!(status["connections"].as_u64().unwrap_or(u64::MAX) <= 8);
            assert!(
                status["buffer_reserved_bytes"].as_u64().unwrap_or(u64::MAX) <= 4 * 1024 * 1024
            );
            peak_rss = peak_rss.max(rss()?);
            if observed_active && active == 0 && status["connections"] == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "slow readers retained resources past progress deadline"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        drop(sockets);
    }
    // A scenario-specific regression ceiling, not a production RSS budget.
    assert!(
        peak_rss <= before_rss + 64 * 1024 * 1024,
        "large responses were buffered or allocations grew unexpectedly"
    );
    assert!(fs::read_dir(proc.join("fd"))?.count() <= before_fds + 4);
    eprintln!(
        "slow-reader scenario: baseline RSS={before_rss}, peak RSS={peak_rss}; 4 MiB reservation budget; 512 MiB files"
    );
    Ok(())
}

#[test]
fn tls_h1_and_h2_enforce_sni_authority_and_stream_files() -> Result {
    let server = Server::new(true, "")?;
    let text = server
        .text
        .replacen(
            "site \"one.test\" \"alias.test\" {",
            "site \"one.test\" \"alias.test\" {\n    header add X-TLS-Policy once",
            1,
        )
        .replace(
            "}\n\nsite \"two.test\" {",
            "    route /moved {\n        redirect 308 \"https://destination.test/new\" {\n            append_path true\n            query preserve_if_absent\n        }\n    }\n}\n\nsite \"two.test\" {",
        );
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let pem = fs::read(server.scratch.path().join("tls.pem"))?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&pem)?)?;
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            zubio::config::ring_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config.clone()));
        let mut socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        socket.read_to_string(&mut response).await?;
        status(&response, 421);
        assert_eq!(header(&response, "x-tls-policy"), None);
        let mut socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        socket
            .write_all(b"GET /data.txt HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        socket.read_to_string(&mut response).await?;
        assert_eq!(body(&response), "0123456789");
        assert_eq!(header(&response, "x-tls-policy"), Some("once"));
        let unknown = connector
            .connect(
                ServerName::try_from("unknown.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await;
        assert!(unknown.is_err());
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let socket = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("range", "bytes=2-5")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = tokio::time::timeout(Duration::from_secs(5), response).await??;
        assert_eq!(response.status(), 206);
        assert_eq!(response.headers()["x-tls-policy"], "once");
        let mut receive = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = receive.data().await {
            let data = data?;
            receive.flow_control().release_capacity(data.len())?;
            bytes.extend_from_slice(&data);
        }
        assert_eq!(bytes, b"2345");
        let request = http::Request::builder()
            .method("POST")
            .uri("https://alias.test/moved/space%20name?q=%26")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = response.await?;
        assert_eq!(response.status(), 308);
        assert_eq!(
            response.headers()["location"],
            "https://destination.test/new/space%20name?q=%26"
        );
        assert_eq!(response.headers().get_all("x-tls-policy").iter().count(), 1);
        assert!(response.into_body().data().await.is_none());
        let request = http::Request::builder()
            .uri("https://one.test/denied")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = response.await?;
        assert_eq!(response.status(), 403);
        assert_eq!(response.headers()["x-tls-policy"], "once");
        let request = http::Request::builder().uri("https://two.test/").body(())?;
        let (response, _) = client.send_request(request, true)?;
        assert_eq!(response.await?.status(), 421);
        let request = http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("expect", "100-continue")
            .header("content-length", "4")
            .body(())?;
        let (mut response, mut send) = client.send_request(request, false)?;
        let interim = tokio::time::timeout(
            Duration::from_secs(5),
            futures_util::future::poll_fn(|cx| response.poll_informational(cx)),
        )
        .await?
        .ok_or("missing HTTP/2 continue")??;
        assert_eq!(interim.status(), 100);
        send.send_data(bytes::Bytes::from_static(b"body"), true)?;
        assert_eq!(response.await?.status(), 200);
        task.abort();
        let status_before = zubioctl::control(&server.config, false)?;
        assert!(status_before["tls_expiry_unix"].is_i64());
        assert_eq!(status_before["tls_expiring_within_30_days"], true);
        let mut abusive = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let mut frames = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        frames.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS
        frames.extend_from_slice(&[0, 0, 13, 1, 1, 0, 0, 0, 1]); // unfinished HEADERS
        frames.extend_from_slice(b"\x82\x87\x84\x01\x08one.test"); // valid pseudo-headers; no END_HEADERS
        for _ in 0..8 {
            frames.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 0, 1]);
        }
        abusive.write_all(&frames).await?;
        let mut bytes = Vec::new();
        // The library's continuation budget must disconnect without dispatching.
        let result =
            tokio::time::timeout(Duration::from_secs(5), abusive.read_to_end(&mut bytes)).await?;
        if let Err(error) = result {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ));
        }
        let status_after = zubioctl::control(&server.config, false)?;
        assert_eq!(status_after["requests"], status_before["requests"]);
        // An invalid certificate candidate cannot replace the active TLS config.
        let certificate = server.scratch.path().join("tls.pem");
        let original = fs::read(&certificate)?;
        fs::write(&certificate, "invalid certificate candidate")?;
        assert!(!server.reload()?);
        let _still_valid = connector
            .connect(
                ServerName::try_from("one.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        fs::write(&certificate, original)?;
        assert!(server.reload()?);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

#[test]
fn separate_tls_intermediate_completes_verified_handshake_and_reload_is_transactional() -> Result {
    let material = common::Scratch::new()?;
    common::tls_chain::generate(&material)?;
    let server = Server::new(true, "")?;
    for name in ["tls.pem", "tls.key"] {
        fs::copy(material.path().join(name), server.scratch.path().join(name))?;
    }
    assert!(server.reload()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        material.path().join("root.pem"),
    )?)?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        zubio::config::ring_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    async fn request(
        connector: &tokio_rustls::TlsConnector,
        address: SocketAddr,
    ) -> Result<(usize, String)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut socket = connector
                .connect(
                    ServerName::try_from("one.test")?,
                    tokio::net::TcpStream::connect(address).await?,
                )
                .await?;
            let count = socket
                .get_ref()
                .1
                .peer_certificates()
                .ok_or("missing peer chain")?
                .len();
            socket
                .write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")
                .await?;
            let mut response = String::new();
            socket.read_to_string(&mut response).await?;
            Ok((count, response))
        })
        .await?
    }
    assert!(
        runtime
            .block_on(request(&connector, server.address))
            .is_err(),
        "leaf alone cannot establish this trust chain"
    );
    let chain_path = material.path().join("chain.pem");
    let text = server.text.replace(
        "    tls {\n",
        &format!(
            "    tls {{\n        chain_certificate {}\n",
            zubio::config::quote(&chain_path.to_string_lossy()),
        ),
    );
    fs::write(&server.config, &text)?;
    assert!(server.reload()?);
    let (count, response) = runtime.block_on(request(&connector, server.address))?;
    assert_eq!(count, 2);
    status(&response, 200);
    assert_eq!(body(&response), "0123456789");
    // A primary fullchain plus the separate chain must not duplicate the intermediate.
    let mut fullchain = fs::read(material.path().join("tls.pem"))?;
    fullchain.extend(fs::read(&chain_path)?);
    fs::write(server.scratch.path().join("tls.pem"), fullchain)?;
    assert!(server.reload()?);
    assert_eq!(runtime.block_on(request(&connector, server.address))?.0, 2);
    let generation = zubioctl::control(&server.config, false)?["generation"].clone();
    fs::write(&chain_path, "broken chain candidate")?;
    assert!(!server.reload()?);
    assert_eq!(
        zubioctl::control(&server.config, false)?["generation"],
        generation
    );
    assert_eq!(runtime.block_on(request(&connector, server.address))?.0, 2);
    Ok(())
}

#[test]
fn worker_settings_require_restart_and_preserve_the_active_generation() -> Result {
    let server = Server::new(false, "")?;
    let current = common::frontend_workers()?;
    for (from, to) in [
        (
            format!("frontend_workers {current}"),
            format!("frontend_workers {}", if current == 1 { 2 } else { 1 }),
        ),
        (
            "runtime {".to_owned(),
            "runtime {\n    worker_queue_capacity 1".to_owned(),
        ),
    ] {
        fs::write(&server.config, server.text.replacen(&from, &to, 1))?;
        assert!(!server.reload()?);
        assert_eq!(zubioctl::control(&server.config, false)?["generation"], 1);
        status(&server.request("GET", "/data.txt", "")?, 200);
    }
    Ok(())
}

#[test]
fn workers_share_global_request_admission_and_release_after_shutdown() -> Result {
    let mut server = Server::new(
        false,
        "    active_requests 4\n    per_peer_requests 4\n    http2_streams_per_connection 4",
    )?;
    let workers = common::frontend_workers()?;
    let mut uploads = Vec::new();
    for _ in 0..4 {
        let mut socket = server.socket()?;
        socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
        let mut response = [0; 1024];
        let n = socket.read(&mut response)?;
        assert!(std::str::from_utf8(&response[..n])?.starts_with("HTTP/1.1 100 "));
        uploads.push(socket);
    }
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["frontend_workers"], workers);
    assert_eq!(state["active_requests"], 4);
    let active_workers = state["workers"]
        .as_array()
        .ok_or("missing worker snapshots")?
        .iter()
        .filter(|worker| worker["active"].as_u64().is_some_and(|n| n > 0))
        .count();
    assert_eq!(active_workers, usize::try_from(workers.min(4))?);
    for _ in 0..8 {
        status(&server.request("GET", "/data.txt", "")?, 503);
    }
    assert_eq!(
        zubioctl::control(&server.config, false)?["active_requests"],
        4
    );
    for mut socket in uploads {
        socket.write_all(b"body")?;
        let mut response = String::new();
        socket.read_to_string(&mut response)?;
        status(&response, 200);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let state = zubioctl::control(&server.config, false)?;
        if state["connections"] == 0 && state["active_requests"] == 0 {
            assert_eq!(state["buffer_reserved_bytes"], 0);
            assert_eq!(state["worker_failed"], false);
            break;
        }
        assert!(Instant::now() < deadline, "worker leases did not return");
        std::thread::sleep(Duration::from_millis(5));
    }
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&server.child),
        rustix::process::Signal::TERM,
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.child.try_wait()?.is_none() {
        assert!(Instant::now() < deadline, "worker shutdown stalled");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(server.child.wait()?.success());
    assert!(!server.scratch.path().join("control.sock").exists());
    Ok(())
}

fn agent_server(tls: bool, markdown: bool, policy: &str, routes: &str) -> Result<Server> {
    Server::configured(tls, "", "127.0.0.1:0", tls, |mut text| {
        if markdown {
            text = text.replace(
                "utf8_text true",
                "utf8_text true\n            representation {\n                markdown_variants true\n            }",
            );
        }
        if !policy.is_empty() {
            text = text.replace(
                "    well_known \"/.well-known/acme-challenge/\"",
                &format!(
                    "    well_known \"/.well-known/acme-challenge/\"\n    agent_policy {{\n{policy}    }}"
                ),
            );
        }
        let second = "}\n\nsite \"two.test\" {";
        text.replacen(second, &format!("{routes}{second}"), 1)
    })
}
fn has_vary_accept(response: &str) -> bool {
    response
        .split("\r\n\r\n")
        .next()
        .into_iter()
        .flat_map(|h| h.split("\r\n"))
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("vary"))
        .any(|(_, value)| {
            value
                .split(',')
                .any(|part| part.trim() == "*" || part.trim().eq_ignore_ascii_case("accept"))
        })
}

#[test]
fn markdown_negotiation_is_opt_in_and_uses_preferences_not_user_agent() -> Result {
    for enabled in [false, true] {
        let server = agent_server(false, enabled, "", "")?;
        server.scratch.write("public/page.html", "human HTML")?;
        server.scratch.write("public/page.md", "# agent Markdown")?;
        for (accept, expected) in [
            ("text/markdown", enabled),
            ("text/html, text/markdown;q=0.5", false),
            ("text/markdown;q=0", false),
            ("*/*", false),
            ("text/*", false),
            ("text/html,text/markdown", false),
        ] {
            let response = server.request(
                "GET",
                "/page.html",
                &format!("Accept: {accept}\r\nUser-Agent: AI-Agent\r\n"),
            )?;
            status(&response, 200);
            assert_eq!(
                body(&response),
                if expected {
                    "# agent Markdown"
                } else {
                    "human HTML"
                }
            );
            assert_eq!(has_vary_accept(&response), enabled);
            if expected {
                assert_eq!(
                    header(&response, "content-type"),
                    Some("text/markdown; charset=utf-8")
                );
            }
        }
        assert_eq!(
            body(&server.request("GET", "/page.html", "User-Agent: AI-Agent\r\n")?),
            "human HTML"
        );
        let malformed = server.request("GET", "/page.html", "Accept: text/markdown;q=9\r\n")?;
        status(&malformed, if enabled { 400 } else { 200 });
        if enabled {
            assert!(has_vary_accept(&malformed));
        }
    }
    Ok(())
}

#[test]
fn markdown_variants_support_head_ranges_and_partition_validators_and_missing_fallbacks() -> Result
{
    let server = agent_server(false, true, "", "")?;
    server.scratch.write("public/page.html", "same bytes")?;
    fs::hard_link(
        server.scratch.path().join("public/page.html"),
        server.scratch.path().join("public/page.md"),
    )?;
    let html = server.request("GET", "/page.html", "")?;
    let etag = header(&html, "etag").ok_or("HTML tag missing")?;
    let md = server.request(
        "GET",
        "/page.html",
        &format!("Accept: text/markdown\r\nIf-None-Match: {etag}\r\n"),
    )?;
    status(&md, 200);
    assert_ne!(header(&md, "etag"), Some(etag));
    assert_eq!(body(&md), "same bytes");
    let tag = header(&md, "etag").ok_or("Markdown tag missing")?;
    let cached = server.request(
        "GET",
        "/page.html",
        &format!("Accept: text/markdown\r\nIf-None-Match: {tag}\r\n"),
    )?;
    status(&cached, 304);
    assert!(has_vary_accept(&cached));
    assert!(body(&cached).is_empty());
    let head = server.request("HEAD", "/page.html", "Accept: text/markdown\r\n")?;
    status(&head, 200);
    assert_eq!(header(&head, "content-length"), Some("10"));
    assert!(body(&head).is_empty());
    let range = server.request(
        "GET",
        "/page.html",
        "Accept: text/markdown\r\nRange: bytes=0-3\r\n",
    )?;
    status(&range, 206);
    assert_eq!(body(&range), "same");
    assert!(has_vary_accept(&range));
    let unsatisfied = server.request(
        "GET",
        "/page.html",
        "Accept: text/markdown\r\nRange: bytes=100-110\r\n",
    )?;
    status(&unsatisfied, 416);
    assert!(has_vary_accept(&unsatisfied));
    server
        .scratch
        .write("public/only.md", "Markdown without HTML")?;
    let missing = server.request("GET", "/only.html", "")?;
    status(&missing, 404);
    assert!(has_vary_accept(&missing));
    assert_eq!(
        body(&server.request("GET", "/only.html", "Accept: text/markdown\r\n")?),
        "Markdown without HTML"
    );
    status(
        &server.request("GET", "/only.html/", "Accept: text/markdown\r\n")?,
        404,
    );
    assert_eq!(
        body(&server.request(
            "GET",
            "/only.html",
            "Accept: text/html, text/markdown;q=0.5\r\n"
        )?),
        "Markdown without HTML"
    );
    server
        .scratch
        .write("public/html-only.html", "HTML fallback")?;
    assert_eq!(
        body(&server.request("GET", "/html-only.html", "Accept: text/markdown\r\n")?),
        "HTML fallback"
    );
    Ok(())
}

#[test]
fn markdown_siblings_and_indexes_cannot_bypass_deny_or_distinct_route_selection() -> Result {
    let rules = "    exact /private.md {\n        deny\n    }\n    exact /locked/index.html {\n        deny\n    }\n    exact /md-locked/index.md {\n        deny\n    }\n    exact /other.md {\n        redirect \"https://two.test/\"\n    }\n";
    let server = agent_server(false, true, "", rules)?;
    for name in ["private", "other"] {
        server
            .scratch
            .write(&format!("public/{name}.html"), "public HTML")?;
        server
            .scratch
            .write(&format!("public/{name}.md"), "PRIVATE MARKDOWN")?;
        let response =
            server.request("GET", &format!("/{name}.html"), "Accept: text/markdown\r\n")?;
        assert_eq!(body(&response), "public HTML");
        assert!(!response.contains("PRIVATE MARKDOWN"));
    }
    for dir in ["locked", "md-locked"] {
        server
            .scratch
            .write(&format!("public/{dir}/index.html"), "public HTML")?;
        server
            .scratch
            .write(&format!("public/{dir}/index.md"), "PRIVATE MARKDOWN")?;
    }
    status(
        &server.request("GET", "/locked/", "Accept: text/markdown\r\n")?,
        403,
    );
    assert_eq!(
        body(&server.request("GET", "/md-locked/", "Accept: text/markdown\r\n")?),
        "public HTML"
    );
    server
        .scratch
        .write("public/folder/index.md", "# Directory Markdown")?;
    assert_eq!(
        body(&server.request("GET", "/folder/", "Accept: text/markdown\r\n")?),
        "# Directory Markdown"
    );
    let redirect = server.request("GET", "/folder?x=1", "Accept: text/markdown\r\n")?;
    status(&redirect, 308);
    assert!(has_vary_accept(&redirect));
    assert_eq!(
        header(&redirect, "location"),
        Some("http://one.test/folder/?x=1")
    );
    server
        .scratch
        .write("public/md-only/index.md", "# Markdown index only")?;
    assert_eq!(
        body(&server.request("GET", "/md-only/", "Accept: text/markdown\r\n")?),
        "# Markdown index only"
    );
    Ok(())
}

#[test]
fn markdown_resolution_rejects_symlinks_and_keeps_cache_partition_after_header_rules() -> Result {
    let server = agent_server(false, true, "", "")?;
    server.scratch.write("public/page.html", "public HTML")?;
    std::os::unix::fs::symlink(
        server.scratch.path().join("private.txt"),
        server.scratch.path().join("public/page.md"),
    )?;
    let denied = server.request("GET", "/page.html", "Accept: text/markdown\r\n")?;
    status(&denied, 403);
    assert!(has_vary_accept(&denied));
    assert!(!denied.contains("outside document root"));
    fs::remove_file(server.scratch.path().join("public/page.md"))?;
    server
        .scratch
        .write("public/page.md", "# public Markdown")?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = stop.clone();
    let root = server.scratch.path().join("public");
    let outside = server.scratch.path().join("private.txt");
    let worker = std::thread::spawn(move || -> std::io::Result<()> {
        let page = root.join("page.md");
        let held = root.join("inside-held");
        let link = root.join("link-held");
        std::os::unix::fs::symlink(outside, &link)?;
        while !stopping.load(std::sync::atomic::Ordering::Relaxed) {
            fs::rename(&page, &held)?;
            fs::rename(&link, &page)?;
            fs::rename(&page, &link)?;
            fs::rename(&held, &page)?;
        }
        Ok(())
    });
    let result = (|| -> Result {
        for _ in 0..100 {
            let response = server.request("GET", "/page.html", "Accept: text/markdown\r\n")?;
            assert!(!response.contains("outside document root"));
            if response.starts_with("HTTP/1.1 200 ") {
                assert!(["public HTML", "# public Markdown"].contains(&body(&response)));
            } else {
                assert!(
                    response.starts_with("HTTP/1.1 403 ") || response.starts_with("HTTP/1.1 404 ")
                );
            }
        }
        Ok(())
    })();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    worker
        .join()
        .map_err(|_| "Markdown replacement worker panicked")??;
    result?;
    let text = server.text.replacen(
        "    route / {\n",
        "    route / {\n        header set Vary Accept-Encoding\n",
        1,
    );
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    let response = server.request("GET", "/page.html", "Accept: text/markdown\r\n")?;
    assert!(has_vary_accept(&response));
    assert!(
        response
            .to_ascii_lowercase()
            .contains("vary: accept-encoding")
    );
    assert_eq!(body(&response), "# public Markdown");
    Ok(())
}

const AGENT_POLICY: &str = "        title \"Example Docs\"\n        description \"Public agent guidance\"\n        markdown_paths \"/page.md\"\n        documentation_paths \"/docs/\"\n        requests_per_minute 60\n        token_budget 4096\n";
#[test]
fn generated_agent_policy_is_opt_in_site_scoped_conditional_and_never_reflects_host_or_query()
-> Result {
    let server = agent_server(false, false, AGENT_POLICY, "")?;
    for path in [
        "/llms.txt",
        "/.well-known/llms.txt",
        "/llms.txt?token_budget=999999",
    ] {
        let response = server.raw(
            format!("GET {path} HTTP/1.1\r\nHost: ALIAS.test:12345\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        status(&response, 200);
        assert_eq!(
            header(&response, "content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert!(body(&response).starts_with("# Example Docs\n"));
        assert!(body(&response).contains("http://one.test/page.md"));
        assert!(!body(&response).contains("ALIAS.test"));
        assert!(!body(&response).contains("999999"));
        assert_eq!(header(&response, "cache-control"), Some("no-store"));
    }
    let head = server.request("HEAD", "/llms.txt", "")?;
    status(&head, 200);
    assert!(body(&head).is_empty());
    status(
        &server.request("GET", "/llms.txt", "If-None-Match: *\r\n")?,
        304,
    );
    status(
        &server.request("GET", "/llms.txt", "If-Match: \"unknown\"\r\n")?,
        412,
    );
    status(&server.request("POST", "/llms.txt", "")?, 405);
    status(&server.request("GET", "/.well-known/private.txt", "")?, 403);
    let other =
        server.raw(b"GET /llms.txt HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n")?;
    status(&other, 308);
    Ok(())
}

#[test]
fn generated_agent_policy_honors_matching_denies_and_works_without_a_matching_route() -> Result {
    let rules = "    exact /llms.txt {\n        deny\n    }\n";
    let server = agent_server(false, false, AGENT_POLICY, rules)?;
    status(&server.request("GET", "/llms.txt", "")?, 403);
    status(&server.request("GET", "/.well-known/llms.txt", "")?, 200);
    let text = server.text.replacen("route / {", "route /assets {", 1);
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    // There is no route covering the convenience alias; site access still applies.
    status(&server.request("GET", "/.well-known/llms.txt", "")?, 200);
    let text = fs::read_to_string(&server.config)?.replacen(
        "site \"one.test\" \"alias.test\" {",
        "site \"one.test\" \"alias.test\" {\n    access {\n        allow\n    }",
        1,
    );
    fs::write(&server.config, text)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/.well-known/llms.txt", "")?, 403);
    Ok(())
}

#[test]
fn agent_policy_reload_updates_memory_and_can_be_disabled_without_files() -> Result {
    let server = agent_server(false, false, AGENT_POLICY, "")?;
    assert!(!server.scratch.path().join("public/llms.txt").exists());
    fs::write(
        &server.config,
        server.text.replace("Example Docs", "Updated Docs"),
    )?;
    assert!(server.reload()?);
    assert!(body(&server.request("GET", "/llms.txt", "")?).contains("Updated Docs"));
    fs::write(
        &server.config,
        server.text.replace(
            "    agent_policy {\n",
            "    agent_policy {\n        unknown true\n",
        ),
    )?;
    // Direct control verifies rollback even if operator validation rejects first.
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    control.write_all(b"reload\n")?;
    let mut reply = String::new();
    control.read_to_string(&mut reply)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["reloaded"],
        false
    );
    assert!(body(&server.request("GET", "/llms.txt", "")?).contains("Updated Docs"));

    // Restore valid input for the operator client and remove the opt-in block.
    fs::write(
        &server.config,
        server
            .text
            .replace(&format!("    agent_policy {{\n{AGENT_POLICY}    }}\n"), ""),
    )?;
    assert!(server.reload()?);
    status(&server.request("GET", "/llms.txt", "")?, 404);
    Ok(())
}

#[test]
fn generated_agent_policy_never_connects_to_the_matched_proxy_or_fastcgi_handler() -> Result {
    for fastcgi in [false, true] {
        let backend = TcpListener::bind("127.0.0.1:0")?;
        backend.set_nonblocking(true)?;
        let endpoint = backend.local_addr()?;
        let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
            let static_line = text
                .lines()
                .find(|line| line.trim_start().starts_with("static "))
                .unwrap_or_else(|| panic!("fixture root missing"))
                .to_owned();
            let root = static_line
                .trim()
                .strip_prefix("static ")
                .and_then(|s| s.strip_suffix(" {"))
                .unwrap_or_else(|| panic!("fixture root syntax missing"))
                .trim_matches('"');
            let script = PathBuf::from(root).join("index.php");
            let handler_block = if fastcgi {
                format!(
                    "        fastcgi inert {{\n            script {}\n            script_name \"/index.php\"\n        }}",
                    zubio::config::quote(&script.to_string_lossy()),
                )
            } else {
                "        proxy inert".into()
            };
            let old_block = format!("{static_line}\n            utf8_text true\n        }}");
            let text = text.replacen(&old_block, &handler_block, 1);
            let upstream = if fastcgi {
                format!(
                    "upstream inert fastcgi {{\n    tcp {endpoint}\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\n\n"
                )
            } else {
                format!(
                    "upstream inert http {{\n    authority \"inert.test\"\n    tcp {endpoint}\n}}\n\n"
                )
            };
            text.replacen(
                "site \"one.test\" \"alias.test\" {",
                &format!("{upstream}site \"one.test\" \"alias.test\" {{"),
                1,
            )
            .replace(
                "    well_known \"/.well-known/acme-challenge/\"",
                &format!(
                    "    well_known \"/.well-known/acme-challenge/\"\n    agent_policy {{\n{AGENT_POLICY}    }}"
                ),
            )
        })?;
        for path in ["/llms.txt", "/.well-known/llms.txt"] {
            status(&server.request("GET", path, "")?, 200);
        }
        assert_eq!(
            backend
                .accept()
                .err()
                .ok_or("policy contacted upstream")?
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let state = zubioctl::control(&server.config, false)?;
            if state["connections"] == 0 && state["active_requests"] == 0 {
                for key in [
                    "upstream_connections",
                    "spool_reserved_bytes",
                    "spool_uploads_active",
                    "blocking_tasks_active",
                    "buffer_reserved_bytes",
                ] {
                    assert_eq!(state[key], 0, "{key}");
                }
                break;
            }
            assert!(
                Instant::now() < deadline,
                "policy request did not release admission"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Ok(())
}

#[tokio::test]
async fn http2_markdown_and_agent_policy_preserve_transport_and_site_isolation() -> Result {
    use rustls::pki_types::ServerName;
    let server = agent_server(true, true, AGENT_POLICY, "")?;
    server.scratch.write("public/page.html", "HTML")?;
    server.scratch.write("public/page.md", "# Markdown")?;
    let io = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(io).await?;
    let driver = tokio::spawn(connection);
    for (path, expected) in [
        ("/page.html", "# Markdown"),
        ("/.well-known/llms.txt", "# Example Docs"),
    ] {
        let request = http::Request::builder()
            .uri(format!("https://alias.test{path}"))
            .header("accept", "text/markdown")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        if path == "/page.html" {
            assert!(
                response
                    .headers()
                    .get_all(http::header::VARY)
                    .iter()
                    .any(|v| v.as_bytes() == b"Accept")
            );
        }
        let bytes = response
            .body_mut()
            .data()
            .await
            .ok_or("missing H2 response")??;
        assert!(std::str::from_utf8(&bytes)?.starts_with(expected));
    }
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://two.test/llms.txt")
            .body(())?,
        true,
    )?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), response)
            .await??
            .status(),
        421
    );
    driver.abort();
    let mut plain = TcpStream::connect(
        server
            .plaintext_address
            .ok_or("missing plaintext listener")?,
    )?;
    plain.set_read_timeout(Some(Duration::from_secs(3)))?;
    plain.write_all(b"GET /llms.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")?;
    let mut response = String::new();
    plain.read_to_string(&mut response)?;
    status(&response, 421);
    Ok(())
}

fn conversion_server(extra: &str) -> Result<Server> {
    Server::configured(false, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "utf8_text true",
            &format!(
                "utf8_text true
            representation {{
                html_to_markdown true
                {extra}
            }}"
            ),
            1,
        )
    })
}

#[test]
fn markdown_conversion_query_negotiation_and_cache() -> Result {
    let server = conversion_server(
        "format_query true\n                markdown_variants true\n                markdown_html {}",
    )?;
    let html = "<head><title>Hidden</title></head><h1>A &amp; B</h1><p>Hello <b>world</b></p><script>hidden</script>";
    server.scratch.write("public/index.html", html)?;
    let normal = server.request("GET", "/", "")?;
    assert_eq!(body(&normal), html);
    assert!(has_vary_accept(&normal));
    assert_eq!(
        header(&normal, "link"),
        Some("<?fmt=md>; rel=\"alternate\"; type=\"text/markdown\"")
    );
    let expected = "# A & B\n\nHello **world**\n";
    for (url, headers) in [
        ("/?fmt=md", "Accept: text/html\r\n"),
        ("/index.html?a=b&fmt=md", "Accept: text/markdown;q=0\r\n"),
        ("/", "Accept: text/markdown\r\nRange: bytes=0-1\r\n"),
    ] {
        let response = server.request("GET", url, headers)?;
        status(&response, 200);
        assert!(has_vary_accept(&response));
        assert_eq!(
            header(&response, "content-type"),
            Some("text/markdown; charset=utf-8")
        );
        assert_eq!(body(&response), expected);
    }
    let head = server.request("HEAD", "/?fmt=md", "")?;
    assert_eq!(
        header(&head, "content-length"),
        Some(expected.len().to_string().as_str())
    );
    assert!(body(&head).is_empty());
    status(
        &server.request("GET", "/?fmt=md", "If-None-Match: *\r\n")?,
        304,
    );
    status(&server.request("GET", "/?fmt=md&fmt=html", "")?, 400);
    server
        .scratch
        .write("public/index.html", "<h1>Updated</h1>")?;
    assert_eq!(body(&server.request("GET", "/?fmt=md", "")?), "# Updated\n");
    server.scratch.write("public/index.md", "Authored")?;
    assert_eq!(body(&server.request("GET", "/?fmt=md", "")?), "Authored");
    assert_eq!(
        body(&server.request("GET", "/?fmt=html", "Accept: text/markdown\r\n")?),
        "<h1>Updated</h1>"
    );
    assert_eq!(
        body(&server.request("GET", "/index.md?raw", "")?),
        "Authored"
    );
    assert_eq!(
        body(&server.request("GET", "/index.md?fmt=md", "")?),
        "Authored"
    );
    Ok(())
}

#[test]
fn markdown_conversion_optional_query_and_limits() -> Result {
    let server = conversion_server("conversion_input_bytes 32")?;
    let accept = "Accept: text/markdown\r\n";
    server.scratch.write("public/page.html", "<p>text</p>")?;
    let plain = server.request("GET", "/page.html?fmt=md", "")?;
    assert_eq!(body(&plain), "<p>text</p>");
    assert_eq!(header(&plain, "link"), None);
    assert_eq!(
        body(&server.request("GET", "/page.html", accept)?),
        "text\n"
    );
    server.scratch.write("public/page.html", &"x".repeat(33))?;
    status(&server.request("GET", "/page.html", accept)?, 503);
    server.scratch.write("public/page.txt", "<b>text</b>")?;
    assert_eq!(
        body(&server.request("GET", "/page.txt", accept)?),
        "<b>text</b>"
    );
    Ok(())
}
