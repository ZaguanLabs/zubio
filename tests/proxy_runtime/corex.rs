//! Explicit external application fixture; no production configuration or keys.

use super::*;
use std::{
    fs::{self, OpenOptions},
    net::SocketAddr,
    os::unix::{fs::OpenOptionsExt, fs::PermissionsExt, process::CommandExt},
};

struct Corex {
    child: Child,
    address: SocketAddr,
    socket: PathBuf,
    stopped: bool,
}

impl Corex {
    fn start(scratch: &common::Scratch, address: Option<SocketAddr>, label: &str) -> Result<Self> {
        if rustix::process::geteuid().is_root() {
            return Err("CoreX fixture must run unprivileged".into());
        }
        let binary = PathBuf::from(
            std::env::var_os("ZUBIO_TEST_COREX")
                .ok_or("set ZUBIO_TEST_COREX to an inspected CoreX executable")?,
        )
        .canonicalize()?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener(
            &address.map_or("127.0.0.1:0".to_owned(), |a| a.to_string()),
            &launch,
        )?;
        let address = reserved.local_addr()?;
        let socket = scratch.path().join("corex.sock");
        let config = scratch.write("corex.yaml", &format!(
            "server:\n  host: '127.0.0.1'\n  port: {}\n  socket: {:?}\n  ports: []\n  sockets: []\n  listenMode: 'both'\n  logLevel: 'error'\n  redirectRootTo: '/healthz'\n  shutdown:\n    drainTimeout: 1\n    gracePeriod: 1\n    healthCheckDelay: 0\nauth:\n  method: 'simple'\n  fallbackToSimple: false\nsecurity:\n  testAPIKey: 'disposable-only'\n  rateLimitRPM: 6000\ncache:\n  backend: 'memory'\n  redis:\n    address: ''\ndatabase:\n  enabled: false\ncredits:\n  enabled: false\nhealthMonitoring:\n  enabled: false\nopenaiRealtime:\n  enabled: false\nproviders: {{}}\n",
            address.port(), socket,
        ))?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let log = scratch.path().join(format!("corex-{label}.log"));
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(scratch.path().join(format!("corex-{label}.stdout")))?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)?;
        let mut command = Command::new(binary);
        command
            .arg("--config")
            .arg(config)
            .arg("--logfile")
            .arg(log)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", scratch.path())
            .current_dir(scratch.path())
            .stdin(Stdio::null())
            .stderr(output.try_clone()?)
            .stdout(output)
            .process_group(0);
        drop(reserved);
        let mut process = Self {
            child: command.spawn()?,
            address,
            socket,
            stopped: false,
        };
        drop(launch);
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = process.child.try_wait()? {
                process.stopped = true;
                return Err(format!(
                    "isolated CoreX startup exited {status}; inspect owned fixture logs"
                )
                .into());
            }
            if std::os::unix::net::UnixStream::connect(&process.socket).is_ok()
                && std::net::TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok()
            {
                assert_eq!(
                    fs::metadata(&process.socket)?.permissions().mode() & 0o777,
                    0o660
                );
                return Ok(process);
            }
            if Instant::now() >= deadline {
                return Err("isolated CoreX startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn endpoint(&self, unix: bool) -> String {
        if unix {
            format!("transport = 'unix'\npath = {:?}", self.socket)
        } else {
            format!(
                "transport = 'tcp'\naddress = {:?}",
                self.address.to_string()
            )
        }
    }

    fn stop(&mut self) -> Result {
        if self.stopped {
            return Ok(());
        }
        if let Some(status) = self.child.try_wait()? {
            self.stopped = true;
            return Err(format!("CoreX exited unexpectedly: {status}").into());
        }
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process_group(pid, rustix::process::Signal::TERM)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                self.stopped = true;
                if !status.success() {
                    return Err(format!("CoreX shutdown failed: {status}").into());
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                self.child.wait()?;
                self.stopped = true;
                return Err("CoreX did not finish graceful fixture shutdown".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Corex {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct Client {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    driver: tokio::task::JoinHandle<()>,
}
impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Client {
    async fn new(socket: Box<dyn Socket>) -> Result<Self> {
        let (sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { sender, driver })
    }
    async fn get(&mut self, path: &str, authenticated: bool) -> Result<(u16, Bytes)> {
        self.request(http::Method::GET, path, authenticated).await
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        authenticated: bool,
    ) -> Result<(u16, Bytes)> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "public.test");
        if authenticated {
            request = request.header("Authorization", "Bearer disposable-only");
        }
        let request = request.body(Full::new(Bytes::new()))?;
        tokio::time::timeout(Duration::from_secs(3), async {
            let response = self.sender.send_request(request).await?;
            let status = response.status().as_u16();
            let body = http_body_util::Limited::new(response.into_body(), 65_536)
                .collect()
                .await?
                .to_bytes();
            Ok((status, body))
        })
        .await?
    }
}

fn tls(scratch: &common::Scratch, protocol: &[u8]) -> Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![protocol.to_vec()];
    Ok(Arc::new(config))
}

async fn frontend(server: &Server, scratch: &common::Scratch) -> Result<Client> {
    let socket = tokio_rustls::TlsConnector::from(tls(scratch, b"http/1.1")?)
        .connect(
            rustls::pki_types::ServerName::try_from("public.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    Client::new(Box::new(socket)).await
}

async fn idle(server: &Server) -> Result<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let status = zubio::server::control(&server.config, false)?;
        if status["active_requests"] == 0 && status["pools"][0]["idle"] == 1 {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err("CoreX proxy resources did not settle".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires explicitly inspected ZUBIO_TEST_COREX binary; never uses production config or API keys"]
async fn real_corex_tcp_unix_persistence_auth_tls_h2_and_restart() -> Result {
    let app = common::Scratch::new()?;
    let mut backend = Corex::start(&app, None, "first")?;
    let mut servers = Vec::new();
    for unix in [false, true] {
        let socket: Box<dyn Socket> = if unix {
            Box::new(tokio::net::UnixStream::connect(&backend.socket).await?)
        } else {
            Box::new(tokio::net::TcpStream::connect(backend.address).await?)
        };
        let mut direct = Client::new(socket).await?;
        let scratch = common::Scratch::new()?;
        let server = Server::start_protocol(
            &scratch,
            &backend.endpoint(unix),
            "connections = 1\nidle_connections = 1\nreuse = true\nidle_timeout_seconds = 60",
            true,
        )?;
        let mut proxy = frontend(&server, &scratch).await?;
        for (method, path, authenticated, expected) in [
            (http::Method::GET, "/healthz", false, 200),
            (http::Method::GET, "/version", false, 200),
            (http::Method::GET, "/healthz", false, 200),
            // Simple auth deliberately exempts model listing in this fixture.
            (http::Method::GET, "/v1/models", false, 200),
            (http::Method::POST, "/v1/chat/completions", false, 401),
            // Valid authentication reaches the empty-body parser and returns 400.
            (http::Method::POST, "/v1/chat/completions", true, 400),
        ] {
            let original = direct.request(method.clone(), path, authenticated).await?;
            let candidate = proxy.request(method, path, authenticated).await?;
            assert_eq!(original.0, expected, "direct CoreX {path}");
            assert_eq!(candidate.0, expected, "proxied CoreX {path}");
            if path == "/healthz" {
                assert_eq!(original.1, b"ok".as_slice());
                assert_eq!(candidate.1, original.1);
            } else if path == "/version" {
                assert_eq!(candidate.1, original.1);
                assert!(
                    serde_json::from_slice::<serde_json::Value>(&candidate.1)?["version"]
                        .is_string()
                );
            } else if path == "/v1/models" {
                let original: serde_json::Value = serde_json::from_slice(&original.1)?;
                let candidate: serde_json::Value = serde_json::from_slice(&candidate.1)?;
                assert_eq!(candidate, original);
                assert_eq!(
                    candidate["data"]
                        .as_array()
                        .ok_or("missing CoreX models array")?
                        .len(),
                    0
                );
            } else {
                // The inspected release uses JSON for auth errors and plain
                // text for the empty-body parser error. Preserve exact bytes.
                assert_eq!(candidate.1, original.1);
                for body in [&original.1, &candidate.1] {
                    assert!(!body.is_empty());
                    if expected == 401 {
                        let value: serde_json::Value = serde_json::from_slice(body)?;
                        let error = &value["error"];
                        assert!(
                            error.as_str().is_some_and(|s| !s.is_empty())
                                || error.as_object().is_some_and(|o| !o.is_empty())
                        );
                    }
                    assert!(!String::from_utf8_lossy(body).contains("disposable-only"));
                }
            }
        }
        let socket = tokio_rustls::TlsConnector::from(tls(&scratch, b"h2")?)
            .connect(
                rustls::pki_types::ServerName::try_from("public.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .uri("https://public.test/healthz")
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            body.flow_control().release_capacity(chunk.len())?;
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(bytes, b"ok");
        task.abort();
        let status = idle(&server).await?;
        assert_eq!(status["pools"][0]["connects"], 1);
        assert_eq!(status["pools"][0]["reuses"], 6);
        assert_eq!(status["pools"][0]["responses_complete"], 7);
        servers.push((scratch, server, unix));
    }
    let address = backend.address;
    backend.stop()?;
    for (scratch, server, _) in &servers {
        assert_eq!(
            frontend(server, scratch)
                .await?
                .get("/healthz", false)
                .await?
                .0,
            502
        );
    }
    let mut restarted = Corex::start(&app, Some(address), "restart")?;
    for (scratch, server, unix) in &servers {
        assert_eq!(
            frontend(server, scratch)
                .await?
                .get("/healthz", false)
                .await?,
            (200, Bytes::from_static(b"ok"))
        );
        let status = idle(server).await?;
        assert_eq!(status["pools"][0]["connects"], 2);
        assert_eq!(
            status["pools"][0]["connect_failures"][if *unix { "not_found" } else { "refused" }],
            1
        );
    }
    restarted.stop()?;
    Ok(())
}
