#![forbid(unsafe_code)]
#![cfg(feature = "experimental-phpd")]

mod common;
use std::{
    io,
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
    task::JoinHandle,
};
use zubio_php_protocol::protocol::{Request, Response, read_commit};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Backend {
    path: PathBuf,
    requests: Arc<Mutex<Vec<Request>>>,
    cancelled: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Backend {
    fn start(s: &common::Scratch) -> Result<Self> {
        let path = s.path().join("php.sock");
        let listener = UnixListener::bind(&path)?;
        let requests = Arc::new(Mutex::new(vec![]));
        let cancelled = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let contacts = accepted.clone();
        let recorded = requests.clone();
        let closed = cancelled.clone();
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted=listener.accept()=> {
                        let Ok((mut socket,_))=accepted else {break}; contacts.fetch_add(1,Ordering::SeqCst); let recorded=recorded.clone(); let closed=closed.clone();
                        tasks.spawn(async move {
                            let request=Request::read(&mut socket).await?; read_commit(&mut socket).await?;
                            let target=request.target.clone(); let size=request.body.len();
                            recorded.lock().unwrap_or_else(|p|p.into_inner()).push(request);
                            if target.starts_with("/stall") { let mut byte=[0]; let _=socket.read(&mut byte).await; closed.fetch_add(1,Ordering::SeqCst); return Ok::<_,io::Error>(()); }
                            let (headers, body)=if target.starts_with("/bad") { (b"Content-Length: 1\r\n\r\n".to_vec(),b"invalid-length".to_vec()) } else {
                                (b"Content-Type: application/json\r\nSet-Cookie: first=1\r\nSet-Cookie: second=2\r\n\r\n".to_vec(),format!("{{\"size\":{size}}}").into_bytes())
                            };
                            Response {status:200,headers,body}.write(&mut socket).await?; Ok(())
                        });
                    },
                    _=tasks.join_next(),if !tasks.is_empty()=>{}
                }
            }
        });
        Ok(Self {
            path,
            requests,
            cancelled,
            accepted,
            task,
        })
    }
    fn count(&self) -> usize {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn frontend_binary() -> Result<PathBuf> {
    Ok(std::env::var_os("ZUBIO_TEST_PHPD_FRONTEND")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_zubio")))
        .canonicalize()?)
}

struct Server {
    child: Child,
    config: PathBuf,
    address: SocketAddr,
}
impl Server {
    fn start(s: &common::Scratch, socket: &Path, tls: bool, buffer: u64) -> Result<Self> {
        std::fs::create_dir(s.path().join("runtime"))?;
        std::fs::set_permissions(
            s.path().join("runtime"),
            std::fs::Permissions::from_mode(0o700),
        )?;
        let launch = common::process_lock();
        let mut cert = String::new();
        if tls {
            assert!(
                Command::new("openssl")
                    .args([
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-days",
                        "1",
                        "-subj",
                        "/CN=php.test",
                        "-addext",
                        "subjectAltName=DNS:php.test",
                        "-addext",
                        "basicConstraints=critical,CA:FALSE",
                        "-keyout"
                    ])
                    .arg(s.path().join("tls.key"))
                    .arg("-out")
                    .arg(s.path().join("tls.pem"))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?
                    .success()
            );
            cert = format!(
                "    tls {{\n        certificate {:?}\n        key {:?}\n    }}\n",
                s.path().join("tls.pem"),
                s.path().join("tls.key")
            );
        }
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let https_flag = if tls { " https" } else { "" };
        let text = format!(
            r#"schema 1
runtime {{
    directory {runtime:?}
}}
limits {{
    header_timeout_seconds 1
    progress_timeout_seconds 2
    shutdown_timeout_seconds 1
    buffered_bytes {buffer}
}}
listener test {address}{https_flag}
upstream php phpd {{
    unix {socket:?}
    pool {{
        connections 2
        waiting_requests 0
        reuse false
        idle_connections 0
        connect_timeout_seconds 1
    }}
}}
site php.test {{
    origin "{scheme}://php.test"
    limits {{
        body_bytes 1048576
    }}
{cert}    route /noauth {{
        phpd php
    }}
    route / {{
        phpd php {{
            authorization true
        }}
    }}
}}
"#,
            runtime = s.path().join("runtime"),
            scheme = if tls { "https" } else { "http" }
        );
        let config = s.write("zubio.conf", &text)?;
        let log = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(s.path().join("zubio.log"))?;
        drop(reserved);
        let child = Command::new(frontend_binary()?)
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            config,
            address,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if server.child.try_wait()?.is_some() {
                return Err(format!(
                    "native PHP frontend failed: {}",
                    std::fs::read_to_string(s.path().join("zubio.log"))?
                )
                .into());
            }
            if zubioctl::control(&server.config, false).is_ok() {
                break;
            }
            if Instant::now() > deadline {
                return Err("frontend startup deadline".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(server)
    }
    async fn raw(&self, request: &[u8]) -> Result<String> {
        let mut socket = TcpStream::connect(self.address).await?;
        socket.write_all(request).await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_string(&mut response))
            .await??;
        Ok(response)
    }
    async fn released(&self) -> Result {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let status = zubioctl::control(&self.config, false)?;
            if status["active_requests"] == 0
                && status["upstream_connections"] == 0
                && status["buffer_reserved_bytes"] == 0
            {
                return Ok(());
            }
            assert!(Instant::now() < deadline, "native PHP quotas retained");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    async fn h2(
        &self,
        s: &common::Scratch,
    ) -> Result<(
        h2::client::SendRequest<bytes::Bytes>,
        JoinHandle<std::result::Result<(), h2::Error>>,
    )> {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            s.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let io = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("php.test")?,
                TcpStream::connect(self.address).await?,
            )
            .await?;
        let (client, connection) = h2::client::handshake(io).await?;
        Ok((client, tokio::spawn(connection)))
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn h1_companion_buffers_upload_normalizes_identity_and_rejects_bad_output() -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s)?;
    let server = Server::start(&s, &backend.path, false, 64 * 1024 * 1024)?;
    let response=server.raw(b"POST /form?q=ok HTTP/1.1\r\nHost: php.test\r\nAuthorization: Basic Zml4dHVyZTpwYXNz\r\nX_Forwarded_Proto: https\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").await?;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("{\"size\":3}"));
    assert_eq!(
        response.to_ascii_lowercase().matches("set-cookie:").count(),
        2
    );
    {
        let requests = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        let request = &requests[0];
        assert_eq!(request.target, "/form?q=ok");
        assert_eq!(request.body, b"abc");
        assert!(!request.context.secure);
        assert_eq!(request.context.server_name, "php.test");
        assert!(!request.context.authorization.is_empty());
        assert!(
            request
                .context
                .headers
                .iter()
                .all(|(name, _)| !name.contains("forwarded"))
        );
    }
    assert!(server.raw(b"GET /noauth HTTP/1.1\r\nHost: php.test\r\nAuthorization: Basic Zml4dHVyZTpwYXNz\r\nConnection: close\r\n\r\n").await?.starts_with("HTTP/1.1 200"));
    assert!(
        backend.requests.lock().unwrap_or_else(|p| p.into_inner())[1]
            .context
            .authorization
            .is_empty()
    );
    assert!(
        server
            .raw(b"GET /bad HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 502")
    );
    assert!(
        server
            .raw(b"GET /.env HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 403")
    );
    let before = backend.accepted.load(Ordering::SeqCst);
    let mut oversized = "GET / HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n".to_owned();
    for index in 0..17 {
        oversized.push_str(&format!("X-Metadata-{index}: {}\r\n", "x".repeat(1024)));
    }
    oversized.push_str("\r\n");
    assert!(
        server
            .raw(oversized.as_bytes())
            .await?
            .starts_with("HTTP/1.1 400")
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        backend.accepted.load(Ordering::SeqCst),
        before,
        "oversized metadata opened an upstream socket"
    );
    let mut half_closed = TcpStream::connect(server.address).await?;
    half_closed
        .write_all(b"GET /noauth HTTP/1.1\r\nHost: php.test\r\n\r\n")
        .await?;
    half_closed.shutdown().await?;
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        half_closed.read_to_string(&mut response),
    )
    .await??;
    assert!(response.starts_with("HTTP/1.1 200"));
    server.released().await
}

#[tokio::test]
async fn incomplete_body_never_contacts_php_and_buffer_saturation_recovers() -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s)?;
    let server = Server::start(&s, &backend.path, false, 5 * 1024 * 1024)?;
    let mut slow = TcpStream::connect(server.address).await?;
    slow.write_all(b"POST /form HTTP/1.1\r\nHost: php.test\r\nContent-Length: 100\r\n\r\nx")
        .await?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if zubioctl::control(&server.config, false)?["buffer_reserved_bytes"]
            .as_u64()
            .is_some_and(|n| n > 4 * 1024 * 1024)
        {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(backend.count(), 0);
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    assert!(
        server
            .raw(b"GET / HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 503")
    );
    assert_eq!(backend.count(), 0);
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    drop(slow);
    server.released().await?;
    assert!(
        server
            .raw(b"GET / HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 200")
    );
    server.released().await
}

#[tokio::test]
async fn h2_requires_actual_end_stream_then_propagates_tls_and_resets_cancel_backend() -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s)?;
    let server = Server::start(&s, &backend.path, true, 64 * 1024 * 1024)?;
    let (mut client, task) = server.h2(&s).await?;
    let (response, mut body) = client.send_request(
        http::Request::builder()
            .uri("https://php.test/form")
            .header("content-length", "0")
            .body(())?,
        false,
    )?;
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(backend.count(), 0);
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    body.send_data(bytes::Bytes::new(), true)?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    {
        let requests = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert!(requests[0].context.secure);
        assert_eq!(requests[0].context.version, http::Version::HTTP_2);
        assert_eq!(requests[0].target, "/form");
    }
    let (pending, mut stream) = client.send_request(
        http::Request::builder()
            .uri("https://php.test/stall")
            .body(())?,
        true,
    )?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while backend.count() < 2 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stream.send_reset(h2::Reason::CANCEL);
    drop(pending);
    let deadline = Instant::now() + Duration::from_secs(1);
    while backend.cancelled.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(body);
    drop(stream);
    drop(client);
    drop(response);
    task.abort();
    server.released().await
}

#[test]
fn phpd_configuration_rejects_incompatible_transport_pool_and_limits() -> Result {
    let s = common::Scratch::new()?;
    let text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream php phpd {{\n    unix \"/private/php.sock\"\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\nsite php.test {{\n    origin \"http://php.test\"\n    limits {{\n        body_bytes 1048576\n    }}\n    route / {{\n        phpd php\n    }}\n}}\n",
        s.path()
    );
    let parse = |text: &str| zubio::config::parse(Path::new("test.conf"), text);
    assert!(parse(&text).is_ok());
    for changed in [
        text.replace("reuse false", "reuse true"),
        text.replace("unix \"/private/php.sock\"", "tcp 127.0.0.1:9000"),
        text.replace("body_bytes 1048576", "body_bytes 1048577"),
        text.replace("upstream php phpd", "upstream php fastcgi"),
        text.replace("phpd php", "phpd php { peer_uid 0 }"),
    ] {
        assert!(parse(&changed).is_err());
    }
    Ok(())
}

struct Companion {
    child: Child,
}
impl Companion {
    fn start(s: &common::Scratch, warm_spare: bool) -> Result<(Self, PathBuf)> {
        Self::start_mapped(s, warm_spare, false)
    }
    fn start_mapped(
        s: &common::Scratch,
        warm_spare: bool,
        mapped: bool,
    ) -> Result<(Self, PathBuf)> {
        let worker = PathBuf::from(
            std::env::var_os("ZUBIO_TEST_PHP_WORKER")
                .ok_or("set ZUBIO_TEST_PHP_WORKER to the inspected PHP 8.5 native worker")?,
        )
        .canonicalize()?;
        let state = s.path().join("companion");
        std::fs::create_dir(&state)?;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        let root = s.path().join("app");
        std::fs::create_dir(&root)?;
        std::fs::write(
            root.join("index.php"),
            r#"<?php
header('Content-Type: application/json');
if (str_starts_with($_SERVER['REQUEST_URI'],'/remote.php/dav/empty-response')) { http_response_code(204); header('Content-Length: 0'); return; }
if (str_starts_with($_SERVER['REQUEST_URI'],'/stall')) { file_put_contents($_SERVER['DOCUMENT_ROOT'].'/executing', getmypid()); sleep(10); }
if (str_starts_with($_SERVER['REQUEST_URI'],'/session')) { session_name('ZPH');session_start();$_SESSION['n']=($_SESSION['n']??0)+1;echo json_encode(['n'=>$_SESSION['n']]);return; }
$result=['version'=>PHP_VERSION,'pid'=>getmypid(),'method'=>$_SERVER['REQUEST_METHOD'],'uri'=>$_SERVER['REQUEST_URI'],'https'=>$_SERVER['HTTPS'],'protocol'=>$_SERVER['SERVER_PROTOCOL'],'user'=>$_SERVER['PHP_AUTH_USER']??null,'forwarded'=>$_SERVER['HTTP_X_FORWARDED_PROTO'],'post'=>$_POST];
$result['executed']=__FILE__;$result['script_name']=$_SERVER['SCRIPT_NAME'];$result['path_info']=$_SERVER['PATH_INFO']??null;
$result['depth']=$_SERVER['HTTP_DEPTH']??null;$result['destination']=$_SERVER['HTTP_DESTINATION']??null;$result['input_hex']=bin2hex(file_get_contents('php://input'));
if (isset($_FILES['payload'])) {$f=$_FILES['payload'];$result['upload']=['error'=>$f['error'],'uploaded'=>is_uploaded_file($f['tmp_name']),'hex'=>bin2hex(file_get_contents($f['tmp_name']))];}
echo json_encode($result,JSON_THROW_ON_ERROR);
"#,
        )?;
        if mapped {
            for name in ["status.php", "remote.php"] {
                std::fs::copy(root.join("index.php"), root.join(name))?;
            }
        }
        let endpoint = state.join("php.sock");
        let frontend = frontend_binary()?;
        let executable = frontend
            .parent()
            .ok_or("artifact directory")?
            .join("zubio-phpd");
        let launch = common::process_lock();
        let mut command = Command::new(executable);
        command
            .arg("--socket")
            .arg(&endpoint)
            .arg("--worker")
            .arg(worker)
            .arg("--document-root")
            .arg(root)
            .args([
                "--script",
                "index.php",
                "--workers",
                if mapped { "3" } else { "1" },
            ]);
        if mapped {
            command.args([
                "--entrypoint",
                "/status.php=status.php",
                "--entrypoint-path-info",
                "/remote.php=remote.php",
            ]);
        }
        if warm_spare {
            command.args(["--warm-spare", "--max-requests", "2"]);
        }
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        drop(launch);
        let mut companion = Self { child };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !endpoint.exists() {
            if companion.child.try_wait()?.is_some() {
                return Err("companion exited before socket readiness".into());
            }
            if Instant::now() > deadline {
                return Err("companion startup deadline".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok((companion, endpoint))
    }
}
impl Drop for Companion {
    fn drop(&mut self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[tokio::test]
#[ignore = "requires explicitly inspected PHP 8.5 native worker and workspace companion binary"]
async fn real_php85_native_mapped_scripts_preserve_cgi_and_reject_unlisted_urls() -> Result {
    for tls in [false, true] {
        let s = common::Scratch::new()?;
        let (_companion, endpoint) = Companion::start_mapped(&s, false, true)?;
        let server = Server::start(&s, &endpoint, tls, 64 * 1024 * 1024)?;
        let cases = [
            ("/login", "index.php", "/index.php", None, 200),
            ("/status.php", "status.php", "/status.php", None, 200),
            (
                "/remote.php/dav/a%20b?depth=1",
                "remote.php",
                "/remote.php",
                Some("/dav/a b"),
                200,
            ),
            (
                "/remote.php/other.php",
                "remote.php",
                "/remote.php",
                Some("/other.php"),
                200,
            ),
            ("/unlisted.php", "", "", None, 400),
            ("/status.php/extra", "", "", None, 400),
            ("/remote.php/dav/empty-response", "", "", None, 204),
        ];
        if !tls {
            for (path, file, name, info, expected) in cases {
                let response=server.raw(format!("GET {path} HTTP/1.1\r\nHost: php.test\r\nScript-Filename: /unlisted.php\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                assert!(response.starts_with(&format!("HTTP/1.1 {expected}")));
                if expected == 204 {
                    let (headers, body) = response
                        .split_once("\r\n\r\n")
                        .ok_or("empty HTTP response")?;
                    assert!(body.is_empty());
                    assert!(!headers.to_ascii_lowercase().contains("content-length:"));
                }
                if expected == 200 {
                    let body = response
                        .split_once("\r\n\r\n")
                        .ok_or("mapped HTTP response")?
                        .1;
                    let value: serde_json::Value = serde_json::from_str(body)?;
                    assert_eq!(
                        value["executed"],
                        s.path().join("app").join(file).to_string_lossy().as_ref()
                    );
                    assert_eq!(value["script_name"], name);
                    assert_eq!(value["path_info"].as_str(), info);
                }
            }
        } else {
            let (mut client, task) = server.h2(&s).await?;
            for (path, file, name, info, expected) in cases {
                let (response, _) = client.send_request(
                    http::Request::builder()
                        .uri(format!("https://php.test{path}"))
                        .body(())?,
                    true,
                )?;
                let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                assert_eq!(response.status().as_u16(), expected);
                if expected == 204 {
                    assert!(
                        !response
                            .headers()
                            .contains_key(http::header::CONTENT_LENGTH)
                    );
                }
                let mut output = vec![];
                while let Some(data) = response.body_mut().data().await {
                    let data = data?;
                    response
                        .body_mut()
                        .flow_control()
                        .release_capacity(data.len())?;
                    output.extend_from_slice(&data);
                }
                if expected == 204 {
                    assert!(output.is_empty());
                }
                if expected == 200 {
                    let value: serde_json::Value = serde_json::from_slice(&output)?;
                    assert_eq!(
                        value["executed"],
                        s.path().join("app").join(file).to_string_lossy().as_ref()
                    );
                    assert_eq!(value["script_name"], name);
                    assert_eq!(value["path_info"].as_str(), info);
                }
            }
            drop(client);
            task.abort();
        }
        server.released().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires explicitly inspected PHP 8.5 native worker and workspace companion binary"]
async fn real_php85_native_h1_h2_forms_uploads_sessions_and_stream_reset() -> Result {
    for (tls, warm_spare) in [(false, false), (true, false), (false, true), (true, true)] {
        let s = common::Scratch::new()?;
        let (_companion, endpoint) = Companion::start(&s, warm_spare)?;
        let server = Server::start(&s, &endpoint, tls, 64 * 1024 * 1024)?;
        if !tls {
            let response=server.raw(b"POST /form?q=1 HTTP/1.1\r\nHost: php.test\r\nAuthorization: Basic Zml4dHVyZTpwYXNz\r\nX_Forwarded_Proto: https\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\nConnection: close\r\n\r\nname=Zubio").await?;
            let (_, body) = response.split_once("\r\n\r\n").ok_or("HTTP response")?;
            let value: serde_json::Value = serde_json::from_str(body)?;
            assert!(
                value["version"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("8.5."))
            );
            assert_eq!(value["user"], "fixture");
            assert_eq!(value["post"]["name"], "Zubio");
            assert_eq!(value["https"], "off");
            assert_eq!(value["forwarded"], "http");
            let dav=server.raw(b"PROPFIND /index.php/dav/files HTTP/1.1\r\nHost: php.test\r\nDepth: 1\r\nDestination: http://php.test/index.php/dav/new\r\nContent-Type: application/xml\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<propfind/>").await?;
            let value: serde_json::Value =
                serde_json::from_str(dav.split_once("\r\n\r\n").ok_or("DAV HTTP response")?.1)?;
            assert_eq!(value["method"], "PROPFIND");
            assert_eq!(value["uri"], "/index.php/dav/files");
            assert_eq!(value["depth"], "1");
            assert_eq!(value["destination"], "http://php.test/index.php/dav/new");
            assert_eq!(value["input_hex"], "3c70726f7066696e642f3e");
            let first = server
                .raw(b"GET /session HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?;
            let (head, body) = first.split_once("\r\n\r\n").ok_or("session response")?;
            assert_eq!(serde_json::from_str::<serde_json::Value>(body)?["n"], 1);
            let cookie = head
                .lines()
                .find_map(|line| {
                    line.strip_prefix("set-cookie: ")
                        .or_else(|| line.strip_prefix("Set-Cookie: "))
                })
                .and_then(|v| v.split(';').next())
                .ok_or("session cookie")?;
            let second=server.raw(format!("GET /session HTTP/1.1\r\nHost: php.test\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    second.split_once("\r\n\r\n").ok_or("session response")?.1
                )?["n"],
                2
            );
        } else {
            let (mut client, task) = server.h2(&s).await?;
            let payload=b"--zphbound\r\nContent-Disposition: form-data; name=\"payload\"; filename=\"fixture.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xffz\r\n--zphbound--\r\n";
            let (response, mut input) = client.send_request(
                http::Request::builder()
                    .method("POST")
                    .uri("https://php.test/upload")
                    .header("content-type", "multipart/form-data; boundary=zphbound")
                    .body(())?,
                false,
            )?;
            input.send_data(bytes::Bytes::copy_from_slice(payload), true)?;
            let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), 200);
            let mut output = vec![];
            while let Some(data) = response.body_mut().data().await {
                let data = data?;
                response
                    .body_mut()
                    .flow_control()
                    .release_capacity(data.len())?;
                output.extend_from_slice(&data);
            }
            let value: serde_json::Value = serde_json::from_slice(&output)?;
            assert_eq!(value["https"], "on");
            assert_eq!(value["protocol"], "HTTP/2.0");
            assert_eq!(value["upload"]["hex"], "00ff7a");
            assert_eq!(value["upload"]["uploaded"], true);
            assert_eq!(value["upload"]["error"], 0);
            let (dav, mut dav_input) = client.send_request(
                http::Request::builder()
                    .method("PROPFIND")
                    .uri("https://php.test/index.php/dav/files")
                    .header("content-type", "application/xml")
                    .header("depth", "1")
                    .body(())?,
                false,
            )?;
            dav_input.send_data(bytes::Bytes::from_static(b"<propfind/>"), true)?;
            let mut dav = tokio::time::timeout(Duration::from_secs(3), dav).await??;
            assert_eq!(dav.status(), 200);
            let mut dav_output = vec![];
            while let Some(data) = dav.body_mut().data().await {
                let data = data?;
                dav.body_mut().flow_control().release_capacity(data.len())?;
                dav_output.extend_from_slice(&data);
            }
            let value: serde_json::Value = serde_json::from_slice(&dav_output)?;
            assert_eq!(value["method"], "PROPFIND");
            assert_eq!(value["protocol"], "HTTP/2.0");
            assert_eq!(value["depth"], "1");
            assert_eq!(value["input_hex"], "3c70726f7066696e642f3e");
            let (pending, mut stream) = client.send_request(
                http::Request::builder()
                    .uri("https://php.test/stall")
                    .body(())?,
                true,
            )?;
            let marker = s.path().join("app/executing");
            let deadline = Instant::now() + Duration::from_secs(2);
            while !marker.exists() {
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let pid: u32 = std::fs::read_to_string(marker)?.parse()?;
            stream.send_reset(h2::Reason::CANCEL);
            drop(pending);
            let deadline = Instant::now() + Duration::from_secs(1);
            while Path::new(&format!("/proc/{pid}")).exists() {
                assert!(Instant::now() < deadline, "PHP survived H2 reset");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            drop(input);
            drop(stream);
            drop(client);
            drop(response);
            task.abort();
        }
        server.released().await?;
    }
    Ok(())
}

#[tokio::test]
async fn h1_reset_and_execution_deadline_close_admitted_upstreams() -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s)?;
    let server = Server::start(&s, &backend.path, false, 64 * 1024 * 1024)?;
    let mut socket = TcpStream::connect(server.address).await?;
    socket
        .write_all(b"GET /stall HTTP/1.1\r\nHost: php.test\r\n\r\n")
        .await?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while backend.count() < 1 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // A FIN can be a legitimate HTTP write-half close. RST proves transport abandonment.
    socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
    drop(socket);
    let deadline = Instant::now() + Duration::from_secs(1);
    while backend.cancelled.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.released().await?;
    assert!(
        server
            .raw(b"GET /stall HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 504")
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while backend.cancelled.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.released().await
}
