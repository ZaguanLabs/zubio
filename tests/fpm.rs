#![forbid(unsafe_code)]

mod common;
#[path = "common/real_fpm.rs"]
mod real_fpm;
use real_fpm::{RealFpm, json_response};

use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
enum Listener {
    Tcp(tokio::net::TcpListener),
    Unix(tokio::net::UnixListener),
}
impl Listener {
    async fn accept(&self) -> io::Result<Box<dyn Socket>> {
        match self {
            Self::Tcp(listener) => Ok(Box::new(listener.accept().await?.0)),
            Self::Unix(listener) => Ok(Box::new(listener.accept().await?.0)),
        }
    }
}
#[derive(Clone)]
enum Mode {
    Echo,
    Wire(Vec<u8>),
    Duplex,
    Early,
    Hold,
    Silent,
}
#[derive(Debug)]
struct Record {
    params: BTreeMap<String, Vec<u8>>,
    body: Vec<u8>,
}
struct Backend {
    endpoint: String,
    records: Arc<Mutex<Vec<Record>>>,
    accepted: Arc<AtomicU64>,
    release: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

async fn record(socket: &mut dyn Socket) -> Result<(u8, Vec<u8>)> {
    let mut header = [0; 8];
    socket.read_exact(&mut header).await?;
    if header[0] != 1 || header[2..4] != [0, 1] {
        return Err("bad fixture request identity".into());
    }
    let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let mut content = vec![0; length];
    socket.read_exact(&mut content).await?;
    let mut padding = vec![0; usize::from(header[6])];
    socket.read_exact(&mut padding).await?;
    Ok((header[1], content))
}
fn frame(kind: u8, content: &[u8]) -> Result<Vec<u8>> {
    let mut result = vec![1, kind, 0, 1];
    result.extend_from_slice(&u16::try_from(content.len())?.to_be_bytes());
    result.extend_from_slice(&[3, 0xff]);
    result.extend_from_slice(content);
    result.extend_from_slice(&[0; 3]);
    Ok(result)
}
fn end() -> Result<Vec<u8>> {
    frame(3, &[0; 8])
}
fn decode_params(mut bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    fn length(bytes: &mut &[u8]) -> Result<usize> {
        let first = *bytes.first().ok_or("missing length")?;
        if first < 128 {
            *bytes = &bytes[1..];
            return Ok(usize::from(first));
        }
        let encoded: [u8; 4] = bytes.get(..4).ok_or("short length")?.try_into()?;
        *bytes = &bytes[4..];
        Ok(usize::try_from(u32::from_be_bytes(encoded) & 0x7fffffff)?)
    }
    let mut params = BTreeMap::new();
    while !bytes.is_empty() {
        let name = length(&mut bytes)?;
        let value = length(&mut bytes)?;
        let (name, remaining) = bytes.split_at_checked(name).ok_or("short name")?;
        let (value, remaining) = remaining.split_at_checked(value).ok_or("short value")?;
        if params
            .insert(String::from_utf8(name.to_vec())?, value.to_vec())
            .is_some()
        {
            return Err("duplicate environment".into());
        }
        bytes = remaining;
    }
    Ok(params)
}
impl Backend {
    fn start(unix: bool, scratch: &common::Scratch, mode: Mode) -> Result<Self> {
        let (listener, endpoint) = if unix {
            let path = scratch.path().join("fpm.sock");
            (
                Listener::Unix(tokio::net::UnixListener::bind(&path)?),
                format!("transport = \"unix\"\npath = {path:?}"),
            )
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let endpoint = format!(
                "transport = \"tcp\"\naddress = {:?}",
                listener.local_addr()?.to_string()
            );
            (
                Listener::Tcp(tokio::net::TcpListener::from_std(listener)?),
                endpoint,
            )
        };
        let records = Arc::new(Mutex::new(Vec::new()));
        let captured = records.clone();
        let accepted = Arc::new(AtomicU64::new(0));
        let count = accepted.clone();
        let release = CancellationToken::new();
        let released = release.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let Ok(mut socket) = result else { break; };
                        count.fetch_add(1, Ordering::Relaxed);
                        let records = captured.clone(); let mode = mode.clone(); let release = released.clone();
                        tasks.spawn(async move {
                            let serving = async {
                                let (kind, begin) = record(&mut *socket).await?;
                                assert_eq!(kind, 1); assert_eq!(begin, [0, 1, 0, 0, 0, 0, 0, 0]);
                                let mut encoded = Vec::new();
                                loop {
                                    let (kind, data) = record(&mut *socket).await?;
                                    assert_eq!(kind, 4);
                                    if data.is_empty() { break; }
                                    encoded.extend_from_slice(&data);
                                    if encoded.len() > 65536 { return Err("fixture parameters exceeded limit".into()); }
                                }
                                let params = decode_params(&encoded)?;
                                if matches!(mode, Mode::Silent) { release.cancelled().await; return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(()); }
                                if let Mode::Wire(wire) = &mode { socket.write_all(wire).await?; return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(()); }
                                if matches!(mode, Mode::Early) {
                                    socket.write_all(&frame(6, b"Status: 413 Too Large\r\nContent-Length: 0\r\n\r\n")?).await?;
                                    socket.write_all(&end()?).await?;
                                    // Closing with unread STDIN can reset TCP and
                                    // discard a valid rejection. Finish output,
                                    // then drain until Zubio closes;
                                    // the client still withholds the upload.
                                    socket.shutdown().await?;
                                    tokio::io::copy(&mut socket,&mut tokio::io::sink()).await?;
                                    return Ok(());
                                }
                                if matches!(mode, Mode::Duplex) {
                                    socket.write_all(&frame(6, b"Content-Type: application/octet-stream\r\n\r\n")?).await?;
                                    socket.write_all(&frame(6, &vec![b'x'; 65535])?).await?;
                                }
                                let mut body = Vec::new();
                                loop {
                                    let (kind, data) = record(&mut *socket).await?;
                                    assert_eq!(kind, 5);
                                    if data.is_empty() { break; }
                                    body.extend_from_slice(&data);
                                    if body.len() > 2 * 1024 * 1024 { return Err("fixture input exceeded limit".into()); }
                                }
                                assert_eq!(params.get("CONTENT_LENGTH").and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.parse::<usize>().ok()), Some(body.len()));
                                let output = if body.is_empty() { b"fpm response".to_vec() } else { body.clone() };
                                records.lock().unwrap_or_else(|p| p.into_inner()).push(Record { params, body });
                                if matches!(mode, Mode::Hold) {
                                    socket.write_all(&frame(6, b"Content-Type: text/event-stream\r\n\r\ndata: first\n\n")?).await?;
                                    release.cancelled().await;
                                    socket.write_all(&frame(6, b"data: second\n\n")?).await?;
                                } else if matches!(mode, Mode::Duplex) {
                                    socket.write_all(&frame(6, b"finished")?).await?;
                                } else {
                                    let head = format!("Content-Type: text/plain\r\nContent-Length: {}\r\nSet-Cookie: one=1; HttpOnly\r\nSet-Cookie: two=2; Secure\r\n\r\n", output.len());
                                    for part in head.as_bytes().chunks(7) { socket.write_all(&frame(6, part)?).await?; }
                                    for part in output.chunks(16384) { socket.write_all(&frame(6, part)?).await?; }
                                }
                                socket.write_all(&end()?).await?;
                                Ok(())
                            };
                            let _ = tokio::time::timeout(Duration::from_secs(8), serving).await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
        });
        Ok(Self {
            endpoint,
            records,
            accepted,
            release,
            task,
        })
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Server {
    child: Child,
    config: PathBuf,
    address: SocketAddr,
    log: PathBuf,
}
impl Server {
    fn start(
        scratch: &common::Scratch,
        backend: &Backend,
        limits: &str,
        handler: &str,
        tls: bool,
    ) -> Result<Self> {
        Self::at(scratch, &backend.endpoint, limits, handler, tls)
    }
    fn at(
        scratch: &common::Scratch,
        endpoint: &str,
        limits: &str,
        handler: &str,
        tls: bool,
    ) -> Result<Self> {
        let launch = common::process_lock();
        let script = scratch.write(
            "app/index.php",
            "private script source; never a static response",
        )?;
        scratch.write("public/index.php", "private public PHP source")?;
        scratch.write("public/assets/index.php", "private selected PHP source")?;
        let mut certificate = String::new();
        if tls {
            assert!(
                Command::new("openssl")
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
                        "/CN=php.test",
                        "-addext",
                        "subjectAltName=DNS:php.test,DNS:large.php.test",
                        "-addext",
                        "basicConstraints=critical,CA:FALSE",
                        "-keyout"
                    ])
                    .arg(scratch.path().join("tls.key"))
                    .arg("-out")
                    .arg(scratch.path().join("tls.pem"))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?
                    .success()
            );
            certificate = format!(
                "[sites.tls]\ncertificate = {:?}\nkey = {:?}\n",
                scratch.path().join("tls.pem"),
                scratch.path().join("tls.key")
            );
        }
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let config = scratch.write(
            "zubio.toml",
            &format!(
                r#"schema_version = 1
[runtime]
directory = {directory:?}
[limits]
header_timeout_seconds = 1
progress_timeout_seconds = 2
shutdown_timeout_seconds = 1
{limits}
[[listeners]]
name = "test"
address = "{address}"
https = {tls}
[[upstreams]]
name = "fpm"
protocol = "fastcgi"
[upstreams.endpoint]
{endpoint}
[upstreams.pool]
reuse = false
idle_connections = 0
connections = 2
waiting_requests = 2
wait_timeout_seconds = 1
connect_timeout_seconds = 1
[[sites]]
names = ["php.test"]
public_origin = "{scheme}://php.test"
{certificate}
[[sites.routes]]
prefix = "/"
[sites.routes.handler]
kind = "fastcgi"
upstream = "fpm"
script = {script:?}
script_name = "/index.php"
{handler}
[[sites.routes]]
prefix = "/assets"
[sites.routes.handler]
kind = "static"
root = {root:?}
"#,
                directory = scratch.path(),
                endpoint = endpoint,
                scheme = if tls { "https" } else { "http" },
                root = scratch.path().join("public")
            ),
        )?;
        drop(reserved);
        use std::os::unix::fs::OpenOptionsExt;
        let log = scratch.path().join("zubio.log");
        let logging = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)?;
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::from(logging))
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            config,
            address,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "FPM fixture startup failed {status}, frontend={address}: {}",
                    std::fs::read_to_string(&server.log)?
                )
                .into());
            }
            if zubio::server::control(&server.config, false).is_ok() {
                break;
            }
            if Instant::now() > deadline {
                return Err("FPM fixture startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(server)
    }
    async fn raw(&self, bytes: &[u8]) -> Result<String> {
        let mut socket = tokio::net::TcpStream::connect(self.address).await?;
        socket.write_all(bytes).await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_string(&mut response))
            .await??;
        Ok(response)
    }
    async fn released(&self) -> Result {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let state = zubio::server::control(&self.config, false)?;
            if state["active_requests"] == 0
                && state["upstream_connections"] == 0
                && state["spool_uploads_active"] == 0
                && state["blocking_tasks_active"] == 0
            {
                return Ok(());
            }
            assert!(Instant::now() < deadline, "FPM resources retained");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_caps_bound_fpm_uploads_and_spool_reservations_across_protocols() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        for tls in [false, true] {
            for buffered in [false, true] {
                let scratch = common::Scratch::new()?;
                let backend = Backend::start(unix, &scratch, Mode::Echo)?;
                let server = Server::start(
                    &scratch,
                    &backend,
                    "body_bytes=16",
                    &format!("request_buffering={buffered}"),
                    tls,
                )?;
                let text = std::fs::read_to_string(&server.config)?;
                let (prefix, site) = text.split_once("[[sites]]\n").ok_or("site missing")?;
                let large = site.replace("php.test", "large.php.test");
                std::fs::write(
                    &server.config,
                    format!(
                        "{prefix}[[sites]]\nlimits={{body_bytes=4}}\n{site}\n[[sites]]\nlimits={{body_bytes=12}}\n{large}"
                    ),
                )?;
                assert_eq!(
                    zubio::server::control(&server.config, true)?["reloaded"],
                    true
                );
                for (host, payload, known, expected) in [
                    ("php.test", "abcdefgh", true, 413),
                    ("large.php.test", "abcdefghijklm", true, 413),
                    ("php.test", "abcd", true, 200),
                    ("large.php.test", "abcdefgh", true, 200),
                    ("php.test", "abcdefgh", false, 413),
                    ("large.php.test", "abcdefgh", false, 200),
                ] {
                    if tls {
                        let mut roots = rustls::RootCertStore::empty();
                        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                            scratch.path().join("tls.pem"),
                        )?)?)?;
                        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                            rustls::crypto::ring::default_provider(),
                        ))
                        .with_safe_default_protocol_versions()?
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                        config.alpn_protocols = vec![b"h2".to_vec()];
                        let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
                            .connect(
                                ServerName::try_from(host)?,
                                tokio::net::TcpStream::connect(server.address).await?,
                            )
                            .await?;
                        let (mut client, connection) = h2::client::handshake(socket).await?;
                        let task = tokio::spawn(connection);
                        let mut request = http::Request::builder()
                            .method("POST")
                            .uri(format!("https://{host}/index.php"));
                        if known {
                            request = request.header("content-length", payload.len().to_string());
                        }
                        let (response, mut upload) =
                            client.send_request(request.body(())?, false)?;
                        upload
                            .send_data(bytes::Bytes::copy_from_slice(payload.as_bytes()), true)?;
                        let response =
                            tokio::time::timeout(Duration::from_secs(3), response).await??;
                        assert_eq!(response.status(), expected);
                        let mut body = response.into_body();
                        let mut output = Vec::new();
                        while let Some(data) = body.data().await {
                            let data = data?;
                            output.extend_from_slice(&data);
                            body.flow_control().release_capacity(data.len())?;
                        }
                        if expected == 200 {
                            assert_eq!(output, payload.as_bytes());
                        }
                        task.abort();
                    } else {
                        let framing = if known {
                            format!("Content-Length: {}\r\n", payload.len())
                        } else {
                            "Transfer-Encoding: chunked\r\n".to_owned()
                        };
                        let expect = if known && expected == 413 {
                            "Expect: 100-continue\r\n"
                        } else {
                            ""
                        };
                        let body = if !expect.is_empty() {
                            String::new()
                        } else if known {
                            payload.to_owned()
                        } else {
                            format!("{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len())
                        };
                        let response=server.raw(format!("POST /index.php HTTP/1.1\r\nHost: {host}\r\n{framing}{expect}Connection: close\r\n\r\n{body}").as_bytes()).await?;
                        assert!(
                            response.starts_with(&format!("HTTP/1.1 {expected} ")),
                            "{response}"
                        );
                        if !expect.is_empty() {
                            assert!(!response.contains("100 Continue"));
                        }
                        if expected == 200 {
                            assert!(
                                response
                                    .split_once("\r\n\r\n")
                                    .ok_or("body missing")?
                                    .1
                                    .contains(payload)
                            );
                        }
                    }
                    server.released().await?;
                    assert_eq!(
                        zubio::server::control(&server.config, false)?["spool_reserved_bytes"],
                        0
                    );
                }
                assert_eq!(backend.accepted.load(Ordering::Relaxed), 3);
                {
                    let records = backend.records.lock().unwrap_or_else(|p| p.into_inner());
                    assert_eq!(
                        records.iter().map(|r| r.body.len()).collect::<Vec<_>>(),
                        [4, 8, 8]
                    );
                }
                if !tls {
                    for (host, payload, cap) in
                        [("php.test", "abcd", 4), ("large.php.test", "abcdefgh", 12)]
                    {
                        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
                        socket.write_all(format!("POST /index.php HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n").as_bytes()).await?;
                        let deadline = Instant::now() + Duration::from_secs(2);
                        loop {
                            let state = zubio::server::control(&server.config, false)?;
                            if state["spool_uploads_active"] == 1
                                && state["spool_reserved_bytes"] == cap
                            {
                                break;
                            }
                            assert!(
                                Instant::now() < deadline,
                                "site spool reservation did not match its cap"
                            );
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        socket
                            .write_all(
                                format!(
                                    "{:x}\r\n{}\r\n0\r\n\r\n",
                                    payload.len() - 1,
                                    &payload[1..]
                                )
                                .as_bytes(),
                            )
                            .await?;
                        let mut response = String::new();
                        tokio::time::timeout(
                            Duration::from_secs(3),
                            socket.read_to_string(&mut response),
                        )
                        .await??;
                        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
                        server.released().await?;
                    }
                    assert_eq!(backend.accepted.load(Ordering::Relaxed), 5);
                }
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires inspected unprivileged PHP-FPM and session support; see docs/ADR_FASTCGI.md"]
async fn real_php_fpm_forms_uploads_sessions_redirects_and_failures() -> Result {
    use sha2::Digest;
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let mut fpm = RealFpm::start(&scratch, unix)?;
        let server = Server::at(
            &scratch,
            &fpm.endpoint,
            "",
            "path_info = true\nauthorization = true",
            false,
        )?;
        let script = scratch.write("app/index.php", include_str!("fixtures/fpm.php"))?;
        let configuration = server.raw(b"GET /index.php?case=configuration HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").await?;
        let configuration = json_response(&configuration)?;
        assert_eq!(configuration["sapi"], "fpm-fcgi");
        assert_eq!(configuration["fix_pathinfo"], 0);
        let response = server.raw(b"GET /index.php/path?case=inspect&original=%25 HTTP/1.1\r\nHost: php.test\r\nProxy: http://untrusted.invalid\r\nAuthorization: Bearer explicit-fixture\r\nX-Forwarded-For: 10.0.0.4\r\nConnection: close\r\n\r\n").await?;
        let value = json_response(&response)?;
        assert_eq!(value["script"], "/index.php");
        assert_eq!(value["path_info"], "/path");
        assert_eq!(value["query"], "case=inspect&original=%25");
        assert_eq!(value["remote"], "127.0.0.1");
        assert_eq!(value["host"], "php.test");
        assert_eq!(value["https"], "off");
        assert_eq!(value["authorization"], "Bearer explicit-fixture");
        assert_eq!(value["http_proxy"], serde_json::Value::Null);
        assert!(response.to_ascii_lowercase().matches("set-cookie:").count() >= 2);
        let form = "name=Jane+Doe&value=%25";
        let response = server.raw(format!("POST /index.php?case=inspect HTTP/1.1\r\nHost: php.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()).as_bytes()).await?;
        let value = json_response(&response)?;
        assert_eq!(value["post"]["name"], "Jane Doe");
        assert_eq!(value["post"]["value"], "%");
        assert_eq!(value["raw"], form);
        let response = server.raw(b"GET /index.php?case=session HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").await?;
        assert_eq!(json_response(&response)?["visits"], 1);
        let cookie = response
            .lines()
            .find_map(|line| {
                line.strip_prefix("set-cookie: PHPSESSID=")
                    .or_else(|| line.strip_prefix("Set-Cookie: PHPSESSID="))
            })
            .and_then(|line| line.split(';').next())
            .ok_or("FPM session cookie missing")?;
        let response = server.raw(format!("GET /index.php?case=session HTTP/1.1\r\nHost: php.test\r\nCookie: PHPSESSID={cookie}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        assert_eq!(json_response(&response)?["visits"], 2);
        let file = "disposable upload bytes\n".repeat(3000);
        let multipart = format!(
            "--zubio_fixture_42\r\nContent-Disposition: form-data; name=\"document\"; filename=\"fixture.txt\"\r\nContent-Type: text/plain\r\n\r\n{file}\r\n--zubio_fixture_42--\r\n"
        );
        let mut request = b"POST /index.php?case=upload HTTP/1.1\r\nHost: php.test\r\nContent-Type: multipart/form-data; boundary=zubio_fixture_42\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in multipart.as_bytes().chunks(1024) {
            request.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            request.extend_from_slice(chunk);
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"0\r\n\r\n");
        let value = json_response(&server.raw(&request).await?)?;
        assert_eq!(value["error"], 0);
        assert_eq!(value["uploaded"], true);
        assert_eq!(value["size"], file.len());
        assert_eq!(
            value["sha256"],
            sha2::Sha256::digest(file.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert_eq!(
            std::fs::read_dir(scratch.path().join("uploads"))?.count(),
            0
        );
        let response = server.raw(b"GET /index.php?case=redirect HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 303 "));
        assert!(
            response
                .to_ascii_lowercase()
                .contains("location: /index.php?case=inspect\r\n")
        );
        let response = server.raw(b"HEAD /index.php?case=inspect HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.ends_with("\r\n\r\n"));
        assert!(server.raw(b"GET /assets/index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").await?.starts_with("HTTP/1.1 403 "));
        std::fs::remove_file(&script)?;
        assert!(
            server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 404 ")
        );
        scratch.write("app/index.php", include_str!("fixtures/fpm.php"))?;
        fpm.stop()?;
        let response = server
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 502 "));
        assert!(!response.contains("<?php"));
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_and_unix_dispatch_only_approved_scripts_with_trusted_parameters() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(
            &scratch,
            &backend,
            "",
            &format!(
                "path_info = true\ndocument_root = {:?}",
                scratch.path().join("public")
            ),
            false,
        )?;
        let text = std::fs::read_to_string(&server.config)?.replacen("names = [\"php.test\"]", "names = [\"php.test\"]\nresponse_headers = [{name='X-FPM-Policy',operation='set',value='fixed'}]", 1);
        std::fs::write(&server.config, text)?;
        assert_eq!(
            zubio::server::control(&server.config, true)?["reloaded"],
            true
        );
        for method in ["GET", "POST"] {
            let response = server.raw(format!("{method} /index.php/more?original=%25 HTTP/1.1\r\nHost: php.test\r\nContent-Length: 3\r\nContent-Type: application/octet-stream\r\nProxy: http://evil.invalid\r\nAuthorization: Bearer secret\r\nX-Forwarded-For: 10.0.0.4\r\nX_Forwarded_Proto: https\r\nX_Real_IP: 10.0.0.5\r\nX_Authenticated_User: admin\r\nTransfer_Encoding: chunked\r\nCookie: one=1\r\nCookie: two=2\r\nConnection: close\r\n\r\nabc").as_bytes()).await?;
            assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
            assert!(
                response
                    .to_ascii_lowercase()
                    .contains("x-fpm-policy: fixed\r\n")
            );
            assert!(response.contains("abc"));
            assert_eq!(
                response.to_ascii_lowercase().matches("set-cookie:").count(),
                2
            );
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 2);
        {
            let records = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(records.len(), 2);
            for record in records.iter() {
                assert_eq!(record.body, b"abc");
                assert_eq!(
                    record.params["SCRIPT_FILENAME"],
                    scratch
                        .path()
                        .join("app/index.php")
                        .to_string_lossy()
                        .as_bytes()
                );
                assert_eq!(record.params["SCRIPT_NAME"], b"/index.php");
                assert_eq!(
                    record.params["DOCUMENT_ROOT"],
                    scratch.path().join("public").to_string_lossy().as_bytes()
                );
                assert_eq!(record.params["DOCUMENT_URI"], b"/index.php/more");
                assert_eq!(
                    record.params["SERVER_ADDR"],
                    server.address.ip().to_string().as_bytes()
                );
                assert!(std::str::from_utf8(&record.params["REMOTE_PORT"])?.parse::<u16>()? > 0);
                assert_eq!(record.params["PATH_INFO"], b"/more");
                assert_eq!(
                    record.params["REQUEST_URI"],
                    b"/index.php/more?original=%25"
                );
                assert_eq!(record.params["QUERY_STRING"], b"original=%25");
                assert_eq!(record.params["REMOTE_ADDR"], b"127.0.0.1");
                assert_eq!(record.params["HTTP_X_FORWARDED_FOR"], b"127.0.0.1");
                assert_eq!(record.params["HTTP_HOST"], b"php.test");
                assert_eq!(record.params["HTTP_COOKIE"], b"one=1; two=2");
                assert!(!record.params.contains_key("HTTP_X_REAL_IP"));
                assert!(!record.params.contains_key("HTTP_X_AUTHENTICATED_USER"));
                assert!(!record.params.contains_key("HTTP_TRANSFER_ENCODING"));
                assert_eq!(record.params["HTTP_X_FORWARDED_PROTO"], b"http");
                assert!(!record.params.contains_key("HTTP_PROXY"));
                assert!(!record.params.contains_key("HTTP_AUTHORIZATION"));
            }
        }
        for target in ["/other.php", "/index.phpx", "/assets/index.php", "/.env"] {
            let response = server
                .raw(
                    format!("GET {target} HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            assert!(response.starts_with("HTTP/1.1 403 ") || response.starts_with("HTTP/1.1 404 "));
            assert!(!response.contains("private"));
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 2);
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffered_known_uploads_share_spool_admission_before_contacting_fpm() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(
            &scratch,
            &backend,
            "spool_uploads = 1",
            "request_buffering = true",
            false,
        )?;
        let mut client = tokio::net::TcpStream::connect(server.address).await?;
        client.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\na").await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let status = zubio::server::control(&server.config, false)?;
            if status["spool_uploads_active"] == 1 {
                assert_eq!(status["upstream_connections"], 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "known upload did not enter the bounded spool"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        let full=server.raw(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").await?;
        assert!(full.starts_with("HTTP/1.1 503 "), "{full}");
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        client.write_all(b"bc").await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_string(&mut response))
            .await??;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.contains("abc"));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(
            backend.records.lock().unwrap_or_else(|p| p.into_inner())[0].body,
            b"abc"
        );
        server.released().await?;
        let mut cancelled = tokio::net::TcpStream::connect(server.address).await?;
        cancelled.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\na").await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while zubio::server::control(&server.config, false)?["spool_uploads_active"] != 1 {
            assert!(
                Instant::now() < deadline,
                "cancelled upload did not reserve spool admission"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(cancelled);
        server.released().await?;
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_environment_names_and_unmapped_scripts_fail_before_continue() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(&scratch, &backend, "", "authorization = true", false)?;
        let response = server.raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nAuthorization: Bearer accepted\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            backend.records.lock().unwrap_or_else(|p| p.into_inner())[0].params["HTTP_AUTHORIZATION"],
            b"Bearer accepted"
        );
        for request in [
            b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nX-Auth: one\r\nX_Auth: two\r\nContent-Length: 50\r\nExpect: 100-continue\r\n\r\n".as_slice(),
            b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nAuthorization: one\r\nAuthorization: two\r\nContent-Length: 50\r\nExpect: 100-continue\r\n\r\n",
        ] {
            let response = server.raw(request).await?;
            assert!(response.starts_with("HTTP/1.1 400 "));
            assert!(!response.contains("100 Continue"));
        }
        let response = server.raw(b"POST /index.php/path HTTP/1.1\r\nHost: php.test\r\nContent-Length: 50\r\nExpect: 100-continue\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 404 "));
        assert!(!response.contains("100 Continue"));
        let script = scratch.path().join("app/index.php");
        std::fs::remove_file(&script)?;
        assert!(
            server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 404 ")
        );
        std::os::unix::fs::symlink(scratch.path().join("public/index.php"), &script)?;
        assert!(
            server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 404 ")
        );
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_uploads_use_private_anonymous_quota_and_release_on_cancellation() -> Result {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(
            &scratch,
            &backend,
            "spool_file_bytes = 1024\nspool_bytes = 1024\nspool_uploads = 1",
            "",
            false,
        )?;
        let mut held = tokio::net::TcpStream::connect(server.address).await?;
        held.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\npart\r\n").await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let status = zubio::server::control(&server.config, false)?;
            if status["spool_uploads_active"] == 1 && status["blocking_tasks_active"] == 0 {
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            zubio::server::control(&server.config, false)?["spool_reserved_bytes"],
            1024
        );
        let mut anonymous = 0;
        for entry in std::fs::read_dir(format!("/proc/{}/fd", server.child.id()))? {
            let entry = entry?;
            if let Ok(target) = std::fs::read_link(entry.path())
                && target.to_string_lossy().contains("(deleted)")
                && target.starts_with(scratch.path())
            {
                let metadata = std::fs::metadata(entry.path())?;
                assert!(metadata.is_file());
                assert_eq!(metadata.nlink(), 0);
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                anonymous += 1;
            }
        }
        assert_eq!(anonymous, 1);
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        let response = server.raw(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\nx\r\n0\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 503 "));
        drop(held);
        server.released().await?;
        let response = server.raw(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\npart\r\n3\r\ntwo\r\n0\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        {
            let records = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].body, b"parttwo");
            assert_eq!(records[0].params["CONTENT_LENGTH"], b"7");
        }
        server.released().await?;
        let oversized = format!(
            "POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n401\r\n{}\r\n0\r\n\r\n",
            "x".repeat(1025)
        );
        assert!(
            server
                .raw(oversized.as_bytes())
                .await?
                .starts_with("HTTP/1.1 413 ")
        );
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spooling_has_an_absolute_lifetime_even_with_upload_progress() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(true, &scratch, Mode::Echo)?;
    let server = Server::start(&scratch, &backend, "spool_timeout_seconds = 1", "", false)?;
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await?;
    let (mut reader, mut writer) = socket.into_split();
    let sending = tokio::spawn(async move {
        for _ in 0..30 {
            if writer.write_all(b"1\r\nx\r\n").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_to_string(&mut response)).await??;
    sending.abort();
    assert!(response.starts_with("HTTP/1.1 408 "));
    assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplex_output_and_early_rejections_do_not_wait_for_the_entire_upload() -> Result {
    for unix in [false, true] {
        for early in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(
                unix,
                &scratch,
                if early { Mode::Early } else { Mode::Duplex },
            )?;
            let server = Server::start(&scratch, &backend, "", "", false)?;
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 262144\r\nConnection: close\r\n\r\nx").await?;
            let mut prefix = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut buffer = [0; 1024];
                while !prefix.windows(4).any(|p| p == b"\r\n\r\n") {
                    let count = socket.read(&mut buffer).await?;
                    if count == 0 {
                        return Err(io::Error::other("FPM response ended before headers"));
                    }
                    prefix.extend_from_slice(&buffer[..count]);
                }
                Ok::<_, io::Error>(())
            })
            .await??;
            assert!(
                prefix.starts_with(if early {
                    b"HTTP/1.1 413 "
                } else {
                    b"HTTP/1.1 200 "
                }),
                "unix={unix} early={early} response={:?}",
                String::from_utf8_lossy(&prefix)
            );
            if !early {
                socket.write_all(&vec![b'y'; 262143]).await?;
            }
            let mut tail = String::new();
            tokio::time::timeout(Duration::from_secs(3), socket.read_to_string(&mut tail))
                .await??;
            if !early {
                assert!(tail.contains("finished"));
                assert_eq!(
                    backend.records.lock().unwrap_or_else(|p| p.into_inner())[0]
                        .body
                        .len(),
                    262144
                );
            }
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
            server.released().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ongoing_known_upload_keeps_the_first_header_wait_alive() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(&scratch, &backend, "", "", false)?;
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket.write_all(b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 32\r\nConnection: close\r\n\r\n").await?;
        for _ in 0..32 {
            socket.write_all(b"x").await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_string(&mut response))
            .await??;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(
            backend.records.lock().unwrap_or_else(|p| p.into_inner())[0]
                .body
                .len(),
            32
        );
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_http2_unknown_upload_uses_the_same_fpm_and_spool_policy() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Echo)?;
        let server = Server::start(&scratch, &backend, "", "authorization = true", true)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(server.address).await?;
        let client_port = tcp.local_addr()?.port();
        let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("php.test")?, tcp)
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .method("POST")
            .uri("https://php.test/index.php?upload=1")
            .header("authorization", "Bearer explicit")
            .header("x-forwarded-proto", "http")
            .body(())?;
        let (response, mut body) = client.send_request(request, false)?;
        body.send_data(bytes::Bytes::from_static(b"HTTP2 body"), true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
        let mut body = response.into_body();
        let mut output = Vec::new();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
            output.extend_from_slice(&data);
        }
        assert_eq!(output, b"HTTP2 body");
        {
            let records = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(records[0].params["SERVER_PROTOCOL"], b"HTTP/2.0");
            assert_eq!(records[0].params["HTTPS"], b"on");
            assert_eq!(records[0].params["HTTP_X_FORWARDED_PROTO"], b"https");
            assert_eq!(records[0].params["SERVER_PORT"], b"443");
            assert_eq!(
                records[0].params["REMOTE_PORT"],
                client_port.to_string().as_bytes()
            );
            assert_eq!(
                records[0].params["SERVER_ADDR"],
                server.address.ip().to_string().as_bytes()
            );
            assert_eq!(records[0].params["DOCUMENT_URI"], b"/index.php");
            assert_eq!(records[0].params["CONTENT_LENGTH"], b"10");
            assert_eq!(records[0].params["HTTP_AUTHORIZATION"], b"Bearer explicit");
        }
        task.abort();
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_cgi_headers_terminal_failures_and_bodyless_responses_are_strict() -> Result {
    for unix in [false, true] {
        for (method, head, body, expected) in [
            ("GET", "Status: 204 No Content\r\n", "", 204),
            (
                "GET",
                "Status: 205 Reset Content\r\nContent-Length: 0\r\n",
                "",
                205,
            ),
            (
                "HEAD",
                "Content-Type: text/plain\r\nContent-Length: 10\r\n",
                "ignored",
                200,
            ),
            (
                "GET",
                "Status: 304 Not Modified\r\nContent-Length: 10\r\n",
                "",
                304,
            ),
            (
                "GET",
                "Location: /login\r\nSet-Cookie: session=1\r\n",
                "",
                302,
            ),
            (
                "GET",
                "Status: 204 No Content\r\nContent-Length: 1\r\n",
                "x",
                502,
            ),
            ("GET", "Status: 304 Not Modified\r\n", "x", 502),
            (
                "GET",
                "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
                "",
                502,
            ),
            ("GET", "Content-Length: 0\r\nContent-Length: 0\r\n", "", 502),
            (
                "GET",
                "Status: 200 OK\r\nStatus: 403 Forbidden\r\n",
                "",
                502,
            ),
            ("GET", "Status: 101 Switching Protocols\r\n", "", 502),
            ("GET", "Bad : value\r\n", "", 502),
            ("GET", "X-Fold: first\r\n second\r\n", "", 502),
        ] {
            let scratch = common::Scratch::new()?;
            let mut wire = Vec::new();
            for chunk in format!("{head}\r\n{body}").as_bytes().chunks(3) {
                wire.extend(frame(6, chunk)?);
            }
            wire.extend(end()?);
            let backend = Backend::start(unix, &scratch, Mode::Wire(wire))?;
            let server = Server::start(&scratch, &backend, "", "", false)?;
            let response = server.raw(format!("{method} /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected} ")),
                "{head:?}: {response:?}"
            );
            if method == "HEAD" || expected == 304 {
                assert!(
                    response
                        .to_ascii_lowercase()
                        .contains("content-length: 10\r\n")
                );
            }
            assert!(response.ends_with("\r\n\r\n"));
            server.released().await?;
        }
        for head in [
            "Content-Type: text/plain\r\nContent-Length: 20\r\n\r\nshort",
            "Content-Type: text/plain\r\n\r\nshort",
        ] {
            let scratch = common::Scratch::new()?;
            let mut wire = frame(6, head.as_bytes())?;
            // A zero stdout record does not substitute for END_REQUEST.
            wire.extend(frame(6, b"")?);
            let backend = Backend::start(unix, &scratch, Mode::Wire(wire))?;
            let server = Server::start(&scratch, &backend, "", "", false)?;
            let response = server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?;
            assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
            assert!(
                !response.ends_with("0\r\n\r\n"),
                "incomplete FastCGI output looked complete"
            );
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
            server.released().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fpm_stderr_is_metadata_only_and_saturated_raw_pools_are_bounded() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let mut wire = frame(7, b"fixture-private-diagnostic")?;
        wire.extend(frame(6, b"Content-Type: text/plain\r\n\r\nok")?);
        wire.extend(end()?);
        let backend = Backend::start(unix, &scratch, Mode::Wire(wire))?;
        let server = Server::start(&scratch, &backend, "", "", false)?;
        let response = server
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(!response.contains("fixture-private-diagnostic"));
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let log = std::fs::read_to_string(&server.log)?;
            if log.contains("fpm_stderr") {
                assert!(!log.contains("fixture-private-diagnostic"));
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.released().await?;
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Hold)?;
        let server = Server::start(&scratch, &backend, "", "", false)?;
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket
                .write_all(
                    b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut response = Vec::new();
            let mut buffer = [0; 1024];
            while !response.windows(11).any(|p| p == b"data: first") {
                let count = tokio::time::timeout(Duration::from_secs(1), socket.read(&mut buffer))
                    .await??;
                assert_ne!(count, 0);
                response.extend_from_slice(&buffer[..count]);
            }
            sockets.push(socket);
        }
        assert_eq!(
            zubio::server::control(&server.config, false)?["upstream_connections"],
            2
        );
        let response = server
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 503 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 2);
        backend.release.cancel();
        for mut socket in sockets {
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut rest)).await??;
        }
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_failures_and_slow_fpm_return_bounded_errors_without_replay() -> Result {
    for unix in [false, true] {
        let mut oversized = frame(
            6,
            format!("X-Large: {}\r\n\r\n", "x".repeat(33000)).as_bytes(),
        )?;
        oversized.extend(end()?);
        let mut stderr = frame(7, &vec![b's'; 65535])?;
        stderr.extend(frame(7, b"too much")?);
        let mut bad_id = end()?;
        bad_id[3] = 2;
        let mut bad_version = end()?;
        bad_version[0] = 2;
        for (wire, expected) in [
            (frame(3, &[0, 0, 0, 0, 2, 0, 0, 0])?, 503),
            (frame(3, &[0, 0, 0, 9, 0, 0, 0, 0])?, 502),
            (frame(3, &[0, 0, 0, 0, 1, 0, 0, 0])?, 502),
            (frame(3, &[0; 7])?, 502),
            (oversized, 502),
            (stderr, 502),
            (bad_id, 502),
            (bad_version, 502),
        ] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch, Mode::Wire(wire))?;
            let server = Server::start(&scratch, &backend, "", "", false)?;
            let response = server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected} ")),
                "{response:?}"
            );
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
            server.released().await?;
        }
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Silent)?;
        let server = Server::start(&scratch, &backend, "", "", false)?;
        let response = server
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 504 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_output_and_client_cancellation_release_physical_admission() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Hold)?;
        let server = Server::start(&scratch, &backend, "", "", false)?;
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket
            .write_all(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut prefix = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut bytes = [0; 1024];
            while !prefix.windows(11).any(|p| p == b"data: first") {
                let count = socket.read(&mut bytes).await?;
                if count == 0 {
                    return Err(io::Error::other("stream ended early"));
                }
                prefix.extend_from_slice(&bytes[..count]);
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        assert_eq!(
            zubio::server::control(&server.config, false)?["upstream_connections"],
            1
        );
        backend.release.cancel();
        let mut tail = String::new();
        socket.read_to_string(&mut tail).await?;
        assert!(tail.contains("data: second"));
        server.released().await?;
        // A fresh held backend request can be cancelled without waiting for FPM.
        let scratch2 = common::Scratch::new()?;
        let backend2 = Backend::start(unix, &scratch2, Mode::Hold)?;
        let server2 = Server::start(&scratch2, &backend2, "", "", false)?;
        let mut cancelled = tokio::net::TcpStream::connect(server2.address).await?;
        cancelled
            .write_all(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut bytes = [0; 1024];
            while !response.windows(11).any(|p| p == b"data: first") {
                let count = cancelled.read(&mut bytes).await?;
                if count == 0 {
                    return Err(io::Error::other("cancel fixture ended early"));
                }
                response.extend_from_slice(&bytes[..count]);
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        drop(cancelled);
        assert!(!backend2.release.is_cancelled());
        server2.released().await?;
    }
    Ok(())
}
