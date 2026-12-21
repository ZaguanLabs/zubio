#![forbid(unsafe_code)]

#[path = "proxy_balancer/mod.rs"]
mod balanced;
#[path = "proxy_runtime/client_ip_header.rs"]
mod client_ip_header;
mod common;
#[path = "proxy_runtime/corex.rs"]
mod corex;
#[path = "proxy_runtime/encoded_slashes.rs"]
mod encoded_slashes;
#[path = "proxy_runtime/etag.rs"]
mod etag;
#[path = "proxy_runtime/h2_window.rs"]
mod h2_window;
#[path = "proxy_runtime/intermediary.rs"]
mod intermediary;
#[path = "proxy_runtime/isolation.rs"]
mod isolation;
#[path = "proxy_runtime/read_only.rs"]
mod read_only;
#[path = "proxy_runtime/site_charset.rs"]
mod site_charset;

use std::{
    io,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use headers::{HeaderMapExt, SecWebsocketAccept, SecWebsocketKey};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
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

#[derive(Clone, Debug)]
struct Record {
    uri: String,
    headers: http::HeaderMap,
    body: Bytes,
}
struct Backend {
    endpoint: String,
    accepted: Arc<AtomicU64>,
    requests: Arc<Mutex<Vec<Record>>>,
    release_stream: CancellationToken,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl Backend {
    fn raw(unix: bool, scratch: &common::Scratch, response: Vec<u8>) -> Result<Self> {
        Self::raw_timed(unix, scratch, response, Duration::ZERO, Duration::ZERO)
    }
    fn raw_timed(
        unix: bool,
        scratch: &common::Scratch,
        response: Vec<u8>,
        before: Duration,
        after: Duration,
    ) -> Result<Self> {
        let (listener, endpoint) = Self::bind(unix, scratch)?;
        let accepted = Arc::new(AtomicU64::new(0));
        let count = accepted.clone();
        let stop = CancellationToken::new();
        let token = stop.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = connections.join_next(), if !connections.is_empty() => {},
                    accepted = listener.accept() => {
                        let Ok(mut socket) = accepted else { break; };
                        count.fetch_add(1, Ordering::Relaxed);
                        let response = response.clone();
                        connections.spawn(async move {
                            let head = async {
                                let mut head = Vec::new();
                                let mut buffer = [0; 1024];
                                while head.len() <= 65536 {
                                    let n = socket.read(&mut buffer).await?;
                                    if n == 0 { return Err(io::Error::other("request ended")); }
                                    head.extend_from_slice(&buffer[..n]);
                                    if head.windows(4).any(|p| p == b"\r\n\r\n") { return Ok(()); }
                                }
                                Err(io::Error::other("fixture request exceeded limit"))
                            };
                            if !matches!(tokio::time::timeout(Duration::from_secs(2), head).await, Ok(Ok(()))) { return; }
                            tokio::time::sleep(before).await;
                            let _ = socket.write_all(&response).await;
                            tokio::time::sleep(after).await;
                            let _ = socket.shutdown().await;
                        });
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Ok(Self {
            endpoint,
            accepted,
            requests: Arc::new(Mutex::new(Vec::new())),
            release_stream: CancellationToken::new(),
            stop,
            task,
        })
    }
    fn bind(unix: bool, scratch: &common::Scratch) -> Result<(Listener, String)> {
        let pair = if unix {
            let path = scratch.path().join("backend.sock");
            (
                Listener::Unix(tokio::net::UnixListener::bind(&path)?),
                format!("unix {}", zubio::config::quote(&path.to_string_lossy())),
            )
        } else {
            // Restart fixtures must keep their endpoint outside the automatic
            // client-port allocator, including the gap before refusal reservation.
            let launch = common::process_lock();
            let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
            let address = reserved.local_addr()?;
            drop(reserved);
            Self::bind_tcp(address)?
        };
        Ok(pair)
    }
    fn bind_tcp(address: std::net::SocketAddr) -> Result<(Listener, String)> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        socket.set_reuse_address(true)?;
        socket.bind(&address.into())?;
        socket.listen(128)?;
        socket.set_nonblocking(true)?;
        let listener: std::net::TcpListener = socket.into();
        let endpoint = format!("tcp {}", listener.local_addr()?);
        Ok((
            Listener::Tcp(tokio::net::TcpListener::from_std(listener)?),
            endpoint,
        ))
    }
    fn start(unix: bool, scratch: &common::Scratch) -> Result<Self> {
        let (listener, endpoint) = Self::bind(unix, scratch)?;
        Self::serving(listener, endpoint)
    }
    fn parse_endpoint(endpoint: &str) -> Result<zubio::config::Endpoint> {
        let trimmed = endpoint.trim();
        if let Some(addr) = trimmed.strip_prefix("tcp ") {
            return Ok(zubio::config::Endpoint::Tcp {
                address: addr.trim().trim_matches('"').parse()?,
            });
        }
        if let Some(rest) = trimmed.strip_prefix("unix ") {
            let raw = rest.trim();
            let path: String = if raw.starts_with('"') {
                serde_json::from_str(raw)?
            } else {
                raw.to_owned()
            };
            return Ok(zubio::config::Endpoint::Unix {
                path: PathBuf::from(path),
            });
        }
        Err(format!("unsupported endpoint syntax: {endpoint}").into())
    }
    fn restart(endpoint: &str) -> Result<Self> {
        let (listener, endpoint) = match Self::parse_endpoint(endpoint)? {
            zubio::config::Endpoint::Tcp { address } => Self::bind_tcp(address)?,
            zubio::config::Endpoint::Unix { path } => {
                // This is the fixture's own listener, stopped by the caller.
                std::fs::remove_file(&path)?;
                (
                    Listener::Unix(tokio::net::UnixListener::bind(&path)?),
                    endpoint.to_owned(),
                )
            }
            zubio::config::Endpoint::Host { .. } => {
                return Err("fixture backend cannot bind a DNS host endpoint".into());
            }
        };
        Self::serving(listener, endpoint)
    }
    async fn halt(&mut self) {
        self.stop.cancel();
        // Wait for listener and accepted sockets to close before a restart
        // fixture reserves the same port. Aborting a JoinSet only schedules
        // child cancellation; it does not finish descriptor cleanup.
        if tokio::time::timeout(Duration::from_secs(2), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
    fn serving(listener: Listener, endpoint: String) -> Result<Self> {
        Self::serving_tls(listener, endpoint, None)
    }
    fn serving_tls(
        listener: Listener,
        endpoint: String,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> Result<Self> {
        let accepted = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let token = stop.clone();
        let count = accepted.clone();
        let records = requests.clone();
        let release_stream = CancellationToken::new();
        let release = release_stream.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = connections.join_next(), if !connections.is_empty() => {},
                    accepted = listener.accept() => {
                        let Ok(socket) = accepted else { break; };
                        count.fetch_add(1, Ordering::Relaxed);
                        let records = records.clone();
                        let release = release.clone();
                        let socket_stop = token.clone();
                        let tls = tls.clone();
                        connections.spawn(async move {
                            let socket: Box<dyn Socket> = if let Some(tls) = tls {
                                match tls.accept(socket).await { Ok(socket) => Box::new(socket), Err(_) => return }
                            } else { socket };
                            let service = hyper::service::service_fn(move |mut request: http::Request<hyper::body::Incoming>| {
                                let records = records.clone();
                                let release = release.clone();
                                let socket_stop = socket_stop.clone();
                                async move {
                                    if request.uri().path().starts_with("/ws") { return Ok::<_, hyper::Error>(websocket_fixture(&mut request, records, socket_stop)); }
                                    let (head, body) = request.into_parts();
                                    if head.uri.path() == "/reject" {
                                        let mut response = http::Response::new(Full::new(Bytes::new()).map_err(|never| match never {}).boxed_unsync());
                                        *response.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
                                        return Ok::<_, hyper::Error>(response);
                                    }
                                    let body = body.collect().await?.to_bytes();
                                    let streaming = head.uri.path() == "/stream";
                                    let wait_headers = head.uri.path() == "/wait-headers";
                                    records.lock().unwrap_or_else(|p| p.into_inner()).push(Record { uri: head.uri.to_string(), headers: head.headers, body: body.clone() });
                                    if wait_headers { release.cancelled().await; }
                                    let output: http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error> = if streaming {
                                        http_body_util::StreamBody::new(futures_util::stream::unfold((0, release), |(step, release)| async move {
                                            match step {
                                                0 => Some((Ok(http_body::Frame::data(Bytes::from_static(b"data: first\n\n"))), (1, release))),
                                                1 => { release.cancelled().await; Some((Ok(http_body::Frame::data(Bytes::from_static(b"data: second\n\n"))), (2, release))) }
                                                _ => None,
                                            }
                                        })).boxed_unsync()
                                    } else { Full::new(if body.is_empty() { Bytes::from_static(b"backend response") } else { body }).map_err(|never| match never {}).boxed_unsync() };
                                    let mut response = http::Response::new(output);
                                    if head.uri.path().starts_with("/charset") || head.uri.path() == "/api/reverse-map" {
                                        response.headers_mut().insert("content-type", http::HeaderValue::from_static("text/plain"));
                                        if head.uri.path() == "/charset/duplicate" {
                                            response.headers_mut().append("content-type", http::HeaderValue::from_static("text/html"));
                                        }
                                    }
                                    if head.uri.path() == "/api/reverse-map" {
                                        response.headers_mut().insert("location", http::HeaderValue::from_static("http://application.internal/api/new?q=%25#part"));
                                        response.headers_mut().insert("content-location", http::HeaderValue::from_static("http://application.internal/api/data"));
                                        response.headers_mut().insert("uri", http::HeaderValue::from_static("http://application.internal/api/reference"));
                                        response.headers_mut().insert("destination", http::HeaderValue::from_static("http://application.internal/api/destination"));
                                    }
                                    if streaming { response.headers_mut().insert("content-type", http::HeaderValue::from_static("text/event-stream")); }
                                    if head.uri.path().starts_with("/etag/") {
                                        response.headers_mut().insert("etag", http::HeaderValue::from_static("\"stream-proof\""));
                                        response.headers_mut().insert("last-modified", http::HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"));
                                    }
                                    response.headers_mut().append("set-cookie", http::HeaderValue::from_static("one=1; HttpOnly"));
                                    response.headers_mut().append("set-cookie", http::HeaderValue::from_static("two=2; Secure"));
                                    response.headers_mut().insert("connection", http::HeaderValue::from_static("x-hop"));
                                    response.headers_mut().insert("x-hop", http::HeaderValue::from_static("remove-this"));
                                    Ok::<_, hyper::Error>(response)
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), service).with_upgrades().await;
                        });
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Ok(Self {
            endpoint,
            accepted,
            requests,
            release_stream,
            stop,
            task,
        })
    }
}

fn websocket_fixture(
    request: &mut http::Request<hyper::body::Incoming>,
    records: Arc<Mutex<Vec<Record>>>,
    stop: CancellationToken,
) -> http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>> {
    let mut response = http::Response::new(
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    if request.uri().path() == "/ws-auth" {
        *response.status_mut() = http::StatusCode::UNAUTHORIZED;
        response
            .headers_mut()
            .insert("www-authenticate", http::HeaderValue::from_static("Bearer"));
        return response;
    }
    let Some(key) = request.headers().typed_get::<SecWebsocketKey>() else {
        *response.status_mut() = http::StatusCode::BAD_REQUEST;
        return response;
    };
    records
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Record {
            uri: request.uri().to_string(),
            headers: request.headers().clone(),
            body: Bytes::new(),
        });
    *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
    response
        .headers_mut()
        .insert("connection", http::HeaderValue::from_static("upgrade"));
    response
        .headers_mut()
        .insert("upgrade", http::HeaderValue::from_static("websocket"));
    response
        .headers_mut()
        .typed_insert(SecWebsocketAccept::from(key));
    if request.headers().contains_key("sec-websocket-protocol") {
        response.headers_mut().insert(
            "sec-websocket-protocol",
            http::HeaderValue::from_static("binary.test"),
        );
    }
    match request.uri().path() {
        "/ws-bad-accept" => {
            response.headers_mut().insert(
                "sec-websocket-accept",
                http::HeaderValue::from_static("incorrect"),
            );
        }
        "/ws-extension" => {
            response.headers_mut().insert(
                "sec-websocket-extensions",
                http::HeaderValue::from_static("permessage-deflate"),
            );
        }
        "/ws-bad-protocol" => {
            response.headers_mut().insert(
                "sec-websocket-protocol",
                http::HeaderValue::from_static("not-offered"),
            );
        }
        _ => {}
    }
    if request.uri().path().ends_with(".shtml") {
        response
            .headers_mut()
            .insert("etag", http::HeaderValue::from_static("\"upgrade-proof\""));
        response
            .headers_mut()
            .insert("content-type", http::HeaderValue::from_static("text/plain"));
    }
    let idle = request.uri().path() == "/ws-idle";
    let flood = request.uri().path() == "/ws-flood";
    let upgraded = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let work = async {
            let mut socket = TokioIo::new(upgraded.await.map_err(io::Error::other)?);
            if idle {
                let mut one = [0];
                let _ = socket.read(&mut one).await?;
                return Ok::<_, io::Error>(());
            }
            if flood {
                let (reader, mut writer) = tokio::io::split(socket);
                let sending = async {
                    writer.write_all(&[0x82, 127]).await?;
                    writer
                        .write_all(&(16u64 * 1024 * 1024).to_be_bytes())
                        .await?;
                    let buffer = vec![0; 65536];
                    for _ in 0..256 {
                        writer.write_all(&buffer).await?;
                    }
                    Ok::<_, io::Error>(())
                };
                let mut reader = reader.take(1024 * 1024);
                let mut sink = tokio::io::sink();
                let consuming = tokio::io::copy(&mut reader, &mut sink);
                let _ = tokio::try_join!(sending, consuming);
                return Ok(());
            }
            // A bounded fixture for small masked binary/ping/close frames, not a
            // production WebSocket implementation or frame parser in Zubio.
            for _ in 0..16 {
                let mut head = [0; 2];
                socket.read_exact(&mut head).await?;
                let count = usize::from(head[1] & 0x7f);
                if head[1] & 0x80 == 0 || count > 125 {
                    return Err(io::Error::other("unexpected fixture frame"));
                }
                let mut mask = [0; 4];
                socket.read_exact(&mut mask).await?;
                let mut payload = vec![0; count];
                socket.read_exact(&mut payload).await?;
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
                let opcode = if head[0] == 0x89 { 0x8a } else { head[0] };
                socket.write_all(&[opcode, count as u8]).await?;
                socket.write_all(&payload).await?;
                if opcode == 0x88 {
                    socket.shutdown().await?;
                    return Ok(());
                }
            }
            Ok(())
        };
        tokio::select! { _ = stop.cancelled() => {}, _ = tokio::time::timeout(Duration::from_secs(5), work) => {} }
    });
    response
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
    }
}

struct Server {
    child: Child,
    config: PathBuf,
    address: std::net::SocketAddr,
}
impl Server {
    fn start(scratch: &common::Scratch, endpoint: &str, extra_pool: &str) -> Result<Self> {
        Self::start_protocol(scratch, endpoint, extra_pool, false)
    }
    fn start_protocol(
        scratch: &common::Scratch,
        endpoint: &str,
        extra_pool: &str,
        tls: bool,
    ) -> Result<Self> {
        Self::start_timeouts(scratch, endpoint, extra_pool, tls, 2, 2)
    }
    fn start_timeouts(
        scratch: &common::Scratch,
        endpoint: &str,
        extra_pool: &str,
        tls: bool,
        progress: u32,
        shutdown: u32,
    ) -> Result<Self> {
        Self::start_limits(scratch, endpoint, extra_pool, tls, progress, shutdown, "")
    }
    fn start_limits(
        scratch: &common::Scratch,
        endpoint: &str,
        extra_pool: &str,
        tls: bool,
        progress: u32,
        shutdown: u32,
        limits: &str,
    ) -> Result<Self> {
        Self::configured(
            scratch,
            endpoint,
            extra_pool,
            tls,
            (progress, shutdown),
            limits,
            |text| text,
        )
    }
    fn configured(
        scratch: &common::Scratch,
        endpoint: &str,
        extra_pool: &str,
        tls: bool,
        (progress, shutdown): (u32, u32),
        limits: &str,
        transform: impl FnOnce(String) -> String,
    ) -> Result<Self> {
        let launch = common::process_lock();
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
                    "/CN=public.test",
                    "-addext",
                    "subjectAltName=DNS:public.test,DNS:alias.test",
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
        let reservation = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reservation.local_addr()?;
        let config = scratch.write(
            "zubio.conf",
            &transform(format!(
                r#"schema 1

runtime {{
    directory {directory}
    frontend_workers {workers}
}}

limits {{
    progress_timeout_seconds {progress}
    header_timeout_seconds 2
    shutdown_timeout_seconds {shutdown}
    {limits}
}}

listener test {address}{https_flag}

upstream backend http {{
    authority "application.internal"
    {endpoint}
    pool {{
{extra_pool}
    }}
}}

site "public.test" {{
    origin "{scheme}://public.test"
{tls_config}    route / {{
        proxy backend {{
            websocket true
        }}
    }}
}}
"#,
                directory = zubio::config::quote(&scratch.path().to_string_lossy()),
                workers = common::frontend_workers()?,
                https_flag = if tls { " https" } else { "" },
                scheme = if tls { "https" } else { "http" },
            )),
        )?;
        drop(reservation);
        let startup_log = scratch.path().join("startup.stderr");
        let child = Command::new(env!("CARGO_BIN_EXE_zubio"))
            .arg("run")
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&startup_log)?)
            .spawn()?;
        drop(launch);
        let mut server = Self {
            child,
            config,
            address,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(status) = server.child.try_wait()? {
                return Err(format!(
                    "proxy startup exited: {status}: {}",
                    std::fs::read_to_string(&startup_log)?
                )
                .into());
            }
            if zubioctl::control(&server.config, false).is_ok() {
                return Ok(server);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(format!(
            "proxy startup timed out: {}",
            std::fs::read_to_string(&startup_log)?
        )
        .into())
    }
    async fn raw(&self, bytes: &[u8]) -> Result<String> {
        let mut socket = tokio::net::TcpStream::connect(self.address).await?;
        socket.write_all(bytes).await?;
        let mut output = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut output)).await??;
        Ok(String::from_utf8(output)?)
    }
    fn response_headers(&self, rules: &str) -> Result {
        let text = std::fs::read_to_string(&self.config)?.replacen(
            "site \"public.test\" {\n",
            &format!("site \"public.test\" {{\n{rules}\n"),
            1,
        );
        std::fs::write(&self.config, text)?;
        assert_eq!(zubioctl::control(&self.config, true)?["reloaded"], true);
        Ok(())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn trace_is_rejected_before_http_upstream_acquisition_or_body_wait() -> Result {
    for unix in [false, true] {
        for delegated in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start(&scratch, &backend.endpoint, "")?;
            if delegated {
                configure_fallback(&server)?;
            }
            for (method, framing) in [
                ("TRACE", ""),
                ("trace", "Content-Length: 32\r\nExpect: 100-continue\r\n"),
                ("TrAcE", "Transfer-Encoding: chunked\r\n"),
            ] {
                let request = format!(
                    "{method} /ordinary HTTP/1.1\r\nHost: public.test\r\nAuthorization: Bearer fixture-secret\r\nCookie: fixture=private\r\nMax-Forwards: 0\r\n{framing}\r\n"
                );
                let response = server.raw(request.as_bytes()).await?;
                assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
                assert!(
                    !response.contains("fixture-secret") && !response.contains("fixture=private")
                );
                assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
                assert!(
                    backend
                        .requests
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .is_empty()
                );
                let state = zubioctl::control(&server.config, false)?;
                for key in [
                    "active_requests",
                    "upstream_connections",
                    "spool_uploads_active",
                    "blocking_tasks_active",
                ] {
                    assert_eq!(state[key], 0, "{key}");
                }
            }
            assert!(
                server
                    .raw(
                        b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    )
                    .await?
                    .starts_with("HTTP/1.1 200 ")
            );
            assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
        }
    }
    Ok(())
}

async fn h2_proxy_client(
    server: &Server,
    scratch: &common::Scratch,
) -> Result<(
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<std::result::Result<(), h2::Error>>,
)> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&std::fs::read(
        scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("public.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (client, connection) = h2::client::handshake(socket).await?;
    Ok((client, tokio::spawn(connection)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_trace_is_rejected_without_upstream_contact_and_keeps_connection_usable() -> Result {
    for unix in [false, true] {
        for delegated in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server =
                Server::start_protocol(&scratch, &backend.endpoint, "idle_connections 0", true)?;
            if delegated {
                configure_fallback(&server)?;
            }
            let (mut client, task) = h2_proxy_client(&server, &scratch).await?;
            for method in ["TRACE", "trace", "TrAcE"] {
                let request = http::Request::builder()
                    .method(method)
                    .uri("https://public.test/ordinary")
                    .header("content-length", "32")
                    .header("authorization", "Bearer fixture-secret")
                    .header("cookie", "fixture=private")
                    .body(())?;
                let (response, mut upload) = client.send_request(request, false)?;
                let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                assert_eq!(response.status(), 405);
                let mut body = response.into_body();
                while let Some(data) = body.data().await {
                    assert!(data?.is_empty());
                }
                upload.send_reset(h2::Reason::CANCEL);
                assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
                assert_eq!(
                    zubioctl::control(&server.config, false)?["active_requests"],
                    0
                );
            }
            let (response, _) = client.send_request(
                http::Request::builder()
                    .uri("https://public.test/ordinary")
                    .body(())?,
                true,
            )?;
            let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), 200);
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data?;
                body.flow_control().release_capacity(data.len())?;
            }
            assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
            assert_eq!(
                backend
                    .requests
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .len(),
                1
            );
            task.abort();
        }
    }
    Ok(())
}

#[tokio::test]
async fn trusted_client_ip_controls_access_and_rebuilds_upstream_identity() -> Result {
    for trusted in [true, false] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(false, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let original = std::fs::read_to_string(&server.config)?;
        let network = if trusted {
            "127.0.0.0/8"
        } else {
            "203.0.113.0/24"
        };
        let text = original.replace(
            "site \"public.test\" {",
            &format!("site \"public.test\" {{\n    client_ip cf-connecting-ip {network}"),
        );
        std::fs::write(&server.config, &text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let response = server.raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nCF-Connecting-IP: 198.51.100.7\r\nCF_Connecting_IP: 198.51.100.8\r\nTrue-Client-IP: 198.51.100.9\r\nCF-Connecting-IPv6: 2001:db8::1\r\nCF-Visitor: forged\r\nCF_Visitor: forged\r\nFront-End-Https: on\r\nFront_End_Https: on\r\nX-Zubio-Verified-Agent: forged\r\nX_Zubio_Verified_Agent: forged\r\nX-Zubio-Agent-Tier: 1\r\nX-Forwarded-For: 198.51.100.10\r\nX-Real-IP: 198.51.100.11\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        {
            let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            let headers = &records[0].headers;
            let expected = if trusted { "198.51.100.7" } else { "127.0.0.1" };
            assert_eq!(headers["x-forwarded-for"], expected);
            assert!(
                headers["forwarded"]
                    .to_str()?
                    .contains(&format!("for={expected};"))
            );
            for name in [
                "cf-connecting-ip",
                "cf_connecting_ip",
                "cf-connecting-ipv6",
                "true-client-ip",
                "cf-visitor",
                "cf_visitor",
                "front-end-https",
                "front_end_https",
                "x-zubio-verified-agent",
                "x_zubio_verified_agent",
                "x-zubio-agent-tier",
                "x-real-ip",
            ] {
                assert!(!headers.contains_key(name));
            }
        }
        let guarded = text.replace(
            "site \"public.test\" {",
            "site \"public.test\" {\n    access {\n        allow 198.51.100.0/24\n    }",
        );
        std::fs::write(&server.config, &guarded)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let response = server.raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nCF-Connecting-IP: 198.51.100.7\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with(if trusted {
            "HTTP/1.1 200 "
        } else {
            "HTTP/1.1 403 "
        }));
        let response = server.raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nCF-Connecting-IP: 198.51.100.7\r\nCF-Connecting-IP: 198.51.100.8\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with(if trusted {
            "HTTP/1.1 400 "
        } else {
            "HTTP/1.1 403 "
        }));
        let response = server
            .raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 403 "));
        // Policy removal takes effect on a fresh request after transactional reload.
        std::fs::write(&server.config, original)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        assert!(server.raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nCF-Connecting-IP: 198.51.100.7\r\nConnection: close\r\n\r\n").await?.starts_with("HTTP/1.1 200 "));
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            records.last().ok_or("missing request")?.headers["x-forwarded-for"],
            "127.0.0.1"
        );
    }
    Ok(())
}

#[tokio::test]
async fn proxy_path_mapping_preserves_guards_queries_and_websocket_upgrades() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &backend.endpoint, "")?;
    let text = std::fs::read_to_string(&server.config)?
        .replace("route / {", "route literal /r3m0t3/api/ {")
        .replace(
            "websocket true",
            "websocket false\n            request_target canonical\n            path_prefix /api/\n            reverse \"http://application.internal/api/\" \"/r3m0t3/api/\"",
        );
    let prefix = text
        .trim_end()
        .strip_suffix('}')
        .ok_or("site closing brace")?;
    let text = format!(
        "{prefix}\n    route literal /r3m0t3/ws {{\n        proxy backend {{\n            websocket true\n            request_target canonical\n            path_prefix /ws\n        }}\n    }}\n    route literal /strip {{\n        proxy backend {{\n            request_target canonical\n            path_prefix /\n        }}\n    }}\n}}\n"
    );
    std::fs::write(&server.config, text)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    for path in ["/r3m0t3/api/a%20b?raw=%252F", "/r3m0t3/api/reverse-map"] {
        let response = server
            .raw(
                format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        if path.ends_with("reverse-map") {
            let response = response.to_ascii_lowercase();
            for expected in [
                "location: http://public.test/r3m0t3/api/new?q=%25#part",
                "content-location: http://public.test/r3m0t3/api/data",
                "uri: http://public.test/r3m0t3/api/reference",
                "destination: http://public.test/r3m0t3/api/destination",
            ] {
                assert!(
                    response.contains(expected),
                    "missing rewritten response field"
                );
            }
        }
    }
    for (path, code) in [
        ("/r3m0t3/api/.env", 403),
        ("/r3m0t3/api/%2eenv", 403),
        ("/r3m0t3/api/secret%2fdata", 400),
        ("/r3m0t3/api%20/no", 404),
        ("/r3m0t3/apix/data", 404),
        ("/strip../private", 400),
        ("/strip.env", 403),
        ("/strip//private", 400),
    ] {
        assert!(
            server
                .raw(
                    format!(
                        "GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes()
                )
                .await?
                .starts_with(&format!("HTTP/1.1 {code} "))
        );
    }
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket
        .write_all(&websocket_opening("/r3m0t3/ws/chat?session=fixture", "")?)
        .await?;
    assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
    socket.write_all(&masked_frame(0x88, b"")?).await?;
    let mut close = [0; 2];
    tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut close)).await??;
    assert_eq!(close, [0x88, 0]);
    let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].uri, "/api/a%20b?raw=%252F");
    assert_eq!(records[1].uri, "/api/reverse-map");
    assert_eq!(records[2].uri, "/ws/chat?session=fixture");
    Ok(())
}

#[tokio::test]
async fn proxy_mime_table_is_opt_in_shared_and_changes_transactionally() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(unix, &s)?;
        let server = Server::start(&s, &backend.endpoint, "")?;
        let original = std::fs::read_to_string(&server.config)?;
        for kind in [
            None,
            Some("text/plain"),
            Some("application/x-changed"),
            None,
        ] {
            let text = if let Some(kind) = kind {
                original
                    .replacen(
                        "site \"public.test\" {",
                        &format!(
                            "mime_table fallback {{\n    txt {kind:?}\n}}\n\nsite \"public.test\" {{"
                        ),
                        1,
                    )
                    .replace(
                        "websocket true",
                        "websocket true\n            mime_table fallback\n            request_target canonical\n            default_charset UTF-8",
                    )
            } else {
                original.clone()
            };
            std::fs::write(&server.config, text)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            for method in ["GET", "HEAD"] {
                for path in ["/mime/file.txt", "/charset/plain/file.txt"] {
                    let response=server.raw(format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                    assert_eq!(head.split_whitespace().nth(1), Some("200"));
                    let expected = if path.starts_with("/charset/") {
                        Some("text/plain")
                    } else {
                        kind
                    }
                    .map(|v| {
                        if kind.is_some() && v == "text/plain" {
                            format!("{v}; charset=UTF-8")
                        } else {
                            v.to_owned()
                        }
                    });
                    let values = head
                        .lines()
                        .filter_map(|r| r.split_once(':'))
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.trim().to_owned())
                        .collect::<Vec<_>>();
                    assert_eq!(values, expected.into_iter().collect::<Vec<_>>());
                    assert_eq!(
                        body,
                        if method == "HEAD" {
                            ""
                        } else {
                            "backend response"
                        }
                    );
                }
            }
        }
        assert_eq!(
            backend
                .requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
            16
        );
    }
    Ok(())
}

#[tokio::test]
async fn proxy_default_charset_is_opt_in_reloads_and_rejects_ambiguous_type_without_replay()
-> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(unix, &s)?;
        let server = Server::start(&s, &backend.endpoint, "")?;
        let original = std::fs::read_to_string(&server.config)?;
        for label in [None, Some("UTF-8"), Some("iso-8859-1"), None] {
            let text = if let Some(label) = label {
                original.replace(
                    "proxy backend {",
                    &format!("proxy backend {{\n            default_charset {label:?}"),
                )
            } else {
                original.clone()
            };
            std::fs::write(&server.config, text)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            for method in ["GET", "HEAD"] {
                let response=server.raw(format!("{method} /charset/plain HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                assert_eq!(head.split_whitespace().nth(1), Some("200"));
                let expected = label.map_or_else(
                    || "text/plain".to_owned(),
                    |v| format!("text/plain; charset={v}"),
                );
                let fields = head
                    .lines()
                    .filter_map(|r| r.split_once(':'))
                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.trim())
                    .collect::<Vec<_>>();
                assert_eq!(fields, [expected.as_str()]);
                assert_eq!(
                    body,
                    if method == "HEAD" {
                        ""
                    } else {
                        "backend response"
                    }
                );
            }
            if label == Some("UTF-8") {
                let response=server.raw(b"GET /charset/duplicate HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").await?;
                assert!(response.starts_with("HTTP/1.1 502 "));
            }
        }
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 9);
        assert_eq!(
            records
                .iter()
                .filter(|r| r.uri == "/charset/duplicate")
                .count(),
            1
        );
    }
    Ok(())
}

fn configure_fallback(server: &Server) -> Result {
    let text = std::fs::read_to_string(&server.config)?
        .replace("proxy backend {", "apache_fallback backend {")
        .replace("application.internal", "public.test")
        .replace(
            "site \"public.test\" {",
            "site \"public.test\" \"alias.test\" {",
        )
        .replace("websocket true", "websocket false");
    std::fs::write(&server.config, text)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    Ok(())
}

fn configure_validated_authority(server: &Server) -> Result {
    let text = std::fs::read_to_string(&server.config)?
        .replace(
            "site \"public.test\" {",
            "site \"public.test\" \"alias.test\" {",
        )
        .replace(
            "websocket true",
            "authority_policy validated_request\n            websocket true",
        );
    std::fs::write(&server.config, text)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    Ok(())
}

fn configure_body_caps(server: &Server) -> Result {
    let text = std::fs::read_to_string(&server.config)?;
    let (prefix, site) = text
        .split_once("site \"public.test\" {\n")
        .ok_or("site missing")?;
    let large = site.replace("public.test", "alias.test");
    std::fs::write(
        &server.config,
        format!(
            "{prefix}site \"public.test\" {{\n    limits {{\n        body_bytes 4\n    }}\n{site}\nsite \"alias.test\" {{\n    limits {{\n        body_bytes 12\n    }}\n{large}"
        ),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_upload_limits_expire_progressing_clients_and_release_upstream_capacity() -> Result {
    for unix in [false, true] {
        for policy in [
            "max_duration_seconds 1\n            min_rate_bytes_per_second 1\n            rate_window_seconds 10",
            "max_duration_seconds 5\n            min_rate_bytes_per_second 1024\n            rate_window_seconds 1",
        ] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start(&scratch, &backend.endpoint, "")?;
            let config = std::fs::read_to_string(&server.config)?.replacen(
                "route / {",
                &format!("route / {{\n        upload {{\n            {policy}\n        }}"),
                1,
            );
            std::fs::write(&server.config, config)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket.write_all(b"POST /echo HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await?;
            assert!(read_head(&mut socket).await?.contains("100 Continue"));
            for _ in 0..4 {
                socket.write_all(b"x").await?;
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_string(&mut response))
                .await??;
            assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let status = zubioctl::control(&server.config, false)?;
                if status["active_requests"] == 0 && status["upstream_connections"] == 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed-out proxy retained admission"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                server
                    .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                    .await?
                    .starts_with("HTTP/1.1 200 ")
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_upstream_tls_enforces_names_roots_and_handshake_deadlines_without_replay()
-> Result {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    fn certificate(
        scratch: &common::Scratch,
        stem: &str,
        name: &str,
    ) -> Result<(tokio_rustls::TlsAcceptor, PathBuf)> {
        let launch = common::process_lock();
        let key = scratch.path().join(format!("{stem}.key"));
        let cert = scratch.path().join(format!("{stem}.pem"));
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
                &format!("/CN={name}"),
                "-addext",
                &format!("subjectAltName=DNS:{name}"),
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        drop(launch);
        assert!(status.success());
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600))?;
        }
        let config =
            rustls::ServerConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(&std::fs::read(&cert)?)?],
                    PrivateKeyDer::from_pem_slice(&std::fs::read(key)?)?,
                )?;
        Ok((tokio_rustls::TlsAcceptor::from(Arc::new(config)), cert))
    }
    let scratch = common::Scratch::new()?;
    let (tls, ca) = certificate(&scratch, "backend", "backend.test")?;
    let (_, unrelated) = certificate(&scratch, "unrelated", "unrelated.test")?;
    let (listener, endpoint) = Backend::bind(false, &scratch)?;
    let backend = Backend::serving_tls(listener, endpoint, Some(tls))?;
    let server = Server::start(&scratch, &backend.endpoint, "connect_timeout_seconds 1")?;
    let base = std::fs::read_to_string(&server.config)?;
    for (name, root, expected) in [
        ("backend.test", &ca, 200),
        ("wrong.test", &ca, 502),
        ("backend.test", &unrelated, 502),
        ("backend.test", &ca, 200),
    ] {
        let text = base.replace(
            "authority \"application.internal\"",
            &format!(
                "authority \"application.internal\"\n    tls {{\n        server_name {name:?}\n        ca_certificate {}\n    }}",
                zubio::config::quote(&root.to_string_lossy()),
            ),
        );
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let before = backend
            .requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        let response = server
            .raw(b"GET /secure HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{response}"
        );
        assert_eq!(
            backend
                .requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
            before + usize::from(expected == 200)
        );
        assert_eq!(
            zubioctl::control(&server.config, false)?["pools"][0]["connect_attempts"],
            1
        );
    }
    let original = std::fs::read(&server.config)?;
    std::fs::write(
        &server.config,
        String::from_utf8(original.clone())?.replace("backend.pem", "missing.pem"),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], false);
    assert!(
        server
            .raw(b"GET /still-trusted HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 200 ")
    );
    std::fs::write(&server.config, original)?;
    let stalled_scratch = common::Scratch::new()?;
    let stalled = Backend::raw(false, &stalled_scratch, Vec::new())?;
    let timeout = Server::start(
        &stalled_scratch,
        &stalled.endpoint,
        "connect_timeout_seconds 1",
    )?;
    let text = std::fs::read_to_string(&timeout.config)?.replace(
        "authority \"application.internal\"",
        &format!(
            "authority \"application.internal\"\n    tls {{\n        server_name \"backend.test\"\n        ca_certificate {}\n    }}",
            zubio::config::quote(&ca.to_string_lossy()),
        ),
    );
    std::fs::write(&timeout.config, text)?;
    assert_eq!(zubioctl::control(&timeout.config, true)?["reloaded"], true);
    assert!(
        timeout
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 504 ")
    );
    let status = zubioctl::control(&timeout.config, false)?;
    assert_eq!(status["upstream_connections"], 0);
    assert_eq!(status["pools"][0]["connect_failures"]["timeout"], 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_body_caps_apply_to_proxy_lengths_chunks_and_inflight_reload() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        configure_body_caps(&server)?;
        for (host, path, payload, known, expected) in [
            ("public.test", "/small-equal", "1234", true, 200),
            ("alias.test", "/large-known", "12345678", true, 200),
            (
                "public.test",
                "/small-known-rejected",
                "12345678",
                true,
                413,
            ),
            (
                "public.test",
                "/small-stream-rejected",
                "12345678",
                false,
                413,
            ),
            ("alias.test", "/large-stream", "12345678", false, 200),
            ("public.test", "/small-stream", "1234", false, 200),
            (
                "alias.test",
                "/large-known-rejected",
                "1234567890123",
                true,
                413,
            ),
        ] {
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
            let response=server.raw(format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{framing}{expect}Connection: close\r\n\r\n{body}").as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected} ")),
                "{path}: {response}"
            );
            if !expect.is_empty() {
                assert!(!response.contains("100 Continue"));
            }
            if expected == 200 {
                assert_eq!(
                    response.split_once("\r\n\r\n").ok_or("body missing")?.1,
                    payload
                );
            }
        }
        {
            let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                records.iter().map(|r| r.uri.as_str()).collect::<Vec<_>>(),
                [
                    "/small-equal",
                    "/large-known",
                    "/large-stream",
                    "/small-stream"
                ]
            );
        }
        let mut pending = tokio::net::TcpStream::connect(server.address).await?;
        pending.write_all(b"POST /old-cap HTTP/1.1\r\nHost: public.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\n1234\r\n").await?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let state = zubioctl::control(&server.config, false)?;
            if state["active_requests"] == 1
                && state["pools"][0]["connections"] == 1
                && state["pools"][0]["idle"] == 0
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "owned upload never became active"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let text =
            std::fs::read_to_string(&server.config)?.replacen("body_bytes 4", "body_bytes 2", 1);
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        pending.write_all(b"0\r\n\r\n").await?;
        let mut response = String::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            pending.read_to_string(&mut response),
        )
        .await??;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let rejected=server.raw(b"POST /new-cap HTTP/1.1\r\nHost: public.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await?;
        assert!(rejected.starts_with("HTTP/1.1 413 "));
        assert!(!rejected.contains("100 Continue"));
        let accepted=server.raw(b"POST /unaffected HTTP/1.1\r\nHost: alias.test\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678").await?;
        assert!(accepted.starts_with("HTTP/1.1 200 "));
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 6);
        assert_eq!(records[4].body, Bytes::from_static(b"1234"));
        assert_eq!(records[5].body, Bytes::from_static(b"12345678"));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_http2_proxy_caps_use_the_selected_site_for_declared_and_streamed_data() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start_protocol(&scratch, &backend.endpoint, "", true)?;
        configure_body_caps(&server)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        for host in ["public.test", "alias.test"] {
            let socket = connector
                .connect(
                    ServerName::try_from(host)?,
                    tokio::net::TcpStream::connect(server.address).await?,
                )
                .await?;
            let (mut client, connection) = h2::client::handshake(socket).await?;
            let task = tokio::spawn(connection);
            for (known, payload) in [
                (true, b"1234".as_slice()),
                (true, b"12345678".as_slice()),
                (false, b"12345678".as_slice()),
            ] {
                let expected = if host == "public.test" && payload.len() > 4 {
                    413
                } else {
                    200
                };
                let mut request = http::Request::builder()
                    .method("POST")
                    .uri(format!("https://{host}/body-cap"));
                if known {
                    request = request.header("content-length", payload.len().to_string());
                }
                let (response, mut upload) = client.send_request(request.body(())?, false)?;
                upload.send_data(Bytes::copy_from_slice(payload), true)?;
                let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                assert_eq!(response.status(), expected);
                let mut body = response.into_body();
                let mut output = Vec::new();
                while let Some(data) = body.data().await {
                    let data = data?;
                    output.extend_from_slice(&data);
                    body.flow_control().release_capacity(data.len())?;
                }
                if expected == 200 {
                    assert_eq!(output, payload);
                }
            }
            task.abort();
        }
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 4);
        assert_eq!(
            records.iter().map(|r| r.body.len()).collect::<Vec<_>>(),
            [4, 4, 8, 8]
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_port_header_is_opt_in_and_uses_origin_after_spoof_sanitization() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for tls in [false, true] {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start_protocol(&scratch, &backend.endpoint, "", tls)?;
            let original = std::fs::read_to_string(&server.config)?;
            let scheme = if tls { "https" } else { "http" };
            let default_port = if tls { 443 } else { 80 };
            let custom_port = if tls { 9443 } else { 8080 };
            for (enabled, port) in [
                (false, default_port),
                (true, default_port),
                (true, custom_port),
                (false, custom_port),
            ] {
                let origin = if port == default_port {
                    format!("{scheme}://public.test")
                } else {
                    format!("{scheme}://public.test:{port}")
                };
                let config = original
                    .replace(
                        &format!("origin \"{scheme}://public.test\""),
                        &format!("origin {origin:?}"),
                    )
                    .replace(
                        "proxy backend {",
                        &format!("proxy backend {{\n            forwarded_port_header {enabled}"),
                    );
                std::fs::write(&server.config, config)?;
                assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
                if tls {
                    let mut roots = rustls::RootCertStore::empty();
                    roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                        scratch.path().join("tls.pem"),
                    )?)?)?;
                    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                        zubio::config::ring_provider(),
                    ))
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                    config.alpn_protocols = vec![b"h2".to_vec()];
                    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
                        .connect(
                            ServerName::try_from("public.test")?,
                            tokio::net::TcpStream::connect(server.address).await?,
                        )
                        .await?;
                    let (mut client, connection) = h2::client::handshake(socket).await?;
                    let driver = tokio::spawn(connection);
                    let request = http::Request::builder()
                        .uri(format!("{origin}/ordinary"))
                        .header("x-forwarded-port", "999")
                        .header("x_forwarded_port", "998")
                        .header("x-forwarded-proto", "http")
                        .body(())?;
                    let (response, _) = client.send_request(request, true)?;
                    let response = response.await?;
                    assert_eq!(response.status(), http::StatusCode::OK);
                    let mut body = response.into_body();
                    while let Some(data) = body.data().await {
                        let data = data?;
                        body.flow_control().release_capacity(data.len())?;
                    }
                    drop(client);
                    driver.abort();
                } else {
                    let response=server.raw(format!("GET /ordinary HTTP/1.1\r\nHost: public.test:{port}\r\nX-Forwarded-Port: 999\r\nX_Forwarded_Port: 998\r\nX-Forwarded-Proto: https\r\nConnection: close, X-Forwarded-Port, X_Forwarded_Port\r\n\r\n").as_bytes()).await?;
                    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
                }
                let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
                let record = records.last().ok_or("no upstream request")?;
                assert_eq!(
                    record
                        .headers
                        .get("x-forwarded-port")
                        .map(|v| v.to_str())
                        .transpose()?,
                    enabled.then(|| port.to_string()).as_deref()
                );
                assert!(!record.headers.contains_key("x_forwarded_port"));
                assert_eq!(record.headers["x-forwarded-proto"], scheme);
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_validated_authority_preserves_aliases_with_reuse_and_keeps_namespace_guards()
-> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(
            &scratch,
            &backend.endpoint,
            "connections 1\nidle_connections 1",
        )?;
        configure_validated_authority(&server)?;
        for host in ["ALIAS.test:80", "public.test", "alias.test:080"] {
            let request = format!(
                "GET /ordinary?owned=1 HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: hostile.test\r\nForwarded: host=hostile.test;proto=https\r\nX-Forwarded-For: 203.0.113.9\r\nX_Forwarded_For: 203.0.113.10\r\nX-Forwarded-Proto: https\r\nX-Remote-User: administrator\r\nConnection: close, X-Hop\r\nX-Hop: secret\r\n\r\n"
            );
            assert!(
                server
                    .raw(request.as_bytes())
                    .await?
                    .starts_with("HTTP/1.1 200 ")
            );
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools"][0]["connects"], 1);
        assert_eq!(status["pools"][0]["reuses"], 2);
        for (path, host, expected) in [
            ("/.env", "public.test", 403),
            ("/files/secrets.key", "alias.test", 403),
            ("/files/archive.bak", "public.test", 403),
            ("/files/database.sql.gz", "public.test", 403),
            ("/files/application%2eENV", "alias.test", 403),
            ("/files/settings.save", "public.test", 403),
            ("/files/application.LOG", "public.test", 403),
            ("/ordinary", "public.test:81", 400),
            ("/ordinary", "unowned.test", 404),
            ("/ordinary", "alias.test.", 400),
        ] {
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            assert!(
                server
                    .raw(request.as_bytes())
                    .await?
                    .starts_with(&format!("HTTP/1.1 {expected} "))
            );
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        {
            let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(records.len(), 3);
            for (record, host) in
                records
                    .iter()
                    .zip(["ALIAS.test:80", "public.test", "alias.test:080"])
            {
                assert_eq!(record.headers["host"], host);
                assert_eq!(record.headers["x-forwarded-host"], host);
                assert_eq!(record.headers["x-forwarded-for"], "127.0.0.1");
                assert_eq!(record.headers["x-forwarded-proto"], "http");
                for name in ["x_forwarded_for", "x-remote-user", "x-hop"] {
                    assert!(!record.headers.contains_key(name));
                }
            }
        }
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        let opening = String::from_utf8(websocket_opening("/ws", "")?)?
            .replace("Host: public.test", "Host: ALIAS.test:80");
        socket.write_all(opening.as_bytes()).await?;
        assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
        socket.write_all(&masked_frame(0x88, b"")?).await?;
        let mut close = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut close)).await??;
        assert_eq!(close, [0x88, 0]);
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 4);
        assert_eq!(records[3].headers["host"], "ALIAS.test:80");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apache_fallback_preserves_authority_and_application_namespace_with_trusted_identity()
-> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        configure_fallback(&server)?;
        for target in [
            "/dav/files/.gitignore",
            "/dav/files/settings.conf",
            "/dav/files/secrets.key",
            "/dav/files/archive.bak",
            "/reserved%5Bkey%5D//file?raw=%2F",
        ] {
            let request = format!(
                "GET {target} HTTP/1.1\r\nHost: ALIAS.test:80\r\nX-Forwarded-For: 203.0.113.9\r\nX_Forwarded_For: 203.0.113.10\r\nX-Forwarded-Host: hostile.test\r\nX-Forwarded-Proto: https\r\nForwarded: for=203.0.113.11;host=hostile.test\r\nX-Remote-User: administrator\r\nConnection: close\r\n\r\n"
            );
            assert!(
                server
                    .raw(request.as_bytes())
                    .await?
                    .starts_with("HTTP/1.1 200")
            );
        }
        let before = backend.accepted.load(Ordering::Relaxed);
        for (target, host, status) in [
            ("/ordinary", "public.test:81", 400),
            ("/ordinary", "unowned.test", 404),
            ("/%2e%2e/escape", "public.test", 400),
            ("/bad%2Fstructural", "public.test", 400),
        ] {
            let response = server
                .raw(
                    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{response}"
            );
        }
        let response = server.raw(b"GET /ws HTTP/1.1\r\nHost: public.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 400"));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), before);
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 5);
        assert_eq!(records[4].uri, "/reserved%5Bkey%5D//file?raw=%2F");
        for record in records.iter() {
            assert_eq!(record.headers["host"], "ALIAS.test:80");
            assert_eq!(record.headers["x-forwarded-host"], "ALIAS.test:80");
            assert_eq!(record.headers["x-forwarded-for"], "127.0.0.1");
            assert_eq!(record.headers["x-forwarded-proto"], "http");
            assert_eq!(
                record.headers["forwarded"],
                "for=127.0.0.1;proto=http;host=\"ALIAS.test:80\""
            );
            assert!(!record.headers.contains_key("x_forwarded_for"));
            assert!(!record.headers.contains_key("x-remote-user"));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_proxy_targets_preserve_source_forms_after_normalized_safety_checks() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let request = b"GET /%61pi/../resource?value=%2f HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n";
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
        let text = std::fs::read_to_string(&server.config)?.replace(
            "proxy backend {",
            "proxy backend {\n            request_target original",
        );
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
        assert!(
            server
                .raw(b"GET /%2eenv HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 403 ")
        );
        let text = std::fs::read_to_string(&server.config)?
            .replace("request_target original", "request_target canonical");
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        assert!(server.raw(b"GET /punct//%3f/[square]/%252f/?q=%2f HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").await?.starts_with("HTTP/1.1 200 "));
        let oversized = format!(
            "GET /{} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
            "[".repeat(3000)
        );
        assert!(
            server
                .raw(oversized.as_bytes())
                .await?
                .starts_with("HTTP/1.1 414 ")
        );
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].uri, "/resource?value=%2f");
        assert_eq!(records[1].uri, "/%61pi/../resource?value=%2f");
        assert_eq!(records[2].uri, "/punct/%3F/%5Bsquare%5D/%252f/?q=%2f");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_route_aliases_are_rejected_before_proxy_admission() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let raw_config = std::fs::read_to_string(&server.config)?;
        let prefix = raw_config
            .trim_end()
            .strip_suffix('}')
            .ok_or("site closing brace")?;
        let config = format!(
            r#"{prefix}
    route /private/inner {{
        deny
    }}
    exact "/reserved:name" {{
        access {{
            allow
        }}
        proxy backend {{
        }}
    }}
}}
"#
        );
        for mode in ["normalized", "original", "canonical"] {
            let config = config.replace(
                "proxy backend {",
                &format!("proxy backend {{\n            request_target {mode}"),
            );
            std::fs::write(&server.config, config)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            for path in [
                "/private/inner/file",
                "/private//inner/file",
                "/private///inner/file",
                "/reserved:name",
                "/reserved%3Aname",
                "/reserved%3aname",
            ] {
                let response = server
                    .raw(
                        format!(
                            "GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                assert!(
                    response.starts_with("HTTP/1.1 403 "),
                    "proxy guard bypass: {mode} {path}: {response}"
                );
            }
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        assert!(
            backend
                .requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pools_are_isolated_by_route_site_and_generation() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let raw = std::fs::read_to_string(&server.config)?;
        let prefix = raw
            .trim_end()
            .strip_suffix('}')
            .ok_or("site closing brace")?;
        let configuration = format!(
            r#"{prefix}
    route /separate {{
        proxy backend
    }}
}}

site "other.test" {{
    origin "http://other.test"
    route / {{
        proxy backend
    }}
}}
"#
        );
        std::fs::write(&server.config, &configuration)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        for _ in 0..2 {
            for (path, host) in [
                ("/", "public.test"),
                ("/separate", "public.test"),
                ("/", "other.test"),
            ] {
                assert!(
                    server
                        .raw(
                            format!(
                                "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                            )
                            .as_bytes()
                        )
                        .await?
                        .starts_with("HTTP/1.1 200 ")
                );
            }
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 3);
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools_total"], 3);
        for pool in status["pools"].as_array().ok_or("missing pools")? {
            assert_eq!(pool["connects"], 1);
            assert_eq!(pool["reuses"], 1);
        }
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        assert!(
            server
                .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 4);
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools"][0]["connects"], 1);
        assert_eq!(status["pools"][0]["reuses"], 0);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backend_restart_and_refusal_recover_without_replaying_requests() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let mut backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let request = b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n";
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        backend.halt().await;
        // Keep the stopped TCP endpoint reserved without listening. Concurrent
        // fixtures must not receive this port from the ephemeral allocator
        // while this test expects refusal and then binds it for the restart.
        let reservation = {
            let _launch = common::process_lock();
            match Backend::parse_endpoint(&backend.endpoint)? {
                zubio::config::Endpoint::Tcp { address } => {
                    let socket =
                        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
                    socket.set_reuse_address(true)?;
                    socket
                        .bind(&address.into())
                        .map_err(|error| format!("reserve stopped TCP backend: {error}"))?;
                    Some(socket)
                }
                zubio::config::Endpoint::Unix { .. } | zubio::config::Endpoint::Host { .. } => None,
            }
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let status = zubioctl::control(&server.config, false)?;
            // Physical IO release and the dispatcher's closed notification are
            // separate observations. Wait for idle-sender/request cleanup too,
            // so this request tests a fresh refusal rather than a stale sender.
            if status["upstream_connections"] == 0
                && status["active_requests"] == 0
                && status["pools"][0]["idle"] == 0
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "closed idle backend retained resources: {status}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(
            status["pools"][0]["connect_failures"]["refused"], 1,
            "unix={unix}: {status}"
        );
        assert_eq!(
            status["pools"][0]["connect_attempts"], 2,
            "unix={unix}: {status}"
        );
        let replacement = {
            let _launch = common::process_lock();
            drop(reservation);
            Backend::restart(&backend.endpoint)
                .map_err(|error| format!("restart backend unix={unix}: {error}"))?
        };
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
        assert_eq!(replacement.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(
            replacement
                .requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
            1
        );
        assert_eq!(
            zubioctl::control(&server.config, false)?["pools"][0]["connect_attempts"],
            3
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_endpoint_failures_and_backlog_do_not_retry_or_leak_resources() -> Result {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let scratch = common::Scratch::new()?;
    let mut backend = Backend::start(true, &scratch)?;
    let server = Server::start(
        &scratch,
        &backend.endpoint,
        "reuse false\nidle_connections 0\nconnect_timeout_seconds 1",
    )?;
    backend.halt().await;
    let path = scratch.path().join("backend.sock");
    let request = b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n";
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
    std::fs::remove_file(&path)?;
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
    scratch.write("backend.sock", "regular file, never a backend")?;
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
    let status = zubioctl::control(&server.config, false)?;
    assert_eq!(status["pools"][0]["connect_failures"]["not_found"], 1);
    // Linux reports ECONNREFUSED for both a stale socket and a regular file;
    // counters describe kernel errors, not a claimed endpoint-identity check.
    assert_eq!(status["pools"][0]["connect_failures"]["refused"], 2);
    std::fs::remove_file(&path)?;
    let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    listener.set_nonblocking(true)?;
    let address = socket2::SockAddr::unix(&path)?;
    listener.bind(&address)?;
    listener.listen(1)?;
    if !rustix::process::geteuid().is_root() {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0))?;
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
        assert_eq!(
            zubioctl::control(&server.config, false)?["pools"][0]["connect_failures"]["permission_denied"],
            1
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    let before = std::fs::metadata(&path)?;
    let mut queued = Vec::new();
    let mut full = false;
    for _ in 0..16 {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        match socket.connect(&address) {
            Ok(()) => queued.push(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                full = true;
                break;
            }
            Err(error) => return Err(error.into()),
        }
    }
    assert!(
        full && !queued.is_empty(),
        "fixture did not saturate its Unix backlog"
    );
    let attempts = zubioctl::control(&server.config, false)?["pools"][0]["connect_attempts"]
        .as_u64()
        .ok_or("missing attempts")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    for _ in 0..16 {
        assert!(server.raw(request).await?.starts_with("HTTP/1.1 502 "));
    }
    assert!(
        Instant::now() < deadline,
        "backlog rejection was not bounded"
    );
    let status = zubioctl::control(&server.config, false)?;
    assert_eq!(status["pools"][0]["connect_failures"]["backlog"], 16);
    assert_eq!(status["pools"][0]["connect_attempts"], attempts + 16);
    assert_eq!(status["upstream_connections"], 0);
    assert_eq!(status["active_requests"], 0);
    assert_eq!(status["pools"][0]["waiting"], 0);
    let after = std::fs::metadata(&path)?;
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_backend_headers_and_bodies_fail_once_and_release_resources() -> Result {
    for unix in [false, true] {
        for committed in [false, true] {
            let scratch = common::Scratch::new()?;
            let pause = Duration::from_secs(4);
            let backend = Backend::raw_timed(
                unix,
                &scratch,
                if committed {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_vec()
                } else {
                    Vec::new()
                },
                if committed { Duration::ZERO } else { pause },
                if committed { pause } else { Duration::ZERO },
            )?;
            let server = Server::start(&scratch, &backend.endpoint, "")?;
            let response = server
                .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?;
            if committed {
                assert!(response.starts_with("HTTP/1.1 200 "));
                assert!(response.ends_with("partial"));
            } else {
                assert!(response.starts_with("HTTP/1.1 504 "));
            }
            assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let status = zubioctl::control(&server.config, false)?;
                if status["upstream_connections"] == 0 && status["active_requests"] == 0 {
                    assert_eq!(status["pools"][0]["connect_attempts"], 1);
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed-out backend retained resources"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capacity_matches_live_upload_and_idle_socket_reservations() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &backend.endpoint, "")?;
    let config = zubio::config::load(&server.config).map_err(|_| "invalid server config")?;
    let wait = |clients, requests, upstreams| {
        let config = &config;
        let server = &server;
        async move {
            let estimate =
                zubioctl::capacity::Estimate::new(config.limits(), clients, requests, upstreams, 0);
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let live = zubioctl::control(&server.config, false)?;
                if live["connections"] == clients
                    && live["active_requests"] == requests
                    && live["upstream_connections"] == upstreams
                    && live["buffer_reserved_bytes"] == estimate.base_bytes
                {
                    return Result::Ok(());
                }
                assert!(
                    Instant::now() < deadline,
                    "expected {estimate:?}, got {live}"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    let mut pending = tokio::net::TcpStream::connect(server.address).await?;
    wait(1, 0, 0).await?;
    pending.write_all(b"POST / HTTP/1.1\r\nHost: public.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\na").await?;
    wait(1, 1, 1).await?;
    pending.write_all(b"b").await?;
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        pending.read_to_string(&mut response),
    )
    .await??;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    wait(0, 0, 1).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_and_unix_share_framing_forwarding_and_pool_reuse() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        for _ in 0..3 {
            let response = server.raw(b"GET /a/../data%20file?original=%25 HTTP/1.1\r\nHost: public.test\r\nConnection: close, X-Forwarded-For, X-Hop\r\nX-Forwarded-For: 203.0.113.5\r\nForwarded: for=203.0.113.5;proto=https\r\nX-Real-IP: 203.0.113.5\r\nX-Hop: secret\r\n\r\n").await?;
            assert!(
                response.starts_with("HTTP/1.1 200 "),
                "unexpected response: {response:?}"
            );
            assert!(response.ends_with("backend response"));
            assert_eq!(
                response.to_ascii_lowercase().matches("set-cookie:").count(),
                2
            );
            assert!(!response.to_ascii_lowercase().contains("x-hop:"));
        }
        assert_eq!(
            backend.accepted.load(Ordering::Relaxed),
            1,
            "transport Unix={unix} did not reuse its connection"
        );
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 3);
        for record in records.iter() {
            assert_eq!(record.uri, "/data%20file?original=%25");
            assert_eq!(record.headers["host"], "application.internal");
            assert_eq!(record.headers["x-forwarded-for"], "127.0.0.1");
            assert_eq!(record.headers["x-forwarded-proto"], "http");
            assert_eq!(record.headers["x-forwarded-host"], "public.test");
            assert!(!record.headers.contains_key("x-hop"));
            assert!(!record.headers.contains_key("x-real-ip"));
            assert!(record.body.is_empty());
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_and_early_backend_rejections_are_duplex_on_both_transports() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let response = server.raw(b"POST /echo HTTP/1.1\r\nHost: public.test\r\nContent-Length: 15\r\nConnection: close\r\n\r\nstreamed upload").await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.ends_with("streamed upload"));
        let response = server.raw(b"POST /echo HTTP/1.1\r\nHost: public.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\npart\r\n3\r\ntwo\r\n0\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.ends_with("parttwo"));
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket.write_all(b"POST /reject HTTP/1.1\r\nHost: public.test\r\nContent-Length: 1000000\r\n\r\npartial upload").await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_string(&mut response))
            .await??;
        assert!(
            response.starts_with("HTTP/1.1 413 "),
            "early response lost: {response:?}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incremental_responses_arrive_before_backend_completion() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket
            .write_all(b"GET /stream HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut first = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut buffer = [0; 1024];
            loop {
                let n = socket.read(&mut buffer).await?;
                if n == 0 {
                    return Err(io::Error::other("stream ended before first event"));
                }
                first.extend_from_slice(&buffer[..n]);
                if first.windows(11).any(|part| part == b"data: first") {
                    return Ok(());
                }
                if first.len() > 65536 {
                    return Err(io::Error::other("unexpected stream size"));
                }
            }
        })
        .await??;
        assert!(!backend.release_stream.is_cancelled());
        assert!(String::from_utf8(first)?.contains("text/event-stream"));
        backend.release_stream.cancel();
        let mut tail = String::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_string(&mut tail)).await??;
        assert!(tail.contains("data: second"));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_reset_releases_stalled_upstream_and_preserves_connection() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};

    for unix in [false, true] {
        for before_headers in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start_timeouts(
                &scratch,
                &backend.endpoint,
                "connections 1\nidle_connections 1",
                true,
                10,
                2,
            )?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                scratch.path().join("tls.pem"),
            )?)?)?;
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                zubio::config::ring_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let socket = tokio_rustls::TlsConnector::from(Arc::new(tls))
                .connect(
                    ServerName::try_from("public.test")?,
                    tokio::net::TcpStream::connect(server.address).await?,
                )
                .await?;
            let (mut client, connection) = h2::client::handshake(socket).await?;
            let connection = tokio::spawn(connection);
            let path = if before_headers {
                "/wait-headers"
            } else {
                "/stream"
            };
            let (response, mut request) = client.send_request(
                http::Request::builder()
                    .uri(format!("https://public.test{path}"))
                    .body(())?,
                true,
            )?;
            let mut stalled_body = None;
            if before_headers {
                let deadline = Instant::now() + Duration::from_secs(2);
                while backend
                    .requests
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_empty()
                {
                    assert!(Instant::now() < deadline, "backend did not receive request");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } else {
                let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
                assert_eq!(response.status(), 200);
                let mut body = response.into_body();
                let first = tokio::time::timeout(Duration::from_secs(2), body.data())
                    .await?
                    .ok_or("response ended before first event")??;
                assert_eq!(first, "data: first\n\n");
                body.flow_control().release_capacity(first.len())?;
                stalled_body = Some(body);
            }
            assert!(!backend.release_stream.is_cancelled());
            request.send_reset(h2::Reason::CANCEL);
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let status = zubioctl::control(&server.config, false)?;
                if status["active_requests"] == 0 && status["upstream_connections"] == 0 {
                    assert_eq!(status["partial"], 1);
                    assert_eq!(status["completed"], 0);
                    assert_eq!(status["pools"][0]["waiting"], 0);
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "HTTP/2 reset retained stalled upstream: {status}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(!backend.release_stream.is_cancelled());
            drop(stalled_body);
            let (response, _) = client.send_request(
                http::Request::builder()
                    .uri("https://public.test/ok")
                    .body(())?,
                true,
            )?;
            let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
            assert_eq!(response.status(), 200);
            let mut body = response.into_body();
            let mut result = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(data) = body.data().await {
                    let data = data?;
                    result.extend_from_slice(&data);
                    body.flow_control().release_capacity(data.len())?;
                }
                Ok::<_, h2::Error>(())
            })
            .await??;
            assert_eq!(result, b"backend response");
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 2);
            let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                records.iter().map(|r| r.uri.as_str()).collect::<Vec<_>>(),
                [path, "/ok"]
            );
            drop(records);
            connection.abort();
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_header_operations_and_overflow_preserve_bodies_cookies_and_no_replay() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::raw(unix, &scratch, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Order: backend-one\r\nX-Order: backend-two\r\nX-Remove: backend\r\nSet-Cookie: one=1\r\nSet-Cookie: two=2\r\nConnection: close\r\n\r\nbody".to_vec())?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        server.response_headers(
            "    header add X-Order tail\n    header prepend X-Order head\n    header remove X-Remove\n    header set X-Policy final",
        )?;
        let response = server
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.ends_with("body"));
        let values = response
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-order"))
            .map(|(_, v)| v.trim())
            .collect::<Vec<_>>();
        assert_eq!(values, ["head", "backend-one", "backend-two", "tail"]);
        assert!(!response.to_ascii_lowercase().contains("x-remove:"));
        assert_eq!(
            response.to_ascii_lowercase().matches("set-cookie:").count(),
            2
        );
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
    }
    for unix in [false, true] {
        for http2 in [false, true] {
            let scratch = common::Scratch::new()?;
            let mut raw =
                String::from("HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n");
            for i in 0..76 {
                raw.push_str(&format!("X-Backend-{i}: value\r\n"));
            }
            raw.push_str("\r\nmust-not-be-sent!");
            let backend = Backend::raw(unix, &scratch, raw.into_bytes())?;
            let server = Server::start_protocol(&scratch, &backend.endpoint, "", http2)?;
            let rules = (0..32)
                .map(|i| format!("    header add X-Policy-{i} retained"))
                .collect::<Vec<_>>()
                .join("\n");
            server.response_headers(&rules)?;
            if http2 {
                use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
                let mut roots = rustls::RootCertStore::empty();
                roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                    scratch.path().join("tls.pem"),
                )?)?)?;
                let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                    zubio::config::ring_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                tls.alpn_protocols = vec![b"h2".to_vec()];
                let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
                let socket = connector
                    .connect(
                        ServerName::try_from("public.test")?,
                        tokio::net::TcpStream::connect(server.address).await?,
                    )
                    .await?;
                let (mut client, connection) = h2::client::handshake(socket).await?;
                let task = tokio::spawn(connection);
                let (response, _) = client.send_request(
                    http::Request::builder()
                        .uri("https://public.test/")
                        .body(())?,
                    true,
                )?;
                let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                assert_eq!(response.status(), 500);
                assert_eq!(response.headers()["x-policy-0"], "retained");
                let mut body = response.into_body();
                while let Some(data) = body.data().await {
                    assert!(data?.is_empty(), "overflow response emitted backend body");
                }
                task.abort();
            } else {
                let response = server
                    .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                    .await?;
                assert!(response.starts_with("HTTP/1.1 500 "), "{response}");
                assert!(!response.contains("must-not-be-sent"));
                assert_eq!(
                    response.to_ascii_lowercase().matches("x-policy-0:").count(),
                    1
                );
            }
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let status = zubioctl::control(&server.config, false)?;
                if status["active_requests"] == 0 && status["upstream_connections"] == 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "rejected response retained admission"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_http2_proxy_uploads_and_headers_match_both_transports() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start_protocol(&scratch, &backend.endpoint, "", true)?;
        server.response_headers("    header add X-Policy once")?;
        let current = std::fs::read_to_string(&server.config)?;
        let prefix = current
            .trim_end()
            .strip_suffix('}')
            .ok_or("site closing brace")?;
        let mapped = format!(
            "{prefix}\n    route literal /edge/api/ {{\n        proxy backend {{\n            request_target canonical\n            path_prefix /api/\n            default_charset UTF-8\n            mime_table fallback\n            reverse \"http://application.internal/api/\" \"/edge/api/\"\n        }}\n    }}\n}}\n"
        );
        let mapped = mapped.replacen(
            "site \"public.test\" {",
            "mime_table fallback {\n    txt \"text/plain\"\n}\n\nsite \"public.test\" {",
            1,
        );
        std::fs::write(&server.config, mapped)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let socket = connector
            .connect(
                ServerName::try_from("public.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        let request = http::Request::builder()
            .method("POST")
            .uri("https://public.test/echo")
            .header("cookie", "session=synthetic-session")
            .header("cookie", "passphrase=synthetic-passphrase; preference=one")
            .header("origin", "https://public.test")
            .body(())?;
        let (response, mut upload) = client.send_request(request, false)?;
        upload.send_data(Bytes::from_static(b"HTTP2 upload"), true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get_all("x-policy").iter().count(), 1);
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
        assert!(!response.headers().contains_key("connection"));
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
            bytes.extend_from_slice(&data);
        }
        assert_eq!(bytes, b"HTTP2 upload");
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri("https://public.test/edge/api/reverse-map")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["location"],
            "https://public.test/edge/api/new?q=%25#part"
        );
        assert_eq!(
            response.headers()["destination"],
            "https://public.test/edge/api/destination"
        );
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; charset=UTF-8"
        );
        let mut body = response.into_body();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
        }
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri("https://public.test/edge/api/file.txt")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; charset=UTF-8"
        );
        let mut body = response.into_body();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
        }
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 3);
        assert_eq!(records[1].uri, "/api/reverse-map");
        assert_eq!(records[0].headers["x-forwarded-proto"], "https");
        assert_eq!(records[0].headers.get_all("cookie").iter().count(), 1);
        assert_eq!(
            records[0].headers["cookie"],
            "session=synthetic-session; passphrase=synthetic-passphrase; preference=one"
        );
        assert_eq!(records[0].headers["origin"], "https://public.test");
        assert_eq!(records[0].body, b"HTTP2 upload".as_slice());
        task.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_http2_native_proxy_validates_authority_without_delegating_namespace() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start_protocol(&scratch, &backend.endpoint, "", true)?;
        configure_validated_authority(&server)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("public.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        for (authority, path, host, expected) in [
            ("ALIAS.test:443", "/ordinary?owned=1", None, 200),
            ("alias.test:80", "/ordinary", None, 400),
            ("ALIAS.test:443", "/.env", None, 403),
            ("ALIAS.test:443", "/ordinary", Some("public.test"), 400),
            ("unowned.test", "/ordinary", None, 404),
        ] {
            let mut request = http::Request::builder()
                .method("PUT")
                .uri(format!("https://{authority}{path}"))
                .header("x-forwarded-proto", "http")
                .header("x-forwarded-host", "hostile.test")
                .header("x_forwarded_for", "203.0.113.9");
            if let Some(host) = host {
                request = request.header("host", host);
            }
            let (response, mut upload) = client.send_request(request.body(())?, false)?;
            upload.send_data(Bytes::from_static(b"disposable fixture"), true)?;
            let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), expected);
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data?;
                body.flow_control().release_capacity(data.len())?;
            }
        }
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].headers["host"], "ALIAS.test:443");
        assert_eq!(records[0].headers["x-forwarded-host"], "ALIAS.test:443");
        assert_eq!(records[0].headers["x-forwarded-proto"], "https");
        assert_eq!(records[0].headers["x-forwarded-for"], "127.0.0.1");
        assert!(!records[0].headers.contains_key("x_forwarded_for"));
        assert_eq!(records[0].body.as_ref(), b"disposable fixture");
        task.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_http2_fallback_uses_validated_alias_and_observed_https() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start_protocol(&scratch, &backend.endpoint, "", true)?;
        configure_fallback(&server)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            scratch.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("public.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(socket).await?;
        let task = tokio::spawn(connection);
        for (authority, expected) in [("ALIAS.test:443", 200), ("alias.test:80", 400)] {
            let request = http::Request::builder()
                .method("PUT")
                .uri(format!(
                    "https://{authority}/dav/files/.gitignore?fixture=1"
                ))
                .header("x-forwarded-proto", "http")
                .header("x_forwarded_for", "203.0.113.9")
                .body(())?;
            let (response, mut upload) = client.send_request(request, false)?;
            upload.send_data(Bytes::from_static(b"disposable fixture"), true)?;
            let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), expected);
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data?;
                body.flow_control().release_capacity(data.len())?;
            }
        }
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].uri, "/dav/files/.gitignore?fixture=1");
        assert_eq!(records[0].headers["host"], "ALIAS.test:443");
        assert_eq!(records[0].headers["x-forwarded-host"], "ALIAS.test:443");
        assert_eq!(records[0].headers["x-forwarded-proto"], "https");
        assert_eq!(records[0].headers["x-forwarded-for"], "127.0.0.1");
        assert!(!records[0].headers.contains_key("x_forwarded_for"));
        assert_eq!(records[0].body.as_ref(), b"disposable fixture");
        task.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_backend_framing_is_rejected_before_frontend_commitment() -> Result {
    let bad = [
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
        "Transfer-Encoding: identity\r\n",
        "Content-Length : 0\r\n",
        "X-Fold: first\r\n second\r\nContent-Length: 0\r\n",
    ];
    for unix in [false, true] {
        for fields in bad {
            let scratch = common::Scratch::new()?;
            let backend = Backend::raw(
                unix,
                &scratch,
                format!("HTTP/1.1 200 OK\r\n{fields}\r\n0\r\n\r\n").into_bytes(),
            )?;
            let server = Server::start(&scratch, &backend.endpoint, "")?;
            let response = server
                .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?;
            assert!(
                response.starts_with("HTTP/1.1 502 "),
                "accepted malformed backend headers: {fields:?}: {response:?}"
            );
            assert_eq!(
                backend.accepted.load(Ordering::Relaxed),
                1,
                "request was replayed"
            );
        }
        for response in [
            "HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(),
            format!("{}HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 102 Processing\r\n\r\n".repeat(9)),
        ] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::raw(unix, &scratch, response.into_bytes())?;
            let server = Server::start(&scratch, &backend.endpoint, "")?;
            let response = server.raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").await?;
            assert!(response.starts_with("HTTP/1.1 502 "));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_backend_bodies_terminate_without_appending_an_error_or_retrying() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::raw(
            unix,
            &scratch,
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec(),
        )?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let response = server
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 ") || response.starts_with("HTTP/1.1 502 "));
        assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_expiry_and_disabled_reuse_release_real_socket_reservations() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let mut server = Server::start(&scratch, &backend.endpoint, "idle_timeout_seconds 1")?;
        let response = server
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if zubioctl::control(&server.config, false)?["upstream_connections"] == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "idle socket reservation leaked");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let response = server
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 2);
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&server.child),
            rustix::process::Signal::TERM,
        )?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = server.child.try_wait()? {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if unix {
            use std::os::unix::fs::FileTypeExt;
            assert!(
                std::fs::metadata(scratch.path().join("backend.sock"))?
                    .file_type()
                    .is_socket()
            );
        }
    }
    for policy in ["reuse false\nidle_connections 0", "max_requests 1"] {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start(&scratch, &backend.endpoint, policy)?;
            for _ in 0..3 {
                assert!(
                    server
                        .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                        .await?
                        .starts_with("HTTP/1.1 200 ")
                );
            }
            assert_eq!(backend.accepted.load(Ordering::Relaxed), 3);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_pool_waiters_wake_when_a_stream_completes() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(
            &scratch,
            &backend.endpoint,
            "connections 1\nidle_connections 1\nwaiting_requests 1",
        )?;
        let mut first = tokio::net::TcpStream::connect(server.address).await?;
        first
            .write_all(b"GET /stream HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buffer = [0; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(1), first.read(&mut buffer)).await??;
        let mut waiting = tokio::net::TcpStream::connect(server.address).await?;
        waiting
            .write_all(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while {
            let status = zubioctl::control(&server.config, false)?;
            status["pools"][0]["waiting"] != 1 || status["pools"][0]["queue"]["waits"] != 1
        } {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let rejected = server
            .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(rejected.starts_with("HTTP/1.1 503 "));
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools"][0]["queue"]["rejected"], 1);
        assert_eq!(status["pools"][0]["queue"]["completed"], 0);
        backend.release_stream.cancel();
        let mut first_tail = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            first.read_to_string(&mut first_tail),
        )
        .await??;
        let mut response = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            waiting.read_to_string(&mut response),
        )
        .await??;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        let status = zubioctl::control(&server.config, false)?;
        let queue = &status["pools"][0]["queue"];
        assert_eq!(queue["waits"], 1);
        assert_eq!(queue["completed"], 1);
        assert_eq!(queue["timed_out"], 0);
        assert_eq!(queue["cancelled"], 0);
        assert!(
            queue["total_wait_ns"]
                .as_u64()
                .ok_or("missing queue duration")?
                > 0
        );
        assert_eq!(queue["max_wait_ns"], queue["total_wait_ns"]);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_queue_timeout_and_disconnect_record_distinct_wait_outcomes() -> Result {
    for (unix, websocket) in [(false, false), (true, false), (false, true), (true, true)] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        // Keep the first gated stream alive while the shorter queue deadline expires.
        let server = Server::start_timeouts(
            &scratch,
            &backend.endpoint,
            "connections 1\nidle_connections 1\nwaiting_requests 1\nwait_timeout_seconds 1",
            false,
            5,
            2,
        )?;
        let mut first = tokio::net::TcpStream::connect(server.address).await?;
        first
            .write_all(b"GET /stream HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buffer = [0; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(1), first.read(&mut buffer)).await??;
        assert!(
            server
                .raw(b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 503 ")
        );
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools"][0]["queue"]["timed_out"], 1);
        assert_eq!(status["pools"][0]["queue"]["waits"], 1);
        let mut cancelled = tokio::net::TcpStream::connect(server.address).await?;
        let opening = if websocket {
            websocket_opening("/ws", "")?
        } else {
            b"GET / HTTP/1.1\r\nHost: public.test\r\n\r\n".to_vec()
        };
        cancelled.write_all(&opening).await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while zubioctl::control(&server.config, false)?["pools"][0]["queue"]["waits"] != 2 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        socket2::SockRef::from(&cancelled).set_linger(Some(Duration::ZERO))?;
        drop(cancelled);
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let status = zubioctl::control(&server.config, false)?;
            if status["pools"][0]["queue"]["cancelled"] == 1 {
                assert_eq!(status["pools"][0]["queue"]["timed_out"], 1);
                assert_eq!(status["pools"][0]["queue"]["completed"], 0);
                assert_eq!(status["pools"][0]["queue"]["rejected"], 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cancelled queue acquisition remained live"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        backend.release_stream.cancel();
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), first.read_to_end(&mut tail)).await??;
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_half_closed_clients_preserve_bounded_pipelines_and_request_bodies() -> Result {
    for (unix, pipeline) in [(false, false), (true, false), (false, true), (true, true)] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(
            &scratch,
            &backend.endpoint,
            "connections 1\nidle_connections 1\nwaiting_requests 1",
        )?;
        let mut first = tokio::net::TcpStream::connect(server.address).await?;
        first
            .write_all(b"GET /stream HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buffer = [0; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(1), first.read(&mut buffer)).await??;
        let mut waiting = tokio::net::TcpStream::connect(server.address).await?;
        waiting
            .write_all(b"GET / HTTP/1.1\r\nHost: public.test\r\n\r\n")
            .await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while zubioctl::control(&server.config, false)?["pools"][0]["queue"]["waits"] != 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // More than the default header budget: read-ahead must pause, preserve
        // these bytes and resume decoding after the first response completes.
        let body = vec![b'H'; 32_768];
        if pipeline {
            waiting.write_all(format!("POST /echo HTTP/1.1\r\nHost: public.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await?;
            waiting.write_all(&body).await?;
        }
        waiting.shutdown().await?;
        backend.release_stream.cancel();
        let mut original_tail = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            first.read_to_end(&mut original_tail),
        )
        .await??;
        let mut responses = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), waiting.read_to_end(&mut responses)).await??;
        assert_eq!(
            responses
                .windows(13)
                .filter(|v| *v == b"HTTP/1.1 200 ")
                .count(),
            if pipeline { 2 } else { 1 }
        );
        if pipeline {
            assert!(responses.ends_with(&body));
        } else {
            assert!(responses.ends_with(b"backend response"));
        }
        let status = zubioctl::control(&server.config, false)?;
        assert_eq!(status["pools"][0]["queue"]["completed"], 1);
        assert_eq!(status["pools"][0]["queue"]["cancelled"], 0);
        assert_eq!(status["pools"][0]["queue"]["timed_out"], 0);
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(
            backend
                .requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
            if pipeline { 3 } else { 2 }
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodyless_statuses_and_head_metadata_keep_correct_framing() -> Result {
    for secure in [false, true] {
        for unix in [false, true] {
            for (method, wire, status) in [
                ("GET", "HTTP/1.1 204 No Content\r\n\r\n", 204),
                (
                    "GET",
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                    502,
                ),
                (
                    "GET",
                    "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",
                    205,
                ),
                (
                    "GET",
                    "HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    205,
                ),
                (
                    "GET",
                    "HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\nX",
                    502,
                ),
                ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", 200),
                (
                    "GET",
                    "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n",
                    304,
                ),
            ] {
                let scratch = common::Scratch::new()?;
                let backend = Backend::raw(unix, &scratch, wire.as_bytes().to_vec())?;
                let server = Server::start_protocol(&scratch, &backend.endpoint, "", secure)?;
                let mut socket = frontend_socket(&server, &scratch, secure).await?;
                socket
                    .write_all(
                        format!(
                            "{method} / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                let mut bytes = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut bytes))
                    .await??;
                let response = String::from_utf8(bytes)?;
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {status} ")),
                    "wrong bodyless framing: {response:?}"
                );
                assert!(response.ends_with("\r\n\r\n"));
                if method == "HEAD" || status == 304 {
                    assert!(
                        response
                            .to_ascii_lowercase()
                            .contains("content-length: 12\r\n")
                    );
                }
            }
        }
    }
    Ok(())
}

fn websocket_opening(path: &str, extra: &str) -> Result<Vec<u8>> {
    let mut headers = http::HeaderMap::new();
    headers.typed_insert(SecWebsocketKey::from([7; 16]));
    let key = headers
        .get("sec-websocket-key")
        .ok_or("missing fixture key")?
        .to_str()?;
    Ok(format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n{extra}\r\n").into_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_upgrades_require_explicit_route_permission_before_backend_admission() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let text =
            std::fs::read_to_string(&server.config)?.replace("            websocket true\n", "");
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let response = server.raw(&websocket_opening("/ws", "")?).await?;
        assert!(response.starts_with("HTTP/1.1 400 "));
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        assert!(
            server
                .raw(b"GET /ordinary HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

async fn read_head<T: AsyncRead + Unpin>(socket: &mut T) -> Result<String> {
    let mut head = Vec::new();
    loop {
        let mut byte = [0];
        socket.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8(head)?);
        }
        if head.len() > 32768 {
            return Err("fixture response header exceeded limit".into());
        }
    }
}

fn masked_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let length = u8::try_from(payload.len())?;
    if length > 125 {
        return Err("fixture frame too large".into());
    }
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = vec![opcode, 0x80 | length];
    frame.extend_from_slice(&mask);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    Ok(frame)
}

async fn frontend_socket(
    server: &Server,
    scratch: &common::Scratch,
    tls: bool,
) -> Result<Box<dyn Socket>> {
    let socket = tokio::net::TcpStream::connect(server.address).await?;
    if !tls {
        return Ok(Box::new(socket));
    }
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&std::fs::read(
        scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Box::new(
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("public.test")?, socket)
            .await?,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_negotiation_and_prefetched_frames_work_over_tcp_unix_and_tls() -> Result {
    for unix in [false, true] {
        for tls in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch)?;
            let server = Server::start_protocol(&scratch, &backend.endpoint, "", tls)?;
            server.response_headers("    header add X-Upgrade-Policy once")?;
            let mut socket = frontend_socket(&server, &scratch, tls).await?;
            let mut opening = websocket_opening(
                "/ws",
                "Sec-WebSocket-Protocol: binary.test, other\r\nSec-WebSocket-Extensions: permessage-deflate\r\n",
            )?;
            opening.extend_from_slice(&masked_frame(0x82, b"prefetched")?);
            socket.write_all(&opening).await?;
            let head =
                tokio::time::timeout(Duration::from_secs(2), read_head(&mut socket)).await??;
            assert!(
                head.starts_with("HTTP/1.1 101 "),
                "upgrade failed: {head:?}"
            );
            assert_eq!(
                head.to_ascii_lowercase()
                    .matches("x-upgrade-policy: once\r\n")
                    .count(),
                1
            );
            assert!(
                head.to_ascii_lowercase()
                    .contains("sec-websocket-protocol: binary.test\r\n")
            );
            assert!(
                !head
                    .to_ascii_lowercase()
                    .contains("sec-websocket-extensions:")
            );
            assert!(!head.to_ascii_lowercase().contains("content-length:"));
            let mut echoed = vec![0; 2 + b"prefetched".len()];
            tokio::time::timeout(Duration::from_secs(2), socket.read_exact(&mut echoed)).await??;
            assert_eq!(&echoed[..2], &[0x82, 10]);
            assert_eq!(&echoed[2..], b"prefetched");
            let status = zubioctl::control(&server.config, false)?;
            assert_eq!(status["upstream_connections"], 1);
            assert_eq!(status["active_requests"], 1);
            assert_eq!(status["pools"][0]["idle"], 0);
            socket.write_all(&masked_frame(0x89, b"ping")?).await?;
            let mut pong = [0; 6];
            socket.read_exact(&mut pong).await?;
            assert_eq!(&pong, b"\x8a\x04ping");
            socket.write_all(&masked_frame(0x88, b"")?).await?;
            let mut close = [0; 2];
            socket.read_exact(&mut close).await?;
            assert_eq!(close, [0x88, 0]);
            socket.shutdown().await?;
            let mut end = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut end)).await??;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if zubioctl::control(&server.config, false)?["upstream_connections"] == 0 {
                    break;
                }
                assert!(Instant::now() < deadline, "upgrade reservation leaked");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(records.len(), 1);
            assert!(!records[0].headers.contains_key("sec-websocket-extensions"));
            assert!(!records[0].headers.contains_key("content-length"));
            assert!(!records[0].headers.contains_key("transfer-encoding"));
            assert_eq!(
                records[0].headers["x-forwarded-proto"],
                if tls { "https" } else { "http" }
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_rejects_bad_keys_versions_and_backend_negotiation() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let valid = String::from_utf8(websocket_opening("/ws", "")?)?;
        for (request, code) in [
            (
                valid.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 12"),
                426,
            ),
            (
                valid.replace("BwcHBwcHBwcHBwcHBwcHBw==", "not-a-valid-key"),
                400,
            ),
            (valid.replace("GET /ws", "POST /ws"), 405),
            (
                valid.replace("Connection: upgrade", "Connection: close, upgrade"),
                400,
            ),
            (
                valid.replace(
                    "Sec-WebSocket-Version: 13",
                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: duplicate",
                ),
                400,
            ),
        ] {
            let response = server.raw(request.as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {code} ")),
                "unexpected validation: {response:?}"
            );
        }
        assert_eq!(backend.accepted.load(Ordering::Relaxed), 0);
        for path in ["/ws-bad-accept", "/ws-extension", "/ws-bad-protocol"] {
            let response = server
                .raw(&websocket_opening(
                    path,
                    "Sec-WebSocket-Protocol: binary.test\r\n",
                )?)
                .await?;
            assert!(
                response.starts_with("HTTP/1.1 502 "),
                "bad upgrade accepted: {response:?}"
            );
        }
        let response = server.raw(&websocket_opening("/ws-auth", "")?).await?;
        assert!(response.starts_with("HTTP/1.1 401 "));
        assert!(
            response
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer\r\n")
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_blocked_writer_expires_despite_opposite_direction_progress() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.set_recv_buffer_size(1024)?;
        let mut socket = socket.connect(server.address).await?;
        socket
            .write_all(&websocket_opening("/ws-flood", "")?)
            .await?;
        assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
        // Never read the backend flood. Client-to-backend pings must not keep
        // an independently blocked backend-to-client writer alive.
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let status = zubioctl::control(&server.config, false)?;
            if status["upstream_connections"] == 0 && status["active_requests"] == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "blocked WebSocket retained resources"
            );
            let _ = socket.write_all(&masked_frame(0x89, b"keepalive")?).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_idle_cancel_reload_and_shutdown_release_budgets() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        let mut idle = tokio::net::TcpStream::connect(server.address).await?;
        idle.write_all(&websocket_opening("/ws-idle", "")?).await?;
        assert!(read_head(&mut idle).await?.starts_with("HTTP/1.1 101 "));
        let mut end = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), idle.read_to_end(&mut end)).await??;
        let deadline = Instant::now() + Duration::from_secs(1);
        while zubioctl::control(&server.config, false)?["upstream_connections"] != 0 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            zubioctl::control(&server.config, false)?["active_requests"],
            0
        );
        drop(server);
        // The first child was deliberately killed by the fixture; remove only
        // its known control path before starting another child in this scratch.
        let _ = std::fs::remove_file(scratch.path().join("control.sock"));
        let mut server = Server::start_timeouts(&scratch, &backend.endpoint, "", false, 30, 1)?;
        let mut cancelled = tokio::net::TcpStream::connect(server.address).await?;
        cancelled.write_all(&websocket_opening("/ws", "")?).await?;
        assert!(
            read_head(&mut cancelled)
                .await?
                .starts_with("HTTP/1.1 101 ")
        );
        drop(cancelled);
        let deadline = Instant::now() + Duration::from_secs(1);
        while zubioctl::control(&server.config, false)?["upstream_connections"] != 0 {
            assert!(
                Instant::now() < deadline,
                "client cancellation retained upstream"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut retiring = tokio::net::TcpStream::connect(server.address).await?;
        retiring.write_all(&websocket_opening("/ws", "")?).await?;
        assert!(read_head(&mut retiring).await?.starts_with("HTTP/1.1 101 "));
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let mut end = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), retiring.read_to_end(&mut end)).await??;
        assert_eq!(
            zubioctl::control(&server.config, false)?["active_requests"],
            0
        );
        let mut stopping = tokio::net::TcpStream::connect(server.address).await?;
        stopping.write_all(&websocket_opening("/ws", "")?).await?;
        assert!(read_head(&mut stopping).await?.starts_with("HTTP/1.1 101 "));
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&server.child),
            rustix::process::Signal::TERM,
        )?;
        let mut end = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stopping.read_to_end(&mut end)).await??;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = server.child.try_wait()? {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if unix {
            use std::os::unix::fs::FileTypeExt;
            assert!(
                std::fs::metadata(scratch.path().join("backend.sock"))?
                    .file_type()
                    .is_socket()
            );
        }
    }
    Ok(())
}
