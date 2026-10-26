#![forbid(unsafe_code)]

mod common;

use std::{
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zubio::verify::{self, Options};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Seen {
    request: String,
    sni: Option<String>,
}
enum Reply {
    Raw(Vec<u8>),
    WaitForClose,
    Progress,
}

struct Backend {
    address: SocketAddr,
    tls: bool,
    seen: Arc<Mutex<Vec<Seen>>>,
    accepts: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Backend {
    fn new<F>(tls: Option<Arc<rustls::ServerConfig>>, handler: F) -> Result<Self>
    where
        F: Fn(&str) -> Reply + Send + Sync + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicUsize::new(0));
        let closes = Arc::new(AtomicUsize::new(0));
        let captured = seen.clone();
        let accepted = accepts.clone();
        let closed = closes.clone();
        let is_tls = tls.is_some();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = thread::spawn(move || {
            runtime.block_on(async move {
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else { return };
            let handler = Arc::new(handler);
            let mut stopped = stopped;
            let mut workers = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    Some(_) = workers.join_next(), if !workers.is_empty() => {},
                    incoming = listener.accept() => {
                        let Ok((socket, _)) = incoming else { break };
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let tls = tls.clone();
                        let captured = captured.clone();
                        let closed = closed.clone();
                        let handler = handler.clone();
                        workers.spawn(async move {
                            let work = async {
                                if let Some(config) = tls {
                                    if let Ok(socket) = tokio_rustls::TlsAcceptor::from(config).accept(socket).await {
                                        let sni = socket.get_ref().1.server_name().map(str::to_owned);
                                        serve(socket, sni, captured, closed, handler).await;
                                    }
                                } else {
                                    serve(socket, None, captured, closed, handler).await;
                                }
                            };
                            let _ = tokio::time::timeout(Duration::from_secs(2), work).await;
                        });
                    }
                }
            }
            workers.abort_all();
            while workers.join_next().await.is_some() {}
        })
        });
        Ok(Self {
            address,
            tls: is_tls,
            seen,
            accepts,
            closes,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
    fn url(&self) -> String {
        format!(
            "{}://{}",
            if self.tls { "https" } else { "http" },
            self.address
        )
    }
    fn count(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn serve<T, F>(
    mut socket: T,
    sni: Option<String>,
    seen: Arc<Mutex<Vec<Seen>>>,
    closed: Arc<AtomicUsize>,
    handler: Arc<F>,
) where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(&str) -> Reply,
{
    let mut head = Vec::new();
    while head.len() < 16_384 && !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = socket.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let request = String::from_utf8_lossy(&head).into_owned();
    let reply = handler(&request);
    if let Ok(mut seen) = seen.lock() {
        seen.push(Seen { request, sni });
    }
    match reply {
        Reply::Raw(bytes) => {
            let _ = socket.write_all(&bytes).await;
            let _ = socket.shutdown().await;
        }
        Reply::WaitForClose => {
            let mut buf = [0; 32];
            while socket.read(&mut buf).await.is_ok_and(|n| n > 0) {}
            closed.fetch_add(1, Ordering::SeqCst);
        }
        Reply::Progress => {
            if socket
                .write_all(b"HTTP/1.1 200 Fixture\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            loop {
                if socket.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            closed.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn raw(status: u16, headers: &str, body: &str) -> Reply {
    Reply::Raw(format!("HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len()).into_bytes())
}

fn case(id: &str, path: &str, method: &str, status: u16) -> String {
    format!(
        "[[cases]]\nid = {id:?}\nauthority = 'public.test:443'\nmethod = {method:?}\npath = {path:?}\nexpected_status = {status}\n"
    )
}

fn run(
    scratch: &common::Scratch,
    left: &Backend,
    right: &Backend,
    text: &str,
    ca: Option<PathBuf>,
) -> Result<verify::Report> {
    let cases = scratch.write("cases.toml", text)?;
    Ok(verify::run(Options {
        baseline: left.url(),
        candidate: right.url(),
        cases,
        ca_file: ca,
    })?)
}

#[test]
fn explicit_read_only_cases_compare_without_redirects_cookie_replay_or_retries() -> Result {
    let scratch = common::Scratch::new()?;
    let handler = |request: &str| {
        if request.starts_with("HEAD") {
            Reply::Raw(b"HTTP/1.1 200 Fixture\r\nContent-Length: 5\r\n\r\n".to_vec())
        } else if request.starts_with("GET /redirect") {
            raw(
                302,
                "Location: http://127.0.0.1:1/must-not-follow\r\nSet-Cookie: token=fixture; Secure\r\n",
                "",
            )
        } else if request.starts_with("GET /denied") {
            raw(403, "", "denied")
        } else if request.starts_with("GET /.env ") {
            raw(404, "", "")
        } else {
            raw(200, "Content-Type: text/plain\r\n", "hello")
        }
    };
    let left = Backend::new(None, handler)?;
    let right = Backend::new(None, handler)?;
    let text = format!(
        "schema_version = 1\n{}expected_body_sha256 = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'\n[[cases.headers]]\nname = 'Authorization'\nvalue = 'Bearer fixture-secret'\n{}{}{}{}",
        case("asset", "/asset?q=encoded%2Fvalue", "GET", 200),
        case("head", "/asset", "HEAD", 200),
        case("redirect", "/redirect", "GET", 302),
        case("deny", "/denied", "GET", 403),
        case("options", "/asset", "OPTIONS", 200)
    );
    let report = run(&scratch, &left, &right, &text, None)?;
    assert!(report.passed, "{report:?}");
    for backend in [&left, &right] {
        assert_eq!(backend.count(), 5);
        let requests = backend.seen.lock().map_err(|_| "fixture poisoned")?;
        assert!(
            requests[0]
                .request
                .starts_with("GET /asset?q=encoded%2Fvalue HTTP/1.1")
        );
        assert!(requests.iter().all(|r| {
            r.request
                .to_ascii_lowercase()
                .contains("host: public.test:443\r\n")
        }));
        assert!(requests[0].request.contains("Bearer fixture-secret"));
        assert!(!requests[3].request.to_ascii_lowercase().contains("cookie:"));
    }
    let json = serde_json::to_string(&report)?;
    assert!(!json.contains("fixture-secret") && !format!("{report:?}").contains("fixture-secret"));
    assert!(!json.contains("encoded%2Fvalue") && !json.contains("token=fixture"));
    assert_eq!(
        report.cases[1]
            .baseline
            .as_ref()
            .ok_or("missing observation")?
            .body_bytes,
        0
    );
    let example = run(
        &scratch,
        &left,
        &right,
        include_str!("../config/verify.example.toml"),
        None,
    )?;
    assert!(example.passed, "{example:?}");
    Ok(())
}

#[test]
fn differences_include_body_status_duplicate_cookies_headers_and_trailers_without_values() -> Result
{
    let scratch = common::Scratch::new()?;
    let left = Backend::new(None, |_| {
        Reply::Raw(b"HTTP/1.1 200 Fixture\r\nTransfer-Encoding: chunked\r\nTrailer: Etag\r\nSet-Cookie: a=secret-one\r\nSet-Cookie: b=secret-two\r\nContent-Type: text/plain\r\nX-Extra: baseline-secret\r\n\r\n3\r\none\r\n0\r\nEtag: baseline-tag\r\n\r\n".to_vec())
    })?;
    let right = Backend::new(None, |_| {
        Reply::Raw(b"HTTP/1.1 403 Fixture\r\nTransfer-Encoding: chunked\r\nTrailer: Etag\r\nSet-Cookie: b=secret-two\r\nSet-Cookie: a=secret-one\r\nContent-Type: application/json\r\nX-Extra: candidate-secret\r\n\r\n3\r\ntwo\r\n0\r\nEtag: candidate-tag\r\n\r\n".to_vec())
    })?;
    let report = run(
        &scratch,
        &left,
        &right,
        &format!(
            "schema_version = 1\n{}compare_headers = ['x-extra']\n",
            case("differences", "/", "GET", 200)
        ),
        None,
    )?;
    assert!(!report.passed);
    let case = &report.cases[0];
    for code in [
        "E_VERIFY_BODY",
        "E_VERIFY_STATUS",
        "E_VERIFY_EXPECTED_STATUS",
    ] {
        assert!(case.differences.contains(&code), "{report:?}");
    }
    for header in ["content-type", "set-cookie", "x-extra"] {
        assert!(
            case.header_differences.iter().any(|h| h == header),
            "{report:?}"
        );
    }
    assert!(
        case.trailer_differences.iter().any(|h| h == "etag"),
        "{report:?}"
    );
    let json = serde_json::to_string(&report)?;
    for secret in [
        "secret-one",
        "secret-two",
        "baseline-secret",
        "candidate-secret",
        "baseline-tag",
        "candidate-tag",
    ] {
        assert!(!json.contains(secret) && !format!("{report:?}").contains(secret));
    }
    Ok(())
}

#[test]
fn equal_wrong_results_and_wrong_pinned_bodies_fail() -> Result {
    let scratch = common::Scratch::new()?;
    let left = Backend::new(None, |_| raw(403, "", "private"))?;
    let right = Backend::new(None, |_| raw(403, "", "private"))?;
    let text = format!(
        "schema_version = 1\n{}expected_body_sha256 = '{}'\n",
        case("expected", "/", "GET", 200),
        "0".repeat(64)
    );
    let report = run(&scratch, &left, &right, &text, None)?;
    assert!(!report.passed);
    assert_eq!(
        report.cases[0].differences,
        ["E_VERIFY_EXPECTED_BODY", "E_VERIFY_EXPECTED_STATUS"]
    );
    Ok(())
}

#[test]
fn complete_manifest_and_targets_are_validated_before_any_dial() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::new(None, |_| raw(200, "", ""))?;
    let valid = format!("schema_version = 1\n{}", case("valid", "/", "GET", 200));
    let invalid = [
        valid.replace("schema_version = 1", "schema_version = 2"),
        valid.replace("schema_version = 1", "schema_version = 1\nbody_bytes = 0"),
        valid.replace(
            "schema_version = 1",
            "schema_version = 1\nrequest_timeout_ms = 0",
        ),
        valid.replace(
            "schema_version = 1",
            "schema_version = 1\nrun_timeout_ms = 1",
        ),
        valid.replace("method = \"GET\"", "method = 'POST'"),
        valid.replace("method = \"GET\"", "method = 'PROPFIND'"),
        valid.replace("path = \"/\"", "path = 'http://other.test/'"),
        valid.replace("path = \"/\"", "path = '//other.test/'"),
        valid.replace("public.test:443", "user:fixture-secret@public.test"),
        valid.replace("public.test:443", "public.test:70000"),
        valid.replace("expected_status = 200", "expected_status = 100"),
        format!("{valid}expected_body_sha256 = 'fixture-secret'\n"),
        format!("{valid}unknown_secret = 'fixture-secret'\n"),
        format!("{valid}[[cases.headers]]\nname = 'Host'\nvalue = 'fixture-secret'\n"),
        format!("{valid}[[cases.headers]]\nname = 'Transfer-Encoding'\nvalue = 'chunked'\n"),
        format!("{valid}{}", case("invalid-last", "/", "DELETE", 200)),
        format!("{valid}{}", case("valid", "/", "GET", 200)),
    ];
    for (index, text) in invalid.into_iter().enumerate() {
        let report = run(&scratch, &backend, &backend, &text, None)?;
        assert!(
            !report.passed && report.cases.is_empty() && !report.issues.is_empty(),
            "invalid fixture {index}: {report:?}"
        );
        assert!(!serde_json::to_string(&report)?.contains("fixture-secret"));
    }
    let cases = scratch.write("cases.toml", &valid)?;
    for target in [
        "http://localhost:80",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://user:fixture-secret@127.0.0.1",
        "http://127.0.0.1/path",
        "http://127.0.0.1/?q=secret",
        "ftp://127.0.0.1",
        "http://127.0.0.1/#secret",
    ] {
        let report = verify::run(Options {
            baseline: backend.url(),
            candidate: target.into(),
            cases: cases.clone(),
            ca_file: None,
        })?;
        assert_eq!(report.issues[0].code, "E_VERIFY_TARGET");
        assert!(!report.passed);
    }
    assert_eq!(backend.count(), 0);
    Ok(())
}

#[test]
fn response_limits_truncation_protocol_errors_and_timeouts_fail_without_retry() -> Result {
    let scratch = common::Scratch::new()?;
    for (reply, code) in [
        (
            b"HTTP/1.1 200 Fixture\r\nContent-Length: 5\r\n\r\n12345".to_vec(),
            "E_VERIFY_BODY_LIMIT",
        ),
        (
            b"HTTP/1.1 200 Fixture\r\nContent-Length: 100\r\n\r\nx".to_vec(),
            "E_VERIFY_BODY_IO",
        ),
        (
            b"HTTP/1.1 200 Fixture\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n12345".to_vec(),
            "E_VERIFY_PROTOCOL",
        ),
        (
            b"HTTP/1.1 200 Fixture\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n".to_vec(),
            "E_VERIFY_PROTOCOL",
        ),
        (
            b"HTTP/1.1 204 Fixture\r\nContent-Length: 0\r\n\r\n".to_vec(),
            "E_VERIFY_PROTOCOL",
        ),
        (
            b"HTTP/1.1 205 Fixture\r\nContent-Length: 1\r\n\r\nx".to_vec(),
            "E_VERIFY_PROTOCOL",
        ),
        (
            format!("{}HTTP/1.1 200 Fixture\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 103 Fixture\r\n\r\n".repeat(9)).into_bytes(),
            "E_VERIFY_PROTOCOL",
        ),
        (
            format!(
                "HTTP/1.1 200 Fixture\r\nX-Large: {}\r\n\r\n",
                "x".repeat(70_000)
            )
            .into_bytes(),
            "E_VERIFY_PROTOCOL",
        ),
    ] {
        let left = Backend::new(None, move |_| Reply::Raw(reply.clone()))?;
        let right = Backend::new(None, |_| raw(200, "", "ok"))?;
        let report = run(
            &scratch,
            &left,
            &right,
            &format!(
                "schema_version = 1\nbody_bytes = 4\n{}",
                case("bounded", "/", "GET", 200)
            ),
            None,
        )?;
        assert!(
            !report.passed && report.cases[0].differences.contains(&code),
            "{report:?}"
        );
        assert_eq!(left.count(), 1);
        assert_eq!(right.count(), 1);
    }
    let left = Backend::new(None, |_| Reply::WaitForClose)?;
    let right = Backend::new(None, |_| raw(200, "", "ok"))?;
    let started = Instant::now();
    let report = run(
        &scratch,
        &left,
        &right,
        &format!(
            "schema_version = 1\nrequest_timeout_ms = 50\n{}",
            case("timeout", "/", "GET", 200)
        ),
        None,
    )?;
    assert!(
        report.cases[0]
            .differences
            .contains(&"E_VERIFY_REQUEST_TIMEOUT")
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    let deadline = Instant::now() + Duration::from_secs(1);
    while left.closes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(left.count(), 1);
    assert_eq!(left.closes.load(Ordering::SeqCst), 1);
    let progressing = Backend::new(None, |_| Reply::Progress)?;
    let report = run(
        &scratch,
        &progressing,
        &right,
        &format!(
            "schema_version = 1\nrequest_timeout_ms = 50\n{}",
            case("progress", "/", "GET", 200)
        ),
        None,
    )?;
    assert!(
        report.cases[0]
            .differences
            .contains(&"E_VERIFY_REQUEST_TIMEOUT")
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while progressing.closes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(progressing.count(), 1);
    assert_eq!(progressing.closes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn whole_run_deadline_cancels_dispatchers_and_never_reports_partial_success() -> Result {
    let scratch = common::Scratch::new()?;
    let left = Backend::new(None, |_| Reply::WaitForClose)?;
    let right = Backend::new(None, |_| Reply::WaitForClose)?;
    let text = format!(
        "schema_version = 1\nrequest_timeout_ms = 50\nrun_timeout_ms = 50\n{}{}",
        case("first", "/", "GET", 200),
        case("second", "/", "GET", 200)
    );
    let report = run(&scratch, &left, &right, &text, None)?;
    assert!(!report.passed && report.cases.is_empty());
    assert_eq!(report.issues[0].code, "E_VERIFY_RUN_TIMEOUT");
    let deadline = Instant::now() + Duration::from_secs(1);
    while left.closes.load(Ordering::SeqCst) != left.count() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(left.count() <= 1 && right.count() <= 1);
    assert_eq!(left.closes.load(Ordering::SeqCst), left.count());
    Ok(())
}

fn tls_material(scratch: &common::Scratch) -> Result<(Arc<rustls::ServerConfig>, PathBuf)> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let key = scratch.path().join("tls.key");
    let pem = scratch.path().join("tls.pem");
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
            "subjectAltName=DNS:public.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&pem)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success());
    let cert = CertificateDer::from_pem_slice(&std::fs::read(&pem)?)?;
    let key = PrivateKeyDer::from_pem_slice(&std::fs::read(&key)?)?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), pem))
}

#[test]
fn tls_uses_public_sni_with_numeric_connection_and_requires_valid_trust_and_names() -> Result {
    let scratch = common::Scratch::new()?;
    let (tls, ca) = tls_material(&scratch)?;
    let left = Backend::new(Some(tls.clone()), |_| raw(200, "", "hello"))?;
    let right = Backend::new(Some(tls), |_| raw(200, "", "hello"))?;
    let text = format!("schema_version = 1\n{}", case("tls", "/", "GET", 200));
    let report = run(&scratch, &left, &right, &text, None)?;
    assert_eq!(report.issues[0].code, "E_VERIFY_TRUST");
    assert_eq!(left.count() + right.count(), 0);
    let report = run(&scratch, &left, &right, &text, Some(ca.clone()))?;
    assert!(report.passed, "{report:?}");
    assert!(report.ca_sha256.is_some());
    for backend in [&left, &right] {
        let seen = backend.seen.lock().map_err(|_| "fixture poisoned")?;
        assert_eq!(seen[0].sni.as_deref(), Some("public.test"));
        assert!(
            seen[0]
                .request
                .to_ascii_lowercase()
                .contains("host: public.test:443\r\n")
        );
    }
    let report = run(
        &scratch,
        &left,
        &right,
        &text.replace("public.test:443", "wrong.test:443"),
        Some(ca),
    )?;
    assert!(!report.passed && report.cases[0].differences.contains(&"E_VERIFY_TLS"));
    let other = common::Scratch::new()?;
    let (_, wrong_ca) = tls_material(&other)?;
    let report = run(&scratch, &left, &right, &text, Some(wrong_ca))?;
    assert!(!report.passed && report.cases[0].differences.contains(&"E_VERIFY_TLS"));
    Ok(())
}

#[test]
fn cli_results_are_private_create_new_and_distinguish_io_and_invocation_failures() -> Result {
    let scratch = common::Scratch::new()?;
    let left = Backend::new(None, |_| raw(200, "", "hello"))?;
    let right = Backend::new(None, |_| raw(200, "", "hello"))?;
    let cases = scratch.write(
        "cases.toml",
        &format!("schema_version = 1\n{}", case("cli", "/", "GET", 200)),
    )?;
    let report = scratch.path().join("report.json");
    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command
            .args([
                "verify",
                "--baseline",
                &left.url(),
                "--candidate",
                &right.url(),
                "--cases",
            ])
            .arg(&cases)
            .arg("--report")
            .arg(&report);
        command
    };
    assert_eq!(cli().output()?.status.code(), Some(0));
    let original = std::fs::read(&report)?;
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&report)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(cli().output()?.status.code(), Some(3));
    assert_eq!(std::fs::read(&report)?, original);
    scratch.write("cases.toml", "schema_version = 99\ncases = []\n")?;
    std::fs::remove_file(&report)?;
    assert_eq!(cli().output()?.status.code(), Some(1));
    std::fs::remove_file(&cases)?;
    assert_eq!(cli().output()?.status.code(), Some(3));
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_zubio"))
            .arg("verify")
            .output()?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}
