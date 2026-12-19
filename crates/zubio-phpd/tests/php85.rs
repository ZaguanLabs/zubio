#![forbid(unsafe_code)]
//! Explicit external-runtime tests; ignored by default, never substituted with a mock.

use std::{
    io,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    net::UnixStream,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use zubio_phpd::{
    protocol::{Request, Response},
    supervisor::{Config, EntryPoint, TransferConfig, run},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const PHP: &str = r#"<?php
$action = $_GET['action'] ?? 'identity';
header('Content-Type: application/json');
if ($action === 'stall') { file_put_contents($_SERVER['DOCUMENT_ROOT'].'/executing', getmypid()); sleep(5); }
if ($action === 'overflow') { echo str_repeat('x', 1048577); return; }
if ($action === 'fatal') { zubio_missing_fixture_function(); }
if ($action === 'empty') { http_response_code(204); return; }
if ($action === 'emptylength') { http_response_code(204); header('Content-Length: 0'); return; }
if ($action === 'bademptylength') { http_response_code(204); header('Content-Length: 1'); return; }
if ($action === 'notmodified') { http_response_code(304); header('Content-Length: 123'); return; }
if ($action === 'stream') {
    file_put_contents($_SERVER['DOCUMENT_ROOT'].'/executing',getmypid());
    header('Content-Type: application/octet-stream');
    $input=fopen('php://input','rb');while(!feof($input)){echo fread($input,65536);}fclose($input);return;
}
if ($action === 'generate') {
    header('Content-Type: application/octet-stream');$n=(int)($_GET['bytes']??0);
    while($n>0){$c=min($n,65536);echo str_repeat('z',$c);$n-=$c;}return;
}
if ($action === 'redirect') { header('Location: /destination'); return; }
if ($action === 'session') {
    session_name('ZPHID'); session_start();
    $_SESSION['counter'] = ($_SESSION['counter'] ?? 0) + 1;
    echo json_encode(['counter' => $_SESSION['counter']]); return;
}
if ($action === 'headers') {
    http_response_code(201); header('Set-Cookie: first=1', false); header('Set-Cookie: second=2', false);
}
if ($action === 'hardening') {
    $before = setlocale(LC_ALL, '0');
    setlocale(LC_ALL, 'POSIX');
    echo json_encode([
        'pid' => getmypid(),
        'locale_before' => $before,
        'allow_url_include' => ini_get('allow_url_include'),
        'opcache_loaded' => extension_loaded('Zend OPcache'),
        'opcache_jit' => ini_get('opcache.jit'),
        'opcache_jit_buffer_size' => ini_get('opcache.jit_buffer_size'),
        'upload_tmp_dir' => ini_get('upload_tmp_dir'),
        'session_save_path' => ini_get('session.save_path'),
    ], JSON_THROW_ON_ERROR);
    return;
}
$result = [
    'version' => PHP_VERSION, 'sapi' => PHP_SAPI, 'pid' => getmypid(),
    'executed' => __FILE__,
    'server' => $_SERVER, 'get' => $_GET, 'post' => $_POST, 'cookies' => $_COOKIE,
    'input_hex' => bin2hex(file_get_contents('php://input')),
    'prior_global' => isset($GLOBALS['zubio_previous']),
    'prior_env' => getenv('ZUBIO_FIXTURE_LEAK'), 'cwd' => getcwd(),
    'request_headers' => getallheaders(), 'request_headers_alias' => apache_request_headers(),
];
if (isset($_FILES['payload'])) {
    $f = $_FILES['payload'];
    $result['upload'] = ['error' => $f['error'], 'name' => $f['name'],
        'uploaded' => is_uploaded_file($f['tmp_name']), 'hex' => bin2hex(file_get_contents($f['tmp_name']))];
}
$GLOBALS['zubio_previous'] = true; putenv('ZUBIO_FIXTURE_LEAK=fixture'); chdir('/');
echo json_encode($result, JSON_THROW_ON_ERROR);
"#;

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    stop: CancellationToken,
    task: Option<JoinHandle<io::Result<()>>>,
}
impl Fixture {
    async fn start() -> io::Result<Self> {
        Self::start_with_policy(false, 100).await
    }
    async fn start_with_policy(warm_spare: bool, max_requests: usize) -> io::Result<Self> {
        Self::start_with_path_info(warm_spare, max_requests, false).await
    }
    async fn start_with_path_info(
        warm_spare: bool,
        max_requests: usize,
        path_info: bool,
    ) -> io::Result<Self> {
        Self::start_with_entrypoints(warm_spare, max_requests, path_info, vec![]).await
    }
    async fn start_with_entrypoints(
        warm_spare: bool,
        max_requests: usize,
        path_info: bool,
        entrypoints: Vec<EntryPoint>,
    ) -> io::Result<Self> {
        Self::start_transfers(warm_spare, max_requests, path_info, entrypoints, false).await
    }
    async fn start_transfers(
        warm_spare: bool,
        max_requests: usize,
        path_info: bool,
        entrypoints: Vec<EntryPoint>,
        transfers: bool,
    ) -> io::Result<Self> {
        let worker = std::env::var_os("ZUBIO_TEST_PHP_WORKER").ok_or_else(|| {
            io::Error::other("set ZUBIO_TEST_PHP_WORKER to the inspected PHP 8.5 SAPI worker")
        })?;
        let root = PathBuf::from(format!(
            "/tmp/zubio-php85-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        std::fs::write(root.join("index.php"), PHP)?;
        for entry in &entrypoints {
            let path = root.join(&entry.script);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, PHP)?;
        }
        let socket = root.join("php.sock");
        let stop = CancellationToken::new();
        let workers = 1 + entrypoints.iter().map(|entry| entry.workers).sum::<usize>();
        let config = Config {
            socket: socket.clone(),
            state_directory: None,
            create_state_directory: false,
            transfers: transfers.then(|| TransferConfig {
                directory: root.clone(),
                maximum: 4 * 1024 * 1024,
                bytes: 64 * 1024 * 1024,
                files: 32,
            }),
            frontend_uid: None,
            worker: PathBuf::from(worker),
            extensions: vec![],
            document_root: root.clone(),
            script: "index.php".into(),
            script_name: "/index.php".into(),
            path_info,
            workers,
            entrypoints,
            warm_spare,
            clients: workers.max(4),
            admission_timeout: Duration::from_secs(2),
            execution_timeout: Duration::from_secs(3),
            delivery_timeout: Duration::from_secs(2),
            max_requests,
        };
        let task = tokio::spawn(run(config, stop.clone()));
        let fixture = Self {
            root,
            socket,
            stop,
            task: Some(task),
        };
        for _ in 0..200 {
            if fixture.socket.exists() {
                return Ok(fixture);
            }
            if fixture.task.as_ref().is_some_and(JoinHandle::is_finished) {
                return Err(io::Error::other("PHP fixture startup failed"));
            }
            sleep(Duration::from_millis(5)).await;
        }
        Err(io::Error::other("PHP fixture socket deadline"))
    }
    async fn request(
        &self,
        method: &str,
        target: &str,
        content_type: &str,
        cookie: &str,
        body: &[u8],
    ) -> io::Result<Response> {
        let mut socket = UnixStream::connect(&self.socket).await?;
        Request {
            method: method.into(),
            target: target.into(),
            content_type: content_type.into(),
            cookie: cookie.into(),
            host: "example.test".into(),
            context: context(),
            body: body.to_vec(),
        }
        .write(&mut socket)
        .await?;
        zubio_phpd::protocol::commit(&mut socket).await?;
        timeout(Duration::from_secs(4), Response::read(&mut socket)).await?
    }
    async fn get(&self, target: &str) -> io::Result<Response> {
        self.request("GET", target, "", "", &[]).await
    }
    async fn finish(mut self) -> io::Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            timeout(Duration::from_secs(3), task).await???;
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn json(response: &Response) -> io::Result<serde_json::Value> {
    assert_eq!(response.status, 200, "PHP fixture status");
    serde_json::from_slice(&response.body).map_err(io::Error::other)
}

async fn transfer_request(socket: &mut UnixStream, target: &str, length: u32) -> io::Result<()> {
    zubio_php_protocol::transfer::RequestHead {
        request: Request {
            method: "POST".into(),
            target: target.into(),
            content_type: "application/octet-stream".into(),
            cookie: String::new(),
            host: "example.test".into(),
            context: context(),
            body: vec![],
        },
        length,
    }
    .write(socket, 4 * 1024 * 1024)
    .await
}

async fn transfer_get(fixture: &Fixture, target: &str) -> io::Result<(u16, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut socket = UnixStream::connect(&fixture.socket).await?;
    transfer_request(&mut socket, target, 0).await?;
    zubio_php_protocol::transfer::commit(&mut socket).await?;
    let response =
        zubio_php_protocol::transfer::ResponseHead::read(&mut socket, 4 * 1024 * 1024, "POST")
            .await?;
    let mut body = vec![0; response.length as usize];
    socket.read_exact(&mut body).await?;
    Ok((response.response.status, body))
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_spooled_transfers_release_slots_enforce_limits_and_cancel() -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zubio_php_protocol::transfer::{self, ResponseHead};
    let fixture = Fixture::start_transfers(false, 100, false, vec![], true).await?;
    let mut incomplete = UnixStream::connect(&fixture.socket).await?;
    transfer_request(&mut incomplete, "/?action=stream", 2 * 1024 * 1024).await?;
    incomplete.write_all(b"partial").await?;
    sleep(Duration::from_millis(50)).await;
    assert!(!fixture.root.join("executing").exists());
    drop(incomplete);
    let payload = (0..2 * 1024 * 1024)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let mut socket = UnixStream::connect(&fixture.socket).await?;
    transfer_request(&mut socket, "/?action=stream", payload.len() as u32).await?;
    socket.write_all(&payload).await?;
    transfer::commit(&mut socket).await?;
    let response = ResponseHead::read(&mut socket, 4 * 1024 * 1024, "POST").await?;
    assert_eq!(response.response.status, 200);
    assert_eq!(response.length as usize, payload.len());
    // Header delivery starts only after PHP has completed, released its files and returned its slot.
    let (status, body) = transfer_get(&fixture, "/").await?;
    assert_eq!(status, 200);
    let first: serde_json::Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
    let mut output = vec![0; payload.len()];
    socket.read_exact(&mut output).await?;
    assert_eq!(output, payload);
    drop(socket);
    let (status, body) = transfer_get(&fixture, "/").await?;
    assert_eq!(status, 200);
    let second: serde_json::Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
    assert_eq!(first["pid"], second["pid"]);
    // Legacy frames never negotiate down on this socket.
    let mut socket = UnixStream::connect(&fixture.socket).await?;
    Request {
        method: "GET".into(),
        target: "/".into(),
        content_type: String::new(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: vec![],
    }
    .write(&mut socket)
    .await?;
    assert_eq!(
        ResponseHead::read(&mut socket, 4 * 1024 * 1024, "POST")
            .await?
            .response
            .status,
        400
    );
    drop(socket);
    let (status, _) = transfer_get(&fixture, "/?action=generate&bytes=4194305").await?;
    assert_eq!(status, 502);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(transfer_get(&fixture, "/").await?.0, 200);
    // Cancellation kills and reaps before reusing a slot.
    std::fs::remove_file(fixture.root.join("executing"))?;
    let mut socket = UnixStream::connect(&fixture.socket).await?;
    transfer_request(&mut socket, "/?action=stall", 0).await?;
    transfer::commit(&mut socket).await?;
    timeout(Duration::from_secs(2), async {
        while !fixture.root.join("executing").exists() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    let pid = std::fs::read_to_string(fixture.root.join("executing"))?;
    drop(socket);
    timeout(Duration::from_secs(2), async {
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    sleep(Duration::from_millis(350)).await;
    assert_eq!(transfer_get(&fixture, "/").await?.0, 200);
    fixture.finish().await
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_mapped_scripts_keep_separate_processes_and_atomic_file_guards() -> io::Result<()>
{
    for warm_spare in [false, true] {
        let entries = vec![
            EntryPoint::parse("/status.php=status.php", false).map_err(io::Error::other)?,
            EntryPoint::parse("/remote.php=rpc/remote.php", true).map_err(io::Error::other)?,
        ];
        let fixture = Fixture::start_with_entrypoints(warm_spare, 100, false, entries).await?;
        std::fs::write(
            fixture.root.join("unapproved.php"),
            "<?php file_put_contents(__DIR__.'/unapproved-executed','no');",
        )?;
        let mut pids = std::collections::BTreeMap::<&str, serde_json::Value>::new();
        for _ in 0..3 {
            for (target, file, name, info) in [
                ("/login", "index.php", "/index.php", None),
                ("/status.php?detail=1", "status.php", "/status.php", None),
                (
                    "/remote.php/dav/files/a%20b",
                    "rpc/remote.php",
                    "/remote.php",
                    Some("/dav/files/a b"),
                ),
                (
                    "/remote.php/unapproved.php",
                    "rpc/remote.php",
                    "/remote.php",
                    Some("/unapproved.php"),
                ),
            ] {
                let value = json(&fixture.get(target).await?)?;
                assert_eq!(
                    value["executed"],
                    fixture.root.join(file).to_string_lossy().as_ref()
                );
                assert_eq!(value["server"]["SCRIPT_NAME"], name);
                assert_eq!(value["server"]["SCRIPT_FILENAME"], value["executed"]);
                assert_eq!(
                    value["server"]
                        .get("PATH_INFO")
                        .and_then(serde_json::Value::as_str),
                    info
                );
                if let Some(prior) = pids.insert(name, value["pid"].clone()) {
                    assert_eq!(
                        prior, value["pid"],
                        "alternating URLs restarted a PHP process"
                    );
                }
                assert_eq!(value["prior_global"], false);
            }
        }
        let ids = pids
            .values()
            .map(serde_json::Value::to_string)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), 3, "distinct scripts shared a PHP process");
        for target in [
            "/unapproved.php",
            "/unapproved.PHP/path",
            "/unapproved%2ephp",
            "/%72emote.php/dav",
            "/status.php/path",
            "/remote.phpx/dav",
        ] {
            assert_eq!(fixture.get(target).await?.status, 400);
        }
        assert!(!fixture.root.join("unapproved-executed").exists());
        let script = fixture.root.join("rpc/remote.php");
        let saved = fixture.root.join("rpc/saved.php");
        std::fs::rename(&script, &saved)?;
        std::os::unix::fs::symlink("../unapproved.php", &script)?;
        assert_eq!(fixture.get("/remote.php/dav").await?.status, 502);
        assert!(!fixture.root.join("unapproved-executed").exists());
        assert_eq!(
            json(&fixture.get("/status.php").await?)?["pid"],
            pids["/status.php"]
        );
        std::fs::remove_file(&script)?;
        std::fs::rename(saved, script)?;
        sleep(Duration::from_millis(300)).await;
        let recovered = json(&fixture.get("/remote.php/dav").await?)?;
        assert_eq!(
            recovered["executed"],
            fixture
                .root
                .join("rpc/remote.php")
                .to_string_lossy()
                .as_ref()
        );
        assert_ne!(recovered["pid"], pids["/remote.php"]);
        fixture.finish().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_webdav_path_info_is_opt_in_fixed_and_reset_between_requests() -> io::Result<()>
{
    let fixture = Fixture::start_with_path_info(false, 100, true).await?;
    for (method, target, info) in [
        (
            "PROPFIND",
            "/index.php/dav/files/fixture/a%20b?depth=1",
            "/dav/files/fixture/a b",
        ),
        ("MKCOL", "/index.php/dav/new/", "/dav/new/"),
        ("COPY", "/index.php/other.php", "/other.php"),
        ("MOVE", "/index.php?depth=0", ""),
        ("LOCK", "/index.php/", "/"),
    ] {
        let value = json(&fixture.request(method, target, "", "", &[]).await?)?;
        assert_eq!(value["server"]["REQUEST_METHOD"], method);
        assert_eq!(value["server"]["REQUEST_URI"], target);
        assert_eq!(value["server"]["PATH_INFO"], info);
        assert_eq!(value["server"]["SCRIPT_NAME"], "/index.php");
        assert_eq!(value["server"]["PHP_SELF"], format!("/index.php{info}"));
        assert_eq!(
            value["server"]["SCRIPT_FILENAME"],
            fixture.root.join("index.php").to_string_lossy().as_ref()
        );
        assert!(value["server"].get("PATH_TRANSLATED").is_none());
    }
    let xml = b"<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:allprop/></d:propfind>";
    let mut metadata = context();
    metadata.headers = vec![
        ("depth".into(), "1".into()),
        (
            "destination".into(),
            "https://example.test/index.php/dav/new".into(),
        ),
    ];
    let mut socket = UnixStream::connect(&fixture.socket).await?;
    Request {
        method: "PROPFIND".into(),
        target: "/index.php/dav/old".into(),
        content_type: "application/xml; charset=utf-8".into(),
        cookie: String::new(),
        host: "example.test".into(),
        context: metadata,
        body: xml.to_vec(),
    }
    .write(&mut socket)
    .await?;
    zubio_phpd::protocol::commit(&mut socket).await?;
    let response = timeout(Duration::from_secs(4), Response::read(&mut socket)).await??;
    let value = json(&response)?;
    assert_eq!(value["server"]["HTTP_DEPTH"], "1");
    assert_eq!(
        value["server"]["HTTP_DESTINATION"],
        "https://example.test/index.php/dav/new"
    );
    let expected = xml
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(value["input_hex"], expected);
    assert_eq!(value["post"], serde_json::json!([]));
    let pid = value["pid"].clone();
    for target in [
        "/other.php/dav",
        "/index.phpx/dav",
        "/index.php/dav//files",
        "/index.php/a%2fb",
        "/index.php/%2e%2e/config",
        "/index.php/dav/%",
        "/index.php/dav/%Q0",
    ] {
        assert_eq!(
            fixture
                .request("PROPFIND", target, "", "", &[])
                .await?
                .status,
            400
        );
    }
    let recovered = json(&fixture.get("/index.php").await?)?;
    assert_eq!(
        recovered["pid"], pid,
        "invalid paths killed a reusable PHP worker"
    );
    assert_eq!(recovered["server"]["PATH_INFO"], "");
    fixture.finish().await?;
    let fixture = Fixture::start().await?;
    let value = json(&fixture.get("/index.php/dav/files").await?)?;
    assert!(value["server"].get("PATH_INFO").is_none());
    assert_eq!(value["server"]["PHP_SELF"], "/index.php");
    fixture.finish().await
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_warm_recycling_keeps_request_limits_and_state_reset() -> io::Result<()> {
    let fixture = Fixture::start_with_policy(true, 3).await?;
    let mut counts = std::collections::BTreeMap::<u64, usize>::new();
    for _ in 0..15 {
        let value = json(&fixture.get("/").await?)?;
        let pid = value["pid"]
            .as_u64()
            .ok_or_else(|| io::Error::other("missing PHP PID"))?;
        let count = counts.entry(pid).or_default();
        *count += 1;
        assert!(*count <= 3);
        assert_eq!(value["prior_global"], false);
        assert_eq!(value["prior_env"], false);
        assert_eq!(value["cwd"], fixture.root.to_string_lossy().as_ref());
        assert_eq!(value["request_headers"], value["request_headers_alias"]);
    }
    assert!(counts.len() >= 5);
    fixture.finish().await?;
    for pid in counts.keys() {
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_forms_binary_identity_and_state_reset() -> io::Result<()> {
    let fixture = Fixture::start().await?;
    let response = fixture
        .request(
            "POST",
            "/clean/url?q=two%20words",
            "application/x-www-form-urlencoded",
            "fixture=cookie",
            b"name=Zubio&answer=42",
        )
        .await?;
    let a = json(&response)?;
    assert!(
        a["version"]
            .as_str()
            .is_some_and(|version| version.starts_with("8.5."))
    );
    assert_eq!(a["sapi"], "zubio");
    assert_eq!(a["post"]["name"], "Zubio");
    assert_eq!(a["get"]["q"], "two words");
    assert_eq!(a["cookies"]["fixture"], "cookie");
    assert_eq!(a["server"]["REQUEST_URI"], "/clean/url?q=two%20words");
    assert_eq!(a["server"]["SCRIPT_NAME"], "/index.php");
    assert!(a["server"].get("HTTP_PROXY").is_none());
    assert_eq!(a["request_headers"], a["request_headers_alias"]);
    assert_eq!(
        a["request_headers"]["Content-Type"],
        "application/x-www-form-urlencoded"
    );
    assert_eq!(a["request_headers"]["Cookie"], "fixture=cookie");
    assert!(a["request_headers"].get("Proxy").is_none());
    let b = json(
        &fixture
            .request("PUT", "/raw", "application/octet-stream", "", b"\x00\xffz")
            .await?,
    )?;
    assert_eq!(b["input_hex"], "00ff7a");
    assert_eq!(a["pid"], b["pid"]);
    assert_eq!(b["prior_global"], false);
    assert_eq!(b["prior_env"], false);
    assert_eq!(b["cwd"], fixture.root.to_string_lossy().as_ref());
    assert!(b["cookies"].as_array().is_some_and(Vec::is_empty));
    assert!(b["request_headers"].get("Cookie").is_none());
    assert_eq!(
        b["request_headers"]["Content-Type"],
        "application/octet-stream"
    );
    fixture.finish().await
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker with session support"]
async fn real_php85_uploads_sessions_repeated_headers_and_bodyless_responses() -> io::Result<()> {
    let fixture = Fixture::start().await?;
    let body = b"--zphbound\r\nContent-Disposition: form-data; name=\"payload\"; filename=\"fixture.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xffz\r\n--zphbound--\r\n";
    let upload = json(
        &fixture
            .request(
                "POST",
                "/upload",
                "multipart/form-data; boundary=zphbound",
                "",
                body,
            )
            .await?,
    )?;
    assert_eq!(upload["upload"]["error"], 0);
    assert_eq!(upload["upload"]["uploaded"], true);
    assert_eq!(upload["upload"]["hex"], "00ff7a");
    assert!(
        !std::fs::read_dir(&fixture.root)?
            .filter_map(Result::ok)
            .any(|entry| entry.file_type().is_ok_and(|kind| kind.is_file())
                && entry.file_name().to_string_lossy().starts_with("php"))
    );
    let first = fixture.get("/?action=session").await?;
    assert_eq!(json(&first)?["counter"], 1);
    let headers = std::str::from_utf8(&first.headers).map_err(io::Error::other)?;
    let cookie = headers
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|value| value.split(';').next())
        .ok_or_else(|| io::Error::other("session cookie absent"))?;
    let second = fixture
        .request("GET", "/?action=session", "", cookie, &[])
        .await?;
    assert_eq!(json(&second)?["counter"], 2);
    let headers = fixture.get("/?action=headers").await?;
    assert_eq!(headers.status, 201);
    assert_eq!(
        String::from_utf8_lossy(&headers.headers)
            .matches("Set-Cookie:")
            .count(),
        2
    );
    let head = fixture.request("HEAD", "/", "", "", &[]).await?;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    let empty = fixture.get("/?action=empty").await?;
    assert_eq!(empty.status, 204);
    assert!(empty.body.is_empty());
    let empty = fixture.get("/?action=emptylength").await?;
    assert_eq!(empty.status, 204);
    assert!(empty.body.is_empty());
    assert!(
        !String::from_utf8_lossy(&empty.headers)
            .to_ascii_lowercase()
            .contains("content-length:")
    );
    let notmodified = fixture.get("/?action=notmodified").await?;
    assert_eq!(notmodified.status, 304);
    assert!(notmodified.body.is_empty());
    let redirect = fixture.get("/?action=redirect").await?;
    assert_eq!(redirect.status, 302);
    assert!(String::from_utf8_lossy(&redirect.headers).contains("Location: /destination\r\n"));
    fixture.finish().await
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_timeout_output_overflow_and_fatal_error_recover() -> io::Result<()> {
    let fixture = Fixture::start().await?;
    for (target, status) in [
        ("/?action=stall", 504),
        ("/?action=overflow", 502),
        ("/?action=bademptylength", 502),
        ("/?action=fatal", 500),
    ] {
        let response = fixture.get(target).await?;
        assert_eq!(response.status, status, "{target}");
        assert!(
            !String::from_utf8_lossy(&response.body).contains("zubio_missing_fixture_function")
        );
        sleep(Duration::from_millis(300)).await;
        assert_eq!(fixture.get("/").await?.status, 200);
    }
    fixture.finish().await
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_symlink_replacement_never_executes_other_script() -> io::Result<()> {
    for warm_spare in [false, true] {
        let fixture = Fixture::start_with_policy(warm_spare, 1).await?;
        assert_eq!(fixture.get("/").await?.status, 200);
        std::fs::write(
            fixture.root.join("other.php"),
            "<?php echo 'must-not-execute';",
        )?;
        std::fs::remove_file(fixture.root.join("index.php"))?;
        std::os::unix::fs::symlink("other.php", fixture.root.join("index.php"))?;
        let response = fixture.get("/").await?;
        assert_eq!(response.status, 502);
        assert!(!String::from_utf8_lossy(&response.body).contains("must-not-execute"));
        fixture.finish().await?;
    }
    Ok(())
}

fn context() -> zubio_phpd::context::FrontendContext {
    zubio_phpd::context::FrontendContext {
        secure: true,
        version: http::Version::HTTP_2,
        server_name: "example.test".into(),
        server_port: 443,
        peer: (std::net::Ipv4Addr::new(192, 0, 2, 44), 12345).into(),
        local_address: std::net::Ipv4Addr::LOCALHOST.into(),
        authorization: String::new(),
        headers: vec![],
    }
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker"]
async fn real_php85_trusted_context_authorization_and_cancellation() -> io::Result<()> {
    let fixture = Fixture::start().await?;
    let mut headers = http::HeaderMap::new();
    headers.insert("host", http::HeaderValue::from_static("example.test"));
    headers.insert(
        "authorization",
        http::HeaderValue::from_static("Basic Zml4dHVyZTpwYXNz"),
    );
    headers.insert(
        "x-forwarded-for",
        http::HeaderValue::from_static("203.0.113.99"),
    );
    headers.insert("x-forwarded-proto", http::HeaderValue::from_static("http"));
    headers.insert("x_forwarded_proto", http::HeaderValue::from_static("http"));
    headers.insert(
        "user-agent",
        http::HeaderValue::from_static("fixture-agent"),
    );
    let mut request =
        Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], true)?;
    let response = zubio_phpd::client::execute(
        &fixture.socket,
        &request,
        tokio::time::Instant::now() + Duration::from_secs(4),
        &CancellationToken::new(),
    )
    .await?;
    let value = json(&response)?;
    for (key, expected) in [
        ("HTTPS", "on"),
        ("REQUEST_SCHEME", "https"),
        ("SERVER_PROTOCOL", "HTTP/2.0"),
        ("SERVER_NAME", "example.test"),
        ("SERVER_PORT", "443"),
        ("REMOTE_ADDR", "192.0.2.44"),
        ("REMOTE_PORT", "12345"),
        ("SERVER_ADDR", "127.0.0.1"),
        ("HTTP_X_FORWARDED_FOR", "192.0.2.44"),
        ("HTTP_X_FORWARDED_PROTO", "https"),
        ("HTTP_USER_AGENT", "fixture-agent"),
        ("PHP_AUTH_USER", "fixture"),
        ("PHP_AUTH_PW", "pass"),
    ] {
        assert_eq!(value["server"][key], expected, "{key}");
    }
    for (key, expected) in [
        ("X-Forwarded-For", "192.0.2.44"),
        ("X-Forwarded-Proto", "https"),
        ("Host", "example.test"),
        ("User-Agent", "fixture-agent"),
        ("Authorization", "Basic Zml4dHVyZTpwYXNz"),
    ] {
        assert_eq!(value["request_headers"][key], expected, "{key}");
    }
    request = Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], false)?;
    let next = json(
        &zubio_phpd::client::execute(
            &fixture.socket,
            &request,
            tokio::time::Instant::now() + Duration::from_secs(4),
            &CancellationToken::new(),
        )
        .await?,
    )?;
    assert_eq!(next["pid"], value["pid"]);
    assert!(next["request_headers"].get("Authorization").is_none());
    assert!(next["server"].get("PHP_AUTH_USER").is_none());
    assert!(next["server"].get("HTTP_AUTHORIZATION").is_none());

    request.target = "/?action=stall".into();
    let cancelled = CancellationToken::new();
    let child_cancel = cancelled.clone();
    let endpoint = fixture.socket.clone();
    let task = tokio::spawn(async move {
        zubio_phpd::client::execute(
            &endpoint,
            &request,
            tokio::time::Instant::now() + Duration::from_secs(4),
            &child_cancel,
        )
        .await
    });
    let pid: u32 = timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(value) = std::fs::read_to_string(fixture.root.join("executing")) {
                break value.parse::<u32>().map_err(io::Error::other);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    cancelled.cancel();
    let error = task
        .await?
        .err()
        .ok_or_else(|| io::Error::other("cancellation unexpectedly succeeded"))?;
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    timeout(Duration::from_secs(1), async {
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.get("/").await?.status, 200);
    fixture.finish().await
}

fn count_files_recursive(path: &std::path::Path) -> io::Result<usize> {
    let mut count = 0;
    if !path.exists() {
        return Ok(0);
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            count += count_files_recursive(&entry.path())?;
        } else {
            count += 1;
        }
    }
    Ok(count)
}

#[tokio::test]
#[ignore = "requires explicitly built PHP 8.5 embed SAPI worker with session support"]
async fn real_php85_hardening_resets_locale_disables_jit_and_cleans_aborted_uploads()
-> io::Result<()> {
    let fixture = Fixture::start().await?;
    let first = json(&fixture.get("/?action=hardening").await?)?;
    assert_eq!(first["locale_before"], "C");
    assert!(matches!(
        first["allow_url_include"].as_str(),
        Some("" | "0")
    ));
    if first["opcache_loaded"] == true {
        assert_eq!(first["opcache_jit"], "disable");
        assert_eq!(first["opcache_jit_buffer_size"], "0");
    }
    let upload_dir = first["upload_tmp_dir"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing upload_tmp_dir"))?;
    let session_dir = first["session_save_path"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing session.save_path"))?;
    assert_ne!(upload_dir, session_dir);
    assert!(
        upload_dir.starts_with(fixture.root.join("uploads").to_string_lossy().as_ref()),
        "upload_tmp_dir not isolated under uploads/: {upload_dir}"
    );
    // Reused worker must reset locale back to C on subsequent requests.
    let second = json(&fixture.get("/?action=hardening").await?)?;
    assert_eq!(second["pid"], first["pid"]);
    assert_eq!(second["locale_before"], "C");

    // Seed an active session in state_directory to verify upload cleanup preserves sessions.
    let session_resp = fixture.get("/?action=session").await?;
    assert_eq!(json(&session_resp)?["counter"], 1);
    let session_headers = std::str::from_utf8(&session_resp.headers).map_err(io::Error::other)?;
    let cookie = session_headers
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|value| value.split(';').next())
        .ok_or_else(|| io::Error::other("session cookie absent"))?
        .to_owned();

    let multipart = b"--zphabort\r\nContent-Disposition: form-data; name=\"payload\"; filename=\"aborted.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n0123456789abcdef\r\n--zphabort--\r\n";

    // Output overflow (die() inside SAPI callback during php_execute_script) must leave zero temp files.
    let overflow = fixture
        .request(
            "POST",
            "/?action=overflow",
            "multipart/form-data; boundary=zphabort",
            "",
            multipart,
        )
        .await?;
    assert_eq!(overflow.status, 502);
    assert_eq!(count_files_recursive(&fixture.root.join("uploads"))?, 0);

    // Timeout (SIGKILL by supervisor during active request) must also leave zero temp files.
    sleep(Duration::from_millis(300)).await;
    let stalled = fixture
        .request(
            "POST",
            "/?action=stall",
            "multipart/form-data; boundary=zphabort",
            "",
            multipart,
        )
        .await?;
    assert_eq!(stalled.status, 504);
    assert_eq!(count_files_recursive(&fixture.root.join("uploads"))?, 0);

    // Session state in state_directory survived both upload cleanups.
    sleep(Duration::from_millis(300)).await;
    let continued = fixture
        .request("GET", "/?action=session", "", &cookie, &[])
        .await?;
    assert_eq!(json(&continued)?["counter"], 2);
    fixture.finish().await
}
