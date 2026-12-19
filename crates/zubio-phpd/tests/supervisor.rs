#![forbid(unsafe_code)]

use std::{
    io,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::UnixStream,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use zubio_phpd::{
    protocol::{Request, Response},
    supervisor::{Config, EntryPoint, TransferConfig, run},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const FAKE: &str = r#"#!/usr/bin/python3
import json, os, struct, sys, time
state = sys.argv[4]
upload_dir = next((arg[17:] for arg in sys.argv[5:] if arg.startswith('--upload-tmp-dir=')), state)
spooled = any(arg.startswith('--spool-body-bytes=') for arg in sys.argv)
magic = b'ZPH3' if spooled else b'ZPH2'
pid = os.getpid()
with open(os.path.join(state, 'starting-'+str(pid)), 'w') as marker:
    json.dump({'time': time.monotonic(), 'script': sys.argv[2], 'name': sys.argv[3], 'upload_dir': upload_dir, 'live': 1 + sum(os.path.exists('/proc/'+name[8:]) for name in os.listdir(state) if name.startswith('started-') and name != 'started-'+str(pid))}, marker)
os.rename(os.path.join(state, 'starting-'+str(pid)), os.path.join(state, 'started-'+str(pid)))
with open(os.path.join(state, 'startup-mode')) as file: mode = file.read()
with open(os.path.join(state, 'startup-delay')) as file: time.sleep(float(file.read()))
if mode == 'stall': time.sleep(60)
if mode == 'eof': sys.exit(0)
if mode == 'bad':
    sys.stdout.buffer.write(b'WRONGABI'); sys.stdout.buffer.flush(); time.sleep(60)
if mode == 'partial':
    sys.stdout.buffer.write(b'ZPW1'); sys.stdout.buffer.flush(); time.sleep(60)
def exact(n):
    data = bytearray()
    while len(data) < n:
        part = sys.stdin.buffer.read(n-len(data))
        if not part: sys.exit(0)
        data.extend(part)
    return data
def plant_orphan():
    with open(os.path.join(upload_dir, 'phpORPHAN-' + str(pid)), 'wb') as f:
        f.write(b'orphaned-upload-bytes')
    nested = os.path.join(upload_dir, 'nested')
    os.makedirs(nested, mode=0o700, exist_ok=True)
    with open(os.path.join(nested, 'child'), 'wb') as f:
        f.write(b'nested')
    sentinel = os.path.join(state, 'outside-sentinel')
    link = os.path.join(upload_dir, 'escape-link')
    if os.path.exists(sentinel) and not os.path.lexists(link):
        os.symlink(sentinel, link)
sys.stdout.buffer.write(b'ZPW3RDY\x00' if spooled else b'ZPW1RDY\x00'); sys.stdout.buffer.flush()
with open(os.path.join(state, 'ready-'+str(pid)), 'w') as marker: marker.write('ready')
count = 0
while True:
    frame = exact(16)
    ml, bl = struct.unpack('!II', frame[8:])
    meta = exact(ml)
    body = exact(bl)
    fields = []
    for _ in range(13):
        size = struct.unpack('!I', meta[:4])[0]
        fields.append(bytes(meta[4:4+size]))
        del meta[:4+size]
    count += 1
    with open(os.path.join(state, 'requests-'+str(pid)), 'w') as marker: marker.write(str(count))
    if fields[1] == b'/upload-orphan':
        plant_orphan()
    if fields[1] == b'/upload-crash':
        plant_orphan()
        os._exit(9)
    if fields[1] == b'/upload-stall':
        plant_orphan()
        with open(os.path.join(sys.argv[4], 'executing'), 'w') as marker: marker.write(str(os.getpid()))
        time.sleep(60)
    if fields[1].endswith(b'/stall'):
        with open(os.path.join(sys.argv[4], 'executing'), 'w') as marker: marker.write(str(os.getpid()))
        time.sleep(60)
    if fields[1] == b'/crash': os._exit(9)
    if fields[1] == b'/huge':
        sys.stdout.buffer.write(magic+b'\x02\x00\x00\xc8' + struct.pack('!II', 0, 0xffffffff))
        sys.stdout.buffer.flush()
        continue
    headers = b'Content-Type: text/plain\r\n\r\n'
    payload = (str(os.getpid()) + ':' + str(count)).encode()
    if fields[1] == b'/large': payload = b'x' * 1048576
    if fields[1] == b'/headbad': payload = b'bad'
    if fields[1] == b'/lengthbad': headers = b'Content-Length: 1\r\n\r\n'
    sys.stdout.buffer.write(magic+b'\x02\x00\x00\xc8' + struct.pack('!II', len(headers), len(payload)) + headers + payload)
    if spooled and fields[1] != b'/missing-complete':
        sys.stdout.buffer.write(b'WRONGEND' if fields[1] == b'/bad-complete' else b'ZPW3END\x00')
    sys.stdout.buffer.flush()
"#;

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    stop: CancellationToken,
    task: Option<JoinHandle<io::Result<()>>>,
}
impl Fixture {
    async fn start(max_requests: usize) -> io::Result<Self> {
        Self::start_with_timeout(max_requests, Duration::from_millis(500)).await
    }
    async fn start_with_timeout(
        max_requests: usize,
        execution_timeout: Duration,
    ) -> io::Result<Self> {
        Self::start_options(max_requests, execution_timeout, false, "ready", "0").await
    }
    async fn start_options(
        max_requests: usize,
        execution_timeout: Duration,
        warm_spare: bool,
        mode: &str,
        delay: &str,
    ) -> io::Result<Self> {
        Self::start_entrypoints(
            max_requests,
            execution_timeout,
            warm_spare,
            mode,
            delay,
            vec![],
        )
        .await
    }
    async fn start_entrypoints(
        max_requests: usize,
        execution_timeout: Duration,
        warm_spare: bool,
        mode: &str,
        delay: &str,
        entrypoints: Vec<EntryPoint>,
    ) -> io::Result<Self> {
        Self::start_transfer_options(
            max_requests,
            execution_timeout,
            warm_spare,
            mode,
            delay,
            entrypoints,
            false,
        )
        .await
    }
    async fn start_transfer_options(
        max_requests: usize,
        execution_timeout: Duration,
        warm_spare: bool,
        mode: &str,
        delay: &str,
        entrypoints: Vec<EntryPoint>,
        spooled: bool,
    ) -> io::Result<Self> {
        let root = PathBuf::from(format!(
            "/tmp/zubio-phpd-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        std::fs::write(root.join("startup-mode"), mode)?;
        std::fs::write(root.join("startup-delay"), delay)?;
        let worker = root.join("worker.py");
        std::fs::write(&worker, FAKE)?;
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700))?;
        std::fs::write(root.join("index.php"), "<?php echo 'fixture';")?;
        for entry in &entrypoints {
            let path = root.join(&entry.script);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, "<?php echo 'mapped';")?;
        }
        let workers = 1 + entrypoints.iter().map(|entry| entry.workers).sum::<usize>();
        let socket = root.join("php.sock");
        let stop = CancellationToken::new();
        let config = Config {
            socket: socket.clone(),
            state_directory: None,
            create_state_directory: false,
            transfers: spooled.then(|| TransferConfig {
                directory: root.clone(),
                maximum: 2 * 1024 * 1024,
                bytes: 8 * 1024 * 1024,
                files: 8,
            }),
            frontend_uid: None,
            worker,
            extensions: vec![],
            document_root: root.clone(),
            script: "index.php".into(),
            script_name: "/index.php".into(),
            path_info: false,
            entrypoints,
            workers,
            warm_spare,
            clients: workers.max(4),
            admission_timeout: Duration::from_millis(300),
            execution_timeout,
            delivery_timeout: Duration::from_millis(300),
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
                return Err(io::Error::other("fixture startup failed"));
            }
            sleep(Duration::from_millis(5)).await;
        }
        Err(io::Error::other("fixture socket deadline"))
    }
    async fn connect(&self, target: &str) -> io::Result<UnixStream> {
        let mut socket = UnixStream::connect(&self.socket).await?;
        Request {
            method: "GET".into(),
            target: target.into(),
            content_type: String::new(),
            cookie: String::new(),
            host: "example.test".into(),
            context: context(),
            body: vec![],
        }
        .write(&mut socket)
        .await?;
        zubio_phpd::protocol::commit(&mut socket).await?;
        Ok(socket)
    }
    async fn request(&self, target: &str) -> io::Result<Response> {
        let mut socket = self.connect(target).await?;
        timeout(Duration::from_secs(3), Response::read(&mut socket)).await?
    }
    async fn finish(mut self) -> io::Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            timeout(Duration::from_secs(3), task).await???;
        }
        Ok(())
    }
}

fn marked_pids(fixture: &Fixture, prefix: &str) -> io::Result<Vec<u32>> {
    std::fs::read_dir(&fixture.root)?
        .filter_map(|entry| match entry {
            Ok(entry) => entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix(prefix))
                .map(|pid| pid.parse::<u32>().map_err(io::Error::other)),
            Err(error) => Some(Err(error)),
        })
        .collect()
}

async fn ready_pids(fixture: &Fixture, count: usize) -> io::Result<Vec<u32>> {
    timeout(Duration::from_secs(3), async {
        loop {
            let pids = marked_pids(fixture, "ready-")?;
            if pids.len() >= count {
                return Ok(pids);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?
}

fn assert_reaped(pids: &[u32]) {
    for pid in pids {
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "unreaped fixture process {pid}"
        );
    }
}

#[tokio::test]
async fn spooled_worker_completion_is_required_and_failures_reap_before_recovery() -> io::Result<()>
{
    use tokio::io::AsyncReadExt;
    use zubio_php_protocol::transfer::{self, RequestHead, ResponseHead};
    let fixture = Fixture::start_transfer_options(
        100,
        Duration::from_millis(500),
        false,
        "ready",
        "0",
        vec![],
        true,
    )
    .await?;
    for (target, expected) in [
        ("/ok", 200),
        ("/bad-complete", 502),
        ("/ok", 200),
        ("/missing-complete", 504),
        ("/ok", 200),
        ("/huge", 502),
        ("/ok", 200),
    ] {
        let mut socket = UnixStream::connect(&fixture.socket).await?;
        RequestHead {
            request: Request {
                method: "GET".into(),
                target: target.into(),
                content_type: String::new(),
                cookie: String::new(),
                host: "example.test".into(),
                context: context(),
                body: vec![],
            },
            length: 0,
        }
        .write(&mut socket, 2 * 1024 * 1024)
        .await?;
        transfer::commit(&mut socket).await?;
        let response = timeout(
            Duration::from_secs(2),
            ResponseHead::read(&mut socket, 2 * 1024 * 1024, "GET"),
        )
        .await??;
        assert_eq!(response.response.status, expected, "{target}");
        let mut body = vec![0; response.length as usize];
        socket.read_exact(&mut body).await?;
        if expected != 200 {
            assert_reaped(&marked_pids(&fixture, "started-")?);
            sleep(Duration::from_millis(300)).await;
        }
    }
    let pids = marked_pids(&fixture, "started-")?;
    fixture.finish().await?;
    assert_reaped(&pids);
    Ok(())
}

#[tokio::test]
async fn warm_spare_is_unexecuted_until_retirement_and_never_adds_a_slot() -> io::Result<()> {
    let fixture = Fixture::start_options(2, Duration::from_secs(2), true, "ready", "0.3").await?;
    let standby = ready_pids(&fixture, 1).await?[0];
    assert!(!fixture.root.join(format!("requests-{standby}")).exists());
    let mut partial = UnixStream::connect(&fixture.socket).await?;
    partial.write_all(b"ZPH2\x01").await?;
    sleep(Duration::from_millis(20)).await;
    assert_eq!(marked_pids(&fixture, "started-")?.len(), 1);
    drop(partial);
    let a = String::from_utf8(fixture.request("/ok").await?.body).map_err(io::Error::other)?;
    let b = String::from_utf8(fixture.request("/ok").await?.body).map_err(io::Error::other)?;
    let active: u32 = a
        .split(':')
        .next()
        .ok_or_else(|| io::Error::other("missing PID"))?
        .parse()
        .map_err(io::Error::other)?;
    assert!(a.ends_with(":1") && b.ends_with(":2"));
    assert_ne!(active, standby);
    assert_reaped(&[active]);
    // This exact PID acknowledged startup before the first application request.
    let c = fixture.request("/ok").await?;
    assert_eq!(c.body, format!("{standby}:1").as_bytes());
    let mut stalled = fixture.connect("/stall").await?;
    for _ in 0..100 {
        if fixture.root.join("executing").exists() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(fixture.root.join("executing").exists());
    assert_eq!(fixture.request("/ok").await?.status, 503);
    zubio_phpd::protocol::cancel(&mut stalled).await?;
    assert_eq!(Response::read(&mut stalled).await?.status, 499);
    // Client cancellation must reap the poisoned worker without locking out the pool
    // via crash-loop backoff (so remote disconnects cannot DoS workers).
    let recovered = fixture.request("/ok").await?;
    assert_eq!(recovered.status, 200);
    // An actual worker crash still enforces restart backoff even when a spare exists.
    assert_eq!(fixture.request("/crash").await?.status, 502);
    assert_eq!(fixture.request("/ok").await?.status, 502);
    let pids = marked_pids(&fixture, "started-")?;
    for pid in &pids {
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join(format!("started-{pid}")))?)?;
        assert!(record["live"].as_u64().is_some_and(|count| count <= 2));
    }
    fixture.finish().await?;
    assert_reaped(&pids);
    Ok(())
}

#[tokio::test]
async fn bad_missing_and_stalled_readiness_never_receive_application_bytes() -> io::Result<()> {
    for (mode, status) in [("bad", 502), ("eof", 502), ("stall", 504), ("partial", 504)] {
        let fixture =
            Fixture::start_options(100, Duration::from_millis(150), false, mode, "0").await?;
        assert_eq!(fixture.request("/ok").await?.status, status, "{mode}");
        let pids = marked_pids(&fixture, "started-")?;
        assert_eq!(pids.len(), 1);
        assert!(marked_pids(&fixture, "requests-")?.is_empty());
        assert_reaped(&pids);
        fixture.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn spare_startup_failure_backs_off_and_shutdown_reaps_initialization() -> io::Result<()> {
    let fixture = Fixture::start_options(100, Duration::from_secs(5), true, "bad", "0").await?;
    timeout(Duration::from_secs(3), async {
        while marked_pids(&fixture, "started-")?.len() < 3 {
            sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    let mut times = Vec::new();
    for pid in marked_pids(&fixture, "started-")? {
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join(format!("started-{pid}")))?)?;
        times.push(
            record["time"]
                .as_f64()
                .ok_or_else(|| io::Error::other("missing timestamp"))?,
        );
        assert_eq!(record["live"], 1);
    }
    times.sort_by(f64::total_cmp);
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] >= 0.25);
    }
    std::fs::write(fixture.root.join("startup-mode"), "stall")?;
    let existing = marked_pids(&fixture, "started-")?.len();
    timeout(Duration::from_secs(3), async {
        while marked_pids(&fixture, "started-")?.len() <= existing {
            sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    let pids = marked_pids(&fixture, "started-")?;
    fixture.finish().await?;
    assert_reaped(&pids);
    Ok(())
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

#[tokio::test]
async fn workers_are_reused_then_recycled() -> io::Result<()> {
    let fixture = Fixture::start(2).await?;
    let a = fixture.request("/ok").await?;
    let b = fixture.request("/ok").await?;
    let c = fixture.request("/ok").await?;
    assert_eq!(a.status, 200);
    assert_eq!(b.status, 200);
    assert_eq!(c.status, 200);
    let a = String::from_utf8(a.body).map_err(io::Error::other)?;
    let b = String::from_utf8(b.body).map_err(io::Error::other)?;
    let c = String::from_utf8(c.body).map_err(io::Error::other)?;
    assert_eq!(a.split(':').next(), b.split(':').next());
    assert!(a.ends_with(":1"));
    assert!(b.ends_with(":2"));
    assert_ne!(a.split(':').next(), c.split(':').next());
    fixture.finish().await
}

#[tokio::test]
async fn timeout_crash_and_bad_framing_release_worker_and_recover() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    for (target, status) in [
        ("/stall", 504),
        ("/crash", 502),
        ("/huge", 502),
        ("/lengthbad", 502),
    ] {
        assert_eq!(fixture.request(target).await?.status, status, "{target}");
        sleep(Duration::from_millis(300)).await;
        assert_eq!(fixture.request("/ok").await?.status, 200);
    }
    fixture.finish().await
}

#[tokio::test]
async fn busy_worker_rejects_excess_and_shutdown_kills_active_process() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let stalled = fixture.connect("/stall").await?;
    sleep(Duration::from_millis(60)).await;
    assert_eq!(fixture.request("/ok").await?.status, 503);
    fixture.finish().await?;
    drop(stalled);
    Ok(())
}

#[tokio::test]
async fn partial_upload_and_trailing_bytes_never_take_php_slot() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let mut partial = UnixStream::connect(&fixture.socket).await?;
    partial.write_all(b"ZPH2\x01").await?;
    assert_eq!(fixture.request("/ok").await?.status, 200);
    sleep(Duration::from_millis(350)).await;
    assert_eq!(Response::read(&mut partial).await?.status, 400);
    let mut extra = UnixStream::connect(&fixture.socket).await?;
    Request {
        method: "GET".into(),
        target: "/crash".into(),
        content_type: String::new(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: vec![],
    }
    .write(&mut extra)
    .await?;
    extra.write_all(b"unexpected").await?;
    extra.shutdown().await?;
    assert_eq!(Response::read(&mut extra).await?.status, 400);
    assert_eq!(fixture.request("/ok").await?.status, 200);
    fixture.finish().await
}

#[tokio::test]
async fn slow_response_reader_releases_php_worker() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let slow = fixture.connect("/large").await?;
    sleep(Duration::from_millis(100)).await;
    let response = fixture.request("/ok").await?;
    assert_eq!(response.status, 200);
    assert!(String::from_utf8_lossy(&response.body).ends_with(":2"));
    drop(slow);
    fixture.finish().await
}

#[tokio::test]
async fn requests_during_restart_backoff_do_not_postpone_recovery() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    assert_eq!(fixture.request("/crash").await?.status, 502);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let response = fixture.request("/ok").await?;
        if response.status == 200 {
            break;
        }
        assert_eq!(response.status, 502);
        assert!(
            Instant::now() < deadline,
            "requests kept extending restart backoff"
        );
        sleep(Duration::from_millis(30)).await;
    }
    fixture.finish().await
}

#[tokio::test]
async fn mapped_slots_remain_bounded_and_default_spare_never_executes_another_script()
-> io::Result<()> {
    let entries = vec![
        EntryPoint::parse("/remote.php=remote.php", true).map_err(io::Error::other)?,
        EntryPoint::parse("/status.php=status.php", false).map_err(io::Error::other)?,
    ];
    let fixture =
        Fixture::start_entrypoints(2, Duration::from_secs(3), true, "ready", "0", entries).await?;
    let stalled = fixture.connect("/remote.php/stall").await?;
    let deadline = Instant::now() + Duration::from_secs(1);
    while !fixture.root.join("executing").exists() {
        assert!(Instant::now() < deadline);
        sleep(Duration::from_millis(5)).await;
    }
    let busy_pid: u32 = std::fs::read_to_string(fixture.root.join("executing"))?
        .parse()
        .map_err(io::Error::other)?;
    assert_eq!(fixture.request("/remote.php/dav").await?.status, 503);
    assert_eq!(fixture.request("/unlisted.php").await?.status, 400);
    assert_eq!(fixture.request("/status.php").await?.status, 200);
    assert_eq!(fixture.request("/ok").await?.status, 200);
    assert_eq!(fixture.request("/ok").await?.status, 200);
    drop(stalled);
    let deadline = Instant::now() + Duration::from_secs(1);
    while std::path::Path::new(&format!("/proc/{busy_pid}")).exists() {
        assert!(Instant::now() < deadline);
        sleep(Duration::from_millis(5)).await;
    }
    sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.request("/remote.php/dav").await?.status, 200);
    // Recycle the mapped process. A default-script warm spare must not replace it.
    assert_eq!(fixture.request("/remote.php/dav").await?.status, 200);
    let response = fixture.request("/remote.php/dav").await?;
    assert_eq!(response.status, 200);
    let pid = std::str::from_utf8(&response.body)
        .map_err(io::Error::other)?
        .split(':')
        .next()
        .ok_or_else(|| io::Error::other("missing fixture PID"))?;
    let marker: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.root.join(format!("started-{pid}")))?)
            .map_err(io::Error::other)?;
    assert_eq!(marker["script"], "remote.php");
    assert_eq!(marker["name"], "/remote.php");
    for entry in std::fs::read_dir(&fixture.root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("started-") {
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(entry.path())?).map_err(io::Error::other)?;
            assert!(
                value["live"].as_u64().is_some_and(|n| n <= 4),
                "exceeded three slots plus one spare"
            );
        }
    }
    fixture.finish().await
}

#[tokio::test]
async fn startup_refuses_existing_socket_unsafe_parent_and_symlinked_script() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let mut config = Config {
        socket: fixture.socket.clone(),
        state_directory: None,
        create_state_directory: false,
        transfers: None,
        frontend_uid: None,
        worker: fixture.root.join("worker.py"),
        extensions: vec![],
        document_root: fixture.root.clone(),
        script: "index.php".into(),
        script_name: "/index.php".into(),
        path_info: false,
        entrypoints: vec![],
        workers: 1,
        warm_spare: false,
        clients: 4,
        admission_timeout: Duration::from_secs(1),
        execution_timeout: Duration::from_secs(1),
        delivery_timeout: Duration::from_secs(1),
        max_requests: 1,
    };
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert_eq!(fixture.request("/ok").await?.status, 200);
    config.socket = fixture.root.join("other.sock");
    let transfers = TransferConfig {
        directory: fixture.root.clone(),
        maximum: 2 * 1024 * 1024,
        bytes: 8 * 1024 * 1024,
        files: 8,
    };
    let mut bad = transfers.clone();
    bad.bytes -= 1;
    let mut huge = transfers.clone();
    huge.maximum = 64 * 1024 * 1024 + 1;
    let mut files = transfers.clone();
    files.files = 3;
    let mut missing = transfers.clone();
    missing.directory = fixture.root.join("missing-spool");
    for candidate in [bad, huge, files, missing] {
        config.transfers = Some(candidate);
        assert!(run(config.clone(), CancellationToken::new()).await.is_err());
        assert!(
            !config.socket.exists(),
            "invalid transfer policy bound a listener"
        );
    }
    config.transfers = Some(transfers);
    config.warm_spare = true;
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert!(!config.socket.exists());
    config.transfers = None;
    config.warm_spare = false;
    config.path_info = true;
    for public_name in [
        "/remote.php/",
        "//remote.php",
        "/a/../remote.php",
        "/a/./remote.php",
        "/%72emote.php",
        "/remote.php?x=1",
        "/remote.php#fragment",
        "/remote\\path.php",
    ] {
        config.script_name = public_name.into();
        assert!(run(config.clone(), CancellationToken::new()).await.is_err());
        assert!(!config.socket.exists(), "invalid alias bound a listener");
    }
    config.script_name = "/index.php".into();
    config.path_info = false;
    config.workers = 2;
    config.entrypoints =
        vec![EntryPoint::parse("/mapped.php=missing.php", false).map_err(io::Error::other)?];
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert!(!config.socket.exists());
    std::fs::create_dir(fixture.root.join("directory.php"))?;
    config.entrypoints[0].script = "directory.php".into();
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert!(!config.socket.exists());
    std::os::unix::fs::symlink("index.php", fixture.root.join("mapped.php"))?;
    config.entrypoints[0].script = "mapped.php".into();
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert!(!config.socket.exists());
    config.entrypoints.clear();
    config.workers = 1;
    std::fs::set_permissions(&fixture.root, std::fs::Permissions::from_mode(0o755))?;
    assert!(run(config.clone(), CancellationToken::new()).await.is_err());
    assert!(!config.socket.exists());
    std::fs::set_permissions(&fixture.root, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(
        fixture.root.join("index.php"),
        fixture.root.join("original.php"),
    )?;
    std::os::unix::fs::symlink("original.php", fixture.root.join("index.php"))?;
    assert!(run(config, CancellationToken::new()).await.is_err());
    fixture.finish().await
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
async fn extension_paths_reject_untrusted_shapes_before_binding() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let module = fixture.root.join("extension.so");
    std::fs::write(&module, "fixture, never loaded")?;
    std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o666))?;
    let link = fixture.root.join("extension-link.so");
    std::os::unix::fs::symlink(&module, &link)?;
    for extensions in [
        vec!["extension.so".into()],
        vec![module.clone()],
        vec![link],
        vec![fixture.root.clone()],
        vec![module.clone(); 17],
    ] {
        let socket = fixture.root.join("extension-test.sock");
        let config = Config {
            socket: socket.clone(),
            state_directory: None,
            create_state_directory: false,
            transfers: None,
            frontend_uid: None,
            worker: fixture.root.join("worker.py"),
            extensions,
            document_root: fixture.root.clone(),
            script: "index.php".into(),
            script_name: "/index.php".into(),
            path_info: false,
            entrypoints: vec![],
            workers: 1,
            warm_spare: false,
            clients: 1,
            admission_timeout: Duration::from_secs(1),
            execution_timeout: Duration::from_secs(1),
            delivery_timeout: Duration::from_secs(1),
            max_requests: 100,
        };
        assert!(run(config, CancellationToken::new()).await.is_err());
        assert!(!socket.exists());
    }
    fixture.finish().await
}

#[tokio::test]
async fn cancellation_disconnect_half_close_and_unexpected_input_reap_before_deadline()
-> io::Result<()> {
    let fixture = Fixture::start_with_timeout(100, Duration::from_secs(5)).await?;
    for mode in 0..4 {
        let mut socket = fixture.connect("/stall").await?;
        let marker = fixture.root.join("executing");
        let pid: u32 = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(value) = std::fs::read_to_string(&marker) {
                    break value.parse::<u32>().map_err(io::Error::other);
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await??;
        match mode {
            0 => {
                zubio_phpd::protocol::cancel(&mut socket).await?;
                assert_eq!(Response::read(&mut socket).await?.status, 499);
            }
            1 => drop(socket),
            2 => {
                socket.shutdown().await?;
                assert_eq!(Response::read(&mut socket).await?.status, 499);
            }
            _ => {
                socket.write_all(b"unexpected").await?;
                assert_eq!(Response::read(&mut socket).await?.status, 499);
            }
        }
        timeout(Duration::from_secs(1), async {
            while std::path::Path::new(&format!("/proc/{pid}")).exists() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        std::fs::remove_file(marker)?;
        sleep(Duration::from_millis(300)).await;
        assert_eq!(fixture.request("/ok").await?.status, 200);
    }
    fixture.finish().await
}

#[tokio::test]
async fn cumulative_client_deadline_closes_socket_and_reaps_worker() -> io::Result<()> {
    let fixture = Fixture::start_with_timeout(100, Duration::from_secs(5)).await?;
    let request = Request {
        method: "GET".into(),
        target: "/stall".into(),
        content_type: String::new(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: vec![],
    };
    let result = zubio_phpd::client::execute(
        &fixture.socket,
        &request,
        tokio::time::Instant::now() + Duration::from_millis(500),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(
        result
            .err()
            .ok_or_else(|| io::Error::other("unexpected deadline success"))?
            .kind(),
        io::ErrorKind::TimedOut
    );
    let pid: u32 = std::fs::read_to_string(fixture.root.join("executing"))?
        .parse()
        .map_err(io::Error::other)?;
    timeout(Duration::from_secs(1), async {
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.request("/ok").await?.status, 200);
    fixture.finish().await
}

#[tokio::test]
async fn shared_socket_rejects_wrong_kernel_uid_before_parsing_and_keeps_state_private()
-> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let state = fixture.root.join("private-state");
    std::fs::set_permissions(&fixture.root, std::fs::Permissions::from_mode(0o710))?;
    let config = Config {
        socket: fixture.root.join("shared.sock"),
        state_directory: Some(state.clone()),
        create_state_directory: true,
        transfers: None,
        frontend_uid: Some(rustix::process::geteuid().as_raw() + 1),
        worker: fixture.root.join("worker.py"),
        extensions: vec![],
        document_root: fixture.root.clone(),
        script: "index.php".into(),
        script_name: "/index.php".into(),
        path_info: false,
        entrypoints: vec![],
        workers: 1,
        warm_spare: false,
        clients: 1,
        admission_timeout: Duration::from_secs(2),
        execution_timeout: Duration::from_secs(2),
        delivery_timeout: Duration::from_secs(2),
        max_requests: 10,
    };
    let stop = CancellationToken::new();
    let task = tokio::spawn(run(config.clone(), stop.clone()));
    for _ in 0..200 {
        if config.socket.exists() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(config.socket.exists());
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&state)?.mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&config.socket)?.mode() & 0o777, 0o660);
    let mut socket = UnixStream::connect(&config.socket).await?;
    let mut byte = [0];
    use tokio::io::AsyncReadExt;
    match timeout(Duration::from_millis(500), socket.read(&mut byte)).await? {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) => {}
        other => {
            return Err(io::Error::other(format!(
                "unauthorized socket remained admitted: {other:?}"
            )));
        }
    }
    assert!(!state.join("executing").exists());
    stop.cancel();
    task.await??;
    let mut bad = config;
    bad.socket = fixture.root.join("bad.sock");
    bad.state_directory = Some(fixture.root.clone());
    bad.create_state_directory = false;
    assert!(run(bad, CancellationToken::new()).await.is_err());
    fixture.finish().await
}

#[tokio::test]
async fn client_expected_uid_mismatch_does_not_execute_or_reuse_a_request() -> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let first = fixture.request("/ok").await?;
    let request = Request {
        method: "GET".into(),
        target: "/ok".into(),
        content_type: String::new(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: vec![],
    };
    let result = zubio_phpd::client::execute_with_uid(
        &fixture.socket,
        &request,
        tokio::time::Instant::now() + Duration::from_secs(2),
        &CancellationToken::new(),
        rustix::process::geteuid().as_raw() + 1,
    )
    .await;
    assert_eq!(
        result
            .err()
            .ok_or_else(|| io::Error::other("wrong UID unexpectedly accepted"))?
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let second = fixture.request("/ok").await?;
    let a = String::from_utf8(first.body).map_err(io::Error::other)?;
    let b = String::from_utf8(second.body).map_err(io::Error::other)?;
    assert_eq!(a.split(':').next(), b.split(':').next());
    assert!(b.ends_with(":2"));
    fixture.finish().await
}

#[tokio::test]
async fn upload_temp_directories_are_isolated_and_cleaned_across_crashes_kills_and_startup()
-> io::Result<()> {
    let fixture = Fixture::start(100).await?;
    let state = fixture.root.join("isolated-state");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let sentinel = state.join("outside-sentinel");
    std::fs::write(&sentinel, "do-not-delete")?;
    let session = state.join("sess_keep");
    std::fs::write(&session, "session-data")?;
    std::fs::write(state.join("startup-mode"), "ready")?;
    std::fs::write(state.join("startup-delay"), "0")?;
    // Seed stale crash artifacts and a symlink escape inside uploads before startup.
    let uploads = state.join("uploads");
    std::fs::create_dir(&uploads)?;
    std::fs::set_permissions(&uploads, std::fs::Permissions::from_mode(0o700))?;
    let stale_slot = uploads.join("w-999");
    std::fs::create_dir(&stale_slot)?;
    std::fs::write(stale_slot.join("phpSTALE"), "stale")?;
    std::os::unix::fs::symlink(&sentinel, stale_slot.join("escape"))?;

    let socket = fixture.root.join("uploads-test.sock");
    let config = Config {
        socket: socket.clone(),
        state_directory: Some(state.clone()),
        create_state_directory: false,
        transfers: None,
        frontend_uid: None,
        worker: fixture.root.join("worker.py"),
        extensions: vec![],
        document_root: fixture.root.clone(),
        script: "index.php".into(),
        script_name: "/index.php".into(),
        path_info: false,
        entrypoints: vec![],
        workers: 1,
        warm_spare: false,
        clients: 4,
        admission_timeout: Duration::from_secs(1),
        execution_timeout: Duration::from_millis(300),
        delivery_timeout: Duration::from_secs(1),
        max_requests: 100,
    };
    let stop = CancellationToken::new();
    let task = tokio::spawn(run(config.clone(), stop.clone()));
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(socket.exists());
    // Startup swept stale upload slot without following symlink or touching sessions.
    assert!(!stale_slot.exists());
    assert_eq!(std::fs::read_to_string(&sentinel)?, "do-not-delete");
    assert_eq!(std::fs::read_to_string(&session)?, "session-data");

    // A reused worker leaving a file after a multipart request is immediately swept.
    let mut stream = UnixStream::connect(&socket).await?;
    Request {
        method: "POST".into(),
        target: "/upload-orphan".into(),
        content_type: "multipart/form-data; boundary=z".into(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: b"x".to_vec(),
    }
    .write(&mut stream)
    .await?;
    zubio_phpd::protocol::commit(&mut stream).await?;
    let first = timeout(Duration::from_secs(2), Response::read(&mut stream)).await??;
    assert_eq!(first.status, 200);
    let slot_dirs: Vec<PathBuf> = std::fs::read_dir(&uploads)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    assert_eq!(slot_dirs.len(), 1);
    assert_eq!(std::fs::read_dir(&slot_dirs[0])?.count(), 0);
    assert_eq!(std::fs::read_to_string(&sentinel)?, "do-not-delete");
    assert_eq!(std::fs::read_to_string(&session)?, "session-data");

    // Abrupt worker crash removes its orphaned upload files and slot directory.
    let mut stream = UnixStream::connect(&socket).await?;
    Request {
        method: "POST".into(),
        target: "/upload-crash".into(),
        content_type: "multipart/form-data; boundary=z".into(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: b"x".to_vec(),
    }
    .write(&mut stream)
    .await?;
    zubio_phpd::protocol::commit(&mut stream).await?;
    assert_eq!(
        timeout(Duration::from_secs(2), Response::read(&mut stream))
            .await??
            .status,
        502
    );
    assert_eq!(std::fs::read_dir(&uploads)?.count(), 0);
    assert_eq!(std::fs::read_to_string(&sentinel)?, "do-not-delete");
    assert_eq!(std::fs::read_to_string(&session)?, "session-data");

    // Timeout (SIGKILL) also sweeps orphaned upload files and removes the slot directory.
    sleep(Duration::from_millis(300)).await;
    let mut stream = UnixStream::connect(&socket).await?;
    Request {
        method: "POST".into(),
        target: "/upload-stall".into(),
        content_type: "multipart/form-data; boundary=z".into(),
        cookie: String::new(),
        host: "example.test".into(),
        context: context(),
        body: b"x".to_vec(),
    }
    .write(&mut stream)
    .await?;
    zubio_phpd::protocol::commit(&mut stream).await?;
    assert_eq!(
        timeout(Duration::from_secs(2), Response::read(&mut stream))
            .await??
            .status,
        504
    );
    assert_eq!(std::fs::read_dir(&uploads)?.count(), 0);
    assert_eq!(std::fs::read_to_string(&sentinel)?, "do-not-delete");
    assert_eq!(std::fs::read_to_string(&session)?, "session-data");

    stop.cancel();
    task.await??;

    // A symlinked uploads directory inside state_directory must fail startup closed.
    std::fs::remove_dir(&uploads)?;
    std::os::unix::fs::symlink(&fixture.root, &uploads)?;
    let mut bad = config;
    bad.socket = fixture.root.join("uploads-symlink.sock");
    assert!(run(bad.clone(), CancellationToken::new()).await.is_err());
    assert!(!bad.socket.exists());

    fixture.finish().await
}
