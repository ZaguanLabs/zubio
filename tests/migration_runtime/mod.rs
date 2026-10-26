#![forbid(unsafe_code)]

use super::{Result, apache, common, deployment, inspect, nginx, scopes};
use std::{
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}
enum Listener {
    Tcp(TcpListener),
    Unix(std::os::unix::net::UnixListener),
}
impl Listener {
    fn accept(&self) -> io::Result<Box<dyn Stream>> {
        match self {
            Self::Tcp(listener) => {
                let socket = listener.accept()?.0;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                Ok(Box::new(socket))
            }
            Self::Unix(listener) => {
                let socket = listener.accept()?.0;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                Ok(Box::new(socket))
            }
        }
    }
}
struct Backend {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    accepted: Arc<AtomicUsize>,
    apache: String,
    nginx: String,
}
impl Backend {
    fn start(scratch: &common::Scratch, unix: bool) -> Result<Self> {
        let (listener, apache, nginx) = if unix {
            let path = scratch.path().join("backend.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path)?;
            listener.set_nonblocking(true)?;
            (
                Listener::Unix(listener),
                format!("unix:{}|http://BACKEND.test:80/", path.display()),
                format!("http://unix:{}", path.display()),
            )
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let address = listener.local_addr()?;
            (
                Listener::Tcp(listener),
                format!("http://{address}/"),
                format!("http://{address}"),
            )
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut socket = match listener.accept() {
                    Ok(socket) => socket,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                count.fetch_add(1, Ordering::SeqCst);
                let mut head = Vec::new();
                while head.len() < 32768 && !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if !socket.read(&mut byte).is_ok_and(|n| n == 1) {
                        break;
                    }
                    head.extend_from_slice(&byte);
                }
                let head = String::from_utf8_lossy(&head);
                let mut line = head.lines().next().unwrap_or_default().split_whitespace();
                let method = line.next().unwrap_or_default();
                let target = line.next().unwrap_or_default();
                let host = head
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(key, _)| key.eq_ignore_ascii_case("host"))
                            .map(|(_, value)| value.trim())
                    })
                    .unwrap_or_default();
                let body = format!("target={target}\nhost={host}\n");
                let (status, extra) = if target == "/redirect" {
                    (
                        302,
                        "Location: https://public.test/destination?fixture=1\r\n",
                    )
                } else {
                    (200, "")
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nSet-Cookie: one=1; HttpOnly\r\nSet-Cookie: two=2; Secure\r\n{extra}\r\n{}",
                    body.len(),
                    if method == "HEAD" { "" } else { &body }
                );
                let _ = socket.write_all(response.as_bytes());
            }
        });
        Ok(Self {
            stop,
            thread: Some(thread),
            accepted,
            apache,
            nginx,
        })
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Process {
    child: Child,
    log: PathBuf,
}
impl Process {
    fn start(mut command: Command, scratch: &common::Scratch, name: &str) -> Result<Self> {
        let log = scratch.path().join(format!("{name}.stderr"));
        use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
        let stderr = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&log)?;
        command
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(stderr);
        Ok(Self {
            child: command.spawn()?,
            log,
        })
    }
    fn ready(&mut self, address: SocketAddr) -> Result {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self.child.try_wait()?.is_some() {
                return Err(format!(
                    "controlled source fixture exited: {}",
                    fs::read_to_string(&self.log).unwrap_or_default()
                )
                .into());
            }
            if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(30)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("controlled fixture did not become ready".into());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        // All commands explicitly disable forking/daemonization. Never signal a
        // process after try_wait has reaped it and the PID could be reused.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn required(name: &str) -> Result<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .ok_or_else(|| format!("set {name} to a reviewed isolated source-server fixture").into())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_servers_match_generated_tcp_and_unix_root_proxies() -> Result {
    use zubio::{discovery::SourceKind, migration, verify};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    let nginx_binary = required("ZUBIO_TEST_NGINX")?;
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(&scratch, unix)?;
            let baseline_port = TcpListener::bind("127.0.0.1:0")?;
            let baseline = baseline_port.local_addr()?;
            let candidate_port = TcpListener::bind("127.0.0.1:0")?;
            let candidate = candidate_port.local_addr()?;
            let source_text = match kind {
                SourceKind::Apache => apache("")
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &backend.apache),
                SourceKind::Nginx => nginx("")
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880", &backend.nginx),
            };
            let source = inspect(&scratch, kind, &source_text)?;
            let contract = deployment(
                &source,
                scratch.path(),
                &[(scopes(&source)[0], "http://public.test")],
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(source, contract.as_bytes());
            assert!(compiled.report.compatible, "{compiled:?}");
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            let mut source_command;
            match kind {
                SourceKind::Apache => {
                    source_command = Command::new(&httpd);
                    source_command
                        .arg("-X")
                        .arg("-d")
                        .arg(scratch.path())
                        .arg("-f")
                        .arg(scratch.path().join("source/server.conf"));
                    for (module, file) in [
                        ("mpm_event_module", "mod_mpm_event.so"),
                        ("unixd_module", "mod_unixd.so"),
                        ("authz_core_module", "mod_authz_core.so"),
                        ("proxy_module", "mod_proxy.so"),
                        ("proxy_http_module", "mod_proxy_http.so"),
                    ] {
                        source_command.arg("-C").arg(format!(
                            "LoadModule {module} {}",
                            modules.join(file).display()
                        ));
                    }
                    for directive in [
                        "ServerName public.test".to_owned(),
                        format!("PidFile {}/apache.pid", scratch.path().display()),
                        format!("ErrorLog {}/apache.error", scratch.path().display()),
                        format!("DefaultRuntimeDir {}", scratch.path().display()),
                    ] {
                        source_command.arg("-C").arg(directive);
                    }
                }
                SourceKind::Nginx => {
                    // Known harness-only lifecycle/storage destinations. The app
                    // directives being translated remain byte-for-byte original.
                    let mut controls = String::from("http { access_log off;\n");
                    if let Some(path) = std::env::var_os("ZUBIO_TEST_NGINX_PERL5LIB") {
                        let path = PathBuf::from(path).canonicalize()?;
                        let value = path.to_str().ok_or("Perl fixture path must be UTF-8")?;
                        if !value.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')
                        }) {
                            return Err("Perl fixture path needs plain absolute components".into());
                        }
                        controls.push_str(&format!("perl_modules {value};\n"));
                    }
                    for key in [
                        "client_body_temp_path",
                        "proxy_temp_path",
                        "fastcgi_temp_path",
                        "uwsgi_temp_path",
                        "scgi_temp_path",
                    ] {
                        controls.push_str(&format!("{key} {}/{key};\n", scratch.path().display()));
                    }
                    let actual = scratch.write(
                        "nginx-runtime.conf",
                        &source_text.replacen("http {", &controls, 1),
                    )?;
                    source_command = Command::new(&nginx_binary);
                    source_command.env_remove("PERL5OPT");
                    if let Some(path) = std::env::var_os("ZUBIO_TEST_NGINX_PERL5LIB") {
                        source_command.env("PERL5LIB", path);
                    }
                    source_command
                        .arg("-e")
                        .arg(scratch.path().join("nginx.error"));
                    source_command.arg("-p").arg(scratch.path()).arg("-c").arg(actual).arg("-g")
                        .arg(format!("daemon off; master_process off; pid {}/nginx.pid; error_log {}/nginx.error error;", scratch.path().display(), scratch.path().display()));
                }
            }
            drop(baseline_port);
            let mut source_process = Process::start(source_command, &scratch, "source")?;
            source_process.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.toml"));
            drop(candidate_port);
            let mut native = Process::start(command, &scratch, "candidate")?;
            native.ready(candidate)?;
            let mut manifest = String::from(
                "schema_version = 1\nrequest_timeout_ms = 2000\nrun_timeout_ms = 10000\n",
            );
            for (index, (method, path, status)) in [
                ("GET", "/asset?fixture=1", 200),
                ("GET", "/%61pi/../resource?x=%2f", 200),
                ("HEAD", "/asset", 200),
                ("GET", "/redirect", 302),
                ("GET", "/reserved/%3f/%23/%25?x=%26", 200),
                ("GET", "/punct/[square]/a;z:~!$&'()+,=@?q=1", 200),
                ("GET", "/p/%3B/%3A/%40/%2B/%26/%3D", 200),
                ("GET", "/p//duplicate///separators/", 200),
                ("GET", "/percent/%252f/%253F/utf8/%c3%a9", 200),
            ]
            .iter()
            .enumerate()
            {
                manifest.push_str(&format!("[[cases]]\nid = 'case-{index}'\nauthority = 'public.test'\nmethod = {method:?}\npath = {path:?}\nexpected_status = {status}\n"));
            }
            let cases = scratch.write("cases.toml", &manifest)?;
            let report = verify::run(verify::Options {
                baseline: format!("http://{baseline}"),
                candidate: format!("http://{candidate}"),
                cases,
                ca_file: None,
            })?;
            assert!(report.passed, "{kind:?} unix={unix}: {report:?}");
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                18,
                "one backend exchange per endpoint/case; no reuse/replay"
            );
            let cases = scratch.write("differences.toml", "schema_version = 1\n[[cases]]\nid = 'strict-hidden-policy'\nauthority = 'public.test'\nmethod = 'GET'\npath = '/%2eenv'\nexpected_status = 200\n")?;
            let report = verify::run(verify::Options {
                baseline: format!("http://{baseline}"),
                candidate: format!("http://{candidate}"),
                cases,
                ca_file: None,
            })?;
            assert!(!report.passed);
            assert_eq!(
                report.cases[0]
                    .baseline
                    .as_ref()
                    .ok_or("baseline missing")?
                    .status,
                200
            );
            assert_eq!(
                report.cases[0]
                    .candidate
                    .as_ref()
                    .ok_or("candidate missing")?
                    .status,
                403
            );
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                19,
                "strict candidate guard prevented the extra backend request"
            );
        }
    }
    Ok(())
}
