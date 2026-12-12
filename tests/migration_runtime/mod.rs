#![forbid(unsafe_code)]

mod access_native;
mod acme_http01_native;
mod aliases_native;
mod body_limits_native;
mod charset_native;
mod client_ip_header_native;
mod derived_identity_native;
mod directory_defaults_native;
mod directory_native;
mod directory_symlink_native;
mod disabled_static_cgi_native;
mod early_redirect_native;
mod encoded_slashes_native;
mod error_responses_native;
mod fixed_host_native;
mod host_redirect_native;
mod http_pool_native;
mod markdown;
mod mime_native;
mod php;
mod php_application_native;
mod php_root_controller_native;
mod protocols_native;
mod proxy_authorization_native;
mod proxy_cgi_native;
mod proxy_content_native;
mod proxy_environment_native;
mod proxy_method_directories_native;
mod proxy_php_handlers_native;
mod proxy_representation_native;
mod proxy_translation_native;
mod read_only_native;
mod request_headers_native;
mod retired_packages_native;
mod retired_static_php_native;
mod retired_static_phtml_native;
mod reverse_alias_native;
mod root_denial_native;
mod shadowed_proxy_native;
mod shadowed_redirect_native;
mod site_charset_native;
mod sni_native;
mod ssi_metadata_native;
mod static_content_native;
mod static_mime_tokens_native;
mod static_mount_native;
mod static_protected_directories_native;
mod static_redirect;
mod static_transport_native;
mod static_unparsed_ssi_native;
mod static_url_local_native;
mod tls_lifecycle_native;
mod url_local_native;
mod web_admin_native;

use super::real_fpm::{RealFpm, json_response};
use super::{
    Result, apache, common, deployment, file_deployment, inspect, nginx, nginx_locations,
    php_deployment, php_source, redirect_source, scopes, static_source, tls_material,
};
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

fn address_reservations(launch: &common::ProcessLock) -> io::Result<[TcpListener; 3]> {
    for _ in 0..128 {
        let first = common::reserve_listener("127.0.0.1:0", launch)?;
        let port = first.local_addr()?.port();
        let second = match common::reserve_listener(&format!("127.0.0.2:{port}"), launch) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        };
        let third = match common::reserve_listener(&format!("127.0.0.3:{port}"), launch) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        };
        return Ok([first, second, third]);
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no fixture port available on all three loopback addresses",
    ))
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
                if target == "/http-pool-timeout" {
                    thread::sleep(Duration::from_secs(2));
                }
                let mut body = if target.starts_with("/representation/") {
                    proxy_representation_native::BODY.to_owned()
                } else if target.starts_with("/mime/") {
                    "mime fixture\n".to_owned()
                } else {
                    format!("target={target}\nhost={host}\n")
                };
                let identity_headers = if target == "/client-ip-header" {
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                            .unwrap_or_default()
                    };
                    format!(
                        "X-Echo-Client-IP: {}\r\nX-Echo-Client-Underscore: {}\r\nX-Echo-Proto: {}\r\nX-Echo-Port: {}\r\n",
                        field("x-fixture-client-ip"),
                        usize::from(!field("x_fixture_client_ip").is_empty()),
                        field("x-forwarded-proto"),
                        field("x-forwarded-port")
                    )
                } else if target == "/fixed-host" {
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                            .unwrap_or_default()
                    };
                    format!(
                        "X-Echo-Host: {}\r\nX-Echo-Forwarded-Host: {}\r\nX-Echo-Proto: {}\r\nX-Echo-Port: {}\r\nX-Echo-Underscore-Host: {}\r\n",
                        field("host"),
                        field("x-forwarded-host"),
                        field("x-forwarded-proto"),
                        field("x-forwarded-port"),
                        usize::from(!field("x_forwarded_host").is_empty())
                    )
                } else if target == "/derived-identity" {
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                            .unwrap_or_default()
                    };
                    format!(
                        "X-Echo-Client: {}\r\nX-Echo-Public-Host: {}\r\nX-Echo-Proto: {}\r\nX-Echo-Forwarded: {}\r\nX-Echo-Underscore: {}\r\n",
                        field("x-forwarded-for"),
                        field("x-forwarded-host"),
                        field("x-forwarded-proto"),
                        field("forwarded"),
                        usize::from(!field("x_forwarded_host").is_empty())
                    )
                } else if target == "/forwarding-identity" {
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                            .unwrap_or_default()
                    };
                    format!(
                        "X-Echo-Proto: {}\r\nX-Echo-Port: {}\r\n",
                        field("x-forwarded-proto"),
                        field("x-forwarded-port")
                    )
                } else {
                    String::new()
                };
                if target.starts_with("/socket")
                    && head.lines().any(|line| {
                        line.split_once(':').is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("upgrade")
                                && value.trim().eq_ignore_ascii_case("websocket")
                        })
                    })
                {
                    // Fixed RFC 6455 sample key, used only by the owned alias
                    // fixture. A real frame also checks upgraded data delivery.
                    let _ = socket.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nX-Backend-Target: {target}\r\n\r\n").as_bytes());
                    let _ = socket.write_all(b"\x82\x02ok");
                    continue;
                }
                let ssi_probe = head.lines().any(|line| {
                    line.split_once(':').is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("x-ssi-probe") && value.trim() == "1"
                    })
                });
                let (status, extra) = if ssi_probe {
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.trim())
                    };
                    let status = if field("if-none-match") == Some("\"representation-proof\"") {
                        304
                    } else if field("if-match") == Some("\"wrong\"") {
                        412
                    } else if field("range") == Some("bytes=0-9") {
                        body.truncate(10);
                        206
                    } else if target.contains("/error.") {
                        500
                    } else if target.contains("/empty.") {
                        204
                    } else {
                        200
                    };
                    (
                        status,
                        "ETag: \"representation-proof\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nCache-Control: private, max-age=0\r\n",
                    )
                } else if let Some(status) = target
                    .strip_prefix("/headers/")
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    (
                        status,
                        "X-Policy: backend-one\r\nX-Policy: backend-two\r\nX-Unset: backend\r\nCache-Control: public\r\n",
                    )
                } else if target == "/redirect" {
                    (
                        302,
                        "Location: https://public.test/destination?fixture=1\r\n",
                    )
                } else if target == "/mime/error.txt" {
                    (404, "")
                } else if target == "/mime/empty.txt" {
                    (204, "")
                } else if target == "/mime/notmodified.txt" {
                    (304, "")
                } else if target.starts_with("/representation/") {
                    (
                        if target == "/representation/notmodified.shtml" {
                            304
                        } else if target == "/representation/empty.shtml" {
                            204
                        } else {
                            200
                        },
                        "ETag: \"representation-proof\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                    )
                } else {
                    (200, "")
                };
                let length = if status == 204 {
                    String::new()
                } else {
                    format!("Content-Length: {}\r\n", body.len())
                };
                let content_type = match target {
                    _ if target.starts_with("/representation/untyped") => "",
                    _ if target.starts_with("/representation/") => "Content-Type: text/html\r\n",
                    "/mime/explicit.txt" => "Content-Type: application/json\r\n",
                    _ if target.starts_with("/mime/") => "",
                    _ if target.starts_with("/untyped.") => "",
                    "/charset/html" => "Content-Type: text/html\r\n",
                    "/charset/known" => "Content-Type: text/html; charset=iso-8859-1\r\n",
                    "/charset/json" => "Content-Type: application/json\r\n",
                    "/charset/param" => "Content-Type: text/plain; format=flowed\r\n",
                    "/charset/quoted" => "Content-Type: text/plain; note=charset=other\r\n",
                    "/charset/substring" => "Content-Type: application/x-test; note=text/html\r\n",
                    _ => "Content-Type: text/plain\r\n",
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\n{content_type}{length}Connection: close\r\nSet-Cookie: one=1; HttpOnly\r\nSet-Cookie: two=2; Secure\r\n{extra}{identity_headers}{}\r\n{}",
                    if ssi_probe && status == 206 {
                        format!(
                            "Content-Range: bytes 0-9/{}\r\n",
                            proxy_representation_native::BODY.len()
                        )
                    } else {
                        String::new()
                    },
                    if method == "HEAD" || matches!(status, 204 | 304) {
                        ""
                    } else {
                        &body
                    }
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
    native_control: Option<PathBuf>,
}
impl Process {
    fn start(
        mut command: Command,
        scratch: &common::Scratch,
        name: &str,
        _launch: &common::ProcessLock,
    ) -> Result<Self> {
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
        let native_control = if std::path::Path::new(command.get_program()).file_name()
            == Some(std::ffi::OsStr::new("zubio"))
        {
            let arguments: Vec<_> = command.get_args().collect();
            let config = arguments
                .windows(2)
                .find(|pair| pair[0] == "--config")
                .map(|pair| std::path::Path::new(pair[1]))
                .ok_or("native fixture requires --config")?;
            Some(
                zubio::config::load(config)
                    .map_err(|e| format!("native fixture configuration: {e:?}"))?
                    .runtime()
                    .directory
                    .join("control.sock"),
            )
        } else {
            None
        };
        Ok(Self {
            child: command.spawn()?,
            log,
            native_control,
        })
    }
    fn failure(&mut self, context: &str, error: impl std::fmt::Display) -> String {
        let state = self.child.try_wait();
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        format!(
            "{context}: {error}; fixture process={state:?}; log={}",
            &log[..log.floor_char_boundary(log.len().min(16384))]
        )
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
            let ready = if let Some(control) = &self.native_control {
                private_fixture_ready(control).unwrap_or(false)
            } else {
                std::net::TcpStream::connect_timeout(&address, Duration::from_millis(30)).is_ok()
            };
            if ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "controlled fixture did not become ready: {}",
                    fs::read_to_string(&self.log).unwrap_or_default()
                )
                .into());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}
// A TCP listener can belong to a reservation inherited briefly by a sibling
// between fork and exec. It also opens before worker startup finishes. Native
// readiness must come from this fixture's private serving generation instead.
fn private_fixture_ready(control: &std::path::Path) -> io::Result<bool> {
    let mut socket = std::os::unix::net::UnixStream::connect(control)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    socket.set_write_timeout(Some(Duration::from_millis(100)))?;
    socket.write_all(b"status\n")?;
    let mut response = Vec::new();
    socket.take(65537).read_to_end(&mut response)?;
    if response.len() > 65536 {
        return Ok(false);
    }
    let status: serde_json::Value = serde_json::from_slice(&response)?;
    Ok(status["ready"] == true && status["worker_failed"] == false)
}

#[test]
fn native_fixture_waits_for_private_readiness_even_when_tcp_is_already_listening() -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let listener = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = listener.local_addr()?;
    let control = s.path().join("private.sock");
    let mut command = Command::new("sleep");
    command.arg("10");
    let mut process = Process::start(command, &s, "readiness-stub", &launch)?;
    process.native_control = Some(control.clone());
    drop(launch);
    let (send, receive) = std::sync::mpsc::channel();
    let waiter = thread::spawn(move || {
        let result = process.ready(address).map_err(|e| e.to_string());
        let _ = send.send(result);
    });
    assert!(
        matches!(
            receive.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "a listening TCP socket is not native readiness"
    );
    let server = std::os::unix::net::UnixListener::bind(control)?;
    let (mut client, _) = server.accept()?;
    client.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut command = [0; 7];
    client.read_exact(&mut command)?;
    assert_eq!(&command, b"status\n");
    client.write_all(b"{\"ready\":true,\"worker_failed\":false}")?;
    drop(client);
    receive
        .recv_timeout(Duration::from_secs(2))?
        .map_err(io::Error::other)?;
    waiter
        .join()
        .map_err(|_| "fixture readiness thread panicked")?;
    Ok(())
}

impl Drop for Process {
    fn drop(&mut self) {
        if std::env::var_os("ZUBIO_TEST_PROCESS_DIAGNOSTICS").is_some() {
            eprintln!("{}", self.failure("fixture cleanup", "enabled diagnostics"));
        }
        // Fixtures that enable helpers must stop their private process group
        // before this drop. Never signal a reaped child whose PID could be reused.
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

fn request_from(address: SocketAddr, peer: std::net::IpAddr, request: &[u8]) -> Result<String> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        None,
    )?;
    socket.bind(&SocketAddr::new(peer, 0).into())?;
    socket.connect_timeout(&address.into(), Duration::from_secs(2))?;
    let mut socket: std::net::TcpStream = socket.into();
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    socket.write_all(request)?;
    let mut response = String::new();
    socket.read_to_string(&mut response)?;
    Ok(response)
}

fn source_request(address: SocketAddr, path: &str, authenticated: bool) -> Result<String> {
    let credentials = if authenticated {
        "Authorization: Basic Zml4dHVyZTpmaXh0dXJlLXBhc3N3b3Jk\r\n"
    } else {
        ""
    };
    request_from(address, "127.0.0.2".parse()?, format!("GET {path} HTTP/1.1\r\nHost: ALIAS.test:80\r\nX-Forwarded-For: 127.0.0.3\r\nX_Forwarded_For: 127.0.0.3\r\nX-Forwarded-Host: hostile.test\r\nConnection: close\r\n{credentials}\r\n").as_bytes())
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and module directory"]
fn real_apache_fallback_retains_files_auth_and_original_client_access() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    let scratch = common::Scratch::new()?;
    let launch = common::process_lock();
    let document = scratch.path().join("documents");
    for path in [
        "dav/.gitignore",
        "dav/settings.conf",
        "dav/secret.key",
        "dav/archive.bak",
        "config.php",
        "only-client",
        "denied-client",
        "authenticated/file.txt",
    ] {
        scratch.write(
            &format!("documents/{path}"),
            &format!("fixture contents: {path}\n"),
        )?;
    }
    let hash = Command::new("openssl")
        .args(["passwd", "-apr1", "-salt", "zubio13", "fixture-password"])
        .output()?;
    if !hash.status.success() {
        return Err("fixture password hash generation failed".into());
    }
    let password_file = scratch.write(
        "fixture-passwords",
        &format!("fixture:{}\n", String::from_utf8(hash.stdout)?.trim()),
    )?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600))?;
    let baseline_reservation = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = baseline_reservation.local_addr()?;
    let candidate_reservation = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = candidate_reservation.local_addr()?;
    let text = format!(
        "Listen {baseline}\n<VirtualHost {baseline}>\nServerName http://public.test:80\nServerAlias alias.test\nDocumentRoot {document:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1\nHeader always set X-Fixture-Policy retained\n<Directory {document:?}>\nAllowOverride None\nRequire all granted\n</Directory>\n<Files config.php>\nRequire all denied\n</Files>\n<Location /only-client>\nRequire ip 127.0.0.2\n</Location>\n<Location /denied-client>\nRequire ip 127.0.0.3\n</Location>\n<Location /authenticated>\nAuthType Basic\nAuthName fixture\nAuthBasicProvider file\nAuthUserFile {password_file:?}\nRequire valid-user\n</Location>\n</VirtualHost>\n"
    );
    let text = format!(
        "LoadModule headers_module {:?}\n<IfModule mod_headers.c>\n{text}</IfModule>\n<IfModule !mod_headers.c>\n<VirtualHost {baseline}>\nServerName *.test\n</VirtualHost>\n</IfModule>\n",
        modules.join("mod_headers.so")
    );
    let unresolved = inspect(&scratch, SourceKind::Apache, &text)?;
    let mut command = Command::new(&httpd);
    command
        .arg("-X")
        .arg("-d")
        .arg(scratch.path())
        .arg("-f")
        .arg(scratch.path().join("source/server.conf"));
    for (module, file) in [
        ("mpm_event_module", "mod_mpm_event.so"),
        ("unixd_module", "mod_unixd.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("authz_host_module", "mod_authz_host.so"),
        ("auth_basic_module", "mod_auth_basic.so"),
        ("authn_core_module", "mod_authn_core.so"),
        ("authn_file_module", "mod_authn_file.so"),
        ("authz_user_module", "mod_authz_user.so"),
        ("headers_module", "mod_headers.so"),
        ("remoteip_module", "mod_remoteip.so"),
    ] {
        command.arg("-C").arg(format!(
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
        command.arg("-C").arg(directive);
    }
    // Ask only the owned fixture configuration for its module list. No source
    // server or DSO is ever executed by Zubio's inspector itself.
    let observation = Command::new(&httpd)
        .args(command.get_args())
        .arg("-M")
        .output()?;
    assert!(observation.status.success());
    assert!(observation.stdout.len() <= 65_536);
    assert!(
        std::str::from_utf8(&observation.stdout)?
            .lines()
            .any(|line| line.trim() == "headers_module (shared)")
    );
    use sha2::{Digest, Sha256};
    let hash = |bytes: &[u8]| {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let spec = scratch.write("alias-spec.json", &serde_json::to_string(&serde_json::json!({
        "schema_version":1, "source_sha256":unresolved.source_sha256,
        "httpd":httpd, "source_name":"mod_headers.c", "symbol":"headers_module",
        "load_path":modules.join("mod_headers.so"), "module":modules.join("mod_headers.so"),
        "base_modules":[{"symbol":"mpm_event_module", "module":modules.join("mod_mpm_event.so")}],
    }))?)?;
    let alias_output = scratch.path().join("alias-proof");
    let probe = Command::new("python3")
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("scripts/probe_apache_module_alias.py"),
        )
        .arg("--spec")
        .arg(spec)
        .arg("--output")
        .arg(&alias_output)
        .output()?;
    assert!(probe.status.success(), "owned alias probe failed");
    let alias: serde_json::Value =
        serde_json::from_slice(&fs::read(alias_output.join("receipt.json"))?)?;
    assert_eq!(
        alias["source_sha256"].as_str(),
        Some(unresolved.source_sha256.as_str())
    );
    assert_eq!(
        alias["alias_fact"]["server_sha256"].as_str(),
        Some(hash(&fs::read(&httpd)?).as_str())
    );
    let evidence = serde_json::to_vec(&serde_json::json!({
        "schema_version":2,"source_sha256":unresolved.source_sha256,
        "server_sha256":hash(&fs::read(&httpd)?),"observation_sha256":hash(&observation.stdout),
        "loaded_modules":["headers_module"],
        "module_aliases":[alias["alias_fact"]],
    }))?;
    let source = zubio_migrate::discovery::inspect_with_modules(
        zubio_migrate::discovery::Options {
            kind: SourceKind::Apache,
            source: scratch.path().join("source/server.conf"),
            root: Some(scratch.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: zubio_migrate::discovery::Budgets::default(),
        },
        &evidence,
    )?;
    assert_eq!(scopes(&source).len(), 1);
    let contract = super::fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        &format!("transport='tcp'\naddress='{baseline}'"),
    )
    .replace("127.0.0.1:19090", &candidate.to_string());
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let output = scratch.path().join("export");
    compiled.write_output(&output)?;
    drop(baseline_reservation);
    let mut apache = Process::start(command, &scratch, "apache-fallback", &launch)?;
    apache.ready(baseline)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command
        .arg("run")
        .arg("--config")
        .arg(output.join("zubio.conf"));
    drop(candidate_reservation);
    let mut zubio = Process::start(command, &scratch, "zubio-fallback", &launch)?;
    drop(launch);
    zubio.ready(candidate)?;
    for (path, authenticated, status) in [
        ("/dav/.gitignore", false, 200),
        ("/dav/settings.conf", false, 200),
        ("/dav/secret.key", false, 200),
        ("/dav/archive.bak", false, 200),
        ("/config.php", false, 403),
        ("/only-client", false, 200),
        ("/denied-client", false, 403),
        ("/authenticated/file.txt", false, 401),
        ("/authenticated/file.txt", true, 200),
        ("/missing", false, 404),
    ] {
        let baseline_response = source_request(baseline, path, authenticated).map_err(|error| {
            format!(
                "baseline {path}: {error}; apache={:?}; {}",
                apache.child.try_wait(),
                fs::read_to_string(scratch.path().join("apache.error")).unwrap_or_default()
            )
        })?;
        let candidate_response =
            source_request(candidate, path, authenticated).map_err(|error| {
                format!(
                    "candidate {path}: {error}; zubio={:?}; {}",
                    zubio.child.try_wait(),
                    fs::read_to_string(&zubio.log).unwrap_or_default()
                )
            })?;
        for response in [&baseline_response, &candidate_response] {
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{path}: {response}"
            );
            let field = |name: &str, value: &str| {
                response
                    .split("\r\n\r\n")
                    .next()
                    .unwrap_or_default()
                    .lines()
                    .any(|line| {
                        line.split_once(':').is_some_and(|(key, actual)| {
                            key.eq_ignore_ascii_case(name) && actual.trim() == value
                        })
                    })
            };
            assert!(
                field("x-fixture-policy", "retained"),
                "{path}: retained header missing"
            );
            if status == 401 {
                assert!(field("www-authenticate", "Basic realm=\"fixture\""));
            }
        }
        assert_eq!(
            baseline_response.split_once("\r\n\r\n").map(|(_, b)| b),
            candidate_response.split_once("\r\n\r\n").map(|(_, b)| b),
            "{path}"
        );
    }
    assert_eq!(
        fs::read_to_string(scratch.path().join("source/server.conf"))?,
        text
    );
    Ok(())
}

fn source_command(
    kind: zubio_migrate::discovery::SourceKind,
    source_text: &str,
    scratch: &common::Scratch,
) -> Result<Command> {
    use zubio_migrate::discovery::SourceKind;
    let mut source_command;
    match kind {
        SourceKind::Apache => {
            let httpd = required("ZUBIO_TEST_HTTPD")?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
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
                ("authz_host_module", "mod_authz_host.so"),
                ("headers_module", "mod_headers.so"),
                ("proxy_module", "mod_proxy.so"),
                ("proxy_http_module", "mod_proxy_http.so"),
            ] {
                source_command.arg("-C").arg(format!(
                    "LoadModule {module} {}",
                    modules.join(file).display()
                ));
            }
            if source_text
                .lines()
                .any(|line| line.starts_with("SSLCertificateFile "))
            {
                source_command.arg("-C").arg(format!(
                    "LoadModule ssl_module {}",
                    modules.join("mod_ssl.so").display()
                ));
                source_command.arg("-C").arg("SSLSessionCache none");
            }
            if source_text
                .lines()
                .any(|line| line.starts_with("ProxyPassMatch ") && line.contains("fcgi://"))
            {
                source_command.arg("-C").arg(format!(
                    "LoadModule proxy_fcgi_module {}",
                    modules.join("mod_proxy_fcgi.so").display()
                ));
                source_command.arg("-C").arg(format!(
                    "LoadModule env_module {}",
                    modules.join("mod_env.so").display()
                ));
            }
            if source_text
                .lines()
                .any(|line| line.trim_start().starts_with("Redirect"))
            {
                source_command.arg("-C").arg(format!(
                    "LoadModule alias_module {}",
                    modules.join("mod_alias.so").display()
                ));
            }
            if source_text
                .lines()
                .any(|line| line.starts_with("TypesConfig "))
            {
                for (module, file) in [
                    ("dir_module", "mod_dir.so"),
                    ("mime_module", "mod_mime.so"),
                    ("autoindex_module", "mod_autoindex.so"),
                ] {
                    source_command.arg("-C").arg(format!(
                        "LoadModule {module} {}",
                        modules.join(file).display()
                    ));
                }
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
            let nginx_binary = required("ZUBIO_TEST_NGINX")?;
            // Known harness-only lifecycle/storage destinations. The app
            // directives being translated remain byte-for-byte original.
            let mut controls = String::from("http { access_log off;\n");
            if let Some(path) = std::env::var_os("ZUBIO_TEST_NGINX_PERL5LIB") {
                let path = PathBuf::from(path).canonicalize()?;
                let value = path.to_str().ok_or("Perl fixture path must be UTF-8")?;
                if !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
                {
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
    Ok(source_command)
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_apache_listen_protocol_labels_and_implicit_tls_boundary() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    use zubio_verify::verify;
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    for (protocol, explicit) in [("HtTpS", true), ("http", true), ("https", false)] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(&scratch, false)?;
        let launch = common::process_lock();
        let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = baseline_port.local_addr()?;
        let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = candidate_port.local_addr()?;
        let (cert, key) = tls_material(&scratch, &launch)?;
        let key_before = fs::read(&key)?;
        let mut source_text = apache(&format!(
            "{}SSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}",
            if explicit { "SSLEngine On\n" } else { "" },
        ))
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache);
        source_text = source_text.replace(
            &format!("Listen {baseline}"),
            &format!("Listen {baseline} {protocol}"),
        );
        let source = inspect(&scratch, SourceKind::Apache, &source_text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "https://public.test")],
        )
        .replace("127.0.0.1:19090", &candidate.to_string());
        let compiled = migration::compile(source, profile.as_bytes());
        assert_eq!(compiled.report.candidate_ready, explicit, "{compiled:?}");
        let output = scratch.path().join("export");
        compiled.write_output(&output)?;
        let source_command = source_command(SourceKind::Apache, &source_text, &scratch)?;
        drop(baseline_port);
        let mut source_process = Process::start(source_command, &scratch, "source", &launch)?;
        source_process.ready(baseline)?;
        let mut native = if explicit {
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.conf"));
            drop(candidate_port);
            let mut process = Process::start(command, &scratch, "candidate", &launch)?;
            process.ready(candidate)?;
            Some(process)
        } else {
            assert!(!output.join("zubio.conf").exists());
            drop(candidate_port);
            None
        };
        drop(launch);
        let cases = scratch.write("cases.toml", "schema_version = 1\nrequest_timeout_ms = 2000\nrun_timeout_ms = 10000\n[[cases]]\nid = 'literal-label'\nauthority = 'public.test'\nmethod = 'GET'\npath = '/listen-label?owned=1'\nexpected_status = 200\n")?;
        // The omitted-SSLEngine case probes the source alone: its implicit TLS
        // is real, while the converter must refuse to emit a plaintext candidate.
        let report = verify::run(verify::Options {
            disposable: false,
            baseline: format!("https://{baseline}"),
            candidate: format!("https://{}", if explicit { candidate } else { baseline }),
            cases,
            ca_file: Some(cert),
        })?;
        assert!(
            report.passed,
            "protocol={protocol} explicit={explicit}: {report:?}"
        );
        assert_eq!(fs::read(&key)?, key_before);
        drop(native.take());
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_address_policies_match_decisions_and_backend_admission() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    let apache_policy = |policy: &str| {
        apache(&format!(
            "<Location />\nAuthMerging Off\n{policy}\n</Location>"
        ))
    };
    let mut cases = vec![
        (
            SourceKind::Apache,
            apache_policy("Require all granted"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 200),
                ("127.0.0.2", 200),
                ("127.0.0.3", 200),
                ("127.0.0.4", 200),
            ],
        ),
        (
            SourceKind::Apache,
            apache_policy("Require all denied"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 403),
                ("127.0.0.2", 403),
                ("127.0.0.3", 403),
                ("127.0.0.4", 403),
            ],
        ),
        (
            SourceKind::Apache,
            apache_policy("Require ip 127.0.0.2 127.0.0.4/32"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 403),
                ("127.0.0.2", 200),
                ("127.0.0.3", 403),
                ("127.0.0.4", 200),
            ],
        ),
        (
            SourceKind::Apache,
            apache_policy("Require ip 127.0.0.0/30"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 200),
                ("127.0.0.2", 200),
                ("127.0.0.3", 200),
                ("127.0.0.4", 403),
            ],
        ),
        (
            SourceKind::Apache,
            apache_policy("Require ip 127.0.0.3/30"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 200),
                ("127.0.0.2", 200),
                ("127.0.0.3", 200),
                ("127.0.0.4", 403),
            ],
        ),
        (
            SourceKind::Nginx,
            nginx("allow 127.0.0.2; deny 127.0.0.0/8;"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 403),
                ("127.0.0.2", 200),
                ("127.0.0.3", 403),
                ("127.0.0.4", 403),
            ],
        ),
        (
            SourceKind::Nginx,
            nginx("deny 127.0.0.0/8; allow 127.0.0.2;"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 403),
                ("127.0.0.2", 403),
                ("127.0.0.3", 403),
                ("127.0.0.4", 403),
            ],
        ),
        (
            SourceKind::Nginx,
            nginx("deny 127.0.0.3;").replacen("http {", "http { allow 127.0.0.2; deny all;", 1),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 200),
                ("127.0.0.2", 200),
                ("127.0.0.3", 403),
                ("127.0.0.4", 200),
            ],
        ),
        (
            SourceKind::Nginx,
            nginx("allow 127.0.0.2;"),
            "127.0.0.1:0",
            vec![
                ("127.0.0.1", 200),
                ("127.0.0.2", 200),
                ("127.0.0.3", 200),
                ("127.0.0.4", 200),
            ],
        ),
        (
            SourceKind::Apache,
            apache_policy("Require ip ::1"),
            "[::1]:0",
            vec![("::1", 200)],
        ),
        (
            SourceKind::Nginx,
            nginx("allow ::1; deny all;"),
            "[::1]:0",
            vec![("::1", 200)],
        ),
        (
            SourceKind::Nginx,
            nginx("deny ::/0; allow all;"),
            "[::1]:0",
            vec![("::1", 403)],
        ),
    ];
    cases.push((
        SourceKind::Nginx,
        nginx("deny 127.0.0.2; allow 127.0.0.0/8; deny all;"),
        "127.0.0.1:0",
        vec![
            ("127.0.0.1", 200),
            ("127.0.0.2", 403),
            ("127.0.0.3", 200),
            ("127.0.0.4", 200),
        ],
    ));
    for (case, (kind, source, bind, probes)) in cases.into_iter().enumerate() {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(&scratch, unix)?;
            let launch = common::process_lock();
            let baseline_port = common::reserve_listener(bind, &launch)?;
            let baseline = baseline_port.local_addr()?;
            let candidate_port = common::reserve_listener(bind, &launch)?;
            let candidate = candidate_port.local_addr()?;
            let source_text = source
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache)
                .replace("http://127.0.0.1:5880", &backend.nginx);
            let inspected = inspect(&scratch, kind, &source_text)?;
            let contract = deployment(
                &inspected,
                scratch.path(),
                &[(scopes(&inspected)[0], "http://public.test")],
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(inspected, contract.as_bytes());
            assert!(compiled.report.compatible, "case={case} {compiled:?}");
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            let command = source_command(kind, &source_text, &scratch)?;
            drop(baseline_port);
            let mut source_process = Process::start(command, &scratch, "source-access", &launch)?;
            source_process.ready(baseline).map_err(|error| {
                format!(
                    "case={case} kind={kind:?} unix={unix} baseline={baseline}: {error}; apache={}",
                    fs::read_to_string(scratch.path().join("apache.error")).unwrap_or_default()
                )
            })?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.conf"));
            drop(candidate_port);
            let mut native = Process::start(command, &scratch, "native-access", &launch)?;
            drop(launch);
            native.ready(candidate).map_err(|error| {
                format!("case={case} kind={kind:?} unix={unix} candidate={candidate}: {error}")
            })?;
            for (peer, status) in &probes {
                let before = backend.accepted.load(Ordering::SeqCst);
                let request = b"GET /boundary?fixture=acl HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 127.0.0.2\r\nX_Forwarded_For: 127.0.0.2\r\nForwarded: for=127.0.0.2\r\nConnection: close\r\n\r\n";
                let baseline_response = request_from(baseline, peer.parse()?, request)?;
                let candidate_response = request_from(candidate, peer.parse()?, request)?;
                for response in [&baseline_response, &candidate_response] {
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {status}")),
                        "case={case} unix={unix} peer={peer}: {response}"
                    );
                }
                if *status == 200 {
                    assert_eq!(
                        baseline_response
                            .split_once("\r\n\r\n")
                            .map(|(_, body)| body),
                        candidate_response
                            .split_once("\r\n\r\n")
                            .map(|(_, body)| body),
                        "case={case} unix={unix} peer={peer}"
                    );
                }
                assert_eq!(
                    backend.accepted.load(Ordering::SeqCst) - before,
                    if *status == 200 { 2 } else { 0 },
                    "denied requests must never reach a backend"
                );
            }
            assert_eq!(
                fs::read_to_string(scratch.path().join("source/server.conf"))?,
                source_text
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_literal_response_headers_preserve_tables_inheritance_and_statuses() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    let cases = [
        (
            SourceKind::Apache,
            apache("Header always set X-Policy \" front \""),
        ),
        (
            SourceKind::Apache,
            apache("Header unset X-Policy\nHeader always set X-Policy front\nHeader unset X-Unset"),
        ),
        (
            SourceKind::Apache,
            apache("Header always set X-Policy child\nHeader always set Cache-Control private")
                .replacen("Listen", "Header always set X-Policy parent\nListen", 1),
        ),
        (
            SourceKind::Apache,
            apache(
                "Header always set X-Policy first\nHeader always set X-Policy last\nHeader onsuccess unset X-Policy",
            ),
        ),
        (SourceKind::Nginx, nginx("add_header X-Policy ' front ';")),
        (SourceKind::Nginx, nginx("add_header X-Policy ' ';")),
        (
            SourceKind::Apache,
            apache("Header always set X-Policy \"\""),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy child always;")
                .replacen(
                    "http {",
                    "http { add_header_inherit merge; add_header X-Policy parent always;",
                    1,
                )
                .replacen("server {", "server { add_header X-Policy middle always;", 1),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header_inherit on; add_header X-Policy child always;")
                .replacen(
                    "http {",
                    "http { add_header_inherit merge; add_header X-Policy parent always;",
                    1,
                )
                .replacen("server {", "server { add_header X-Policy middle always;", 1),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy front always; add_header Cache-Control private always;"),
        ),
        (
            SourceKind::Nginx,
            nginx("").replacen("http {", "http { add_header X-Policy parent always;", 1),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy child always;").replacen(
                "http {",
                "http { add_header X-Policy parent always;",
                1,
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy child always;").replacen(
                "http {",
                "http { add_header_inherit merge; add_header X-Policy parent always;",
                1,
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header_inherit off;").replacen(
                "http {",
                "http { add_header X-Policy parent always;",
                1,
            ),
        ),
        (
            SourceKind::Nginx,
            nginx("add_header X-Policy '';").replacen(
                "http {",
                "http { add_header X-Policy parent always;",
                1,
            ),
        ),
    ];
    fn values<'a>(response: &'a str, field: &str) -> Vec<&'a str> {
        response
            .split_once("\r\n\r\n")
            .map_or(response, |(head, _)| head)
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, v)| v.trim())
            .collect()
    }
    for (case, (kind, source)) in cases.into_iter().enumerate() {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(&scratch, unix)?;
            let launch = common::process_lock();
            let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = baseline_port.local_addr()?;
            let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = candidate_port.local_addr()?;
            let source_text = source
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache)
                .replace("http://127.0.0.1:5880", &backend.nginx);
            let inspected = inspect(&scratch, kind, &source_text)?;
            let contract = deployment(
                &inspected,
                scratch.path(),
                &[(scopes(&inspected)[0], "http://public.test")],
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(inspected, contract.as_bytes());
            assert!(compiled.report.compatible, "case={case} {compiled:?}");
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            let command = source_command(kind, &source_text, &scratch)?;
            drop(baseline_port);
            let mut source_process = Process::start(command, &scratch, "source-headers", &launch)?;
            source_process.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.conf"));
            drop(candidate_port);
            let mut native = Process::start(command, &scratch, "native-headers", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            for status in [
                200, 201, 204, 206, 301, 302, 303, 304, 307, 308, 400, 403, 404, 500,
            ] {
                let request = format!(
                    "GET /headers/{status} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                );
                let baseline_response =
                    request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                let native_response =
                    request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                for response in [&baseline_response, &native_response] {
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {status} ")),
                        "case={case} unix={unix} {response}"
                    );
                }
                for field in ["x-policy", "x-unset", "cache-control", "set-cookie"] {
                    assert_eq!(
                        values(&baseline_response, field),
                        values(&native_response, field),
                        "case={case} unix={unix} status={status} field={field}"
                    );
                }
                if !matches!(status, 204 | 304) {
                    assert_eq!(
                        baseline_response.split_once("\r\n\r\n").map(|(_, b)| b),
                        native_response.split_once("\r\n\r\n").map(|(_, b)| b)
                    );
                }
            }
            assert_eq!(
                fs::read_to_string(scratch.path().join("source/server.conf"))?,
                source_text
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_literal_redirects_preserve_targets_order_and_content_boundaries() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison must run unprivileged".into());
    }
    fn field<'a>(response: &'a str, key: &str) -> Vec<&'a str> {
        response
            .split_once("\r\n\r\n")
            .map_or(response, |(h, _)| h)
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim())
            .collect()
    }
    let mut paired = 0usize;
    for (kind, variant) in [
        (SourceKind::Apache, 0),
        (SourceKind::Apache, 1),
        (SourceKind::Nginx, 0),
        (SourceKind::Nginx, 1),
        (SourceKind::Nginx, 2),
        (SourceKind::Nginx, 3),
        (SourceKind::Nginx, 4),
    ] {
        let scratch = common::Scratch::new()?;
        let root = scratch.path().join("public");
        scratch.write("public/index.html", "root bytes")?;
        scratch.write("public/data.txt", "content route bytes")?;
        scratch.write("public/.env", "private fixture")?;
        let mime = scratch.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
        let backend = if kind == SourceKind::Nginx && variant >= 3 {
            Some(Backend::start(&scratch, variant == 4)?)
        } else {
            None
        };
        let apache_rules = "Redirect 307 /move/special https://destination.test/special\nRedirectPermanent /move https://destination.test/new\nRedirect seeother /query https://destination.test/fixed?owned=1\nRedirectTemp /temporary https://destination.test/temp\nRedirect 302 /anchor \"https://destination.test/page#part\"";
        let locations = "location /move/ {return 307 https://destination.test/group?owned=1;}\nlocation = /move/special {return 303 https://destination.test/special; add_header X-Redirect local always;}\nlocation /temporary/ {return https://destination.test/temp;}\nlocation = /anchor {return 302 \"https://destination.test/page#part\";}";
        let source = match kind {
            SourceKind::Apache if variant == 0 => redirect_source(kind, apache_rules).replacen(
                "<VirtualHost",
                "Redirect 308 / https://destination.test/root/\n<VirtualHost",
                1,
            ),
            SourceKind::Apache => static_source(
                kind,
                &root,
                &mime,
                &format!("Header always set X-Redirect common\n{apache_rules}"),
            )
            .replacen(
                "<VirtualHost",
                "Redirect 302 /legacy https://destination.test/legacy\n<VirtualHost",
                1,
            )
            .replacen(
                "<Directory />",
                "<Directory />\nHeader always set X-Base-Directory active",
                1,
            ),
            SourceKind::Nginx => match variant {
                0 => redirect_source(
                    kind,
                    &format!(
                        "location / {{return 308 https://destination.test/root?owned=1;}}\n{locations}"
                    ),
                ),
                1 => redirect_source(kind, "return 301 https://destination.test/server?owned=1;"),
                2 => nginx_locations(&static_source(kind, &root, &mime, ""), locations)?.replacen(
                    "http {",
                    "http {add_header X-Redirect common always;",
                    1,
                ),
                _ => nginx_locations(
                    &nginx("")
                        .replace(
                            "server_name public.test;",
                            "server_name public.test alias.test;",
                        )
                        .replace(
                            "http://127.0.0.1:5880",
                            &backend.as_ref().ok_or("missing backend")?.nginx,
                        ),
                    locations,
                )?
                .replacen(
                    "http {",
                    "http {add_header X-Redirect common always;",
                    1,
                ),
            },
        };
        let cases: Vec<(&str, u16, &str, &str)> = match kind {
            SourceKind::Apache => {
                let mut cases = vec![
                    ("/move", 301, "https://destination.test/new", "common"),
                    (
                        "/%6dove/child?q=a%26b",
                        301,
                        "https://destination.test/new/child?q=a%26b",
                        "common",
                    ),
                    (
                        "/move//special/space%20name/%25/%23/%3f/%C3%A6?x=1",
                        307,
                        "https://destination.test/special/space%20name/%25/%23/%3f/%c3%a6?x=1",
                        "common",
                    ),
                    (
                        "/query/tail?ignored=1",
                        303,
                        "https://destination.test/fixed?owned=1/tail",
                        "common",
                    ),
                    ("/temporary", 302, "https://destination.test/temp", "common"),
                    (
                        "/anchor/tail?q=1",
                        302,
                        "https://destination.test/page#part/tail?q=1",
                        "common",
                    ),
                ];
                if variant == 0 {
                    cases.push((
                        "/unmatched?q=%25",
                        308,
                        "https://destination.test/root/unmatched?q=%25",
                        "common",
                    ));
                } else {
                    cases.push((
                        "/legacy/child?x=1",
                        302,
                        "https://destination.test/legacy/child?x=1",
                        "common",
                    ));
                }
                cases
            }
            SourceKind::Nginx if variant == 1 => vec![
                (
                    "/unmatched?q=discard",
                    301,
                    "https://destination.test/server?owned=1",
                    "common",
                ),
                (
                    "/move//special?discard=1",
                    301,
                    "https://destination.test/server?owned=1",
                    "common",
                ),
            ],
            SourceKind::Nginx => {
                let mut cases = vec![
                    (
                        "/anchor?discard=1",
                        302,
                        "https://destination.test/page#part",
                        "common",
                    ),
                    (
                        "/move/child?q=discard",
                        307,
                        "https://destination.test/group?owned=1",
                        "common",
                    ),
                    (
                        "/move//special?discard=1",
                        303,
                        "https://destination.test/special",
                        "local",
                    ),
                    (
                        "/move/special/child?discard=1",
                        307,
                        "https://destination.test/group?owned=1",
                        "common",
                    ),
                    (
                        "/temporary/?discard=1",
                        302,
                        "https://destination.test/temp",
                        "common",
                    ),
                ];
                if variant == 0 {
                    cases.push((
                        "/move?discard=1",
                        308,
                        "https://destination.test/root?owned=1",
                        "common",
                    ));
                }
                cases
            }
        };
        let launch = common::process_lock();
        let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = baseline_port.local_addr()?;
        let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = candidate_port.local_addr()?;
        let source = source.replace("127.0.0.1:18080", &baseline.to_string());
        let report = inspect(&scratch, kind, &source)?;
        let fingerprint = report.source_sha256.clone();
        let profile = if kind == SourceKind::Apache && variant == 1
            || kind == SourceKind::Nginx && variant == 2
        {
            file_deployment(&report, scratch.path(), &root)
        } else {
            deployment(
                &report,
                scratch.path(),
                &[(scopes(&report)[0], "http://public.test")],
            )
        };
        let profile = profile.replace("127.0.0.1:19090", &candidate.to_string());
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(
            compiled.report.compatible,
            "{kind:?} variant={variant} {compiled:?}"
        );
        let output = scratch.path().join("export");
        compiled.write_output(&output)?;
        let command = source_command(kind, &source, &scratch)?;
        drop(baseline_port);
        let mut original = Process::start(command, &scratch, "source-redirect", &launch)?;
        original.ready(baseline)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command
            .arg("run")
            .arg("--config")
            .arg(output.join("zubio.conf"));
        drop(candidate_port);
        let mut native = Process::start(command, &scratch, "native-redirect", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        let request = |address, method: &str, path: &str| {
            request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: alias.test\r\nX-Forwarded-Host: hostile.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        };
        for method in ["GET", "HEAD", "POST"] {
            for (path, status, location, policy) in &cases {
                for (side, address) in [("source", baseline), ("native", candidate)] {
                    let response = request(address, method, path)?;
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {status} ")),
                        "{kind:?} {variant} {side} {method} {path}: {response}"
                    );
                    assert_eq!(
                        field(&response, "location"),
                        [*location],
                        "{kind:?} {variant} {side} {method} {path}: {response}"
                    );
                    assert_eq!(
                        field(&response, "x-redirect"),
                        [*policy],
                        "{kind:?} {variant} {side} {path}: {response}"
                    );
                    assert!(
                        field(&response, "x-static-policy").is_empty(),
                        "filesystem/root-location filters cannot run on this redirect"
                    );
                    assert!(
                        field(&response, "x-base-directory").is_empty(),
                        "global Directory filters cannot run on this early redirect"
                    );
                    if side == "native" {
                        assert_eq!(field(&response, "content-length"), ["0"]);
                        assert!(
                            response
                                .split_once("\r\n\r\n")
                                .is_some_and(|(_, b)| b.is_empty())
                        );
                    }
                }
                paired += 1;
            }
        }
        if let Some(backend) = &backend {
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                0,
                "redirects must not contact the content upstream"
            );
            for address in [baseline, candidate] {
                assert!(request(address, "GET", "/content?x=1")?.starts_with("HTTP/1.1 200 "));
            }
            assert_eq!(backend.accepted.load(Ordering::SeqCst), 2);
            paired += 1;
        } else if kind == SourceKind::Apache && variant == 1
            || kind == SourceKind::Nginx && variant == 2
        {
            for address in [baseline, candidate] {
                let response = request(address, "GET", "/data.txt")?;
                assert!(response.starts_with("HTTP/1.1 200 "));
                assert!(response.ends_with("content route bytes"));
                assert_eq!(field(&response, "x-static-policy"), ["active"]);
                if kind == SourceKind::Apache {
                    assert_eq!(field(&response, "x-base-directory"), ["active"]);
                }
            }
            paired += 1;
        }
        for path in ["/move/.env", "/move%2fchild"] {
            let response = request(candidate, "GET", path)?;
            assert!(response.starts_with(if path.contains("%2f") {
                "HTTP/1.1 400 "
            } else {
                "HTTP/1.1 403 "
            }));
            assert!(field(&response, "location").is_empty());
        }
        assert_eq!(
            fs::read_to_string(scratch.path().join("source/server.conf"))?,
            source
        );
        assert_eq!(inspect(&scratch, kind, &source)?.source_sha256, fingerprint);
    }
    assert_eq!(paired, 115);
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_static_roots_preserve_files_mime_indexes_redirects_and_conditions() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    fn values<'a>(response: &'a str, name: &str) -> Vec<&'a str> {
        response
            .split_once("\r\n\r\n")
            .map_or(response, |(h, _)| h)
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
            .collect()
    }
    fn status(response: &str, code: u16) {
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{response}"
        );
    }
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        for variant in [false, true] {
            let scratch = common::Scratch::new()?;
            let root = scratch.path().join("public");
            for (name, body) in [
                ("index.html", "root index"),
                ("folder/index.html", "folder index"),
                ("space folder/index.html", "space index"),
                ("data.txt", "0123456789"),
                ("style.css", "css bytes"),
                ("document.html.unknown", "compound bytes"),
                (".env", "private fixture"),
                (".htaccess", "malformed ignored override contents"),
            ] {
                scratch.write(&format!("public/{name}"), body)?;
            }
            fs::create_dir(root.join("empty"))?;
            scratch.write("outside.txt", "outside root")?;
            std::os::unix::fs::symlink(
                scratch.path().join("outside.txt"),
                root.join("escape.txt"),
            )?;
            let mime = scratch.write(
                "source/mime.types",
                "text/html html\ntext/plain txt\ntext/css css\n",
            )?;
            let mut source = static_source(kind, &root, &mime, "");
            if variant {
                source=match kind {
                    SourceKind::Apache=>source.replace("DirectoryIndex missing.html index.html","DirectoryIndex disabled").replace("FileETag None","FileETag MTime Size\nAddType Application/X-Fixture-Text .txt"),
                    SourceKind::Nginx=>source.replace("index missing.html index.html;","index index.html; types {text/html html; Application/X-Fixture-Text txt;} etag on;"),
                };
            }
            let launch = common::process_lock();
            let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = baseline_port.local_addr()?;
            let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = candidate_port.local_addr()?;
            let source_text = source.replace("127.0.0.1:18080", &baseline.to_string());
            let inspected = inspect(&scratch, kind, &source_text)?;
            let original_fingerprint = inspected.source_sha256.clone();
            let contract = file_deployment(&inspected, scratch.path(), &root)
                .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(inspected, contract.as_bytes());
            assert!(
                compiled.report.compatible,
                "kind={kind:?} variant={variant} {compiled:?}"
            );
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            let command = source_command(kind, &source_text, &scratch)?;
            drop(baseline_port);
            let mut baseline_process = Process::start(command, &scratch, "source-static", &launch)?;
            baseline_process.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.conf"));
            drop(candidate_port);
            let mut native = Process::start(command, &scratch, "native-static", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let request = |address, method: &str, path: &str, headers: &str| {
                request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n{headers}\r\n").as_bytes())
            };
            for (method, path, expected, extra) in [
                ("GET", "/data.txt", 200, ""),
                ("HEAD", "/data.txt", 200, ""),
                ("GET", "/style.css", 200, ""),
                ("GET", "/document.html.unknown", 200, ""),
                ("GET", "/data.txt", 206, "Range: bytes=2-5\r\n"),
                ("GET", "/data.txt", 416, "Range: bytes=90-\r\n"),
                ("GET", "/folder?original=%25", 301, ""),
                ("GET", "/space%20folder?original=%25", 301, ""),
                ("GET", "/missing", 404, ""),
                ("GET", "/empty/", 403, ""),
                ("GET", "/escape.txt", 403, ""),
                (
                    "GET",
                    "/",
                    if kind == SourceKind::Apache && variant {
                        403
                    } else {
                        200
                    },
                    "",
                ),
            ] {
                let original = request(baseline, method, path, extra)?;
                let generated = request(candidate, method, path, extra)?;
                for (side, response) in [("source", &original), ("native", &generated)] {
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {expected} ")),
                        "kind={kind:?} variant={variant} path={path} side={side}: {response}"
                    );
                }
                if kind == SourceKind::Apache && path == "/escape.txt" {
                    assert!(
                        values(&original, "x-static-policy").is_empty(),
                        "Apache fails this directory walk before its local header filter"
                    );
                    assert_eq!(
                        values(&generated, "x-static-policy"),
                        ["active"],
                        "native scoped error policy remains applied"
                    );
                } else if kind == SourceKind::Nginx && expected == 416 {
                    assert_eq!(
                        values(&original, "x-static-policy"),
                        ["active", "active"],
                        "source range error re-enters its header filter"
                    );
                    assert_eq!(
                        values(&generated, "x-static-policy"),
                        ["active"],
                        "native finalization applies policy once"
                    );
                } else {
                    assert_eq!(
                        values(&original, "x-static-policy"),
                        values(&generated, "x-static-policy"),
                        "kind={kind:?} variant={variant} path={path} status={expected}"
                    );
                }
                if matches!(expected, 200 | 206) {
                    for field in [
                        "content-type",
                        "content-length",
                        "last-modified",
                        "cache-control",
                        "content-range",
                    ] {
                        assert_eq!(
                            values(&original, field),
                            values(&generated, field),
                            "kind={kind:?} variant={variant} path={path} field={field}"
                        );
                    }
                    assert_eq!(
                        original.split_once("\r\n\r\n").map(|(_, b)| b),
                        generated.split_once("\r\n\r\n").map(|(_, b)| b)
                    );
                }
                if expected == 301 {
                    assert_eq!(
                        values(&original, "location"),
                        values(&generated, "location"),
                        "kind={kind:?} variant={variant} path={path}"
                    );
                }
            }
            let original = request(baseline, "GET", "/data.txt", "")?;
            let generated = request(candidate, "GET", "/data.txt", "")?;
            for (address, response) in [(baseline, &original), (candidate, &generated)] {
                let modified = values(response, "last-modified")
                    .first()
                    .copied()
                    .ok_or("missing modification date")?;
                status(
                    &request(
                        address,
                        "GET",
                        "/data.txt",
                        &format!("If-Modified-Since: {modified}\r\n"),
                    )?,
                    304,
                );
                status(
                    &request(address, "GET", "/data.txt", "If-None-Match: *\r\n")?,
                    304,
                );
                if variant {
                    let etag = values(response, "etag")
                        .first()
                        .copied()
                        .ok_or("missing validator")?;
                    status(
                        &request(
                            address,
                            "GET",
                            "/data.txt",
                            &format!("If-None-Match: {etag}\r\n"),
                        )?,
                        304,
                    );
                } else {
                    assert!(values(response, "etag").is_empty());
                }
            }
            status(&request(candidate, "GET", "/.env", "")?, 403);
            status(&request(candidate, "GET", "/.htaccess", "")?, 403);
            assert_eq!(
                fs::read_to_string(scratch.path().join("source/server.conf"))?,
                source_text
            );
            assert_eq!(
                fs::read_to_string(root.join(".htaccess"))?,
                "malformed ignored override contents"
            );
            assert_eq!(
                inspect(&scratch, kind, &source_text)?.source_sha256,
                original_fingerprint
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_apache_root_proxy_directory_scope_and_active_mime_boundaries() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    use zubio_verify::verify;
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    for unix in [false, true] {
        for mime_policy in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(&scratch, unix)?;
            let root = scratch.path().join("document-root");
            scratch.write(
                "document-root/asset",
                "must never become the proxy response",
            )?;
            let override_file = scratch.write(
                "document-root/.htaccess",
                "deliberately invalid override contents",
            )?;
            let mime = scratch.write("source/mime.types", "application/x-zubio-table zubio\n")?;
            let launch = common::process_lock();
            let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = baseline_port.local_addr()?;
            let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = candidate_port.local_addr()?;
            let policy = if mime_policy {
                format!(
                    "TypesConfig {mime:?}\nAddType application/x-zubio-active zubio\nAddDefaultCharset UTF-8\n"
                )
            } else {
                String::new()
            };
            let source_text = format!(
                "{policy}DocumentRoot {root:?}\nHeader always set X-Active source\n<Directory />\nRequire all denied\nHeader always set X-Inactive denied-root\n</Directory>\n{}",
                apache(&format!("<Directory {root:?}>\nOptions Indexes FollowSymLinks\nAllowOverride All\nRequire all denied\nHeader always set X-Inactive document-root\n</Directory>\n<Location />\nAuthMerging Off\nRequire ip 127.0.0.1\n</Location>"))
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &backend.apache)
            );
            let source = inspect(&scratch, SourceKind::Apache, &source_text)?;
            let fingerprint = source.source_sha256.clone();
            let scope = scopes(&source)[0];
            let contract = deployment(&source, scratch.path(), &[(scope, "http://public.test")])
                .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(source.clone(), contract.as_bytes());
            assert!(!compiled.report.sites[0].inactive_rule_ids.is_empty());
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            if mime_policy {
                assert!(!compiled.report.candidate_ready);
                assert!(!output.join("zubio.conf").exists());
                assert!(
                    compiled
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_PROXY_CHARSET_CONTRACT")
                );
                let charset_only = migration::compile(
                    source,
                    (contract.clone() + "proxy_charset_policy='zubio_proxy_charset_v1'\n")
                        .as_bytes(),
                );
                assert!(!charset_only.report.candidate_ready);
                assert!(
                    charset_only
                        .report
                        .issues
                        .iter()
                        .any(|i| i.code == "E_STATIC_CONTRACT"),
                    "{:?}",
                    charset_only.report.issues
                );
                for evaluation in &compiled.report.rules {
                    let original = &compiled.report.source.rules[evaluation.rule - 1];
                    if matches!(
                        original.directive.to_ascii_lowercase().as_str(),
                        "typesconfig" | "addtype" | "adddefaultcharset"
                    ) {
                        assert!(evaluation.inactive_scopes.is_empty());
                    }
                }
            } else {
                assert!(compiled.report.compatible, "{compiled:?}");
            }
            let command = source_command(SourceKind::Apache, &source_text, &scratch)?;
            drop(baseline_port);
            let mut source_process = Process::start(command, &scratch, "source", &launch)?;
            source_process.ready(baseline)?;
            let mut native = if mime_policy {
                None
            } else {
                let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
                command
                    .arg("run")
                    .arg("--config")
                    .arg(output.join("zubio.conf"));
                drop(candidate_port);
                let mut native = Process::start(command, &scratch, "candidate", &launch)?;
                native.ready(candidate)?;
                Some(native)
            };
            drop(launch);
            if mime_policy {
                for (path, expected_type) in [
                    ("/untyped.zubio", "application/x-zubio-active"),
                    ("/typed.zubio", "text/plain; charset=UTF-8"),
                ] {
                    let request = format!(
                        "GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    );
                    let response =
                        request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                    assert!(response.starts_with("HTTP/1.1 200 "));
                    assert!(
                        response
                            .lines()
                            .any(|line| line.split_once(':').is_some_and(|(key, value)| key
                                .eq_ignore_ascii_case("content-type")
                                && value.trim() == expected_type)),
                        "{path}: {response}"
                    );
                    assert!(!response.to_ascii_lowercase().contains("x-inactive:"));
                }
                assert_eq!(backend.accepted.load(Ordering::SeqCst), 2);
            } else {
                let cases=scratch.write("cases.toml","schema_version=1\n[[cases]]\nid='proxy-over-existing-file'\nauthority='public.test'\nmethod='GET'\npath='/asset'\nexpected_status=200\n[[cases]]\nid='proxy-over-missing-file'\nauthority='public.test'\nmethod='HEAD'\npath='/missing'\nexpected_status=200\n")?;
                let report = verify::run(verify::Options {
                    disposable: false,
                    baseline: format!("http://{baseline}"),
                    candidate: format!("http://{candidate}"),
                    cases,
                    ca_file: None,
                })?;
                // Restricted responses deliberately add the native privacy
                // headers; every other observable source behavior must agree.
                assert!(!report.passed && report.issues.is_empty(), "{report:?}");
                assert_eq!(report.cases.len(), 2);
                for case in &report.cases {
                    assert!(!case.passed);
                    assert!(case.baseline_error.is_none() && case.candidate_error.is_none());
                    assert!(case.differences.is_empty() && case.trailer_differences.is_empty());
                    assert_eq!(case.baseline.as_ref().map(|o| o.status), Some(200));
                    assert_eq!(case.candidate.as_ref().map(|o| o.status), Some(200));
                    assert_eq!(
                        case.baseline.as_ref().map(|o| o.body_bytes),
                        case.candidate.as_ref().map(|o| o.body_bytes)
                    );
                    assert_eq!(
                        case.header_differences,
                        ["cache-control", "x-content-type-options"]
                    );
                }
                assert_eq!(backend.accepted.load(Ordering::SeqCst), 4);
                for address in [baseline, candidate] {
                    let response = request_from(
                        address,
                        "127.0.0.1".parse()?,
                        b"GET /asset HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
                    )?;
                    assert!(response.starts_with("HTTP/1.1 200 "));
                    let lower = response.to_ascii_lowercase();
                    assert!(lower.contains("x-active: source\r\n"));
                    assert!(!lower.contains("x-inactive:"));
                    assert!(!response.contains("must never become the proxy response"));
                    let values = |name: &str| {
                        response
                            .split_once("\r\n\r\n")
                            .map_or("", |(head, _)| head)
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                            .collect::<Vec<_>>()
                    };
                    if address == candidate {
                        assert_eq!(values("cache-control"), ["no-store"]);
                        assert_eq!(values("x-content-type-options"), ["nosniff"]);
                    } else {
                        assert!(values("cache-control").is_empty());
                        assert!(values("x-content-type-options").is_empty());
                    }
                    let denied = request_from(
                        address,
                        "127.0.0.2".parse()?,
                        b"GET /asset HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
                    )?;
                    assert!(
                        denied.starts_with("HTTP/1.1 403 "),
                        "active URL access policy must remain effective"
                    );
                }
                assert_eq!(backend.accepted.load(Ordering::SeqCst), 6);
            }
            if let Some(native) = native.as_mut() {
                assert!(native.child.try_wait()?.is_none());
            }
            assert_eq!(
                fs::read_to_string(&override_file)?,
                "deliberately invalid override contents"
            );
            assert_eq!(
                fs::read_to_string(scratch.path().join("source/server.conf"))?,
                source_text
            );
            assert_eq!(
                inspect(&scratch, SourceKind::Apache, &source_text)?.source_sha256,
                fingerprint
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires explicitly reviewed Apache/nginx executables and Apache module directory"]
fn real_source_servers_match_generated_tcp_and_unix_root_proxies() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    use zubio_verify::verify;
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    for (kind, preserve) in [
        (SourceKind::Apache, false),
        (SourceKind::Apache, true),
        (SourceKind::Nginx, false),
    ] {
        for unix in [false, true] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(&scratch, unix)?;
            let other_backend = Backend::start(&scratch, false)?;
            let launch = common::process_lock();
            let [baseline_port, other_port, default_port] = address_reservations(&launch)?;
            let baseline = baseline_port.local_addr()?;
            let other_address = other_port.local_addr()?;
            let default_address = default_port.local_addr()?;
            let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = candidate_port.local_addr()?;
            let source_text = match kind {
                SourceKind::Apache => format!("<VirtualHost _default_:{}>\nProxyPass / {} disablereuse=on\n</VirtualHost>\n<VirtualHost {other_address}>\nServerName public.test\nProxyPass / {} disablereuse=on\n</VirtualHost>\n{}",baseline.port(),other_backend.apache,other_backend.apache,apache("")
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &backend.apache)
                    .replace(&format!("Listen {baseline}"),&format!("Listen {baseline} HtTp\nListen {other_address} http\nListen {default_address} HTTP"))),
                SourceKind::Nginx => nginx("")
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880", &backend.nginx)
                    .replace(&format!("server {{ listen {baseline}"),&format!("server {{listen {default_address};server_name _;location / {{proxy_pass {};}}}}\nserver {{listen {other_address};server_name public.test;location / {{proxy_pass {};}}}}\nserver {{ listen {baseline}",other_backend.nginx,other_backend.nginx)),
            };
            let source_text = if preserve {
                source_text
                    .replace("ProxyPreserveHost Off", "ProxyPreserveHost On")
                    .replace("ProxyRequests Off\n", "")
                    .replace(" disablereuse=on", "")
                    .replace(
                        "ServerName public.test\n",
                        "ServerName public.test\nServerAlias alias.test\n",
                    )
            } else {
                source_text
            };
            let source = inspect(&scratch, kind, &source_text)?;
            let contract = deployment(
                &source,
                scratch.path(),
                &[(
                    *scopes(&source).last().ok_or("missing selected scope")?,
                    "http://public.test",
                )],
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
            let compiled = migration::compile(source, contract.as_bytes());
            assert!(compiled.report.candidate_ready, "{compiled:?}");
            let output = scratch.path().join("export");
            compiled.write_output(&output)?;
            let source_command = source_command(kind, &source_text, &scratch)?;
            drop(baseline_port);
            drop(other_port);
            drop(default_port);
            let mut source_process = Process::start(source_command, &scratch, "source", &launch)?;
            source_process.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command
                .arg("run")
                .arg("--config")
                .arg(output.join("zubio.conf"));
            drop(candidate_port);
            let mut native = Process::start(command, &scratch, "candidate", &launch)?;
            drop(launch);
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
            if preserve {
                manifest.push_str("[[cases]]\nid = 'preserved-alias'\nauthority = 'ALIAS.test:80'\nmethod = 'GET'\npath = '/alias?owned=1'\nexpected_status = 200\n");
            }
            let cases = scratch.write("cases.toml", &manifest)?;
            let report = verify::run(verify::Options {
                disposable: false,
                baseline: format!("http://{baseline}"),
                candidate: format!("http://{candidate}"),
                cases,
                ca_file: None,
            })?;
            assert!(report.passed, "{kind:?} unix={unix}: {report:?}");
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if preserve { 20 } else { 18 },
                "one backend exchange per endpoint/case; no reuse/replay"
            );
            assert_eq!(
                other_backend.accepted.load(Ordering::SeqCst),
                0,
                "other address/default cohorts must not shadow the selected site"
            );
            for address in [other_address, default_address] {
                let response=request_from(address,"127.0.0.1".parse()?,b"GET /address-check HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")?;
                assert!(
                    response.starts_with("HTTP/1.1 200"),
                    "other source address did not serve its own site"
                );
            }
            assert_eq!(other_backend.accepted.load(Ordering::SeqCst), 2);
            let cases = scratch.write("differences.toml", "schema_version = 1\n[[cases]]\nid = 'strict-hidden-policy'\nauthority = 'public.test'\nmethod = 'GET'\npath = '/%2eenv'\nexpected_status = 200\n")?;
            let report = verify::run(verify::Options {
                disposable: false,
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
                if preserve { 21 } else { 19 },
                "strict candidate guard prevented the extra backend request"
            );
        }
    }
    Ok(())
}
