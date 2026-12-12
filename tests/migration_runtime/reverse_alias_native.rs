use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

const FIELDS: [&str; 4] = ["Location", "Content-Location", "URI", "Destination"];
const ALIAS: &str = "http://127.0.0.2:9/legacy/";
const BODY: &str = "http://127.0.0.2:9/legacy/body-is-not-rewritten";

fn references(case: &str) -> Vec<String> {
    match case {
        "mapped" => vec![format!("{ALIAS}next?q=%25#part")],
        "ordered" => vec![format!("{ALIAS}special/next")],
        "repeated" => vec![
            format!("{ALIAS}one"),
            "https://unrelated.invalid/two".into(),
        ],
        "host-case" => vec!["https://RESPONSE-ONLY.invalid:9443/private/a".into()],
        "unmatched-host" => vec!["https://response-only.invalid.evil:9443/private/a".into()],
        "unmatched-port" => vec!["https://response-only.invalid:9444/private/a".into()],
        "unmatched-path" => vec!["http://127.0.0.2:9/legacy-other/a".into()],
        "relative" => vec!["/legacy/local".into()],
        "path-case" => vec!["http://127.0.0.2:9/LEGACY/upper".into()],
        _ => vec![],
    }
}
struct ReferenceBackend {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    requests: Arc<AtomicUsize>,
}
impl ReferenceBackend {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let mut socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                if count.load(Ordering::Relaxed) >= 64 {
                    break;
                }
                let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
                let mut head = Vec::new();
                while head.len() < 16384 && !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if !socket.read(&mut byte).is_ok_and(|n| n == 1) {
                        break;
                    }
                    head.push(byte[0]);
                }
                if !head.ends_with(b"\r\n\r\n") {
                    continue;
                }
                count.fetch_add(1, Ordering::Relaxed);
                let text = String::from_utf8_lossy(&head);
                let mut parts = text.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let case = path.strip_prefix("/reverse/").unwrap_or_default();
                let mut headers = String::new();
                for name in FIELDS {
                    for value in references(case) {
                        headers.push_str(&format!("{name}: {value}\r\n"));
                    }
                }
                headers.push_str(&format!("Link: <{ALIAS}link>\r\nX-Original: {ALIAS}metadata\r\nSet-Cookie: origin={ALIAS}; Path=/\r\n"));
                let body = if method == "HEAD" { "" } else { BODY };
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n{headers}\r\n{body}",
                    BODY.len()
                );
            }
        });
        Ok(Self {
            address,
            stop,
            thread: Some(thread),
            requests,
        })
    }
}
impl Drop for ReferenceBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn native_reverse_aliases_rewrite_metadata_only_in_source_order() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/SSL module directory"]
fn real_apache_reverse_aliases_match_native_response_metadata() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for secure in [false, true] {
        let s = common::Scratch::new()?;
        let backend = ReferenceBackend::start()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let (cert, key) = tls_material(&s, &launch)?;
        let scheme = if secure { "https" } else { "http" };
        let origin = format!("{scheme}://public.test");
        let tls = if secure {
            format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}")
        } else {
            String::new()
        };
        let source_text=apache(&format!("{tls}\nProxyPassReverse / http://{}/\nProxyPassReverse / {ALIAS}\nProxyPassReverse / {ALIAS}special/\nProxyPassReverse / https://response-only.invalid:9443/private/",backend.address))
            .replace("127.0.0.1:18080",&baseline.to_string())
            .replace("http://127.0.0.1:5880/",&format!("http://{}/",backend.address));
        let source = inspect(&s, SourceKind::Apache, &source_text)?;
        let profile=(deployment(&source,s.path(),&[(crate::scopes(&source)[0],&origin)])+
            "proxy_policy='zubio_proxy_paths_v1'\nproxy_reverse_policy='zubio_proxy_reverse_aliases_v1'\n")
            .replace("127.0.0.1:19090",&candidate.to_string())
            .replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        let config = s.write("native.toml", compiled.candidate().ok_or("no candidate")?)?;
        let mut apache_process = None;
        if with_apache {
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            let mut command = Command::new(required("ZUBIO_TEST_HTTPD")?);
            command
                .args(["-X", "-d"])
                .arg(s.path())
                .arg("-f")
                .arg(s.path().join("source/server.conf"));
            for (module, file) in [
                ("mpm_event_module", "mod_mpm_event.so"),
                ("unixd_module", "mod_unixd.so"),
                ("authz_core_module", "mod_authz_core.so"),
                ("proxy_module", "mod_proxy.so"),
                ("proxy_http_module", "mod_proxy_http.so"),
            ] {
                command.arg("-C").arg(format!(
                    "LoadModule {module} {}",
                    modules.join(file).display()
                ));
            }
            if secure {
                command.arg("-C").arg(format!(
                    "LoadModule ssl_module {}",
                    modules.join("mod_ssl.so").display()
                ));
            }
            for setting in [
                format!("ServerName {origin}"),
                format!("PidFile {}/apache.pid", s.path().display()),
                format!("ErrorLog {}/apache.error", s.path().display()),
                format!("DefaultRuntimeDir {}", s.path().display()),
            ] {
                command.arg("-C").arg(setting);
            }
            drop(original);
            let mut process = Process::start(command, &s, "reverse-alias-apache", &launch)?;
            process.ready(baseline)?;
            apache_process = Some(process);
        } else {
            drop(original);
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "reverse-alias-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&fs::read(cert)?)?)?;
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            for method in ["GET", "HEAD"] {
                for case in [
                    "mapped",
                    "ordered",
                    "repeated",
                    "host-case",
                    "unmatched-host",
                    "unmatched-port",
                    "unmatched-path",
                    "relative",
                    "path-case",
                ] {
                    let socket =
                        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
                    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                    let mut socket: Box<dyn Stream> = if secure {
                        Box::new(rustls::StreamOwned::new(
                            rustls::ClientConnection::new(
                                client.clone(),
                                ServerName::try_from("public.test")?,
                            )?,
                            socket,
                        ))
                    } else {
                        Box::new(socket)
                    };
                    write!(
                        socket,
                        "{method} /reverse/{case} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-Host: forged.invalid\r\nConnection: close\r\n\r\n"
                    )?;
                    let mut response = String::new();
                    socket.take(32769).read_to_string(&mut response)?;
                    assert!(response.len() <= 32768);
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                    assert_eq!(
                        head.split_whitespace().nth(1),
                        Some("200"),
                        "{case}: {head}"
                    );
                    assert_eq!(body, if method == "HEAD" { "" } else { BODY });
                    let values = |name: &str| {
                        head.lines()
                            .filter_map(|r| r.split_once(':'))
                            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.trim().to_owned())
                            .collect::<Vec<_>>()
                    };
                    let expected = references(case)
                        .into_iter()
                        .map(|value| {
                            for from in [ALIAS, "https://RESPONSE-ONLY.invalid:9443/private/"] {
                                if let Some(suffix) = value.strip_prefix(from) {
                                    return format!("{origin}/{suffix}");
                                }
                            }
                            // Apache's raw path comparison is case-insensitive;
                            // native's deliberate case-sensitive behavior stays visible.
                            if case == "path-case" && address == baseline {
                                return format!("{origin}/upper");
                            }
                            value
                        })
                        .collect::<Vec<_>>();
                    for field in FIELDS {
                        assert_eq!(values(field), expected, "{address} {method} {case} {field}");
                    }
                    assert_eq!(values("link"), [format!("<{ALIAS}link>")]);
                    assert_eq!(values("x-original"), [format!("{ALIAS}metadata")]);
                    assert_eq!(values("set-cookie"), [format!("origin={ALIAS}; Path=/")]);
                }
            }
        }
        assert_eq!(
            backend.requests.load(Ordering::Relaxed),
            if with_apache { 36 } else { 18 }
        );
        drop(apache_process);
    }
    Ok(())
}
