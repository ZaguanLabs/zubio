use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader},
};
use zubio_migrate::{discovery::SourceKind, migration};

// Unlike the shared echo fixture, this backend really accepts more than one
// request per connection. A closing fixture cannot prove disabled reuse.
struct BodyBackend {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl BodyBackend {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::spawn(move || {
            let mut children = Vec::new();
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        // This fixture has at most eight requests, never an
                        // unbounded thread-per-connection acceptor.
                        if children.len() >= 16 {
                            break;
                        }
                        let id = children.len() + 1;
                        let stop = stopped.clone();
                        children.push(thread::spawn(move || {
                            let _ = serve_body(socket, id, &stop);
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
            for child in children {
                let _ = child.join();
            }
        });
        Ok(Self {
            address,
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for BodyBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader.take(16385).read_until(b'\n', &mut bytes)?;
    if bytes.len() > 16384 || !bytes.ends_with(b"\r\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bounded fixture line",
        ));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}
fn serve_body(socket: std::net::TcpStream, id: usize, stop: &AtomicBool) -> Result {
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut reader = BufReader::new(socket);
    for _ in 0..8 {
        // Check for shutdown/EOF without losing a partially read request line.
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            match reader.fill_buf() {
                Ok([]) => return Ok(()),
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(2)))?;
        let request = line(&mut reader)?;
        if !request.ends_with(" HTTP/1.1\r\n") {
            return Err("fixture requires upstream HTTP/1.1".into());
        }
        let (mut length, mut chunked, mut close) = (None, false, false);
        let mut header_bytes = request.len();
        loop {
            let row = line(&mut reader)?;
            header_bytes += row.len();
            if header_bytes > 16384 {
                return Err("fixture header ceiling".into());
            }
            if row == "\r\n" {
                break;
            }
            let (k, v) = row
                .trim_end()
                .split_once(':')
                .ok_or("invalid fixture header")?;
            if k.eq_ignore_ascii_case("content-length") {
                length = Some(v.trim().parse::<usize>()?);
            }
            if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.trim().eq_ignore_ascii_case("chunked");
            }
            if k.eq_ignore_ascii_case("connection") {
                close = v.trim().eq_ignore_ascii_case("close");
            }
        }
        if length.is_some() && chunked {
            return Err("ambiguous upstream framing".into());
        }
        let mut body = Vec::new();
        if chunked {
            loop {
                let row = line(&mut reader)?;
                let n = usize::from_str_radix(row.trim(), 16)?;
                if n == 0 {
                    if line(&mut reader)? != "\r\n" {
                        return Err("unexpected fixture trailers".into());
                    }
                    break;
                }
                if n > 65536 - body.len() {
                    return Err("fixture body ceiling".into());
                }
                let start = body.len();
                body.resize(start + n, 0);
                reader.read_exact(&mut body[start..])?;
                let mut end = [0; 2];
                reader.read_exact(&mut end)?;
                if end != *b"\r\n" {
                    return Err("invalid fixture chunk ending".into());
                }
            }
        } else if let Some(n) = length {
            if n > 65536 {
                return Err("fixture body ceiling".into());
            }
            body.resize(n, 0);
            reader.read_exact(&mut body)?;
        }
        let framing = if chunked { "chunked" } else { "length" };
        let payload = format!(
            "bytes={}\nsha256={}\nframing={framing}\nconnection={id}\n",
            body.len(),
            digest(&body)
        );
        let connection = if close { "close" } else { "keep-alive" };
        write!(
            reader.get_mut(),
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {connection}\r\nContent-Type: text/plain\r\n\r\n{payload}",
            payload.len()
        )?;
        reader.get_mut().flush()?;
        if close {
            break;
        }
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(200)))?;
    }
    Ok(())
}

#[test]
fn native_proxy_environment_preserves_payload_framing_and_connection_policy() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/env module directory"]
fn real_apache_proxy_environment_matches_native_payload_and_presence_flags() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    let cases = [
        ("SetEnv proxy-nokeepalive 0", true),
        ("SetEnv proxy-initial-not-pooled 0", true),
        ("SetEnv proxy-nokeepalive 1", true),
        ("SetEnv PROXY-NOKEEPALIVE 0", true),
        ("SetEnv proxy-sendcl 0\nSetEnv proxy-sendchunked 1", false),
        ("SetEnv proxy-sendcl 0\nSetEnv proxy-sendchunks 1", false),
        ("SetEnv proxy-sendchunks 1", false),
    ];
    for (flags, closed) in cases {
        let s = common::Scratch::new()?;
        let backend = BodyBackend::start()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let text = apache(flags)
            .replace("127.0.0.1:18080", &baseline.to_string())
            .replace(
                "http://127.0.0.1:5880/",
                &format!("http://{}/", backend.address),
            )
            .replace("disablereuse=on", "disablereuse=off");
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let profile=(deployment(&source,s.path(),&[(crate::scopes(&source)[0],"http://public.test")])+
            "proxy_environment_policy='zubio_proxy_environment_v1'\nproxy_policy='zubio_proxy_paths_v1'\n")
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
                ("env_module", "mod_env.so"),
                ("proxy_module", "mod_proxy.so"),
                ("proxy_http_module", "mod_proxy_http.so"),
            ] {
                command.arg("-C").arg(format!(
                    "LoadModule {module} {}",
                    modules.join(file).display()
                ));
            }
            for setting in [
                "ServerName public.test".to_owned(),
                format!("PidFile {}/apache.pid", s.path().display()),
                format!("ErrorLog {}/apache.error", s.path().display()),
                format!("DefaultRuntimeDir {}", s.path().display()),
            ] {
                command.arg("-C").arg(setting);
            }
            drop(original);
            let mut process = Process::start(command, &s, "environment-apache", &launch)?;
            process.ready(baseline)?;
            apache_process = Some(process);
        } else {
            drop(original);
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "environment-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            let mut ids = BTreeSet::new();
            for chunked in [false, true] {
                for size in [32, 32768] {
                    let body = "x".repeat(size);
                    let (framing, payload) = if chunked {
                        (
                            "Transfer-Encoding: chunked\r\n".to_owned(),
                            format!("{size:x}\r\n{body}\r\n0\r\n\r\n"),
                        )
                    } else {
                        (format!("Content-Length: {size}\r\n"), body.clone())
                    };
                    let request = format!(
                        "POST /upload HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n{framing}\r\n{payload}"
                    );
                    let response = request_from(address, "127.0.0.1".parse()?, request.as_bytes())?;
                    let (head, result) = response.split_once("\r\n\r\n").ok_or("no response")?;
                    assert_eq!(
                        head.split_whitespace().nth(1),
                        Some("200"),
                        "{flags}: {head}"
                    );
                    assert!(result.contains(&format!("bytes={size}\n")), "{result}");
                    assert!(
                        result.contains(&format!("sha256={}\n", digest(body.as_bytes()))),
                        "{result}"
                    );
                    if address == candidate {
                        let expected = if chunked { "chunked" } else { "length" };
                        assert!(
                            result.contains(&format!("framing={expected}\n")),
                            "{result}"
                        );
                    }
                    ids.insert(
                        result
                            .lines()
                            .find_map(|s| s.strip_prefix("connection="))
                            .ok_or("no connection id")?
                            .to_owned(),
                    );
                }
            }
            if closed {
                assert_eq!(ids.len(), 4, "{address} {flags}: connection was reused");
            } else if address == candidate {
                assert_eq!(ids.len(), 1, "stream flags changed native reuse");
            }
        }
        drop(apache_process);
    }
    Ok(())
}
