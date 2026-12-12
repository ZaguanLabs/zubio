use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

/// Owned FastCGI responder: counts dispatch without running PHP or opening scripts.
pub(super) struct Trap {
    pub(super) path: PathBuf,
    pub(super) accepted: Arc<AtomicUsize>,
    pub(super) complete: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Trap {
    pub(super) fn start(s: &common::Scratch) -> Result<Self> {
        let path = s.path().join("fpm.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let complete = Arc::new(AtomicUsize::new(0));
        let done = complete.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut socket = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                count.fetch_add(1, Ordering::SeqCst);
                let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
                if Self::reply(&mut socket).is_ok() {
                    done.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Ok(Self {
            path,
            accepted,
            complete,
            stop,
            thread: Some(thread),
        })
    }
    fn reply(socket: &mut std::os::unix::net::UnixStream) -> io::Result<()> {
        for _ in 0..256 {
            let mut h = [0u8; 8];
            socket.read_exact(&mut h)?;
            if h[0] != 1 || h[2..4] != [0, 1] {
                return Err(io::Error::other("fixture FastCGI identity"));
            }
            let length = usize::from(u16::from_be_bytes([h[4], h[5]]));
            let mut remaining = length + usize::from(h[6]);
            let mut scratch = [0; 4096];
            while remaining != 0 {
                let n = remaining.min(scratch.len());
                socket.read_exact(&mut scratch[..n])?;
                remaining -= n;
            }
            if h[1] == 5 && length == 0 {
                let body = b"Content-Type: text/plain\r\n\r\nfcgi-dispatch-positive\n";
                let n = u16::try_from(body.len()).map_err(io::Error::other)?;
                let [high, low] = n.to_be_bytes();
                socket.write_all(&[1, 6, 0, 1, high, low, 0, 0])?;
                socket.write_all(body)?;
                socket.write_all(&[
                    1, 6, 0, 1, 0, 0, 0, 0, 1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ])?;
                return Ok(());
            }
        }
        Err(io::Error::other("fixture FastCGI record budget"))
    }
}
impl Drop for Trap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn compiled_root_proxy_never_contacts_dormant_php_filesmatch_sockets() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache proxy_fcgi/MIME/proxy modules and unprivileged private networking"]
fn real_apache_root_proxy_skips_php_filesmatch_but_local_control_dispatches_fcgi() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for pattern in [r"\.php$", r"\.(php|phar)$"] {
        for unix in [false, true] {
            let s = common::Scratch::new()?;
            let trap = Trap::start(&s)?;
            let backend = Backend::start(&s, unix)?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let root = s.path().join("public");
            s.write("public/worker.php", "local PHP source sentinel")?;
            s.write("public/worker.phar", "local PHAR source sentinel")?;
            let mime = s.write("source/types", "text/plain txt\n")?;
            let handler = crate::proxy_php_handlers_migration::section(
                pattern,
                trap.path.to_str().ok_or("socket path")?,
            );
            let text = format!(
                "TypesConfig {mime:?}\nDocumentRoot {root:?}\n<Directory {root:?}>\nAllowOverride None\nRequire all granted\n</Directory>\n{handler}{}<VirtualHost {baseline}>\nServerName local.test\n</VirtualHost>\n",
                apache("")
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &backend.apache)
            );
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let fingerprint = source.source_sha256.clone();
            let profile = (deployment(
                &source,
                s.path(),
                &[(scopes(&source)[0], "http://public.test")],
            ) + "proxy_mime_policy='zubio_proxy_mime_v1'\n")
                .replace("127.0.0.1:19090", &candidate.to_string())
                .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
            let c = migration::compile(source, profile.as_bytes());
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .filter(
                        |r| r.inactive_reason == Some(crate::proxy_php_handlers_migration::REASON)
                    )
                    .count(),
                2
            );
            let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
            let mut apache_process = None;
            if with_apache {
                let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
                cmd.arg("-C").arg(format!(
                    "LoadModule proxy_fcgi_module {:?}",
                    required("ZUBIO_TEST_APACHE_MODULES")?.join("mod_proxy_fcgi.so")
                ));
                drop(original);
                let mut p = Process::start(cmd, &s, "php-handlers-apache", &launch)?;
                p.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
            cmd.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(cmd, &s, "php-handlers-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let paths = [
                "/worker.php",
                "/worker.phar",
                "/missing.php",
                "/nested/worker.php",
                "/WORKER.PHP",
                "/worker.php/extra",
                "/worker.php?fixture=1",
                "/worker%2ephp",
                "/worker.phar.txt",
                "/plain.txt",
            ];
            let mut expected = std::collections::BTreeMap::new();
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                for method in ["GET", "HEAD", "POST"] {
                    for path in paths {
                        let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                        assert!(
                            response.starts_with("HTTP/1.1 200 "),
                            "pattern={pattern} native={} {method} {path}",
                            address == candidate
                        );
                        let body = response.split_once("\r\n\r\n").ok_or("head")?.1.to_owned();
                        if method == "HEAD" {
                            assert!(body.is_empty());
                        } else {
                            assert!(body.starts_with("target=") && body.contains("\nhost="));
                        }
                        assert!(
                            !response.contains("source sentinel")
                                && !response.contains("fcgi-dispatch-positive")
                        );
                        if address == candidate {
                            expected.insert((method, path), body);
                        } else {
                            assert_eq!(
                                expected.get(&(method, path)),
                                Some(&body),
                                "{method} {path}"
                            );
                        }
                    }
                }
            }
            assert_eq!(
                trap.accepted.load(Ordering::SeqCst),
                0,
                "root proxies must never acquire FastCGI"
            );
            assert_eq!(trap.complete.load(Ordering::SeqCst), 0);
            if with_apache {
                let response = request_from(
                    baseline,
                    "127.0.0.1".parse()?,
                    b"GET /worker.php HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n",
                )?;
                assert!(
                    response.starts_with("HTTP/1.1 200 ")
                        && response.contains("fcgi-dispatch-positive")
                );
                assert!(!response.contains("source sentinel"));
                assert_eq!(trap.accepted.load(Ordering::SeqCst), 1);
                let deadline = Instant::now() + Duration::from_secs(1);
                while trap.complete.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(trap.complete.load(Ordering::SeqCst), 1);
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 60 } else { 30 }
            );
            assert!(native.child.try_wait()?.is_none());
            if let Some(p) = &mut apache_process {
                assert!(p.child.try_wait()?.is_none());
            }
            assert_eq!(
                fs::read_to_string(s.path().join("source/server.conf"))?,
                text
            );
            assert_eq!(
                inspect(&s, SourceKind::Apache, &text)?.source_sha256,
                fingerprint
            );
        }
    }
    Ok(())
}
