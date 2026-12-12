use super::*;
use crate::static_transport_migration::{TRANSPORT, profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

struct Trap {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Trap {
    fn start(launch: &common::ProcessLock) -> Result<Self> {
        let listener = common::reserve_listener("127.0.0.1:0", launch)?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        count.fetch_add(1, Ordering::SeqCst);
                        drop(socket);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            address,
            accepted,
            stop,
            thread: Some(thread),
        })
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
fn compiled_static_transport_rejects_encoded_separators_and_never_opens_upstream_tls() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed Apache SSL/include/setenvif/proxy modules; unprivileged private networking"]
fn real_apache_static_transport_records_strict_separator_adoption_and_unused_tls_control() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}
fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let trap = Trap::start(&launch)?;
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let mut text = source(&s)?.replace("127.0.0.1:18080", &baseline.to_string());
    for file in [
        "public/folder/file.txt",
        "public/a%2fb.txt",
        "public/a%2Fb.txt",
    ] {
        s.write(file, "ordinary static body")?;
    }
    text.push_str(&format!("<VirtualHost {baseline}>\nServerName upstream-control.test\n{TRANSPORT}ProxyPass / https://{}/ disablereuse=on\nProxyTimeout 2\n</VirtualHost>\n",trap.address));
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(
        r.clone(),
        profile(&r, &s)
            .replace("127.0.0.1:19090", &candidate.to_string())
            .as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    let mut apache = None;
    if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        for (name, file) in [
            ("ssl_module", "mod_ssl.so"),
            ("include_module", "mod_include.so"),
            ("setenvif_module", "mod_setenvif.so"),
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {name} {:?}",
                required("ZUBIO_TEST_APACHE_MODULES")?.join(file)
            ));
        }
        cmd.arg("-C").arg("SSLSessionCache none");
        drop(original);
        let mut p = Process::start(cmd, &s, "static-transport-apache", &launch)?;
        p.ready(baseline)?;
        apache = Some(p);
    } else {
        drop(original);
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "static-transport-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for method in ["GET", "HEAD"] {
        for (path, encoded) in [
            ("/folder/file.txt", false),
            ("/folder/file.txt?ignored=%2f", false),
            ("/a%2fb.txt", true),
            ("/a%2Fb.txt", true),
        ] {
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                let response = request_from(
                    address,
                    "127.0.0.1".parse()?,
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )?;
                let status = if address == candidate && encoded {
                    400
                } else {
                    200
                };
                assert_eq!(
                    response.split_whitespace().nth(1),
                    Some(status.to_string().as_str()),
                    "{path} native={}",
                    address == candidate
                );
                if status == 200 {
                    assert_eq!(
                        response.split_once("\r\n\r\n").ok_or("head")?.1,
                        if method == "HEAD" {
                            ""
                        } else {
                            "ordinary static body"
                        }
                    );
                }
            }
        }
    }
    assert_eq!(trap.accepted.load(Ordering::SeqCst), 0);
    if with_apache {
        let response = request_from(
            baseline,
            "127.0.0.1".parse()?,
            b"GET / HTTP/1.1\r\nHost: upstream-control.test\r\nConnection: close\r\n\r\n",
        )?;
        // The owned trap closes during the TLS handshake. Apache reports that
        // SSL negotiation failure as 500; successful HTTP proxying is not expected.
        assert_eq!(response.split_whitespace().nth(1), Some("500"));
        assert!(
            trap.accepted.load(Ordering::SeqCst) >= 1,
            "the source TLS control must attempt its explicit local backend"
        );
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
