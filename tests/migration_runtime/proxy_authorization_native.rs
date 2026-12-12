use super::*;
use crate::proxy_authorization_migration::{REASON, captures};
use zubio_migrate::{discovery::SourceKind, migration};

struct Echo {
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    thread: Option<thread::JoinHandle<()>>,
    url: String,
}
impl Echo {
    fn start(s: &common::Scratch, unix: bool) -> Result<Self> {
        let (listener, url) = if unix {
            let path = s.path().join("auth.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path)?;
            listener.set_nonblocking(true)?;
            (
                Listener::Unix(listener),
                format!("unix:{}|http://backend.test/", path.display()),
            )
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            listener.set_nonblocking(true)?;
            (Listener::Tcp(listener), format!("http://{address}/"))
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
                    let mut b = [0];
                    if !socket.read(&mut b).is_ok_and(|n| n == 1) {
                        break;
                    }
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head);
                let fields = |name: &str| {
                    head.lines()
                        .filter_map(|l| l.split_once(':'))
                        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim().to_owned())
                        .collect::<Vec<_>>()
                };
                let body = if head
                    .lines()
                    .next()
                    .is_some_and(|l| l.contains(" /ssi/probe.shtml "))
                {
                    "<!--#echo var=\"HTTP_AUTHORIZATION\" encoding=\"none\" -->".to_owned()
                } else {
                    serde_json::json!({"authorization":fields("Authorization"),"http_authorization":fields("HTTP_AUTHORIZATION")}).to_string()
                };
                let content_type = if body.starts_with("<!--") {
                    "text/html"
                } else {
                    "application/json"
                };
                let _=socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes());
            }
        });
        Ok(Self {
            stop,
            accepted,
            thread: Some(thread),
            url,
        })
    }
}
impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn converted_authorization_captures_preserve_http_fields_and_url_denials() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache proxy/setenvif/include modules; unprivileged private networking"]
fn real_apache_authorization_capture_inactivity_preserves_http_and_keeps_consuming_controls()
-> Result {
    assert!(
        !rustix::process::geteuid().is_root(),
        "run fixture unprivileged"
    );
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for scoped in [false, true] {
            let s = common::Scratch::new()?;
            let echo = Echo::start(&s, unix)?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let guard = crate::url_local_migration::location("/internal", false);
            let own = if scoped {
                captures().to_owned() + &guard
            } else {
                guard
            };
            let text = format!(
                "RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1/32\n{}{}<VirtualHost {baseline}>\nServerName env.test\n{}Header always set X-Local-Capture \"%{{HTTP_AUTHORIZATION}}e\"\nProxyPass / {} disablereuse=on\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName ssi.test\n{}Options Includes\nSetOutputFilter INCLUDES\nProxyPass / {} disablereuse=on\n</VirtualHost>\n",
                if scoped { "" } else { captures() },
                apache(&own)
                    .replace("127.0.0.1:18080", &baseline.to_string())
                    .replace("http://127.0.0.1:5880/", &echo.url),
                if scoped { captures() } else { "" },
                echo.url,
                if scoped { captures() } else { "" },
                echo.url
            );
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let scope = scopes(&source)[0];
            let profile=(deployment(&source,s.path(),&[(scope,"http://public.test")])+"proxy_authorization_policy='zubio_proxy_authorization_v1'\nurl_local_policy='zubio_url_local_v1'\nclient_ip_policy='zubio_remoteip_v1'\n"+if unix {""}else{"proxy_policy='zubio_proxy_paths_v1'\n"}).replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
            let c = migration::compile(source, profile.as_bytes());
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reasons.get(&scope) == Some(&REASON))
                    .count(),
                2
            );
            let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
            let mut apache_process = None;
            if with_apache {
                let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
                for m in ["remoteip", "setenvif", "include"] {
                    cmd.arg("-C").arg(format!(
                        "LoadModule {m}_module {:?}",
                        required("ZUBIO_TEST_APACHE_MODULES")?.join(format!("mod_{m}.so"))
                    ));
                }
                drop(original);
                let mut p = Process::start(cmd, &s, "authorization-apache", &launch)?;
                p.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
            cmd.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(cmd, &s, "authorization-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let headers = [
                "",
                "Authorization: Basic Zml4dHVyZTph\r\n",
                "authorization: Bearer fixture-one\r\n",
                "AUTHORIZATION: Digest fixture=\"one\", value=\"two\"\r\n",
                "Authorization:\r\n",
                "Authorization: Bearer first\r\nAuthorization: Bearer second\r\n",
                "Authorization: Bearer fixture-one\r\nHTTP_AUTHORIZATION: client-claim\r\n",
                "HTTP_AUTHORIZATION: client-claim\r\n",
            ];
            let mut observed = std::collections::BTreeMap::new();
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                for (index, head) in headers.iter().enumerate() {
                    for method in ["GET", "POST"] {
                        for path in ["/echo", "/internal"] {
                            for remote in [false, true] {
                                let denied = remote && path == "/internal";
                                let duplicate_rejected = address == candidate && index == 5;
                                let forwarded = if remote {
                                    "X-Forwarded-For: 198.51.100.2\r\n"
                                } else {
                                    ""
                                };
                                let before = echo.accepted.load(Ordering::SeqCst);
                                let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n{head}{forwarded}\r\n").as_bytes())?;
                                assert!(
                                    response.starts_with(if duplicate_rejected {
                                        "HTTP/1.1 400 "
                                    } else if denied {
                                        "HTTP/1.1 403 "
                                    } else {
                                        "HTTP/1.1 200 "
                                    }),
                                    "case={index} {response}"
                                );
                                assert_eq!(
                                    echo.accepted.load(Ordering::SeqCst) - before,
                                    usize::from(!denied && !duplicate_rejected)
                                );
                                if !denied && !duplicate_rejected {
                                    let body: serde_json::Value = serde_json::from_str(
                                        response.split_once("\r\n\r\n").ok_or("head")?.1,
                                    )?;
                                    let key = (index, method, path, remote);
                                    if address == candidate {
                                        let expected: Vec<&str> = match index {
                                            0 | 7 => vec![],
                                            1 => vec!["Basic Zml4dHVyZTph"],
                                            2 | 6 => vec!["Bearer fixture-one"],
                                            3 => vec!["Digest fixture=\"one\", value=\"two\""],
                                            4 => vec![""],
                                            5 => vec!["Bearer first", "Bearer second"],
                                            _ => return Err("fixture case".into()),
                                        };
                                        assert_eq!(
                                            body["authorization"],
                                            serde_json::json!(expected)
                                        );
                                        assert_eq!(
                                            body["http_authorization"],
                                            serde_json::json!(if index >= 6 {
                                                vec!["client-claim"]
                                            } else {
                                                vec![]
                                            })
                                        );
                                        observed.insert(key, body);
                                    } else if index == 5 {
                                        // Apache joins these ambiguous fields; native now rejects them.
                                        assert_eq!(
                                            body["authorization"],
                                            serde_json::json!(["Bearer first, Bearer second"])
                                        );
                                    } else {
                                        assert_eq!(
                                            observed.get(&key),
                                            Some(&body),
                                            "case={index} method={method} path={path}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if with_apache {
                let response=request_from(baseline,"127.0.0.1".parse()?,b"GET /echo HTTP/1.1\r\nHost: env.test\r\nAuthorization: Bearer fixture-control\r\nConnection: close\r\n\r\n")?;
                assert!(
                    response
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("X-Local-Capture: Bearer fixture-control")),
                    "capture control {response}"
                );
                let response=request_from(baseline,"127.0.0.1".parse()?,b"GET /ssi/probe.shtml HTTP/1.1\r\nHost: ssi.test\r\nAuthorization: Bearer fixture-control\r\nConnection: close\r\n\r\n")?;
                assert!(
                    response.contains("Bearer fixture-control") && !response.contains("<!--#echo"),
                    "SSI capture consumer {response}"
                );
            }
            drop(native);
            drop(apache_process);
        }
    }
    Ok(())
}
