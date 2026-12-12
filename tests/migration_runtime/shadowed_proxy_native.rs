use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_shadowed_proxy_keeps_only_the_winning_http_upstream() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache proxy modules and unprivileged private networking"]
fn real_apache_shadowed_proxy_keeps_the_root_winner_while_reversed_controls_dispatch() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for pattern in ["/(.*)", "^/(.*)", "^/(.*)$"] {
        let s = common::Scratch::new()?;
        let winning = Backend::start(&s, false)?;
        let dead = Backend::start(&s, false)?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let root = format!("ProxyPass / {} disablereuse=on\n", winning.apache);
        let capture = format!("ProxyPassMatch {pattern} {}dead/$1 nocanon\n", dead.apache);
        let text = format!(
            "Listen {baseline}\nProxyRequests Off\nProxyPreserveHost Off\n<VirtualHost {baseline}>\nServerName public.test\n{root}{capture}</VirtualHost>\n<VirtualHost {baseline}>\nServerName control.test\n{capture}{root}</VirtualHost>\n"
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let fingerprint = r.source_sha256.clone();
        let p=(deployment(&r,s.path(),&[(scopes(&r)[0],"http://public.test")])+"proxy_policy='zubio_proxy_paths_v1'\nproxy_shadow_policy='zubio_shadowed_proxy_v1'\n")
            .replace("127.0.0.1:19090",&candidate.to_string())
            .replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let native = c.candidate().ok_or("candidate")?;
        assert!(!native.contains(&dead.apache) && !native.contains("$1"));
        let config = s.write("native.toml", native)?;
        let mut source = if with_apache {
            let cmd = source_command(SourceKind::Apache, &text, &s)?;
            drop(original);
            let mut p = Process::start(cmd, &s, "shadowed-proxy-apache", &launch)?;
            p.ready(baseline)?;
            Some(p)
        } else {
            drop(original);
            None
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut daemon = Process::start(cmd, &s, "shadowed-proxy-native", &launch)?;
        drop(launch);
        daemon.ready(candidate)?;
        let mut requests = 0;
        for method in ["GET", "HEAD", "POST"] {
            for path in ["/", "/assets/check.txt?key=value", "/some%20name"] {
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("response")?;
                    assert_eq!(head.split_whitespace().nth(1), Some("200"));
                    assert_eq!(
                        body,
                        if method == "HEAD" {
                            String::new()
                        } else {
                            format!(
                                "target={path}\nhost={}\n",
                                winning
                                    .apache
                                    .trim_start_matches("http://")
                                    .trim_end_matches('/')
                            )
                        }
                    );
                    requests += 1;
                }
            }
        }
        assert_eq!(winning.accepted.load(Ordering::SeqCst), requests);
        assert_eq!(
            dead.accepted.load(Ordering::SeqCst),
            0,
            "shadowed worker was dispatched"
        );
        if with_apache {
            let response = request_from(
                baseline,
                "127.0.0.1".parse()?,
                b"GET /positive HTTP/1.1\r\nHost: control.test\r\nConnection: close\r\n\r\n",
            )?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert!(
                response
                    .split_once("\r\n\r\n")
                    .ok_or("control")?
                    .1
                    .starts_with("target=/dead/positive\n")
            );
            assert_eq!(dead.accepted.load(Ordering::SeqCst), 1);
            assert_eq!(winning.accepted.load(Ordering::SeqCst), requests);
        }
        let before = winning.accepted.load(Ordering::SeqCst);
        for (method, path, expected) in [
            ("GET", "/.env", 403),
            ("TRACE", "/", 405),
            ("GET", "/a%2Fb%00", 400),
        ] {
            let response = request_from(
                candidate,
                "127.0.0.1".parse()?,
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )?;
            assert_eq!(
                response.split_whitespace().nth(1),
                Some(expected.to_string().as_str())
            );
        }
        assert_eq!(winning.accepted.load(Ordering::SeqCst), before);
        assert_eq!(
            dead.accepted.load(Ordering::SeqCst),
            usize::from(with_apache)
        );
        assert!(daemon.child.try_wait()?.is_none());
        if let Some(p) = &mut source {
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
    Ok(())
}
