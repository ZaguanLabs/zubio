use super::*;
use crate::shadowed_redirect_migration::{MATCH, REASON, ROOT, profile};
use zubio_migrate::discovery::SourceKind;

#[test]
fn compiled_shadowed_redirects_preserve_only_the_winning_literal_target() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache alias module; unprivileged private networking"]
fn real_apache_shadowed_capture_redirects_match_native_and_reversed_controls_win() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn field<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn compare(with_apache: bool) -> Result {
    for (prefix, body, suffix) in [
        (String::new(), ROOT.to_owned() + MATCH, String::new()),
        (ROOT.to_owned() + MATCH, String::new(), String::new()),
        (MATCH.to_owned(), ROOT.to_owned(), String::new()),
        (String::new(), ROOT.to_owned(), MATCH.to_owned()),
    ] {
        let s = common::Scratch::new()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let text = format!(
            "Listen {baseline}\nHeader always set X-Shadow retained\n{prefix}<VirtualHost {baseline}>\nServerName public.test\n{body}</VirtualHost>\n<VirtualHost {baseline}>\nServerName reverse.test\n{MATCH}{ROOT}</VirtualHost>\n<VirtualHost {baseline}>\nServerName inherited.test\n{MATCH}</VirtualHost>\n{suffix}"
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let sha = r.source_sha256.clone();
        let p = profile(&r, &s)
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let c = zubio_migrate::migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(
            c.report
                .rules
                .iter()
                .filter(|row| row.inactive_reason == Some(REASON))
                .count(),
            1
        );
        let native = c.candidate().ok_or("candidate")?;
        assert!(!native.contains("archive.test") && !native.contains("$1"));
        let config = s.write("native.toml", native)?;
        let mut apache = if with_apache {
            let cmd = source_command(SourceKind::Apache, &text, &s)?;
            drop(original);
            let mut p = Process::start(cmd, &s, "shadow-apache", &launch)?;
            p.ready(baseline)?;
            Some(p)
        } else {
            drop(original);
            None
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut daemon = Process::start(cmd, &s, "shadow-native", &launch)?;
        drop(launch);
        daemon.ready(candidate)?;
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            for path in [
                "/",
                "/plain.txt",
                "/nested/path/",
                "/some%20name?q=1",
                "/caf%C3%A9",
                "/a/b/c.txt?one=two",
                "/page.shtml",
                "/index.php",
            ] {
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                    assert!(response.starts_with("HTTP/1.1 301 "), "{method} {path}");
                    assert_eq!(
                        field(&response, "location"),
                        Some(
                            format!(
                                "https://public.test/live/{}",
                                path.trim_start_matches('/').replace("%C3%A9", "%c3%a9")
                            )
                            .as_str()
                        ),
                        "{method} {path} native={}",
                        address == candidate
                    );
                    assert_eq!(field(&response, "x-shadow"), Some("retained"));
                    assert!(!response.contains("archive.test"));
                    if address == candidate {
                        assert!(response.ends_with("\r\n\r\n"));
                    }
                }
            }
        }
        if with_apache {
            for host in ["reverse.test", "inherited.test"] {
                for path in ["/", "/plain.txt", "/some%20name?key=value"] {
                    let response = request_from(
                        baseline,
                        "127.0.0.1".parse()?,
                        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )?;
                    assert!(response.starts_with("HTTP/1.1 301 "));
                    // Reversed order must select the capture target. The
                    // original query remains outside the captured path.
                    let expected = format!(
                        "https://archive.test/capture/{}",
                        path.trim_start_matches('/')
                    );
                    assert_eq!(
                        field(&response, "location"),
                        Some(expected.as_str()),
                        "{host} {path}"
                    );
                }
            }
        }
        let protected = request_from(
            candidate,
            "127.0.0.1".parse()?,
            b"GET /.env HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
        )?;
        assert!(protected.starts_with("HTTP/1.1 403 "));
        assert!(daemon.child.try_wait()?.is_none());
        if let Some(p) = &mut apache {
            assert!(p.child.try_wait()?.is_none());
        }
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        assert_eq!(inspect(&s, SourceKind::Apache, &text)?.source_sha256, sha);
    }
    Ok(())
}
