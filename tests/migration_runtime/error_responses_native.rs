use super::*;
use crate::error_response_migration::{DOCS, profile};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_error_replacement_keeps_redirects_and_bounded_native_frontend_denials() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache alias module; unprivileged private networking"]
fn real_apache_custom_errors_remain_active_while_explicit_native_replacement_is_bounded() -> Result
{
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
fn status(response: &str) -> Result<u16> {
    Ok(response
        .split_whitespace()
        .nth(1)
        .ok_or("status")?
        .parse()?)
}

fn compare(with_apache: bool) -> Result {
    for global in [false, true] {
        let s = common::Scratch::new()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let text = format!(
            "Listen {baseline}\nHeader always set X-Error-Policy retained\n{}<VirtualHost {baseline}>\nServerName public.test\nRedirect permanent / https://public.test/live/\n{}{}\n</VirtualHost>\n<VirtualHost {baseline}>\nServerName plain.test\nRedirect permanent / https://public.test/live/\nErrorDocument 403 default\nErrorDocument 404 default\n</VirtualHost>\n",
            if global { DOCS } else { "" },
            crate::shadowed_redirect_migration::MATCH,
            if global { "" } else { DOCS }
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let sha = r.source_sha256.clone();
        let p = (profile(&r, &s) + "redirect_shadow_policy='zubio_shadowed_redirect_v1'\n")
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let native = c.candidate().ok_or("candidate")?;
        assert!(!native.contains("errors/") && !native.contains("archive.test"));
        let config = s.write("native.toml", native)?;
        let mut source = if with_apache {
            let cmd = source_command(SourceKind::Apache, &text, &s)?;
            drop(original);
            let mut p = Process::start(cmd, &s, "error-apache", &launch)?;
            p.ready(baseline)?;
            Some(p)
        } else {
            drop(original);
            None
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut daemon = Process::start(cmd, &s, "error-native", &launch)?;
        drop(launch);
        daemon.ready(candidate)?;
        for method in ["GET", "HEAD", "POST"] {
            for (path, expected, source_status) in [
                ("/", 301, 301),
                ("/missing?query=1", 301, 301),
                ("/errors/not-found.html", 301, 301),
                ("/a%2Fb", 400, 404),
                ("/%00", 400, 404),
                ("/%2e%2e/", 400, 400),
                ("/.env", 403, 301),
                ("/a%5Cb", 400, 301),
            ] {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let response = request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                assert_eq!(status(&response)?, expected, "native {method} {path}");
                assert!(response.ends_with("\r\n\r\n"));
                assert_eq!(
                    field(&response, "location"),
                    if expected == 301 {
                        Some(format!(
                            "https://public.test/live/{}",
                            path.trim_start_matches('/')
                        ))
                    } else {
                        None
                    }
                    .as_deref()
                );
                if with_apache {
                    let custom = request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                    assert_eq!(status(&custom)?, source_status, "source {method} {path}");
                    if path == "/a%2Fb" || path == "/%00" {
                        let plain = request_from(
                            baseline,
                            "127.0.0.1".parse()?,
                            request
                                .replace("Host: public.test", "Host: plain.test")
                                .as_bytes(),
                        )?;
                        assert_eq!(status(&plain)?, 404);
                        assert!(field(&custom, "location").is_none());
                        // Apache's failed internal error redirect preserves
                        // 404 and changes its body. The native policy explicitly
                        // retains 400 with an empty body for the malformed URI.
                        if method != "HEAD" {
                            assert_ne!(
                                custom.split_once("\r\n\r\n").ok_or("head")?.1,
                                plain.split_once("\r\n\r\n").ok_or("head")?.1
                            );
                        }
                    }
                }
            }
        }
        let duplicate=request_from(candidate,"127.0.0.1".parse()?,b"POST / HTTP/1.1\r\nHost: public.test\r\nAuthorization: one\r\nAuthorization: two\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
        assert_eq!(status(&duplicate)?, 400);
        assert!(!duplicate.contains("100 Continue"));
        assert!(daemon.child.try_wait()?.is_none());
        if let Some(p) = &mut source {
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
