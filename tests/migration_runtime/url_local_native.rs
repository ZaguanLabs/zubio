use super::*;
use crate::url_local_migration::location;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn converted_url_local_guards_enforce_prefixes_and_never_dispatch_denials() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache proxy/authz_host/remoteip modules; unprivileged private networking"]
fn real_apache_converted_url_local_guards_preserve_proxy_admission_and_redirect_boundary() -> Result
{
    assert!(
        !rustix::process::geteuid().is_root(),
        "run fixture unprivileged"
    );
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(&s, unix)?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let text = format!(
            "RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1/32\n{}{}<VirtualHost {baseline}>\nServerName redirect.test\n{}Redirect permanent /private https://redirect.test/landing\n</VirtualHost>\n",
            location("/global", false),
            apache(&location("/private/", true))
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache),
            location("/private", false)
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let profile = (deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "url_local_policy='zubio_url_local_v1'\nclient_ip_policy='zubio_remoteip_v1'\n"
            + if unix {
                ""
            } else {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            })
        .replace("127.0.0.1:19090", &candidate.to_string())
        .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let c = migration::compile(source, profile.as_bytes());
        assert!(
            c.report.candidate_ready,
            "unix={unix} {:?} {:?}",
            c.report.issues, c.report.native_diagnostics
        );
        assert_eq!(
            c.report
                .rules
                .iter()
                .filter(|r| !r.mapped_scopes.is_empty())
                .count(),
            5
        );
        let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
        let mut apache_process = None;
        if with_apache {
            let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
            cmd.arg("-C").arg(format!(
                "LoadModule remoteip_module {:?}",
                required("ZUBIO_TEST_APACHE_MODULES")?.join("mod_remoteip.so")
            ));
            drop(original);
            let mut p = Process::start(cmd, &s, "url-local-apache", &launch)?;
            p.ready(baseline)?;
            apache_process = Some(p);
        } else {
            drop(original);
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(cmd, &s, "url-local-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            for (path, restricted) in [
                ("/global", true),
                ("/global/child", true),
                ("/%67lobal/child", true),
                ("/global//child", true),
                ("/global/child?q=1", true),
                ("/global-other", false),
                ("/private", false),
                ("/private/", true),
                ("/private/child", true),
                ("/public", false),
            ] {
                for (peer, header, remote) in [
                    ("127.0.0.1", "", false),
                    ("127.0.0.1", "X-Forwarded-For: 198.51.100.2\r\n", true),
                    ("127.0.0.2", "X-Forwarded-For: 198.51.100.2\r\n", false),
                    ("127.0.0.1", "Forwarded: for=198.51.100.2\r\n", false),
                    ("127.0.0.1", "X-Forwarded-For: 127.0.0.2\r\n", false),
                ] {
                    for method in ["GET", "HEAD", "POST"] {
                        let denied = restricted && remote;
                        let before = backend.accepted.load(Ordering::SeqCst);
                        let response=request_from(address,peer.parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\nContent-Length: 0\r\n{header}\r\n").as_bytes())?;
                        assert!(
                            response.starts_with(if denied {
                                "HTTP/1.1 403 "
                            } else {
                                "HTTP/1.1 200 "
                            }),
                            "path={path} method={method} peer={peer} expected_denial={denied} response={response}"
                        );
                        assert_eq!(
                            backend.accepted.load(Ordering::SeqCst) - before,
                            usize::from(!denied)
                        );
                        if !denied && method != "HEAD" {
                            assert!(response.contains("target=") && response.contains("host="));
                        }
                    }
                }
            }
        }
        if with_apache {
            // This source-only translation redirect bypasses Require local.
            // The compiler must keep such mixed phases outside the accepted subset.
            let before = backend.accepted.load(Ordering::SeqCst);
            let response=request_from(baseline,"127.0.0.1".parse()?,b"GET /private HTTP/1.1\r\nHost: redirect.test\r\nX-Forwarded-For: 198.51.100.2\r\nConnection: close\r\n\r\n")?;
            assert!(response.starts_with("HTTP/1.1 301 "), "{response}");
            assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
        }
        drop(native);
        drop(apache_process);
    }
    Ok(())
}
