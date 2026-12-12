use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn native_root_proxy_content_inactivity_preserves_backend_and_protected_resources() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and autoindex/dir/proxy module directory"]
fn real_apache_root_proxy_skips_directory_match_and_autoindex_and_preserves_native_protection()
-> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for pattern in [".*", "^/.*$", "/\\.(git|svn|hg)(/|$)"] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, unix)?;
            let root = s.path().join("web");
            s.write("web/listing/asset.txt", "local-file-sentinel")?;
            s.write("web/listing/header.html", "header-sentinel")?;
            s.write("web/listing/footer.html", "footer-sentinel")?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let text=(format!("DocumentRoot {root:?}\n<Directory {root:?}>\nOptions Indexes\nAllowOverride All\nRequire all granted\n</Directory>\n<DirectoryMatch {pattern}>\nRequire all denied\n</DirectoryMatch>\n{}",crate::proxy_content_migration::DECORATION)+&apache("Header always set X-Active retained"))
                .replace("127.0.0.1:18080",&baseline.to_string()).replace("http://127.0.0.1:5880/",&backend.apache);
            let r = inspect(&s, SourceKind::Apache, &text)?;
            let fingerprint = r.source_sha256.clone();
            let p = (deployment(
                &r,
                s.path(),
                &[(crate::scopes(&r)[0], "http://public.test")],
            ) + if unix {
                ""
            } else {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            })
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
            let c = migration::compile(r, p.as_bytes());
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reason
                        == Some(
                            "qualified_apache_root_proxy_bypasses_directory_match_and_autoindex"
                        ))
                    .count(),
                10
            );
            let config = s.write("native.toml", c.candidate().ok_or("no candidate")?)?;
            let emitted: serde_json::Value =
                crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
            assert_eq!(
                emitted["sites"][0]["routes"].as_array().map(Vec::len),
                Some(1)
            );
            let authority = emitted["upstreams"][0]["authority"]
                .as_str()
                .ok_or("no authority")?;
            let mut apache_process = None;
            if with_apache {
                let mut command = source_command(SourceKind::Apache, &text, &s)?;
                let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
                for module in ["dir", "autoindex"] {
                    command.arg("-C").arg(format!(
                        "LoadModule {module}_module {}",
                        modules.join(format!("mod_{module}.so")).display()
                    ));
                }
                drop(original);
                let mut p = Process::start(command, &s, "content-apache", &launch)?;
                p.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "content-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            for (native, address) in
                std::iter::once((true, candidate)).chain(with_apache.then_some((false, baseline)))
            {
                for path in [
                    "/",
                    "/listing/",
                    "/listing/?C=N;O=D",
                    "/listing/asset.txt",
                    "/missing/",
                    "/nested/file",
                    "/.git/config",
                ] {
                    for method in ["GET", "HEAD"] {
                        let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                        if native && path == "/.git/config" {
                            assert!(response.starts_with("HTTP/1.1 403 "));
                            continue;
                        }
                        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
                        let (_, body) = response.split_once("\r\n\r\n").ok_or("no head")?;
                        if method == "HEAD" {
                            assert!(body.is_empty());
                        } else {
                            assert_eq!(body, format!("target={path}\nhost={authority}\n"));
                        }
                        assert!(
                            !response.contains("local-file-sentinel")
                                && !response.contains("header-sentinel")
                                && !response.contains("footer-sentinel")
                        );
                    }
                }
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 26 } else { 12 }
            );
            assert!(native.child.try_wait()?.is_none());
            if let Some(p) = apache_process.as_mut() {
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
