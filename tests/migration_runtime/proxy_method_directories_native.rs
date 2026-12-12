use super::*;
use crate::proxy_method_directories_migration::{REASON, section};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn root_proxy_method_directories_preserve_methods_metadata_and_url_guards() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache proxy/remoteip/negotiation/include modules; unprivileged private networking"]
fn real_apache_root_proxy_skips_method_directories_while_local_controls_enforce_them() -> Result {
    assert!(
        !rustix::process::geteuid().is_root(),
        "run fixture unprivileged"
    );
    compare(true)
}

fn field<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split_once("\r\n\r\n")?
        .0
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for scoped in [false, true] {
            for glob in [false, true] {
                let s = common::Scratch::new()?;
                let backend = Backend::start(&s, unix)?;
                let physical = s.path().join("sites/alpha/public");
                s.write("sites/alpha/public/plain.txt", "local-file-sentinel")?;
                s.write(
                    "sites/alpha/public/protected/blocked.txt",
                    "local-private-sentinel",
                )?;
                s.write(
                    "sites/alpha/public/protected/.htaccess",
                    "Require all denied\n",
                )?;
                let pattern = if glob {
                    s.path().join("sites/*/public")
                } else {
                    physical.clone()
                };
                let policy = section(pattern.to_str().ok_or("pattern")?);
                let mime = s.write(
                    "source/mime.types",
                    "text/plain txt\ntext/html html shtml\n",
                )?;
                let launch = common::process_lock();
                let original = common::reserve_listener("127.0.0.1:0", &launch)?;
                let baseline = original.local_addr()?;
                let target = common::reserve_listener("127.0.0.1:0", &launch)?;
                let candidate = target.local_addr()?;
                let guards = crate::url_local_migration::location("/internal", false);
                let extra = if scoped {
                    policy.clone() + &guards
                } else {
                    guards
                };
                let text = format!(
                    "TypesConfig {mime:?}\nDocumentRoot {physical:?}\nRemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1/32\n{}{}<VirtualHost {baseline}>\nServerName local.test\n{}</VirtualHost>\n",
                    if scoped { "" } else { &policy },
                    apache(&extra)
                        .replace("127.0.0.1:18080", &baseline.to_string())
                        .replace("http://127.0.0.1:5880/", &backend.apache),
                    if scoped { &policy } else { "" }
                );
                let source = inspect(&s, SourceKind::Apache, &text)?;
                let scope = scopes(&source)[0];
                let profile=(deployment(&source,s.path(),&[(scope,"http://public.test")])+"url_local_policy='zubio_url_local_v1'\nclient_ip_policy='zubio_remoteip_v1'\nproxy_mime_policy='zubio_proxy_mime_v1'\n"+if unix {""}else{"proxy_policy='zubio_proxy_paths_v1'\n"}).replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
                let c = migration::compile(source, profile.as_bytes());
                assert!(
                    c.report.candidate_ready,
                    "unix={unix} scoped={scoped} glob={glob} {:?}",
                    c.report.issues
                );
                assert_eq!(
                    c.report
                        .rules
                        .iter()
                        .filter(|r| r.inactive_reasons.get(&scope) == Some(&REASON))
                        .count(),
                    4
                );
                assert_eq!(
                    c.report
                        .rules
                        .iter()
                        .filter(|r| r.mapped_scopes == [scope])
                        .count(),
                    2
                );
                let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
                let mut apache_process = None;
                if with_apache {
                    let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
                    for module in ["remoteip", "negotiation", "include"] {
                        cmd.arg("-C").arg(format!(
                            "LoadModule {module}_module {:?}",
                            required("ZUBIO_TEST_APACHE_MODULES")?.join(format!("mod_{module}.so"))
                        ));
                    }
                    drop(original);
                    let mut p = Process::start(cmd, &s, "methods-apache", &launch)?;
                    p.ready(baseline)?;
                    apache_process = Some(p);
                } else {
                    drop(original);
                }
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
                cmd.args(["run", "--config"]).arg(config);
                drop(target);
                let mut native = Process::start(cmd, &s, "methods-native", &launch)?;
                drop(launch);
                native.ready(candidate)?;
                let mut metadata = std::collections::BTreeMap::new();
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
                        for path in [
                            "/plain.txt",
                            "/protected/blocked.txt",
                            "/representation/typed.shtml",
                            "/representation/notmodified.shtml",
                            "/representation/empty.shtml",
                            "/internal/secret",
                            "/internal-other",
                        ] {
                            for remote in [false, true] {
                                let denied = remote && path == "/internal/secret";
                                let expected = if denied {
                                    403
                                } else if path.ends_with("/notmodified.shtml") {
                                    304
                                } else if path.ends_with("/empty.shtml") {
                                    204
                                } else {
                                    200
                                };
                                let header = if remote {
                                    "X-Forwarded-For: 198.51.100.2\r\n"
                                } else {
                                    ""
                                };
                                let before = backend.accepted.load(Ordering::SeqCst);
                                let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\nContent-Length: 0\r\n{header}\r\n").as_bytes())?;
                                assert_eq!(
                                    response
                                        .split_whitespace()
                                        .nth(1)
                                        .ok_or("status")?
                                        .parse::<u16>()?,
                                    expected,
                                    "method={method} path={path} response={response}"
                                );
                                assert_eq!(
                                    backend.accepted.load(Ordering::SeqCst) - before,
                                    usize::from(!denied)
                                );
                                if !denied {
                                    let body = response.split_once("\r\n\r\n").ok_or("head")?.1;
                                    if method == "HEAD" || expected != 200 {
                                        assert!(body.is_empty());
                                    } else if path.starts_with("/representation/") {
                                        assert_eq!(body, proxy_representation_native::BODY);
                                    } else {
                                        assert!(
                                            body.starts_with(&format!("target={path}\nhost="))
                                                && !body.contains("local-file-sentinel")
                                                && !body.contains("local-private-sentinel")
                                        );
                                    }
                                    if path.starts_with("/representation/") {
                                        let fields = ["Content-Type", "ETag", "Last-Modified"]
                                            .map(|name| field(&response, name).map(str::to_owned));
                                        let key = (method, path, remote);
                                        if address == candidate {
                                            metadata.insert(key, fields);
                                        } else {
                                            assert_eq!(metadata.get(&key), Some(&fields));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if with_apache {
                    for (method, expected) in [
                        ("GET", 200),
                        ("HEAD", 200),
                        ("PUT", 403),
                        ("DELETE", 403),
                        ("PATCH", 403),
                    ] {
                        let before = backend.accepted.load(Ordering::SeqCst);
                        let response=request_from(baseline,"127.0.0.1".parse()?,format!("{method} /plain.txt HTTP/1.1\r\nHost: local.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
                        assert_eq!(
                            response
                                .split_whitespace()
                                .nth(1)
                                .ok_or("status")?
                                .parse::<u16>()?,
                            expected,
                            "local method={method} response={response}"
                        );
                        assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
                        if method == "GET" {
                            assert!(response.ends_with("local-file-sentinel"));
                        }
                    }
                    let response=request_from(baseline,"127.0.0.1".parse()?,b"GET /protected/blocked.txt HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n")?;
                    assert!(
                        response.starts_with("HTTP/1.1 403 "),
                        "access-file control {response}"
                    );
                }
                drop(native);
                drop(apache_process);
            }
        }
    }
    Ok(())
}
