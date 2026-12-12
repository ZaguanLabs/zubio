use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

fn values<'a>(response: &'a str, name: &str) -> Vec<&'a str> {
    response
        .split_once("\r\n\r\n")
        .map_or("", |(head, _)| head)
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and alias/dir/proxy module directory"]
fn real_apache_root_proxy_precedes_literal_aliases_and_directory_indexes() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    for unix in [false, true] {
        for alias_first in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, unix)?;
            let root = s.path().join("web");
            let shared = s.path().join("shared");
            let file = s.write("local-file", "never serve this local file")?;
            let link = s.path().join("local-link");
            std::os::unix::fs::symlink(&file, &link)?;
            let missing = s.path().join("missing");
            s.write("web/index.php", "never execute this index")?;
            s.write("web/.htaccess", "invalid ignored override")?;
            s.write("shared/index.html", "never serve this alias index")?;
            s.write("shared/asset", "never serve this alias asset")?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let text = (format!(
                "DocumentRoot {root:?}\nAlias /global-file {file:?}\nAlias /global-link {link:?}\nAlias /global-missing {missing:?}\nAlias /global-dir/ \"{}/\"\nDirectoryIndex index.php index.html\n<Directory {root:?}>\nRequire all denied\nAllowOverride All\n</Directory>\n<Directory {shared:?}>\nRequire all denied\n</Directory>\n",
                shared.display()
            ) + &apache(&format!(
                "Alias /site-file {file:?}\nAlias /site-dir/ \"{}/\"\nDirectoryIndex index.php\nHeader always set X-Active retained",
                shared.display()
            )))
            .replace("127.0.0.1:18080", &baseline.to_string())
            .replace("http://127.0.0.1:5880/", &backend.apache);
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
                    .filter(|v| v.inactive_reason
                        == Some("qualified_apache_root_proxy_precedes_alias_and_index"))
                    .count(),
                8
            );
            let config = s.write("native.toml", c.candidate().ok_or("missing candidate")?)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            let mut command = Command::new(required("ZUBIO_TEST_HTTPD")?);
            command
                .args(["-X", "-d"])
                .arg(s.path())
                .arg("-f")
                .arg(s.path().join("source/server.conf"));
            let first = if alias_first {
                ["alias", "dir", "proxy", "proxy_http"]
            } else {
                ["proxy", "proxy_http", "alias", "dir"]
            };
            for module in ["mpm_event", "unixd", "authz_core", "headers"]
                .into_iter()
                .chain(first)
            {
                command.arg("-C").arg(format!(
                    "LoadModule {module}_module {}",
                    modules.join(format!("mod_{module}.so")).display()
                ));
            }
            for directive in [
                "ServerName public.test".to_owned(),
                format!("PidFile {}/apache.pid", s.path().display()),
                format!("ErrorLog {}/apache.error", s.path().display()),
                format!("DefaultRuntimeDir {}", s.path().display()),
            ] {
                command.arg("-C").arg(directive);
            }
            drop(original);
            let mut source = Process::start(command, &s, "translation-apache", &launch)?;
            source.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "translation-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            for path in [
                "/",
                "/global-file",
                "/global-file/extra",
                "/global-link",
                "/global-missing",
                "/global-dir/",
                "/global-dir/asset",
                "/site-file",
                "/site-dir/",
                "/site-dir/asset?keep=1",
                "/missing/",
            ] {
                for method in ["GET", "HEAD"] {
                    let request = format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    );
                    let original =
                        request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                    let generated =
                        request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                    for response in [&original, &generated] {
                        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
                        assert_eq!(values(response, "x-active"), ["retained"]);
                        let body = response
                            .split_once("\r\n\r\n")
                            .ok_or("missing response head")?
                            .1;
                        if method == "HEAD" {
                            assert!(body.is_empty());
                        } else {
                            assert!(body.starts_with(&format!("target={path}\nhost=")), "{body}");
                        }
                        assert!(values(response, "location").is_empty());
                    }
                    for field in ["content-type", "content-length", "set-cookie"] {
                        assert_eq!(
                            values(&original, field),
                            values(&generated, field),
                            "{path} {field}"
                        );
                    }
                    assert_eq!(
                        original.split_once("\r\n\r\n").map(|(_, v)| v),
                        generated.split_once("\r\n\r\n").map(|(_, v)| v)
                    );
                }
            }
            assert_eq!(backend.accepted.load(Ordering::SeqCst), 44);
            assert!(source.child.try_wait()?.is_none());
            assert!(native.child.try_wait()?.is_none());
            assert_eq!(
                fs::read_to_string(s.path().join("web/.htaccess"))?,
                "invalid ignored override"
            );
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
