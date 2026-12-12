use super::*;
use crate::static_alias_migration::{apache_source, profile, with_alias_types};
use zubio_migrate::discovery::SourceKind;

#[test]
#[ignore = "requires explicitly reviewed Apache executable and static/alias module directory"]
fn real_apache_aliases_match_generated_destination_headers_indexes_and_mime() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (redirect, mixed) in [(false, false), (true, false), (false, true)] {
        for trailing in [false, true] {
            let s = common::Scratch::new()?;
            let root = s.path().join("public");
            let shared = s.path().join("shared");
            for (file, data) in [
                ("public/main.html", "main index"),
                ("public/file.sample", "main file"),
                ("shared/shared.html", "alias index"),
                ("shared/file.sample", "alias file"),
                ("shared/folder/shared.html", "nested alias index"),
            ] {
                s.write(file, data)?;
            }
            let mime = s.write("source/mime.types", "text/html html\n")?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let backend = mixed.then(|| Backend::start(&s, false)).transpose()?;
            let mut text = apache_source(&root, &shared, &mime)
                .replace("127.0.0.1:18080", &baseline.to_string());
            text = text.replace("ServerName public.test", &format!("ServerName public.test\n<Directory {:?}>\nRequire all denied\nHeader always set X-Ancestor files-only\n</Directory>", s.path()));
            if !trailing {
                text = text.replace(
                    &format!("Alias /assets/ \"{}/\"", shared.display()),
                    &format!("Alias /assets {shared:?}"),
                );
            }
            if redirect {
                text = text.replace(
                    "ServerName public.test",
                    "ServerName public.test\nRedirect permanent / https://public.test/",
                );
            }
            if let Some(backend) = &backend {
                let target = backend.apache.trim_end_matches('/');
                text = text.replace("ServerName public.test", &format!(
                    "ServerName public.test\nHeader always set X-Global retained\nProxyPass /api/ {target}/backend/\nProxyPassReverse /api/ {target}/backend/\nProxyPass /ws ws://{}/socket\nProxyPassReverse /ws ws://{}/socket\nProxyPass /assets-other {target}/neighbor\nProxyPassReverse /assets-other {target}/neighbor\nProxyPass /asset {target}/partial\nProxyPassReverse /asset {target}/partial",
                    target.trim_start_matches("http://"), target.trim_start_matches("http://"),
                ));
            }
            let captured = inspect(&s, SourceKind::Apache, &text)?;
            let captured = if trailing {
                captured
            } else {
                with_alias_types(&s, captured, "directory")?
            };
            let contract = if redirect {
                format!(
                    "frontend_workers=4\n{}",
                    deployment(
                        &captured,
                        s.path(),
                        &[(crate::scopes(&captured)[0], "http://public.test")],
                    )
                )
            } else {
                profile(&captured, &s, &root, &shared)
            }
            .replace("127.0.0.1:19090", &candidate.to_string());
            let contract = if trailing {
                contract
            } else {
                contract.replace("path='/assets/'", "path='/assets'")
            };
            let contract = if mixed {
                contract.replace(
                    "[sites.files]",
                    "proxy_policy='zubio_proxy_paths_v1'\n[sites.files]",
                )
            } else {
                contract
            };
            let compiled = zubio_migrate::migration::compile(captured, contract.as_bytes());
            assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
            let config = s.write(
                "native.toml",
                compiled.candidate().ok_or("candidate missing")?,
            )?;
            let mut command = Command::new(&httpd);
            command
                .args(["-X", "-d"])
                .arg(s.path())
                .arg("-f")
                .arg(s.path().join("source/server.conf"));
            for (module, file) in [
                ("mpm_event_module", "mod_mpm_event.so"),
                ("unixd_module", "mod_unixd.so"),
                ("authz_core_module", "mod_authz_core.so"),
                ("alias_module", "mod_alias.so"),
                ("headers_module", "mod_headers.so"),
                ("dir_module", "mod_dir.so"),
                ("mime_module", "mod_mime.so"),
            ] {
                command.arg("-C").arg(format!(
                    "LoadModule {module} {}",
                    modules.join(file).display()
                ));
            }
            if mixed {
                for (module, file) in [
                    ("proxy_module", "mod_proxy.so"),
                    ("proxy_http_module", "mod_proxy_http.so"),
                    ("proxy_wstunnel_module", "mod_proxy_wstunnel.so"),
                ] {
                    command.arg("-C").arg(format!(
                        "LoadModule {module} {}",
                        modules.join(file).display()
                    ));
                }
            }
            for value in [
                "ServerName public.test".to_owned(),
                format!("PidFile {}/apache.pid", s.path().display()),
                format!("ErrorLog {}/apache.error", s.path().display()),
                format!("DefaultRuntimeDir {}", s.path().display()),
            ] {
                command.arg("-C").arg(value);
            }
            drop(original);
            let mut apache = Process::start(command, &s, "aliases-apache", &launch)?;
            apache.ready(baseline)?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "aliases-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            for method in ["GET", "HEAD"] {
                let mut paths = vec![
                    "/",
                    "/file.sample",
                    "/assets/",
                    "/assets/file.sample",
                    "/assets/folder/",
                    "/assets/folder?q=%25",
                    "/assets/missing",
                    "/assets-other/file.sample",
                    "/assets",
                ];
                if mixed {
                    paths.extend([
                        "/api/value?q=%25",
                        "/ws",
                        "/ws-more?q=1",
                        "/ws/chat?q=1",
                        "/asset",
                        "/asset/value",
                        "/asset-more",
                        "/assets-other-more",
                        "/api-other",
                        "/assets-other/file.sample",
                    ]);
                }
                for path in paths {
                    let request = format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    );
                    let old = request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                    let new = request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                    let code = old
                        .split_whitespace()
                        .nth(1)
                        .ok_or("source status missing")?;
                    if mixed {
                        let expected = match path {
                            "/assets/folder?q=%25" => "301",
                            "/assets" => {
                                if trailing {
                                    "404"
                                } else {
                                    "301"
                                }
                            }
                            "/assets/missing" | "/api-other" | "/ws-more?q=1" | "/asset-more"
                            | "/assets-other-more" => "404",
                            _ => "200",
                        };
                        assert_eq!(code, expected, "Apache {method} {path}");
                    }
                    assert_eq!(Some(code), new.split_whitespace().nth(1), "{method} {path}");
                    let field = |text: &str, key: &str| {
                        text.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case(key))
                            .map(|(_, value)| value.trim().to_owned())
                    };
                    if code == "200" {
                        assert_eq!(
                            old.split_once("\r\n\r\n").map(|p| p.1),
                            new.split_once("\r\n\r\n").map(|p| p.1),
                            "{path}"
                        );
                        for key in [
                            "content-type",
                            "content-length",
                            "x-source",
                            "x-global",
                            "x-ancestor",
                        ] {
                            assert_eq!(field(&old, key), field(&new, key), "{path} {key}");
                        }
                    }
                    if code == "301" {
                        assert_eq!(field(&old, "location"), field(&new, "location"), "{path}");
                    }
                }
            }
            if mixed {
                for path in ["/ws", "/ws/chat?q=1"] {
                    let mut expected = None;
                    for address in [baseline, candidate] {
                        let mut socket =
                            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
                        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                        socket.write_all(format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes())?;
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") && head.len() < 32768 {
                            let mut byte = [0];
                            socket.read_exact(&mut byte)?;
                            head.extend_from_slice(&byte);
                        }
                        let head = String::from_utf8(head)?;
                        assert_eq!(
                            head.split_whitespace().nth(1),
                            Some("101"),
                            "{path}: {head}"
                        );
                        let target = head
                            .lines()
                            .find_map(|line| {
                                line.split_once(':')
                                    .filter(|(key, _)| key.eq_ignore_ascii_case("x-backend-target"))
                                    .map(|(_, value)| value.trim().to_owned())
                            })
                            .ok_or("missing upgraded target")?;
                        assert_eq!(target, path.replacen("/ws", "/socket", 1));
                        if let Some(expected) = &expected {
                            assert_eq!(&target, expected);
                        } else {
                            expected = Some(target);
                        }
                        let mut frame = [0; 4];
                        socket.read_exact(&mut frame)?;
                        assert_eq!(&frame, b"\x82\x02ok");
                    }
                }
            }
        }
    }
    Ok(())
}
