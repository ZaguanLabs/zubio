use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn native_proxy_mime_fallback_matches_filename_and_backend_precedence() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/mime/SSL module directory"]
fn real_apache_proxy_mime_fallback_matches_native_shared_tables() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}
fn compare(with_apache: bool) -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let cases = [
        ("/mime/file.txt", Some("text/plain")),
        ("/mime/file.TXT", Some("text/plain")),
        ("/mime/file.html", Some("text/html")),
        ("/mime/archive.tar.gz", Some("application/gzip")),
        ("/mime/archive.gz.tar", Some("application/x-tar")),
        ("/mime/archive.tar.unknown", Some("application/x-tar")),
        ("/mime/archive.tar..unknown", Some("application/x-tar")),
        ("/mime/archive.tar.", Some("application/x-tar")),
        ("/mime/noextension", None),
        ("/mime/file.dup", Some("application/x-last")),
        ("/mime/explicit.txt", Some("application/json")),
        ("/mime/file%2Etxt", Some("text/plain")),
        ("/mime/file%252Etxt", None),
        ("/mime/file.txt?q=.html", Some("text/plain")),
        ("/mime/dir.txt/file", None),
        ("/mime/file.txt/", None),
        ("/mime/file.g%C2%B3", Some("image/g3fax")),
        ("/mime/file.g%25C2%25B3", None),
        ("/mime/file.1905.1", None),
        ("/mime/error.txt", Some("text/plain")),
        ("/mime/empty.txt", None),
        ("/mime/notmodified.txt", None),
    ];
    for secure in [false, true] {
        for charset in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, false)?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let (cert, key) = tls_material(&s, &launch)?;
            let scheme = if secure { "https" } else { "http" };
            let origin = format!("{scheme}://public.test");
            let mime=s.write("source/mime.types","application/x-base txt\ntext/html html\napplication/x-tar tar\napplication/gzip gz\napplication/x-first dup\napplication/x-last DUP\nimage/g3fax g³\napplication/x-dead 1905.1\n")?;
            let tls = if secure {
                format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}")
            } else {
                String::new()
            };
            let label = if charset { "UTF-8" } else { "Off" };
            let text = (format!(
                "TypesConfig {mime:?}\nAddType text/x-global .txt\nAddDefaultCharset {label}\n"
            ) + &apache(&format!("{tls}\nAddType TEXT/PLAIN .TXT")))
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache);
            let r = inspect(&s, SourceKind::Apache, &text)?;
            let profile=(deployment(&r,s.path(),&[(crate::scopes(&r)[0],&origin)])+
                "proxy_mime_policy='zubio_proxy_mime_v1'\nproxy_charset_policy='zubio_proxy_charset_v1'\nproxy_policy='zubio_proxy_paths_v1'\n")
                .replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
            let compiled = migration::compile(r, profile.as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{:?}",
                compiled.report.issues
            );
            let config = s.write("native.toml", compiled.candidate().ok_or("no candidate")?)?;
            let mut apache_process = None;
            if with_apache {
                let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
                let mut command = Command::new(required("ZUBIO_TEST_HTTPD")?);
                command
                    .args(["-X", "-d"])
                    .arg(s.path())
                    .arg("-f")
                    .arg(s.path().join("source/server.conf"));
                for (module, file) in [
                    ("mpm_event_module", "mod_mpm_event.so"),
                    ("unixd_module", "mod_unixd.so"),
                    ("authz_core_module", "mod_authz_core.so"),
                    ("mime_module", "mod_mime.so"),
                    ("proxy_module", "mod_proxy.so"),
                    ("proxy_http_module", "mod_proxy_http.so"),
                ] {
                    command.arg("-C").arg(format!(
                        "LoadModule {module} {}",
                        modules.join(file).display()
                    ));
                }
                if secure {
                    command.arg("-C").arg(format!(
                        "LoadModule ssl_module {}",
                        modules.join("mod_ssl.so").display()
                    ));
                }
                for setting in [
                    format!("ServerName {origin}"),
                    format!("PidFile {}/apache.pid", s.path().display()),
                    format!("ErrorLog {}/apache.error", s.path().display()),
                    format!("DefaultRuntimeDir {}", s.path().display()),
                ] {
                    command.arg("-C").arg(setting);
                }
                drop(original);
                let mut p = Process::start(command, &s, "mime-apache", &launch)?;
                p.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "mime-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(&fs::read(cert)?)?)?;
            let client = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    zubio::config::ring_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            );
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                for method in ["GET", "HEAD"] {
                    for (path, kind) in cases {
                        let socket =
                            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
                        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                        let mut socket: Box<dyn Stream> = if secure {
                            Box::new(rustls::StreamOwned::new(
                                rustls::ClientConnection::new(
                                    client.clone(),
                                    ServerName::try_from("public.test")?,
                                )?,
                                socket,
                            ))
                        } else {
                            Box::new(socket)
                        };
                        write!(
                            socket,
                            "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                        )?;
                        let mut response = String::new();
                        socket.take(32769).read_to_string(&mut response).map_err(|e|format!("{scheme} charset={charset} {method} {path} native={} read failed: {e}; response={response:?}",address==candidate))?;
                        assert!(response.len() <= 32768);
                        let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                        assert_eq!(
                            head.split_whitespace().nth(1),
                            Some(if path == "/mime/error.txt" {
                                "404"
                            } else if path == "/mime/empty.txt" {
                                "204"
                            } else if path == "/mime/notmodified.txt" {
                                "304"
                            } else {
                                "200"
                            }),
                            "{path}: {head}"
                        );
                        let expected = kind.map(|kind| {
                            if charset && matches!(kind, "text/plain" | "text/html") {
                                format!("{kind}; charset=UTF-8")
                            } else {
                                kind.to_owned()
                            }
                        });
                        let ct = head
                            .lines()
                            .filter_map(|r| r.split_once(':'))
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.trim().to_owned())
                            .collect::<Vec<_>>();
                        assert_eq!(
                            ct,
                            expected.into_iter().collect::<Vec<_>>(),
                            "{scheme} charset={charset} {path}"
                        );
                        assert_eq!(
                            body,
                            if method == "HEAD"
                                || matches!(path, "/mime/empty.txt" | "/mime/notmodified.txt")
                            {
                                ""
                            } else {
                                "mime fixture\n"
                            }
                        );
                    }
                }
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 88 } else { 44 }
            );
            drop(apache_process);
        }
    }
    Ok(())
}
