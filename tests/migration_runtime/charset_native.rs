use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn native_proxy_charset_matches_effective_literal_policy_without_transcoding() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/SSL module directory"]
fn real_apache_proxy_charset_matches_native_backend_content_types() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for secure in [false, true] {
        for (global, local, label) in [
            ("UTF-8", "", Some("UTF-8")),
            ("On", "", Some("iso-8859-1")),
            ("UTF-8", "AddDefaultCharset Off", None),
            ("Off", "AddDefaultCharset UTF-8", Some("UTF-8")),
            (
                "UTF-8",
                "AddDefaultCharset Off\nAddDefaultCharset windows-1252",
                Some("windows-1252"),
            ),
            ("Off", "AddDefaultCharset On\nAddDefaultCharset Off", None),
        ] {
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
            let tls = if secure {
                format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}")
            } else {
                String::new()
            };
            let text = (apache(&format!("{tls}\n{local}"))
                + &format!("AddDefaultCharset {global}\n"))
                .replace("127.0.0.1:18080", &baseline.to_string())
                .replace("http://127.0.0.1:5880/", &backend.apache);
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let profile=(deployment(&source,s.path(),&[(crate::scopes(&source)[0],&origin)])+
                "proxy_charset_policy='zubio_proxy_charset_v1'\nproxy_policy='zubio_proxy_paths_v1'\n")
                .replace("127.0.0.1:19090",&candidate.to_string()).replacen("frontend_policy","frontend_workers=4\nfrontend_policy",1);
            let compiled = migration::compile(source, profile.as_bytes());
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
                let mut process = Process::start(command, &s, "charset-apache", &launch)?;
                process.ready(baseline)?;
                apache_process = Some(process);
            } else {
                drop(original);
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "charset-native", &launch)?;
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
                    for (path, kind) in [
                        ("/charset/plain", Some("text/plain")),
                        ("/charset/html", Some("text/html")),
                        ("/charset/known", Some("text/html; charset=iso-8859-1")),
                        ("/charset/json", Some("application/json")),
                        ("/charset/param", Some("text/plain; format=flowed")),
                        ("/charset/quoted", Some("text/plain; note=charset=other")),
                        (
                            "/charset/substring",
                            Some("application/x-test; note=text/html"),
                        ),
                        ("/untyped.txt", None),
                    ] {
                        let diagnostic = format!(
                            "charset {scheme} {global} {local:?} {method} {path}, native={}",
                            address == candidate
                        );
                        let socket =
                            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
                                .map_err(|error| native.failure(&diagnostic, error))?;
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
                        ).map_err(|error| native.failure(&diagnostic,error))?;
                        let mut response = String::new();
                        socket
                            .take(32769)
                            .read_to_string(&mut response)
                            .map_err(|error| native.failure(&diagnostic, error))?;
                        assert!(response.len() <= 32768);
                        let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                        assert_eq!(head.split_whitespace().nth(1), Some("200"));
                        let expected = kind.map(|kind| {
                            if let Some(label) = label
                                && !kind.contains("charset=")
                                && (kind.contains("text/plain") || kind.contains("text/html"))
                            {
                                format!("{kind}; charset={label}")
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
                            "{scheme} {global} {local} {path}"
                        );
                        assert_eq!(
                            body,
                            if method == "HEAD" {
                                String::new()
                            } else {
                                format!(
                                    "target={path}\nhost={}\n",
                                    backend
                                        .apache
                                        .trim_start_matches("http://")
                                        .trim_end_matches('/')
                                )
                            }
                        );
                    }
                }
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 32 } else { 16 }
            );
            drop(apache_process);
        }
    }
    Ok(())
}
