use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/SSL module directory"]
fn real_apache_literal_proxy_identity_matches_native_trusted_scheme_and_port() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (tls, public_port) in [(false, 80), (false, 8080), (true, 443), (true, 9443)] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(&s, false)?;
        let launch = common::process_lock();
        let baseline = common::reserve_listener("127.0.0.1:0", &launch)?;
        let original = baseline.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let (cert, key) = tls_material(&s, &launch)?;
        let scheme = if tls { "https" } else { "http" };
        let origin = format!("{scheme}://public.test:{public_port}");
        let ssl = if tls {
            format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n")
        } else {
            String::new()
        };
        let text=("RequestHeader set X-Forwarded-Proto https\nRequestHeader set X-Forwarded-Port 999\n".to_owned()+&apache(&format!("{ssl}RequestHeader set X-Forwarded-Proto {scheme}\nRequestHeader set X-Forwarded-Port 999\nRequestHeader set X-Forwarded-Port {public_port}"))).replace("127.0.0.1:18080",&original.to_string()).replace("http://127.0.0.1:5880/",&backend.apache).replace("ServerName public.test",&format!("ServerName {origin}"));
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let profile = (deployment(&source, s.path(), &[(crate::scopes(&source)[0], &origin)])
            + "request_header_policy='zubio_proxy_identity_v1'\n")
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(
            compiled.report.compatible,
            "{:?} {:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let config = s.write("native.toml", compiled.candidate().ok_or("no candidate")?)?;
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
            ("headers_module", "mod_headers.so"),
            ("proxy_module", "mod_proxy.so"),
            ("proxy_http_module", "mod_proxy_http.so"),
        ] {
            command.arg("-C").arg(format!(
                "LoadModule {module} {}",
                modules.join(file).display()
            ));
        }
        if tls {
            command.arg("-C").arg(format!(
                "LoadModule ssl_module {}",
                modules.join("mod_ssl.so").display()
            ));
        }
        for setting in [
            "ServerName public.test".to_owned(),
            format!("PidFile {}/apache.pid", s.path().display()),
            format!("ErrorLog {}/apache.error", s.path().display()),
            format!("DefaultRuntimeDir {}", s.path().display()),
        ] {
            command.arg("-C").arg(setting);
        }
        drop(baseline);
        let mut apache = Process::start(command, &s, "identity-apache", &launch)?;
        apache.ready(original)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "identity-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&fs::read(&cert)?)?)?;
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for method in ["GET", "HEAD"] {
            for spoof in [false, true] {
                for address in [original, candidate] {
                    let socket =
                        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
                    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                    let mut connection: Box<dyn Stream> = if tls {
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
                    let forged = if spoof {
                        "X-Forwarded-Proto: attacker\r\nX-Forwarded-Port: 123\r\nX_Forwarded_Port: 456\r\n"
                    } else {
                        ""
                    };
                    connection.write_all(format!("{method} /forwarding-identity HTTP/1.1\r\nHost: public.test:{public_port}\r\nConnection: close\r\n{forged}\r\n").as_bytes())?;
                    let mut response = String::new();
                    connection.read_to_string(&mut response)?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                    assert_eq!(
                        head.split_whitespace().nth(1),
                        Some("200"),
                        "{scheme}:{public_port} {head}"
                    );
                    let field = |name: &str| {
                        head.lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value.trim())
                    };
                    assert_eq!(field("x-echo-proto"), Some(scheme));
                    assert_eq!(field("x-echo-port"), Some(public_port.to_string().as_str()));
                    if method == "HEAD" {
                        assert!(body.is_empty());
                    }
                }
            }
        }
    }
    Ok(())
}
