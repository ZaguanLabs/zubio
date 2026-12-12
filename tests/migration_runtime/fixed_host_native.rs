use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn native_compiled_fixed_host_keeps_endpoint_and_reconstructs_public_identity() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and proxy/headers/SSL module directory"]
fn real_apache_fixed_host_matches_native_backend_authority_and_documents_forwarding_normalization()
-> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

const FIXED_HOST: &str = "backend.invalid:8443";

fn certificates(s: &common::Scratch) -> Result<(PathBuf, PathBuf)> {
    let cert = s.path().join("cert.pem");
    let key = s.path().join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=public.test",
            "-addext",
            "subjectAltName=DNS:public.test,DNS:alias.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    assert!(status.success());
    Ok((cert, key))
}

fn field<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

fn assert_identity(
    head: &str,
    native: bool,
    origin: &str,
    scheme: &str,
    port: u16,
    nominated: bool,
    spoof: bool,
) {
    assert_eq!(head.split_whitespace().nth(1), Some("200"), "{head}");
    assert_eq!(field(head, "x-echo-host"), Some(FIXED_HOST));
    let source_forwarded_host = if nominated {
        FIXED_HOST.to_owned()
    } else {
        format!("{origin}, {FIXED_HOST}")
    };
    assert_eq!(
        field(head, "x-echo-forwarded-host"),
        Some(if native {
            origin
        } else {
            &source_forwarded_host
        })
    );
    assert_eq!(
        field(head, "x-echo-proto"),
        Some(if native || !nominated { scheme } else { "" })
    );
    let port = port.to_string();
    assert_eq!(
        field(head, "x-echo-port"),
        Some(if native || !nominated { &port } else { "" })
    );
    assert_eq!(
        field(head, "x-echo-underscore-host"),
        Some(if !native && spoof && !nominated {
            "1"
        } else {
            "0"
        })
    );
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for (tls, port) in [(false, 80), (false, 8080), (true, 443), (true, 9443)] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, unix)?;
            let launch = common::process_lock();
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let (cert, key) = certificates(&s)?;
            let scheme = if tls { "https" } else { "http" };
            let authority = format!("public.test:{port}");
            let origin = format!("{scheme}://{authority}");
            let ssl = if tls {
                format!(
                    "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n"
                )
            } else {
                String::new()
            };
            let text=(apache(&format!("{ssl}ServerAlias alias.test\nRequestHeader set Host first.invalid\nRequestHeader set Host {FIXED_HOST}\nRequestHeader set X-Forwarded-Host {authority}\nRequestHeader set X-Forwarded-Proto {scheme}\nRequestHeader set X-Forwarded-Port {port}"))+
                "RequestHeader set Host global-after-site.invalid\nRequestHeader set X-Forwarded-Host old-public.invalid\nRequestHeader set X-Forwarded-Proto https\nRequestHeader set X-Forwarded-Port 999\n")
                .replace("ProxyPreserveHost Off","ProxyPreserveHost On")
                .replace("ServerName public.test",&format!("ServerName {origin}"))
                .replace("127.0.0.1:18080",&baseline.to_string())
                .replace("http://127.0.0.1:5880/",&backend.apache);
            let r = inspect(&s, SourceKind::Apache, &text)?;
            let fingerprint = r.source_sha256.clone();
            let p = (deployment(&r, s.path(), &[(crate::scopes(&r)[0], &origin)])
                + "request_header_policy='zubio_proxy_fixed_host_v1'\n"
                + if unix {
                    ""
                } else {
                    "proxy_policy='zubio_proxy_paths_v1'\n"
                })
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
            let c = migration::compile(r, p.as_bytes());
            assert!(
                c.report.candidate_ready,
                "unix={unix} tls={tls} port={port}: {:?} {:?}",
                c.report.issues, c.report.native_diagnostics
            );
            let config = s.write("native.toml", c.candidate().ok_or("no candidate")?)?;
            let mut apache_process = None;
            if with_apache {
                let mut command = source_command(SourceKind::Apache, &text, &s)?;
                if tls {
                    command.arg("-C").arg("SSLSessionCache none");
                }
                drop(original);
                let mut process = Process::start(command, &s, "fixed-host-apache", &launch)?;
                process.ready(baseline)?;
                apache_process = Some(process);
            } else {
                drop(original);
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(&config);
            drop(target);
            let mut native = Process::start(command, &s, "fixed-host-native", &launch)?;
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
            for (is_native, address) in
                std::iter::once((true, candidate)).chain(with_apache.then_some((false, baseline)))
            {
                for name in ["public.test", "alias.test"] {
                    for method in ["GET", "HEAD"] {
                        for spoof in [false, true] {
                            for nominated in [false, true] {
                                let diagnostic = format!(
                                    "fixed-host unix={unix} tls={tls} port={port} native={is_native} {name} {method} spoof={spoof} nominated={nominated}"
                                );
                                let socket = std::net::TcpStream::connect_timeout(
                                    &address,
                                    Duration::from_secs(2),
                                )
                                .map_err(|e| native.failure(&diagnostic, e))?;
                                socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                                socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                                let mut stream: Box<dyn Stream> = if tls {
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
                                    "X-Forwarded-Host: attacker.invalid\r\nX_Forwarded_Host: other.invalid\r\nX-Forwarded-Proto: attacker\r\nX-Forwarded-Port: 1\r\n"
                                } else {
                                    ""
                                };
                                let connection = if nominated {
                                    "close, X-Forwarded-Host, X_Forwarded_Host, X-Forwarded-Proto, X-Forwarded-Port"
                                } else {
                                    "close"
                                };
                                stream.write_all(format!("{method} /fixed-host HTTP/1.1\r\nHost: {name}:{port}\r\nConnection: {connection}\r\n{forged}\r\n").as_bytes()).map_err(|e| native.failure(&diagnostic, e))?;
                                let mut response = String::new();
                                stream
                                    .read_to_string(&mut response)
                                    .map_err(|e| native.failure(&diagnostic, e))?;
                                let (head, body) =
                                    response.split_once("\r\n\r\n").ok_or("missing head")?;
                                assert_identity(
                                    head, is_native, &authority, scheme, port, nominated, spoof,
                                );
                                assert_eq!(
                                    body,
                                    if method == "HEAD" {
                                        String::new()
                                    } else {
                                        format!("target=/fixed-host\nhost={FIXED_HOST}\n")
                                    }
                                );
                            }
                        }
                    }
                }
            }
            if tls {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        for name in ["public.test", "alias.test"] {
                            for method in ["GET", "HEAD"] {
                                for spoof in [false, true] {
                                    h2_identity(
                                        candidate,
                                        client.clone(),
                                        name,
                                        port,
                                        method,
                                        spoof,
                                        &authority,
                                    )
                                    .await?;
                                }
                            }
                        }
                        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                    })?;
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 32 } else { 16 } + if tls { 8 } else { 0 }
            );
            assert!(native.child.try_wait()?.is_none());
            if let Some(process) = apache_process.as_mut() {
                assert!(process.child.try_wait()?.is_none());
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

async fn h2_identity(
    address: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    name: &str,
    port: u16,
    method: &str,
    spoof: bool,
    authority: &str,
) -> Result {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = (*client).clone();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let socket = tokio::net::TcpStream::connect(address).await?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("public.test")?, socket)
            .await?;
        let (mut sender, connection) = h2::client::handshake(tls).await?;
        let connection = tokio::spawn(connection);
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{name}:{port}/fixed-host"));
        if spoof {
            request = request
                .header("x-forwarded-host", "attacker.invalid")
                .header("x_forwarded_host", "other.invalid")
                .header("x-forwarded-proto", "attacker")
                .header("x-forwarded-port", "1");
        }
        let (response, _) = sender.send_request(request.body(())?, true)?;
        let mut response = response.await?;
        assert_eq!(response.status(), 200);
        let head = format!(
            "HTTP/2 200\r\n{}",
            response
                .headers()
                .iter()
                .map(|(name, value)| format!("{name}: {}\r\n", value.to_str().unwrap_or_default()))
                .collect::<String>()
        );
        assert_identity(&head, true, authority, "https", port, false, spoof);
        let mut body = Vec::new();
        while let Some(bytes) = response.body_mut().data().await {
            let bytes = bytes?;
            response
                .body_mut()
                .flow_control()
                .release_capacity(bytes.len())?;
            body.extend_from_slice(&bytes);
            assert!(body.len() < 4096);
        }
        assert_eq!(
            body,
            if method == "HEAD" {
                Vec::new()
            } else {
                format!("target=/fixed-host\nhost={FIXED_HOST}\n").into_bytes()
            }
        );
        drop(response);
        drop(sender);
        connection.abort();
        let _ = connection.await;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}
