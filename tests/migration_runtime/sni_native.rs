use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_sni_contract_keeps_native_h1_h2_site_ownership() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/HTTP2/proxy modules with SSLVHostSNIPolicy support"]
fn real_apache_sni_modes_document_native_strict_isolation_and_reuse_difference() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn certificate(scratch: &common::Scratch, name: &str) -> Result<(PathBuf, PathBuf)> {
    let cert = scratch.path().join(format!("{name}.pem"));
    let key = scratch.path().join(format!("{name}.key"));
    let status = Command::new("openssl").args([
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-days", "1", "-subj", "/CN=public.test", "-addext",
        "subjectAltName=DNS:public.test,DNS:alias.test,DNS:second.test,DNS:second-alias.test,DNS:unknown.test",
        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout",
    ]).arg(&key).arg("-out").arg(&cert).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    assert!(status.success());
    Ok((cert, key))
}

fn request(
    address: SocketAddr,
    client: &rustls::ClientConfig,
    sni: &'static str,
    authority: &str,
    method: &str,
) -> Result<u16> {
    let socket = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut stream = rustls::StreamOwned::new(
        rustls::ClientConnection::new(Arc::new(client.clone()), ServerName::try_from(sni)?)?,
        socket,
    );
    stream.write_all(format!("{method} /sni-proof HTTP/1.1\r\nHost: {authority}\r\nX-Forwarded-Host: {sni}\r\nX_Forwarded_Host: {sni}\r\nForwarded: host={sni};proto=https\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut body = String::new();
    stream.take(16384).read_to_string(&mut body)?;
    let status: u16 = body
        .split_whitespace()
        .nth(1)
        .ok_or("missing status")?
        .parse()?;
    if status == 200 && method == "GET" {
        assert!(body.contains("target=/sni-proof"));
    }
    Ok(status)
}

async fn h2_requests(
    address: SocketAddr,
    client: &rustls::ClientConfig,
    sni: &'static str,
    native: bool,
    cross_allowed: bool,
) -> Result<usize> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut config = client.clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from(sni)?,
                tokio::net::TcpStream::connect(address).await?,
            )
            .await?;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut sender, connection) = h2::client::handshake(tls).await?;
        let connection = tokio::spawn(connection);
        let mut passed = 0;
        for authority in [
            "public.test",
            "alias.test",
            "second.test",
            "second-alias.test",
        ] {
            let same = authority == sni
                || (sni == "public.test" && authority == "alias.test")
                || (sni == "second.test" && authority == "second-alias.test");
            let expected = if same || (!native && cross_allowed) {
                200
            } else {
                421
            };
            for method in ["GET", "HEAD"] {
                let (response, _) = sender.send_request(
                    http::Request::builder()
                        .method(method)
                        .uri(format!("https://{authority}/sni-proof"))
                        .header("x-forwarded-host", sni)
                        .header("x_forwarded_host", sni)
                        .header("forwarded", format!("host={sni};proto=https"))
                        .body(())?,
                    true,
                )?;
                let mut response = response.await?;
                assert_eq!(
                    response.status(),
                    expected,
                    "native={native} sni={sni} authority={authority}"
                );
                let mut body = Vec::new();
                while let Some(bytes) = response.body_mut().data().await {
                    let bytes = bytes?;
                    response
                        .body_mut()
                        .flow_control()
                        .release_capacity(bytes.len())?;
                    body.extend_from_slice(&bytes);
                    assert!(body.len() <= 16384);
                }
                if expected == 200 {
                    passed += 1;
                    if method == "GET" {
                        assert!(String::from_utf8(body)?.contains("target=/sni-proof"));
                    }
                }
            }
        }
        drop(sender);
        connection.abort();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(passed)
    })
    .await?
}

fn compare(with_apache: bool) -> Result {
    for distinct in [false, true] {
        for mode in ["strict", "secure", "authonly", "insecure"] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, false)?;
            let launch = common::process_lock();
            let (cert, key) = certificate(&s, "first")?;
            let (other_cert, other_key) = if distinct {
                certificate(&s, "second")?
            } else {
                (cert.clone(), key.clone())
            };
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let mut text = format!(
                "SSLVHostSNIPolicy {mode}\nListen {baseline}\nProxyRequests Off\nProxyPreserveHost Off\n"
            );
            for (name, alias, cert, key) in [
                ("public.test", "alias.test", &cert, &key),
                ("second.test", "second-alias.test", &other_cert, &other_key),
            ] {
                text.push_str(&format!("<VirtualHost {baseline}>\nServerName {name}\nServerAlias {alias}\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\nProxyPass / {}/ disablereuse=on\n</VirtualHost>\n",backend.apache.trim_end_matches('/')));
            }
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let ids = scopes(&source);
            let profile = deployment(
                &source,
                s.path(),
                &[
                    (ids[0], "https://public.test"),
                    (ids[1], "https://second.test"),
                ],
            )
            .replacen(
                "frontend_policy",
                "frontend_workers=4\nsni_policy='zubio_strict_sni_v1'\nfrontend_policy",
                1,
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
            let c = migration::compile(source, profile.as_bytes());
            assert!(
                c.report.candidate_ready,
                "{:?} {:?}",
                c.report.issues, c.report.native_diagnostics
            );
            assert_eq!(c.report.rules[0].code, "S_NATIVE_SNI_POLICY");
            let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
            let mut apache_process = None;
            if with_apache {
                let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
                let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
                cmd.arg("-C")
                    .arg(format!(
                        "LoadModule http2_module {}",
                        modules.join("mod_http2.so").display()
                    ))
                    .arg("-C")
                    .arg("Protocols h2 http/1.1");
                drop(original);
                let mut p = Process::start(cmd, &s, "sni-apache", &launch)?;
                p.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
            cmd.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(cmd, &s, "sni-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(&fs::read(&cert)?)?)?;
            if distinct {
                roots.add(CertificateDer::from_pem_slice(&fs::read(&other_cert)?)?)?;
            }
            let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
                zubio::config::ring_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            client.alpn_protocols = vec![b"http/1.1".to_vec()];
            let cross_allowed =
                matches!(mode, "authonly" | "insecure") || (mode == "secure" && !distinct);
            let mut expected = 0;
            for (is_native, address) in
                std::iter::once((true, candidate)).chain(with_apache.then_some((false, baseline)))
            {
                for sni in ["public.test", "second.test"] {
                    for authority in [
                        "public.test",
                        "alias.test",
                        "second.test",
                        "second-alias.test",
                    ] {
                        let same = authority == sni
                            || (sni == "public.test" && authority == "alias.test")
                            || (sni == "second.test" && authority == "second-alias.test");
                        let status = if same || (!is_native && cross_allowed) {
                            200
                        } else {
                            421
                        };
                        for method in ["GET", "HEAD"] {
                            assert_eq!(
                                request(address, &client, sni, authority, method)?,
                                status,
                                "mode={mode} distinct={distinct} native={is_native} sni={sni} authority={authority}"
                            );
                            expected += usize::from(status == 200);
                        }
                    }
                }
                expected += tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        let mut passed = 0;
                        for sni in ["public.test", "second.test"] {
                            passed += h2_requests(address, &client, sni, is_native, cross_allowed)
                                .await?;
                        }
                        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(passed)
                    })?;
                let mut no_sni = client.clone();
                no_sni.enable_sni = false;
                let absent = request(address, &no_sni, "public.test", "public.test", "GET");
                let unknown = request(address, &client, "unknown.test", "public.test", "GET");
                if is_native {
                    assert!(absent.is_err() && unknown.is_err());
                } else {
                    assert_eq!(absent?, 200);
                    assert_eq!(unknown?, 200);
                    expected += 2;
                }
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                expected,
                "rejected requests must not acquire an upstream"
            );
            assert!(native.child.try_wait()?.is_none());
            if let Some(p) = &mut apache_process {
                assert!(p.child.try_wait()?.is_none());
            }
        }
    }
    Ok(())
}
