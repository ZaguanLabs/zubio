use super::*;
use crate::{http_protocol_migration, tls_resumption};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use zubio_migrate::discovery::SourceKind;

#[test]
fn compiled_protocol_policies_select_http1_or_h2_before_upstream_contact() -> Result {
    compare(false, false, false)
}

#[test]
fn mapped_tls_assets_preserve_verified_handshakes_and_protocol_selection() -> Result {
    compare(false, true, false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/HTTP2/proxy modules and unprivileged private networking"]
fn real_apache_and_relocated_native_tls_assets_preserve_verified_handshakes() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, true, false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/HTTP2/proxy modules and unprivileged private networking"]
fn real_apache_protocol_lists_and_inheritance_match_compiled_native_policies() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, false, false)
}

#[test]
fn compiled_modern_tls_policies_preserve_versions_cipher_order_and_alpn() -> Result {
    compare(false, true, true)
}

#[test]
#[ignore = "requires reviewed Apache SSL/HTTP2/proxy modules and unprivileged private networking"]
fn real_apache_modern_tls_versions_cipher_order_and_alpn_match_native() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true, true, true)
}

fn command(text: &str, s: &common::Scratch) -> Result<Command> {
    let mut cmd = source_command(SourceKind::Apache, text, s)?;
    cmd.arg("-C").arg(format!(
        "LoadModule http2_module {:?}",
        required("ZUBIO_TEST_APACHE_MODULES")?.join("mod_http2.so")
    ));
    Ok(cmd)
}

#[test]
fn compiled_tls_projection_keeps_direct_mode_disabled_and_negotiates_h2() -> Result {
    compare_mode(false, false, false, true)
}

#[test]
#[ignore = "requires reviewed Apache SSL/HTTP2/proxy modules and unprivileged private networking"]
fn real_apache_tls_projection_matches_later_direct_mode_and_repeated_protocol_lists() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare_mode(true, false, false, true)
}

fn compare(with_apache: bool, mapped_assets: bool, modern_tls: bool) -> Result {
    compare_mode(with_apache, mapped_assets, modern_tls, false)
}

fn compare_mode(
    with_apache: bool,
    mapped_assets: bool,
    modern_tls: bool,
    projection: bool,
) -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let mut text = format!(
        "Listen {baseline}\nProxyRequests Off\nProxyPreserveHost Off\nProtocols h2 http/1.1\nProtocolsHonorOrder On\n"
    );
    for (name, protocols) in [("public.test", "Protocols http/1.1"), ("other.test", "")] {
        let crypto = if modern_tls {
            crate::tls_security_migration::settings(
                if name == "public.test" {
                    "TLSv1.3 TLSv1.2"
                } else {
                    "TLSv1.2 TLSv1.3"
                },
                "on",
            )
            .replace(
                crate::tls_security_migration::CIPHERS,
                &format!(
                    "{}:DHE-RSA-AES128-GCM-SHA384",
                    crate::tls_security_migration::CIPHERS
                ),
            )
        } else {
            String::new()
        };
        let protocols = if projection && name == "other.test" {
            "Protocols h2 http/1.1\nProtocols h2 h2c http/1.1\nH2Direct On"
        } else {
            protocols
        };
        text.push_str(&format!("<VirtualHost {baseline}>\nServerName {name}\nSSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{protocols}\n{crypto}\nProxyPass / {}/ disablereuse=on\n</VirtualHost>\n",backend.apache.trim_end_matches('/')));
    }
    let source = if with_apache {
        let base = inspect(&s, SourceKind::Apache, &text)?;
        // The same source and module command used for serving, in nonserving
        // inventory mode. Bind facts to this server binary and observed output.
        let output = command(&text, &s)?.arg("-M").output()?;
        assert!(output.status.success());
        assert!(output.stdout.len() <= 65536 && output.stderr.len() <= 65536);
        let loaded = String::from_utf8(output.stdout.clone())?
            .lines()
            .filter_map(|line| {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                (fields.len() == 2
                    && fields[0].ends_with("_module")
                    && matches!(fields[1], "(shared)" | "(static)"))
                .then(|| fields[0].to_owned())
            })
            .collect::<Vec<_>>();
        assert!(loaded.iter().any(|name| name == "http2_module"));
        let evidence = serde_json::to_vec(
            &serde_json::json!({"schema_version":1,"source_sha256":base.source_sha256,
            "server_sha256":Sha256::digest(fs::read(required("ZUBIO_TEST_HTTPD")?)?).iter().map(|b|format!("{b:02x}")).collect::<String>(),
            "observation_sha256":Sha256::digest(&output.stdout).iter().map(|b|format!("{b:02x}")).collect::<String>(),"loaded_modules":loaded}),
        )?;
        zubio_migrate::discovery::inspect_with_modules(
            zubio_migrate::discovery::Options {
                kind: SourceKind::Apache,
                source: s.path().join("source/server.conf"),
                root: Some(s.path().join("source")),
                snapshot_root: None,
                server_root: None,
                budgets: zubio_migrate::discovery::Budgets::default(),
            },
            &evidence,
        )?
    } else {
        http_protocol_migration::observed(&s, &text, true)?
    };
    let mut profile = http_protocol_migration::contract(&source, &s, true)
        .replace("127.0.0.1:19090", &candidate.to_string())
        .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
    if projection {
        profile = profile.replace("zubio_http_protocols_v1", "zubio_tls_http_protocols_v1");
    }
    if modern_tls {
        profile = profile.replace(
            "mode = 'native'\n",
            "mode = 'native'\ntls_security_policy='zubio_modern_tls_v1'\n",
        );
    }
    if mapped_assets {
        let copied_cert = s.path().join("native-copy.pem");
        let copied_key = s.path().join("native-copy.key");
        fs::copy(&cert, &copied_cert)?;
        fs::copy(&key, &copied_key)?;
        let mapping =
            crate::tls_asset_migration::mapping(&cert, &key, None, &copied_cert, &copied_key, None);
        for name in ["public.test", "other.test"] {
            let origin = format!("public_origin = \"https://{name}\"\n");
            assert!(profile.contains(&origin));
            profile = profile.replace(&origin, &(origin.clone() + &mapping));
        }
    }
    let c = zubio_migrate::migration::compile(source, profile.as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let native_text = c.candidate().ok_or("candidate")?;
    let values: serde_json::Value = crate::parse_candidate(native_text)?;
    assert_eq!(
        values["sites"][0]["tls"]["http_protocols"].as_str(),
        Some("http1")
    );
    assert_eq!(
        values["sites"][1]["tls"]["http_protocols"].as_str(),
        Some("http2_http1")
    );
    let config = s.write("native.toml", native_text)?;
    drop(original);
    let mut apache = if with_apache {
        let mut p = Process::start(command(&text, &s)?, &s, "protocols-apache", &launch)?;
        p.ready(baseline)?;
        Some(p)
    } else {
        None
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(&config);
    drop(target);
    let mut native = Process::start(cmd, &s, "protocols-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let offers: &[&[&[u8]]] = &[
                &[b"h2", b"http/1.1"],
                &[b"http/1.1", b"h2"],
                &[b"http/1.1"],
                &[b"h2"],
                &[],
                &[b"unrecognized"],
            ];
            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                for (sni, h1_only) in [("public.test", true), ("other.test", false)] {
                    for offered in offers {
                        for address in
                            std::iter::once(candidate).chain(with_apache.then_some(baseline))
                        {
                            let mut client = (*tls_resumption::client(
                                &fs::read(&cert)?,
                                version,
                                tls_resumption::Observed::new(),
                            )?)
                            .clone();
                            client.alpn_protocols = offered.iter().map(|p| p.to_vec()).collect();
                            let client = Arc::new(client);
                            let result = tokio::time::timeout(Duration::from_secs(3), async {
                                tokio_rustls::TlsConnector::from(client.clone())
                                    .connect(
                                        ServerName::try_from(sni)?,
                                        tokio::net::TcpStream::connect(address).await?,
                                    )
                                    .await
                                    .map_err(|e| {
                                        Box::new(e) as Box<dyn std::error::Error + Send + Sync>
                                    })
                            })
                            .await?;
                            let allowed = offered.is_empty()
                                || offered
                                    .iter()
                                    .any(|p| *p == b"http/1.1" || !h1_only && *p == b"h2");
                            let version_allowed=!modern_tls || if sni=="public.test" {version==&rustls::version::TLS12} else {version==&rustls::version::TLS13};
                            if !allowed || !version_allowed {
                                assert!(result.is_err());
                                continue;
                            }
                            let tls = result?;
                            if modern_tls {
                                assert_eq!(tls.get_ref().1.negotiated_cipher_suite().ok_or("cipher")?.suite(), if sni=="public.test" {rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256} else {rustls::CipherSuite::TLS13_AES_256_GCM_SHA384});
                            }
                            let expected = if offered.is_empty() {
                                None
                            } else if !h1_only && offered.contains(&b"h2".as_slice()) {
                                Some(b"h2".as_slice())
                            } else {
                                Some(b"http/1.1".as_slice())
                            };
                            assert_eq!(tls.get_ref().1.alpn_protocol(), expected);
                            request(tls, sni).await?;
                            if projection && expected != Some(b"h2".as_slice()) {
                                let tls = tokio::time::timeout(Duration::from_secs(3), tokio_rustls::TlsConnector::from(client.clone()).connect(ServerName::try_from(sni)?, tokio::net::TcpStream::connect(address).await?)).await??;
                                let (mut sender, connection) = h2::client::handshake(tls).await?;
                                let task = tokio::spawn(connection);
                                let (response, _) = sender.send_request(http::Request::builder().uri(format!("https://{sni}/protocol-proof")).body(())?, true)?;
                                let result = tokio::time::timeout(Duration::from_secs(3), response).await;
                                task.abort();
                                assert!(!matches!(result, Ok(Ok(response)) if response.status()==200));
                            }
                        }
                    }
                }
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })?;
    assert_eq!(
        backend.accepted.load(Ordering::SeqCst),
        (if with_apache { 36 } else { 18 }) / if modern_tls { 2 } else { 1 }
    );
    assert!(native.child.try_wait()?.is_none());
    if let Some(apache) = &mut apache {
        assert!(apache.child.try_wait()?.is_none());
    }
    Ok(())
}

async fn request(
    mut tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    authority: &str,
) -> Result {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut body = Vec::new();
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (mut sender, connection) = h2::client::handshake(tls).await?;
            let task = tokio::spawn(connection);
            let (response, _) = sender.send_request(
                http::Request::builder()
                    .uri(format!("https://{authority}/protocol-proof"))
                    .body(())?,
                true,
            )?;
            let mut response = response.await?;
            assert_eq!(response.status(), 200);
            while let Some(bytes) = response.body_mut().data().await {
                let bytes = bytes?;
                response
                    .body_mut()
                    .flow_control()
                    .release_capacity(bytes.len())?;
                body.extend_from_slice(&bytes);
                assert!(body.len() <= 16384);
            }
            task.abort();
        } else {
            tls.write_all(
                format!(
                    "GET /protocol-proof HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
            tls.take(16384).read_to_end(&mut body).await?;
            assert!(body.starts_with(b"HTTP/1.1 200"));
        }
        assert!(String::from_utf8(body)?.contains("target=/protocol-proof"));
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}
