use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_ip_header_uses_resolved_identity_and_strips_duplicates_underscore_aliases_and_hop_nominations()
-> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        for h2 in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(unix, &s)?;
            let server = Server::start_protocol(
                &s,
                &backend.endpoint,
                "reuse false\nidle_connections 0",
                h2,
            )?;
            let original = std::fs::read_to_string(&server.config)?;
            let field = "x-fixture-client-ip";
            for trusted in [false, true] {
                let text = original.replace(
                    "proxy backend {",
                    &format!("proxy backend {{\n            client_ip_header {field:?}"),
                );
                let text = if trusted {
                    text.replace(
                        "site \"public.test\" {",
                        "site \"public.test\" {\n    client_ip x-forwarded-for 127.0.0.0/8",
                    )
                } else {
                    text
                };
                std::fs::write(&server.config, text)?;
                assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
                for forwarded in ["198.51.100.42", "2001:db8::42"] {
                    if h2 {
                        let mut roots = rustls::RootCertStore::empty();
                        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                            s.path().join("tls.pem"),
                        )?)?)?;
                        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                            zubio::config::ring_provider(),
                        ))
                        .with_safe_default_protocol_versions()?
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                        config.alpn_protocols = vec![b"h2".to_vec()];
                        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                            .connect(
                                ServerName::try_from("public.test")?,
                                tokio::net::TcpStream::connect(server.address).await?,
                            )
                            .await?;
                        let (mut client, connection) = h2::client::handshake(tls).await?;
                        let task = tokio::spawn(connection);
                        let (response, _) = client.send_request(
                            http::Request::builder()
                                .uri("https://public.test/identity")
                                .header("x-forwarded-for", forwarded)
                                .header(field, "spoof1")
                                .header(field, "spoof2")
                                .header("x_fixture_client_ip", "spoof3")
                                .body(())?,
                            true,
                        )?;
                        let response =
                            tokio::time::timeout(Duration::from_secs(3), response).await??;
                        assert_eq!(response.status(), 200);
                        task.abort();
                    } else {
                        let response=server.raw(format!("GET /identity HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: {forwarded}\r\n{field}: spoof1\r\n{field}: spoof2\r\nx_fixture_client_ip: spoof3\r\nConnection: close, {field}\r\n\r\n").as_bytes()).await?;
                        assert!(response.starts_with("HTTP/1.1 200 "));
                    }
                    let records = backend.requests.lock().map_err(|_| "records poisoned")?;
                    let record = records.last().ok_or("record")?;
                    assert_eq!(record.headers.get_all(field).iter().count(), 1);
                    assert_eq!(
                        record.headers[field],
                        if trusted { forwarded } else { "127.0.0.1" }
                    );
                    assert!(!record.headers.contains_key("x_fixture_client_ip"));
                }
            }
        }
    }
    Ok(())
}
