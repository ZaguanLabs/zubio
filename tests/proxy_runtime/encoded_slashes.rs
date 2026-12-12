use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encoded_slash_proxy_preserves_h1_h2_wire_paths_guards_and_reload_boundaries() -> Result {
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
            let original = std::fs::read_to_string(&server.config)?
                .replace(
                    "websocket true",
                    "websocket false\n            request_target canonical\n            path_prefix /",
                )
                .replace(
                    "site \"public.test\" {",
                    "site \"public.test\" {\n    url_access /admin local\n    client_ip x-forwarded-for 127.0.0.1/32",
                );
            let enabled = original.replace(
                "site \"public.test\" {",
                "site \"public.test\" {\n    preserve_encoded_slashes true",
            );
            let invalid = format!(
                "{}\n    route /private {{\n        deny\n    }}\n}}\n",
                enabled
                    .trim_end()
                    .strip_suffix('}')
                    .ok_or("site closing brace")?
            );
            let mut expected_wire = Vec::new();
            for (text, on, valid) in [
                (&original, false, true),
                (&enabled, true, true),
                (&invalid, true, false),
                (&original, false, true),
            ] {
                let control = s.write("client.conf", &original)?;
                std::fs::write(&server.config, text)?;
                assert_eq!(zubioctl::control(&control, true)?["reloaded"], valid);
                let cases = [
                    ("/plain", 200),
                    ("/repo%2Fpart?x=%2f", if on { 200 } else { 400 }),
                    ("/repo%2fpart", if on { 200 } else { 400 }),
                    ("/a%20b%2Ffile", if on { 200 } else { 400 }),
                    ("/admin", 403),
                    ("/admin%2Fpanel", if on { 403 } else { 400 }),
                    ("/a%2F.env", if on { 403 } else { 400 }),
                    ("/a%2F..%2Fprivate", 400),
                    ("/%2561dmin", if on { 400 } else { 200 }),
                    ("/a%2Fb%00", 400),
                    ("/%2Fauthority", 400),
                    ("/a%5Cb", 400),
                ];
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
                    for (path, expected) in cases {
                        client =
                            tokio::time::timeout(Duration::from_secs(3), client.ready()).await??;
                        let (response, _) = client.send_request(
                            http::Request::builder()
                                .uri(format!("https://public.test{path}"))
                                .header("x-forwarded-for", "203.0.113.8")
                                .body(())?,
                            true,
                        )?;
                        let response =
                            tokio::time::timeout(Duration::from_secs(3), response).await??;
                        assert_eq!(response.status().as_u16(), expected, "{path}");
                        let mut body = response.into_body();
                        while let Some(data) = body.data().await {
                            let data = data?;
                            body.flow_control().release_capacity(data.len())?;
                        }
                        if expected == 200 {
                            expected_wire.push(path.to_owned());
                        }
                    }
                    task.abort();
                } else {
                    for (path, expected) in cases {
                        let response=server.raw(format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 203.0.113.8\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                        assert!(
                            response.starts_with(&format!("HTTP/1.1 {expected} ")),
                            "{path}: {response}"
                        );
                        if expected == 200 {
                            expected_wire.push(path.to_owned());
                        }
                    }
                }
            }
            let recorded = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                recorded.iter().map(|r| r.uri.as_str()).collect::<Vec<_>>(),
                expected_wire.iter().map(String::as_str).collect::<Vec<_>>()
            );
            drop(recorded);
            let state = zubioctl::control(&server.config, false)?;
            assert_eq!(state["partial"], 0);
            for key in [
                "active_requests",
                "upstream_connections",
                "spool_reserved_bytes",
            ] {
                assert_eq!(state[key], 0);
            }
        }
    }
    Ok(())
}
