use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn final_etag_omission_spans_h1_h2_and_transactional_reload_without_replay() -> Result {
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
            let enabled = original.replace(
                "websocket true",
                "websocket true\n            request_target canonical\n            omit_etag_extensions shtml",
            );
            let mut requests = 0;
            for (text, omit, valid) in [
                (&original, false, true),
                (&enabled, true, true),
                (
                    &enabled.replace("omit_etag_extensions shtml", "omit_etag_extensions .shtml"),
                    true,
                    false,
                ),
                (&original, false, true),
            ] {
                // Use a valid private client file when the on-disk candidate is
                // deliberately invalid, so the daemon must decide the reload.
                let client = s.write("client.conf", &original)?;
                std::fs::write(&server.config, text)?;
                assert_eq!(zubioctl::control(&client, true)?["reloaded"], valid);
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
                    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
                        .connect(
                            ServerName::try_from("public.test")?,
                            tokio::net::TcpStream::connect(server.address).await?,
                        )
                        .await?;
                    let (mut client, connection) = h2::client::handshake(socket).await?;
                    let task = tokio::spawn(connection);
                    for (path, matched) in [
                        ("/etag/page.shtml", true),
                        ("/etag/page.shtml.txt", true),
                        ("/etag/page.txt?x=.shtml", false),
                    ] {
                        client =
                            tokio::time::timeout(Duration::from_secs(3), client.ready()).await??;
                        let (response, _) = client.send_request(
                            http::Request::builder()
                                .uri(format!("https://public.test{path}"))
                                .body(())?,
                            true,
                        )?;
                        let response =
                            tokio::time::timeout(Duration::from_secs(3), response).await??;
                        assert_eq!(response.status(), 200);
                        assert_eq!(response.headers().get("etag").is_none(), omit && matched);
                        assert_eq!(
                            response.headers()["last-modified"],
                            "Wed, 21 Oct 2015 07:28:00 GMT"
                        );
                        let mut body = response.into_body();
                        let mut output = Vec::new();
                        while let Some(data) =
                            tokio::time::timeout(Duration::from_secs(3), body.data()).await?
                        {
                            let data = data?;
                            output.extend_from_slice(&data);
                            body.flow_control().release_capacity(data.len())?;
                        }
                        assert_eq!(output, b"backend response");
                        requests += 1;
                    }
                    task.abort();
                } else {
                    for (path, matched) in [
                        ("/etag/page.shtml", true),
                        ("/etag/page.shtml.txt", true),
                        ("/etag/page.txt?x=.shtml", false),
                    ] {
                        let response=server.raw(format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                        assert!(response.starts_with("HTTP/1.1 200 "));
                        assert_eq!(
                            response
                                .lines()
                                .any(|l| l.to_ascii_lowercase().starts_with("etag:")),
                            !(omit && matched)
                        );
                        assert!(response.ends_with("backend response"));
                        requests += 1;
                    }
                }
            }
            assert_eq!(
                backend
                    .requests
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .len(),
                requests
            );
            let state = zubioctl::control(&server.config, false)?;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn etag_policy_on_upgrade_routes_preserves_handshake_and_opaque_websocket_frames() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(unix, &s)?;
        let server = Server::start(&s, &backend.endpoint, "reuse false\nidle_connections 0")?;
        let text = std::fs::read_to_string(&server.config)?
            .replace(
                "websocket true",
                "websocket true\n            request_target canonical\n            omit_etag_extensions shtml",
            )
            .replace(
                "site \"public.test\" {",
                "site \"public.test\" {\n    default_charset UTF-8",
            );
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket
            .write_all(&websocket_opening("/ws/page.shtml", "")?)
            .await?;
        let head = read_head(&mut socket).await?;
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert!(head.contains("etag: \"upgrade-proof\"\r\n"));
        assert!(head.contains("content-type: text/plain\r\n"));
        assert!(!head.contains("charset="));
        let payload = b"raw <!--#echo var='HTTP_AUTHORIZATION' -->";
        socket.write_all(&masked_frame(0x82, payload)?).await?;
        let mut response = vec![0; payload.len() + 2];
        tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut response)).await??;
        assert_eq!(response[0], 0x82);
        assert_eq!(usize::from(response[1]), payload.len());
        assert_eq!(&response[2..], payload);
        socket.write_all(&masked_frame(0x88, b"")?).await?;
        let mut close = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut close)).await??;
        assert_eq!(close, [0x88, 0]);
    }
    Ok(())
}
