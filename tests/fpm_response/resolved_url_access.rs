use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolved_php_h2_guards_reject_unfinished_uploads_and_allow_an_independent_local_stream()
-> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for approved in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(false, &s, Mode::Echo)?;
        let scripts = if approved {
            "approved_scripts \"/index.php\"\nresponse_buffering {\n    memory_bytes 64\n    max_bytes 1024\n    timeout_seconds 2\n}"
        } else {
            ""
        };
        let handler = format!(
            "front_controller true\nrequest_buffering true\ndocument_root {}\nstatic_fallback {{\n    index index.php\n}}\n{scripts}",
            zubio::config::quote(&s.path().join("app").to_string_lossy())
        );
        let server = Server::start(&s, &backend, "", &handler, true)?;
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace(
                "site \"php.test\" {",
                "site \"php.test\" {\n    header set cache-control \"public, max-age=3600\"\n    header set surrogate-control \"max-age=3600\"\n    client_ip x-forwarded-for 127.0.0.0/8\n    url_access /index.php local",
            ),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(
            s.path().join("tls.pem"),
        )?)?)?;
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("php.test")?,
                tokio::net::TcpStream::connect(server.address).await?,
            )
            .await?;
        let (mut client, connection) = h2::client::handshake(tls).await?;
        let task = tokio::spawn(connection);
        for path in ["/", "/missing"] {
            client = client.ready().await?;
            let (response, _unfinished) = client.send_request(
                http::Request::builder()
                    .method("POST")
                    .uri(format!("https://php.test{path}"))
                    .header("content-length", "100")
                    .header("x-forwarded-for", "198.51.100.2")
                    .body(())?,
                false,
            )?;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), response)
                    .await??
                    .status(),
                403
            );
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
        client = client.ready().await?;
        let (response, _) = client.send_request(
            http::Request::builder().uri("https://php.test/").body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(!response.headers().contains_key("surrogate-control"));
        task.abort();
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolved_php_indexes_and_controller_fallback_recheck_url_guards_before_continue_or_fpm()
-> Result {
    for approved in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(false, &s, Mode::Echo)?;
        let scripts = if approved {
            "approved_scripts \"/index.php\"\nresponse_buffering {\n    memory_bytes 64\n    max_bytes 1024\n    timeout_seconds 2\n}"
        } else {
            ""
        };
        let handler = format!(
            "front_controller true\nrequest_buffering true\ndocument_root {}\nstatic_fallback {{\n    index index.php\n}}\n{scripts}",
            zubio::config::quote(&s.path().join("app").to_string_lossy())
        );
        let server = Server::start(&s, &backend, "", &handler, false)?;
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace(
                "site \"php.test\" {",
                "site \"php.test\" {\n    header set cache-control \"public, max-age=3600\"\n    header set surrogate-control \"max-age=3600\"\n    client_ip x-forwarded-for 127.0.0.0/8\n    url_access /index.php local",
            ),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        for path in ["/index.php", "/", "/missing"] {
            let response=server.raw(format!("GET {path} HTTP/1.1\r\nHost: php.test\r\nX-Forwarded-For: 198.51.100.2\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            assert!(response.starts_with("HTTP/1.1 403 "), "{path}: {response}");
        }
        let response=server.raw(b"POST /missing HTTP/1.1\r\nHost: php.test\r\nX-Forwarded-For: 198.51.100.2\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 403 "));
        assert!(!response.contains("100 Continue"));
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
        let response = server
            .raw(b"GET / HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        assert!(!response.to_ascii_lowercase().contains("surrogate-control:"));
        server.released().await?;
    }
    Ok(())
}
