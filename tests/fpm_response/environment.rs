use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn application_variables_remain_trusted_across_http2_streams() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let s = common::Scratch::new()?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(
        &s,
        &backend,
        "",
        "env {\n    APP_DATA_ROOT \"fixture-private-data\"\n}",
        true,
    )?;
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
    for _ in 0..2 {
        client = client.ready().await?;
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri("https://php.test/index.php")
                .header("app_data_root", "forged")
                .header("php_value", "forbidden")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
        }
    }
    {
        let rows = backend.records.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(rows.len(), 2);
        for row in rows.iter() {
            assert_eq!(row.params["APP_DATA_ROOT"], b"fixture-private-data");
            assert!(!row.params.contains_key("PHP_VALUE"));
        }
    }
    task.abort();
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicitly inspected PHP-FPM executable"]
async fn real_php_application_variables_are_cgi_data_and_survive_native_reload() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = RealFpm::start(&s, unix)?;
        let server = Server::at(
            &s,
            &backend.endpoint,
            "",
            "env {\n    APP_DATA_ROOT \"fixture-private-data\"\n}",
            false,
        )?;
        s.write("app/index.php",r#"<?php header('Content-Type: application/json'); echo json_encode(['value'=>getenv('APP_DATA_ROOT'),'server'=>$_SERVER['APP_DATA_ROOT'] ?? '', 'filename'=>$_SERVER['SCRIPT_FILENAME']]);"#)?;
        for value in ["fixture-private-data", "replacement-data"] {
            if value == "replacement-data" {
                let text = std::fs::read_to_string(&server.config)?;
                std::fs::write(&server.config, text.replace("fixture-private-data", value))?;
                assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            }
            let response=server.raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nAPP_DATA_ROOT: forged\r\nConnection: close\r\n\r\n").await?;
            let json = json_response(&response)?;
            assert_eq!(json["value"], value);
            assert_eq!(json["server"], value);
            assert_eq!(
                json["filename"],
                s.path().join("app/index.php").to_string_lossy().as_ref()
            );
        }
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn application_variables_are_per_mapping_and_cannot_be_overridden_by_http_fields() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = Backend::start(unix, &s, Mode::Echo)?;
        let server = Server::start(
            &s,
            &backend,
            "",
            "env {\n    APP_DATA_ROOT \"fixture-private-data\"\n    APP_MODE \"test\"\n}",
            false,
        )?;
        let response=server.raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nAPP_DATA_ROOT: forged\r\nX-App-Mode: forged\r\nPHP_VALUE: forbidden\r\nProxy: http://hostile.invalid\r\nConnection: close\r\n\r\n").await?;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        {
            let rows = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            let params = &rows.last().ok_or("CGI record")?.params;
            assert_eq!(params["APP_DATA_ROOT"], b"fixture-private-data");
            assert_eq!(params["APP_MODE"], b"test");
            assert!(!params.contains_key("PHP_VALUE") && !params.contains_key("HTTP_PROXY"));
            assert_eq!(params["SCRIPT_NAME"], b"/index.php");
        }
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace("fixture-private-data", "replacement-data"),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        assert!(
            server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(
            backend
                .records
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .last()
                .ok_or("CGI record")?
                .params["APP_DATA_ROOT"],
            b"replacement-data"
        );
        std::fs::write(
            &server.config,
            original.replace("APP_DATA_ROOT", "PHP_VALUE"),
        )?;
        assert!(zubioctl::control(&server.config, true).is_err());
        assert!(
            server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
        assert_eq!(
            backend
                .records
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .last()
                .ok_or("CGI record")?
                .params["APP_DATA_ROOT"],
            b"replacement-data"
        );
        std::fs::write(
            &server.config,
            original.replace("fixture-private-data", "replacement-data"),
        )?;
        server.released().await?;
    }
    Ok(())
}
