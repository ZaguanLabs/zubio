use super::*;

fn options(s: &common::Scratch) -> String {
    policy(s, false) + "\npath_info true"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_path_info_revalidates_only_the_script_after_a_slow_upload() -> Result {
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    s.write("outside.php", "outside script")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &options(&s), false)?;
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket.write_all(b"POST /admin/ajax.php/items HTTP/1.1\r\nHost: php.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\npa").await?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while zubioctl::control(&server.config, false)?["spool_uploads_active"] != 1 {
        assert!(
            Instant::now() < deadline,
            "upload did not enter spool admission"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    std::fs::remove_file(s.path().join("app/admin/ajax.php"))?;
    std::os::unix::fs::symlink(
        s.path().join("outside.php"),
        s.path().join("app/admin/ajax.php"),
    )?;
    socket.write_all(b"yload").await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_path_info_preserves_script_identity_and_rejects_unapproved_or_guarded_dispatch()
-> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
        s.write("app/guarded/index.php", "PRIVATE SCRIPT")?;
        s.write("app/uploads/new.php", "PRIVATE SCRIPT")?;
        s.write("outside.php", "outside script")?;
        std::os::unix::fs::symlink(s.path().join("outside.php"), s.path().join("app/link.php"))?;
        let backend = Backend::start(unix, &s, Mode::Echo)?;
        let server = Server::start(&s, &backend, "", &options(&s), false)?;
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace(
                "site \"php.test\" {",
                "site \"php.test\" {\n    client_ip x-forwarded-for 127.0.0.0/8\n    url_access /guarded/index.php local\n    url_access /admin/ajax.php/blocked local",
            ),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        for (path, script, info) in [
            ("/index.php/one?q=two", "/index.php", "/one"),
            ("/admin/ajax.php/items/one", "/admin/ajax.php", "/items/one"),
            ("/admin/ajax.php/", "/admin/ajax.php", "/"),
            ("/admin/ajax.php//items", "/admin/ajax.php", "//items"),
            ("/admin/ajax.php", "/admin/ajax.php", ""),
            ("/", "/index.php", ""),
        ] {
            let response = server.raw(format!("POST {path} HTTP/1.1\r\nHost: php.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload").as_bytes()).await?;
            assert!(response.starts_with("HTTP/1.1 200 "), "{path}: {response}");
            let rows = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            let row = rows.last().ok_or("CGI record")?;
            assert_eq!(row.params["SCRIPT_NAME"], script.as_bytes());
            assert_eq!(
                row.params["SCRIPT_FILENAME"],
                s.path()
                    .join("app")
                    .join(script.trim_start_matches('/'))
                    .to_str()
                    .ok_or("filename")?
                    .as_bytes()
            );
            if info.is_empty() {
                assert!(!row.params.contains_key("PATH_INFO"));
            } else {
                assert_eq!(row.params["PATH_INFO"], info.as_bytes());
            }
            assert_eq!(row.params["REQUEST_URI"], path.as_bytes());
            assert_eq!(row.body, b"payload");
        }
        let before = backend.accepted.load(Ordering::SeqCst);
        for (path, code) in [
            ("/uploads/new.php/items", 404),
            ("/admin/ajax.phpx/items", 404),
            ("/missing.php/items", 404),
            ("/link.php/items", 403),
            ("/guarded/index.php/items", 403),
            ("/admin/ajax.php/blocked", 403),
            ("/admin/ajax.php/.env", 403),
            ("/admin/ajax.php/%2eenv", 403),
            ("/admin/ajax.php/a%2fb", 400),
            ("/admin/ajax.php/%0a", 400),
        ] {
            let response = server.raw(format!("POST {path} HTTP/1.1\r\nHost: php.test\r\nX-Forwarded-For: 198.51.100.2\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {code} ")),
                "{path}: {response}"
            );
            assert!(!response.contains("100 Continue") && !response.contains("PRIVATE SCRIPT"));
            assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
            server.released().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_path_info_h2_parallel_spools_keep_script_and_suffix_separate() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &options(&s), true)?;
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
    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("php.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let driver = tokio::spawn(connection);
    let mut pending = Vec::new();
    for path in ["/index.php/first", "/admin/ajax.php/second?q=two"] {
        client = client.ready().await?;
        let (response, mut upload) = client.send_request(
            http::Request::builder()
                .method("POST")
                .uri(format!("https://php.test{path}"))
                .body(())?,
            false,
        )?;
        upload.send_data(bytes::Bytes::from_static(b"pa"), false)?;
        pending.push((response, upload));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while zubioctl::control(&server.config, false)?["spool_uploads_active"] != 2 {
        assert!(
            Instant::now() < deadline,
            "parallel uploads did not enter spool admission"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    for (path, code) in [
        ("/uploads/new.php/items", 404),
        ("/admin/ajax.php/.env", 403),
    ] {
        client = client.ready().await?;
        let (response, _unfinished) = client.send_request(
            http::Request::builder()
                .method("POST")
                .uri(format!("https://php.test{path}"))
                .header("content-length", "100")
                .body(())?,
            false,
        )?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), response)
                .await??
                .status(),
            code
        );
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    }
    for (response, mut upload) in pending.into_iter().rev() {
        upload.send_data(bytes::Bytes::from_static(b"yload"), true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        while let Some(bytes) = body.data().await {
            let bytes = bytes?;
            body.flow_control().release_capacity(bytes.len())?;
        }
    }
    {
        let rows = backend.records.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(rows.len(), 2);
        for (row, script, info) in [
            (&rows[0], "/admin/ajax.php", "/second"),
            (&rows[1], "/index.php", "/first"),
        ] {
            assert_eq!(row.params["SCRIPT_NAME"], script.as_bytes());
            if info.is_empty() {
                assert!(!row.params.contains_key("PATH_INFO"));
            } else {
                assert_eq!(row.params["PATH_INFO"], info.as_bytes());
            }
            assert_eq!(row.body, b"payload");
        }
    }
    driver.abort();
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicitly inspected PHP-FPM executable"]
async fn real_php_approved_path_info_keeps_filename_script_suffix_and_form_distinct() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend = RealFpm::start(&s, unix)?;
        let server = Server::at(&s, &backend.endpoint, "", &options(&s), false)?;
        let php = r#"<?php
header('Content-Type: application/json');
echo json_encode(['script'=>$_SERVER['SCRIPT_NAME'], 'filename'=>$_SERVER['SCRIPT_FILENAME'], 'uri'=>$_SERVER['REQUEST_URI'], 'info'=>$_SERVER['PATH_INFO'] ?? '', 'field'=>$_POST['field'] ?? '', 'query'=>$_GET['q'] ?? '']);
"#;
        s.write("app/admin/ajax.php", php)?;
        for (path, info) in [
            ("/admin/ajax.php/items/one", "/items/one"),
            ("/admin/ajax.php/", "/"),
            ("/admin/ajax.php", ""),
        ] {
            let response = server.raw(format!("POST {path}?q=two HTTP/1.1\r\nHost: php.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfield=value").as_bytes()).await?;
            let json = json_response(&response)?;
            assert_eq!(json["script"], "/admin/ajax.php");
            assert_eq!(
                json["filename"],
                s.path()
                    .join("app/admin/ajax.php")
                    .to_string_lossy()
                    .as_ref()
            );
            assert_eq!(json["uri"], format!("{path}?q=two"));
            assert_eq!(json["info"], info);
            assert_eq!(json["field"], "value");
            assert_eq!(json["query"], "two");
        }
        server.released().await?;
    }
    Ok(())
}
