use super::*;

mod admission;
mod path_info;

fn policy(s: &common::Scratch, controller: bool) -> String {
    format!(
        "document_root {}\nfront_controller {controller}\nrequest_buffering true\nresponse_buffering {{\n    memory_bytes 1024\n    max_bytes 1048576\n    timeout_seconds 3\n}}\napproved_scripts \"/index.php\" \"/admin/ajax.php\" \"/admin/index.php\" \"/guarded/index.php\" \"/html-first/index.php\" \"/link.php\" \"/missing.php\"\nstatic_fallback {{\n    index index.html index.php\n    mime_types {{\n        txt \"text/plain\"\n    }}\n}}",
        zubio::config::quote(&s.path().join("app").to_string_lossy())
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_scripts_dispatch_only_regular_allowlisted_files_and_preserve_index_ownership()
-> Result {
    for controller in [false, true] {
        let s = common::Scratch::new()?;
        for name in [
            "admin/ajax.php",
            "admin/index.php",
            "guarded/index.php",
            "html-first/index.php",
            "uploads/new.php",
        ] {
            s.write(&format!("app/{name}"), "PRIVATE SCRIPT")?;
        }
        s.write("app/plain.txt", "static payload")?;
        s.write("app/html-first/index.html", "preferred HTML")?;
        s.write("outside.php", "outside script")?;
        std::os::unix::fs::symlink(s.path().join("outside.php"), s.path().join("app/link.php"))?;
        let backend = Backend::start(true, &s, Mode::Echo)?;
        let server = Server::start_with_routes(
            &s,
            &backend,
            "",
            &policy(&s, controller),
            "    exact /guarded/index.php {\n        deny\n    }",
            false,
        )?;
        for (target, script) in [
            ("/index.php", "/index.php"),
            ("/", "/index.php"),
            ("/admin/ajax.php?q=one", "/admin/ajax.php"),
            ("/admin/", "/admin/index.php"),
        ] {
            let response = server
                .raw(
                    format!("GET {target} HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            assert!(
                response.starts_with("HTTP/1.1 200 "),
                "{target}: {response}"
            );
            let rows = backend.records.lock().unwrap_or_else(|p| p.into_inner());
            let params = &rows.last().ok_or("CGI record")?.params;
            assert_eq!(params["SCRIPT_NAME"], script.as_bytes());
            assert_eq!(
                params["SCRIPT_FILENAME"],
                s.path()
                    .join("app")
                    .join(script.trim_start_matches('/'))
                    .to_str()
                    .ok_or("path")?
                    .as_bytes()
            );
            assert_eq!(params["REQUEST_URI"], target.as_bytes());
            assert!(!params.contains_key("PATH_INFO"));
        }
        let before = backend.accepted.load(Ordering::SeqCst);
        for (target, code) in [
            ("/uploads/new.php", 403),
            ("/link.php", 403),
            ("/missing.php", 404),
            ("/guarded/", 403),
            ("/admin/ajax.php/extra", 404),
            ("/plain.txt", 200),
            ("/html-first/", 200),
            ("/admin", 308),
        ] {
            let response = server
                .raw(
                    format!("GET {target} HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {code} ")),
                "{target}: {response}"
            );
            assert!(!response.contains("PRIVATE SCRIPT") && !response.contains("outside script"));
            assert_eq!(backend.accepted.load(Ordering::SeqCst), before);
        }
        let response = server
            .raw(b"GET /clean-route HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(
            response.starts_with(if controller {
                "HTTP/1.1 200 "
            } else {
                "HTTP/1.1 404 "
            }),
            "{response}"
        );
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_scripts_revalidate_after_slow_upload_before_any_php_socket_is_acquired() -> Result
{
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    s.write("outside.php", "outside script")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &policy(&s, false), false)?;
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket.write_all(b"POST /admin/ajax.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\npa").await?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while zubioctl::control(&server.config, false)?["spool_uploads_active"] != 1 {
        assert!(Instant::now() < deadline, "upload did not enter the spool");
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
async fn approved_scripts_h2_parallel_uploads_keep_script_identity_and_admission_separate() -> Result
{
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    s.write("app/plain.txt", "static payload")?;
    s.write("app/upload.php", "PRIVATE UPLOAD")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &policy(&s, false), true)?;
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
    for path in ["/index.php?q=one", "/admin/ajax.php?q=two"] {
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
    for (path, code, expected) in [
        ("/plain.txt", 200, b"static payload".as_slice()),
        ("/upload.php", 403, b"".as_slice()),
    ] {
        let (response, _) = client.send_request(
            http::Request::builder()
                .uri(format!("https://php.test{path}"))
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), code);
        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(bytes) = body.data().await {
            let bytes = bytes?;
            body.flow_control().release_capacity(bytes.len())?;
            collected.extend_from_slice(&bytes);
        }
        assert_eq!(collected, expected);
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    }
    for (response, mut upload) in pending.into_iter().rev() {
        upload.send_data(bytes::Bytes::from_static(b"yload"), true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(bytes) = body.data().await {
            let bytes = bytes?;
            body.flow_control().release_capacity(bytes.len())?;
            collected.extend_from_slice(&bytes);
        }
        assert_eq!(collected, b"payload");
    }
    {
        let records = backend.records.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 2);
        for (record, script, uri) in [
            (&records[0], "/admin/ajax.php", "/admin/ajax.php?q=two"),
            (&records[1], "/index.php", "/index.php?q=one"),
        ] {
            assert_eq!(record.params["SCRIPT_NAME"], script.as_bytes());
            assert_eq!(record.params["REQUEST_URI"], uri.as_bytes());
            assert!(!record.params.contains_key("PATH_INFO"));
            assert_eq!(record.body, b"payload");
        }
    }
    driver.abort();
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_scripts_reload_revokes_execution_and_invalid_reload_preserves_generation()
-> Result {
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &policy(&s, false), false)?;
    let original = std::fs::read_to_string(&server.config)?;
    let request = b"GET /admin/ajax.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n";
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
    std::fs::write(&server.config, original.replace(" \"/admin/ajax.php\"", ""))?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 403 "));
    let revoked = std::fs::read_to_string(&server.config)?;
    std::fs::write(
        &server.config,
        original.replace("\"/admin/ajax.php\"", "\"/../ajax.php\""),
    )?;
    assert!(zubioctl::control(&server.config, true).is_err());
    std::fs::write(&server.config, &revoked)?;
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 403 "));
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
    std::fs::write(&server.config, original)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 200 "));
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 2);
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicitly inspected PHP-FPM executable"]
async fn real_php_approved_scripts_preserve_identity_forms_and_static_isolation() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let mut backend = RealFpm::start(&s, unix)?;
        let server = Server::at(&s, &backend.endpoint, "", &policy(&s, false), false)?;
        let php = r#"<?php
header('Content-Type: application/json');
echo json_encode(['script'=>$_SERVER['SCRIPT_NAME'], 'filename'=>$_SERVER['SCRIPT_FILENAME'], 'uri'=>$_SERVER['REQUEST_URI'], 'path_info'=>$_SERVER['PATH_INFO'] ?? '', 'field'=>$_POST['field'] ?? '', 'query'=>$_GET['q'] ?? '']);
"#;
        for name in ["index.php", "admin/index.php", "admin/ajax.php"] {
            s.write(&format!("app/{name}"), php)?;
        }
        s.write("app/upload.php", "<?php echo 'PRIVATE UPLOAD';")?;
        s.write("app/plain.txt", "static payload")?;
        for (path, script) in [
            ("/", "/index.php"),
            ("/admin/", "/admin/index.php"),
            ("/admin/ajax.php", "/admin/ajax.php"),
        ] {
            let response = server.raw(format!("POST {path}?q=one HTTP/1.1\r\nHost: php.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfield=value").as_bytes()).await?;
            let json = json_response(&response)?;
            assert_eq!(json["script"], script);
            assert_eq!(
                json["filename"],
                s.path()
                    .join("app")
                    .join(script.trim_start_matches('/'))
                    .to_string_lossy()
                    .as_ref()
            );
            assert_eq!(json["uri"], format!("{path}?q=one"));
            assert_eq!(json["path_info"], "");
            assert_eq!(json["field"], "value");
            assert_eq!(json["query"], "one");
        }
        let response = server
            .raw(b"GET /upload.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 403 ") && !response.contains("PRIVATE"));
        backend.stop()?;
        assert!(
            server
                .raw(b"GET /plain.txt HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .contains("static payload")
        );
        assert!(
            server
                .raw(b"GET /admin/ajax.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 502 ")
        );
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_scripts_reject_unmapped_urls_and_cgi_collisions_before_continue_or_spooling()
-> Result {
    let s = common::Scratch::new()?;
    s.write("app/admin/ajax.php", "PRIVATE SCRIPT")?;
    let backend = Backend::start(true, &s, Mode::Echo)?;
    let server = Server::start(&s, &backend, "", &policy(&s, false), false)?;
    for (path, headers, code) in [
        ("/not-an-approved-script", "", 404),
        (
            "/admin/ajax.php",
            "X-CGI-Collision: one\r\nX_CGI_Collision: two\r\n",
            400,
        ),
    ] {
        let response=server.raw(format!("POST {path} HTTP/1.1\r\nHost: php.test\r\nExpect: 100-continue\r\nContent-Length: 100\r\nConnection: close\r\n{headers}\r\n").as_bytes()).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{response}"
        );
        assert!(!response.contains("100 Continue"));
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
        server.released().await?;
    }
    Ok(())
}
