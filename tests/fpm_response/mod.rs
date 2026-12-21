use super::*;

const POLICY: &str = "request_buffering true\nresponse_buffering {\n    memory_bytes 1024\n    max_bytes 1048576\n    timeout_seconds 3\n}";

fn output(body: &[u8], declared: Option<usize>, terminal: bool) -> Result<Vec<u8>> {
    let mut headers =
        "Content-Type: application/octet-stream\r\nSet-Cookie: first=1\r\nSet-Cookie: second=2\r\n"
            .to_owned();
    if let Some(length) = declared {
        headers.push_str(&format!("Content-Length: {length}\r\n"));
    }
    headers.push_str("\r\n");
    let mut wire = frame(6, headers.as_bytes())?;
    for bytes in body.chunks(16384) {
        wire.extend(frame(6, bytes)?);
    }
    if terminal {
        wire.extend(end()?);
    }
    Ok(wire)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_memory_and_disk_responses_preserve_bytes_cookies_and_head_metadata() -> Result {
    for unix in [false, true] {
        for size in [17, 90000] {
            for declared in [None, Some(size)] {
                let scratch = common::Scratch::new()?;
                let expected = vec![b'x'; size];
                let backend = Backend::start(
                    unix,
                    &scratch,
                    Mode::Wire(output(&expected, declared, true)?),
                )?;
                let server = Server::start(&scratch, &backend, "", POLICY, false)?;
                let response = server
                    .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                    .await?;
                assert!(response.starts_with("HTTP/1.1 200 "));
                let (headers, body) = response.split_once("\r\n\r\n").ok_or("missing response")?;
                assert_eq!(body.as_bytes(), expected);
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains(&format!("content-length: {size}"))
                );
                assert_eq!(
                    headers.to_ascii_lowercase().matches("set-cookie:").count(),
                    2
                );
                server.released().await?;
                let response = server
                    .raw(b"HEAD /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                    .await?;
                assert!(response.starts_with("HTTP/1.1 200 "));
                assert!(response.ends_with("\r\n\r\n"));
                if declared.is_some() {
                    assert!(
                        response
                            .to_ascii_lowercase()
                            .contains(&format!("content-length: {size}\r\n"))
                    );
                }
                server.released().await?;
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_invalid_and_oversized_responses_fail_before_committing_success() -> Result {
    for unix in [false, true] {
        let mut truncated_frame = frame(6, b"Content-Type: text/plain\r\n\r\n")?;
        let chunk = frame(6, b"truncated")?;
        truncated_frame.extend_from_slice(&chunk[..chunk.len() - 5]);
        let mut failed_terminal = output(b"private payload", None, false)?;
        failed_terminal.extend(frame(3, &[1, 0, 0, 0, 0, 0, 0, 0])?);
        for wire in [
            output(b"private payload", None, false)?,
            output(b"private payload", Some(100), true)?,
            output(b"private payload", Some(1), true)?,
            output(b"private payload", Some(1048577), true)?,
            output(&vec![b'x'; 1048577], None, true)?,
            truncated_frame,
            failed_terminal,
        ] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(unix, &scratch, Mode::Wire(wire))?;
            let server = Server::start(&scratch, &backend, "", POLICY, false)?;
            let response = server
                .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
                .await?;
            assert!(response.starts_with("HTTP/1.1 502 "), "{response:?}");
            assert!(!response.contains("private payload"));
            assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
            server.released().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_progress_does_not_extend_the_absolute_response_deadline() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(unix, &scratch, Mode::Drip)?;
        let server = Server::start(
            &scratch,
            &backend,
            "",
            &POLICY.replace("timeout_seconds 3", "timeout_seconds 1"),
            false,
        )?;
        let started = Instant::now();
        let response = server
            .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 504 "), "{response:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        server.released().await?;
    }
    Ok(())
}

async fn h2_client(
    server: &Server,
    scratch: &common::Scratch,
    window: u32,
) -> Result<(
    h2::client::SendRequest<bytes::Bytes>,
    tokio::task::JoinHandle<std::result::Result<(), h2::Error>>,
)> {
    h2_client_from(server, scratch, window, std::net::Ipv4Addr::LOCALHOST).await
}

pub(super) async fn h2_client_from(
    server: &Server,
    scratch: &common::Scratch,
    window: u32,
    peer: std::net::Ipv4Addr,
) -> Result<(
    h2::client::SendRequest<bytes::Bytes>,
    tokio::task::JoinHandle<std::result::Result<(), h2::Error>>,
)> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&std::fs::read(
        scratch.path().join("tls.pem"),
    )?)?)?;
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpSocket::new_v4()?;
    tcp.bind((peer, 0).into())?;
    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("php.test")?,
            tcp.connect(server.address).await?,
        )
        .await?;
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(window)
        .handshake(socket)
        .await?;
    Ok((client, tokio::spawn(connection)))
}

async fn h2_get(server: &Server, scratch: &common::Scratch) -> Result<(http::StatusCode, Vec<u8>)> {
    let (mut client, driver) = h2_client(server, scratch, 65535).await?;
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://php.test/index.php")
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
    let status = response.status();
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), body.data()).await? {
        let chunk = chunk?;
        body.flow_control().release_capacity(chunk.len())?;
        bytes.extend_from_slice(&chunk);
    }
    driver.abort();
    Ok((status, bytes))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_h2_readers_release_php_and_keep_bounded_memory_or_disk_reservations() -> Result {
    for unix in [false, true] {
        for (size, slots, spool_budget, expected, contacts) in [
            (17, 1, 2097152, 503, 1),
            (90000, 1, 2097152, 503, 1),
            (90000, 2, 2097152, 200, 2),
            (90000, 2, 1048576, 503, 2),
        ] {
            let scratch = common::Scratch::new()?;
            let backend = Backend::start(
                unix,
                &scratch,
                Mode::Wire(output(&vec![b'x'; size], None, true)?),
            )?;
            let disk = common::Scratch::new()?;
            let server = Server::at_spool(
                &scratch,
                &backend.endpoint,
                &format!(
                    "fpm_buffered_responses {slots}\nspool_file_bytes 1048576\nspool_bytes {spool_budget}"
                ),
                POLICY,
                true,
                Some(disk.path()),
            )?;
            let (mut client, driver) = h2_client(&server, &scratch, 0).await?;
            let (response, mut reset) = client.send_request(
                http::Request::builder()
                    .uri("https://php.test/index.php")
                    .body(())?,
                true,
            )?;
            let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
            assert_eq!(response.status(), 200);
            let state = zubioctl::control(&server.config, false)?;
            assert_eq!(state["upstream_connections"], 0, "slow reader retained PHP");
            assert_eq!(state["fpm_buffered_responses_active"], 1);
            assert_eq!(
                state["spool_reserved_bytes"],
                if size > 1024 { 1048576 } else { 0 }
            );
            assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
            if size > 1024 {
                let descriptors = std::fs::read_dir(format!("/proc/{}/fd", server.child.id()))?;
                assert!(
                    descriptors
                        .filter_map(|entry| entry.ok())
                        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                        .any(|target| target.starts_with(disk.path())
                            && target.to_string_lossy().ends_with(" (deleted)")),
                    "response did not use the separate anonymous spool directory"
                );
                assert_eq!(std::fs::read_dir(disk.path())?.count(), 0);
            }
            // A second frontend uses the same pool while the first cannot read.
            let (status, body) = h2_get(&server, &scratch).await?;
            assert_eq!(status, expected);
            if expected == 200 {
                assert_eq!(body, vec![b'x'; size]);
            } else {
                let state = zubioctl::control(&server.config, false)?;
                let rejected = &state["admission_rejections"];
                assert_eq!(rejected["per_peer_fpm_buffered_responses"], 0);
                assert_eq!(rejected["fpm_buffered_responses"], u64::from(slots == 1));
                assert_eq!(rejected["spool_bytes"], u64::from(slots != 1));
            }
            assert_eq!(backend.accepted.load(Ordering::SeqCst), contacts);
            reset.send_reset(h2::Reason::CANCEL);
            drop(response);
            driver.abort();
            server.released().await?;
            let state = zubioctl::control(&server.config, false)?;
            assert_eq!(state["spool_reserved_bytes"], 0);
            assert_eq!(state["buffer_reserved_bytes"], 0);
            let (status, body) = h2_get(&server, &scratch).await?;
            assert_eq!(status, 200);
            assert_eq!(body, vec![b'x'; size]);
            server.released().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spool_storage_failure_is_uncommitted_and_reload_replaces_the_pinned_directory() -> Result {
    let scratch = common::Scratch::new()?;
    let disk = common::Scratch::new()?;
    let spool = disk.path().join("spool");
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().mode(0o700).create(&spool)?;
    let backend = Backend::start(
        true,
        &scratch,
        Mode::Wire(output(&vec![b'x'; 90000], None, true)?),
    )?;
    let server = Server::at_spool(&scratch, &backend.endpoint, "", POLICY, false, Some(&spool))?;
    // The prepared fd keeps its identity across rename. Revoke writes on that
    // directory and replace its old pathname; no weaker path fallback is allowed.
    let retired = disk.path().join("retired");
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o500))?;
    std::fs::rename(&spool, &retired)?;
    std::fs::DirBuilder::new().mode(0o700).create(&spool)?;
    let response = server
        .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(
        response.starts_with("HTTP/1.1 507 "),
        "unexpected status: {:?}",
        response.lines().next()
    );
    server.released().await?;
    assert_eq!(std::fs::read_dir(&spool)?.count(), 0);
    std::fs::set_permissions(&retired, std::fs::Permissions::from_mode(0o700))?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let response = server
        .raw(b"GET /index.php HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert_eq!(
        response
            .split_once("\r\n\r\n")
            .ok_or("missing body")?
            .1
            .len(),
        90000
    );
    server.released().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_during_response_collection_releases_upstream_and_buffer_admission() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(true, &scratch, Mode::Hold)?;
    let server = Server::start(&scratch, &backend, "", POLICY, true)?;
    let (mut client, driver) = h2_client(&server, &scratch, 65535).await?;
    let (mut response, mut reset) = client.send_request(
        http::Request::builder()
            .uri("https://php.test/index.php")
            .body(())?,
        true,
    )?;
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if !backend
            .records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
        {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut response)
            .await
            .is_err(),
        "buffered headers published before END_REQUEST"
    );
    assert_eq!(
        zubioctl::control(&server.config, false)?["upstream_connections"],
        1
    );
    reset.send_reset(h2::Reason::CANCEL);
    drop(response);
    server.released().await?;
    driver.abort();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let state = zubioctl::control(&server.config, false)?;
        if state["connections"] == 0 {
            assert_eq!(state["buffer_reserved_bytes"], 0);
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires inspected unprivileged PHP-FPM; see docs/ADR_FASTCGI.md"]
async fn real_php_single_worker_is_released_before_a_stalled_download_finishes() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let disk = common::Scratch::new()?;
        let fpm = RealFpm::start(&scratch, unix)?;
        let server = Server::at_spool(
            &scratch,
            &fpm.endpoint,
            "fpm_buffered_responses 2",
            POLICY,
            true,
            Some(disk.path()),
        )?;
        scratch.write(
            "app/index.php",
            "<?php header('Content-Type: application/octet-stream'); echo str_repeat('x', 200000);",
        )?;
        let (mut client, driver) = h2_client(&server, &scratch, 0).await?;
        let (response, mut reset) = client.send_request(
            http::Request::builder()
                .uri("https://php.test/index.php")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(2), response).await??;
        assert_eq!(response.status(), 200);
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["upstream_connections"], 0);
        assert_eq!(state["fpm_buffered_responses_active"], 1);
        let (status, bytes) = h2_get(&server, &scratch).await?;
        assert_eq!(status, 200);
        assert_eq!(bytes, vec![b'x'; 200000]);
        reset.send_reset(h2::Reason::CANCEL);
        drop(response);
        driver.abort();
        server.released().await?;
    }
    Ok(())
}
