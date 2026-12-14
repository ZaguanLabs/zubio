#[path = "../proxy_web_admin/mod.rs"]
mod web_admin;

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinct_websocket_destinations_require_valid_upgrade_and_keep_http_separate() -> Result {
    for unix in [false, true] {
        for balanced in [false, true] {
            let scratch = common::Scratch::new()?;
            let other = common::Scratch::new()?;
            let http = Backend::start(unix, &scratch)?;
            let ws = Backend::start(unix, &other)?;
            let server =
                Server::start(&scratch, &http.endpoint, "reuse false\nidle_connections 0")?;
            let original = std::fs::read_to_string(&server.config)?;
            let name = if balanced { "ws-group" } else { "ws-backend" };
            let mut text = original.replace(
                "websocket true",
                &format!("websocket true\n            websocket_upstream {name}"),
            );
            text.push_str(&format!(
                "\nupstream ws-backend http {{\n    authority \"websocket.internal\"\n    {}\n}}\n",
                ws.endpoint
            ));
            if balanced {
                text.push_str("\nbalancer ws-group {\n    member ws-backend\n}\n");
            }
            std::fs::write(&server.config, &text)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            let invalid = server.raw(b"GET /ws HTTP/1.1\r\nHost: public.test\r\nUpgrade: websocket\r\nConnection: upgrade, close\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: invalid\r\n\r\n").await?;
            assert!(invalid.starts_with("HTTP/1.1 400 "));
            assert_eq!(http.accepted.load(Ordering::Relaxed), 0);
            assert_eq!(ws.accepted.load(Ordering::Relaxed), 0);
            let response = server.raw(b"GET /ordinary?value=1 HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").await?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            assert_eq!(ws.accepted.load(Ordering::Relaxed), 0);
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket
                .write_all(&websocket_opening("/ws?value=2", "")?)
                .await?;
            assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
            socket.write_all(&masked_frame(0x88, b"")?).await?;
            let mut close = [0; 2];
            tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut close)).await??;
            assert_eq!(close, [0x88, 0]);
            drop(socket);
            let status = wait_status(&server, |s| {
                s["active_requests"] == 0 && s["upstream_connections"] == 0
            })
            .await?;
            let field = if balanced { "balancers" } else { "pools" };
            assert!(status[field].as_array().is_some_and(|entries| {
                entries.iter().any(|entry| entry["websocket_only"] == true)
            }));
            assert_eq!(
                http.requests.lock().unwrap_or_else(|p| p.into_inner())[0].uri,
                "/ordinary?value=1"
            );
            {
                let records = ws.requests.lock().unwrap_or_else(|p| p.into_inner());
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].uri, "/ws?value=2");
                assert_eq!(records[0].headers["host"], "websocket.internal");
            }
            // Removing the alternative is transactional; new upgrades use the ordinary pool.
            std::fs::write(&server.config, original)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket.write_all(&websocket_opening("/ws", "")?).await?;
            assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
            assert_eq!(ws.accepted.load(Ordering::Relaxed), 1);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_upstream_timeout_keeps_h2_byte_dripping_flow_control_bounded() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let scratch = common::Scratch::new()?;
    let mut bytes =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8388608\r\nConnection: close\r\n\r\n".to_vec();
    bytes.resize(bytes.len() + 8 * 1024 * 1024, b'x');
    let first = Backend::raw(false, &scratch, bytes)?;
    let second = Backend::start(false, &scratch)?;
    let server = Server::start_protocol(
        &scratch,
        &first.endpoint,
        "response_timeout_seconds 30",
        true,
    )?;
    configure(&server, &second, [1, 1], "")?;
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
    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("public.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake::<_, Bytes>(socket)
        .await?;
    let connection = tokio::spawn(connection);
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://public.test/large")
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    let delivered = Arc::new(AtomicU64::new(0));
    let count = delivered.clone();
    let mut body = response.into_body();
    let reader = tokio::spawn(async move {
        while let Some(Ok(bytes)) = body.data().await {
            count.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(450)).await;
            if body.flow_control().release_capacity(bytes.len()).is_err() {
                break;
            }
        }
    });
    let status = wait_status(&server, |s| {
        s["active_requests"] == 0 && s["upstream_connections"] == 0
    })
    .await?;
    assert!(
        delivered.load(Ordering::Relaxed) > 1,
        "probe must grant repeated positive window updates"
    );
    assert_eq!(status["balancers"][0]["members"][0]["passive_failures"], 0);
    reader.abort();
    connection.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_upstream_timeout_allows_slow_headers_and_stream_gaps_in_balanced_routes() -> Result
{
    for unix in [false, true] {
        for body in [false, true] {
            let scratch = common::Scratch::new()?;
            let other = common::Scratch::new()?;
            let first = if body {
                Backend::start(unix, &scratch)?
            } else {
                Backend::raw_timed(
                    unix,
                    &scratch,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    Duration::from_millis(2400),
                    Duration::ZERO,
                )?
            };
            let second = Backend::start(unix, &other)?;
            let options = if unix {
                "response_timeout_seconds 4"
            } else {
                "response_timeout_seconds 4\ntcp_keepalive true"
            };
            let server = Server::start(&scratch, &first.endpoint, options)?;
            configure(&server, &second, [1000, 1], "")?;
            if body {
                let release = first.release_stream.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(2400)).await;
                    release.cancel();
                });
            }
            let path = if body { "/stream" } else { "/slow-headers" };
            let response = server
                .raw(
                    format!(
                        "GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            assert!(response.starts_with("HTTP/1.1 200 "));
            if body {
                assert!(response.contains("data: first") && response.contains("data: second"));
            }
            assert_eq!(second.accepted.load(Ordering::Relaxed), 0);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_upstream_timeout_does_not_extend_stalled_downstream_write_admission() -> Result {
    let scratch = common::Scratch::new()?;
    let mut bytes =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8388608\r\nConnection: close\r\n\r\n".to_vec();
    bytes.resize(bytes.len() + 8 * 1024 * 1024, b'x');
    let first = Backend::raw(false, &scratch, bytes)?;
    let second = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &first.endpoint, "response_timeout_seconds 30")?;
    configure(&server, &second, [1, 1], "")?;
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket2::SockRef::from(&socket).set_recv_buffer_size(1024)?;
    socket
        .write_all(b"GET /large HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 200 "));
    let status = wait_status(&server, |s| {
        s["active_requests"] == 0 && s["upstream_connections"] == 0
    })
    .await?;
    assert_eq!(status["balancers"][0]["members"][0]["passive_failures"], 0);
    drop(socket);
    Ok(())
}

fn dripping_health_backend(scratch: &common::Scratch) -> Result<Backend> {
    let (listener, endpoint) = Backend::bind(false, scratch)?;
    let accepted = Arc::new(AtomicU64::new(0));
    let count = accepted.clone();
    let stop = CancellationToken::new();
    let token = stop.clone();
    let task = tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                socket = listener.accept() => {
                    let Ok(mut socket) = socket else { break; };
                    count.fetch_add(1, Ordering::Relaxed);
                    jobs.spawn(async move {
                        let mut request = [0u8; 4096];
                        let _ = socket.read(&mut request).await;
                        if socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n").await.is_err() { return; }
                        for _ in 0..32 {
                            if socket.write_all(b"x").await.is_err() { break; }
                            tokio::time::sleep(Duration::from_millis(450)).await;
                        }
                    });
                }
            }
        }
        jobs.abort_all();
    });
    Ok(Backend {
        endpoint,
        accepted,
        requests: Arc::new(Mutex::new(vec![])),
        release_stream: CancellationToken::new(),
        stop,
        task,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_health_deadline_does_not_renew_on_each_dripped_byte() -> Result {
    let scratch = common::Scratch::new()?;
    let good = Backend::start(false, &scratch)?;
    let drip = dripping_health_backend(&scratch)?;
    let server = Server::start(&scratch, &good.endpoint, "")?;
    configure(
        &server,
        &drip,
        [1, 1],
        "health /health {\n        method GET\n        interval_seconds 2\n        timeout_seconds 1\n        passes 1\n        fails 1\n    }",
    )?;
    let status = wait_status(&server, |s| {
        s["balancers"][0]["members"][1]["healthy"] == false
    })
    .await?;
    assert_eq!(status["balancers"][0]["members"][1]["health_fails"], 1);
    assert!(drip.accepted.load(Ordering::Relaxed) >= 1);
    assert!(
        server
            .raw(b"GET /available HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 200 ")
    );
    Ok(())
}

fn configure(server: &Server, second: &Backend, weights: [u16; 2], policy: &str) -> Result {
    let original = std::fs::read_to_string(&server.config)?;
    let extra = format!(
        "upstream second http {{\n    authority \"application.internal\"\n    {}\n}}\n\nbalancer balanced {{\n    member backend weight {}\n    member second weight {}\n    {policy}\n}}\n\n",
        second.endpoint, weights[0], weights[1]
    );
    let text = original
        .replace("proxy backend {", "proxy balanced {")
        .replacen(
            "site \"public.test\" {",
            &format!("{extra}site \"public.test\" {{"),
            1,
        );
    std::fs::write(&server.config, text)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    Ok(())
}

async fn wait_status(
    server: &Server,
    predicate: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let status = zubioctl::control(&server.config, false)?;
        if predicate(&status) {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err("balancer status deadline exceeded".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_requests_use_shared_weights_and_status_failures_are_not_replayed() -> Result {
    let scratch = common::Scratch::new()?;
    let first = Backend::raw(
        false,
        &scratch,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\na".to_vec(),
    )?;
    let second = Backend::raw(
        false,
        &scratch,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb".to_vec(),
    )?;
    let server = Server::start(&scratch, &first.endpoint, "")?;
    configure(&server, &second, [3, 1], "")?;
    for _ in 0..20 {
        assert!(
            server
                .raw(b"GET /weighted HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
    }
    assert_eq!(first.accepted.load(Ordering::Relaxed), 15);
    assert_eq!(second.accepted.load(Ordering::Relaxed), 5);
    let status = zubioctl::control(&server.config, false)?;
    assert_eq!(status["balancers_total"], 1);
    assert_eq!(status["balancers"][0]["members"][0]["selected"], 15);
    assert_eq!(status["balancers"][0]["members"][1]["selected"], 5);
    drop(server);
    let other_scratch = common::Scratch::new()?;
    let broken = Backend::raw(false, &other_scratch, b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfailed".to_vec())?;
    let good = Backend::start(false, &other_scratch)?;
    let server = Server::start(&other_scratch, &broken.endpoint, "")?;
    configure(
        &server,
        &good,
        [1, 1],
        "failure_statuses 500\n    retry_seconds 60\n    passive_fails 1",
    )?;
    let response = server.raw(b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture").await?;
    assert!(response.starts_with("HTTP/1.1 500 "));
    assert_eq!(broken.accepted.load(Ordering::Relaxed), 1);
    assert_eq!(
        good.accepted.load(Ordering::Relaxed),
        0,
        "a failed write must not be replayed"
    );
    assert!(
        server
            .raw(b"GET /next HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?
            .starts_with("HTTP/1.1 200 ")
    );
    assert_eq!(broken.accepted.load(Ordering::Relaxed), 1);
    assert_eq!(good.accepted.load(Ordering::Relaxed), 1);
    let status = zubioctl::control(&server.config, false)?;
    assert_eq!(status["balancers"][0]["members"][0]["passive_failures"], 1);
    assert_eq!(status["balancers"][0]["members"][0]["healthy"], false);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_health_thresholds_recover_and_reload_retires_old_checks() -> Result {
    let scratch = common::Scratch::new()?;
    let first = Backend::start(false, &scratch)?;
    let second = Backend::raw(
        false,
        &scratch,
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    )?;
    let server = Server::start(&scratch, &first.endpoint, "")?;
    let original = std::fs::read_to_string(&server.config)?;
    configure(
        &server,
        &second,
        [1, 1],
        "health /health {\n        method GET\n        interval_seconds 1\n        timeout_seconds 1\n        passes 2\n        fails 2\n    }",
    )?;
    let status = wait_status(&server, |s| {
        s["balancers"][0]["members"][1]["healthy"] == false
    })
    .await?;
    assert_eq!(status["balancers"][0]["members"][1]["health_fails"], 2);
    for _ in 0..4 {
        assert!(
            server
                .raw(b"GET /available HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
    }
    assert_eq!(
        zubioctl::control(&server.config, false)?["balancers"][0]["members"][1]["selected"],
        0
    );
    let endpoint = second.endpoint.clone();
    drop(second);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let recovered = Backend::restart(&endpoint)?;
    let status = wait_status(&server, |s| {
        s["balancers"][0]["members"][1]["healthy"] == true
    })
    .await?;
    assert_eq!(status["balancers"][0]["members"][1]["health_passes"], 2);
    for _ in 0..4 {
        assert!(
            server
                .raw(b"GET /recovered HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .await?
                .starts_with("HTTP/1.1 200 ")
        );
    }
    assert!(
        recovered
            .requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|r| r.uri == "/recovered")
    );
    std::fs::write(&server.config, original)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    wait_status(&server, |s| {
        s["health_checks_active"] == 0 && s["upstream_connections"] == 0
    })
    .await?;
    let accepted = recovered.accepted.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        recovered.accepted.load(Ordering::Relaxed),
        accepted,
        "retired generations must stop health traffic"
    );
    for _ in 0..6 {
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_all_failed_members_reject_until_retry_without_fanout() -> Result {
    let scratch = common::Scratch::new()?;
    let failure =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
    let first = Backend::raw(false, &scratch, failure.clone())?;
    let second = Backend::raw(false, &scratch, failure)?;
    let server = Server::start(&scratch, &first.endpoint, "")?;
    configure(
        &server,
        &second,
        [1, 1],
        "failure_statuses 500\n    retry_seconds 1\n    passive_fails 1",
    )?;
    let request = b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for expected in [500, 500, 503] {
        assert!(
            server
                .raw(request)
                .await?
                .starts_with(&format!("HTTP/1.1 {expected} "))
        );
    }
    assert_eq!(first.accepted.load(Ordering::Relaxed), 1);
    assert_eq!(second.accepted.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(server.raw(request).await?.starts_with("HTTP/1.1 500 "));
    assert_eq!(
        first.accepted.load(Ordering::Relaxed) + second.accepted.load(Ordering::Relaxed),
        3
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_client_upload_cancellation_does_not_poison_member_health() -> Result {
    let scratch = common::Scratch::new()?;
    let first = Backend::start(false, &scratch)?;
    let second = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &first.endpoint, "")?;
    configure(&server, &second, [1, 1], "retry_seconds 60")?;
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    socket
        .write_all(b"POST /cancel HTTP/1.1\r\nHost: public.test\r\nContent-Length: 1000\r\n\r\na")
        .await?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while first.accepted.load(Ordering::Relaxed) == 0 {
        if Instant::now() >= deadline {
            return Err("member was not contacted".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(socket);
    let status = wait_status(&server, |s| {
        s["active_requests"] == 0 && s["upstream_connections"] == 0
    })
    .await?;
    assert_eq!(status["balancers"][0]["members"][0]["healthy"], true);
    assert_eq!(status["balancers"][0]["members"][0]["passive_failures"], 0);
    assert_eq!(second.accepted.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_health_has_absolute_deadlines_protocol_bounds_and_shutdown_cancellation() -> Result
{
    let scratch = common::Scratch::new()?;
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let first = Backend::raw_timed(
        false,
        &scratch,
        response.clone(),
        Duration::from_secs(30),
        Duration::ZERO,
    )?;
    let second = Backend::raw_timed(
        false,
        &scratch,
        response,
        Duration::from_secs(30),
        Duration::ZERO,
    )?;
    let mut server = Server::start(&scratch, &first.endpoint, "")?;
    configure(
        &server,
        &second,
        [1, 1],
        "health /health {\n        interval_seconds 2\n        timeout_seconds 2\n        passes 1\n        fails 1\n    }",
    )?;
    let status = wait_status(&server, |s| {
        s["health_checks_active"] == 2 && s["upstream_connections"] == 2
    })
    .await?;
    assert_eq!(status["active_requests"], 0);
    let started = Instant::now();
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&server.child),
        rustix::process::Signal::TERM,
    )?;
    loop {
        if let Some(status) = server.child.try_wait()? {
            assert!(status.success());
            break;
        }
        if started.elapsed() > Duration::from_secs(3) {
            return Err("shutdown retained health sockets".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for response in [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 16385\r\nConnection: close\r\n\r\n{}",
            "x".repeat(16385)
        )
        .into_bytes(),
        ("HTTP/1.1 100 Continue\r\n\r\n".repeat(9)
            + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .into_bytes(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nxx"
            .to_vec(),
    ] {
        let scratch = common::Scratch::new()?;
        let good = Backend::start(false, &scratch)?;
        let bad = Backend::raw(false, &scratch, response)?;
        let server = Server::start(&scratch, &good.endpoint, "")?;
        configure(
            &server,
            &bad,
            [1, 1],
            "health /health {\n        method GET\n        interval_seconds 1\n        timeout_seconds 1\n        passes 1\n        fails 1\n    }",
        )?;
        let status = wait_status(&server, |s| {
            s["balancers"][0]["members"][1]["healthy"] == false
        })
        .await?;
        assert!(
            status["health_checks_active"]
                .as_u64()
                .is_some_and(|count| count <= 2)
        );
        assert!(server.raw(b"GET /still-available HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").await?.starts_with("HTTP/1.1 200 "));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_websocket_connections_select_one_tcp_or_unix_member() -> Result {
    for unix in [false, true] {
        let scratch = common::Scratch::new()?;
        let other = common::Scratch::new()?;
        let first = Backend::start(unix, &scratch)?;
        let second = Backend::start(unix, &other)?;
        let server = Server::start(&scratch, &first.endpoint, "")?;
        configure(&server, &second, [1, 1], "")?;
        for _ in 0..2 {
            let mut socket = tokio::net::TcpStream::connect(server.address).await?;
            socket.write_all(&websocket_opening("/ws", "")?).await?;
            assert!(read_head(&mut socket).await?.starts_with("HTTP/1.1 101 "));
            socket.write_all(&masked_frame(0x88, b"")?).await?;
            let mut close = [0; 2];
            tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut close)).await??;
            assert_eq!(close, [0x88, 0]);
        }
        assert_eq!(first.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(second.accepted.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn balanced_http2_uploads_keep_member_selection_and_metadata() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let scratch = common::Scratch::new()?;
    let first = Backend::start(false, &scratch)?;
    let second = Backend::start(false, &scratch)?;
    let server = Server::start_protocol(
        &scratch,
        &first.endpoint,
        "response_timeout_seconds 4",
        true,
    )?;
    configure(&server, &second, [1, 1], "")?;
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
    let socket = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("public.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let task = tokio::spawn(connection);
    for index in 0..2 {
        let (response, mut upload) = client.send_request(
            http::Request::builder()
                .method("POST")
                .uri(format!("https://public.test/echo?member={index}"))
                .body(())?,
            false,
        )?;
        upload.send_data(Bytes::from_static(b"fixture"), true)?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut output = Vec::new();
        while let Some(bytes) = body.data().await {
            let bytes = bytes?;
            body.flow_control().release_capacity(bytes.len())?;
            output.extend_from_slice(&bytes);
        }
        assert_eq!(output, b"fixture");
    }
    for (backend, index) in [(&first, 0), (&second, 1)] {
        let records = backend.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].uri, format!("/echo?member={index}"));
        assert_eq!(records[0].headers["x-forwarded-for"], "127.0.0.1");
        assert_eq!(records[0].headers["x-forwarded-proto"], "https");
    }
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://public.test/stream")
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    let mut body = response.into_body();
    let first_frame = tokio::time::timeout(Duration::from_secs(3), body.data())
        .await?
        .ok_or("missing first stream data")??;
    assert_eq!(first_frame, b"data: first\n\n".as_slice());
    body.flow_control().release_capacity(first_frame.len())?;
    let release = first.release_stream.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2400)).await;
        release.cancel();
    });
    let next = tokio::time::timeout(Duration::from_secs(4), body.data())
        .await?
        .ok_or("missing second stream data")??;
    assert_eq!(next, b"data: second\n\n".as_slice());
    body.flow_control().release_capacity(next.len())?;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(data) = body.data().await {
            assert!(data?.is_empty(), "stream has unexpected trailing payload");
        }
        Ok::<_, h2::Error>(())
    })
    .await??;
    task.abort();
    Ok(())
}
