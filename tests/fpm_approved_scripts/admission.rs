use super::*;
use bytes::Bytes;
use response_buffering::h2_client_from;
use std::net::Ipv4Addr;

const UPLOAD: &str = "per_peer_spool_uploads";
const RESPONSE: &str = "per_peer_fpm_buffered_responses";

fn dashboard(
    scratch: &common::Scratch,
    endpoint: &str,
    logs: &common::Scratch,
    connections: u32,
    waiters: u32,
    timeout: u32,
) -> Result<Server> {
    let policy = policy(scratch, false)
        .replace("memory_bytes 1024", "memory_bytes 65536")
        .replace("max_bytes 1048576", "max_bytes 33554432")
        .replace("timeout_seconds 3", "timeout_seconds 30");
    let server = Server::at(
        scratch,
        endpoint,
        "spool_uploads 32\nfpm_buffered_responses 128\nper_peer_requests 128\nhttp2_streams_per_connection 100",
        &policy,
        true,
    )?;
    let config = std::fs::read_to_string(&server.config)?
        .replace("connections 2\n", &format!("connections {connections}\n"))
        .replace("waiting_requests 2", &format!("waiting_requests {waiters}"))
        .replace("wait_timeout_seconds 1", &format!("wait_timeout_seconds {timeout}"))
        .replace("site \"php.test\" {", &format!(
            "site \"php.test\" {{\n    error_log {:?}\n    access_log {:?} {{\n        include_query true\n    }}",
            logs.path().join("error.log"), logs.path().join("access.log")
        ));
    std::fs::write(&server.config, config)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    Ok(server)
}

async fn wait_for(server: &Server, check: impl Fn(&serde_json::Value) -> bool) -> Result {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let status = zubioctl::control(&server.config, false)?;
        if check(&status) {
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "unexpected admission state {status}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn send(
    client: &mut h2::client::SendRequest<Bytes>,
    post: bool,
    hold: bool,
) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
    let mut request = http::Request::builder()
        .uri("https://php.test/index.php?key=private-query")
        .header("cookie", "sid=private-session");
    if post {
        request = request.method("POST").header("content-length", "12");
    }
    let (response, mut body) = client.send_request(request.body(())?, !post)?;
    if post && !hold {
        body.send_data(Bytes::from_static(b"private-body"), true)?;
    }
    Ok((response, body))
}

async fn check_response(response: h2::client::ResponseFuture, status: u16, post: bool) -> Result {
    tokio::time::timeout(Duration::from_secs(3), async {
        let response = response.await?;
        assert_eq!(response.status(), status);
        let mut stream = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.data().await {
            bytes.extend_from_slice(&chunk?);
        }
        if status == 200 {
            assert_eq!(
                bytes,
                if post {
                    b"private-body"
                } else {
                    b"fpm response"
                }
            );
        } else {
            assert!(bytes.is_empty());
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

// Hold unfinished uploads or stop response flow control after PHP has returned.
// In both cases the peer's slots stay occupied without holding any PHP sockets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_bursts_wait_for_peer_buffers_and_release_on_reset() -> Result {
    for post in [true, false] {
        let scratch = common::Scratch::new()?;
        let logs = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch, Mode::Echo)?;
        let server = dashboard(&scratch, &backend.endpoint, &logs, 32, 32, 5)?;
        let (mut owner, task) = h2_client_from(&server, &scratch, 0, Ipv4Addr::LOCALHOST).await?;
        let (mut client, driver) =
            h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
        let (mut other, other_task) =
            h2_client_from(&server, &scratch, 65535, Ipv4Addr::new(127, 0, 0, 2)).await?;
        let cap = if post { 4 } else { 8 };
        let active = if post {
            "spool_uploads_active"
        } else {
            "fpm_buffered_responses_active"
        };
        let mut held = Vec::new();
        for _ in 0..cap {
            held.push(send(&mut owner, post, true)?);
        }
        wait_for(&server, |s| {
            s[active] == cap && s["upstream_connections"] == 0
        })
        .await?;
        let mut burst = Vec::new();
        for _ in cap..12 {
            burst.push(send(&mut client, post, false)?);
        }
        wait_for(&server, |s| s["pools"][0]["waiting"] == 12 - cap).await?;
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state[active], cap);
        assert_eq!(state["spool_reserved_bytes"], if post { 48 } else { 0 });
        assert_eq!(state["upstream_connections"], 0);
        check_response(send(&mut other, post, false)?.0, 200, post).await?;
        let (_, mut cancel) = burst.remove(0);
        cancel.send_reset(h2::Reason::CANCEL);
        wait_for(&server, |s| s["pools"][0]["waiting"] == 11 - cap).await?;
        for (_, mut stream) in held {
            stream.send_reset(h2::Reason::CANCEL);
        }
        for (response, _) in burst {
            check_response(response, 200, post).await?;
        }
        task.abort();
        driver.abort();
        other_task.abort();
        server.released().await?;
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["spool_reserved_bytes"], 0);
        assert_eq!(state["pools"][0]["waiting"], 0);
        assert_eq!(state["pools"][0]["queue"]["cancelled"], 1);
        assert_eq!(state["admission_rejections"][UPLOAD], 0);
        assert_eq!(state["admission_rejections"][RESPONSE], 0);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twelve_streams_on_one_dashboard_all_finish_with_buffering_enabled() -> Result {
    for post in [true, false] {
        let scratch = common::Scratch::new()?;
        let logs = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch, Mode::DelayedEcho)?;
        let server = dashboard(&scratch, &backend.endpoint, &logs, 32, 32, 5)?;
        let (mut client, driver) =
            h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
        let mut burst = Vec::new();
        if post {
            for _ in 0..4 {
                burst.push(send(&mut client, true, true)?);
            }
            wait_for(&server, |s| s["spool_uploads_active"] == 4).await?;
        }
        for _ in burst.len()..12 {
            burst.push(send(&mut client, post, false)?);
        }
        if post {
            wait_for(&server, |s| s["pools"][0]["waiting"] == 8).await?;
            for (_, body) in burst.iter_mut().take(4) {
                body.send_data(Bytes::from_static(b"private-body"), true)?;
            }
        }
        wait_for(&server, |s| {
            s["pools"][0]["waiting"] == 4 && s["upstream_connections"] == 8
        })
        .await?;
        backend.release.cancel();
        for (response, _) in burst {
            check_response(response, 200, post).await?;
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 12);
        driver.abort();
        server.released().await?;
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["spool_reserved_bytes"], 0);
        assert_eq!(state["admission_rejections"][UPLOAD], 0);
        assert_eq!(state["admission_rejections"][RESPONSE], 0);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_queue_overflow_and_timeout_are_counted_and_logged_without_secrets() -> Result {
    for post in [true, false] {
        let scratch = common::Scratch::new()?;
        let logs = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch, Mode::Echo)?;
        let server = dashboard(&scratch, &backend.endpoint, &logs, 32, 1, 1)?;
        let (mut owner, task) = h2_client_from(&server, &scratch, 0, Ipv4Addr::LOCALHOST).await?;
        let (mut client, driver) =
            h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
        let (cap, active, reason) = if post {
            (4, "spool_uploads_active", UPLOAD)
        } else {
            (8, "fpm_buffered_responses_active", RESPONSE)
        };
        let mut held = Vec::new();
        for _ in 0..cap {
            held.push(send(&mut owner, post, true)?);
        }
        wait_for(&server, |s| {
            s[active] == cap && s["upstream_connections"] == 0
        })
        .await?;
        let waiting = send(&mut client, post, false)?;
        wait_for(&server, |s| s["pools"][0]["waiting"] == 1).await?;
        check_response(send(&mut client, post, false)?.0, 503, post).await?;
        check_response(waiting.0, 503, post).await?;
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["per_peer_spool_uploads"], 4);
        assert_eq!(state["per_peer_fpm_buffered_responses"], 8);
        assert_eq!(state["admission_rejections"][reason], 2);
        assert_eq!(
            state["admission_rejections"][if post { RESPONSE } else { UPLOAD }],
            0
        );
        assert_eq!(state["pools"][0]["queue"]["timed_out"], 1);
        assert_eq!(state["pools"][0]["queue"]["rejected"], 1);
        assert_eq!(state["pools"][0]["waiting"], 0);
        assert_eq!(
            backend.accepted.load(Ordering::SeqCst),
            if post { 0 } else { 8 }
        );
        for (_, mut stream) in held {
            stream.send_reset(h2::Reason::CANCEL);
        }
        task.abort();
        driver.abort();
        server.released().await?;
        let report = Command::new(common::tool_binary("zubioctl"))
            .args(["diagnose", "--config"])
            .arg(&server.config)
            .output()?;
        assert!(report.status.success());
        let text = std::str::from_utf8(&report.stdout)?;
        assert!(text.contains(&format!("({reason})")), "{text}");
        assert!(
            text.contains("4 spooled uploads and 8 buffered responses"),
            "{text}"
        );
        let limit = Instant::now() + Duration::from_secs(2);
        loop {
            let error = std::fs::read_to_string(logs.path().join("error.log"))?;
            let structured = std::fs::read_to_string(&server.log)?;
            for text in [&error, &structured] {
                assert!(
                    !text.contains("private-query")
                        && !text.contains("private-session")
                        && !text.contains("private-body")
                );
            }
            if error.matches(&format!("reason={reason}")).count() == 2
                && structured.matches(reason).count() == 2
            {
                break;
            }
            assert!(Instant::now() < limit, "missing FastCGI rejection reasons");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicitly inspected PHP-FPM executable"]
async fn real_php_serves_dashboard_bursts_over_one_http2_connection() -> Result {
    let scratch = common::Scratch::new()?;
    let logs = common::Scratch::new()?;
    let backend = RealFpm::start(&scratch, true)?;
    let server = dashboard(&scratch, &backend.endpoint, &logs, 32, 32, 5)?;
    scratch.write(
        "app/index.php",
        r#"<?php
usleep(25000);
echo $_SERVER['REQUEST_METHOD'] === 'POST' ? file_get_contents('php://input') : 'fpm response';
"#,
    )?;
    let (mut client, driver) =
        h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
    for post in [true, false] {
        let mut burst = Vec::new();
        for _ in 0..12 {
            burst.push(send(&mut client, post, false)?);
        }
        for (response, _) in burst {
            check_response(response, 200, post).await?;
        }
    }
    driver.abort();
    server.released().await?;
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["admission_rejections"][UPLOAD], 0);
    assert_eq!(state["admission_rejections"][RESPONSE], 0);
    assert_eq!(state["pools"][0]["responses_complete"], 24);
    assert_eq!(state["spool_reserved_bytes"], 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_waiters_use_the_same_capacity_as_peer_waiters() -> Result {
    for waiters in [0, 1] {
        let scratch = common::Scratch::new()?;
        let logs = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch, Mode::DelayedEcho)?;
        let server = dashboard(&scratch, &backend.endpoint, &logs, 1, waiters, 5)?;
        let (mut client, driver) =
            h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
        let mut gets = Vec::new();
        for _ in 0..=waiters {
            gets.push(send(&mut client, false, false)?);
        }
        let mut uploads = Vec::new();
        for _ in 0..4 {
            uploads.push(send(&mut client, true, true)?);
        }
        wait_for(&server, |s| {
            s["pools"][0]["waiting"] == waiters
                && s["upstream_connections"] == 1
                && s["spool_uploads_active"] == 4
        })
        .await?;
        check_response(send(&mut client, true, false)?.0, 503, true).await?;
        let state = zubioctl::control(&server.config, false)?;
        assert_eq!(state["admission_rejections"][UPLOAD], 1);
        assert_eq!(state["pools"][0]["queue"]["rejected"], 1);
        assert_eq!(state["pools"][0]["waiting"], waiters);
        for (_, mut stream) in uploads {
            stream.send_reset(h2::Reason::CANCEL);
        }
        backend.release.cancel();
        for (response, _) in gets {
            check_response(response, 200, false).await?;
        }
        driver.abort();
        server.released().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_for_a_response_slot_cannot_renew_the_upload_spool() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(true, &scratch, Mode::Echo)?;
    let server = Server::start(
        &scratch,
        &backend,
        "spool_timeout_seconds 1\nfpm_buffered_responses 8",
        &policy(&scratch, false),
        true,
    )?;
    let config = std::fs::read_to_string(&server.config)?
        .replace("wait_timeout_seconds 1", "wait_timeout_seconds 5");
    std::fs::write(&server.config, config)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let (mut owner, task) = h2_client_from(&server, &scratch, 0, Ipv4Addr::LOCALHOST).await?;
    let (mut client, driver) =
        h2_client_from(&server, &scratch, 65535, Ipv4Addr::LOCALHOST).await?;
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(send(&mut owner, false, false)?);
    }
    wait_for(&server, |s| {
        s["fpm_buffered_responses_active"] == 2 && s["upstream_connections"] == 0
    })
    .await?;
    let (response, _) = send(&mut client, true, false)?;
    wait_for(&server, |s| {
        s["pools"][0]["waiting"] == 1 && s["spool_reserved_bytes"] == 12
    })
    .await?;
    check_response(response, 408, true).await?;
    wait_for(&server, |s| {
        s["pools"][0]["waiting"] == 0 && s["spool_reserved_bytes"] == 0
    })
    .await?;
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 2);
    for (_, mut stream) in held {
        stream.send_reset(h2::Reason::CANCEL);
    }
    task.abort();
    driver.abort();
    server.released().await
}
