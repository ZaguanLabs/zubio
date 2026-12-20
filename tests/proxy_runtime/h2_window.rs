use super::*;

const OPT_IN: &str = "http2_upload_window_bytes 131072\n    http2_upload_budget_bytes 65536";
const BASE: usize = 65536;

#[test]
fn growth_requires_a_bounded_window_and_containing_budget() -> Result {
    let parse = |limits: &str| {
        let text = include_str!("../../config/zubio.example.conf").replace(
            "schema 1",
            &format!("schema 1\nlimits {{\n    {limits}\n}}"),
        );
        zubio::config::parse(std::path::Path::new("upload-window.conf"), &text)
    };
    for (limits, cost) in [("", 0), (OPT_IN, BASE as u32)] {
        let config = parse(limits).map_err(|d| format!("{d:?}"))?;
        assert_eq!(config.limits().http2_upload_reservation(), cost);
    }
    for limits in [
        "http2_upload_window_bytes 131072".to_owned(),
        "http2_upload_budget_bytes 131072".to_owned(),
        OPT_IN.replace("131072", "65536"),
        OPT_IN.replace("131072", "1048577"),
        OPT_IN.replace("65536", "65535"),
        OPT_IN.replace("65536", "67108865"),
    ] {
        assert!(
            parse(&limits).is_err_and(|d| d.iter().any(|e| e.code == "E_HTTP2_UPLOAD_WINDOW")),
            "{limits}"
        );
    }
    Ok(())
}

fn server(scratch: &common::Scratch, backend: &Backend, limits: &str) -> Result<Server> {
    Server::start_limits(
        scratch,
        &backend.endpoint,
        "reuse false\nidle_connections 0",
        true,
        6,
        2,
        limits,
    )
}

async fn wait_for(server: &Server, checks: &[(&str, u64)]) -> Result {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let live = zubioctl::control(&server.config, false)?;
        if checks.iter().all(|(key, value)| live[*key] == *value) {
            return Ok(());
        }
        assert!(Instant::now() < deadline, "expected {checks:?}, got {live}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn start_upload(
    client: &mut h2::client::SendRequest<Bytes>,
) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
    let request = http::Request::builder()
        .method("POST")
        .uri("https://public.test/echo")
        .header("content-length", BASE * 2)
        .body(())?;
    Ok(client.send_request(request, false)?)
}

async fn finish(response: h2::client::ResponseFuture, mut upload: h2::SendStream<Bytes>) -> Result {
    upload.send_data(Bytes::from(vec![b'b'; BASE]), true)?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut received = Vec::new();
    while let Some(data) = tokio::time::timeout(Duration::from_secs(3), body.data()).await? {
        let data = data?;
        received.extend_from_slice(&data);
        body.flow_control().release_capacity(data.len())?;
    }
    assert_eq!(received.len(), BASE * 2);
    assert!(received[..BASE].iter().all(|&b| b == b'a'));
    assert!(received[BASE..].iter().all(|&b| b == b'b'));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_grows_once_for_multiplexed_uploads_and_retains_credit_until_close() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = server(&scratch, &backend, OPT_IN)?;
    let (mut client, task) = h2_proxy_client(&server, &scratch).await?;
    let (response, mut upload) = start_upload(&mut client)?;
    upload.send_data(Bytes::from(vec![b'a'; BASE / 2]), false)?;
    wait_for(
        &server,
        &[
            ("upstream_connections", 1),
            ("buffer_reserved_bytes", 524288),
            ("http2_upload_reserved_bytes", 0),
        ],
    )
    .await?;
    upload.send_data(Bytes::from(vec![b'a'; BASE / 2]), false)?;
    wait_for(
        &server,
        &[
            ("buffer_reserved_bytes", 589824),
            ("http2_upload_reserved_bytes", 65536),
        ],
    )
    .await?;
    // Prove the peer actually sees the increased stream AND connection credit.
    upload.reserve_capacity(BASE * 2);
    tokio::time::timeout(Duration::from_secs(3), async {
        while upload.capacity() <= BASE {
            futures_util::future::poll_fn(|cx| upload.poll_capacity(cx))
                .await
                .ok_or("stream closed")??;
        }
        Result::Ok(())
    })
    .await??;
    upload.reserve_capacity(0);
    let (_other_response, mut other) = start_upload(&mut client)?;
    other.send_data(Bytes::from(vec![b'a'; BASE]), false)?;
    wait_for(
        &server,
        &[
            ("active_requests", 2),
            ("upstream_connections", 2),
            ("http2_upload_reserved_bytes", 65536),
        ],
    )
    .await?;
    other.send_reset(h2::Reason::CANCEL);
    finish(response, upload).await?;
    wait_for(
        &server,
        &[
            ("active_requests", 0),
            ("buffer_reserved_bytes", 262144),
            ("http2_upload_reserved_bytes", 65536),
        ],
    )
    .await?;

    // Another connection cannot borrow from a full growth budget.
    let (mut second, second_task) = h2_proxy_client(&server, &scratch).await?;
    let (response, mut upload) = start_upload(&mut second)?;
    upload.send_data(Bytes::from(vec![b'a'; BASE]), false)?;
    wait_for(
        &server,
        &[
            ("http2_upload_growth_skipped", 1),
            ("http2_upload_reserved_bytes", 65536),
        ],
    )
    .await?;
    finish(response, upload).await?;
    second_task.abort();
    task.abort();
    wait_for(
        &server,
        &[
            ("connections", 0),
            ("buffer_reserved_bytes", 0),
            ("http2_upload_reserved_bytes", 0),
        ],
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_or_no_global_headroom_keeps_uploads_working_at_base_cost() -> Result {
    for (limits, skipped) in [
        (String::new(), 0),
        (format!("{OPT_IN}\n    buffered_bytes 524288"), 1),
    ] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch)?;
        let server = server(&scratch, &backend, &limits)?;
        let (mut client, task) = h2_proxy_client(&server, &scratch).await?;
        let (response, mut upload) = start_upload(&mut client)?;
        upload.send_data(Bytes::from(vec![b'a'; BASE / 2]), false)?;
        wait_for(&server, &[("upstream_connections", 1)]).await?;
        upload.send_data(Bytes::from(vec![b'a'; BASE / 2]), false)?;
        wait_for(
            &server,
            &[
                ("buffer_reserved_bytes", 524288),
                ("http2_upload_reserved_bytes", 0),
                ("http2_upload_growth_skipped", skipped),
            ],
        )
        .await?;
        finish(response, upload).await?;
        task.abort();
        wait_for(&server, &[("buffer_reserved_bytes", 0)]).await?;
    }
    Ok(())
}
