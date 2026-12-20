use super::*;

async fn wait_for(server: &Server, ready: impl Fn(&serde_json::Value) -> bool) -> Result {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let live = zubioctl::control(&server.config, false)?;
        if ready(&live) {
            return Ok(());
        }
        assert!(Instant::now() < deadline, "unexpected status {live}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn request(server: &Server, host: &str, path: &str, status: u16) -> Result {
    let message = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let response = server.raw(message.as_bytes()).await?;
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "{response}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_budget_survives_reload_and_leaves_capacity_for_other_hosts() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = Server::configured(&scratch, &backend.endpoint, "", false, (8, 2), "", |text| {
        text.replace(
            "site \"public.test\" {",
            "site \"public.test\" \"alias.test\" {\n    limits { active_requests 1 }",
        ) + "\nsite \"other.test\" {\n    origin \"http://other.test\"\n    route / { status 204 }\n}\n"
    })?;
    let config = std::fs::read_to_string(&server.config)?;
    std::fs::write(
        &server.config,
        config.replace("active_requests 1", "active_requests 2"),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], false);
    std::fs::write(&server.config, &config)?;
    let mut slow = tokio::net::TcpStream::connect(server.address).await?;
    slow.write_all(b"POST /slow HTTP/1.1\r\nHost: public.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\na").await?;
    wait_for(&server, |s| {
        s["active_requests"] == 1 && s["upstream_connections"] == 1
    })
    .await?;
    request(&server, "alias.test", "/", 503).await?;
    request(&server, "other.test", "/", 204).await?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    request(&server, "public.test", "/", 503).await?;
    request(&server, "other.test", "/", 204).await?;
    assert_eq!(
        zubioctl::control(&server.config, false)?["admission_rejections"]["site_requests"],
        2
    );
    slow.write_all(b"b").await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(3), slow.read_to_string(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 200 "));
    wait_for(&server, |s| s["active_requests"] == 0).await?;
    request(&server, "public.test", "/", 200).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_pressure_releases_a_socket_for_another_pool_and_keeps_active_work() -> Result {
    for reclaim in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch)?;
        let server = Server::start_limits(
            &scratch,
            &backend.endpoint,
            "connections 2\nidle_connections 1",
            false,
            8,
            2,
            &format!("upstream_connections 2\n    idle_pool_pressure {reclaim}"),
        )?;
        let text = std::fs::read_to_string(&server.config)?.replace(
            "    route / {", "    exact /first { proxy backend }\n    exact /second { proxy backend }\n    route / {",
        );
        std::fs::write(&server.config, text)?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let mut slow = tokio::net::TcpStream::connect(server.address).await?;
        slow.write_all(b"POST /slow HTTP/1.1\r\nHost: public.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\na").await?;
        wait_for(&server, |s| s["upstream_connections"] == 1).await?;
        request(&server, "public.test", "/first", 200).await?;
        if reclaim {
            wait_for(&server, |s| {
                s["idle_pool_retirements"] == 1 && s["upstream_connections"] == 1
            })
            .await?;
        }
        request(
            &server,
            "public.test",
            "/second",
            if reclaim { 200 } else { 503 },
        )
        .await?;
        slow.write_all(b"b").await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), slow.read_to_string(&mut response)).await??;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let live = zubioctl::control(&server.config, false)?;
        assert_eq!(
            live["admission_rejections"]["upstream_connections"],
            u64::from(!reclaim)
        );
    }
    Ok(())
}
