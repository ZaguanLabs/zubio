use super::*;

async fn tls(
    s: &common::Scratch,
    server: &Server,
    h2: bool,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&std::fs::read(
        s.path().join("tls.pem"),
    )?)?)?;
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(zubio::config::ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("public.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?)
}
async fn raw(s: &common::Scratch, server: &Server, request: &str) -> Result<String> {
    let mut socket = tls(s, server, false).await?;
    socket.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(5), socket.read_to_string(&mut response)).await??;
    Ok(response)
}
fn request(method: &str, path: &str, headers: &str) -> String {
    format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n{headers}\r\n")
}
fn routes() -> &'static str {
    r#"
    exact /balancer-manager {
        access {
            allow 127.0.0.1/32
        }
        header set cache-control public
        header set access-control-allow-origin "*"
        balancer_manager balanced
    }
    route /server-status {
        access {
            allow 127.0.0.1/32
        }
        server_status
    }
    exact /admin-denied {
        access {
            allow 10.0.0.1/32
        }
        server_status
    }
"#
}
fn token(response: &str) -> Result<String> {
    let value = response
        .split("<meta name=\"zubio-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .ok_or("missing page token")?;
    assert_eq!(value.len(), 64);
    Ok(value.to_owned())
}
fn json(response: &str) -> Result<serde_json::Value> {
    Ok(serde_json::from_str(
        response.split_once("\r\n\r\n").ok_or("response head")?.1,
    )?)
}
fn post_headers(token: &str) -> String {
    format!("Origin: https://public.test\r\nContent-Length: 0\r\nX-Zubio-Admin-Token: {token}\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_admin_enforces_access_csrf_scope_and_transient_member_changes_without_upstream_io()
-> Result {
    let s = common::Scratch::new()?;
    let first = Backend::start(false, &s)?;
    let second = Backend::start(false, &s)?;
    let server =
        Server::start_protocol(&s, &first.endpoint, "reuse false\nidle_connections 0", true)?;
    configure(&server, &second, [1, 1], "")?;
    let current = std::fs::read_to_string(&server.config)?.replace(
        "site \"public.test\" {",
        "site \"public.test\" \"alias.test\" {",
    );
    let prefix = current
        .trim_end()
        .strip_suffix('}')
        .ok_or("site closing brace")?;
    let config = format!("{prefix}{}}}\n", routes());
    std::fs::write(&server.config, &config)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let response = raw(&s, &server, &request("GET", "/balancer-manager", "")).await?;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.contains("Balancer manager") && response.contains("name=\"weight\""));
    assert!(
        response.contains("cache-control: no-store\r\n")
            && response.contains("frame-ancestors 'none'")
    );
    assert!(
        !response.contains("access-control-allow-origin:")
            && !response.contains("application.internal")
            && !response.contains("/run/")
    );
    let token = token(&response)?;
    let status = raw(&s, &server, &request("GET", "/server-status?auto", "")).await?;
    let initial = json(&status)?;
    assert_eq!(initial["balancers"][0]["members"][0]["enabled"], true);
    assert_eq!(initial["balancers"][0]["members"][0]["weight"], 1);
    for headers in [
        "",
        "X-Forwarded-For: 10.0.0.1\r\nCF-Connecting-IP: 10.0.0.1\r\n",
        "X-Real-IP: 10.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 8\r\n",
    ] {
        let denied = raw(&s, &server, &request("POST", "/admin-denied", headers)).await?;
        assert!(denied.starts_with("HTTP/1.1 403 ") && !denied.contains("100 Continue"));
    }
    let path = "/balancer-manager?group=balanced&member=0&enabled=0&weight=1";
    let valid = post_headers(&token);
    let alias_request =
        request("POST", path, &valid).replace("Host: public.test", "Host: alias.test");
    assert!(
        raw(&s, &server, &alias_request)
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    let alias_request = alias_request
        .replace("Origin: https://public.test", "Origin: https://alias.test")
        .replace("enabled=0", "enabled=1");
    assert!(
        raw(&s, &server, &alias_request)
            .await?
            .starts_with("HTTP/1.1 204 ")
    );

    for (method, target, headers, code) in [
        ("GET", path.to_owned(), "".to_owned(), 400),
        (
            "POST",
            path.to_owned(),
            "Content-Length: 0\r\n".to_owned(),
            403,
        ),
        (
            "POST",
            path.to_owned(),
            valid.replace("https://public.test", "https://evil.test"),
            403,
        ),
        ("POST", path.to_owned(), valid.replace(&token, "wrong"), 403),
        (
            "POST",
            path.to_owned(),
            valid.clone() + "Sec-Fetch-Site: cross-site\r\n",
            403,
        ),
        (
            "POST",
            path.to_owned(),
            valid.replace("Content-Length: 0", "Content-Length: 1") + "Expect: 100-continue\r\n",
            400,
        ),
        (
            "POST",
            path.to_owned(),
            valid.clone() + "X-Zubio-Admin-Token: duplicate\r\n",
            403,
        ),
        (
            "POST",
            path.replace("balanced", "foreign"),
            valid.clone(),
            400,
        ),
        ("POST", path.to_owned() + "&member=1", valid.clone(), 400),
        (
            "POST",
            path.replace("member=0", "member=32"),
            valid.clone(),
            400,
        ),
        (
            "POST",
            path.replace("member=0", "member=00"),
            valid.clone(),
            400,
        ),
        (
            "POST",
            path.replace("weight=1", "weight=0"),
            valid.clone(),
            400,
        ),
        (
            "POST",
            path.replace("weight=1", "weight=1001"),
            valid.clone(),
            400,
        ),
        (
            "POST",
            path.replace("enabled=0", "enabled=maybe"),
            valid.clone(),
            400,
        ),
        ("POST", "/server-status".to_owned(), valid.clone(), 405),
    ] {
        let response = raw(&s, &server, &request(method, &target, &headers)).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{method} {target}: {response}"
        );
        assert!(!response.contains("100 Continue"));
    }
    assert_eq!(first.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(second.accepted.load(Ordering::SeqCst), 0);
    assert!(
        raw(&s, &server, &request("POST", path, &valid))
            .await?
            .starts_with("HTTP/1.1 204 ")
    );
    for _ in 0..4 {
        assert!(
            raw(
                &s,
                &server,
                &request(
                    "GET",
                    "/ordinary",
                    "X-Zubio-Admin-Token: do-not-forward\r\nX_Zubio_Admin_Token: alias\r\n"
                )
            )
            .await?
            .starts_with("HTTP/1.1 200 ")
        );
    }
    assert_eq!(first.accepted.load(Ordering::SeqCst), 0);
    {
        let rows = second.requests.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(rows.len(), 4);
        assert!(
            rows.iter()
                .all(|r| !r.headers.contains_key("x-zubio-admin-token")
                    && !r.headers.contains_key("x_zubio_admin_token"))
        );
    }
    let path2 = path.replace("member=0", "member=1");
    assert!(
        raw(&s, &server, &request("POST", &path2, &valid))
            .await?
            .starts_with("HTTP/1.1 204 ")
    );
    assert!(
        raw(&s, &server, &request("GET", "/ordinary", ""))
            .await?
            .starts_with("HTTP/1.1 503 ")
    );
    let enable = path
        .replace("enabled=0", "enabled=1")
        .replace("weight=1", "weight=7");
    assert!(
        raw(&s, &server, &request("POST", &enable, &valid))
            .await?
            .starts_with("HTTP/1.1 204 ")
    );
    assert!(
        raw(&s, &server, &request("GET", "/ordinary", ""))
            .await?
            .starts_with("HTTP/1.1 200 ")
    );
    let status = json(&raw(&s, &server, &request("GET", "/server-status?auto", "")).await?)?;
    assert_eq!(status["balancers"][0]["members"][0]["weight"], 7);
    assert_eq!(status["balancers"][0]["members"][1]["enabled"], false);
    assert_eq!(
        std::fs::read_to_string(&server.config)?,
        config,
        "web actions must not rewrite config"
    );
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    assert!(
        raw(&s, &server, &request("POST", path, &valid))
            .await?
            .starts_with("HTTP/1.1 403 ")
    );
    let next = raw(&s, &server, &request("GET", "/balancer-manager", "")).await?;
    assert_ne!(self::token(&next)?, token);
    let status = json(&raw(&s, &server, &request("GET", "/server-status?auto", "")).await?)?;
    assert!(
        status["balancers"][0]["members"]
            .as_array()
            .ok_or("members")?
            .iter()
            .all(|m| m["enabled"] == true && m["weight"] == 1)
    );
    wait_status(&server, |s| s["active_requests"] == 0).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_admin_h2_validates_empty_mutations_and_releases_stalled_response_memory() -> Result
{
    let s = common::Scratch::new()?;
    let first = Backend::start(false, &s)?;
    let second = Backend::start(false, &s)?;
    let server = Server::start_protocol(&s, &first.endpoint, "", true)?;
    configure(&server, &second, [1, 1], "")?;
    let current = std::fs::read_to_string(&server.config)?;
    let prefix = current
        .trim_end()
        .strip_suffix('}')
        .ok_or("site closing brace")?;
    let config = format!("{prefix}{}}}\n", routes());
    std::fs::write(&server.config, config)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let token = token(&raw(&s, &server, &request("GET", "/balancer-manager", "")).await?)?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake::<_, Bytes>(tls(&s, &server, true).await?)
        .await?;
    let driver = tokio::spawn(connection);
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://public.test/server-status?auto")
            .body(())?,
        true,
    )?;
    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 200);
    let mut stalled = response.into_body();
    let state = wait_status(&server, |s| {
        s["buffer_reserved_bytes"]
            .as_u64()
            .is_some_and(|v| v >= 131072)
    })
    .await?;
    assert_eq!(state["upstream_connections"], 0);
    let (response, mut upload) = client.send_request(
        http::Request::builder()
            .method("POST")
            .uri("https://public.test/balancer-manager?group=balanced&member=0&enabled=0&weight=1")
            .header("origin", "https://public.test")
            .header("x-zubio-admin-token", &token)
            .header("content-length", "0")
            .body(())?,
        false,
    )?;
    upload.send_data(Bytes::from_static(b"x"), true)?;
    // Invalid Content-Length DATA is rejected/reset before any mutation.
    match tokio::time::timeout(Duration::from_secs(3), response).await? {
        Ok(response) => assert!(response.status().is_client_error()),
        Err(error) => assert!(error.is_reset()),
    }
    let status = json(&raw(&s, &server, &request("GET", "/server-status?auto", "")).await?)?;
    assert_eq!(status["balancers"][0]["members"][0]["enabled"], true);
    let (response, _) = client.send_request(
        http::Request::builder()
            .method("POST")
            .uri("https://public.test/balancer-manager?group=balanced&member=0&enabled=0&weight=1")
            .header("origin", "https://public.test")
            .header("x-zubio-admin-token", &token)
            .header("content-length", "0")
            .body(())?,
        true,
    )?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), response)
            .await??
            .status(),
        204
    );
    while let Some(bytes) = stalled.data().await {
        let bytes = bytes?;
        stalled.flow_control().release_capacity(bytes.len())?;
    }
    driver.abort();
    let state = wait_status(&server, |s| {
        s["active_requests"] == 0 && s["buffer_reserved_bytes"] == 0
    })
    .await?;
    assert_eq!(state["upstream_connections"], 0);
    assert_eq!(first.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(second.accepted.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_request_budget_finishes_the_last_response_and_never_forwards_pipelined_excess()
-> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(false, &s)?;
    let server = Server::start(&s, &backend.endpoint, "reuse false\nidle_connections 0")?;
    let text = std::fs::read_to_string(&server.config)?.replace(
        "site \"public.test\" {",
        "site \"public.test\" {\n    limits {\n        http1_keepalive_requests 2\n    }",
    );
    std::fs::write(&server.config, &text)?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let mut socket = tokio::net::TcpStream::connect(server.address).await?;
    let one = "GET /ordinary HTTP/1.1\r\nHost: public.test\r\n\r\n";
    socket.write_all(one.repeat(3).as_bytes()).await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await??;
    assert_eq!(response.matches("HTTP/1.1 200 ").count(), 2);
    assert_eq!(response.matches("backend response").count(), 2);
    assert!(response.contains("connection: close\r\n"));
    assert_eq!(
        backend
            .requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len(),
        2
    );
    wait_status(&server, |s| {
        s["connections"] == 0 && s["active_requests"] == 0
    })
    .await?;
    Ok(())
}
