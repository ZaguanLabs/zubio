use super::*;

mod apache;
mod denials;

#[test]
fn url_local_resolved_private_responses_override_public_and_targeted_cache_headers_only_where_needed()
-> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(text, "    url_access /index.html local\n", true).replacen(
            "    url_access /index.html local\n",
            "    header set cache-control \"public, max-age=3600\"\n    header set cdn-cache-control \"public, max-age=3600\"\n    header set cloudflare-cdn-cache-control \"public, max-age=3600\"\n    header set surrogate-control \"max-age=3600\"\n    url_access /index.html local\n",
            1,
        )
    })?;
    for (path, remote) in [("/index.html", false), ("/", false), ("/", true)] {
        let response = server.request(
            "GET",
            path,
            if remote {
                "X-Forwarded-For: 198.51.100.2\r\n"
            } else {
                ""
            },
        )?;
        status(&response, if remote { 403 } else { 200 });
        let head = response
            .split_once("\r\n\r\n")
            .ok_or("head")?
            .0
            .to_ascii_lowercase();
        assert!(head.contains("cache-control: no-store"));
        for field in [
            "cdn-cache-control:",
            "cloudflare-cdn-cache-control:",
            "surrogate-control:",
        ] {
            assert!(!head.contains(field));
        }
    }
    let public = server.request("GET", "/data.txt", "")?;
    status(&public, 200);
    assert!(
        public
            .to_ascii_lowercase()
            .contains("cache-control: public, max-age=3600")
    );
    assert!(
        public
            .to_ascii_lowercase()
            .contains("cdn-cache-control: public, max-age=3600")
    );
    Ok(())
}

#[test]
fn ip_restricted_sites_and_routes_cannot_make_access_controlled_responses_publicly_cacheable()
-> Result {
    for site_policy in [false, true] {
        let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
            let text = text.replacen(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    header set cache-control \"public, max-age=3600\"\n    header set surrogate-control \"max-age=3600\"",
                1,
            );
            if site_policy {
                text.replacen(
                    "    well_known ",
                    "    access {\n        allow 127.0.0.0/8\n    }\n    well_known ",
                    1,
                )
            } else {
                text.replacen(
                    "    route / {",
                    "    route / {\n        access {\n            allow 127.0.0.0/8\n        }",
                    1,
                )
            }
        })?;
        let response = server.request("GET", "/data.txt", "")?;
        status(&response, 200);
        let head = response
            .split_once("\r\n\r\n")
            .ok_or("head")?
            .0
            .to_ascii_lowercase();
        assert!(head.contains("cache-control: no-store"));
        assert!(!head.contains("surrogate-control:"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn url_local_resolved_h2_indexes_and_variants_keep_remote_and_local_streams_separate()
-> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        policy(
            text.replace(
                "utf8_text true",
                "utf8_text true\n            representation {\n                markdown_variants true\n            }",
            ),
            "    url_access /index.html local\n    url_access /folder/index.html local\n    url_access /index.md local\n",
            true,
        )
    })?;
    server
        .scratch
        .write("public/index.md", "PRIVATE H2 MARKDOWN")?;
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    for (path, remote, expected) in [("/", true, 403), ("/folder/", true, 403), ("/", false, 200)] {
        client = client.ready().await?;
        let mut request = http::Request::builder()
            .uri(format!("https://one.test{path}"))
            .header("accept", "text/markdown");
        if remote {
            request = request.header("x-forwarded-for", "198.51.100.2");
        }
        let (response, _) = client.send_request(request.body(())?, true)?;
        let mut response = tokio::time::timeout(Duration::from_secs(2), response).await??;
        assert_eq!(response.status(), expected);
        let mut body = Vec::new();
        while let Some(data) = response.body_mut().data().await {
            let data = data?;
            body.extend_from_slice(&data);
            response
                .body_mut()
                .flow_control()
                .release_capacity(data.len())?;
        }
        assert_eq!(
            body.windows(b"PRIVATE H2 MARKDOWN".len())
                .any(|part| part == b"PRIVATE H2 MARKDOWN"),
            !remote
        );
    }
    task.abort();
    Ok(())
}

#[test]
fn url_local_resolved_directory_indexes_recheck_the_file_url_guard() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(
            text,
            "    url_access /index.html local\n    url_access /folder/index.html local\n",
            true,
        )
    })?;
    for path in ["/index.html", "/folder/index.html", "/", "/folder/"] {
        status(
            &server.request("GET", path, "X-Forwarded-For: 198.51.100.2\r\n")?,
            403,
        );
    }
    status(&server.request("GET", "/", "")?, 200);
    Ok(())
}

#[test]
fn url_local_resolved_markdown_siblings_never_expose_a_guarded_variant() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(
            text.replace(
                "utf8_text true",
                "utf8_text true\n            representation {\n                markdown_variants true\n            }",
            ),
            "    url_access /index.md local\n",
            true,
        )
    })?;
    server
        .scratch
        .write("public/index.md", "PRIVATE MARKDOWN VARIANT")?;
    status(
        &server.request("GET", "/index.md", "X-Forwarded-For: 198.51.100.2\r\n")?,
        403,
    );
    let remote = server.request(
        "GET",
        "/",
        "Accept: text/markdown\r\nX-Forwarded-For: 198.51.100.2\r\n",
    )?;
    assert!(!remote.contains("PRIVATE MARKDOWN VARIANT"));
    assert!(
        server
            .request("GET", "/", "Accept: text/markdown\r\n")?
            .contains("PRIVATE MARKDOWN VARIANT")
    );
    Ok(())
}

fn policy(text: String, rules: &str, trusted: bool) -> String {
    let identity = if trusted {
        "    client_ip x-forwarded-for 127.0.0.0/8 ::1/128\n"
    } else {
        ""
    };
    text.replacen(
        "site \"one.test\" \"alias.test\" {\n",
        &format!("site \"one.test\" \"alias.test\" {{\n{rules}{identity}"),
        1,
    )
}

#[test]
fn url_local_h1_checks_effective_identity_before_body_and_dispatch() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(
            text,
            "    url_access /data.txt local\n    url_access /missing local\n",
            true,
        )
    })?;
    status(&server.request("GET", "/data.txt", "")?, 200);
    status(
        &server.request(
            "GET",
            "/data.txt?ignored=1",
            "X-Forwarded-For: 198.51.100.2\r\n",
        )?,
        403,
    );
    status(
        &server.request("GET", "/%64ata.txt", "X-Forwarded-For: 198.51.100.2\r\n")?,
        403,
    );
    status(
        &server.request("GET", "/missing", "X-Forwarded-For: 198.51.100.2\r\n")?,
        403,
    );
    status(
        &server.request("GET", "/missing-other", "X-Forwarded-For: 198.51.100.2\r\n")?,
        404,
    );
    status(
        &server.request("GET", "/", "X-Forwarded-For: 198.51.100.2\r\n")?,
        200,
    );
    let response = server.request(
        "POST",
        "/data.txt",
        "X-Forwarded-For: 198.51.100.2\r\nContent-Length: 100\r\nExpect: 100-continue\r\n",
    )?;
    status(&response, 403);
    assert!(!response.contains("100 Continue"));
    // Another virtual host does not inherit this guard.
    status(&server.raw(b"GET /data.txt HTTP/1.1\r\nHost: two.test\r\nX-Forwarded-For: 198.51.100.2\r\nConnection: close\r\n\r\n")?, 308);
    assert_eq!(
        zubioctl::control(&server.config, false)?["active_requests"],
        0
    );
    status(&server.request("GET", "/data.txt", "")?, 200);
    Ok(())
}

#[test]
fn url_local_ignores_untrusted_identity_headers_and_supports_ipv6() -> Result {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let server = Server::configured(false, "", bind, false, |text| {
            policy(text, "    url_access / local\n", false)
        })?;
        status(
            &server.request(
                "GET",
                "/data.txt",
                "X-Forwarded-For: 198.51.100.2\r\nForwarded: for=198.51.100.2\r\n",
            )?,
            200,
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn url_local_h2_denial_does_not_poison_other_streams() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        policy(text, "    url_access /data.txt local\n", true)
    })?;
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    for (path, forwarded, expected) in [
        ("/data.txt", true, 403),
        ("/", true, 200),
        ("/data.txt", false, 200),
    ] {
        client = tokio::time::timeout(Duration::from_secs(3), client.ready()).await??;
        let mut request = http::Request::builder().uri(format!("https://one.test{path}"));
        if forwarded {
            request = request.header("x-forwarded-for", "198.51.100.2");
        }
        let (response, _) = client.send_request(request.body(())?, true)?;
        let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), expected);
        while let Some(data) =
            tokio::time::timeout(Duration::from_secs(3), response.body_mut().data()).await?
        {
            let data = data?;
            response
                .body_mut()
                .flow_control()
                .release_capacity(data.len())?;
        }
    }
    task.abort();
    Ok(())
}

#[test]
fn url_local_reload_is_transactional() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(text, "", true)
    })?;
    let remote = "X-Forwarded-For: 198.51.100.2\r\n";
    status(&server.request("GET", "/data.txt", remote)?, 200);
    let guarded = server.text.replacen(
        "site \"one.test\" \"alias.test\" {\n",
        "site \"one.test\" \"alias.test\" {\n    url_access /data.txt local\n",
        1,
    );
    fs::write(&server.config, &guarded)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/data.txt", remote)?, 403);
    fs::write(
        &server.config,
        guarded.replace("url_access /data.txt local", "url_access /data.txt all"),
    )?;
    let mut control =
        std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    control.write_all(b"reload\n")?;
    let mut result = String::new();
    control.read_to_string(&mut result)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&result)?["reloaded"],
        false
    );
    status(&server.request("GET", "/data.txt", remote)?, 403);
    fs::write(&server.config, &server.text)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/data.txt", remote)?, 200);
    assert_eq!(zubioctl::control(&server.config, false)?["generation"], 3);
    Ok(())
}

#[test]
fn url_local_denial_never_opens_upstream_socket() -> Result {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    backend.set_nonblocking(true)?;
    let address = backend.local_addr()?;
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        let text = policy(text, "    url_access / local\n", true);
        let static_line = text
            .lines()
            .find(|line| line.trim_start().starts_with("static "))
            .unwrap_or_default()
            .to_owned();
        let old_block = format!("{static_line}\n            utf8_text true\n        }}");
        let text = text.replacen(&old_block, "        proxy origin", 1);
        format!(
            "{text}\nupstream origin http {{\n    authority \"origin.test\"\n    tcp {address}\n}}\n"
        )
    })?;
    status(
        &server.request("GET", "/", "X-Forwarded-For: 198.51.100.2\r\n")?,
        403,
    );
    assert_eq!(
        backend
            .accept()
            .err()
            .ok_or("unexpected upstream contact")?
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    let worker = std::thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            match backend.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => return Err(e),
            }
        };
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 8192 {
            let mut b = [0];
            socket.read_exact(&mut b)?;
            bytes.push(b[0]);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream")
    });
    let response = server.request("GET", "/", "");
    worker.join().map_err(|_| "upstream thread panicked")??;
    assert_eq!(body(&response?), "upstream");
    Ok(())
}
