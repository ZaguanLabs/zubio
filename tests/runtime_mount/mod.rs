use super::*;

fn mounted(text: String, prefix: &str, extra: &str) -> String {
    text.replacen("    route / {", &format!("    route {prefix} {{"), 1)
        .replacen(
            "utf8_text true",
            "utf8_text true\n            strip_prefix true\n            representation {\n                markdown_variants true\n            }",
            1,
        )
        .replacen(
            "    exact /denied {",
            &format!("{extra}    exact /denied {{"),
            1,
        )
}

#[test]
fn static_mount_maps_only_its_prefix_and_preserves_redirects_and_representations() -> Result {
    let default = Server::new(false, "")?;
    default
        .scratch
        .write("public/assets/data.txt", "unstripped")?;
    assert_eq!(
        body(&default.request("GET", "/assets/data.txt", "")?),
        "unstripped"
    );
    for prefix in ["/assets", "/assets/"] {
        let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
            mounted(text, prefix, "")
        })?;
        server.scratch.write("public/page.html", "HTML")?;
        server.scratch.write("public/page.md", "# Markdown")?;
        for path in [
            "/assets/data.txt",
            "/%61ssets/data.txt",
            "/assets//data.txt",
        ] {
            let response = server.request("GET", path, "")?;
            status(&response, 200);
            assert_eq!(body(&response), "0123456789", "{path}");
        }
        let ranged = server.request("GET", "/assets/data.txt", "Range: bytes=2-4\r\n")?;
        status(&ranged, 206);
        assert_eq!(body(&ranged), "234");
        let head = server.request("HEAD", "/assets/data.txt", "")?;
        status(&head, 200);
        assert_eq!(header(&head, "content-length"), Some("10"));
        assert!(body(&head).is_empty());
        let response = server.request("GET", "/assets/page.html", "Accept: text/markdown\r\n")?;
        assert_eq!(body(&response), "# Markdown");
        assert!(has_vary_accept(&response));
        assert_eq!(
            body(&server.request("GET", "/assets/folder/", "")?),
            "directory index"
        );
        let redirect = server.request("GET", "/assets/folder?q=%25", "")?;
        status(&redirect, 308);
        assert_eq!(
            header(&redirect, "location"),
            Some("http://one.test/assets/folder/?q=%25")
        );
        for path in [
            "/data.txt",
            "/assets-other/data.txt",
            "/assets/../private.txt",
        ] {
            status(&server.request("GET", path, "")?, 404);
        }
        if prefix == "/assets" {
            let redirect = server.request("GET", "/assets?query=1", "")?;
            status(&redirect, 308);
            assert_eq!(
                header(&redirect, "location"),
                Some("http://one.test/assets/?query=1")
            );
        } else {
            status(&server.request("GET", "/assets", "")?, 404);
        }
    }
    Ok(())
}

#[test]
fn static_mount_keeps_index_markdown_and_filesystem_guards_in_the_public_namespace() -> Result {
    let extra = "    exact /assets/folder/index.html {\n        deny\n    }\n    exact /assets/private.md {\n        deny\n    }\n    exact /assets/md-only/index.md {\n        deny\n    }\n    exact \"/assets/private name.html\" {\n        deny\n    }\n";
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        mounted(text, "/assets", extra)
    })?;
    server.scratch.write("public/private.html", "HTML")?;
    server
        .scratch
        .write("public/private.md", "PRIVATE MARKDOWN")?;
    server
        .scratch
        .write("public/private name.html", "PRIVATE SPACE")?;
    server
        .scratch
        .write("public/folder/index.md", "PRIVATE INDEX")?;
    server
        .scratch
        .write("public/md-only/index.md", "PRIVATE INDEX")?;
    for path in [
        "/assets/folder/",
        "/assets/md-only/",
        "/assets/private.md",
        "/assets/private%20name.html",
        "/assets/.env",
        "/assets/index.php",
        "/assets/settings.conf",
        "/assets/escape.txt",
    ] {
        let response = server.request("GET", path, "Accept: text/markdown\r\n")?;
        status(&response, 403);
        assert!(!response.contains("PRIVATE"));
        assert!(!response.contains("outside document root"));
    }
    let response = server.request("GET", "/assets/private.html", "Accept: text/markdown\r\n")?;
    status(&response, 200);
    assert_eq!(body(&response), "HTML");
    for path in [
        "/assets/%2fprivate.txt",
        "/assets/%0a.txt",
        "/assets/%5cescape.txt",
    ] {
        status(&server.request("GET", path, "")?, 400);
    }
    status(
        &server.request("POST", "/assets/data.txt", "Content-Length: 0\r\n")?,
        405,
    );
    Ok(())
}

#[tokio::test]
async fn static_mount_h2_uses_public_index_and_alternate_routes() -> Result {
    use rustls::pki_types::ServerName;
    let extra = "    exact /assets/folder/index.html {\n        deny\n    }\n    exact /assets/private.md {\n        deny\n    }\n";
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        mounted(text, "/assets", extra)
    })?;
    server.scratch.write("public/page.html", "HTML")?;
    server.scratch.write("public/page.md", "# Markdown")?;
    server.scratch.write("public/private.html", "HTML")?;
    server
        .scratch
        .write("public/private.md", "PRIVATE MARKDOWN")?;
    let io = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(io).await?;
    let task = tokio::spawn(connection);
    for (method, path, code, expected) in [
        ("GET", "/assets/data.txt", 200, "0123456789"),
        ("HEAD", "/assets/data.txt", 200, ""),
        ("GET", "/assets/page.html", 200, "# Markdown"),
        ("GET", "/assets/private.html", 200, "HTML"),
        ("GET", "/assets/private.md", 403, ""),
        ("GET", "/assets/folder/", 403, ""),
        ("GET", "/assets/escape.txt", 403, ""),
        ("GET", "/assets-other/data.txt", 404, ""),
    ] {
        let (response, _) = client.send_request(
            http::Request::builder()
                .method(method)
                .uri(format!("https://one.test{path}"))
                .header("accept", "text/markdown")
                .body(())?,
            true,
        )?;
        let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), code, "{method} {path}");
        let mut body = response.into_body();
        let mut output = Vec::new();
        while let Some(data) = tokio::time::timeout(Duration::from_secs(3), body.data()).await? {
            let data = data?;
            output.extend_from_slice(&data);
            body.flow_control().release_capacity(data.len())?;
        }
        if code == 200 {
            assert_eq!(output, expected.as_bytes(), "{method} {path}");
        } else {
            assert!(!String::from_utf8_lossy(&output).contains("PRIVATE"));
        }
    }
    task.abort();
    Ok(())
}

#[test]
fn static_mount_reload_moves_the_public_namespace_and_retains_failed_generation() -> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        mounted(text, "/assets", "")
    })?;
    let updated = server
        .text
        .replace("    route /assets {", "    route /downloads {");
    fs::write(&server.config, &updated)?;
    assert!(server.reload()?);
    status(&server.request("GET", "/assets/data.txt", "")?, 404);
    assert_eq!(
        body(&server.request("GET", "/downloads/data.txt", "")?),
        "0123456789"
    );
    fs::write(
        &server.config,
        updated.replace(
            &format!(
                "static {}",
                zubio::config::quote(&server.scratch.path().join("public").to_string_lossy())
            ),
            &format!(
                "static {}",
                zubio::config::quote(&server.scratch.path().join("missing-root").to_string_lossy())
            ),
        ),
    )?;
    assert!(!server.reload()?);
    assert_eq!(
        body(&server.request("GET", "/downloads/data.txt", "")?),
        "0123456789"
    );
    Ok(())
}
