use super::*;

const RULES: &str = r#"    url_access /vendor all_denied {
        case_insensitive true
    }
    url_access /README.md all_denied {
        match_kind exact
        case_insensitive true
    }
    url_access / all_denied {
        match_kind hidden_segments
    }
    url_access /literal all_denied {
        match_kind literal
    }
"#;

#[test]
fn explicit_denials_cover_decoded_case_variants_and_hidden_segments_before_continue_and_keep_neighbors()
-> Result {
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(text, RULES, false)
    })?;
    for path in ["vendor/private.txt", "README.md", "literal-extra"] {
        server
            .scratch
            .write(&format!("public/{path}"), "PRIVATE DENIED CONTENT")?;
    }
    for path in ["vendor-other.txt", "README.md-extra", "open.txt"] {
        server
            .scratch
            .write(&format!("public/{path}"), "public neighbor")?;
    }
    for path in [
        "/vendor",
        "/vendor/private.txt",
        "/VeNdOr/private.txt",
        "/%76endor/private.txt",
        "/vendor//private.txt",
        "/readme.MD",
        "/folder/.private",
        "/.well-known/llms.txt",
        "/literal-extra",
    ] {
        let response=server.raw(format!("POST {path} HTTP/1.1\r\nHost: one.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
        status(&response, 403);
        assert!(!response.contains("100 Continue") && !response.contains("PRIVATE DENIED CONTENT"));
    }
    for path in ["/vendor-other.txt", "/README.md-extra", "/open.txt"] {
        let response = server.request("GET", path, "")?;
        status(&response, 200);
        assert_eq!(body(&response), "public neighbor");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_h2_denials_reject_unfinished_bodies_without_blocking_public_streams() -> Result {
    use rustls::pki_types::ServerName;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        policy(text, RULES, false)
    })?;
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    for path in ["/VENDOR/file.php", "/README.md", "/.well-known/llms.txt"] {
        client = client.ready().await?;
        let (response, _unfinished) = client.send_request(
            http::Request::builder()
                .method("POST")
                .uri(format!("https://one.test{path}"))
                .header("content-length", "100")
                .body(())?,
            false,
        )?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response)
                .await??
                .status(),
            403
        );
    }
    client = client.ready().await?;
    let (response, _) = client.send_request(
        http::Request::builder()
            .uri("https://one.test/data.txt")
            .body(())?,
        true,
    )?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), response)
            .await??
            .status(),
        200
    );
    task.abort();
    Ok(())
}
