use super::*;

#[tokio::test]
async fn literal_static_mime_tokens_cover_h1_h2_ascii_case_and_transactional_reload() -> Result {
    for h2 in [false, true] {
        let server = Server::new(h2, "")?;
        for name in [
            "fax.g³",
            "fax.G³",
            "unicode.Ä",
            "unicode.ä",
            "compound.1905.1",
        ] {
            server
                .scratch
                .write(&format!("public/{name}"), "literal MIME fixture")?;
        }
        let text = server.text.replacen(
            "utf8_text true",
            "utf8_text true\n            mime_types {\n                \"g³\" \"image/g3fax\"\n                \"Ä\" \"image/x-unicode\"\n                \"1905.1\" \"image/x-compound\"\n            }\n            representation {\n                mime_mode apache_extensions\n            }",
            1,
        );
        let control = server.scratch.write("control.conf", &text)?;
        fs::write(&server.config, &text)?;
        assert_eq!(zubioctl::control(&control, true)?["reloaded"], true);
        fs::write(
            &server.config,
            text.replace("\"g³\" \"image/g3fax\"", "\"bad/key\" \"image/g3fax\""),
        )?;
        assert_eq!(zubioctl::control(&control, true)?["reloaded"], false);
        for (path, expected) in [
            ("/fax.g%C2%B3", "image/g3fax"),
            ("/fax.G%C2%B3", "image/g3fax"),
            ("/unicode.%C3%84", "image/x-unicode"),
            ("/unicode.%C3%A4", "application/octet-stream"),
            ("/compound.1905.1", "application/octet-stream"),
        ] {
            for method in ["GET", "HEAD"] {
                if h2 {
                    let tls = connect(
                        &server,
                        client(&server, &rustls::version::TLS13, &[b"h2"])?,
                        "one.test",
                    )
                    .await?;
                    let (mut sender, connection) = h2::client::handshake(tls).await?;
                    let driver = tokio::spawn(connection);
                    let (response, _) = sender.send_request(
                        http::Request::builder()
                            .method(method)
                            .uri(format!("https://one.test{path}"))
                            .body(())?,
                        true,
                    )?;
                    let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
                    assert_eq!(response.status(), 200);
                    assert_eq!(response.headers()["content-type"], expected);
                    let mut stream = response.into_body();
                    let mut body = Vec::new();
                    while let Some(data) =
                        tokio::time::timeout(Duration::from_secs(3), stream.data()).await?
                    {
                        let data = data?;
                        assert!(body.len() + data.len() <= 4096);
                        stream.flow_control().release_capacity(data.len())?;
                        body.extend_from_slice(&data);
                    }
                    assert_eq!(
                        body,
                        if method == "HEAD" {
                            b"".as_slice()
                        } else {
                            b"literal MIME fixture".as_slice()
                        }
                    );
                    driver.abort();
                } else {
                    let response = server.request(method, path, "")?;
                    status(&response, 200);
                    assert_eq!(header(&response, "content-type"), Some(expected));
                    assert_eq!(
                        response.split_once("\r\n\r\n").ok_or("response")?.1,
                        if method == "HEAD" {
                            ""
                        } else {
                            "literal MIME fixture"
                        }
                    );
                }
            }
        }
    }
    Ok(())
}
