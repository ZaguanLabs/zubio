use super::*;

#[tokio::test]
async fn site_charset_static_h1_h2_changes_metadata_without_transcoding_or_losing_reload_atomicity()
-> Result {
    for h2 in [false, true] {
        let server = Server::new(h2, "")?;
        fs::write(server.scratch.path().join("public/data.txt"), "café")?;
        let original = server.text.replacen("utf8_text true", "utf8_text false", 1);
        let enabled = original.replacen(
            "site \"one.test\" \"alias.test\" {",
            "site \"one.test\" \"alias.test\" {\n    default_charset UTF-8",
            1,
        );
        let changed = enabled.replace("default_charset UTF-8", "default_charset iso-8859-1");
        let invalid = enabled.replace("default_charset UTF-8", "default_charset \"bad;label\"");
        let client_config = server.scratch.write("known-valid.conf", &original)?;
        for (text, label, valid) in [
            (&original, None, true),
            (&enabled, Some("UTF-8"), true),
            (&changed, Some("iso-8859-1"), true),
            (&invalid, Some("iso-8859-1"), false),
            (&original, None, true),
        ] {
            fs::write(&server.config, text)?;
            assert_eq!(zubioctl::control(&client_config, true)?["reloaded"], valid);
            let expected = label.map_or_else(
                || "text/plain".to_owned(),
                |v| format!("text/plain; charset={v}"),
            );
            if h2 {
                let tls = connect(
                    &server,
                    client(&server, &rustls::version::TLS13, &[b"h2"])?,
                    "one.test",
                )
                .await?;
                let (mut client, connection) = h2::client::handshake(tls).await?;
                let task = tokio::spawn(connection);
                let (response, _) = client.send_request(
                    http::Request::builder()
                        .uri("https://one.test/data.txt")
                        .body(())?,
                    true,
                )?;
                let response = response.await?;
                assert_eq!(response.status(), 200);
                assert_eq!(response.headers()["content-type"], expected);
                let mut body = response.into_body();
                let mut bytes = Vec::new();
                while let Some(data) = body.data().await {
                    let data = data?;
                    bytes.extend_from_slice(&data);
                    body.flow_control().release_capacity(data.len())?;
                }
                assert_eq!(bytes, "café".as_bytes());
                task.abort();
            } else {
                let response = server.raw(
                    b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n",
                )?;
                assert!(response.starts_with("HTTP/1.1 200 "));
                assert!(
                    response
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case(&format!("content-type: {expected}")))
                );
                assert!(response.ends_with("café"));
            }
        }
    }
    Ok(())
}
