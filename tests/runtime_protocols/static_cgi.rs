use super::*;

#[tokio::test]
async fn static_cgi_denial_covers_h1_h2_indexes_variants_conditions_and_atomic_reload() -> Result {
    for h2 in [false, true] {
        let server = Server::new(h2, "")?;
        for name in [
            "worker.cgi",
            "worker.CGI.txt",
            "worker.txt.cgi",
            "folder/index.cgi",
            "page.cgi.html",
            "page.cgi.md",
            "template.cgi.md",
        ] {
            server
                .scratch
                .write(&format!("public/{name}"), "# private CGI source")?;
        }
        server.scratch.write(
            "public/public.cgi/normal.txt",
            "ordinary file below a directory",
        )?;
        server
            .scratch
            .write("public/cgiframe.txt", "ordinary file")?;
        let original = server.text.replacen(
            "utf8_text true",
            "utf8_text true\n            index index.cgi index.html\n            representation {\n                deny_cgi_sources false\n                markdown_variants true\n                markdown_html {}\n            }",
            1,
        );
        let enabled = original.replace("deny_cgi_sources false", "deny_cgi_sources true");
        let invalid = enabled.replace("deny_cgi_sources true", "deny_cgi_sources \"true\"");
        let control = server.scratch.write("valid-control.conf", &original)?;
        for (text, guard, valid) in [
            (&original, false, true),
            (&enabled, true, true),
            (&invalid, true, false),
            (&original, false, true),
        ] {
            fs::write(&server.config, text)?;
            assert_eq!(zubioctl::control(&control, true)?["reloaded"], valid);
            for (path, cgi, markdown) in [
                ("/worker.cgi", true, false),
                ("/worker.CGI.txt", true, false),
                ("/worker.txt.cgi", true, false),
                ("/folder/", true, false),
                ("/page.cgi.html", true, true),
                ("/template.cgi.md?raw", true, false),
                ("/public.cgi/normal.txt", false, false),
                ("/cgiframe.txt", false, false),
            ] {
                let expected = if guard && cgi { 403 } else { 200 };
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
                        let mut request = http::Request::builder()
                            .method(method)
                            .uri(format!("https://one.test{path}"));
                        if markdown {
                            request = request.header("accept", "text/markdown");
                        }
                        let (response, _) = sender.send_request(request.body(())?, true)?;
                        let response =
                            tokio::time::timeout(Duration::from_secs(2), response).await??;
                        assert_eq!(response.status(), expected, "{path}");
                        if expected == 403 {
                            for key in ["etag", "last-modified", "content-range"] {
                                assert!(!response.headers().contains_key(key));
                            }
                        }
                        let mut body = response.into_body();
                        let mut bytes = Vec::new();
                        while let Some(data) =
                            tokio::time::timeout(Duration::from_secs(2), body.data()).await?
                        {
                            let data = data?;
                            assert!(bytes.len() + data.len() <= 16384);
                            body.flow_control().release_capacity(data.len())?;
                            bytes.extend_from_slice(&data);
                        }
                        if expected == 403 || method == "HEAD" {
                            assert!(bytes.is_empty());
                        } else {
                            assert!(!bytes.is_empty());
                        }
                        driver.abort();
                    } else {
                        let response = server.request(
                            method,
                            path,
                            if markdown {
                                "Accept: text/markdown\r\n"
                            } else {
                                ""
                            },
                        )?;
                        status(&response, expected);
                        let (_, body) = response.split_once("\r\n\r\n").ok_or("response")?;
                        if expected == 403 || method == "HEAD" {
                            assert!(body.is_empty());
                        } else {
                            assert!(!body.is_empty());
                        }
                        if expected == 403 {
                            for key in ["etag", "last-modified", "content-range"] {
                                assert!(header(&response, key).is_none());
                            }
                        }
                    }
                }
            }
            if guard && !h2 {
                for headers in ["Range: bytes=0-1\r\n", "If-None-Match: *\r\n"] {
                    status(&server.request("GET", "/worker.cgi", headers)?, 403);
                }
            }
        }
    }
    Ok(())
}
