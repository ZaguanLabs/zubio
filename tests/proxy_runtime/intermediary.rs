use super::*;

fn check_forwarded(headers: &http::HeaderMap, protocol: &str, hops: Option<&str>) -> Result {
    let via: Vec<_> = headers.get_all("via").iter().collect();
    assert_eq!(via, ["1.0 prior", protocol]);
    let mut values = headers.get_all("max-forwards").iter();
    assert_eq!(values.next().map(|v| v.to_str()).transpose()?, hops);
    assert!(values.next().is_none());
    Ok(())
}

#[tokio::test]
async fn http1_options_stops_before_upload_and_appends_the_received_version() -> Result {
    for delegated in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(false, &scratch)?;
        let server = Server::start(&scratch, &backend.endpoint, "")?;
        if delegated {
            configure_fallback(&server)?;
        }
        for (limit, expected) in [
            ("0", 204),
            ("0000", 204),
            ("", 400),
            ("+1", 400),
            ("1, 2", 400),
            ("2\r\nMax-Forwards: 2", 400),
        ] {
            let request = format!(
                "OPTIONS / HTTP/1.1\r\nHost: public.test\r\nMax-Forwards: {limit}\r\nContent-Length: 8\r\nExpect: 100-continue\r\n\r\n"
            );
            let response = server.raw(request.as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected} ")),
                "{response}"
            );
            if expected == 204 {
                let lower = response.to_ascii_lowercase();
                assert!(
                    !lower.contains("content-length:") && !lower.contains("transfer-encoding:")
                );
                assert!(lower.ends_with("\r\n\r\n"));
            }
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);

        for (method, version, limit, hops, via) in [
            ("OPTIONS", "1.1", "3", Some("2"), "1.1 gateway"),
            ("OPTIONS", "1.0", "1", Some("0"), "1.0 gateway"),
            ("OPTIONS", "1.1", "", None, "1.1 gateway"),
            ("GET", "1.1", "0", Some("0"), "1.1 gateway"),
        ] {
            let field = if limit.is_empty() {
                String::new()
            } else {
                format!("Max-Forwards: {limit}\r\n")
            };
            let request = format!(
                "{method} / HTTP/{version}\r\nHost: public.test\r\nVia: 1.0 prior\r\n{field}Connection: close\r\n\r\n"
            );
            let response = server.raw(request.as_bytes()).await?;
            assert!(
                response.starts_with(&format!("HTTP/{version} 200 ")),
                "{response}"
            );
            let records = backend.requests.lock().map_err(|_| "records poisoned")?;
            check_forwarded(&records.last().ok_or("missing request")?.headers, via, hops)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn via_counts_toward_the_final_outbound_field_limit() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &backend.endpoint, "")?;
    // Host, four forwarding fields, Content-Length and Via leave 89 slots.
    for (count, status) in [(89, 200), (90, 431)] {
        let mut request =
            String::from("GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n");
        for i in 0..count {
            request.push_str(&format!("X-Extra-{i}: value\r\n"));
        }
        request.push_str("\r\n");
        let response = server.raw(request.as_bytes()).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
    }
    let records = backend.requests.lock().map_err(|_| "records poisoned")?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].headers["via"], "1.1 gateway");
    Ok(())
}

#[tokio::test]
async fn gateway_fields_survive_sanitizing_an_application_preflight() -> Result {
    let scratch = common::Scratch::new()?;
    let backend = Backend::start(false, &scratch)?;
    let server = Server::start(&scratch, &backend.endpoint, "")?;
    for strip in [false, true] {
        let connection = if strip {
            let config = std::fs::read_to_string(&server.config)?.replace(
                "proxy backend {",
                "proxy backend {\n            strip_request_headers max-forwards via",
            );
            std::fs::write(&server.config, config)?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            "close"
        } else {
            "close, Max-Forwards, Via"
        };
        let request = format!(
            "OPTIONS / HTTP/1.1\r\nHost: public.test\r\nOrigin: https://other.test\r\nAccess-Control-Request-Method: PUT\r\nMax-Forwards: 2\r\nVia: 1.0 prior\r\nConnection: {connection}\r\n\r\n"
        );
        let response = server.raw(request.as_bytes()).await?;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let records = backend.requests.lock().map_err(|_| "records poisoned")?;
        let headers = &records.last().ok_or("missing preflight")?.headers;
        assert_eq!(headers["origin"], "https://other.test");
        assert_eq!(headers["access-control-request-method"], "PUT");
        assert_eq!(headers["max-forwards"], "1");
        assert_eq!(headers["via"], "1.1 gateway");
        assert_eq!(headers.get_all("via").iter().count(), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_options_limits_are_per_stream_and_do_not_dial_at_zero() -> Result {
    for delegated in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(true, &scratch)?;
        let server = Server::start_protocol(&scratch, &backend.endpoint, "", true)?;
        if delegated {
            configure_fallback(&server)?;
        }
        let (mut client, task) = h2_proxy_client(&server, &scratch).await?;
        let options = || {
            http::Request::builder()
                .method("OPTIONS")
                .uri("https://public.test/")
        };
        for (limit, status) in [("0", 204), ("1a", 400)] {
            let request = options()
                .header("max-forwards", limit)
                .header("content-length", "8")
                .body(())?;
            let (response, mut upload) = client.send_request(request, false)?;
            let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), status);
            assert!(response.body().is_end_stream());
            if status == 204 {
                assert!(!response.headers().contains_key("content-length"));
            }
            upload.send_reset(h2::Reason::CANCEL);
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
        for (value, expected) in [("003", "2"), ("12345678901234567890123", "4294967295")] {
            let request = options()
                .header("via", "1.0 prior")
                .header("max-forwards", value)
                .body(())?;
            let (response, _) = client.send_request(request, true)?;
            let response = tokio::time::timeout(Duration::from_secs(3), response).await??;
            assert_eq!(response.status(), 200);
            let records = backend.requests.lock().map_err(|_| "records poisoned")?;
            check_forwarded(
                &records.last().ok_or("missing request")?.headers,
                "2 gateway",
                Some(expected),
            )?;
        }
        task.abort();
    }
    Ok(())
}
