//! Shared frontend admission for ambiguous Authorization occurrences.
use super::*;

fn guarded(tls: bool) -> Result<(Server, TcpListener)> {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    backend.set_nonblocking(true)?;
    let address = backend.local_addr()?;
    let server = Server::configured(tls, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "site \"one.test\" \"alias.test\" {",
            &format!(
                "upstream guarded http {{\n    authority \"backend.test\"\n    tcp {address}\n}}\n\nsite \"one.test\" \"alias.test\" {{"
            ),
            1,
        )
        .replacen(
            "    route / {",
            "    exact /guarded {\n        proxy guarded\n    }\n    route / {",
            1,
        )
    })?;
    Ok((server, backend))
}

#[test]
fn duplicate_authorization_h1_rejects_before_body_routes_and_upstream() -> Result {
    let (server, backend) = guarded(false)?;
    for fields in [
        "Authorization: Bearer first\r\nauthorization: Bearer second\r\n",
        "Authorization: Bearer same\r\nAuthorization: Bearer same\r\n",
    ] {
        for path in ["/data.txt", "/guarded", "/missing", "/denied"] {
            let response = server.request(
                "POST",
                path,
                &format!("{fields}Content-Length: 100\r\nExpect: 100-continue\r\n"),
            )?;
            status(&response, 400);
            assert!(!response.contains("100 Continue"));
        }
    }
    assert_eq!(
        backend
            .accept()
            .err()
            .ok_or("unexpected upstream contact")?
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    for field in [
        "Authorization: Bearer single\r\n",
        "Authorization: Digest fixture=\"one\", value=\"two\"\r\n",
    ] {
        status(&server.request("GET", "/data.txt", field)?, 200);
    }
    let state = zubioctl::control(&server.config, false)?;
    for key in [
        "active_requests",
        "upstream_connections",
        "spool_reserved_bytes",
        "authentication_tasks_active",
    ] {
        assert_eq!(state[key], 0);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn duplicate_authorization_h2_rejects_unfinished_body_without_poisoning_connection() -> Result
{
    use rustls::pki_types::ServerName;
    let (server, backend) = guarded(true)?;
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    for (duplicate, path) in [
        (true, "/guarded"),
        (false, "/data.txt"),
        (true, "/data.txt"),
        (false, "/data.txt"),
    ] {
        client = tokio::time::timeout(Duration::from_secs(3), client.ready()).await??;
        let mut request = http::Request::builder()
            .uri(format!("https://one.test{path}"))
            .header("authorization", "Bearer first");
        if duplicate {
            request = request
                .header("authorization", "Bearer second")
                .header("content-length", "1024");
        }
        let (response, mut upload) = client.send_request(request.body(())?, !duplicate)?;
        let mut response = tokio::time::timeout(Duration::from_secs(3), response).await??;
        assert_eq!(response.status(), if duplicate { 400 } else { 200 });
        while let Some(data) =
            tokio::time::timeout(Duration::from_secs(3), response.body_mut().data()).await?
        {
            let data = data?;
            response
                .body_mut()
                .flow_control()
                .release_capacity(data.len())?;
        }
        if duplicate {
            upload.send_reset(h2::Reason::CANCEL);
        }
    }
    assert_eq!(
        backend
            .accept()
            .err()
            .ok_or("unexpected upstream contact")?
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(client);
    task.abort();
    let state = zubioctl::control(&server.config, false)?;
    for key in [
        "active_requests",
        "upstream_connections",
        "spool_reserved_bytes",
        "authentication_tasks_active",
    ] {
        assert_eq!(state[key], 0);
    }
    Ok(())
}
