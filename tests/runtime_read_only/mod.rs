use super::*;

const ONE_REQUEST: &str =
    "    active_requests 1\n    per_peer_requests 1\n    http2_streams_per_connection 1";

#[test]
fn read_only_reload_publishes_marker_and_error_page_together_or_keeps_the_old_generation() -> Result
{
    let first = common::Scratch::new()?;
    let second = common::Scratch::new()?;
    let old_marker = first.path().join("readonly");
    let new_marker = second.write("readonly", "")?;
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(text, &old_marker)
    })?;
    status(
        &server.request("POST", "/data.txt", "Content-Length: 0\r\n")?,
        405,
    );
    let changed = server
        .text
        .replace(
            &zubio::config::quote(&old_marker.to_string_lossy()),
            &zubio::config::quote(&new_marker.to_string_lossy()),
        )
        .replace("Temporarily read only", "New generation read only");
    fs::write(&server.config, &changed)?;
    assert!(server.reload()?);
    let response = server.request(
        "POST",
        "/data.txt",
        "Content-Length: 100\r\nExpect: 100-continue\r\n",
    )?;
    status(&response, 503);
    assert!(response.ends_with("New generation read only"));
    let unsafe_marker = second.path().join("unsafe");
    std::os::unix::fs::symlink("readonly", &unsafe_marker)?;
    fs::write(
        &server.config,
        changed.replace(
            &zubio::config::quote(&new_marker.to_string_lossy()),
            &zubio::config::quote(&unsafe_marker.to_string_lossy()),
        ),
    )?;
    assert!(!server.reload()?);
    assert!(
        server
            .request("POST", "/data.txt", "Content-Length: 0\r\n")?
            .ends_with("New generation read only")
    );
    fs::remove_file(new_marker)?;
    status(
        &server.request("POST", "/data.txt", "Content-Length: 0\r\n")?,
        405,
    );
    Ok(())
}

fn hold_request(server: &Server) -> Result<TcpStream> {
    let mut socket = server.socket()?;
    socket.write_all(b"GET /data.txt HTTP/1.1\r\nHost: one.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n")?;
    let mut response = [0; 128];
    let n = socket.read(&mut response)?;
    assert!(String::from_utf8_lossy(&response[..n]).contains("100 Continue"));
    Ok(socket)
}

#[test]
fn local_503_h1_admission_errors_have_bodies_and_head_metadata() -> Result {
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let server = Server::configured(false, ONE_REQUEST, "127.0.0.1:0", false, |text| {
        policy(text, &marker)
    })?;
    let _held = hold_request(&server)?;
    for method in ["GET", "HEAD"] {
        let response = server.request(method, "/data.txt", "")?;
        status(&response, 503);
        let (head, body) = response.split_once("\r\n\r\n").ok_or("response")?;
        assert!(head.to_ascii_lowercase().contains("content-length: 21"));
        assert_eq!(
            body,
            if method == "HEAD" {
                ""
            } else {
                "Temporarily read only"
            }
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn local_503_h2_admission_errors_obey_flow_control_and_head_semantics() -> Result {
    use rustls::pki_types::ServerName;
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let server = Server::configured(true, ONE_REQUEST, "127.0.0.1:0", false, |text| {
        policy(text, &marker)
    })?;
    // A TLS H2 request with an unfinished body holds the single request.
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut held_client, held_connection) = h2::client::handshake(tls).await?;
    let held_task = tokio::spawn(held_connection);
    let (_pending, _upload) = held_client.send_request(
        http::Request::builder()
            .uri("https://one.test/data.txt")
            .header("content-length", "100")
            .body(())?,
        false,
    )?;
    let deadline = Instant::now() + Duration::from_secs(1);
    while zubioctl::control(&server.config, false)?["active_requests"] != 1 {
        assert!(Instant::now() < deadline, "held request not admitted");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake::<_, bytes::Bytes>(tls)
        .await?;
    let task = tokio::spawn(connection);
    for method in ["GET", "HEAD"] {
        client = client.ready().await?;
        let (response, _) = client.send_request(
            http::Request::builder()
                .method(method)
                .uri("https://one.test/data.txt")
                .body(())?,
            true,
        )?;
        let mut response = tokio::time::timeout(Duration::from_secs(1), response).await??;
        assert_eq!(response.status(), 503);
        assert_eq!(response.headers()["content-length"], "21");
        let mut body = Vec::new();
        while let Some(data) =
            tokio::time::timeout(Duration::from_secs(1), response.body_mut().data()).await?
        {
            let data = data?;
            body.extend_from_slice(&data);
            response
                .body_mut()
                .flow_control()
                .release_capacity(data.len())?;
        }
        assert_eq!(
            body,
            if method == "HEAD" {
                b"".as_slice()
            } else {
                b"Temporarily read only".as_slice()
            }
        );
    }
    held_task.abort();
    task.abort();
    Ok(())
}

fn policy(text: String, marker: &std::path::Path) -> String {
    text.replacen(
        "site \"one.test\" \"alias.test\" {",
        &format!(
            "site \"one.test\" \"alias.test\" {{\n    read_only {} {{\n        exempt_paths \"/api/token\" \"/api/items/{{hex36}}/upload\"\n    }}\n    local_error 503 \"text/plain; charset=utf-8\" \"Temporarily read only\"\n    header set cache-control \"public, max-age=86400\"\n    header remove x-content-type-options",
            zubio::config::quote(&marker.to_string_lossy()),
        ),
        1,
    )
}

#[test]
fn read_only_h1_rejects_writes_before_continue_and_tracks_marker_without_reload() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let controls = common::Scratch::new()?;
    let marker = controls.path().join("readonly");
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        policy(text, &marker)
    })?;
    let write = |path: &str| {
        server.request(
            "POST",
            path,
            "Content-Length: 100\r\nExpect: 100-continue\r\n",
        )
    };
    fs::write(&marker, "")?;
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o000))?;
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let response = server.request(
            method,
            "/data.txt?ignored=1",
            "Content-Length: 100\r\nExpect: 100-continue\r\n",
        )?;
        status(&response, 503);
        assert!(!response.contains("100 Continue"));
        assert_eq!(
            response.split_once("\r\n\r\n").ok_or("body")?.1,
            "Temporarily read only"
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains("x-content-type-options: nosniff")
        );
    }
    status(&server.request("GET", "/data.txt", "")?, 200);
    let head = server.request("HEAD", "/data.txt", "")?;
    status(&head, 200);
    assert!(head.ends_with("\r\n\r\n"));
    for path in [
        "/api/token",
        "/api/%74oken",
        "/api/items/01234567-89ab-cdef-0123-456789abcdef/upload",
    ] {
        // Exempt requests reach the ordinary static method policy.
        status(&server.request("POST", path, "Content-Length: 0\r\n")?, 405);
    }
    for path in [
        "/api/token/",
        "/api/token-extra",
        "/api/items/01234567-89AB-cdef-0123-456789abcdef/upload",
        "/api/items/short/upload",
    ] {
        status(&write(path)?, 503);
    }
    fs::remove_file(&marker)?;
    status(
        &server.request("POST", "/data.txt", "Content-Length: 0\r\n")?,
        405,
    );
    fs::create_dir(&marker)?;
    status(&write("/data.txt")?, 503);
    fs::remove_dir(&marker)?;
    std::os::unix::fs::symlink(controls.path().join("absent"), &marker)?;
    status(&write("/data.txt")?, 503);
    fs::remove_file(&marker)?;
    fs::set_permissions(controls.path(), fs::Permissions::from_mode(0o777))?;
    status(&write("/data.txt")?, 503);
    fs::set_permissions(controls.path(), fs::Permissions::from_mode(0o700))?;
    assert_eq!(
        zubioctl::control(&server.config, false)?["active_requests"],
        0
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn read_only_h2_rejects_unfinished_upload_without_affecting_reads() -> Result {
    use rustls::pki_types::ServerName;
    let controls = common::Scratch::new()?;
    let marker = controls.write("readonly", "")?;
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| policy(text, &marker))?;
    let tls = h2_connector(&server)?
        .connect(
            ServerName::try_from("one.test")?,
            tokio::net::TcpStream::connect(server.address).await?,
        )
        .await?;
    let (mut client, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    let (response, _unfinished) = client.send_request(
        http::Request::builder()
            .method("POST")
            .uri("https://one.test/data.txt")
            .header("content-length", "100")
            .body(())?,
        false,
    )?;
    let mut response = tokio::time::timeout(Duration::from_secs(2), response).await??;
    assert_eq!(response.status(), 503);
    let data = response.body_mut().data().await.ok_or("503 body")??;
    assert_eq!(data.as_ref(), b"Temporarily read only");
    response
        .body_mut()
        .flow_control()
        .release_capacity(data.len())?;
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
