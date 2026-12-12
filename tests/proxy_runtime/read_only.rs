use super::*;
#[path = "read_only_apache.rs"]
mod apache;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_blocks_upstream_dispatch_and_never_replaces_an_application_503() -> Result {
    let s = common::Scratch::new()?;
    let controls = common::Scratch::new()?;
    let marker = controls.write("readonly", "")?;
    let backend = Backend::raw(false, &s, b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\napplication 503".to_vec())?;
    let server = Server::start(&s, &backend.endpoint, "reuse false\nidle_connections 0")?;
    let original = std::fs::read_to_string(&server.config)?;
    std::fs::write(
        &server.config,
        original.replace(
            "site \"public.test\" {",
            &format!(
                "site \"public.test\" {{\n    read_only {}\n    local_error 503 \"text/plain; charset=utf-8\" \"local 503\"",
                zubio::config::quote(&marker.to_string_lossy()),
            ),
        ),
    )?;
    assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
    let response = server.raw(b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await?;
    assert!(response.starts_with("HTTP/1.1 503 "));
    assert!(response.ends_with("local 503"));
    assert!(!response.contains("100 Continue"));
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
    let response = server
        .raw(b"GET /read HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
        .await?;
    assert!(response.starts_with("HTTP/1.1 503 "));
    assert!(response.ends_with("application 503"));
    assert!(!response.contains("local 503"));
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
    std::fs::remove_file(&marker)?;
    let response = server.raw(b"POST /write HTTP/1.1\r\nHost: public.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
    assert!(response.ends_with("application 503"));
    assert_eq!(backend.accepted.load(Ordering::SeqCst), 2);
    Ok(())
}
