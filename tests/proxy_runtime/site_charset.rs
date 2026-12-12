use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_charset_rejects_ambiguous_upstream_metadata_without_replay() -> Result {
    for unix in [false, true] {
        let s = common::Scratch::new()?;
        let backend=Backend::raw(unix,&s,b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nsecret".to_vec())?;
        let server = Server::start(&s, &backend.endpoint, "reuse false\nidle_connections 0")?;
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace(
                "site \"public.test\" {",
                "site \"public.test\" {\n    default_charset UTF-8",
            ),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let response = server
            .raw(b"GET /metadata HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
            .await?;
        assert!(response.starts_with("HTTP/1.1 502 "));
        assert!(!response.contains("secret"));
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 1);
    }
    Ok(())
}
