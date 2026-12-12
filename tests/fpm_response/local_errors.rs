use super::*;
use http_body_util::BodyExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_error_pages_never_replace_streamed_or_buffered_fastcgi_application_errors() -> Result
{
    for buffering in [
        "",
        "response_buffering {\n    memory_bytes 64\n    max_bytes 1024\n    timeout_seconds 2\n}",
    ] {
        let s = common::Scratch::new()?;
        let mut wire=frame(6,b"Status: 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 15\r\n\r\napplication 503")?;
        wire.extend(end()?);
        let backend = Backend::start(false, &s, Mode::Wire(wire))?;
        let server = Server::start(&s, &backend, "", buffering, false)?;
        let original = std::fs::read_to_string(&server.config)?;
        std::fs::write(
            &server.config,
            original.replace(
                "site \"php.test\" {",
                "site \"php.test\" {\n    local_error 503 \"text/plain; charset=utf-8\" \"local 503\"",
            ),
        )?;
        assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
        let (mut client, connection) = hyper::client::conn::http1::handshake(
            hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(server.address).await?),
        )
        .await?;
        let task = tokio::spawn(connection);
        let response = client
            .send_request(
                http::Request::builder()
                    .uri("/index.php")
                    .header("host", "php.test")
                    .header("connection", "close")
                    .body(http_body_util::Empty::<bytes::Bytes>::new())?,
            )
            .await?;
        assert_eq!(response.status(), 503);
        assert_eq!(
            response.into_body().collect().await?.to_bytes().as_ref(),
            b"application 503"
        );
        task.abort();
        server.released().await?;
    }
    Ok(())
}
