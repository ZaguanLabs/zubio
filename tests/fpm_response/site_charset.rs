use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_charset_fastcgi_default_preserves_payload_and_cookies() -> Result {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    for unix in [false, true] {
        for h2 in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(unix, &s, Mode::Echo)?;
            let server = Server::start(&s, &backend, "", "", h2)?;
            let original = std::fs::read_to_string(&server.config)?;
            assert!(original.contains("site \"php.test\" {"));
            std::fs::write(
                &server.config,
                original.replace(
                    "site \"php.test\" {",
                    "site \"php.test\" {\n    default_charset iso-8859-1",
                ),
            )?;
            assert_eq!(zubioctl::control(&server.config, true)?["reloaded"], true);
            if h2 {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(CertificateDer::from_pem_slice(&std::fs::read(
                    s.path().join("tls.pem"),
                )?)?)?;
                let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
                    zubio::config::ring_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                client.alpn_protocols = vec![b"h2".to_vec()];
                let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
                    .connect(
                        ServerName::try_from("php.test")?,
                        tokio::net::TcpStream::connect(server.address).await?,
                    )
                    .await?;
                let (mut client, connection) = h2::client::handshake(tls).await?;
                let task = tokio::spawn(connection);
                let (response, mut body) = client.send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("https://php.test/index.php")
                        .header("content-length", "5")
                        .body(())?,
                    false,
                )?;
                body.send_data(Bytes::from_static("café".as_bytes()), true)?;
                let response = response.await?;
                assert_eq!(response.status(), 200);
                assert_eq!(
                    response.headers()["content-type"],
                    "text/plain; charset=iso-8859-1"
                );
                assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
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
                let socket = tokio::net::TcpStream::connect(server.address).await?;
                let (mut client, connection) =
                    hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket))
                        .await?;
                let task = tokio::spawn(connection);
                let response = tokio::time::timeout(
                    Duration::from_secs(3),
                    client.send_request(
                        http::Request::builder()
                            .method("POST")
                            .uri("/index.php")
                            .header("host", "php.test")
                            .header("connection", "close")
                            .body(Full::new(Bytes::from_static("café".as_bytes())))?,
                    ),
                )
                .await??;
                assert_eq!(response.status(), 200);
                assert_eq!(
                    response.headers()["content-type"],
                    "text/plain; charset=iso-8859-1"
                );
                assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
                let body =
                    tokio::time::timeout(Duration::from_secs(3), response.into_body().collect())
                        .await??
                        .to_bytes();
                assert_eq!(body, "café".as_bytes());
                task.abort();
            }
            server.released().await?;
        }
    }
    Ok(())
}
