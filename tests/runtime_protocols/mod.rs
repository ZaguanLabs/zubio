use super::*;
use rustls::{SupportedProtocolVersion, pki_types::ServerName};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod apache;
mod assets;
mod crypto;
mod direct_apache;
mod operator;
mod site_charset;
mod static_cgi;
mod static_mime_tokens;

fn client(
    server: &Server,
    version: &'static SupportedProtocolVersion,
    protocols: &[&[u8]],
) -> Result<rustls::ClientConfig> {
    let c = super::tls_resumption::client(
        &fs::read(server.scratch.path().join("tls.pem"))?,
        version,
        super::tls_resumption::Observed::new(),
    )
    .map_err(std::io::Error::other)?;
    let mut c = (*c).clone();
    c.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    Ok(c)
}

async fn connect(
    server: &Server,
    client: rustls::ClientConfig,
    sni: &'static str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    connect_at(server.address, client, sni).await
}

async fn connect_at(
    address: SocketAddr,
    client: rustls::ClientConfig,
    sni: &'static str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    Ok(tokio::time::timeout(Duration::from_secs(3), async {
        tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                ServerName::try_from(sni).map_err(std::io::Error::other)?,
                tokio::net::TcpStream::connect(address).await?,
            )
            .await
    })
    .await??)
}

async fn request(
    mut tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    authority: &str,
    expected: u16,
) -> Result {
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        let (mut client, connection) = h2::client::handshake(tls).await?;
        let task = tokio::spawn(connection);
        let req = http::Request::builder()
            .uri(format!("https://{authority}/data.txt"))
            .body(())?;
        let (response, _) = client.send_request(req, true)?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response)
                .await??
                .status(),
            expected
        );
        task.abort();
    } else {
        tls.write_all(
            format!("GET /data.txt HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut body = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            tls.take(16384).read_to_string(&mut body),
        )
        .await??;
        status(&body, expected);
    }
    Ok(())
}

#[tokio::test]
async fn sni_selects_http1_only_or_dual_before_alpn_on_the_same_listener() -> Result {
    let server = Server::configured(true, "", "127.0.0.1:0", false, |text| {
        text.replacen(
            "    tls {\n",
            "    tls {\n        http_protocols http1\n",
            1,
        )
    })?;
    let offers: &[&[&[u8]]] = &[
        &[b"h2", b"http/1.1"],
        &[b"http/1.1", b"h2"],
        &[b"http/1.1"],
        &[b"h2"],
        &[],
        &[b"unrecognized"],
    ];
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (sni, h1_only, code) in [
            ("one.test", true, 200),
            ("alias.test", true, 200),
            ("two.test", false, 308),
        ] {
            for offered in offers {
                let result = connect(&server, client(&server, version, offered)?, sni).await;
                let allowed = offered.is_empty()
                    || offered
                        .iter()
                        .any(|p| *p == b"http/1.1" || !h1_only && *p == b"h2");
                if !allowed {
                    assert!(result.is_err(), "unsupported offer accepted for {sni}");
                    continue;
                }
                let tls = result?;
                let expected = if offered.is_empty() {
                    None
                } else if !h1_only && offered.contains(&b"h2".as_slice()) {
                    Some(b"h2".as_slice())
                } else {
                    Some(b"http/1.1".as_slice())
                };
                assert_eq!(tls.get_ref().1.alpn_protocol(), expected);
                request(tls, sni, code).await?;
            }
        }
        for (sni, authority, offered) in [
            ("one.test", "two.test", b"http/1.1".as_slice()),
            ("two.test", "one.test", b"h2".as_slice()),
        ] {
            request(
                connect(&server, client(&server, version, &[offered])?, sni).await?,
                authority,
                421,
            )
            .await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn protocol_changes_reload_transactionally_and_invalidate_cached_sessions() -> Result {
    let server = Server::new(true, "")?;
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        fs::write(&server.config, &server.text)?;
        assert!(server.reload()?);
        let observed = super::tls_resumption::Observed::new();
        let c = super::tls_resumption::client(
            &fs::read(server.scratch.path().join("tls.pem"))?,
            version,
            observed,
        )
        .map_err(std::io::Error::other)?;
        let packet =
            || super::tls_resumption::request(server.address, c.clone(), "one.test", "one.test");
        packet().await.map_err(std::io::Error::other)?;
        assert_eq!(
            packet().await.map_err(std::io::Error::other)?.0,
            rustls::HandshakeKind::Resumed
        );
        fs::write(
            &server.config,
            server.text.replacen(
                "    tls {\n",
                "    tls {\n        http_protocols http1\n",
                1,
            ),
        )?;
        assert!(server.reload()?);
        assert_ne!(
            packet().await.map_err(std::io::Error::other)?.0,
            rustls::HandshakeKind::Resumed
        );
        assert_eq!(
            packet().await.map_err(std::io::Error::other)?.0,
            rustls::HandshakeKind::Resumed
        );
        assert!(
            connect(&server, client(&server, version, &[b"h2"])?, "one.test")
                .await
                .is_err()
        );
        fs::write(
            &server.config,
            server
                .text
                .replacen("    tls {\n", "    tls {\n        http_protocols h2c\n", 1),
        )?;
        // The CLI refuses an invalid on-disk schema before contacting the
        // daemon. Address the owned private socket to test daemon rollback too.
        let mut control =
            std::os::unix::net::UnixStream::connect(server.scratch.path().join("control.sock"))?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        control.write_all(b"reload\n")?;
        let mut response = String::new();
        control.take(65536).read_to_string(&mut response)?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response)?["reloaded"],
            false
        );
        assert_eq!(
            packet().await.map_err(std::io::Error::other)?.0,
            rustls::HandshakeKind::Resumed
        );
        assert!(
            connect(&server, client(&server, version, &[b"h2"])?, "one.test")
                .await
                .is_err()
        );
    }
    fs::write(&server.config, &server.text)?;
    Ok(())
}

#[tokio::test]
async fn protocol_selection_keeps_missing_unknown_and_wrong_listener_sni_closed() -> Result {
    let server = Server::new(true, "")?;
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let mut c = client(&server, version, &[b"http/1.1"])?;
        c.enable_sni = false;
        assert!(connect(&server, c, "one.test").await.is_err());
        assert!(
            connect(&server, client(&server, version, &[b"h2"])?, "unknown.test")
                .await
                .is_err()
        );
    }
    let isolated = Server::configured(true, "", "127.0.0.1:0", true, |text| {
        enable_plaintext_https(text)
            .replace(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    listeners test",
            )
            .replace(
                "site \"two.test\" {",
                "site \"two.test\" {\n    listeners plaintext",
            )
    })?;
    assert!(
        connect(
            &isolated,
            client(&isolated, &rustls::version::TLS13, &[b"h2"])?,
            "two.test"
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn staged_tls_handshake_uses_one_absolute_deadline_and_releases_admission() -> Result {
    let server = Server::new(true, "    handshake_timeout_seconds 1")?;
    for complete_hello in [false, true] {
        let mut c = rustls::ClientConnection::new(
            Arc::new(client(&server, &rustls::version::TLS13, &[b"http/1.1"])?),
            ServerName::try_from("one.test")?,
        )?;
        let mut hello = Vec::new();
        c.write_tls(&mut hello)?;
        assert!(hello.len() > 100);
        let mut socket = tokio::net::TcpStream::connect(server.address).await?;
        socket.write_all(&hello[..1]).await?;
        tokio::time::sleep(Duration::from_millis(700)).await;
        socket
            .write_all(if complete_hello {
                &hello[1..]
            } else {
                &hello[1..2]
            })
            .await?;
        let mut bytes = Vec::new();
        // Complete ClientHello triggers ServerHello but no client Finished is
        // sent. Neither phase gets a fresh one-second timer after the delay.
        let result = tokio::time::timeout(
            Duration::from_millis(700),
            socket.take(65536).read_to_end(&mut bytes),
        )
        .await?;
        if let Err(e) = result {
            assert!(matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ));
        }
        assert_eq!(!bytes.is_empty(), complete_hello);
    }
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["handshakes_active"], 0);
    assert_eq!(state["connections"], 0);
    Ok(())
}
