use super::tls_resumption::Observed;
use super::*;
use rustls::HandshakeKind;

fn client(
    cert: &[u8],
    version: &'static rustls::SupportedProtocolVersion,
    store: std::sync::Arc<Observed>,
) -> std::io::Result<std::sync::Arc<rustls::ClientConfig>> {
    super::tls_resumption::client(cert, version, store).map_err(std::io::Error::other)
}

async fn request(
    address: SocketAddr,
    client: std::sync::Arc<rustls::ClientConfig>,
    name: &'static str,
    authority: &str,
) -> std::io::Result<(HandshakeKind, String)> {
    super::tls_resumption::request(address, client, name, authority)
        .await
        .map_err(std::io::Error::other)
}

#[tokio::test]
async fn tls_sessions_resume_expire_and_do_not_cross_reload_or_failed_candidates() -> Result {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let server = Server::new(
            true,
            "    tls_sessions {\n        entries 16\n        bytes 65536\n        lifetime_seconds 3\n    }",
        )?;
        let store = Observed::new();
        let c = client(
            &fs::read(server.scratch.path().join("tls.pem"))?,
            version,
            store.clone(),
        )?;
        let (kind, body) = request(server.address, c.clone(), "one.test", "one.test").await?;
        assert_ne!(kind, HandshakeKind::Resumed);
        status(&body, 200);
        let (kind, body) = request(server.address, c.clone(), "one.test", "alias.test").await?;
        assert_eq!(kind, HandshakeKind::Resumed);
        status(&body, 200);
        let before = zubioctl::control(&server.config, false)?;
        let offers = store.offers();
        tokio::time::sleep(Duration::from_millis(3200)).await;
        let (kind, body) = request(server.address, c.clone(), "one.test", "one.test").await?;
        assert_ne!(kind, HandshakeKind::Resumed);
        status(&body, 200);
        assert!(store.offers() > offers);
        let after = zubioctl::control(&server.config, false)?;
        assert!(
            after["tls_sessions"]["misses"].as_u64() > before["tls_sessions"]["misses"].as_u64()
        );
        assert!(server.reload()?);
        let (kind, body) = request(server.address, c.clone(), "one.test", "one.test").await?;
        assert_ne!(kind, HandshakeKind::Resumed);
        status(&body, 200);
        let (kind, _) = request(server.address, c.clone(), "one.test", "one.test").await?;
        assert_eq!(kind, HandshakeKind::Resumed);
        fs::write(
            &server.config,
            server
                .text
                .replace("lifetime_seconds 3", "lifetime_seconds 4"),
        )?;
        assert!(!server.reload()?);
        let (kind, _) = request(server.address, c.clone(), "one.test", "one.test").await?;
        assert_eq!(kind, HandshakeKind::Resumed);
        fs::write(&server.config, &server.text)?;
        let (kind, body) = request(server.address, c, "one.test", "two.test").await?;
        assert_eq!(kind, HandshakeKind::Resumed);
        status(&body, 421);
        let state = zubioctl::control(&server.config, false)?;
        assert!(
            state["tls_sessions"]["entries"]
                .as_u64()
                .is_some_and(|n| n <= 16)
        );
        assert!(
            state["tls_sessions"]["charged_bytes"]
                .as_u64()
                .is_some_and(|n| n <= 65536)
        );
    }
    Ok(())
}

#[tokio::test]
async fn tls_session_disable_emits_no_tickets_and_never_resumes() -> Result {
    let server = Server::new(
        true,
        "    tls_sessions {\n        entries 0\n        bytes 0\n    }",
    )?;
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let store = Observed::new();
        let c = client(
            &fs::read(server.scratch.path().join("tls.pem"))?,
            version,
            store.clone(),
        )?;
        for _ in 0..3 {
            let (kind, body) = request(server.address, c.clone(), "one.test", "one.test").await?;
            assert_ne!(kind, HandshakeKind::Resumed);
            status(&body, 200);
        }
        assert_eq!(store.tickets.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
    let state = zubioctl::control(&server.config, false)?;
    assert_eq!(state["tls_sessions"]["entries"], 0);
    assert_eq!(state["tls_sessions"]["charged_bytes"], 0);
    Ok(())
}

#[tokio::test]
async fn tls_session_namespaces_are_distinct_for_different_listener_cohorts() -> Result {
    let server = Server::configured(true, "", "127.0.0.1:0", true, |text| {
        enable_plaintext_https(text)
            .replace(
                "site \"one.test\" \"alias.test\" {",
                "site \"one.test\" \"alias.test\" {\n    listeners test",
            )
            .replace(
                "site \"two.test\" {",
                "site \"one.test\" \"two.test\" {\n    listeners plaintext",
            )
    })?;
    let second = server.plaintext_address.ok_or("missing second listener")?;
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let store = Observed::new();
        let c = client(
            &fs::read(server.scratch.path().join("tls.pem"))?,
            version,
            store.clone(),
        )?;
        assert_ne!(
            request(server.address, c.clone(), "one.test", "one.test")
                .await?
                .0,
            HandshakeKind::Resumed
        );
        assert_eq!(
            request(server.address, c.clone(), "one.test", "one.test")
                .await?
                .0,
            HandshakeKind::Resumed
        );
        let before = store.offers();
        assert_ne!(
            request(second, c.clone(), "one.test", "one.test").await?.0,
            HandshakeKind::Resumed
        );
        assert!(store.offers() > before);
        assert_eq!(
            request(second, c, "one.test", "one.test").await?.0,
            HandshakeKind::Resumed
        );
    }
    Ok(())
}
