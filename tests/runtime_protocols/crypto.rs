use super::*;
use rustls::{
    CipherSuite,
    crypto::ring::cipher_suite::*,
    pki_types::{CertificateDer, pem::PemObject},
};

fn policies(text: String, first: &str, second: &str) -> String {
    let mut parts = text.split("    tls {\n");
    let mut result = parts.next().unwrap_or_default().to_owned();
    for (index, part) in parts.enumerate() {
        let p = if index == 0 { first } else { second };
        result.push_str("    tls {\n        crypto {\n");
        result.push_str(p);
        result.push_str("\n        }\n");
        result.push_str(part);
    }
    result
}

fn ordered_client(
    server: &Server,
    suites: Vec<rustls::SupportedCipherSuite>,
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        server.scratch.path().join("tls.pem"),
    )?)?)?;
    let mut provider = zubio::config::ring_provider();
    provider.cipher_suites = suites;
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(c)
}

#[tokio::test]
async fn tls_crypto_versions_are_selected_by_sni_before_negotiation() -> Result {
    let server = Server::configured(true, "", "127.0.0.1:0", false, |t| {
        policies(t, "versions tls13", "versions tls12")
    })?;
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (sni, allowed, code) in [
            ("one.test", version == &rustls::version::TLS13, 200),
            ("alias.test", version == &rustls::version::TLS13, 200),
            ("two.test", version == &rustls::version::TLS12, 308),
        ] {
            let result = connect(
                &server,
                client(&server, version, &[b"h2", b"http/1.1"])?,
                sni,
            )
            .await;
            if !allowed {
                assert!(result.is_err());
                continue;
            }
            let tls = result?;
            assert_eq!(tls.get_ref().1.protocol_version(), Some(version.version));
            request(tls, sni, code).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn tls_crypto_preserves_cipher_allowlists_and_per_site_server_preference() -> Result {
    let base = "versions tls12\ncipher_suites ecdhe_ecdsa_chacha20_poly1305_sha256 ecdhe_ecdsa_aes128_gcm_sha256";
    let server = Server::configured(true, "", "127.0.0.1:0", false, |t| {
        policies(t, &(base.to_owned() + "\nprefer_server_ciphers true"), base)
    })?;
    for suites in [
        vec![
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        vec![
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ],
    ] {
        let first = suites[0].suite();
        for (sni, expected, code) in [
            (
                "one.test",
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                200,
            ),
            ("two.test", first, 308),
        ] {
            let tls = connect(&server, ordered_client(&server, suites.clone())?, sni).await?;
            assert_eq!(
                tls.get_ref()
                    .1
                    .negotiated_cipher_suite()
                    .ok_or("cipher")?
                    .suite(),
                expected
            );
            request(tls, sni, code).await?;
        }
    }
    for sni in ["one.test", "two.test"] {
        assert!(
            connect(
                &server,
                ordered_client(&server, vec![TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384])?,
                sni
            )
            .await
            .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn tls_crypto_reload_rejects_old_version_resumption_and_invalid_policy_transactionally()
-> Result {
    let server = Server::configured(true, "", "127.0.0.1:0", false, |t| {
        policies(t, "versions tls13", "versions tls12")
    })?;
    let store = super::super::tls_resumption::Observed::new();
    let c = super::super::tls_resumption::client(
        &fs::read(server.scratch.path().join("tls.pem"))?,
        &rustls::version::TLS13,
        store.clone(),
    )
    .map_err(std::io::Error::other)?;
    let run = || async {
        super::super::tls_resumption::request(server.address, c.clone(), "one.test", "one.test")
            .await
            .map_err(std::io::Error::other)
    };
    assert_ne!(run().await?.0, rustls::HandshakeKind::Resumed);
    assert_eq!(run().await?.0, rustls::HandshakeKind::Resumed);
    let original = server.text.clone();
    fs::write(
        &server.config,
        original.replace("versions tls13", "versions tls12"),
    )?;
    assert!(server.reload()?);
    assert!(run().await.is_err());
    let before = zubioctl::control(&server.config, false)?;
    fs::write(
        &server.config,
        original.replace("versions tls13", "versions tls11"),
    )?;
    // A valid client-side config can still reach the private socket while the
    // daemon's actual candidate file is invalid. Exercise its reload boundary.
    let control_config = server.scratch.write("valid-control.conf", &original)?;
    assert_eq!(zubioctl::control(&control_config, true)?["reloaded"], false);
    fs::write(
        &server.config,
        original.replace("versions tls13", "versions tls12"),
    )?;
    let after = zubioctl::control(&server.config, false)?;
    assert!(before["generation"].as_u64().is_some());
    assert_eq!(before["generation"], after["generation"]);
    let tls = connect(
        &server,
        client(&server, &rustls::version::TLS12, &[b"http/1.1"])?,
        "one.test",
    )
    .await?;
    request(tls, "one.test", 200).await?;
    fs::write(&server.config, original)?;
    assert!(server.reload()?);
    assert_ne!(run().await?.0, rustls::HandshakeKind::Resumed);
    assert!(store.offers() > 0);
    Ok(())
}
