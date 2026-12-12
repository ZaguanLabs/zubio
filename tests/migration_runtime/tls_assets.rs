use super::*;

pub(super) fn mapping(
    source_cert: &Path,
    source_key: &Path,
    source_chain: Option<&Path>,
    cert: &Path,
    key: &Path,
    chain: Option<&Path>,
) -> String {
    let mut text = format!(
        "[sites.tls]\nasset_policy='zubio_tls_assets_v1'\nsource_certificate={source_cert:?}\nsource_key={source_key:?}\ncertificate={cert:?}\nkey={key:?}\n"
    );
    if let Some(p) = source_chain {
        text.push_str(&format!("source_chain_certificate={p:?}\n"));
    }
    if let Some(p) = chain {
        text.push_str(&format!("chain_certificate={p:?}\n"));
    }
    text
}

fn source(cert: &Path, key: &Path, chain: Option<&Path>) -> String {
    apache(&format!(
        "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{}",
        chain.map_or_else(String::new, |p| format!("SSLCertificateChainFile {p:?}\n"))
    ))
}

#[test]
fn tls_asset_mapping_relocates_exact_source_pairs_and_chains_without_reading_them() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let chain = s.path().join("target-chain.pem");
    fs::copy(&cert, &chain)?;
    let source_cert = s.path().join("absent-source.pem");
    let source_key = s.path().join("absent-source.key");
    let source_chain = s.path().join("absent-source-chain.pem");
    for with_chain in [false, true] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(
                &source_cert,
                &source_key,
                with_chain.then_some(&*source_chain),
            ),
        )?;
        let profile = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")]);
        let old = migration::compile(src.clone(), profile.as_bytes());
        assert!(!old.report.candidate_ready);
        assert!(
            old.report
                .native_diagnostics
                .iter()
                .any(|d| d.code == "E_TLS")
        );
        let profile = profile
            + &mapping(
                &source_cert,
                &source_key,
                with_chain.then_some(&*source_chain),
                &cert,
                &key,
                with_chain.then_some(&*chain),
            );
        let c = migration::compile(src.clone(), profile.as_bytes());
        assert!(
            c.report.compatible,
            "{:?} {:?}",
            c.report.issues, c.report.native_diagnostics
        );
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(v["sites"][0]["tls"]["certificate"].as_str(), cert.to_str());
        assert_eq!(v["sites"][0]["tls"]["key"].as_str(), key.to_str());
        assert_eq!(
            v["sites"][0]["tls"]
                .get("chain_certificate")
                .and_then(serde_json::Value::as_str),
            with_chain.then(|| chain.to_str()).flatten()
        );
        assert_eq!(c.report.source.source_sha256, src.source_sha256);
        assert!(c.report.candidate_sha256.is_some());
        for r in src.rules.iter().filter(|r| {
            r.directive
                .to_ascii_lowercase()
                .starts_with("sslcertificate")
        }) {
            let row = c
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("provenance")?;
            assert!(!row.generated.is_empty());
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
        }
        assert!(!source_cert.exists() && !source_key.exists() && !source_chain.exists());
    }
    Ok(())
}

#[test]
fn tls_asset_mapping_requires_exact_effective_source_paths_and_chain_presence() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let chain = s.path().join("chain.pem");
    fs::copy(&cert, &chain)?;
    for has_chain in [false, true] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, has_chain.then_some(&*chain)),
        )?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")]);
        let correct = mapping(
            &cert,
            &key,
            has_chain.then_some(&*chain),
            &cert,
            &key,
            has_chain.then_some(&*chain),
        );
        for changed in [
            correct.replace(
                &format!("source_certificate={cert:?}"),
                "source_certificate='/wrong.pem'",
            ),
            correct.replace(&format!("source_key={key:?}"), "source_key='/wrong.key'"),
            mapping(
                &cert,
                &key,
                (!has_chain).then_some(&*chain),
                &cert,
                &key,
                (!has_chain).then_some(&*chain),
            ),
            mapping(
                &cert,
                &key,
                has_chain.then_some(&*chain),
                &cert,
                &key,
                (!has_chain).then_some(&*chain),
            ),
        ] {
            let c = migration::compile(src.clone(), (p.clone() + &changed).as_bytes());
            assert!(!c.report.candidate_ready && c.candidate().is_none());
            assert!(
                c.report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_TLS_ASSET_SOURCE"),
                "{:?}",
                c.report.issues
            );
        }
    }
    Ok(())
}

#[test]
fn tls_asset_mapping_rejects_unknown_contracts_unsafe_paths_and_colliding_roles() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let src = inspect(&s, SourceKind::Apache, &source(&cert, &key, None))?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")]);
    let good = mapping(&cert, &key, None, &cert, &key, None);
    for (changed, code) in [
        (
            good.replace("zubio_tls_assets_v1", "unknown"),
            "E_TLS_ASSET_CONTRACT",
        ),
        (
            mapping(&cert, &key, None, Path::new("relative.pem"), &key, None),
            "E_TLS_ASSET_PATH",
        ),
        (
            mapping(&cert, &key, None, Path::new("/tmp/../cert.pem"), &key, None),
            "E_TLS_ASSET_PATH",
        ),
        (
            mapping(&cert, &key, None, Path::new("/tmp//cert.pem"), &key, None),
            "E_TLS_ASSET_PATH",
        ),
        (
            mapping(&cert, &key, None, Path::new("/tmp/./cert.pem"), &key, None),
            "E_TLS_ASSET_PATH",
        ),
        (
            mapping(&cert, &key, None, Path::new("/tmp/cert\n.pem"), &key, None),
            "E_TLS_ASSET_PATH",
        ),
        (
            mapping(&cert, &key, None, &cert, &cert, None),
            "E_TLS_ASSET_PATH",
        ),
    ] {
        let c = migration::compile(src.clone(), (p.clone() + &changed).as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report.issues.iter().any(|i| i.code == code),
            "{:?}",
            c.report.issues
        );
    }
    let fallback = fallback_deployment(
        &src,
        s.path(),
        scopes(&src)[0],
        "transport='tcp'\naddress='127.0.0.1:5881'",
    )
    .replace("http://public.test", "https://public.test")
        + &good;
    let c = migration::compile(src, fallback.as_bytes());
    assert!(c.candidate().is_none());
    assert!(c.report.issues.iter().any(|i| i.code == "E_SITE_SELECTION"));
    Ok(())
}

#[test]
fn tls_asset_mapping_cannot_waive_native_key_validation_or_source_security_policy() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let other = common::Scratch::new()?;
    let (_, mismatched_key) = http_protocol_migration::certificate(&other)?;
    let invalid = s.write("invalid.key", "not a private key\n")?;
    for target_key in [
        Path::new(&invalid),
        Path::new("/missing-zubio-fixture.key"),
        &mismatched_key,
        &cert,
    ] {
        let src = inspect(&s, SourceKind::Apache, &source(&cert, &key, None))?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")])
            + &mapping(&cert, &key, None, &cert, target_key, None);
        let c = migration::compile(src, p.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| matches!(i.code, "E_NATIVE_PREFLIGHT" | "E_TLS_ASSET_PATH"))
        );
    }
    for extra in [
        "SSLVerifyClient require",
        "SSLCertificateFile /competing.pem",
        "SSLProtocol TLSv1",
        "UnqualifiedTLSDirective on",
    ] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, None)
                .replace("</VirtualHost>", &format!("{extra}\n</VirtualHost>")),
        )?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")])
            + &mapping(&cert, &key, None, &cert, &key, None);
        assert!(migration::compile(src, p.as_bytes()).candidate().is_none());
    }
    Ok(())
}

#[test]
fn tls_asset_mapping_binds_vhost_overrides_instead_of_overridden_global_assets() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let global_cert = Path::new("/unused-global.pem");
    let global_key = Path::new("/unused-global.key");
    let text =
        format!("SSLCertificateFile {global_cert:?}\nSSLCertificateKeyFile {global_key:?}\n")
            + &source(&cert, &key, None);
    let src = inspect(&s, SourceKind::Apache, &text)?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "https://public.test")]);
    let good = p.clone() + &mapping(&cert, &key, None, &cert, &key, None);
    let c = migration::compile(src.clone(), good.as_bytes());
    assert!(c.report.compatible, "{:?}", c.report.issues);
    let wrong = p + &mapping(global_cert, global_key, None, &cert, &key, None);
    let c = migration::compile(src, wrong.as_bytes());
    assert!(c.candidate().is_none());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_TLS_ASSET_SOURCE")
    );
    Ok(())
}

#[test]
fn tls_asset_mapping_is_not_a_plaintext_or_nginx_transport_upgrade() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let map = mapping(&cert, &key, None, &cert, &key, None);
    for (kind, text) in [
        (SourceKind::Apache, apache("")),
        (SourceKind::Nginx, "http { server { listen 127.0.0.1:18080; server_name public.test; location / { proxy_pass http://127.0.0.1:5880; proxy_http_version 1.1; proxy_set_header Host $proxy_host; proxy_set_header Connection close; } } }".into()),
    ] {
        let src = inspect(&s, kind, &text)?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")]) + &map;
        let c = migration::compile(src, p.as_bytes());
        assert!(c.candidate().is_none());
        assert!(c.report.issues.iter().any(|i| i.code == "E_TLS_ASSET_CONTRACT"), "{:?}", c.report.issues);
    }
    Ok(())
}
