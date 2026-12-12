use super::*;

pub(super) const CIPHERS: &str = "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:!DSS";
pub(super) fn settings(versions: &str, order: &str) -> String {
    format!("SSLProtocol {versions}\nSSLCipherSuite {CIPHERS}\nSSLHonorCipherOrder {order}\n")
}

fn source(cert: &Path, key: &Path, extra: &str) -> String {
    apache(&format!(
        "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n{extra}"
    ))
}
fn contract(src: &Report, s: &common::Scratch) -> String {
    deployment(src, s.path(), &[(scopes(src)[0], "https://public.test")])
        + "tls_security_policy='zubio_modern_tls_v1'\n"
}

#[test]
fn modern_tls_contract_keeps_one_observed_inert_cipher_typo_out_of_native_crypto() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let base = settings("-all +TLSv1.2 +TLSv1.3", "on");
    let compile = |ciphers: &str| -> Result<migration::Compilation> {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, &base.replace(CIPHERS, ciphers)),
        )?;
        let p = contract(&src, &s);
        Ok(migration::compile(src, p.as_bytes()))
    };
    let good = compile(CIPHERS)?;
    let typo = compile(&format!("{CIPHERS}:DHE-RSA-AES128-GCM-SHA384"))?;
    assert!(good.report.compatible && typo.report.compatible);
    let a: serde_json::Value = crate::parse_candidate(good.candidate().ok_or("candidate")?)?;
    let b: serde_json::Value = crate::parse_candidate(typo.candidate().ok_or("candidate")?)?;
    assert_eq!(
        a["sites"][0]["tls"]["crypto"],
        b["sites"][0]["tls"]["crypto"]
    );
    assert!(
        !typo
            .candidate()
            .ok_or("candidate")?
            .contains("DHE-RSA-AES128-GCM-SHA384")
    );
    for expr in [
        "DHE-RSA-AES128-GCM-SHA384".to_owned(),
        format!("{CIPHERS}:UNKNOWN-CIPHER"),
        format!("{CIPHERS}:DHE-RSA-AES256-GCM-SHA256"),
    ] {
        assert!(!compile(&expr)?.report.compatible, "{expr}");
    }
    Ok(())
}

#[test]
fn modern_tls_contract_is_explicit_preserves_order_and_binds_original_rules() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    for (versions, native, count) in [
        ("all -SSLv2 -SSLv3", "tls12_tls13", 9),
        ("-all +TLSv1.2", "tls12", 6),
        ("-all +TLSv1.3", "tls13", 3),
        ("TLSv1.2 TLSv1.3", "tls13", 3),
        ("TLSv1.3 TLSv1.2", "tls12", 6),
        ("all TLSv1.3", "tls13", 3),
        ("TLSv1.2 all", "tls12_tls13", 9),
        ("all -all +TLSv1.3", "tls13", 3),
        ("TLSv1.2 +TLSv1.3", "tls12_tls13", 9),
    ] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, &settings(versions, "on")),
        )?;
        let p = contract(&src, &s);
        let old = p.replace("tls_security_policy='zubio_modern_tls_v1'\n", "");
        assert!(
            migration::compile(src.clone(), old.as_bytes())
                .candidate()
                .is_none()
        );
        let c = migration::compile(src.clone(), p.as_bytes());
        assert!(c.report.compatible, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        let crypto = &v["sites"][0]["tls"]["crypto"];
        assert_eq!(crypto["versions"].as_str(), Some(native));
        assert_eq!(crypto["prefer_server_ciphers"].as_bool(), Some(true));
        let suites = crypto["cipher_suites"].as_array().ok_or("suites")?;
        assert_eq!(suites.len(), count);
        if native != "tls13" {
            assert_eq!(
                suites[if native == "tls12" { 0 } else { 3 }].as_str(),
                Some("ecdhe_ecdsa_chacha20_poly1305_sha256")
            );
        }
        for r in src.rules.iter().filter(|r| {
            matches!(
                r.directive.to_ascii_lowercase().as_str(),
                "sslprotocol" | "sslciphersuite" | "sslhonorcipherorder"
            )
        }) {
            let row = c
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("rule")?;
            assert_eq!(row.mapped_scopes, [scopes(&src)[0]]);
            assert!(row.inactive_scopes.is_empty() && row.generated.len() == 1);
            assert!(row.generated[0].starts_with("sites[0].tls.crypto."));
        }
        assert_eq!(c.report.source.source_sha256, src.source_sha256);
    }
    Ok(())
}

#[test]
fn modern_tls_contract_preserves_global_vhost_replacement_and_client_preference() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let text =
        settings("-all +TLSv1.2", "on") + &source(&cert, &key, &settings("-all +TLSv1.3", "off"));
    let src = inspect(&s, SourceKind::Apache, &text)?;
    let p = contract(&src, &s);
    let c = migration::compile(src, p.as_bytes());
    assert!(c.report.compatible, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["tls"]["crypto"]["versions"].as_str(),
        Some("tls13")
    );
    assert_eq!(
        v["sites"][0]["tls"]["crypto"]["prefer_server_ciphers"].as_bool(),
        Some(false)
    );
    Ok(())
}

#[test]
fn modern_tls_contract_rejects_ambiguous_scopes_expressions_defaults_and_legacy_only_sets() -> Result
{
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    let good = settings("all -SSLv2 -SSLv3", "on");
    for bad in [
        good.replace(CIPHERS, "PROFILE=SYSTEM"),
        good.replace(CIPHERS, "DEFAULT"),
        good.replace(CIPHERS, "AES128-SHA"),
        good.replace(CIPHERS, "ECDHE-ECDSA-AES128-GCM-SHA256:UNKNOWN"),
        good.replace(
            CIPHERS,
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256",
        ),
        good.replace(CIPHERS, "TLS_AES_128_GCM_SHA256"),
        good.replace("all -SSLv2 -SSLv3", "TLSv1"),
        good.replace("all -SSLv2 -SSLv3", "all -TLSv1.2 -TLSv1.3"),
        good.replace("all -SSLv2 -SSLv3", "all -SSLv3 -SSLv3"),
        good.replace("SSLHonorCipherOrder on", "SSLHonorCipherOrder unknown"),
        good.replace("SSLHonorCipherOrder on", ""),
        good.clone() + "SSLHonorCipherOrder off\n",
        format!("<Location /admin>\n{good}</Location>"),
        format!("<IfModule ssl_module>\n{good}</IfModule>"),
        good.replace("SSLCipherSuite ", "SSLCipherSuite TLSv1.3 "),
    ] {
        let src = inspect(&s, SourceKind::Apache, &source(&cert, &key, &bad))?;
        let p = contract(&src, &s);
        let c = migration::compile(src, p.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| matches!(i.code, "E_TLS_SECURITY_SCOPE" | "E_TLS_SECURITY_DUPLICATE")),
            "{:?}",
            c.report.issues
        );
    }
    Ok(())
}

#[test]
fn modern_tls_contract_cannot_waive_other_tls_or_path_policy_and_rejects_wrong_modes() -> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    for extra in [
        "SSLVerifyClient require",
        "SSLInsecureRenegotiation on",
        "AllowEncodedSlashes NoDecode",
        "SSLOpenSSLConfCmd Curves P-256",
        "UnqualifiedSecurity on",
    ] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, &(settings("all -SSLv2 -SSLv3", "on") + extra)),
        )?;
        let p = contract(&src, &s);
        assert!(migration::compile(src, p.as_bytes()).candidate().is_none());
    }
    let src = inspect(
        &s,
        SourceKind::Apache,
        &source(&cert, &key, &settings("all -SSLv2 -SSLv3", "on")),
    )?;
    let p = contract(&src, &s).replace("zubio_modern_tls_v1", "unknown");
    let c = migration::compile(src.clone(), p.as_bytes());
    assert!(c.candidate().is_none());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_TLS_SECURITY_CONTRACT")
    );
    let p = fallback_deployment(
        &src,
        s.path(),
        scopes(&src)[0],
        "transport='tcp'\naddress='127.0.0.1:5881'",
    )
    .replace("http://public.test", "https://public.test")
        + "tls_security_policy='zubio_modern_tls_v1'\n";
    // Append before the fallback table, where it belongs to the selection.
    let p = p
        .replace("tls_security_policy='zubio_modern_tls_v1'\n", "")
        .replace(
            "[sites.fallback]",
            "tls_security_policy='zubio_modern_tls_v1'\n[sites.fallback]",
        );
    let c = migration::compile(src, p.as_bytes());
    assert!(c.candidate().is_none());
    assert!(c.report.issues.iter().any(|i| i.code == "E_SITE_SELECTION"));
    let src = inspect(&s, SourceKind::Apache, &apache(""))?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
        + "tls_security_policy='zubio_modern_tls_v1'\n";
    let c = migration::compile(src, p.as_bytes());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_TLS_SECURITY_CONTRACT")
    );
    Ok(())
}

#[test]
fn tls13_default_replacement_is_explicit_and_cannot_discard_configured_crypto_or_enable_tls12()
-> Result {
    let s = common::Scratch::new()?;
    let (cert, key) = http_protocol_migration::certificate(&s)?;
    for versions in ["TLSv1.3", "TLSv1.2 TLSv1.3", "-all +TLSv1.3"] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &source(&cert, &key, &format!("SSLProtocol {versions}\n")),
        )?;
        let p = contract(&src, &s).replace("zubio_modern_tls_v1", "zubio_tls13_defaults_v1");
        let c = migration::compile(src, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(
            v["sites"][0]["tls"]["crypto"]["versions"].as_str(),
            Some("tls13")
        );
        assert_eq!(
            v["sites"][0]["tls"]["crypto"]["cipher_suites"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );
        assert!(
            c.report
                .policy_differences
                .iter()
                .any(|d| d.contains("unspecified source cipher/order"))
        );
    }
    for extra in [
        "",
        "SSLProtocol TLSv1.2",
        "SSLProtocol TLSv1.3 TLSv1.2",
        "SSLProtocol all",
        "SSLProtocol TLSv1.3\nSSLHonorCipherOrder off",
        "SSLProtocol TLSv1.3\nSSLCipherSuite PROFILE=SYSTEM",
        "SSLProtocol TLSv1.3\nSSLVerifyClient require",
        "SSLProtocol TLSv1.3\nSSLOpenSSLConfCmd Groups X25519",
    ] {
        let src = inspect(&s, SourceKind::Apache, &source(&cert, &key, extra))?;
        let p = contract(&src, &s).replace("zubio_modern_tls_v1", "zubio_tls13_defaults_v1");
        assert!(
            !migration::compile(src, p.as_bytes()).report.candidate_ready,
            "accepted {extra}"
        );
    }
    Ok(())
}
