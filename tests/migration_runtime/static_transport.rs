use super::*;
pub(super) const TRANSPORT: &str = "AllowEncodedSlashes NoDecode\nSSLProxyEngine On\nSSLProxyVerify none\nSSLProxyCheckPeerCN off\nSSLProxyCheckPeerName off\n";
pub(super) fn source(s: &common::Scratch) -> Result<String> {
    Ok(crate::static_unparsed_ssi_migration::source(s)?
        .replace("</VirtualHost>", &format!("{TRANSPORT}</VirtualHost>")))
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    crate::static_unparsed_ssi_migration::profile(r, s)
        + "encoded_slash_policy='zubio_static_encoded_slash_reject_v1'\nupstream_tls_policy='zubio_unused_static_upstream_tls_v1'\n"
}
#[test]
fn static_transport_separator_rejection_and_unused_tls_are_explicit_source_bound_policies() -> Result
{
    let s = common::Scratch::new()?;
    let text = source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["preserve_encoded_slashes"].as_bool(),
        Some(false)
    );
    assert!(v.get("upstreams").is_none());
    for row in &c.report.rules {
        let n = r.rules[row.rule - 1].directive.as_str();
        if n == "AllowEncodedSlashes" {
            assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
            assert_eq!(row.generated, ["sites[0].preserve_encoded_slashes"]);
            assert!(row.inactive_scopes.is_empty());
        } else if n.starts_with("SSLProxy") {
            assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
            assert!(row.generated.is_empty());
            assert_eq!(
                row.inactive_reason,
                Some("qualified_apache_static_tree_has_no_upstream_tls_handler")
            );
        }
    }
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for field in [
        "encoded_slash_policy='zubio_static_encoded_slash_reject_v1'\n",
        "upstream_tls_policy='zubio_unused_static_upstream_tls_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), p.replace(field, "").as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn static_transport_separator_policy_rejects_on_duplicates_narrower_scopes_and_unsafe_trees()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for text in [
        base.replace("AllowEncodedSlashes NoDecode", "AllowEncodedSlashes On"),
        base.replace(
            "AllowEncodedSlashes NoDecode",
            "AllowEncodedSlashes Unknown",
        ),
        base.replace(
            "AllowEncodedSlashes NoDecode",
            "AllowEncodedSlashes NoDecode\nAllowEncodedSlashes Off",
        ),
        base.replace(
            "AllowEncodedSlashes NoDecode",
            "<Location />\nAllowEncodedSlashes NoDecode\n</Location>",
        ),
        base.replace("Options None", "Options Indexes"),
        base.replace("Options None", "Options ExecCGI"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "AllowEncodedSlashes")
                .all(|row| row.mapped_scopes.is_empty())
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    for p in [
        profile(&r, &s).replace("zubio_static_encoded_slash_reject_v1", "unknown"),
        profile(&r, &s).replace("directory_policy='zubio_directory_tree_nofollow_v2'\n", ""),
    ] {
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn static_transport_tls_inactivity_rejects_unknown_consumers_extra_tls_fields_and_mixed_handlers()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for extra in [
        "SSLProxyVerify require",
        "SSLProxyCACertificateFile /unqualified/ca.pem",
        "SSLProxyCheckPeerName on",
        "LuaHookFixups /unknown/hook.lua hook",
        "SetHandler application/x-custom",
        "ProxyPass / https://127.0.0.1:5880/",
        "Alias /other /unqualified",
    ] {
        let text = base.replace("</VirtualHost>", &format!("{extra}\n</VirtualHost>"));
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{extra}");
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive.starts_with("SSLProxy"))
                .all(|row| row.inactive_scopes.is_empty()),
            "{extra}"
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("zubio_unused_static_upstream_tls_v1", "unknown")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
#[test]
fn static_transport_shared_declarations_remain_gated_for_other_owners() -> Result {
    let s = common::Scratch::new()?;
    let local = source(&s)?.replace(TRANSPORT, "");
    let start = local.find("<VirtualHost").ok_or("vhost")?;
    let other = local[start..]
        .replace("public.test", "other.test")
        .replace("alias.test", "other-alias.test");
    let text = TRANSPORT.to_owned() + &local + &other;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    let p = profile(&r, &s)
        + &format!(
            "\n[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n[sites.files]\nroot={:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_nofollow_v2'\n",
            ids[1],
            s.path().join("public")
        );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready && !c.report.compatible,
        "{:?}",
        c.report.issues
    );
    for row in c.report.rules.iter().filter(|row| {
        r.rules[row.rule - 1].directive == "AllowEncodedSlashes"
            || r.rules[row.rule - 1].directive.starts_with("SSLProxy")
    }) {
        assert!(!row.mapped_scopes.contains(&ids[1]) && !row.inactive_scopes.contains(&ids[1]));
    }
    Ok(())
}
#[test]
fn static_transport_preserves_separate_frontend_crypto_and_basic_auth_qualification() -> Result {
    let s = common::Scratch::new()?;
    let private = common::Scratch::new()?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&s, &launch)?;
    drop(launch);
    let text=source(&s)?.replace("</VirtualHost>","SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256\nSSLHonorCipherOrder On\n</VirtualHost>");
    let (text, mapping) =
        crate::static_url_local_migration::basic(&s, &private, text, &cert, &key)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s).replace("http://public.test", "https://public.test");
    let old = migration::compile(r.clone(), (p.clone() + &mapping).as_bytes());
    assert!(!old.report.candidate_ready);
    let p = p.replace(
        "[sites.files]",
        "tls_security_policy='zubio_modern_tls_v1'\n[sites.files]",
    ) + &mapping;
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert!(v["sites"][0]["basic_auth"].is_object() && v["sites"][0]["tls"]["crypto"].is_object());
    Ok(())
}

fn body_budget(profile: String, default: u64) -> String {
    profile
        .replacen(
            "frontend_policy",
            &format!("default_site_body_bytes={default}\nfrontend_policy"),
            1,
        )
        .replacen("[[sites]]", "[limits]\nbody_bytes=104857600\n[[sites]]", 1)
}
#[test]
fn explicit_site_body_default_preserves_ordinary_caps_without_replacing_source_limits() -> Result {
    let s = common::Scratch::new()?;
    for (extra, expected) in [
        ("", 16777216),
        ("LimitRequestBody 104857600", 104857600),
        ("LimitRequestBody 1048576", 1048576),
    ] {
        let text = crate::static_content_migration::source(&s, extra)?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let mut p = crate::static_content_migration::profile(&r, &s);
        if !extra.is_empty() {
            p = p.replace(
                "[sites.files]",
                "body_policy='zubio_body_limit_v1'\n[sites.files]",
            );
        }
        let c = migration::compile(r.clone(), body_budget(p, 16777216).as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(v["limits"]["body_bytes"].as_i64(), Some(104857600));
        assert_eq!(
            v["sites"][0]["limits"]["body_bytes"].as_i64(),
            Some(expected)
        );
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
    }
    Ok(())
}
#[test]
fn explicit_site_body_default_rejects_zero_above_ceiling_and_unlimited_source_waivers() -> Result {
    let s = common::Scratch::new()?;
    let text = crate::static_content_migration::source(&s, "")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = crate::static_content_migration::profile(&r, &s);
    for bytes in [0, 104857601, u64::MAX] {
        let c = migration::compile(r.clone(), body_budget(p.clone(), bytes).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_DEPLOYMENT_BODY_DEFAULT")
        );
    }
    let r = inspect(
        &s,
        SourceKind::Apache,
        &crate::static_content_migration::source(&s, "LimitRequestBody 0")?,
    )?;
    let p = crate::static_content_migration::profile(&r, &s).replace(
        "[sites.files]",
        "body_policy='zubio_body_limit_v1'\n[sites.files]",
    );
    let c = migration::compile(r, body_budget(p, 16777216).as_bytes());
    assert!(!c.report.candidate_ready);
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_BODY_LIMIT_UNLIMITED")
    );
    Ok(())
}
