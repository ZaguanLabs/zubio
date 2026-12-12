use super::*;

const REWRITE: &str =
    "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule (.*) https://%{SERVER_NAME}$1 [R,L]";

fn source(extra: &str) -> String {
    format!("DocumentRoot /unused\n<Directory />\nOptions None\nAllowOverride None\nAuthMerging Off\nRequire all denied\nDirectoryIndex index.html\n</Directory>\n{}",apache(&format!("ServerAlias alias.test\n{REWRITE}\n{extra}")))
        .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n","")
}
fn contract(report: &Report, scratch: &common::Scratch) -> String {
    deployment(
        report,
        scratch.path(),
        &[(scopes(report)[0], "http://public.test")],
    )
    .replace("redirect_policy = 'zubio_redirect_v1'\n", "")
        + "redirect_policy='zubio_redirect_v1'\nredirect_rewrite_policy='zubio_https_redirect_v1'\n"
}

#[test]
fn https_off_redirect_conversion_retains_canonical_policy_and_handler_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    for (canonical, expected) in [
        ("", "validated_name"),
        ("UseCanonicalName Off", "validated_name"),
        ("UseCanonicalName On", "configured"),
    ] {
        let report = inspect(
            &scratch,
            SourceKind::Apache,
            &source(&format!("{canonical}\nHeader always set X-Redirect active")),
        )?;
        let profile = contract(&report, &scratch);
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(
            compiled.report.candidate_ready && compiled.report.compatible,
            "{compiled:?}"
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        let handler = &native["sites"][0]["routes"][0]["handler"];
        assert_eq!(handler["location"].as_str(), Some("https://public.test/"));
        assert_eq!(handler["authority_policy"].as_str(), Some(expected));
        assert_eq!(handler["status"].as_i64(), Some(302));
        assert_eq!(handler["append_path"].as_bool(), Some(true));
        assert_eq!(handler["query"].as_str(), Some("preserve_if_absent"));
        assert_eq!(
            native["sites"][0]["routes"][0]["response_headers"][0]["name"].as_str(),
            Some("x-redirect")
        );
        for source in report
            .rules
            .iter()
            .filter(|r| r.directive.starts_with("Rewrite") || r.directive == "UseCanonicalName")
        {
            let row = compiled
                .report
                .rules
                .iter()
                .find(|r| r.rule == source.id)
                .ok_or("provenance missing")?;
            assert!(row.inactive_scopes.is_empty());
            assert!(
                row.generated
                    .iter()
                    .any(|p| p == "sites[0].routes[0].handler")
            );
        }
        for missing in [
            "redirect_policy='zubio_redirect_v1'\n",
            "redirect_rewrite_policy='zubio_https_redirect_v1'\n",
        ] {
            assert!(
                migration::compile(report.clone(), profile.replace(missing, "").as_bytes())
                    .candidate()
                    .is_none()
            );
        }
    }
    Ok(())
}

#[test]
fn https_rewrite_keeps_canonical_setting_active_while_skipping_unused_global_mime() -> Result {
    let scratch = common::Scratch::new()?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let text = format!(
        "TypesConfig {mime:?}\nAddDefaultCharset UTF-8\nUseCanonicalName On\n{}",
        source("")
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["authority_policy"].as_str(),
        Some("configured")
    );
    let canonical = report
        .rules
        .iter()
        .find(|r| r.directive == "UseCanonicalName")
        .ok_or("canonical rule missing")?;
    let row = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == canonical.id)
        .ok_or("canonical provenance missing")?;
    assert!(row.inactive_scopes.is_empty() && !row.generated.is_empty());
    assert_eq!(compiled.report.source.mime_files.len(), 1);
    Ok(())
}

#[test]
fn https_redirect_contract_refuses_arbitrary_rewrites_phase_mix_and_tls_applications() -> Result {
    let scratch = common::Scratch::new()?;
    for (from, to) in [
        ("RewriteEngine On", "RewriteEngine Off"),
        ("RewriteEngine On\n", ""),
        (
            "RewriteEngine On",
            "RewriteEngine On\nRewriteOptions Inherit",
        ),
        ("RewriteEngine On", "RewriteEngine On\nRewriteEngine On"),
        ("%{HTTPS} off", "%{HTTPS} on"),
        ("%{HTTPS} off", "%{HTTP:X-Forwarded-Proto} http"),
        ("%{HTTPS} off", "%{HTTPS} off [OR]"),
        ("(.*)", "^/partial/(.*)"),
        ("https://%{SERVER_NAME}$1", "https://%{HTTP_HOST}$1"),
        ("https://%{SERVER_NAME}$1", "https://%{SERVER_NAME}:8443$1"),
        ("[R,L]", "[R,L,NE]"),
        ("[R,L]", "[R=301,L]"),
        ("[R,L]", "[R,L]\nRewriteRule .* /index.php [L]"),
    ] {
        let report = inspect(&scratch, SourceKind::Apache, &source("").replace(from, to))?;
        assert!(
            migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
                .candidate()
                .is_none(),
            "unsupported rewrite mutation accepted: {from} -> {to}"
        );
    }
    for extra in [
        "SSLEngine On",
        "UseCanonicalName DNS",
        "UseCanonicalName On\nUseCanonicalName Off",
        "ProxyPass / http://127.0.0.1:5881/",
        "ProxyPassReverse / http://127.0.0.1:5881/",
        "Redirect permanent / https://public.test/",
    ] {
        let report = inspect(&scratch, SourceKind::Apache, &source(extra))?;
        let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
        assert!(compiled.candidate().is_none());
        if extra.starts_with("ProxyPass") || extra.starts_with("Redirect") {
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_HTTPS_REDIRECT_REWRITE")
            );
        }
    }
    let report = inspect(&scratch, SourceKind::Apache, &source(""))?;
    let profile = contract(&report, &scratch);
    assert!(
        migration::compile(
            report.clone(),
            profile
                .replace("zubio_https_redirect_v1", "unknown")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    assert!(
        migration::compile(
            report.clone(),
            (profile.clone()
                + "[sites.files]\nroot='/unused'\nrepresentation_policy='zubio_static_v1'\n")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

const CAPTURE: &str = r#"RewriteEngine On
RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://destination.test%1 [R=301,L,NE]"#;
const NAME_EQUALITY: &str = "RewriteEngine On\nRewriteCond %{SERVER_NAME} =public.test\nRewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]";

#[test]
fn captured_request_root_redirects_keep_literal_destination_status_and_provenance() -> Result {
    let scratch = common::Scratch::new()?;
    for status in [301, 308] {
        let text = source("UseCanonicalName Off")
            .replace(REWRITE, &CAPTURE.replace("R=301", &format!("R={status}")));
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = contract(&report, &scratch);
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        let handler = &native["sites"][0]["routes"][0]["handler"];
        assert_eq!(
            handler["location"].as_str(),
            Some("https://destination.test/")
        );
        assert_eq!(handler["authority_policy"].as_str(), Some("configured"));
        assert_eq!(handler["status"].as_i64(), Some(status));
        assert_eq!(handler["append_path"].as_bool(), Some(true));
        assert_eq!(handler["query"].as_str(), Some("preserve_if_absent"));
        for rule in report
            .rules
            .iter()
            .filter(|r| r.directive.starts_with("Rewrite"))
        {
            let row = compiled
                .report
                .rules
                .iter()
                .find(|r| r.rule == rule.id)
                .ok_or("provenance missing")?;
            assert!(row.inactive_scopes.is_empty());
            assert!(
                row.generated
                    .iter()
                    .any(|p| p == "sites[0].routes[0].handler")
            );
        }
        for missing in [
            "redirect_policy='zubio_redirect_v1'\n",
            "redirect_rewrite_policy='zubio_https_redirect_v1'\n",
        ] {
            assert!(
                migration::compile(report.clone(), profile.replace(missing, "").as_bytes())
                    .candidate()
                    .is_none()
            );
        }
    }
    Ok(())
}

#[test]
fn captured_request_redirect_can_replace_an_entire_tls_site() -> Result {
    let launch = common::process_lock();
    let scratch = common::Scratch::new()?;
    let (cert, key) = tls_material(&scratch, &launch)?;
    let text = source(&format!(
        "SSLEngine On\nSSLCertificateFile {}\nSSLCertificateKeyFile {}",
        cert.display(),
        key.display()
    ))
    .replace(REWRITE, CAPTURE)
    .replace("ServerAlias alias.test\n", "");
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = contract(&report, &scratch).replace("http://public.test", "https://public.test");
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["public_origin"].as_str(),
        Some("https://public.test")
    );
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["location"].as_str(),
        Some("https://destination.test/")
    );
    assert_eq!(
        native["sites"][0]["tls"]["certificate"].as_str(),
        cert.to_str()
    );
    Ok(())
}

#[test]
fn server_name_equality_redirect_requires_complete_canonical_name_coverage() -> Result {
    let scratch = common::Scratch::new()?;
    for (canonical, alias, accepted) in [
        ("", false, true),
        ("UseCanonicalName Off", false, true),
        ("UseCanonicalName On", false, true),
        ("", true, false),
        ("UseCanonicalName Off", true, false),
        ("UseCanonicalName On", true, true),
    ] {
        let mut text = source(canonical).replace(REWRITE, NAME_EQUALITY);
        if !alias {
            text = text.replace("ServerAlias alias.test\n", "");
        }
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
        assert_eq!(
            compiled.report.compatible, accepted,
            "{canonical:?}, alias={alias}: {compiled:?}"
        );
        if accepted {
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
            let handler = &native["sites"][0]["routes"][0]["handler"];
            assert_eq!(handler["status"].as_i64(), Some(301));
            assert_eq!(handler["location"].as_str(), Some("https://public.test/"));
            assert_eq!(
                handler["authority_policy"].as_str(),
                Some(if canonical.ends_with("On") {
                    "configured"
                } else {
                    "validated_name"
                })
            );
        } else {
            assert!(compiled.candidate().is_none());
        }
        let changed = text.replace("=public.test", "=other.test");
        let report = inspect(&scratch, SourceKind::Apache, &changed)?;
        assert!(
            migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn redirect_templates_reject_incomplete_host_rules_and_unsafe_capture_variants() -> Result {
    let scratch = common::Scratch::new()?;
    for changed in [
        CAPTURE.replace(
            "https://destination.test%1",
            "https://destination.test/path%1",
        ),
        CAPTURE.replace(
            "https://destination.test%1",
            "https://destination.test?query=%1",
        ),
        CAPTURE.replace(
            "https://destination.test%1",
            "https://user@destination.test%1",
        ),
        CAPTURE.replace("https://destination.test%1", "https://%{HTTP_HOST}%1"),
        CAPTURE.replace("https://destination.test%1", "http://destination.test%1"),
        CAPTURE.replace("R=301", "R=302"),
        CAPTURE.replace("[R=301,L,NE]", "[R=301,L,NE,QSD]"),
        CAPTURE.replace("%{THE_REQUEST}", "%{REQUEST_URI}"),
        CAPTURE.replace(r"\s(/[^\s?]*)", r"\s(/.*)"),
        CAPTURE.replace(
            "RewriteCond %{THE_REQUEST}",
            "RewriteCond %{HTTP_HOST} ^www\\.public\\.test$ [NC]\nRewriteCond %{THE_REQUEST}",
        ),
        format!(
            "{CAPTURE}\nRewriteCond %{{THE_REQUEST}} \"\\s(/[^\\s?]*)\"\nRewriteRule ^ https://public.test%1 [R=301,L,NE]"
        ),
        format!("{CAPTURE}\nProxyPass / http://127.0.0.1:5881/"),
        NAME_EQUALITY.replace("=public.test", "public.test"),
        format!("{NAME_EQUALITY}\nSSLEngine On"),
        // Supported conditions cannot be paired with a different template.
        CAPTURE.replace("%{THE_REQUEST} \"\\s(/[^\\s?]*)\"", "%{HTTPS} off"),
        NAME_EQUALITY.replace("%{SERVER_NAME} =public.test", "%{HTTPS} off"),
    ] {
        let report = inspect(
            &scratch,
            SourceKind::Apache,
            &source("").replace(REWRITE, &changed),
        )?;
        assert!(
            migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
                .candidate()
                .is_none(),
            "unsupported template accepted: {changed}"
        );
    }
    Ok(())
}
