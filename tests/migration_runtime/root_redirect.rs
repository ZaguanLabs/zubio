use super::*;

#[test]
fn root_redirect_precedes_reviewed_aliases_without_waiving_partial_namespaces() -> Result {
    let scratch = common::Scratch::new()?;
    for alias in [
        "Alias /assets/ /srv/shared/\n",
        "Alias /assets/ /srv/shared/\nAlias /other/ /srv/other/\n",
    ] {
        let text = alias.to_owned() + &fixture("");
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let id = scopes(&report)[0];
        let contract = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
        let compiled = migration::compile(report, contract.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        for row in compiled
            .report
            .rules
            .iter()
            .filter(|row| compiled.report.source.rules[row.rule - 1].directive == "Alias")
        {
            assert_eq!(row.inactive_scopes, [id]);
            assert!(row.generated.is_empty());
            assert_eq!(
                row.inactive_reason,
                Some("qualified_apache_root_redirect_bypasses_filesystem_walk")
            );
        }
        for source in [
            text.replace(
                "Redirect permanent / https://public.test/",
                "Redirect permanent /only/ https://public.test/",
            ),
            text.replace("Alias /assets/ /srv/shared/", "Alias /assets /srv/shared"),
            text.replace(
                "Alias /assets/ /srv/shared/",
                "AliasMatch ^/assets /srv/shared",
            ),
        ] {
            let report = inspect(&scratch, SourceKind::Apache, &source)?;
            let id = scopes(&report)[0];
            let contract = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
            let compiled = migration::compile(report, contract.as_bytes());
            assert!(compiled.candidate().is_none());
        }
        let source = text.replace(
            "Redirect permanent / https://public.test/",
            "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        );
        let report = inspect(&scratch, SourceKind::Apache, &source)?;
        let id = scopes(&report)[0];
        let contract = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
        let compiled = migration::compile(report, contract.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        for row in compiled
            .report
            .rules
            .iter()
            .filter(|row| compiled.report.source.rules[row.rule - 1].directive == "Alias")
        {
            assert_eq!(row.inactive_scopes, [id]);
            assert!(row.generated.is_empty());
            assert_eq!(
                row.inactive_reason,
                Some("qualified_apache_root_proxy_precedes_alias_and_index")
            );
        }
    }
    Ok(())
}

#[test]
fn root_redirect_keeps_captured_global_mime_assets_but_skips_mime_and_index_processing() -> Result {
    let scratch = common::Scratch::new()?;
    let mime = scratch.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let text=fixture("").replacen("DocumentRoot /unused",&format!("TypesConfig {mime:?}\nDirectoryIndex index.html\nAddDefaultCharset UTF-8\nDocumentRoot /unused"),1);
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.mime_files.len(), 1);
    let id = scopes(&report)[0];
    let profile = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert_eq!(compiled.report.source.mime_files.len(), 1);
    assert_eq!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == id)
            .ok_or("site missing")?
            .inactive_rule_ids
            .len(),
        15
    );
    let other = scopes(&compiled.report.source)[1];
    for name in ["TypesConfig", "DirectoryIndex", "AddDefaultCharset"] {
        let source = compiled
            .report
            .source
            .rules
            .iter()
            .find(|r| r.parent.is_none() && r.directive == name)
            .ok_or("global setting missing")?;
        let row = compiled
            .report
            .rules
            .iter()
            .find(|r| r.rule == source.id)
            .ok_or("provenance missing")?;
        assert!(row.inactive_scopes.contains(&id) && !row.inactive_scopes.contains(&other));
    }
    Ok(())
}

#[test]
fn unused_valid_redirect_contract_does_not_disable_a_proven_root_proxy() -> Result {
    let scratch = common::Scratch::new()?;
    let text = fixture("").replace(
        "Redirect permanent / https://public.test/",
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let id = scopes(&report)[0];
    let profile = deployment(&report, scratch.path(), &[(id, "http://public.test")])
        + "redirect_policy='zubio_redirect_v1'\n";
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert_eq!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == id)
            .ok_or("site missing")?
            .inactive_rule_ids
            .len(),
        12
    );
    assert!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| !r.inactive_scopes.is_empty())
            .all(|r| r.inactive_reason
                == Some("qualified_apache_root_proxy_bypasses_filesystem_walk"))
    );
    Ok(())
}

fn fixture(extra: &str) -> String {
    let global = "DocumentRoot /unused\nHeader always set X-Active source\n<Directory />\nOptions Indexes FollowSymLinks\nAllowOverride All\nAllowOverrideList None\nAuthMerging Off\nRequire all denied\nHeader always set X-Inactive directory\nDirectoryIndex index.html\nDirectorySlash On\nFileETag None\nAddDefaultCharset Off\n</Directory>\n";
    format!(
        "{global}{}<VirtualHost 127.0.0.1:18080>\nServerName files.test\nDocumentRoot /different\n</VirtualHost>\n",
        apache(extra).replace(
            "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
            "Redirect permanent / https://public.test/"
        )
    )
}

#[test]
fn root_redirect_proves_known_filesystem_inactivity_only_for_its_own_site() -> Result {
    let scratch = common::Scratch::new()?;
    let report = inspect(&scratch, SourceKind::Apache, &fixture(""))?;
    let fingerprint = report.source_sha256.clone();
    let ids = scopes(&report);
    let profile = deployment(&report, scratch.path(), &[(ids[0], "http://public.test")]);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    assert_eq!(compiled.report.source.source_sha256, fingerprint);
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    let route = &native["sites"][0]["routes"][0];
    assert_eq!(route["handler"]["kind"].as_str(), Some("redirect"));
    assert_eq!(
        route["handler"]["location"].as_str(),
        Some("https://public.test/")
    );
    assert_eq!(route["response_headers"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        route["response_headers"][0]["name"].as_str(),
        Some("x-active")
    );
    let site = compiled
        .report
        .sites
        .iter()
        .find(|s| s.scope == ids[0])
        .ok_or("site missing")?;
    assert_eq!(site.inactive_rule_ids.len(), 12);
    assert!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == ids[1])
            .ok_or("other missing")?
            .inactive_rule_ids
            .is_empty()
    );
    for row in compiled
        .report
        .rules
        .iter()
        .filter(|r| !r.inactive_scopes.is_empty())
    {
        assert_eq!(row.inactive_scopes, [ids[0]]);
        assert_eq!(
            row.inactive_reason,
            Some("qualified_apache_root_redirect_bypasses_filesystem_walk")
        );
        assert!(row.generated.is_empty() && row.retained_scopes.is_empty());
        assert!(
            compiled
                .report
                .source
                .rules
                .iter()
                .any(|r| r.id == row.rule)
        );
    }
    let without_contract = profile.replace("redirect_policy = 'zubio_redirect_v1'\n", "");
    assert!(
        migration::compile(compiled.report.source.clone(), without_contract.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn redirect_inactivity_cannot_hide_partial_mixed_url_or_unknown_filesystem_policy() -> Result {
    let scratch = common::Scratch::new()?;
    for extra in [
        "<Directory /unused>\nCustomNativePolicy On\n</Directory>",
        "<Location />\nAuthMerging Off\nAuthType Digest\nRequire valid-user\n</Location>",
        "ProxyPass /api/ http://127.0.0.1:5881/",
        "RewriteEngine On\nRewriteRule .* /index.php [L]",
    ] {
        let report = inspect(&scratch, SourceKind::Apache, &fixture(extra))?;
        let id = scopes(&report)[0];
        let profile = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        for row in &compiled.report.rules {
            let source = &compiled.report.source.rules[row.rule - 1];
            if ["CustomNativePolicy", "AuthType", "ProxyPass", "RewriteRule"]
                .contains(&source.directive.as_str())
            {
                assert!(!row.inactive_scopes.contains(&id));
            }
        }
    }
    let text = fixture("").replace(
        "Redirect permanent / https://public.test/",
        "Redirect permanent /only/ https://public.test/",
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let id = scopes(&report)[0];
    let profile = deployment(&report, scratch.path(), &[(id, "http://public.test")]);
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .sites
            .iter()
            .find(|s| s.scope == id)
            .ok_or("site missing")?
            .inactive_rule_ids
            .is_empty()
    );
    let report = inspect(&scratch, SourceKind::Apache, &fixture(""))?;
    let id = scopes(&report)[0];
    let profile = deployment(&report, scratch.path(), &[(id, "http://public.test")])
        + "[sites.files]\nroot='/unused'\nrepresentation_policy='zubio_static_v1'\n";
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_REDIRECT_HANDLER")
    );
    Ok(())
}
