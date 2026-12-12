use super::*;

#[test]
fn request_host_cgi_contract_preserves_alias_identity_and_effective_server_name_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("legacy");
    let target = scratch.path().join("public");
    let script = scratch.write("public/index.php", "<?php echo 'fixture';")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for canonical in [Some("On"), Some("Off"), None] {
        let mut text = php_source(
            SourceKind::Apache,
            &root,
            &mime,
            "fcgi://127.0.0.1:19001",
            false,
            false,
            "",
        )?;
        if canonical != Some("On") {
            text = text.replace(
                "UseCanonicalName On\n",
                &canonical.map_or_else(String::new, |value| format!("UseCanonicalName {value}\n")),
            );
            // The static branch keeps its qualified canonical directory
            // redirect. ProxyPassMatch CGI does not walk this Directory.
            text = text.replace(
                &format!("<Directory {root:?}>"),
                &format!("<Directory {root:?}>\nUseCanonicalName On"),
            );
        }
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let original = php_deployment(
            &report,
            scratch.path(),
            &target,
            &root.join("index.php"),
            &script,
            false,
        );
        let profile = original.replace("zubio_fastcgi_v1", "zubio_fastcgi_request_host_v1");
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(
            compiled.report.compatible,
            "issues={:?}, native={:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        let handler = &native["sites"][0]["routes"][1]["handler"];
        assert_eq!(
            handler["authority_policy"].as_str(),
            Some("validated_request")
        );
        assert_eq!(
            handler
                .get("server_name_policy")
                .and_then(serde_json::Value::as_str),
            Some(if canonical == Some("On") {
                "configured"
            } else {
                "validated_name"
            })
        );
        if canonical == Some("On") {
            assert!(
                !compiled
                    .candidate()
                    .ok_or("candidate missing")?
                    .contains("server_name_policy")
            );
        }
        assert_eq!(handler["script"].as_str(), script.to_str());
        assert_eq!(handler["path_info"].as_bool(), Some(false));
        for r in report
            .rules
            .iter()
            .filter(|r| r.directive == "UseCanonicalName" && r.parent == Some(scopes(&report)[0]))
        {
            let row = compiled
                .report
                .rules
                .iter()
                .find(|row| row.rule == r.id)
                .ok_or("canonical provenance missing")?;
            assert!(
                row.generated
                    .iter()
                    .any(|p| p == "sites[0].routes[1].handler")
            );
            assert!(row.inactive_scopes.is_empty());
        }
        let legacy = migration::compile(report, original.as_bytes());
        assert!(legacy.report.compatible);
        let legacy_text = legacy.candidate().ok_or("legacy candidate missing")?;
        assert!(!legacy_text.contains("authority_policy"));
        let legacy: serde_json::Value = crate::parse_candidate(legacy_text)?;
        assert_eq!(
            legacy["sites"][0]["routes"][1]["handler"]
                .get("authority_policy")
                .and_then(serde_json::Value::as_str),
            Some("configured")
        );
    }
    Ok(())
}

#[test]
fn request_host_cgi_contract_refuses_unproved_source_identity_or_script_mappings() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("legacy");
    let target = scratch.path().join("public");
    let script = scratch.write("public/index.php", "<?php echo 'fixture';")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for (kind, endpoint, extra) in [
        (SourceKind::Nginx, "127.0.0.1:19001", ""),
        (
            SourceKind::Apache,
            "fcgi://127.0.0.1:19001",
            "UseCanonicalName DNS",
        ),
        (
            SourceKind::Apache,
            "fcgi://127.0.0.1:19001",
            "UseCanonicalName On",
        ),
        (
            SourceKind::Apache,
            "fcgi://127.0.0.1:19001",
            "<Proxy *>\nUseCanonicalName On\n</Proxy>",
        ),
    ] {
        let text = php_source(kind, &root, &mime, endpoint, false, false, extra)?;
        let report = inspect(&scratch, kind, &text)?;
        let profile = php_deployment(
            &report,
            scratch.path(),
            &target,
            &root.join("index.php"),
            &script,
            false,
        )
        .replace("zubio_fastcgi_v1", "zubio_fastcgi_request_host_v1");
        assert!(
            migration::compile(report, profile.as_bytes())
                .candidate()
                .is_none(),
            "unproved CGI identity accepted"
        );
    }
    let text = php_source(
        SourceKind::Apache,
        &root,
        &mime,
        "fcgi://127.0.0.1:19001",
        false,
        false,
        "",
    )?;
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let profile = php_deployment(
        &report,
        scratch.path(),
        &target,
        &root.join("different.php"),
        &script,
        false,
    )
    .replace("zubio_fastcgi_v1", "zubio_fastcgi_request_host_v1");
    assert!(
        migration::compile(report, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn explicit_response_buffering_and_spool_location_survive_native_php_emission() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("legacy");
    let target = scratch.path().join("public");
    let script = scratch.write("public/index.php", "<?php echo 'fixture';")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let spool = scratch.path().join("spool");
    std::fs::create_dir(&spool)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700))?;
    let source = php_source(
        SourceKind::Apache,
        &root,
        &mime,
        "fcgi://127.0.0.1:19001",
        false,
        false,
        "",
    )?;
    let report = inspect(&scratch, SourceKind::Apache, &source)?;
    let profile = php_deployment(
        &report,
        scratch.path(),
        &target,
        &root.join("index.php"),
        &script,
        false,
    );
    let profile = format!(
        "spool_directory={spool:?}\n{profile}response_buffering={{memory_bytes=32768,max_bytes=8388608,timeout_seconds=45}}\n"
    );
    let compiled = migration::compile(report, profile.as_bytes());
    assert!(compiled.report.candidate_ready, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["runtime"]["spool_directory"].as_str(),
        spool.to_str()
    );
    let policy = &native["sites"][0]["routes"][1]["handler"]["response_buffering"];
    assert_eq!(policy["memory_bytes"].as_i64(), Some(32768));
    assert_eq!(policy["max_bytes"].as_i64(), Some(8388608));
    assert_eq!(policy["timeout_seconds"].as_i64(), Some(45));
    Ok(())
}
