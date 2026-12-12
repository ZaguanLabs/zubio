use super::*;

fn contract(source: &Report, scratch: &common::Scratch) -> String {
    deployment(
        source,
        scratch.path(),
        &[(scopes(source)[0], "http://public.test")],
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nprotected_files_policy='zubio_protected_files_v1'",
    )
}

#[test]
fn reviewed_source_secret_file_denials_bind_to_native_admission_without_waiving_headers() -> Result
{
    let scratch = common::Scratch::new()?;
    for section in [
        "Files \".ht*\"",
        "Files .user.ini",
        r#"FilesMatch "^\.""#,
        r#"FilesMatch "^\.(env|git)""#,
        r#"FilesMatch "^\.(?:htaccess|user\.ini)$""#,
        r#"FilesMatch "\.(bak|old|orig|save|swp|sql|sql\.gz|log|env)$""#,
    ] {
        let tag = section.split_whitespace().next().ok_or("missing section")?;
        let text = format!(
            "<{section}>\nRequire all denied\n</{tag}>\n{}",
            apache("Header always set X-Policy required")
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = contract(&source, &scratch);
        let compiled = migration::compile(source.clone(), profile.as_bytes());
        assert!(compiled.report.compatible, "{section}: {compiled:?}");
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        assert_eq!(
            native["sites"][0]["routes"][0]["response_headers"][0]["value"].as_str(),
            Some("required")
        );
        let rows: Vec<_> = compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROTECTED_RESOURCE_GUARD")
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.generated, ["sites[0]"]);
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
        }
        assert!(
            migration::compile(
                source,
                profile
                    .replace("protected_files_policy='zubio_protected_files_v1'\n", "")
                    .as_bytes()
            )
            .candidate()
            .is_none()
        );
    }
    Ok(())
}

#[test]
fn source_file_denials_cannot_hide_grants_handlers_unknown_patterns_or_contexts() -> Result {
    let scratch = common::Scratch::new()?;
    for extra in [
        "<Files .user.ini>\nRequire all granted\n</Files>",
        "<Files .user.ini>\nRequire all denied\nRequire all granted\n</Files>",
        "<Files .user.ini>\nRequire all denied\nSetHandler proxy:fcgi://127.0.0.1:9000\n</Files>",
        "<Files .user.ini>\nRequire all denied\nHeader always set X-Policy required\n</Files>",
        "<FilesMatch .*sql.*>\nRequire all denied\n</FilesMatch>",
        "<FilesMatch \\.(php|phar)$>\nRequire all denied\n</FilesMatch>",
        "<Files .user.ini>\n<IfDefine UNKNOWN>\nRequire all denied\n</IfDefine>\n</Files>",
        "<Files .user.ini>\n<IfModule UNKNOWN>\nRequire all denied\n</IfModule>\n</Files>",
        "<Files .user.ini>\n</Files>",
        "<Location />\n<Files .user.ini>\nRequire all denied\n</Files>\n</Location>",
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache(extra))?;
        let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
        assert!(
            compiled.candidate().is_none(),
            "unqualified source accepted: {extra}"
        );
        assert!(
            !compiled
                .report
                .rules
                .iter()
                .any(|r| r.code == "S_PROTECTED_RESOURCE_GUARD")
        );
    }
    Ok(())
}

#[test]
fn protected_file_contract_rejects_unknown_policy_nginx_and_fallback() -> Result {
    let scratch = common::Scratch::new()?;
    let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let unknown = contract(&source, &scratch).replace("zubio_protected_files_v1", "unknown");
    assert!(
        migration::compile(source.clone(), unknown.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_PROTECTED_FILES_CONTRACT")
    );
    let profile = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nprotected_files_policy='zubio_protected_files_v1'",
    );
    assert!(
        migration::compile(source, profile.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_PROTECTED_FILES_CONTRACT")
    );
    let source = inspect(&scratch, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(source.clone(), contract(&source, &scratch).as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_PROTECTED_FILES_CONTRACT")
    );
    Ok(())
}

#[test]
fn protected_file_conversion_keeps_static_override_and_directory_access_gates() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let text = static_source(
        SourceKind::Apache,
        &root,
        &mime,
        "<Files .user.ini>\nRequire all denied\n</Files>",
    );
    for unsafe_override in [false, true] {
        let text = if unsafe_override {
            text.replace("AllowOverride None", "AllowOverride All")
        } else {
            text.clone()
        };
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile=file_deployment(&source,scratch.path(),&root)
            .replace("frontend_policy = 'zubio_strict_v1'","frontend_policy = 'zubio_strict_v1'\nprotected_files_policy='zubio_protected_files_v1'");
        let compiled = migration::compile(source, profile.as_bytes());
        assert_eq!(compiled.report.compatible, !unsafe_override, "{compiled:?}");
    }
    Ok(())
}

#[test]
fn protected_files_accept_only_independently_resolved_module_denials() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LoadModule authz_core_module modules/mod_authz_core.so\n<Files .user.ini>\n<IfModule authz_core_module>\nRequire all denied\n</IfModule>\n<IfModule !authz_core_module>\nRequire all granted\n</IfModule>\n</Files>\n{}",
        apache("")
    );
    let base = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(base.clone(), contract(&base, &scratch).as_bytes())
            .candidate()
            .is_none()
    );
    let evidence = serde_json::to_vec(
        &serde_json::json!({"schema_version":1,"source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),"observation_sha256":"c".repeat(64),"loaded_modules":["authz_core_module"]}),
    )?;
    let source = discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: scratch.path().join("source/server.conf"),
            root: Some(scratch.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?;
    let profile = contract(&source, &scratch).replace(
        "protected_files_policy=",
        "module_policy='zubio_compiled_modules_v1'\nprotected_files_policy=",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROTECTED_RESOURCE_GUARD")
            .count(),
        2
    );
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| matches!(r.code, "S_MODULE_TRUE" | "S_MODULE_FALSE"))
            .count(),
        2
    );
    Ok(())
}
