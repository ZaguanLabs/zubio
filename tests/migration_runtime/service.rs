use super::*;

fn contract(source: &Report, scratch: &common::Scratch) -> String {
    deployment(source, scratch.path(), &[(scopes(source)[0], "http://public.test")])
        .replace("frontend_policy = 'zubio_strict_v1'", "frontend_policy = 'zubio_strict_v1'\nservice_policy='zubio_service_v1'\nfrontend_workers=4")
        + "\n[limits]\nshutdown_timeout_seconds=7\n"
}

#[test]
fn native_service_replacement_preserves_choices_and_other_source_behavior() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "User apache\nGroup apache\nGracefulShutdownTimeout 20\nEnableSendfile on\nEnableMMAP Off\nServerTokens Prod\nServerSignature Off\nServerAdmin ops@example.test\n{}",
        apache("ServerAdmin mailto:local@example.test\nHeader always set X-Policy required")
    );
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let approved = contract(&source, &scratch);
    let compiled = migration::compile(source.clone(), approved.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let candidate = compiled.candidate().ok_or("missing candidate")?;
    assert!(!candidate.contains("ops@example.test") && !candidate.contains("local@example.test"));
    assert!(
        !candidate.contains("service_policy") && !candidate.contains("GracefulShutdownTimeout")
    );
    let native: serde_json::Value = crate::parse_candidate(candidate)?;
    assert_eq!(native["runtime"]["frontend_workers"].as_i64(), Some(4));
    assert_eq!(
        native["limits"]["shutdown_timeout_seconds"].as_i64(),
        Some(7)
    );
    assert_eq!(
        native["sites"][0]["routes"][0]["response_headers"][0]["value"].as_str(),
        Some("required")
    );
    let rows: Vec<_> = compiled
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_NATIVE_SERVICE_REPLACEMENT")
        .collect();
    assert_eq!(rows.len(), 9);
    for row in rows {
        assert!(!row.generated.is_empty());
        assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
    }
    assert_eq!(compiled.report.source.source_sha256, source.source_sha256);
    assert!(
        migration::compile(
            source,
            approved
                .replace("service_policy='zubio_service_v1'\n", "")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn native_service_policy_requires_exact_apache_native_contract() -> Result {
    let scratch = common::Scratch::new()?;
    let source = inspect(&scratch, SourceKind::Apache, &apache(""))?;
    let unknown = contract(&source, &scratch).replace("zubio_service_v1", "unknown");
    assert!(
        migration::compile(source.clone(), unknown.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_SERVICE_CONTRACT")
    );
    let fallback = fallback_deployment(
        &source,
        scratch.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nservice_policy='zubio_service_v1'",
    );
    assert!(
        migration::compile(source, fallback.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_SERVICE_CONTRACT")
    );
    let source = inspect(&scratch, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(source.clone(), contract(&source, &scratch).as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_SERVICE_CONTRACT")
    );
    Ok(())
}

#[test]
fn native_service_policy_rejects_unknown_identity_metadata_and_security_settings() -> Result {
    let scratch = common::Scratch::new()?;
    for setting in [
        "User root",
        "Group root",
        "User #0",
        "User -apache",
        "User ${ACCOUNT}",
        "User apache extra",
        "Group apache extra",
        "GracefulShutdownTimeout -1",
        "GracefulShutdownTimeout 86401",
        "GracefulShutdownTimeout 1.5",
        "GracefulShutdownTimeout 4294967296",
        "EnableSendfile auto",
        "EnableMMAP yes",
        "ServerTokens Full",
        "ServerSignature On",
        "ServerSignature EMail",
        "ServerAdmin |/private/program",
        "ServerAdmin https://example.test/contact",
        "ServerAdmin ${ADDRESS}",
        "ServerAdmin local@-bad.test",
        "ChrootDir /private",
        "Suexec On",
        "Timeout 600",
        "LimitRequestBody 100",
        "RequestReadTimeout body=1",
        "LuaHookAccessChecker /private/script.lua check",
    ] {
        let source = inspect(
            &scratch,
            SourceKind::Apache,
            &format!("{setting}\n{}", apache("")),
        )?;
        let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
        assert!(
            compiled.candidate().is_none(),
            "unqualified operational/security setting: {setting}"
        );
    }
    for settings in [
        "User apache",
        "Group apache",
        "GracefulShutdownTimeout 20",
        "ServerTokens Prod",
        "<Location />\nServerSignature Off\n</Location>",
        "<IfDefine UNKNOWN>\nEnableSendfile On\n</IfDefine>",
        "<Directory /private>\nEnableMMAP Off\n</Directory>",
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache(settings))?;
        assert!(
            migration::compile(source.clone(), contract(&source, &scratch).as_bytes())
                .candidate()
                .is_none(),
            "unqualified local/context setting: {settings}"
        );
    }
    Ok(())
}

#[test]
fn native_service_policy_cannot_waive_conflicts_or_source_identity() -> Result {
    let scratch = common::Scratch::new()?;
    let good = format!("ServerTokens Prod\n{}", apache(""));
    let source = inspect(&scratch, SourceKind::Apache, &good)?;
    let approved = contract(&source, &scratch);
    assert!(
        migration::compile(source, approved.as_bytes())
            .report
            .compatible
    );
    let changed = inspect(
        &scratch,
        SourceKind::Apache,
        &good.replace("Prod", "ProductOnly"),
    )?;
    assert!(
        migration::compile(changed, approved.as_bytes())
            .candidate()
            .is_none()
    );
    for extra in [
        "ServerTokens Full",
        "<Location />\nAuthMerging Off\nRequire valid-user\n</Location>",
        "UnmappedSecurityRule deny",
    ] {
        let source = inspect(
            &scratch,
            SourceKind::Apache,
            &format!("ServerTokens Prod\n{}", apache(extra)),
        )?;
        assert!(
            migration::compile(source.clone(), contract(&source, &scratch).as_bytes())
                .candidate()
                .is_none(),
            "unqualified remaining policy: {extra}"
        );
    }
    Ok(())
}

#[test]
fn trace_off_maps_to_native_policy_without_an_operational_waiver() -> Result {
    let scratch = common::Scratch::new()?;
    for global in [false, true] {
        let text = if global {
            format!("TraceEnable oFf\n{}", apache(""))
        } else {
            apache("TraceEnable Off")
        };
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        for delegated in [false, true] {
            let profile = if delegated {
                fallback_deployment(
                    &source,
                    scratch.path(),
                    scopes(&source)[0],
                    "transport='tcp'\naddress='127.0.0.1:28080'",
                )
            } else {
                deployment(
                    &source,
                    scratch.path(),
                    &[(scopes(&source)[0], "http://public.test")],
                )
            };
            let compiled = migration::compile(source.clone(), profile.as_bytes());
            assert!(compiled.report.compatible, "{compiled:?}");
            let row = compiled
                .report
                .rules
                .iter()
                .find(|r| r.code == "S_NATIVE_METHOD_POLICY")
                .ok_or("native method policy missing")?;
            assert!(
                !row.generated.is_empty()
                    && row.retained_scopes.is_empty()
                    && row.inactive_scopes.is_empty()
            );
        }
    }
    for setting in [
        "TraceEnable On",
        "TraceEnable extended",
        "TraceEnable unknown",
        "TraceEnable Off extra",
        "<Location />\nTraceEnable Off\n</Location>",
        "<IfDefine UNKNOWN>\nTraceEnable Off\n</IfDefine>",
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &apache(setting))?;
        for delegated in [false, true] {
            let profile = if delegated {
                fallback_deployment(
                    &source,
                    scratch.path(),
                    scopes(&source)[0],
                    "transport='tcp'\naddress='127.0.0.1:28080'",
                )
            } else {
                deployment(
                    &source,
                    scratch.path(),
                    &[(scopes(&source)[0], "http://public.test")],
                )
            };
            assert!(
                migration::compile(source.clone(), profile.as_bytes())
                    .candidate()
                    .is_none(),
                "unqualified TRACE policy: {setting}"
            );
        }
    }
    Ok(())
}
