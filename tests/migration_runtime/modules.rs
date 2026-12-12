use super::*;

fn observed(scratch: &common::Scratch, text: &str, symbol: &str) -> Result<Report> {
    let base = inspect(scratch, SourceKind::Apache, text)?;
    let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":1,
        "source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),
        "observation_sha256":"c".repeat(64),"loaded_modules":[symbol]}))?;
    Ok(discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: scratch.path().join("source/server.conf"),
            root: Some(scratch.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?)
}

fn contract(report: &Report, scratch: &common::Scratch) -> String {
    deployment(
        report,
        scratch.path(),
        &[(scopes(report)[0], "http://public.test")],
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nmodule_policy='zubio_compiled_modules_v1'",
    )
}

#[test]
fn reviewed_cgi_loading_and_inactive_extension_do_not_enable_native_cgi() -> Result {
    let s = common::Scratch::new()?;
    let text = "LoadModule cgi_module modules/mod_cgi.so\n".to_owned()
        + &apache("AddHandler cgi-script .cgi");
    let r = observed(&s, &text, "cgi_module")?;
    let plain = deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]);
    assert!(
        migration::compile(r.clone(), plain.as_bytes())
            .candidate()
            .is_none()
    );
    let c = migration::compile(r.clone(), contract(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(c.report.rules[0].code, "S_COMPILED_MODULE_DECLARATION");
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|v| v.inactive_reason
                == Some("qualified_apache_root_proxy_bypasses_cgi_and_local_directory_access"))
            .count(),
        1
    );
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
    assert_eq!(n["upstreams"][0]["protocol"].as_str(), Some("http"));
    assert_eq!(n["sites"][0]["routes"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("proxy")
    );
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    Ok(())
}

#[test]
fn reviewed_markdown_loading_declaration_does_not_enable_a_handler() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LoadModule markdown_module modules/mod_markdown.so\n{}",
        apache("")
    );
    let source = observed(&scratch, &text, "markdown_module")?;
    let compiled = migration::compile(source.clone(), contract(&source, &scratch).as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    assert_eq!(
        compiled.report.rules[0].code,
        "S_COMPILED_MODULE_DECLARATION"
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("proxy")
    );
    assert!(
        !compiled
            .candidate()
            .ok_or("missing candidate")?
            .contains("markdown_html")
    );
    Ok(())
}

#[test]
fn compiled_module_contract_maps_only_declarations_and_preserves_active_headers() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LoadModule headers_module modules/mod_headers.so\n{}",
        apache("Header always set X-Policy required")
    );
    let report = observed(&scratch, &text, "headers_module")?;
    let profile = contract(&report, &scratch);
    let compiled = migration::compile(report.clone(), profile.as_bytes());
    assert!(
        compiled.report.candidate_ready && compiled.report.compatible,
        "{compiled:?}"
    );
    assert_eq!(compiled.report.source.source_sha256, report.source_sha256);
    assert_eq!(
        compiled.report.rules[0].code,
        "S_COMPILED_MODULE_DECLARATION"
    );
    assert!(
        compiled.report.rules[0].retained_scopes.is_empty()
            && compiled.report.rules[0].inactive_scopes.is_empty()
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["response_headers"][0]["name"].as_str(),
        Some("x-policy")
    );
    assert_eq!(
        native["sites"][0]["routes"][0]["response_headers"][0]["value"].as_str(),
        Some("required")
    );
    assert!(
        migration::compile(
            report,
            profile
                .replace("module_policy='zubio_compiled_modules_v1'\n", "")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    Ok(())
}

#[test]
fn compiled_module_contract_cannot_hide_custom_modules_paths_contexts_or_behavior() -> Result {
    let scratch = common::Scratch::new()?;
    for (symbol, declaration, extra) in [
        (
            "custom_module",
            "LoadModule custom_module modules/mod_custom.so",
            "",
        ),
        (
            "markdown_module",
            "LoadModule markdown_module modules/mod_markdown.so",
            "MarkdownFlags 1",
        ),
        (
            "headers_module",
            "LoadModule headers_module modules/not-headers.so",
            "",
        ),
        (
            "headers_module",
            "LoadModule headers_module /usr/lib64/httpd/modules/mod_headers.so",
            "",
        ),
        (
            "headers_module",
            "LoadModule headers_module ${UNKNOWN}/mod_headers.so",
            "",
        ),
        (
            "headers_module",
            "<IfDefine UNKNOWN>\nLoadModule headers_module modules/mod_headers.so\n</IfDefine>",
            "",
        ),
        (
            "headers_module",
            "LoadModule headers_module modules/mod_headers.so",
            "<Location />\nAuthMerging Off\nRequire valid-user\n</Location>",
        ),
        (
            "headers_module",
            "LoadModule headers_module modules/mod_headers.so",
            "LuaHookAccessChecker /private/script.lua check",
        ),
        (
            "dumpio_module",
            "LoadModule dumpio_module modules/mod_dumpio.so",
            "DumpIOInput On",
        ),
        (
            "cgi_module",
            "LoadModule cgi_module modules/mod_cgi.so",
            "SetHandler cgi-script",
        ),
    ] {
        let text = format!("{declaration}\n{}", apache(extra));
        let report = observed(&scratch, &text, symbol)?;
        let profile = contract(&report, &scratch);
        assert!(
            migration::compile(report, profile.as_bytes())
                .candidate()
                .is_none(),
            "unqualified loading or behavior accepted: {symbol}"
        );
    }
    let text = apache("LoadModule headers_module modules/mod_headers.so");
    let report = observed(&scratch, &text, "headers_module")?;
    assert!(
        migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn compiled_module_policy_requires_observations_apache_and_native_scope() -> Result {
    let scratch = common::Scratch::new()?;
    let text = format!(
        "LoadModule headers_module modules/mod_headers.so\n{}",
        apache("")
    );
    let report = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(report.clone(), contract(&report, &scratch).as_bytes());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_MODULE_CONTRACT")
    );
    let report = observed(&scratch, &text, "headers_module")?;
    let unknown = contract(&report, &scratch).replace("zubio_compiled_modules_v1", "unknown");
    assert!(
        migration::compile(report.clone(), unknown.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_MODULE_CONTRACT")
    );
    let fallback = fallback_deployment(
        &report,
        scratch.path(),
        scopes(&report)[0],
        "transport='tcp'\naddress='127.0.0.1:28080'",
    )
    .replace(
        "frontend_policy = 'zubio_strict_v1'",
        "frontend_policy = 'zubio_strict_v1'\nmodule_policy='zubio_compiled_modules_v1'",
    );
    assert!(
        migration::compile(report, fallback.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_MODULE_CONTRACT")
    );
    let report = inspect(&scratch, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(report.clone(), contract(&report, &scratch).as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_MODULE_CONTRACT")
    );
    Ok(())
}
