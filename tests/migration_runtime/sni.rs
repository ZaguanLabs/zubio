use super::*;

fn contract(source: &Report, scratch: &common::Scratch) -> String {
    deployment(
        source,
        scratch.path(),
        &[(scopes(source)[0], "http://public.test")],
    )
    .replacen(
        "frontend_policy",
        "sni_policy='zubio_strict_sni_v1'\nfrontend_policy",
        1,
    )
}

#[test]
fn sni_policy_replacement_is_explicit_and_does_not_emit_runtime_relaxations() -> Result {
    let s = common::Scratch::new()?;
    for mode in ["strict", "secure", "authonly", "insecure", "AUTHONLY"] {
        let text = format!("SSLVHostSNIPolicy {mode}\n{}", apache(""));
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let default = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let default = migration::compile(source.clone(), default.as_bytes());
        assert!(!default.report.candidate_ready);
        let chosen = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(chosen.report.candidate_ready, "{:?}", chosen.report.issues);
        let rule = chosen
            .report
            .rules
            .iter()
            .find(|r| r.rule == 1)
            .ok_or("rule")?;
        assert_eq!(rule.code, "S_NATIVE_SNI_POLICY");
        assert_eq!(rule.generated, ["sites[0]"]);
        assert!(rule.inactive_scopes.is_empty());
        assert_eq!(chosen.report.source.source_sha256, source.source_sha256);
        // Keep occurrence IDs stable while comparing with another mandatory
        // runtime invariant that emits no configurable relaxation.
        let baseline = inspect(
            &s,
            SourceKind::Apache,
            &format!("TraceEnable Off\n{}", apache("")),
        )?;
        let plain = migration::compile(
            baseline.clone(),
            deployment(
                &baseline,
                s.path(),
                &[(scopes(&baseline)[0], "http://public.test")],
            )
            .as_bytes(),
        );
        assert_eq!(chosen.candidate(), plain.candidate());
        assert!(
            chosen
                .report
                .policy_differences
                .iter()
                .any(|s| s.contains("cross-site connection reuse"))
        );
    }
    Ok(())
}

#[test]
fn sni_contract_keeps_unknown_contexts_duplicates_and_other_tls_policy_blocking() -> Result {
    let s = common::Scratch::new()?;
    for text in [
        format!("SSLVHostSNIPolicy unknown\n{}", apache("")),
        format!("SSLVHostSNIPolicy authonly extra\n{}", apache("")),
        format!("SSLVHostSNIPolicy ${{MODE}}\n{}", apache("")),
        format!(
            "SSLVHostSNIPolicy strict\nSSLVHostSNIPolicy authonly\n{}",
            apache("")
        ),
        apache("SSLVHostSNIPolicy authonly"),
        format!(
            "<Directory /private>\nSSLVHostSNIPolicy authonly\n</Directory>\n{}",
            apache("")
        ),
        format!(
            "<IfDirective SSLVHostSNIPolicy>\nSSLVHostSNIPolicy authonly\n</IfDirective>\n{}",
            apache("")
        ),
        format!(
            "<IfDefine UNKNOWN>\nSSLVHostSNIPolicy authonly\n</IfDefine>\n{}",
            apache("")
        ),
    ] {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(!compiled.report.candidate_ready, "{text}");
        assert!(
            !compiled
                .report
                .rules
                .iter()
                .any(|r| r.code == "S_NATIVE_SNI_POLICY")
        );
    }
    for other in [
        "SSLVerifyClient require",
        "SSLVerifyClient optional",
        "SSLVerifyClient none",
        "SSLCACertificateFile /not-opened/ca.pem",
        "SSLProtocol TLSv1.2",
        "SSLCipherSuite DEFAULT",
        "SSLStrictSNIVHostCheck On",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &format!("SSLVHostSNIPolicy authonly\n{}", apache(other)),
        )?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(!compiled.report.candidate_ready, "{other}");
        assert!(
            compiled
                .report
                .rules
                .iter()
                .any(|r| r.code == "S_NATIVE_SNI_POLICY")
        );
        assert!(compiled.candidate().is_none());
    }
    Ok(())
}

#[test]
fn observed_directive_wrapper_preserves_sni_policy_provenance() -> Result {
    let s = common::Scratch::new()?;
    let text = format!(
        "<IfDirective SSLVHostSNIPolicy>\nSSLVHostSNIPolicy authonly\n</IfDirective>\n{}",
        apache("")
    );
    let base = inspect(&s, SourceKind::Apache, &text)?;
    let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":4,
        "source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),
        "observation_sha256":"c".repeat(64),"loaded_modules":["core_module"],
        "module_aliases":[],"absent_modules":[],"directive_checks":[{
            "name":"SSLVHostSNIPolicy","present":true,"module_loads":[],
            "server_sha256":"b".repeat(64),"observation_sha256":"d".repeat(64),
            "module_inventory_sha256":"e".repeat(64)}]}))?;
    let source = discovery::inspect_with_modules(
        Options {
            kind: SourceKind::Apache,
            source: s.path().join("source/server.conf"),
            root: Some(s.path().join("source")),
            snapshot_root: None,
            server_root: None,
            budgets: Budgets::default(),
        },
        &evidence,
    )?;
    let c = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(c.report.source.rules[1].parent, Some(1));
    assert_eq!(c.report.rules[0].code, "S_DIRECTIVE_TRUE");
    assert_eq!(c.report.rules[1].code, "S_NATIVE_SNI_POLICY");
    Ok(())
}

#[test]
fn sni_contract_rejects_unknown_values_non_apache_and_fallback() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(&s, SourceKind::Apache, &apache(""))?;
    for value in ["zubio_strict_sni_v2", "authonly", ""] {
        let p = contract(&source, &s).replace("zubio_strict_sni_v1", value);
        let c = migration::compile(source.clone(), p.as_bytes());
        assert!(c.report.issues.iter().any(|i| i.code == "E_SNI_CONTRACT"));
    }
    let p = contract(&source, &s).replace("mode = 'native'", "mode = 'apache_fallback'");
    let c = migration::compile(source, p.as_bytes());
    assert!(c.report.issues.iter().any(|i| i.code == "E_SNI_CONTRACT"));
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    let c = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(c.report.issues.iter().any(|i| i.code == "E_SNI_CONTRACT"));
    Ok(())
}
