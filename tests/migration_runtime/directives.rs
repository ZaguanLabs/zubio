use super::*;

#[test]
fn observed_directive_branches_preserve_active_authentication_and_access() -> Result {
    let scratch = common::Scratch::new()?;
    for requirement in ["ip 192.0.2.0/24", "valid-user"] {
        let text = apache(&format!(
            "<Location />\nAuthMerging Off\n<IfDirective Require>\nRequire {requirement}\n</IfDirective>\n</Location>\n<IfDirective MissingDirective>\nProxyRequests On\n</IfDirective>"
        ));
        let base = inspect(&scratch, SourceKind::Apache, &text)?;
        let checks = [("Require", true), ("MissingDirective", false)].map(|(name, present)| {
            serde_json::json!({"name":name,"present":present,"module_loads":[],
                "server_sha256":"b".repeat(64),"observation_sha256":"d".repeat(64),
                "module_inventory_sha256":"e".repeat(64)})
        });
        let evidence = serde_json::to_vec(&serde_json::json!({"schema_version":4,
            "source_sha256":base.source_sha256,"server_sha256":"b".repeat(64),
            "observation_sha256":"c".repeat(64),"loaded_modules":["core_module"],
            "module_aliases":[],"absent_modules":[],"directive_checks":checks}))?;
        let report = discovery::inspect_with_modules(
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
        let scope = scopes(&report)[0];
        let profile = deployment(&report, scratch.path(), &[(scope, "http://public.test")]);
        let compiled = migration::compile(report, profile.as_bytes());
        if requirement == "valid-user" {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.scope == Some(scope))
            );
        } else {
            assert!(
                compiled.report.candidate_ready && compiled.report.compatible,
                "{compiled:?}"
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("candidate")?)?;
            assert_eq!(
                native["sites"][0]["routes"][0]["access"]["allow"][0].as_str(),
                Some("192.0.2.0/24")
            );
        }
    }
    Ok(())
}
