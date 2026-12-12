#![forbid(unsafe_code)]

#[path = "discovery_access/mod.rs"]
mod access_inventory;
#[path = "discovery_alias_targets/mod.rs"]
mod alias_target_types;
mod common;
#[path = "discovery_directives/mod.rs"]
mod directive_checks;

fn observed_modules(source: &discovery::Report, loaded: &[&str]) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "schema_version":1, "source_sha256":source.source_sha256,
        "server_sha256":"b".repeat(64), "observation_sha256":"c".repeat(64),
        "loaded_modules":loaded,
    }))
}

fn alias_evidence(
    source: &discovery::Report,
    load_path: &str,
) -> serde_json::Result<serde_json::Value> {
    let mut evidence: serde_json::Value =
        serde_json::from_slice(&observed_modules(source, &["fixture_module"])?)?;
    evidence["schema_version"] = 2.into();
    evidence["module_aliases"] = serde_json::json!([{
        "source_name":"mod_fixture.c", "symbol":"fixture_module", "load_path":load_path,
        "module_sha256":"d".repeat(64), "observation_sha256":"e".repeat(64),
        "server_sha256":"b".repeat(64),
    }]);
    Ok(evidence)
}

fn absence_evidence(source: &discovery::Report) -> serde_json::Result<serde_json::Value> {
    let mut evidence: serde_json::Value =
        serde_json::from_slice(&observed_modules(source, &["fixture_module"])?)?;
    evidence["schema_version"] = 3.into();
    evidence["module_aliases"] = serde_json::json!([]);
    evidence["absent_modules"] = serde_json::json!([{
        "source_name":"missing_module", "server_sha256":"b".repeat(64),
        "observation_sha256":"d".repeat(64), "module_inventory_sha256":"e".repeat(64),
    }]);
    Ok(evidence)
}

#[test]
fn explicit_module_absence_prunes_only_bound_identities_and_preserves_witnesses()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf","<IfModule !missing_module>\nInclude child.conf\n</IfModule>\n<IfModule missing_module>\nInclude must-not-read.conf\n</IfModule>\n<IfModule !other_module>\nInclude still-unknown.conf\n</IfModule>\n<IfDefine UNKNOWN>\n<IfModule !missing_module>\nInclude still-unknown.conf\n</IfModule>\n</IfDefine>\n")?;
    s.write("child.conf", "Require valid-user\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let evidence = absence_evidence(&base)?;
    let resolved = discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&evidence)?)?;
    assert!(resolved.diagnostics.is_empty());
    assert_eq!(resolved.files.len(), 2);
    let proof = resolved.module_resolution.as_ref().ok_or("missing proof")?;
    assert_eq!(proof.observed_absence_count, Some(1));
    assert_eq!(
        proof
            .conditions
            .iter()
            .map(|c| (c.result, c.loaded_by, c.alias, c.absence))
            .collect::<Vec<_>>(),
        [(true, None, None, Some(1)), (false, None, None, Some(1))]
    );
    let json = serde_json::to_string(&resolved)?;
    assert!(
        !json.contains("missing_module") && !format!("{resolved:?}").contains("missing_module")
    );
    for key in ["observation_sha256", "module_inventory_sha256"] {
        let mut changed = evidence.clone();
        changed["absent_modules"][0][key] = "f".repeat(64).into();
        assert_ne!(
            resolved.source_sha256,
            discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&changed)?)?
                .source_sha256
        );
    }
    s.write("input.conf","LoadModule missing_module observed.so\n<IfModule !missing_module>\nInclude must-not-read.conf\n</IfModule>\n")?;
    let base = discovery::inspect(opts.clone())?;
    let evidence = absence_evidence(&base)?;
    let unresolved = discovery::inspect_with_modules(opts, &serde_json::to_vec(&evidence)?)?;
    assert!(
        unresolved
            .module_resolution
            .as_ref()
            .ok_or("missing proof")?
            .conditions
            .is_empty()
    );
    Ok(())
}

#[test]
fn module_absence_schema_rejects_conflicts_unbound_observations_and_version_confusion()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf","LoadModule fixture_module observed.so\n<IfModule !missing_module>\nRequire valid-user\n</IfModule>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let valid = absence_evidence(&base)?;
    let mut bad = vec![];
    for (field, value) in [
        ("source_name", serde_json::json!("../missing_module")),
        ("source_name", serde_json::json!("!missing_module")),
        ("source_name", serde_json::json!("MISSING")),
        ("source_name", serde_json::json!("fixture_module")),
        ("server_sha256", serde_json::json!("a".repeat(64))),
        ("observation_sha256", serde_json::json!("bad")),
        ("module_inventory_sha256", serde_json::json!("bad")),
        ("condition_override", serde_json::json!(true)),
    ] {
        let mut value_object = valid.clone();
        value_object["absent_modules"][0][field] = value;
        bad.push(value_object);
    }
    for version in [1, 2, 4] {
        let mut v = valid.clone();
        v["schema_version"] = version.into();
        bad.push(v);
    }
    for value in [serde_json::Value::Null, serde_json::json!([])] {
        let mut v = valid.clone();
        v["absent_modules"] = value;
        bad.push(v);
    }
    let mut v = valid.clone();
    v["absent_modules"] =
        serde_json::json!([valid["absent_modules"][0], valid["absent_modules"][0]]);
    bad.push(v);
    let mut v = valid.clone();
    let mut other = valid["absent_modules"][0].clone();
    other["source_name"] = "mod_other.c".into();
    other["module_inventory_sha256"] = "a".repeat(64).into();
    v["absent_modules"] = serde_json::json!([valid["absent_modules"][0], other]);
    bad.push(v);
    let mut v = valid.clone();
    v["module_aliases"] = alias_evidence(&base, "observed.so")?["module_aliases"].clone();
    v["absent_modules"][0]["source_name"] = "mod_fixture.c".into();
    bad.push(v);
    for value in bad {
        assert!(
            discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&value)?).is_err()
        );
    }
    for identity in ["prefork.c", "mod_php.c", "php_module"] {
        let mut v = valid.clone();
        v["absent_modules"][0]["source_name"] = identity.into();
        assert!(discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&v)?).is_ok());
    }
    Ok(())
}

#[test]
fn bound_source_aliases_preserve_order_provenance_and_active_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf", "<IfModule !mod_fixture.c>\nRequire before-still-unknown\n</IfModule>\nLoadModule fixture_module modules/not-executed.so\n<IfModule mod_fixture.c>\nInclude child.conf\n</IfModule>\n<IfModule !mod_fixture.c>\nInclude must-not-read.conf\n</IfModule>\n<IfModule MOD_FIXTURE.c>\nRequire case-still-unknown\n</IfModule>\n")?;
    s.write("child.conf", "Require valid-user\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let evidence = alias_evidence(&base, "modules/not-executed.so")?;
    let resolved = discovery::inspect_with_modules(opts, &serde_json::to_vec(&evidence)?)?;
    assert!(resolved.diagnostics.is_empty());
    assert_eq!(resolved.files.len(), 2);
    let proof = resolved.module_resolution.as_ref().ok_or("missing proof")?;
    assert_eq!(proof.observed_alias_count, Some(1));
    assert_eq!(
        proof
            .conditions
            .iter()
            .map(|c| (c.result, c.alias))
            .collect::<Vec<_>>(),
        [(true, Some(1)), (false, Some(1))]
    );
    assert!(
        proof
            .conditions
            .iter()
            .all(|c| c.loaded_by.is_some_and(|id| id < c.rule))
    );
    assert_eq!(
        resolved
            .rules
            .iter()
            .filter(|r| r.block && r.code == "E_CONDITIONAL")
            .count(),
        2
    );
    let auth = resolved
        .rules
        .iter()
        .find(|r| r.directive == "Require" && !r.include_chain.is_empty())
        .ok_or("missing auth")?;
    assert_eq!(auth.parent, Some(proof.conditions[0].rule));
    assert_eq!(auth.code, "R_BEHAVIOR");
    let json = serde_json::to_string(&resolved)?;
    for value in [
        "mod_fixture.c",
        "fixture_module",
        "modules/not-executed.so",
        "valid-user",
    ] {
        assert!(!json.contains(value) && !format!("{resolved:?}").contains(value));
    }
    let mut changed = evidence;
    changed["module_aliases"][0]["module_sha256"] = "f".repeat(64).into();
    assert_ne!(
        resolved.source_sha256,
        discovery::inspect_with_modules(
            options(&s, "input.conf", SourceKind::Apache),
            &serde_json::to_vec(&changed)?
        )?
        .source_sha256
    );
    Ok(())
}

#[test]
fn source_aliases_need_the_earliest_eligible_literal_load_path()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    for text in [
        "LoadModule fixture_module other.so\nLoadModule fixture_module expected.so\n<IfModule mod_fixture.c>\nInclude missing.conf\n</IfModule>\n",
        "<Directory /private>\nLoadModule fixture_module expected.so\n</Directory>\n<IfModule mod_fixture.c>\nInclude missing.conf\n</IfModule>\n",
        "<IfDefine UNKNOWN>\nLoadModule fixture_module expected.so\n</IfDefine>\n<IfModule mod_fixture.c>\nInclude missing.conf\n</IfModule>\n",
        "<IfModule mod_fixture.c>\nInclude missing.conf\n</IfModule>\nLoadModule fixture_module expected.so\n",
        "<IfModule mod_fixture.c>\nInclude missing.conf\n</IfModule>\n",
    ] {
        s.write("input.conf", text)?;
        let opts = options(&s, "input.conf", SourceKind::Apache);
        let base = discovery::inspect(opts.clone())?;
        let evidence = alias_evidence(&base, "expected.so")?;
        let resolved = discovery::inspect_with_modules(opts, &serde_json::to_vec(&evidence)?)?;
        assert!(
            resolved
                .module_resolution
                .as_ref()
                .ok_or("missing resolution")?
                .conditions
                .is_empty()
        );
        assert!(
            !resolved
                .rules
                .iter()
                .any(|r| r.code.starts_with("E_INCLUDE_"))
        );
    }
    Ok(())
}

#[test]
fn source_alias_schema_rejects_unbound_ambiguous_and_version_confused_facts()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf","LoadModule fixture_module expected.so\n<IfModule mod_fixture.c>\nRequire valid-user\n</IfModule>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let valid = alias_evidence(&base, "expected.so")?;
    let mut bad = vec![];
    for (field, value) in [
        ("source_name", serde_json::json!("../mod_fixture.c")),
        ("symbol", serde_json::json!("unobserved_module")),
        ("server_sha256", serde_json::json!("a".repeat(64))),
        ("module_sha256", serde_json::json!("bad")),
        ("observation_sha256", serde_json::json!("bad")),
        ("load_path", serde_json::json!("${UNKNOWN}")),
        ("load_path", serde_json::json!("bad\npath")),
        ("load_path", serde_json::json!("")),
        ("load_path", serde_json::json!("x".repeat(4097))),
        ("override_condition", serde_json::json!(true)),
    ] {
        let mut v = valid.clone();
        v["module_aliases"][0][field] = value;
        bad.push(v);
    }
    let mut v = valid.clone();
    v["schema_version"] = 1.into();
    bad.push(v);
    for value in [serde_json::Value::Null, serde_json::json!([])] {
        let mut v = valid.clone();
        v["module_aliases"] = value;
        bad.push(v);
    }
    let mut v = valid.clone();
    v["module_aliases"] =
        serde_json::json!([valid["module_aliases"][0], valid["module_aliases"][0]]);
    bad.push(v);
    let mut v = valid.clone();
    let mut other = v["module_aliases"][0].clone();
    other["source_name"] = "mod_other.c".into();
    v["module_aliases"]
        .as_array_mut()
        .ok_or("missing aliases")?
        .push(other);
    bad.push(v);
    let mut v = valid.clone();
    v["loaded_modules"] = serde_json::json!(["fixture_module", "other_module"]);
    let mut other = v["module_aliases"][0].clone();
    other["symbol"] = "other_module".into();
    v["module_aliases"]
        .as_array_mut()
        .ok_or("missing aliases")?
        .push(other);
    bad.push(v);
    for v in bad {
        assert!(discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&v)?).is_err());
    }
    Ok(())
}

#[test]
fn observed_module_conditions_bind_assets_and_keep_original_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let first = common::Scratch::new()?;
    let second = common::Scratch::new()?;
    let mut hashes = vec![];
    for s in [&first, &second] {
        s.write("etc/httpd/httpd.conf", "ServerRoot /etc/httpd\nLoadModule fixture_module modules/not-executed.so\n<IfModule fixture_module>\nTypesConfig mime.types\nInclude child.conf\n</IfModule>\n<IfModule !fixture_module>\nInclude /must-not-be-read.conf\nRequire private-inactive-value\n</IfModule>\n<IfModule missing_module>\nInclude /still-unresolved.conf\n</IfModule>\n<IfModule mod_fixture.c>\nRequire valid-user\n</IfModule>\n")?;
        s.write(
            "etc/httpd/mime.types",
            "application/x-private-observed-type txt\n",
        )?;
        s.write(
            "etc/httpd/child.conf",
            "Header always set X-Observed private-value\n",
        )?;
        let opts = snapshot(s, "etc/httpd/httpd.conf", SourceKind::Apache);
        let base = discovery::inspect(opts.clone())?;
        assert_eq!(base.files.len(), 1);
        assert!(base.mime_files.is_empty() && base.module_resolution.is_none());
        let evidence = observed_modules(&base, &["fixture_module"])?;
        let resolved = discovery::inspect_with_modules(opts.clone(), &evidence)?;
        assert!(resolved.diagnostics.is_empty());
        assert_eq!(resolved.files.len(), 2);
        assert_eq!(resolved.mime_files.len(), 1);
        let resolution = resolved
            .module_resolution
            .as_ref()
            .ok_or("missing module resolution")?;
        assert_eq!(resolution.observed_module_count, 1);
        assert_eq!(
            resolution
                .conditions
                .iter()
                .map(|c| c.result)
                .collect::<Vec<_>>(),
            [true, false]
        );
        assert!(
            resolution
                .conditions
                .iter()
                .all(|c| c.loaded_by.is_some_and(|id| id < c.rule))
        );
        let condition = resolution.conditions[0].rule;
        let header = resolved
            .rules
            .iter()
            .find(|r| r.directive == "Header")
            .ok_or("missing included rule")?;
        assert_eq!(header.parent, Some(condition));
        assert_eq!(header.include_chain.len(), 1);
        assert_eq!(
            resolved
                .rules
                .iter()
                .filter(|r| r.code == "E_CONDITIONAL" && r.block)
                .count(),
            2
        );
        assert!(!resolved.rules.iter().any(|r| r.code == "E_INCLUDE_MISSING"));
        assert_ne!(base.source_sha256, resolved.source_sha256);
        let json = serde_json::to_string(&resolved)?;
        let debug = format!("{resolved:?}");
        for private in [
            "fixture_module",
            "private-inactive-value",
            "private-value",
            "application/x-private-observed-type",
        ] {
            assert!(!json.contains(private) && !debug.contains(private));
        }
        hashes.push(resolved.source_sha256.clone());
        s.write("etc/httpd/mime.types", "text/plain txt\n")?;
        assert_ne!(
            resolved.source_sha256,
            discovery::inspect_with_modules(opts, &evidence)?.source_sha256
        );
    }
    assert_eq!(hashes[0], hashes[1]);
    Ok(())
}

#[test]
fn observed_modules_never_infer_absence_late_loads_or_unknown_contexts()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf", "<IfModule fixture_module>\nInclude missing-before.conf\n</IfModule>\n<IfModule !absent_module>\nRequire all granted\n</IfModule>\n<Directory /private>\nLoadModule scoped_module not-executed.so\n</Directory>\n<IfModule scoped_module>\nInclude missing-scoped.conf\n</IfModule>\nLoadModule fixture_module not-executed.so\n<IfDefine UNKNOWN>\n<IfModule fixture_module>\nRequire valid-user\n</IfModule>\n</IfDefine>\n<IfModule fixture_module>\nHeader always set X-Known observed\n</IfModule>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let evidence = observed_modules(&base, &["fixture_module", "scoped_module"])?;
    let resolved = discovery::inspect_with_modules(opts, &evidence)?;
    assert_eq!(
        resolved
            .module_resolution
            .as_ref()
            .ok_or("missing resolution")?
            .conditions
            .len(),
        1
    );
    assert_eq!(
        resolved
            .rules
            .iter()
            .filter(|r| r.code == "E_CONDITIONAL" && r.block)
            .count(),
        5
    );
    assert!(
        !resolved
            .rules
            .iter()
            .any(|r| r.code.starts_with("E_INCLUDE_"))
    );
    assert_eq!(
        resolved
            .rules
            .iter()
            .find(|r| r.directive == "Header")
            .ok_or("missing known header")?
            .code,
        "R_BEHAVIOR"
    );
    Ok(())
}

#[test]
fn module_evidence_rejects_stale_oversized_duplicate_and_override_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf", "LoadModule fixture_module not-executed.so\n<IfModule fixture_module>\nRequire all denied\n</IfModule>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let valid = observed_modules(&base, &["fixture_module"])?;
    let mut duplicate: serde_json::Value = serde_json::from_slice(&valid)?;
    duplicate["loaded_modules"] = serde_json::json!(["fixture_module", "fixture_module"]);
    let mut override_input: serde_json::Value = serde_json::from_slice(&valid)?;
    override_input["ignore_conditions"] = true.into();
    let mut alias: serde_json::Value = serde_json::from_slice(&valid)?;
    alias["loaded_modules"] = serde_json::json!(["mod_fixture.c"]);
    let mut count: serde_json::Value = serde_json::from_slice(&valid)?;
    count["loaded_modules"] = (0..257)
        .map(|i| format!("test{i}_module"))
        .collect::<Vec<_>>()
        .into();
    for bytes in [
        vec![b' '; 65_537],
        serde_json::to_vec(&duplicate)?,
        serde_json::to_vec(&override_input)?,
        serde_json::to_vec(&alias)?,
        serde_json::to_vec(&count)?,
    ] {
        assert!(discovery::inspect_with_modules(opts.clone(), &bytes).is_err());
    }
    s.write("input.conf", "LoadModule fixture_module changed.so\n")?;
    assert!(discovery::inspect_with_modules(opts.clone(), &valid).is_err());
    let mut nginx = opts;
    nginx.kind = SourceKind::Nginx;
    assert!(discovery::inspect_with_modules(nginx, &valid).is_err());
    Ok(())
}

#[test]
fn module_evidence_cli_is_explicit_redacted_and_preserves_namespace_confinement()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    let s = common::Scratch::new()?;
    s.write("etc/httpd/httpd.conf", "ServerRoot /etc/httpd\nLoadModule fixture_module not-executed.so\n<IfModule fixture_module>\nTypesConfig /missing/outside.types\n</IfModule>\n")?;
    let opts = snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache);
    let base = discovery::inspect(opts)?;
    let evidence = observed_modules(&base, &["fixture_module"])?;
    let path = s.write("modules.json", std::str::from_utf8(&evidence)?)?;
    let output = Command::new(common::tool_binary("zubio-migrate"))
        .args(["apache", "--inspect", "--source"])
        .arg(s.path().join("etc/httpd/httpd.conf"))
        .arg("--snapshot-root")
        .arg(s.path())
        .arg("--apache-modules")
        .arg(&path)
        .arg("--json")
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let data: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(data["module_resolution"]["conditions"][0]["result"], true);
    assert!(
        data["rules"]
            .as_array()
            .ok_or("missing rules")?
            .iter()
            .any(|r| r["code"] == "E_MIME_SOURCE")
    );
    assert!(!String::from_utf8(output.stdout)?.contains("fixture_module"));
    let output = Command::new(common::tool_binary("zubio-migrate"))
        .args(["nginx", "--inspect", "--source"])
        .arg(s.path().join("does-not-exist.conf"))
        .arg("--apache-modules")
        .arg(path)
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8(output.stderr)?.contains("E_ARGUMENT"));
    Ok(())
}

#[test]
fn apache_mime_assets_bind_snapshot_bytes_without_disclosing_or_executing_data()
-> Result<(), Box<dyn std::error::Error>> {
    let first = common::Scratch::new()?;
    let second = common::Scratch::new()?;
    for s in [&first, &second] {
        s.write(
            "etc/httpd/httpd.conf",
            "TypesConfig mime.types\nServerRoot /etc/httpd\n",
        )?;
        s.write(
            "etc/httpd/mime.types",
            "application/x-private-mime-fixture txt\n# data, not executable configuration\n",
        )?;
    }
    let inspect = |s: &common::Scratch| {
        discovery::inspect(snapshot(s, "etc/httpd/httpd.conf", SourceKind::Apache))
    };
    let original = inspect(&first)?;
    assert_eq!(original.mime_files.len(), 1);
    assert_eq!(original.mime_files[0].source.path, "/etc/httpd/mime.types");
    assert_eq!(original.source_sha256, inspect(&second)?.source_sha256);
    assert!(!serde_json::to_string(&original)?.contains("application/x-private-mime-fixture"));
    assert!(!format!("{original:?}").contains("application/x-private-mime-fixture"));
    second.write("etc/httpd/mime.types", "text/plain txt\n")?;
    assert_ne!(original.source_sha256, inspect(&second)?.source_sha256);
    first.write("etc/httpd/mime.types", "Include /etc/passwd\n")?;
    let data = inspect(&first)?;
    assert_eq!(data.files.len(), 1);
    assert_eq!(data.rules.len(), 2);
    assert_eq!(data.mime_files.len(), 1);
    first.write(
        "types.conf",
        "http { types { application/x-private-mime-fixture txt; } }\n",
    )?;
    let nginx = discovery::inspect(options(&first, "types.conf", SourceKind::Nginx))?;
    assert!(nginx.rules.iter().any(|r| r.directive == "mime_type"));
    assert!(!serde_json::to_string(&nginx)?.contains("application/x-private-mime-fixture"));
    assert!(!format!("{nginx:?}").contains("application/x-private-mime-fixture"));
    Ok(())
}

#[test]
fn trusted_proxy_assets_bind_snapshots_and_cannot_escape_or_exceed_discovery_budgets()
-> Result<(), Box<dyn std::error::Error>> {
    let first = common::Scratch::new()?;
    let second = common::Scratch::new()?;
    for s in [&first, &second] {
        s.write(
            "etc/httpd/httpd.conf",
            "RemoteIPTrustedProxyList trusted.txt\nServerRoot /etc/httpd\n",
        )?;
        s.write(
            "etc/httpd/trusted.txt",
            "203.0.113.0/24 # private fixture text\n",
        )?;
    }
    let opts = |s: &common::Scratch| snapshot(s, "etc/httpd/httpd.conf", SourceKind::Apache);
    let original = discovery::inspect(opts(&first))?;
    assert_eq!(original.proxy_files.len(), 1);
    assert_eq!(
        original.proxy_files[0].source.path,
        "/etc/httpd/trusted.txt"
    );
    assert_eq!(
        original.source_sha256,
        discovery::inspect(opts(&second))?.source_sha256
    );
    assert!(!format!("{original:?}").contains("private fixture text"));
    assert!(!serde_json::to_string(&original)?.contains("203.0.113.0/24"));
    second.write("etc/httpd/trusted.txt", "198.51.100.0/24\n")?;
    assert_ne!(
        original.source_sha256,
        discovery::inspect(opts(&second))?.source_sha256
    );
    for budget in ["files", "bytes"] {
        let mut limited = opts(&first);
        if budget == "files" {
            limited.budgets.files = 1;
        } else {
            limited.budgets.total_bytes =
                std::fs::metadata(first.path().join("etc/httpd/httpd.conf"))?.len() + 1;
        }
        assert!(
            discovery::inspect(limited)?
                .rules
                .iter()
                .any(|r| r.code == "E_REMOTEIP_SOURCE")
        );
    }
    std::fs::remove_file(first.path().join("etc/httpd/trusted.txt"))?;
    assert!(
        discovery::inspect(opts(&first))?
            .rules
            .iter()
            .any(|r| r.code == "E_REMOTEIP_SOURCE")
    );
    std::os::unix::fs::symlink(
        second.path().join("etc/httpd/trusted.txt"),
        first.path().join("etc/httpd/trusted.txt"),
    )?;
    assert!(
        discovery::inspect(opts(&first))?
            .rules
            .iter()
            .any(|r| r.code == "E_REMOTEIP_SOURCE")
    );
    Ok(())
}

#[test]
fn apache_mime_assets_share_budgets_and_cannot_escape_or_fall_back_to_the_host()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let outside = common::Scratch::new()?;
    s.write(
        "etc/httpd/httpd.conf",
        "ServerRoot /etc/httpd\nTypesConfig /etc/httpd/mime.types\n",
    )?;
    let inspect = |options| discovery::inspect(options);
    let missing = inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert!(missing.rules.iter().any(|r| r.code == "E_MIME_SOURCE"));
    let external = outside.write("external.types", "text/plain txt\n")?;
    std::os::unix::fs::symlink(external, s.path().join("etc/httpd/mime.types"))?;
    let escaped = inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert!(escaped.rules.iter().any(|r| r.code == "E_MIME_SOURCE"));
    std::fs::remove_file(s.path().join("etc/httpd/mime.types"))?;
    s.write("etc/httpd/mime.types", "text/plain txt\n")?;
    let mut limited = snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache);
    limited.budgets.files = 1;
    assert!(
        inspect(limited)?
            .rules
            .iter()
            .any(|r| r.code == "E_MIME_SOURCE")
    );
    let mut limited = snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache);
    limited.budgets.total_bytes =
        std::fs::metadata(s.path().join("etc/httpd/httpd.conf"))?.len() + 1;
    assert!(
        inspect(limited)?
            .rules
            .iter()
            .any(|r| r.code == "E_MIME_SOURCE")
    );
    Ok(())
}

#[test]
fn source_fingerprint_is_portable_across_physical_snapshot_roots_and_tracks_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let first = common::Scratch::new()?;
    let second = common::Scratch::new()?;
    let inspect = |scratch: &common::Scratch| -> Result<_, Box<dyn std::error::Error>> {
        let source = scratch.write("etc/nginx/nginx.conf", "include /etc/nginx/site.conf;\n")?;
        Ok(zubio_migrate::discovery::inspect(
            zubio_migrate::discovery::Options {
                kind: zubio_migrate::discovery::SourceKind::Nginx,
                source,
                root: None,
                snapshot_root: Some(scratch.path().into()),
                server_root: None,
                budgets: zubio_migrate::discovery::Budgets::default(),
            },
        )?)
    };
    first.write("etc/nginx/site.conf", "http { server { deny all; } }\n")?;
    second.write("etc/nginx/site.conf", "http { server { deny all; } }\n")?;
    let original = inspect(&first)?;
    assert_eq!(original.source_sha256.len(), 64);
    assert_eq!(original.source_sha256, inspect(&second)?.source_sha256);
    second.write(
        "etc/nginx/site.conf",
        "http { server { deny 127.0.0.1; } }\n",
    )?;
    assert_ne!(original.source_sha256, inspect(&second)?.source_sha256);
    Ok(())
}

use common::Scratch;
use zubio_migrate::discovery::{self, Budgets, Disposition, Options, SourceKind};

fn options(scratch: &Scratch, source: &str, kind: SourceKind) -> Options {
    Options {
        kind,
        source: scratch.path().join(source),
        root: Some(scratch.path().into()),
        snapshot_root: None,
        server_root: if kind == SourceKind::Apache {
            Some(scratch.path().into())
        } else {
            None
        },
        budgets: Budgets::default(),
    }
}

fn snapshot(scratch: &Scratch, source: &str, kind: SourceKind) -> Options {
    let mut options = options(scratch, source, kind);
    options.root = None;
    options.snapshot_root = Some(scratch.path().into());
    options.server_root = None;
    options
}

#[test]
fn include_globs_require_explicit_dots_and_block_unmodeled_escape_classes()
-> Result<(), Box<dyn std::error::Error>> {
    for kind in [SourceKind::Apache, SourceKind::Nginx] {
        let s = Scratch::new()?;
        let directive = if kind == SourceKind::Apache {
            "Include"
        } else {
            "include"
        };
        let end = if kind == SourceKind::Apache {
            "\n"
        } else {
            ";\n"
        };
        s.write("source.conf", &format!("{directive} /opt/*.conf{end}"))?;
        s.write(
            "opt/visible.conf",
            if kind == SourceKind::Apache {
                "Require all denied\n"
            } else {
                "deny all;\n"
            },
        )?;
        s.write("opt/.hidden.conf", "HiddenDirective private-value\n")?;
        let report = discovery::inspect(snapshot(&s, "source.conf", kind))?;
        assert_eq!(report.files.len(), 2);
        assert!(
            !report
                .files
                .iter()
                .any(|f| f.path.ends_with("/.hidden.conf"))
        );
        s.write("source.conf", &format!("{directive} /opt/.*.conf{end}"))?;
        let report = discovery::inspect(snapshot(&s, "source.conf", kind))?;
        assert!(
            report
                .files
                .iter()
                .any(|f| f.path.ends_with("/.hidden.conf"))
        );
        for pattern in ["\\*.conf", "[[:alpha:]]*.conf"] {
            s.write("source.conf", &format!("{directive} /opt/{pattern}{end}"))?;
            let report = discovery::inspect(snapshot(&s, "source.conf", kind))?;
            assert_eq!(report.files.len(), 1);
            assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_PATTERN"));
        }
    }
    Ok(())
}

#[test]
fn apache_legacy_section_annotations_are_reviewed_and_commented_includes_are_not_read()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("httpd.conf", "# continued note \\\nInclude forbidden.conf\n<FilesMatch \"private\\.cfg$\"> # old annotation\nRequire all denied\n</FilesMatch>\n")?;
    s.write("forbidden.conf", "PrivateDirective credential\n")?;
    let report = discovery::inspect(options(&s, "httpd.conf", SourceKind::Apache))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.files.len(), 1);
    assert!(report.rules.iter().any(|r| r.directive == "FilesMatch"
        && r.code == "R_APACHE_SECTION_SUFFIX"
        && r.disposition == Disposition::ReviewRequired));
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "Require" && r.parent.is_some())
    );
    assert!(!report.rules.iter().any(|r| r.directive == "Include"));
    assert!(!report.deployable);
    Ok(())
}

#[test]
fn apache_snapshot_keeps_original_absolute_and_server_root_include_semantics()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let text = "ServerRoot /etc/httpd\nInclude conf.d/site.conf\nInclude /opt/shared.conf\n";
    let main = s.write("etc/httpd/conf/httpd.conf", text)?;
    s.write(
        "etc/httpd/conf.d/site.conf",
        "<VirtualHost *:80>\nServerName app.test\n</VirtualHost>\n",
    )?;
    s.write("opt/shared.conf", "Require all denied\n")?;
    let report = discovery::inspect(snapshot(
        &s,
        "etc/httpd/conf/httpd.conf",
        SourceKind::Apache,
    ))?;
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(report.report_version, 2);
    assert_eq!(report.snapshot_root.as_deref(), s.path().to_str());
    assert_eq!(
        report
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        [
            "/etc/httpd/conf/httpd.conf",
            "/etc/httpd/conf.d/site.conf",
            "/opt/shared.conf"
        ]
    );
    assert!(
        report
            .rules
            .iter()
            .filter(|r| r.directive == "Include")
            .all(|r| r.disposition == Disposition::Supported)
    );
    let name = report
        .rules
        .iter()
        .find(|r| r.directive == "ServerName")
        .ok_or("missing name")?;
    assert_eq!(name.location.file, "/etc/httpd/conf.d/site.conf");
    assert_eq!(name.include_chain[0].file, "/etc/httpd/conf/httpd.conf");
    assert_eq!(
        name.parent,
        report
            .rules
            .iter()
            .find(|r| r.directive == "VirtualHost")
            .map(|r| r.id)
    );
    assert!(report.files.iter().all(|f| {
        f.snapshot_path
            .as_ref()
            .is_some_and(|path| std::path::Path::new(path).starts_with(s.path()))
    }));
    assert_eq!(std::fs::read_to_string(main)?, text);
    Ok(())
}

#[test]
fn nginx_snapshot_uses_original_configuration_prefix_for_nested_includes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "etc/nginx/nginx.conf",
        "http { include /etc/nginx/sites/*.conf; }",
    )?;
    s.write(
        "etc/nginx/sites/site.conf",
        "server { include common.conf; }",
    )?;
    s.write("etc/nginx/common.conf", "deny all;")?;
    let report = discovery::inspect(snapshot(&s, "etc/nginx/nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.files.len(), 3);
    let deny = report
        .rules
        .iter()
        .find(|r| r.directive == "deny")
        .ok_or("missing deny")?;
    assert_eq!(deny.location.file, "/etc/nginx/common.conf");
    assert_eq!(
        deny.include_chain
            .iter()
            .map(|l| l.file.as_str())
            .collect::<Vec<_>>(),
        ["/etc/nginx/nginx.conf", "/etc/nginx/sites/site.conf"]
    );
    assert_eq!(
        deny.parent,
        report
            .rules
            .iter()
            .find(|r| r.directive == "server")
            .map(|r| r.id)
    );
    Ok(())
}

#[test]
fn absolute_snapshot_references_never_fall_back_to_real_host_files()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let outside = Scratch::new()?;
    let host = outside.write("host.conf", "HostOnlyDirective hidden-credential\n")?;
    s.write(
        "etc/httpd/httpd.conf",
        &format!("Include {}\n", host.display()),
    )?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 1);
    assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_MISSING"));
    assert!(!format!("{report:?}").contains("hidden-credential"));
    let mirrored = host
        .strip_prefix("/")?
        .to_str()
        .ok_or("non-UTF8 fixture path")?;
    s.write(mirrored, "Require all denied\n")?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 2);
    assert!(report.rules.iter().any(|r| r.directive == "Require"));
    assert!(
        !report
            .rules
            .iter()
            .any(|r| r.directive == "HostOnlyDirective")
    );
    assert_eq!(
        std::fs::read_to_string(host)?,
        "HostOnlyDirective hidden-credential\n"
    );
    Ok(())
}

#[test]
fn snapshot_symlink_escapes_are_blocked_for_files_and_glob_directories()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let outside = Scratch::new()?;
    let secret = outside.write("secret.conf", "SecretDirective private-value\n")?;
    s.write(
        "etc/nginx/nginx.conf",
        "include /etc/nginx/escape.conf; include /etc/nginx/escape-dir/*.conf;",
    )?;
    std::os::unix::fs::symlink(secret, s.path().join("etc/nginx/escape.conf"))?;
    std::os::unix::fs::symlink(outside.path(), s.path().join("etc/nginx/escape-dir"))?;
    let report = discovery::inspect(snapshot(&s, "etc/nginx/nginx.conf", SourceKind::Nginx))?;
    assert_eq!(report.files.len(), 1);
    assert!(report.rules.iter().all(|r| r.code == "E_INCLUDE_ESCAPE"));
    assert!(!serde_json::to_string(&report)?.contains("private-value"));
    Ok(())
}

#[test]
fn include_aliases_keep_logical_sort_order_and_canonical_cycle_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("etc/httpd/httpd.conf", "Include /etc/httpd/sites/*.conf\n")?;
    let z = s.write("storage/z.conf", "Require all denied\n")?;
    let a = s.write("storage/a.conf", "Deny from all\n")?;
    std::fs::create_dir_all(s.path().join("etc/httpd/sites"))?;
    std::os::unix::fs::symlink(&z, s.path().join("etc/httpd/sites/a.conf"))?;
    std::os::unix::fs::symlink(a, s.path().join("etc/httpd/sites/b.conf"))?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert_eq!(
        report
            .rules
            .iter()
            .map(|r| r.directive.as_str())
            .collect::<Vec<_>>(),
        ["Include", "Require", "Deny"]
    );
    assert_eq!(report.rules[1].location.file, "/etc/httpd/sites/a.conf");
    assert_eq!(
        report
            .files
            .iter()
            .find(|f| f.path == "/etc/httpd/sites/a.conf")
            .ok_or("missing alias")?
            .resolved_path,
        z.display().to_string()
    );
    std::fs::write(z, "Include /etc/httpd/sites/a.conf\n")?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_INCLUDE_CYCLE")
    );
    Ok(())
}

#[test]
fn repeated_includes_keep_distinct_sibling_scope_ids_and_redact_captured_values()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("etc/httpd/httpd.conf", "<VirtualHost 127.0.0.1:80>\nInclude /etc/httpd/common.conf\n</VirtualHost>\n<VirtualHost 127.0.0.2:80>\nInclude /etc/httpd/common.conf\n</VirtualHost>\n")?;
    s.write(
        "etc/httpd/common.conf",
        "Header set Authorization sibling-private-token\n",
    )?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    let scopes: Vec<_> = report
        .rules
        .iter()
        .filter(|r| r.block)
        .map(|r| r.id)
        .collect();
    assert_eq!(scopes.len(), 2);
    let headers: Vec<_> = report
        .rules
        .iter()
        .filter(|r| r.directive == "Header")
        .collect();
    assert_eq!(headers.len(), 2);
    assert_eq!(headers[0].parent, Some(scopes[0]));
    assert_eq!(headers[1].parent, Some(scopes[1]));
    assert_ne!(headers[0].id, headers[1].id);
    assert!(!serde_json::to_string(&report)?.contains("sibling-private-token"));
    assert!(!format!("{report:?}").contains("sibling-private-token"));
    assert!(!serde_json::to_string(&report)?.contains("captured"));
    Ok(())
}

#[test]
fn nginx_entrypoint_symlink_retains_its_configuration_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let target = s.write("storage/actual.conf", "include common.conf;")?;
    s.write("entry/common.conf", "deny all;")?;
    std::os::unix::fs::symlink(target, s.path().join("entry/nginx.conf"))?;
    let report = discovery::inspect(snapshot(&s, "entry/nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "deny" && r.location.file == "/entry/common.conf")
    );
    assert_eq!(report.rules[0].location.file, "/entry/nginx.conf");
    std::os::unix::fs::symlink(s.path().join("entry"), s.path().join("alias"))?;
    let report = discovery::inspect(snapshot(&s, "alias/nginx.conf", SourceKind::Nginx))?;
    assert_eq!(report.rules[0].location.file, "/alias/nginx.conf");
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "deny" && r.location.file == "/alias/common.conf")
    );
    Ok(())
}

#[test]
fn physical_snapshot_root_characters_are_not_source_glob_patterns()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "physical[1]/etc/nginx/nginx.conf",
        "include /opt/site.conf;",
    )?;
    s.write("physical[1]/opt/site.conf", "deny all;")?;
    let mut opts = snapshot(&s, "physical[1]/etc/nginx/nginx.conf", SourceKind::Nginx);
    opts.snapshot_root = Some(s.path().join("physical[1]"));
    let report = discovery::inspect(opts)?;
    assert_eq!(report.files.len(), 2);
    assert!(report.rules.iter().any(|r| r.directive == "deny"));
    Ok(())
}

#[test]
fn snapshot_controls_reject_conflicts_and_keep_budgets_and_empty_diagnostics()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("etc/httpd/httpd.conf", "")?;
    let report = discovery::inspect(snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.diagnostics[0].location.file, "/etc/httpd/httpd.conf");
    let mut conflict = snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache);
    conflict.root = Some(s.path().into());
    assert_eq!(
        discovery::inspect(conflict)
            .err()
            .ok_or("expected conflict")?
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    s.write("etc/httpd/httpd.conf", "Include /opt/*.conf\n")?;
    s.write("opt/a.conf", "Require all denied\n")?;
    s.write("opt/b.conf", "Require all denied\n")?;
    let mut limited = snapshot(&s, "etc/httpd/httpd.conf", SourceKind::Apache);
    limited.budgets.files = 2;
    let report = discovery::inspect(limited)?;
    assert_eq!(report.files.len(), 2);
    assert!(report.rules.iter().any(|r| r.code == "E_DISCOVERY_LIMIT"));
    Ok(())
}

#[test]
fn apache_tracks_order_context_and_include_provenance_without_source_changes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let text = "# ignored\n<VirtualHost *:80>\n ServerName example.test\n Include conf.d/*.conf\n</VirtualHost>\n";
    let source = s.write("httpd.conf", text)?;
    s.write("conf.d/b.conf", "Require all denied\n")?;
    s.write("conf.d/a.conf", "DocumentRoot \"/srv/site with spaces\"\n")?;
    let report = discovery::inspect(options(&s, "httpd.conf", SourceKind::Apache))?;
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    let names: Vec<_> = report.rules.iter().map(|r| r.directive.as_str()).collect();
    assert_eq!(
        names,
        [
            "VirtualHost",
            "ServerName",
            "Include",
            "DocumentRoot",
            "Require"
        ]
    );
    let included = report
        .rules
        .iter()
        .find(|r| r.directive == "Require")
        .ok_or("missing Require")?;
    assert_eq!(included.context, ["virtualhost"]);
    assert_eq!(included.include_chain.len(), 1);
    assert_eq!(included.include_chain[0].line, 4);
    assert_eq!(report.files.len(), 3);
    assert!(report.files.iter().all(|f| f.sha256.len() == 64));
    assert_eq!(std::fs::read_to_string(source)?, text);
    assert!(!report.deployable);
    Ok(())
}

#[test]
fn nginx_nested_includes_resolve_against_initial_configuration_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("conf/nginx.conf", "http { include sites/app.conf; }")?;
    s.write("conf/sites/app.conf", "server { include common.conf; }")?;
    s.write("conf/common.conf", "deny all;")?;
    let report = discovery::inspect(options(&s, "conf/nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.files.len(), 3);
    let rule = report
        .rules
        .iter()
        .find(|r| r.directive == "deny")
        .ok_or("missing deny")?;
    assert_eq!(rule.include_chain.len(), 2);
    assert_eq!(rule.context, ["http", "server"]);
    Ok(())
}

#[test]
fn source_values_and_credentials_are_omitted_from_reports() -> Result<(), Box<dyn std::error::Error>>
{
    let s = Scratch::new()?;
    let secret = "a-very-private-credential";
    s.write(
        "nginx.conf",
        &format!("http {{ server {{ proxy_set_header Authorization \"Bearer {secret}\"; }} }}"),
    )?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    let json = serde_json::to_string(&report)?;
    assert!(!json.contains(secret));
    assert!(!json.contains("Authorization"));
    assert!(json.contains("proxy_set_header"));
    Ok(())
}

#[test]
fn unknown_auth_variables_and_conditionals_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("httpd.conf", "<IfModule mod_authz_core.c>\nInclude secret.conf\nRequire all granted\n</IfModule>\nMysteryAccess allow\nInclude ${CONF_PATH}\n")?;
    s.write("secret.conf", "ServerName should-not-be-read.test\n")?;
    let report = discovery::inspect(options(&s, "httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 1);
    assert!(
        report
            .rules
            .iter()
            .filter(|r| r.directive == "Include")
            .all(|r| r.disposition == Disposition::Blocking)
    );
    assert!(report.rules.iter().any(|r| r.code == "E_UNSUPPORTED"));
    assert!(report.rules.iter().any(|r| r.code == "E_VARIABLE"));
    Ok(())
}

#[test]
fn detects_cycles_and_required_missing_includes_but_allows_optional_globs()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "a.conf",
        "Include b.conf\nInclude missing.conf\nIncludeOptional absent/*.conf\n",
    )?;
    s.write("b.conf", "Include a.conf\n")?;
    let report = discovery::inspect(options(&s, "a.conf", SourceKind::Apache))?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_INCLUDE_CYCLE")
    );
    assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_MISSING"));
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "IncludeOptional" && r.disposition == Disposition::Supported)
    );
    Ok(())
}

#[test]
fn refuses_symlink_escapes_and_external_glob_scans() -> Result<(), Box<dyn std::error::Error>> {
    let inside = Scratch::new()?;
    let outside = Scratch::new()?;
    let target = outside.write("private.conf", "Require all granted\n")?;
    std::os::unix::fs::symlink(target, inside.path().join("escape.conf"))?;
    inside.write(
        "httpd.conf",
        &format!(
            "Include escape.conf\nInclude {}/*.conf\n",
            outside.path().display()
        ),
    )?;
    let report = discovery::inspect(options(&inside, "httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 1);
    assert!(report.rules.iter().all(|r| r.code == "E_INCLUDE_ESCAPE"));
    Ok(())
}

#[test]
fn requires_apache_server_root_instead_of_guessing_relative_include_semantics()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("httpd.conf", "Include other.conf\n")?;
    s.write("other.conf", "Require all denied\n")?;
    let mut opts = options(&s, "httpd.conf", SourceKind::Apache);
    opts.server_root = None;
    let report = discovery::inspect(opts)?;
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.code == "E_SERVER_ROOT_REQUIRED")
    );
    assert_eq!(report.files.len(), 1);
    Ok(())
}

#[test]
fn mismatched_sections_and_incomplete_quotes_are_located_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    for (kind, text) in [
        (SourceKind::Apache, "<Directory /srv>\n</Location>\n"),
        (SourceKind::Apache, "Header set Token \"never-echo-this\n"),
        (SourceKind::Nginx, "http { server_name example.test }"),
        (SourceKind::Nginx, "http { server_name \"never-echo-this; }"),
    ] {
        s.write("input.conf", text)?;
        let report = discovery::inspect(options(&s, "input.conf", kind))?;
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "E_SOURCE_SYNTAX")
        );
        assert!(!serde_json::to_string(&report)?.contains("never-echo-this"));
    }
    Ok(())
}

#[test]
fn budgets_cover_total_reads_rules_directory_scans_and_nesting()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Include conf.d/*.conf\n")?;
    s.write("conf.d/a.conf", "Require all denied\n")?;
    s.write("conf.d/b.conf", "Require all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.directory_entries = 1;
    let report = discovery::inspect(opts)?;
    assert!(report.rules.iter().any(|r| r.code == "E_DISCOVERY_LIMIT"));
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.files = 1;
    let report = discovery::inspect(opts)?;
    assert!(report.rules.iter().any(|r| r.code == "E_DISCOVERY_LIMIT"));
    s.write("input.conf", "Require all denied\nRequire all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.rules = 1;
    let report = discovery::inspect(opts)?;
    assert_eq!(report.rules.len(), 1);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_DISCOVERY_LIMIT")
    );
    s.write(
        "input.conf",
        &format!("{}{}", "http {".repeat(40), "}".repeat(40)),
    )?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Nginx))?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_SOURCE_SYNTAX")
    );
    Ok(())
}

#[test]
fn recognizes_quoted_hashes_continuations_and_braced_variables()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "apache.conf",
        "# comment\nHeader set X-Test \\\n \"value#inside\"\n",
    )?;
    let report = discovery::inspect(options(&s, "apache.conf", SourceKind::Apache))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.rules.len(), 1);
    s.write(
        "nginx.conf",
        "http { set $a ${unknown}; # comment\n proxy_pass \"http://localhost/#inside\"; }",
    )?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert!(report.rules.iter().any(|r| r.code == "E_VARIABLE"));
    Ok(())
}

#[test]
fn reports_are_deterministic_and_not_deployable() -> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "nginx.conf",
        "events { worker_connections 16; } http { server { listen 8080; } }",
    )?;
    let a = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    let b = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert_eq!(serde_json::to_vec(&a)?, serde_json::to_vec(&b)?);
    assert!(!a.deployable);
    Ok(())
}

#[test]
fn nginx_names_are_case_sensitive_and_unknown_contexts_cannot_trigger_includes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "nginx.conf",
        "INCLUDE secret.conf; unknown_block { include secret.conf; }",
    )?;
    s.write("secret.conf", "deny all;")?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert_eq!(report.files.len(), 1);
    assert!(
        report
            .rules
            .iter()
            .all(|r| r.disposition == Disposition::Blocking)
    );
    Ok(())
}

#[test]
fn aggregate_byte_budget_and_nonregular_nested_inputs_block()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Include other.conf\n")?;
    s.write("other.conf", "Require all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.total_bytes = 20;
    let report = discovery::inspect(opts)?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_DISCOVERY_LIMIT")
    );
    std::fs::remove_file(s.path().join("other.conf"))?;
    std::fs::create_dir(s.path().join("other.conf"))?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_READ"));
    Ok(())
}
