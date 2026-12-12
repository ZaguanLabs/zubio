use super::*;
use sha2::{Digest, Sha256};

fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn manifest(source: &discovery::Report, data: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "schema_version":1,"source_sha256":source.source_sha256,
        "access_file_names":[".htaccess"],
        "roots":[{"root":"/srv/never-open-live","complete":false}],
        "files":[{"path":"/srv/never-open-live/private/.htaccess","snapshot":"files/access","sha256":digest(data)}]
    })
}
fn attach(
    s: &Scratch,
    report: discovery::Report,
    value: &serde_json::Value,
    budgets: Budgets,
) -> std::io::Result<discovery::Report> {
    let path = s.write("inventory.json", &serde_json::to_string(value)?)?;
    discovery::inspect_with_access_file(report, &path, budgets)
}

#[test]
fn access_snapshots_parse_separately_redact_values_and_never_expand_includes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = "AuthName private-realm-fixture\n<IfModule unknown_module>\n<Files secrets>\nRequire valid-user\n</Files>\n</IfModule>\nInclude must-not-be-read.conf\n<IfVersion >= 2.4>\nRequire all denied\n</IfVersion>\n";
    s.write("files/access", data)?;
    s.write("must-not-be-read.conf", "never-read-secret-token\n")?;
    let report = attach(
        &s,
        source.clone(),
        &manifest(&source, data.as_bytes()),
        Budgets::default(),
    )?;
    assert_ne!(report.source_sha256, source.source_sha256);
    assert_eq!(report.rules.len(), source.rules.len());
    assert_eq!(report.files.len(), 1);
    assert!(report.diagnostics.is_empty());
    let inventory = report
        .access_inventory
        .as_ref()
        .ok_or("inventory missing")?;
    assert!(!inventory.effective_policy_qualified);
    assert!(!inventory.roots[0].complete);
    assert_eq!(inventory.config_source_sha256, source.source_sha256);
    let asset = &inventory.files[0];
    assert_eq!(asset.rules.len(), 7);
    assert_eq!(asset.rules[3].parent, Some(3));
    assert_eq!(asset.rules[3].context, ["accessfile", "ifmodule", "files"]);
    assert!(
        asset
            .rules
            .iter()
            .all(|r| r.disposition == Disposition::ReviewRequired)
    );
    let json = serde_json::to_string(&report)?;
    let debug = format!("{report:?}");
    for token in [
        "private-realm-fixture",
        "unknown_module",
        "must-not-be-read.conf",
        "never-read-secret-token",
        "secrets",
        "valid-user",
    ] {
        assert!(!json.contains(token), "JSON leaked argument");
        assert!(!debug.contains(token), "Debug leaked argument");
    }
    assert!(
        discovery::inspect_with_access_file(
            report,
            &s.path().join("inventory.json"),
            Budgets::default()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn access_binding_rejects_stale_content_ambiguous_names_paths_and_manifest_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = b"Require all denied\n";
    s.write("files/access", std::str::from_utf8(data)?)?;
    let valid = manifest(&source, data);
    let mut variants = Vec::new();
    for (key, value) in [
        ("source_sha256", serde_json::json!("0".repeat(64))),
        ("schema_version", serde_json::json!(2)),
        ("unknown", serde_json::json!(true)),
        ("access_file_names", serde_json::json!(["../.htaccess"])),
        ("roots", serde_json::json!([])),
    ] {
        let mut changed = valid.clone();
        changed[key] = value;
        variants.push(changed);
    }
    for (key, value) in [
        ("snapshot", "../files/access"),
        ("snapshot", "/etc/passwd"),
        ("path", "/srv/never-open-live/../private/.htaccess"),
        ("path", "/unrelated/.htaccess"),
        ("path", "/srv/never-open-live/.env"),
        ("sha256", "incorrect"),
    ] {
        let mut changed = valid.clone();
        changed["files"][0][key] = value.into();
        variants.push(changed);
    }
    for key in ["files", "roots", "access_file_names"] {
        let mut changed = valid.clone();
        let first = changed[key][0].clone();
        changed[key]
            .as_array_mut()
            .ok_or("array missing")?
            .push(first);
        variants.push(changed);
    }
    for changed in variants {
        let error = attach(&s, source.clone(), &changed, Budgets::default())
            .err()
            .ok_or("invalid inventory accepted")?;
        assert!(!error.to_string().contains("passwd"));
    }
    s.write("files/access", "Require all granted\n")?;
    assert!(attach(&s, source, &valid, Budgets::default()).is_err());
    Ok(())
}

#[test]
fn access_reads_confine_symlinks_special_files_and_source_namespaces()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = "Require all denied\n";
    s.write("files/access", data)?;
    let valid = manifest(&source, data.as_bytes());
    std::os::unix::fs::symlink(s.path().join("files/access"), s.path().join("alias"))?;
    std::os::unix::fs::symlink(s.path().join("files"), s.path().join("alias-dir"))?;
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        s.path().join("fifo"),
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;
    for path in ["alias", "alias-dir/access", "fifo", "files"] {
        let mut changed = valid.clone();
        changed["files"][0]["snapshot"] = path.into();
        assert!(
            attach(&s, source.clone(), &changed, Budgets::default()).is_err(),
            "{path}"
        );
    }
    // The logical /srv path is absent; only the explicitly confined snapshot is read.
    attach(&s, source, &valid, Budgets::default())?;
    let nginx = discovery::inspect(options(&s, "source.conf", SourceKind::Nginx))?;
    assert!(attach(&s, nginx, &valid, Budgets::default()).is_err());
    Ok(())
}

#[test]
fn access_inventory_fingerprints_content_coverage_and_aliases_but_not_snapshot_placement()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = "Require all denied\n";
    s.write("files/access", data)?;
    s.write("files/relocated", data)?;
    let valid = manifest(&source, data.as_bytes());
    let original = attach(&s, source.clone(), &valid, Budgets::default())?;
    let mut changed = valid.clone();
    changed["files"][0]["snapshot"] = "files/relocated".into();
    assert_eq!(
        attach(&s, source.clone(), &changed, Budgets::default())?.source_sha256,
        original.source_sha256
    );
    let mut changed = valid.clone();
    changed["roots"][0]["complete"] = true.into();
    assert_ne!(
        attach(&s, source.clone(), &changed, Budgets::default())?.source_sha256,
        original.source_sha256
    );
    let mut changed = valid.clone();
    changed["roots"][0]["root"] = "/srv/alias".into();
    changed["roots"][0]["resolved_root"] = "/srv/never-open-live".into();
    assert_ne!(
        attach(&s, source.clone(), &changed, Budgets::default())?.source_sha256,
        original.source_sha256
    );
    let mut changed = valid.clone();
    s.write("files/access", "Require all granted\n")?;
    changed["files"][0]["sha256"] = digest(b"Require all granted\n").into();
    assert_ne!(
        attach(&s, source, &changed, Budgets::default())?.source_sha256,
        original.source_sha256
    );
    Ok(())
}

#[test]
fn access_inventory_shares_discovery_file_byte_and_rule_budgets_and_locates_syntax_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = "<Files private>\nRequire all denied\n</Files>\n";
    s.write("files/access", data)?;
    let valid = manifest(&source, data.as_bytes());
    for budgets in [
        Budgets {
            files: 2,
            ..Budgets::default()
        },
        Budgets {
            total_bytes: 10,
            ..Budgets::default()
        },
        Budgets {
            rules: 2,
            ..Budgets::default()
        },
        Budgets {
            file_bytes: 4,
            ..Budgets::default()
        },
    ] {
        assert!(attach(&s, source.clone(), &valid, budgets).is_err());
    }
    let bad = "<Files private>\nRequire all denied\n";
    s.write("files/access", bad)?;
    let report = attach(
        &s,
        source.clone(),
        &manifest(&source, bad.as_bytes()),
        Budgets::default(),
    )?;
    assert!(report.diagnostics.is_empty());
    let asset = &report
        .access_inventory
        .as_ref()
        .ok_or("inventory missing")?
        .files[0];
    assert_eq!(asset.diagnostics[0].code, "E_ACCESS_SYNTAX");
    assert_eq!(
        asset.diagnostics[0].location.file,
        "/srv/never-open-live/private/.htaccess"
    );
    assert!(!serde_json::to_string(&report)?.contains("private>"));
    Ok(())
}

#[test]
fn access_snapshot_cli_reports_inventory_and_rejects_stale_or_non_apache_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    let s = Scratch::new()?;
    let input = s.write("source.conf", "ServerName fixture.test\n")?;
    let source = discovery::inspect(options(&s, "source.conf", SourceKind::Apache))?;
    let data = "AuthName private-access-argument\nRequire all denied\n";
    s.write("files/access", data)?;
    let path = s.write(
        "inventory.json",
        &serde_json::to_string(&manifest(&source, data.as_bytes()))?,
    )?;
    let run = |server: &str, json: bool| -> std::io::Result<std::process::Output> {
        let mut cmd = Command::new(common::tool_binary("zubio-migrate"));
        cmd.arg(server)
            .arg("--source")
            .arg(&input)
            .arg("--inspect")
            .arg("--apache-access-files")
            .arg(&path);
        if json {
            cmd.arg("--json");
        }
        cmd.output()
    };
    let text = run("apache", false)?;
    assert_eq!(text.status.code(), Some(1));
    assert!(
        String::from_utf8(text.stdout)?
            .contains("access snapshots: 1 roots (1 incomplete), 1 files, 2 local rules")
    );
    let output = run("apache", true)?;
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report["access_inventory"]["effective_policy_qualified"],
        false
    );
    assert!(!String::from_utf8(output.stdout)?.contains("private-access-argument"));
    assert_eq!(run("nginx", true)?.status.code(), Some(2));
    s.write("files/access", "AuthName changed-private-argument\n")?;
    let stale = run("apache", true)?;
    assert_eq!(stale.status.code(), Some(3));
    assert!(stale.stdout.is_empty());
    assert!(!String::from_utf8(stale.stderr)?.contains("private-access-argument"));
    Ok(())
}
