use super::*;

fn manifest(report: &discovery::Report) -> serde_json::Value {
    serde_json::json!({"schema_version":1,"source_sha256":report.source_sha256,"observation_sha256":"e".repeat(64),"targets":[{"rule":1,"kind":"directory"}]})
}
fn attach(
    s: &Scratch,
    report: discovery::Report,
    value: &serde_json::Value,
    budgets: Budgets,
) -> std::io::Result<discovery::Report> {
    let path = s.write("alias-types.json", &serde_json::to_string(value)?)?;
    discovery::inspect_with_alias_target_file(report, &path, budgets)
}

#[test]
fn alias_types_bind_source_and_observations_without_opening_targets_or_leaking_arguments()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "input.conf",
        "Alias /private-alias-label /must-not-open-private-alias-target\n",
    )?;
    let original = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let value = manifest(&original);
    let report = attach(&s, original.clone(), &value, Budgets::default())?;
    assert_ne!(report.source_sha256, original.source_sha256);
    assert_eq!(report.files.len(), original.files.len());
    assert_eq!(report.rules.len(), original.rules.len());
    assert!(report.diagnostics.is_empty());
    let inventory = report.alias_targets.as_ref().ok_or("types missing")?;
    assert_eq!(inventory.base_source_sha256, original.source_sha256);
    assert_eq!(
        inventory.kind(1),
        Some(discovery::AliasTargetKind::Directory)
    );
    assert_eq!(inventory.kind(2), None);
    for output in [serde_json::to_string(&report)?, format!("{report:?}")] {
        assert!(
            !output.contains("private-alias-label")
                && !output.contains("must-not-open-private-alias-target")
        );
    }
    let other = s.write("other/types.json", &serde_json::to_string(&value)?)?;
    assert_eq!(
        report.source_sha256,
        discovery::inspect_with_alias_target_file(original.clone(), &other, Budgets::default())?
            .source_sha256
    );
    for changed in [
        serde_json::json!({"targets":[{"rule":1,"kind":"unqualified"}]}),
        serde_json::json!({"targets":[{"rule":1,"kind":"file"}]}),
        serde_json::json!({"observation_sha256":"f".repeat(64)}),
    ] {
        let mut updated = value.clone();
        for (key, value) in changed.as_object().ok_or("object missing")? {
            updated[key] = value.clone();
        }
        assert_ne!(
            report.source_sha256,
            attach(&s, original.clone(), &updated, Budgets::default())?.source_sha256
        );
    }
    assert!(attach(&s, report, &value, Budgets::default()).is_err());
    assert!(original.alias_targets.is_none());
    Ok(())
}

#[test]
fn alias_types_reject_stale_unknown_duplicate_and_nonalias_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf","Alias /assets /srv/assets\nServerName private.test\nScriptAlias /cgi /srv/cgi\nAliasMatch ^/regex /srv/regex\n")?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let base = manifest(&report);
    for (key, value) in [
        ("schema_version", 2.into()),
        ("source_sha256", "0".repeat(64).into()),
        ("observation_sha256", "G".repeat(64).into()),
        ("observation_sha256", "f".repeat(63).into()),
        ("unexpected", true.into()),
        ("targets", serde_json::json!([])),
        (
            "targets",
            serde_json::json!([{"rule":1,"kind":"directory"},{"rule":1,"kind":"file"}]),
        ),
    ] {
        let mut changed = base.clone();
        changed[key] = value;
        assert!(
            attach(&s, report.clone(), &changed, Budgets::default()).is_err(),
            "{key}"
        );
    }
    for target in [
        serde_json::json!({"rule":0,"kind":"directory"}),
        serde_json::json!({"rule":999,"kind":"directory"}),
        serde_json::json!({"rule":2,"kind":"directory"}),
        serde_json::json!({"rule":3,"kind":"directory"}),
        serde_json::json!({"rule":4,"kind":"directory"}),
        serde_json::json!({"rule":1,"kind":"symlink"}),
        serde_json::json!({"rule":1,"kind":"Directory"}),
        serde_json::json!({"rule":1,"kind":"directory","path":"private"}),
        serde_json::json!({"rule":1}),
    ] {
        let mut changed = base.clone();
        changed["targets"] = serde_json::json!([target]);
        assert!(attach(&s, report.clone(), &changed, Budgets::default()).is_err());
    }
    let mut changed = base.clone();
    changed["targets"] = serde_json::Value::Array(vec![base["targets"][0].clone(); 257]);
    assert!(attach(&s, report.clone(), &changed, Budgets::default()).is_err());
    for target in [
        "relative/path",
        "/srv/../private",
        "/srv//private",
        "/srv/$SECRET",
        "/srv/*.txt",
    ] {
        s.write("bad.conf", &format!("Alias /assets {target}\n"))?;
        let changed = discovery::inspect(options(&s, "bad.conf", SourceKind::Apache))?;
        assert!(attach(&s, changed.clone(), &manifest(&changed), Budgets::default()).is_err());
    }
    s.write("nginx.conf", "alias /srv/assets;\n")?;
    let nginx = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert!(attach(&s, nginx.clone(), &manifest(&nginx), Budgets::default()).is_err());
    Ok(())
}

#[test]
fn alias_types_share_file_and_byte_budgets_and_reject_following_manifest_links()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Alias /assets /srv/assets\n")?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let value = manifest(&report);
    let bytes = serde_json::to_vec(&value)?.len() as u64;
    let total = report
        .files
        .iter()
        .map(|file| file.bytes as u64)
        .sum::<u64>()
        + bytes;
    for budgets in [
        Budgets {
            files: 1,
            ..Budgets::default()
        },
        Budgets {
            file_bytes: bytes - 1,
            ..Budgets::default()
        },
        Budgets {
            total_bytes: total - 1,
            ..Budgets::default()
        },
    ] {
        assert!(attach(&s, report.clone(), &value, budgets).is_err());
    }
    attach(
        &s,
        report.clone(),
        &value,
        Budgets {
            files: 2,
            total_bytes: total,
            ..Budgets::default()
        },
    )?;
    let path = s.write("real-types.json", &serde_json::to_string(&value)?)?;
    let alias = s.path().join("link-types.json");
    std::os::unix::fs::symlink(path, &alias)?;
    assert!(
        discovery::inspect_with_alias_target_file(report.clone(), &alias, Budgets::default())
            .is_err()
    );
    let large = s.write(
        "large.json",
        &(" ".repeat(65_536) + &serde_json::to_string(&value)?),
    )?;
    assert!(discovery::inspect_with_alias_target_file(report, &large, Budgets::default()).is_err());
    Ok(())
}

#[test]
fn alias_types_attach_last_and_charge_access_manifest_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Alias /assets /srv/assets\n")?;
    let base = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let access = serde_json::json!({"schema_version":1,"source_sha256":base.source_sha256,"access_file_names":[".htaccess"],"roots":[{"root":"/srv/assets","complete":true}],"files":[]});
    let access_text = serde_json::to_string(&access)?;
    let path = s.write("access.json", &access_text)?;
    let report = discovery::inspect_with_access_file(base, &path, Budgets::default())?;
    let value = manifest(&report);
    assert!(
        attach(
            &s,
            report.clone(),
            &value,
            Budgets {
                files: 2,
                ..Budgets::default()
            }
        )
        .is_err()
    );
    let total = report
        .files
        .iter()
        .map(|file| file.bytes as u64)
        .sum::<u64>()
        + access_text.len() as u64
        + serde_json::to_vec(&value)?.len() as u64;
    assert!(
        attach(
            &s,
            report.clone(),
            &value,
            Budgets {
                total_bytes: total - 1,
                ..Budgets::default()
            }
        )
        .is_err()
    );
    let attached = attach(
        &s,
        report,
        &value,
        Budgets {
            files: 3,
            total_bytes: total,
            ..Budgets::default()
        },
    )?;
    assert!(discovery::inspect_with_access_file(attached, &path, Budgets::default()).is_err());
    Ok(())
}

#[test]
fn alias_capture_uses_confined_directory_opens_private_outputs_and_explicit_import()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new()?;
    let directory = s.path().join("served");
    s.write("served/index.html", "owned file")?;
    s.write("input.conf",&format!("Alias /assets {directory:?}\n<IfDefine UNKNOWN>\nAlias /unknown /must-not-probe-unknown-target\n</IfDefine>\n"))?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let path = s.path().join("captured.json");
    discovery::capture_alias_directories_file(&report, &path, Budgets::default())?;
    let receipt = s.path().join("captured.json.observation.json");
    let raw = std::fs::read(&receipt)?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&receipt)?.permissions().mode() & 0o777,
        0o600
    );
    let data: serde_json::Value = serde_json::from_slice(&raw)?;
    assert_eq!(
        data["targets"].as_array().ok_or("no observations")?.len(),
        1
    );
    assert_eq!(data["skipped_rules"].as_array().ok_or("no skips")?.len(), 1);
    assert!(!String::from_utf8(raw.clone())?.contains("must-not-probe-unknown-target"));
    assert_eq!(data["source_executed"], false);
    assert_eq!(data["globally_atomic"], false);
    let manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        manifest["observation_sha256"].as_str(),
        Some(digest.as_str())
    );
    let attached =
        discovery::inspect_with_alias_target_file(report.clone(), &path, Budgets::default())?;
    assert_eq!(
        attached.alias_targets.as_ref().and_then(|i| i.kind(1)),
        Some(discovery::AliasTargetKind::Directory)
    );
    assert!(report.alias_targets.is_none());
    assert!(discovery::capture_alias_directories_file(&report, &path, Budgets::default()).is_err());
    assert_eq!(std::fs::read(&receipt)?, raw);
    assert!(
        discovery::capture_alias_directories_file(
            &report,
            &directory.join("exposed.json"),
            Budgets::default()
        )
        .is_err()
    );
    assert!(!directory.join("exposed.json.observation.json").exists());
    assert!(
        discovery::capture_alias_directories_file(
            &attached,
            &s.path().join("again.json"),
            Budgets::default()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn alias_capture_retains_failures_without_file_reads_link_fallback_or_partial_manifest()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let outside = Scratch::new()?;
    let directory = s.path().join("served");
    s.write("served/index.html", "owned")?;
    let file = s.write("ordinary-file", "must-not-read-private-payload")?;
    let alias = s.path().join("directory-link");
    std::os::unix::fs::symlink(&directory, &alias)?;
    let other = outside.path().join("outside");
    std::fs::create_dir(&other)?;
    s.write("input.conf",&format!("Alias /good {directory:?}\nAlias /file {file:?}\nAlias /link {alias:?}\nAlias /outside {other:?}\n"))?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    let output = s.path().join("failed.json");
    assert!(
        discovery::capture_alias_directories_file(&report, &output, Budgets::default()).is_err()
    );
    assert!(!output.exists());
    let raw = std::fs::read_to_string(s.path().join("failed.json.observation.json"))?;
    assert!(!raw.contains("must-not-read-private-payload"));
    let receipt: serde_json::Value = serde_json::from_str(&raw)?;
    let rows = receipt["targets"].as_array().ok_or("no observations")?;
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows.iter()
            .filter(|row| row["readable_directory"] == true)
            .count(),
        1
    );
    assert!(
        discovery::capture_alias_directories_file(
            &report,
            &s.path().join("budget.json"),
            Budgets {
                directory_entries: 3,
                ..Budgets::default()
            }
        )
        .is_err()
    );
    assert!(!s.path().join("budget.json.observation.json").exists());
    Ok(())
}
