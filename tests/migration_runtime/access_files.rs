use super::*;

pub(super) fn snapshots(
    s: &common::Scratch,
    source: Report,
    root: &Path,
    complete: bool,
    files: &[(&str, &str)],
) -> Result<Report> {
    use sha2::{Digest, Sha256};
    let mut assets = Vec::new();
    for (index, (directory, text)) in files.iter().enumerate() {
        let relative = format!("access/{index}");
        s.write(&relative, text)?;
        let actual = root.join(directory).join(".htaccess");
        fs::create_dir_all(actual.parent().ok_or("missing asset directory")?)?;
        fs::write(&actual, text)?;
        assets.push(serde_json::json!({"path":actual,"snapshot":relative,"sha256":Sha256::digest(text.as_bytes()).iter().map(|b|format!("{b:02x}")).collect::<String>()}));
    }
    let manifest = serde_json::json!({"schema_version":1,"source_sha256":source.source_sha256,"access_file_names":[".htaccess"],"roots":[{"root":root,"complete":complete}],"files":assets});
    let path = s.write("inventory.json", &serde_json::to_string(&manifest)?)?;
    Ok(discovery::inspect_with_access_file(
        source,
        &path,
        Budgets::default(),
    )?)
}

pub(super) fn enabled_source(root: &Path, mime: &Path, classes: &str, list: &str) -> String {
    static_source(SourceKind::Apache, root, mime, "").replace(
        &format!("<Directory {root:?}>\nAllowOverride None\nAllowOverrideList None"),
        &format!("<Directory {root:?}>\nAllowOverride {classes}\nAllowOverrideList {list}"),
    )
}

#[test]
fn restrictive_access_snapshots_compile_root_and_nested_ip_or_deny_rules_with_separate_provenance()
-> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    for (classes, list) in [
        ("All", "None"),
        ("AuthConfig", "None"),
        ("None", "Require AuthMerging"),
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &enabled_source(&root, &mime, classes, list),
        )?;
        let source = snapshots(
            &s,
            source,
            &root,
            true,
            &[
                ("", "Require all granted\n"),
                ("private", "AuthMerging Off\nRequire ip 127.0.0.0/8 ::1\n"),
                ("private/narrow", "Require ip 127.0.0.1\n"),
                ("private/narrow/closed", "Require all denied\n"),
                ("empty", "# no local provider\n"),
            ],
        )?;
        let mut profile = file_deployment(&source, s.path(), &root);
        let unselected = migration::compile(source.clone(), profile.as_bytes());
        assert!(!unselected.report.compatible);
        profile += "access_policy='zubio_access_restrictive_v1'\n";
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        assert_eq!(
            native["sites"][0]["routes"]
                .as_array()
                .ok_or("routes missing")?
                .len(),
            4
        );
        assert_eq!(
            native["sites"][0]["routes"][3]["access"]["allow"]
                .as_array()
                .ok_or("deny missing")?
                .len(),
            0
        );
        assert_eq!(compiled.report.access_rules.len(), 5);
        assert!(native["sites"][0]["routes"][0].get("access").is_some());
        assert!(
            compiled
                .report
                .access_rules
                .iter()
                .all(|r| r.code == "S_ACCESS_FILE_RESTRICTION"
                    && r.generated[0].ends_with(".access"))
        );
        let out = s.path().join(format!("export-{classes}"));
        compiled.write_output(&out)?;
        assert!(out.join("access-provenance.json").exists());
    }
    Ok(())
}

#[test]
fn restrictive_access_snapshot_permissions_and_narrowing_are_not_inferred() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let variants: [(&str, &str, &str, &str, &str); 14] = [
        (
            "All",
            "None",
            "Require all denied\n",
            "Require all granted\n",
            "E_ACCESS_FILE_WIDENING",
        ),
        (
            "All",
            "None",
            "Require ip 127.0.0.1\n",
            "Require ip 127.0.0.0/8\n",
            "E_ACCESS_FILE_WIDENING",
        ),
        (
            "All",
            "None",
            "Require ip 127.0.0.1\n",
            "Require ip ::1\n",
            "E_ACCESS_FILE_WIDENING",
        ),
        (
            "None",
            "Require",
            "Require all granted\n",
            "AuthMerging Off\nRequire all denied\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "AuthMerging And\nRequire all denied\n",
            "E_ACCESS_FILE_MERGE",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "Require all denied\nRequire all denied\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "Require ip localhost\n",
            "E_ACCESS_FILE_NETWORK",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "Require ip ::ffff:127.0.0.1\n",
            "E_ACCESS_FILE_NETWORK",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "<IfVersion >= 2.4>\nRequire all denied\n</IfVersion>\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "RewriteEngine On\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "AuthType Basic\nRequire valid-user\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "AuthMerging Off\n",
            "E_ACCESS_FILE_POLICY",
        ),
        (
            "All",
            "None",
            "Require all granted\n",
            "<Files private>\nRequire all denied\n",
            "E_ACCESS_FILE_SYNTAX",
        ),
        (
            "FileInfo",
            "None",
            "Require all granted\n",
            "Require all denied\n",
            "E_ACCESS_FILE_OVERRIDE",
        ),
    ];
    for (classes, list, parent, child, expected) in variants {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &enabled_source(&root, &mime, classes, list),
        )?;
        let source = snapshots(&s, source, &root, true, &[("", parent), ("private", child)])?;
        let profile = file_deployment(&source, s.path(), &root)
            + "access_policy='zubio_access_restrictive_v1'\n";
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled.report.issues.iter().any(|i| i.code == expected),
            "{expected}: {compiled:?}"
        );
        assert!(compiled.report.access_rules.is_empty());
    }
    Ok(())
}

#[test]
fn restrictive_access_snapshots_require_complete_matching_coverage_and_one_static_phase() -> Result
{
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let base = enabled_source(&root, &mime, "All", "None");
    for (extra, complete, expected) in [
        ("", false, "E_ACCESS_FILE_COVERAGE"),
        (
            "<Location />\nAuthMerging Off\nRequire all granted\n</Location>",
            true,
            "E_ACCESS_FILE_SCOPE",
        ),
        (
            "Redirect permanent /old https://destination.test/new",
            true,
            "E_ACCESS_FILE_PHASE",
        ),
    ] {
        let text = base.replace("</VirtualHost>", &format!("{extra}\n</VirtualHost>"));
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let source = snapshots(
            &s,
            source,
            &root,
            complete,
            &[("private", "Require all denied\n")],
        )?;
        let profile = file_deployment(&source, s.path(), &root)
            + "access_policy='zubio_access_restrictive_v1'\n";
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled.report.issues.iter().any(|i| i.code == expected),
            "{compiled:?}"
        );
    }
    let source = inspect(&s, SourceKind::Apache, &base)?;
    let profile =
        file_deployment(&source, s.path(), &root) + "access_policy='zubio_access_restrictive_v1'\n";
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_ACCESS_FILE_COVERAGE")
    );
    Ok(())
}

#[test]
fn access_inventory_cannot_waive_enabled_overrides_and_disabled_files_are_not_server_rules()
-> Result {
    use sha2::{Digest, Sha256};
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let data = "<Files private>\nRequire all denied\n";
    s.write("assets/access", data)?;
    for enabled in [false, true] {
        let text = static_source(SourceKind::Apache, &root, &mime, "");
        let text = if enabled {
            text.replace("AllowOverride None", "AllowOverride All")
        } else {
            text
        };
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let old_profile = file_deployment(&source, s.path(), &root);
        let manifest = serde_json::json!({"schema_version":1,"source_sha256":source.source_sha256,
            "access_file_names":[".htaccess"],"roots":[{"root":root,"complete":true}],
            "files":[{"path":root.join(".htaccess"),"snapshot":"assets/access","sha256":Sha256::digest(data.as_bytes()).iter().map(|b|format!("{b:02x}")).collect::<String>()}]});
        let path = s.write("inventory.json", &serde_json::to_string(&manifest)?)?;
        let source = discovery::inspect_with_access_file(source, &path, Budgets::default())?;
        let compiled = migration::compile(source.clone(), old_profile.as_bytes());
        assert!(!compiled.report.compatible, "old source binding accepted");
        let profile = file_deployment(&source, s.path(), &root);
        let compiled = migration::compile(source.clone(), profile.as_bytes());
        assert_eq!(compiled.report.compatible, !enabled, "{compiled:?}");
        let inventory = compiled
            .report
            .source
            .access_inventory
            .as_ref()
            .ok_or("inventory lost")?;
        assert!(!inventory.effective_policy_qualified);
        assert_eq!(inventory.files[0].diagnostics[0].code, "E_ACCESS_SYNTAX");
        if enabled {
            assert!(compiled.candidate().is_none());
        }
    }
    Ok(())
}

#[test]
fn restrictive_access_expansion_charges_repeated_mime_maps_and_caps_assets() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let types = (0..3000)
        .map(|i| format!("text/plain x{i}\n"))
        .collect::<String>();
    let mime = s.write("source/mime.types", &types)?;
    for count in [5, 257] {
        let names = (0..count).map(|i| format!("scope{i}")).collect::<Vec<_>>();
        let files = names
            .iter()
            .map(|name| (name.as_str(), "Require all denied\n"))
            .collect::<Vec<_>>();
        let source = inspect(
            &s,
            SourceKind::Apache,
            &enabled_source(&root, &mime, "All", "None"),
        )?;
        let source = snapshots(&s, source, &root, true, &files)?;
        let profile = file_deployment(&source, s.path(), &root)
            + "access_policy='zubio_access_restrictive_v1'\n";
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        let expected = if count == 5 {
            "E_MIME_BUDGET"
        } else {
            "E_ACCESS_FILE_BUDGET"
        };
        assert!(
            compiled.report.issues.iter().any(|i| i.code == expected),
            "{:?}",
            compiled.report.issues
        );
    }
    Ok(())
}
