use super::*;

#[test]
fn php_application_root_access_metadata_is_explicit_source_bound_and_keeps_only_finite_index_options()
-> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let base = source(&s)?.replace(
        &format!("<Directory {root:?}>\nAllowOverride None"),
        &format!("<Directory {root:?}>\nAllowOverride All"),
    );
    let before = inspect(&s, SourceKind::Apache, &base)?;
    let r = crate::access_files_migration::snapshots(
        &s,
        before.clone(),
        &root,
        true,
        &[(
            "",
            "Options -Indexes\nDirectoryIndex index.php index.html\n",
        )],
    )?;
    let p = profile(&r, &s).replace(
        "[sites.php]",
        "access_policy='zubio_php_root_metadata_v1'\n[sites.php]",
    );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["static_fallback"]["index"][0].as_str(),
        Some("index.php")
    );
    assert_eq!(c.report.access_rules.len(), 2);
    assert!(
        c.report
            .access_rules
            .iter()
            .all(|row| row.code == "S_ACCESS_FILE_METADATA" && row.scope == scopes(&r)[0])
    );
    assert!(
        c.report
            .access_rules
            .iter()
            .any(|row| row.generated == ["sites[0].routes[0].handler.static_fallback.index"])
    );
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(&r)?
    );
    for policy in ["zubio_access_restrictive_v1", "unknown"] {
        assert!(
            !migration::compile(
                r.clone(),
                p.replace("zubio_php_root_metadata_v1", policy).as_bytes()
            )
            .report
            .candidate_ready
        );
    }
    for text in [
        "Options +Indexes\nDirectoryIndex index.php",
        "Options -ExecCGI\nDirectoryIndex index.php",
        "DirectoryIndex unapproved.php",
        "DirectoryIndex /index.php",
        "DirectoryIndex ${INDEX}",
        "DirectoryIndex index.php\nRewriteEngine On",
        "DirectoryIndex index.php\nRequire all granted",
    ] {
        let r = crate::access_files_migration::snapshots(
            &s,
            before.clone(),
            &root,
            true,
            &[("", text)],
        )?;
        let p = profile(&r, &s).replace(
            "[sites.php]",
            "access_policy='zubio_php_root_metadata_v1'\n[sites.php]",
        );
        assert!(
            !migration::compile(r, p.as_bytes()).report.candidate_ready,
            "{text}"
        );
    }
    for (complete, files) in [
        (false, vec![("", "DirectoryIndex index.php")]),
        (
            true,
            vec![
                ("", "DirectoryIndex index.php"),
                ("nested", "DirectoryIndex index.php"),
            ],
        ),
    ] {
        let r =
            crate::access_files_migration::snapshots(&s, before.clone(), &root, complete, &files)?;
        let p = profile(&r, &s).replace(
            "[sites.php]",
            "access_policy='zubio_php_root_metadata_v1'\n[sites.php]",
        );
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }
    Ok(())
}
