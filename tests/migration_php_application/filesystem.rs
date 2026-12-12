use super::*;

fn extra() -> String {
    format!(
        "{}<Directory /outside/*/public_html>\nAllowOverride All\nOptions Indexes Includes MultiViews\nRequire method GET POST\n</Directory>\nUserDir disabled\nMIMEMagicFile /not-required/magic\n{}",
        crate::static_protected_directories_migration::SECTION,
        crate::static_content_migration::DECORATION
    )
}

fn contract(r: &Report, s: &common::Scratch) -> String {
    profile(r,s).replace("[sites.php]","directory_policy='zubio_directory_tree_nofollow_v2'\nprotected_directory_policy='zubio_static_protected_directories_v1'\nmime_fallback_policy='zubio_static_binary_fallback_v1'\ninactive_content_policy='zubio_disabled_static_content_v1'\n[sites.php]")
}

#[test]
fn php_application_filesystem_proofs_keep_guards_nofollow_disjoint_directories_and_binary_fallback()
-> Result {
    let s = common::Scratch::new()?;
    let text = extra() + &source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = contract(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("fastcgi")
    );
    assert_eq!(
        n["sites"][0]["routes"][0]["handler"]["static_fallback"]["representation"]["default_type"]
            .as_str(),
        Some("application/octet-stream")
    );
    assert!(c.report.rules.iter().any(|row| row.generated
        == ["sites[0].routes[0].handler.static_fallback.representation.default_type"]));
    assert!(
        !c.candidate().ok_or("candidate")?.contains("/icons/")
            && !c.candidate().ok_or("candidate")?.contains("/not-required/")
    );
    for flag in [
        "directory_policy='zubio_directory_tree_nofollow_v2'\n",
        "protected_directory_policy='zubio_static_protected_directories_v1'\n",
        "mime_fallback_policy='zubio_static_binary_fallback_v1'\n",
        "inactive_content_policy='zubio_disabled_static_content_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), p.replace(flag, "").as_bytes())
                .report
                .candidate_ready,
            "{flag}"
        );
    }
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(&r)?
    );
    Ok(())
}

#[test]
fn php_application_filesystem_proofs_do_not_hide_unknown_children_matching_trees_or_enabled_userdir()
-> Result {
    let s = common::Scratch::new()?;
    let base = extra() + &source(&s)?;
    for (old, new) in [
        ("UserDir disabled", "UserDir public_html"),
        ("/outside/*/public_html", "/tmp"),
        (
            "Require method GET POST",
            "Require method GET POST\nUnknownDirectoryChild On",
        ),
        ("git|svn|hg", "git|svn|private"),
        (
            "IndexOptions FancyIndexing HTMLTable VersionSort",
            "IndexOptions Unqualified",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &base.replace(old, new))?;
        assert!(
            !migration::compile(r.clone(), contract(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{old}"
        );
    }
    Ok(())
}
