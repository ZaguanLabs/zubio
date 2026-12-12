use super::*;
pub(super) fn source(s: &common::Scratch, socket: &str) -> Result<String> {
    let extra = crate::proxy_php_handlers_migration::section(r"\.(php|phtml)$", socket).replace(
        "<FilesMatch \\.(php|phtml)$>",
        "<FilesMatch \"\\.(php|phtml)$\"> # reviewed local PHP handler",
    );
    Ok(crate::retired_static_php_migration::source(s, socket)?
        .replace(
            "DirectoryIndex index.php index.phar index.html",
            "DirectoryIndex index.php index.phar index.phtml index.html",
        )
        .replace("</VirtualHost>", &format!("{extra}</VirtualHost>")))
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    crate::retired_static_php_migration::profile(r, s)
        .replace("zubio_retired_static_php_v1", "zubio_retired_static_php_v2")
}
#[test]
fn retired_static_phtml_requires_explicit_v2_and_keeps_the_original_annotation_gate() -> Result {
    let s = common::Scratch::new()?;
    let text = source(&s, "/not-opened/fpm.sock")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        r.rules
            .iter()
            .any(|row| row.code == "R_APACHE_SECTION_SUFFIX")
    );
    let serialized = serde_json::to_string(&r)?;
    assert!(
        !serialized.contains("safe_open_comment_suffix")
            && !serialized.contains("reviewed local PHP handler")
    );
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["routes"][0]["handler"]["index"]
            .as_array()
            .ok_or("index")?,
        &[serde_json::Value::String("index.html".into())]
    );
    assert!(v.get("upstreams").is_none());
    for row in c
        .report
        .rules
        .iter()
        .filter(|row| r.rules[row.rule - 1].code == "R_APACHE_SECTION_SUFFIX")
    {
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(row.inactive_scopes.is_empty());
    }
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("zubio_retired_static_php_v2", "zubio_retired_static_php_v1")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
#[test]
fn retired_static_phtml_rejects_closing_annotations_unknown_children_patterns_and_nonliteral_tails()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "/not-opened/fpm.sock")?;
    for text in [
        base.replace("reviewed local PHP handler", "unsupported\\escape"),
        base.replace("reviewed local PHP handler", "${unknown}"),
        base.replace("reviewed local PHP handler", "café"),
        base.replace("reviewed local PHP handler", &"x".repeat(257)),
        base.replace("</FilesMatch>", "</FilesMatch> # close"),
        base.replace(r"\.(php|phtml)$", r".(php|phtml)$"),
        base.replace("</FilesMatch>", "UnknownChild On\n</FilesMatch>"),
        base.replace("</FilesMatch>", "Require all granted\n</FilesMatch>"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].code == "R_APACHE_SECTION_SUFFIX")
                .all(|row| row.mapped_scopes.is_empty())
        );
    }
    Ok(())
}
#[test]
fn retired_static_phtml_accepts_only_plain_lowercase_script_indexes_and_complete_handlers() -> Result
{
    let s = common::Scratch::new()?;
    let base = source(&s, "/not-opened/fpm.sock")?;
    for index in [
        "index.PHTML",
        "nested/index.phtml",
        "index.phtml?raw",
        "../index.phtml",
    ] {
        let text = base.replace("index.phtml", index);
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{index}"
        );
    }
    let text = base.replace(r"\.(php|phtml)$", r"\.php$");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    Ok(())
}

#[test]
fn retired_static_phtml_none_override_requires_complete_v2_and_retains_url_guards() -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "/not-opened/fpm.sock")?;
    let (global, local) = base.rsplit_once("<FilesMatch").ok_or("local section")?;
    let local = local.replace("proxy:unix:/not-opened/fpm.sock|fcgi://localhost", "None");
    let text = crate::url_local_migration::location("/private/", true)
        + &format!("{global}<FilesMatch{local}");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s)
        .replace(
            "php_policy=",
            "directory_policy='zubio_directory_tree_nofollow_v2'\nphp_policy=",
        )
        .replace(
            "[sites.files]",
            "url_local_policy='zubio_static_url_local_v1'\n[sites.files]",
        );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["url_access"][0]["prefix"].as_str(),
        Some("/private/")
    );
    for changed in [
        text.replace("\"None\"", "\"default-handler\""),
        text.replace("\"None\"", "\"None\"\nRequire all granted"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &changed)?;
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }
    assert!(
        !migration::compile(
            r,
            p.replace("zubio_retired_static_php_v2", "zubio_retired_static_php_v1")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
