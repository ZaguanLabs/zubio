use super::*;

pub(super) fn source(s: &common::Scratch, socket: &str) -> Result<String> {
    s.write("public/index.html", "ordinary static application")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let handler = crate::proxy_php_handlers_migration::section(r"\.(php|phar)$", socket);
    Ok(static_source(
        SourceKind::Apache,
        &s.path().join("public"),
        &mime,
        &handler,
    )
    .replace(
        "DirectoryIndex missing.html index.html",
        "DirectoryIndex index.php index.phar index.html",
    ))
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "php_policy='zubio_retired_static_php_v1'\n"
}

#[test]
fn retired_static_php_is_explicit_keeps_active_provenance_and_emits_no_upstream() -> Result {
    let s = common::Scratch::new()?;
    let text = source(&s, "/not-opened/fpm.sock")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native = c.candidate().ok_or("candidate")?;
    let v: serde_json::Value = crate::parse_candidate(native)?;
    assert_eq!(
        v["sites"][0]["routes"][0]["handler"]["index"]
            .as_array()
            .ok_or("index")?,
        &[serde_json::Value::String("index.html".into())]
    );
    assert!(
        !native.contains("fastcgi")
            && !native.contains("not-opened")
            && v.get("upstreams").is_none()
    );
    let section = r
        .rules
        .iter()
        .find(|row| row.directive == "FilesMatch")
        .ok_or("PHP section")?;
    for row in
        c.report.rules.iter().filter(|row| {
            row.rule == section.id || r.rules[row.rule - 1].parent == Some(section.id)
        })
    {
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(row.inactive_scopes.is_empty());
        assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
    }
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for p in [
        p.replace("php_policy='zubio_retired_static_php_v1'\n", ""),
        p.replace("zubio_retired_static_php_v1", "unknown"),
    ] {
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn retired_static_php_rejects_unknown_handlers_children_roots_and_mixed_php() -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "/not-opened/fpm.sock")?;
    for text in [
        base.replace(r"\.(php|phar)$", r".(php|phar)$"),
        base.replace(r"\.(php|phar)$", r"\.php$"),
        base.replace("</FilesMatch>", "Require all granted\n</FilesMatch>"),
        base.replace("</FilesMatch>", "UnknownChild On\n</FilesMatch>"),
        base.replace("</FilesMatch>", "SetHandler other-handler\n</FilesMatch>"),
        base.replace(
            "proxy:unix:/not-opened/fpm.sock|fcgi://localhost",
            "proxy:fcgi://127.0.0.1:9000",
        ),
        base.replace(
            "</VirtualHost>",
            "AddHandler other-handler .other\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "Alias /extra/ /unapproved/\n</VirtualHost>",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{text}"
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = profile(&r, &s);
    let relocated = p.replace(
        &format!("root = {:?}", s.path().join("public")),
        &format!("root = {:?}", s.path().join("other")),
    );
    assert!(
        migration::compile(r.clone(), relocated.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_STATIC_PHP_RETIREMENT_ROOT")
    );
    let c = migration::compile(
        r,
        (p + "[sites.php]\nparameter_policy='zubio_fastcgi_v1'\nentries=[]\n").as_bytes(),
    );
    assert!(
        !c.report.candidate_ready
            && c.report
                .issues
                .iter()
                .any(|i| i.code == "E_STATIC_PHP_RETIREMENT_SCOPE")
    );
    Ok(())
}

#[test]
fn retired_static_php_only_removes_plain_approved_index_choices() -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "/not-opened/fpm.sock")?;
    for index in [
        "/index.php",
        "../index.php",
        "index.php?q",
        "http://elsewhere.invalid/index.php",
        "index.phtml",
        "index.PHP",
    ] {
        let text = base.replace(
            "index.php index.phar index.html",
            &format!("{index} index.html"),
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{index}");
    }
    Ok(())
}

#[test]
fn retired_static_php_composes_with_independent_protected_directory_and_access_proofs() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let text = crate::static_protected_directories_migration::SECTION.to_owned()
        + &source(&s, "/not-opened/fpm.sock")?.replace(
            &format!("<Directory {root:?}>\nAllowOverride None"),
            &format!("<Directory {root:?}>\nAllowOverride All"),
        );
    for complete in [false, true] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let r = crate::access_files_migration::snapshots(
            &s,
            r,
            &root,
            complete,
            &[
                ("", "Require all granted\n"),
                ("restricted", "Require ip 127.0.0.1\n"),
            ],
        )?;
        let p = profile(&r, &s)
            + "protected_directory_policy='zubio_static_protected_directories_v1'\naccess_policy='zubio_access_restrictive_v1'\n";
        let c = migration::compile(r, p.as_bytes());
        assert_eq!(c.report.candidate_ready, complete, "{:?}", c.report.issues);
    }
    Ok(())
}
