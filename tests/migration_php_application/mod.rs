use super::*;

mod filesystem;
mod packages;
pub(crate) mod root_controller;
mod root_metadata;

pub(crate) fn source(s: &common::Scratch) -> Result<String> {
    let root = s.path().join("public");
    s.write("public/index.php", "<?php echo 'INDEX';")?;
    s.write("public/admin/ajax.php", "<?php echo 'AJAX';")?;
    s.write("public/plain.txt", "ordinary static content")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let socket = s.path().join("php.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket)?;
    let handler = format!(
        "<FilesMatch \"\\.php$\">\nSetHandler {:?}\n</FilesMatch>",
        format!("proxy:unix:{}|fcgi://localhost", socket.display())
    );
    Ok(
        static_source(SourceKind::Apache, &root, &mime, &handler).replace(
            "DirectoryIndex missing.html index.html",
            "DirectoryIndex index.html index.php",
        ),
    )
}

pub(crate) fn profile(r: &Report, s: &common::Scratch) -> String {
    let root = s.path().join("public");
    let mut p = file_deployment(r, s.path(), &root);
    p.push_str("[sites.php]\nparameter_policy='zubio_fastcgi_filesmatch_v1'\n");
    for path in ["/index.php", "/admin/ajax.php"] {
        let script = root.join(path.trim_start_matches('/'));
        p.push_str(&format!("[[sites.php.entries]]\npath={path:?}\nsource_script={script:?}\nscript={script:?}\nauthorization=false\nresponse_buffering={{memory_bytes=1024,max_bytes=1048576,timeout_seconds=3}}\n"));
    }
    p
}

#[test]
fn php_application_url_guards_require_the_independent_contract_and_preserve_resolved_resources()
-> Result {
    let s = common::Scratch::new()?;
    let text = source(&s)? + "\n<Location /index.php>\nRequire local\n</Location>\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s).replace(
        "[sites.files]",
        "url_local_policy='zubio_php_url_local_v1'\n[sites.files]",
    );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["url_access"][0]["prefix"].as_str(),
        Some("/index.php")
    );
    assert!(
        !migration::compile(
            r.clone(),
            p.replace("url_local_policy='zubio_php_url_local_v1'\n", "")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    assert!(
        !migration::compile(
            r,
            p.replace("zubio_php_url_local_v1", "zubio_static_url_local_v1")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    for suffix in ["UnknownGuard On", "Require all granted", "AuthMerging And"] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &text.replace("Require local", &format!("Require local\n{suffix}")),
        )?;
        let p = profile(&r, &s).replace(
            "[sites.files]",
            "url_local_policy='zubio_php_url_local_v1'\n[sites.files]",
        );
        assert!(
            !migration::compile(r, p.as_bytes()).report.candidate_ready,
            "{suffix}"
        );
    }
    Ok(())
}

#[test]
fn php_application_conversion_emits_one_isolated_allowlisted_root_and_active_provenance() -> Result
{
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &source(&s)?)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let routes = v["sites"][0]["routes"].as_array().ok_or("routes")?;
    assert_eq!(routes.len(), 1);
    let h = &routes[0]["handler"];
    assert_eq!(h["kind"].as_str(), Some("fastcgi"));
    assert_eq!(
        h["approved_scripts"].as_array().ok_or("allowlist")?.len(),
        2
    );
    assert_eq!(h["request_buffering"].as_bool(), Some(true));
    assert_eq!(h["front_controller"].as_bool(), Some(false));
    assert_eq!(h["path_info"].as_bool(), Some(false));
    assert_eq!(h["static_fallback"]["index"][1].as_str(), Some("index.php"));
    for rule in r
        .rules
        .iter()
        .filter(|r| matches!(r.directive.as_str(), "FilesMatch" | "SetHandler"))
    {
        let row = c
            .report
            .rules
            .iter()
            .find(|row| row.rule == rule.id)
            .ok_or("provenance")?;
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(row.inactive_scopes.is_empty());
        assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
    }
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(r)?
    );
    Ok(())
}

#[test]
fn php_application_conversion_keeps_unknown_scopes_handlers_identity_and_entry_changes_blocking()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for (old, new) in [
        (r"\.php$", r".*\.php$"),
        ("</FilesMatch>", "Require all granted\n</FilesMatch>"),
        ("</FilesMatch>", "UnknownChild On\n</FilesMatch>"),
        ("proxy:unix:", "proxy:fcgi:"),
        (
            "</VirtualHost>",
            "RewriteEngine On\nRewriteRule ^ /index.php [L]\n</VirtualHost>",
        ),
        ("</VirtualHost>", "Alias /app/ /other/\n</VirtualHost>"),
        ("UseCanonicalName On", "UseCanonicalName DNS"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &base.replace(old, new))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{old}"
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = profile(&r, &s);
    for (old, new) in [
        ("zubio_fastcgi_filesmatch_v1", "unknown"),
        ("authorization=false", "authorization=true"),
        ("/admin/ajax.php", "/admin/../ajax.php"),
        (
            "response_buffering={memory_bytes=1024,max_bytes=1048576,timeout_seconds=3}",
            "",
        ),
    ] {
        assert!(
            !migration::compile(r.clone(), p.replace(old, new).as_bytes())
                .report
                .candidate_ready,
            "{old}"
        );
    }
    assert!(
        !migration::compile(
            r,
            p.replace(
                "representation_policy = 'zubio_static_v1'",
                "representation_policy = 'zubio_static_v1'\napproved_php_indexes=['index.php']"
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
