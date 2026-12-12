use super::{Process, request_from};
use crate::*;

fn profile(source: &Report, scratch: &common::Scratch, root: &Path) -> String {
    format!(
        "{}markdown_policy='zubio_commonmark_v1'\n",
        file_deployment(source, scratch.path(), root)
    )
    .replace("frontend_policy", "frontend_workers=4\nfrontend_policy")
}

#[test]
fn markdown_conversion_maps_source_templates_and_keeps_other_representation_policy() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.md", "# Fixture\n")?;
    scratch.write("public/header.html", "<main>")?;
    scratch.write("public/footer.html", "</main>")?;
    let mime = scratch.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let source_text = format!(
        "AddHandler markdown .md\n{}",
        static_source(
            SourceKind::Apache,
            &root,
            &mime,
            &format!(
                "MarkdownHeaderFile {:?}\nMarkdownFooterFile {:?}",
                root.join("header.html"),
                root.join("footer.html")
            )
        )
    )
    .replace(
        "DirectoryIndex missing.html index.html",
        "DirectoryIndex index.md",
    )
    .replace(
        root.to_str().ok_or("UTF-8 root required")?,
        "/legacy/public",
    );
    let source = inspect(&scratch, SourceKind::Apache, &source_text)?;
    let compiled = migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let candidate = compiled.candidate().ok_or("candidate missing")?;
    let native: serde_json::Value = crate::parse_candidate(candidate)?;
    let handler = &native["sites"][0]["routes"][0]["handler"];
    assert_eq!(handler["root"].as_str(), root.to_str());
    assert_eq!(handler["index"][0].as_str(), Some("index.md"));
    assert_eq!(
        handler["representation"]["markdown_html"]["header"].as_str(),
        Some("header.html")
    );
    assert_eq!(
        handler["representation"]["markdown_html"]["footer"].as_str(),
        Some("footer.html")
    );
    assert_eq!(
        handler["representation"]["markdown_html"]["raw_html"].as_bool(),
        Some(true)
    );
    assert_eq!(handler["mime_types"]["txt"].as_str(), Some("text/plain"));
    assert_eq!(compiled.report.source.source_sha256, source.source_sha256);
    let rows: Vec<_> = compiled
        .report
        .rules
        .iter()
        .filter(|r| r.code == "S_MARKDOWN_SUBSET")
        .collect();
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
        assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
    }
    Ok(())
}

#[test]
fn markdown_template_inheritance_rejects_duplicate_and_unsafe_shadowed_declarations() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.md", "fixture")?;
    for name in ["global.html", "site.html", "local.html"] {
        scratch.write(&format!("public/{name}"), "wrapper")?;
    }
    let outside = scratch.write("outside.html", "outside")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let local = format!("MarkdownHeaderFile {:?}\n", root.join("local.html"));
    let text = format!(
        "AddHandler markdown .md\nMarkdownHeaderFile {:?}\n{}",
        root.join("global.html"),
        static_source(
            SourceKind::Apache,
            &root,
            &mime,
            &format!("MarkdownHeaderFile {:?}", root.join("site.html"))
        )
    )
    .replace("AuthMerging Off", &format!("{local}AuthMerging Off"));
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["representation"]["markdown_html"]["header"]
            .as_str(),
        Some("local.html")
    );
    for bad in [
        text.replace(&local, &local.repeat(2)),
        text.replace(
            &format!("{:?}", root.join("global.html")),
            &format!("{outside:?}"),
        ),
    ] {
        let source = inspect(&scratch, SourceKind::Apache, &bad)?;
        assert!(
            migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn markdown_conversion_requires_exact_policy_apache_and_an_actual_source_handler() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.html", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for (kind, with_handler) in [
        (SourceKind::Apache, true),
        (SourceKind::Apache, false),
        (SourceKind::Nginx, false),
    ] {
        let text = static_source(
            kind,
            &root,
            &mime,
            if with_handler {
                "AddHandler markdown .md"
            } else {
                ""
            },
        );
        let source = inspect(&scratch, kind, &text)?;
        let approved = profile(&source, &scratch, &root);
        let variants = if with_handler {
            vec![
                approved.replace("markdown_policy='zubio_commonmark_v1'\n", ""),
                approved.replace("zubio_commonmark_v1", "unknown"),
            ]
        } else {
            vec![approved]
        };
        for profile in variants {
            let compiled = migration::compile(source.clone(), profile.as_bytes());
            assert!(compiled.candidate().is_none(), "{compiled:?}");
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|r| r.code == "E_MARKDOWN_CONTRACT")
            );
        }
    }
    Ok(())
}

#[test]
fn markdown_conversion_rejects_external_unsafe_missing_and_symlinked_templates() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.md", "fixture")?;
    let outside = scratch.write("outside.html", "outside must not escape")?;
    scratch.write("public/.hidden.html", "hidden")?;
    scratch.write("public/script.php", "script")?;
    std::os::unix::fs::symlink(&outside, root.join("link.html"))?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for path in [
        outside,
        root.join("../outside.html"),
        root.join(".hidden.html"),
        root.join("script.php"),
        root.join("link.html"),
        root.join("missing.html"),
    ] {
        let text = static_source(
            SourceKind::Apache,
            &root,
            &mime,
            &format!("AddHandler markdown .md\nMarkdownHeaderFile {path:?}"),
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let compiled =
            migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes());
        assert!(
            compiled.candidate().is_none(),
            "unqualified template: {path:?}"
        );
    }
    Ok(())
}

#[test]
fn markdown_conversion_preserves_unknown_handler_context_override_and_security_gates() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write("public/index.md", "fixture")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    for extra in [
        "AddHandler markdown .md .markdown",
        "AddHandler markdown .MD",
        "AddHandler cgi-script .md",
        "AddHandler markdown .md\nRemoveHandler .md",
        "AddHandler markdown .md\nMarkdownFlags 1",
        "AddHandler markdown .md\nAddHandler markdown .md",
        "<Location />\nAddHandler markdown .md\n</Location>",
        "<IfDefine UNKNOWN>\nAddHandler markdown .md\n</IfDefine>",
        "AddHandler markdown .md\nUnmappedSecurityRule deny",
    ] {
        let text = static_source(SourceKind::Apache, &root, &mime, extra);
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        assert!(
            migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes())
                .candidate()
                .is_none(),
            "unqualified rule: {extra}"
        );
    }
    let text = static_source(SourceKind::Apache, &root, &mime, "AddHandler markdown .md")
        .replace("AllowOverride None", "AllowOverride All");
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    assert!(
        migration::compile(source.clone(), profile(&source, &scratch, &root).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn markdown_source_rules_are_inactive_only_for_a_qualified_whole_root_proxy() -> Result {
    let scratch = common::Scratch::new()?;
    for unknown in [false, true] {
        let text = format!(
            "AddHandler markdown .md\nMarkdownHeaderFile /legacy/header.html\n{}",
            apache(if unknown {
                "MarkdownFlags 1"
            } else {
                "Header always set X-Policy required"
            })
        );
        let source = inspect(&scratch, SourceKind::Apache, &text)?;
        let profile = deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        );
        let compiled = migration::compile(source, profile.as_bytes());
        assert_eq!(compiled.report.compatible, !unknown, "{compiled:?}");
        assert_eq!(
            compiled
                .report
                .rules
                .iter()
                .filter(|r| r.code == "S_MARKDOWN_SUBSET" && !r.inactive_scopes.is_empty())
                .count(),
            2
        );
    }
    let text = format!("AddHandler markdown .md\n{}", apache(""))
        .replace("ProxyPass / ", "ProxyPass /app/ ");
    let source = inspect(&scratch, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        source.clone(),
        deployment(
            &source,
            scratch.path(),
            &[(scopes(&source)[0], "http://public.test")],
        )
        .as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    assert!(
        !compiled
            .report
            .rules
            .iter()
            .any(|r| r.code == "S_MARKDOWN_SUBSET" && !r.inactive_scopes.is_empty())
    );
    Ok(())
}

#[test]
fn markdown_converted_static_handler_serves_html_raw_and_head_without_apache() -> Result {
    let scratch = common::Scratch::new()?;
    let root = scratch.path().join("public");
    scratch.write(
        "public/index.md",
        "# Fixture\n\n<div>trusted fixture</div>\n",
    )?;
    scratch.write("public/header.html", "<main>")?;
    scratch.write("public/footer.html", "</main>")?;
    let mime = scratch.write("source/mime.types", "text/html html\n")?;
    let source = inspect(
        &scratch,
        SourceKind::Apache,
        &static_source(
            SourceKind::Apache,
            &root,
            &mime,
            &format!(
                "AddHandler markdown .md\nMarkdownHeaderFile {:?}\nMarkdownFooterFile {:?}",
                root.join("header.html"),
                root.join("footer.html")
            ),
        )
        .replace(
            "DirectoryIndex missing.html index.html",
            "DirectoryIndex index.md",
        ),
    )?;
    let launch = common::process_lock();
    let listener = common::reserve_listener("127.0.0.1:0", &launch)?;
    let address = listener.local_addr()?;
    let profile =
        profile(&source, &scratch, &root).replace("127.0.0.1:19090", &address.to_string());
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.report.compatible, "{compiled:?}");
    let output = scratch.path().join("export");
    compiled.write_output(&output)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command
        .arg("run")
        .arg("--config")
        .arg(output.join("zubio.conf"));
    drop(listener);
    let mut daemon = Process::start(command, &scratch, "markdown-native", &launch)?;
    drop(launch);
    daemon.ready(address)?;
    for (method, path, accept, raw) in [
        ("GET", "/", "", false),
        ("GET", "/index.md?raw", "", true),
        ("GET", "/index.md", "Accept: text/markdown\r\n", true),
        ("HEAD", "/index.md", "", false),
    ] {
        let response = request_from(
            address,
            "127.0.0.1".parse()?,
            format!(
                "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n{accept}\r\n"
            )
            .as_bytes(),
        )?;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let (head, body) = response
            .split_once("\r\n\r\n")
            .ok_or("response missing separator")?;
        if method == "HEAD" {
            assert!(body.is_empty());
        } else if raw {
            assert_eq!(body, "# Fixture\n\n<div>trusted fixture</div>\n");
        } else {
            assert!(
                body.starts_with("<main>")
                    && body.ends_with("</main>")
                    && body.contains("<h1>Fixture</h1>")
                    && body.contains("<div>trusted fixture</div>")
            );
        }
        if !raw {
            assert!(
                head.to_ascii_lowercase()
                    .contains("cache-control: no-store")
            );
        }
    }
    Ok(())
}
