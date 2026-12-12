use super::*;

pub(super) fn source(s: &common::Scratch) -> Result<String> {
    s.write("public/index.html", "ordinary static index")?;
    s.write("public/plain.txt", "ordinary static asset")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    Ok(
        static_source(SourceKind::Apache, &s.path().join("public"), &mime, "")
            .replace("Options None\n", "")
            .replace("AllowOverrideList None\n", ""),
    )
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "directory_policy='zubio_directory_tree_nofollow_v2'\n"
}

#[test]
fn nofollow_directory_defaults_are_explicit_and_preserve_source_and_options_mapping() -> Result {
    let s = common::Scratch::new()?;
    for layers in [
        "",
        "Options -Indexes\n",
        "Options None +FollowSymLinks\n",
        "Options SymLinksIfOwnerMatch\n",
        "Options All -Indexes -Includes -ExecCGI\n",
    ] {
        let root = s.path().join("public");
        let text = source(&s)?.replace(
            &format!("<Directory {root:?}>\n"),
            &format!("<Directory {root:?}>\n{layers}"),
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(c.report.candidate_ready, "{layers} {:?}", c.report.issues);
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        for row in c
            .report
            .rules
            .iter()
            .filter(|row| r.rules[row.rule - 1].directive == "Options")
        {
            assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
            assert_eq!(row.generated, ["sites[0].routes[0].handler"]);
        }
        assert!(
            !migration::compile(
                r.clone(),
                profile(&r, &s)
                    .replace(
                        "zubio_directory_tree_nofollow_v2",
                        "zubio_directory_tree_v1"
                    )
                    .as_bytes()
            )
            .report
            .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn nofollow_directory_defaults_reject_enabled_features_unknown_contexts_and_duplicate_options()
-> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let base = source(&s)?;
    for options in [
        "Indexes",
        "Includes",
        "IncludesNoExec",
        "ExecCGI",
        "MultiViews",
        "+Indexes",
        "None\nOptions FollowSymLinks",
        "FollowSymLinks +Indexes",
        "Unknown",
    ] {
        let text = base.replace(
            &format!("<Directory {root:?}>\n"),
            &format!("<Directory {root:?}>\nOptions {options}\n"),
        );
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{options}");
    }
    let text = base.replace("</VirtualHost>", "Options None\n</VirtualHost>");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let relocated = profile(&r, &s).replace(
        &format!("root = {root:?}"),
        &format!("root = {:?}", s.path().join("other")),
    );
    assert!(
        migration::compile(r.clone(), relocated.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_DIRECTORY_ROOT")
    );
    assert!(
        !migration::compile(
            r.clone(),
            (profile(&r, &s) + "alias_policy='zubio_alias_directories_v1'\n").as_bytes()
        )
        .report
        .candidate_ready
    );
    let text = base.replacen("AllowOverride None", "AllowOverride All", 1);
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    // A deeper explicit reset disables ancestor features before static selection.
    let text = base
        .replace(
            "<Directory />\n",
            "<Directory />\nOptions Indexes IncludesNoExec MultiViews\n",
        )
        .replace(
            &format!("<Directory {root:?}>\n"),
            &format!("<Directory {root:?}>\nOptions None\n"),
        );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    Ok(())
}

#[test]
fn nofollow_directory_defaults_exclude_only_complete_provably_disjoint_globs() -> Result {
    let s = common::Scratch::new()?;
    let section = "<Directory /home/*/public_html>\nAllowOverride FileInfo AuthConfig Limit Indexes\nOptions MultiViews Indexes SymLinksIfOwnerMatch IncludesNoExec\nRequire method GET POST OPTIONS\n</Directory>\n";
    let literal = "<Directory /unrelated/source>\nOptions Indexes FollowSymLinks\nAllowOverride None\nRequire all granted\n</Directory>\n";
    let base = section.to_owned() + literal + &source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    for row in c.report.rules.iter().filter(|row| row.rule <= 8) {
        assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
        assert!(row.generated.is_empty());
    }
    for text in [
        base.replacen(
            "Require method GET POST OPTIONS",
            "Require method GET POST OPTIONS\nUnknownChild On",
            1,
        ),
        base.replacen("/home/*/public_html", "/tmp/*/public", 1),
        base.replacen(
            "Require method GET POST OPTIONS",
            "Require method GET POST OPTIONS\n<Files private>\nRequire all denied\n</Files>",
            1,
        ),
        "UserDir public_html\n".to_owned() + &base,
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn nofollow_directory_defaults_keep_restrictive_access_capture_gates_with_default_override_list()
-> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let text = source(&s)?.replace(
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
        let c = migration::compile(
            r.clone(),
            (profile(&r, &s) + "access_policy='zubio_access_restrictive_v1'\n").as_bytes(),
        );
        assert_eq!(c.report.candidate_ready, complete, "{:?}", c.report.issues);
    }
    Ok(())
}

#[test]
fn nofollow_directory_defaults_compose_only_with_explicit_complete_markdown_conversion() -> Result {
    let s = common::Scratch::new()?;
    let base = "AddHandler markdown .md\n".to_owned() + &source(&s)?;
    for (text, policy, ready) in [
        (
            base.clone(),
            "markdown_policy='zubio_commonmark_v1'\n",
            true,
        ),
        (base.clone(), "", false),
        (
            base.replace("markdown .md", "markdown .md .other"),
            "markdown_policy='zubio_commonmark_v1'\n",
            false,
        ),
        (
            base.clone() + "MarkdownHeaderFile /unapproved/header.html\n",
            "markdown_policy='zubio_commonmark_v1'\n",
            false,
        ),
        (
            base + "UnknownMarkdownBehavior On\n",
            "markdown_policy='zubio_commonmark_v1'\n",
            false,
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), (profile(&r, &s) + policy).as_bytes());
        assert_eq!(c.report.candidate_ready, ready, "{:?}", c.report.issues);
    }
    Ok(())
}
