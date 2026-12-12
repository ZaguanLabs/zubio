use super::*;

pub(super) const SECTION: &str = r#"<DirectoryMatch "/\.(git|svn|hg)(/|$)">
Require all denied
AuthMerging Off
</DirectoryMatch>
"#;
pub(super) fn source(s: &common::Scratch, local: bool) -> Result<String> {
    s.write("public/index.html", "ordinary application")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let base = static_source(
        SourceKind::Apache,
        &s.path().join("public"),
        &mime,
        if local { SECTION } else { "" },
    );
    Ok(if local {
        base
    } else {
        SECTION.to_owned() + &base
    })
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "protected_directory_policy='zubio_static_protected_directories_v1'\n"
}

#[test]
fn static_protected_directory_mapping_preserves_source_and_points_to_mandatory_admission() -> Result
{
    let s = common::Scratch::new()?;
    for local in [false, true] {
        let text = source(&s, local)?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = profile(&r, &s);
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let block = r
            .rules
            .iter()
            .find(|r| r.directive == "DirectoryMatch")
            .ok_or("VCS block")?;
        for row in
            c.report.rules.iter().filter(|row| {
                row.rule == block.id || r.rules[row.rule - 1].parent == Some(block.id)
            })
        {
            assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
            assert!(row.inactive_scopes.is_empty());
            assert_eq!(row.generated, ["sites[0]"]);
        }
        let native = c.candidate().ok_or("candidate")?;
        assert!(!native.contains("git|svn|hg"));
        assert_eq!(
            crate::parse_candidate(native)?["sites"][0]["routes"]
                .as_array()
                .ok_or("routes")?
                .len(),
            1
        );
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        assert!(
            !migration::compile(
                r,
                p.replace(
                    "protected_directory_policy='zubio_static_protected_directories_v1'\n",
                    ""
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
fn static_protected_directories_reject_broadening_children_aliases_and_physical_root_changes()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, false)?;
    for text in [
        base.replace(r"/\.(git|svn|hg)(/|$)", ".*"),
        base.replace(
            "Require all denied\nAuthMerging Off",
            "Require all granted\nAuthMerging Off",
        ),
        base.replace("AuthMerging Off", "AuthMerging Or"),
        base.replace("AuthMerging Off", "AuthMerging Off\nRequire all denied"),
        base.replace(
            "AuthMerging Off",
            "AuthMerging Off\nHeader always set X-Unmapped secret",
        ),
        base.replace(
            "AuthMerging Off",
            "AuthMerging Off\n<Files private>\nRequire all denied\n</Files>",
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{text}");
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = profile(&r, &s);
    assert!(
        !migration::compile(
            r.clone(),
            p.replace("zubio_static_protected_directories_v1", "unknown")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    assert!(
        !migration::compile(
            r,
            p.replace(
                &format!("root = {:?}", s.path().join("public")),
                &format!("root = {:?}", s.path().join("relocated"))
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    let root = s.path().join(".git/public");
    s.write(
        ".git/public/index.html",
        "must not escape physical VCS denial",
    )?;
    let text = base.replace(
        &format!("{:?}", s.path().join("public")),
        &format!("{root:?}"),
    );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s).replace(
        &format!("root = {:?}", s.path().join("public")),
        &format!("root = {root:?}"),
    );
    let c = migration::compile(r, p.as_bytes());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_STATIC_PROTECTED_DIRECTORY_ROOT")
    );
    assert!(!c.report.candidate_ready);
    Ok(())
}

#[test]
fn static_protected_directories_compose_with_disabled_cgi_without_waiving_other_handlers() -> Result
{
    let s = common::Scratch::new()?;
    let text = source(&s, false)? + "AddHandler cgi-script .cgi\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "cgi_policy='zubio_disabled_static_cgi_v1'\n";
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let handler = c
        .report
        .rules
        .iter()
        .find(|row| r.rules[row.rule - 1].directive == "AddHandler")
        .ok_or("CGI")?;
    assert_eq!(
        handler.generated,
        ["sites[0].routes[0].handler.representation.deny_cgi_sources"]
    );
    let text = text + "AddHandler another-handler .other\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s) + "cgi_policy='zubio_disabled_static_cgi_v1'\n";
    assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    Ok(())
}

#[test]
fn static_protected_directories_keep_restrictive_access_snapshot_gates_and_provenance_separate()
-> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let text = source(&s, false)?.replace(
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
        let p = profile(&r, &s) + "access_policy='zubio_access_restrictive_v1'\n";
        let c = migration::compile(r.clone(), p.as_bytes());
        assert_eq!(c.report.candidate_ready, complete, "{:?}", c.report.issues);
        if complete {
            let block = r
                .rules
                .iter()
                .find(|r| r.directive == "DirectoryMatch")
                .ok_or("directory match")?;
            for row in c.report.rules.iter().filter(|row| {
                row.rule == block.id || r.rules[row.rule - 1].parent == Some(block.id)
            }) {
                assert_eq!(row.generated, ["sites[0]"]);
            }
            assert!(
                c.report
                    .access_rules
                    .iter()
                    .all(|row| row.generated.iter().all(|p| p.ends_with(".access")))
            );
        }
    }
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let r = crate::access_files_migration::snapshots(
        &s,
        r,
        &root,
        true,
        &[
            ("", "Require ip 127.0.0.1\n"),
            ("restricted", "Require all granted\n"),
        ],
    )?;
    let c = migration::compile(
        r.clone(),
        (profile(&r, &s) + "access_policy='zubio_access_restrictive_v1'\n").as_bytes(),
    );
    assert!(!c.report.candidate_ready);
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_ACCESS_FILE_WIDENING")
    );
    Ok(())
}
