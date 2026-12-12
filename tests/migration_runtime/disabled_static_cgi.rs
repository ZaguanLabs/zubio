use super::*;

pub(super) fn source(s: &common::Scratch, extra: &str) -> Result<String> {
    s.write("public/index.html", "application")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    Ok(
        static_source(SourceKind::Apache, &s.path().join("public"), &mime, extra)
            + "AddHandler cgi-script .cgi\n",
    )
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "cgi_policy='zubio_disabled_static_cgi_v1'\n"
}

#[test]
fn disabled_static_cgi_maps_exact_source_handlers_to_native_source_denial() -> Result {
    let s = common::Scratch::new()?;
    for extension in [".cgi", "cgi", ".CGI"] {
        let text = source(&s, "")?.replace("cgi-script .cgi", &format!("cgi-script {extension}"));
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = profile(&r, &s);
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let native = c.candidate().ok_or("candidate")?;
        assert_eq!(crate::parse_candidate(native)?["sites"][0]["routes"][0]["handler"]["representation"]["deny_cgi_sources"].as_bool(),Some(true));
        let row = c
            .report
            .rules
            .iter()
            .find(|row| r.rules[row.rule - 1].directive == "AddHandler")
            .ok_or("handler provenance")?;
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(row.inactive_scopes.is_empty());
        assert_eq!(
            row.generated,
            ["sites[0].routes[0].handler.representation.deny_cgi_sources"]
        );
        assert_eq!(c.report.source.source_sha256, r.source_sha256);
        assert_eq!(
            fs::read_to_string(s.path().join("source/server.conf"))?,
            text
        );
        let missing = p.replace("cgi_policy='zubio_disabled_static_cgi_v1'\n", "");
        assert!(
            !migration::compile(r, missing.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn disabled_static_cgi_keeps_enabled_execution_overrides_and_unknown_policy_blocking() -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, "")?;
    for text in [
        base.replace("Options None", "Options +ExecCGI"),
        base.replace("AllowOverride None", "AllowOverride All"),
        base.replace("AllowOverrideList None", "AllowOverrideList Options"),
        base.replace("cgi-script .cgi", "cgi-script .pl"),
        base.replace("cgi-script .cgi", "CGI-SCRIPT .cgi"),
        base.replace("cgi-script .cgi", "cgi-script .cgi .pl"),
        base.replace("cgi-script .cgi", "cgi-script ..cgi"),
        base.replace("cgi-script .cgi", "unknown .cgi"),
        base.clone() + "<DirectoryMatch ^/srv>\nOptions +ExecCGI\n</DirectoryMatch>\n",
        base.clone() + "<Location /enabled>\nOptions +ExecCGI\n</Location>\n",
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{text}");
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("zubio_disabled_static_cgi_v1", "unknown")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    // Complete CGI proof cannot erase an unrelated application rewrite.
    let text = source(&s, "RewriteEngine On\nRewriteRule ^ /changed [L]")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}
