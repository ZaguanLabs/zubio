use super::*;

pub(super) const DECORATION: &str = crate::proxy_content_migration::DECORATION;
pub(super) fn source(s: &common::Scratch, extra: &str) -> Result<String> {
    s.write("public/index.html", "ordinary index")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    Ok(static_source(
        SourceKind::Apache,
        &s.path().join("public"),
        &mime,
        extra,
    ))
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "directory_policy='zubio_directory_tree_nofollow_v2'\nmime_fallback_policy='zubio_static_binary_fallback_v1'\ninactive_content_policy='zubio_disabled_static_content_v1'\n"
}

#[test]
fn static_content_binary_fallback_is_explicit_preserves_known_types_and_never_reads_magic() -> Result
{
    let s = common::Scratch::new()?;
    let text = source(&s, "MIMEMagicFile /missing-source-package/magic")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let handler = &v["sites"][0]["routes"][0]["handler"];
    assert_eq!(handler["mime_types"]["txt"].as_str(), Some("text/plain"));
    assert_eq!(
        handler["representation"]["default_type"].as_str(),
        Some("application/octet-stream")
    );
    let id = r
        .rules
        .iter()
        .find(|r| r.directive == "MIMEMagicFile")
        .ok_or("magic")?
        .id;
    let row = c.report.rules.iter().find(|r| r.rule == id).ok_or("row")?;
    assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
    assert_eq!(
        row.generated,
        ["sites[0].routes[0].handler.representation.default_type"]
    );
    assert!(row.inactive_scopes.is_empty());
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    assert!(
        !migration::compile(
            r,
            p.replace(
                "mime_fallback_policy='zubio_static_binary_fallback_v1'\n",
                ""
            )
            .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}

#[test]
fn static_content_binary_fallback_rejects_unknown_paths_contexts_forced_types_and_contracts()
-> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "MIMEMagicFile ../magic",
        "MIMEMagicFile /x/../magic",
        "MIMEMagicFile /magic extra",
        "<Location />\nMIMEMagicFile /magic\n</Location>",
        "MIMEMagicFile /magic\nForceType text/html",
    ] {
        let r = inspect(&s, SourceKind::Apache, &source(&s, extra)?)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{extra}");
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "MIMEMagicFile")
                .all(|row| row.mapped_scopes.is_empty())
        );
    }
    let r = inspect(&s, SourceKind::Apache, &source(&s, "MIMEMagicFile /magic")?)?;
    for p in [
        profile(&r, &s).replace("zubio_static_binary_fallback_v1", "unknown"),
        profile(&r, &s).replace("directory_policy='zubio_directory_tree_nofollow_v2'\n", ""),
        profile(&r, &s) + "alias_policy='zubio_alias_directories_v1'\n",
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
fn static_content_disabled_listing_and_userdir_are_scope_bound_and_require_complete_tree_proof()
-> Result {
    let s = common::Scratch::new()?;
    let text = format!(
        "{DECORATION}UserDir disabled\n{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot /unapproved\n</VirtualHost>\n",
        source(&s, "MIMEMagicFile /missing/magic")?
    );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let scopes = scopes(&r);
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        c.report.candidate_ready && !c.report.compatible,
        "{:?}",
        c.report.issues
    );
    let rows: Vec<_> = c
        .report
        .rules
        .iter()
        .filter(|row| {
            row.inactive_reason
                == Some("qualified_apache_static_tree_disables_autoindex_and_userdir")
        })
        .collect();
    assert_eq!(rows.len(), 9);
    for row in rows {
        assert_eq!(row.inactive_scopes, [scopes[0]]);
        assert!(row.mapped_scopes.is_empty() && row.generated.is_empty());
    }
    assert!(
        c.report
            .sites
            .iter()
            .find(|site| site.scope == scopes[1])
            .ok_or("other")?
            .inactive_rule_ids
            .is_empty()
    );
    let p = profile(&r, &s).replace(
        "inactive_content_policy='zubio_disabled_static_content_v1'\n",
        "",
    );
    assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    Ok(())
}

#[test]
fn static_content_inactivity_never_waives_enabled_features_unknown_handlers_filters_or_captures()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s, &format!("{DECORATION}UserDir disabled"))?;
    for text in [
        base.replace("UserDir disabled", "UserDir public_html"),
        base.replace("Options None", "Options Indexes"),
        base.replace("Options None", "Options Includes"),
        base.replace("Options None", "Options ExecCGI"),
        base.replace("Options None", "Options MultiViews"),
        base.replace("DefaultIcon /icons/unknown.gif", "IndexOptions Unknown"),
        base.replace("UserDir disabled", "SetHandler application/x-custom"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    for extra in [
        "AddOutputFilter INCLUDES .shtml",
        "SetEnvIfNoCase Authorization (.+) HTTP_AUTHORIZATION=$1",
        "LuaHookFixups /unqualified/hook.lua hook",
    ] {
        let text = source(&s, &format!("{DECORATION}UserDir disabled\n{extra}"))?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{extra}");
        let id = r
            .rules
            .iter()
            .find(|row| row.directive == extra.split_whitespace().next().unwrap_or(""))
            .ok_or("extra")?
            .id;
        assert!(
            c.report
                .rules
                .iter()
                .find(|row| row.rule == id)
                .ok_or("row")?
                .inactive_scopes
                .is_empty()
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    assert!(
        !migration::compile(
            r.clone(),
            profile(&r, &s)
                .replace("zubio_disabled_static_content_v1", "unknown")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}
