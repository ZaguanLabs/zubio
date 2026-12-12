use super::*;
pub(super) const FILTER: &str = "AddOutputFilter INCLUDES .shtml\n";
pub(super) fn source(s: &common::Scratch) -> Result<String> {
    crate::static_content_migration::source(
        s,
        &(FILTER.to_owned() + crate::proxy_authorization_migration::captures()),
    )
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    crate::static_content_migration::profile(r, s)
        + "ssi_policy='zubio_disabled_static_ssi_v1'\nauthorization_policy='zubio_static_authorization_capture_v1'\n"
}
#[test]
fn static_unparsed_ssi_adopts_native_validators_and_proves_exact_captures_unused() -> Result {
    let s = common::Scratch::new()?;
    let text = source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    for row in &c.report.rules {
        match r.rules[row.rule - 1].directive.as_str() {
            "AddOutputFilter" => {
                assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
                assert_eq!(row.generated, ["sites[0].routes[0].handler.representation"]);
                assert!(row.inactive_scopes.is_empty());
            }
            "SetEnvIfNoCase" => {
                assert_eq!(row.inactive_scopes, [scopes(&r)[0]]);
                assert_eq!(
                    row.inactive_reason,
                    Some("qualified_apache_static_tree_has_no_authorization_environment_consumer")
                );
                assert!(row.generated.is_empty());
            }
            _ => {}
        }
    }
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for field in [
        "ssi_policy='zubio_disabled_static_ssi_v1'\n",
        "authorization_policy='zubio_static_authorization_capture_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).replace(field, "").as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
#[test]
fn static_unparsed_ssi_rejects_active_parsing_alternate_filters_handlers_and_unknown_contracts()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for text in [
        base.replace("Options None", "Options Includes"),
        base.replace("Options None", "Options IncludesNoExec"),
        base.replace(
            FILTER,
            "AddOutputFilter INCLUDES .shtml\nAddOutputFilter OTHER .txt\n",
        ),
        base.replace(
            FILTER,
            "<Location />\nAddOutputFilter INCLUDES .shtml\n</Location>\n",
        ),
        base.replace(FILTER, "AddOutputFilter INCLUDES .html\n"),
        base.replace(FILTER, &(FILTER.to_owned() + "SSIEtag Off\n")),
        base.replace(FILTER, &(FILTER.to_owned() + "XBitHack Off\n")),
        base.replace(
            FILTER,
            &(FILTER.to_owned() + "SetHandler application/x-custom\n"),
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "AddOutputFilter")
                .all(|row| row.mapped_scopes.is_empty())
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    for p in [
        profile(&r, &s).replace("zubio_disabled_static_ssi_v1", "unknown"),
        profile(&r, &s).replace("zubio_static_authorization_capture_v1", "unknown"),
        profile(&r, &s).replace("directory_policy='zubio_directory_tree_nofollow_v2'\n", ""),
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
fn static_unparsed_ssi_capture_proof_vetoes_unknown_directives_readers_and_regex_changes() -> Result
{
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for text in [
        base.replace(
            "</VirtualHost>",
            "LuaHookFixups /unknown/hook.lua hook\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "Header always set X-Captured %{HTTP_AUTHORIZATION}e\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "Require env HTTP_AUTHORIZATION\n</VirtualHost>",
        ),
        base.replace("(.+)", "(bad.*)"),
        base.replace("HTTP_AUTHORIZATION=$1", "OTHER=$1"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready);
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "SetEnvIfNoCase")
                .all(|row| row.inactive_scopes.is_empty())
        );
    }
    Ok(())
}
#[test]
fn static_unparsed_ssi_shared_filter_and_captures_keep_other_owners_gated() -> Result {
    let s = common::Scratch::new()?;
    let local = source(&s)?;
    let declarations = FILTER.to_owned() + crate::proxy_authorization_migration::captures();
    let local = local.replace(&declarations, "");
    let start = local.find("<VirtualHost").ok_or("vhost")?;
    let other = local[start..]
        .replace("public.test", "other.test")
        .replace("alias.test", "other-alias.test");
    let text = declarations + &local + &other;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    let p = profile(&r, &s)
        + &format!(
            "\n[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n[sites.files]\nroot={:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_nofollow_v2'\n",
            ids[1],
            s.path().join("public")
        );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(
        c.report.candidate_ready && !c.report.compatible,
        "{:?}",
        c.report.issues
    );
    for row in c.report.rules.iter().filter(|row| {
        matches!(
            r.rules[row.rule - 1].directive.as_str(),
            "AddOutputFilter" | "SetEnvIfNoCase"
        )
    }) {
        assert!(!row.inactive_scopes.contains(&ids[1]) && !row.mapped_scopes.contains(&ids[1]));
    }
    Ok(())
}
#[test]
fn static_unparsed_ssi_captures_do_not_remove_the_complete_tls_basic_auth_gate() -> Result {
    let s = common::Scratch::new()?;
    let private = common::Scratch::new()?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&s, &launch)?;
    drop(launch);
    let (text, mapping) =
        crate::static_url_local_migration::basic(&s, &private, source(&s)?, &cert, &key)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s).replace("http://public.test", "https://public.test") + &mapping;
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert!(v["sites"][0]["basic_auth"].is_object());
    for realm in ["expr=%{reqenv:HTTP_AUTHORIZATION}", "expr=%{reqenv:other}"] {
        let changed = text.replace("Private fixture", realm);
        let captured = inspect(&s, SourceKind::Apache, &changed)?;
        let policy =
            profile(&captured, &s).replace("http://public.test", "https://public.test") + &mapping;
        let result = migration::compile(captured.clone(), policy.as_bytes());
        assert!(!result.report.candidate_ready);
        assert!(
            result
                .report
                .rules
                .iter()
                .filter(|row| captured.rules[row.rule - 1].directive == "SetEnvIfNoCase")
                .all(|row| row.inactive_scopes.is_empty())
        );
    }
    assert!(
        !migration::compile(
            r,
            p.replace("https://public.test", "http://public.test")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    Ok(())
}

#[test]
fn static_unparsed_ssi_capture_proof_composes_only_with_qualified_global_transport_policy() -> Result
{
    let s = common::Scratch::new()?;
    let text = "SSLVHostSNIPolicy authonly\n".to_owned() + &source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let old = migration::compile(r.clone(), p.as_bytes());
    assert!(!old.report.candidate_ready);
    assert!(
        old.report
            .rules
            .iter()
            .filter(|row| r.rules[row.rule - 1].directive == "SetEnvIfNoCase")
            .all(|row| row.inactive_scopes.is_empty())
    );
    let p = p.replacen(
        "frontend_policy",
        "sni_policy='zubio_strict_sni_v1'\nfrontend_policy",
        1,
    );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert!(
        c.report
            .rules
            .iter()
            .filter(|row| r.rules[row.rule - 1].directive == "SetEnvIfNoCase")
            .all(|row| row.inactive_scopes == [scopes(&r)[0]])
    );
    Ok(())
}
