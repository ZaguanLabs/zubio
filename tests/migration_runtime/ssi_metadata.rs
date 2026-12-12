use super::*;
pub(super) const FILTER: &str = "AddOutputFilter INCLUDES .shtml\n";

#[test]
fn disabled_ssi_metadata_contract_emits_only_a_scoped_final_validator_policy() -> Result {
    let s = common::Scratch::new()?;
    for global in [false, true] {
        for paths in [false, true] {
            let text = if global {
                FILTER.to_owned() + &apache("")
            } else {
                apache(FILTER)
            };
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let scope = scopes(&source)[0];
            let p = deployment(&source, s.path(), &[(scope, "http://public.test")]);
            let old = migration::compile(source.clone(), p.as_bytes());
            assert!(!old.report.candidate_ready);
            let p = p
                + "ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n"
                + if paths {
                    "proxy_policy='zubio_proxy_paths_v1'\n"
                } else {
                    ""
                };
            let c = migration::compile(source.clone(), p.as_bytes());
            assert!(
                c.report.candidate_ready,
                "{:?} {:?}",
                c.report.issues, c.report.native_diagnostics
            );
            let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
            assert_eq!(
                v["sites"][0]["routes"][0]["handler"]["omit_etag_extensions"]
                    .as_array()
                    .ok_or("extensions")?
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>(),
                [Some("shtml")]
            );
            let row = c
                .report
                .rules
                .iter()
                .find(|r| !r.mapped_scopes.is_empty())
                .ok_or("provenance")?;
            assert_eq!(row.mapped_scopes, [scope]);
            assert_eq!(
                row.generated,
                ["sites[0].routes[0].handler.omit_etag_extensions"]
            );
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
            assert_eq!(source.source_sha256, c.report.source.source_sha256);
            assert_eq!(
                source.rules[row.rule - 1].parent,
                c.report.source.rules[row.rule - 1].parent
            );
        }
    }
    Ok(())
}

#[test]
fn disabled_ssi_metadata_rejects_enabled_parsing_controls_filters_and_mixed_phases() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "Options Includes",
        "Options IncludesNoExec",
        "Options All",
        "Options +Includes\nOptions None",
        "SSIEtag On",
        "SSIEtag Off",
        "SSILastModified On",
        "XBitHack Off",
        "SetOutputFilter INCLUDES",
        "RemoveOutputFilter .shtml",
        "AddOutputFilter INCLUDES .shtml",
        "AddInputFilter custom .shtml",
        "ModMimeUsePathInfo On",
        "FileETag None",
        "ErrorDocument 500 /error",
        "CacheEnable disk /",
        "RewriteEngine On\nRewriteRule ^ https://public.test/ [R=301,L]",
        "Redirect /old https://public.test/new",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &apache(&(FILTER.to_owned() + extra)),
        )?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n";
        let c = migration::compile(source, p.as_bytes());
        assert!(!c.report.candidate_ready, "{extra}");
        assert!(c.report.rules.iter().all(|r| r.mapped_scopes.is_empty()));
    }
    for text in [
        apache(FILTER).replace("http://127.0.0.1:5880/", "http://127.0.0.1:5880/base/"),
        apache(FILTER).replace("http://127.0.0.1:5880/", "ws://127.0.0.1:5880/"),
        apache(""),
        nginx(""),
    ] {
        let kind = if text.contains("VirtualHost") {
            SourceKind::Apache
        } else {
            SourceKind::Nginx
        };
        let source = inspect(&s, kind, &text)?;
        let p = deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        ) + "ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n";
        assert!(
            !migration::compile(source, p.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn disabled_ssi_metadata_keeps_other_sites_and_authorization_environment_gates() -> Result {
    let s = common::Scratch::new()?;
    let text = FILTER.to_owned()
        + &apache("")
        + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>\n";
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&source);
    let p = deployment(&source, s.path(), &[(ids[0], "http://public.test")])
        + "ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n"
        + &format!(
            "[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n",
            ids[1]
        );
    let c = migration::compile(source, p.as_bytes());
    assert!(c.report.candidate_ready && !c.report.compatible);
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|r| r.mapped_scopes == [ids[0]])
            .count(),
        1
    );
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache(&(FILTER.to_owned() + crate::proxy_authorization_migration::captures())),
    )?;
    let p = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "ssi_metadata_policy='zubio_disabled_ssi_metadata_v1'\n";
    let c = migration::compile(source.clone(), p.as_bytes());
    assert!(!c.report.candidate_ready);
    let c = migration::compile(
        source,
        (p + "proxy_authorization_policy='zubio_proxy_authorization_v1'\n").as_bytes(),
    );
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    Ok(())
}
