use super::*;

fn contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "body_policy='zubio_body_limit_v1'\n"
}

#[test]
fn finite_body_limit_conversion_is_explicit_and_retains_site_provenance() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(&s, SourceKind::Apache, &apache("LimitRequestBody 1024"))?;
    let profile = contract(&source, &s);
    assert!(
        migration::compile(
            source.clone(),
            profile
                .replace("body_policy='zubio_body_limit_v1'\n", "")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    let compiled = migration::compile(source.clone(), profile.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        native["sites"][0]["limits"]["body_bytes"].as_i64(),
        Some(1024)
    );
    let id = source
        .rules
        .iter()
        .find(|r| r.directive.eq_ignore_ascii_case("limitrequestbody"))
        .ok_or("no source limit")?
        .id;
    let row = compiled
        .report
        .rules
        .iter()
        .find(|row| row.rule == id)
        .ok_or("no evaluation")?;
    assert_eq!(row.code, "S_BODY_LIMIT_COMPONENT");
    assert_eq!(row.generated, ["sites[0].limits.body_bytes"]);
    assert!(row.inactive_scopes.is_empty());
    Ok(())
}

#[test]
fn body_limit_inheritance_uses_replacement_not_minimum_across_selected_sites() -> Result {
    let s = common::Scratch::new()?;
    for global in [0, 512, 4096] {
        let text = format!(
            "LimitRequestBody {global}\n{}<VirtualHost 127.0.0.1:18080>\nServerName other.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\nLimitRequestBody 2048\n</VirtualHost>\n",
            apache("LimitRequestBody 1024")
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let sites = scopes(&source);
        let profile = deployment(
            &source,
            s.path(),
            &[
                (sites[0], "http://public.test"),
                (sites[1], "http://other.test"),
            ],
        );
        let profile = profile.replace(
            "mode = 'native'",
            "mode = 'native'\nbody_policy='zubio_body_limit_v1'",
        );
        let compiled = migration::compile(source.clone(), profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
        assert_eq!(
            native["sites"][0]["limits"]["body_bytes"].as_i64(),
            Some(1024)
        );
        assert_eq!(
            native["sites"][1]["limits"]["body_bytes"].as_i64(),
            Some(2048)
        );
        let global_id = source
            .rules
            .iter()
            .find(|r| r.parent.is_none() && r.directive.eq_ignore_ascii_case("limitrequestbody"))
            .ok_or("no global limit")?
            .id;
        assert_eq!(
            compiled
                .report
                .rules
                .iter()
                .find(|r| r.rule == global_id)
                .ok_or("no global evaluation")?
                .generated,
            ["sites[0].limits.body_bytes", "sites[1].limits.body_bytes"]
        );
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &("LimitRequestBody 512\n".to_owned() + &apache("")),
    )?;
    let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        native["sites"][0]["limits"]["body_bytes"].as_i64(),
        Some(512)
    );
    for (limits, expected) in [
        ("LimitRequestBody 64\nLimitRequestBody 128", 128),
        ("LimitRequestBody 128\nLimitRequestBody 64", 64),
        ("LimitRequestBody 0\nLimitRequestBody 64", 64),
        ("LimitRequestBody 64\nLimitRequestBody 64", 64),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(limits))?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?}",
            compiled.report.issues
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
        assert_eq!(
            native["sites"][0]["limits"]["body_bytes"].as_i64(),
            Some(expected)
        );
        for r in source
            .rules
            .iter()
            .filter(|r| r.directive.eq_ignore_ascii_case("limitrequestbody"))
        {
            assert_eq!(
                compiled
                    .report
                    .rules
                    .iter()
                    .find(|row| row.rule == r.id)
                    .ok_or("no body binding")?
                    .generated,
                ["sites[0].limits.body_bytes"]
            );
        }
    }
    Ok(())
}

#[test]
fn body_limits_never_silently_raise_global_native_budgets() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("LimitRequestBody 10737418240"),
    )?;
    let profile = contract(&source, &s);
    let blocked = migration::compile(source.clone(), profile.as_bytes());
    assert!(blocked.candidate().is_none());
    assert!(
        blocked
            .report
            .native_diagnostics
            .iter()
            .any(|d| d.code == "E_SITE_BODY_LIMIT"),
        "{:?}",
        blocked.report.native_diagnostics
    );
    let profile = profile.replace("[[sites]]", "[limits]\nbody_bytes=10737418240\n[[sites]]");
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        native["sites"][0]["limits"]["body_bytes"].as_i64(),
        Some(10737418240)
    );
    assert_eq!(native["limits"]["body_bytes"].as_i64(), Some(10737418240));
    Ok(())
}

#[test]
fn body_limit_conversion_keeps_unlimited_ambiguous_and_other_phases_blocked() -> Result {
    let s = common::Scratch::new()?;
    for text in [
        apache(""),
        apache("LimitRequestBody 0"),
        apache("LimitRequestBody -1"),
        apache("LimitRequestBody +1024"),
        apache("LimitRequestBody 1K"),
        apache("LimitRequestBody 9223372036854775808"),
        apache("LimitRequestBody 10 20"),
        apache("LimitRequestBody 64\nLimitRequestBody 0"),
        apache("<Location /api>\nLimitRequestBody 64\n</Location>\nLimitRequestBody 1024"),
        apache("<Directory /srv/site>\nLimitRequestBody 64\n</Directory>\nLimitRequestBody 1024"),
        apache("<Files file>\nLimitRequestBody 64\n</Files>\nLimitRequestBody 1024"),
        apache("<IfDefine UNKNOWN>\nLimitRequestBody 64\n</IfDefine>\nLimitRequestBody 1024"),
        "LimitRequestBody invalid\n".to_owned() + &apache("LimitRequestBody 1024"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            migration::compile(source.clone(), contract(&source, &s).as_bytes())
                .candidate()
                .is_none(),
            "{text}"
        );
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &redirect_source(
            SourceKind::Apache,
            "LimitRequestBody 1024\nRedirect permanent / https://public.test/",
        ),
    )?;
    let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_BODY_LIMIT_PHASE"),
        "{:?}",
        compiled.report.issues
    );
    let source = inspect(&s, SourceKind::Apache, &apache("LimitRequestBody 1024"))?;
    assert!(
        migration::compile(
            source.clone(),
            contract(&source, &s)
                .replace("zubio_body_limit_v1", "unknown")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    let profile = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "http://public.test")],
    ) + "body_policy='zubio_body_limit_v1'\n";
    assert!(
        migration::compile(source, profile.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
