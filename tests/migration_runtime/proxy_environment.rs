use super::*;

fn contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_environment_policy='zubio_proxy_environment_v1'\n"
}

#[test]
fn proxy_environment_presence_flags_close_both_root_planners_even_when_zero() -> Result {
    let s = common::Scratch::new()?;
    for flag in [
        "proxy-nokeepalive",
        "proxy-initial-not-pooled",
        "PROXY-NOKEEPALIVE",
    ] {
        for value in ["", " 0", " 1", " \"\""] {
            let text = apache(&format!("SetEnv {flag}{value}"))
                .replace("disablereuse=on", "disablereuse=off");
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let profile = contract(&source, &s);
            let absent = migration::compile(
                source.clone(),
                profile
                    .replace(
                        "proxy_environment_policy='zubio_proxy_environment_v1'\n",
                        "",
                    )
                    .as_bytes(),
            );
            assert!(absent.candidate().is_none());
            assert!(
                absent
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_PROXY_ENV_CONTRACT")
            );
            for paths in [false, true] {
                let profile = profile.clone()
                    + if paths {
                        "proxy_policy='zubio_proxy_paths_v1'\n"
                    } else {
                        ""
                    };
                let compiled = migration::compile(source.clone(), profile.as_bytes());
                assert!(
                    compiled.report.candidate_ready,
                    "{flag}{value}: {:?}",
                    compiled.report.issues
                );
                let native: serde_json::Value =
                    crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
                assert_eq!(
                    native["upstreams"][0]["pool"]["reuse"].as_bool(),
                    Some(false)
                );
                assert_eq!(
                    native["upstreams"][0]["pool"]["idle_connections"].as_i64(),
                    Some(0)
                );
                let name = native["sites"][0]["routes"][0]["handler"]["upstream"]
                    .as_str()
                    .ok_or("no upstream reference")?;
                assert_eq!(Some(name), native["upstreams"][0]["name"].as_str());
                for r in source
                    .rules
                    .iter()
                    .filter(|r| r.directive.eq_ignore_ascii_case("setenv"))
                {
                    let row = compiled
                        .report
                        .rules
                        .iter()
                        .find(|row| row.rule == r.id)
                        .ok_or("no provenance")?;
                    assert_eq!(row.code, "S_PROXY_ENV_COMPONENT");
                    assert_eq!(row.generated, ["sites[0].routes[0].handler.upstream"]);
                    assert!(row.inactive_scopes.is_empty());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn proxy_environment_chunked_aliases_and_paired_flags_keep_qualified_reuse() -> Result {
    let s = common::Scratch::new()?;
    for flag in ["proxy-sendchunked", "proxy-sendchunks"] {
        for pair in ["", "SetEnv proxy-sendcl 0\n"] {
            let text = format!("{pair}{}", apache(&format!("SetEnv {flag} 1")))
                .replace("disablereuse=on", "disablereuse=off");
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{:?}",
                compiled.report.issues
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
            assert_eq!(
                native["upstreams"][0]["pool"]["reuse"].as_bool(),
                Some(true)
            );
            assert!(
                compiled
                    .report
                    .policy_differences
                    .iter()
                    .any(|p| p.contains("small-body prefetch/framing"))
            );
        }
    }
    // Main-server flags remain present after a vhost assigns the value zero.
    let source = inspect(
        &s,
        SourceKind::Apache,
        &format!(
            "SetEnv proxy-nokeepalive 1\n{}",
            apache("SetEnv proxy-nokeepalive 0")
        ),
    )?;
    let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    assert_eq!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.code == "S_PROXY_ENV_COMPONENT" && !r.generated.is_empty())
            .count(),
        2
    );
    Ok(())
}

#[test]
fn proxy_environment_rejects_http10_and_forced_spooling_regardless_of_zero_value() -> Result {
    let s = common::Scratch::new()?;
    for (flags, code) in [
        ("SetEnv force-proxy-request-1.0 0", "E_PROXY_ENV_HTTP10"),
        (
            "SetEnv force-proxy-request-1.0 1\nSetEnv proxy-sendchunked 1",
            "E_PROXY_ENV_HTTP10",
        ),
        ("SetEnv proxy-sendcl 0", "E_PROXY_ENV_SPOOL"),
        ("SetEnv proxy-sendcl", "E_PROXY_ENV_SPOOL"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(flags))?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled.report.issues.iter().any(|i| i.code == code),
            "{:?}",
            compiled.report.issues
        );
    }
    Ok(())
}

#[test]
fn proxy_environment_cannot_discard_mutators_arbitrary_values_or_other_phases() -> Result {
    let s = common::Scratch::new()?;
    for flags in [
        "",
        "SetEnv proxy-nokeepalive yes",
        "SetEnv proxy-nokeepalive 0 extra",
        "SetEnv private_application_setting 1",
        "SetEnv proxy-nokeepalive 1\nSetEnv private_application_setting 1",
        "SetEnv proxy-nokeepalive 1\nUnsetEnv proxy-nokeepalive",
        "SetEnv proxy-nokeepalive 1\nPassEnv proxy-sendcl",
        "SetEnv proxy-nokeepalive 1\nSetEnvIf Request_URI .* force-proxy-request-1.0=0",
        "SetEnv proxy-nokeepalive 1\nSetEnvIfExpr true proxy-sendcl=0",
        "SetEnv proxy-nokeepalive 1\nBrowserMatch .* proxy-sendcl=0",
        "<Directory /srv/site>\nSetEnv proxy-nokeepalive 1\n</Directory>",
        "<Location />\nSetEnv proxy-nokeepalive 1\n</Location>",
        "<IfDefine UNKNOWN>\nSetEnv proxy-nokeepalive 1\n</IfDefine>",
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(flags))?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(compiled.candidate().is_none(), "{flags}");
    }
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("SetEnv proxy-nokeepalive 0").replace("ProxyPass / ", "ProxyPass /api/ "),
    )?;
    let compiled = migration::compile(
        source.clone(),
        (contract(&source, &s) + "proxy_policy='zubio_proxy_paths_v1'\n").as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("SetEnv proxy-nokeepalive 0"),
    )?;
    assert!(
        migration::compile(
            source.clone(),
            contract(&source, &s)
                .replace("zubio_proxy_environment_v1", "unknown")
                .as_bytes()
        )
        .candidate()
        .is_none()
    );
    let profile = fallback_deployment(
        &source,
        s.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'",
    )
    .replace(
        "[sites.fallback]",
        "proxy_environment_policy='zubio_proxy_environment_v1'\n[sites.fallback]",
    );
    let compiled = migration::compile(source, profile.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|r| r.code == "E_SITE_SELECTION")
    );
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(source.clone(), contract(&source, &s).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
