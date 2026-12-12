use super::*;

fn contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_charset_policy='zubio_proxy_charset_v1'\n"
}

#[test]
fn proxy_charset_preserves_effective_server_vhost_values_and_original_bindings() -> Result {
    let s = common::Scratch::new()?;
    for (global, local, expected) in [
        ("UTF-8", "", Some("UTF-8")),
        ("On", "", Some("iso-8859-1")),
        ("UTF-8", "AddDefaultCharset Off", None),
        ("Off", "AddDefaultCharset UTF-8", Some("UTF-8")),
        (
            "UTF-8",
            "AddDefaultCharset Off\nAddDefaultCharset windows-1252",
            Some("windows-1252"),
        ),
        ("Off", "AddDefaultCharset On\nAddDefaultCharset Off", None),
    ] {
        let text = apache(local) + &format!("AddDefaultCharset {global}\n");
        let source = inspect(&s, SourceKind::Apache, &text)?;
        for paths in [false, true] {
            let profile = contract(&source, &s)
                + if paths {
                    "proxy_policy='zubio_proxy_paths_v1'\n"
                } else {
                    ""
                };
            let compiled = migration::compile(source.clone(), profile.as_bytes());
            assert!(
                compiled.report.candidate_ready,
                "{:?}",
                compiled.report.issues
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
            assert_eq!(
                native["sites"][0]["routes"][0]["handler"]
                    .get("default_charset")
                    .and_then(serde_json::Value::as_str),
                expected
            );
            for rule in source
                .rules
                .iter()
                .filter(|r| r.directive.eq_ignore_ascii_case("adddefaultcharset"))
            {
                let row = compiled
                    .report
                    .rules
                    .iter()
                    .find(|r| r.rule == rule.id)
                    .ok_or("missing provenance")?;
                assert_eq!(
                    row.generated,
                    [if expected.is_some() {
                        "sites[0].routes[0].handler.default_charset"
                    } else {
                        "sites[0].routes[0].handler"
                    }]
                );
                assert!(row.inactive_scopes.is_empty());
            }
        }
    }
    Ok(())
}

#[test]
fn proxy_charset_cannot_waive_mime_fallback_or_other_representation_policy() -> Result {
    let s = common::Scratch::new()?;
    let mime = s.write(
        "source/mime.types",
        "text/html html\napplication/x-fixture txt\n",
    )?;
    for extra in [
        format!("TypesConfig {mime:?}"),
        "AddType text/plain txt".into(),
        "ForceType text/plain".into(),
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &(format!("{extra}\n") + &apache("AddDefaultCharset UTF-8")),
        )?;
        let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_STATIC_CONTRACT"),
            "{:?}",
            compiled.report.issues
        );
        let ids = source
            .rules
            .iter()
            .filter(|r| {
                r.directive.eq_ignore_ascii_case("typesconfig")
                    || r.directive.eq_ignore_ascii_case("addtype")
                    || r.directive.eq_ignore_ascii_case("forcetype")
            })
            .map(|r| r.id)
            .collect::<Vec<_>>();
        assert!(
            compiled
                .report
                .rules
                .iter()
                .filter(|r| ids.contains(&r.rule))
                .all(|r| r.inactive_scopes.is_empty() && r.generated.is_empty())
        );
    }
    Ok(())
}

#[test]
fn proxy_charset_distinguishes_server_response_policy_from_bypassed_literal_directories() -> Result
{
    let s = common::Scratch::new()?;
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache(
            "AddDefaultCharset UTF-8\n<Directory /unmapped/root>\nAddDefaultCharset windows-1252\n</Directory>",
        ),
    )?;
    let compiled = migration::compile(source.clone(), contract(&source, &s).as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let row = source
        .rules
        .iter()
        .find(|r| {
            r.directive.eq_ignore_ascii_case("adddefaultcharset")
                && r.parent.is_some_and(|p| {
                    source
                        .rules
                        .iter()
                        .any(|r| r.id == p && r.directive.eq_ignore_ascii_case("directory"))
                })
        })
        .ok_or("no directory charset")?;
    let binding = compiled
        .report
        .rules
        .iter()
        .find(|r| r.rule == row.id)
        .ok_or("no binding")?;
    assert_eq!(binding.inactive_scopes, scopes(&source));
    assert!(binding.generated.is_empty());
    Ok(())
}

#[test]
fn proxy_charset_missing_or_invalid_contracts_and_other_phases_stay_blocked() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        "",
        "AddDefaultCharset UTF-8 extra",
        "AddDefaultCharset \"UTF 8\"",
        "<Location />\nAddDefaultCharset UTF-8\n</Location>",
        "<IfDefine UNKNOWN>\nAddDefaultCharset UTF-8\n</IfDefine>",
        "AddDefaultCharset UTF-8\nRedirect /old https://public.test/new",
    ] {
        let source = inspect(&s, SourceKind::Apache, &apache(extra))?;
        assert!(
            migration::compile(source.clone(), contract(&source, &s).as_bytes())
                .candidate()
                .is_none(),
            "{extra}"
        );
    }
    let source = inspect(&s, SourceKind::Apache, &apache("AddDefaultCharset UTF-8"))?;
    let profile = contract(&source, &s);
    for altered in [
        profile.replace("proxy_charset_policy='zubio_proxy_charset_v1'\n", ""),
        profile.replace("zubio_proxy_charset_v1", "unknown"),
    ] {
        assert!(
            migration::compile(source.clone(), altered.as_bytes())
                .candidate()
                .is_none()
        );
    }
    let fallback = fallback_deployment(
        &source,
        s.path(),
        scopes(&source)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'",
    )
    .replace(
        "[sites.fallback]",
        "proxy_charset_policy='zubio_proxy_charset_v1'\n[sites.fallback]",
    );
    assert!(
        migration::compile(source, fallback.as_bytes())
            .report
            .issues
            .iter()
            .any(|r| r.code == "E_SITE_SELECTION")
    );
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("AddDefaultCharset UTF-8").replace("ProxyPass / ", "ProxyPass /partial/ "),
    )?;
    assert!(
        migration::compile(
            source.clone(),
            (contract(&source, &s) + "proxy_policy='zubio_proxy_paths_v1'\n").as_bytes()
        )
        .candidate()
        .is_none()
    );
    let source = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(source.clone(), contract(&source, &s).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
