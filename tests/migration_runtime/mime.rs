use super::*;

fn source(s: &common::Scratch, table: &str, extra: &str) -> Result<Report> {
    let path = s.write("source/mime.types", table)?;
    inspect(
        s,
        SourceKind::Apache,
        &(format!("TypesConfig {path:?}\n") + &apache(extra)),
    )
}
fn contract(source: &Report, s: &common::Scratch) -> String {
    deployment(
        source,
        s.path(),
        &[(scopes(source)[0], "http://public.test")],
    ) + "proxy_mime_policy='zubio_proxy_mime_v1'\n"
}
#[test]
fn proxy_mime_requires_contract_and_preserves_table_overrides_and_provenance() -> Result {
    let s = common::Scratch::new()?;
    let path = s.write(
        "source/mime.types",
        "application/x-first txt\napplication/x-last TXT\ntext/html html\n",
    )?;
    let text = format!("TypesConfig {path:?}\nAddType text/x-global .txt\n")
        + &apache("AddType TEXT/PLAIN .TXT");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    for paths in [false, true] {
        let p = contract(&r, &s)
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        assert!(
            migration::compile(
                r.clone(),
                p.replace("proxy_mime_policy='zubio_proxy_mime_v1'\n", "")
                    .as_bytes()
            )
            .candidate()
            .is_none()
        );
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
        assert_eq!(n["proxy_mime_tables"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            n["proxy_mime_tables"][0]["types"]["txt"].as_str(),
            Some("text/plain")
        );
        assert_eq!(
            n["sites"][0]["routes"][0]["handler"]["mime_table"],
            n["proxy_mime_tables"][0]["name"]
        );
        for row in c.report.rules.iter().filter(|row| {
            r.rules.iter().any(|r| {
                r.id == row.rule
                    && matches!(
                        r.directive.to_ascii_lowercase().as_str(),
                        "typesconfig" | "addtype"
                    )
            })
        }) {
            assert_eq!(row.generated, ["sites[0].routes[0].handler.mime_table"]);
            assert!(row.inactive_scopes.is_empty());
        }
    }
    Ok(())
}
#[test]
fn proxy_mime_shares_tables_across_sites_without_multiplying_the_mapping_budget() -> Result {
    let s = common::Scratch::new()?;
    let data = (0..1024)
        .map(|i| format!("application/x-test e{i}\n"))
        .collect::<String>();
    let path = s.write("source/mime.types", &data)?;
    let mut text = format!("Listen 127.0.0.1:18080\nTypesConfig {path:?}\n");
    let names = (0..20)
        .map(|i| format!("http://site{i}.test"))
        .collect::<Vec<_>>();
    for name in &names {
        text.push_str(&format!("<VirtualHost 127.0.0.1:18080>\nServerName {}\nProxyPass / http://127.0.0.1:5880/\n</VirtualHost>\n",name.trim_start_matches("http://")));
    }
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    let selections = ids
        .iter()
        .zip(&names)
        .map(|(s, n)| (*s, n.as_str()))
        .collect::<Vec<_>>();
    let p = deployment(&r, s.path(), &selections).replace(
        "mode = 'native'",
        "mode = 'native'\nproxy_mime_policy='zubio_proxy_mime_v1'",
    );
    let c = migration::compile(r, p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let n: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
    assert_eq!(n["sites"].as_array().map(Vec::len), Some(20));
    assert_eq!(n["proxy_mime_tables"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        n["proxy_mime_tables"][0]["types"]
            .as_object()
            .map(serde_json::Map::len),
        Some(1024)
    );
    Ok(())
}
#[test]
fn proxy_mime_keeps_unknown_data_contexts_filters_and_other_phases_blocked() -> Result {
    let s = common::Scratch::new()?;
    for table in [
        "text/plain; charset=utf8 txt\n",
        "text/* txt\n",
        "text/plain bad/ext\n",
        "text/plain txt #inline\n",
        "text/plain 'txt'\n",
    ] {
        let r = source(&s, table, "")?;
        assert!(
            migration::compile(r.clone(), contract(&r, &s).as_bytes())
                .candidate()
                .is_none(),
            "{table}"
        );
    }
    for extra in [
        "AddType text/plain ../txt",
        "AddType text/plain txt extra.bad",
        "ForceType text/plain",
        "AddOutputFilter INCLUDES html",
        "RemoveType txt",
        "AddEncoding gzip gz",
        "AddCharset UTF-8 txt",
        "<Location />\nAddType text/plain txt\n</Location>",
        "<IfDefine UNKNOWN>\nAddType text/plain txt\n</IfDefine>",
        "Redirect /old https://public.test/new",
    ] {
        let r = source(&s, "text/plain txt\n", extra)?;
        assert!(
            migration::compile(r.clone(), contract(&r, &s).as_bytes())
                .candidate()
                .is_none(),
            "{extra}"
        );
    }
    let r = source(&s, "text/plain txt\n", "")?;
    let p = contract(&r, &s);
    assert!(
        migration::compile(
            r.clone(),
            p.replace("zubio_proxy_mime_v1", "unknown").as_bytes()
        )
        .candidate()
        .is_none()
    );
    let p = fallback_deployment(
        &r,
        s.path(),
        scopes(&r)[0],
        "transport='tcp'\naddress='127.0.0.1:18081'",
    )
    .replace(
        "[sites.fallback]",
        "proxy_mime_policy='zubio_proxy_mime_v1'\n[sites.fallback]",
    );
    assert!(
        migration::compile(r, p.as_bytes())
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_SITE_SELECTION")
    );
    let r = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        migration::compile(r.clone(), contract(&r, &s).as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}
