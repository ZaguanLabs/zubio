use super::*;

#[test]
fn uniform_site_charset_maps_static_directory_and_global_defaults_to_one_native_policy() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/index.html", "café")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    for (source_label, native_label) in [
        ("UTF-8", Some("UTF-8")),
        ("On", Some("iso-8859-1")),
        ("Off", None),
    ] {
        let text = format!("AddDefaultCharset {source_label}\n")
            + &static_source(SourceKind::Apache, &root, &mime, "").replace(
                "AddDefaultCharset Off",
                &format!("AddDefaultCharset {source_label}"),
            );
        let src = inspect(&s, SourceKind::Apache, &text)?;
        let profile = file_deployment(&src, s.path(), &root).replace(
            "[sites.files]",
            "site_charset_policy='zubio_uniform_charset_v1'\n[sites.files]",
        );
        let c = migration::compile(src.clone(), profile.as_bytes());
        assert!(c.report.compatible, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(
            v["sites"][0]
                .get("default_charset")
                .and_then(serde_json::Value::as_str),
            native_label
        );
        for row in c.report.rules.iter().filter(|r| {
            src.rules[r.rule - 1]
                .directive
                .eq_ignore_ascii_case("AddDefaultCharset")
        }) {
            assert_eq!(row.mapped_scopes, [scopes(&src)[0]]);
            assert!(row.inactive_scopes.is_empty());
            assert_eq!(
                row.generated,
                [if native_label.is_some() {
                    "sites[0].default_charset"
                } else {
                    "sites[0]"
                }]
            );
        }
    }
    Ok(())
}

#[test]
fn uniform_site_charset_preserves_vhost_replacement_and_blocks_nonuniform_or_unknown_scopes()
-> Result {
    let s = common::Scratch::new()?;
    let text = "AddDefaultCharset Off\n".to_owned() + &apache("AddDefaultCharset UTF-8");
    let src = inspect(&s, SourceKind::Apache, &text)?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
        + "site_charset_policy='zubio_uniform_charset_v1'\n";
    assert!(migration::compile(src, p.as_bytes()).report.compatible);
    for extra in [
        "<Location /different>\nAddDefaultCharset UTF-8\n</Location>",
        "AddDefaultCharset UTF-8\nAddDefaultCharset Off",
        "<IfModule unknown_module>\nAddDefaultCharset UTF-8\n</IfModule>",
        "<DirectoryMatch ^/fixture>\nAddDefaultCharset UTF-8\n</DirectoryMatch>",
    ] {
        let text = "AddDefaultCharset UTF-8\n".to_owned() + &apache(extra);
        let src = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
            + "site_charset_policy='zubio_uniform_charset_v1'\n";
        assert!(migration::compile(src, p.as_bytes()).candidate().is_none());
    }
    let root = s.path().join("public");
    s.write("public/index.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let src = inspect(
        &s,
        SourceKind::Apache,
        &("AddDefaultCharset UTF-8\n".to_owned()
            + &static_source(SourceKind::Apache, &root, &mime, "")),
    )?;
    let p = file_deployment(&src, s.path(), &root).replace(
        "[sites.files]",
        "site_charset_policy='zubio_uniform_charset_v1'\n[sites.files]",
    );
    let c = migration::compile(src, p.as_bytes());
    assert!(c.candidate().is_none());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_SITE_CHARSET_SCOPE")
    );
    let src = inspect(
        &s,
        SourceKind::Apache,
        &("AddDefaultCharset UTF-8\n".to_owned() + &apache("")),
    )?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
        + "site_charset_policy='zubio_uniform_charset_v1'\n";
    for bad in [
        p.replace("zubio_uniform_charset_v1", "unknown"),
        p.clone() + "proxy_charset_policy='zubio_proxy_charset_v1'\n",
    ] {
        let c = migration::compile(src.clone(), bad.as_bytes());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_SITE_CHARSET_CONTRACT")
        );
    }
    Ok(())
}
