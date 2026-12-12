use super::*;

#[test]
fn encoded_slash_conversion_is_explicit_source_bound_and_keeps_active_provenance() -> Result {
    let s = common::Scratch::new()?;
    for paths in [false, true] {
        let src = inspect(
            &s,
            SourceKind::Apache,
            &("AllowEncodedSlashes Off\n".to_owned() + &apache("AllowEncodedSlashes NoDecode")),
        )?;
        let base = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")]);
        assert!(
            migration::compile(src.clone(), base.as_bytes())
                .candidate()
                .is_none()
        );
        let p = base
            + "encoded_slash_policy='zubio_encoded_slashes_v1'\n"
            + if paths {
                "proxy_policy='zubio_proxy_paths_v1'\n"
            } else {
                ""
            };
        let c = migration::compile(src.clone(), p.as_bytes());
        assert!(c.report.compatible, "{:?}", c.report.issues);
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert_eq!(
            v["sites"][0]["preserve_encoded_slashes"].as_bool(),
            Some(true)
        );
        for row in c.report.rules.iter().filter(|r| {
            src.rules[r.rule - 1]
                .directive
                .eq_ignore_ascii_case("AllowEncodedSlashes")
        }) {
            assert_eq!(row.mapped_scopes, [scopes(&src)[0]]);
            assert_eq!(row.generated, ["sites[0].preserve_encoded_slashes"]);
            assert!(row.inactive_scopes.is_empty());
        }
    }
    Ok(())
}

#[test]
fn encoded_slash_conversion_rejects_decode_mode_scoped_ambiguous_and_changed_routes() -> Result {
    let s = common::Scratch::new()?;
    for text in [
        apache(""),
        apache("AllowEncodedSlashes On"),
        apache("AllowEncodedSlashes Off"),
        apache("AllowEncodedSlashes NoDecode\nAllowEncodedSlashes Off"),
        apache("<Location /admin>\nAllowEncodedSlashes NoDecode\n</Location>"),
        apache("AllowEncodedSlashes NoDecode")
            .replace("http://127.0.0.1:5880/", "http://127.0.0.1:5880/changed/"),
        apache("AllowEncodedSlashes NoDecode\nRedirect /else https://public.test/new/"),
    ] {
        let src = inspect(&s, SourceKind::Apache, &text)?;
        let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
            + "encoded_slash_policy='zubio_encoded_slashes_v1'\nproxy_policy='zubio_proxy_paths_v1'\n";
        let c = migration::compile(src, p.as_bytes());
        assert!(c.candidate().is_none());
        assert!(
            c.report
                .issues
                .iter()
                .any(|i| i.code == "E_ENCODED_SLASH_SCOPE"),
            "{:?}",
            c.report.issues
        );
    }
    let src = inspect(
        &s,
        SourceKind::Apache,
        &apache("AllowEncodedSlashes NoDecode"),
    )?;
    let p = deployment(&src, s.path(), &[(scopes(&src)[0], "http://public.test")])
        + "encoded_slash_policy='unknown'\n";
    let c = migration::compile(src, p.as_bytes());
    assert!(
        c.report
            .issues
            .iter()
            .any(|i| i.code == "E_ENCODED_SLASH_CONTRACT")
    );
    Ok(())
}
