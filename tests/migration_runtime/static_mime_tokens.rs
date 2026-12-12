use super::*;
pub(super) const TYPES: &str =
    "text/html html\ntext/plain txt\nimage/g3fax G³\nimage/x-unicode Ä\nimage/x-compound 1905.1\n";
pub(super) fn source(s: &common::Scratch, types: &str) -> Result<String> {
    s.write("public/index.html", "ordinary HTML")?;
    let mime = s.write("source/mime.types", types)?;
    Ok(static_source(
        SourceKind::Apache,
        &s.path().join("public"),
        &mime,
        "",
    ))
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    file_deployment(r, s.path(), &s.path().join("public"))
        + "mime_extension_policy='zubio_literal_mime_extensions_v1'\n"
}
#[test]
fn literal_static_mime_tokens_require_explicit_policy_and_preserve_captured_keys() -> Result {
    let s = common::Scratch::new()?;
    let text = source(&s, TYPES)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let types = &v["sites"][0]["routes"][0]["handler"]["mime_types"];
    assert_eq!(types["g³"].as_str(), Some("image/g3fax"));
    assert_eq!(types["Ä"].as_str(), Some("image/x-unicode"));
    assert_eq!(types["1905.1"].as_str(), Some("image/x-compound"));
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for p in [
        p.replace(
            "mime_extension_policy='zubio_literal_mime_extensions_v1'\n",
            "",
        ),
        p.replace("zubio_literal_mime_extensions_v1", "unknown"),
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
fn literal_static_mime_tokens_reject_path_syntax_and_keep_addtype_contexts_gated() -> Result {
    let s = common::Scratch::new()?;
    for ext in [
        "../env",
        "a/b",
        r"a\b",
        "a%2e",
        "a?b",
        "a#b",
        "a:b",
        &"x".repeat(33),
    ] {
        let text = source(&s, &format!("text/plain {ext}\n"))?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{ext}"
        );
    }
    let text =
        source(&s, TYPES)?.replace("</VirtualHost>", "AddType image/g3fax g³\n</VirtualHost>");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}
#[test]
fn literal_static_mime_tokens_never_reclassify_source_execution_as_plain_content_metadata() -> Result
{
    let s = common::Scratch::new()?;
    for media in [
        "application/x-httpd-php",
        "application/x-type-map",
        "text/x-server-parsed-html",
        "text/x-server-parsed-html3",
        "httpd/send-as-is",
        "httpd/unix-directory",
        "application/x-type-map; charset=utf-8",
    ] {
        let text = source(&s, &format!("{media} special\n"))?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{media}"
        );
    }
    Ok(())
}
