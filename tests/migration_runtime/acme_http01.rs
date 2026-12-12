use super::*;

pub(super) const PREFIX: &str = "/.well-known/acme-challenge/";
pub(super) fn source(extra: &str) -> String {
    apache(&format!(
        "Redirect permanent / https://public.test/\n{extra}"
    ))
    .replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n", "")
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    let scope = scopes(r)[0];
    format!(
        "acme_http01={{policy='zubio_acme_http01_v1',root={:?},scopes=[{scope}]}}\n",
        s.path().join("acme-http01")
    ) + &deployment(r, s.path(), &[(scope, "http://public.test")])
}

#[test]
fn acme_http01_is_explicit_and_preserves_existing_rule_provenance_and_redirect_indexes() -> Result {
    let s = common::Scratch::new()?;
    fs::create_dir(s.path().join("acme-http01"))?;
    let r = inspect(&s, SourceKind::Apache, &source(""))?;
    let old = migration::compile(
        r.clone(),
        deployment(&r, s.path(), &[(scopes(&r)[0], "http://public.test")]).as_bytes(),
    );
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        old.report.candidate_ready && c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues,
        c.report.native_diagnostics
    );
    assert_eq!(
        serde_json::to_value(&old.report.rules)?,
        serde_json::to_value(&c.report.rules)?
    );
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    let a: serde_json::Value = crate::parse_candidate(old.candidate().ok_or("old")?)?;
    let b: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(a["sites"][0]["routes"][0], b["sites"][0]["routes"][0]);
    assert_eq!(b["sites"][0]["well_known"][0].as_str(), Some(PREFIX));
    assert_eq!(b["sites"][0]["routes"][1]["prefix"].as_str(), Some(PREFIX));
    assert_eq!(
        b["sites"][0]["routes"][1]["handler"]["kind"].as_str(),
        Some("static")
    );
    assert!(
        c.report
            .policy_differences
            .iter()
            .any(|s| s.contains("does not issue certificates"))
    );
    Ok(())
}

#[test]
fn acme_http01_rejects_unknown_contracts_broad_roots_wrong_scopes_and_application_routes() -> Result
{
    let s = common::Scratch::new()?;
    fs::create_dir(s.path().join("acme-http01"))?;
    let r = inspect(&s, SourceKind::Apache, &source(""))?;
    let p = profile(&r, &s);
    let scope = scopes(&r)[0];
    for p in [
        p.replace("zubio_acme_http01_v1", "unknown"),
        p.replace("acme-http01\"", "public\""),
        p.replace(
            &format!("root={:?}", s.path().join("acme-http01")),
            "root='acme-http01'",
        ),
        p.replace(&format!("scopes=[{scope}]"), "scopes=[]"),
        p.replace(
            &format!("scopes=[{scope}]"),
            &format!("scopes=[{scope},{scope}]"),
        ),
        p.replace(&format!("scopes=[{scope}]"), "scopes=[999999]"),
        p.replace("http://public.test", "https://public.test"),
    ] {
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
    }
    for extra in [
        "Redirect /other https://public.test/other\n",
        "LuaHookTranslateName /unopened/code.lua handler\n",
    ] {
        let r = inspect(&s, SourceKind::Apache, &source(extra))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    let root = s.path().join("public");
    fs::create_dir(&root)?;
    let mime = s.write("source/types", "text/html html\n")?;
    let r = inspect(
        &s,
        SourceKind::Apache,
        &static_source(SourceKind::Apache, &root, &mime, ""),
    )?;
    let plain = file_deployment(&r, s.path(), &root);
    let overlay = profile(&r, &s).lines().next().ok_or("overlay")?.to_owned() + "\n";
    assert!(
        !migration::compile(r, (overlay + &plain).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn acme_http01_missing_directory_fails_service_preflight_without_waiving_source_gates() -> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &source(""))?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        !c.report.candidate_ready
            && c.report
                .native_diagnostics
                .iter()
                .any(|e| e.code == "E_RESOURCE")
    );
    fs::create_dir(s.path().join("acme-http01"))?;
    let text = source("UnqualifiedApplicationHook On\n");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(
        !c.report.candidate_ready && c.report.issues.iter().any(|e| e.code == "E_UNMAPPED_RULE")
    );
    Ok(())
}

#[test]
fn acme_http01_overlay_is_bound_only_to_its_selected_plaintext_site() -> Result {
    let s = common::Scratch::new()?;
    fs::create_dir(s.path().join("acme-http01"))?;
    let text = source("")
        + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nRedirect permanent / https://other.test/\n</VirtualHost>\n";
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    let p = profile(&r, &s).lines().next().ok_or("overlay")?.to_owned()
        + "\n"
        + &deployment(
            &r,
            s.path(),
            &[
                (ids[0], "http://public.test"),
                (ids[1], "http://other.test"),
            ],
        );
    let c = migration::compile(r, p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(v["sites"][0]["routes"].as_array().ok_or("routes")?.len(), 2);
    assert_eq!(v["sites"][1]["routes"].as_array().ok_or("routes")?.len(), 1);
    assert!(v["sites"][1].get("well_known").is_none());
    Ok(())
}
