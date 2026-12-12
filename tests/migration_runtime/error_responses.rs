use super::*;

pub(super) const DOCS: &str =
    "ErrorDocument 403 /errors/forbidden.html\nErrorDocument 404 /errors/not-found.html\n";
fn text(extra: &str) -> String {
    apache(extra).replace(
        "ProxyPass / http://127.0.0.1:5880/ disablereuse=on",
        "Redirect permanent / https://public.test/live/",
    )
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "redirect_phase_policy='zubio_early_redirect_v1'\nerror_response_policy='zubio_redirect_errors_v1'\n"
}

#[test]
fn native_error_replacement_requires_explicit_policy_and_records_active_site_provenance() -> Result
{
    let s = common::Scratch::new()?;
    for global in [false, true] {
        let input = if global {
            DOCS.to_owned() + &text("")
        } else {
            text(DOCS)
        };
        let r = inspect(
            &s,
            SourceKind::Apache,
            &(input + "<VirtualHost 127.0.0.1:18080>\nServerName other.test\n</VirtualHost>\n"),
        )?;
        let scope = scopes(&r)[0];
        let other = scopes(&r)[1];
        let sha = r.source_sha256.clone();
        let p = profile(&r, &s);
        let absent = migration::compile(
            r.clone(),
            p.replace("error_response_policy='zubio_redirect_errors_v1'\n", "")
                .as_bytes(),
        );
        assert!(!absent.report.candidate_ready);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(c.report.source.source_sha256, sha);
        let rows: Vec<_> = c
            .report
            .rules
            .iter()
            .filter(|row| c.report.source.rules[row.rule - 1].directive == "ErrorDocument")
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.mapped_scopes, [scope]);
            assert!(!row.mapped_scopes.contains(&other));
            assert!(row.inactive_scopes.is_empty() && row.retained_scopes.is_empty());
            assert_eq!(row.generated, ["sites[0]"]);
        }
        let native = c.candidate().ok_or("candidate")?;
        assert!(
            !native.contains("errors/")
                && !native.contains("ErrorDocument")
                && !native.contains("error_response_policy")
        );
        assert!(
            c.report
                .policy_differences
                .iter()
                .any(|d| d.contains("error status/body/Location can differ"))
        );
    }
    Ok(())
}

#[test]
fn native_error_replacement_preserves_inherited_occurrences_and_composes_with_shadow_proof()
-> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &(DOCS.to_owned() + &text(DOCS)))?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|row| !row.mapped_scopes.is_empty())
            .count(),
        4
    );
    let input = text(
        &(crate::shadowed_redirect_migration::MATCH.to_owned()
            + DOCS
            + crate::early_redirect_migration::late()),
    );
    let r = inspect(&s, SourceKind::Apache, &input)?;
    let p = profile(&r, &s) + "redirect_shadow_policy='zubio_shadowed_redirect_v1'\n";
    let c = migration::compile(r, p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|row| row.inactive_reason == Some(crate::shadowed_redirect_migration::REASON))
            .count(),
        1
    );
    assert_eq!(
        c.report
            .rules
            .iter()
            .filter(|row| !row.mapped_scopes.is_empty())
            .count(),
        2
    );
    Ok(())
}

#[test]
fn native_error_replacement_rejects_other_statuses_targets_contexts_and_duplicates() -> Result {
    let s = common::Scratch::new()?;
    for docs in [
        "ErrorDocument 401 /errors/auth.html",
        "ErrorDocument 500 /errors/server.html",
        "ErrorDocument 503 unavailable",
        "ErrorDocument 404 default",
        "ErrorDocument 404 https://public.test/error",
        "ErrorDocument 404 relative.html",
        "ErrorDocument 404 /errors/page?x=1",
        "ErrorDocument 404 /errors/page#part",
        "ErrorDocument 404 /errors/%70age",
        "ErrorDocument 404 /errors/../page",
        "<Location />\nErrorDocument 404 /errors/page\n</Location>",
        "ErrorDocument 404 /one\nErrorDocument 404 /two",
    ] {
        let r = inspect(&s, SourceKind::Apache, &text(docs))?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{docs}");
        assert!(
            c.report
                .rules
                .iter()
                .filter(|row| r.rules[row.rule - 1].directive == "ErrorDocument")
                .all(|row| row.mapped_scopes.is_empty())
        );
    }
    let r = inspect(
        &s,
        SourceKind::Apache,
        &text(&format!("ErrorDocument 404 /{}", "a".repeat(1024))),
    )?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn native_error_replacement_keeps_other_handler_authorization_and_contract_gates() -> Result {
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &text(DOCS))?;
    let p = profile(&r, &s);
    for bad in [
        p.replace("zubio_redirect_errors_v1", "zubio_redirect_errors_v2"),
        p.replace("redirect_phase_policy='zubio_early_redirect_v1'\n", ""),
        p.replace("redirect_policy = 'zubio_redirect_v1'\n", ""),
        p.clone() + "[sites.files]\nroot='/unopened'\nrepresentation_policy='zubio_static_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), bad.as_bytes())
                .report
                .candidate_ready
        );
    }
    for input in [
        text(DOCS).replace("permanent / ", "permanent /partial/ "),
        apache(DOCS),
        text(&(DOCS.to_owned() + "ProxyPass /api/ http://127.0.0.1:9/")),
        text(&(DOCS.to_owned() + "RewriteEngine On\nRewriteRule ^ /index.php [L]")),
        text(
            &(DOCS.to_owned()
                + "<Location /internal>\nRequire local\nSetHandler custom\n</Location>"),
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &input)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    let r = inspect(&s, SourceKind::Apache, &text(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    let r = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}
