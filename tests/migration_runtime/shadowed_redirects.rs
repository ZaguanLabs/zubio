use super::*;

pub(super) const ROOT: &str = "Redirect permanent / https://public.test/live/\n";
pub(super) const MATCH: &str = "RedirectMatch permanent ^/(.*)$ https://archive.test/capture/$1\n";
pub(super) const REASON: &str = "qualified_apache_root_redirect_shadows_later_capture_redirect";
fn text(body: &str) -> String {
    apache("").replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on", body)
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")])
        + "redirect_phase_policy='zubio_early_redirect_v1'\nredirect_shadow_policy='zubio_shadowed_redirect_v1'\n"
}

#[test]
fn shadowed_capture_is_explicit_scoped_inactivity_without_native_regex_or_target() -> Result {
    let s = common::Scratch::new()?;
    for global in [false, true] {
        let input = if global {
            ROOT.to_owned() + MATCH + &text("")
        } else {
            text(&(ROOT.to_owned() + MATCH))
        };
        let input =
            input + "<VirtualHost 127.0.0.1:18080>\nServerName unselected.test\n</VirtualHost>\n";
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let scope = scopes(&r)[0];
        let other = scopes(&r)[1];
        let sha = r.source_sha256.clone();
        let p = profile(&r, &s);
        let old = migration::compile(
            r.clone(),
            p.replace("redirect_shadow_policy='zubio_shadowed_redirect_v1'\n", "")
                .as_bytes(),
        );
        assert!(!old.report.candidate_ready);
        let c = migration::compile(r, p.as_bytes());
        assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        assert_eq!(c.report.source.source_sha256, sha);
        let row = c
            .report
            .rules
            .iter()
            .find(|r| r.inactive_reason == Some(REASON))
            .ok_or("shadow provenance")?;
        assert_eq!(row.inactive_scopes, [scope]);
        assert!(!row.inactive_scopes.contains(&other));
        assert!(
            row.generated.is_empty()
                && row.mapped_scopes.is_empty()
                && row.retained_scopes.is_empty()
        );
        let native = c.candidate().ok_or("candidate")?;
        assert!(
            !native.contains("archive.test")
                && !native.contains("$1")
                && !native.contains("^/(.*)$")
        );
        let v: serde_json::Value = crate::parse_candidate(native)?;
        assert_eq!(v["sites"][0]["routes"].as_array().ok_or("routes")?.len(), 1);
        assert_eq!(
            v["sites"][0]["routes"][0]["handler"]["location"].as_str(),
            Some("https://public.test/live/")
        );
    }
    Ok(())
}

#[test]
fn shadow_proof_uses_vhost_before_global_then_occurrence_order_including_includes() -> Result {
    let s = common::Scratch::new()?;
    for (input, ready) in [
        (text(&(ROOT.to_owned() + MATCH)), true),
        (text(&(MATCH.to_owned() + ROOT)), false),
        (ROOT.to_owned() + MATCH + &text(""), true),
        (MATCH.to_owned() + ROOT + &text(""), false),
        (MATCH.to_owned() + &text(ROOT), true),
        (ROOT.to_owned() + &text(MATCH), false),
        (text(ROOT) + MATCH, true),
        (text(MATCH) + ROOT, false),
    ] {
        let r = inspect(&s, SourceKind::Apache, &input)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert_eq!(c.report.candidate_ready, ready, "{:?}", c.report.issues);
    }
    let included = s.write("source/root-fragment.conf", ROOT)?;
    for (body, ready) in [
        (format!("Include {included:?}\n{MATCH}"), true),
        (format!("{MATCH}Include {included:?}\n"), false),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text(&body))?;
        assert_eq!(r.files.len(), 2);
        assert_eq!(
            migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            ready
        );
    }
    Ok(())
}

#[test]
fn shadow_proof_rejects_unknown_patterns_targets_contexts_competition_and_policy() -> Result {
    let s = common::Scratch::new()?;
    for extra in [
        MATCH.replace("^/(.*)$", "^/(.+)$"),
        MATCH.replace("^/(.*)$", ".*"),
        MATCH.replace("$1", "$2"),
        MATCH.replace("$1", "${ORIGIN}"),
        MATCH.replace("$1", "$1/suffix"),
        MATCH.replace("capture/$1", "capture$1"),
        MATCH.replace("capture/$1", "capture/?x=$1"),
        MATCH.replace("https://archive.test/capture/$1", "/relative/$1"),
        MATCH.replace("permanent", "302"),
        format!("<Location />\n{MATCH}</Location>\n"),
        format!("{MATCH}Redirect /other https://public.test/other/\n"),
        format!("{MATCH}RewriteEngine On\nRewriteRule ^ /index.php [L]\n"),
        format!("{MATCH}ProxyPass /api/ http://127.0.0.1:9/\n"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text(&(ROOT.to_owned() + &extra)))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    let r = inspect(&s, SourceKind::Apache, &text(&(ROOT.to_owned() + MATCH)))?;
    let p = profile(&r, &s);
    for bad in [
        p.replace("zubio_shadowed_redirect_v1", "zubio_shadowed_redirect_v2"),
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
    for body in [
        ROOT.to_owned(),
        MATCH.to_owned(),
        ROOT.replace("permanent / ", "permanent /partial/ ") + MATCH,
    ] {
        let r = inspect(&s, SourceKind::Apache, &text(&body))?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    let r = inspect(&s, SourceKind::Nginx, &nginx(""))?;
    assert!(
        !migration::compile(r.clone(), profile(&r, &s).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}

#[test]
fn shadow_rule_budget_is_bounded_and_unknown_late_policy_keeps_its_gate() -> Result {
    let s = common::Scratch::new()?;
    for (count, ready) in [(1, true), (32, true), (33, false)] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &text(&(ROOT.to_owned() + &MATCH.repeat(count))),
        )?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert_eq!(c.report.candidate_ready, ready);
        if ready {
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reason == Some(REASON))
                    .count(),
                count
            );
        }
    }
    for unknown in [
        "Header always set X-Consumer %{HTTP_AUTHORIZATION}e",
        "<Directory /unopened>\nCustomPolicy On\n</Directory>",
        "<Location /internal>\nRequire local\nSetHandler custom\n</Location>",
        "SetOutputFilter INCLUDES",
    ] {
        let r = inspect(
            &s,
            SourceKind::Apache,
            &text(&(ROOT.to_owned() + MATCH + crate::early_redirect_migration::late() + unknown)),
        )?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}
