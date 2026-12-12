use super::*;

fn fixture(wildcard_first: bool) -> String {
    let literal = "<VirtualHost 127.0.0.1:18080>\nServerName app.example.test\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>\n";
    let wildcard = "<VirtualHost 127.0.0.1:18080>\nServerName example.test\nServerAlias *.example.test\nProxyPass / http://127.0.0.1:5881/ disablereuse=on\n</VirtualHost>\n";
    format!(
        "Listen 127.0.0.1:18080\nProxyRequests Off\nProxyPreserveHost Off\n{}{}",
        if wildcard_first { wildcard } else { literal },
        if wildcard_first { literal } else { wildcard }
    )
}

fn contract(report: &Report, scratch: &common::Scratch, selections: &[(usize, &str)]) -> String {
    deployment(report, scratch.path(), selections).replace(
        "mode = 'native'\n",
        "mode = 'native'\nname_policy='zubio_ordered_names_v1'\n",
    )
}

#[test]
fn ordered_name_contract_preserves_source_order_even_when_selections_are_reversed() -> Result {
    let scratch = common::Scratch::new()?;
    for wildcard_first in [false, true] {
        let report = inspect(&scratch, SourceKind::Apache, &fixture(wildcard_first))?;
        let scopes = scopes(&report);
        let origins = if wildcard_first {
            ["http://example.test", "http://app.example.test"]
        } else {
            ["http://app.example.test", "http://example.test"]
        };
        let selections = [(scopes[1], origins[1]), (scopes[0], origins[0])];
        let profile = contract(&report, &scratch, &selections);
        let compiled = migration::compile(report.clone(), profile.as_bytes());
        assert!(
            compiled.report.candidate_ready && compiled.report.compatible,
            "{compiled:?}"
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
        assert_eq!(
            native["sites"][0]["public_origin"].as_str(),
            Some(origins[0])
        );
        assert_eq!(
            native["sites"][1]["public_origin"].as_str(),
            Some(origins[1])
        );
        let index = usize::from(!wildcard_first);
        assert_eq!(
            native["sites"][index]["names"][1].as_str(),
            Some("*.example.test")
        );
        let legacy = profile.replace("name_policy='zubio_ordered_names_v1'\n", "");
        assert!(
            migration::compile(report.clone(), legacy.as_bytes())
                .candidate()
                .is_none()
        );
        let missing = profile.replacen("name_policy='zubio_ordered_names_v1'\n", "", 1);
        assert!(
            migration::compile(report, missing.as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn ordered_name_contract_cannot_steal_unselected_or_ambiguous_namespaces() -> Result {
    let scratch = common::Scratch::new()?;
    for wildcard_first in [false, true] {
        let report = inspect(&scratch, SourceKind::Apache, &fixture(wildcard_first))?;
        let scopes = scopes(&report);
        let origins = if wildcard_first {
            ["http://example.test", "http://app.example.test"]
        } else {
            ["http://app.example.test", "http://example.test"]
        };
        for index in [0, 1] {
            let profile = contract(&report, &scratch, &[(scopes[index], origins[index])]);
            let compiled = migration::compile(report.clone(), profile.as_bytes());
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_HOST_SELECTION" && i.scope == Some(scopes[index]))
            );
        }
    }
    for (owner, extra) in [
        ("app.example.test", "ServerAlias *.example.test"),
        ("example.test", "ServerAlias app.example.test"),
    ] {
        let text = fixture(false).replace(
            &format!("ServerName {owner}\n"),
            &format!("ServerName {owner}\n{extra}\n"),
        );
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let ids = scopes(&report);
        let profile = contract(
            &report,
            &scratch,
            &[
                (ids[0], "http://app.example.test"),
                (ids[1], "http://example.test"),
            ],
        );
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.candidate().is_none());
    }
    for wildcard_first in [false, true] {
        let text = fixture(wildcard_first).replace("5881/ disablereuse=on", "5881/ timeout=0");
        let report = inspect(&scratch, SourceKind::Apache, &text)?;
        let ids = scopes(&report);
        let origins = if wildcard_first {
            ["http://example.test", "http://app.example.test"]
        } else {
            ["http://app.example.test", "http://example.test"]
        };
        let profile = contract(
            &report,
            &scratch,
            &[(ids[0], origins[0]), (ids[1], origins[1])],
        );
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_NAME_COHORT")
        );
    }
    Ok(())
}

#[test]
fn ordered_name_policy_rejects_other_patterns_unresolved_names_and_unknown_contracts() -> Result {
    let scratch = common::Scratch::new()?;
    for replacement in [
        "*",
        "*.test",
        "api.*.test",
        "*.example.test.",
        "${UNRESOLVED}",
    ] {
        let report = inspect(
            &scratch,
            SourceKind::Apache,
            &fixture(false).replace("*.example.test", replacement),
        )?;
        let ids = scopes(&report);
        let profile = contract(
            &report,
            &scratch,
            &[
                (ids[0], "http://app.example.test"),
                (ids[1], "http://example.test"),
            ],
        );
        assert!(
            migration::compile(report, profile.as_bytes())
                .candidate()
                .is_none(),
            "unsupported source pattern {replacement} emitted a candidate"
        );
    }
    let report = inspect(&scratch, SourceKind::Apache, &fixture(false))?;
    let ids = scopes(&report);
    let profile = contract(
        &report,
        &scratch,
        &[
            (ids[0], "http://app.example.test"),
            (ids[1], "http://example.test"),
        ],
    );
    let compiled = migration::compile(
        report,
        profile
            .replace("zubio_ordered_names_v1", "unknown")
            .as_bytes(),
    );
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_NAME_CONTRACT")
    );
    Ok(())
}
