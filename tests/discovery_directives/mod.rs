use super::*;
use serde_json::{Value, json};

fn load(symbol: &str, path: &str) -> Value {
    json!({"symbol":symbol,"load_path":path,"module_sha256":"d".repeat(64)})
}

fn fact(name: &str, present: bool, loads: Vec<Value>) -> Value {
    json!({"name":name,"present":present,"module_loads":loads,
        "server_sha256":"b".repeat(64),"observation_sha256":"e".repeat(64),
        "module_inventory_sha256":"f".repeat(64)})
}

fn evidence(source: &discovery::Report, facts: Vec<Value>) -> Value {
    json!({"schema_version":4,"source_sha256":source.source_sha256,
        "server_sha256":"b".repeat(64),"observation_sha256":"c".repeat(64),
        "loaded_modules":["core_module","fixture_module","other_module"],
        "module_aliases":[],"absent_modules":[],"directive_checks":facts})
}

#[test]
fn directive_observations_respect_load_order_includes_negation_and_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf", "<IfDirective FixtureDirective>\nInclude never-before.conf\n</IfDirective>\nLoadModule fixture_module fixture.so\n<IfDirective FixtureDirective>\nInclude child.conf\n<IfDirective !MissingDirective>\nRequire valid-user\n</IfDirective>\n</IfDirective>\n<IfDirective !FixtureDirective>\nInclude never-after.conf\n</IfDirective>\n<IfDefine UNKNOWN>\n<IfDirective FixtureDirective>\nInclude unresolved.conf\n</IfDirective>\n</IfDefine>\n<IfDirective UnknownDirective>\nInclude unknown.conf\n</IfDirective>\n")?;
    s.write("child.conf", "Header set X-Fixture private-value\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let facts = evidence(
        &base,
        vec![
            fact("FixtureDirective", false, vec![]),
            fact(
                "FixtureDirective",
                true,
                vec![load("fixture_module", "fixture.so")],
            ),
            fact(
                "MissingDirective",
                false,
                vec![load("fixture_module", "fixture.so")],
            ),
        ],
    );
    let report = discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&facts)?)?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.files.len(), 2);
    let resolution = report
        .module_resolution
        .as_ref()
        .ok_or("missing resolution")?;
    assert_eq!(resolution.observed_directive_count, Some(3));
    assert_eq!(
        resolution
            .conditions
            .iter()
            .map(|c| (c.result, c.directive))
            .collect::<Vec<_>>(),
        [
            (false, Some(1)),
            (true, Some(2)),
            (true, Some(3)),
            (false, Some(2))
        ]
    );
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "Require" && r.code == "R_BEHAVIOR")
    );
    let redacted = format!("{:?}{}", report, serde_json::to_string(&report)?);
    for secret in [
        "FixtureDirective",
        "MissingDirective",
        "fixture.so",
        "private-value",
    ] {
        assert!(!redacted.contains(secret));
    }
    for field in ["module_inventory_sha256", "observation_sha256"] {
        let mut changed = facts.clone();
        changed["directive_checks"][0][field] = "a".repeat(64).into();
        assert_ne!(
            report.source_sha256,
            discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&changed)?)?
                .source_sha256
        );
    }
    Ok(())
}

#[test]
fn mismatched_or_uncertain_load_prefix_never_resolves_a_directive()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    for prefix in [
        "",
        "LoadModule fixture_module different.so\n",
        "LoadModule fixture_module fixture.so\nLoadModule other_module other.so\n",
        "LoadModule fixture_module fixture.so\nLoadModule fixture_module fixture.so\n",
        "LoadModule fixture_module fixture.so\n<IfDefine UNKNOWN>\nLoadModule other_module other.so\n</IfDefine>\n",
        "LoadModule fixture_module fixture.so\nLoadFile library.so\n",
        "LoadModule fixture_module fixture.so\nUse UnknownMacro\n",
        "LoadModule fixture_module fixture.so\n<IfDefine UNKNOWN>\nInclude unread.conf\n</IfDefine>\n",
        "LoadModule fixture_module fixture.so\nInclude ${UNREAD}\n",
        "LoadModule fixture_module fixture.so\nLoadModule ${SYMBOL} module.so\n",
        "<Directory /private>\nLoadModule fixture_module fixture.so\n</Directory>\n",
        "LoadModule other_module other.so\nLoadModule fixture_module fixture.so\n",
    ] {
        s.write(
            "input.conf",
            &format!(
                "{prefix}<IfDirective FixtureDirective>\nInclude never.conf\n</IfDirective>\n"
            ),
        )?;
        let opts = options(&s, "input.conf", SourceKind::Apache);
        let base = discovery::inspect(opts.clone())?;
        let observed = evidence(
            &base,
            vec![fact(
                "FixtureDirective",
                true,
                vec![load("fixture_module", "fixture.so")],
            )],
        );
        let report = discovery::inspect_with_modules(opts, &serde_json::to_vec(&observed)?)?;
        assert!(report.diagnostics.is_empty());
        assert_eq!(report.files.len(), 1);
        assert!(
            report
                .module_resolution
                .ok_or("missing resolution")?
                .conditions
                .is_empty(),
            "prefix was resolved: {prefix}"
        );
    }
    // Both prefixes have the same set but a different order.
    s.write("input.conf", "LoadModule other_module other.so\nLoadModule fixture_module fixture.so\n<IfDirective FixtureDirective>\nInclude never.conf\n</IfDirective>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let observed = evidence(
        &base,
        vec![fact(
            "FixtureDirective",
            true,
            vec![
                load("fixture_module", "fixture.so"),
                load("other_module", "other.so"),
            ],
        )],
    );
    assert!(
        discovery::inspect_with_modules(opts, &serde_json::to_vec(&observed)?)?
            .module_resolution
            .ok_or("missing resolution")?
            .conditions
            .is_empty()
    );
    Ok(())
}

#[test]
fn directive_schema_rejects_conflicts_injection_and_version_confusion()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    s.write("input.conf", "LoadModule fixture_module fixture.so\n<IfDirective FixtureDirective>\nRequire valid-user\n</IfDirective>\n")?;
    let opts = options(&s, "input.conf", SourceKind::Apache);
    let base = discovery::inspect(opts.clone())?;
    let valid = evidence(
        &base,
        vec![fact(
            "FixtureDirective",
            true,
            vec![load("fixture_module", "fixture.so")],
        )],
    );
    let mut invalid = vec![];
    for (key, value) in [
        ("name", json!("!FixtureDirective")),
        ("name", json!("Bad\nDefine injected")),
        ("name", json!("")),
        ("name", json!("x".repeat(129))),
        ("present", json!(1)),
        ("server_sha256", json!("a".repeat(64))),
        ("observation_sha256", json!("bad")),
        ("module_inventory_sha256", Value::Null),
        ("module_loads", Value::Null),
        ("override", json!(true)),
    ] {
        let mut v = valid.clone();
        v["directive_checks"][0][key] = value;
        invalid.push(v);
    }
    for (key, value) in [
        ("symbol", json!("unobserved_module")),
        ("load_path", json!("${EXPAND}")),
        ("load_path", json!("bad\rpath")),
        ("load_path", json!("")),
        ("module_sha256", json!("bad")),
        ("unknown", json!(true)),
    ] {
        let mut v = valid.clone();
        v["directive_checks"][0]["module_loads"][0][key] = value;
        invalid.push(v);
    }
    for version in [1, 2, 3, 5] {
        let mut v = valid.clone();
        v["schema_version"] = version.into();
        invalid.push(v);
    }
    for value in [
        Value::Null,
        json!([]),
        json!([valid["directive_checks"][0], valid["directive_checks"][0]]),
        json!(vec![valid["directive_checks"][0].clone(); 65]),
    ] {
        let mut v = valid.clone();
        v["directive_checks"] = value;
        invalid.push(v);
    }
    let mut v = valid.clone();
    v["directive_checks"][0]["module_loads"] = json!([
        load("fixture_module", "fixture.so"),
        load("fixture_module", "fixture.so")
    ]);
    invalid.push(v);
    let mut v = valid.clone();
    v["directive_checks"]
        .as_array_mut()
        .ok_or("array")?
        .push(fact(
            "OtherDirective",
            false,
            vec![load("fixture_module", "different.so")],
        ));
    invalid.push(v);
    for value in invalid {
        assert!(
            discovery::inspect_with_modules(opts.clone(), &serde_json::to_vec(&value)?).is_err()
        );
    }
    // Older observations remain valid but cannot select IfDirective branches.
    let old = observed_modules(&base, &["fixture_module"])?;
    assert!(
        discovery::inspect_with_modules(opts, &old)?
            .module_resolution
            .ok_or("resolution")?
            .conditions
            .is_empty()
    );
    Ok(())
}

#[test]
fn malformed_or_unobserved_directive_operands_keep_their_children_unresolved()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    for header in [
        "<IfDirective fixtureDirective>",
        "<IfDirective !!FixtureDirective>",
        "<IfDirective ${DIRECTIVE}>",
        "<IfDirective FixtureDirective extra>",
        "<IfDirective FixtureDirective> # legacy annotation",
    ] {
        s.write(
            "input.conf",
            &format!("{header}\nInclude never.conf\n</IfDirective>\n"),
        )?;
        let opts = options(&s, "input.conf", SourceKind::Apache);
        let base = discovery::inspect(opts.clone())?;
        let observed = evidence(&base, vec![fact("FixtureDirective", true, vec![])]);
        let report = discovery::inspect_with_modules(opts, &serde_json::to_vec(&observed)?)?;
        assert_eq!(report.files.len(), 1);
        assert!(
            report
                .module_resolution
                .ok_or("resolution")?
                .conditions
                .is_empty()
        );
    }
    Ok(())
}
