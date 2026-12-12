use super::*;

#[test]
fn url_access_is_optional_strict_and_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    POLICY\n    route / {{\n        deny\n    }}\n}}\n",
        scratch.path()
    );
    let parse =
        |policy: &str| config::parse(Path::new("local.conf"), &base.replace("POLICY", policy));
    let empty = parse("").map_err(|d| format!("{d:?}"))?;
    assert!(empty.sites().next().ok_or("site")?.url_access.is_empty());
    for prefix in ["/", "/status", "/status/", "/private/a.b_~-1"] {
        let policy = format!("url_access {prefix:?} local");
        let c = parse(&policy).map_err(|d| format!("{d:?}"))?;
        let rule = &c.sites().next().ok_or("site")?.url_access[0];
        assert_eq!(rule.prefix, prefix);
        assert_eq!(rule.require, config::UrlRequirement::Local);
    }
    for policy in [
        "url_access /status all",
        "url_access /status LOCAL",
        "url_access /status",
        "url_access /status local {\n        allow true\n    }",
        "url_access {\n        prefix /status\n    }",
    ] {
        assert!(parse(policy).is_err());
    }
    for prefix in [
        "", "status", "//status", "/a//b", "/./a", "/a/../b", "/a%62", "/a?b", "/a#b", "/a*b",
        "/a\\b", "/a b",
    ] {
        rejected(
            &base.replace("POLICY", &format!("url_access {prefix:?} local")),
            "E_URL_ACCESS",
        );
    }
    for n in [1024, 1025] {
        let policy = format!("url_access {:?} local", format!("/{}", "a".repeat(n - 1)));
        assert_eq!(parse(&policy).is_ok(), n == 1024);
    }
    for n in [32, 33] {
        let rows = (0..n)
            .map(|i| format!("url_access /r{i} local"))
            .collect::<Vec<_>>()
            .join("\n    ");
        assert_eq!(parse(&rows).is_ok(), n == 32);
    }
    rejected(
        &base.replace(
            "POLICY",
            "url_access /status local\n    url_access /status local",
        ),
        "E_URL_ACCESS",
    );
    Ok(())
}

#[test]
fn url_access_total_budget_applies_across_sites() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = common::Scratch::new()?;
    let mut text = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\n",
        scratch.path()
    );
    let rows = (0..32)
        .map(|i| format!("    url_access /r{i} local\n"))
        .collect::<String>();
    for i in 0..128 {
        text.push_str(&format!(
            "site \"s{i}.test\" {{\n    origin \"http://s{i}.test\"\n{rows}    route / {{\n        deny\n    }}\n}}\n"
        ));
    }
    config::parse(Path::new("local.conf"), &text).map_err(|d| format!("{d:?}"))?;
    text.push_str(
        "site \"extra.test\" {\n    origin \"http://extra.test\"\n    url_access / local\n    route / {\n        deny\n    }\n}\n",
    );
    rejected(&text, "E_URL_ACCESS");
    Ok(())
}
