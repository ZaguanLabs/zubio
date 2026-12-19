use super::*;

fn text(s: &common::Scratch, site: &str, handler: &str) -> String {
    format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream php fastcgi {{\n    tcp 127.0.0.1:19001\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\nsite \"one.test\" {{\n    origin \"http://one.test\"\n    {site}\n    exact /index.php {{\n        fastcgi php {{\n            script \"/srv/app/index.php\"\n            script_name \"/index.php\"\n            {handler}\n        }}\n    }}\n}}\n",
        s.path()
    )
}

#[test]
fn application_environment_keeps_identity_interpreter_and_loader_names_reserved_and_values_bounded()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    assert!(
        config::parse(
            Path::new("app.conf"),
            &text(
                &s,
                "",
                "env {\n    APP_DATA_ROOT \"fixture-private-data\"\n}"
            )
        )
        .is_ok()
    );
    for key in [
        "HTTP_PROXY",
        "https_proxy",
        "SCRIPT_FILENAME",
        "PATH_INFO",
        "QUERY_STRING",
        "PHP_VALUE",
        "PHP_ADMIN_VALUE",
        "FCGI_ROLE",
        "LD_PRELOAD",
        "REMOTE_ADDR",
        "HTTPS",
        "HOME",
        "PATH",
        "LC_ALL",
        "LC_CTYPE",
        "lc_messages",
        "LANG",
        "LANGUAGE",
        "LOCPATH",
        "TMPDIR",
        "TMP",
        "TEMP",
        "1INVALID",
        "APP-BAD",
    ] {
        let value = text(
            &s,
            "",
            &format!("env {{\n    {key:?} \"fixture-private-data\"\n}}"),
        );
        let errors = config::parse(Path::new("app.conf"), &value)
            .err()
            .ok_or("accepted reserved application variable")?;
        assert!(
            errors.iter().any(|d| d.code == "E_FPM_ENVIRONMENT"),
            "{key}"
        );
        assert!(
            errors
                .iter()
                .all(|d| !d.message.contains("fixture-private-data"))
        );
    }
    let long = "x".repeat(2049);
    assert!(
        config::parse(
            Path::new("app.conf"),
            &text(&s, "", &format!("env {{\n    APP_DATA {long:?}\n}}"))
        )
        .is_err()
    );
    assert!(
        config::parse(
            Path::new("app.conf"),
            &text(&s, "", "env {\n    APP_DATA \"line\\nvalue\"\n}")
        )
        .is_err()
    );
    let map = (0..17)
        .map(|i| (format!("APP_{i}"), "x".to_owned()))
        .collect::<std::collections::BTreeMap<_, _>>();
    assert!(!config::FastcgiEnvironment::from(map).valid());
    let map: std::collections::BTreeMap<String, String> = [
        ("APP_A".into(), "x".repeat(2048)),
        ("APP_B".into(), "x".repeat(2048)),
    ]
    .into_iter()
    .collect();
    assert!(!config::FastcgiEnvironment::from(map).valid());
    let map: std::collections::BTreeMap<String, String> =
        [("APP_DATA".into(), "fixture-private-data".into())]
            .into_iter()
            .collect();
    assert!(
        !format!("{:?}", config::FastcgiEnvironment::from(map)).contains("fixture-private-data")
    );
    Ok(())
}

#[test]
fn denial_matchers_are_explicit_and_never_change_the_existing_local_guard_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    for rule in [
        "url_access /vendor all_denied {\n    case_insensitive true\n}",
        "url_access /README.md all_denied {\n    match_kind exact\n    case_insensitive true\n}",
        "url_access / all_denied {\n    match_kind hidden_segments\n}",
        "url_access /prefix all_denied {\n    match_kind literal\n}",
        "url_access /local local",
        "url_access / local\nurl_access / all_denied {\n    match_kind hidden_segments\n}",
    ] {
        assert!(
            config::parse(Path::new("guard.conf"), &text(&s, rule, "")).is_ok(),
            "{rule}"
        );
    }
    for rule in [
        "url_access /local local {\n    case_insensitive true\n}",
        "url_access /local local {\n    match_kind exact\n}",
        "url_access /api all_denied {\n    match_kind hidden_segments\n}",
        "url_access / all_denied {\n    match_kind hidden_segments\n    case_insensitive true\n}",
        "url_access /local local\nurl_access /local local",
    ] {
        assert!(
            config::parse(Path::new("guard.conf"), &text(&s, rule, "")).is_err(),
            "{rule}"
        );
    }
    Ok(())
}
