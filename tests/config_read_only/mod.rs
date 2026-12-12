use super::*;

fn text(policy: &str) -> String {
    format!(
        "schema 1\nruntime {{\n    directory \"/tmp/zubio-read-only-runtime\"\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    {policy}\n    route / {{\n        deny\n    }}\n}}\n"
    )
}

#[test]
fn read_only_policy_is_opt_in_bounded_and_has_no_general_pattern_language()
-> Result<(), Box<dyn std::error::Error>> {
    for policy in [
        "",
        "read_only \"/var/lib/zubio-controls/readonly\"",
        "read_only \"/var/lib/zubio-controls/readonly\" {\n        exempt_paths \"/\" \"/api/{hex36}\" \"/api/tokens/\"\n    }",
    ] {
        config::parse(Path::new("guard.conf"), &text(policy)).map_err(|d| format!("{d:?}"))?;
    }
    for policy in [
        "read_only \"relative\"",
        "read_only \"/tmp/zubio-read-only-runtime/marker\"",
        "read_only \"/var/lib/../marker\"",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"/api/*\"\n    }",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"/api/{hex36}/..\"\n    }",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"//api\"\n    }",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"/api%2fwrite\"\n    }",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"/api/{hex36}x\"\n    }",
        "read_only \"/var/lib/marker\" {\n        exempt_paths \"/api\" \"/api\"\n    }",
        "read_only \"/var/lib/marker\" {\n        allow_methods POST\n    }",
    ] {
        assert!(
            config::parse(Path::new("guard.conf"), &text(policy)).is_err(),
            "{policy}"
        );
    }
    let paths = (0..33)
        .map(|n| format!("\"/api/{n}\""))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        config::parse(
            Path::new("guard.conf"),
            &text(&format!(
                "read_only \"/var/lib/marker\" {{\n        exempt_paths {paths}\n    }}"
            ))
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn local_error_pages_are_explicit_finite_and_service_unavailable_only()
-> Result<(), Box<dyn std::error::Error>> {
    let page = "local_error 503 \"text/html; charset=utf-8\" \"<p>Read only</p>\"";
    config::parse(Path::new("errors.conf"), &text(page)).map_err(|d| format!("{d:?}"))?;
    for invalid in [
        page.replace("503", "404"),
        page.replace("text/html; charset=utf-8", "application/javascript"),
        page.replace("<p>Read only</p>", ""),
        page.replace("<p>Read only</p>", &"x".repeat(16385)),
    ] {
        assert!(config::parse(Path::new("errors.conf"), &text(&invalid)).is_err());
    }
    assert!(
        config::parse(
            Path::new("errors.conf"),
            &text(&format!("{page}\n    {page}"))
        )
        .is_err()
    );
    Ok(())
}
