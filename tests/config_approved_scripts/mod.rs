use super::*;

fn text(s: &common::Scratch) -> String {
    format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream php fastcgi {{\n    unix \"/run/php/fpm.sock\"\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\nsite \"php.test\" {{\n    origin \"http://php.test\"\n    route / {{\n        fastcgi php {{\n            script \"/srv/app/index.php\"\n            script_name \"/index.php\"\n            document_root \"/srv/app\"\n            front_controller false\n            request_buffering true\n            response_buffering {{\n                memory_bytes 1024\n                max_bytes 1048576\n                timeout_seconds 3\n            }}\n            static_fallback {{\n                index \"index.html\" \"index.php\"\n            }}\n            approved_scripts \"/index.php\" \"/admin/ajax.php\" \"/tools/archive.phar\" \"/legacy.phtml\"\n        }}\n    }}\n}}\n",
        s.path()
    )
}

#[test]
fn approved_scripts_require_explicit_bounded_canonical_names_and_isolated_buffered_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = text(&s);
    assert!(config::parse(Path::new("scripts.conf"), &base).is_ok());
    assert!(
        config::parse(
            Path::new("scripts.conf"),
            &base.replace(
                "front_controller false",
                "front_controller false\n            path_info true"
            )
        )
        .is_ok()
    );
    assert!(
        config::parse(
            Path::new("scripts.conf"),
            &base.replace("front_controller false", "front_controller true")
        )
        .is_ok()
    );
    for name in [
        "index.php",
        "/../index.php",
        "/.hidden.php",
        "/a/../index.php",
        "//index.php",
        "/script.PHP",
        "/script.php?x",
        "/script%2ephp",
        "/script.php/extra",
        "/foo\\bar.php",
        "/café.php",
        "/a//index.php",
        "/script.html",
    ] {
        let replacement = format!("\"/index.php\" {name:?}");
        let bad = base.replace(
            "\"/index.php\" \"/admin/ajax.php\" \"/tools/archive.phar\" \"/legacy.phtml\"",
            &replacement,
        );
        let errors = config::parse(Path::new("scripts.conf"), &bad)
            .err()
            .ok_or("accepted bad script name")?;
        assert!(
            errors.iter().any(|d| d.code == "E_SCRIPT_ALLOWLIST"),
            "{name:?}: {errors:?}"
        );
    }
    for (old, new) in [
        ("request_buffering true", "request_buffering false"),
        (
            "front_controller false",
            "front_controller true\n            path_info true",
        ),
        ("route / {", "route /app/ {"),
        ("route / {", "exact /index.php {"),
        (
            "origin \"http://php.test\"",
            "origin \"http://php.test\"\n    preserve_encoded_slashes true",
        ),
        (
            "response_buffering {\n                memory_bytes 1024\n                max_bytes 1048576\n                timeout_seconds 3\n            }",
            "",
        ),
        (
            "static_fallback {\n                index \"index.html\" \"index.php\"\n            }",
            "",
        ),
        ("\"/index.php\" \"/admin/ajax.php\"", "\"/admin/ajax.php\""),
        (
            "\"/index.php\" \"/admin/ajax.php\"",
            "\"/index.php\" \"/index.php\"",
        ),
    ] {
        assert!(
            config::parse(Path::new("scripts.conf"), &base.replace(old, new)).is_err(),
            "{old}"
        );
    }
    let names = (0..4097)
        .map(|i| format!("\"/script{i}.php\""))
        .chain(std::iter::once("\"/index.php\"".into()))
        .collect::<Vec<_>>()
        .join(" ");
    let bad = base.replace(
        "\"/index.php\" \"/admin/ajax.php\" \"/tools/archive.phar\" \"/legacy.phtml\"",
        &names,
    );
    assert!(
        config::parse(Path::new("scripts.conf"), &bad)
            .err()
            .ok_or("accepted excess scripts")?
            .iter()
            .any(|d| d.code == "E_SCRIPT_ALLOWLIST")
    );
    let per_site = (0..499)
        .map(|i| format!("\"/s{i}.php\""))
        .chain(std::iter::once("\"/index.php\"".into()))
        .collect::<Vec<_>>()
        .join(" ");
    let mut excess_total = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream php fastcgi {{\n    unix \"/run/php/fpm.sock\"\n    pool {{\n        reuse false\n        idle_connections 0\n    }}\n}}\n",
        s.path()
    );
    for site_idx in 0..33 {
        excess_total.push_str(&format!(
            "site \"s{site_idx}.php.test\" {{\n    origin \"http://s{site_idx}.php.test\"\n    route / {{\n        fastcgi php {{\n            script \"/srv/app/index.php\"\n            script_name \"/index.php\"\n            document_root \"/srv/app\"\n            front_controller false\n            request_buffering true\n            response_buffering {{\n                memory_bytes 1024\n                max_bytes 1048576\n                timeout_seconds 3\n            }}\n            static_fallback {{\n                index \"index.html\" \"index.php\"\n            }}\n            approved_scripts {per_site}\n        }}\n    }}\n}}\n"
        ));
    }
    assert!(
        config::parse(Path::new("scripts.conf"), &excess_total)
            .err()
            .ok_or("accepted excess total scripts")?
            .iter()
            .any(|d| d.code == "E_SCRIPT_ALLOWLIST")
    );
    Ok(())
}
