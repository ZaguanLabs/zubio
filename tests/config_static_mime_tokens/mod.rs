use std::path::Path;
use zubio::config;

#[test]
fn literal_static_mime_tokens_are_bounded_without_path_or_header_syntax()
-> Result<(), Box<dyn std::error::Error>> {
    let s = super::common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        static {:?} {{\n            mime_types {{\n                KEY \"image/g3fax\"\n            }}\n        }}\n    }}\n}}\n",
        s.path(),
        s.path().join("public")
    );
    for key in ["g³", "1905.1", "c++", "Ä", "a_b"] {
        let text = base.replace("KEY", &serde_json::to_string(key)?);
        assert!(
            config::parse(Path::new("mime.conf"), &text).is_ok(),
            "{key}"
        );
    }
    for key in [
        "G³",
        "HTML",
        "../env",
        "a/b",
        r"a\b",
        "a%2e",
        "a?b",
        "a#b",
        "a:b",
        "a\nb",
        "a b",
        &"x".repeat(33),
    ] {
        let text = base.replace("KEY", &serde_json::to_string(key)?);
        assert!(
            config::parse(Path::new("bad.conf"), &text).is_err(),
            "{key:?}"
        );
    }
    Ok(())
}
