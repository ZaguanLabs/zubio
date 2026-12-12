use std::path::Path;
use zubio::config;

#[test]
fn site_charset_defaults_off_and_requires_one_bounded_ascii_label()
-> Result<(), Box<dyn std::error::Error>> {
    let s = super::common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    POLICY\n    route / {{\n        deny\n    }}\n}}\n",
        s.path()
    );
    for label in [
        None,
        Some("UTF-8"),
        Some("iso-8859-1"),
        Some("windows-1252"),
    ] {
        let p = label.map_or_else(String::new, |v| format!("default_charset {v:?}"));
        let c = config::parse(Path::new("charset.conf"), &base.replace("POLICY", &p))
            .map_err(|d| format!("{d:?}"))?;
        assert_eq!(
            c.sites().next().ok_or("site")?.default_charset.as_deref(),
            label
        );
    }
    for label in [
        "".to_owned(),
        "x".repeat(65),
        "UTF-8; injected=true".into(),
        "UTF-8\r\nX-Evil: yes".into(),
        "café".into(),
    ] {
        assert!(
            config::parse(
                Path::new("bad.conf"),
                &base.replace("POLICY", &format!("default_charset {label:?}"))
            )
            .is_err()
        );
    }
    Ok(())
}
