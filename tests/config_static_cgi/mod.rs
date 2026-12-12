use std::path::Path;
use zubio::config::{self, Handler};

#[test]
fn static_cgi_source_denial_is_explicit_and_strictly_boolean()
-> Result<(), Box<dyn std::error::Error>> {
    let s = super::common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        static {:?} {{\n            POLICY\n        }}\n    }}\n}}\n",
        s.path(),
        s.path().join("public")
    );
    for (policy, expected) in [
        ("", true),
        (
            "representation {\n                deny_cgi_sources false\n            }",
            false,
        ),
        (
            "representation {\n                deny_cgi_sources true\n            }",
            true,
        ),
    ] {
        let c = config::parse(Path::new("cgi.conf"), &base.replace("POLICY", policy))
            .map_err(|d| format!("{d:?}"))?;
        let site = c.sites().next().ok_or("site")?;
        let Handler::Static { representation, .. } = &site.routes[0].get_ref().handler else {
            return Err("static handler".into());
        };
        assert_eq!(representation.deny_cgi_sources, expected);
    }
    for value in ["\"true\"", "1", "", "{}"] {
        assert!(
            config::parse(
                Path::new("bad.conf"),
                &base.replace(
                    "POLICY",
                    &format!("representation {{\n                deny_cgi_sources {value}\n            }}")
                )
            )
            .is_err()
        );
    }
    Ok(())
}
