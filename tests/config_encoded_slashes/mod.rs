use std::path::Path;
use zubio::config;

#[test]
fn encoded_slashes_require_a_single_unchanged_canonical_http_proxy()
-> Result<(), Box<dyn std::error::Error>> {
    let s = super::common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream backend http {{\n    authority \"backend.test\"\n    tcp 127.0.0.1:5880\n}}\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    POLICY\n    route / {{\n        proxy backend {{\n            request_target canonical\n        }}\n    }}\n    EXTRA_ROUTE\n}}\n",
        s.path()
    );
    let old = config::parse(
        Path::new("old.conf"),
        &base.replace("POLICY", "").replace("EXTRA_ROUTE", ""),
    )
    .map_err(|d| format!("{d:?}"))?;
    assert!(!old.sites().next().ok_or("site")?.preserve_encoded_slashes);
    let good = base
        .replace("POLICY", "preserve_encoded_slashes true")
        .replace("EXTRA_ROUTE", "");
    config::parse(Path::new("good.conf"), &good).map_err(|d| format!("{d:?}"))?;
    for good_ext in [
        good.replace("request_target canonical", "request_target original"),
        good.replace(
            "request_target canonical",
            "request_target canonical\n            websocket true",
        ),
    ] {
        config::parse(Path::new("good_ext.conf"), &good_ext).map_err(|d| format!("{d:?}"))?;
    }
    for bad in [
        good.replace("route / {", "route /app/ {"),
        good.replace(
            "request_target canonical",
            "request_target canonical\n            path_prefix \"/changed/\"",
        ),
        good.replace(
            "proxy backend {\n            request_target canonical\n        }",
            "deny",
        ),
        base.replace("POLICY", "preserve_encoded_slashes true")
            .replace("EXTRA_ROUTE", "route /private {\n        deny\n    }"),
    ] {
        assert!(config::parse(Path::new("bad.conf"), &bad).is_err());
    }
    Ok(())
}
