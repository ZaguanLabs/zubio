use super::*;

#[test]
fn proxy_etag_omission_is_opt_in_bounded_and_requires_canonical_targets()
-> Result<(), Box<dyn std::error::Error>> {
    let s = common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090\nupstream app http {{\n    authority \"backend.test\"\n    tcp 127.0.0.1:9\n}}\nsite \"public.test\" {{\n    origin \"http://public.test\"\n    route / {{\n        proxy app {{\n            POLICY\n        }}\n    }}\n}}\n",
        s.path()
    );
    config::parse(Path::new("etag.conf"), &base.replace("POLICY", ""))
        .map_err(|d| format!("{d:?}"))?;
    let valid = "request_target canonical\n            omit_etag_extensions shtml shtm";
    config::parse(Path::new("etag.conf"), &base.replace("POLICY", valid))
        .map_err(|d| format!("{d:?}"))?;
    config::parse(
        Path::new("etag.conf"),
        &base.replace(
            "POLICY",
            &(valid.to_owned() + "\n            websocket true"),
        ),
    )
    .map_err(|d| format!("{d:?}"))?;
    for policy in [
        "omit_etag_extensions shtml".to_owned(),
        "request_target canonical\nomit_etag_extensions SHTML".into(),
        "request_target canonical\nomit_etag_extensions .shtml".into(),
        "request_target canonical\nomit_etag_extensions shtml shtml".into(),
        "request_target canonical\nomit_etag_extensions \"\"".into(),
        "request_target canonical\nomit_etag_extensions \"a/b\"".into(),
        format!(
            "request_target canonical\nomit_etag_extensions {:?}",
            "a".repeat(33)
        ),
        format!(
            "request_target canonical\nomit_etag_extensions {}",
            (0..9)
                .map(|i| format!("e{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    ] {
        rejected(&base.replace("POLICY", &policy), "E_PROXY_ETAG");
    }
    Ok(())
}
