use super::*;

#[test]
fn proxy_client_ip_header_is_opt_in_purpose_limited_and_excludes_reserved_namespaces()
-> Result<(), Box<dyn std::error::Error>> {
    let base = "schema 1\nruntime {\n    directory \"/tmp/zubio-ip-fixture\"\n}\nlistener web 127.0.0.1:19090\nupstream app http {\n    authority \"application.internal\"\n    tcp 127.0.0.1:19091\n}\nsite \"public.test\" {\n    origin \"http://public.test\"\n    route / {\n        proxy app {\n            FIELD\n        }\n    }\n}\n";
    for field in [
        "",
        "client_ip_header x-client-ip",
        "client_ip_header x-fixture-client-ip",
        "client_ip_header x-real-ip",
    ] {
        config::parse(Path::new("identity.conf"), &base.replace("FIELD", field))
            .map_err(|d| format!("{d:?}"))?;
    }
    for name in [
        "host",
        "authorization",
        "x-zubio-admin-ip",
        "x-forwarded-for-ip",
        "X-Client-IP",
        "x_client_ip",
        "x-client-ip\r\nInjected: true",
        "x-client-token",
        "x-ip",
        "x-client-ip ",
    ] {
        assert!(
            config::parse(
                Path::new("identity.conf"),
                &base.replace("FIELD", &format!("client_ip_header {name:?}"))
            )
            .is_err(),
            "{name:?}"
        );
    }
    Ok(())
}
