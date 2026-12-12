use super::*;

fn text() -> String {
    "schema 1\nruntime {\n    directory \"/tmp/zubio-admin-fixture\"\n}\nlistener web 127.0.0.1:19090 https\nupstream backend http {\n    authority \"application.internal\"\n    tcp 127.0.0.1:19091\n}\nbalancer balanced {\n    member backend\n}\nsite \"public.test\" {\n    origin \"https://public.test\"\n    tls {\n        certificate \"/tmp/public.pem\"\n        key \"/tmp/public.key\"\n    }\n    route / {\n        proxy balanced\n    }\n    exact /balancer-manager {\n        access {\n            allow 127.0.0.1/32\n        }\n        balancer_manager balanced\n    }\n    exact /server-status {\n        access {\n            allow 127.0.0.1/32\n        }\n        server_status\n    }\n}\n".to_owned()
}

#[test]
fn native_web_administration_is_opt_in_and_requires_explicit_ip_and_site_owned_balancers()
-> Result<(), Box<dyn std::error::Error>> {
    let base = text();
    assert!(config::parse(Path::new("admin.conf"), &base).is_ok());
    for (old, new, code) in [
        (
            "access {\n            allow 127.0.0.1/32\n        }",
            "access {}",
            "E_ADMIN_ACCESS",
        ),
        (
            "access {\n            allow 127.0.0.1/32\n        }",
            "access {\n            allow 0.0.0.0/0\n        }",
            "E_ADMIN_ACCESS",
        ),
        (
            "balancer_manager balanced",
            "balancer_manager",
            "E_ADMIN_BALANCER",
        ),
        (
            "balancer_manager balanced",
            "balancer_manager unknown",
            "E_ADMIN_BALANCER",
        ),
        (
            "balancer_manager balanced",
            "balancer_manager balanced balanced",
            "E_ADMIN_BALANCER",
        ),
        ("proxy balanced", "deny", "E_ADMIN_BALANCER"),
        (
            "https://public.test",
            "http://public.test",
            "E_ADMIN_BALANCER",
        ),
    ] {
        let errors = config::parse(Path::new("admin.conf"), &base.replace(old, new))
            .err()
            .ok_or("accepted unsafe admin config")?;
        assert!(errors.iter().any(|d| d.code == code), "{code}: {errors:?}");
    }
    let other = "\nsite \"other.test\" {\n    origin \"http://other.test\"\n    route / {\n        proxy balanced\n    }\n}\n";
    assert!(
        config::parse(Path::new("admin.conf"), &(base.clone() + other))
            .err()
            .ok_or("accepted cross-site manager")?
            .iter()
            .any(|d| d.code == "E_ADMIN_BALANCER")
    );
    assert!(
        config::parse(
            Path::new("admin.conf"),
            &base.replace("allow 127.0.0.1/32", "allow")
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn http1_request_budget_is_optional_bounded_and_independent_of_admin_handlers()
-> Result<(), Box<dyn std::error::Error>> {
    let base = text();
    for n in [1, 1000, 1000000] {
        let c = base.replace(
            "origin \"https://public.test\"",
            &format!(
                "origin \"https://public.test\"\n    limits {{\n        http1_keepalive_requests {n}\n    }}"
            ),
        );
        assert!(config::parse(Path::new("limits.conf"), &c).is_ok());
    }
    for n in [0, 1000001] {
        let c = base.replace(
            "origin \"https://public.test\"",
            &format!(
                "origin \"https://public.test\"\n    limits {{\n        http1_keepalive_requests {n}\n    }}"
            ),
        );
        assert!(
            config::parse(Path::new("limits.conf"), &c)
                .err()
                .ok_or("invalid budget accepted")?
                .iter()
                .any(|d| d.code == "E_SITE_KEEPALIVE_LIMIT")
        );
    }
    Ok(())
}
