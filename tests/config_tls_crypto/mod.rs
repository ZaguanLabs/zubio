use std::path::Path;
use zubio::config::{self, TlsCrypto, TlsVersions};

#[test]
fn tls_crypto_defaults_remain_modern_and_custom_policies_are_strict_and_bounded()
-> Result<(), Box<dyn std::error::Error>> {
    let s = super::common::Scratch::new()?;
    let base = format!(
        "schema 1\nruntime {{\n    directory {:?}\n}}\nlistener web 127.0.0.1:19090 https\nsite \"public.test\" {{\n    origin \"https://public.test\"\n    tls {{\n        certificate \"/tmp/public.pem\"\n        key \"/tmp/public.key\"\n        POLICY\n    }}\n    route / {{\n        deny\n    }}\n}}\n",
        s.path()
    );
    let parse = |p: &str| config::parse(Path::new("crypto.conf"), &base.replace("POLICY", p));
    let default = parse("").map_err(|d| format!("{d:?}"))?;
    assert_eq!(
        default
            .sites()
            .next()
            .ok_or("site")?
            .tls
            .as_ref()
            .ok_or("tls")?
            .crypto,
        TlsCrypto::default()
    );
    let suites = [
        "tls13_aes256_gcm_sha384",
        "tls13_aes128_gcm_sha256",
        "tls13_chacha20_poly1305_sha256",
        "ecdhe_ecdsa_aes256_gcm_sha384",
        "ecdhe_ecdsa_aes128_gcm_sha256",
        "ecdhe_ecdsa_chacha20_poly1305_sha256",
        "ecdhe_rsa_aes256_gcm_sha384",
        "ecdhe_rsa_aes128_gcm_sha256",
        "ecdhe_rsa_chacha20_poly1305_sha256",
    ];
    for (versions, ciphers) in [
        ("tls12", &suites[3..]),
        ("tls13", &suites[..3]),
        ("tls12_tls13", &suites[..]),
    ] {
        let p = format!(
            "crypto {{\n            versions {versions}\n            prefer_server_ciphers true\n            cipher_suites {}\n        }}",
            ciphers.join(" ")
        );
        let c = parse(&p).map_err(|d| format!("{d:?}"))?;
        let crypto = &c
            .sites()
            .next()
            .ok_or("site")?
            .tls
            .as_ref()
            .ok_or("tls")?
            .crypto;
        assert!(crypto.valid() && crypto.prefer_server_ciphers);
        assert_eq!(
            crypto
                .cipher_suites
                .iter()
                .map(|s| s.name())
                .collect::<Vec<_>>(),
            ciphers
        );
        assert_eq!(crypto.provider().cipher_suites.len(), ciphers.len());
    }
    for p in [
        "versions tls10",
        "versions tls11",
        "versions",
        "unknown true",
        "cipher_suites AES128-SHA",
        "prefer_server_ciphers \"on\"",
        "cipher_suites tls13_aes128_gcm_sha256",
        "versions tls12\ncipher_suites tls13_aes128_gcm_sha256",
        "versions tls13\ncipher_suites ecdhe_ecdsa_aes128_gcm_sha256",
        "versions tls13\ncipher_suites tls13_aes128_gcm_sha256 tls13_aes128_gcm_sha256",
    ] {
        assert!(parse(&format!("crypto {{\n{p}\n}}")).is_err(), "{p}");
    }
    for v in [
        TlsVersions::Tls12,
        TlsVersions::Tls13,
        TlsVersions::Tls12Tls13,
    ] {
        assert!(!v.supported().is_empty());
    }
    Ok(())
}
