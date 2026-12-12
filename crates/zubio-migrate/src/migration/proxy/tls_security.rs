//! Explicit modernization of a finite source TLS subset; never an OpenSSL parser.
use super::{Issue, args, issue, name, parent_name, rule};
use crate::{
    config::{TlsCipher, TlsCrypto, TlsVersions},
    discovery::{Report, SourceKind},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Plan {
    pub crypto: TlsCrypto,
    pub fields: BTreeMap<usize, &'static str>,
}

fn versions(a: &[String]) -> Option<TlsVersions> {
    let (first, rest) = a.split_first()?;
    let mut v12 = first == "all" || first == "TLSv1.2";
    let mut v13 = first == "all" || first == "TLSv1.3";
    if !matches!(first.as_str(), "all" | "-all" | "TLSv1.2" | "TLSv1.3") || a.len() > 10 {
        return None;
    }
    let mut seen = BTreeSet::new();
    for value in rest {
        if !seen.insert(value) {
            return None;
        }
        match value.as_str() {
            "-SSLv2" | "-SSLv3" | "-TLSv1" | "-TLSv1.1" => {}
            // Apache ssl_cmd_protocol_parse replaces the complete set for an
            // unsigned token, even after earlier protocol operands.
            "TLSv1.2" => {
                v12 = true;
                v13 = false;
            }
            "TLSv1.3" => {
                v12 = false;
                v13 = true;
            }
            "all" => {
                v12 = true;
                v13 = true;
            }
            "-all" => {
                v12 = false;
                v13 = false;
            }
            "+TLSv1.2" => v12 = true,
            "+TLSv1.3" => v13 = true,
            "-TLSv1.2" => v12 = false,
            "-TLSv1.3" => v13 = false,
            _ => return None,
        }
    }
    match (v12, v13) {
        (true, true) => Some(TlsVersions::Tls12Tls13),
        (true, false) => Some(TlsVersions::Tls12),
        (false, true) => Some(TlsVersions::Tls13),
        _ => None,
    }
}

fn ciphers(a: &[String]) -> Option<Vec<TlsCipher>> {
    let expression = match a {
        [value] => value,
        [protocol, value] if protocol == "SSL" => value,
        _ => return None,
    };
    if expression.len() > 2048 {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut supported = Vec::new();
    for (index, value) in expression.split(':').enumerate() {
        if index >= 64 || !seen.insert(value) {
            return None;
        }
        let cipher = match value {
            "ECDHE-ECDSA-CHACHA20-POLY1305" => Some(TlsCipher::EcdheEcdsaChacha20Poly1305Sha256),
            "ECDHE-RSA-CHACHA20-POLY1305" => Some(TlsCipher::EcdheRsaChacha20Poly1305Sha256),
            "ECDHE-ECDSA-AES128-GCM-SHA256" => Some(TlsCipher::EcdheEcdsaAes128GcmSha256),
            "ECDHE-RSA-AES128-GCM-SHA256" => Some(TlsCipher::EcdheRsaAes128GcmSha256),
            "ECDHE-ECDSA-AES256-GCM-SHA384" => Some(TlsCipher::EcdheEcdsaAes256GcmSha384),
            "ECDHE-RSA-AES256-GCM-SHA384" => Some(TlsCipher::EcdheRsaAes256GcmSha384),
            "DHE-RSA-AES128-GCM-SHA256"
            // An observed source typo. OpenSSL collects no cipher for this
            // exact token; it must never become a native cipher or an alias.
            | "DHE-RSA-AES128-GCM-SHA384"
            | "DHE-RSA-AES256-GCM-SHA384"
            | "ECDHE-ECDSA-AES128-SHA256"
            | "ECDHE-RSA-AES128-SHA256"
            | "ECDHE-ECDSA-AES128-SHA"
            | "ECDHE-RSA-AES256-SHA384"
            | "ECDHE-RSA-AES128-SHA"
            | "ECDHE-ECDSA-AES256-SHA384"
            | "ECDHE-ECDSA-AES256-SHA"
            | "ECDHE-RSA-AES256-SHA"
            | "DHE-RSA-AES128-SHA256"
            | "DHE-RSA-AES128-SHA"
            | "DHE-RSA-AES256-SHA256"
            | "DHE-RSA-AES256-SHA"
            | "ECDHE-ECDSA-DES-CBC3-SHA"
            | "ECDHE-RSA-DES-CBC3-SHA"
            | "EDH-RSA-DES-CBC3-SHA"
            | "AES128-GCM-SHA256"
            | "AES256-GCM-SHA384"
            | "AES128-SHA256"
            | "AES256-SHA256"
            | "AES128-SHA"
            | "AES256-SHA"
            | "DES-CBC3-SHA"
            | "!DSS" => None,
            _ => return None,
        };
        if let Some(cipher) = cipher {
            supported.push(cipher);
        }
    }
    (!supported.is_empty()).then_some(supported)
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    policy: Option<&str>,
    tls: bool,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = policy else {
        return Ok(None);
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    let tls13_defaults = policy == "zubio_tls13_defaults_v1";
    if !matches!(policy, "zubio_modern_tls_v1" | "zubio_tls13_defaults_v1")
        || source.source_kind != SourceKind::Apache
        || !tls
    {
        return Err(fail(
            "E_TLS_SECURITY_CONTRACT",
            "modern TLS conversion requires enabled native Apache TLS and explicit zubio_modern_tls_v1; plaintext, nginx and fallback cannot use it",
        ));
    }
    let mut declarations = BTreeMap::new();
    let mut fields = BTreeMap::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        let field = match name(source, r).as_str() {
            "sslprotocol" => "versions",
            "sslciphersuite" => "cipher_suites",
            "sslhonorcipherorder" => "prefer_server_ciphers",
            _ => continue,
        };
        let a = args(source, r.id);
        if r.block
            || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !(r.parent.is_none()
                || r.parent == Some(scope)
                    && parent_name(source, r).as_deref() == Some("virtualhost"))
            || match field {
                "versions" => versions(a).is_none(),
                "cipher_suites" => ciphers(a).is_none(),
                _ => {
                    !matches!(a,[v] if v.eq_ignore_ascii_case("on")||v.eq_ignore_ascii_case("off"))
                }
            }
        {
            return Err(fail(
                "E_TLS_SECURITY_SCOPE",
                "require ordinary literal global/vhost modern-intersecting protocol and finite cipher declarations with on/off ordering; expressions, conditions, TLS1.3 overrides and unknown policies remain blocked",
            ));
        }
        if declarations.insert((field, r.parent), r).is_some() {
            return Err(fail(
                "E_TLS_SECURITY_DUPLICATE",
                "repeated TLS security declarations at one scope require independent qualification",
            ));
        }
        fields.insert(r.id, field);
    }
    let effective = |field| {
        declarations
            .get(&(field, Some(scope)))
            .or_else(|| declarations.get(&(field, None)))
            .copied()
    };
    let version = effective("versions").and_then(|r| versions(args(source, r.id)));
    if tls13_defaults {
        if version != Some(TlsVersions::Tls13)
            || effective("cipher_suites").is_some()
            || effective("prefer_server_ciphers").is_some()
        {
            return Err(fail(
                "E_TLS_SECURITY_SCOPE",
                "TLS1.3 default replacement requires an explicit TLS1.3-only source protocol set and no source cipher/order declarations; explicit or system crypto policy remains independently gated",
            ));
        }
        return Ok(Some(Plan {
            crypto: TlsCrypto {
                versions: TlsVersions::Tls13,
                cipher_suites: vec![
                    TlsCipher::Tls13Aes256GcmSha384,
                    TlsCipher::Tls13Aes128GcmSha256,
                    TlsCipher::Tls13Chacha20Poly1305Sha256,
                ],
                prefer_server_ciphers: true,
            },
            fields,
        }));
    }
    let cipher = effective("cipher_suites").and_then(|r| ciphers(args(source, r.id)));
    let order = effective("prefer_server_ciphers").and_then(|r| args(source, r.id).first());
    let (Some(versions), Some(cipher), Some(order)) = (version, cipher, order) else {
        return Err(fail(
            "E_TLS_SECURITY_SCOPE",
            "explicit complete effective protocol, cipher and ordering declarations are required; absent OpenSSL/system defaults cannot be inferred",
        ));
    };
    let mut cipher_suites = if versions == TlsVersions::Tls12 {
        Vec::new()
    } else {
        vec![
            TlsCipher::Tls13Aes256GcmSha384,
            TlsCipher::Tls13Aes128GcmSha256,
            TlsCipher::Tls13Chacha20Poly1305Sha256,
        ]
    };
    if versions != TlsVersions::Tls13 {
        cipher_suites.extend(cipher);
    }
    let crypto = TlsCrypto {
        versions,
        cipher_suites,
        prefer_server_ciphers: order.eq_ignore_ascii_case("on"),
    };
    if !crypto.valid() {
        return Err(fail(
            "E_TLS_SECURITY_SCOPE",
            "effective modern cipher and protocol intersection is invalid",
        ));
    }
    Ok(Some(Plan { crypto, fields }))
}
