//! URL guards run at admission and again when a handler resolves another resource.

use std::net::{IpAddr, SocketAddr};

use http::StatusCode;

use crate::config::{UrlAccess, UrlMatch, UrlRequirement};

use super::{Target, collapse_slashes};

fn matches(rule: &UrlAccess, path: &str) -> bool {
    if rule.match_kind == UrlMatch::HiddenSegments {
        return path.split('/').any(|segment| segment.starts_with('.'));
    }
    let Some(prefix) = path.get(..rule.prefix.len()) else {
        return false;
    };
    let equal = if rule.case_insensitive {
        prefix.eq_ignore_ascii_case(&rule.prefix)
    } else {
        prefix == rule.prefix
    };
    if !equal {
        return false;
    }
    let rest = &path[rule.prefix.len()..];
    match rule.match_kind {
        UrlMatch::Literal => true,
        UrlMatch::Exact => rest.is_empty(),
        UrlMatch::Prefix => rest.is_empty() || rule.prefix.ends_with('/') || rest.starts_with('/'),
        UrlMatch::HiddenSegments => false,
    }
}

pub(crate) fn guarded(rules: &[UrlAccess], target: &Target) -> bool {
    if rules.is_empty() {
        return false;
    }
    let file_path = collapse_slashes(target.file_path());
    let same = file_path.as_ref() == target.route_path.as_str();
    rules
        .iter()
        .any(|rule| matches(rule, &target.route_path) || (!same && matches(rule, &file_path)))
}

pub(crate) fn check_and_guarded(
    rules: &[UrlAccess],
    target: &Target,
    client: IpAddr,
    forwarded_untrusted_private: bool,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<bool, StatusCode> {
    if rules.is_empty() {
        return Ok(false);
    }
    let client = normalize(client);
    let client_scope = if client == normalize(peer.ip()) {
        scope(peer)
    } else {
        0
    };
    let is_local = !forwarded_untrusted_private
        && (client.is_loopback()
            || (client == normalize(local.ip()) && client_scope == scope(local)));
    let file_path = collapse_slashes(target.file_path());
    let same = file_path.as_ref() == target.route_path.as_str();
    let mut is_guarded = false;
    for rule in rules {
        let matched = matches(rule, &target.route_path);
        let file_matched = if same {
            matched
        } else {
            matches(rule, &file_path)
        };
        if matched || file_matched {
            is_guarded = true;
        }
        // A downstream decoded spelling must not acquire different authorization.
        if matched != file_matched {
            return Err(StatusCode::FORBIDDEN);
        }
        match rule.require {
            UrlRequirement::Local if matched && !is_local => return Err(StatusCode::FORBIDDEN),
            UrlRequirement::AllDenied if matched => return Err(StatusCode::FORBIDDEN),
            UrlRequirement::Local | UrlRequirement::AllDenied => {}
        }
    }
    Ok(is_guarded)
}

pub(crate) fn check(
    rules: &[UrlAccess],
    target: &Target,
    client: IpAddr,
    forwarded_untrusted_private: bool,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), StatusCode> {
    check_and_guarded(
        rules,
        target,
        client,
        forwarded_untrusted_private,
        peer,
        local,
    )
    .map(|_| ())
}

fn scope(address: SocketAddr) -> u32 {
    match address {
        SocketAddr::V6(address) if address.ip().to_ipv4_mapped().is_none() => address.scope_id(),
        _ => 0,
    }
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted(
        rules: &[UrlAccess],
        target: &Target,
        client: IpAddr,
        local: IpAddr,
    ) -> Result<(), StatusCode> {
        check(
            rules,
            target,
            client,
            false,
            SocketAddr::new(client, 1234),
            SocketAddr::new(local, 80),
        )
    }

    #[test]
    fn explicit_denials_check_case_boundaries_and_hidden_segments_even_for_local_clients()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = "127.0.0.1".parse()?;
        for (prefix, kind, path, denied) in [
            ("/vendor", UrlMatch::Prefix, "/VENDOR/private", true),
            ("/vendor", UrlMatch::Prefix, "/vendor-other", false),
            ("/vendor", UrlMatch::Literal, "/vendor-other", true),
            ("/README.md", UrlMatch::Exact, "/readme.MD", true),
            ("/README.md", UrlMatch::Exact, "/README.md/extra", false),
            ("/", UrlMatch::HiddenSegments, "/.well-known/llms.txt", true),
            ("/", UrlMatch::HiddenSegments, "/public/file.txt", false),
        ] {
            let rules = [UrlAccess {
                prefix: prefix.into(),
                require: UrlRequirement::AllDenied,
                match_kind: kind,
                case_insensitive: kind != UrlMatch::HiddenSegments,
            }];
            let target = super::super::target(path).map_err(|e| e.to_string())?;
            assert_eq!(
                admitted(&rules, &target, local, local).is_err(),
                denied,
                "{path}"
            );
        }
        Ok(())
    }

    #[test]
    fn local_uses_effective_client_and_actual_socket_destination()
    -> Result<(), Box<dyn std::error::Error>> {
        let rules = [UrlAccess {
            prefix: "/status".into(),
            require: UrlRequirement::Local,
            match_kind: UrlMatch::Prefix,
            case_insensitive: false,
        }];
        let target = super::super::target("/status/health").map_err(|e| e.to_string())?;
        for (client, local, allowed) in [
            ("127.0.0.2", "198.18.0.1", true),
            ("127.255.255.254", "198.18.0.1", true),
            ("::1", "2001:db8::1", true),
            ("198.18.0.1", "198.18.0.1", true),
            ("2001:db8::1", "2001:db8::1", true),
            ("198.18.0.2", "198.18.0.1", false),
            ("2001:db8::2", "2001:db8::1", false),
            ("::ffff:127.0.0.2", "198.18.0.1", true),
            ("::ffff:198.18.0.1", "198.18.0.1", true),
            ("198.18.0.1", "::ffff:198.18.0.1", true),
            ("::ffff:198.18.0.2", "198.18.0.1", false),
        ] {
            assert_eq!(
                admitted(&rules, &target, client.parse()?, local.parse()?).is_ok(),
                allowed,
                "{client} -> {local}"
            );
        }
        Ok(())
    }

    #[test]
    fn url_prefixes_check_normalized_and_decoded_spellings()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = "198.18.0.2".parse()?;
        let local = "198.18.0.1".parse()?;
        for (prefix, path, denied) in [
            ("/status", "/status", true),
            ("/status", "/status/child", true),
            ("/status", "/status-other", false),
            ("/status/", "/status", false),
            ("/status/", "/status/", true),
            ("/status", "/%73tatus", true),
            ("/status", "/other/../status", true),
            ("/status/child", "/status//child", true),
            ("/", "/anything", true),
        ] {
            let rules = [UrlAccess {
                prefix: prefix.into(),
                require: UrlRequirement::Local,
                match_kind: UrlMatch::Prefix,
                case_insensitive: false,
            }];
            let target = super::super::target(path).map_err(|e| e.to_string())?;
            assert_eq!(admitted(&rules, &target, client, local).is_err(), denied);
        }
        let rules = [UrlAccess {
            prefix: "/status/child".into(),
            require: UrlRequirement::Local,
            match_kind: UrlMatch::Prefix,
            case_insensitive: false,
        }];
        let mut target = super::super::target("/status//child").map_err(|e| e.to_string())?;
        assert_eq!(
            admitted(&rules, &target, local, local),
            Err(StatusCode::FORBIDDEN)
        );
        target.merge_slashes();
        assert!(admitted(&rules, &target, local, local).is_ok());
        assert!(admitted(&[], &target, client, local).is_ok());
        Ok(())
    }

    #[test]
    fn self_address_equality_preserves_ipv6_scope_and_ignores_ports()
    -> Result<(), Box<dyn std::error::Error>> {
        let rules = [UrlAccess {
            prefix: "/".into(),
            require: UrlRequirement::Local,
            match_kind: UrlMatch::Prefix,
            case_insensitive: false,
        }];
        let target = super::super::target("/status").map_err(|e| e.to_string())?;
        for (client, peer, local, allowed) in [
            ("fe80::1", "[fe80::1%2]:1234", "[fe80::1%2]:80", true),
            ("fe80::1", "[fe80::1%3]:1234", "[fe80::1%2]:80", false),
            ("fe80::1", "[fe80::2%2]:1234", "[fe80::1%2]:80", false),
            ("198.18.0.1", "127.0.0.1:1234", "198.18.0.1:80", true),
            ("2001:db8::1", "[::1]:1234", "[2001:db8::1]:80", true),
        ] {
            assert_eq!(
                check(
                    &rules,
                    &target,
                    client.parse()?,
                    false,
                    peer.parse()?,
                    local.parse()?
                )
                .is_ok(),
                allowed
            );
        }
        Ok(())
    }
}
