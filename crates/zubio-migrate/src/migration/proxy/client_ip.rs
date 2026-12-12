//! Literal RemoteIP trust boundaries; lists are captured and fingerprinted.
use super::{args, issue, name, parent_name, rule, scalar, value};
use crate::{
    config,
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::{collections::BTreeSet, net::IpAddr};

fn header(value: &str) -> Option<config::ClientIpHeader> {
    match value.to_ascii_lowercase().as_str() {
        "cf-connecting-ip" => Some(config::ClientIpHeader::Cloudflare),
        "x-real-ip" => Some(config::ClientIpHeader::RealIp),
        "x-forwarded-for" => Some(config::ClientIpHeader::ForwardedFor),
        _ => None,
    }
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || r.block
        || !(r.parent.is_none() || parent_name(source, r).as_deref() == Some("virtualhost"))
    {
        return false;
    }
    let a = args(source, r.id);
    match name(source, r).as_str() {
        "remoteipheader" => a.len() == 1 && header(&a[0]).is_some(),
        "remoteiptrustedproxy" => !a.is_empty() && a.len() <= 256,
        "remoteiptrustedproxylist" => a.len() == 1 && source.proxy_data.contains_key(&r.id),
        _ => false,
    }
}

type Mapping = (Option<config::ClientIp>, BTreeSet<usize>);

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    contract: Option<&str>,
) -> Result<Mapping, Issue> {
    let rules: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| supports(source, r))
        .collect();
    let fail = |rule, code, reason| issue(scope, rule, code, reason);
    if rules.is_empty() {
        return if contract.is_none() {
            Ok((None, BTreeSet::new()))
        } else {
            Err(fail(
                None,
                "E_REMOTEIP_CONTRACT",
                "client-IP contract has no qualified source policy",
            ))
        };
    }
    if contract != Some("zubio_remoteip_v1") {
        return Err(fail(
            None,
            "E_REMOTEIP_CONTRACT",
            "source client identity requires explicit zubio_remoteip_v1 policy",
        ));
    }
    let h = scalar(source, scope, ids, "remoteipheader", &[None, Some(scope)])?;
    let h = value(source, h).and_then(header).ok_or_else(|| {
        fail(
            None,
            "E_REMOTEIP_POLICY",
            "one effective supported RemoteIPHeader is required",
        )
    })?;
    // Apache replaces the global trust array when the vhost declares its own.
    let local = rules
        .iter()
        .any(|r| r.parent == Some(scope) && name(source, r) != "remoteipheader");
    let level = if local { Some(scope) } else { None };
    let mut networks = BTreeSet::new();
    for r in &rules {
        if r.parent != level || name(source, r) == "remoteipheader" {
            continue;
        }
        let tokens: Box<dyn Iterator<Item = &str> + '_> =
            if name(source, r) == "remoteiptrustedproxylist" {
                Box::new(
                    source
                        .proxy_data
                        .get(&r.id)
                        .ok_or_else(|| {
                            fail(
                                Some(r.id),
                                "E_REMOTEIP_SOURCE",
                                "trusted proxy asset is missing",
                            )
                        })?
                        .0
                        .lines()
                        .flat_map(|line| line.split('#').next().unwrap_or("").split_whitespace()),
                )
            } else {
                Box::new(args(source, r.id).iter().map(String::as_str))
            };
        let mut count = 0usize;
        for token in tokens {
            count += 1;
            if count > 256 {
                return Err(fail(
                    Some(r.id),
                    "E_REMOTEIP_NETWORK",
                    "trust declaration exceeds 256 numeric networks",
                ));
            }
            let net = token.parse::<ipnet::IpNet>().ok().or_else(|| token.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
                .filter(|net| net.prefix_len() > 0 && net.addr() == net.network() && !matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()))
                .ok_or_else(|| fail(Some(r.id), "E_REMOTEIP_NETWORK", "trust lists require canonical numeric nonzero CIDRs or literal IPs; DNS and mapped networks are unsupported"))?;
            networks.insert(net);
            if networks.len() > 256 {
                return Err(fail(
                    Some(r.id),
                    "E_REMOTEIP_NETWORK",
                    "combined trust networks exceed the native bound",
                ));
            }
        }
        if count == 0 {
            return Err(fail(
                Some(r.id),
                "E_REMOTEIP_NETWORK",
                "trust declarations must not be empty",
            ));
        }
    }
    if networks.is_empty() {
        return Err(fail(
            None,
            "E_REMOTEIP_NETWORK",
            "trust-all defaults are forbidden; explicit trusted proxies are required",
        ));
    }
    Ok((
        Some(config::ClientIp {
            header: h,
            trusted_proxies: networks.into_iter().collect(),
        }),
        rules.iter().map(|r| r.id).collect(),
    ))
}
