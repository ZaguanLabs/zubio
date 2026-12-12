//! Compile literal source address policies without changing rule precedence.

use super::{Issue, args, issue, name, parent_name, rule, scalar, value};
use crate::{
    config::Access,
    discovery::{Report, Rule, SourceKind},
};
use ipnet::{IpNet, IpSubnets, Ipv4Subnets, Ipv6Subnets};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const MAX_RULES: usize = 256;
const MAX_SEGMENTS: usize = 1024;

pub(super) fn network(text: &str) -> Option<IpNet> {
    if let Some((_, prefix)) = text.split_once('/')
        && (prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let parsed = text.parse::<IpNet>().ok().or_else(|| {
        let ip = text.parse::<IpAddr>().ok()?;
        IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).ok()
    })?;
    if matches!(parsed.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
        return None;
    }
    Some(parsed.trunc())
}

fn root_location(source: &Report, r: &Rule) -> bool {
    name(source, r) == "location"
        && r.block
        && args(source, r.id) == ["/"]
        && parent_name(source, r).as_deref() == Some("virtualhost")
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    let a = args(source, r.id);
    let n = name(source, r);
    match source.source_kind {
        SourceKind::Apache => {
            if root_location(source, r) {
                return true;
            }
            let valid_parent = r
                .parent
                .and_then(|id| rule(source, id))
                .is_some_and(|r| root_location(source, r));
            valid_parent
                && !r.block
                && match n.as_str() {
                    "authmerging" => a.len() == 1 && a[0].eq_ignore_ascii_case("off"),
                    "require" => {
                        a.len() == 2
                            && a[0] == "all"
                            && matches!(a[1].as_str(), "granted" | "denied")
                            || a.len() >= 2
                                && a[0] == "ip"
                                && a[1..].iter().all(|s| network(s).is_some())
                    }
                    _ => false,
                }
        }
        SourceKind::Nginx => {
            !r.block
                && matches!(
                    parent_name(source, r).as_deref(),
                    Some("http" | "server" | "location")
                )
                && match n.as_str() {
                    "allow" | "deny" => a.len() == 1 && (a[0] == "all" || network(&a[0]).is_some()),
                    "satisfy" => a == ["all"],
                    _ => false,
                }
        }
    }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
) -> Result<(Access, BTreeSet<usize>), Issue> {
    let fail = |code, id, reason| issue(scope, id, code, reason);
    match source.source_kind {
        SourceKind::Apache => {
            let locations: Vec<_> = ids
                .iter()
                .filter_map(|id| rule(source, *id))
                .filter(|r| r.parent == Some(scope) && r.block && name(source, r) == "location")
                .collect();
            if locations.is_empty() {
                return Ok((Access::default(), BTreeSet::new()));
            }
            if locations.len() != 1 || !root_location(source, locations[0]) {
                return Err(fail(
                    "E_ACCESS_SCOPE",
                    Some(scope),
                    "require one literal root Location; overlapping/matched authorization contexts remain unresolved",
                ));
            }
            let location = locations[0].id;
            let levels = [Some(location)];
            let merging = scalar(source, scope, ids, "authmerging", &levels)?;
            if value(source, merging).is_none_or(|v| !v.eq_ignore_ascii_case("off")) {
                return Err(fail(
                    "E_ACCESS_MERGE",
                    Some(location),
                    "root Location requires explicit AuthMerging Off; merged authorization is not approximated",
                ));
            }
            let required = scalar(source, scope, ids, "require", &levels)?
                .ok_or_else(|| fail("E_ACCESS_POLICY", Some(location), "require exactly one explicit all granted/denied or literal IP authorization provider"))?;
            let a = args(source, required.id);
            let access = match a {
                [all, granted] if all == "all" && granted == "granted" => Access::default(),
                [all, denied] if all == "all" && denied == "denied" => Access {
                    allow: Some(vec![]),
                    deny: vec![],
                },
                [ip, rest @ ..] if ip == "ip" && !rest.is_empty() && rest.len() <= MAX_RULES => {
                    let nets = rest.iter().map(|s| network(s)).collect::<Option<Vec<_>>>()
                        .ok_or_else(|| fail("E_ACCESS_NETWORK", Some(required.id), "require full literal IP addresses or CIDRs; DNS, partial/dotted-mask/expression and mapped IPv6 inputs remain blocked"))?;
                    Access {
                        allow: Some(nets),
                        deny: vec![],
                    }
                }
                _ => {
                    return Err(fail(
                        "E_ACCESS_POLICY",
                        Some(required.id),
                        "authorization is outside the single-provider literal subset or exceeds 256 networks",
                    ));
                }
            };
            let mut mapped = vec![location, required.id];
            if let Some(r) = merging {
                mapped.push(r.id);
            }
            Ok((access, mapped.into_iter().collect()))
        }
        SourceKind::Nginx => {
            if value(source, scalar(source, scope, ids, "satisfy", levels)?)
                .is_some_and(|v| v != "all")
            {
                return Err(fail(
                    "E_ACCESS_MERGE",
                    Some(scope),
                    "only satisfy all is mapped; authentication/subrequest combinations remain blocked",
                ));
            }
            let mut effective = Vec::new();
            let mut mapped = Vec::new();
            for level in levels {
                let local: Vec<_> = ids
                    .iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| {
                        r.parent == *level && matches!(name(source, r).as_str(), "allow" | "deny")
                    })
                    .collect();
                mapped.extend(local.iter().map(|r| r.id));
                if !local.is_empty() {
                    effective = local;
                }
            }
            mapped.extend(
                ids.iter()
                    .filter_map(|id| rule(source, *id))
                    .filter(|r| levels.contains(&r.parent) && name(source, r) == "satisfy")
                    .map(|r| r.id),
            );
            let mut decisions = Vec::new();
            for r in effective {
                let a = args(source, r.id);
                let net = match a {
                    [all] if all == "all" => None,
                    [s] => Some(network(s).ok_or_else(|| fail("E_ACCESS_NETWORK", Some(r.id), "require full literal IP/CIDR or all; Unix, DNS, variables and mapped IPv6 rules remain blocked"))?),
                    _ => return Err(fail("E_ACCESS_POLICY", Some(r.id), "access rules require one literal argument")),
                };
                decisions.push((net, name(source, r) == "allow"));
            }
            let access = ordered(&decisions).ok_or_else(|| fail("E_ACCESS_BUDGET", Some(scope), "effective ordered policy exceeds 256 rules or supported exact compilation exceeds 256 native networks; no policy is dropped or weakened"))?;
            Ok((access, mapped.into_iter().collect()))
        }
    }
}

#[derive(Clone, Copy)]
struct Segment {
    start: u128,
    end: u128,
    decision: Option<bool>,
}

fn partition(cells: &mut Vec<Segment>, start: u128, end: u128, allow: bool) -> Option<()> {
    let mut next = Vec::with_capacity(cells.len().saturating_add(2));
    for cell in cells.iter().copied() {
        if cell.decision.is_some() || cell.end < start || end < cell.start {
            next.push(cell);
            continue;
        }
        let first = cell.start.max(start);
        let last = cell.end.min(end);
        if cell.start < first {
            next.push(Segment {
                start: cell.start,
                end: first.checked_sub(1)?,
                decision: None,
            });
        }
        next.push(Segment {
            start: first,
            end: last,
            decision: Some(allow),
        });
        if last < cell.end {
            next.push(Segment {
                start: last.checked_add(1)?,
                end: cell.end,
                decision: None,
            });
        }
        if next.len() > MAX_SEGMENTS {
            return None;
        }
    }
    if next.len() > MAX_SEGMENTS {
        return None;
    }
    *cells = next;
    Some(())
}

fn render(
    cells: &[Segment],
    v4: bool,
    desired: bool,
    default: bool,
    output: &mut Vec<IpNet>,
) -> Option<()> {
    let mut ranges: Vec<(u128, u128)> = Vec::new();
    for cell in cells
        .iter()
        .filter(|cell| cell.decision.unwrap_or(default) == desired)
    {
        if let Some(last) = ranges.last_mut()
            && last.1.checked_add(1) == Some(cell.start)
        {
            last.1 = cell.end;
        } else {
            ranges.push((cell.start, cell.end));
        }
    }
    for (start, end) in ranges {
        // Reuse the already reviewed crate's bounded, canonical CIDR iterator.
        let subnets: IpSubnets = if v4 {
            Ipv4Subnets::new(
                Ipv4Addr::from(u32::try_from(start).ok()?),
                Ipv4Addr::from(u32::try_from(end).ok()?),
                0,
            )
            .into()
        } else {
            Ipv6Subnets::new(Ipv6Addr::from(start), Ipv6Addr::from(end), 0).into()
        };
        for net in subnets {
            // Runtime peers in this address space have already become IPv4.
            if matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
                continue;
            }
            output.push(net);
            if output.len() > MAX_RULES {
                return None;
            }
        }
    }
    Some(())
}

fn apply(
    cells4: &mut Vec<Segment>,
    cells6: &mut Vec<Segment>,
    net: Option<IpNet>,
    allow: bool,
) -> Option<()> {
    match net {
        None => {
            partition(cells4, 0, u128::from(u32::MAX), allow)?;
            partition(cells6, 0, u128::MAX, allow)?;
        }
        Some(IpNet::V4(net)) => partition(
            cells4,
            u128::from(u32::from(net.network())),
            u128::from(u32::from(net.broadcast())),
            allow,
        )?,
        Some(IpNet::V6(net)) => partition(
            cells6,
            u128::from(net.network()),
            u128::from(net.broadcast()),
            allow,
        )?,
    }
    Some(())
}

fn default_hull(cells: &[Segment], v4: bool) -> Option<Option<IpNet>> {
    let first = cells.iter().find(|s| s.decision.is_none());
    let last = cells.iter().rev().find(|s| s.decision.is_none());
    let (Some(first), Some(last)) = (first, last) else {
        return Some(None);
    };
    let common = (first.start ^ last.end)
        .leading_zeros()
        .checked_sub(if v4 { 96 } else { 0 })?;
    let address = if v4 {
        IpAddr::V4(Ipv4Addr::from(u32::try_from(first.start).ok()?))
    } else {
        IpAddr::V6(Ipv6Addr::from(first.start))
    };
    Some(Some(
        IpNet::new(address, u8::try_from(common).ok()?)
            .ok()?
            .trunc(),
    ))
}

fn denied_within(source: &[Segment], hull: &[Segment]) -> Option<Vec<Segment>> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while let (Some(source), Some(hull)) = (source.get(i), hull.get(j)) {
        let start = source.start.max(hull.start);
        let end = source.end.min(hull.end);
        if start <= end && source.decision == Some(false) && hull.decision == Some(true) {
            out.push(Segment {
                start,
                end,
                decision: Some(false),
            });
            if out.len() > MAX_SEGMENTS {
                return None;
            }
        }
        if source.end <= hull.end {
            i += 1;
        } else {
            j += 1;
        }
    }
    Some(out)
}

fn mixed(rules: &[(Option<IpNet>, bool)], v4: &[Segment], v6: &[Segment]) -> Option<Access> {
    let mut hull4 = vec![Segment {
        start: 0,
        end: u128::from(u32::MAX),
        decision: None,
    }];
    let mut hull6 = vec![Segment {
        start: 0,
        end: u128::MAX,
        decision: None,
    }];
    for (net, allow) in rules {
        if *allow {
            apply(&mut hull4, &mut hull6, *net, true)?;
        }
    }
    for net in [default_hull(v4, true)?, default_hull(v6, false)?]
        .into_iter()
        .flatten()
    {
        apply(&mut hull4, &mut hull6, Some(net), true)?;
    }
    let mut allow = Vec::new();
    render(&hull4, true, true, false, &mut allow)?;
    render(&hull6, false, true, false, &mut allow)?;
    let mut deny = Vec::new();
    render(&denied_within(v4, &hull4)?, true, false, true, &mut deny)?;
    render(&denied_within(v6, &hull6)?, false, false, true, &mut deny)?;
    if allow.len().checked_add(deny.len())? > MAX_RULES {
        return None;
    }
    Some(Access {
        allow: Some(allow),
        deny,
    })
}

fn ordered(rules: &[(Option<IpNet>, bool)]) -> Option<Access> {
    if rules.len() > MAX_RULES {
        return None;
    }
    let mut v4 = vec![Segment {
        start: 0,
        end: u128::from(u32::MAX),
        decision: None,
    }];
    let mut v6 = vec![Segment {
        start: 0,
        end: u128::MAX,
        decision: None,
    }];
    for (net, allow) in rules {
        apply(&mut v4, &mut v6, *net, *allow)?;
    }
    let nets = |desired| {
        let mut out = vec![];
        render(&v4, true, desired, true, &mut out)?;
        render(&v6, false, desired, true, &mut out)?;
        Some(out)
    };
    let denied = nets(false).map(|deny| Access { allow: None, deny });
    let allowed = nets(true).map(|allow| Access {
        allow: Some(allow),
        deny: vec![],
    });
    [denied, allowed, mixed(rules, &v4, &v6)]
        .into_iter()
        .flatten()
        .min_by_key(|a| a.allow.as_ref().map_or(0, Vec::len) + a.deny.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn compare(rules: &[(Option<IpNet>, bool)], addresses: impl Iterator<Item = IpAddr>) -> Result {
        let native = ordered(rules).ok_or("fixture policy unexpectedly exceeds budget")?;
        let mut v4 = vec![Segment {
            start: 0,
            end: u128::from(u32::MAX),
            decision: None,
        }];
        let mut v6 = vec![Segment {
            start: 0,
            end: u128::MAX,
            decision: None,
        }];
        for (net, allow) in rules {
            apply(&mut v4, &mut v6, *net, *allow).ok_or("fixture partition exceeds budget")?;
        }
        let compact = mixed(rules, &v4, &v6);
        for ip in addresses {
            let source = rules
                .iter()
                .find_map(|(net, allow)| net.is_none_or(|net| net.contains(&ip)).then_some(*allow))
                .unwrap_or(true);
            assert_eq!(
                native.permits(ip),
                source,
                "address={ip} rules={rules:?} native={native:?}"
            );
            if let Some(compact) = &compact {
                assert_eq!(
                    compact.permits(ip),
                    source,
                    "mixed address={ip} rules={rules:?} native={compact:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn ordered_overlaps_and_default_allow_match_an_independent_first_match_oracle() -> Result {
        let cases = [
            vec![],
            vec![(None, false)],
            vec![
                (Some("192.0.2.7/32".parse()?), true),
                (Some("192.0.2.0/24".parse()?), false),
            ],
            vec![
                (Some("192.0.2.0/25".parse()?), false),
                (Some("192.0.2.0/24".parse()?), true),
                (None, false),
            ],
            vec![(Some("::/1".parse()?), false), (None, true)],
            vec![(
                Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128".parse()?),
                false,
            )],
            vec![
                (Some("0.0.0.0/32".parse()?), false),
                (Some("255.255.255.255/32".parse()?), false),
                (Some("2001:db8::7/128".parse()?), true),
                (None, false),
            ],
        ];
        for rules in cases {
            let v4 = (0..=255).map(|last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)));
            let v6 =
                (0u128..256).map(|last| IpAddr::V6(Ipv6Addr::from((0x2001_0db8u128 << 96) | last)));
            compare(
                &rules,
                v4.chain(v6).chain([
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V4(Ipv4Addr::BROADCAST),
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    IpAddr::V6(Ipv6Addr::from(u128::MAX)),
                ]),
            )?;
        }
        let unrestricted =
            ordered(&[(Some("192.0.2.0/24".parse()?), true)]).ok_or("missing policy")?;
        assert!(
            unrestricted.allow.is_none() && unrestricted.deny.is_empty(),
            "allow alone must not turn unmatched peers into a deny"
        );
        assert!(network("::ffff:192.0.2.1/128").is_none());
        assert!(network("10.1").is_none());
        assert!(network("192.0.2.0/255.255.255.0").is_none());
        assert!(network("192.0.2.0/+24").is_none());
        assert_eq!(network("192.0.2.7/24"), Some("192.0.2.0/24".parse()?));
        Ok(())
    }

    #[test]
    fn bounded_varied_prefixes_preserve_first_match_for_both_address_families() -> Result {
        let mut seed = 13u32;
        for _ in 0..32 {
            let mut rules = Vec::new();
            for _ in 0..16 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let ip = if seed & 1 == 0 {
                    IpAddr::V4(Ipv4Addr::from(seed))
                } else {
                    IpAddr::V6(Ipv6Addr::from((u128::from(seed) << 96) | u128::from(seed)))
                };
                let prefix = u8::try_from(seed % if ip.is_ipv4() { 33 } else { 129 })?;
                rules.push((Some(IpNet::new(ip, prefix)?.trunc()), seed & 2 == 0));
            }
            let addresses = (0..512).map(|i| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                if i % 2 == 0 {
                    IpAddr::V4(Ipv4Addr::from(seed))
                } else {
                    IpAddr::V6(Ipv6Addr::from((u128::from(seed) << 96) | u128::from(seed)))
                }
            });
            compare(&rules, addresses)?;
        }
        Ok(())
    }

    #[test]
    fn input_and_expansion_limits_block_without_approximating_the_policy() -> Result {
        assert!(ordered(&vec![(None, true); 257]).is_none());
        let mut rules = Vec::new();
        for i in 1u128..11 {
            rules.push((
                Some(IpNet::new(IpAddr::V6(Ipv6Addr::from((i << 96) | i)), 128)?),
                true,
            ));
        }
        rules.push((Some("::/1".parse()?), false));
        for i in 1u128..11 {
            rules.push((
                Some(IpNet::new(
                    IpAddr::V6(Ipv6Addr::from((1u128 << 127) | (i << 96) | i)),
                    128,
                )?),
                false,
            ));
        }
        let compact = ordered(&rules).ok_or("mixed policy should remain compact")?;
        assert!(compact.allow.is_some() && !compact.deny.is_empty());
        assert!(compact.allow.as_ref().map_or(0, Vec::len) + compact.deny.len() <= 32);
        compare(
            &rules,
            (0u128..32).flat_map(|i| {
                [
                    IpAddr::V6(Ipv6Addr::from((i << 96) | i)),
                    IpAddr::V6(Ipv6Addr::from((1u128 << 127) | (i << 96) | i)),
                ]
            }),
        )?;
        // A sparse policy spanning both sides of the implicit default hull
        // exceeds each bounded strategy. Do not promise global minimization.
        for (i, (net, _)) in rules.iter_mut().take(10).enumerate() {
            let i = u128::try_from(i)?
                .checked_add(1)
                .ok_or("fixture overflow")?;
            *net = Some(IpNet::new(
                IpAddr::V6(Ipv6Addr::from((1u128 << 126) | (i << 96) | i)),
                128,
            )?);
        }
        rules[10] = (Some("4000::/2".parse()?), false);
        assert!(
            ordered(&rules).is_none(),
            "unqualified expansion must block rather than truncate"
        );
        Ok(())
    }
}
