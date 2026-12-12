//! Exact deployment approvals for direct private TCP proxy destinations.
use super::{HandlerPlan, issue, paths};
use crate::{
    config,
    discovery::SourceKind,
    migration::{Issue, ProxyTunnel},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
};

pub(super) type Map = BTreeMap<SocketAddr, String>;

pub(super) fn plan(
    kind: SourceKind,
    scope: usize,
    approvals: Vec<ProxyTunnel>,
    handler: &HandlerPlan,
    proxies: &[paths::Plan],
) -> Result<Map, Issue> {
    if approvals.is_empty() {
        return Ok(Map::new());
    }
    let fail = |reason| issue(scope, None, "E_PROXY_TUNNEL", reason);
    if kind != SourceKind::Apache || approvals.len() > 16 {
        return Err(fail(
            "explicit tunnel approvals require Apache direct proxy targets and at most 16 exact addresses",
        ));
    }
    let mut endpoints = Vec::new();
    if let HandlerPlan::Proxy {
        endpoint, fallback, ..
    } = handler
    {
        if *fallback {
            return Err(fail(
                "native tunnel approvals cannot change retained Apache transport",
            ));
        }
        endpoints.push(endpoint);
    }
    for proxy in proxies {
        endpoints.extend(proxy.direct_endpoints().ok_or_else(||fail("balanced groups need a separate shared tunnel-policy qualification; direct approvals cannot alter group members"))?);
    }
    let actual: BTreeSet<_> = endpoints
        .into_iter()
        .filter_map(|e| match e {
            config::Endpoint::Tcp { address }
                if config::UpstreamTunnel::valid_address(*address) =>
            {
                Some(*address)
            }
            _ => None,
        })
        .collect();
    let mut result = Map::new();
    for approval in approvals {
        match approval.kind {
            config::TunnelKind::Wireguard => {}
        }
        if !config::UpstreamTunnel::valid_address(approval.address)
            || !config::UpstreamTunnel::valid_interface(&approval.interface)
            || !actual.contains(&approval.address)
            || result
                .insert(approval.address, approval.interface)
                .is_some()
        {
            return Err(fail(
                "tunnel approvals require unique actual non-loopback private TCP addresses and literal interfaces; unused, foreign or ambiguous approvals are rejected",
            ));
        }
    }
    if actual.iter().any(|address| !result.contains_key(address)) {
        return Err(fail(
            "every remote direct proxy destination needs an exact typed tunnel approval",
        ));
    }
    Ok(result)
}

pub(super) fn emit(
    text: &mut String,
    endpoint: &config::Endpoint,
    tunnels: &Map,
) -> io::Result<()> {
    if let config::Endpoint::Tcp { address } = endpoint
        && let Some(interface) = tunnels.get(address)
    {
        let quoted = config::quote(interface);
        text.push_str(&format!("    tunnel wireguard {quoted}\n"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn proxy(address: SocketAddr) -> HandlerPlan {
        HandlerPlan::Proxy {
            endpoint: config::Endpoint::Tcp { address },
            authority: address.to_string(),
            authority_policy: config::ProxyAuthority::Configured,
            original: false,
            fallback: false,
            pool: super::super::closed_pool(),
        }
    }
    fn approval(address: SocketAddr, interface: &str) -> ProxyTunnel {
        ProxyTunnel {
            kind: config::TunnelKind::Wireguard,
            address,
            interface: interface.into(),
        }
    }
    #[test]
    fn exact_endpoint_approvals_emit_typed_transport_and_reject_unused_or_unsafe_choices()
    -> io::Result<()> {
        let address: SocketAddr = "10.77.0.2:3000".parse().map_err(io::Error::other)?;
        let handler = proxy(address);
        let map = plan(
            SourceKind::Apache,
            1,
            vec![approval(address, "wg0")],
            &handler,
            &[],
        )
        .map_err(|_| io::Error::other("mapping failed"))?;
        let mut output = String::new();
        emit(&mut output, &config::Endpoint::Tcp { address }, &map)?;
        assert!(output.contains("tunnel wireguard \"wg0\""));
        for (kind, values) in [
            (SourceKind::Nginx, vec![approval(address, "wg0")]),
            (
                SourceKind::Apache,
                vec![approval(address, "wg0"), approval(address, "wg1")],
            ),
            (SourceKind::Apache, vec![approval(address, "../wg0")]),
            (
                SourceKind::Apache,
                vec![approval(
                    "10.77.0.2:3001".parse().map_err(io::Error::other)?,
                    "wg0",
                )],
            ),
            (
                SourceKind::Apache,
                vec![approval(
                    "127.0.0.1:3000".parse().map_err(io::Error::other)?,
                    "wg0",
                )],
            ),
            (
                SourceKind::Apache,
                vec![approval(
                    "198.51.100.1:3000".parse().map_err(io::Error::other)?,
                    "wg0",
                )],
            ),
        ] {
            assert!(plan(kind, 1, values, &handler, &[]).is_err());
        }
        assert!(
            plan(
                SourceKind::Apache,
                1,
                vec![approval(address, "wg0")],
                &HandlerPlan::Absent,
                &[]
            )
            .is_err()
        );
        let empty = plan(SourceKind::Apache, 1, vec![], &handler, &[])
            .map_err(|_| io::Error::other("default failed"))?;
        let mut output = String::new();
        emit(&mut output, &config::Endpoint::Tcp { address }, &empty)?;
        assert!(output.is_empty());
        Ok(())
    }
}
