//! Bounded right-to-left identity resolution, independent of socket admission.
use crate::config::{ClientIp, ClientIpHeader};
use http::{HeaderMap, StatusCode};
use std::net::IpAddr;

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

// Apache RemoteIPTrustedProxy excludes these intranet ranges and IPv6 outside
// 2000::/3. Also reject unspecified, multicast and reserved IPv4 identities.
fn public_client(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            a != 0
                && a != 10
                && a != 127
                && a < 224
                && !(a == 172 && (16..=31).contains(&b))
                && !(a == 192 && b == 168)
                && !(a == 169 && b == 254)
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

pub(crate) fn resolve(
    policy: Option<&ClientIp>,
    peer: IpAddr,
    headers: &HeaderMap,
) -> Result<IpAddr, StatusCode> {
    let peer = normalize(peer);
    let Some(policy) = policy else {
        return Ok(peer);
    };
    let trusted = |ip: IpAddr| policy.trusted_proxies.iter().any(|net| net.contains(&ip));
    if !trusted(peer) {
        return Ok(peer);
    }
    let mut values = headers.get_all(policy.header.as_str()).iter();
    let Some(value) = values.next() else {
        return Ok(peer);
    };
    if values.next().is_some() || value.as_bytes().len() > 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut current = peer;
    let mut current_trusted = true; // `peer` was verified trusted above.
    let mut count = 0;
    let mut consuming = true;
    // Cloudflare and X-Real-IP attest exactly one address; only XFF is a chain.
    if !matches!(policy.header, ClientIpHeader::ForwardedFor) && value.contains(',') {
        return Err(StatusCode::BAD_REQUEST);
    }
    for token in value.rsplit(',') {
        count += 1;
        if count > 16 {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Validate even the untrusted remainder; no parser-dependent leftovers.
        let token = token.trim_matches([' ', '\t']);
        let candidate = normalize(
            token
                .parse::<IpAddr>()
                .map_err(|_| StatusCode::BAD_REQUEST)?,
        );
        if consuming && current_trusted && public_client(candidate) {
            current = candidate;
            current_trusted = trusted(current);
        } else {
            consuming = false;
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result = std::result::Result<(), Box<dyn std::error::Error>>;
    fn policy(header: ClientIpHeader) -> std::result::Result<ClientIp, Box<dyn std::error::Error>> {
        Ok(ClientIp {
            header,
            trusted_proxies: vec!["127.0.0.0/8".parse()?, "203.0.113.0/24".parse()?],
        })
    }
    #[test]
    fn trusted_chains_stop_at_the_first_untrusted_hop_and_ignore_untrusted_senders() -> Result {
        let p = policy(ClientIpHeader::ForwardedFor)?;
        let peer = "127.0.0.1".parse()?;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "192.0.2.1, 198.51.100.7, 203.0.113.2".parse()?,
        );
        assert_eq!(
            resolve(Some(&p), peer, &headers).map_err(|status| status.to_string())?,
            "198.51.100.7".parse::<IpAddr>()?
        );
        assert_eq!(
            resolve(Some(&p), "198.51.100.9".parse()?, &headers)
                .map_err(|status| status.to_string())?,
            "198.51.100.9".parse::<IpAddr>()?
        );
        assert_eq!(
            resolve(None, peer, &headers).map_err(|status| status.to_string())?,
            peer
        );
        headers.insert("x-forwarded-for", "::ffff:198.51.100.7".parse()?);
        assert_eq!(
            resolve(Some(&p), peer, &headers).map_err(|status| status.to_string())?,
            "198.51.100.7".parse::<IpAddr>()?
        );
        for value in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.2",
            "169.254.1.2",
            "0.0.0.0",
            "224.0.0.1",
            "fc00::1",
            "::1",
            "fe80::1",
        ] {
            headers.insert("x-forwarded-for", value.parse()?);
            assert_eq!(
                resolve(Some(&p), peer, &headers).map_err(|status| status.to_string())?,
                peer,
                "{value}"
            );
        }
        Ok(())
    }
    #[test]
    fn trusted_identity_is_strict_and_bounded() -> Result {
        let peer = "127.0.0.1".parse()?;
        for header in [
            ClientIpHeader::Cloudflare,
            ClientIpHeader::RealIp,
            ClientIpHeader::ForwardedFor,
        ] {
            let p = policy(header)?;
            let mut headers = HeaderMap::new();
            for value in [
                "",
                "unknown",
                "198.51.100.1:123",
                "[2001:db8::1]",
                "198.51.100.1,,",
                "198.51.100.1,garbage",
            ] {
                headers.insert(header.as_str(), value.parse()?);
                assert_eq!(
                    resolve(Some(&p), peer, &headers),
                    Err(StatusCode::BAD_REQUEST),
                    "{header:?}: {value}"
                );
            }
            headers.insert(header.as_str(), "198.51.100.1".parse()?);
            headers.append(header.as_str(), "198.51.100.2".parse()?);
            assert_eq!(
                resolve(Some(&p), peer, &headers),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        let p = policy(ClientIpHeader::ForwardedFor)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            vec!["203.0.113.1"; 17].join(",").parse()?,
        );
        assert_eq!(
            resolve(Some(&p), peer, &headers),
            Err(StatusCode::BAD_REQUEST)
        );
        headers.insert("x-forwarded-for", " ".repeat(1025).parse()?);
        assert_eq!(
            resolve(Some(&p), peer, &headers),
            Err(StatusCode::BAD_REQUEST)
        );
        Ok(())
    }
}
