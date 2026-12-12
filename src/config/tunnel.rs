use serde::Deserialize;
use std::{
    io,
    sync::{Arc, OnceLock},
};

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    Wireguard,
}

#[derive(Debug)]
pub struct UpstreamTunnel {
    pub kind: TunnelKind,
    pub interface: String,
    verified: OnceLock<Arc<crate::tunnel::Verified>>,
}

impl UpstreamTunnel {
    pub(super) fn new(kind: TunnelKind, interface: String) -> Self {
        Self {
            kind,
            interface,
            verified: OnceLock::new(),
        }
    }

    pub fn valid_interface(name: &str) -> bool {
        crate::tunnel::valid_interface(name)
    }
    pub fn valid_address(address: std::net::SocketAddr) -> bool {
        address.port() != 0 && super::private_ip(address.ip()) && !super::loopback_ip(address.ip())
    }
    pub fn check_capacity(blocking_tasks: u32) -> usize {
        crate::tunnel::concurrency(blocking_tasks)
    }
    pub fn probe_buffer_bytes() -> u32 {
        crate::tunnel::BUFFER_BYTES
    }
    pub(crate) fn preflight(&self, ipv4: bool) -> io::Result<()> {
        let proof = Arc::new(crate::tunnel::Verified::prepare(&self.interface)?);
        proof.probe_binding(ipv4)?;
        if self
            .verified
            .get()
            .is_some_and(|previous| !previous.same(&proof))
        {
            return Err(io::Error::other("WireGuard interface identity changed"));
        }
        let _ = self.verified.set(proof);
        Ok(())
    }
    pub(crate) fn prepared(&self) -> io::Result<Arc<crate::tunnel::Verified>> {
        self.verified
            .get()
            .cloned()
            .ok_or_else(|| io::Error::other("WireGuard tunnel was not preflighted"))
    }
}
