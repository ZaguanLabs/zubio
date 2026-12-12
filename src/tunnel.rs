//! Linux WireGuard link proofs and interface-pinned TCP connections.
//! Route-netlink reads link metadata only; this never reads WireGuard keys.
use std::{io, net::SocketAddr, num::NonZeroU32, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;

pub(crate) const BUFFER_BYTES: u32 = 16 * 1024;
pub(crate) fn concurrency(blocking_tasks: u32) -> usize {
    (blocking_tasks as usize / 2).clamp(1, 2)
}

#[derive(Clone, Debug)]
pub(crate) struct Verified {
    name: Arc<str>,
    index: NonZeroU32,
}

pub(crate) fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Verified {
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.name == other.name && self.index == other.index
    }
    pub(crate) fn probe_binding(&self, ipv4: bool) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let socket = socket2::Socket::new(
                if ipv4 {
                    socket2::Domain::IPV4
                } else {
                    socket2::Domain::IPV6
                },
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            if ipv4 {
                socket.bind_device_by_index_v4(Some(self.index))
            } else {
                socket.bind_device_by_index_v6(Some(self.index))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ipv4;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard interface pinning requires Linux",
            ))
        }
    }
    pub(crate) fn prepare(name: &str) -> io::Result<Self> {
        if !valid_interface(name) {
            return Err(invalid());
        }
        #[cfg(target_os = "linux")]
        {
            let query = linux::Query::new(name, None, false)?;
            linux::timeouts(&query.fd)?;
            query.send()?;
            let link = query.receive()?;
            Ok(Self {
                name: name.into(),
                index: link,
            })
        }
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WireGuard link proofs require Linux",
        ))
    }

    pub(crate) async fn connect(
        self: &Arc<Self>,
        address: SocketAddr,
        resources: [OwnedSemaphorePermit; 3],
    ) -> io::Result<tokio::net::TcpStream> {
        #[cfg(target_os = "linux")]
        {
            use tokio::net::TcpSocket;
            let proof = self.clone();
            run_check(resources, move || {
                let query = linux::Query::new(&proof.name, Some(proof.index), false)?;
                linux::timeouts(&query.fd)?;
                query.send()?;
                if query.receive()? != proof.index {
                    return Err(invalid());
                }
                Ok(())
            })
            .await?;
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            let borrowed = socket2::SockRef::from(&socket);
            // A binding failure never falls back to an unbound connection.
            if address.is_ipv4() {
                borrowed.bind_device_by_index_v4(Some(self.index))?;
            } else {
                borrowed.bind_device_by_index_v6(Some(self.index))?;
            }
            socket.connect(address).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (address, resources);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard link proofs require Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_check(
    resources: [OwnedSemaphorePermit; 3],
    check: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let job = tokio::task::spawn_blocking(move || {
        // A timeout/cancelled waiter cannot release physical work reservations.
        let _resources = resources;
        check().map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::TimedOut, "WireGuard link proof timed out")
            } else {
                e
            }
        })
    });
    tokio::time::timeout(linux::DEADLINE, job)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard link proof timed out"))?
        .map_err(|_| io::Error::other("WireGuard proof worker failed"))?
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "WireGuard link proof rejected")
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::{
        fd::{AsFd, OwnedFd},
        net::{self, netlink::SocketAddrNetlink},
    };
    pub(super) const DEADLINE: std::time::Duration = std::time::Duration::from_millis(250);
    const SEQUENCE: u32 = 0x5a55_4249;
    const MAX_REPLY: usize = BUFFER_BYTES as usize;

    pub(super) struct Query {
        pub(super) fd: OwnedFd,
        pub(super) request: Vec<u8>,
        name: String,
    }
    impl Query {
        pub(super) fn new(
            name: &str,
            index: Option<NonZeroU32>,
            nonblocking: bool,
        ) -> io::Result<Self> {
            if !valid_interface(name) {
                return Err(invalid());
            }
            let flags = net::SocketFlags::CLOEXEC
                | if nonblocking {
                    net::SocketFlags::NONBLOCK
                } else {
                    net::SocketFlags::empty()
                };
            // Protocol zero is NETLINK_ROUTE, not generic-netlink WG_GET_DEVICE.
            let fd = net::socket_with(
                net::AddressFamily::NETLINK,
                net::SocketType::RAW,
                flags,
                None,
            )?;
            net::bind(&fd, &SocketAddrNetlink::new(0, 0))?;
            let mut request = vec![0u8; 32];
            request[4..6].copy_from_slice(&18u16.to_ne_bytes()); // RTM_GETLINK
            request[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
            request[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
            request[20..24].copy_from_slice(&index.map_or(0, NonZeroU32::get).to_ne_bytes());
            let length = 4 + name.len() + 1;
            request.extend_from_slice(&(length as u16).to_ne_bytes());
            request.extend_from_slice(&3u16.to_ne_bytes()); // IFLA_IFNAME
            request.extend_from_slice(name.as_bytes());
            request.push(0);
            while !request.len().is_multiple_of(4) {
                request.push(0);
            }
            let length = request.len() as u32;
            request[..4].copy_from_slice(&length.to_ne_bytes());
            Ok(Self {
                fd,
                request,
                name: name.into(),
            })
        }
        pub(super) fn send(&self) -> io::Result<()> {
            send(&self.fd, &self.request)
        }
        pub(super) fn receive(&self) -> io::Result<NonZeroU32> {
            receive(&self.fd, &self.name)
        }
    }

    pub(super) fn timeouts(fd: &OwnedFd) -> io::Result<()> {
        net::sockopt::set_socket_timeout(fd, net::sockopt::Timeout::Recv, Some(DEADLINE))?;
        net::sockopt::set_socket_timeout(fd, net::sockopt::Timeout::Send, Some(DEADLINE))?;
        Ok(())
    }
    pub(super) fn send(fd: impl AsFd, request: &[u8]) -> io::Result<()> {
        let count = net::sendto(
            fd,
            request,
            net::SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        if count != request.len() {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn receive(fd: impl AsFd, name: &str) -> io::Result<NonZeroU32> {
        let mut reply = vec![0u8; MAX_REPLY];
        let (count, length, sender) =
            net::recvfrom(fd, reply.as_mut_slice(), net::RecvFlags::TRUNC)?;
        let sender = sender
            .and_then(|a| SocketAddrNetlink::try_from(a).ok())
            .ok_or_else(invalid)?;
        if sender.pid() != 0 || sender.groups() != 0 || count != length || length > MAX_REPLY {
            return Err(invalid());
        }
        parse(&reply[..count], name)
    }
    fn u16_at(bytes: &[u8], at: usize) -> io::Result<u16> {
        Ok(u16::from_ne_bytes(
            bytes
                .get(at..at + 2)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?,
        ))
    }
    fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
        Ok(u32::from_ne_bytes(
            bytes
                .get(at..at + 4)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?,
        ))
    }

    fn attributes(
        mut bytes: &[u8],
        mut f: impl FnMut(u16, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        while !bytes.is_empty() {
            let length = usize::from(u16_at(bytes, 0)?);
            let kind = u16_at(bytes, 2)?;
            if length < 4 || length > bytes.len() {
                return Err(invalid());
            }
            f(kind, &bytes[4..length])?;
            let aligned = (length + 3) & !3;
            bytes = if length == bytes.len() {
                &[]
            } else {
                bytes.get(aligned..).ok_or_else(invalid)?
            };
        }
        Ok(())
    }

    fn parse(bytes: &[u8], name: &str) -> io::Result<NonZeroU32> {
        if bytes.len() > MAX_REPLY
            || bytes.len() < 16
            || u32_at(bytes, 8)? != SEQUENCE
            || u16_at(bytes, 6)? != 0
        {
            return Err(invalid());
        }
        let length = usize::try_from(u32_at(bytes, 0)?).map_err(|_| invalid())?;
        if length != bytes.len() {
            return Err(invalid());
        }
        if u16_at(bytes, 4)? == 2 {
            // NLMSG_ERROR; a success ACK was not requested.
            let error = i32::from_ne_bytes(
                bytes
                    .get(16..20)
                    .ok_or_else(invalid)?
                    .try_into()
                    .map_err(|_| invalid())?,
            );
            return Err(if error < 0 {
                io::Error::from_raw_os_error(error.checked_abs().ok_or_else(invalid)?)
            } else {
                invalid()
            });
        }
        if u16_at(bytes, 4)? != 16 || bytes.len() < 32 || bytes[16] != 0 {
            return Err(invalid());
        } // RTM_NEWLINK
        let index = u32_at(bytes, 20)?;
        if index > i32::MAX as u32 || u32_at(bytes, 24)? & 1 == 0 {
            return Err(invalid());
        } // IFF_UP
        let index = NonZeroU32::new(index).ok_or_else(invalid)?;
        let (mut found_name, mut found_kind) = (false, false);
        attributes(&bytes[32..], |kind, payload| {
            match kind & 0x3fff {
                3 => {
                    if found_name
                        || kind & 0x4000 != 0
                        || payload.strip_suffix(&[0]) != Some(name.as_bytes())
                    {
                        return Err(invalid());
                    }
                    found_name = true;
                }
                18 => {
                    if found_kind || kind & 0x4000 != 0 {
                        return Err(invalid());
                    }
                    let mut kinds = 0;
                    attributes(payload, |kind, value| {
                        if kind & 0x3fff == 1 {
                            kinds += 1;
                            if kind & 0x4000 != 0 || value != b"wireguard\0" {
                                return Err(invalid());
                            }
                        }
                        Ok(())
                    })?;
                    if kinds != 1 {
                        return Err(invalid());
                    }
                    found_kind = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        if !found_name || !found_kind {
            return Err(invalid());
        }
        Ok(index)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
            let mut a = Vec::new();
            a.extend_from_slice(&((value.len() + 4) as u16).to_ne_bytes());
            a.extend_from_slice(&kind.to_ne_bytes());
            a.extend_from_slice(value);
            while !a.len().is_multiple_of(4) {
                a.push(0);
            }
            a
        }
        fn fixture() -> Vec<u8> {
            let mut b = vec![0; 32];
            b[4..6].copy_from_slice(&16u16.to_ne_bytes());
            b[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
            b[20..24].copy_from_slice(&3u32.to_ne_bytes());
            b[24..28].copy_from_slice(&1u32.to_ne_bytes());
            b.extend(attribute(3, b"wg0\0"));
            b.extend(attribute(18, &attribute(1, b"wireguard\0")));
            let length = b.len() as u32;
            b[..4].copy_from_slice(&length.to_ne_bytes());
            b
        }
        #[test]
        fn bounded_kernel_link_metadata_requires_unique_name_kind_index_and_up_state() {
            let good = fixture();
            assert_eq!(parse(&good, "wg0").ok().map(NonZeroU32::get), Some(3));
            assert!(parse(&good, "other").is_err());
            for length in 0..good.len() {
                assert!(parse(&good[..length], "wg0").is_err());
            }
            for (offset, value) in [
                (4, 17),
                (6, 2),
                (8, 0),
                (20, 0),
                (24, 0),
                (32, 0),
                (36, b'x'),
                (44, 0),
                (48, 0),
            ] {
                let mut bad = good.clone();
                bad[offset] = value;
                assert!(parse(&bad, "wg0").is_err(), "accepted mutation at {offset}");
            }
            for extra in [
                attribute(3, b"wg0\0"),
                attribute(18, &attribute(1, b"wireguard\0")),
            ] {
                let mut bad = good.clone();
                bad.extend(extra);
                let length = bad.len() as u32;
                bad[..4].copy_from_slice(&length.to_ne_bytes());
                assert!(parse(&bad, "wg0").is_err());
            }
            let mut oversized = vec![0; MAX_REPLY + 1];
            oversized[..good.len()].copy_from_slice(&good);
            assert!(parse(&oversized, "wg0").is_err());
        }
        #[test]
        fn link_requests_never_dump_devices_or_use_wireguard_key_protocol() -> io::Result<()> {
            for name in [
                "",
                ".",
                "..",
                "longer-than-15-characters",
                "wg0/other",
                "wg0\0",
                "wg0\n",
            ] {
                assert!(!valid_interface(name));
                assert!(Query::new(name, None, true).is_err());
            }
            let query = Query::new("lo", None, true)?;
            assert_eq!(u16_at(&query.request, 4).ok(), Some(18));
            assert_eq!(u16_at(&query.request, 6).ok(), Some(1));
            assert!(Verified::prepare("lo").is_err());
            assert!(Verified::prepare("zubio_no_link").is_err());
            Ok(())
        }

        #[tokio::test]
        async fn cancelled_and_timed_out_proofs_keep_all_physical_work_reservations()
        -> io::Result<()> {
            use tokio::sync::Semaphore;
            for cancel in [false, true] {
                let quotas = [
                    Arc::new(Semaphore::new(1)),
                    Arc::new(Semaphore::new(1)),
                    Arc::new(Semaphore::new(BUFFER_BYTES as usize)),
                ];
                let resources = [
                    quotas[0]
                        .clone()
                        .try_acquire_owned()
                        .map_err(io::Error::other)?,
                    quotas[1]
                        .clone()
                        .try_acquire_owned()
                        .map_err(io::Error::other)?,
                    quotas[2]
                        .clone()
                        .try_acquire_many_owned(BUFFER_BYTES)
                        .map_err(io::Error::other)?,
                ];
                let (started, ready) = tokio::sync::oneshot::channel();
                let (release, held) = std::sync::mpsc::channel();
                let waiter = tokio::spawn(run_check(resources, move || {
                    let _ = started.send(());
                    held.recv_timeout(std::time::Duration::from_secs(3))
                        .map_err(io::Error::other)?;
                    Ok(())
                }));
                ready.await.map_err(io::Error::other)?;
                if cancel {
                    waiter.abort();
                    let _ = waiter.await;
                } else {
                    assert_eq!(
                        waiter
                            .await
                            .map_err(io::Error::other)?
                            .err()
                            .map(|e| e.kind()),
                        Some(io::ErrorKind::TimedOut)
                    );
                }
                for quota in &quotas {
                    assert_eq!(quota.available_permits(), 0);
                }
                release.send(()).map_err(io::Error::other)?;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                while quotas
                    .iter()
                    .zip([1, 1, BUFFER_BYTES as usize])
                    .any(|(quota, total)| quota.available_permits() != total)
                {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                assert_eq!(quotas[1].available_permits(), 1);
                assert_eq!(quotas[2].available_permits(), BUFFER_BYTES as usize);
            }
            Ok(())
        }

        #[tokio::test]
        async fn changed_or_non_wireguard_interface_cannot_fall_back_to_unbound_tcp()
        -> io::Result<()> {
            use tokio::sync::Semaphore;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            // Synthetic stale proof: actual link 'lo' can never validate as WG.
            let proof = Arc::new(Verified {
                name: "lo".into(),
                index: NonZeroU32::new(1).ok_or_else(invalid)?,
            });
            let quota = Arc::new(Semaphore::new(3));
            let resources = [
                quota
                    .clone()
                    .try_acquire_owned()
                    .map_err(io::Error::other)?,
                quota
                    .clone()
                    .try_acquire_owned()
                    .map_err(io::Error::other)?,
                quota
                    .clone()
                    .try_acquire_owned()
                    .map_err(io::Error::other)?,
            ];
            assert!(
                proof
                    .connect(listener.local_addr()?, resources)
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
            assert_eq!(quota.available_permits(), 3);
            Ok(())
        }
    }
}
