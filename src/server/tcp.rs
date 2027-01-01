//! Safe Linux/POSIX TCP socket tuning and hard-close helpers.
//!
//! All calls use reviewed safe wrappers in `rustix` and `socket2` with
//! best-effort fallback for optional kernel tuning parameters so older kernels
//! or constrained sandboxes never fail closed on advisory socket options.

use std::{io, time::Duration};

const MIN_NOTSENT_LOWAT: u32 = 16 * 1024;
const MAX_NOTSENT_LOWAT: u32 = 32 * 1024;
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_RETRIES: u32 = 3;

/// Apply advisory listener socket options prior to `listen()`.
pub(super) fn configure_listener(socket: &socket2::Socket) {
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::net::sockopt::set_tcp_quickack(socket, true);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// Configure an accepted frontend TCP socket for low latency and bounded
/// kernel transmit queues.
pub(super) fn configure_frontend(
    socket: &tokio::net::TcpStream,
    progress_timeout_seconds: u32,
    stream_buffer_bytes: u32,
) {
    let _ = socket.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::net::sockopt::set_tcp_quickack(socket, true);
        let lowat = stream_buffer_bytes.clamp(MIN_NOTSENT_LOWAT, MAX_NOTSENT_LOWAT);
        let _ = socket2::SockRef::from(socket).set_tcp_notsent_lowat(lowat);
        let user_timeout_ms = progress_timeout_seconds.max(1).saturating_mul(1000);
        let _ = rustix::net::sockopt::set_tcp_user_timeout(socket, user_timeout_ms);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (progress_timeout_seconds, stream_buffer_bytes);
}

/// Configure a freshly dialed upstream TCP socket. Mandatory transport options
/// (`TCP_NODELAY` and `SO_KEEPALIVE` when requested) propagate errors; kernel
/// tuning options remain best-effort.
pub(super) fn configure_upstream(
    socket: &tokio::net::TcpStream,
    tcp_keepalive: bool,
    timeout_seconds: u32,
    stream_buffer_bytes: u32,
) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let sock = socket2::SockRef::from(socket);
    if tcp_keepalive {
        sock.set_keepalive(true)?;
        #[cfg(target_os = "linux")]
        {
            let _ = rustix::net::sockopt::set_tcp_keepidle(socket, KEEPALIVE_IDLE);
            let _ = rustix::net::sockopt::set_tcp_keepintvl(socket, KEEPALIVE_INTERVAL);
            let _ = rustix::net::sockopt::set_tcp_keepcnt(socket, KEEPALIVE_RETRIES);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::net::sockopt::set_tcp_quickack(socket, true);
        let lowat = stream_buffer_bytes.clamp(MIN_NOTSENT_LOWAT, MAX_NOTSENT_LOWAT);
        let _ = sock.set_tcp_notsent_lowat(lowat);
        let user_timeout_ms = timeout_seconds.max(1).saturating_mul(1000);
        let _ = rustix::net::sockopt::set_tcp_user_timeout(socket, user_timeout_ms);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (timeout_seconds, stream_buffer_bytes);
    Ok(())
}

/// Set `SO_LINGER(0)` so closing an admission-rejected or abusive socket emits
/// an immediate `RST` instead of consuming kernel `TIME_WAIT` slots.
pub(super) fn abort_close(socket: &tokio::net::TcpStream) {
    let _ = socket2::SockRef::from(socket).set_linger(Some(Duration::ZERO));
}

/// Transport hook allowing protocol layers (e.g., H2 glitch termination) to
/// arm `SO_LINGER(0)` on the underlying TCP socket without owning it directly.
pub(super) trait AbortClose {
    fn abort_close(&self);
}

impl AbortClose for tokio::net::TcpStream {
    fn abort_close(&self) {
        abort_close(self);
    }
}

impl AbortClose for tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    fn abort_close(&self) {
        abort_close(self.get_ref().0);
    }
}

#[cfg(test)]
impl AbortClose for tokio::io::Empty {
    fn abort_close(&self) {}
}

#[cfg(test)]
impl AbortClose for tokio::io::DuplexStream {
    fn abort_close(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configures_frontend_upstream_and_abort_linger_options() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (client, accepted) =
            tokio::try_join!(tokio::net::TcpStream::connect(addr), listener.accept())?;
        let (server, _) = accepted;

        configure_frontend(&server, 15, 65_536);
        assert!(server.nodelay()?);

        configure_upstream(&client, true, 20, 65_536)?;
        assert!(client.nodelay()?);
        let sock = socket2::SockRef::from(&client);
        assert!(sock.keepalive()?);

        #[cfg(target_os = "linux")]
        {
            assert_eq!(rustix::net::sockopt::tcp_user_timeout(&server)?, 15_000);
            assert_eq!(rustix::net::sockopt::tcp_user_timeout(&client)?, 20_000);
            assert_eq!(
                socket2::SockRef::from(&server).tcp_notsent_lowat()?,
                MAX_NOTSENT_LOWAT
            );
            assert_eq!(rustix::net::sockopt::tcp_keepidle(&client)?, KEEPALIVE_IDLE);
            assert_eq!(
                rustix::net::sockopt::tcp_keepintvl(&client)?,
                KEEPALIVE_INTERVAL
            );
            assert_eq!(
                rustix::net::sockopt::tcp_keepcnt(&client)?,
                KEEPALIVE_RETRIES
            );
        }

        abort_close(&server);
        assert_eq!(
            socket2::SockRef::from(&server).linger()?,
            Some(Duration::ZERO)
        );
        Ok(())
    }
}
