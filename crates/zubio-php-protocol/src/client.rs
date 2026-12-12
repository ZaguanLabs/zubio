//! Bounded local frontend exchange. Dropping an exchange cancels its PHP worker via socket EOF.

use crate::{
    protocol::validate_length,
    protocol::{Request, Response, commit, invalid},
};
use std::{io, path::Path};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::UnixStream,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

/// Perform exactly one exchange against a trusted private socket with one cumulative deadline.
/// No retries or connection pooling. Caller must keep frontend body/output reservations alive.
pub async fn execute(
    endpoint: &Path,
    request: &Request,
    deadline: Instant,
    cancelled: &CancellationToken,
) -> io::Result<Response> {
    execute_with_uid(
        endpoint,
        request,
        deadline,
        cancelled,
        rustix::process::geteuid().as_raw(),
    )
    .await
}

/// Perform a private exchange against an explicitly configured distinct non-root UID.
/// The expected UID is deployment policy, never caller-supplied HTTP metadata.
pub async fn execute_with_uid(
    endpoint: &Path,
    request: &Request,
    deadline: Instant,
    cancelled: &CancellationToken,
    expected_peer_uid: u32,
) -> io::Result<Response> {
    if expected_peer_uid == 0 || expected_peer_uid == u32::MAX {
        return Err(invalid());
    }
    request.validate()?;
    let exchange = async {
        if !endpoint.is_absolute() {
            return Err(invalid());
        }
        let mut socket = UnixStream::connect(endpoint).await?;
        if socket.peer_cred()?.uid() != expected_peer_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected PHP companion identity",
            ));
        }
        execute_on(&mut socket, request).await
    };
    tokio::select! {
        biased;
        _ = cancelled.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "PHP request cancelled")),
        result = timeout_at(deadline, exchange) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PHP exchange deadline"))?,
    }
}

/// Exchange over an already admitted transport. Caller verifies peer identity, owns its
/// quotas and enforces cancellation/deadline around this future. Never retries.
pub async fn execute_on(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &Request,
) -> io::Result<Response> {
    request.write(socket).await?;
    commit(socket).await?;
    let response = Response::read(socket).await?;
    validate_length(&response, &request.method)?;
    let mut extra = [0];
    if socket.read(&mut extra).await? != 0 {
        return Err(invalid());
    }
    Ok(response)
}
