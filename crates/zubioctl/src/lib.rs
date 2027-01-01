#![forbid(unsafe_code)]

//! Local administration client and read-only deployment diagnostics.
use std::{io, path::Path, time::Duration};
use zubio::shared as source;
pub use zubio::{config, diagnostic};
pub mod capacity;
pub mod doctor;
pub mod explain;

fn failure(message: &str) -> io::Error {
    io::Error::other(message.to_owned())
}

/// Query the private control socket. This never starts or binds a server.
pub fn control(path: &Path, reload: bool) -> io::Result<serde_json::Value> {
    send_control(path, if reload { b"reload\n" } else { b"status\n" })
}

/// Request that the running daemon atomically reopen its configured file logs
/// (for example, from a `logrotate` `postrotate` hook).
pub fn reopen_logs(path: &Path) -> io::Result<serde_json::Value> {
    send_control(path, b"reopen-logs\n")
}

/// Inspect recent bounded malformed client request and upstream response
/// snapshots captured in memory by the running daemon.
pub fn errors(path: &Path) -> io::Result<serde_json::Value> {
    send_control(path, b"errors\n")
}

/// Enable, disable, or reweight a balancer member on the running generation
/// over the private control socket.
pub fn balancer(
    path: &Path,
    group: &str,
    member: &str,
    enabled: bool,
    weight: Option<u16>,
) -> io::Result<serde_json::Value> {
    if group.is_empty()
        || member.is_empty()
        || group.bytes().any(|b| !b.is_ascii_graphic())
        || member.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(failure("invalid balancer group or member identifier"));
    }
    let state = if enabled { "enable" } else { "disable" };
    let line = match weight {
        Some(w) => format!("balancer {group} {member} {state} {w}\n"),
        None => format!("balancer {group} {member} {state}\n"),
    };
    if line.len() > 256 {
        return Err(failure("control command exceeds length limit"));
    }
    send_control(path, line.as_bytes())
}

fn send_control(path: &Path, command: &[u8]) -> io::Result<serde_json::Value> {
    use std::{
        io::{Read, Write},
        os::unix::fs::{FileTypeExt, MetadataExt},
    };
    let config = config::load(path)
        .map_err(|_| failure("configuration rejected; use check for diagnostics"))?;
    let dir = &config.runtime().directory;
    let dir_meta = std::fs::symlink_metadata(dir)?;
    if !dir_meta.file_type().is_dir() || (dir_meta.mode() & 0o002) != 0 {
        return Err(failure(
            "runtime directory must be a non-world-writable directory",
        ));
    }
    let expected_uid = dir_meta.uid();
    let sock_path = dir.join("control.sock");
    let sock_meta = std::fs::symlink_metadata(&sock_path)?;
    if !sock_meta.file_type().is_socket() || sock_meta.uid() != expected_uid {
        return Err(failure(
            "control socket must be a non-symlink socket owned by the runtime UID",
        ));
    }
    let mut socket = std::os::unix::net::UnixStream::connect(&sock_path)?;
    let peer = rustix::net::sockopt::socket_peercred(&socket)
        .map_err(|_| failure("control socket peer credential check failed"))?;
    if peer.uid.as_raw() != expected_uid {
        return Err(failure(
            "control socket peer UID does not match runtime directory owner",
        ));
    }
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(command)?;
    let mut bytes = Vec::new();
    socket.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(failure("control response exceeds limit"));
    }
    serde_json::from_slice(&bytes).map_err(|_| failure("invalid control response"))
}
