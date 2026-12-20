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
