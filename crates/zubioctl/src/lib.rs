#![forbid(unsafe_code)]

//! Local administration client and read-only deployment diagnostics.
use std::{io, path::Path, time::Duration};
use zubio::shared as source;
pub use zubio::{config, diagnostic};
pub mod doctor;

fn failure(message: &str) -> io::Error {
    io::Error::other(message.to_owned())
}

/// Query the private control socket. This never starts or binds a server.
pub fn control(path: &Path, reload: bool) -> io::Result<serde_json::Value> {
    use std::io::{Read, Write};
    let config = config::load(path)
        .map_err(|_| failure("configuration rejected; use check for diagnostics"))?;
    let mut socket =
        std::os::unix::net::UnixStream::connect(config.runtime().directory.join("control.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(if reload { b"reload\n" } else { b"status\n" })?;
    let mut bytes = Vec::new();
    socket.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(failure("control response exceeds limit"));
    }
    serde_json::from_slice(&bytes).map_err(|_| failure("invalid control response"))
}
