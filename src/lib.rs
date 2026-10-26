#![forbid(unsafe_code)]

//! Configuration, migration inspection and a bounded HTTP runtime for Zubio.

pub mod config;
pub mod diagnostic;
pub mod discovery;
pub mod doctor;
pub mod fastcgi;
mod framing;
pub mod migration;
mod redirect;
mod routing;
pub mod server;
mod source;
mod static_files;
mod streaming;
pub mod verify;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod fixtures;
