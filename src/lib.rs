#![forbid(unsafe_code)]

//! Configuration, migration inspection and a bounded HTTP runtime for Zubio.

pub mod config;
pub mod diagnostic;
pub mod discovery;
pub mod fastcgi;
mod routing;
pub mod server;
mod source;
mod static_files;
mod streaming;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod fixtures;
