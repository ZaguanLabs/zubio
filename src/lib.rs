#![forbid(unsafe_code)]

//! Configuration and read-only discovery foundations for Zubio.

pub mod config;
pub mod diagnostic;
pub mod discovery;
mod routing;
pub mod server;
mod source;
mod static_files;
