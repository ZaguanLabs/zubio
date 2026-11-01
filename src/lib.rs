#![forbid(unsafe_code)]

//! Native configuration and the bounded Zubio web-server runtime.

pub mod config;
pub mod diagnostic;
pub mod fastcgi;
mod framing;
mod redirect;
mod routing;
pub mod server;
mod source;
mod static_files;
mod streaming;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod fixtures;

/// Native policy and safe I/O reused by separate operator tools.
/// This module contains no migration, verification or diagnostic implementation.
pub mod shared {
    pub use crate::framing::response;
    pub use crate::routing::{path_prefix, protected, script_source};
    pub use crate::source::{ReadRoot, read_bounded};
}
