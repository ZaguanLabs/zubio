#![forbid(unsafe_code)]

//! Native configuration and the bounded Zubio web-server runtime.

mod agent;
mod assets;
mod auth;
mod client_ip;
pub mod config;
pub mod diagnostic;
mod digest;
pub mod fastcgi;
mod framing;
mod html_to_markdown;
mod markdown_html;
mod negotiation;
mod read_only;
mod redirect;
mod routing;
pub mod server;
mod source;
mod static_files;
mod streaming;
mod tunnel;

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
