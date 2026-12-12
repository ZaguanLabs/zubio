#![forbid(unsafe_code)]
//! Experimental bounded PHP companion. No dependency on the web-server runtime.

pub use zubio_php_protocol::client;
pub use zubio_php_protocol::context;
pub use zubio_php_protocol::protocol;
mod entrypoints;
pub mod supervisor;
