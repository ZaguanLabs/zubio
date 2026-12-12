#![forbid(unsafe_code)]
//! Experimental safe-Rust wire contract. No process supervision, native code or CLI.

pub mod client;
pub mod context;
pub mod protocol;
pub mod spool;
pub mod transfer;
