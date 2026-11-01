#![forbid(unsafe_code)]

//! Conservative offline Apache/nginx inspection and migration.
use zubio::shared as source;
use zubio::shared as routing;
pub use zubio::{config, diagnostic};
pub mod discovery;
pub mod migration;
