use serde::{Deserialize, Serialize};

/// Global retained TLS session budget shared by all cohorts and generations.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TlsSessions {
    pub entries: u32,
    pub bytes: u64,
    pub lifetime_seconds: u32,
}

impl Default for TlsSessions {
    fn default() -> Self {
        Self {
            entries: 256,
            bytes: 1024 * 1024,
            lifetime_seconds: 300,
        }
    }
}

impl TlsSessions {
    pub(crate) fn valid(&self) -> bool {
        self.entries <= 4096
            && self.bytes <= 64 * 1024 * 1024
            && (self.entries == 0 || self.bytes >= 2048)
            && (1..=86400).contains(&self.lifetime_seconds)
    }
}
