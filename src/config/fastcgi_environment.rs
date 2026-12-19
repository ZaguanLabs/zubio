//! Small literal application variables; CGI identity and interpreter controls stay reserved.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use zeroize::Zeroize;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct FastcgiEnvironment(BTreeMap<String, String>);

impl fmt::Debug for FastcgiEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FastcgiEnvironment")
            .field("entries", &self.0.len())
            .finish_non_exhaustive()
    }
}
impl Drop for FastcgiEnvironment {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}
impl From<BTreeMap<String, String>> for FastcgiEnvironment {
    fn from(values: BTreeMap<String, String>) -> Self {
        Self(values)
    }
}
impl FastcgiEnvironment {
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.0.iter()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn valid(&self) -> bool {
        self.0.len() <= 16
            && self
                .0
                .iter()
                .all(|(key, value)| Self::valid_variable(key, value))
            && self
                .0
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>()
                <= 4096
    }
    pub fn valid_variable(key: &str, value: &str) -> bool {
        let upper = key.to_ascii_uppercase();
        !key.is_empty()
            && key.len() <= 64
            && !key.as_bytes()[0].is_ascii_digit()
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && value.len() <= 2048
            && !value.chars().any(char::is_control)
            && ![
                "HTTP_",
                "SERVER_",
                "REMOTE_",
                "CONTENT_",
                "REQUEST_",
                "SCRIPT_",
                "DOCUMENT_",
                "PATH_",
                "GATEWAY_",
                "REDIRECT_",
                "FCGI_",
                "PHP_",
                "LD_",
                "DYLD_",
                "GLIBC_",
                "MALLOC_",
                "LC_",
            ]
            .iter()
            .any(|prefix| upper.starts_with(prefix))
            && ![
                "HTTPS",
                "PATH",
                "IFS",
                "SHELL",
                "HOME",
                "USER",
                "LOGNAME",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "AUTH_TYPE",
                "QUERY_STRING",
                "PHPRC",
                "PHPINIDIR",
                "ENV",
                "BASH_ENV",
                "BASHOPTS",
                "SHELLOPTS",
                "ZDOTDIR",
                "GCONV_PATH",
                "LANG",
                "LANGUAGE",
                "LOCPATH",
                "TMPDIR",
                "TMP",
                "TEMP",
            ]
            .contains(&upper.as_str())
    }
}
