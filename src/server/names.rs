//! Literal and DNS-suffix ownership in configured site order, per listener.
use std::{borrow::Cow, collections::HashMap, fmt, sync::Arc};

enum ExactNames {
    Small(Vec<(String, Vec<Owner>)>),
    Large(HashMap<String, Vec<Owner>>),
}

impl Default for ExactNames {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl ExactNames {
    fn insert(&mut self, key: String, owner: Owner) {
        match self {
            Self::Small(entries) => {
                if let Some((_, owners)) = entries.iter_mut().find(|(k, _)| k == &key) {
                    owners.push(owner);
                    return;
                }
                if entries.len() < 4 {
                    entries.push((key, vec![owner]));
                    return;
                }
                let mut map = HashMap::with_capacity(entries.len() + 1);
                for (k, v) in entries.drain(..) {
                    map.insert(k, v);
                }
                map.entry(key).or_default().push(owner);
                *self = Self::Large(map);
            }
            Self::Large(map) => {
                map.entry(key).or_default().push(owner);
            }
        }
    }

    #[inline]
    fn get(&self, name: &str) -> Option<&Vec<Owner>> {
        match self {
            Self::Small(entries) => entries.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            Self::Large(map) => map.get(name),
        }
    }
}

#[derive(Default)]
pub(super) struct Names {
    exact: ExactNames,
    suffixes: HashMap<String, Vec<Owner>>,
}

struct Owner {
    site: usize,
    listeners: u32,
}

impl Names {
    pub fn insert(&mut self, name: &str, site: usize, listeners: u32) {
        if let Some(suffix) = name.strip_prefix("*.") {
            self.suffixes
                .entry(suffix.to_ascii_lowercase())
                .or_default()
                .push(Owner { site, listeners });
        } else {
            self.exact
                .insert(name.to_ascii_lowercase(), Owner { site, listeners });
        }
    }

    #[cfg(test)]
    pub fn find(&self, name: &str, listener: usize) -> Option<usize> {
        if !crate::config::valid_hostname(name) {
            return None;
        }
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        self.find_normalized(name.as_ref(), listener)
    }

    pub fn find_normalized(&self, name: &str, listener: usize) -> Option<usize> {
        let mask = 1u32.checked_shl(u32::try_from(listener).ok()?)?;
        let owner = |owners: Option<&Vec<Owner>>| {
            owners
                .into_iter()
                .flatten()
                .filter(|owner| owner.listeners & mask != 0)
                .map(|owner| owner.site)
                .min()
        };
        let mut selected = owner(self.exact.get(name));
        if self.suffixes.is_empty() {
            return selected;
        }
        // At most one lookup per DNS label. The star requires a nonempty prefix
        // and may span labels; a suffix never matches its own apex.
        for (index, byte) in name.bytes().enumerate() {
            if byte == b'.'
                && let Some(candidate) = owner(self.suffixes.get(&name[index + 1..]))
            {
                selected = Some(selected.map_or(candidate, |current| current.min(candidate)));
            }
        }
        selected
    }

    /// RFC 6125 single-label wildcard lookup for TLS SNI and HTTPS authority matching.
    pub fn find_tls(&self, name: &str, listener: usize) -> Option<usize> {
        if !crate::config::valid_hostname(name) {
            return None;
        }
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        self.find_normalized_tls(name.as_ref(), listener)
    }

    pub fn find_normalized_tls(&self, name: &str, listener: usize) -> Option<usize> {
        let mask = 1u32.checked_shl(u32::try_from(listener).ok()?)?;
        let owner = |owners: Option<&Vec<Owner>>| {
            owners
                .into_iter()
                .flatten()
                .filter(|owner| owner.listeners & mask != 0)
                .map(|owner| owner.site)
                .min()
        };
        let mut selected = owner(self.exact.get(name));
        if self.suffixes.is_empty() {
            return selected;
        }
        if let Some(dot) = name.find('.')
            && let Some(candidate) = owner(self.suffixes.get(&name[dot + 1..]))
        {
            selected = Some(selected.map_or(candidate, |current| current.min(candidate)));
        }
        selected
    }
}

pub(super) struct Resolver {
    pub names: Names,
    pub keys: Vec<(usize, Arc<rustls::sign::CertifiedKey>)>,
}
impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("sites", &self.keys.len())
            .finish_non_exhaustive()
    }
}
impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let site = self.names.find_tls(hello.server_name()?, 0)?;
        self.keys
            .binary_search_by_key(&site, |&(s, _)| s)
            .ok()
            .map(|idx| self.keys[idx].1.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::Names;

    #[test]
    fn ordered_suffix_ownership_matches_labels_listeners_and_source_order() {
        let mut names = Names::default();
        names.insert("app.example.test", 2, 1);
        names.insert("*.example.test", 1, 1);
        names.insert("*.b.example.test", 0, 1);
        names.insert("*.example.test", 3, 2);
        for (host, listener, expected) in [
            ("app.example.test", 0, Some(1)),
            ("APP.EXAMPLE.TEST", 0, Some(1)),
            ("a.b.example.test", 0, Some(0)),
            ("b.example.test", 0, Some(1)),
            ("a.b.example.test", 1, Some(3)),
            ("example.test", 0, None),
            ("badexample.test", 0, None),
            ("a.example.test.attacker", 0, None),
            (".example.test", 0, None),
            ("a..example.test", 0, None),
            ("a.example.test.", 0, None),
            ("a.example.test", 32, None),
        ] {
            assert_eq!(names.find(host, listener), expected, "{host} / {listener}");
        }
        names.insert("app.example.test", 0, 1);
        assert_eq!(names.find("app.example.test", 0), Some(0));
        // RFC 6125 TLS wildcard matching must cover only a single left-most label.
        assert_eq!(names.find_tls("b.example.test", 1), Some(3));
        assert_eq!(names.find_tls("a.b.example.test", 1), None);
        assert_eq!(names.find_tls("a.b.example.test", 0), Some(0));
    }
}
