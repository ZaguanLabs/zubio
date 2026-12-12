//! Retained secrets have one global quota, monotonic expiry and cohort isolation.
use crate::config::TlsSessions;
use rustls::server::{ProducesTickets, StoresServerSessions};
use serde::Serialize;
use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_KEY: usize = 64;
const MAX_VALUE: usize = 16 * 1024;
const OVERHEAD: u64 = 1024;
const WORK: usize = 8;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key(Box<[u8]>);
impl Borrow<[u8]> for Key {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct Entry {
    secret: Zeroizing<Box<[u8]>>,
    expires: Instant,
    charge: u64,
}

#[derive(Default)]
struct Inner {
    stores: BTreeMap<u64, BTreeMap<Key, Entry>>,
    order: BTreeSet<(Instant, u64, Key)>,
    next: u64,
    bytes: u64,
    entries: u32,
    hits: u64,
    misses: u64,
}

impl Inner {
    fn remove(&mut self, id: u64, key: &[u8]) -> Option<Entry> {
        let (key, entry) = self.stores.get_mut(&id)?.remove_entry(key)?;
        self.order.remove(&(entry.expires, id, key));
        self.bytes -= entry.charge;
        self.entries -= 1;
        Some(entry)
    }

    fn oldest(&mut self) -> bool {
        let Some((_, id, key)) = self.order.pop_first() else {
            return false;
        };
        if let Some(store) = self.stores.get_mut(&id)
            && let Some(entry) = store.remove(key.0.as_ref())
        {
            self.bytes -= entry.charge;
            self.entries -= 1;
            return true;
        }
        false
    }

    fn prune(&mut self, now: Instant) {
        for _ in 0..WORK {
            if self
                .order
                .first()
                .is_none_or(|(expires, _, _)| *expires > now)
            {
                break;
            }
            self.oldest();
        }
    }
}

pub(super) struct Pool {
    policy: TlsSessions,
    inner: Mutex<Inner>,
}

#[derive(Serialize)]
pub(super) struct Snapshot {
    enabled: bool,
    healthy: bool,
    entries: u32,
    charged_bytes: u64,
    hits: u64,
    misses: u64,
}

impl Pool {
    pub fn sweep(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            let now = Instant::now();
            // A fixed maintenance slice avoids an expiry storm monopolizing IO.
            for _ in 0..256 {
                if inner
                    .order
                    .first()
                    .is_none_or(|(expiry, _, _)| *expiry > now)
                {
                    break;
                }
                inner.oldest();
            }
        }
    }
    pub fn new(policy: TlsSessions) -> Arc<Self> {
        Arc::new(Self {
            policy,
            inner: Mutex::new(Inner::default()),
        })
    }

    pub fn store(self: &Arc<Self>) -> io::Result<Arc<Store>> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("TLS session cache unavailable"))?;
        let id = inner
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("TLS cache namespace exhausted"))?;
        inner.next = id;
        inner.stores.insert(id, BTreeMap::new());
        Ok(Arc::new(Store {
            pool: self.clone(),
            id,
        }))
    }

    pub fn snapshot(&self) -> Snapshot {
        let state = self.inner.lock();
        Snapshot {
            enabled: self.policy.entries != 0,
            healthy: state.is_ok(),
            entries: state.as_ref().map_or(0, |s| s.entries),
            charged_bytes: state.as_ref().map_or(0, |s| s.bytes),
            hits: state.as_ref().map_or(0, |s| s.hits),
            misses: state.as_ref().map_or(0, |s| s.misses),
        }
    }
}

pub(super) struct Store {
    pool: Arc<Pool>,
    id: u64,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsSessionStore([redacted])")
    }
}

impl Store {
    fn put_at(&self, key: Vec<u8>, value: Vec<u8>, now: Instant) -> bool {
        let key = Zeroizing::new(key);
        let value = Zeroizing::new(value);
        if !self.can_cache() || key.is_empty() || key.len() > MAX_KEY {
            return false;
        }
        let Some(mut expires) = now.checked_add(Duration::from_secs(u64::from(
            self.pool.policy.lifetime_seconds,
        ))) else {
            return false;
        };
        let Ok(mut inner) = self.pool.inner.lock() else {
            return false;
        };
        inner.prune(now);
        if let Some(old) = inner.remove(self.id, &key) {
            // Repeated writes cannot turn the same session into an endless lease.
            expires = expires.min(old.expires);
        }
        if expires <= now || value.is_empty() || value.len() > MAX_VALUE {
            return false;
        }
        let charge = OVERHEAD + (key.len() * 2 + value.len()) as u64;
        if charge > self.pool.policy.bytes {
            return false;
        }
        for _ in 0..WORK {
            if inner.entries < self.pool.policy.entries
                && inner.bytes + charge <= self.pool.policy.bytes
            {
                break;
            }
            if !inner.oldest() {
                break;
            }
        }
        if inner.entries >= self.pool.policy.entries
            || inner.bytes + charge > self.pool.policy.bytes
        {
            return false;
        }
        let Some(store) = inner.stores.get_mut(&self.id) else {
            return false;
        };
        let key = Key(key.as_slice().into());
        store.insert(
            key.clone(),
            Entry {
                secret: Zeroizing::new(value.as_slice().into()),
                expires,
                charge,
            },
        );
        inner.order.insert((expires, self.id, key));
        inner.bytes += charge;
        inner.entries += 1;
        true
    }

    fn read_at(&self, key: &[u8], take: bool, now: Instant) -> Option<Vec<u8>> {
        if key.is_empty() || key.len() > MAX_KEY {
            return None;
        }
        let Ok(mut inner) = self.pool.inner.lock() else {
            return None;
        };
        inner.prune(now);
        let expires = inner.stores.get(&self.id)?.get(key).map(|e| e.expires);
        let value = if take || expires.is_some_and(|e| e <= now) {
            inner
                .remove(self.id, key)
                .filter(|e| e.expires > now)
                .map(|e| e.secret.to_vec())
        } else {
            inner
                .stores
                .get(&self.id)?
                .get(key)
                .map(|e| e.secret.to_vec())
        };
        if value.is_some() {
            inner.hits = inner.hits.saturating_add(1);
        } else {
            inner.misses = inner.misses.saturating_add(1);
        }
        value
    }
}

impl StoresServerSessions for Store {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.put_at(key, value, Instant::now())
    }
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read_at(key, false, Instant::now())
    }
    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read_at(key, true, Instant::now())
    }
    fn can_cache(&self) -> bool {
        self.pool.policy.entries != 0 && !self.pool.inner.is_poisoned()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.pool.inner.lock()
            && let Some(store) = inner.stores.remove(&self.id)
        {
            for (key, entry) in store {
                inner.order.remove(&(entry.expires, self.id, key));
                inner.entries -= 1;
                inner.bytes -= entry.charge;
            }
        }
    }
}

/// No stateless ticket can bypass the expiring server-side store.
#[derive(Debug)]
pub(super) struct NoTickets;
impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
mod tests;
