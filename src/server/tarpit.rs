//! Opt-in synthetic responses with separate admission and bounded reputation.

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep},
};

use super::{PeerKey, seconds};
use crate::{
    config::{Limits, TarpitLimits},
    static_files::Representation,
    streaming::Payload,
};

type Key = (usize, PeerKey);
#[derive(Clone, Copy)]
struct Entry {
    expires: Instant,
    used: Instant,
}

#[derive(Default)]
struct Reputation {
    generation: u64,
    entries: BTreeMap<Key, Entry>,
    expiry: BTreeSet<(Instant, Key)>,
    usage: BTreeSet<(Instant, Key)>,
}
impl Reputation {
    fn remove(&mut self, key: Key) {
        if let Some(entry) = self.entries.remove(&key) {
            self.expiry.remove(&(entry.expires, key));
            self.usage.remove(&(entry.used, key));
        }
    }
    fn observe(
        &mut self,
        generation: u64,
        key: Key,
        tag: bool,
        policy: TarpitLimits,
        now: Instant,
    ) -> bool {
        if generation < self.generation {
            return false;
        }
        if generation != self.generation {
            self.entries.clear();
            self.expiry.clear();
            self.usage.clear();
            self.generation = generation;
        }
        // Bound cleanup work per request, including a wave of simultaneous expiry.
        for _ in 0..16 {
            let Some(&(expires, key)) = self.expiry.first() else {
                break;
            };
            if expires > now {
                break;
            }
            self.remove(key);
        }
        let existing = self
            .entries
            .get(&key)
            .copied()
            .filter(|entry| entry.expires > now);
        if existing.is_some() || self.entries.contains_key(&key) {
            self.remove(key);
        }
        if !tag && existing.is_none() {
            return false;
        }
        if policy.reputation_entries == 0 {
            return false;
        }
        if self.entries.len() >= policy.reputation_entries as usize
            && let Some(&(_, oldest)) = self.usage.first()
        {
            self.remove(oldest);
        }
        let expires = if tag {
            now + seconds(policy.reputation_ttl_seconds)
        } else if let Some(entry) = existing {
            entry.expires
        } else {
            return false;
        };
        self.entries.insert(key, Entry { expires, used: now });
        self.expiry.insert((expires, key));
        self.usage.insert((now, key));
        true
    }
}

pub(super) struct Pool {
    policy: TarpitLimits,
    reservation: u32,
    capacity: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    peers: Mutex<BTreeMap<PeerKey, u32>>,
    reputation: Mutex<Reputation>,
    reputation_len: AtomicUsize,
    tagged_sites: AtomicU64,
    tagged_high: AtomicUsize,
    admitted: AtomicU64,
    rejected: AtomicU64,
    canary_hits: AtomicU64,
    reputation_hits: AtomicU64,
}
#[derive(Serialize)]
pub(super) struct Snapshot {
    active: usize,
    capacity: u32,
    buffer_reserved_bytes: u32,
    buffer_capacity_bytes: u32,
    per_stream_buffer_bytes: u32,
    admitted: u64,
    rejected: u64,
    canary_hits: u64,
    reputation_hits: u64,
    reputation_entries: usize,
    reputation_generation: u64,
}
impl Pool {
    pub(super) fn new(limits: &Limits) -> io::Result<Arc<Self>> {
        let policy = limits.tarpit;
        Ok(Arc::new(Self {
            policy,
            reservation: TarpitLimits::reservation(limits)
                .ok_or_else(|| io::Error::other("tarpit reservation exceeds platform"))?,
            capacity: Arc::new(Semaphore::new(policy.concurrency as usize)),
            buffers: Arc::new(Semaphore::new(policy.buffered_bytes as usize)),
            peers: Mutex::new(BTreeMap::new()),
            reputation: Mutex::new(Reputation::default()),
            reputation_len: AtomicUsize::new(0),
            tagged_sites: AtomicU64::new(0),
            tagged_high: AtomicUsize::new(0),
            admitted: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            canary_hits: AtomicU64::new(0),
            reputation_hits: AtomicU64::new(0),
        }))
    }
    pub(super) fn divert(&self, generation: u64, site: usize, peer: IpAddr, tag: bool) -> bool {
        if self.policy.concurrency == 0 || self.policy.reputation_entries == 0 {
            return false;
        }
        if !tag {
            if self.reputation_len.load(Ordering::Acquire) == 0 {
                return false;
            }
            if site < 64 {
                if self.tagged_sites.load(Ordering::Acquire) & (1u64 << site) == 0 {
                    return false;
                }
            } else if self.tagged_high.load(Ordering::Acquire) == 0 {
                return false;
            }
        }
        let key = PeerKey::from_ip(peer);
        let mut guard = self.reputation.lock().unwrap_or_else(|p| p.into_inner());
        let tagged = guard.observe(generation, (site, key), tag, self.policy, Instant::now());
        self.reputation_len
            .store(guard.entries.len(), Ordering::Release);
        if guard.entries.is_empty() {
            self.tagged_sites.store(0, Ordering::Release);
            self.tagged_high.store(0, Ordering::Release);
        } else if tag && tagged {
            if site < 64 {
                self.tagged_sites.fetch_or(1u64 << site, Ordering::Release);
            } else {
                self.tagged_high.fetch_add(1, Ordering::Release);
            }
        }
        drop(guard);
        if tag {
            self.canary_hits.fetch_add(1, Ordering::Relaxed);
        } else if tagged {
            self.reputation_hits.fetch_add(1, Ordering::Relaxed);
        }
        tagged
    }
    pub(super) fn acquire(self: &Arc<Self>, peer: IpAddr) -> Result<Lease, StatusCode> {
        let key = PeerKey::from_ip(peer);
        let result = (|| {
            let permit = self.capacity.clone().try_acquire_owned().map_err(|_| ())?;
            let buffer = self
                .buffers
                .clone()
                .try_acquire_many_owned(self.reservation)
                .map_err(|_| ())?;
            let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            if peers.get(&key).copied().unwrap_or(0) >= self.policy.per_peer {
                return Err(());
            }
            *peers.entry(key).or_default() += 1;
            Ok(Lease {
                pool: self.clone(),
                peer: key,
                _permit: permit,
                _buffer: buffer,
                deadline: Instant::now() + seconds(self.policy.max_duration_seconds),
            })
        })();
        if result.is_ok() {
            self.admitted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
        result.map_err(|()| StatusCode::TOO_MANY_REQUESTS)
    }
    pub(super) fn snapshot(&self) -> Snapshot {
        let reputation = self.reputation.lock().unwrap_or_else(|p| p.into_inner());
        Snapshot {
            active: self.policy.concurrency as usize - self.capacity.available_permits(),
            capacity: self.policy.concurrency,
            buffer_capacity_bytes: self.policy.buffered_bytes,
            per_stream_buffer_bytes: self.reservation,
            buffer_reserved_bytes: self
                .policy
                .buffered_bytes
                .saturating_sub(self.buffers.available_permits() as u32),
            admitted: self.admitted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            canary_hits: self.canary_hits.load(Ordering::Relaxed),
            reputation_hits: self.reputation_hits.load(Ordering::Relaxed),
            reputation_entries: reputation.entries.len(),
            reputation_generation: reputation.generation,
        }
    }
}

pub(super) struct Lease {
    pool: Arc<Pool>,
    peer: PeerKey,
    _permit: OwnedSemaphorePermit,
    _buffer: OwnedSemaphorePermit,
    pub deadline: Instant,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut peers = self.pool.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = peers.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                peers.remove(&self.peer);
            }
        }
    }
}
impl Lease {
    pub(super) fn representation(&self, head: bool) -> Representation {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let payload = if head {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            Payload::Empty
        } else {
            Payload::Stream(
                Drip {
                    timer: Box::pin(tokio::time::sleep_until(Instant::now())),
                    interval: seconds(self.pool.policy.drip_interval_seconds),
                    deadline: self.deadline,
                }
                .boxed_unsync(),
            )
        };
        Representation {
            local_error: false,
            status: StatusCode::FORBIDDEN,
            headers,
            payload,
            close: true,
        }
    }
}

struct Drip {
    timer: Pin<Box<Sleep>>,
    interval: std::time::Duration,
    deadline: Instant,
}
impl Body for Drip {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        let now = Instant::now();
        if now >= self.deadline {
            return Poll::Ready(None);
        }
        let next = (now + self.interval).min(self.deadline);
        self.timer.as_mut().reset(next);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"<!-- -->")))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    fn ip(n: u8) -> IpAddr {
        std::net::Ipv4Addr::new(127, 0, 0, n).into()
    }
    fn key(n: u8) -> PeerKey {
        PeerKey::from_ip(ip(n))
    }
    #[test]
    fn reputation_is_site_scoped_lru_bounded_and_does_not_extend_ttl_on_lookup() {
        let policy = TarpitLimits {
            reputation_entries: 2,
            reputation_ttl_seconds: 10,
            ..TarpitLimits::default()
        };
        let now = Instant::now();
        let mut cache = Reputation::default();
        assert!(cache.observe(1, (0, key(1)), true, policy, now));
        assert!(!cache.observe(1, (1, key(1)), false, policy, now));
        assert!(cache.observe(1, (0, key(2)), true, policy, now + seconds(1)));
        assert!(cache.observe(1, (0, key(1)), false, policy, now + seconds(2)));
        assert!(cache.observe(1, (0, key(3)), true, policy, now + seconds(3)));
        assert!(!cache.observe(1, (0, key(2)), false, policy, now + seconds(3)));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.expiry.len(), 2);
        assert_eq!(cache.usage.len(), 2);
        assert!(cache.observe(1, (0, key(1)), false, policy, now + seconds(9)));
        assert!(!cache.observe(1, (0, key(1)), false, policy, now + seconds(10)));
        assert!(cache.observe(1, (0, key(3)), false, policy, now + seconds(10)));
        assert!(!cache.observe(2, (0, key(3)), false, policy, now + seconds(10)));
        assert!(!cache.observe(1, (0, key(1)), true, policy, now + seconds(10)));
        assert!(cache.entries.is_empty());
        assert!(cache.expiry.is_empty());
        assert!(cache.usage.is_empty());
    }
    #[test]
    fn reputation_expiry_cleanup_has_a_fixed_work_bound_and_indexes_never_grow() {
        let policy = TarpitLimits {
            reputation_entries: 128,
            reputation_ttl_seconds: 1,
            ..TarpitLimits::default()
        };
        let now = Instant::now();
        let mut cache = Reputation::default();
        for n in 0..128 {
            assert!(cache.observe(1, (0, key(n)), true, policy, now));
        }
        assert!(!cache.observe(1, (1, key(1)), false, policy, now + seconds(2)));
        assert_eq!(cache.entries.len(), 112);
        for n in 0..255 {
            cache.observe(1, (0, key(n)), true, policy, now + seconds(2));
        }
        assert_eq!(cache.entries.len(), 128);
        assert_eq!(cache.expiry.len(), 128);
        assert_eq!(cache.usage.len(), 128);
    }
    #[test]
    fn slot_peer_and_byte_quotas_are_independent_and_cancelled_leases_return_all() -> Result {
        let mut limits = Limits::default();
        let reservation = TarpitLimits::reservation(&limits).ok_or("reservation overflow")?;
        limits.tarpit = TarpitLimits {
            concurrency: 2,
            per_peer: 1,
            buffered_bytes: reservation * 2,
            ..TarpitLimits::default()
        };
        let pool = Pool::new(&limits)?;
        let first = pool.acquire(ip(1)).map_err(|_| "first admission")?;
        assert!(pool.acquire(ip(1)).is_err());
        let second = pool.acquire(ip(2)).map_err(|_| "second admission")?;
        assert!(pool.acquire(ip(3)).is_err());
        assert_eq!(pool.snapshot().active, 2);
        assert_eq!(pool.snapshot().buffer_reserved_bytes, reservation * 2);
        drop(first);
        drop(second);
        assert_eq!(pool.snapshot().active, 0);
        assert_eq!(pool.snapshot().buffer_reserved_bytes, 0);
        assert!(
            pool.peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );
        limits.tarpit.buffered_bytes = reservation;
        let pool = Pool::new(&limits)?;
        let first = pool.acquire(ip(1)).map_err(|_| "byte admission")?;
        assert!(pool.acquire(ip(2)).is_err());
        assert_eq!(pool.snapshot().active, 1);
        drop(first);
        assert!(pool.acquire(ip(2)).is_ok());
        assert_eq!(pool.snapshot().active, 0);
        Ok(())
    }
}
