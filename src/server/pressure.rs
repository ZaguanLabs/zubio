//! Optional site admission and process-wide idle pool reclamation.
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use super::State;
use crate::config::ValidatedConfig;

pub(super) struct SiteBudget {
    active: AtomicU32,
    limit: u32,
}

impl SiteBudget {
    pub(super) fn build(config: &ValidatedConfig) -> Option<Box<[Self]>> {
        config
            .sites()
            .any(|site| site.limits.active_requests.is_some())
            .then(|| {
                config
                    .sites()
                    .map(|site| Self {
                        active: AtomicU32::new(0),
                        limit: site.limits.active_requests.unwrap_or(0),
                    })
                    .collect()
            })
    }

    pub(super) fn acquire(&self) -> bool {
        self.limit == 0
            || self
                .active
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    (current < self.limit).then_some(current + 1)
                })
                .is_ok()
    }

    pub(super) fn release(&self) {
        if self.limit != 0 {
            self.active.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Enter below 10% free. Aim for 20% free before leaving pressure mode.
/// A retired connection's task releases the actual permits asynchronously.
pub(super) async fn reclaim(state: Arc<State>) {
    let sockets = state.limits.upstream_connections as usize;
    let bytes = state.limits.buffered_bytes as usize;
    let cost = state.limits.socket_reservation() as usize;
    let mut active = false;
    let mut cursor = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let free = state.upstream_connections.available_permits();
        let spare = state.buffers.available_permits();
        if !active && free >= sockets.div_ceil(10) && spare >= bytes.div_ceil(10) {
            continue;
        }
        let shortage = sockets
            .div_ceil(5)
            .saturating_sub(free)
            .max(bytes.div_ceil(5).saturating_sub(spare).div_ceil(cost));
        active = shortage > 0;
        if !active || free == sockets {
            continue;
        }
        let generation = state.generation();
        let pools = &generation.idle_pools;
        let mut retired = 0;
        for _ in 0..pools.len().min(16) {
            cursor %= pools.len();
            let pool = &pools[cursor];
            cursor += 1;
            if pool.retire_one_idle() {
                retired += 1;
                if retired == shortage.min(4) {
                    break;
                }
            }
        }
        if retired != 0 {
            state
                .stats
                .0
                .idle_pool_retirements
                .fetch_add(retired as u64, Ordering::Relaxed);
        }
    }
}

/// Periodic maintenance for pools with `idle_decay_seconds` or reusable
/// FastCGI idle sockets. Runs only when at least one pool opts in.
pub(super) fn sweep_pools(state: &State) {
    let generation = state.generation();
    let now = tokio::time::Instant::now();
    let mut decayed = 0u64;
    for pool in &generation.decay_pools {
        decayed = decayed.saturating_add(pool.decay_idle(now) as u64);
    }
    if decayed != 0 {
        state
            .stats
            .0
            .idle_pool_retirements
            .fetch_add(decayed, Ordering::Relaxed);
    }
    for pool in &generation.reusable_raw_pools {
        pool.reap_expired_raw(now);
    }
}
