//! Shared bounded member selection. Each request chooses once; there is no replay.
use super::Pool;
use crate::config::{self, BalancePolicy, ValidatedConfig};
use crate::server::State;
use http::StatusCode;
use http_body_util::BodyExt;
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub(in crate::server) struct Group {
    name: String,
    policy: BalancePolicy,
    members: Vec<Arc<Pool>>,
    member_names: Vec<String>,
    configured_weights: Vec<u16>,
    scheduler: Mutex<Scheduler>,
    failure_statuses: Vec<StatusCode>,
    retry: Duration,
    passive_fails: u16,
    slowstart: Duration,
    preserve_state_on_reload: bool,
    health: Option<config::HealthCheck>,
    wake_health: Vec<Arc<Notify>>,
    any_ready: Arc<Notify>,
    waiters: Arc<Semaphore>,
    wait_timeout: Duration,
    started: AtomicBool,
}

struct Scheduler {
    members: Vec<Member>,
    cursor: usize,
}
struct Member {
    enabled: bool,
    backup: bool,
    draining: bool,
    weight: i64,
    current: i64,
    healthy: bool,
    passive_until: Option<Instant>,
    recovered_at: Option<Instant>,
    fast_probe: bool,
    consecutive_passive_fails: u16,
    passes: u16,
    fails: u16,
    selected: u64,
    failures: u64,
    health_checks: u64,
}

impl Member {
    fn effective_weight(&self, slowstart: Duration, now: Instant) -> i64 {
        if slowstart.is_zero() {
            return self.weight;
        }
        let Some(since) = self.recovered_at else {
            return self.weight;
        };
        let elapsed_ms = now.saturating_duration_since(since).as_millis();
        let total_ms = slowstart.as_millis();
        if total_ms == 0 || elapsed_ms >= total_ms {
            return self.weight;
        }
        let scaled = u128::try_from(self.weight)
            .unwrap_or(1)
            .saturating_mul(elapsed_ms)
            / total_ms;
        i64::try_from(scaled.max(1))
            .unwrap_or(self.weight)
            .min(self.weight)
    }
}

#[derive(serde::Serialize)]
pub(in crate::server) struct Snapshot {
    pub name: String,
    pub policy: &'static str,
    pub preserve_state_on_reload: bool,
    pub health_enabled: bool,
    pub members: Vec<MemberSnapshot>,
}
#[derive(serde::Serialize)]
pub(in crate::server) struct MemberSnapshot {
    pub member: usize,
    pub upstream: String,
    pub enabled: bool,
    pub backup: bool,
    pub draining: bool,
    pub weight: i64,
    pub effective_weight: i64,
    pub healthy: bool,
    pub retry_in_ms: u64,
    pub selected: u64,
    pub passive_failures: u64,
    pub health_passes: u16,
    pub health_fails: u16,
    pub health_checks: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Passed,
    Draining,
    Failed,
    Skipped,
}

enum SelectOutcome {
    Selected {
        index: usize,
        slowstart_ratio: Option<(u32, u32)>,
    },
    AllBusy,
    NoHealthy,
}

impl Scheduler {
    fn new(members: impl Iterator<Item = (u16, bool)>) -> Self {
        Self {
            members: members
                .map(|(weight, backup)| Member {
                    enabled: true,
                    backup,
                    draining: false,
                    weight: i64::from(weight),
                    current: 0,
                    healthy: true,
                    passive_until: None,
                    recovered_at: None,
                    fast_probe: false,
                    consecutive_passive_fails: 0,
                    passes: 0,
                    fails: 0,
                    selected: 0,
                    failures: 0,
                    health_checks: 0,
                })
                .collect(),
            cursor: 0,
        }
    }

    fn select_outcome(
        &mut self,
        available: u32,
        inflight: &[usize],
        policy: BalancePolicy,
        slowstart: Duration,
        now: Instant,
        require_available: bool,
    ) -> SelectOutcome {
        let mut primary_healthy = 0u32;
        let mut backup_healthy = 0u32;
        for (index, member) in self.members.iter_mut().enumerate() {
            if let Some(until) = member.passive_until
                && now >= until
            {
                member.passive_until = None;
                if !slowstart.is_zero() {
                    member.recovered_at = Some(now);
                }
            }
            if member.enabled
                && !member.draining
                && member.healthy
                && member.passive_until.is_none()
            {
                if member.backup {
                    backup_healthy |= 1u32 << index;
                } else {
                    primary_healthy |= 1u32 << index;
                }
            }
        }
        let healthy = if primary_healthy != 0 {
            primary_healthy
        } else {
            backup_healthy
        };
        if healthy == 0 {
            return SelectOutcome::NoHealthy;
        }
        let candidates = if healthy & available != 0 {
            healthy & available
        } else if require_available {
            return SelectOutcome::AllBusy;
        } else {
            healthy
        };
        let index = match policy {
            BalancePolicy::RoundRobin => {
                let mut best: Option<usize> = None;
                let mut total = 0i64;
                for index in 0..self.members.len() {
                    if candidates & (1u32 << index) == 0 {
                        continue;
                    }
                    let eff = self.members[index].effective_weight(slowstart, now);
                    let member = &mut self.members[index];
                    member.current = member.current.saturating_add(eff);
                    total = total.saturating_add(eff);
                    if best
                        .is_none_or(|best| self.members[index].current > self.members[best].current)
                    {
                        best = Some(index);
                    }
                }
                let Some(index) = best else {
                    return SelectOutcome::NoHealthy;
                };
                self.members[index].current = self.members[index].current.saturating_sub(total);
                index
            }
            BalancePolicy::LeastConnections => {
                // Weighted least-connections: score = (inflight + 1) * 1000 / effective_weight,
                // with completely idle members (inflight == 0) ranked first and ties rotated.
                let len = self.members.len();
                let start = self.cursor % len;
                let mut best: Option<(usize, u128)> = None;
                for offset in 0..len {
                    let index = (start + offset) % len;
                    if candidates & (1u32 << index) == 0 {
                        continue;
                    }
                    let load = u128::try_from(*inflight.get(index).unwrap_or(&0)).unwrap_or(0);
                    let eff =
                        u128::try_from(self.members[index].effective_weight(slowstart, now).max(1))
                            .unwrap_or(1);
                    let score = if load == 0 {
                        0
                    } else {
                        load.saturating_add(1).saturating_mul(1000) / eff
                    };
                    if best.is_none_or(|(_, best_score)| score < best_score) {
                        best = Some((index, score));
                    }
                }
                let Some((index, _)) = best else {
                    return SelectOutcome::NoHealthy;
                };
                self.cursor = (index + 1) % len;
                index
            }
        };
        let eff = self.members[index].effective_weight(slowstart, now);
        let weight = self.members[index].weight;
        let slowstart_ratio = (!slowstart.is_zero() && eff < weight).then_some((
            u32::try_from(eff.max(1)).unwrap_or(1),
            u32::try_from(weight.max(1)).unwrap_or(1),
        ));
        self.members[index].selected = self.members[index].selected.saturating_add(1);
        SelectOutcome::Selected {
            index,
            slowstart_ratio,
        }
    }

    #[cfg(test)]
    fn select(
        &mut self,
        available: u32,
        inflight: &[usize],
        policy: BalancePolicy,
        slowstart: Duration,
        now: Instant,
    ) -> Option<usize> {
        match self.select_outcome(available, inflight, policy, slowstart, now, false) {
            SelectOutcome::Selected { index, .. } => Some(index),
            SelectOutcome::AllBusy | SelectOutcome::NoHealthy => None,
        }
    }
}

#[derive(Clone)]
pub(super) struct Attempt(Arc<AttemptState>);
struct AttemptState {
    group: Arc<Group>,
    member: usize,
    slowstart_ratio: Option<(u32, u32)>,
    reported: AtomicBool,
    sent: AtomicBool,
    received: AtomicBool,
}

impl Attempt {
    pub(super) fn pool(&self) -> Arc<Pool> {
        self.0.group.members[self.0.member].clone()
    }
    pub(super) fn slowstart_ratio(&self) -> Option<(u32, u32)> {
        self.0.slowstart_ratio
    }
    pub(super) fn sent(&self) {
        self.0.sent.store(true, Ordering::Release);
    }
    pub(super) fn received(&self) {
        self.0.received.store(true, Ordering::Release);
    }
    pub(super) fn status(&self, status: StatusCode) {
        if self.0.group.failure_statuses.contains(&status) {
            self.fail();
        } else if !self.0.reported.load(Ordering::Acquire) {
            // Reset consecutive failure streak without setting `reported`, so a
            // subsequent framing or body error (502/504) on this response still fails.
            let mut scheduler = self
                .0
                .group
                .scheduler
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            scheduler.members[self.0.member].consecutive_passive_fails = 0;
        }
    }
    pub(super) fn error(&self, status: StatusCode, upload_complete: bool) {
        if matches!(
            status,
            StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
        ) && (!self.0.sent.load(Ordering::Acquire)
            || self.0.received.load(Ordering::Acquire)
            || upload_complete)
        {
            self.fail();
        }
    }
    pub(super) fn fail(&self) {
        if self.0.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        let evicted = {
            let mut scheduler = self
                .0
                .group
                .scheduler
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let member = &mut scheduler.members[self.0.member];
            member.failures = member.failures.saturating_add(1);
            member.consecutive_passive_fails = member.consecutive_passive_fails.saturating_add(1);
            member.fast_probe = true;
            if member.consecutive_passive_fails >= self.0.group.passive_fails {
                member.passive_until = Some(Instant::now() + self.0.group.retry);
                member.recovered_at = None;
                member.consecutive_passive_fails = 0;
                member.current = 0;
                true
            } else {
                false
            }
        };
        if let Some(wake) = self.0.group.wake_health.get(self.0.member) {
            wake.notify_one();
        }
        if evicted {
            self.0.group.members[self.0.member].discard_idle();
        }
    }
}

impl Group {
    pub(in crate::server) fn pools(&self) -> &[Arc<Pool>] {
        &self.members
    }

    /// Stops new selections only. Already selected requests finish normally.
    pub(in crate::server) fn administer(
        &self,
        index: usize,
        enabled: bool,
        weight: u16,
    ) -> Result<(), StatusCode> {
        if !(1..=1000).contains(&weight) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        let member = scheduler
            .members
            .get_mut(index)
            .ok_or(StatusCode::BAD_REQUEST)?;
        let re_enabled = !member.enabled && enabled;
        member.enabled = enabled;
        member.weight = i64::from(weight);
        member.current = 0;
        if re_enabled && !self.slowstart.is_zero() {
            member.recovered_at = Some(Instant::now());
        }
        drop(scheduler);
        if re_enabled {
            self.any_ready.notify_waiters();
        }
        Ok(())
    }

    /// Administer a member by numeric index or configured upstream name via the
    /// private control socket. Omitting `weight` retains the member's current weight.
    pub(in crate::server) fn administer_by_target(
        &self,
        target: &str,
        enabled: bool,
        weight: Option<u16>,
    ) -> Result<MemberSnapshot, StatusCode> {
        let index = if let Some(pos) = self.member_names.iter().position(|n| n == target) {
            pos
        } else {
            let parsed = target
                .parse::<usize>()
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            if parsed >= self.members.len() || parsed.to_string() != target {
                return Err(StatusCode::BAD_REQUEST);
            }
            parsed
        };
        if let Some(w) = weight
            && !(1..=1000).contains(&w)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let now = Instant::now();
        let mut scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        let member = scheduler
            .members
            .get_mut(index)
            .ok_or(StatusCode::BAD_REQUEST)?;
        let re_enabled = !member.enabled && enabled;
        member.enabled = enabled;
        if let Some(w) = weight {
            member.weight = i64::from(w);
        }
        member.current = 0;
        if re_enabled && !self.slowstart.is_zero() {
            member.recovered_at = Some(now);
        }
        let snap = self.member_snapshot(index, member, now);
        drop(scheduler);
        if re_enabled {
            self.any_ready.notify_waiters();
        }
        Ok(snap)
    }

    /// Carry over operational admin/health state across an in-process reload
    /// when `preserve_state_on_reload` is enabled. A configuration change to a
    /// member's configured weight takes precedence over runtime weight edits.
    pub(in crate::server) fn carry_over_from(&self, previous: &Group) {
        if !self.preserve_state_on_reload {
            return;
        }
        let prev = previous.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        let mut next = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        for (idx, name) in self.member_names.iter().enumerate() {
            let Some(prev_idx) = previous.member_names.iter().position(|n| n == name) else {
                continue;
            };
            let src = &prev.members[prev_idx];
            let dst = &mut next.members[idx];
            dst.enabled = src.enabled;
            if self.configured_weights[idx] == previous.configured_weights[prev_idx] {
                dst.weight = src.weight;
            }
            dst.healthy = src.healthy;
            dst.draining = src.draining;
            dst.passes = src.passes;
            dst.fails = src.fails;
            dst.passive_until = src.passive_until;
            dst.recovered_at = src.recovered_at;
            dst.fast_probe = src.fast_probe;
        }
    }

    pub(in crate::server) fn response_timeout(&self, default: u32) -> u32 {
        self.members
            .iter()
            .map(|pool| pool.options.response_timeout_seconds.unwrap_or(default))
            .max()
            .unwrap_or(default)
    }

    fn member_snapshot(&self, index: usize, member: &Member, now: Instant) -> MemberSnapshot {
        MemberSnapshot {
            member: index,
            upstream: self.member_names.get(index).cloned().unwrap_or_default(),
            enabled: member.enabled,
            backup: member.backup,
            draining: member.draining,
            weight: member.weight,
            effective_weight: member.effective_weight(self.slowstart, now),
            healthy: member.healthy
                && !member.draining
                && member.passive_until.is_none_or(|until| now >= until),
            retry_in_ms: member.passive_until.map_or(0, |until| {
                u64::try_from(until.saturating_duration_since(now).as_millis()).unwrap_or(u64::MAX)
            }),
            selected: member.selected,
            passive_failures: member.failures,
            health_passes: member.passes,
            health_fails: member.fails,
            health_checks: member.health_checks,
        }
    }

    pub(in crate::server) fn snapshot(&self) -> Snapshot {
        let now = Instant::now();
        let scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        Snapshot {
            name: self.name.clone(),
            policy: self.policy.as_str(),
            preserve_state_on_reload: self.preserve_state_on_reload,
            health_enabled: self.health.is_some(),
            members: scheduler
                .members
                .iter()
                .enumerate()
                .map(|(index, member)| self.member_snapshot(index, member, now))
                .collect(),
        }
    }
    pub(in crate::server) fn prepare(
        group: &config::Balancer,
        config: &ValidatedConfig,
        pools: &mut BTreeMap<String, Arc<Pool>>,
    ) -> io::Result<Arc<Self>> {
        if group.members.is_empty() || group.members.len() > 32 {
            return Err(io::Error::other("balancer member count rejected"));
        }
        let mut members = Vec::with_capacity(group.members.len());
        let mut member_names = Vec::with_capacity(group.members.len());
        let mut configured_weights = Vec::with_capacity(group.members.len());
        let mut wake_health = Vec::with_capacity(group.members.len());
        let any_ready = Arc::new(Notify::new());
        let mut total_waiters = 0usize;
        let mut min_wait_timeout = u32::MAX;
        for member in &group.members {
            let pool = if let Some(pool) = pools.get(&member.upstream) {
                pool.clone()
            } else {
                let upstream = config
                    .upstreams()
                    .find(|upstream| upstream.name == member.upstream)
                    .ok_or_else(|| io::Error::other("balancer member missing"))?;
                let pool = Pool::new(upstream)?;
                pools.insert(member.upstream.clone(), pool.clone());
                pool
            };
            pool.register_group_waiter(Arc::downgrade(&any_ready));
            total_waiters = total_waiters.saturating_add(pool.options.waiting_requests as usize);
            min_wait_timeout = min_wait_timeout.min(pool.options.wait_timeout_seconds);
            members.push(pool);
            member_names.push(member.upstream.clone());
            configured_weights.push(member.weight);
            wake_health.push(Arc::new(Notify::new()));
        }
        let max_waiters = total_waiters.min(config.limits().active_requests as usize);
        let wait_timeout = Duration::from_secs(u64::from(min_wait_timeout.max(1)));
        Ok(Arc::new(Self {
            name: group.name.clone(),
            policy: group.policy,
            members,
            member_names,
            configured_weights,
            scheduler: Mutex::new(Scheduler::new(
                group
                    .members
                    .iter()
                    .map(|member| (member.weight, member.backup)),
            )),
            failure_statuses: group
                .failure_statuses
                .iter()
                .copied()
                .map(StatusCode::from_u16)
                .collect::<Result<_, _>>()
                .map_err(|_| io::Error::other("balancer status rejected"))?,
            retry: Duration::from_secs(u64::from(group.retry_seconds)),
            passive_fails: group.passive_fails.max(1),
            slowstart: Duration::from_secs(u64::from(group.slowstart_seconds)),
            preserve_state_on_reload: group.preserve_state_on_reload,
            health: group.health.clone(),
            wake_health,
            any_ready,
            waiters: Arc::new(Semaphore::new(max_waiters)),
            wait_timeout,
            started: AtomicBool::new(false),
        }))
    }

    fn try_select(self: &Arc<Self>, state: &State, require_available: bool) -> SelectOutcome {
        let now = Instant::now();
        let mut ratios = [None; 32];
        if !self.slowstart.is_zero() {
            let scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
            for (index, member) in scheduler.members.iter().enumerate() {
                let eff = member.effective_weight(self.slowstart, now);
                if eff < member.weight {
                    ratios[index] = Some((
                        u32::try_from(eff.max(1)).unwrap_or(1),
                        u32::try_from(member.weight.max(1)).unwrap_or(1),
                    ));
                }
            }
        }
        let available = self
            .members
            .iter()
            .enumerate()
            .fold(0u32, |mask, (index, pool)| {
                if pool.available(state, ratios[index]) {
                    mask | (1u32 << index)
                } else {
                    mask
                }
            });
        let mut inflight = [0usize; 32];
        if self.policy == BalancePolicy::LeastConnections {
            for (index, pool) in self.members.iter().enumerate() {
                inflight[index] = pool.inflight();
            }
        }
        self.scheduler
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .select_outcome(
                available,
                &inflight[..self.members.len()],
                self.policy,
                self.slowstart,
                now,
                require_available,
            )
    }

    /// Select a healthy member with immediate capacity when possible; if every
    /// healthy member is currently saturated, wait in the shared group queue
    /// and claim the first healthy member that frees a slot (M/M/k).
    pub(super) async fn select_ready(
        self: &Arc<Self>,
        state: &State,
    ) -> Result<(Attempt, Option<u64>), StatusCode> {
        match self.try_select(state, true) {
            SelectOutcome::Selected {
                index,
                slowstart_ratio,
            } => {
                return Ok((
                    Attempt(Arc::new(AttemptState {
                        group: self.clone(),
                        member: index,
                        slowstart_ratio,
                        reported: AtomicBool::new(false),
                        sent: AtomicBool::new(false),
                        received: AtomicBool::new(false),
                    })),
                    None,
                ));
            }
            SelectOutcome::NoHealthy => return Err(StatusCode::SERVICE_UNAVAILABLE),
            SelectOutcome::AllBusy => {}
        }
        let _waiter = self
            .waiters
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let started = Instant::now();
        let deadline = started + self.wait_timeout;
        loop {
            let notified = self.any_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_select(state, true) {
                SelectOutcome::Selected {
                    index,
                    slowstart_ratio,
                } => {
                    let waited = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    return Ok((
                        Attempt(Arc::new(AttemptState {
                            group: self.clone(),
                            member: index,
                            slowstart_ratio,
                            reported: AtomicBool::new(false),
                            sent: AtomicBool::new(false),
                            received: AtomicBool::new(false),
                        })),
                        Some(waited),
                    ));
                }
                SelectOutcome::NoHealthy => return Err(StatusCode::SERVICE_UNAVAILABLE),
                SelectOutcome::AllBusy => {}
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    fn next_probe_delay(&self, index: usize, health: &config::HealthCheck, seq: u64) -> Duration {
        let fast = {
            let scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
            let m = &scheduler.members[index];
            m.fast_probe || !m.healthy || m.draining || m.fails > 0
        };
        let base_secs = if fast {
            health
                .fast_interval_seconds
                .unwrap_or(health.interval_seconds)
        } else {
            health.interval_seconds
        };
        let base_ms = u64::from(base_secs).saturating_mul(1000);
        // Add small deterministic +/-10% spread for intervals >= 4s so members
        // never synchronize into probe waves.
        if base_secs >= 4 {
            let spread = base_ms / 10;
            let hash = (index as u64)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(seq.wrapping_mul(0xbf58_476d_1ce4_e5b9));
            let offset = hash % (spread * 2 + 1);
            Duration::from_millis(base_ms.saturating_sub(spread).saturating_add(offset))
        } else {
            Duration::from_millis(base_ms)
        }
    }

    pub(in crate::server) fn start(
        self: &Arc<Self>,
        state: &Arc<State>,
        retired: &CancellationToken,
    ) {
        let Some(health) = &self.health else {
            return;
        };
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let count = self.members.len() as u64;
        let interval_ms = u64::from(health.interval_seconds).saturating_mul(1000);
        for index in 0..self.members.len() {
            let group = self.clone();
            let state = state.clone();
            let health = health.clone();
            let retired = retired.clone();
            let wake = self.wake_health[index].clone();
            // Spread initial checks across the first half-interval to avoid
            // synchronized startup/reload bursts while preserving quick feedback.
            let initial_delay = if count > 1 {
                Duration::from_millis((interval_ms / 2) * (index as u64) / count)
            } else {
                Duration::ZERO
            };
            tokio::spawn(async move {
                if !initial_delay.is_zero() {
                    tokio::select! {
                        biased;
                        _ = retired.cancelled() => return,
                        _ = state.stop.cancelled() => return,
                        _ = wake.notified() => {},
                        _ = tokio::time::sleep(initial_delay) => {},
                    }
                }
                let mut seq = 0u64;
                loop {
                    let permit = tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        permit = state.health_checks.clone().acquire_owned() => match permit {
                            Ok(permit) => permit,
                            Err(_) => break,
                        },
                    };
                    let outcome = tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        result = tokio::time::timeout(
                            Duration::from_secs(u64::from(health.timeout_seconds)),
                            group.probe(index, &state, &health),
                        ) => result.unwrap_or(ProbeOutcome::Failed),
                    };
                    drop(permit);
                    if outcome != ProbeOutcome::Skipped {
                        group.health_sample(index, outcome, &health);
                    }
                    seq = seq.wrapping_add(1);
                    let delay = group.next_probe_delay(index, &health, seq);
                    tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        _ = wake.notified() => {},
                        _ = tokio::time::sleep(delay) => {},
                    }
                }
            });
        }
    }

    fn health_sample(&self, index: usize, outcome: ProbeOutcome, health: &config::HealthCheck) {
        let now = Instant::now();
        let (discard, became_healthy) = {
            let mut scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
            let member = &mut scheduler.members[index];
            member.health_checks = member.health_checks.saturating_add(1);
            match outcome {
                ProbeOutcome::Passed => {
                    member.passes = member.passes.saturating_add(1).min(health.passes);
                    member.fails = 0;
                    member.consecutive_passive_fails = 0;
                    let mut became_healthy = false;
                    if member.passes >= health.passes {
                        let recovered = !member.healthy || member.draining;
                        member.healthy = true;
                        member.draining = false;
                        member.fast_probe = false;
                        if recovered {
                            became_healthy = true;
                            if !self.slowstart.is_zero() {
                                member.recovered_at = Some(now);
                            }
                        }
                    }
                    (false, became_healthy)
                }
                ProbeOutcome::Draining => {
                    member.draining = true;
                    member.passes = 0;
                    member.fails = 0;
                    member.fast_probe = true;
                    member.current = 0;
                    (false, false)
                }
                ProbeOutcome::Failed => {
                    member.fails = member.fails.saturating_add(1).min(health.fails);
                    member.passes = 0;
                    member.fast_probe = true;
                    if member.fails >= health.fails {
                        member.healthy = false;
                        member.recovered_at = None;
                        member.current = 0;
                        (true, false)
                    } else {
                        (false, false)
                    }
                }
                ProbeOutcome::Skipped => (false, false),
            }
        };
        if discard {
            self.members[index].discard_idle();
        }
        if became_healthy {
            self.any_ready.notify_waiters();
        }
    }

    async fn probe(
        &self,
        index: usize,
        state: &Arc<State>,
        health: &config::HealthCheck,
    ) -> ProbeOutcome {
        let pool = &self.members[index];
        let mut lease = match pool.acquire_now(state).await {
            Ok(lease) => lease,
            Err(StatusCode::SERVICE_UNAVAILABLE) => return ProbeOutcome::Skipped,
            Err(_) => return ProbeOutcome::Failed,
        };
        let (sender, upload) = super::Upload::channel(Some(0));
        sender.finish();
        drop(sender);
        let mut request = http::Request::new(upload);
        *request.method_mut() = match health.method {
            config::HealthMethod::Head => http::Method::HEAD,
            config::HealthMethod::Get => http::Method::GET,
        };
        *request.uri_mut() = match health.path.parse() {
            Ok(uri) => uri,
            Err(_) => return ProbeOutcome::Failed,
        };
        request.headers_mut().insert(
            http::header::HOST,
            match pool.authority.parse() {
                Ok(value) => value,
                Err(_) => return ProbeOutcome::Failed,
            },
        );
        request.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
        request.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("0"),
        );
        let bad = CancellationToken::new();
        let callback_bad = bad.clone();
        let count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        hyper::ext::on_informational(&mut request, move |response| {
            if count.fetch_add(1, Ordering::Relaxed) >= 8
                || response
                    .headers()
                    .contains_key(http::header::CONTENT_LENGTH)
                || response
                    .headers()
                    .contains_key(http::header::TRANSFER_ENCODING)
            {
                callback_bad.cancel();
            }
        });
        let sender = match lease.sender() {
            Ok(sender) => sender,
            Err(_) => return ProbeOutcome::Failed,
        };
        if sender.ready().await.is_err() {
            return ProbeOutcome::Failed;
        }
        let response = tokio::select! {
            biased;
            _ = bad.cancelled() => return ProbeOutcome::Failed,
            response = sender.send_request(request) => match response {
                Ok(response) => response,
                Err(_) => return ProbeOutcome::Failed,
            },
        };
        let status_code = response.status().as_u16();
        let outcome = if bad.is_cancelled()
            || super::headers::framing(response.headers(), response.version()).is_err()
        {
            return ProbeOutcome::Failed;
        } else if health.drain_status == Some(status_code) {
            ProbeOutcome::Draining
        } else if (200..400).contains(&status_code) {
            ProbeOutcome::Passed
        } else {
            return ProbeOutcome::Failed;
        };
        let mut body = response.into_body();
        let mut bytes = 0usize;
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(_) => return ProbeOutcome::Failed,
            };
            if let Some(data) = frame.data_ref() {
                bytes = bytes.saturating_add(data.len());
            }
            if bytes > 16_384 {
                return ProbeOutcome::Failed;
            }
        }
        // Health sockets never retain idle global capacity between checks.
        lease.finish(false);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smooth_weights_are_shared_and_capacity_does_not_select_an_unhealthy_member() {
        let mut scheduler = Scheduler::new([(3, false), (1, false)].into_iter());
        let now = Instant::now();
        let mut counts = [0; 2];
        for _ in 0..400 {
            if let Some(index) =
                scheduler.select(3, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now)
            {
                counts[index] += 1;
            }
        }
        assert_eq!(counts, [300, 100]);
        for _ in 0..20 {
            assert_eq!(
                scheduler.select(2, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
                Some(1)
            );
        }
        scheduler.members[1].healthy = false;
        assert_eq!(
            scheduler.select(2, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
            Some(0)
        );
        scheduler.members[0].passive_until = Some(now + Duration::from_secs(60));
        assert_eq!(
            scheduler.select(3, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
            None
        );
        assert_eq!(
            scheduler.select(
                3,
                &[0, 0],
                BalancePolicy::RoundRobin,
                Duration::ZERO,
                now + Duration::from_secs(61)
            ),
            Some(0)
        );
    }

    #[test]
    fn least_connections_prefers_idle_and_weights_inflight_load() {
        let mut scheduler = Scheduler::new([(1, false), (4, false)].into_iter());
        let now = Instant::now();
        // Both idle: rotates fairly rather than always picking heaviest weight.
        let first = scheduler.select(
            3,
            &[0, 0],
            BalancePolicy::LeastConnections,
            Duration::ZERO,
            now,
        );
        let second = scheduler.select(
            3,
            &[0, 0],
            BalancePolicy::LeastConnections,
            Duration::ZERO,
            now,
        );
        assert_eq!((first, second), (Some(0), Some(1)));
        // Member 0 has 1 inflight (score 2000), member 1 has 4 inflight with weight 4 (score 1250).
        assert_eq!(
            scheduler.select(
                3,
                &[1, 4],
                BalancePolicy::LeastConnections,
                Duration::ZERO,
                now
            ),
            Some(1)
        );
        // Member 0 has 1 inflight (score 2000), member 1 has 10 inflight with weight 4 (score 2750).
        assert_eq!(
            scheduler.select(
                3,
                &[1, 10],
                BalancePolicy::LeastConnections,
                Duration::ZERO,
                now
            ),
            Some(0)
        );
    }

    #[test]
    fn backup_members_activate_only_when_all_primaries_are_unavailable() {
        let mut scheduler = Scheduler::new([(1, false), (1, true)].into_iter());
        let now = Instant::now();
        for _ in 0..10 {
            assert_eq!(
                scheduler.select(3, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
                Some(0)
            );
        }
        scheduler.members[0].draining = true;
        assert_eq!(
            scheduler.select(3, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
            Some(1)
        );
        scheduler.members[0].draining = false;
        assert_eq!(
            scheduler.select(3, &[0, 0], BalancePolicy::RoundRobin, Duration::ZERO, now),
            Some(0)
        );
    }

    #[test]
    fn slowstart_ramps_effective_weight_linearly_after_recovery() {
        let mut scheduler = Scheduler::new([(100, false), (100, false)].into_iter());
        let start = Instant::now();
        let slowstart = Duration::from_secs(10);
        scheduler.members[0].recovered_at = Some(start);
        assert_eq!(scheduler.members[0].effective_weight(slowstart, start), 1);
        assert_eq!(
            scheduler.members[0].effective_weight(slowstart, start + Duration::from_secs(5)),
            50
        );
        assert_eq!(
            scheduler.members[0].effective_weight(slowstart, start + Duration::from_secs(10)),
            100
        );
        assert_eq!(
            scheduler.members[0].effective_weight(slowstart, start + Duration::from_secs(20)),
            100
        );
    }
}
