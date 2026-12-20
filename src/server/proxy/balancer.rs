//! Shared bounded member selection. Each request chooses once; there is no replay.
use super::Pool;
use crate::config::{self, ValidatedConfig};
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
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(in crate::server) struct Group {
    members: Vec<Arc<Pool>>,
    scheduler: Mutex<Scheduler>,
    failure_statuses: Vec<StatusCode>,
    retry: Duration,
    passive_fails: u16,
    health: Option<config::HealthCheck>,
    started: AtomicBool,
}

struct Scheduler {
    members: Vec<Member>,
}
struct Member {
    enabled: bool,
    weight: i64,
    current: i64,
    healthy: bool,
    passive_until: Option<Instant>,
    consecutive_passive_fails: u16,
    passes: u16,
    fails: u16,
    selected: u64,
    failures: u64,
    health_checks: u64,
}

#[derive(serde::Serialize)]
pub(in crate::server) struct Snapshot {
    pub health_enabled: bool,
    pub members: Vec<MemberSnapshot>,
}
#[derive(serde::Serialize)]
pub(in crate::server) struct MemberSnapshot {
    pub member: usize,
    pub enabled: bool,
    pub weight: i64,
    pub healthy: bool,
    pub retry_in_ms: u64,
    pub selected: u64,
    pub passive_failures: u64,
    pub health_passes: u16,
    pub health_fails: u16,
    pub health_checks: u64,
}

impl Scheduler {
    fn new(weights: impl Iterator<Item = u16>) -> Self {
        Self {
            members: weights
                .map(|weight| Member {
                    enabled: true,
                    weight: i64::from(weight),
                    current: 0,
                    healthy: true,
                    passive_until: None,
                    consecutive_passive_fails: 0,
                    passes: 0,
                    fails: 0,
                    selected: 0,
                    failures: 0,
                    health_checks: 0,
                })
                .collect(),
        }
    }
    fn select(&mut self, available: u32, now: Instant) -> Option<usize> {
        let healthy = self
            .members
            .iter()
            .enumerate()
            .fold(0u32, |mask, (index, member)| {
                if member.enabled
                    && member.healthy
                    && member.passive_until.is_none_or(|until| now >= until)
                {
                    mask | (1u32 << index)
                } else {
                    mask
                }
            });
        let candidates = if healthy & available != 0 {
            healthy & available
        } else {
            healthy
        };
        let mut best: Option<usize> = None;
        let mut total = 0i64;
        for index in 0..self.members.len() {
            if candidates & (1u32 << index) == 0 {
                continue;
            }
            let member = &mut self.members[index];
            member.current = member.current.saturating_add(member.weight);
            total = total.saturating_add(member.weight);
            if best.is_none_or(|best| self.members[index].current > self.members[best].current) {
                best = Some(index);
            }
        }
        let index = best?;
        self.members[index].current = self.members[index].current.saturating_sub(total);
        self.members[index].selected = self.members[index].selected.saturating_add(1);
        Some(index)
    }
}

#[derive(Clone)]
pub(super) struct Attempt(Arc<AttemptState>);
struct AttemptState {
    group: Arc<Group>,
    member: usize,
    reported: AtomicBool,
    sent: AtomicBool,
    received: AtomicBool,
}

impl Attempt {
    pub(super) fn pool(&self) -> Arc<Pool> {
        self.0.group.members[self.0.member].clone()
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
            if member.consecutive_passive_fails >= self.0.group.passive_fails {
                member.passive_until = Some(Instant::now() + self.0.group.retry);
                member.consecutive_passive_fails = 0;
                member.current = 0;
                true
            } else {
                false
            }
        };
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
        member.enabled = enabled;
        member.weight = i64::from(weight);
        member.current = 0;
        Ok(())
    }

    pub(in crate::server) fn response_timeout(&self, default: u32) -> u32 {
        self.members
            .iter()
            .map(|pool| pool.options.response_timeout_seconds.unwrap_or(default))
            .max()
            .unwrap_or(default)
    }
    pub(in crate::server) fn snapshot(&self) -> Snapshot {
        let now = Instant::now();
        let scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
        Snapshot {
            health_enabled: self.health.is_some(),
            members: scheduler
                .members
                .iter()
                .enumerate()
                .map(|(index, member)| MemberSnapshot {
                    member: index,
                    enabled: member.enabled,
                    weight: member.weight,
                    healthy: member.healthy
                        && member.passive_until.is_none_or(|until| now >= until),
                    retry_in_ms: member.passive_until.map_or(0, |until| {
                        u64::try_from(until.saturating_duration_since(now).as_millis())
                            .unwrap_or(u64::MAX)
                    }),
                    selected: member.selected,
                    passive_failures: member.failures,
                    health_passes: member.passes,
                    health_fails: member.fails,
                    health_checks: member.health_checks,
                })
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
        let mut members = vec![];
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
            members.push(pool);
        }
        Ok(Arc::new(Self {
            members,
            scheduler: Mutex::new(Scheduler::new(
                group.members.iter().map(|member| member.weight),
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
            health: group.health.clone(),
            started: AtomicBool::new(false),
        }))
    }
    pub(super) fn select(self: &Arc<Self>) -> Result<Attempt, StatusCode> {
        let available = self
            .members
            .iter()
            .enumerate()
            .fold(0u32, |mask, (index, pool)| {
                if pool.available() {
                    mask | (1u32 << index)
                } else {
                    mask
                }
            });
        let member = self
            .scheduler
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .select(available, Instant::now())
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(Attempt(Arc::new(AttemptState {
            group: self.clone(),
            member,
            reported: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            received: AtomicBool::new(false),
        })))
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
        for index in 0..self.members.len() {
            let group = self.clone();
            let state = state.clone();
            let health = health.clone();
            let retired = retired.clone();
            tokio::spawn(async move {
                let mut ticks =
                    tokio::time::interval(Duration::from_secs(u64::from(health.interval_seconds)));
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        _ = ticks.tick() => {},
                    }
                    let permit = tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        permit = state.health_checks.clone().acquire_owned() => match permit { Ok(permit) => permit, Err(_) => break },
                    };
                    let outcome = tokio::select! {
                        biased;
                        _ = retired.cancelled() => break,
                        _ = state.stop.cancelled() => break,
                        result = tokio::time::timeout(Duration::from_secs(u64::from(health.timeout_seconds)), group.probe(index, &state, &health)) => result.unwrap_or(Some(false)),
                    };
                    drop(permit);
                    if let Some(passed) = outcome {
                        group.health_sample(index, passed, &health);
                    }
                }
            });
        }
    }
    fn health_sample(&self, index: usize, passed: bool, health: &config::HealthCheck) {
        let healthy = {
            let mut scheduler = self.scheduler.lock().unwrap_or_else(|p| p.into_inner());
            let member = &mut scheduler.members[index];
            member.health_checks = member.health_checks.saturating_add(1);
            if passed {
                member.passes = member.passes.saturating_add(1).min(health.passes);
                member.fails = 0;
                member.consecutive_passive_fails = 0;
                if member.passes >= health.passes {
                    member.healthy = true;
                }
            } else {
                member.fails = member.fails.saturating_add(1).min(health.fails);
                member.passes = 0;
                if member.fails >= health.fails {
                    member.healthy = false;
                    member.current = 0;
                }
            }
            member.healthy
        };
        if !healthy {
            self.members[index].discard_idle();
        }
    }
    async fn probe(
        &self,
        index: usize,
        state: &Arc<State>,
        health: &config::HealthCheck,
    ) -> Option<bool> {
        let pool = &self.members[index];
        let mut lease = match pool.acquire_now(state).await {
            Ok(lease) => lease,
            Err(StatusCode::SERVICE_UNAVAILABLE) => return None,
            Err(_) => return Some(false),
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
            Err(_) => return Some(false),
        };
        request.headers_mut().insert(
            http::header::HOST,
            match pool.authority.parse() {
                Ok(value) => value,
                Err(_) => return Some(false),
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
            Err(_) => return Some(false),
        };
        if sender.ready().await.is_err() {
            return Some(false);
        }
        let response = tokio::select! {
            biased;
            _ = bad.cancelled() => return Some(false),
            response = sender.send_request(request) => match response { Ok(response) => response, Err(_) => return Some(false) },
        };
        if bad.is_cancelled()
            || !(200..400).contains(&response.status().as_u16())
            || super::headers::framing(response.headers(), response.version()).is_err()
        {
            return Some(false);
        }
        let mut body = response.into_body();
        let mut bytes = 0usize;
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(_) => return Some(false),
            };
            if let Some(data) = frame.data_ref() {
                bytes = bytes.saturating_add(data.len());
            }
            if bytes > 16_384 {
                return Some(false);
            }
        }
        // Health sockets never retain idle global capacity between checks.
        lease.finish(false);
        Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn smooth_weights_are_shared_and_capacity_does_not_select_an_unhealthy_member() {
        let mut scheduler = Scheduler::new([3, 1].into_iter());
        let now = Instant::now();
        let mut counts = [0; 2];
        for _ in 0..400 {
            if let Some(index) = scheduler.select(3, now) {
                counts[index] += 1;
            }
        }
        assert_eq!(counts, [300, 100]);
        for _ in 0..20 {
            assert_eq!(scheduler.select(2, now), Some(1));
        }
        scheduler.members[1].healthy = false;
        assert_eq!(scheduler.select(2, now), Some(0));
        scheduler.members[0].passive_until = Some(now + Duration::from_secs(60));
        assert_eq!(scheduler.select(3, now), None);
        assert_eq!(scheduler.select(3, now + Duration::from_secs(61)), Some(0));
    }
}
