use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use http::{HeaderValue, StatusCode};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::Instant,
};

use super::Upload;
use crate::config::{Endpoint, Pool as Options, Upstream};
use crate::server::{State, metrics::SwRate, seconds};

pub(in crate::server) struct Pool {
    tunnel: Option<Arc<crate::tunnel::Verified>>,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    pub(super) authority: String,
    pub(super) authority_header: HeaderValue,
    pub(super) options: Options,
    endpoint: Endpoint,
    capacity: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    idle: Mutex<Vec<Connection>>,
    idle_raw: Mutex<Vec<RawConnection>>,
    ready: Notify,
    group_notify: OnceLock<Weak<Notify>>,
    extra_group_notifiers: Mutex<Vec<Weak<Notify>>>,
    has_extra_group_notifiers: AtomicBool,
    created: Instant,
    used: AtomicUsize,
    peak_used: AtomicUsize,
    est_need: AtomicUsize,
    last_decay_ms: AtomicU64,
    idle_decayed: AtomicU64,
    connect_attempts: AtomicU64,
    connect_failures: ConnectFailures,
    queue: Queue,
    pub(super) connects: AtomicU64,
    pub(super) exchanges: AtomicU64,
    pub(super) reuses: AtomicU64,
    pub(super) stale_idle_retries: AtomicU64,
    connect_us: SwRate<256>,
    queue_us: SwRate<256>,
    ttfb_us: SwRate<256>,
}

#[derive(serde::Serialize)]
pub(in crate::server) struct Snapshot {
    connections: usize,
    idle: usize,
    waiting: usize,
    connects: u64,
    connect_attempts: u64,
    connect_failures: FailureSnapshot,
    reuses: u64,
    stale_idle_retries: u64,
    idle_decayed: u64,
    responses_complete: u64,
    avg_connect_us: u64,
    avg_queue_us: u64,
    avg_ttfb_us: u64,
    queue: QueueSnapshot,
}

#[derive(Default)]
struct Queue {
    waits: AtomicU64,
    completed: AtomicU64,
    timed_out: AtomicU64,
    cancelled: AtomicU64,
    rejected: AtomicU64,
    total_wait_ns: AtomicU64,
    max_wait_ns: AtomicU64,
}

#[derive(serde::Serialize)]
struct QueueSnapshot {
    waits: u64,
    completed: u64,
    timed_out: u64,
    cancelled: u64,
    rejected: u64,
    total_wait_ns: u64,
    max_wait_ns: u64,
}

enum QueueOutcome {
    Completed,
    TimedOut,
    Cancelled,
}

struct Queued<'a> {
    queue: &'a Queue,
    rate: &'a SwRate<256>,
    started: Instant,
    outcome: QueueOutcome,
}

impl Queue {
    fn snapshot(&self) -> QueueSnapshot {
        QueueSnapshot {
            waits: self.waits.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            timed_out: self.timed_out.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            total_wait_ns: self.total_wait_ns.load(Ordering::Relaxed),
            max_wait_ns: self.max_wait_ns.load(Ordering::Relaxed),
        }
    }
    fn entered<'a>(&'a self, rate: &'a SwRate<256>) -> Queued<'a> {
        let started = Instant::now();
        self.waits.fetch_add(1, Ordering::Relaxed);
        Queued {
            queue: self,
            rate,
            started,
            outcome: QueueOutcome::Cancelled,
        }
    }
}

impl Queued<'_> {
    fn finish(mut self, outcome: QueueOutcome) -> u64 {
        self.outcome = outcome;
        u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}
impl Drop for Queued<'_> {
    fn drop(&mut self) {
        let elapsed_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.queue
            .total_wait_ns
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        self.queue
            .max_wait_ns
            .fetch_max(elapsed_ns, Ordering::Relaxed);
        self.rate.record(elapsed_ns / 1000);
        match self.outcome {
            QueueOutcome::Completed => &self.queue.completed,
            QueueOutcome::TimedOut => &self.queue.timed_out,
            QueueOutcome::Cancelled => &self.queue.cancelled,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct ConnectFailures {
    not_found: AtomicU64,
    permission_denied: AtomicU64,
    refused: AtomicU64,
    backlog: AtomicU64,
    resource: AtomicU64,
    timeout: AtomicU64,
    invalid_path: AtomicU64,
    other: AtomicU64,
}

#[derive(serde::Serialize)]
struct FailureSnapshot {
    not_found: u64,
    permission_denied: u64,
    refused: u64,
    backlog: u64,
    resource: u64,
    timeout: u64,
    invalid_path: u64,
    other: u64,
}

impl ConnectFailures {
    fn snapshot(&self) -> FailureSnapshot {
        FailureSnapshot {
            not_found: self.not_found.load(Ordering::Relaxed),
            permission_denied: self.permission_denied.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            backlog: self.backlog.load(Ordering::Relaxed),
            resource: self.resource.load(Ordering::Relaxed),
            timeout: self.timeout.load(Ordering::Relaxed),
            invalid_path: self.invalid_path.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
        }
    }
    fn record(&self, error: &io::Error) {
        use rustix::io::Errno;
        let counter = match error.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => &self.not_found,
            Some(Errno::ACCESS | Errno::PERM) => &self.permission_denied,
            Some(Errno::CONNREFUSED) => &self.refused,
            Some(Errno::AGAIN) => &self.backlog,
            Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => &self.resource,
            Some(Errno::TIMEDOUT) => &self.timeout,
            Some(Errno::NOTDIR | Errno::NOTSOCK | Errno::NAMETOOLONG) => &self.invalid_path,
            _ => &self.other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

struct Resources {
    _global: Option<OwnedSemaphorePermit>,
    _pool: Option<OwnedSemaphorePermit>,
    _buffer: Option<OwnedSemaphorePermit>,
    pool: Weak<Pool>,
}
impl Drop for Resources {
    fn drop(&mut self) {
        drop(self._global.take());
        drop(self._pool.take());
        drop(self._buffer.take());
        if let Some(pool) = self.pool.upgrade() {
            pool.notify_available();
        }
    }
}

struct ActiveGuard {
    pool: Arc<Pool>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.pool.used.fetch_sub(1, Ordering::AcqRel);
        self.pool.notify_available();
    }
}

struct RawConnection {
    io: Tracked,
    returned: Instant,
}

struct Connection {
    sender: SendRequest<Upload>,
    task: AbortHandle,
    activity: Arc<crate::fastcgi::ActivityClock>,
    idle_deadline: Arc<AtomicU64>,
    timed_out: Arc<AtomicBool>,
    created: Instant,
    exchanges: u32,
    returned: Instant,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Lease {
    connection: Option<Connection>,
    _active: ActiveGuard,
    reused: bool,
    queue_us: Option<u64>,
    connect_us: Option<u64>,
    pub(super) pool: Arc<Pool>,
}

impl Pool {
    pub(super) fn register_group_waiter(&self, notify: Weak<Notify>) {
        if let Err(notify) = self.group_notify.set(notify) {
            self.extra_group_notifiers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(notify);
            self.has_extra_group_notifiers
                .store(true, Ordering::Release);
        }
    }

    fn notify_available(&self) {
        self.ready.notify_one();
        if let Some(weak) = self.group_notify.get()
            && let Some(notify) = weak.upgrade()
        {
            notify.notify_one();
        }
        if self.has_extra_group_notifiers.load(Ordering::Acquire) {
            let mut guard = self
                .extra_group_notifiers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.retain(|weak| {
                if let Some(notify) = weak.upgrade() {
                    notify.notify_one();
                    true
                } else {
                    false
                }
            });
        }
    }

    fn try_claim_active(self: &Arc<Self>, limit: usize) -> Option<ActiveGuard> {
        let prev = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < limit).then_some(current + 1)
            })
            .ok()?;
        self.peak_used.fetch_max(prev + 1, Ordering::Relaxed);
        Some(ActiveGuard { pool: self.clone() })
    }

    fn claim_active_unbounded(self: &Arc<Self>) -> ActiveGuard {
        let prev = self.used.fetch_add(1, Ordering::AcqRel);
        self.peak_used.fetch_max(prev + 1, Ordering::Relaxed);
        ActiveGuard { pool: self.clone() }
    }

    pub(super) fn effective_max_connections(
        &self,
        state: &State,
        slowstart_ratio: Option<(u32, u32)>,
    ) -> usize {
        let max_conn = self.options.connections as usize;
        let base = match (self.options.min_connections, self.options.full_connections) {
            (Some(min), Some(full)) => {
                let min = (min as usize).min(max_conn);
                let full = (full as usize).max(1);
                let global_active = state.active_requests();
                if global_active >= full {
                    max_conn
                } else {
                    let span = max_conn.saturating_sub(min);
                    let scaled =
                        (span as u128).saturating_mul(global_active as u128) / (full as u128);
                    min.saturating_add(usize::try_from(scaled).unwrap_or(span))
                        .min(max_conn)
                }
            }
            _ => max_conn,
        };
        if let Some((eff, weight)) = slowstart_ratio
            && weight > 0
            && eff < weight
        {
            let scaled = (base as u128).saturating_mul(u128::from(eff)) / u128::from(weight);
            usize::try_from(scaled).unwrap_or(base).max(1).min(base)
        } else {
            base
        }
    }

    pub(in crate::server) fn has_idle_decay(&self) -> bool {
        self.options.idle_decay_seconds.is_some()
    }
    pub(in crate::server) fn has_idle_reuse(&self) -> bool {
        self.options.reuse && self.options.idle_connections > 0
    }
    pub(super) fn record_ttfb(&self, us: u64) {
        self.ttfb_us.record(us);
    }
    pub(in crate::server) fn response_timeout(&self, default: u32) -> u32 {
        self.options.response_timeout_seconds.unwrap_or(default)
    }
    /// Approximate active + waiting load on this pool (excluding idle sockets).
    pub(super) fn inflight(&self) -> usize {
        let waiting = (self.options.waiting_requests as usize)
            .saturating_sub(self.waiters.available_permits());
        self.used.load(Ordering::Relaxed).saturating_add(waiting)
    }
    pub(super) fn available(&self, state: &State, slowstart_ratio: Option<(u32, u32)>) -> bool {
        let limit = self.effective_max_connections(state, slowstart_ratio);
        if self.used.load(Ordering::Acquire) >= limit {
            return false;
        }
        self.capacity.available_permits() != 0
            || self
                .idle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|connection| !connection.sender.is_closed())
            || !self
                .idle_raw
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
    }
    pub(super) fn discard_idle(&self) {
        let dropped_http = {
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *idle)
        };
        let dropped_raw = {
            let mut idle_raw = self.idle_raw.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *idle_raw)
        };
        drop(dropped_http);
        drop(dropped_raw);
        self.ready.notify_waiters();
    }
    pub(in crate::server) fn retire_one_idle(&self) -> bool {
        // Contention means someone is borrowing or returning a socket.
        // Skip that pool and drop the driver handle outside the lock.
        if let Ok(mut idle) = self.idle.try_lock()
            && !idle.is_empty()
        {
            let candidate = idle.swap_remove(0);
            drop(idle);
            let live = !candidate.sender.is_closed();
            drop(candidate);
            return live;
        }
        if let Ok(mut idle_raw) = self.idle_raw.try_lock()
            && !idle_raw.is_empty()
        {
            let candidate = idle_raw.swap_remove(0);
            drop(idle_raw);
            drop(candidate);
            return true;
        }
        false
    }

    /// Exponentially decay surplus idle connections during quiet periods so
    /// bursty pools release sockets and buffers before global pressure hits.
    pub(in crate::server) fn decay_idle(&self, now: Instant) -> usize {
        let Some(interval_secs) = self.options.idle_decay_seconds else {
            return 0;
        };
        let interval_ms = u64::from(interval_secs).saturating_mul(1000);
        let now_ms = u64::try_from(now.saturating_duration_since(self.created).as_millis())
            .unwrap_or(u64::MAX);
        let prev_ms = self.last_decay_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev_ms) < interval_ms {
            return 0;
        }
        if self
            .last_decay_ms
            .compare_exchange(prev_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return 0;
        }
        let current_used = self.used.load(Ordering::Relaxed);
        let peak = self
            .peak_used
            .swap(current_used, Ordering::AcqRel)
            .max(current_used);
        let prev_est = self.est_need.load(Ordering::Relaxed);
        let next_est = prev_est.saturating_add(peak) / 2;
        self.est_need.store(next_est, Ordering::Relaxed);
        let keep_idle = peak.max(next_est).saturating_sub(current_used);

        let mut retired = 0usize;
        let dropped_http = {
            if let Ok(mut idle) = self.idle.try_lock() {
                let mut to_drop = Vec::new();
                if idle.len() > keep_idle {
                    let drop_count = (idle.len() - keep_idle).div_ceil(2);
                    for _ in 0..drop_count {
                        if let Some(conn) = idle.pop() {
                            to_drop.push(conn);
                        }
                    }
                }
                to_drop
            } else {
                Vec::new()
            }
        };
        retired += dropped_http.len();
        drop(dropped_http);

        let dropped_raw = {
            if let Ok(mut idle_raw) = self.idle_raw.try_lock() {
                let mut to_drop = Vec::new();
                if idle_raw.len() > keep_idle {
                    let drop_count = (idle_raw.len() - keep_idle).div_ceil(2);
                    for _ in 0..drop_count {
                        if let Some(conn) = idle_raw.pop() {
                            to_drop.push(conn);
                        }
                    }
                }
                to_drop
            } else {
                Vec::new()
            }
        };
        retired += dropped_raw.len();
        drop(dropped_raw);

        if retired != 0 {
            self.idle_decayed
                .fetch_add(retired as u64, Ordering::Relaxed);
        }
        retired
    }

    /// Reap expired or peer-closed idle raw (FastCGI) connections outside the lock.
    pub(in crate::server) fn reap_expired_raw(&self, now: Instant) {
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let max_age = seconds(self.options.max_age_seconds);
        let expired = {
            let Ok(mut idle_raw) = self.idle_raw.try_lock() else {
                return;
            };
            if idle_raw.is_empty() {
                return;
            }
            let mut stale = Vec::new();
            let mut i = 0;
            while i < idle_raw.len() {
                let keep = now.duration_since(idle_raw[i].returned) < idle_timeout
                    && now.duration_since(idle_raw[i].io.created) < max_age
                    && idle_raw[i].io.is_idle_clean();
                if keep {
                    i += 1;
                } else {
                    stale.push(idle_raw.swap_remove(i));
                }
            }
            stale
        };
        drop(expired);
    }

    pub(super) async fn acquire_now(
        self: &Arc<Self>,
        state: &Arc<State>,
    ) -> Result<Lease, StatusCode> {
        let active = self.claim_active_unbounded();
        if let Some(connection) = self.take_idle() {
            self.reuses.fetch_add(1, Ordering::Relaxed);
            return Ok(Lease {
                connection: Some(connection),
                _active: active,
                reused: true,
                queue_us: None,
                connect_us: None,
                pool: self.clone(),
            });
        }
        let permit = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.connect(state, permit, active, None).await
    }
    pub(in crate::server) fn snapshot(&self) -> Snapshot {
        let now = Instant::now();
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let max_age = seconds(self.options.max_age_seconds);
        let idle_http = self
            .idle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|connection| !connection.sender.is_closed())
            .count();
        let idle_raw = self
            .idle_raw
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|connection| {
                now.duration_since(connection.returned) < idle_timeout
                    && now.duration_since(connection.io.created) < max_age
            })
            .count();
        Snapshot {
            connections: self.options.connections as usize - self.capacity.available_permits(),
            idle: idle_http + idle_raw,
            waiting: self.options.waiting_requests as usize - self.waiters.available_permits(),
            connects: self.connects.load(Ordering::Relaxed),
            connect_attempts: self.connect_attempts.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.snapshot(),
            reuses: self.reuses.load(Ordering::Relaxed),
            stale_idle_retries: self.stale_idle_retries.load(Ordering::Relaxed),
            idle_decayed: self.idle_decayed.load(Ordering::Relaxed),
            responses_complete: self.exchanges.load(Ordering::Relaxed),
            avg_connect_us: self.connect_us.avg(),
            avg_queue_us: self.queue_us.avg(),
            avg_ttfb_us: self.ttfb_us.avg(),
            queue: self.queue.snapshot(),
        }
    }
    pub(in crate::server) fn new(upstream: &Upstream) -> io::Result<Arc<Self>> {
        let tls = upstream
            .tls
            .as_ref()
            .map(|tls| {
                crate::config::load_upstream_tls(tls, &upstream.protocol)
                    .map_err(|_| io::Error::other("upstream TLS material rejected"))
            })
            .transpose()?;
        let authority = upstream.authority.clone().unwrap_or_default();
        let authority_header =
            HeaderValue::from_str(&authority).unwrap_or_else(|_| HeaderValue::from_static(""));
        Ok(Arc::new(Self {
            tunnel: upstream.tunnel.as_ref().map(|t| t.prepared()).transpose()?,
            tls,
            authority,
            authority_header,
            options: upstream.pool.clone(),
            endpoint: upstream.endpoint.clone(),
            capacity: Arc::new(Semaphore::new(upstream.pool.connections as usize)),
            waiters: Arc::new(Semaphore::new(upstream.pool.waiting_requests as usize)),
            idle: Mutex::new(Vec::new()),
            idle_raw: Mutex::new(Vec::new()),
            ready: Notify::new(),
            group_notify: OnceLock::new(),
            extra_group_notifiers: Mutex::new(Vec::new()),
            has_extra_group_notifiers: AtomicBool::new(false),
            created: Instant::now(),
            used: AtomicUsize::new(0),
            peak_used: AtomicUsize::new(0),
            est_need: AtomicUsize::new(0),
            last_decay_ms: AtomicU64::new(0),
            idle_decayed: AtomicU64::new(0),
            connect_attempts: AtomicU64::new(0),
            connect_failures: ConnectFailures::default(),
            queue: Queue::default(),
            connects: AtomicU64::new(0),
            exchanges: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
            stale_idle_retries: AtomicU64::new(0),
            connect_us: SwRate::new(),
            queue_us: SwRate::new(),
            ttfb_us: SwRate::new(),
        }))
    }

    pub(super) async fn acquire_with_scale(
        self: &Arc<Self>,
        state: &Arc<State>,
        slowstart_ratio: Option<(u32, u32)>,
    ) -> Result<Lease, StatusCode> {
        let limit = self.effective_max_connections(state, slowstart_ratio);
        if let Some(active) = self.try_claim_active(limit) {
            if let Some(connection) = self.take_idle() {
                self.reuses.fetch_add(1, Ordering::Relaxed);
                return Ok(Lease {
                    connection: Some(connection),
                    _active: active,
                    reused: true,
                    queue_us: None,
                    connect_us: None,
                    pool: self.clone(),
                });
            }
            if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                return self.connect(state, permit, active, None).await;
            }
        }
        let _waiter = self.waiters.clone().try_acquire_owned().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered(&self.queue_us);
        let deadline = Instant::now() + seconds(self.options.wait_timeout_seconds);
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let limit = self.effective_max_connections(state, slowstart_ratio);
            if let Some(active) = self.try_claim_active(limit) {
                if let Some(connection) = self.take_idle() {
                    let waited = queued.finish(QueueOutcome::Completed);
                    self.reuses.fetch_add(1, Ordering::Relaxed);
                    return Ok(Lease {
                        connection: Some(connection),
                        _active: active,
                        reused: true,
                        queue_us: Some(waited),
                        connect_us: None,
                        pool: self.clone(),
                    });
                }
                if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                    let waited = queued.finish(QueueOutcome::Completed);
                    return self.connect(state, permit, active, Some(waited)).await;
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let _ = queued.finish(QueueOutcome::TimedOut);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    /// Dial a fresh upstream connection without consulting the idle pool.
    /// Used once when a dequeued idle connection closed before any request
    /// bytes were sent.
    pub(super) async fn acquire_fresh(
        self: &Arc<Self>,
        state: &Arc<State>,
        slowstart_ratio: Option<(u32, u32)>,
    ) -> Result<Lease, StatusCode> {
        self.stale_idle_retries.fetch_add(1, Ordering::Relaxed);
        let limit = self.effective_max_connections(state, slowstart_ratio);
        if let Some(active) = self.try_claim_active(limit)
            && let Ok(permit) = self.capacity.clone().try_acquire_owned()
        {
            return self.connect(state, permit, active, None).await;
        }
        let _waiter = self.waiters.clone().try_acquire_owned().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered(&self.queue_us);
        let deadline = Instant::now() + seconds(self.options.wait_timeout_seconds);
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let limit = self.effective_max_connections(state, slowstart_ratio);
            if let Some(active) = self.try_claim_active(limit)
                && let Ok(permit) = self.capacity.clone().try_acquire_owned()
            {
                let waited = queued.finish(QueueOutcome::Completed);
                return self.connect(state, permit, active, Some(waited)).await;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let _ = queued.finish(QueueOutcome::TimedOut);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    fn take_idle(&self) -> Option<Connection> {
        let now = Instant::now();
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let max_age = seconds(self.options.max_age_seconds);
        let mut expired = Vec::new();
        let chosen = {
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            while let Some(connection) = idle.pop() {
                if !connection.sender.is_closed()
                    && !connection.timed_out.load(Ordering::Acquire)
                    && now.duration_since(connection.returned) < idle_timeout
                    && now.duration_since(connection.created) < max_age
                {
                    connection.idle_deadline.store(0, Ordering::Release);
                    found = Some(connection);
                    break;
                }
                expired.push(connection);
            }
            found
        };
        drop(expired);
        chosen
    }

    pub(in crate::server) fn wait_budget(&self) -> Duration {
        seconds(self.options.wait_timeout_seconds)
    }

    /// FastCGI peer-buffer waits and socket waits share one bounded queue.
    /// Only time spent waiting consumes the per-request queue budget.
    pub(in crate::server) async fn acquire_slot(
        &self,
        slots: &Arc<Semaphore>,
        remaining: &mut Duration,
        deadline: Option<Instant>,
    ) -> Result<OwnedSemaphorePermit, StatusCode> {
        if let Ok(permit) = slots.clone().try_acquire_owned() {
            return Ok(permit);
        }
        let _waiter = self.waiters.try_acquire().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered(&self.queue_us);
        let end = queued.started + *remaining;
        let end = deadline.map_or(end, |limit| limit.min(end));
        if end > queued.started
            && let Ok(Ok(permit)) =
                tokio::time::timeout_at(end, slots.clone().acquire_owned()).await
            && Instant::now() < end
        {
            *remaining = remaining.saturating_sub(queued.started.elapsed());
            let _ = queued.finish(QueueOutcome::Completed);
            return Ok(permit);
        }
        let _ = queued.finish(QueueOutcome::TimedOut);
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }

    fn take_idle_raw(&self) -> Option<Tracked> {
        let now = Instant::now();
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let max_age = seconds(self.options.max_age_seconds);
        let mut expired = Vec::new();
        let chosen = {
            let mut idle = self.idle_raw.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            while let Some(connection) = idle.pop() {
                if now.duration_since(connection.returned) < idle_timeout
                    && now.duration_since(connection.io.created) < max_age
                    && connection.io.is_idle_clean()
                {
                    found = Some(connection.io);
                    break;
                }
                expired.push(connection);
            }
            found
        };
        drop(expired);
        chosen
    }

    pub(in crate::server) async fn acquire_raw(
        self: &Arc<Self>,
        state: &Arc<State>,
        remaining: Duration,
    ) -> Result<Tracked, StatusCode> {
        let limit = self.effective_max_connections(state, None);
        if let Some(active) = self.try_claim_active(limit) {
            if self.options.reuse
                && let Some(mut io) = self.take_idle_raw()
            {
                io.active = Some(active);
                self.reuses.fetch_add(1, Ordering::Relaxed);
                return Ok(io);
            }
            if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                let mut io = self.dial(state, permit).await?;
                io.active = Some(active);
                self.connects.fetch_add(1, Ordering::Relaxed);
                return Ok(io);
            }
        }
        if remaining.is_zero() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let _waiter = self.waiters.try_acquire().map_err(|_| {
            self.queue.rejected.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let queued = self.queue.entered(&self.queue_us);
        let deadline = queued.started + remaining;
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let limit = self.effective_max_connections(state, None);
            if let Some(active) = self.try_claim_active(limit) {
                if self.options.reuse
                    && let Some(mut io) = self.take_idle_raw()
                {
                    let _ = queued.finish(QueueOutcome::Completed);
                    io.active = Some(active);
                    self.reuses.fetch_add(1, Ordering::Relaxed);
                    return Ok(io);
                }
                if let Ok(permit) = self.capacity.clone().try_acquire_owned() {
                    let _ = queued.finish(QueueOutcome::Completed);
                    let mut io = self.dial(state, permit).await?;
                    io.active = Some(active);
                    self.connects.fetch_add(1, Ordering::Relaxed);
                    return Ok(io);
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let _ = queued.finish(QueueOutcome::TimedOut);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    pub(in crate::server) fn release_raw(&self, mut io: Tracked) {
        let active = io.active.take();
        io.exchanges = io.exchanges.saturating_add(1);
        let now = Instant::now();
        let keep = self.options.reuse
            && self.options.idle_connections > 0
            && io.exchanges < self.options.max_requests
            && now.duration_since(io.created) < seconds(self.options.max_age_seconds)
            && io.is_idle_clean();
        if keep {
            let mut idle = self.idle_raw.lock().unwrap_or_else(|p| p.into_inner());
            if idle.len() < self.options.idle_connections as usize {
                idle.push(RawConnection { io, returned: now });
                drop(idle);
                drop(active);
                return;
            }
        }
        // Close the physical socket and release permits before dropping `active`
        // so any woken waiter sees freed capacity immediately.
        drop(io);
        drop(active);
    }

    pub(in crate::server) fn complete_raw(&self) {
        self.exchanges.fetch_add(1, Ordering::Relaxed);
    }

    #[inline(never)]
    async fn dial(
        self: &Arc<Self>,
        state: &Arc<State>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Tracked, StatusCode> {
        let mut resources = Resources {
            _global: None,
            _pool: Some(permit),
            _buffer: None,
            pool: Arc::downgrade(self),
        };
        let rejected = &state.stats.0.admission_rejections;
        resources._global = Some(
            state
                .upstream_connections
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    rejected
                        .upstream_connections
                        .fetch_add(1, Ordering::Relaxed);
                    StatusCode::SERVICE_UNAVAILABLE
                })?,
        );
        resources._buffer = Some(
            state
                .buffer(state.limits.socket_reservation())
                .inspect_err(|_| {
                    rejected.upstream_buffers.fetch_add(1, Ordering::Relaxed);
                })?,
        );
        let connect = async {
            match &self.endpoint {
                Endpoint::Tcp { address } => {
                    let stream = if let Some(tunnel) = &self.tunnel {
                        let unavailable = || {
                            io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "WireGuard proof admission exhausted",
                            )
                        };
                        let limited = state
                            .tunnel_checks
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| unavailable())?;
                        let blocking = state
                            .blocking
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| unavailable())?;
                        let buffer = state
                            .buffer(crate::tunnel::BUFFER_BYTES)
                            .map_err(|_| unavailable())?;
                        tunnel
                            .connect(*address, [limited, blocking, buffer])
                            .await?
                    } else {
                        TcpStream::connect(address).await?
                    };
                    let timeout_secs = self.response_timeout(state.limits.progress_timeout_seconds);
                    crate::server::tcp::configure_upstream(
                        &stream,
                        self.options.tcp_keepalive,
                        timeout_secs,
                        state.limits.stream_buffer_bytes,
                    )?;
                    if let Some((config, name)) = &self.tls {
                        let connector = tokio_rustls::TlsConnector::from(config.clone());
                        let stream = connector.connect(name.clone(), stream).await?;
                        Ok(Transport::Tls(Box::new(stream)))
                    } else {
                        Ok(Transport::Tcp(stream))
                    }
                }
                Endpoint::Unix { path } => UnixStream::connect(path).await.map(Transport::Unix),
                Endpoint::Host { host, port } => {
                    let Some((config, name)) = &self.tls else {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "host upstream requires verified TLS",
                        ));
                    };
                    let dns_permit = state.blocking.clone().try_acquire_owned().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "blocking pool exhausted for upstream DNS resolution",
                        )
                    })?;
                    let host_owned = host.clone();
                    let port_val = *port;
                    let addrs = tokio::task::spawn_blocking(move || {
                        let _permit = dns_permit;
                        std::net::ToSocketAddrs::to_socket_addrs(&(host_owned.as_str(), port_val))
                            .map(Iterator::collect::<Vec<_>>)
                    })
                    .await
                    .map_err(|_| io::Error::other("upstream DNS task failed"))??;
                    let mut chosen = None;
                    for addr in addrs {
                        if is_public_ip(addr.ip()) {
                            chosen = Some(addr);
                            break;
                        }
                    }
                    let addr = chosen.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "host upstream resolved to no permitted public IP address",
                        )
                    })?;
                    let stream = TcpStream::connect(addr).await?;
                    let timeout_secs = self.response_timeout(state.limits.progress_timeout_seconds);
                    crate::server::tcp::configure_upstream(
                        &stream,
                        self.options.tcp_keepalive,
                        timeout_secs,
                        state.limits.stream_buffer_bytes,
                    )?;
                    let connector = tokio_rustls::TlsConnector::from(config.clone());
                    let stream = connector.connect(name.clone(), stream).await?;
                    Ok(Transport::Tls(Box::new(stream)))
                }
            }
        };
        self.connect_attempts.fetch_add(1, Ordering::Relaxed);
        let dial_started = Instant::now();
        let transport = match tokio::time::timeout(
            seconds(self.options.connect_timeout_seconds),
            connect,
        )
        .await
        {
            Ok(Ok(transport)) => {
                let elapsed_us =
                    u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                self.connect_us.record(elapsed_us);
                transport
            }
            Ok(Err(error)) => {
                self.connect_failures.record(&error);
                return Err(if error.kind() == io::ErrorKind::TimedOut {
                    StatusCode::GATEWAY_TIMEOUT
                } else if error.kind() == io::ErrorKind::WouldBlock
                    && (self.tunnel.is_some() || matches!(self.endpoint, Endpoint::Host { .. }))
                {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_GATEWAY
                });
            }
            Err(_) => {
                self.connect_failures
                    .timeout
                    .fetch_add(1, Ordering::Relaxed);
                return Err(StatusCode::GATEWAY_TIMEOUT);
            }
        };
        let activity = Arc::new(crate::fastcgi::ActivityClock::new());
        Ok(Tracked {
            transport,
            activity,
            created: Instant::now(),
            exchanges: 0,
            _resources: resources,
            active: None,
        })
    }

    #[inline(never)]
    async fn connect(
        self: &Arc<Self>,
        state: &Arc<State>,
        permit: OwnedSemaphorePermit,
        active: ActiveGuard,
        queue_us: Option<u64>,
    ) -> Result<Lease, StatusCode> {
        let connect_started = Instant::now();
        let io = self.dial(state, permit).await?;
        let connect_us = u64::try_from(connect_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let activity = io.activity.clone();
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder
            .max_headers(state.limits.header_count as usize)
            .max_header_size(state.limits.header_bytes as usize)
            .max_buf_size((state.limits.header_bytes as usize).max(8192))
            .allow_spaces_after_header_name_in_responses(false)
            .allow_obsolete_multiline_headers_in_responses(false)
            .ignore_invalid_headers_in_responses(false);
        let (sender, connection) = builder
            .handshake::<_, Upload>(TokioIo::new(io))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let idle_deadline = Arc::new(AtomicU64::new(0));
        let timed_out = Arc::new(AtomicBool::new(false));
        let progress = seconds(
            self.options
                .response_timeout_seconds
                .unwrap_or(state.limits.progress_timeout_seconds),
        );
        let idle_timeout = seconds(self.options.idle_timeout_seconds);
        let driver_timed_out = timed_out.clone();
        let driver_idle = idle_deadline.clone();
        let driver_activity = activity.clone();
        let task = tokio::spawn(async move {
            drive(
                connection.with_upgrades(),
                driver_idle,
                driver_activity,
                driver_timed_out,
                progress,
                idle_timeout,
            )
            .await;
        })
        .abort_handle();
        self.connects.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        Ok(Lease {
            connection: Some(Connection {
                sender,
                task,
                activity,
                idle_deadline,
                timed_out,
                created: now,
                returned: now,
                exchanges: 0,
            }),
            _active: active,
            reused: false,
            queue_us,
            connect_us: Some(connect_us),
            pool: self.clone(),
        })
    }
}

impl Lease {
    pub(super) fn is_reused(&self) -> bool {
        self.reused
    }
    pub(super) fn queue_us(&self) -> Option<u64> {
        self.queue_us
    }
    pub(super) fn connect_us(&self) -> Option<u64> {
        self.connect_us
    }
    pub(super) fn sender(&mut self) -> Result<&mut SendRequest<Upload>, StatusCode> {
        self.connection
            .as_mut()
            .map(|connection| &mut connection.sender)
            .ok_or(StatusCode::BAD_GATEWAY)
    }
    pub(super) fn error_status(&self) -> StatusCode {
        if self
            .connection
            .as_ref()
            .is_some_and(|connection| connection.timed_out.load(Ordering::Acquire))
        {
            StatusCode::GATEWAY_TIMEOUT
        } else {
            StatusCode::BAD_GATEWAY
        }
    }
    pub(super) fn finish(mut self, reusable: bool) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        self.pool.exchanges.fetch_add(1, Ordering::Relaxed);
        connection.exchanges = connection.exchanges.saturating_add(1);
        let now = Instant::now();
        if reusable
            && self.pool.options.reuse
            && !connection.sender.is_closed()
            && connection.exchanges < self.pool.options.max_requests
            && now.duration_since(connection.created) < seconds(self.pool.options.max_age_seconds)
        {
            let deadline = (now + seconds(self.pool.options.idle_timeout_seconds))
                .min(connection.created + seconds(self.pool.options.max_age_seconds));
            let deadline_ns = connection.activity.elapsed_ns(deadline).max(1);
            connection.returned = now;
            let mut idle = self.pool.idle.lock().unwrap_or_else(|p| p.into_inner());
            if idle.len() < self.pool.options.idle_connections as usize
                && !connection.timed_out.load(Ordering::Acquire)
            {
                connection
                    .idle_deadline
                    .store(deadline_ns, Ordering::Release);
                idle.push(connection);
                drop(idle);
                self.pool.notify_available();
            }
        }
    }
}

#[inline(never)]
async fn drive<F: std::future::Future>(
    connection: F,
    idle_deadline: Arc<AtomicU64>,
    activity: Arc<crate::fastcgi::ActivityClock>,
    timed_out: Arc<AtomicBool>,
    progress: Duration,
    idle_timeout: Duration,
) {
    tokio::pin!(connection);
    let check_step = progress.min(idle_timeout).max(Duration::from_millis(50));
    loop {
        let idle_ns = idle_deadline.load(Ordering::Acquire);
        let (last_active, active_deadline, wake_at) = if idle_ns != 0 {
            let d = activity.instant_from_ns(idle_ns);
            (d, d, d)
        } else {
            let last = activity.last_instant();
            let active = last + progress;
            let step = Instant::now() + check_step;
            (last, active, active.min(step))
        };
        tokio::select! {
            _ = &mut connection => break,
            _ = tokio::time::sleep_until(wake_at) => {
                let cur_idle = idle_deadline.load(Ordering::Acquire);
                if cur_idle != 0 {
                    if Instant::now() >= activity.instant_from_ns(cur_idle) {
                        timed_out.store(true, Ordering::Release);
                        break;
                    }
                } else if idle_ns == 0
                    && activity.last_instant() == last_active
                    && Instant::now() >= active_deadline
                {
                    timed_out.store(true, Ordering::Release);
                    break;
                }
            }
        }
    }
}

enum Transport {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Unix(UnixStream),
}
pub(in crate::server) struct Tracked {
    // Field order closes the physical socket before releasing reservations
    // and decrementing the active counter.
    // These permits also follow the IO into a WebSocket upgrade.
    transport: Transport,
    activity: Arc<crate::fastcgi::ActivityClock>,
    created: Instant,
    exchanges: u32,
    _resources: Resources,
    active: Option<ActiveGuard>,
}

impl Tracked {
    #[cfg(feature = "experimental-phpd")]
    pub(in crate::server) fn private_peer_uid(&self) -> io::Result<u32> {
        match &self.transport {
            Transport::Unix(socket) => Ok(socket.peer_cred()?.uid()),
            _ => Err(io::Error::other("PHP companion requires Unix transport")),
        }
    }
    pub(in crate::server) fn activity(&self) -> Arc<crate::fastcgi::ActivityClock> {
        self.activity.clone()
    }
    /// Non-blocking liveness and protocol-cleanliness check for idle raw
    /// sockets: returns `true` only when the peer has neither closed the
    /// socket nor sent unsolicited trailing bytes.
    fn is_idle_clean(&self) -> bool {
        let mut probe = [0u8; 1];
        let result = match &self.transport {
            Transport::Tcp(stream) => stream.try_read(&mut probe),
            Transport::Unix(stream) => stream.try_read(&mut probe),
            Transport::Tls(stream) => stream.get_ref().0.try_read(&mut probe),
        };
        matches!(result, Err(ref err) if err.kind() == io::ErrorKind::WouldBlock)
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_read(cx, buffer),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_read(cx, buffer),
            Transport::Unix(socket) => Pin::new(socket).poll_read(cx, buffer),
        };
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            self.activity.touch();
        }
        result
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_write(cx, bytes),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_write(cx, bytes),
            Transport::Unix(socket) => Pin::new(socket).poll_write(cx, bytes),
        };
        if matches!(result, Poll::Ready(Ok(count)) if count > 0) {
            self.activity.touch();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_flush(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.transport {
            Transport::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            Transport::Tls(socket) => Pin::new(socket.as_mut()).poll_shutdown(cx),
            Transport::Unix(socket) => Pin::new(socket).poll_shutdown(cx),
        }
    }
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                // Reject CGNAT 100.64.0.0/10, 0.0.0.0/8, benchmark 198.18.0.0/15, reserved >=240.0.0.0
                && o[0] != 0
                && !(o[0] == 100 && (64..=127).contains(&o[1]))
                && !(o[0] == 198 && matches!(o[1], 18 | 19))
                && o[0] < 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Allowlist global unicast 2000::/3 (automatically excludes ::/96,
            // ::1, 64:ff9b::/96 NAT64, 100::/64 discard, fc00::/7 ULA, fe80::/10
            // link-local, fec0::/10 site-local, ff00::/8 multicast) and exclude
            // special-purpose ranges inside 2000::/3 (Teredo, benchmarking,
            // ORCHID/ORCHIDv2, documentation, and 6to4).
            (seg[0] & 0xe000) == 0x2000
                && !(seg[0] == 0x2001 && seg[1] == 0x0000)
                && !(seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
                && !(seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
                && seg[0] != 0x2002
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_public_ip;
    use std::net::IpAddr;

    #[test]
    fn ipv6_allowlist_blocks_special_purpose_and_translation_ranges()
    -> Result<(), std::net::AddrParseError> {
        for blocked in [
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:1::1",
            "2001:0::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "fec0::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "fc00::1",
            "fe80::1",
            "::1",
            "::",
            "ff02::1",
            "100.64.0.1",
            "198.18.0.1",
        ] {
            let ip: IpAddr = blocked.parse()?;
            assert!(!is_public_ip(ip), "{blocked} must not be treated as public");
        }
        for allowed in ["2606:4700:4700::1111", "2001:4860:4860::8888", "1.1.1.1"] {
            let ip: IpAddr = allowed.parse()?;
            assert!(is_public_ip(ip), "{allowed} should be public");
        }
        Ok(())
    }
}
