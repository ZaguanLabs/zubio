//! Compact lock-free telemetry: fixed-point moving averages, sliding-window
//! rate counters, two-character termination flags, and bounded malformed-message
//! snapshots.

use std::{
    collections::VecDeque,
    fmt::Write as _,
    io,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::time::Instant;

/// Integer-only exponentially-weighted moving average over a nominal window of
/// `N` samples (best when `N` is a power of two). Exact arithmetic average is
/// returned while fewer than `N` samples have been observed; thereafter older
/// samples decay by `(N - 1) / N` per insertion.
pub(in crate::server) struct SwRate<const N: u64> {
    sum: AtomicU64,
    samples: AtomicU64,
}

impl<const N: u64> Default for SwRate<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: u64> SwRate<N> {
    pub(in crate::server) const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            samples: AtomicU64::new(0),
        }
    }

    pub(in crate::server) fn record(&self, sample: u64) {
        debug_assert!(N >= 1);
        let prev_count = self.samples.fetch_add(1, Ordering::Relaxed);
        if prev_count < N {
            self.sum.fetch_add(sample, Ordering::Relaxed);
            return;
        }
        let mut current = self.sum.load(Ordering::Relaxed);
        loop {
            let decay = current.saturating_add(N - 1) / N;
            let next = current.saturating_sub(decay).saturating_add(sample);
            match self.sum.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    pub(in crate::server) fn avg(&self) -> u64 {
        let count = self.samples.load(Ordering::Relaxed);
        if count == 0 {
            return 0;
        }
        let denom = count.min(N);
        self.sum.load(Ordering::Relaxed).saturating_add(denom - 1) / denom
    }
}

/// Compact lock-free sliding-window rate counter using two adjacent period
/// buckets and linear sub-period interpolation.
pub(in crate::server) struct FreqCtr {
    epoch: Instant,
    period_ms: u64,
    /// Even millisecond offset of the current bucket start; LSB=1 while rotating.
    curr_tick: AtomicU64,
    curr_ctr: AtomicU64,
    prev_ctr: AtomicU64,
}

impl FreqCtr {
    pub(in crate::server) fn new(period: Duration) -> Self {
        let period_ms = u64::try_from(period.as_millis()).unwrap_or(u64::MAX).max(2) & !1;
        Self {
            epoch: Instant::now(),
            period_ms,
            curr_tick: AtomicU64::new(0),
            curr_ctr: AtomicU64::new(0),
            prev_ctr: AtomicU64::new(0),
        }
    }

    #[inline]
    fn ms(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX)
    }

    pub(in crate::server) fn record(&self, inc: u64, now: Instant) -> u64 {
        let now_ms = self.ms(now);
        loop {
            let tick = self.curr_tick.load(Ordering::Acquire);
            if tick & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            if now_ms.saturating_sub(tick) < self.period_ms {
                return self
                    .curr_ctr
                    .fetch_add(inc, Ordering::Relaxed)
                    .saturating_add(inc);
            }
            if self
                .curr_tick
                .compare_exchange_weak(tick, tick | 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                std::hint::spin_loop();
                continue;
            }
            let previous = self.curr_ctr.swap(inc, Ordering::AcqRel);
            let next_tick = tick.saturating_add(self.period_ms);
            if now_ms.saturating_sub(next_tick) >= self.period_ms {
                self.prev_ctr.store(0, Ordering::Release);
                self.curr_tick.store(now_ms & !1, Ordering::Release);
            } else {
                self.prev_ctr.store(previous, Ordering::Release);
                self.curr_tick.store(next_tick & !1, Ordering::Release);
            }
            return inc;
        }
    }

    /// Interpolated event count over the last `period`.
    pub(in crate::server) fn rate(&self, now: Instant) -> u64 {
        let now_ms = self.ms(now);
        let (tick, curr, prev) = loop {
            let t1 = self.curr_tick.load(Ordering::Acquire);
            if t1 & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let c1 = self.curr_ctr.load(Ordering::Acquire);
            let p1 = self.prev_ctr.load(Ordering::Acquire);
            let t2 = self.curr_tick.load(Ordering::Acquire);
            if t1 != t2 || (t2 & 1) == 1 {
                std::hint::spin_loop();
                continue;
            }
            let c2 = self.curr_ctr.load(Ordering::Acquire);
            let p2 = self.prev_ctr.load(Ordering::Acquire);
            if c1 == c2 && p1 == p2 {
                break (t1, c1, p1);
            }
        };
        let elapsed = now_ms.saturating_sub(tick);
        let (past, cur, remain) = if elapsed < self.period_ms {
            (prev, curr, self.period_ms - elapsed)
        } else {
            let overrun = elapsed - self.period_ms;
            if overrun < self.period_ms {
                (curr, 0, self.period_ms - overrun)
            } else {
                return 0;
            }
        };
        let weighted = u128::from(past)
            .saturating_mul(u128::from(remain))
            .saturating_add(u128::from(cur).saturating_mul(u128::from(self.period_ms)));
        u64::try_from(weighted / u128::from(self.period_ms)).unwrap_or(u64::MAX)
    }
}

/// Who terminated or rejected the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(in crate::server) enum TermCause {
    #[default]
    Normal = b'-',
    Local = b'L',
    ClientTimeout = b'c',
    ClientAbort = b'C',
    ServerTimeout = b's',
    ServerError = b'S',
    Policy = b'P',
    Resource = b'R',
    Tarpit = b'T',
    Internal = b'I',
}

/// Lifecycle phase in which the request ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(in crate::server) enum TermPhase {
    #[default]
    Complete = b'-',
    Request = b'R',
    Queue = b'Q',
    Connect = b'C',
    Headers = b'H',
    Data = b'D',
    Tarpit = b'T',
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::server) struct TerminationState {
    pub cause: TermCause,
    pub phase: TermPhase,
}

impl TerminationState {
    pub(in crate::server) const fn new(cause: TermCause, phase: TermPhase) -> Self {
        Self { cause, phase }
    }

    pub(in crate::server) fn is_default(self) -> bool {
        self.cause == TermCause::Normal && self.phase == TermPhase::Complete
    }

    /// Infer a coarse termination code when no finer transport phase was recorded.
    pub(in crate::server) fn infer(status: u16, complete: bool) -> Self {
        if !complete {
            return Self::new(TermCause::ClientAbort, TermPhase::Data);
        }
        match status {
            0 => Self::new(TermCause::ClientAbort, TermPhase::Request),
            100..=399 => Self::new(TermCause::Normal, TermPhase::Complete),
            408 => Self::new(TermCause::ClientTimeout, TermPhase::Request),
            401 | 403 | 405 | 421 => Self::new(TermCause::Policy, TermPhase::Request),
            429 | 503 => Self::new(TermCause::Resource, TermPhase::Request),
            502 => Self::new(TermCause::ServerError, TermPhase::Headers),
            504 => Self::new(TermCause::ServerTimeout, TermPhase::Headers),
            500..=599 => Self::new(TermCause::Internal, TermPhase::Request),
            _ => Self::new(TermCause::Local, TermPhase::Request),
        }
    }

    #[inline]
    pub(in crate::server) fn as_bytes(self) -> [u8; 2] {
        [self.cause as u8, self.phase as u8]
    }
}

const MAX_ERRORS_PER_DIRECTION: usize = 8;
const MAX_SNIPPET_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum ErrorDirection {
    ClientRequest,
    UpstreamResponse,
}

#[derive(Clone, Debug, Serialize)]
pub(in crate::server) struct ErrorSnapshot {
    pub id: u64,
    pub timestamp_unix: u64,
    pub direction: ErrorDirection,
    pub protocol: &'static str,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<usize>,
    pub peer: String,
    pub reason: &'static str,
    pub snippet: String,
}

#[derive(Serialize)]
pub(in crate::server) struct ErrorReport {
    pub captured_total: u64,
    pub client_request_errors: Vec<ErrorSnapshot>,
    pub upstream_response_errors: Vec<ErrorSnapshot>,
}

impl ErrorReport {
    #[cold]
    pub(in crate::server) fn encoded(mut self) -> io::Result<Vec<u8>> {
        loop {
            let bytes = serde_json::to_vec(&self).map_err(io::Error::other)?;
            if bytes.len() <= 65_536 {
                return Ok(bytes);
            }
            if self.upstream_response_errors.pop().is_some()
                || self.client_request_errors.pop().is_some()
            {
                continue;
            }
            return Err(io::Error::other(
                "control error report exceeds fixed response budget",
            ));
        }
    }
}

/// Bounded in-memory ring capturing recent malformed requests and upstream
/// responses. Zero lock contention on the happy path; only touched on errors.
#[derive(Default)]
pub(in crate::server) struct ErrorRing {
    next_id: AtomicU64,
    inner: Mutex<ErrorRingState>,
}

#[derive(Default)]
struct ErrorRingState {
    client: VecDeque<ErrorSnapshot>,
    upstream: VecDeque<ErrorSnapshot>,
}

impl ErrorRing {
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::server) fn record(
        &self,
        direction: ErrorDirection,
        protocol: &'static str,
        status: u16,
        site: Option<usize>,
        peer: std::net::IpAddr,
        reason: &'static str,
        raw_snippet: &[u8],
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let snapshot = ErrorSnapshot {
            id,
            timestamp_unix,
            direction,
            protocol,
            status,
            site,
            peer: peer.to_string(),
            reason,
            snippet: sanitize_snippet(raw_snippet),
        };
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let queue = match direction {
            ErrorDirection::ClientRequest => &mut guard.client,
            ErrorDirection::UpstreamResponse => &mut guard.upstream,
        };
        if queue.len() >= MAX_ERRORS_PER_DIRECTION {
            queue.pop_front();
        }
        queue.push_back(snapshot);
    }

    pub(in crate::server) fn snapshot(&self) -> ErrorReport {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        ErrorReport {
            captured_total: self.next_id.load(Ordering::Relaxed),
            client_request_errors: guard.client.iter().cloned().collect(),
            upstream_response_errors: guard.upstream.iter().cloned().collect(),
        }
    }
}

/// Format raw wire bytes into a bounded printable ASCII diagnostic snippet,
/// redacting values of sensitive headers (`Authorization`, `Cookie`, etc.).
fn sanitize_snippet(raw: &[u8]) -> String {
    let bounded = &raw[..raw.len().min(MAX_SNIPPET_BYTES)];
    let mut out = String::with_capacity(bounded.len().min(MAX_SNIPPET_BYTES));
    let mut lines = bounded.split(|&b| b == b'\n').peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
            let name = &trimmed[..colon];
            if is_sensitive_header_bytes(name) {
                push_escaped(&mut out, name, MAX_SNIPPET_BYTES);
                if out.len() + 12 <= MAX_SNIPPET_BYTES {
                    out.push_str(": [redacted]");
                }
            } else {
                push_escaped(&mut out, trimmed, MAX_SNIPPET_BYTES);
            }
        } else {
            push_escaped(&mut out, trimmed, MAX_SNIPPET_BYTES);
        }
        if lines.peek().is_some() {
            if out.len() + 2 <= MAX_SNIPPET_BYTES {
                out.push_str("\\n");
            } else {
                break;
            }
        }
    }
    out
}

fn is_sensitive_header_bytes(name: &[u8]) -> bool {
    let trimmed = name.trim_ascii();
    trimmed.eq_ignore_ascii_case(b"authorization")
        || trimmed.eq_ignore_ascii_case(b"proxy-authorization")
        || trimmed.eq_ignore_ascii_case(b"cookie")
        || trimmed.eq_ignore_ascii_case(b"set-cookie")
        || trimmed.eq_ignore_ascii_case(b"x-zubio-admin-token")
}

fn push_escaped(out: &mut String, bytes: &[u8], limit: usize) {
    for &b in bytes {
        if out.len() >= limit {
            break;
        }
        match b {
            0x20..=0x7e if b != b'\\' => out.push(b as char),
            b'\\' => {
                if out.len() + 2 <= limit {
                    out.push_str("\\\\");
                } else {
                    break;
                }
            }
            b'\r' => {
                if out.len() + 2 <= limit {
                    out.push_str("\\r");
                } else {
                    break;
                }
            }
            b'\t' => {
                if out.len() + 2 <= limit {
                    out.push_str("\\t");
                } else {
                    break;
                }
            }
            other => {
                if out.len() + 4 <= limit {
                    let _ = write!(out, "\\x{other:02x}");
                } else {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swrate_is_exact_during_warmup_and_decays_spikes() {
        let rate = SwRate::<16>::new();
        assert_eq!(rate.avg(), 0);
        rate.record(100);
        assert_eq!(rate.avg(), 100);
        rate.record(200);
        assert_eq!(rate.avg(), 150);
        for _ in 0..14 {
            rate.record(100);
        }
        // Spike then steady low samples must decay back down.
        rate.record(10_000);
        let after_spike = rate.avg();
        assert!(after_spike > 500);
        for _ in 0..160 {
            rate.record(50);
        }
        assert!(rate.avg() <= 55, "expected decayed avg, got {}", rate.avg());
    }

    #[test]
    fn freq_ctr_interpolates_across_period_boundaries() {
        let ctr = FreqCtr::new(Duration::from_secs(1));
        let start = ctr.epoch;
        ctr.record(10, start);
        assert_eq!(ctr.rate(start), 10);
        // Halfway through the next period with 4 new events: 10*0.5 + 4 = 9.
        let t1 = start + Duration::from_millis(1500);
        ctr.record(4, t1);
        assert_eq!(ctr.rate(t1), 9);
        // After two full empty periods, rate drops to zero.
        assert_eq!(ctr.rate(start + Duration::from_millis(4000)), 0);
    }

    #[test]
    fn error_ring_redacts_secrets_escapes_controls_and_bounds_capacity() {
        let ring = ErrorRing::default();
        let ip: std::net::IpAddr = "127.0.0.1"
            .parse()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let payload = b"GET /bad HTTP/1.1\r\nAuthorization: Bearer supersecret\r\nCookie: sid=abc\r\nX-Weird: a\x00b\r\n";
        for i in 0..12 {
            ring.record(
                ErrorDirection::ClientRequest,
                "http1",
                400,
                Some(i),
                ip,
                "malformed_request_head",
                payload,
            );
        }
        let report = ring.snapshot();
        assert_eq!(report.captured_total, 12);
        assert_eq!(report.client_request_errors.len(), MAX_ERRORS_PER_DIRECTION);
        let latest = &report.client_request_errors[MAX_ERRORS_PER_DIRECTION - 1];
        assert!(!latest.snippet.contains("supersecret"));
        assert!(!latest.snippet.contains("sid=abc"));
        assert!(latest.snippet.contains("Authorization: [redacted]"));
        assert!(latest.snippet.contains("Cookie: [redacted]"));
        assert!(latest.snippet.contains("\\x00"));
        assert!(latest.snippet.len() <= MAX_SNIPPET_BYTES);
    }

    #[test]
    fn termination_state_renders_expected_two_char_codes() {
        assert_eq!(&TerminationState::infer(200, true).as_bytes(), b"--");
        assert_eq!(&TerminationState::infer(504, true).as_bytes(), b"sH");
        assert_eq!(&TerminationState::infer(200, false).as_bytes(), b"CD");
        assert_eq!(
            &TerminationState::new(TermCause::ServerError, TermPhase::Connect).as_bytes(),
            b"SC"
        );
    }
}
