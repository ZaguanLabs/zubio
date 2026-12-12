//! Common frontend payload deadlines. Only decoded payload counts as progress.

use crate::config::UploadPolicy;
use http::StatusCode;
use std::time::Duration;
use tokio::time::Instant;

// One-second buckets, retaining the current second plus at most 60 complete
// seconds. No allocation or attacker-controlled history length.
pub(super) struct BodyAdmissionGuard {
    policy: UploadPolicy,
    epoch: Instant,
    absolute: Instant,
    idle: Instant,
    progress: Duration,
    next_rate: Instant,
    second: u64,
    buckets: [u64; 61],
}

impl BodyAdmissionGuard {
    pub fn new(policy: UploadPolicy, progress: Duration) -> Self {
        let now = Instant::now();
        Self {
            policy,
            epoch: now,
            absolute: now + Duration::from_secs(u64::from(policy.max_duration_seconds)),
            idle: now + progress,
            progress,
            next_rate: now + Duration::from_secs(u64::from(policy.rate_window_seconds)),
            second: 0,
            buckets: [0; 61],
        }
    }

    fn advance(&mut self, second: u64) {
        let elapsed = second.saturating_sub(self.second);
        if elapsed >= 61 {
            self.buckets.fill(0);
        } else {
            for offset in 1..=elapsed {
                self.buckets[((self.second + offset) % 61) as usize] = 0;
            }
        }
        self.second = second;
    }

    pub fn deadline(&mut self) -> Result<Instant, StatusCode> {
        self.deadline_at(Instant::now())
    }

    fn deadline_at(&mut self, now: Instant) -> Result<Instant, StatusCode> {
        if now >= self.absolute || now >= self.idle {
            return Err(StatusCode::REQUEST_TIMEOUT);
        }
        if now >= self.next_rate {
            let second = now.duration_since(self.epoch).as_secs();
            self.advance(second);
            let window = u64::from(self.policy.rate_window_seconds);
            let bytes = (second.saturating_sub(window)..second)
                .map(|s| self.buckets[(s % 61) as usize])
                .fold(0u64, u64::saturating_add);
            if bytes < u64::from(self.policy.min_rate_bytes_per_second) * window {
                return Err(StatusCode::REQUEST_TIMEOUT);
            }
            self.next_rate = self.epoch + Duration::from_secs(second + 1);
        }
        Ok(self.absolute.min(self.idle).min(self.next_rate))
    }

    pub fn record(&mut self, count: usize) -> Result<(), StatusCode> {
        self.record_at(Instant::now(), count)
    }

    fn record_at(&mut self, now: Instant, count: usize) -> Result<(), StatusCode> {
        let _ = self.deadline_at(now)?;
        if count != 0 {
            self.advance(now.duration_since(self.epoch).as_secs());
            let bucket = &mut self.buckets[(self.second % 61) as usize];
            *bucket = bucket.saturating_add(count as u64);
            self.idle = now + self.progress;
        }
        Ok(())
    }

    pub fn backpressure_deadline(&self) -> Instant {
        self.absolute.min(Instant::now() + self.progress)
    }

    /// Rust/backend queue waits do not lower the client's measured byte rate.
    /// The absolute wall-clock upload lifetime is never extended.
    pub fn resume(&mut self, blocked: Duration) {
        self.epoch += blocked;
        self.next_rate += blocked;
        self.idle = Instant::now() + self.progress;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn guard() -> BodyAdmissionGuard {
        BodyAdmissionGuard::new(
            UploadPolicy {
                max_duration_seconds: 10,
                min_rate_bytes_per_second: 10,
                rate_window_seconds: 2,
            },
            Duration::from_secs(20),
        )
    }
    #[test]
    fn rolling_rate_expires_old_bursts_and_absolute_time_cannot_be_renewed()
    -> Result<(), StatusCode> {
        let mut value = guard();
        let start = value.epoch;
        value.record_at(start, 100)?;
        assert!(value.deadline_at(start + Duration::from_secs(2)).is_ok());
        assert!(value.deadline_at(start + Duration::from_secs(3)).is_err());
        let mut value = guard();
        let start = value.epoch;
        for second in 0..10 {
            value.record_at(start + Duration::from_secs(second), 10)?;
        }
        assert!(value.deadline_at(start + Duration::from_secs(10)).is_err());
        Ok(())
    }
    #[test]
    fn payload_drips_and_empty_frames_do_not_defeat_the_rate_or_idle_limit()
    -> Result<(), StatusCode> {
        let mut value = guard();
        let start = value.epoch;
        for millis in [0, 400, 800, 1200, 1600] {
            value.record_at(start + Duration::from_millis(millis), 1)?;
        }
        assert!(value.deadline_at(start + Duration::from_secs(2)).is_err());
        let mut value = guard();
        value.idle = value.epoch + Duration::from_secs(1);
        value.record_at(value.epoch + Duration::from_millis(900), 0)?;
        assert!(
            value
                .deadline_at(value.epoch + Duration::from_secs(1))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn backend_waits_pause_rate_accounting_but_never_the_absolute_deadline()
    -> Result<(), StatusCode> {
        let mut value = guard();
        let start = value.epoch;
        value.record_at(start, 20)?;
        value.resume(Duration::from_secs(5));
        assert!(value.deadline_at(start + Duration::from_secs(6)).is_ok());
        assert!(value.deadline_at(start + Duration::from_secs(7)).is_ok());
        assert!(value.deadline_at(start + Duration::from_secs(10)).is_err());
        Ok(())
    }
}
