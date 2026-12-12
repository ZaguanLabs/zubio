//! Accept failures are different from request admission failures. Keep retries
//! timed even when a ready descriptor repeatedly returns an OS error.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Transient,
    Resource,
    Fatal,
}

pub(super) fn classify(error: &io::Error) -> Failure {
    use rustix::io::Errno;
    if let Some(code) = error.raw_os_error() {
        let code = Errno::from_raw_os_error(code);
        if matches!(
            code,
            Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM
        ) {
            return Failure::Resource;
        }
        // Pending connection errors can be reported by Linux accept itself.
        // These do not mean that the retained listening descriptor is invalid.
        if matches!(
            code,
            Errno::NETDOWN
                | Errno::PROTO
                | Errno::NOPROTOOPT
                | Errno::HOSTDOWN
                | Errno::NONET
                | Errno::HOSTUNREACH
                | Errno::OPNOTSUPP
                | Errno::NETUNREACH
                | Errno::NOSR
                | Errno::SOCKTNOSUPPORT
                | Errno::PROTONOSUPPORT
        ) {
            return Failure::Transient;
        }
    }
    match error.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::TimedOut
        | io::ErrorKind::PermissionDenied => Failure::Transient,
        _ => Failure::Fatal,
    }
}

pub(super) struct Backoff {
    until: Instant,
    delay: Duration,
    failures: u64,
    pressured: bool,
    pressure: Arc<AtomicU64>,
}

impl Backoff {
    pub(super) fn new(pressure: Arc<AtomicU64>) -> Self {
        Self {
            until: Instant::now(),
            delay: Duration::ZERO,
            failures: 0,
            pressured: false,
            pressure,
        }
    }

    pub(super) async fn wait(&self) {
        if !self.delay.is_zero() {
            tokio::time::sleep_until(self.until).await;
        }
    }

    /// Report the first failure and the first escalation to resource pressure;
    /// repeated failures in one streak must not flood the bounded log queue.
    pub(super) fn failed(&mut self, failure: Failure) -> bool {
        let new_pressure = failure == Failure::Resource && !self.pressured;
        if new_pressure {
            self.pressured = true;
            self.pressure.fetch_add(1, Ordering::Relaxed);
        }
        let report = self.failures == 0 || new_pressure;
        self.failures = self.failures.saturating_add(1);
        let minimum = Duration::from_millis(if failure == Failure::Resource { 50 } else { 10 });
        self.delay = self
            .delay
            .saturating_mul(2)
            .max(minimum)
            .min(Duration::from_secs(1));
        self.until = Instant::now() + self.delay;
        report
    }

    pub(super) fn recovered(&mut self) -> u64 {
        if self.failures == 0 && !self.pressured {
            return 0;
        }
        if self.pressured {
            self.pressured = false;
            self.pressure.fetch_sub(1, Ordering::Relaxed);
        }
        let failures = self.failures;
        self.failures = 0;
        self.delay = Duration::ZERO;
        self.until = Instant::now();
        failures
    }
}

impl Drop for Backoff {
    fn drop(&mut self) {
        if self.pressured {
            self.pressure.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_recoverable_linux_errors_and_rejects_invalid_listener_state() {
        use rustix::io::Errno;
        for code in [
            Errno::INTR,
            Errno::AGAIN,
            Errno::CONNABORTED,
            Errno::CONNRESET,
            Errno::NETDOWN,
            Errno::PROTO,
            Errno::NOPROTOOPT,
            Errno::HOSTDOWN,
            Errno::NONET,
            Errno::HOSTUNREACH,
            Errno::OPNOTSUPP,
            Errno::NETUNREACH,
            Errno::NOSR,
            Errno::SOCKTNOSUPPORT,
            Errno::PROTONOSUPPORT,
            Errno::PERM,
        ] {
            assert_eq!(
                classify(&io::Error::from_raw_os_error(code.raw_os_error())),
                Failure::Transient
            );
        }
        for code in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            assert_eq!(
                classify(&io::Error::from_raw_os_error(code.raw_os_error())),
                Failure::Resource
            );
        }
        for code in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK, Errno::FAULT] {
            assert_eq!(
                classify(&io::Error::from_raw_os_error(code.raw_os_error())),
                Failure::Fatal
            );
        }
    }

    #[tokio::test]
    async fn pressure_is_counted_once_and_wait_does_not_block_cancellation() {
        let pressure = Arc::new(AtomicU64::new(0));
        let mut backoff = Backoff::new(pressure.clone());
        assert!(backoff.failed(Failure::Transient));
        assert!(!backoff.failed(Failure::Transient));
        assert!(backoff.failed(Failure::Resource));
        for _ in 0..100 {
            assert!(!backoff.failed(Failure::Resource));
        }
        assert_eq!(pressure.load(Ordering::Relaxed), 1);
        assert_eq!(backoff.delay, Duration::from_secs(1));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), backoff.wait())
                .await
                .is_err()
        );
        assert_eq!(backoff.recovered(), 103);
        assert_eq!(pressure.load(Ordering::Relaxed), 0);
        assert_eq!(backoff.delay, Duration::ZERO);
        assert!(backoff.failed(Failure::Resource));
        drop(backoff);
        assert_eq!(pressure.load(Ordering::Relaxed), 0);
    }
}
