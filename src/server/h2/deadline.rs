//! Transparent frame-envelope liveness observer and abuse-glitch tracker.
//! Never decodes HPACK, validates HTTP fields, changes bytes, or accepts a
//! frame: `h2` owns all protocol parsing.

use std::{
    cell::Cell,
    future::Future,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

const BENIGN_RST_STREAMS: u32 = 8;
const BENIGN_PINGS: u32 = 16;
const BENIGN_SETTINGS: u32 = 8;
const BENIGN_PRIORITIES: u32 = 32;

/// Single-threaded handle shared between `DeadlineIo` and `h2::serve` on the
/// same `LocalSet` worker to observe frame-level glitch pressure.
#[derive(Clone)]
pub(super) struct GlitchTracker {
    glitches: Rc<Cell<u32>>,
    max_glitches: u32,
}

impl GlitchTracker {
    fn new(max_glitches: u32) -> Self {
        Self {
            glitches: Rc::new(Cell::new(0)),
            max_glitches,
        }
    }

    #[inline]
    fn record(&self, inc: u32) {
        let next = self.glitches.get().saturating_add(inc);
        self.glitches.set(next);
    }

    /// Graceful GOAWAY threshold (75% of hard kill limit).
    #[inline]
    pub(super) fn should_graceful_close(&self) -> bool {
        self.max_glitches != 0
            && self.glitches.get() >= self.max_glitches.saturating_mul(3).div_ceil(4)
    }

    /// Hard termination threshold (100% of limit).
    #[inline]
    pub(super) fn is_killed(&self) -> bool {
        self.max_glitches != 0 && self.glitches.get() >= self.max_glitches
    }

    #[cfg(test)]
    fn count(&self) -> u32 {
        self.glitches.get()
    }
}

pub(super) struct DeadlineIo<T: crate::server::tcp::AbortClose> {
    inner: T,
    preface: usize,
    header: [u8; 9],
    used: usize,
    payload: usize,
    block: bool,
    finishes_block: bool,
    inspect_wu: bool,
    wu_buf: [u8; 4],
    wu_used: usize,
    rst_streams: u32,
    pings: u32,
    settings: u32,
    priorities: u32,
    tracker: GlitchTracker,
    timeout: Duration,
    deadline: Option<Instant>,
    timer: Pin<Box<Sleep>>,
}

impl<T: crate::server::tcp::AbortClose> Drop for DeadlineIo<T> {
    fn drop(&mut self) {
        if self.tracker.is_killed() {
            self.inner.abort_close();
        }
    }
}

impl<T: crate::server::tcp::AbortClose> DeadlineIo<T> {
    pub(super) fn new(inner: T, timeout: Duration, max_glitches: u32) -> (Self, GlitchTracker) {
        let tracker = GlitchTracker::new(max_glitches);
        (
            Self {
                inner,
                preface: 24,
                header: [0; 9],
                used: 0,
                payload: 0,
                block: false,
                finishes_block: false,
                inspect_wu: false,
                wu_buf: [0; 4],
                wu_used: 0,
                rst_streams: 0,
                pings: 0,
                settings: 0,
                priorities: 0,
                tracker: tracker.clone(),
                timeout,
                deadline: None,
                timer: Box::pin(tokio::time::sleep(timeout)),
            },
            tracker,
        )
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.tracker.is_killed() {
            return Err(io::Error::other("HTTP/2 glitch threshold exceeded"));
        }
        if let Some(deadline) = self.deadline {
            if self.timer.deadline() != deadline {
                self.timer.as_mut().reset(deadline);
            }
            if self.timer.as_mut().poll(cx).is_ready() || Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/2 frame or header block deadline exceeded",
                ));
            }
        }
        Ok(())
    }

    fn finish_frame(&mut self) {
        if self.inspect_wu && self.wu_used == 4 {
            let inc = u32::from_be_bytes(self.wu_buf) & 0x7fff_ffff;
            if inc == 0 {
                self.tracker.record(1);
            }
        }
        self.inspect_wu = false;
        self.wu_used = 0;
        if self.finishes_block {
            self.block = false;
        }
        if !self.block {
            self.deadline = None;
        }
        self.used = 0;
    }

    fn classify_frame(&mut self, kind: u8, flags: u8, payload: usize) {
        match kind {
            // DATA: zero-length DATA without END_STREAM carries no progress.
            0 => {
                if payload == 0 && (flags & 1) == 0 {
                    self.tracker.record(1);
                }
            }
            // PRIORITY (deprecated in RFC 9113)
            2 => {
                self.priorities = self.priorities.saturating_add(1);
                if self.priorities > BENIGN_PRIORITIES {
                    self.tracker.record(1);
                }
            }
            // RST_STREAM (Rapid Reset / MadeYouReset defense)
            3 => {
                self.rst_streams = self.rst_streams.saturating_add(1);
                if self.rst_streams > BENIGN_RST_STREAMS {
                    self.tracker.record(1);
                }
            }
            // SETTINGS without ACK
            4 => {
                if (flags & 1) == 0 {
                    self.settings = self.settings.saturating_add(1);
                    if self.settings > BENIGN_SETTINGS {
                        self.tracker.record(1);
                    }
                }
            }
            // PING without ACK
            6 => {
                if (flags & 1) == 0 {
                    self.pings = self.pings.saturating_add(1);
                    if self.pings > BENIGN_PINGS {
                        self.tracker.record(1);
                    }
                }
            }
            // WINDOW_UPDATE: inspect 4-byte increment for zero-increment glitch
            8 if payload == 4 => {
                self.inspect_wu = true;
                self.wu_used = 0;
            }
            // HEADERS, PUSH_PROMISE, GOAWAY, CONTINUATION
            1 | 5 | 7 | 9 => {}
            // Unknown / extension frame types, or malformed WINDOW_UPDATE length
            _ => {
                self.tracker.record(1);
            }
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) {
        let skip = self.preface.min(bytes.len());
        self.preface -= skip;
        bytes = &bytes[skip..];
        while !bytes.is_empty() {
            if self.used < 9 {
                if self.deadline.is_none() {
                    self.deadline = Some(Instant::now() + self.timeout);
                }
                let count = (9 - self.used).min(bytes.len());
                self.header[self.used..self.used + count].copy_from_slice(&bytes[..count]);
                self.used += count;
                bytes = &bytes[count..];
                if self.used < 9 {
                    continue;
                }
                self.payload = (usize::from(self.header[0]) << 16)
                    | (usize::from(self.header[1]) << 8)
                    | usize::from(self.header[2]);
                let kind = self.header[3];
                let flags = self.header[4];
                self.classify_frame(kind, flags, self.payload);
                if kind == 1 {
                    self.block = true;
                } // HEADERS
                self.finishes_block = matches!(kind, 1 | 9) && flags & 4 != 0;
                // DATA payloads are governed by BodyAdmissionGuard / upload policy.
                // All control, unknown, and rogue CONTINUATION frames keep the
                // frame-envelope deadline active until their payload finishes.
                if !self.block && kind == 0 {
                    self.deadline = None;
                }
                if self.payload == 0 {
                    self.finish_frame();
                    continue;
                }
            }
            let count = self.payload.min(bytes.len());
            if self.inspect_wu && self.wu_used < 4 {
                let take = (4 - self.wu_used).min(count);
                self.wu_buf[self.wu_used..self.wu_used + take].copy_from_slice(&bytes[..take]);
                self.wu_used += take;
            }
            self.payload -= count;
            bytes = &bytes[count..];
            if self.payload == 0 {
                self.finish_frame();
            }
        }
    }
}

impl<T: AsyncRead + Unpin + crate::server::tcp::AbortClose> AsyncRead for DeadlineIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.expired(cx)?;
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.observe(&buffer.filled()[before..]);
        }
        // Register the deadline or glitch kill even when transport has no more input.
        this.expired(cx)?;
        result
    }
}

impl<T: AsyncWrite + Unpin + crate::server::tcp::AbortClose> AsyncWrite for DeadlineIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.expired(cx)?;
        Pin::new(&mut this.inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.expired(cx)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut output = vec![0, 0, payload.len() as u8, kind, flags, 0, 0, 0, 1];
        output.extend_from_slice(payload);
        output
    }

    #[tokio::test]
    async fn fragmented_envelopes_and_continuations_keep_one_deadline() -> io::Result<()> {
        let (mut guard, _) = DeadlineIo::new(tokio::io::empty(), Duration::from_secs(1), 32);
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend(frame(4, 0, &[]));
        wire.extend(frame(1, 0, b"headers"));
        for byte in wire {
            guard.observe(&[byte]);
        }
        let first = guard
            .deadline
            .ok_or_else(|| io::Error::other("missing deadline"))?;
        for byte in frame(9, 0, b"continued") {
            guard.observe(&[byte]);
        }
        assert_eq!(guard.deadline, Some(first));
        for byte in frame(9, 4, b"done") {
            guard.observe(&[byte]);
        }
        assert!(guard.deadline.is_none());
        let data = frame(0, 0, b"payload");
        guard.observe(&data[..9]);
        assert!(guard.deadline.is_none());
        guard.observe(&data[9..]);
        assert!(!guard.block);
        Ok(())
    }

    #[tokio::test]
    async fn stalled_partial_frame_and_header_payload_wake_without_more_io() -> io::Result<()> {
        for wire in [
            vec![0],
            vec![0, 0, 5, 1, 4, 0, 0, 0, 1, b'x'],
            vec![0, 0, 16, 0xfe, 0, 0, 0, 0, 0, b'x'],
        ] {
            let (inner, mut peer) = tokio::io::duplex(64);
            let (mut guard, _) = DeadlineIo::new(inner, Duration::from_millis(40), 32);
            guard.preface = 0;
            peer.write_all(&wire).await?;
            let mut buffer = [0; 64];
            assert_eq!(guard.read(&mut buffer).await?, wire.len());
            let result =
                tokio::time::timeout(Duration::from_secs(1), guard.read(&mut buffer)).await?;
            assert_eq!(
                result
                    .err()
                    .ok_or_else(|| io::Error::other("deadline did not fire"))?
                    .kind(),
                io::ErrorKind::TimedOut
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn glitch_tracker_escalates_graceful_then_kill_on_frame_floods() -> io::Result<()> {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (mut guard, tracker) = DeadlineIo::new(inner, Duration::from_secs(5), 4);
        guard.preface = 0;

        // First 8 RST_STREAM frames are benign.
        for _ in 0..BENIGN_RST_STREAMS {
            guard.observe(&frame(3, 0, &[0, 0, 0, 8]));
        }
        assert_eq!(tracker.count(), 0);
        assert!(!tracker.should_graceful_close());

        // 3 more glitches (75% of 4) triggers graceful GOAWAY without kill.
        guard.observe(&frame(3, 0, &[0, 0, 0, 8])); // rapid reset
        guard.observe(&frame(0, 0, &[])); // empty non-ES DATA
        guard.observe(&frame(8, 0, &[0, 0, 0, 0])); // zero WINDOW_UPDATE
        assert_eq!(tracker.count(), 3);
        assert!(tracker.should_graceful_close());
        assert!(!tracker.is_killed());

        // 4th glitch (unknown frame) over duplex triggers immediate I/O error.
        peer.write_all(&frame(0xfe, 0, &[])).await?;
        let mut buf = [0u8; 64];
        let err = guard.read(&mut buf).await.err();
        assert!(err.is_some());
        assert!(tracker.is_killed());
        Ok(())
    }
}
