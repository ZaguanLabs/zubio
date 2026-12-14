//! Transparent frame-envelope liveness observer. Never decodes HPACK, validates
//! HTTP fields, changes bytes, or accepts a frame: h2 owns all protocol parsing.
//! The pinned h2 API does not expose partial-header deadlines to its caller.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

pub(super) struct DeadlineIo<T> {
    inner: T,
    preface: usize,
    header: [u8; 9],
    used: usize,
    payload: usize,
    block: bool,
    finishes_block: bool,
    timeout: Duration,
    deadline: Option<Instant>,
    timer: Pin<Box<Sleep>>,
}

impl<T> DeadlineIo<T> {
    pub(super) fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            preface: 24,
            header: [0; 9],
            used: 0,
            payload: 0,
            block: false,
            finishes_block: false,
            timeout,
            deadline: None,
            timer: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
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
        if self.finishes_block {
            self.block = false;
        }
        if !self.block {
            self.deadline = None;
        }
        self.used = 0;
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
                if kind == 1 {
                    self.block = true;
                } // HEADERS
                self.finishes_block = matches!(kind, 1 | 9) && self.header[4] & 4 != 0;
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
            self.payload -= count;
            bytes = &bytes[count..];
            if self.payload == 0 {
                self.finish_frame();
            }
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for DeadlineIo<T> {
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
        // Register the deadline even when the transport has no more input.
        this.expired(cx)?;
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for DeadlineIo<T> {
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
        let mut guard = DeadlineIo::new(tokio::io::empty(), Duration::from_secs(1));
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
            let mut guard = DeadlineIo::new(inner, Duration::from_millis(40));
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
}
