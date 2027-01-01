//! Bounded FastCGI responder wire primitives used by the fixed-script FPM handler.
//!
//! One request (ID 1) per connection, no multiplexing, keep-alive or replay.
//! The server adapter validates CGI headers/parameters, uploads and complete
//! terminal status separately from these record-level primitives.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::Instant,
};

/// Lock-free monotonic activity tracker shared between async I/O and stall timers.
pub(crate) struct ActivityClock {
    epoch: Instant,
    last_ns: AtomicU64,
}

impl ActivityClock {
    pub(crate) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.last_ns.store(elapsed, Ordering::Relaxed);
    }

    pub(crate) fn elapsed_ns(&self, instant: Instant) -> u64 {
        instant
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    #[inline]
    pub(crate) fn instant_from_ns(&self, ns: u64) -> Instant {
        self.epoch + Duration::from_nanos(ns)
    }

    #[inline]
    pub(crate) fn last_instant(&self) -> Instant {
        self.epoch + Duration::from_nanos(self.last_ns.load(Ordering::Relaxed))
    }
}

const BEGIN: u8 = 1;
const END: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;
const MAX_PARAMS: usize = 65536;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// A finite per-direction progress timeout and bounded chunk size.
#[derive(Clone, Copy)]
pub struct Options {
    capacity: usize,
    progress: Duration,
}

impl Options {
    pub fn new(capacity: usize, progress: Duration) -> io::Result<Self> {
        if !(1..=1048576).contains(&capacity)
            || progress.is_zero()
            || progress > Duration::from_secs(u64::from(u32::MAX))
        {
            return Err(invalid("unsupported FastCGI buffer or progress limit"));
        }
        Ok(Self { capacity, progress })
    }
}

#[derive(Clone, Copy)]
enum InputState {
    New,
    Body(u64),
    Complete,
    Failed,
}

/// Writes a known-length request. Failed or cancelled writes poison the writer.
pub struct RequestWriter<W> {
    io: W,
    options: Options,
    keep_conn: bool,
    state: InputState,
}

impl<W: AsyncWrite + Unpin> RequestWriter<W> {
    pub fn new(io: W, options: Options) -> Self {
        Self {
            io,
            options,
            keep_conn: false,
            state: InputState::New,
        }
    }

    /// Opt into setting `FCGI_KEEP_CONN` on `BEGIN_REQUEST` for sequential
    /// (non-multiplexed, request ID 1) connection reuse.
    #[must_use]
    pub fn with_keep_conn(mut self, keep_conn: bool) -> Self {
        self.keep_conn = keep_conn;
        self
    }

    /// Return the underlying write half only when `finish()` completed cleanly.
    pub fn into_inner_if_complete(self) -> Option<W> {
        matches!(self.state, InputState::Complete).then_some(self.io)
    }

    /// Validate and encode at most 128 unique environment pairs, bounded to
    /// 64 KiB including length prefixes, before sending BEGIN_REQUEST.
    pub async fn start(&mut self, params: &[(&str, &[u8])], length: u64) -> io::Result<()> {
        if !matches!(self.state, InputState::New) {
            return Err(invalid("FastCGI request already started or failed"));
        }
        self.state = InputState::Failed;
        let encoded = encode_params(params)?;
        if !params.iter().any(|(name, value)| {
            *name == "CONTENT_LENGTH"
                && !value.is_empty()
                && value.iter().all(u8::is_ascii_digit)
                && std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    == Some(length)
        }) {
            return Err(invalid("FastCGI CONTENT_LENGTH differs from counted input"));
        }
        // Coalesce BEGIN_REQUEST + PARAMS chunks + empty PARAMS into one write buffer.
        let chunk_max = self.options.capacity.min(u16::MAX as usize);
        let param_chunks = encoded.len().div_ceil(chunk_max.max(1));
        let mut frame = Vec::with_capacity(16 + encoded.len() + (param_chunks + 1) * 8);
        append_record(
            &mut frame,
            BEGIN,
            &[0, 1, u8::from(self.keep_conn), 0, 0, 0, 0, 0],
        )?;
        for chunk in encoded.chunks(chunk_max) {
            append_record(&mut frame, PARAMS, chunk)?;
        }
        append_record(&mut frame, PARAMS, &[])?;
        self.write_all(&frame).await?;
        self.state = InputState::Body(length);
        Ok(())
    }

    pub async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let InputState::Body(remaining) = self.state else {
            return Err(invalid("FastCGI input is not writable"));
        };
        self.state = InputState::Failed;
        let remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| invalid("FastCGI input exceeds declared length"))?;
        let chunk_max = self.options.capacity.min(u16::MAX as usize);
        for chunk in bytes.chunks(chunk_max) {
            self.record(STDIN, chunk).await?;
        }
        self.state = InputState::Body(remaining);
        Ok(())
    }

    /// Only a complete counted upload can emit its terminating STDIN record.
    pub async fn finish(&mut self) -> io::Result<()> {
        if !matches!(self.state, InputState::Body(0)) {
            self.state = InputState::Failed;
            return Err(invalid("FastCGI input incomplete or already finished"));
        }
        self.state = InputState::Failed;
        self.record(STDIN, &[]).await?;
        tokio::time::timeout(self.options.progress, self.io.flush()).await??;
        self.state = InputState::Complete;
        Ok(())
    }

    async fn record(&mut self, kind: u8, content: &[u8]) -> io::Result<()> {
        let length =
            u16::try_from(content.len()).map_err(|_| invalid("FastCGI record too large"))?;
        let [hi, lo] = length.to_be_bytes();
        let header = [1, kind, 0, 1, hi, lo, 0, 0];
        if content.is_empty() {
            return self.write_all(&header).await;
        }
        if content.len() <= 8192 {
            let mut combined = Vec::with_capacity(8 + content.len());
            combined.extend_from_slice(&header);
            combined.extend_from_slice(content);
            return self.write_all(&combined).await;
        }
        self.write_all(&header).await?;
        self.write_all(content).await
    }

    async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let written =
                tokio::time::timeout(self.options.progress, self.io.write(bytes)).await??;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "FastCGI write stopped",
                ));
            }
            bytes = bytes
                .get(written..)
                .ok_or_else(|| invalid("invalid FastCGI write count"))?;
        }
        Ok(())
    }
}

fn append_record(out: &mut Vec<u8>, kind: u8, content: &[u8]) -> io::Result<()> {
    let length = u16::try_from(content.len()).map_err(|_| invalid("FastCGI record too large"))?;
    let [hi, lo] = length.to_be_bytes();
    out.extend_from_slice(&[1, kind, 0, 1, hi, lo, 0, 0]);
    out.extend_from_slice(content);
    Ok(())
}

fn encode_params(params: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    use std::collections::BTreeSet;
    if params.len() > 128 {
        return Err(invalid("too many FastCGI parameters"));
    }
    let mut total = 0usize;
    let mut names = BTreeSet::new();
    for &(name, value) in params {
        let mut bytes = name.bytes();
        if name.eq_ignore_ascii_case("HTTP_PROXY")
            || name.len() > 256
            || value.len() > MAX_PARAMS
            || !bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.contains(&0)
            || !names.insert(name)
        {
            return Err(invalid(
                "invalid or duplicate FastCGI environment name/value",
            ));
        }
        total = total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(if name.len() < 128 { 1 } else { 4 }))
            .and_then(|n| n.checked_add(if value.len() < 128 { 1 } else { 4 }))
            .filter(|n| *n <= MAX_PARAMS)
            .ok_or_else(|| invalid("FastCGI parameters exceed limit"))?;
    }
    let mut output = Vec::with_capacity(total);
    for &(name, value) in params {
        for length in [name.len(), value.len()] {
            if let Ok(length) = u8::try_from(length)
                && length < 128
            {
                output.push(length);
            } else {
                let length =
                    u32::try_from(length).map_err(|_| invalid("FastCGI parameter too long"))?;
                output.extend_from_slice(&(length | 0x80000000).to_be_bytes());
            }
        }
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(value);
    }
    Ok(output)
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolStatus {
    Complete,
    CannotMultiplex,
    Overloaded,
    UnknownRole,
}

/// END_REQUEST is separate from stdout EOF; the adapter must check both statuses.
/// Raw stderr content is discarded and only its bounded byte count is exposed.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Stdout(Bytes),
    StdoutEnd,
    StderrBytes(usize),
    StderrEnd,
    End {
        application_status: u32,
        protocol_status: ProtocolStatus,
    },
}

struct Record {
    kind: u8,
    remaining: usize,
    padding: usize,
    empty: bool,
}

/// Incremental output reader. Cancelling `next` permanently poisons it, avoiding
/// reuse after a partially consumed header/content/padding read.
pub struct ResponseReader<R> {
    io: R,
    options: Options,
    record: Option<Record>,
    stdout_ended: bool,
    stderr_ended: bool,
    stderr_bytes: usize,
    stderr_limit: usize,
    finished: bool,
    failed: bool,
    activity: Option<Arc<ActivityClock>>,
    read_buf: BytesMut,
}

impl<R: AsyncRead + Unpin> ResponseReader<R> {
    pub fn new(io: R, options: Options, stderr_limit: usize) -> io::Result<Self> {
        if stderr_limit > 1048576 {
            return Err(invalid("FastCGI stderr limit exceeds range"));
        }
        Ok(Self {
            io,
            options,
            record: None,
            stdout_ended: false,
            stderr_ended: false,
            stderr_bytes: 0,
            stderr_limit,
            finished: false,
            failed: false,
            activity: None,
            read_buf: BytesMut::new(),
        })
    }

    // Share physical I/O progress only while the application can wait for input.
    pub(crate) fn share_progress(&mut self, activity: Option<Arc<ActivityClock>>) {
        self.activity = activity;
    }

    /// Return the underlying read half only when `END_REQUEST` was cleanly
    /// consumed with zero unread buffered bytes and no framing error.
    pub fn into_inner_if_clean(self) -> Option<R> {
        (self.finished && !self.failed && self.record.is_none() && self.read_buf.is_empty())
            .then_some(self.io)
    }

    pub async fn next(&mut self) -> io::Result<Option<Event>> {
        if self.failed {
            return Err(invalid("FastCGI response already failed or was cancelled"));
        }
        if self.finished {
            return Ok(None);
        }
        self.failed = true;
        let event = self.read_event().await?;
        self.failed = false;
        Ok(Some(event))
    }

    async fn read_event(&mut self) -> io::Result<Event> {
        loop {
            if let Some(mut record) = self.record.take() {
                if record.remaining > 0 {
                    let kind = record.kind;
                    let limit = record.remaining.min(self.options.capacity);
                    if kind == STDERR {
                        let mut scratch = [0u8; 4096];
                        let want = limit.min(scratch.len());
                        let count = self.read_some(&mut scratch[..want]).await?;
                        if count == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "FastCGI content truncated",
                            ));
                        }
                        record.remaining -= count;
                        self.record = Some(record);
                        return Ok(Event::StderrBytes(count));
                    }
                    let count = self.read_into_buf(limit).await?;
                    if count == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "FastCGI content truncated",
                        ));
                    }
                    let chunk = self.read_buf.split_to(count).freeze();
                    record.remaining -= count;
                    self.record = Some(record);
                    return Ok(Event::Stdout(chunk));
                }
                self.padding(record.padding).await?;
                if record.empty {
                    if record.kind == STDOUT {
                        self.stdout_ended = true;
                        return Ok(Event::StdoutEnd);
                    }
                    self.stderr_ended = true;
                    return Ok(Event::StderrEnd);
                }
            }
            let mut header = [0; 8];
            self.read_exact(&mut header).await?;
            if header[0] != 1 || header[2..4] != [0, 1] {
                return Err(invalid(
                    "FastCGI response version or request identity rejected",
                ));
            }
            let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
            let padding = usize::from(header[6]);
            match header[1] {
                END => {
                    if length != 8 {
                        return Err(invalid("FastCGI terminal record length rejected"));
                    }
                    let mut body = [0; 8];
                    self.read_exact(&mut body).await?;
                    self.padding(padding).await?;
                    let protocol_status = match body[4] {
                        0 => ProtocolStatus::Complete,
                        1 => ProtocolStatus::CannotMultiplex,
                        2 => ProtocolStatus::Overloaded,
                        3 => ProtocolStatus::UnknownRole,
                        _ => return Err(invalid("FastCGI terminal status rejected")),
                    };
                    self.finished = true;
                    return Ok(Event::End {
                        application_status: u32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]),
                        protocol_status,
                    });
                }
                STDOUT if !self.stdout_ended => {}
                STDERR if !self.stderr_ended => {
                    self.stderr_bytes = self
                        .stderr_bytes
                        .checked_add(length)
                        .filter(|n| *n <= self.stderr_limit)
                        .ok_or_else(|| invalid("FastCGI stderr budget exceeded"))?;
                }
                _ => return Err(invalid("FastCGI record type or stream transition rejected")),
            }
            self.record = Some(Record {
                kind: header[1],
                remaining: length,
                padding,
                empty: length == 0,
            });
        }
    }

    async fn read_into_buf(&mut self, limit: usize) -> io::Result<usize> {
        let chunk = limit.min(8192);
        if self.read_buf.capacity().saturating_sub(self.read_buf.len()) < chunk {
            self.read_buf.reserve(limit);
        }
        let mut limited = (&mut self.io).take(limit as u64);
        let Some(activity) = self.activity.clone() else {
            return tokio::time::timeout(
                self.options.progress,
                limited.read_buf(&mut self.read_buf),
            )
            .await?;
        };
        let reading = limited.read_buf(&mut self.read_buf);
        tokio::pin!(reading);
        loop {
            let last = activity.last_instant();
            tokio::select! {
                result = &mut reading => return result,
                _ = tokio::time::sleep_until(last + self.options.progress) => {
                    if activity.last_instant() == last {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "FastCGI made no progress"));
                    }
                }
            }
        }
    }

    async fn read_some(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let Some(activity) = self.activity.clone() else {
            return tokio::time::timeout(self.options.progress, self.io.read(bytes)).await?;
        };
        let reading = self.io.read(bytes);
        tokio::pin!(reading);
        loop {
            let last = activity.last_instant();
            tokio::select! {
                result = &mut reading => return result,
                _ = tokio::time::sleep_until(last + self.options.progress) => {
                    if activity.last_instant() == last {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "FastCGI made no progress"));
                    }
                }
            }
        }
    }

    async fn padding(&mut self, count: usize) -> io::Result<()> {
        let mut bytes = [0; 255];
        self.read_exact(&mut bytes[..count]).await
    }
    async fn read_exact(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let count = self.read_some(bytes).await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "FastCGI response ended before completion",
                ));
            }
            bytes = bytes
                .get_mut(count..)
                .ok_or_else(|| invalid("invalid FastCGI read count"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

    fn options(capacity: usize) -> io::Result<Options> {
        Options::new(capacity, Duration::from_secs(1))
    }

    fn response_record(kind: u8, id: u16, content: &[u8], padding: u8) -> Result<Vec<u8>> {
        let mut output = vec![1, kind];
        output.extend_from_slice(&id.to_be_bytes());
        output.extend_from_slice(&u16::try_from(content.len())?.to_be_bytes());
        output.extend_from_slice(&[padding, 0xa5]); // reserved is ignored
        output.extend_from_slice(content);
        output.resize(output.len() + usize::from(padding), 0xff);
        Ok(output)
    }

    #[tokio::test]
    async fn request_wire_counts_input_and_encodes_parameter_length_boundaries() -> Result {
        let (client, mut peer) = tokio::io::duplex(1);
        let task = tokio::spawn(async move {
            let mut writer = RequestWriter::new(client, options(17)?);
            let long_name = "A".repeat(128);
            let short_value = vec![b'x'; 127];
            let long_value = vec![b'y'; 128];
            writer
                .start(
                    &[
                        ("CONTENT_LENGTH", b"5"),
                        (&long_name, &short_value),
                        ("LONG", &long_value),
                    ],
                    5,
                )
                .await?;
            writer.write(b"ab").await?;
            writer.write(b"").await?;
            writer.write(b"cde").await?;
            writer.finish().await?;
            assert!(writer.finish().await.is_err());
            assert!(writer.write(b"x").await.is_err());
            Ok::<_, io::Error>(())
        });
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut wire)).await??;
        task.await??;
        let mut offset = 0;
        let mut params = Vec::new();
        let mut input = Vec::new();
        let mut param_end = 0;
        let mut input_end = 0;
        let mut records = 0;
        while offset < wire.len() {
            let header = wire.get(offset..offset + 8).ok_or("short request header")?;
            assert_eq!(header[0], 1);
            assert_eq!(&header[2..4], &[0, 1]);
            assert_eq!(&header[6..], &[0, 0]);
            let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
            let data = wire
                .get(offset + 8..offset + 8 + length)
                .ok_or("short request content")?;
            match header[1] {
                1 => {
                    assert_eq!(records, 0);
                    assert_eq!(data, [0, 1, 0, 0, 0, 0, 0, 0]);
                }
                4 if length == 0 => {
                    param_end += 1;
                    assert_eq!(input.len(), 0);
                }
                4 => {
                    assert_eq!(param_end, 0);
                    assert!(length <= 17);
                    params.extend_from_slice(data);
                }
                5 if length == 0 => {
                    input_end += 1;
                    assert_eq!(offset + 8, wire.len());
                }
                5 => {
                    assert_eq!(param_end, 1);
                    input.extend_from_slice(data);
                }
                _ => return Err("unexpected request record".into()),
            }
            records += 1;
            offset += 8 + length;
        }
        assert_eq!((param_end, input_end), (1, 1));
        assert_eq!(input, b"abcde");
        let mut expected = vec![14, 1];
        expected.extend_from_slice(b"CONTENT_LENGTH5");
        expected.extend_from_slice(&[0x80, 0, 0, 128, 127]);
        expected.extend(std::iter::repeat_n(b'A', 128));
        expected.extend(std::iter::repeat_n(b'x', 127));
        expected.extend_from_slice(&[4, 0x80, 0, 0, 128]);
        expected.extend_from_slice(b"LONG");
        expected.extend(std::iter::repeat_n(b'y', 128));
        assert_eq!(params, expected);
        Ok(())
    }

    #[tokio::test]
    async fn bad_environments_fail_before_begin_and_bad_input_cannot_terminate() -> Result {
        let large = vec![b'x'; 65536];
        for bad in [
            vec![
                ("CONTENT_LENGTH", b"0".as_slice()),
                ("CONTENT_LENGTH", b"0"),
            ],
            vec![("CONTENT_LENGTH", b"1")],
            vec![("CONTENT_LENGTH", b"0"), ("9LEADING_DIGIT", b"x")],
            vec![("CONTENT_LENGTH", b"0"), ("BAD=NAME", b"x")],
            vec![
                ("CONTENT_LENGTH", b"0"),
                ("HTTP_PROXY", b"http://attacker.invalid"),
            ],
            vec![
                ("CONTENT_LENGTH", b"0"),
                ("http_proxy", b"http://attacker.invalid"),
            ],
            vec![("CONTENT_LENGTH", b"0"), ("SECRET", b"a\0b")],
            vec![("CONTENT_LENGTH", b"0"), ("LARGE", large.as_slice())],
        ] {
            let (client, mut peer) = tokio::io::duplex(1024);
            let mut writer = RequestWriter::new(client, options(1024)?);
            assert!(writer.start(&bad, 0).await.is_err());
            assert!(writer.start(&[("CONTENT_LENGTH", b"0")], 0).await.is_err());
            drop(writer);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await?;
            assert!(wire.is_empty());
        }
        for oversized in [false, true] {
            let (client, mut peer) = tokio::io::duplex(1024);
            let mut writer = RequestWriter::new(client, options(1024)?);
            writer.start(&[("CONTENT_LENGTH", b"3")], 3).await?;
            if oversized {
                assert!(writer.write(b"long").await.is_err());
            } else {
                writer.write(b"ab").await?;
            }
            assert!(writer.finish().await.is_err());
            assert!(writer.write(b"c").await.is_err());
            drop(writer);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await?;
            assert!(!wire.windows(8).any(|p| p == [1, 5, 0, 1, 0, 0, 0, 0]));
        }
        Ok(())
    }

    #[tokio::test]
    async fn fragmented_output_padding_and_terminal_statuses_remain_distinct() -> Result {
        let mut wire = response_record(6, 1, b"first", 255)?;
        wire.extend(response_record(7, 1, b"private-secret", 2)?);
        wire.extend(response_record(6, 1, b"second", 1)?);
        wire.extend(response_record(7, 1, b"", 1)?);
        wire.extend(response_record(6, 1, b"", 1)?);
        wire.extend(response_record(
            3,
            1,
            &[0, 0, 0, 9, 2, 0xff, 0xff, 0xff],
            3,
        )?);
        let (client, mut peer) = tokio::io::duplex(1);
        let task = tokio::spawn(async move { peer.write_all(&wire).await });
        let mut reader = ResponseReader::new(client, options(3)?, 32)?;
        let mut output = Vec::new();
        let mut stderr = 0;
        let mut events = Vec::new();
        while let Some(event) = reader.next().await? {
            match &event {
                Event::Stdout(bytes) => {
                    assert!(bytes.len() <= 3);
                    output.extend_from_slice(bytes);
                }
                Event::StderrBytes(count) => stderr += count,
                _ => {}
            }
            events.push(event);
        }
        task.await??;
        assert_eq!(output, b"firstsecond");
        assert_eq!(stderr, 14);
        assert!(events.contains(&Event::StdoutEnd));
        assert!(events.contains(&Event::StderrEnd));
        assert_eq!(
            events.last(),
            Some(&Event::End {
                application_status: 9,
                protocol_status: ProtocolStatus::Overloaded
            })
        );
        assert!(!format!("{events:?}").contains("private-secret"));
        Ok(())
    }

    #[tokio::test]
    async fn end_request_can_implicitly_close_output_but_stdout_end_is_not_success() -> Result {
        for protocol in 0..4 {
            let wire = response_record(3, 1, &[0, 0, 0, 0, protocol, 0, 0, 0], 0)?;
            let mut reader = ResponseReader::new(wire.as_slice(), options(16)?, 0)?;
            assert!(matches!(reader.next().await?, Some(Event::End { .. })));
            assert_eq!(reader.next().await?, None);
        }
        let wire = response_record(6, 1, b"", 0)?;
        let mut reader = ResponseReader::new(wire.as_slice(), options(16)?, 0)?;
        assert_eq!(reader.next().await?, Some(Event::StdoutEnd));
        assert_eq!(
            reader.next().await.err().ok_or("missing EOF error")?.kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(reader.next().await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn malformed_records_and_illegal_stream_transitions_are_permanent_errors() -> Result {
        let valid = response_record(3, 1, &[0; 8], 0)?;
        let mut cases = Vec::new();
        for (index, value) in [
            (0, 0),
            (0, 2),
            (3, 0),
            (3, 2),
            (1, 0),
            (1, 1),
            (1, 4),
            (1, 5),
            (1, 255),
        ] {
            let mut bad = valid.clone();
            bad[index] = value;
            cases.push(bad);
        }
        for length in (0..8).chain([9, 65535]) {
            cases.push(response_record(3, 1, &vec![0; length], 0)?);
        }
        cases.push(response_record(3, 1, &[0, 0, 0, 0, 4, 0, 0, 0], 0)?);
        for kind in [6, 7] {
            for tail in [b"".as_slice(), b"late"] {
                let mut wire = response_record(kind, 1, b"", 0)?;
                wire.extend(response_record(kind, 1, tail, 0)?);
                cases.push(wire);
            }
        }
        for truncated in 0..valid.len() {
            cases.push(valid[..truncated].to_vec());
        }
        let padded = response_record(6, 1, b"x", 3)?;
        cases.push(padded[..padded.len() - 1].to_vec());
        for wire in cases {
            let mut reader = ResponseReader::new(wire.as_slice(), options(7)?, 65536)?;
            let mut failed = false;
            for _ in 0..4 {
                if reader.next().await.is_err() {
                    failed = true;
                    break;
                }
            }
            assert!(failed, "malformed response was accepted");
            assert!(reader.next().await.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn large_records_are_chunked_and_stderr_is_cumulatively_bounded() -> Result {
        let content = vec![b'x'; 65535];
        let mut wire = response_record(6, 1, &content, 255)?;
        wire.extend(response_record(3, 1, &[0; 8], 0)?);
        let mut reader = ResponseReader::new(wire.as_slice(), options(31)?, 0)?;
        let mut total = 0;
        while let Some(event) = reader.next().await? {
            if let Event::Stdout(bytes) = event {
                assert!(bytes.len() <= 31);
                total += bytes.len();
            }
        }
        assert_eq!(total, content.len());
        let mut wire = response_record(7, 1, b"abc", 0)?;
        wire.extend(response_record(7, 1, b"de", 0)?);
        let mut reader = ResponseReader::new(wire.as_slice(), options(31)?, 4)?;
        assert_eq!(reader.next().await?, Some(Event::StderrBytes(3)));
        assert!(reader.next().await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn progress_deadlines_and_cancellation_poison_partial_operations() -> Result {
        let (client, _peer) = tokio::io::duplex(1);
        let mut reader =
            ResponseReader::new(client, Options::new(16, Duration::from_millis(20))?, 0)?;
        assert_eq!(
            reader.next().await.err().ok_or("missing timeout")?.kind(),
            io::ErrorKind::TimedOut
        );
        assert!(reader.next().await.is_err());
        let (client, mut peer) = tokio::io::duplex(8);
        peer.write_all(&[1, 6, 0]).await?;
        let mut reader = ResponseReader::new(client, options(16)?, 0)?;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), reader.next())
                .await
                .is_err()
        );
        assert!(reader.next().await.is_err());
        let (client, _peer) = tokio::io::duplex(1);
        let mut writer = RequestWriter::new(client, options(16)?);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                writer.start(&[("CONTENT_LENGTH", b"0")], 0)
            )
            .await
            .is_err()
        );
        assert!(writer.start(&[("CONTENT_LENGTH", b"0")], 0).await.is_err());
        assert!(writer.finish().await.is_err());
        let (client, _peer) = tokio::io::duplex(1);
        let mut writer = RequestWriter::new(client, Options::new(16, Duration::from_millis(20))?);
        assert_eq!(
            writer
                .start(&[("CONTENT_LENGTH", b"0")], 0)
                .await
                .err()
                .ok_or("missing writer timeout")?
                .kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[tokio::test]
    async fn output_is_drained_while_request_input_is_blocked() -> Result {
        async fn receive(socket: &mut tokio::io::DuplexStream) -> io::Result<(u8, Vec<u8>)> {
            let mut header = [0; 8];
            socket.read_exact(&mut header).await?;
            let size = usize::from(u16::from_be_bytes([header[4], header[5]]));
            if header[0] != 1 || header[2..4] != [0, 1] || size > 1024 || header[6] != 0 {
                return Err(invalid("fixture received an unexpected request record"));
            }
            let mut content = vec![0; size];
            socket.read_exact(&mut content).await?;
            Ok((header[1], content))
        }
        let (client, mut peer) = tokio::io::duplex(64);
        let backend = tokio::spawn(async move {
            let (kind, content) = receive(&mut peer).await?;
            assert_eq!(kind, 1);
            assert_eq!(content, [0, 1, 0, 0, 0, 0, 0, 0]);
            loop {
                let (kind, content) = receive(&mut peer).await?;
                assert_eq!(kind, 4);
                if content.is_empty() {
                    break;
                }
            }
            // A write-before-read backend deliberately creates opposing pressure.
            // A client that uploads everything before reading will deadlock here.
            let response =
                response_record(6, 1, &vec![b'x'; 65535], 0).map_err(io::Error::other)?;
            peer.write_all(&response).await?;
            let mut received = 0;
            loop {
                let (kind, content) = receive(&mut peer).await?;
                assert_eq!(kind, 5);
                if content.is_empty() {
                    break;
                }
                received += content.len();
            }
            assert_eq!(received, 1048576);
            peer.write_all(&response_record(3, 1, &[0; 8], 0).map_err(io::Error::other)?)
                .await?;
            Ok::<_, io::Error>(())
        });
        let (reader, writer) = tokio::io::split(client);
        let mut writer = RequestWriter::new(writer, options(1024)?);
        let mut reader = ResponseReader::new(reader, options(1024)?, 0)?;
        let uploading = async {
            writer
                .start(&[("CONTENT_LENGTH", b"1048576")], 1048576)
                .await?;
            for _ in 0..64 {
                writer.write(&[b'y'; 16384]).await?;
            }
            writer.finish().await
        };
        let draining = async {
            let mut received = 0;
            let mut complete = false;
            while let Some(event) = reader.next().await? {
                match event {
                    Event::Stdout(bytes) => received += bytes.len(),
                    Event::End {
                        application_status: 0,
                        protocol_status: ProtocolStatus::Complete,
                    } => complete = true,
                    _ => return Err(invalid("fixture received an unexpected response event")),
                }
            }
            assert_eq!(received, 65535);
            assert!(complete);
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(uploading, draining)
        })
        .await??;
        backend.await??;
        Ok(())
    }

    #[tokio::test]
    async fn meaningful_partial_reads_extend_progress_without_a_total_response_limit() -> Result {
        let wire = response_record(3, 1, &[0; 8], 0)?;
        let (client, mut peer) = tokio::io::duplex(1);
        let task = tokio::spawn(async move {
            for byte in wire {
                peer.write_all(&[byte]).await?;
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Ok::<_, io::Error>(())
        });
        let mut reader =
            ResponseReader::new(client, Options::new(16, Duration::from_millis(150))?, 0)?;
        assert!(matches!(reader.next().await?, Some(Event::End { .. })));
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn keep_conn_sets_begin_flag_and_recycles_clean_halves_sequentially() -> Result {
        let (client, mut peer) = tokio::io::duplex(4096);
        let backend = tokio::spawn(async move {
            for seq in 1u8..=2 {
                let mut hdr = [0u8; 8];
                peer.read_exact(&mut hdr).await?;
                assert_eq!(hdr[1], BEGIN);
                let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                let mut body = vec![0u8; len];
                peer.read_exact(&mut body).await?;
                assert_eq!(body, [0, 1, 1, 0, 0, 0, 0, 0]);
                // Drain PARAMS and STDIN records until empty STDIN.
                loop {
                    peer.read_exact(&mut hdr).await?;
                    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                    let pad = usize::from(hdr[6]);
                    let mut discard = vec![0u8; len + pad];
                    peer.read_exact(&mut discard).await?;
                    if hdr[1] == STDIN && len == 0 {
                        break;
                    }
                }
                let payload = format!("resp-{seq}");
                let mut wire =
                    response_record(STDOUT, 1, payload.as_bytes(), 0).map_err(io::Error::other)?;
                wire.extend(response_record(STDOUT, 1, b"", 0).map_err(io::Error::other)?);
                wire.extend(response_record(END, 1, &[0; 8], 0).map_err(io::Error::other)?);
                peer.write_all(&wire).await?;
            }
            Ok::<_, io::Error>(())
        });

        let mut stream = client;
        for seq in 1u8..=2 {
            let (r, w) = tokio::io::split(stream);
            let mut writer = RequestWriter::new(w, options(1024)?).with_keep_conn(true);
            let mut reader = ResponseReader::new(r, options(1024)?, 0)?;
            writer.start(&[("CONTENT_LENGTH", b"0")], 0).await?;
            writer.finish().await?;
            let w_back = writer
                .into_inner_if_complete()
                .ok_or("writer should yield inner half after clean finish")?;
            let mut out = Vec::new();
            while let Some(event) = reader.next().await? {
                if let Event::Stdout(bytes) = event {
                    out.extend_from_slice(&bytes);
                }
            }
            assert_eq!(out, format!("resp-{seq}").as_bytes());
            let r_back = reader
                .into_inner_if_clean()
                .ok_or("reader should yield inner half after clean END_REQUEST")?;
            stream = r_back.unsplit(w_back);
        }
        backend.await??;

        // Incomplete writer or reader must refuse to yield inner halves.
        let (c2, _p2) = tokio::io::duplex(256);
        let (r2, w2) = tokio::io::split(c2);
        let writer = RequestWriter::new(w2, options(256)?).with_keep_conn(true);
        assert!(writer.into_inner_if_complete().is_none());
        let reader = ResponseReader::new(r2, options(256)?, 0)?;
        assert!(reader.into_inner_if_clean().is_none());
        Ok(())
    }
}
