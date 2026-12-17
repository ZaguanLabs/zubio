//! Shared bounded response bodies. Streaming errors remain errors after headers.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use std::{future::Future, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;
pub(crate) trait TunnelIo:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TunnelIo for T {}

pub(crate) enum Payload {
    Empty,
    Bytes(Bytes),
    Stream(ResponseBody),
    Upgrade(Box<dyn TunnelIo>),
    File {
        file: std::fs::File,
        offset: u64,
        length: u64,
    },
    BufferedFile {
        file: StoredFile,
        length: u64,
    },
}

// Move the file and its reservations together through physical storage jobs.
pub(crate) struct StoredFile {
    file: std::fs::File,
    _disk: Vec<OwnedSemaphorePermit>,
    _slot: Option<OwnedSemaphorePermit>,
    _peer: Option<Box<dyn Send + Sync + 'static>>,
}
impl StoredFile {
    pub(crate) fn reserved(
        file: std::fs::File,
        disk: Vec<OwnedSemaphorePermit>,
        slot: OwnedSemaphorePermit,
        peer: Option<Box<dyn Send + Sync + 'static>>,
    ) -> Self {
        Self {
            file,
            _disk: disk,
            _slot: Some(slot),
            _peer: peer,
        }
    }
}

impl Payload {
    pub(crate) async fn prepare(
        self,
        capacity: usize,
        _timeout: Duration,
        blocking: Arc<Semaphore>,
        buffers: Arc<Semaphore>,
    ) -> io::Result<ResponseBody> {
        match self {
            Self::Empty => Ok(empty()),
            Self::Bytes(bytes) => {
                if bytes.is_empty() {
                    Ok(empty())
                } else {
                    Ok(Full::new(bytes)
                        .map_err(|never| match never {})
                        .boxed_unsync())
                }
            }
            Self::Stream(body) => Ok(body),
            Self::Upgrade(_) => Err(io::Error::other("upgrade requires an HTTP1 tunnel")),
            Self::File {
                file,
                offset,
                length,
            } => {
                if length == 0 {
                    return Ok(empty());
                }
                Ok(FileBody {
                    file: Some(StoredFile {
                        file,
                        _disk: vec![],
                        _slot: None,
                        _peer: None,
                    }),
                    pending: None,
                    offset,
                    remaining: length,
                    capacity,
                    blocking,
                    buffers,
                }
                .boxed_unsync())
            }
            Self::BufferedFile { file, length } => {
                if length == 0 {
                    return Ok(empty());
                }
                Ok(FileBody {
                    file: Some(file),
                    pending: None,
                    offset: 0,
                    remaining: length,
                    capacity,
                    blocking,
                    buffers,
                }
                .boxed_unsync())
            }
        }
    }
}

pub(crate) fn reserved_bytes(bytes: Vec<u8>, reservation: OwnedSemaphorePermit) -> Bytes {
    Bytes::from_owner(Chunk {
        bytes,
        _reservation: reservation,
    })
}

pub(crate) fn empty() -> ResponseBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// The permit lives inside the closure, including after waiter cancellation.
async fn file_job<T: Send + 'static>(
    blocking: Arc<Semaphore>,
    job: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let permit = blocking.acquire_owned().await.map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(io::Error::other)?
}

struct Chunk {
    bytes: Vec<u8>,
    _reservation: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

type ReadJob = Pin<Box<dyn Future<Output = io::Result<(StoredFile, Bytes)>> + Send>>;
struct FileBody {
    file: Option<StoredFile>,
    pending: Option<ReadJob>,
    offset: u64,
    remaining: u64,
    capacity: usize,
    blocking: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        if self.pending.is_none() {
            let Some(file) = self.file.take() else {
                self.remaining = 0;
                return Poll::Ready(Some(Err(io::Error::other("file body lost its reader"))));
            };
            let blocking = self.blocking.clone();
            let buffers = self.buffers.clone();
            let offset = self.offset;
            let capacity = self
                .capacity
                .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
            self.pending = Some(Box::pin(async move {
                let count = u32::try_from(capacity).map_err(io::Error::other)?;
                let reservation = buffers
                    .acquire_many_owned(count)
                    .await
                    .map_err(io::Error::other)?;
                file_job(blocking, move || {
                    use std::os::unix::fs::FileExt;
                    let mut bytes = vec![0; capacity];
                    let count = loop {
                        match file.file.read_at(&mut bytes, offset) {
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            result => break result?,
                        }
                    };
                    if count == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "file shortened during response",
                        ));
                    }
                    bytes.truncate(count);
                    if bytes.capacity() > 4096 && bytes.capacity() > count.saturating_mul(2) {
                        bytes.shrink_to_fit();
                    }
                    Ok((file, reserved_bytes(bytes, reservation)))
                })
                .await
            }));
        }
        let Some(job) = &mut self.pending else {
            return Poll::Ready(None);
        };
        let result = std::task::ready!(job.as_mut().poll(cx));
        self.pending = None;
        let result = match result {
            Ok((file, bytes)) => {
                let len = bytes.len() as u64;
                self.file = Some(file);
                self.offset = self.offset.saturating_add(len);
                self.remaining -= len;
                Ok(Frame::data(bytes))
            }
            Err(error) => {
                self.remaining = 0;
                Err(error)
            }
        };
        Poll::Ready(Some(result))
    }
    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use std::io::Write;

    #[tokio::test]
    async fn cancelled_storage_jobs_keep_work_and_buffer_reservations_until_the_job_ends()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Condvar, Mutex};
        struct Release(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                *self.0.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
                self.0.1.notify_all();
            }
        }
        let blocking = Arc::new(Semaphore::new(1));
        let buffers = Arc::new(Semaphore::new(16));
        let reservation = buffers.clone().acquire_many_owned(16).await?;
        let latch = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Release(latch.clone());
        let (started, ready) = tokio::sync::oneshot::channel();
        let quota = blocking.clone();
        let waiter = tokio::spawn(async move {
            file_job(quota, move || {
                let _reservation = reservation;
                let _ = started.send(());
                let mut done = latch.0.lock().unwrap_or_else(|p| p.into_inner());
                while !*done {
                    done = latch.1.wait(done).unwrap_or_else(|p| p.into_inner());
                }
                Ok(())
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await??;
        waiter.abort();
        let _ = waiter.await;
        let work_held = blocking.available_permits() == 0;
        let memory_held = buffers.available_permits() == 0;
        drop(release);
        let _work =
            tokio::time::timeout(Duration::from_secs(2), blocking.acquire_owned()).await??;
        let _memory =
            tokio::time::timeout(Duration::from_secs(2), buffers.acquire_many_owned(16)).await??;
        assert!(work_held && memory_held);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_storage_jobs_keep_spool_bytes_and_response_slots_until_physical_completion()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = fixtures::Scratch::new()?;
        let file = std::fs::File::open(scratch.write("data", "response")?)?;
        let disk = Arc::new(Semaphore::new(16));
        let slots = Arc::new(Semaphore::new(1));
        let file = StoredFile::reserved(
            file,
            vec![disk.clone().acquire_many_owned(16).await?],
            slots.clone().acquire_owned().await?,
            None,
        );
        let blocking = Arc::new(Semaphore::new(1));
        let jobs = blocking.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let waiter = tokio::spawn(async move {
            file_job(jobs, move || {
                let _file = file;
                let _ = started.send(());
                let _ = held.recv();
                Ok(())
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await??;
        waiter.abort();
        let _ = waiter.await;
        let charged = disk.available_permits() == 0
            && slots.available_permits() == 0
            && blocking.available_permits() == 0;
        drop(release);
        let _disk =
            tokio::time::timeout(Duration::from_secs(2), disk.acquire_many_owned(16)).await??;
        let _slot = tokio::time::timeout(Duration::from_secs(2), slots.acquire_owned()).await??;
        let _work =
            tokio::time::timeout(Duration::from_secs(2), blocking.acquire_owned()).await??;
        assert!(charged);
        Ok(())
    }

    #[tokio::test]
    async fn file_chunk_memory_follows_all_byte_clones_after_body_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = fixtures::Scratch::new()?;
        let path = scratch.write("held", "12345678")?;
        let buffers = Arc::new(Semaphore::new(16));
        let mut body = Payload::File {
            file: std::fs::File::open(path)?,
            offset: 0,
            length: 8,
        }
        .prepare(
            16,
            Duration::from_secs(1),
            Arc::new(Semaphore::new(1)),
            buffers.clone(),
        )
        .await?;
        let bytes = body
            .frame()
            .await
            .ok_or("missing frame")??
            .into_data()
            .map_err(|_| "missing data")?;
        let copy = bytes.clone();
        drop(bytes);
        drop(body);
        assert_eq!(buffers.available_permits(), 8);
        drop(copy);
        assert_eq!(buffers.available_permits(), 16);
        Ok(())
    }

    #[tokio::test]
    async fn selected_file_bounds_survive_growth_and_report_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = fixtures::Scratch::new()?;
        let path = scratch.write("data", "0123456789")?;
        let payload = Payload::File {
            file: std::fs::File::open(&path)?,
            offset: 2,
            length: 5,
        };
        let body = payload
            .prepare(
                16384,
                Duration::from_secs(1),
                Arc::new(Semaphore::new(2)),
                Arc::new(Semaphore::new(65536)),
            )
            .await?;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(b"appended after selection")?;
        assert_eq!(body.collect().await?.to_bytes(), b"23456".as_slice());
        let payload = Payload::File {
            file: std::fs::File::open(&path)?,
            offset: 0,
            length: 10,
        };
        let mut body = payload
            .prepare(
                16384,
                Duration::from_secs(1),
                Arc::new(Semaphore::new(2)),
                Arc::new(Semaphore::new(65536)),
            )
            .await?;
        std::fs::write(&path, "X")?;
        assert_eq!(
            body.frame()
                .await
                .ok_or("missing data frame")??
                .into_data()
                .map_err(|_| "not data")?,
            b"X".as_slice()
        );
        let error = body
            .frame()
            .await
            .ok_or("missing truncation error")?
            .err()
            .ok_or("truncation was silently accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }
}
