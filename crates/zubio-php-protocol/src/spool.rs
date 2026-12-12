//! Anonymous file storage with reservations retained by physical blocking jobs.
//! No paths come from the protocol. Callers supply an already validated directory descriptor.

use crate::protocol::invalid;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore},
};

pub const CHUNK_BYTES: u32 = 64 * 1024;

#[derive(Clone)]
pub struct Storage {
    pub bytes: Arc<Semaphore>,
    pub files: Arc<Semaphore>,
    pub blocking: Arc<Semaphore>,
    pub buffers: Arc<Semaphore>,
}

fn exhausted() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "PHP transfer quota exhausted")
}

impl Storage {
    /// Reserve worst-case storage before any allocation, file creation or worker execution.
    pub fn reserve(&self, bytes: u32, files: u32) -> io::Result<Reservation> {
        Ok(Reservation {
            _bytes: self
                .bytes
                .clone()
                .try_acquire_many_owned(bytes)
                .map_err(|_| exhausted())?,
            _files: self
                .files
                .clone()
                .try_acquire_many_owned(files)
                .map_err(|_| exhausted())?,
        })
    }

    async fn job<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let permit = self
            .blocking
            .clone()
            .try_acquire_owned()
            .map_err(|_| exhausted())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(io::Error::other)?
    }

    fn buffer(&self) -> io::Result<OwnedSemaphorePermit> {
        self.buffers
            .clone()
            .try_acquire_many_owned(CHUNK_BYTES)
            .map_err(|_| exhausted())
    }

    pub async fn receive(
        &self,
        root: Arc<File>,
        input: &mut (impl AsyncRead + Unpin),
        length: u32,
        maximum: u32,
    ) -> io::Result<Spool> {
        if length > maximum || maximum > crate::transfer::MAX_TRANSFER {
            return Err(invalid());
        }
        let reservation = self.reserve(maximum, 1)?;
        let mut spool = self
            .job(move || {
                let fd = rustix::fs::openat2(
                    &*root,
                    ".",
                    rustix::fs::OFlags::TMPFILE
                        | rustix::fs::OFlags::RDWR
                        | rustix::fs::OFlags::CLOEXEC
                        | rustix::fs::OFlags::EXCL,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    rustix::fs::ResolveFlags::BENEATH
                        | rustix::fs::ResolveFlags::NO_SYMLINKS
                        | rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )?;
                Ok(Spool {
                    file: File::from(fd),
                    _reservation: reservation,
                    length,
                })
            })
            .await?;
        let mut remaining = length;
        let mut buf = Vec::with_capacity((length.min(CHUNK_BYTES)) as usize);
        while remaining != 0 {
            let permit = self.buffer()?;
            let want = remaining.min(CHUNK_BYTES) as usize;
            buf.resize(want, 0);
            input.read_exact(&mut buf).await?;
            remaining -= want as u32;
            let (next_spool, returned_buf) = self
                .job(move || {
                    let _permit = permit;
                    spool.file.write_all(&buf)?;
                    Ok((spool, buf))
                })
                .await?;
            spool = next_spool;
            buf = returned_buf;
        }
        Ok(spool)
    }
}

pub struct Reservation {
    _bytes: OwnedSemaphorePermit,
    _files: OwnedSemaphorePermit,
}

pub struct Spool {
    // Drop the descriptor before reservations. Blocking closures own the entire value.
    file: File,
    _reservation: Reservation,
    pub length: u32,
}

impl Spool {
    pub async fn send(
        mut self,
        storage: &Storage,
        output: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        self = storage
            .job(move || {
                self.file.seek(SeekFrom::Start(0))?;
                Ok(self)
            })
            .await?;
        let mut remaining = self.length;
        let mut data = Vec::with_capacity((self.length.min(CHUNK_BYTES)) as usize);
        while remaining != 0 {
            let permit = storage.buffer()?;
            let capacity = remaining.min(CHUNK_BYTES) as usize;
            let (next, returned, permit) = storage
                .job(move || {
                    data.resize(capacity, 0);
                    self.file.read_exact(&mut data)?;
                    Ok((self, data, permit))
                })
                .await?;
            self = next;
            data = returned;
            output.write_all(&data).await?;
            remaining -= data.len() as u32;
            drop(permit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Root(PathBuf);
    impl Root {
        fn new() -> io::Result<(Self, Arc<File>)> {
            let path = std::env::temp_dir().join(format!(
                "zubio-spool-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new().create(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
            let fd = Arc::new(File::open(&path)?);
            Ok((Self(path), fd))
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    fn storage() -> Storage {
        Storage {
            bytes: Arc::new(Semaphore::new(2 * 1024 * 1024)),
            files: Arc::new(Semaphore::new(2)),
            blocking: Arc::new(Semaphore::new(1)),
            buffers: Arc::new(Semaphore::new(CHUNK_BYTES as usize)),
        }
    }

    #[tokio::test]
    async fn anonymous_roundtrip_short_input_and_storage_quotas() -> io::Result<()> {
        let (root, fd) = Root::new()?;
        let storage = storage();
        let data = vec![0xa5; 1024 * 1024 + 3];
        let mut input = data.as_slice();
        let spool = storage
            .receive(fd.clone(), &mut input, data.len() as u32, 2 * 1024 * 1024)
            .await?;
        assert_eq!(storage.bytes.available_permits(), 0);
        assert!(storage.reserve(1, 1).is_err());
        assert_eq!(std::fs::read_dir(&root.0)?.count(), 0);
        let mut out = Vec::new();
        spool.send(&storage, &mut out).await?;
        assert_eq!(out, data);
        assert_eq!(storage.bytes.available_permits(), 2 * 1024 * 1024);
        assert_eq!(storage.files.available_permits(), 2);
        let mut short = &b"short"[..];
        assert!(storage.receive(fd, &mut short, 64, 1024).await.is_err());
        assert_eq!(storage.bytes.available_permits(), 2 * 1024 * 1024);
        assert_eq!(storage.files.available_permits(), 2);
        assert_eq!(storage.buffers.available_permits(), CHUNK_BYTES as usize);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_waiter_retains_physical_job_file_and_byte_reservations() -> io::Result<()> {
        let (_root, fd) = Root::new()?;
        let storage = storage();
        let mut input = &b""[..];
        let spool = storage.receive(fd, &mut input, 0, 2 * 1024 * 1024).await?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let copy = storage.clone();
        let task = tokio::spawn(async move {
            copy.job(move || {
                let _spool = spool;
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            })
            .await
        });
        started_rx.await.map_err(io::Error::other)?;
        task.abort();
        let _ = task.await;
        assert_eq!(storage.blocking.available_permits(), 0);
        assert_eq!(storage.bytes.available_permits(), 0);
        assert_eq!(storage.files.available_permits(), 1);
        release_tx.send(()).map_err(io::Error::other)?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while storage.blocking.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(storage.bytes.available_permits(), 2 * 1024 * 1024);
        assert_eq!(storage.files.available_permits(), 2);
        Ok(())
    }
}
