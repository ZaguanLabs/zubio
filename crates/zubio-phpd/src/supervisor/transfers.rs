//! Explicit ZPH3 admission. Slow upload/delivery never owns a PHP execution slot.

use super::*;
use std::fs::File;
use zubio_php_protocol::{
    spool::{CHUNK_BYTES, Spool, Storage},
    transfer::{self, RequestHead, ResponseHead},
};

#[derive(Clone, Debug)]
pub struct TransferConfig {
    pub directory: PathBuf,
    pub maximum: u32,
    pub bytes: u32,
    pub files: u32,
}

impl TransferConfig {
    pub(super) fn validate(&self) -> io::Result<()> {
        if !self.directory.is_absolute()
            || self.directory.to_str().is_none()
            || self.directory.as_os_str().len() > 4096
            || self
                .directory
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(u8::is_ascii_control)
            || self.maximum <= crate::protocol::MAX_BODY as u32
            || self.maximum > transfer::MAX_TRANSFER
            || self.bytes < 4 * self.maximum
            || self.bytes > 2 * 1024 * 1024 * 1024
            || !(4..=256).contains(&self.files)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) struct TransferState {
    root: Arc<File>,
    storage: Storage,
    maximum: u32,
}

impl TransferState {
    pub(super) fn new(config: &TransferConfig) -> io::Result<Self> {
        config.validate()?;
        let fd = rustix::fs::openat2(
            rustix::fs::CWD,
            &config.directory,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )?;
        let st = rustix::fs::fstat(&fd)?;
        if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
            return Err(invalid());
        }
        // Fail before binding when this filesystem does not support anonymous files.
        drop(rustix::fs::openat2(
            &fd,
            ".",
            rustix::fs::OFlags::TMPFILE
                | rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            rustix::fs::ResolveFlags::BENEATH
                | rustix::fs::ResolveFlags::NO_SYMLINKS
                | rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )?);
        Ok(Self {
            root: Arc::new(File::from(fd)),
            maximum: config.maximum,
            storage: Storage {
                bytes: Arc::new(Semaphore::new(config.bytes as usize)),
                files: Arc::new(Semaphore::new(config.files as usize)),
                blocking: Arc::new(Semaphore::new(4)),
                buffers: Arc::new(Semaphore::new((64 * CHUNK_BYTES) as usize)),
            },
        })
    }

    async fn receive(
        &self,
        input: &mut (impl tokio::io::AsyncRead + Unpin),
        length: u32,
    ) -> io::Result<Spool> {
        self.storage
            .receive(self.root.clone(), input, length, self.maximum)
            .await
    }
}

impl Worker {
    async fn exchange_transfer(
        &mut self,
        config: &Config,
        state: &TransferState,
        head: &RequestHead,
        body: Spool,
        reservation: Reservation,
    ) -> io::Result<(ResponseHead, Spool)> {
        // Include native files in the same aggregate budget, through acknowledgement or kill/reap.
        self.transfer_reservation = Some(reservation);
        self.start(config).await?;
        let child = self.child.as_mut().ok_or_else(invalid)?;
        let input = child.stdin.as_mut().ok_or_else(invalid)?;
        head.write(input, state.maximum).await?;
        body.send(&state.storage, input).await?;
        let output = child.stdout.as_mut().ok_or_else(invalid)?;
        let response = ResponseHead::read(output, state.maximum, &head.request.method).await?;
        let body = state.receive(output, response.length).await?;
        let mut complete = [0; 8];
        output.read_exact(&mut complete).await?;
        if &complete != b"ZPW3END\0" {
            return Err(invalid());
        }
        if is_multipart(&head.request.content_type) {
            self.clear_uploads();
        }
        self.transfer_reservation.take();
        self.requests += 1;
        Ok((response, body))
    }
}

async fn failure(socket: &mut UnixStream, config: &Config, status: u16) {
    use tokio::io::AsyncWriteExt;
    let mut response = Response::failure(status);
    let body = std::mem::take(&mut response.body);
    let head = ResponseHead {
        response,
        length: body.len() as u32,
    };
    let _ = timeout(config.delivery_timeout, async {
        head.write(socket, transfer::MAX_TRANSFER, "GET").await?;
        socket.write_all(&body).await
    })
    .await;
}

pub(super) async fn serve(
    mut socket: UnixStream,
    config: Arc<Config>,
    pool: Pool,
    state: Arc<TransferState>,
    stop: CancellationToken,
) {
    let admission = async {
        let head = RequestHead::read(&mut socket, state.maximum).await?;
        let entrypoint = crate::entrypoints::select(
            &head.request.target,
            &config.script_name,
            config.path_info,
            &config.entrypoints,
        )
        .ok_or_else(invalid)?;
        let body = state.receive(&mut socket, head.length).await?;
        transfer::read_commit(&mut socket).await?;
        Ok::<_, io::Error>((head, body, entrypoint))
    };
    let admitted = tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        result = timeout(config.admission_timeout, admission) => result,
    };
    let (head, body, entrypoint) = match admitted {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(e)) => {
            failure(
                &mut socket,
                &config,
                if e.kind() == io::ErrorKind::WouldBlock {
                    503
                } else {
                    400
                },
            )
            .await;
            return;
        }
        Err(_) => {
            failure(&mut socket, &config, 408).await;
            return;
        }
    };
    // Storage saturation must shed admission without killing a healthy idle PHP process.
    let reservation = match state.storage.reserve(2 * state.maximum, 2) {
        Ok(reservation) => reservation,
        Err(_) => {
            failure(&mut socket, &config, 503).await;
            return;
        }
    };
    let selected = match pool.lock() {
        Ok(mut pool) => {
            let ready = pool
                .iter()
                .rposition(|w| w.entrypoint == entrypoint && w.child.is_some())
                .or_else(|| {
                    let now = Instant::now();
                    pool.iter()
                        .rposition(|w| w.entrypoint == entrypoint && now >= w.retry_after)
                });
            match ready {
                Some(index) => Ok(pool.swap_remove(index)),
                None if pool.iter().any(|w| w.entrypoint == entrypoint) => Err(502),
                None => Err(503),
            }
        }
        Err(_) => Err(503),
    };
    let mut worker = match selected {
        Ok(worker) => worker,
        Err(status) => {
            failure(&mut socket, &config, status).await;
            return;
        }
    };
    let mut extra = [0];
    let result = tokio::select! {
        biased;
        _ = stop.cancelled() => Err(503),
        _ = socket.read(&mut extra) => Err(499),
        result = timeout(config.execution_timeout, worker.exchange_transfer(&config, &state, &head, body, reservation)) => match result {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => Err(503),
            Ok(Err(_)) => Err(502), Err(_) => Err(504),
        },
    };
    if result.is_err() || worker.requests >= config.max_requests {
        let backoff = matches!(result, Err(502 | 504));
        worker.stop(backoff).await;
    }
    if let Ok(mut pool) = pool.lock() {
        pool.push(worker);
    }
    if stop.is_cancelled() {
        return;
    }
    match result {
        Ok((response, body)) => {
            let _ = tokio::select! {
                biased;
                _ = stop.cancelled() => Ok(()),
                result = timeout(config.delivery_timeout, async {
                    response.write(&mut socket, state.maximum, &head.request.method).await?;
                    body.send(&state.storage, &mut socket).await
                }) => result.map(|_| ()).map_err(io::Error::other),
            };
        }
        Err(status) => failure(&mut socket, &config, status).await,
    }
}
