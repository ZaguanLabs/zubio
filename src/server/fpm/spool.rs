use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::Arc,
};

use bytes::Bytes;
use http::StatusCode;
use http_body_util::BodyExt;
use tokio::{sync::OwnedSemaphorePermit, time::Instant};

use super::super::{
    Peer, PeerSpoolGuard, RequestContext, State, per_peer_spool_limit, proxy::Upload, seconds,
};
use http_body::Body;

// File drops before its reservations. Each blocking job owns this whole value;
// cancellation of its waiter cannot release quotas while a write is still live.
pub(super) struct Spool {
    file: File,
    _disk: OwnedSemaphorePermit,
    _slot: OwnedSemaphorePermit,
    _peer: PeerSpoolGuard,
    deadline: Instant,
    pub length: u64,
}

pub(super) async fn disk<T: Send + 'static>(
    state: &Arc<State>,
    deadline: Instant,
    job: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, StatusCode> {
    if Instant::now() >= deadline {
        return Err(StatusCode::REQUEST_TIMEOUT);
    }
    let permit = state
        .blocking
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let buffer = state.buffer(state.limits.stream_buffer_bytes)?;
    tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _buffer = buffer;
            job()
        }),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::INSUFFICIENT_STORAGE)
}

impl Spool {
    pub async fn collect(context: &RequestContext, mut upload: Upload) -> Result<Self, StatusCode> {
        let state = &context.lease.state;
        let maximum = u64::from(state.limits.spool_file_bytes).min(context.body_limit);
        let reserve = match upload.size_hint().exact() {
            Some(exact) if exact > maximum => return Err(StatusCode::PAYLOAD_TOO_LARGE),
            Some(exact) => exact,
            None => maximum,
        };
        let peer_guard = Peer::try_acquire_spool_upload(
            state,
            context.lease.peer,
            &context.lease.peer_slot,
            per_peer_spool_limit(state.limits.spool_uploads),
        )
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let disk_permit = state
            .spool_bytes
            .clone()
            .try_acquire_many_owned(
                u32::try_from(reserve).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let slot = state
            .spool_uploads
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let root = context
            .generation
            .spool_root
            .clone()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let deadline = Instant::now() + seconds(state.limits.spool_timeout_seconds);
        let mut spool = disk(state, deadline, move || {
            Ok(Self {
                file: root.anonymous()?,
                _disk: disk_permit,
                _slot: slot,
                _peer: peer_guard,
                deadline,
                length: 0,
            })
        })
        .await?;
        while let Some(frame) = tokio::time::timeout_at(deadline, upload.frame())
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        {
            let data = frame
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .into_data()
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let next = spool
                .length
                .checked_add(data.len() as u64)
                .filter(|size| *size <= reserve)
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
            spool = disk(state, deadline, move || {
                spool.file.write_all(&data)?;
                spool.length = next;
                Ok(spool)
            })
            .await?;
        }
        tokio::time::timeout_at(deadline, upload.validate_buffered_end())
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(actual) = usize::try_from(spool.length)
            && actual < spool._disk.num_permits()
            && let Some(exact_permit) = spool._disk.split(actual)
        {
            spool._disk = exact_permit;
        }
        disk(state, deadline, move || {
            spool.file.seek(SeekFrom::Start(0))?;
            Ok(spool)
        })
        .await
    }

    pub async fn chunk(mut self, state: &Arc<State>) -> Result<(Self, Bytes), StatusCode> {
        let capacity = state.limits.stream_buffer_bytes as usize;
        disk(state, self.deadline, move || {
            let mut bytes = vec![0; capacity];
            let count = loop {
                match self.file.read(&mut bytes) {
                    Ok(count) => break count,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            };
            bytes.truncate(count);
            Ok((self, Bytes::from(bytes)))
        })
        .await
    }
}
