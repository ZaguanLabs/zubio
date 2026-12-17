//! Bounded full response storage. No downstream bytes until END_REQUEST validates.
use super::super::{
    Peer, PeerFpmResponseGuard, RequestContext, State, per_peer_spool_limit, seconds,
};
use crate::{
    config::FastcgiResponseBuffering,
    streaming::{Payload, StoredFile},
};
use bytes::Bytes;
use http::StatusCode;
use std::{
    fs::File,
    io::{self, Write},
    sync::Arc,
};
use tokio::{sync::OwnedSemaphorePermit, time::Instant};

#[cfg(test)]
mod tests;

enum Storage {
    Memory(Vec<u8>),
    Disk(File, Vec<OwnedSemaphorePermit>),
}

pub(super) struct Buffer {
    storage: Storage,
    memory: OwnedSemaphorePermit,
    work: OwnedSemaphorePermit,
    slot: OwnedSemaphorePermit,
    peer: PeerFpmResponseGuard,
    root: Arc<crate::source::ReadRoot>,
    options: FastcgiResponseBuffering,
    deadline: Instant,
    length: u64,
}

struct HeldMemory {
    bytes: Vec<u8>,
    _memory: OwnedSemaphorePermit,
    _slot: OwnedSemaphorePermit,
    _peer: Option<PeerFpmResponseGuard>,
}
impl AsRef<[u8]> for HeldMemory {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

async fn disk<T: Send + 'static>(
    state: &Arc<State>,
    deadline: Instant,
    job: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, StatusCode> {
    if Instant::now() >= deadline {
        return Err(StatusCode::GATEWAY_TIMEOUT);
    }
    let permit = state
        .blocking
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        }),
    )
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::INSUFFICIENT_STORAGE)
}

impl Buffer {
    pub(super) fn new(
        context: &RequestContext,
        options: FastcgiResponseBuffering,
    ) -> Result<Self, StatusCode> {
        let state = &context.lease.state;
        let peer = Peer::try_acquire_fpm_response(
            state,
            context.lease.peer,
            &context.lease.peer_slot,
            per_peer_spool_limit(state.limits.fpm_buffered_responses),
        )
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let slot = state
            .fpm_responses
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let memory = state.buffer(options.memory_bytes)?;
        let work =
            state.buffer(state.limits.stream_buffer_bytes + state.limits.header_bytes + 16384)?;
        Ok(Self {
            storage: Storage::Memory(Vec::with_capacity(
                (options.memory_bytes as usize).min(4096),
            )),
            memory,
            work,
            slot,
            peer,
            root: context
                .generation
                .spool_root
                .clone()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
            options,
            deadline: Instant::now() + seconds(options.timeout_seconds),
            length: 0,
        })
    }
    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(super) fn maximum(&self) -> u64 {
        self.options.max_bytes
    }
    pub(super) async fn append(
        mut self,
        state: &Arc<State>,
        bytes: Bytes,
    ) -> Result<Self, StatusCode> {
        if Instant::now() >= self.deadline {
            return Err(StatusCode::GATEWAY_TIMEOUT);
        }
        let next = self
            .length
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= self.options.max_bytes)
            .ok_or(StatusCode::BAD_GATEWAY)?;
        if let Storage::Memory(data) = &mut self.storage {
            if next <= u64::from(self.options.memory_bytes) {
                data.extend_from_slice(&bytes);
                self.length = next;
                return Ok(self);
            }
            let mut remaining = self.options.max_bytes;
            let mut leases = Vec::new();
            while remaining != 0 {
                let count = u32::try_from(remaining.min(u64::from(u32::MAX)))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                leases.push(
                    state
                        .spool_bytes
                        .clone()
                        .try_acquire_many_owned(count)
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                );
                remaining -= u64::from(count);
            }
            // The complete state and data move into each job: cancellation cannot
            // return disk, memory or response slots while a physical write is live.
            let deadline = self.deadline;
            return disk(state, deadline, move || {
                let mut file = self.root.anonymous()?;
                if let Storage::Memory(data) = &self.storage {
                    file.write_all(data)?;
                }
                file.write_all(&bytes)?;
                self.storage = Storage::Disk(file, leases);
                self.length = next;
                Ok(self)
            })
            .await;
        }
        let deadline = self.deadline;
        disk(state, deadline, move || {
            if let Storage::Disk(file, _) = &mut self.storage {
                file.write_all(&bytes)?;
            }
            self.length = next;
            Ok(self)
        })
        .await
    }
    pub(super) async fn finish(self, _state: &Arc<State>) -> Result<(u64, Payload), StatusCode> {
        if Instant::now() >= self.deadline {
            return Err(StatusCode::GATEWAY_TIMEOUT);
        }
        if self.length == 0 {
            return Ok((0, Payload::Empty));
        }
        let Self {
            storage,
            memory,
            work,
            slot,
            peer,
            length,
            ..
        } = self;
        drop(work);
        let payload = match storage {
            Storage::Memory(bytes) => Payload::Bytes(Bytes::from_owner(HeldMemory {
                bytes,
                _memory: memory,
                _slot: slot,
                _peer: Some(peer),
            })),
            Storage::Disk(file, leases) => {
                drop(memory);
                Payload::BufferedFile {
                    file: StoredFile::reserved(file, leases, slot, Some(Box::new(peer))),
                    length,
                }
            }
        };
        Ok((length, payload))
    }
}
