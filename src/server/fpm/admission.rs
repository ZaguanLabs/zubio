//! Shared FastCGI peer ceilings. Slots follow the physical storage, including
//! blocking jobs and response bytes still owned by the frontend transport.
use super::super::{Peer, PeerKey, RequestContext, State, per_peer_spool_limit, proxy};
use http::StatusCode;
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

#[derive(Default)]
pub(in crate::server) struct PeerBuffers {
    uploads: OnceLock<Arc<Semaphore>>,
    responses: OnceLock<Arc<Semaphore>>,
    active: AtomicU32,
}

impl PeerBuffers {
    pub(in crate::server) fn is_idle(&self) -> bool {
        self.active.load(Ordering::SeqCst) == 0
    }
}

pub(super) struct PeerGuard {
    state: Arc<State>,
    peer: PeerKey,
    slot: Arc<Peer>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        self.slot.fpm_buffers.active.fetch_sub(1, Ordering::SeqCst);
        self.state.maybe_evict_peer(self.peer, &self.slot);
    }
}

#[derive(Clone, Copy)]
pub(super) enum BufferKind {
    Upload,
    Response,
}

impl BufferKind {
    pub(super) async fn reserve(
        self,
        context: &RequestContext,
        pool: &proxy::Pool,
        remaining: &mut Duration,
        deadline: Instant,
    ) -> Result<Option<PeerGuard>, StatusCode> {
        let lease = &context.lease;
        let buffers = &lease.peer_slot.fpm_buffers;
        let limits = &lease.state.limits;
        let (slots, global, rejection) = match self {
            Self::Upload => (
                &buffers.uploads,
                limits.spool_uploads,
                Rejection::PeerUpload,
            ),
            Self::Response => (
                &buffers.responses,
                limits.fpm_buffered_responses,
                Rejection::PeerResponse,
            ),
        };
        let limit = per_peer_spool_limit(global);
        // No independent peer constraint for tiny or disabled global pools.
        // Leave those to the existing immediate global admission check.
        if limit == global {
            return Ok(None);
        }
        let slots = slots.get_or_init(|| Arc::new(Semaphore::new(limit as usize)));
        let permit = pool
            .acquire_slot(slots, remaining, Some(deadline))
            .await
            .map_err(|_| rejection.reject(context))?;
        // The request holds the peer until this guard has taken ownership.
        buffers.active.fetch_add(1, Ordering::SeqCst);
        Ok(Some(PeerGuard {
            state: lease.state.clone(),
            peer: lease.peer,
            slot: lease.peer_slot.clone(),
            _permit: permit,
        }))
    }
}

#[derive(Clone, Copy)]
pub(in crate::server) enum Rejection {
    PeerUpload,
    PeerResponse,
    Upload,
    Response,
    Disk,
    Memory,
}

impl Rejection {
    pub(in crate::server) fn name(self) -> &'static str {
        match self {
            Self::PeerUpload => "per_peer_spool_uploads",
            Self::PeerResponse => "per_peer_fpm_buffered_responses",
            Self::Upload => "spool_uploads",
            Self::Response => "fpm_buffered_responses",
            Self::Disk => "spool_bytes",
            Self::Memory => "fpm_buffers",
        }
    }

    #[cold]
    pub(super) fn reject(self, context: &RequestContext) -> StatusCode {
        let lease = &context.lease;
        let counts = &lease.state.stats.0.admission_rejections;
        let counter = match self {
            Self::PeerUpload => &counts.per_peer_spool_uploads,
            Self::PeerResponse => &counts.per_peer_fpm_buffered_responses,
            Self::Upload => &counts.spool_uploads,
            Self::Response => &counts.fpm_buffered_responses,
            Self::Disk => &counts.spool_bytes,
            Self::Memory => &counts.fpm_buffers,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        lease.fpm_rejection.set(Some(self));
        tracing::warn!(target: "zubio", event = "fpm_admission_rejected", request_id = lease.id,
            generation = lease.generation, site = lease.site, status = 503, reason = self.name());
        StatusCode::SERVICE_UNAVAILABLE
    }
}
