//! One optional growth attempt per connection, shared by its local stream tasks.
use std::{
    cell::{Cell, OnceCell},
    sync::{Arc, atomic::Ordering},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, OwnedSemaphorePermit},
};

use super::State;

type Reservation = (OwnedSemaphorePermit, OwnedSemaphorePermit);

#[derive(Default)]
pub(super) struct Window {
    ready: Notify,
    uploads: Cell<usize>,
    // Keep both permits through idle periods and until the last stream drops.
    // Lowering a target cannot retract credit already granted to the peer.
    attempt: OnceCell<Option<Reservation>>,
}

pub(super) struct Interest<'a>(&'a Window);

impl Drop for Interest<'_> {
    fn drop(&mut self) {
        self.0.uploads.set(self.0.uploads.get() - 1);
    }
}

impl Window {
    pub(super) fn interested(&self) -> Interest<'_> {
        self.uploads.set(self.uploads.get() + 1);
        self.ready.notify_one();
        Interest(self)
    }

    pub(super) fn pending(&self) -> bool {
        self.attempt.get().is_none()
    }

    pub(super) async fn wait(&self) {
        self.ready.notified().await;
    }

    pub(super) fn grow<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        state: &Arc<State>,
        connection: &mut ::h2::server::Connection<T, Bytes>,
    ) {
        // The triggering upload may have finished or reset before we woke up.
        if self.uploads.get() == 0 {
            return;
        }
        self.attempt.get_or_init(|| {
            let result = Self::reserve(state, connection);
            if result.is_none() {
                state
                    .stats
                    .0
                    .http2_upload_growth_skipped
                    .fetch_add(1, Ordering::Relaxed);
            }
            result
        });
    }

    fn reserve<T: AsyncRead + AsyncWrite + Unpin>(
        state: &Arc<State>,
        connection: &mut ::h2::server::Connection<T, Bytes>,
    ) -> Option<Reservation> {
        let extra = state.limits.http2_upload_reservation();
        let budget = state
            .http2_upload_budget
            .as_ref()?
            .clone()
            .try_acquire_many_owned(extra)
            .ok()?;
        let buffers = state.buffer(extra).ok()?;
        let target = state.limits.http2_upload_window_bytes;
        // A pending SETTINGS acknowledgement prevents another settings change.
        // In that case drop both permits and continue with the initial windows.
        connection.set_initial_window_size(target).ok()?;
        connection.set_target_window_size(target);
        Some((budget, buffers))
    }
}
