//! Finite write admission; no content reads, regex engine, polling task or cache.
use crate::{config::ReadOnly, source::ReadRoot};
use http::{Method, StatusCode};
use std::{io, path::PathBuf, sync::Arc};
use tokio::sync::Semaphore;

pub(crate) struct Guard {
    root: ReadRoot,
    leaf: PathBuf,
    exempt_paths: Vec<String>,
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && !path.contains("//")
        && path.split('/').count() <= 33
        && path[1..].split('/').all(|part| {
            part == "{hex36}"
                || (!matches!(part, "." | "..")
                    && part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
                    }))
        })
}

fn matches_path(template: &str, path: &str) -> bool {
    let mut parts = path.split('/');
    for expected in template.split('/') {
        let Some(actual) = parts.next() else {
            return false;
        };
        if expected == "{hex36}" {
            if actual.len() != 36
                || !actual
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f' | b'-'))
            {
                return false;
            }
        } else if actual != expected {
            return false;
        }
    }
    parts.next().is_none()
}

impl Guard {
    pub(crate) fn prepare(policy: &ReadOnly) -> io::Result<Self> {
        let parent = policy
            .marker
            .parent()
            .ok_or_else(|| io::Error::other("marker parent missing"))?;
        let leaf = policy
            .marker
            .file_name()
            .ok_or_else(|| io::Error::other("marker name missing"))?;
        let root = ReadRoot::new_control(parent)?;
        root.control_file_present(leaf.as_ref())?;
        Ok(Self {
            root,
            leaf: leaf.into(),
            exempt_paths: policy.exempt_paths.clone(),
        })
    }

    pub(crate) fn path_exempt(&self, path: &str) -> bool {
        self.exempt_paths
            .iter()
            .any(|template| matches_path(template, path))
    }

    pub(crate) fn exempt(&self, method: &Method, path: &str) -> bool {
        matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || self.path_exempt(path)
    }

    pub(crate) async fn check(self: Arc<Self>, blocking: Arc<Semaphore>) -> Result<(), StatusCode> {
        metadata_job(blocking, move || {
            match self.root.control_file_present(&self.leaf) {
                Ok(false) => Ok(()),
                Ok(true) | Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
            }
        })
        .await
    }
}

async fn metadata_job(
    blocking: Arc<Semaphore>,
    job: impl FnOnce() -> Result<(), StatusCode> + Send + 'static,
) -> Result<(), StatusCode> {
    let permit = blocking
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        // The permit follows the syscall even if the awaiting stream is cancelled.
        let _permit = permit;
        job()
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelled_stalled_marker_io_keeps_the_shared_quota_until_completion()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;
        struct Release(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                *self.0.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
                self.0.1.notify_all();
            }
        }
        let blocking = Arc::new(Semaphore::new(1));
        let latch = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Release(latch.clone());
        let (started, ready) = tokio::sync::oneshot::channel();
        let quota = blocking.clone();
        let waiter = tokio::spawn(metadata_job(quota, move || {
            let _ = started.send(());
            let mut done = latch.0.lock().unwrap_or_else(|p| p.into_inner());
            while !*done {
                done = latch.1.wait(done).unwrap_or_else(|p| p.into_inner());
            }
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), ready).await??;
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));
        assert_eq!(blocking.available_permits(), 0);
        assert_eq!(
            metadata_job(blocking.clone(), || Ok(())).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        drop(release);
        let permit = tokio::time::timeout(Duration::from_secs(2), blocking.acquire()).await??;
        drop(permit);
        assert_eq!(blocking.available_permits(), 1);
        Ok(())
    }
}
