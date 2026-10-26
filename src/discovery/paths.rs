//! Logical source paths never fall back to the importing machine's namespace.

use std::{
    io,
    path::{Component, Path, PathBuf},
};

pub(super) struct Namespace {
    pub root: PathBuf,
    pub snapshot: bool,
}

impl Namespace {
    pub fn absolute(&self, value: &Path) -> io::Result<PathBuf> {
        if !value.is_absolute()
            || value.as_os_str().as_encoded_bytes().contains(&0)
            || value.components().any(|part| {
                matches!(
                    part,
                    Component::CurDir | Component::ParentDir | Component::Prefix(_)
                )
            })
            || value
                .to_str()
                .is_some_and(|value| value.split('/').any(|part| matches!(part, "." | "..")))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source path requires normal absolute components",
            ));
        }
        Ok(if self.snapshot {
            self.root
                .join(value.strip_prefix("/").map_err(io::Error::other)?)
        } else {
            value.into()
        })
    }

    pub fn identity(&self, physical: &Path) -> io::Result<PathBuf> {
        let canonical = physical.canonicalize()?;
        if !physical.starts_with(&self.root) || !canonical.starts_with(&self.root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source path escapes the discovery boundary",
            ));
        }
        Ok(canonical)
    }

    pub fn logical(&self, physical: &Path) -> PathBuf {
        if self.snapshot
            && let Ok(relative) = physical.strip_prefix(&self.root)
        {
            Path::new("/").join(relative)
        } else {
            physical.into()
        }
    }
}
