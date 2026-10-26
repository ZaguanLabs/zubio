use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    // NONBLOCK prevents a substituted FIFO/device from hanging before the
    // descriptor type can be checked. This is a reviewed dependency's safe API.
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(file)
}

/// Read at most `limit + 1` bytes, even if a file grows after metadata is read.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    read_file_bounded(file, limit)
}

/// Read stable private material into one allocation, cleared on every exit path.
pub(crate) fn read_secret_bounded(
    path: &Path,
    limit: u64,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut file = open_regular(path)?;
    let before = file.metadata()?;
    use std::os::unix::fs::PermissionsExt;
    if before.permissions().mode() & 0o027 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private material must not be world-accessible or group-writable",
        ));
    }
    if before.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private material exceeds limit",
        ));
    }
    let capacity = usize::try_from(
        before
            .len()
            .checked_add(1)
            .ok_or_else(|| io::Error::other("private material length overflow"))?,
    )
    .map_err(io::Error::other)?;
    // Reserve the complete read window before reading any secret bytes. Growth
    // is an error instead of reallocating and leaving an earlier heap copy.
    let mut bytes = zeroize::Zeroizing::new(vec![0; capacity]);
    let mut used = 0;
    while used < capacity {
        match file.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(count) => used += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let after = file.metadata()?;
    if used as u64 != before.len()
        || before.len() != after.len()
        || before.modified()? != after.modified()?
        || before.permissions().mode() != after.permissions().mode()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private material changed during read",
        ));
    }
    bytes.truncate(used);
    Ok(bytes)
}

fn read_file_bounded(file: File, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > limit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds byte limit",
        ));
    }
    Ok(bytes)
}

/// Open relative components beneath a retained directory descriptor. Symlink
/// semantics are resolved first; NOFOLLOW component opens then enforce reads.
pub(crate) struct ReadRoot {
    directory: std::os::fd::OwnedFd,
}

impl ReadRoot {
    /// Create a fresh private output directory through this retained descriptor.
    pub(crate) fn create_private_directory(&self, name: &std::ffi::OsStr) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::mkdirat(&self.directory, name, Mode::from_raw_mode(0o700))?;
        let directory = rustix::fs::openat(
            &self.directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { directory })
    }

    /// Fixed output names only; never replace any file or follow a final symlink.
    pub(crate) fn write_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        use rustix::fs::{Mode, OFlags};
        use std::io::Write;
        let fd = rustix::fs::openat(
            &self.directory,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let mut file = File::from(fd);
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        rustix::fs::fsync(&self.directory).map_err(Into::into)
    }

    /// Anonymous 0600 storage under the pinned directory; no pathname survives
    /// cancellation or process death. Filesystems lacking O_TMPFILE fail closed.
    pub(crate) fn anonymous(&self) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        Ok(File::from(rustix::fs::openat(
            &self.directory,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?))
    }
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let relative = path
            .strip_prefix("/")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root must be absolute"))?;
        let mut directory = rustix::fs::open("/", flags, Mode::empty())?;
        // Canonicalization alone does not protect against an ancestor being
        // replaced with a symlink before open. Pin every directory component.
        for component in relative.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "root needs normal components",
                ));
            };
            directory = rustix::fs::openat(&directory, name, flags, Mode::empty())?;
        }
        Ok(Self { directory })
    }

    pub(crate) fn read(&self, relative: &Path, limit: u64) -> io::Result<Vec<u8>> {
        let file = self.open(relative)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular included file",
            ));
        }
        read_file_bounded(file, limit)
    }

    /// Open beneath the retained directory without following any symlink.
    /// Callers must inspect descriptor metadata before reading regular data.
    pub(crate) fn open(&self, relative: &Path) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        let mut parent = self.directory.try_clone()?;
        if relative.as_os_str().is_empty() {
            return Ok(File::from(parent));
        }
        let mut parts = relative.components().peekable();
        while let Some(part) = parts.next() {
            let std::path::Component::Normal(name) = part else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected normal relative discovery components",
                ));
            };
            let last = parts.peek().is_none();
            let flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | if last {
                    OFlags::empty()
                } else {
                    OFlags::DIRECTORY
                };
            let fd = rustix::fs::openat(&parent, name, flags, Mode::empty())?;
            if last {
                return Ok(File::from(fd));
            }
            parent = fd;
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "discovery path has no file",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;

    #[test]
    fn root_components_reject_symlinks_and_open_roots_survive_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = fixtures::Scratch::new()?;
        scratch.write("inside/root/file", "inside")?;
        scratch.write("outside/file", "outside")?;
        let base = scratch.path().canonicalize()?;
        std::os::unix::fs::symlink(base.join("inside"), base.join("ancestor"))?;
        assert!(ReadRoot::new(&base.join("ancestor/root")).is_err());
        let root = ReadRoot::new(&base.join("inside/root"))?;
        std::fs::rename(base.join("inside/root"), base.join("retained"))?;
        std::os::unix::fs::symlink(base.join("outside"), base.join("inside/root"))?;
        assert_eq!(root.read(Path::new("file"), 1024)?, b"inside");
        Ok(())
    }
}
