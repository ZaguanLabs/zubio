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
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let directory = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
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
