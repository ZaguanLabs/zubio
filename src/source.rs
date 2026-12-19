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
pub fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    read_file_bounded(file, limit)
}

/// Read stable private material into one allocation, cleared on every exit path.
pub(crate) fn read_secret_bounded(
    path: &Path,
    limit: u64,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    read_secret_file_bounded(open_regular(path)?, limit)
}

/// Read private material through an already confined regular-file descriptor.
pub(crate) fn read_secret_file_bounded(
    mut file: File,
    limit: u64,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(io::Error::other("private material must be a regular file"));
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
        || before.uid() != after.uid()
        || before.gid() != after.gid()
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

/// Resolve beneath a retained directory descriptor. Linux uses atomic openat2
/// confinement; symlinks and magic links are never followed.
pub struct ReadRoot {
    directory: std::os::fd::OwnedFd,
}

impl ReadRoot {
    /// Create a fresh private output directory through this retained descriptor.
    pub fn create_private_directory(&self, name: &std::ffi::OsStr) -> io::Result<Self> {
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
    pub fn write_new(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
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

    pub fn sync(&self) -> io::Result<()> {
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
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::open_directory(path, false)
    }

    /// Pin an administrator/service-owned namespace that other users cannot replace.
    pub(crate) fn new_private(path: &Path) -> io::Result<Self> {
        Self::open_directory(path, true)
    }

    pub(crate) fn verify_private(&self) -> io::Result<()> {
        Self::private_directory(&self.directory)
    }

    /// A mutable control namespace must not itself be a shared sticky directory.
    pub(crate) fn new_control(path: &Path) -> io::Result<Self> {
        let root = Self::new_private(path)?;
        root.verify_control()?;
        Ok(root)
    }

    pub(crate) fn verify_control(&self) -> io::Result<()> {
        let stat = rustix::fs::fstat(&self.directory).map_err(io::Error::from)?;
        let mode = stat.st_mode;
        let root_sticky = stat.st_uid == 0 && mode & 0o1000 != 0;
        if (stat.st_uid != 0 && stat.st_uid != rustix::process::geteuid().as_raw())
            || (mode & 0o022 != 0 && !root_sticky)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private namespace ownership or write permissions rejected",
            ));
        }
        if mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control directory is writable by other users",
            ));
        }
        Ok(())
    }

    /// Metadata-only lookup: an unreadable marker still closes write admission.
    pub(crate) fn control_file_present(&self, leaf: &Path) -> io::Result<bool> {
        self.verify_control()?;
        if leaf.components().count() != 1
            || !matches!(
                leaf.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control file needs one normal component",
            ));
        }
        #[cfg(target_os = "linux")]
        let file = confined_open(
            &self.directory,
            leaf,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        )
        .map(File::from);
        #[cfg(not(target_os = "linux"))]
        let file = self.open(leaf);
        let file = match file {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control marker must be a regular file",
            ));
        }
        Ok(true)
    }

    fn private_directory(directory: &std::os::fd::OwnedFd) -> io::Result<()> {
        let stat = rustix::fs::fstat(directory).map_err(io::Error::from)?;
        let mode = stat.st_mode;
        let root_sticky = stat.st_uid == 0 && mode & 0o1000 != 0;
        if (stat.st_uid != 0 && stat.st_uid != rustix::process::geteuid().as_raw())
            || (mode & 0o022 != 0 && !root_sticky)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private namespace ownership or write permissions rejected",
            ));
        }
        Ok(())
    }

    fn open_directory(path: &Path, private: bool) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let relative = path
            .strip_prefix("/")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root must be absolute"))?;
        if relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "root needs normal components",
            ));
        }
        let mut directory = rustix::fs::open("/", flags, Mode::empty())?;
        #[cfg(target_os = "linux")]
        if !private {
            let relative = if relative.as_os_str().is_empty() {
                Path::new(".")
            } else {
                relative
            };
            return confined_open(&directory, relative, flags).map(|directory| Self { directory });
        }
        if private {
            Self::private_directory(&directory)?;
        }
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
            if private {
                Self::private_directory(&directory)?;
            }
        }
        #[cfg(target_os = "linux")]
        drop(confined_open(&directory, Path::new("."), flags)?);
        Ok(Self { directory })
    }

    /// Verify that this retained directory is a non-world-writable directory
    /// suitable for log files (for example, `LogsDirectory=zubio` mode 0750 or
    /// an administrator-owned 0755 directory containing service-writable files).
    fn verify_log_directory(&self) -> io::Result<()> {
        let stat = rustix::fs::fstat(&self.directory).map_err(io::Error::from)?;
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log directory must be a real directory",
            ));
        }
        if stat.st_mode & 0o002 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "log directory must not be world-writable",
            ));
        }
        Ok(())
    }

    /// Open or create a regular log file for append beneath this retained
    /// directory without following symlinks or blocking on a FIFO/device.
    pub(crate) fn open_log_append(&self, name: &std::ffi::OsStr) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        let leaf = Path::new(name);
        if leaf.components().count() != 1
            || !matches!(
                leaf.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log file requires one normal filename component",
            ));
        }
        self.verify_log_directory()?;
        let fd = rustix::fs::openat(
            &self.directory,
            name,
            OFlags::WRONLY
                | OFlags::APPEND
                | OFlags::CREATE
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o640),
        )?;
        let file = File::from(fd);
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log target must be a regular file",
            ));
        }
        Ok(file)
    }

    pub fn read(&self, relative: &Path, limit: u64) -> io::Result<Vec<u8>> {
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
        #[cfg(not(target_os = "linux"))]
        use rustix::fs::Mode;
        use rustix::fs::OFlags;
        // Path::components removes a trailing separator. Keep the OS directory
        // requirement so /file/ cannot alias /file after route authorization.
        let directory_required = relative.as_os_str().as_encoded_bytes().ends_with(b"/");
        if relative.as_os_str().is_empty() {
            return Ok(File::from(self.directory.try_clone()?));
        }
        if relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected normal relative discovery components",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | if directory_required {
                    OFlags::DIRECTORY
                } else {
                    OFlags::empty()
                };
            confined_open(&self.directory, relative, flags).map(File::from)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut parent = self.directory.try_clone()?;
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
                    | if last && !directory_required {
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
}

fn split_log_path(path: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "log path requires a parent directory",
        )
    })?;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "log path requires a filename")
    })?;
    if path.as_os_str().as_encoded_bytes().ends_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log path must name a file, not a directory",
        ));
    }
    Ok((parent, name))
}

/// Canonicalize a log target's parent directory and rejoin the leaf filename so
/// boundary and collision checks work even before the log file is created.
pub(crate) fn canonical_log_target(path: &Path) -> io::Result<std::path::PathBuf> {
    let (parent, name) = split_log_path(path)?;
    Ok(parent.canonicalize()?.join(name))
}

/// Open a configured log file in append mode with symlink and file-type confinement.
pub(crate) fn open_log_file(path: &Path) -> io::Result<File> {
    let (parent, name) = split_log_path(path)?;
    let root = ReadRoot::new(parent)?;
    root.open_log_append(name)
}

/// Read-only preflight check for a configured log file. Never creates files.
pub(crate) fn check_log_target(path: &Path) -> io::Result<()> {
    use rustix::fs::{Access, AtFlags, FileType};
    let (parent, name) = split_log_path(path)?;
    let root = ReadRoot::new(parent)?;
    root.verify_log_directory()?;
    if !crate::config::effective_access(parent, Access::EXEC_OK) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "log directory is not traversable by the effective user",
        ));
    }
    match rustix::fs::statat(&root.directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "existing log target must be a regular non-symlink file",
                ));
            }
            if !crate::config::effective_access(path, Access::WRITE_OK) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "existing log file is not writable by the effective user",
                ));
            }
            Ok(())
        }
        Err(rustix::io::Errno::NOENT) => {
            if !crate::config::effective_access(parent, Access::WRITE_OK) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "log directory is not writable by the effective user",
                ));
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(target_os = "linux")]
fn confined_open(
    directory: &std::os::fd::OwnedFd,
    path: &Path,
    flags: rustix::fs::OFlags,
) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, ResolveFlags};
    rustix::fs::openat2(
        directory,
        path,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_resolution_rejects_magic_links_nonrelative_paths_and_file_slashes()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::fd::AsRawFd;
        let scratch = fixtures::Scratch::new()?;
        let path = scratch.write("root/file", "public")?;
        let root = ReadRoot::new(path.parent().ok_or("parent missing")?)?;
        for path in ["../file", "/file", "file/", "."] {
            assert!(root.open(Path::new(path)).is_err(), "{path}");
        }
        let file = File::open(path)?;
        let proc = ReadRoot::new(&std::path::PathBuf::from(format!(
            "/proc/{}/fd",
            std::process::id()
        )))?;
        assert!(proc.open(Path::new(&file.as_raw_fd().to_string())).is_err());
        assert_eq!(root.read(Path::new("file"), 1024)?, b"public");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_resolution_confines_paths_during_child_directory_rename_races()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{
            Arc, Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        let scratch = fixtures::Scratch::new()?;
        let root_path = scratch.path().join("root");
        let inside = root_path.join("moving");
        let outside = scratch.path().join("outside/moving");
        let tail = Path::new("a/b/c/d/e/f/g/h/escape");
        std::fs::create_dir_all(inside.join(tail.parent().ok_or("tail parent missing")?))?;
        std::fs::create_dir_all(outside.parent().ok_or("outside parent missing")?)?;
        let root = ReadRoot::new(&root_path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let readers = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(Barrier::new(2));
        let worker = {
            let stop = stop.clone();
            let readers = readers.clone();
            let ready = ready.clone();
            std::thread::spawn(move || -> io::Result<usize> {
                let mut cycles = 0;
                ready.wait();
                while !stop.load(Ordering::SeqCst) {
                    std::fs::rename(&inside, &outside)?;
                    std::fs::write(outside.join(tail), b"outside-only fixture")?;
                    // Keep the directory outside until every potentially
                    // in-flight path resolution has returned to its caller.
                    while readers.load(Ordering::SeqCst) != 0 {
                        std::thread::yield_now();
                    }
                    std::fs::remove_file(outside.join(tail))?;
                    std::fs::rename(&outside, &inside)?;
                    cycles += 1;
                }
                Ok(cycles)
            })
        };
        ready.wait();
        let mut escaped = false;
        for n in 0..20000 {
            readers.fetch_add(1, Ordering::SeqCst);
            let opened = root.open(&Path::new("moving").join(tail));
            readers.fetch_sub(1, Ordering::SeqCst);
            if opened.is_ok() {
                escaped = true;
                break;
            }
            if n % 32 == 0 {
                std::thread::yield_now();
            }
        }
        stop.store(true, Ordering::SeqCst);
        let cycles = worker
            .join()
            .map_err(|_| io::Error::other("rename fixture panicked"))??;
        assert!(cycles > 0, "rename fixture did not run");
        assert!(
            !escaped,
            "opened a file that existed only while its parent was outside the root"
        );
        Ok(())
    }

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
