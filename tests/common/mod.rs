#![forbid(unsafe_code)]

#[allow(dead_code)]
pub mod tls_chain;

use std::{
    fs, io,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);
static LISTENER_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// Test-only: a sibling between fork and exec can retain CLOEXEC descriptors.
/// Take this before reserving subprocess ports and for every other subprocess
/// launch in that integration binary. Release after spawn's exec handshake.
#[allow(dead_code)]
pub struct ProcessLock {
    _guard: MutexGuard<'static, ()>,
}

#[allow(dead_code)]
pub fn process_lock() -> ProcessLock {
    ProcessLock {
        _guard: PROCESS_LOCK.lock().unwrap_or_else(|p| p.into_inner()),
    }
}

/// A subprocess cannot inherit these test reservations through its config API.
/// Keep the close/rebind handoff outside Linux's automatic ephemeral allocator,
/// which also services concurrent fixture backends and outgoing connections.
#[allow(dead_code)] // Shared by subprocess fixtures; parser-only suites do not bind.
pub fn reserve_listener(bind: &str, _launch: &ProcessLock) -> io::Result<TcpListener> {
    let mut address: SocketAddr = bind
        .parse()
        .map_err(|_| io::Error::other("invalid fixture bind"))?;
    if address.port() != 0 {
        return TcpListener::bind(address);
    }
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")?;
    let fields = range
        .split_whitespace()
        .map(str::parse::<u16>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::other("invalid kernel dynamic port range"))?;
    let [low, high] = fields.as_slice() else {
        return Err(io::Error::other("missing kernel dynamic port range"));
    };
    if low > high {
        return Err(io::Error::other("reversed kernel dynamic port range"));
    }
    let minimum = fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")?
        .trim()
        .parse::<u16>()
        .map_err(|_| io::Error::other("invalid unprivileged port boundary"))?;
    let minimum = u32::from(minimum).max(1024);
    let (start, end) = if u32::from(*low) > minimum {
        (minimum, u32::from(*low))
    } else if *high < u16::MAX {
        ((u32::from(*high) + 1).max(minimum), u32::from(u16::MAX) + 1)
    } else {
        return Err(io::Error::other(
            "no unprivileged fixture ports outside the dynamic range",
        ));
    };
    let width = u64::from(end - start);
    let seed = u64::from(std::process::id()) * 257;
    for _ in 0..width.min(1024) {
        let slot = seed.wrapping_add(LISTENER_SEQUENCE.fetch_add(1, Ordering::Relaxed)) % width;
        address.set_port(u16::try_from(u64::from(start) + slot).map_err(io::Error::other)?);
        match TcpListener::bind(address) {
            Ok(listener) => return Ok(listener),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "no available fixture listener port after bounded search",
    ))
}

pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> io::Result<Self> {
        let tick = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zubio-test-{}-{tick}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn write(&self, name: &str, content: &str) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Locate a sibling operator artifact from this workspace test build.
#[allow(dead_code)]
pub fn tool_binary(name: &str) -> PathBuf {
    assert!(matches!(
        name,
        "zubioctl" | "zubio-migrate" | "zubio-verify"
    ));
    let executable =
        std::env::current_exe().unwrap_or_else(|error| panic!("test executable: {error}"));
    let directory = executable
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("missing workspace artifact directory"));
    let binary = directory.join(name);
    assert!(
        binary.is_file(),
        "{} missing; run cargo test --workspace",
        binary.display()
    );
    binary
}

/// Select a whole-process worker variant without mutating the test environment.
#[allow(dead_code)]
pub fn frontend_workers() -> io::Result<u32> {
    match std::env::var("ZUBIO_TEST_FRONTEND_WORKERS") {
        Err(std::env::VarError::NotPresent) => Ok(1),
        Ok(value) => value
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=64).contains(n))
            .ok_or_else(|| io::Error::other("test frontend worker override must be 1..64")),
        Err(error) => Err(io::Error::other(error)),
    }
}
