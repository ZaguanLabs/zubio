//! Bounded bcrypt Basic authentication. Password work stays behind the
//! shared physical blocking quota; no credentials are logged or sent upstream
//! until the gate has accepted them.

use std::{collections::BTreeMap, ffi::OsString, io, path::Path, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub(crate) const MAX_GENERATION_BYTES: usize = 1_048_576;
const MAX_FILE_BYTES: u64 = 65536;
const MAX_USERS: usize = 256;
const MAX_USERNAME_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 72;
const MAX_BCRYPT_COST: u32 = 12;

/// Keep password hashing from consuming the complete filesystem work quota.
pub(crate) fn concurrency(blocking_tasks: u32) -> usize {
    (blocking_tasks as usize / 2).clamp(1, 2)
}

fn invalid() -> io::Error {
    io::Error::other("authentication database rejected")
}

pub(crate) fn valid_realm(realm: &str) -> bool {
    !realm.trim().is_empty()
        && realm.len() <= 128
        && realm
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte) && !matches!(byte, b'"' | b'\\'))
}

pub(crate) struct Database {
    users: BTreeMap<String, Zeroizing<String>>,
    source_bytes: usize,
    source: Option<Arc<FileSource>>,
}

struct FileSource {
    directory: crate::source::ReadRoot,
    name: OsString,
}

impl FileSource {
    fn read(&self) -> io::Result<Database> {
        use std::os::unix::fs::MetadataExt;
        self.directory.verify_private()?;
        let file = self.directory.open(Path::new(&self.name))?;
        let owner = file.metadata()?.uid();
        if owner != 0 && owner != rustix::process::geteuid().as_raw() {
            return Err(invalid());
        }
        let bytes = crate::source::read_secret_file_bounded(file, MAX_FILE_BYTES)?;
        Database::parse(&bytes)
    }
}

impl Database {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or_else(invalid)?;
        let name = path.file_name().ok_or_else(invalid)?;
        let source = Arc::new(FileSource {
            directory: crate::source::ReadRoot::new_private(parent)?,
            name: name.to_owned(),
        });
        let mut database = source.read()?;
        // Keep only the pinned namespace, not a stale credential-success cache.
        database.users.clear();
        database.source = Some(source);
        Ok(database)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_FILE_BYTES as usize {
            return Err(invalid());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        let mut users = BTreeMap::new();
        let mut cost = None;
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (user, hash) = line.split_once(':').ok_or_else(invalid)?;
            if user.is_empty()
                || user.len() > MAX_USERNAME_BYTES
                || !user
                    .bytes()
                    .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b':')
                || hash.len() != 60
                || !hash.is_ascii()
                || !hash
                    .as_bytes()
                    .get(4..6)
                    .is_some_and(|cost| cost.iter().all(u8::is_ascii_digit))
                || !["$2a$", "$2b$", "$2y$"]
                    .iter()
                    .any(|prefix| hash.starts_with(prefix))
            {
                return Err(invalid());
            }
            let parts = hash.parse::<bcrypt::HashParts>().map_err(|_| invalid())?;
            let work = parts.get_cost();
            if !(4..=MAX_BCRYPT_COST).contains(&work) || cost.is_some_and(|cost| cost != work) {
                return Err(invalid());
            }
            cost = Some(work);
            if users
                .insert(user.to_owned(), Zeroizing::new(hash.to_owned()))
                .is_some()
                || users.len() > MAX_USERS
            {
                return Err(invalid());
            }
        }
        if users.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            users,
            source_bytes: bytes.len(),
            source: None,
        })
    }

    pub(crate) fn source_bytes(&self) -> usize {
        self.source_bytes
    }

    fn verify(&self, credentials: &Credentials) -> io::Result<bool> {
        if let Some(source) = &self.source {
            return Ok(source.read()?.verify_users(credentials));
        }
        Ok(self.verify_users(credentials))
    }

    fn verify_users(&self, credentials: &Credentials) -> bool {
        let Some(user) = credentials.user() else {
            return false;
        };
        let known = self.users.get(user);
        // Unknown users perform the same bounded-cost hash operation; the
        // database requires a uniform work factor and never authenticates them.
        let Some(hash) = known.or_else(|| self.users.values().next()) else {
            return false;
        };
        let valid = bcrypt::verify(credentials.password(), hash.as_str()).unwrap_or(false);
        known.is_some() && valid
    }
}

struct Credentials {
    bytes: Zeroizing<Vec<u8>>,
    separator: usize,
}
impl Credentials {
    fn read(headers: &HeaderMap) -> Option<Self> {
        let mut fields = headers.get_all(header::AUTHORIZATION).iter();
        let value = fields.next()?;
        if fields.next().is_some() || value.as_bytes().len() > 512 {
            return None;
        }
        let (scheme, encoded) = value.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return None;
        }
        let bytes = Zeroizing::new(STANDARD.decode(encoded).ok()?);
        let separator = bytes.iter().position(|byte| *byte == b':')?;
        let password = bytes.get(separator + 1..)?;
        if separator == 0
            || separator > MAX_USERNAME_BYTES
            || password.len() > MAX_PASSWORD_BYTES
            || bytes.contains(&0)
        {
            return None;
        }
        let credentials = Self { bytes, separator };
        credentials.user()?;
        Some(credentials)
    }
    fn user(&self) -> Option<&str> {
        let name = self.bytes.get(..self.separator)?;
        if !name.iter().all(|byte| (0x21..=0x7e).contains(byte)) {
            return None;
        }
        std::str::from_utf8(name).ok()
    }
    fn password(&self) -> &[u8] {
        &self.bytes[self.separator + 1..]
    }
}

pub(crate) struct Prepared {
    pub(crate) database: Arc<Database>,
    pub(crate) challenge: HeaderValue,
}
impl Prepared {
    pub(crate) fn new(database: Arc<Database>, realm: &str) -> io::Result<Self> {
        if !valid_realm(realm) {
            return Err(invalid());
        }
        let challenge =
            HeaderValue::from_str(&format!("Basic realm=\"{realm}\", charset=\"UTF-8\""))
                .map_err(|_| invalid())?;
        Ok(Self {
            database,
            challenge,
        })
    }

    pub(crate) async fn check(
        &self,
        headers: &HeaderMap,
        blocking: Arc<Semaphore>,
        authentication: Arc<Semaphore>,
    ) -> Result<bool, StatusCode> {
        let Some(credentials) = Credentials::read(headers) else {
            return Ok(false);
        };
        let auth_permit = authentication
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let permit = blocking
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let _auth_permit = auth_permit;
            let _permit = permit;
            database.verify(&credentials)
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn hash(password: &[u8], cost: u32) -> Result<String> {
        Ok(bcrypt::hash_with_salt(password, cost, [7; 16])
            .map_err(|_| invalid())?
            .format_for_version(bcrypt::Version::TwoY))
    }
    fn headers(user: &str, password: &[u8]) -> Result<HeaderMap> {
        let mut credentials = user.as_bytes().to_vec();
        credentials.push(b':');
        credentials.extend_from_slice(password);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))?,
        );
        Ok(headers)
    }
    fn prepared(cost: u32) -> Result<Prepared> {
        Prepared::new(
            Arc::new(Database::parse(
                format!("fixture:{}\n", hash(b"fixture-password", cost)?).as_bytes(),
            )?),
            "Fixture",
        )
        .map_err(Into::into)
    }

    #[tokio::test]
    async fn bcrypt_versions_verify_credentials_and_unknown_users_never_authenticate() -> Result {
        let quota = Arc::new(Semaphore::new(1));
        for version in [
            bcrypt::Version::TwoA,
            bcrypt::Version::TwoB,
            bcrypt::Version::TwoY,
        ] {
            let hash = bcrypt::hash_with_salt(b"fixture-password", 4, [7; 16])
                .map_err(|_| invalid())?
                .format_for_version(version);
            let auth = Prepared::new(
                Arc::new(Database::parse(format!("fixture:{hash}\n").as_bytes())?),
                "Fixture",
            )?;
            assert!(
                auth.check(
                    &headers("fixture", b"fixture-password")?,
                    quota.clone(),
                    Arc::new(Semaphore::new(2))
                )
                .await
                .map_err(|error| io::Error::other(format!(
                    "fixture asynchronous operation failed: {error}"
                )))?
            );
            for (user, password) in [
                ("missing", b"fixture-password".as_slice()),
                ("fixture", b"wrong".as_slice()),
            ] {
                assert!(
                    !auth
                        .check(
                            &headers(user, password)?,
                            quota.clone(),
                            Arc::new(Semaphore::new(2))
                        )
                        .await
                        .map_err(|error| io::Error::other(format!(
                            "fixture asynchronous operation failed: {error}"
                        )))?
                );
            }
            assert_eq!(quota.available_permits(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn malformed_duplicate_oversized_and_truncated_credentials_fail_closed() -> Result {
        let auth = prepared(4)?;
        let quota = Arc::new(Semaphore::new(1));
        let mut duplicate = headers("fixture", b"fixture-password")?;
        duplicate.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Zml4dHVyZTp3cm9uZw=="),
        );
        for input in [
            HeaderMap::new(),
            duplicate,
            headers("fixture", &[b'x'; 73])?,
            headers("fixture", b"fixture-password\0suffix")?,
            headers("", b"fixture-password")?,
            headers("fixture", b"fixture-password\n")?,
        ] {
            assert!(
                !auth
                    .check(&input, quota.clone(), Arc::new(Semaphore::new(2)))
                    .await
                    .map_err(|error| io::Error::other(format!(
                        "fixture asynchronous operation failed: {error}"
                    )))?
            );
        }
        for value in ["Basic !!!", "Bearer fixture", "Basic", "Basic Zml4dHVyZQ=="] {
            let mut input = HeaderMap::new();
            input.insert(header::AUTHORIZATION, HeaderValue::from_str(value)?);
            assert!(
                !auth
                    .check(&input, quota.clone(), Arc::new(Semaphore::new(2)))
                    .await
                    .map_err(|error| io::Error::other(format!(
                        "fixture asynchronous operation failed: {error}"
                    )))?
            );
        }
        let permit = quota.clone().acquire_owned().await.map_err(|error| {
            io::Error::other(format!("fixture asynchronous operation failed: {error}"))
        })?;
        assert_eq!(
            auth.check(
                &headers("fixture", b"fixture-password")?,
                quota.clone(),
                Arc::new(Semaphore::new(2))
            )
            .await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        drop(permit);
        Ok(())
    }

    #[test]
    fn databases_require_bounded_uniform_supported_hashes_and_unique_users() -> Result {
        let valid = hash(b"fixture-password", 4)?;
        let other_cost = hash(b"fixture-password", 5)?;
        for text in [
            String::new(),
            "fixture:{SHA}unsupported\n".into(),
            format!("fixture:{valid}\nfixture:{valid}\n"),
            format!("one:{valid}\ntwo:{other_cost}\n"),
            format!("fixture:{}\n", valid.replace("$04$", "$31$")),
            format!("fixture:{}\n", valid.replace("$04$", "$03$")),
            format!("fixture:{}\n", valid.replace("$2y$", "$2x$")),
            format!("fixture:{valid}:extra\n"),
            "\n".repeat(MAX_FILE_BYTES as usize + 1),
            (0..=MAX_USERS)
                .map(|n| format!("user{n}:{valid}\n"))
                .collect(),
        ] {
            assert!(Database::parse(text.as_bytes()).is_err());
        }
        for realm in ["", " ", "quote\"", "slash\\", "newline\n", &"x".repeat(129)] {
            assert!(!valid_realm(realm));
        }
        Ok(())
    }

    #[tokio::test]
    async fn authentication_work_has_its_own_cap_without_consuming_storage_capacity() -> Result {
        let auth = prepared(4)?;
        let storage = Arc::new(Semaphore::new(4));
        let authentication = Arc::new(Semaphore::new(1));
        let held = authentication.clone().acquire_owned().await?;
        assert_eq!(
            auth.check(
                &headers("fixture", b"fixture-password")?,
                storage.clone(),
                authentication.clone()
            )
            .await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(storage.available_permits(), 4);
        drop(held);
        assert_eq!(
            auth.check(
                &headers("fixture", b"fixture-password")?,
                storage.clone(),
                authentication.clone()
            )
            .await,
            Ok(true)
        );
        assert_eq!(storage.available_permits(), 4);
        for tasks in [2, 3, 4, 16, 128] {
            assert!(concurrency(tasks) <= 2 && concurrency(tasks) <= tasks as usize / 2);
        }
        Ok(())
    }

    #[test]
    fn private_authentication_files_reject_world_access_and_symlinks() -> Result {
        use std::os::unix::fs::PermissionsExt;
        let scratch = crate::fixtures::Scratch::new()?;
        let path = scratch.write(
            "users",
            &format!("fixture:{}\n", hash(b"fixture-password", 4)?),
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert!(Database::load(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(Database::load(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let alias = scratch.path().join("alias");
        std::os::unix::fs::symlink(&path, &alias)?;
        assert!(Database::load(&alias).is_err());
        let parent = scratch.path().join("parent-alias");
        std::os::unix::fs::symlink(scratch.path(), &parent)?;
        assert!(Database::load(&parent.join("users")).is_err());
        let database = Database::load(&path)?;
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o770))?;
        assert!(Database::load(&path).is_err());
        let credentials = Credentials::read(&headers("fixture", b"fixture-password")?)
            .ok_or("credentials missing")?;
        assert!(database.verify(&credentials).is_err());
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[test]
    fn cancelled_authentication_keeps_queued_physical_work_charged() -> Result {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?;
        let auth = Arc::new(prepared(4)?);
        let quota = Arc::new(Semaphore::new(1));
        runtime.block_on(async {
            let (started, entered) = tokio::sync::oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = gate.recv();
            });
            entered.await.map_err(|error| {
                io::Error::other(format!("fixture asynchronous operation failed: {error}"))
            })?;
            let work = {
                let auth = auth.clone();
                let quota = quota.clone();
                let headers = headers("fixture", b"fixture-password")?;
                tokio::spawn(async move {
                    auth.check(&headers, quota, Arc::new(Semaphore::new(2)))
                        .await
                })
            };
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while quota.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .map_err(|error| {
                io::Error::other(format!("fixture asynchronous operation failed: {error}"))
            })?;
            work.abort();
            assert!(work.await.is_err());
            assert_eq!(quota.available_permits(), 0);
            release.send(())?;
            blocker.await.map_err(|error| {
                io::Error::other(format!("fixture asynchronous operation failed: {error}"))
            })?;
            let permit = tokio::time::timeout(std::time::Duration::from_secs(3), quota.acquire())
                .await
                .map_err(|error| {
                    io::Error::other(format!("fixture asynchronous operation failed: {error}"))
                })??;
            drop(permit);
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
        Ok(())
    }
}
