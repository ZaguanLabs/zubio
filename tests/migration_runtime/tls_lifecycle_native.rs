use super::*;
use crate::tls_resumption::{ClientClock, Observed, client, request};
use rustls::HandshakeKind;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn native_tls_lifecycle_uses_unencrypted_keys_and_bounded_expiring_sessions() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache SSL/socache/proxy modules; uses only owned ephemeral keys and helper"]
fn real_apache_tls_lifecycle_cache_expiry_and_encrypted_key_helper_controls() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let backend = Backend::start(&s, false)?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&s, &launch)?;
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let helper = s.path().join("helper.sh");
    let counter = s.path().join("helper-count");
    use std::os::unix::fs::PermissionsExt;
    // Only the source encrypted-key control executes the owned helper.
    let quoted_counter = format!("'{}'", counter.to_string_lossy().replace('\'', "'\\''"));
    let script = format!(
        "#!/bin/sh\nprintf x >> {quoted_counter}\nprintf '%s\\n' owned-fixture-passphrase\n"
    );
    fs::write(&helper, script)?;
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700))?;
    fs::write(&counter, [])?;
    let controls = crate::tls_lifecycle_migration::declarations(
        &format!("exec:{}", helper.display()),
        &format!("shmcb:{}/cache(512000)", s.path().display()),
        "15",
        "builtin",
    );
    let text = (controls
        + &apache(&format!(
            "SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}"
        )))
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("http://127.0.0.1:5880/", &backend.apache);
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let profile = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "https://public.test")],
    )
    .replace("127.0.0.1:19090", &candidate.to_string())
    .replacen(
        "frontend_policy",
        "frontend_workers=4\ntls_lifecycle_policy='zubio_tls_lifecycle_v1'\nfrontend_policy",
        1,
    );
    let c = migration::compile(source, profile.as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
    let start_source =
        |source_text: &str, label: &str, launch: &common::ProcessLock| -> Result<Process> {
            let mut cmd = source_command(SourceKind::Apache, source_text, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            cmd.arg("-C").arg(format!(
                "LoadModule socache_shmcb_module {}",
                modules.join("mod_socache_shmcb.so").display()
            ));
            let mut process = Process::start(cmd, &s, label, launch)?;
            process.ready(baseline)?;
            Ok(process)
        };
    drop(original);
    let mut apache_process = if with_apache {
        Some(start_source(&text, "lifecycle-apache", &launch)?)
    } else {
        None
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(&config);
    drop(target);
    let mut native = Process::start(cmd, &s, "lifecycle-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let pem = fs::read(&cert)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut clients = Vec::new();
            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    let observed = Observed::new();
                    let clock = Arc::new(ClientClock::default());
                    let mut client = (*client(&pem, version, observed.clone())?).clone();
                    client.time_provider = clock.clone();
                    let client = Arc::new(client);
                    let (kind, body) =
                        request(address, client.clone(), "public.test", "public.test").await?;
                    assert_ne!(kind, HandshakeKind::Resumed);
                    assert!(body.starts_with("HTTP/1.1 200"));
                    let (kind, _) =
                        request(address, client.clone(), "public.test", "public.test").await?;
                    assert_eq!(kind, HandshakeKind::Resumed);
                    let offers = observed.offers();
                    clients.push((address, client, observed, offers, clock));
                }
            }
            if with_apache {
                tokio::time::sleep(Duration::from_millis(16200)).await;
                for (address, client, observed, offers, clock) in clients {
                    // The client considers its 15-second ticket younger than 15s,
                    // while the server's real clock has passed the source expiry.
                    clock.0.store(3, Ordering::SeqCst);
                    let (kind, body) =
                        request(address, client, "public.test", "public.test").await?;
                    assert_ne!(kind, HandshakeKind::Resumed);
                    assert!(body.starts_with("HTTP/1.1 200"));
                    assert!(observed.offers() > offers);
                }
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })?;
    assert_eq!(
        fs::metadata(&counter)?.len(),
        0,
        "unencrypted keys do not invoke a passphrase helper"
    );
    assert_eq!(
        backend.accepted.load(Ordering::SeqCst),
        if with_apache { 12 } else { 4 }
    );
    // Encrypted material must fail native preflight without invoking a helper.
    let launch = common::process_lock();
    let encrypted = s.path().join("encrypted.key");
    let mut cmd = Command::new("openssl");
    cmd.args(["pkey", "-in"])
        .arg(&key)
        .args(["-aes-256-cbc", "-passout", "stdin", "-out"])
        .arg(&encrypted)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing fixture password pipe")?
        .write_all(b"owned-fixture-passphrase\n")?;
    assert!(child.wait()?.success());
    fs::set_permissions(&encrypted, fs::Permissions::from_mode(0o600))?;
    let encrypted_text = text.replace(
        &format!("SSLCertificateKeyFile {key:?}"),
        &format!("SSLCertificateKeyFile {encrypted:?}"),
    );
    let source = inspect(&s, SourceKind::Apache, &encrypted_text)?;
    let bound = profile.replace(&c.report.source.source_sha256, &source.source_sha256);
    let rejected = migration::compile(source, bound.as_bytes());
    assert!(rejected.candidate().is_none());
    assert!(
        rejected
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_NATIVE_PREFLIGHT")
    );
    assert_eq!(fs::metadata(&counter)?.len(), 0);
    if with_apache {
        drop(apache_process.take());
        // inspect wrote the encrypted source; start only that owned source fixture.
        let mut process = start_source(&encrypted_text, "lifecycle-encrypted-apache", &launch)?;
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let c = client(&pem, &rustls::version::TLS13, Observed::new())?;
                request(baseline, c, "public.test", "public.test").await
            })?;
        assert!(result.1.starts_with("HTTP/1.1 200"));
        // A TCP listen socket can become reachable before mod_ssl completes
        // startup. A successful TLS request proves the key helper has finished.
        assert!(
            fs::metadata(&counter)?.len() > 0,
            "positive source helper control was not exercised"
        );
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 13);
        assert!(process.child.try_wait()?.is_none());
    }
    assert!(native.child.try_wait()?.is_none());
    Ok(())
}
