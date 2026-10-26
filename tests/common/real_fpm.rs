#![forbid(unsafe_code)]

use crate::{Result, common};
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub struct RealFpm {
    child: Child,
    pub endpoint: String,
    stopped: bool,
}
impl RealFpm {
    pub fn start(scratch: &common::Scratch, unix: bool) -> Result<Self> {
        use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
        if rustix::process::geteuid().is_root() {
            return Err("real FPM qualification must run unprivileged".into());
        }
        let binary = std::env::var_os("ZUBIO_TEST_FPM")
            .ok_or("set ZUBIO_TEST_FPM to an inspected PHP-FPM executable")?;
        let binary = PathBuf::from(binary).canonicalize()?;
        let launch = common::process_lock();
        let mut reserved = None;
        let (listen, endpoint) = if unix {
            let path = scratch.path().join("real-fpm.sock");
            (
                path.to_string_lossy().into_owned(),
                format!("transport = \"unix\"\npath = {path:?}"),
            )
        } else {
            let listener = common::reserve_listener("127.0.0.1:0", &launch)?;
            let address = listener.local_addr()?.to_string();
            reserved = Some(listener);
            (
                address.clone(),
                format!("transport = \"tcp\"\naddress = {address:?}"),
            )
        };
        for name in ["sessions", "uploads"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(scratch.path().join(name))?;
        }
        let config = scratch.write(
            "fpm.conf",
            &format!(
                r#"[global]
daemonize = no
error_log = {log}
pid = {pid}
process_control_timeout = 1s
[fixture]
listen = {listen}
listen.mode = 0600
listen.allowed_clients = 127.0.0.1
pm = static
pm.max_children = 1
pm.max_requests = 30
request_terminate_timeout = 5s
clear_env = yes
catch_workers_output = yes
security.limit_extensions = .php
php_admin_flag[display_errors] = off
php_admin_flag[log_errors] = on
php_admin_value[error_log] = {php_log}
php_admin_value[cgi.fix_path_info] = 0
php_admin_value[session.save_path] = {sessions}
php_admin_value[upload_tmp_dir] = {uploads}
php_admin_value[upload_max_filesize] = 2M
php_admin_value[post_max_size] = 2M
"#,
                log = scratch.path().join("fpm.log").display(),
                pid = scratch.path().join("fpm.pid").display(),
                php_log = scratch.path().join("php.log").display(),
                sessions = scratch.path().join("sessions").display(),
                uploads = scratch.path().join("uploads").display()
            ),
        )?;
        let mut command = Command::new(binary);
        command.arg("-n");
        if let Some(extension) = std::env::var_os("ZUBIO_TEST_PHP_SESSION") {
            let extension = PathBuf::from(extension).canonicalize()?;
            command
                .arg("-d")
                .arg(format!("extension={}", extension.display()));
        }
        command
            .arg("-F")
            .arg("-y")
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        drop(reserved);
        let mut process = Self {
            child: command.spawn()?,
            endpoint,
            stopped: false,
        };
        drop(launch);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = process.child.try_wait()? {
                process.stopped = true;
                return Err(format!("isolated FPM startup failed {status}; private fixture log retained until cleanup").into());
            }
            let ready = if unix {
                std::os::unix::net::UnixStream::connect(scratch.path().join("real-fpm.sock"))
                    .is_ok()
            } else {
                std::net::TcpStream::connect_timeout(&listen.parse()?, Duration::from_millis(50))
                    .is_ok()
            };
            if ready {
                break;
            }
            if Instant::now() > deadline {
                return Err("isolated FPM startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(process)
    }
    pub fn stop(&mut self) -> Result {
        if self.stopped {
            return Ok(());
        }
        if self.child.try_wait()?.is_some() {
            self.stopped = true;
            return Ok(());
        }
        let pid = rustix::process::Pid::from_child(&self.child);
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.child.try_wait()?.is_some() {
                self.stopped = true;
                return Ok(());
            }
            if Instant::now() > deadline {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                self.child.wait()?;
                self.stopped = true;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for RealFpm {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub fn json_response(response: &str) -> Result<serde_json::Value> {
    let (head, mut body) = response
        .split_once("\r\n\r\n")
        .ok_or("missing response headers")?;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked\r\n")
        && !head
            .to_ascii_lowercase()
            .ends_with("transfer-encoding: chunked")
    {
        return Ok(serde_json::from_str(body)?);
    }
    let mut decoded = Vec::new();
    loop {
        let (size, remaining) = body.split_once("\r\n").ok_or("missing chunk length")?;
        let size = usize::from_str_radix(size, 16)?;
        if size == 0 {
            assert_eq!(remaining, "\r\n");
            break;
        }
        let bytes = remaining.as_bytes().get(..size).ok_or("short chunk")?;
        decoded.extend_from_slice(bytes);
        body = remaining
            .get(size..)
            .and_then(|s| s.strip_prefix("\r\n"))
            .ok_or("missing chunk terminator")?;
    }
    Ok(serde_json::from_slice(&decoded)?)
}
