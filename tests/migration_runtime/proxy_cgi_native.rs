use super::*;
use std::os::unix::fs::PermissionsExt;
use zubio_migrate::{discovery::SourceKind, migration};

pub(super) struct CgiSource(pub(super) Process);
impl Drop for CgiSource {
    fn drop(&mut self) {
        // Process::start gives this fixture a private process group. The cgid
        // helper may fork even with -X; signal only while its leader is unreaped.
        if matches!(self.0.child.try_wait(), Ok(None))
            && let Some(pid) = i32::try_from(self.0.child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

#[test]
fn native_root_proxy_does_not_dispatch_inactive_cgi_or_open_user_directories() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires explicitly reviewed Apache executable and cgid/alias/userdir/proxy module directory"]
fn real_apache_root_proxy_bypasses_cgi_declarations_without_executing_scripts() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for unix in [false, true] {
        for scoped in [false, true] {
            let s = common::Scratch::new()?;
            let backend = Backend::start(&s, unix)?;
            let root = s.path().join("web");
            let scripts = s.path().join("scripts");
            let launch = common::process_lock();
            let counter = s.write("executions ' $(echo unsafe) `echo unsafe`", "")?;
            let quoted_counter = counter
                .to_str()
                .ok_or("fixture counter must be UTF-8")?
                .replace('\'', "'\\''");
            let script = format!(
                "#!/bin/sh\nprintf x >> '{quoted_counter}'\nprintf 'Content-Type: text/plain\\r\\n\\r\\ncgi-sentinel\\n'\n"
            );
            for name in ["web/worker.zbtest", "scripts/run"] {
                let p = s.write(name, &script)?;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
                // A functional positive control, including shell-metacharacter
                // path quoting, precedes all HTTP requests.
                assert!(Command::new(p).output()?.status.success());
            }
            assert_eq!(fs::read_to_string(&counter)?, "xx");
            s.write("web/plain.txt", "local-file-sentinel")?;
            let mime = s.write("source/mime.types", "text/plain txt\n")?;
            let original = common::reserve_listener("127.0.0.1:0", &launch)?;
            let baseline = original.local_addr()?;
            let target = common::reserve_listener("127.0.0.1:0", &launch)?;
            let candidate = target.local_addr()?;
            let handler = "AddHandler cgi-script .zbtest\n";
            let text=(format!("TypesConfig {mime:?}\nDocumentRoot {root:?}\nUserDir disabled\nScriptAlias /cgi-tools/ \"{}/\"\n{}<Directory {root:?}>\nOptions ExecCGI\nAllowOverride None\nRequire local\n{}</Directory>\n<Directory {scripts:?}>\nOptions ExecCGI\nRequire local\n</Directory>\n",scripts.display(),if scoped{""}else{handler},if scoped{handler}else{""})+&apache("Header always set X-Active retained"))
                .replace("127.0.0.1:18080",&baseline.to_string()).replace("http://127.0.0.1:5880/",&backend.apache);
            let r = inspect(&s, SourceKind::Apache, &text)?;
            let fingerprint = r.source_sha256.clone();
            let profile = (deployment(
                &r,
                s.path(),
                &[(crate::scopes(&r)[0], "http://public.test")],
            ) + "proxy_mime_policy='zubio_proxy_mime_v1'\n"
                + if unix {
                    ""
                } else {
                    "proxy_policy='zubio_proxy_paths_v1'\n"
                })
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
            let c = migration::compile(r, profile.as_bytes());
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
            assert_eq!(
                c.report
                    .rules
                    .iter()
                    .filter(|r| r.inactive_reason
                        == Some(
                            "qualified_apache_root_proxy_bypasses_cgi_and_local_directory_access"
                        ))
                    .count(),
                5
            );
            let config = s.write("native.toml", c.candidate().ok_or("no candidate")?)?;
            let n: serde_json::Value =
                crate::parse_candidate(c.candidate().ok_or("no candidate")?)?;
            assert_eq!(n["sites"][0]["routes"].as_array().map(Vec::len), Some(1));
            assert_eq!(
                n["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
                Some("proxy")
            );
            let authority = n["upstreams"][0]["authority"]
                .as_str()
                .ok_or("no authority")?;
            let mut apache_process = None;
            if with_apache {
                let mut command = source_command(SourceKind::Apache, &text, &s)?;
                let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
                for module in ["alias", "cgid", "userdir"] {
                    command.arg("-C").arg(format!(
                        "LoadModule {module}_module {}",
                        modules.join(format!("mod_{module}.so")).display()
                    ));
                }
                command
                    .arg("-C")
                    .arg(format!("ScriptSock {}/cgisock", s.path().display()));
                drop(original);
                let mut p = CgiSource(Process::start(command, &s, "cgi-apache", &launch)?);
                p.0.ready(baseline)?;
                apache_process = Some(p);
            } else {
                drop(original);
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
            command.args(["run", "--config"]).arg(config);
            drop(target);
            let mut native = Process::start(command, &s, "cgi-native", &launch)?;
            drop(launch);
            native.ready(candidate)?;
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                for path in [
                    "/worker.zbtest",
                    "/cgi-tools/run",
                    "/cgi-tools/missing",
                    "/nested/file.zbtest",
                    "/~owned/file",
                    "/plain.txt",
                ] {
                    for method in ["GET", "HEAD"] {
                        let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
                        let (_, body) = response.split_once("\r\n\r\n").ok_or("no head")?;
                        assert_eq!(
                            body,
                            if method == "HEAD" {
                                String::new()
                            } else {
                                format!("target={path}\nhost={authority}\n")
                            }
                        );
                        assert!(
                            !response.contains("cgi-sentinel")
                                && !response.contains("local-file-sentinel")
                        );
                    }
                }
            }
            assert_eq!(
                backend.accepted.load(Ordering::SeqCst),
                if with_apache { 24 } else { 12 }
            );
            assert_eq!(fs::read_to_string(&counter)?, "xx");
            assert!(native.child.try_wait()?.is_none());
            if let Some(p) = apache_process.as_mut() {
                assert!(p.0.child.try_wait()?.is_none());
            }
            assert_eq!(
                fs::read_to_string(s.path().join("source/server.conf"))?,
                text
            );
            assert_eq!(
                inspect(&s, SourceKind::Apache, &text)?.source_sha256,
                fingerprint
            );
        }
    }
    Ok(())
}
