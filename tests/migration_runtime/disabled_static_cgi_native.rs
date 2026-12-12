use super::*;
use crate::disabled_static_cgi_migration::{profile, source};
use std::os::unix::fs::PermissionsExt;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_disabled_cgi_never_serves_or_executes_script_sources() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache cgid/mime/static modules and unprivileged private networking"]
fn real_apache_disabled_cgi_matches_native_compound_names_indexes_and_execution_denials() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let counter = s.write("cgi-executions", "")?;
    let quoted = counter
        .to_str()
        .ok_or("counter path")?
        .replace('\'', "'\\''");
    let script = format!(
        "#!/bin/sh\nprintf x >> '{quoted}'\nprintf 'Content-Type: text/plain\\r\\n\\r\\ncgi execution control\\n'\n"
    );
    let text = source(&s, "")?
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace(
            "DirectoryIndex missing.html index.html",
            "DirectoryIndex index.cgi index.html",
        );
    for file in [
        "worker.cgi",
        "worker.CGI.txt",
        "worker.cgi.html",
        "folder/index.cgi",
    ] {
        let path = s.write(&format!("public/{file}"), &script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    assert!(
        Command::new(s.path().join("public/worker.cgi"))
            .output()?
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&counter)?, "x");
    s.write("public/public.cgi/plain.txt", "ordinary nested file")?;
    s.write("public/cgifile.txt", "ordinary file")?;
    let captured = inspect(&s, SourceKind::Apache, &text)?;
    let contract = profile(&captured, &s).replace("127.0.0.1:19090", &candidate.to_string());
    let compiled = migration::compile(captured, contract.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    let mut apache = None;
    if with_apache {
        let mut command = source_command(SourceKind::Apache, &text, &s)?;
        command
            .arg("-C")
            .arg(format!(
                "LoadModule cgid_module {}",
                required("ZUBIO_TEST_APACHE_MODULES")?
                    .join("mod_cgid.so")
                    .display()
            ))
            .arg("-C")
            .arg(format!("ScriptSock {}/cgisock", s.path().display()));
        drop(original);
        let mut process = proxy_cgi_native::CgiSource(Process::start(
            command,
            &s,
            "disabled-cgi-apache",
            &launch,
        )?);
        process.0.ready(baseline)?;
        apache = Some(process);
    } else {
        drop(original);
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "disabled-cgi-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
        for method in ["GET", "HEAD"] {
            for (path, status) in [
                ("/worker.cgi", 403),
                ("/worker.CGI.txt", 403),
                ("/worker.cgi.html", 403),
                ("/folder/", 403),
                ("/public.cgi/plain.txt", 200),
                ("/cgifile.txt", 200),
            ] {
                let response = request_from(
                    address,
                    "127.0.0.1".parse()?,
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )?;
                assert_eq!(
                    response.split_whitespace().nth(1),
                    Some(status.to_string().as_str()),
                    "{path} {response}"
                );
                if address == candidate && status == 403 {
                    assert!(
                        response
                            .split_once("\r\n\r\n")
                            .ok_or("response")?
                            .1
                            .is_empty()
                    );
                    assert!(!response.contains("#!/bin/sh"));
                }
            }
        }
    }
    assert_eq!(fs::read_to_string(counter)?, "x");
    assert!(native.child.try_wait()?.is_none());
    drop(apache);
    Ok(())
}
