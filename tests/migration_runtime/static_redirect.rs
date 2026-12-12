use super::*;

#[test]
#[ignore = "requires explicitly reviewed Apache executable and core/static module directory"]
fn real_apache_directory_redirect_host_policy_matches_qualified_names_and_defaults() -> Result {
    use zubio_migrate::{discovery::SourceKind, migration};
    if rustix::process::geteuid().is_root() {
        return Err("source comparison fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (canonical, host_policy) in [
        ("", "alias.test"),
        ("Off", "alias.test"),
        ("On", "public.test"),
    ] {
        let scratch = common::Scratch::new()?;
        let root = scratch.path().join("public");
        scratch.write("public/folder/index.html", "static fixture")?;
        scratch.write("public/space folder/index.html", "escaped fixture")?;
        let mime = scratch.write("source/mime.types", "text/html html\n")?;
        let launch = common::process_lock();
        let baseline_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = baseline_port.local_addr()?;
        let candidate_port = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = candidate_port.local_addr()?;
        let canonical = if canonical.is_empty() {
            String::new()
        } else {
            format!("UseCanonicalName {canonical}\n")
        };
        let source = static_source(SourceKind::Apache, &root, &mime, "")
            .replace("127.0.0.1:18080", &baseline.to_string())
            .replace("UseCanonicalName On\n", &canonical)
            .replace("UseCanonicalPhysicalPort Off\n", "");
        let inspected = inspect(&scratch, SourceKind::Apache, &source)?;
        let fingerprint = inspected.source_sha256.clone();
        let profile = file_deployment(&inspected, scratch.path(), &root)
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replace("zubio_static_v1", "zubio_static_request_host_v1")
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let compiled = migration::compile(inspected, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let output = scratch.path().join("export");
        compiled.write_output(&output)?;
        // Static-only source fixture: do not load or require unrelated proxy DSOs.
        let mut command = Command::new(&httpd);
        command
            .args(["-X", "-d"])
            .arg(scratch.path())
            .arg("-f")
            .arg(scratch.path().join("source/server.conf"));
        for (module, file) in [
            ("mpm_event_module", "mod_mpm_event.so"),
            ("unixd_module", "mod_unixd.so"),
            ("authz_core_module", "mod_authz_core.so"),
            ("headers_module", "mod_headers.so"),
            ("dir_module", "mod_dir.so"),
            ("mime_module", "mod_mime.so"),
        ] {
            command.arg("-C").arg(format!(
                "LoadModule {module} {}",
                modules.join(file).display()
            ));
        }
        for directive in [
            "ServerName public.test".to_owned(),
            format!("PidFile {}/apache.pid", scratch.path().display()),
            format!("ErrorLog {}/apache.error", scratch.path().display()),
            format!("DefaultRuntimeDir {}", scratch.path().display()),
        ] {
            command.arg("-C").arg(directive);
        }
        drop(baseline_port);
        let mut apache = Process::start(command, &scratch, "static-apache", &launch)?;
        apache.ready(baseline)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command
            .arg("run")
            .arg("--config")
            .arg(output.join("zubio.conf"));
        drop(candidate_port);
        let mut native = Process::start(command, &scratch, "static-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for method in ["GET", "HEAD"] {
            for path in ["/folder?q=%252F", "/space%20folder?x=1"] {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: alias.test\r\nX-Forwarded-Host: attacker.test\r\nConnection: close\r\n\r\n"
                );
                let original = request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                let generated = request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                let (path, query) = path.split_once('?').ok_or("fixture query missing")?;
                let expected = format!("http://{host_policy}{path}/?{query}");
                for response in [&original, &generated] {
                    assert!(response.starts_with("HTTP/1.1 301 "), "{response}");
                    assert!(
                        response
                            .lines()
                            .any(|line| line
                                .split_once(':')
                                .is_some_and(|(k, v)| k.eq_ignore_ascii_case("location")
                                    && v.trim() == expected)),
                        "{response}"
                    );
                }
            }
        }
        assert_eq!(
            fs::read_to_string(scratch.path().join("source/server.conf"))?,
            source
        );
        assert_eq!(
            inspect(&scratch, SourceKind::Apache, &source)?.source_sha256,
            fingerprint
        );
    }
    Ok(())
}
