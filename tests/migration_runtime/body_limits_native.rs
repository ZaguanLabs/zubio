use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
#[ignore = "requires explicitly reviewed Apache executable and static module directory"]
fn real_apache_body_limits_match_generated_static_admission() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (global, local, cap) in [
        (128, Some("64"), 64),
        (0, Some("64"), 64),
        (64, Some("128"), 128),
        (64, None, 64),
        (128, Some("64\nLimitRequestBody 128"), 128),
        (128, Some("128\nLimitRequestBody 64"), 64),
    ] {
        let s = common::Scratch::new()?;
        let root = s.path().join("public");
        s.write("public/asset.txt", "owned asset")?;
        let mime = s.write("source/mime.types", "text/plain txt\n")?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = reserved.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let local = local.map_or_else(String::new, |n| format!("LimitRequestBody {n}"));
        let text = (format!("LimitRequestBody {global}\n")
            + &static_source(SourceKind::Apache, &root, &mime, &local))
            .replace("127.0.0.1:18080", &baseline.to_string());
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let profile = file_deployment(&source, s.path(), &root)
            .replace(
                "[sites.files]",
                "body_policy='zubio_body_limit_v1'\n[sites.files]",
            )
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let compiled = migration::compile(source, profile.as_bytes());
        assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
        let config = s.write("native.toml", compiled.candidate().ok_or("no candidate")?)?;
        let mut command = Command::new(&httpd);
        command
            .args(["-X", "-d"])
            .arg(s.path())
            .arg("-f")
            .arg(s.path().join("source/server.conf"));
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
        for setting in [
            "ServerName public.test".to_owned(),
            format!("PidFile {}/apache.pid", s.path().display()),
            format!("ErrorLog {}/apache.error", s.path().display()),
            format!("DefaultRuntimeDir {}", s.path().display()),
        ] {
            command.arg("-C").arg(setting);
        }
        drop(reserved);
        let mut apache = Process::start(command, &s, "body-limit-apache", &launch)?;
        apache.ready(baseline)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "body-limit-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for method in ["GET", "HEAD"] {
            for chunked in [false, true] {
                for size in [cap - 1, cap, cap + 1] {
                    let body = "x".repeat(size);
                    let (framing, payload) = if chunked {
                        (
                            "Transfer-Encoding: chunked\r\n".to_owned(),
                            format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()),
                        )
                    } else {
                        (format!("Content-Length: {}\r\n", body.len()), body)
                    };
                    let request = format!(
                        "{method} /asset.txt HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n{framing}\r\n{payload}"
                    );
                    let expected = if size > cap { "413" } else { "200" };
                    for address in [baseline, candidate] {
                        let response =
                            request_from(address, "127.0.0.1".parse()?, request.as_bytes())?;
                        let (head, body) = response.split_once("\r\n\r\n").ok_or("no response")?;
                        assert_eq!(
                            head.split_whitespace().nth(1),
                            Some(expected),
                            "{address} {method} chunked={chunked} size={size} cap={cap}"
                        );
                        if method == "HEAD" {
                            assert!(body.is_empty(), "{address} HEAD body");
                        } else if expected == "200" {
                            assert_eq!(body, "owned asset");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
