use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_php_root_controller_denies_before_upload_and_preserves_static_neighbors() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed unprivileged Apache and PHP-FPM in private networking"]
fn real_apache_php_root_controller_preserves_denials_forms_query_and_literal_environment() -> Result
{
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(real: bool) -> Result {
    let s = common::Scratch::new()?;
    let fpm = if real {
        Some(RealFpm::start(&s, true)?)
    } else {
        None
    };
    let base = crate::php_application_migration::source(&s)?;
    let mut source = crate::php_application_migration::root_controller::insert(&base);
    source = format!("SetEnv APP_DATA_ROOT global-data\n{source}");
    source = source.replace(
        "<VirtualHost 127.0.0.1:18080>",
        "<VirtualHost 127.0.0.1:18080>\nSetEnv APP_DATA_ROOT vhost-data",
    );
    if let Some(fpm) = &fpm {
        let endpoint: serde_json::Value = crate::parse_candidate(&fpm.endpoint)?;
        source = source.replace(
            s.path().join("php.sock").to_str().ok_or("socket")?,
            endpoint["path"].as_str().ok_or("FPM socket")?,
        );
    }
    let php = r#"<?php header('Content-Type: application/json'); echo json_encode(['script'=>$_SERVER['SCRIPT_NAME'],'filename'=>$_SERVER['SCRIPT_FILENAME'],'uri'=>$_SERVER['REQUEST_URI'],'query'=>$_SERVER['QUERY_STRING'],'field'=>$_POST['field'] ?? '', 'data'=>getenv('APP_DATA_ROOT')]);"#;
    for name in ["index.php", "admin/ajax.php"] {
        s.write(&format!("public/{name}"), php)?;
    }
    for name in ["vendor/private.txt", "README.md", "composer.json"] {
        s.write(&format!("public/{name}"), "PRIVATE DENIED CONTENT")?;
    }
    for name in ["vendor-other.txt", "README.md-extra"] {
        s.write(&format!("public/{name}"), "ordinary static neighbor")?;
    }
    let launch = common::process_lock();
    let old = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = old.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    source = source.replace("127.0.0.1:18080", &baseline.to_string());
    let r = inspect(&s, SourceKind::Apache, &source)?;
    let profile = crate::php_application_migration::root_controller::contract(
        &crate::php_application_migration::profile(&r, &s),
    )
    .replace("127.0.0.1:19090", &candidate.to_string());
    let compiled = migration::compile(r, profile.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?} {:?}",
        compiled.report.issues, compiled.report.native_diagnostics
    );
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    drop(old);
    let mut apache = if real {
        let mut cmd = source_command(SourceKind::Apache, &source, &s)?;
        let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
        for (symbol, file) in [
            ("proxy_fcgi_module", "mod_proxy_fcgi.so"),
            ("env_module", "mod_env.so"),
            ("rewrite_module", "mod_rewrite.so"),
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {symbol} {}",
                modules.join(file).display()
            ));
        }
        let mut process = Process::start(cmd, &s, "controller-apache", &launch)?;
        process.ready(baseline)?;
        Some(process)
    } else {
        None
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "controller-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let mut checks = 0usize;
    for path in [
        "/vendor/private.txt",
        "/VeNdOr/private.txt",
        "/config/secret",
        "/folder/.private",
        "/README.md",
        "/readme.MD",
        "/composer.lock",
    ] {
        for address in std::iter::once(candidate).chain(real.then_some(baseline)) {
            let response=request_from(address,"127.0.0.1".parse()?,format!("POST {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
            assert!(
                response.starts_with("HTTP/1.1 403 ")
                    && !response.contains("100 Continue")
                    && !response.contains("PRIVATE DENIED"),
                "{path}: {response}"
            );
            checks += 1;
        }
    }
    for path in ["/plain.txt", "/vendor-other.txt", "/README.md-extra"] {
        for address in std::iter::once(candidate).chain(real.then_some(baseline)) {
            let response = request_from(
                address,
                "127.0.0.1".parse()?,
                format!("GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            assert!(
                response.starts_with("HTTP/1.1 200 ") && response.contains("ordinary static"),
                "{response}"
            );
            checks += 1;
        }
    }
    if real {
        for (path, script) in [
            ("/missing-clean", "/index.php"),
            ("/deep/missing", "/index.php"),
            ("/", "/index.php"),
            ("/admin/ajax.php", "/admin/ajax.php"),
        ] {
            for address in [baseline, candidate] {
                let response=request_from(address,"127.0.0.1".parse()?,format!("POST {path}?q=one&dup=a&dup=b HTTP/1.1\r\nHost: alias.test\r\nAPP_DATA_ROOT: forged\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfield=value").as_bytes())?;
                let j = json_response(&response)?;
                assert_eq!(j["script"], script);
                assert_eq!(j["query"], "q=one&dup=a&dup=b");
                assert_eq!(j["uri"], format!("{path}?q=one&dup=a&dup=b"));
                assert_eq!(j["field"], "value");
                assert_eq!(j["data"], "/srv/fixture-data");
                assert_eq!(
                    j["filename"],
                    s.path()
                        .join("public")
                        .join(script.trim_start_matches('/'))
                        .to_string_lossy()
                        .as_ref()
                );
                checks += 1;
            }
        }
    } else {
        let response = request_from(
            candidate,
            "127.0.0.1".parse()?,
            b"GET /missing-clean HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
        )?;
        assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
        checks += 1;
    }
    s.write("public/future.php", "<?php echo 'FUTURE MUST NOT EXECUTE';")?;
    let response=request_from(candidate,"127.0.0.1".parse()?,b"POST /future.php HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")?;
    assert!(
        response.starts_with("HTTP/1.1 403 ")
            && !response.contains("100 Continue")
            && !response.contains("FUTURE MUST")
    );
    checks += 1;
    assert!(native.child.try_wait()?.is_none());
    if let Some(apache) = &mut apache {
        assert!(apache.child.try_wait()?.is_none());
    }
    println!("ZUBIO_PHP_ROOT_CONTROLLER_COMPARISON checks={checks} real_source={real}");
    Ok(())
}
