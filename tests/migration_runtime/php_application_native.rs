use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_php_application_keeps_static_files_available_and_denies_future_scripts_before_continue()
-> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed unprivileged Apache and PHP-FPM in private networking"]
fn real_apache_php_application_matches_script_identity_forms_and_nested_handler_precedence()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(real: bool) -> Result {
    let modes = if real {
        vec![0, 1, 2, 3, 4, 5, 6]
    } else {
        vec![0, 3, 4, 5, 6]
    };
    let mut checks = 0;
    for mode in modes {
        let s = common::Scratch::new()?;
        let base = crate::php_application_migration::source(&s)?;
        let fpm = if real {
            Some(RealFpm::start(&s, true)?)
        } else {
            None
        };
        let mut source = base;
        if let Some(fpm) = &fpm {
            let endpoint: serde_json::Value = crate::parse_candidate(&fpm.endpoint)?;
            source = source.replace(
                s.path().join("php.sock").to_str().ok_or("socket")?,
                endpoint["path"].as_str().ok_or("FPM socket")?,
            );
        }
        if mode == 1 {
            // A root Directory FilesMatch wins over main-server and vhost
            // FilesMatch defaults. Both shadowed sockets deliberately fail.
            let start = source.find("<FilesMatch").ok_or("section")?;
            let end =
                source[start..].find("</FilesMatch>").ok_or("end")? + start + "</FilesMatch>".len();
            let local = source[start..end].to_owned();
            source.replace_range(start..end, "");
            let pos = source.rfind("</Directory>").ok_or("root directory")?;
            source.insert_str(pos, &format!("{local}\n"));
            source=source.replacen("</VirtualHost>","<FilesMatch \"\\.php$\">\nSetHandler \"proxy:unix:/absent/vhost.sock|fcgi://localhost\"\n</FilesMatch>\n</VirtualHost>",1);
            source = format!(
                "<FilesMatch \"\\.php$\">\nSetHandler \"proxy:unix:/absent/global.sock|fcgi://localhost\"\n</FilesMatch>\n{source}"
            );
        }
        if mode == 2 {
            source =
                format!("SetEnvIfNoCase Authorization \"(.+)\" HTTP_AUTHORIZATION=$1\n{source}");
        }
        if mode == 3 {
            source = format!(
                "RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.0/8\n{source}\n<Location /index.php>\nRequire local\n</Location>\n<Location /admin/ajax.php>\nRequire local\n</Location>\n"
            );
        }
        if mode == 4 {
            let root = s.path().join("public");
            source = source.replace(
                &format!("<Directory {root:?}>\nAllowOverride None"),
                &format!("<Directory {root:?}>\nAllowOverride All"),
            );
            s.write(
                "public/index.html",
                "HTML INDEX MUST NOT SHADOW CAPTURED PHP INDEX",
            )?;
        }
        if mode == 5 {
            let package = s.path().join("package");
            source = format!(
                "<FilesMatch \"^\\.\">\nRequire all denied\n</FilesMatch>\nAlias /icons/ {target:?}\n<Directory {package:?}>\nOptions None\nAllowOverride None\nRequire all granted\nDirectoryIndex index.html\n</Directory>\n{source}",
                target = format!("{}/", package.display())
            );
            s.write("package/index.html", "retired package fixture")?;
            s.write("public/icons", "bare application neighbor")?;
            s.write("public/icons-other.txt", "ordinary application neighbor")?;
        }
        if mode == 6 {
            source = format!(
                "{}<Directory /outside/*/public_html>\nAllowOverride All\nOptions Indexes Includes MultiViews\nRequire method GET POST\n</Directory>\n{source}",
                crate::static_protected_directories_migration::SECTION
            );
            s.write(
                "public/.git/private.php",
                "<?php echo 'PRIVATE VCS SOURCE';",
            )?;
            s.write("public/.svn/private.txt", "PRIVATE VCS SOURCE")?;
        }
        let php = r#"<?php
header('Content-Type: application/json');
echo json_encode(['script'=>$_SERVER['SCRIPT_NAME'],'filename'=>$_SERVER['SCRIPT_FILENAME'],'uri'=>$_SERVER['REQUEST_URI'],'info'=>$_SERVER['PATH_INFO'] ?? '', 'field'=>$_POST['field'] ?? '', 'auth'=>$_SERVER['HTTP_AUTHORIZATION'] ?? '', 'host'=>$_SERVER['HTTP_HOST']]);
"#;
        for name in ["index.php", "admin/ajax.php"] {
            s.write(&format!("public/{name}"), php)?;
        }
        let launch = common::process_lock();
        let old = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = old.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        source = source.replace("127.0.0.1:18080", &baseline.to_string());
        let mut r = inspect(&s, SourceKind::Apache, &source)?;
        if mode == 4 {
            r = crate::access_files_migration::snapshots(
                &s,
                r,
                &s.path().join("public"),
                true,
                &[(
                    "",
                    "Options -Indexes\nDirectoryIndex index.php index.html\n",
                )],
            )?;
        }
        let mut profile = crate::php_application_migration::profile(&r, &s)
            .replace("127.0.0.1:19090", &candidate.to_string());
        if mode == 2 {
            profile = profile.replace("authorization=false", "authorization=true");
        }
        if mode == 3 {
            profile=profile.replace("[sites.files]","client_ip_policy='zubio_remoteip_v1'\nurl_local_policy='zubio_php_url_local_v1'\n[sites.files]");
        }
        if mode == 4 {
            profile = profile.replace(
                "[sites.php]",
                "access_policy='zubio_php_root_metadata_v1'\n[sites.php]",
            );
        }
        if mode == 5 {
            let alias = r
                .rules
                .iter()
                .find(|r| r.directive == "Alias")
                .ok_or("alias")?
                .id;
            let retirement = format!(
                "[sites.retired_package_routes]\npolicy='zubio_retired_package_routes_v1'\naliases=[{{rule={alias},path='/icons/',target={:?}}}]\n[sites.files]",
                format!("{}/", s.path().join("package").display())
            );
            profile = profile.replace("[sites.files]", &retirement).replace("frontend_policy = 'zubio_strict_v1'", "frontend_policy = 'zubio_strict_v1'\nprotected_files_policy='zubio_protected_files_v1'");
        }
        if mode == 6 {
            profile=profile.replace("[sites.php]","directory_policy='zubio_directory_tree_nofollow_v2'\nprotected_directory_policy='zubio_static_protected_directories_v1'\n[sites.php]");
        }
        let compiled = migration::compile(r, profile.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{:?} {:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
        drop(old);
        let mut apache = if real {
            let mut command = source_command(SourceKind::Apache, &source, &s)?;
            let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
            for (symbol, file) in [
                ("proxy_fcgi_module", "mod_proxy_fcgi.so"),
                ("setenvif_module", "mod_setenvif.so"),
                ("remoteip_module", "mod_remoteip.so"),
            ] {
                command.arg("-C").arg(format!(
                    "LoadModule {symbol} {}",
                    modules.join(file).display()
                ));
            }
            if mode == 5 {
                command.arg("-C").arg(format!(
                    "LoadModule alias_module {}",
                    modules.join("mod_alias.so").display()
                ));
            }
            let mut process = Process::start(command, &s, "php-app-apache", &launch)?;
            process.ready(baseline)?;
            Some(process)
        } else {
            None
        };
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "php-app-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        if mode == 4 && !real {
            let response = request_from(
                candidate,
                "127.0.0.1".parse()?,
                b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
            )?;
            assert!(response.starts_with("HTTP/1.1 502 ") && !response.contains("HTML INDEX MUST"));
            checks += 1;
        }
        if real {
            for (path, script) in [
                ("/", "/index.php"),
                ("/index.php", "/index.php"),
                ("/admin/ajax.php", "/admin/ajax.php"),
            ] {
                for address in [baseline, candidate] {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("POST {path}?q=one HTTP/1.1\r\nHost: alias.test\r\nAuthorization: Bearer fixture\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfield=value").as_bytes())?;
                    let json = json_response(&response)?;
                    assert_eq!(json["script"], script);
                    assert_eq!(json["info"], "");
                    assert_eq!(json["field"], "value");
                    assert_eq!(json["host"], "alias.test");
                    assert_eq!(json["auth"], if mode == 2 { "Bearer fixture" } else { "" });
                    assert_eq!(
                        json["filename"],
                        s.path()
                            .join("public")
                            .join(script.trim_start_matches('/'))
                            .to_string_lossy()
                            .as_ref()
                    );
                    assert_eq!(json["uri"], format!("{path}?q=one"));
                    checks += 1;
                }
            }
        }
        if mode == 5 {
            for path in ["/icons/", "/icons/index.php"] {
                let response=request_from(candidate,"127.0.0.1".parse()?,format!("POST {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
                assert!(
                    response.starts_with("HTTP/1.1 403 ") && !response.contains("100 Continue")
                );
                checks += 1;
            }
            for path in ["/icons", "/icons-other.txt"] {
                for address in std::iter::once(candidate).chain(real.then_some(baseline)) {
                    let response = request_from(
                        address,
                        "127.0.0.1".parse()?,
                        format!(
                            "GET {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )?;
                    assert!(
                        response.starts_with("HTTP/1.1 200 ")
                            && response.contains("application neighbor")
                    );
                    checks += 1;
                }
            }
            if real {
                let response = request_from(
                    baseline,
                    "127.0.0.1".parse()?,
                    b"GET /icons/ HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
                )?;
                assert!(
                    response.starts_with("HTTP/1.1 200 ")
                        && response.contains("retired package fixture")
                );
                checks += 1;
            }
        }
        if mode == 6 {
            for path in ["/.git/private.php", "/.svn/private.txt"] {
                for address in std::iter::once(candidate).chain(real.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("POST {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
                    assert!(
                        response.starts_with("HTTP/1.1 403 ")
                            && !response.contains("100 Continue")
                            && !response.contains("PRIVATE VCS SOURCE")
                    );
                    checks += 1;
                }
            }
        }
        s.write("public/future.php", "<?php echo 'FUTURE MUST NOT EXECUTE';")?;
        if mode == 3 {
            for path in ["/", "/index.php", "/admin/ajax.php"] {
                for address in std::iter::once(candidate).chain(real.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("POST {path} HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
                    assert!(response.starts_with("HTTP/1.1 403 "), "{path}: {response}");
                    assert!(!response.contains("100 Continue"));
                    checks += 1;
                }
            }
        }
        for (path, code) in [
            ("/future.php", 403),
            ("/missing-clean", 404),
            ("/index.php/suffix", 404),
        ] {
            let response=request_from(candidate,"127.0.0.1".parse()?,format!("POST {path} HTTP/1.1\r\nHost: public.test\r\nContent-Length: 100\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").as_bytes())?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {code} ")),
                "{response}"
            );
            assert!(!response.contains("100 Continue") && !response.contains("FUTURE MUST"));
            checks += 1;
        }
        let response = request_from(
            candidate,
            "127.0.0.1".parse()?,
            b"GET /plain.txt HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n",
        )?;
        assert!(response.contains("ordinary static content"));
        checks += 1;
        assert!(native.child.try_wait()?.is_none());
        if let Some(apache) = &mut apache {
            assert!(apache.child.try_wait()?.is_none());
        }
    }
    println!("ZUBIO_PHP_APPLICATION_COMPARISON checks={checks} real_source={real}");
    Ok(())
}
