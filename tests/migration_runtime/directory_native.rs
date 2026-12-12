use super::*;
use crate::directory_tree_migration::{ancestor_source, profile, source_tree};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
#[ignore = "requires explicitly reviewed Apache executable and core/static module directory"]
fn real_apache_literal_directory_inheritance_matches_generated_static_policy() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for (ancestor, late, leaf) in [
        (false, false, false),
        (false, false, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ] {
        let s = common::Scratch::new()?;
        let root = s.path().join("public");
        s.write("public/leaf.html", "leaf body")?;
        s.write("public/global.html", "global body")?;
        s.write("public/asset.sample", "typed body")?;
        s.write("public/.htaccess", "UnknownForbiddenFixture private\n")?;
        s.write(".htaccess", "UnknownAncestorFixture private\n")?;
        let mime = s.write("source/mime.types", "text/html html\n")?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = reserved.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let text = if ancestor {
            ancestor_source(&root, &mime, late, leaf)
        } else {
            source_tree(&root, &mime, leaf)
        }
        .replace("127.0.0.1:18080", &baseline.to_string());
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let contract = profile(&source, &s, &root)
            .replace("127.0.0.1:19090", &candidate.to_string())
            .replacen("frontend_policy", "frontend_workers=4\nfrontend_policy", 1);
        let compiled = migration::compile(source, contract.as_bytes());
        assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
        let config = s.write(
            "native.toml",
            compiled.candidate().ok_or("candidate missing")?,
        )?;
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
        for d in [
            "ServerName public.test".to_owned(),
            format!("PidFile {}/apache.pid", s.path().display()),
            format!("ErrorLog {}/apache.error", s.path().display()),
            format!("DefaultRuntimeDir {}", s.path().display()),
        ] {
            command.arg("-C").arg(d);
        }
        drop(reserved);
        let mut apache = Process::start(command, &s, "directory-apache", &launch)?;
        apache.ready(baseline)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(&config);
        drop(target);
        let mut native = Process::start(command, &s, "directory-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for method in ["GET", "HEAD"] {
            for path in ["/", "/asset.sample", "/missing"] {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                );
                let original = request_from(baseline, "127.0.0.1".parse()?, request.as_bytes())?;
                let generated = request_from(candidate, "127.0.0.1".parse()?, request.as_bytes())?;
                assert_eq!(
                    original.split_whitespace().nth(1),
                    Some(if path == "/missing" { "404" } else { "200" }),
                    "Apache {method} {path}"
                );
                assert_eq!(
                    original.split_whitespace().nth(1),
                    generated.split_whitespace().nth(1),
                    "{path}"
                );
                if path != "/missing" {
                    assert_eq!(
                        original.split_once("\r\n\r\n").map(|p| p.1),
                        generated.split_once("\r\n\r\n").map(|p| p.1)
                    );
                    if path == "/" && method == "GET" {
                        assert_eq!(
                            original.split_once("\r\n\r\n").map(|p| p.1),
                            Some(if leaf { "leaf body" } else { "global body" })
                        );
                    }
                    for key in ["content-type", "x-layer", "x-ancestor"] {
                        let field = |text: &str| {
                            text.lines()
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                                .map(|(_, v)| v.trim().to_owned())
                        };
                        assert_eq!(field(&original), field(&generated), "{key} {path}");
                    }
                    assert!(!generated.to_ascii_lowercase().contains("x-disjoint:"));
                }
            }
        }
    }
    Ok(())
}
