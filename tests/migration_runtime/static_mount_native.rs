//! Direct native mounts; source Alias conversion is still a separate contract.
use super::*;

#[test]
#[ignore = "requires explicitly reviewed Apache executable and static/alias module directory"]
fn real_apache_directory_alias_matches_explicit_native_mount() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for prefix in ["/assets", "/assets/"] {
        let s = common::Scratch::new()?;
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(s.path().join("runtime"))?;
        let root = s.path().join("shared");
        s.write("shared/index.html", "root index")?;
        s.write("shared/folder/index.html", "nested index")?;
        s.write("shared/data.txt", "0123456789")?;
        fs::create_dir(s.path().join("public"))?;
        let mime = s.write("mime.types", "text/html html\ntext/plain txt\n")?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = reserved.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let destination = if prefix.ends_with('/') {
            format!("{}/", root.display())
        } else {
            root.display().to_string()
        };
        let apache = s.write("apache.conf", &format!(
            "Listen {baseline}\nServerName public.test\nDocumentRoot {:?}\nTypesConfig {mime:?}\nDirectoryIndex index.html\n<Directory />\nOptions None\nAllowOverride None\nRequire all denied\n</Directory>\n<Directory {root:?}>\nRequire all granted\n</Directory>\nAlias {prefix:?} {destination:?}\n",
            s.path().join("public"),
        ))?;
        let config = s.write("native.toml", &format!(
            "schema_version=1\n[runtime]\ndirectory={:?}\nfrontend_workers=4\n[[listeners]]\nname='fixture'\naddress='{candidate}'\n[[sites]]\nnames=['public.test']\npublic_origin='http://public.test'\n[[sites.routes]]\nprefix={prefix:?}\n[sites.routes.handler]\nkind='static'\nroot={root:?}\nstrip_prefix=true\nmime_types={{html='text/html',txt='text/plain'}}\nrepresentation={{mime_mode='apache_extensions',directory_redirect_status=301,directory_redirect_authority='validated_name'}}\n[[sites.routes]]\nprefix='/'\nhandler={{kind='deny'}}\n",
            s.path().join("runtime"),
        ))?;
        let mut command = Command::new(&httpd);
        command
            .args(["-X", "-d"])
            .arg(s.path())
            .arg("-f")
            .arg(apache);
        for (module, file) in [
            ("mpm_event_module", "mod_mpm_event.so"),
            ("unixd_module", "mod_unixd.so"),
            ("authz_core_module", "mod_authz_core.so"),
            ("alias_module", "mod_alias.so"),
            ("dir_module", "mod_dir.so"),
            ("mime_module", "mod_mime.so"),
        ] {
            command.arg("-C").arg(format!(
                "LoadModule {module} {}",
                modules.join(file).display()
            ));
        }
        for d in [
            format!("PidFile {}/apache.pid", s.path().display()),
            format!("ErrorLog {}/apache.error", s.path().display()),
            format!("DefaultRuntimeDir {}", s.path().display()),
        ] {
            command.arg("-C").arg(d);
        }
        drop(reserved);
        let mut original = Process::start(command, &s, "alias-apache", &launch)?;
        original.ready(baseline)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "alias-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for method in ["GET", "HEAD"] {
            for path in [
                "/assets/",
                "/assets/data.txt",
                "/assets/folder/",
                "/assets/missing",
                "/assets-other/data.txt",
                "/assets",
                "/assets/folder?q=%25",
            ] {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
                );
                let from =
                    |address| request_from(address, "127.0.0.1".parse()?, request.as_bytes());
                let old = from(baseline)?;
                let new = from(candidate)?;
                let code = old.split_whitespace().nth(1).ok_or("no source status")?;
                assert_eq!(
                    Some(code),
                    new.split_whitespace().nth(1),
                    "{prefix} {method} {path}"
                );
                let field = |text: &str, key: &str| {
                    text.lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case(key))
                        .map(|(_, value)| value.trim().to_owned())
                };
                if code == "200" {
                    assert_eq!(
                        old.split_once("\r\n\r\n").map(|p| p.1),
                        new.split_once("\r\n\r\n").map(|p| p.1),
                        "{path}"
                    );
                    for key in ["content-type", "content-length"] {
                        assert_eq!(field(&old, key), field(&new, key), "{path} {key}");
                    }
                } else if code == "301" {
                    assert_eq!(field(&old, "location"), field(&new, "location"), "{path}");
                }
            }
        }
    }
    Ok(())
}
