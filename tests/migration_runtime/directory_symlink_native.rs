//! Source spelling is policy: resolving an Apache symlink is not authorization.
use super::*;

#[test]
#[ignore = "requires explicitly reviewed Apache executable and static/alias module directory"]
fn real_apache_symlink_spelling_preserves_directory_authorization_and_access_files() -> Result {
    if rustix::process::geteuid().is_root() {
        return Err("source fixture must run unprivileged".into());
    }
    let httpd = required("ZUBIO_TEST_HTTPD")?;
    let modules = required("ZUBIO_TEST_APACHE_MODULES")?;
    for alias in [false, true] {
        for resolved in [false, true] {
            for access in [false, true] {
                let s = common::Scratch::new()?;
                let real = s.path().join("real");
                let logical = s.path().join("logical");
                let public = s.path().join("public");
                s.write("real/index.html", "owned index")?;
                s.write("public/index.html", "public index")?;
                s.write(
                    "real/.htaccess",
                    if access { "Require all denied\n" } else { "" },
                )?;
                std::os::unix::fs::symlink("real", &logical)?;
                // The evidence collector must still refuse that logical root.
                assert!(zubio::shared::ReadRoot::new(&logical).is_err());
                let mime = s.write("mime.types", "text/html html\n")?;
                let launch = common::process_lock();
                let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
                let address = reserved.local_addr()?;
                let destination = if resolved { &real } else { &logical };
                let mapping = if alias {
                    format!(
                        "DocumentRoot {public:?}\nAlias /assets/ \"{}/\"\n",
                        destination.display()
                    )
                } else {
                    format!("DocumentRoot {destination:?}\n")
                };
                let config = s.write("apache.conf", &format!(
                    "Listen {address}\nServerName public.test\nTypesConfig {mime:?}\nDirectoryIndex index.html\n<Directory />\nOptions FollowSymLinks\nAllowOverride None\nRequire all denied\n</Directory>\n<Directory {logical:?}>\nOptions None\nAllowOverride {}\nRequire all granted\nHeader always set X-Policy logical\n</Directory>\n<Directory {real:?}>\nOptions None\nAllowOverride None\nRequire all denied\nHeader always set X-Policy real\n</Directory>\n<Directory {public:?}>\nRequire all granted\n</Directory>\n{mapping}",
                    if access { "AuthConfig" } else { "None" },
                ))?;
                let mut command = Command::new(&httpd);
                command
                    .args(["-X", "-d"])
                    .arg(s.path())
                    .arg("-f")
                    .arg(config);
                for (module, file) in [
                    ("mpm_event_module", "mod_mpm_event.so"),
                    ("unixd_module", "mod_unixd.so"),
                    ("authz_core_module", "mod_authz_core.so"),
                    ("headers_module", "mod_headers.so"),
                    ("alias_module", "mod_alias.so"),
                    ("dir_module", "mod_dir.so"),
                    ("mime_module", "mod_mime.so"),
                ] {
                    command.arg("-C").arg(format!(
                        "LoadModule {module} {}",
                        modules.join(file).display()
                    ));
                }
                for setting in [
                    format!("PidFile {}/apache.pid", s.path().display()),
                    format!("ErrorLog {}/apache.error", s.path().display()),
                    format!("DefaultRuntimeDir {}", s.path().display()),
                ] {
                    command.arg("-C").arg(setting);
                }
                drop(reserved);
                let mut source = Process::start(command, &s, "spelling-apache", &launch)?;
                drop(launch);
                source.ready(address)?;
                let path = if alias { "/assets/" } else { "/" };
                for method in ["GET", "HEAD"] {
                    let response = request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("no HTTP response")?;
                    let expected = if resolved || access { "403" } else { "200" };
                    assert_eq!(
                        head.split_whitespace().nth(1),
                        Some(expected),
                        "alias={alias} resolved={resolved} access={access}"
                    );
                    let policy = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("x-policy"))
                        .map(|(_, value)| value.trim());
                    assert_eq!(policy, Some(if resolved { "real" } else { "logical" }));
                    if method == "HEAD" {
                        assert!(body.is_empty());
                    } else if expected == "200" {
                        assert_eq!(body, "owned index");
                    } else {
                        assert!(!body.contains("owned index"));
                    }
                }
            }
        }
    }
    Ok(())
}
