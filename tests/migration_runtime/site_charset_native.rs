use super::*;
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_uniform_site_charset_preserves_static_types_and_payloads() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache executable/static modules and unprivileged private networking"]
fn real_apache_uniform_static_charsets_match_compiled_native_metadata() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for (global, local, effective) in [
        ("UTF-8", None, Some("UTF-8")),
        ("On", None, Some("iso-8859-1")),
        ("Off", None, None),
        ("UTF-8", Some("On"), Some("iso-8859-1")),
    ] {
        let s = common::Scratch::new()?;
        let root = s.path().join("public");
        s.write("public/page.html", "café")?;
        s.write("public/page.txt", "café")?;
        let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let local_directive =
            local.map_or_else(String::new, |v| format!("AddDefaultCharset {v}\n"));
        let text = (format!("AddDefaultCharset {global}\n")
            + &crate::static_source(SourceKind::Apache, &root, &mime, &local_directive).replace(
                "AddDefaultCharset Off",
                &format!("AddDefaultCharset {}", local.unwrap_or(global)),
            ))
            .replace("127.0.0.1:18080", &baseline.to_string());
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let p = crate::file_deployment(&source, s.path(), &root)
            .replace(
                "[sites.files]",
                "site_charset_policy='zubio_uniform_charset_v1'\n[sites.files]",
            )
            .replace("127.0.0.1:19090", &candidate.to_string());
        let c = migration::compile(source, p.as_bytes());
        assert!(c.report.compatible, "{:?}", c.report.issues);
        let config = s.write("native.toml", c.candidate().ok_or("candidate")?)?;
        let mut source_process = None;
        if with_apache {
            let command = source_command(SourceKind::Apache, &text, &s)?;
            drop(original);
            let mut process = Process::start(command, &s, "site-charset-apache", &launch)?;
            process.ready(baseline)?;
            source_process = Some(process);
        } else {
            drop(original);
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(command, &s, "site-charset-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
            for method in ["GET", "HEAD"] {
                for (path, kind) in [("/page.html", "text/html"), ("/page.txt", "text/plain")] {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                    let (head, body) = response.split_once("\r\n\r\n").ok_or("response body")?;
                    assert!(head.starts_with("HTTP/1.1 200 "));
                    let expected = effective.map_or_else(
                        || kind.to_owned(),
                        |label| format!("{kind}; charset={label}"),
                    );
                    let actual = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(key, _)| key.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.trim())
                        .ok_or("content-type")?;
                    assert_eq!(actual, expected);
                    assert_eq!(body, if method == "HEAD" { "" } else { "café" });
                }
            }
        }
        assert!(native.child.try_wait()?.is_none());
        if let Some(source) = &mut source_process {
            assert!(source.child.try_wait()?.is_none());
        }
    }
    Ok(())
}
