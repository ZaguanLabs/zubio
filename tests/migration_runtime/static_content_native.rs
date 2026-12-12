use super::*;
use crate::static_content_migration::{DECORATION, profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_static_content_uses_binary_nosniff_and_never_renders_package_decoration() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed Apache mime_magic/userdir/autoindex modules; unprivileged private networking"]
fn real_apache_static_content_records_explicit_binary_fallback_and_disabled_listing_equivalence()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim())
}
fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let magic = s.write("source/magic", "0 string GIF89a image/gif\n")?;
    // Apache's magic reader requires a complete 64-byte value window even
    // when this particular rule compares only the six-byte GIF signature.
    let body = concat!(
        "GIF89a binary content sentinel ",
        "padding padding padding padding padding padding padding padding "
    );
    for name in [
        "public/unknown.unmapped",
        "public/known.txt",
        "public/icons/app.txt",
        "public/listing/asset.txt",
    ] {
        s.write(name, body)?;
    }
    s.write("public/listing/header.html", "must-not-render-header")?;
    s.write("public/listing/footer.html", "must-not-render-footer")?;
    let text = source(
        &s,
        &format!("{DECORATION}UserDir disabled\nMIMEMagicFile {magic:?}"),
    )?
    .replace("127.0.0.1:18080", &baseline.to_string());
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let compiled = migration::compile(
        r.clone(),
        profile(&r, &s)
            .replace("127.0.0.1:19090", &candidate.to_string())
            .as_bytes(),
    );
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        compiled.report.issues
    );
    let candidate_text = compiled.candidate().ok_or("candidate")?;
    assert!(!candidate_text.contains(magic.to_str().ok_or("magic path")?));
    let config = s.write("native.toml", candidate_text)?;
    let mut apache = None;
    if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        for (name, file) in [
            ("mime_magic_module", "mod_mime_magic.so"),
            ("userdir_module", "mod_userdir.so"),
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {name} {:?}",
                required("ZUBIO_TEST_APACHE_MODULES")?.join(file)
            ));
        }
        drop(original);
        let mut p = Process::start(cmd, &s, "static-content-apache", &launch)?;
        p.ready(baseline)?;
        apache = Some(p);
    } else {
        drop(original);
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "static-content-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for method in ["GET", "HEAD"] {
        for (path, status) in [
            ("/unknown.unmapped", 200),
            ("/known.txt", 200),
            ("/icons/app.txt", 200),
            ("/listing/", 403),
            ("/~root/probe", 404),
        ] {
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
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
                    "{method} {path}"
                );
                if status == 200 {
                    assert_eq!(
                        field(&response, "content-type"),
                        Some(if path == "/unknown.unmapped" {
                            if address == candidate {
                                "application/octet-stream"
                            } else {
                                "image/gif"
                            }
                        } else {
                            "text/plain"
                        })
                    );
                    if address == candidate {
                        assert_eq!(field(&response, "x-content-type-options"), Some("nosniff"));
                    }
                    assert_eq!(
                        response.split_once("\r\n\r\n").ok_or("head")?.1,
                        if method == "HEAD" { "" } else { body }
                    );
                }
                assert!(!response.contains("must-not-render-"));
            }
        }
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
