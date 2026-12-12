use super::*;
use crate::static_mime_tokens_migration::{TYPES, profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_literal_static_mime_tokens_preserve_unicode_case_and_literal_suffix_keys() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed Apache MIME/static modules and unprivileged private networking"]
fn real_apache_literal_static_mime_tokens_match_utf8_extensions_and_inert_dotted_keys() -> Result {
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
    let text = source(&s, TYPES)?.replace("127.0.0.1:18080", &baseline.to_string());
    for name in [
        "fax.g³",
        "fax.G³",
        "unicode.Ä",
        "unicode.ä",
        "compound.1905.1",
        "unknown.unmapped",
    ] {
        s.write(&format!("public/{name}"), "literal MIME body")?;
    }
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
        let cmd = source_command(SourceKind::Apache, &text, &s)?;
        drop(original);
        let mut p = Process::start(cmd, &s, "mime-tokens-apache", &launch)?;
        p.ready(baseline)?;
        apache = Some(p);
    } else {
        drop(original);
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "mime-tokens-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    let request = |address, method: &str, path: &str| -> Result<String> {
        request_from(
            address,
            "127.0.0.1".parse()?,
            format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
    };
    for method in ["GET", "HEAD"] {
        let mut unknown_type = None;
        if with_apache {
            unknown_type = field(
                &request(baseline, method, "/unknown.unmapped")?,
                "content-type",
            )
            .map(str::to_owned);
        }
        for (path, expected, known) in [
            ("/fax.g%C2%B3", "image/g3fax", true),
            ("/fax.G%C2%B3", "image/g3fax", true),
            ("/unicode.%C3%84", "image/x-unicode", true),
            ("/unicode.%C3%A4", "application/octet-stream", false),
            ("/compound.1905.1", "application/octet-stream", false),
        ] {
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                let response = request(address, method, path)?;
                assert!(response.starts_with("HTTP/1.1 200 "), "{path} {response}");
                if address == candidate || known {
                    assert_eq!(field(&response, "content-type"), Some(expected), "{path}");
                } else {
                    assert_eq!(
                        field(&response, "content-type"),
                        unknown_type.as_deref(),
                        "literal dotted/Unicode-case keys must have the same fallback as an unmapped suffix"
                    );
                }
                let body = response.split_once("\r\n\r\n").ok_or("response")?.1;
                assert_eq!(
                    body,
                    if method == "HEAD" {
                        ""
                    } else {
                        "literal MIME body"
                    }
                );
            }
        }
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
