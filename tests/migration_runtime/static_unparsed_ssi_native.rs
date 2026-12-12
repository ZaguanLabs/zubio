use super::*;
use crate::static_unparsed_ssi_migration::{FILTER, profile, source};
use zubio_migrate::{discovery::SourceKind, migration};
const BODY: &str = "raw <!--#echo var=\"HTTP_AUTHORIZATION\" --> SSI document";
#[test]
fn compiled_static_unparsed_ssi_keeps_raw_bytes_and_native_conditional_policy() -> Result {
    compare(false)
}
#[test]
#[ignore = "requires reviewed Apache include/setenvif modules and unprivileged private networking"]
fn real_apache_static_unparsed_ssi_records_validator_adoption_and_active_parser_control() -> Result
{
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
    let mut text = source(&s)?
        .replace("127.0.0.1:18080", &baseline.to_string())
        .replace("FileETag None", "FileETag MTime Size");
    s.write(
        "source/mime.types",
        "text/html html shtml\ntext/plain txt\n",
    )?;
    for name in ["raw.shtml", "raw.SHTML", "raw.shtml.txt", "raw.txt"] {
        s.write(&format!("public/{name}"), BODY)?;
    }
    let root = s.path().join("public");
    text.push_str(&format!("<VirtualHost {baseline}>\nServerName execution-control.test\nDocumentRoot {root:?}\n<Directory {root:?}>\nOptions Includes\nAllowOverride None\nRequire all granted\n</Directory>\n{FILTER}{}</VirtualHost>\n",crate::proxy_authorization_migration::captures()));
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
    let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
    let mut apache = None;
    if with_apache {
        let mut cmd = source_command(SourceKind::Apache, &text, &s)?;
        for (name, file) in [
            ("include_module", "mod_include.so"),
            ("setenvif_module", "mod_setenvif.so"),
        ] {
            cmd.arg("-C").arg(format!(
                "LoadModule {name} {:?}",
                required("ZUBIO_TEST_APACHE_MODULES")?.join(file)
            ));
        }
        drop(original);
        let mut p = Process::start(cmd, &s, "static-unparsed-apache", &launch)?;
        p.ready(baseline)?;
        apache = Some(p);
    } else {
        drop(original);
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
    cmd.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(cmd, &s, "static-unparsed-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for path in ["/raw.shtml", "/raw.SHTML", "/raw.shtml.txt", "/raw.txt"] {
        let filtered = path != "/raw.txt";
        for (method, headers, native_status) in [
            ("GET", "", 200),
            ("HEAD", "", 200),
            ("GET", "If-None-Match: *\r\n", 304),
            ("GET", "If-Match: \"wrong\"\r\n", 412),
            ("GET", "Range: bytes=0-6\r\n", 206),
        ] {
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nAuthorization: ssi-control-sentinel\r\n{headers}Connection: close\r\n\r\n").as_bytes())?;
                let expected =
                    if address == baseline && filtered && matches!(native_status, 304 | 412) {
                        200
                    } else {
                        native_status
                    };
                assert_eq!(
                    response.split_whitespace().nth(1),
                    Some(expected.to_string().as_str()),
                    "{path} {method} {headers} native={}",
                    address == candidate
                );
                if method == "GET" && matches!(expected, 200 | 206) {
                    assert_eq!(
                        response.split_once("\r\n\r\n").ok_or("head")?.1,
                        if expected == 206 { &BODY[..7] } else { BODY }
                    );
                }
                if expected == 200 {
                    assert_eq!(
                        field(&response, "etag").is_some(),
                        address == candidate || !filtered,
                        "{path}"
                    );
                    assert!(field(&response, "last-modified").is_some());
                }
                assert!(!response.contains("raw ssi-control-sentinel SSI document"));
            }
        }
    }
    if with_apache {
        // Keep this source-only execution control close-delimited, so SSI's
        // output buckets cannot insert HTTP chunk boundaries into the assertion.
        let response=request_from(baseline,"127.0.0.1".parse()?,b"GET /raw.shtml HTTP/1.0\r\nHost: execution-control.test\r\nAuthorization: ssi-control-sentinel\r\nConnection: close\r\n\r\n")?;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(
            response.contains("raw ssi-control-sentinel SSI document")
                && !response.contains("<!--#echo"),
            "{response}"
        );
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(p) = &mut apache {
        assert!(p.child.try_wait()?.is_none());
    }
    Ok(())
}
