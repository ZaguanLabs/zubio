use super::*;
use crate::static_protected_directories_migration::{profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_static_protected_directories_deny_vcs_before_file_reads_and_preserve_public_content()
-> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache static modules and unprivileged private networking"]
fn real_apache_static_protected_directories_match_vcs_denials_and_record_stricter_dot_guards()
-> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    let s = common::Scratch::new()?;
    let launch = common::process_lock();
    let original = common::reserve_listener("127.0.0.1:0", &launch)?;
    let baseline = original.local_addr()?;
    let target = common::reserve_listener("127.0.0.1:0", &launch)?;
    let candidate = target.local_addr()?;
    let text = source(&s, false)?.replace("127.0.0.1:18080", &baseline.to_string());
    for path in [
        ".git/config",
        "nested/.svn/entries",
        ".hg/store",
        ".Git/index.html",
        ".github/index.html",
    ] {
        s.write(&format!("public/{path}"), "private VCS-like fixture")?;
    }
    s.write("public/git-note.txt", "ordinary application file")?;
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
        let command = source_command(SourceKind::Apache, &text, &s)?;
        drop(original);
        let mut process = Process::start(command, &s, "protected-directory-apache", &launch)?;
        process.ready(baseline)?;
        apache = Some(process);
    } else {
        drop(original);
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
    command.args(["run", "--config"]).arg(config);
    drop(target);
    let mut native = Process::start(command, &s, "protected-directory-native", &launch)?;
    drop(launch);
    native.ready(candidate)?;
    for method in ["GET", "HEAD"] {
        for (path, expected, source_expected) in [
            ("/.git/config", 403, 403),
            ("/nested/.svn/entries", 403, 403),
            ("/.hg/store", 403, 403),
            ("/.Git/", 403, 200),
            ("/.github/", 403, 200),
            ("/git-note.txt", 200, 200),
        ] {
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n"
            );
            for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                let response = request_from(address, "127.0.0.1".parse()?, request.as_bytes())?;
                let status = if address == candidate {
                    expected
                } else {
                    source_expected
                };
                assert_eq!(
                    response.split_whitespace().nth(1),
                    Some(status.to_string().as_str()),
                    "{path} {response}"
                );
                if address == candidate && expected == 403 {
                    assert!(
                        response
                            .split_once("\r\n\r\n")
                            .ok_or("response")?
                            .1
                            .is_empty()
                    );
                }
            }
        }
    }
    assert!(native.child.try_wait()?.is_none());
    if let Some(source) = &mut apache {
        assert!(source.child.try_wait()?.is_none());
    }
    Ok(())
}
