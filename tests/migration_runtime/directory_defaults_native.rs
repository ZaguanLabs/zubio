use super::*;
use crate::directory_defaults_migration::{profile, source};
use zubio_migrate::{discovery::SourceKind, migration};

#[test]
fn compiled_nofollow_defaults_serve_files_and_deny_symlinks_and_unindexed_directories() -> Result {
    compare(false)
}

#[test]
#[ignore = "requires reviewed Apache static modules and unprivileged private networking"]
fn real_apache_nofollow_defaults_match_static_files_and_record_stricter_link_denial() -> Result {
    assert!(!rustix::process::geteuid().is_root());
    compare(true)
}

fn compare(with_apache: bool) -> Result {
    for options in [
        "",
        "Options None +FollowSymLinks\n",
        "Options All -Indexes -Includes -ExecCGI\n",
    ] {
        let s = common::Scratch::new()?;
        let launch = common::process_lock();
        let original = common::reserve_listener("127.0.0.1:0", &launch)?;
        let baseline = original.local_addr()?;
        let target = common::reserve_listener("127.0.0.1:0", &launch)?;
        let candidate = target.local_addr()?;
        let root = s.path().join("public");
        let text = source(&s)?
            .replace("127.0.0.1:18080", &baseline.to_string())
            .replace(
                &format!("<Directory {root:?}>\n"),
                &format!("<Directory {root:?}>\n{options}"),
            );
        let outside = s.write("outside.txt", "outside-root source sentinel")?;
        std::os::unix::fs::symlink(outside, root.join("link.txt"))?;
        fs::create_dir(root.join("empty"))?;
        let captured = inspect(&s, SourceKind::Apache, &text)?;
        let contract = profile(&captured, &s).replace("127.0.0.1:19090", &candidate.to_string());
        let compiled = migration::compile(captured, contract.as_bytes());
        assert!(
            compiled.report.candidate_ready,
            "{options} {:?}",
            compiled.report.issues
        );
        let config = s.write("native.toml", compiled.candidate().ok_or("candidate")?)?;
        let mut apache = None;
        if with_apache {
            let cmd = source_command(SourceKind::Apache, &text, &s)?;
            drop(original);
            let mut p = Process::start(cmd, &s, "directory-defaults-apache", &launch)?;
            p.ready(baseline)?;
            apache = Some(p);
        } else {
            drop(original);
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zubio"));
        cmd.args(["run", "--config"]).arg(config);
        drop(target);
        let mut native = Process::start(cmd, &s, "directory-defaults-native", &launch)?;
        drop(launch);
        native.ready(candidate)?;
        for method in ["GET", "HEAD"] {
            for (path, status, body) in [
                ("/", 200, "ordinary static index"),
                ("/plain.txt", 200, "ordinary static asset"),
                ("/empty/", 403, ""),
                ("/link.txt", 403, ""),
            ] {
                for address in std::iter::once(candidate).chain(with_apache.then_some(baseline)) {
                    let response=request_from(address,"127.0.0.1".parse()?,format!("{method} {path} HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n").as_bytes())?;
                    let expected = if address == baseline && path == "/link.txt" {
                        200
                    } else {
                        status
                    };
                    assert_eq!(
                        response.split_whitespace().nth(1),
                        Some(expected.to_string().as_str()),
                        "{options} {method} {path} {response}"
                    );
                    let payload = response.split_once("\r\n\r\n").ok_or("response")?.1;
                    if method == "HEAD" || address == candidate && status == 403 {
                        assert!(payload.is_empty());
                    } else if status == 200 {
                        assert_eq!(payload, body);
                    } else if path == "/link.txt" {
                        assert_eq!(payload, "outside-root source sentinel");
                    }
                    if address == candidate {
                        assert!(!response.contains("outside-root source sentinel"));
                    }
                }
            }
        }
        assert!(native.child.try_wait()?.is_none());
        if let Some(p) = &mut apache {
            assert!(p.child.try_wait()?.is_none());
        }
    }
    Ok(())
}
