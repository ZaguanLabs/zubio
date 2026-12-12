use super::*;
use zubio_migrate::{discovery, migration};

#[test]
fn converted_host_redirects_keep_fallback_and_proxy_admission_separate() -> Result {
    let conditional = r#"RewriteEngine On
RewriteCond %{HTTP_HOST} ^alias\.test(?::80)?$ [NC]
RewriteCond %{THE_REQUEST} "\s(/[^\s?]*)"
RewriteRule ^ https://destination.test%1 [R=301,L,NE]"#;
    for proxy in [false, true] {
        let scratch = common::Scratch::new()?;
        let backend = Backend::start(&scratch, false)?;
        let launch = common::process_lock();
        let reserved = common::reserve_listener("127.0.0.1:0", &launch)?;
        let address = reserved.local_addr()?;
        let mut text = apache(&format!("ServerAlias alias.test\n{conditional}"));
        if proxy {
            text = text.replace("http://127.0.0.1:5880/", &backend.apache);
            text = text.replace(
                "ProxyPass / ",
                &format!(
                    "ProxyPass /api/ {}api/ disablereuse=on\nProxyPass / ",
                    backend.apache
                ),
            );
        } else {
            text = text.replace("ProxyPass / http://127.0.0.1:5880/ disablereuse=on\n", "");
            text=text.replace("</VirtualHost>","RewriteCond %{THE_REQUEST} \"\\s(/[^\\s?]*)\"\nRewriteRule ^ https://public.test%1 [R=308,L,NE]\n</VirtualHost>");
        }
        let report = inspect(&scratch, discovery::SourceKind::Apache, &text)?;
        let mut profile = deployment(
            &report,
            scratch.path(),
            &[(scopes(&report)[0], "http://public.test")],
        )
        .replace("127.0.0.1:19090", &address.to_string())
        .replace(
            "runtime_directory",
            &format!(
                "frontend_workers={}\nruntime_directory",
                common::frontend_workers()?
            ),
        ) + "redirect_policy='zubio_redirect_v1'\nredirect_rewrite_policy='zubio_host_redirect_v1'\n";
        if proxy {
            profile += "proxy_policy='zubio_proxy_paths_v1'\n";
        }
        let compiled = migration::compile(report, profile.as_bytes());
        assert!(compiled.report.compatible, "{compiled:?}");
        let config = scratch.write(
            "native.toml",
            compiled.candidate().ok_or("candidate missing")?,
        )?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_zubio"));
        command.args(["run", "--config"]).arg(&config);
        drop(reserved);
        let mut process = Process::start(command, &scratch, "native-host-redirect", &launch)?;
        drop(launch);
        process.ready(address)?;
        for path in ["/asset?x=1", "/api/item?x=1"] {
            let response = request_from(
                address,
                "127.0.0.1".parse()?,
                format!("GET {path} HTTP/1.1\r\nHost: alias.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            assert!(response.starts_with("HTTP/1.1 301 "), "{response}");
            assert!(
                response.contains(&format!("https://destination.test{path}")),
                "{response}"
            );
        }
        assert_eq!(backend.accepted.load(Ordering::SeqCst), 0);
        let response=request_from(address,"127.0.0.1".parse()?,b"GET /api/item?x=1 HTTP/1.1\r\nHost: public.test\r\nX-Forwarded-Host: alias.test\r\nConnection: close\r\n\r\n")?;
        assert!(
            response.starts_with(if proxy {
                "HTTP/1.1 200 "
            } else {
                "HTTP/1.1 308 "
            }),
            "{response}"
        );
        assert_eq!(backend.accepted.load(Ordering::SeqCst), usize::from(proxy));
        assert_eq!(
            zubioctl::control(&config, false)?["frontend_workers"],
            common::frontend_workers()?
        );
    }
    Ok(())
}
