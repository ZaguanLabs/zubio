use super::*;

#[test]
fn php_application_package_retirement_requires_the_full_app_contract_and_disjoint_script_urls()
-> Result {
    compare(false)?;
    compare(true)
}

fn compare(controller: bool) -> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    let package = s.path().join("package");
    let text = format!(
        "Alias /icons/ {target:?}\n<Directory {package:?}>\nOptions None\nAllowOverride None\nRequire all granted\n</Directory>\n{base}",
        target = format!("{}/", package.display())
    );
    let text = format!("<FilesMatch \"^\\.\">\nRequire all denied\n</FilesMatch>\n{text}");
    let text = if controller {
        super::root_controller::insert(&text)
    } else {
        text
    };
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let alias = r
        .rules
        .iter()
        .find(|r| r.directive == "Alias")
        .ok_or("alias")?
        .id;
    let retirement = format!(
        "[sites.retired_package_routes]\npolicy='zubio_retired_package_routes_v1'\naliases=[{{rule={alias},path='/icons/',target={:?}}}]\n[sites.files]",
        format!("{}/", package.display())
    );
    let p = profile(&r, &s).replace("[sites.files]", &retirement).replace("frontend_policy = 'zubio_strict_v1'", "frontend_policy = 'zubio_strict_v1'\nprotected_files_policy='zubio_protected_files_v1'");
    let p = if controller {
        super::root_controller::contract(&p)
    } else {
        p
    };
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let native: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"]
            .as_array()
            .ok_or("routes")?
            .len(),
        2
    );
    assert_eq!(
        native["sites"][0]["routes"][0]["handler"]["kind"].as_str(),
        Some("fastcgi")
    );
    assert_eq!(
        native["sites"][0]["routes"][1]["handler"]["kind"].as_str(),
        Some("deny")
    );
    assert!(
        !c.candidate()
            .ok_or("candidate")?
            .contains(package.to_str().ok_or("package path")?)
    );
    assert!(
        !migration::compile(
            r.clone(),
            p.replace("protected_files_policy='zubio_protected_files_v1'\n", "")
                .as_bytes()
        )
        .report
        .candidate_ready
    );
    let script = s.write("public/icons/entry.php", "<?php echo 'NOT MAPPED';")?;
    let overlap = p
        + &format!(
            "\n[[sites.php.entries]]\npath='/icons/entry.php'\nsource_script={script:?}\nscript={script:?}\nauthorization=false\nresponse_buffering={{memory_bytes=1024,max_bytes=1048576,timeout_seconds=3}}\n"
        );
    assert!(
        !migration::compile(r.clone(), overlap.as_bytes())
            .report
            .candidate_ready
    );
    let text = text.replacen(
        "Require all granted\n</Directory>",
        "Require all granted\nUnknownPackageChild On\n</Directory>",
        1,
    );
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s).replace("[sites.files]", &retirement);
    assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    Ok(())
}
