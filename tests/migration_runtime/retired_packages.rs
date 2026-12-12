use super::*;

pub(super) fn source(s: &common::Scratch, extra: &str) -> Result<String> {
    s.write("public/index.html", "site application")?;
    s.write("public/icons", "bare application file")?;
    s.write("public/icons-other.txt", "application neighbor")?;
    let mime = s.write("source/mime.types", "text/html html\ntext/plain txt\n")?;
    let root = s.path().join("public");
    let package = s.path().join("package");
    let base = static_source(SourceKind::Apache, &root, &mime, "");
    Ok(format!(
        "Alias /icons/ \"{}/\"\nAlias /phpMyAdmin {package:?}\nAlias /phpmyadmin {package:?}\n<Directory {package:?}>\nOptions Indexes MultiViews FollowSymLinks\nAllowOverride None\nRequire all granted\nAddDefaultCharset UTF-8\nDirectoryIndex index.html\n</Directory>\n{extra}\n{base}",
        package.display()
    ))
}

pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    let mut contract = deployment(r, s.path(), &[(scopes(r)[0], "http://public.test")]);
    contract.push_str(
        "[sites.retired_package_routes]\npolicy='zubio_retired_package_routes_v1'\naliases=[\n",
    );
    for row in r.rules.iter().filter(|r| {
        r.parent.is_none() && (r.id <= 3 && r.directive == "Alias" || r.directive == "ScriptAlias")
    }) {
        // These synthetic aliases all have the same exact directory destination.
        let path = match row.directive.as_str() {
            "ScriptAlias" => "/cgi-bin/",
            _ => match row.id {
                1 => "/icons/",
                2 => "/phpMyAdmin",
                _ => "/phpmyadmin",
            },
        };
        let target = if path == "/icons/" || path == "/cgi-bin/" {
            format!("{}/", s.path().join("package").display())
        } else {
            s.path().join("package").display().to_string()
        };
        contract.push_str(&format!(
            "{{rule={}, path={path:?}, target={target:?}}},\n",
            row.id
        ));
    }
    contract.push_str(&format!("]\n[sites.files]\nroot={:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_v1'\n",s.path().join("public")));
    contract
}

#[test]
fn package_retirement_is_explicit_source_bound_and_emits_only_bounded_denials() -> Result {
    let s = common::Scratch::new()?;
    let text = source(&s, "")?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let compiled = migration::compile(r.clone(), p.as_bytes());
    assert!(
        compiled.report.candidate_ready,
        "{:?}",
        (compiled.report.issues, compiled.report.native_diagnostics)
    );
    let config = compiled.candidate().ok_or("candidate")?;
    assert!(!config.contains(&s.path().join("package").display().to_string()));
    let v: serde_json::Value = crate::parse_candidate(config)?;
    assert_eq!(v["sites"][0]["routes"].as_array().ok_or("routes")?.len(), 4);
    for row in compiled
        .report
        .rules
        .iter()
        .filter(|row| r.rules[row.rule - 1].directive == "Alias")
    {
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert!(row.inactive_scopes.is_empty());
        assert_eq!(
            row.generated,
            [format!("sites[0].routes[{}].handler", row.rule)]
        );
    }
    let inactive: Vec<_> = compiled
        .report
        .rules
        .iter()
        .filter(|row| row.inactive_reason == Some("explicitly_retired_disjoint_package_directory"))
        .collect();
    assert_eq!(inactive.len(), 6);
    assert!(inactive.iter().all(|row| row.generated.is_empty()));
    assert_eq!(compiled.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for invalid in [
        p.replace("zubio_retired_package_routes_v1", "unknown"),
        p.replace("path=\"/icons/\"", "path=\"/other/\""),
        p.replace("rule=1,", "rule=9999,"),
        p.replace("rule=2,", "rule=1,"),
        p.replace("target=", "unknown_target="),
    ] {
        assert!(
            !migration::compile(r.clone(), invalid.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn package_retirement_preserves_application_overlaps_unknown_children_and_global_handlers() -> Result
{
    let s = common::Scratch::new()?;
    let original = source(&s, "")?;
    let package = s.path().join("package");
    for text in [
        original.replace(
            "DirectoryIndex index.html",
            "DirectoryIndex index.html\nHeader always set X-Unknown retained",
        ),
        original.replace(
            "DirectoryIndex index.html",
            "DirectoryIndex index.html\n<Files secret>\nRequire all denied\n</Files>",
        ),
        original.replace(
            "DirectoryIndex index.html",
            "DirectoryIndex index.html\nSetEnv UNKNOWN side-effect",
        ),
        original.clone() + "\nAddHandler cgi-script .cgi\n",
        original.replace(
            "ServerName public.test",
            &format!(
                "ServerName public.test\nAlias /icons/custom {:?}",
                s.path().join("other")
            ),
        ),
        original.replace(
            "ServerName public.test",
            "ServerName public.test\nRewriteEngine On\nRewriteRule ^ /changed [L]",
        ),
        original.replace(
            &format!("DocumentRoot {:?}", s.path().join("public")),
            &format!("DocumentRoot {package:?}"),
        ),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
        assert!(!c.report.candidate_ready, "{text}");
    }
    let r = inspect(&s, SourceKind::Apache, &original)?;
    let p = profile(&r, &s).replace(
        &format!("root={:?}", s.path().join("public")),
        &format!("root={package:?}"),
    );
    assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    Ok(())
}

#[test]
fn package_retirement_accepts_explicit_cgi_alias_but_never_retires_unrelated_policy() -> Result {
    let s = common::Scratch::new()?;
    let extra = format!(
        "ScriptAlias /cgi-bin/ \"{}/\"",
        s.path().join("package").display()
    );
    let text = source(&s, &extra)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let p = profile(&r, &s);
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert_eq!(
        crate::parse_candidate(c.candidate().ok_or("candidate")?)?["sites"][0]["routes"]
            .as_array()
            .ok_or("routes")?
            .len(),
        5
    );
    let c = migration::compile(r, p.replace("/cgi-bin/", "/changed/").as_bytes());
    assert!(!c.report.candidate_ready);
    Ok(())
}

#[test]
fn package_retirement_is_per_owner_and_never_waives_shared_other_owner_policy() -> Result {
    let s = common::Scratch::new()?;
    let first = source(&s, "")?;
    let root = s.path().join("second");
    s.write("second/index.html", "second application")?;
    let mime = s.path().join("source/mime.types");
    let second = static_source(SourceKind::Apache, &root, &mime, "");
    let (_, vhost) = second.split_once("<VirtualHost").ok_or("source vhost")?;
    let text = first
        + "<VirtualHost"
        + &vhost
            .replace("ServerName public.test", "ServerName second.test")
            .replace("ServerAlias alias.test\n", "");
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let scopes = scopes(&r);
    assert_eq!(scopes.len(), 2);
    let contract = profile(&r, &s)
        + &format!(
            "[[sites]]\nscope={}\nmode='native'\npublic_origin='http://second.test'\n[sites.files]\nroot={root:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_v1'\n",
            scopes[1]
        );
    let compiled = migration::compile(r.clone(), contract.as_bytes());
    assert!(
        compiled
            .report
            .sites
            .iter()
            .any(|site| site.scope == scopes[0] && site.candidate),
        "{:?}",
        compiled.report.issues
    );
    assert!(
        compiled
            .report
            .sites
            .iter()
            .any(|site| site.scope == scopes[1] && !site.candidate)
    );
    for row in compiled
        .report
        .rules
        .iter()
        .filter(|row| r.rules[row.rule - 1].directive == "Alias")
    {
        assert_eq!(row.mapped_scopes, [scopes[0]]);
        assert!(!row.inactive_scopes.contains(&scopes[1]));
    }
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|issue| issue.scope == Some(scopes[1]) && issue.code == "E_ALIAS_CONTRACT")
    );
    Ok(())
}
