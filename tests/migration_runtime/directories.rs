use super::*;
use std::collections::BTreeSet;

#[test]
fn directory_tree_mixed_proxy_and_static_inactivity_has_precise_per_scope_reasons() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = "ProxyRequests Off\nProxyPreserveHost Off\n".to_owned()
        + &source_tree(&root, &mime, true)
        + "<VirtualHost 127.0.0.1:18080>\nServerName proxy.test\nProxyPass / http://127.0.0.1:5880/ disablereuse=on\n</VirtualHost>\n";
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let sites = scopes(&source);
    let contract = profile(&source, &s, &root)
        + &format!(
            "[[sites]]\nscope={}\nmode='native'\npublic_origin='http://proxy.test'\n",
            sites[1]
        );
    let compiled = migration::compile(source, contract.as_bytes());
    let mixed = compiled
        .report
        .rules
        .iter()
        .filter(|r| {
            r.inactive_reasons.len() == 2
                && r.inactive_reasons.values().collect::<BTreeSet<_>>().len() == 2
        })
        .collect::<Vec<_>>();
    assert!(!mixed.is_empty());
    for r in mixed {
        assert!(r.inactive_reason.is_none());
        assert_eq!(
            r.inactive_reasons[&sites[0]],
            "qualified_apache_static_tree_excludes_disjoint_directory"
        );
        assert_eq!(
            r.inactive_reasons[&sites[1]],
            "qualified_apache_root_proxy_bypasses_filesystem_walk"
        );
    }
    let json = serde_json::to_value(&compiled.report)?;
    assert!(
        json["rules"]
            .as_array()
            .ok_or("rules missing")?
            .iter()
            .any(|r| r.get("inactive_reasons").is_some())
    );
    Ok(())
}

#[test]
fn directory_tree_supports_global_root_policy_and_explicit_contract_validation() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/global.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = source_tree(&root, &mime, false);
    let marker = format!("<Directory {root:?}>\nAllowOverride None");
    let begin = text.find(&marker).ok_or("local directory missing")?;
    let end = begin
        + text[begin..]
            .find("</Directory>")
            .ok_or("local end missing")?
        + "</Directory>".len();
    let text = format!("{}{}", &text[..begin], &text[end..]).replace(
        "Require all denied\nAllowOverride All\nDirectoryIndex global.html",
        "Require all granted\nAllowOverride None\nDirectoryIndex global.html",
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let good = profile(&source, &s, &root);
    let compiled = migration::compile(source.clone(), good.as_bytes());
    assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
    for invalid in ["unsupported", "", "ZUBIO_DIRECTORY_TREE_V1"] {
        let compiled = migration::compile(
            source.clone(),
            good.replace("zubio_directory_tree_v1", invalid).as_bytes(),
        );
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|i| i.code == "E_DIRECTORY_CONTRACT")
        );
    }
    Ok(())
}

#[test]
fn directory_tree_basic_authentication_keeps_one_approved_origin_and_rejects_url_merging() -> Result
{
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let private = common::Scratch::new()?;
    let users = private.write(
        "users",
        &format!(
            "fixture:{}\n",
            bcrypt::hash("owned-fixture-password", 4).map_err(|_| "fixture bcrypt hash failed")?
        ),
    )?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600))?;
    let (cert, key) = {
        let launch = common::process_lock();
        tls_material(&s, &launch)?
    };
    let text=source_tree(&root,&mime,true).replace("ServerAlias alias.test\n","")
        .replace("AuthMerging Off\nRequire all granted",&format!("AuthMerging Off\nAuthType Basic\nAuthName \"Owned fixture\"\nAuthUserFile {users:?}\nRequire valid-user"))
        .replace("</VirtualHost>",&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n</VirtualHost>"));
    for extra in [
        "",
        "<Location />\nAuthMerging Off\nRequire all granted\n</Location>\n",
    ] {
        let source = inspect(
            &s,
            SourceKind::Apache,
            &text.replace("</VirtualHost>", &format!("{extra}</VirtualHost>")),
        )?;
        let contract = profile(&source, &s, &root)
            .replace("http://public.test", "https://public.test")
            + &format!(
                "[sites.files.basic_auth]\nparameter_policy='zubio_basic_auth_bcrypt_v1'\nsource_user_file={users:?}\nuser_file={users:?}\n"
            );
        let compiled = migration::compile(source, contract.as_bytes());
        if extra.is_empty() {
            assert!(
                compiled.report.compatible,
                "{:?} {:?}",
                compiled.report.issues, compiled.report.native_diagnostics
            );
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
            assert_eq!(
                native["sites"][0]["basic_auth"]["user_file"].as_str(),
                users.to_str()
            );
        } else {
            assert!(compiled.candidate().is_none());
            assert!(
                compiled
                    .report
                    .issues
                    .iter()
                    .any(|i| i.code == "E_AUTH_CONTRACT")
            );
        }
    }
    Ok(())
}

pub(super) fn source_tree(root: &Path, mime: &Path, leaf: bool) -> String {
    let parent = root.parent().unwrap_or(Path::new("/"));
    let extra = format!(
        "<Directory {parent:?}>\nRequire all granted\nDirectoryIndex parent.html\nAddType application/x-parent sample\nHeader always set X-Layer parent\n</Directory>\n<Directory {:?}>\nOptions None\nAllowOverride All\nRequire all denied\nHeader always set X-Disjoint no\n</Directory>\n",
        root.with_file_name("public-other")
    );
    let mut text = static_source(SourceKind::Apache, root, mime, "")
        .replace("<VirtualHost", &format!("{extra}<VirtualHost"));
    text = text.replace(
        "DirectoryIndex missing.html index.html",
        if leaf { "DirectoryIndex leaf.html" } else { "" },
    );
    if leaf {
        text=text.replace("Header always set X-Static-Policy active","Header always set X-Static-Policy active\nHeader always set X-Layer leaf\nAddType application/x-leaf sample");
    }
    // Global settings apply before vhost settings even when declared later.
    text + &format!(
        "<Directory {root:?}>\nRequire all denied\nAllowOverride All\nDirectoryIndex global.html\nAddType application/x-global sample\n</Directory>\n"
    )
}

pub(super) fn profile(source: &Report, s: &common::Scratch, root: &Path) -> String {
    file_deployment(source, s.path(), root) + "directory_policy='zubio_directory_tree_v1'\n"
}

pub(super) fn ancestor_source(root: &Path, mime: &Path, late: bool, leaf: bool) -> String {
    let parent = root.parent().unwrap_or(Path::new("/"));
    let baseline = format!(
        "Listen 127.0.0.1:18080\nTypesConfig {mime:?}\nUseCanonicalName On\nUseCanonicalPhysicalPort Off\n<Directory />\nOptions None\nAllowOverride None\nAllowOverrideList None\nRequire all denied\n</Directory>\n<Directory {parent:?}>\nRequire all granted\nHeader always set X-Ancestor global\n</Directory>\n"
    );
    let global = format!(
        "<Directory {root:?}>\nRequire all granted\nDirectoryIndex global.html\nAddType application/x-global sample\nHeader always set X-Layer global\n</Directory>\n"
    );
    let local = if leaf {
        format!(
            "<Directory {root:?}>\nRequire all granted\nDirectoryIndex leaf.html\nAddType application/x-leaf sample\nHeader always set X-Layer leaf\n</Directory>\n"
        )
    } else {
        String::new()
    };
    let vhost = format!(
        "<VirtualHost 127.0.0.1:18080>\nServerName public.test\nDocumentRoot {root:?}\n<Directory {parent:?}>\nRequire all denied\nDirectoryIndex parent.html\nAddType application/x-parent sample\nHeader always set X-Layer parent\nHeader always set X-Ancestor first\n</Directory>\n<Directory {parent:?}>\nHeader always set X-Ancestor local\n</Directory>\n{local}</VirtualHost>\n"
    );
    if late {
        baseline + &vhost + &global
    } else {
        baseline + &global + &vhost
    }
}

#[test]
fn virtual_host_ancestors_merge_by_path_depth_then_scope_and_declaration_order() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "leaf")?;
    s.write("public/global.html", "global")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    for late in [false, true] {
        for leaf in [false, true] {
            let text = ancestor_source(&root, &mime, late, leaf);
            let source = inspect(&s, SourceKind::Apache, &text)?;
            let compiled =
                migration::compile(source.clone(), profile(&source, &s, &root).as_bytes());
            assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
            let native: serde_json::Value =
                crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
            let route = &native["sites"][0]["routes"][0];
            let selected = if leaf { "leaf" } else { "global" };
            assert_eq!(
                route["handler"]["index"][0].as_str(),
                Some(format!("{selected}.html").as_str())
            );
            assert_eq!(
                route["handler"]["mime_types"]["sample"].as_str(),
                Some(format!("application/x-{selected}").as_str())
            );
            let headers = route["response_headers"].as_array().ok_or("no headers")?;
            assert!(
                headers
                    .iter()
                    .any(|h| h["name"].as_str() == Some("x-ancestor")
                        && h["value"].as_str() == Some("local"))
            );
            let parent = root.parent().ok_or("no parent")?;
            let marker = format!("<Directory {parent:?}>");
            let lines = text
                .lines()
                .enumerate()
                .filter(|(_, line)| *line == marker)
                .map(|(index, _)| index + 1)
                .collect::<BTreeSet<_>>();
            let parent_ids = source
                .rules
                .iter()
                .filter(|r| {
                    r.directive.eq_ignore_ascii_case("directory")
                        && lines.contains(&r.location.line)
                })
                .map(|r| r.id)
                .collect::<Vec<_>>();
            assert_eq!(parent_ids.len(), 3);
            assert!(
                compiled
                    .report
                    .rules
                    .iter()
                    .filter(|r| parent_ids.contains(&r.rule))
                    .all(|r| r.inactive_scopes.is_empty() && !r.generated.is_empty())
            );
        }
    }
    Ok(())
}

#[test]
fn virtual_host_ancestors_cannot_hide_enabled_overrides_options_or_auth_merging() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/global.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = ancestor_source(&root, &mime, true, false);
    for policy in [
        "AllowOverride AuthConfig",
        "AllowOverrideList Require",
        "Options Indexes",
        "AuthMerging And",
        "AuthMerging Or",
        "UnknownAncestorPolicy value",
    ] {
        let text = original.replace(
            "Require all denied\nDirectoryIndex parent.html",
            &format!("{policy}\nRequire all denied\nDirectoryIndex parent.html"),
        );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            migration::compile(source.clone(), profile(&source, &s, &root).as_bytes())
                .candidate()
                .is_none(),
            "{policy}"
        );
    }
    Ok(())
}

#[test]
fn literal_directory_tree_preserves_inheritance_scope_order_and_inactive_provenance() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "leaf")?;
    s.write("public/global.html", "global")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    for leaf in [false, true] {
        let source = inspect(&s, SourceKind::Apache, &source_tree(&root, &mime, leaf))?;
        let default = migration::compile(
            source.clone(),
            file_deployment(&source, s.path(), &root).as_bytes(),
        );
        assert!(default.candidate().is_none());
        let compiled = migration::compile(source.clone(), profile(&source, &s, &root).as_bytes());
        assert!(
            compiled.report.compatible,
            "{:?} {:?}",
            compiled.report.issues, compiled.report.native_diagnostics
        );
        let native: serde_json::Value =
            crate::parse_candidate(compiled.candidate().ok_or("missing candidate")?)?;
        let handler = &native["sites"][0]["routes"][0]["handler"];
        assert_eq!(
            handler["index"][0].as_str(),
            Some(if leaf { "leaf.html" } else { "global.html" })
        );
        assert_eq!(
            handler["mime_types"]["sample"].as_str(),
            Some(if leaf {
                "application/x-leaf"
            } else {
                "application/x-global"
            })
        );
        let inactive = compiled
            .report
            .rules
            .iter()
            .filter(|r| {
                r.inactive_reason
                    == Some("qualified_apache_static_tree_excludes_disjoint_directory")
            })
            .collect::<Vec<_>>();
        assert_eq!(inactive.len(), 5);
        assert!(
            inactive
                .iter()
                .all(|r| r.generated.is_empty() && r.inactive_scopes == [scopes(&source)[0]])
        );
    }
    Ok(())
}

#[test]
fn directory_tree_keeps_namespace_descendant_conditional_and_unknown_policy_blocked() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let base = source_tree(&root, &mime, true);
    let parent = root.parent().ok_or("parent missing")?;
    let cases=[
        (base.replace("<VirtualHost",&format!("Alias /outside {:?}\n<VirtualHost",root.with_file_name("public-other"))),"E_ALIAS_CONTRACT"),
        (base.replace("<VirtualHost",&format!("<Directory {:?}>\nRequire all denied\n</Directory>\n<VirtualHost",root.join("private"))),"E_DIRECTORY_TREE"),
        (base.replace(&format!("<Directory {parent:?}>"),&format!("<Directory {parent:?}>\nAllowOverride AuthConfig")),"E_STATIC_OVERRIDES"),
        (base.replace("Header always set X-Disjoint no","Header always set X-Disjoint no\nUnknownPrivateModulePolicy hidden"),"E_UNMAPPED_RULE"),
        (base.replace("Header always set X-Disjoint no","Options Indexes\nHeader always set X-Disjoint no"),"E_UNMAPPED_RULE"),
        (base.replace("<VirtualHost","<IfDefine UNKNOWN>\n<Directory /conditional>\nRequire all denied\n</Directory>\n</IfDefine>\n<VirtualHost"),"E_DIRECTORY_TREE"),
        (base.replace(&format!("<Directory {parent:?}>"),&format!("<Directory {parent:?}>\nAuthMerging And")),"E_STATIC_AUTH"),
    ];
    for (text, code) in cases {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let compiled = migration::compile(source.clone(), profile(&source, &s, &root).as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled.report.issues.iter().any(|i| i.code == code),
            "{code}: {:?}",
            compiled.report.issues
        );
        if code == "E_ALIAS_CONTRACT" {
            assert!(
                compiled
                    .report
                    .sites
                    .iter()
                    .all(|s| s.inactive_rule_ids.is_empty())
            );
        }
    }
    Ok(())
}

#[test]
fn directory_tree_combines_same_path_overrides_before_access_snapshot_admission() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = source_tree(&root, &mime, true).replace(
        &format!("<Directory {root:?}>\nAllowOverride None\nAllowOverrideList None"),
        &format!("<Directory {root:?}>\nAllowOverrideList None"),
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let source = crate::access_files_migration::snapshots(
        &s,
        source,
        &root,
        true,
        &[("", "Require ip 127.0.0.1\n")],
    )?;
    let no_capture_policy =
        migration::compile(source.clone(), profile(&source, &s, &root).as_bytes());
    assert!(no_capture_policy.candidate().is_none());
    let compiled = migration::compile(
        source.clone(),
        (profile(&source, &s, &root) + "access_policy='zubio_access_restrictive_v1'\n").as_bytes(),
    );
    assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["routes"][0]["access"]["allow"][0].as_str(),
        Some("127.0.0.1/32")
    );
    assert_eq!(compiled.report.access_rules.len(), 1);
    Ok(())
}

#[test]
fn directory_tree_inactivity_is_per_selection_and_cannot_drop_an_unselected_site_policy() -> Result
{
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    s.write("public/leaf.html", "fixture")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = source_tree(&root, &mime, true)
        + &format!(
            "<VirtualHost 127.0.0.1:18080>\nServerName other.test\nDocumentRoot {:?}\n</VirtualHost>\n",
            root.with_file_name("public-other")
        );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let sites = scopes(&source);
    let compiled = migration::compile(source.clone(), profile(&source, &s, &root).as_bytes());
    assert!(
        compiled.candidate().is_some(),
        "{:?}",
        compiled.report.issues
    );
    assert!(!compiled.report.compatible);
    assert!(
        compiled
            .report
            .rules
            .iter()
            .filter(|r| r.inactive_reason
                == Some("qualified_apache_static_tree_excludes_disjoint_directory"))
            .all(|r| r.inactive_scopes == [sites[0]] && r.affected_scopes.contains(&sites[1]))
    );
    assert!(
        !compiled.report.sites[1].selected && compiled.report.sites[1].inactive_rule_ids.is_empty()
    );
    Ok(())
}
