use super::*;

#[test]
fn explicit_negative_alias_observations_override_trailing_separator_inference() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let captured = inspect(
        &s,
        SourceKind::Apache,
        &apache_source(&root, &shared, &mime),
    )?;
    assert!(
        migration::compile(
            captured.clone(),
            profile(&captured, &s, &root, &shared).as_bytes()
        )
        .candidate()
        .is_some()
    );
    for kind in ["file", "unqualified"] {
        let observed = with_alias_types(&s, captured.clone(), kind)?;
        let contract = profile(&observed, &s, &root, &shared);
        let compiled = migration::compile(observed, contract.as_bytes());
        assert!(compiled.candidate().is_none());
        assert!(
            compiled
                .report
                .issues
                .iter()
                .any(|issue| issue.code == "E_ALIAS_SOURCE")
        );
    }
    Ok(())
}

#[test]
fn partial_alias_type_evidence_cannot_qualify_an_unobserved_directory_alias() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    let other = s.path().join("other");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "shared")?;
    s.write("other/index.html", "other")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let source = apache_source(&root, &shared, &mime).replace(
        &format!("Alias /assets/ \"{}/\"", shared.display()),
        &format!("Alias /assets {shared:?}"),
    ) + &format!(
        "Alias /other {other:?}\n<Directory {other:?}>\nRequire all granted\n</Directory>\n"
    );
    let captured = inspect(&s, SourceKind::Apache, &source)?;
    let id = captured
        .rules
        .iter()
        .find(|rule| rule.directive == "Alias")
        .ok_or("no alias")?
        .id;
    let facts = serde_json::json!({"schema_version":1,"source_sha256":captured.source_sha256,"observation_sha256":"f".repeat(64),"targets":[{"rule":id,"kind":"directory"}]});
    let path = s.write("partial-types.json", &serde_json::to_string(&facts)?)?;
    let observed = discovery::inspect_with_alias_target_file(captured, &path, Budgets::default())?;
    let contract = profile(&observed, &s, &root, &shared)
        .replace("path='/assets/'", "path='/assets'")
        + &format!("[[sites.files.aliases]]\npath='/other'\nroot={other:?}\n");
    let compiled = migration::compile(observed, contract.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|issue| issue.code == "E_ALIAS_SOURCE")
    );
    Ok(())
}

pub(super) fn with_alias_types(s: &common::Scratch, report: Report, kind: &str) -> Result<Report> {
    let targets = report
        .rules
        .iter()
        .filter(|rule| rule.directive.eq_ignore_ascii_case("alias"))
        .map(|rule| serde_json::json!({"rule":rule.id,"kind":kind}))
        .collect::<Vec<_>>();
    let data = serde_json::json!({"schema_version":1,"source_sha256":report.source_sha256,"observation_sha256":"f".repeat(64),"targets":targets});
    let path = s.write("alias-types.json", &serde_json::to_string(&data)?)?;
    Ok(discovery::inspect_with_alias_target_file(
        report,
        &path,
        Budgets::default(),
    )?)
}

pub(super) fn apache_source(root: &Path, shared: &Path, mime: &Path) -> String {
    format!(
        "Listen 127.0.0.1:18080\nTypesConfig {mime:?}\nUseCanonicalName On\nUseCanonicalPhysicalPort Off\n<Directory />\nOptions None\nAllowOverride None\nAllowOverrideList None\nRequire all denied\n</Directory>\nAlias /assets/ \"{}/\"\n<VirtualHost 127.0.0.1:18080>\nServerName public.test\nDocumentRoot {root:?}\n<Directory {root:?}>\nRequire all granted\nDirectoryIndex main.html\nAddType application/x-main sample\nHeader always set X-Source main\n</Directory>\n<Directory {shared:?}>\nRequire all granted\nDirectoryIndex shared.html\nAddType application/x-alias sample\nHeader always set X-Source alias\n</Directory>\n</VirtualHost>\n",
        shared.display()
    )
}

pub(super) fn profile(source: &Report, s: &common::Scratch, root: &Path, shared: &Path) -> String {
    format!(
        "schema_version=1\nsource_sha256='{}'\nfrontend_policy='zubio_strict_v1'\nruntime_directory={:?}\nfrontend_workers=4\nlistener='127.0.0.1:19090'\n[[sites]]\nscope={}\nmode='native'\npublic_origin='http://public.test'\n[sites.files]\nroot={root:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_v1'\nalias_policy='zubio_alias_directories_v1'\n[[sites.files.aliases]]\npath='/assets/'\nroot={shared:?}\n",
        source.source_sha256,
        s.path(),
        scopes(source)[0]
    )
}

#[test]
fn directory_aliases_bind_destination_metadata_and_source_provenance() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache_source(&root, &shared, &mime),
    )?;
    let compiled = migration::compile(
        source.clone(),
        profile(&source, &s, &root, &shared).as_bytes(),
    );
    assert!(
        compiled.report.compatible,
        "{:?} {:?}",
        compiled.report.issues, compiled.report.native_diagnostics
    );
    assert!(compiled.report.sites[0].native_handler_plan && compiled.report.sites[0].candidate);
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    let routes = native["sites"][0]["routes"].as_array().ok_or("no routes")?;
    assert_eq!(routes.len(), 2);
    for (index, kind, index_name) in [
        (0, "application/x-main", "main.html"),
        (1, "application/x-alias", "shared.html"),
    ] {
        assert_eq!(
            routes[index]["handler"]["mime_types"]["sample"].as_str(),
            Some(kind)
        );
        assert_eq!(
            routes[index]["handler"]["index"][0].as_str(),
            Some(index_name)
        );
    }
    assert_eq!(routes[1]["prefix"].as_str(), Some("/assets/"));
    assert_eq!(routes[1]["handler"]["strip_prefix"].as_bool(), Some(true));
    assert_eq!(routes[1]["handler"]["root"].as_str(), shared.to_str());
    for rule in source
        .rules
        .iter()
        .filter(|r| r.directive.eq_ignore_ascii_case("alias"))
    {
        let evaluation = compiled
            .report
            .rules
            .iter()
            .find(|r| r.rule == rule.id)
            .ok_or("no evaluation")?;
        assert_eq!(evaluation.generated, ["sites[0].routes[1].handler"]);
        assert!(evaluation.inactive_scopes.is_empty());
    }
    let alias_dir = source
        .rules
        .iter()
        .find(|r| {
            r.directive.eq_ignore_ascii_case("directory")
                && r.parent == Some(scopes(&source)[0])
                && r.location.line > 20
        })
        .ok_or("no alias directory")?;
    let rows = source
        .rules
        .iter()
        .filter(|r| r.parent == Some(alias_dir.id))
        .map(|r| r.id)
        .collect::<Vec<_>>();
    for evaluation in compiled
        .report
        .rules
        .iter()
        .filter(|r| rows.contains(&r.rule))
    {
        assert!(
            !evaluation
                .generated
                .iter()
                .any(|p| p.starts_with("sites[0].routes[0]")),
            "{:?}",
            evaluation
        );
    }
    Ok(())
}

#[test]
fn directory_aliases_reject_incomplete_contracts_and_competing_phases() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime);
    for extra in [
        "<Location />\nRequire all granted\n</Location>\n",
        "<FilesMatch secret>\nRequire all denied\n</FilesMatch>\n",
        "RewriteEngine On\n",
        "ScriptAlias /cgi/ /srv/cgi/\n",
        "AliasMatch ^/x /srv/x\n",
        "Alias /other/ /srv/other/\n",
    ] {
        let source = inspect(&s, SourceKind::Apache, &(original.clone() + extra))?;
        assert!(
            migration::compile(
                source.clone(),
                profile(&source, &s, &root, &shared).as_bytes()
            )
            .candidate()
            .is_none(),
            "{extra}"
        );
    }
    let source = inspect(&s, SourceKind::Apache, &original)?;
    let profile = profile(&source, &s, &root, &shared);
    for text in [
        profile.replace("zubio_alias_directories_v1", "unknown"),
        profile.replace("alias_policy='zubio_alias_directories_v1'\n", ""),
        profile.replace("directory_policy='zubio_directory_tree_v1'\n", ""),
        profile.replace("path='/assets/'", "path='/wrong/'"),
        profile.replace(
            "alias_policy=",
            "access_policy='zubio_access_restrictive_v1'\nalias_policy=",
        ),
    ] {
        assert!(
            migration::compile(source.clone(), text.as_bytes())
                .candidate()
                .is_none()
        );
    }
    let no_contract = profile.split("alias_policy=").next().ok_or("no marker")?;
    assert!(
        migration::compile(source.clone(), no_contract.as_bytes())
            .candidate()
            .is_none()
    );
    Ok(())
}

#[test]
fn directory_aliases_keep_unknown_destination_policy_and_source_shapes_blocking() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime);
    for text in [
        original.replace(
            "DirectoryIndex shared.html",
            "Options Indexes\nDirectoryIndex shared.html",
        ),
        original.replace(
            "DirectoryIndex shared.html",
            "AllowOverride All\nDirectoryIndex shared.html",
        ),
        original.replace(
            "DirectoryIndex shared.html",
            "UnknownDestinationPolicy secret\nDirectoryIndex shared.html",
        ),
        original.replace(
            "Require all granted\nDirectoryIndex shared.html",
            "Require all denied\nDirectoryIndex shared.html",
        ),
        original.replace("Alias /assets/", "Alias /assets"),
        original.replace("Alias /assets/", "Alias /assets%20/"),
        original.replace("Alias /assets/", "Alias /assets/ /extra/"),
        original.replace("Alias /assets/", "ScriptAlias /assets/"),
    ] {
        let source = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            migration::compile(
                source.clone(),
                profile(&source, &s, &root, &shared).as_bytes()
            )
            .candidate()
            .is_none(),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn directory_aliases_reject_url_and_filesystem_overlaps_and_target_symlinks() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime);
    let source = inspect(&s, SourceKind::Apache, &original)?;
    for target in [&root, &root.join("child"), &s.path().to_path_buf()] {
        let text = profile(&source, &s, &root, &shared)
            .replace(&format!("root={shared:?}"), &format!("root={target:?}"));
        assert!(
            migration::compile(source.clone(), text.as_bytes())
                .candidate()
                .is_none()
        );
    }
    let alias = s.path().join("link");
    std::os::unix::fs::symlink(&shared, &alias)?;
    let text = profile(&source, &s, &root, &shared)
        .replace(&format!("root={shared:?}"), &format!("root={alias:?}"));
    assert!(
        migration::compile(source, text.as_bytes())
            .candidate()
            .is_none()
    );
    for path in ["/assets/", "/assets/nested/"] {
        let text = original.clone()
            + &format!(
                "Alias {path} /srv/other/\n<Directory /srv/other>\nRequire all granted\n</Directory>\n"
            );
        let source = inspect(&s, SourceKind::Apache, &text)?;
        let contract = profile(&source, &s, &root, &shared)
            + &format!(
                "[[sites.files.aliases]]\npath={path:?}\nroot={:?}\n",
                s.path().join("other")
            );
        assert!(
            migration::compile(source, contract.as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn native_handler_plan_is_partial_progress_and_never_a_candidate_waiver() -> Result {
    let s = common::Scratch::new()?;
    let source = inspect(&s, SourceKind::Apache, &apache("UnknownPolicy private"))?;
    let contract = deployment(
        &source,
        s.path(),
        &[(scopes(&source)[0], "http://public.test")],
    );
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(compiled.report.sites[0].native_handler_plan);
    assert!(
        !compiled.report.sites[0].candidate
            && !compiled.report.candidate_ready
            && !compiled.report.compatible
    );
    assert!(compiled.candidate().is_none());
    Ok(())
}

#[test]
fn nonslash_directory_aliases_require_bound_directory_observations_and_rebound_deployment() -> Result
{
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = apache_source(&root, &shared, &mime).replace(
        &format!("Alias /assets/ \"{}/\"", shared.display()),
        &format!("Alias /assets {shared:?}"),
    );
    let source = inspect(&s, SourceKind::Apache, &text)?;
    let old = profile(&source, &s, &root, &shared).replace("path='/assets/'", "path='/assets'");
    assert!(
        migration::compile(source.clone(), old.as_bytes())
            .candidate()
            .is_none()
    );
    let file = with_alias_types(&s, source.clone(), "file")?;
    let contract = profile(&file, &s, &root, &shared).replace("path='/assets/'", "path='/assets'");
    assert!(
        migration::compile(file, contract.as_bytes())
            .candidate()
            .is_none()
    );
    let observed = with_alias_types(&s, source, "directory")?;
    assert!(
        migration::compile(observed.clone(), old.as_bytes())
            .candidate()
            .is_none()
    );
    let contract =
        profile(&observed, &s, &root, &shared).replace("path='/assets/'", "path='/assets'");
    let compiled = migration::compile(observed, contract.as_bytes());
    assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("candidate missing")?)?;
    assert_eq!(
        native["sites"][0]["routes"][1]["prefix"].as_str(),
        Some("/assets")
    );
    assert_eq!(
        native["sites"][0]["routes"][1]["handler"]["strip_prefix"].as_bool(),
        Some(true)
    );
    Ok(())
}

#[test]
fn alias_directory_observations_do_not_waive_conditions_separator_or_authorization_policy() -> Result
{
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let text = apache_source(&root, &shared, &mime).replace(
        &format!("Alias /assets/ \"{}/\"", shared.display()),
        &format!("Alias /assets {shared:?}"),
    );
    for variant in [
        text.replace("Alias /assets", "Alias /assets/"),
        text.replace(
            &format!("Alias /assets {shared:?}"),
            &format!("Alias /assets \"{}/\"", shared.display()),
        ),
        text.replace(
            &format!("Alias /assets {shared:?}"),
            &format!("<IfDefine UNKNOWN>\nAlias /assets {shared:?}\n</IfDefine>"),
        ),
        text.replace(
            "DirectoryIndex shared.html",
            "Options Indexes\nDirectoryIndex shared.html",
        ),
        text.replace(
            "Require all granted\nDirectoryIndex shared.html",
            "Require all denied\nDirectoryIndex shared.html",
        ),
    ] {
        let captured = inspect(&s, SourceKind::Apache, &variant)?;
        let observed = with_alias_types(&s, captured, "directory")?;
        let contract =
            profile(&observed, &s, &root, &shared).replace("path='/assets/'", "path='/assets'");
        assert!(
            migration::compile(observed, contract.as_bytes())
                .candidate()
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn directory_aliases_cannot_bypass_the_original_static_contract_or_proxy_gates() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime);
    let begin = original
        .find(&format!("<Directory {shared:?}>"))
        .ok_or("missing alias directory")?;
    let end = begin
        + original[begin..]
            .find("</Directory>")
            .ok_or("missing close")?
        + "</Directory>".len();
    let simple=format!("{}{}",&original[..begin],&original[end..]).replace("Require all granted\nDirectoryIndex main.html","Options None\nAllowOverride None\nAllowOverrideList None\nAuthMerging Off\nRequire all granted\nDirectoryIndex main.html");
    let source = inspect(&s, SourceKind::Apache, &simple)?;
    let contract = profile(&source, &s, &root, &shared)
        .split("alias_policy=")
        .next()
        .ok_or("no alias contract")?
        .replace("directory_policy='zubio_directory_tree_v1'\n", "");
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_ALIAS_CONTRACT")
    );
    let source = inspect(
        &s,
        SourceKind::Apache,
        &apache("Alias /assets/ /srv/shared/\n").replace("ProxyPass / ", "ProxyPass /api/ "),
    )?;
    let compiled = migration::compile(
        source.clone(),
        deployment(
            &source,
            s.path(),
            &[(scopes(&source)[0], "http://public.test")],
        )
        .as_bytes(),
    );
    assert!(compiled.candidate().is_none());
    Ok(())
}

#[test]
fn directory_aliases_preserve_multiple_disjoint_destinations_and_bound_copied_mime() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let shared = s.path().join("shared");
    s.write("public/main.html", "main")?;
    s.write("shared/shared.html", "alias")?;
    s.write("other/index.html", "other")?;
    let other = s.path().join("other");
    let mime = s.write("source/mime.types", "text/html html\n")?;
    let original = apache_source(&root, &shared, &mime)
        + &format!(
            "Alias /other/ \"{}/\"\n<Directory {other:?}>\nRequire all granted\nDirectoryIndex index.html\n</Directory>\n",
            other.display()
        );
    let source = inspect(&s, SourceKind::Apache, &original)?;
    let contract = profile(&source, &s, &root, &shared)
        + &format!("[[sites.files.aliases]]\npath='/other/'\nroot={other:?}\n");
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(compiled.report.compatible, "{:?}", compiled.report.issues);
    let native: serde_json::Value =
        crate::parse_candidate(compiled.candidate().ok_or("no candidate")?)?;
    assert_eq!(
        native["sites"][0]["routes"]
            .as_array()
            .ok_or("no routes")?
            .len(),
        3
    );
    let types = (0..4095)
        .map(|i| format!("application/octet-stream t{i}\n"))
        .collect::<String>();
    fs::write(&mime, types)?;
    let mut original = apache_source(&root, &shared, &mime);
    let mut extra = String::new();
    for i in 0..4 {
        let target = s.path().join(format!("copy{i}"));
        fs::create_dir(&target)?;
        original += &format!(
            "Alias /copy{i}/ \"{}/\"\n<Directory {target:?}>\nRequire all granted\n</Directory>\n",
            target.display()
        );
        extra += &format!("[[sites.files.aliases]]\npath='/copy{i}/'\nroot={target:?}\n");
    }
    let source = inspect(&s, SourceKind::Apache, &original)?;
    let contract = profile(&source, &s, &root, &shared) + &extra;
    let compiled = migration::compile(source, contract.as_bytes());
    assert!(compiled.candidate().is_none());
    assert!(
        compiled
            .report
            .issues
            .iter()
            .any(|i| i.code == "E_MIME_BUDGET")
    );
    Ok(())
}
