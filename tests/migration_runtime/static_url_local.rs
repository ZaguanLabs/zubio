use super::*;

pub(super) fn source(s: &common::Scratch) -> Result<String> {
    s.write("public/private/file.txt", "private URL fixture")?;
    Ok(crate::url_local_migration::location("/private/", true)
        + &crate::directory_defaults_migration::source(s)?)
}
pub(super) fn profile(r: &Report, s: &common::Scratch) -> String {
    crate::directory_defaults_migration::profile(r, s).replace(
        "[sites.files]",
        "url_local_policy='zubio_static_url_local_v1'\n[sites.files]",
    )
}

pub(super) fn basic(
    s: &common::Scratch,
    private: &common::Scratch,
    mut text: String,
    cert: &Path,
    key: &Path,
) -> Result<(String, String)> {
    use std::os::unix::fs::PermissionsExt;
    let hash = bcrypt::hash_with_salt(b"fixture-password", 4, [8; 16])
        .map_err(|_| "fixture hash")?
        .format_for_version(bcrypt::Version::TwoY);
    let users = private.write("users", &format!("fixture:{hash}\n"))?;
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600))?;
    text=text.replace("Require all granted",&format!("AuthType Basic\nAuthName \"Private fixture\"\nAuthUserFile {users:?}\nRequire valid-user"))
        .replace("ServerAlias alias.test\n","")
        .replace("</VirtualHost>",&format!("SSLEngine On\nSSLCertificateFile {cert:?}\nSSLCertificateKeyFile {key:?}\n</VirtualHost>"));
    let mapping = format!(
        "[sites.files.basic_auth]\nparameter_policy='zubio_basic_auth_bcrypt_v1'\nsource_user_file={users:?}\nuser_file={users:?}\n"
    );
    // Establish the root before returning the exact source/user-file mapping.
    assert!(s.path().join("public").is_dir());
    Ok((text, mapping))
}

#[test]
fn static_url_local_maps_only_complete_location_sections_and_keeps_physical_authorization_active()
-> Result {
    let s = common::Scratch::new()?;
    let text = source(&s)?;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let c = migration::compile(r.clone(), profile(&r, &s).as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    assert_eq!(
        v["sites"][0]["url_access"][0]["prefix"].as_str(),
        Some("/private/")
    );
    assert_eq!(
        v["sites"][0]["url_access"][0]["require"].as_str(),
        Some("local")
    );
    let section = r
        .rules
        .iter()
        .find(|r| r.directive == "Location")
        .ok_or("Location")?;
    for row in
        c.report.rules.iter().filter(|row| {
            row.rule == section.id || r.rules[row.rule - 1].parent == Some(section.id)
        })
    {
        assert_eq!(row.mapped_scopes, [scopes(&r)[0]]);
        assert_eq!(row.generated, ["sites[0].url_access[0]"]);
        assert!(row.inactive_scopes.is_empty());
    }
    assert_eq!(c.report.source.source_sha256, r.source_sha256);
    assert_eq!(
        fs::read_to_string(s.path().join("source/server.conf"))?,
        text
    );
    for p in [
        profile(&r, &s).replace("url_local_policy='zubio_static_url_local_v1'\n", ""),
        profile(&r, &s).replace("zubio_static_url_local_v1", "zubio_url_local_v1"),
        profile(&r, &s).replace("zubio_static_url_local_v1", "unknown"),
    ] {
        assert!(
            !migration::compile(r.clone(), p.as_bytes())
                .report
                .candidate_ready
        );
    }
    Ok(())
}

#[test]
fn static_url_local_does_not_waive_unknown_url_children_translations_or_physical_authentication()
-> Result {
    let s = common::Scratch::new()?;
    let base = source(&s)?;
    for text in [
        base.replace("Require local", "Require all granted"),
        base.replace("AuthMerging Off", "AuthMerging Or"),
        base.replace(
            "Require local",
            "Require local\nHeader always set X-Unmapped value",
        ),
        base.replace(
            "Require local",
            "Require local\n<Files private>\nRequire all denied\n</Files>",
        ),
        base.replace("<Location /private/>", "<LocationMatch /private/>")
            .replace("</Location>", "</LocationMatch>"),
        crate::url_local_migration::location("/private", false) + &base,
        base.replace(
            "</VirtualHost>",
            "ProxyPass /api http://127.0.0.1:5880/\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "Alias /other/ /unapproved/\n</VirtualHost>",
        ),
        base.replace(
            "</VirtualHost>",
            "RewriteEngine On\nRewriteRule ^ /elsewhere [L]\n</VirtualHost>",
        ),
        base.replace("Require all granted", "Require valid-user"),
        base.replace("Require all granted", "Require expr arbitrary"),
    ] {
        let r = inspect(&s, SourceKind::Apache, &text)?;
        assert!(
            !migration::compile(r.clone(), profile(&r, &s).as_bytes())
                .report
                .candidate_ready,
            "{text}"
        );
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = profile(&r, &s).replace(
        "zubio_directory_tree_nofollow_v2",
        "zubio_directory_tree_v1",
    );
    assert!(
        !migration::compile(r.clone(), p.as_bytes())
            .report
            .candidate_ready
    );
    let p = profile(&r, &s) + "[sites.php]\nparameter_policy='zubio_fastcgi_v1'\nentries=[]\n";
    assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    Ok(())
}

#[test]
fn static_url_local_intersects_only_complete_non_widening_access_snapshots() -> Result {
    let s = common::Scratch::new()?;
    let root = s.path().join("public");
    let base = source(&s)?.replace(
        &format!("<Directory {root:?}>\nAllowOverride None"),
        &format!("<Directory {root:?}>\nAllowOverride All"),
    );
    for complete in [false, true] {
        let r = inspect(&s, SourceKind::Apache, &base)?;
        let r = crate::access_files_migration::snapshots(
            &s,
            r,
            &root,
            complete,
            &[
                ("", "Require all granted\n"),
                ("private", "Require ip 203.0.113.0/24\n"),
            ],
        )?;
        let c = migration::compile(
            r.clone(),
            (profile(&r, &s) + "access_policy='zubio_access_restrictive_v1'\n").as_bytes(),
        );
        assert_eq!(c.report.candidate_ready, complete, "{:?}", c.report.issues);
        if complete {
            let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
            assert_eq!(
                v["sites"][0]["routes"][1]["access"]["allow"][0].as_str(),
                Some("203.0.113.0/24")
            );
        }
    }
    Ok(())
}

#[test]
fn static_url_local_keeps_basic_authentication_and_requires_tls_for_credentials() -> Result {
    let s = common::Scratch::new()?;
    let private = common::Scratch::new()?;
    let launch = common::process_lock();
    let (cert, key) = tls_material(&s, &launch)?;
    drop(launch);
    for options in [false, true] {
        let mut text = source(&s)?;
        if options {
            let root = s.path().join("public");
            text = text.replace(
                &format!("<Directory {root:?}>\n"),
                &format!("<Directory {root:?}>\nOptions -Indexes\n"),
            );
        }
        let (text, mapping) = basic(&s, &private, text, &cert, &key)?;
        let r = inspect(&s, SourceKind::Apache, &text)?;
        let p = profile(&r, &s).replace("http://public.test", "https://public.test") + &mapping;
        let c = migration::compile(r.clone(), p.as_bytes());
        assert!(
            c.report.candidate_ready,
            "{:?} {:?}",
            c.report.issues, c.report.native_diagnostics
        );
        let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
        assert!(v["sites"][0]["basic_auth"].is_object() && v["sites"][0]["url_access"].is_array());
        let p = p.replace("https://public.test", "http://public.test");
        assert!(!migration::compile(r, p.as_bytes()).report.candidate_ready);
    }
    Ok(())
}

#[test]
fn static_url_local_shared_sections_are_mapped_only_for_the_explicit_owner() -> Result {
    let s = common::Scratch::new()?;
    let mut text = source(&s)?;
    let start = text.find("<VirtualHost").ok_or("vhost")?;
    let other = text[start..]
        .replace("ServerName public.test", "ServerName other.test")
        .replace("ServerAlias alias.test", "ServerAlias other-alias.test");
    text.push_str(&other);
    let r = inspect(&s, SourceKind::Apache, &text)?;
    let ids = scopes(&r);
    assert_eq!(ids.len(), 2);
    let p = profile(&r, &s)
        + &format!(
            "\n[[sites]]\nscope={}\nmode='native'\npublic_origin='http://other.test'\n[sites.files]\nroot={:?}\nrepresentation_policy='zubio_static_v1'\ndirectory_policy='zubio_directory_tree_nofollow_v2'\n",
            ids[1],
            s.path().join("public")
        );
    let c = migration::compile(r.clone(), p.as_bytes());
    assert!(c.report.candidate_ready, "{:?}", c.report.issues);
    assert!(
        c.report
            .sites
            .iter()
            .find(|s| s.scope == ids[0])
            .ok_or("first")?
            .candidate
    );
    assert!(
        !c.report
            .sites
            .iter()
            .find(|s| s.scope == ids[1])
            .ok_or("second")?
            .candidate
    );
    let section = r
        .rules
        .iter()
        .find(|r| r.directive == "Location")
        .ok_or("Location")?;
    for row in
        c.report.rules.iter().filter(|row| {
            row.rule == section.id || r.rules[row.rule - 1].parent == Some(section.id)
        })
    {
        assert_eq!(row.mapped_scopes, [ids[0]]);
        assert!(row.inactive_scopes.is_empty());
    }
    Ok(())
}
