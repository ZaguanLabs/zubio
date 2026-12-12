use super::*;

pub(crate) const PROGRAM: &str = r"SetEnv APP_DATA_ROOT /srv/fixture-data
RewriteEngine On
RewriteRule ^(?:vendor|bin|config|storage)(?:/|$) - [F,L,NC]
RewriteRule (^|/)\. - [F,L]
RewriteRule ^(?:composer\.(?:json|lock)|README\.md)$ - [F,L,NC]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ index.php [QSA,L]
";

pub(crate) fn contract(p: &str) -> String {
    p.replace("[sites.php]", "directory_policy='zubio_directory_tree_nofollow_v2'\n[sites.php]").replace("parameter_policy='zubio_fastcgi_filesmatch_v1'", "parameter_policy='zubio_fastcgi_filesmatch_v1'\nrewrite_policy='zubio_php_root_front_controller_v1'\nenvironment_policy='zubio_php_literal_environment_v1'")
}

pub(crate) fn insert(source: &str) -> String {
    let pos = source.rfind("</Directory>").unwrap_or(source.len());
    let mut text = source.to_owned();
    text.insert_str(pos, PROGRAM);
    text.replace("Options None", "Options FollowSymLinks")
}

#[test]
fn php_root_controller_compiles_complete_finite_denials_environment_and_active_provenance() -> Result
{
    let s = common::Scratch::new()?;
    let r = inspect(&s, SourceKind::Apache, &insert(&source(&s)?))?;
    let c = migration::compile(r.clone(), contract(&profile(&r, &s)).as_bytes());
    assert!(
        c.report.candidate_ready,
        "{:?} {:?}",
        c.report.issues, c.report.native_diagnostics
    );
    let v: serde_json::Value = crate::parse_candidate(c.candidate().ok_or("candidate")?)?;
    let site = &v["sites"][0];
    let h = &site["routes"][0]["handler"];
    assert_eq!(h["front_controller"].as_bool(), Some(true));
    assert!(
        c.report
            .policy_differences
            .iter()
            .any(|p| p.contains("zubio_php_root_front_controller_v1"))
    );
    assert!(
        c.report
            .policy_differences
            .iter()
            .any(|p| p.contains("zubio_php_literal_environment_v1"))
    );
    assert_eq!(
        h["environment"]["APP_DATA_ROOT"].as_str(),
        Some("/srv/fixture-data")
    );
    assert_eq!(site["url_access"].as_array().ok_or("guards")?.len(), 8);
    for r in r
        .rules
        .iter()
        .filter(|r| r.directive.starts_with("Rewrite") || r.directive == "SetEnv")
    {
        let row = c
            .report
            .rules
            .iter()
            .find(|row| row.rule == r.id)
            .ok_or("provenance")?;
        assert_eq!(row.mapped_scopes, [scopes(&c.report.source)[0]]);
        assert!(row.inactive_scopes.is_empty() && !row.generated.is_empty());
        if r.directive == "RewriteRule"
            && r.id
                != *c
                    .report
                    .source
                    .rules
                    .iter()
                    .filter(|r| r.directive == "RewriteRule")
                    .map(|r| &r.id)
                    .max()
                    .ok_or("last rule")?
        {
            assert!(row.generated.iter().any(|p| p.contains("url_access")));
        }
    }
    assert_eq!(
        serde_json::to_value(&c.report.source)?,
        serde_json::to_value(r)?
    );
    Ok(())
}

#[test]
fn php_root_controller_rejects_unproved_scopes_conditions_alternation_flags_and_reserved_variables()
-> Result {
    let s = common::Scratch::new()?;
    let base = insert(&source(&s)?);
    for (old, new) in [
        ("Options FollowSymLinks", "Options None"),
        (
            "Options FollowSymLinks",
            "Options -FollowSymLinks -SymLinksIfOwnerMatch",
        ),
        ("[QSA,L]", "[QSA,L,NC]"),
        ("[F,L,NC]", "[F,L,NC,OR]"),
        ("!-f", "-f"),
        ("!-d", "!-f"),
        ("^ index.php", "^ other.php"),
        ("RewriteRule ^ index.php", "RewriteRule ^.*$ index.php"),
        ("(?:vendor|bin|config|storage)", "vendor|bin|config|storage"),
        (
            "(?:vendor|bin|config|storage)",
            "(?:vendor|bin|config|storage).*",
        ),
        (
            "RewriteEngine On",
            "RewriteEngine On\nRewriteOptions Inherit",
        ),
        ("APP_DATA_ROOT", "PHP_VALUE"),
        ("APP_DATA_ROOT", "QUERY_STRING"),
        ("/srv/fixture-data", "%{HTTP_HOST}"),
        ("RewriteRule (^|/)\\. - [F,L]\n", ""),
    ] {
        // Removing an independent denial is a valid smaller complete program;
        // it must still require the explicit contract, unlike malformed forms.
        let r = inspect(&s, SourceKind::Apache, &base.replace(old, new))?;
        let p = contract(&profile(&r, &s));
        let c = migration::compile(r, p.as_bytes());
        if old.starts_with("RewriteRule (^|/)") {
            assert!(c.report.candidate_ready, "{:?}", c.report.issues);
        } else {
            assert!(!c.report.candidate_ready, "{old}");
        }
    }
    let r = inspect(&s, SourceKind::Apache, &base)?;
    let p = contract(&profile(&r, &s));
    for line in [
        "rewrite_policy='zubio_php_root_front_controller_v1'\n",
        "environment_policy='zubio_php_literal_environment_v1'\n",
    ] {
        assert!(
            !migration::compile(r.clone(), p.replace(line, "").as_bytes())
                .report
                .candidate_ready,
            "{line}"
        );
    }
    let text = base.replace(PROGRAM, "") + PROGRAM;
    let r = inspect(&s, SourceKind::Apache, &text)?;
    assert!(
        !migration::compile(r.clone(), contract(&profile(&r, &s)).as_bytes())
            .report
            .candidate_ready
    );
    Ok(())
}
