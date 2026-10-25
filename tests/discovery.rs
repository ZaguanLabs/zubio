#![forbid(unsafe_code)]

mod common;

use common::Scratch;
use zubio::discovery::{self, Budgets, Disposition, Options, SourceKind};

fn options(scratch: &Scratch, source: &str, kind: SourceKind) -> Options {
    Options {
        kind,
        source: scratch.path().join(source),
        root: Some(scratch.path().into()),
        server_root: if kind == SourceKind::Apache {
            Some(scratch.path().into())
        } else {
            None
        },
        budgets: Budgets::default(),
    }
}

#[test]
fn apache_tracks_order_context_and_include_provenance_without_source_changes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    let text = "# ignored\n<VirtualHost *:80>\n ServerName example.test\n Include conf.d/*.conf\n</VirtualHost>\n";
    let source = s.write("httpd.conf", text)?;
    s.write("conf.d/b.conf", "Require all denied\n")?;
    s.write("conf.d/a.conf", "DocumentRoot \"/srv/site with spaces\"\n")?;
    let report = discovery::inspect(options(&s, "httpd.conf", SourceKind::Apache))?;
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    let names: Vec<_> = report.rules.iter().map(|r| r.directive.as_str()).collect();
    assert_eq!(
        names,
        [
            "VirtualHost",
            "ServerName",
            "Include",
            "DocumentRoot",
            "Require"
        ]
    );
    let included = report
        .rules
        .iter()
        .find(|r| r.directive == "Require")
        .ok_or("missing Require")?;
    assert_eq!(included.context, ["virtualhost"]);
    assert_eq!(included.include_chain.len(), 1);
    assert_eq!(included.include_chain[0].line, 4);
    assert_eq!(report.files.len(), 3);
    assert!(report.files.iter().all(|f| f.sha256.len() == 64));
    assert_eq!(std::fs::read_to_string(source)?, text);
    assert!(!report.deployable);
    Ok(())
}

#[test]
fn nginx_nested_includes_resolve_against_initial_configuration_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("conf/nginx.conf", "http { include sites/app.conf; }")?;
    s.write("conf/sites/app.conf", "server { include common.conf; }")?;
    s.write("conf/common.conf", "deny all;")?;
    let report = discovery::inspect(options(&s, "conf/nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.files.len(), 3);
    let rule = report
        .rules
        .iter()
        .find(|r| r.directive == "deny")
        .ok_or("missing deny")?;
    assert_eq!(rule.include_chain.len(), 2);
    assert_eq!(rule.context, ["http", "server"]);
    Ok(())
}

#[test]
fn source_values_and_credentials_are_omitted_from_reports() -> Result<(), Box<dyn std::error::Error>>
{
    let s = Scratch::new()?;
    let secret = "a-very-private-credential";
    s.write(
        "nginx.conf",
        &format!("http {{ server {{ proxy_set_header Authorization \"Bearer {secret}\"; }} }}"),
    )?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    let json = serde_json::to_string(&report)?;
    assert!(!json.contains(secret));
    assert!(!json.contains("Authorization"));
    assert!(json.contains("proxy_set_header"));
    Ok(())
}

#[test]
fn unknown_auth_variables_and_conditionals_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("httpd.conf", "<IfModule mod_authz_core.c>\nInclude secret.conf\nRequire all granted\n</IfModule>\nMysteryAccess allow\nInclude ${CONF_PATH}\n")?;
    s.write("secret.conf", "ServerName should-not-be-read.test\n")?;
    let report = discovery::inspect(options(&s, "httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 1);
    assert!(
        report
            .rules
            .iter()
            .filter(|r| r.directive == "Include")
            .all(|r| r.disposition == Disposition::Blocking)
    );
    assert!(report.rules.iter().any(|r| r.code == "E_UNSUPPORTED"));
    assert!(report.rules.iter().any(|r| r.code == "E_VARIABLE"));
    Ok(())
}

#[test]
fn detects_cycles_and_required_missing_includes_but_allows_optional_globs()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "a.conf",
        "Include b.conf\nInclude missing.conf\nIncludeOptional absent/*.conf\n",
    )?;
    s.write("b.conf", "Include a.conf\n")?;
    let report = discovery::inspect(options(&s, "a.conf", SourceKind::Apache))?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_INCLUDE_CYCLE")
    );
    assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_MISSING"));
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.directive == "IncludeOptional" && r.disposition == Disposition::Supported)
    );
    Ok(())
}

#[test]
fn refuses_symlink_escapes_and_external_glob_scans() -> Result<(), Box<dyn std::error::Error>> {
    let inside = Scratch::new()?;
    let outside = Scratch::new()?;
    let target = outside.write("private.conf", "Require all granted\n")?;
    std::os::unix::fs::symlink(target, inside.path().join("escape.conf"))?;
    inside.write(
        "httpd.conf",
        &format!(
            "Include escape.conf\nInclude {}/*.conf\n",
            outside.path().display()
        ),
    )?;
    let report = discovery::inspect(options(&inside, "httpd.conf", SourceKind::Apache))?;
    assert_eq!(report.files.len(), 1);
    assert!(report.rules.iter().all(|r| r.code == "E_INCLUDE_ESCAPE"));
    Ok(())
}

#[test]
fn requires_apache_server_root_instead_of_guessing_relative_include_semantics()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("httpd.conf", "Include other.conf\n")?;
    s.write("other.conf", "Require all denied\n")?;
    let mut opts = options(&s, "httpd.conf", SourceKind::Apache);
    opts.server_root = None;
    let report = discovery::inspect(opts)?;
    assert!(
        report
            .rules
            .iter()
            .any(|r| r.code == "E_SERVER_ROOT_REQUIRED")
    );
    assert_eq!(report.files.len(), 1);
    Ok(())
}

#[test]
fn mismatched_sections_and_incomplete_quotes_are_located_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    for (kind, text) in [
        (SourceKind::Apache, "<Directory /srv>\n</Location>\n"),
        (SourceKind::Apache, "Header set Token \"never-echo-this\n"),
        (SourceKind::Nginx, "http { server_name example.test }"),
        (SourceKind::Nginx, "http { server_name \"never-echo-this; }"),
    ] {
        s.write("input.conf", text)?;
        let report = discovery::inspect(options(&s, "input.conf", kind))?;
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "E_SOURCE_SYNTAX")
        );
        assert!(!serde_json::to_string(&report)?.contains("never-echo-this"));
    }
    Ok(())
}

#[test]
fn budgets_cover_total_reads_rules_directory_scans_and_nesting()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Include conf.d/*.conf\n")?;
    s.write("conf.d/a.conf", "Require all denied\n")?;
    s.write("conf.d/b.conf", "Require all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.directory_entries = 1;
    let report = discovery::inspect(opts)?;
    assert!(report.rules.iter().any(|r| r.code == "E_DISCOVERY_LIMIT"));
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.files = 1;
    let report = discovery::inspect(opts)?;
    assert!(report.rules.iter().any(|r| r.code == "E_DISCOVERY_LIMIT"));
    s.write("input.conf", "Require all denied\nRequire all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.rules = 1;
    let report = discovery::inspect(opts)?;
    assert_eq!(report.rules.len(), 1);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_DISCOVERY_LIMIT")
    );
    s.write(
        "input.conf",
        &format!("{}{}", "http {".repeat(40), "}".repeat(40)),
    )?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Nginx))?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_SOURCE_SYNTAX")
    );
    Ok(())
}

#[test]
fn recognizes_quoted_hashes_continuations_and_braced_variables()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "apache.conf",
        "# comment\nHeader set X-Test \\\n \"value#inside\"\n",
    )?;
    let report = discovery::inspect(options(&s, "apache.conf", SourceKind::Apache))?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.rules.len(), 1);
    s.write(
        "nginx.conf",
        "http { set $a ${unknown}; # comment\n proxy_pass \"http://localhost/#inside\"; }",
    )?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert!(report.diagnostics.is_empty());
    assert!(report.rules.iter().any(|r| r.code == "E_VARIABLE"));
    Ok(())
}

#[test]
fn reports_are_deterministic_and_not_deployable() -> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "nginx.conf",
        "events { worker_connections 16; } http { server { listen 8080; } }",
    )?;
    let a = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    let b = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert_eq!(serde_json::to_vec(&a)?, serde_json::to_vec(&b)?);
    assert!(!a.deployable);
    Ok(())
}

#[test]
fn nginx_names_are_case_sensitive_and_unknown_contexts_cannot_trigger_includes()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write(
        "nginx.conf",
        "INCLUDE secret.conf; unknown_block { include secret.conf; }",
    )?;
    s.write("secret.conf", "deny all;")?;
    let report = discovery::inspect(options(&s, "nginx.conf", SourceKind::Nginx))?;
    assert_eq!(report.files.len(), 1);
    assert!(
        report
            .rules
            .iter()
            .all(|r| r.disposition == Disposition::Blocking)
    );
    Ok(())
}

#[test]
fn aggregate_byte_budget_and_nonregular_nested_inputs_block()
-> Result<(), Box<dyn std::error::Error>> {
    let s = Scratch::new()?;
    s.write("input.conf", "Include other.conf\n")?;
    s.write("other.conf", "Require all denied\n")?;
    let mut opts = options(&s, "input.conf", SourceKind::Apache);
    opts.budgets.total_bytes = 20;
    let report = discovery::inspect(opts)?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_DISCOVERY_LIMIT")
    );
    std::fs::remove_file(s.path().join("other.conf"))?;
    std::fs::create_dir(s.path().join("other.conf"))?;
    let report = discovery::inspect(options(&s, "input.conf", SourceKind::Apache))?;
    assert!(report.rules.iter().any(|r| r.code == "E_INCLUDE_READ"));
    Ok(())
}
