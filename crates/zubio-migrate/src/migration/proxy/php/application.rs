//! Explicit whole-root PHP applications from complete literal FilesMatch handlers.
use super::{Endpoint, Issue, args, issue, name, normal, rule, scalar, value};
use crate::{
    config,
    discovery::{Report, SourceKind},
    migration::{PhpDeployment, StaticDeployment},
};
use std::{collections::BTreeSet, io, path::Path};

mod environment;
pub(in crate::migration::proxy) mod rewrite;

pub(in crate::migration::proxy) const POLICY: &str = "zubio_fastcgi_filesmatch_v1";

pub(in crate::migration::proxy) struct Plan {
    pub rules: BTreeSet<usize>,
    pub projected: BTreeSet<usize>,
    pub endpoint: Endpoint,
    pub names: Vec<String>,
    primary: String,
    authorization: bool,
    response: config::FastcgiResponseBuffering,
    server_name: config::FastcgiServerName,
    pub environment: config::FastcgiEnvironment,
    pub guards: Vec<rewrite::Guard>,
    pub front_controller: bool,
    pub path_info: bool,
    pub strip_trailing_slash: bool,
    pub rewrites: Vec<config::FastcgiRewrite>,
}

pub(in crate::migration::proxy) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    deployment: Option<&PhpDeployment>,
    files: Option<&mut StaticDeployment>,
) -> Result<Option<Plan>, Issue> {
    let Some(deployment) = deployment.filter(|d| d.parameter_policy == POLICY) else {
        return Ok(None);
    };
    let fail = |reason| issue(scope, Some(scope), "E_PHP_APPLICATION", reason);
    let files = files.ok_or_else(|| {
        fail("PHP applications require an explicit unchanged static root contract")
    })?;
    let alias_v2 = files.alias_policy.as_deref() == Some(super::super::static_files::ALIAS_V2);
    if source.source_kind != SourceKind::Apache
        || deployment.entries.is_empty()
        || deployment.entries.len() > 4096
        || ids.len() > 4096
        || files.php_policy.is_some()
        || (files.alias_policy.is_some() && !alias_v2)
        || (!files.aliases.is_empty() && !alias_v2)
        || files.access_policy.as_deref().is_some_and(|p| {
            p != "zubio_php_root_metadata_v1"
                && p != super::super::static_files::STATIC_HTACCESS_POLICY
                && !super::super::static_files::is_php_htaccess_policy(p)
        })
        || files.basic_auth.is_some()
    {
        return Err(fail(
            "require Apache zubio_fastcgi_filesmatch_v1, 1..4096 explicit entries and one static root without PHP retirement, unconfigured aliases, unsupported access-file snapshots or authentication",
        ));
    }
    if deployment.entries.iter().any(|entry| {
        files
            .aliases
            .iter()
            .any(|alias| crate::routing::path_prefix(&entry.path, &alias.path))
    }) {
        return Err(fail(
            "approved PHP scripts must be disjoint from explicit static alias mounts",
        ));
    }
    let root = value(
        source,
        scalar(source, scope, ids, "documentroot", &[None, Some(scope)])?,
    )
    .filter(|p| normal(p))
    .ok_or_else(|| fail("require one literal source document root"))?;
    if Path::new(root) != files.root {
        return Err(fail(
            "application source and target document roots must agree",
        ));
    }
    let mut levels = vec![None, Some(scope)];
    let mut directories = Vec::new();
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if r.block
            && name(source, r) == "directory"
            && matches!(args(source, r.id), [p] if normal(p) && Path::new(root).starts_with(p))
            && (r.parent.is_none() || r.parent == Some(scope))
        {
            directories.push(r);
        }
    }
    directories.sort_by_key(|r| {
        (
            Path::new(&args(source, r.id)[0]).components().count(),
            r.parent == Some(scope),
            r.id,
        )
    });
    levels.extend(directories.iter().map(|r| Some(r.id)));
    let mut sections = Vec::new();
    let mut rules = BTreeSet::new();
    // These independently recognized deny-only sections stay active in the
    // outer frontend proof. They are not executable handler declarations.
    let protected = super::super::protected_files::rules(source);
    for section in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.block && name(source, r) == "filesmatch" && !protected.contains(&r.id))
    {
        if !levels.contains(&section.parent)
            || !matches!(section.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            || !matches!(args(source, section.id), [p] if matches!(
                p.as_str(),
                r"\.php$" | r"\.(php|phar)$" | r"\.(php|phtml)$" | r"\.(?:php|phar)(?:$|/)"
            ))
        {
            return Err(issue(
                scope,
                Some(section.id),
                "E_PHP_APPLICATION",
                "all application FilesMatch sections must be complete literal PHP suffix handlers at global, vhost or exact-root Directory scope",
            ));
        }
        let children: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(section.id))
            .collect();
        let [handler] = children.as_slice() else {
            return Err(fail(
                "each PHP FilesMatch must contain exactly one literal SetHandler and no other policy",
            ));
        };
        let [target] = args(source, handler.id) else {
            return Err(fail("require one literal Unix PHP-FPM handler"));
        };
        if handler.block
            || name(source, handler) != "sethandler"
            || !matches!(handler.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
        {
            return Err(fail(
                "PHP FilesMatch may contain only its ordinary SetHandler",
            ));
        }
        let (socket, authority) = target.strip_prefix("proxy:unix:")
            .and_then(|v| v.split_once('|'))
            .filter(|(p, a)| normal(p) && p.len() <= 107 && matches!(*a, "fcgi://localhost" | "fcgi://localhost/"))
            .ok_or_else(|| fail("require a literal normal Unix socket and localhost FastCGI target without substitutions"))?;
        let _ = authority;
        let rank = levels
            .iter()
            .position(|p| *p == section.parent)
            .ok_or_else(|| fail("unresolved PHP handler scope"))?;
        let section_path_info =
            matches!(args(source, section.id), [p] if p == r"\.(?:php|phar)(?:$|/)");
        sections.push((rank, section.id, socket, section_path_info));
        rules.extend([section.id, handler.id]);
    }
    if sections.is_empty() || sections.len() > 32 {
        return Err(fail(
            "require 1..32 complete ordinary FilesMatch PHP handlers",
        ));
    }
    sections.sort_by_key(|(rank, id, _, _)| (*rank, *id));
    let &(_, _, socket, path_info) = sections
        .last()
        .ok_or_else(|| fail("missing PHP handler"))?;
    let mut projected = rules.clone();
    let mut authorization = value(source, scalar(source, scope, ids, "cgipassauth", &levels)?)
        .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    if let Some(r) = scalar(source, scope, ids, "cgipassauth", &levels)? {
        if !matches!(value(source, Some(r)),Some(v) if v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("off"))
        {
            return Err(fail("CGIPassAuth must be literal On or Off"));
        }
        rules.insert(r.id);
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if super::super::authorization_environment::php_capture(source, r) {
            authorization = true;
            rules.insert(r.id);
            projected.insert(r.id);
        }
    }
    if ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        !projected.contains(&r.id)
            && args(source, r.id)
                .iter()
                .any(|v| super::super::authorization_environment::reference(v))
    }) {
        return Err(fail(
            "additional Authorization environment readers or mutations need separate application conversion",
        ));
    }
    let canonical = scalar(source, scope, ids, "usecanonicalname", &levels)?;
    let server_name = match value(source, canonical) {
        None => config::FastcgiServerName::ValidatedName,
        Some(v) if v.eq_ignore_ascii_case("off") => config::FastcgiServerName::ValidatedName,
        Some(v) if v.eq_ignore_ascii_case("on") => config::FastcgiServerName::Configured,
        _ => {
            return Err(fail(
                "application CGI identity requires literal canonical-name On or Off",
            ));
        }
    };
    rules.extend(canonical.map(|r| r.id));
    let response = deployment.entries[0]
        .response_buffering
        .ok_or_else(|| fail("application PHP requires explicitly bounded response buffering"))?;
    let mut names = BTreeSet::new();
    for entry in &deployment.entries {
        if !super::url(&entry.path)
            || entry.path.len() > 1024
            || !entry.path.ends_with(".php")
            || !entry.path.split('/').skip(1).all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            || Path::new(root).join(entry.path.trim_start_matches('/')) != entry.source_script
            || entry.script != entry.source_script
            || entry.authorization != authorization
            || entry.response_buffering != Some(response)
            || !names.insert(entry.path.clone())
        {
            return Err(fail(
                "approved application entries need distinct canonical ASCII .php URL names, unchanged root-relative source/target filenames, effective Authorization forwarding and identical bounded response buffering",
            ));
        }
    }
    files.approved_php_indexes = names
        .iter()
        .filter_map(|p| p.rsplit('/').next().map(str::to_owned))
        .collect();
    let (environment, environment_rules) = environment::plan(
        source,
        scope,
        ids,
        &levels,
        deployment.environment_policy.as_deref(),
    )?;
    let rewrite = rewrite::plan(
        source,
        scope,
        ids,
        root,
        &deployment.entries[0].path,
        &levels,
        deployment.rewrite_policy.as_deref(),
    )?;
    rules.extend(environment_rules.iter().copied());
    projected.extend(environment_rules);
    rules.extend(rewrite.rules.iter().copied());
    projected.extend(rewrite.rules);
    Ok(Some(Plan {
        rules,
        projected,
        endpoint: Endpoint::Unix {
            path: socket.into(),
        },
        primary: deployment.entries[0].path.clone(),
        names: names.into_iter().collect(),
        authorization,
        response,
        server_name,
        environment,
        guards: rewrite.guards,
        front_controller: rewrite.front_controller,
        path_info,
        strip_trailing_slash: false,
        rewrites: Vec::new(),
    }))
}

pub(in crate::migration::proxy) fn emit(
    plan: &Plan,
    files: &super::static_files::Plan,
    upstream: &str,
    shared_static_mime: bool,
) -> io::Result<String> {
    let filename = files.root.join(plan.primary.trim_start_matches('/'));
    let script = filename
        .to_str()
        .ok_or_else(|| io::Error::other("script must be UTF-8"))?;
    let root = files
        .root
        .to_str()
        .ok_or_else(|| io::Error::other("root must be UTF-8"))?;
    let approved = plan
        .names
        .iter()
        .map(|name| config::quote(name))
        .collect::<Vec<_>>()
        .join(" ");
    let mut text = format!(
        "        fastcgi {} {{\n            script {}\n            script_name {}\n            document_root {}\n            front_controller {}\n            path_info {}\n            request_buffering true\n            authorization {}\n            authority_policy validated_request\n            server_name_policy {}\n",
        config::quote(upstream),
        config::quote(script),
        config::quote(&plan.primary),
        config::quote(root),
        plan.front_controller,
        plan.path_info,
        plan.authorization,
        if plan.server_name == config::FastcgiServerName::Configured {
            "configured"
        } else {
            "validated_name"
        }
    );
    if plan.strip_trailing_slash {
        text.push_str("            strip_trailing_slash true\n");
    }
    for rw in &plan.rewrites {
        text.push_str(&format!(
            "            rewrite {} {} {{\n                optional_slash {}\n                if_missing {}\n                qsa {}\n",
            config::quote(&rw.pattern),
            config::quote(&rw.script),
            rw.optional_slash,
            rw.if_missing,
            rw.qsa,
        ));
        for (k, v) in &rw.query {
            text.push_str(&format!(
                "                query {} {}\n",
                config::quote(k),
                config::quote(v),
            ));
        }
        text.push_str("            }\n");
    }
    if approved.is_empty() {
        text.push_str("            approved_scripts\n");
    } else {
        text.push_str(&format!("            approved_scripts {approved}\n"));
    }
    text.push_str(&format!(
        "            response_buffering {{\n                memory_bytes {}\n                max_bytes {}\n                timeout_seconds {}\n            }}\n",
        plan.response.memory_bytes, plan.response.max_bytes, plan.response.timeout_seconds
    ));
    if !plan.environment.is_empty() {
        text.push_str("            env {\n");
        for (key, value) in plan.environment.iter() {
            text.push_str(&format!(
                "                {} {}\n",
                config::quote(key),
                config::quote(value)
            ));
        }
        text.push_str("            }\n");
    }
    text.push_str(&super::static_files::emit_fallback(
        files,
        shared_static_mime,
    )?);
    text.push_str("        }\n");
    Ok(text)
}
