//! Explicit native replacement for literal, IP-restricted Apache admin handlers.
use super::{Issue, Selection, access, args, issue, name, paths, redirects, rule, url_local};
use crate::{
    config,
    discovery::{Report, SourceKind},
};
use std::{collections::BTreeSet, io};

pub(super) struct Route {
    pub path: String,
    pub manager: bool,
    pub access: config::Access,
    pub rules: BTreeSet<usize>,
    pub access_rules: BTreeSet<usize>,
}

pub(super) struct Plan {
    pub routes: Vec<Route>,
    pub rules: BTreeSet<usize>,
    pub groups: Vec<String>,
    pub url_rules: BTreeSet<usize>,
    pub private_rules: BTreeSet<usize>,
    pub private_headers: BTreeSet<String>,
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Option<Plan>, Issue> {
    let Some(policy) = selection.web_admin_policy.as_deref() else {
        return Ok(None);
    };
    let fail = |id, code, reason| issue(scope, id, code, reason);
    if policy != "zubio_native_web_admin_v1"
        || source.source_kind != SourceKind::Apache
        || selection.proxy_policy.as_deref() != Some("zubio_proxy_paths_v1")
        || selection.balancer_policy.as_deref() != Some("zubio_balancer_v1")
        || !selection.public_origin.starts_with("https://")
        || selection.files.is_some()
        || selection.php.is_some()
    {
        return Err(fail(
            Some(scope),
            "E_WEB_ADMIN_CONTRACT",
            "native web administration requires Apache-only zubio_native_web_admin_v1, HTTPS and explicit balancer/path conversion without file or PHP handlers",
        ));
    }
    let mut routes = Vec::new();
    let mut all = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let (private_rules, private_headers) = private_metadata(source, scope, ids, selection)?;
    for section in ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| r.block && matches!(name(source, r).as_str(), "location" | "locationmatch"))
    {
        // Complete global Require-local sections are independently emitted as
        // URL guards. They must never be mistaken for administration handlers.
        if section.parent.is_none() {
            continue;
        }
        let (path, manager) = match args(source, section.id) {
            [path] if section.parent == Some(scope) && name(source, section) == "location" => {
                match path.as_str() {
                    "/balancer-manager" => (path.clone(), true),
                    "/server-status" => (path.clone(), false),
                    _ => {
                        return Err(fail(
                            Some(section.id),
                            "E_WEB_ADMIN_SCOPE",
                            "only the two literal vhost-local administration Location namespaces qualify; overlapping URL authorization remains unresolved",
                        ));
                    }
                }
            }
            _ => {
                return Err(fail(
                    Some(section.id),
                    "E_WEB_ADMIN_SCOPE",
                    "administration requires ordinary vhost-local literal Location sections",
                ));
            }
        };
        if !seen.insert(path.clone()) || !matches!(section.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
            return Err(fail(
                Some(section.id),
                "E_WEB_ADMIN_SCOPE",
                "duplicate, annotated or unresolved administration sections cannot be replaced",
            ));
        }
        let children: Vec<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.parent == Some(section.id))
            .collect();
        let mut handler = None;
        let mut require = None;
        let mut merging = None;
        for child in children {
            if child.block || !matches!(child.code, "R_BEHAVIOR" | "E_UNSUPPORTED") {
                return Err(fail(
                    Some(child.id),
                    "E_WEB_ADMIN_SCOPE",
                    "nested or unresolved administration policy is not approximated",
                ));
            }
            let slot = match name(source, child).as_str() {
                "sethandler" => &mut handler,
                "require" => &mut require,
                "authmerging" => &mut merging,
                _ => {
                    return Err(fail(
                        Some(child.id),
                        "E_WEB_ADMIN_SCOPE",
                        "unknown authentication, header, handler or authorization declarations remain blocking",
                    ));
                }
            };
            if slot.replace(child).is_some() {
                return Err(fail(
                    Some(child.id),
                    "E_WEB_ADMIN_SCOPE",
                    "administration requires one unambiguous handler and IP provider",
                ));
            }
        }
        let handler = handler.ok_or_else(|| {
            fail(
                Some(section.id),
                "E_WEB_ADMIN_HANDLER",
                "administration requires an explicit matching SetHandler",
            )
        })?;
        if !matches!(args(source,handler.id),[value] if value == if manager { "balancer-manager" } else { "server-status" })
        {
            return Err(fail(
                Some(handler.id),
                "E_WEB_ADMIN_HANDLER",
                "the literal SetHandler must match its reserved administration namespace",
            ));
        }
        if merging
            .is_some_and(|r| !matches!(args(source,r.id),[v] if v.eq_ignore_ascii_case("off")))
        {
            return Err(fail(
                Some(section.id),
                "E_WEB_ADMIN_ACCESS",
                "merged authorization is not replaced; only explicit/default Apache AuthMerging Off qualifies",
            ));
        }
        let require = require.ok_or_else(|| {
            fail(
                Some(section.id),
                "E_WEB_ADMIN_ACCESS",
                "administration must retain an explicit literal Require ip allowlist",
            )
        })?;
        let [provider, networks @ ..] = args(source, require.id) else {
            return Err(fail(
                Some(require.id),
                "E_WEB_ADMIN_ACCESS",
                "administration requires a nonempty literal Require ip provider",
            ));
        };
        let nets = networks.iter().map(|s| access::network(s)).collect::<Option<Vec<_>>>()
            .filter(|nets| provider=="ip" && !nets.is_empty() && nets.len()<=256
                && nets.iter().all(|net| net.prefix_len()>0)
                && nets.iter().collect::<BTreeSet<_>>().len()==nets.len())
            .ok_or_else(|| fail(Some(require.id), "E_WEB_ADMIN_ACCESS", "administration needs 1..256 unique full literal IP/CIDR networks without unrestricted ranges"))?;
        let rules: BTreeSet<_> = [
            Some(section.id),
            Some(handler.id),
            Some(require.id),
            merging.map(|r| r.id),
        ]
        .into_iter()
        .flatten()
        .collect();
        let access_rules = [Some(section.id), Some(require.id), merging.map(|r| r.id)]
            .into_iter()
            .flatten()
            .collect();
        all.extend(&rules);
        routes.push(Route {
            path,
            manager,
            access: config::Access {
                allow: Some(nets),
                deny: vec![],
            },
            rules,
            access_rules,
        });
    }
    if routes.is_empty() || routes.len() > 2 {
        return Err(fail(
            Some(scope),
            "E_WEB_ADMIN_SCOPE",
            "the explicit contract requires one or both reserved administration routes",
        ));
    }
    let globals = ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
        r.block
            && r.parent.is_none()
            && matches!(name(source, r).as_str(), "location" | "locationmatch")
    });
    let url_rules = if globals {
        if selection.url_local_policy.as_deref() != Some("zubio_web_admin_url_local_v1") {
            return Err(fail(
                Some(scope),
                "E_WEB_ADMIN_SCOPE",
                "global URL authorization requires the independent explicit web-administration URL-local contract",
            ));
        }
        let content: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !all.contains(id) && !private_rules.contains(id))
            .collect();
        let guards = url_local::static_plan(source, scope, &content)?;
        if guards.guards.iter().any(|guard| {
            routes.iter().any(|route| {
                guard.prefix.starts_with(&route.path) || route.path.starts_with(&guard.prefix)
            })
        }) {
            return Err(fail(
                Some(scope),
                "E_WEB_ADMIN_ACCESS",
                "URL-local prefixes must be disjoint from both literal administration namespaces",
            ));
        }
        guards.rules
    } else {
        BTreeSet::new()
    };
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if name(source, r) == "authmerging" && !all.contains(&r.id) && !url_rules.contains(&r.id) {
            return Err(fail(
                Some(r.id),
                "E_WEB_ADMIN_ACCESS",
                "inherited or overlapping authorization merging must be independently resolved",
            ));
        }
        if name(source, r) == "proxypass" && matches!(args(source,r.id),[_,target] if target=="!") {
            let [path, _] = args(source, r.id) else {
                return Err(fail(
                    Some(r.id),
                    "E_WEB_ADMIN_EXCLUSION",
                    "malformed administration exclusion",
                ));
            };
            let Some(route) = routes.iter_mut().find(|route| route.path == *path) else {
                return Err(fail(
                    Some(r.id),
                    "E_WEB_ADMIN_EXCLUSION",
                    "only matching reserved administration exclusions qualify; other local namespaces remain blocking",
                ));
            };
            if r.parent != Some(scope)
                || r.block
                || !matches!(r.code, "R_BEHAVIOR" | "E_UNSUPPORTED")
            {
                return Err(fail(
                    Some(r.id),
                    "E_WEB_ADMIN_EXCLUSION",
                    "administration exclusions must be ordinary vhost-local declarations",
                ));
            }
            route.rules.insert(r.id);
            all.insert(r.id);
        }
    }
    Ok(Some(Plan {
        routes,
        rules: all,
        groups: vec![],
        url_rules,
        private_rules,
        private_headers,
    }))
}

pub(super) fn standalone_private_metadata(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<(BTreeSet<usize>, BTreeSet<String>), Issue> {
    if selection.web_admin_policy.is_some() || selection.balancer_metadata_policy.is_none() {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    }
    if source.source_kind != SourceKind::Apache
        || selection.files.is_some()
        || selection.php.is_some()
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_BALANCER_METADATA_CONTRACT",
            "private worker metadata replacement requires a native Apache proxy site",
        ));
    }
    private_metadata(source, scope, ids, selection)
}

fn private_metadata(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<(BTreeSet<usize>, BTreeSet<String>), Issue> {
    let mut rules = BTreeSet::new();
    let mut names = BTreeSet::new();
    let Some(policy) = selection.balancer_metadata_policy.as_deref() else {
        return Ok((rules, names));
    };
    if policy != "zubio_private_balancer_metadata_v1" {
        return Err(issue(
            scope,
            Some(scope),
            "E_BALANCER_METADATA_CONTRACT",
            "unknown private balancer metadata policy",
        ));
    }
    for r in ids.iter().filter_map(|id| rule(source, *id)) {
        if r.parent != Some(scope)
            || r.block
            || name(source, r) != "header"
            || !matches!(r.code, "R_BEHAVIOR" | "E_VARIABLE" | "E_UNSUPPORTED")
        {
            continue;
        }
        let [always, set, header, value] = args(source, r.id) else {
            continue;
        };
        let header = header.to_ascii_lowercase();
        if always.eq_ignore_ascii_case("always")
            && set.eq_ignore_ascii_case("set")
            && value == "%{BALANCER_WORKER_NAME}e"
            && matches!(
                header.as_str(),
                "x-backend"
                    | "x-backend-server"
                    | "x-proxy-worker"
                    | "x-served-by"
                    | "x-upstream"
                    | "x-upstream-addr"
                    | "x-balancer-worker"
                    | "x-backend-name"
                    | "x-balancer"
            )
        {
            rules.insert(r.id);
            names.insert(header);
        }
    }
    if rules.is_empty()
        || rules.len() > 8
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            name(source, r) == "header"
                && !rules.contains(&r.id)
                && args(source, r.id)
                    .iter()
                    .any(|arg| names.contains(&arg.to_ascii_lowercase()))
        })
    {
        return Err(issue(
            scope,
            Some(scope),
            "E_BALANCER_METADATA_SCOPE",
            "private metadata replacement needs 1..8 ordinary vhost-local diagnostic worker-name headers without other declarations for those names",
        ));
    }
    Ok((rules, names))
}

/// Closed routing projection only: no source declarations are removed from the
/// report. Callers still qualify every physical policy and emit the URL guards.
pub(super) fn projected(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Option<Vec<usize>> {
    project(source, scope, ids, selection).ok()
}

pub(super) fn project(
    source: &Report,
    scope: usize,
    ids: &[usize],
    selection: &Selection,
) -> Result<Vec<usize>, Issue> {
    let mut admin = plan(source, scope, ids, selection)?.ok_or_else(|| {
        issue(
            scope,
            Some(scope),
            "E_WEB_ADMIN_CONTRACT",
            "missing explicit administration contract",
        )
    })?;
    let content: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| {
            !admin.rules.contains(id)
                && !admin.url_rules.contains(id)
                && !admin.private_rules.contains(id)
        })
        .collect();
    let proxies = paths::plan(
        source,
        scope,
        &content,
        selection.balancer_policy.as_deref(),
        selection.websocket_policy.as_deref(),
        selection.proxy_reverse_policy.as_deref(),
    )?;
    admin.bind(source, scope, &content, &proxies)?;
    if !redirects::plan(source, scope, &content)?.is_empty() {
        return Err(issue(
            scope,
            Some(scope),
            "E_WEB_ADMIN_NAMESPACE",
            "administration cannot compete with source redirects",
        ));
    }
    Ok(content)
}

impl Plan {
    pub(super) fn bind(
        &mut self,
        source: &Report,
        scope: usize,
        ids: &[usize],
        proxies: &[paths::Plan],
    ) -> Result<(), Issue> {
        let fail = || {
            issue(
                scope,
                Some(scope),
                "E_WEB_ADMIN_NAMESPACE",
                "administration requires one whole-root HTTP balancer, optional balanced WebSocket upgrade and no unreferenced source groups or competing local handlers",
            )
        };
        let [proxy] = proxies else {
            return Err(fail());
        };
        if !proxy.root_balanced_namespace() {
            return Err(fail());
        }
        let groups: Vec<_> = proxy.groups().collect();
        let definitions: BTreeSet<_> = ids
            .iter()
            .filter_map(|id| rule(source, *id))
            .filter(|r| r.block && r.parent == Some(scope) && name(source, r) == "proxy")
            .map(|r| r.id)
            .collect();
        if groups.is_empty() || groups.iter().map(|g| g.id).collect::<BTreeSet<_>>() != definitions
        {
            return Err(fail());
        }
        self.groups = groups
            .iter()
            .map(|g| g.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if self.groups.len() > 8 {
            return Err(fail());
        }
        Ok(())
    }
    pub(super) fn emit(&self, text: &mut String) -> io::Result<()> {
        for route in &self.routes {
            text.push_str(&format!(
                "\n    route literal {} {{\n",
                crate::config::quote(&route.path)
            ));
            super::emit_access(text, &route.access, true)?;
            if route.manager {
                let groups = self
                    .groups
                    .iter()
                    .map(|g| crate::config::quote(g))
                    .collect::<Vec<_>>()
                    .join(" ");
                text.push_str(&format!("        balancer_manager {groups}\n"));
            } else {
                text.push_str("        server_status\n");
            }
            text.push_str("    }\n");
        }
        Ok(())
    }
}
