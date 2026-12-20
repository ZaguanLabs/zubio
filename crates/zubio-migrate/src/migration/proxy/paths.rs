//! Explicit bounded Apache literal HTTP/WebSocket path policy.
use super::{
    access, apache_reuse, apache_target, args, balancers, closed_pool, emit_access, emit_endpoint,
    emit_headers, http_target, issue, name, numeric_table, parent_name, response_headers, rule,
    scalar, scalar_identical, value, websocket,
};
use crate::{
    config::{self, Endpoint},
    discovery::{Report, Rule, SourceKind},
    migration::Issue,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
};

pub(super) struct Plan {
    pub path: String,
    pub exact: bool,
    pub original: bool,
    pub pass_rule: usize,
    target_path: String,
    target_url: String,
    target: Target,
    upgrade: Option<Target>,
    authority_policy: config::ProxyAuthority,
    websocket: bool,
    reverse: Vec<config::ProxyReverse>,
    pub rules: BTreeSet<usize>,
    access: config::Access,
    pub access_rules: BTreeSet<usize>,
    response_headers: Vec<config::ResponseHeader>,
    pub header_rules: BTreeSet<usize>,
}

enum Target {
    Direct {
        endpoint: Endpoint,
        authority: String,
        pool: config::Pool,
    },
    Balanced(Arc<balancers::Plan>),
}
impl Target {
    fn reuse(&self) -> bool {
        match self {
            Self::Direct { pool, .. } => pool.reuse,
            Self::Balanced(_) => true,
        }
    }
}

impl Plan {
    pub(super) fn set_literal_pool(&mut self, options: config::Pool) -> bool {
        if !self.unchanged_root_http() {
            return false;
        }
        if let Target::Direct { pool, .. } = &mut self.target {
            *pool = options;
            true
        } else {
            false
        }
    }

    pub(super) fn apply_pool_options(&mut self, opts: &super::http_pool::RulePoolOptions) {
        if let Target::Direct { pool, .. } = &mut self.target {
            *pool = opts.pool.clone();
        }
        if opts.nocanon {
            self.original = true;
        }
        if opts.upgrade_websocket {
            self.websocket = true;
        }
    }

    pub(super) fn inherit_balanced_response_timeout(&mut self, seconds: u32) {
        for target in std::iter::once(&mut self.target).chain(self.upgrade.iter_mut()) {
            if let Target::Balanced(group) = target {
                Arc::make_mut(group).inherit_response_timeout(seconds);
            }
        }
    }

    pub(super) fn append_headers(
        &mut self,
        headers: &[config::ResponseHeader],
        rules: &BTreeSet<usize>,
    ) {
        for h in headers {
            self.response_headers.push(config::ResponseHeader {
                name: h.name.clone(),
                operation: h.operation,
                value: h.value.clone(),
                statuses: h.statuses.clone(),
            });
        }
        self.header_rules.extend(rules.iter().copied());
    }

    pub(super) fn inherit_response_timeout(&mut self, seconds: u32) {
        for target in std::iter::once(&mut self.target).chain(self.upgrade.iter_mut()) {
            match target {
                Target::Direct { pool, .. } => {
                    pool.response_timeout_seconds.get_or_insert(seconds);
                }
                Target::Balanced(group) => {
                    Arc::make_mut(group).inherit_response_timeout(seconds);
                }
            }
        }
    }

    pub(super) fn root_http_with_optional_ws(&self) -> bool {
        self.path == "/" && self.target_path == "/" && matches!(self.target, Target::Direct { .. })
    }

    pub(super) fn root_any_http(&self) -> bool {
        self.path == "/" && self.target_path == "/"
    }
    pub(super) fn target_url_is_ws(&self) -> bool {
        self.target_url.starts_with("ws://")
    }

    pub(super) fn groups(&self) -> impl Iterator<Item = &balancers::Plan> {
        std::iter::once(&self.target)
            .chain(self.upgrade.iter())
            .filter_map(|target| match target {
                Target::Balanced(group) => Some(group.as_ref()),
                _ => None,
            })
    }

    pub(super) fn root_balanced_namespace(&self) -> bool {
        self.path == "/"
            && self.target_path == "/"
            && matches!(&self.target,Target::Balanced(group) if !group.websocket)
            && self
                .upgrade
                .as_ref()
                .is_none_or(|target| matches!(target, Target::Balanced(_)))
    }

    pub(super) fn set_fixed_host(&mut self, fixed_host: &str) -> bool {
        if !self.unchanged_root_http() {
            return false;
        }
        let Target::Direct { authority, .. } = &mut self.target else {
            return false;
        };
        *authority = fixed_host.to_owned();
        self.authority_policy = config::ProxyAuthority::Configured;
        true
    }

    pub(super) fn unchanged_root_http(&self) -> bool {
        self.fixed_root_http() && self.target_path == "/"
    }
    pub(super) fn close_pool(&mut self) {
        for target in std::iter::once(&mut self.target).chain(self.upgrade.iter_mut()) {
            match target {
                Target::Direct { pool, .. } => {
                    pool.reuse = false;
                    pool.idle_connections = 0;
                }
                Target::Balanced(group) => Arc::make_mut(group).close_pools(),
            }
        }
    }
    pub(super) fn fixed_root_http(&self) -> bool {
        self.path == "/"
            && !self.websocket
            && self.upgrade.is_none()
            && matches!(self.target, Target::Direct { .. })
    }
    pub(super) fn direct_endpoints(&self) -> Option<Vec<&Endpoint>> {
        std::iter::once(&self.target)
            .chain(self.upgrade.iter())
            .map(|target| match target {
                Target::Direct { endpoint, .. } => Some(endpoint),
                Target::Balanced(_) => None,
            })
            .collect()
    }
}

pub(super) fn target(input: &str) -> Option<(Endpoint, String, String, bool)> {
    let uri: http::Uri = input.parse().ok()?;
    let websocket = match uri.scheme_str()? {
        "http" => false,
        "ws" => true,
        _ => return None,
    };
    let path = uri.path();
    if !config::valid_redirect_prefix(path) || uri.query().is_some() || input.contains('#') {
        return None;
    }
    let url = if websocket {
        format!("http://{}", input.strip_prefix("ws://")?)
    } else {
        input.to_owned()
    };
    let (_, authority) = http_target(&url, path)?;
    let (endpoint, authority) = apache_target(&format!("http://{authority}/"))?;
    Some((endpoint, authority, path.to_owned(), websocket))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache
        || r.block
        || parent_name(source, r).as_deref() != Some("virtualhost")
    {
        return false;
    }
    let a = args(source, r.id);
    match name(source, r).as_str() {
        "proxypass" => {
            (2..=3).contains(&a.len())
                && config::valid_redirect_prefix(&a[0])
                && (target(&a[1]).is_some() || balancers::identifier(&a[1]).is_some())
                && apache_reuse(a).is_some()
        }
        "proxypassreverse" => {
            a.len() == 2
                && config::valid_redirect_prefix(&a[0])
                && (reverse_reference(&a[1]) || balancers::identifier(&a[1]).is_some())
        }
        _ => false,
    }
}

// Response metadata only. Unlike target(), this never constructs an endpoint
// or grants access to an address. The native runtime repeats these constraints.
fn reverse_reference(input: &str) -> bool {
    input.len() <= 8192
        && !input.contains('#')
        && input.parse::<http::Uri>().ok().is_some_and(|uri| {
            matches!(uri.scheme_str(), Some("http" | "https" | "ws" | "wss"))
                && uri
                    .authority()
                    .is_some_and(|a| config::valid_authority(a.as_str()))
                && uri.query().is_none()
                && config::valid_redirect_prefix(uri.path())
        })
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    balancer_policy: Option<&str>,
    websocket_policy: Option<&str>,
    reverse_policy: Option<&str>,
) -> Result<Vec<Plan>, Issue> {
    plan_with_options(
        source,
        scope,
        ids,
        balancer_policy,
        websocket_policy,
        reverse_policy,
        false,
    )
}

pub(super) fn plan_with_options(
    source: &Report,
    scope: usize,
    ids: &[usize],
    balancer_policy: Option<&str>,
    websocket_policy: Option<&str>,
    reverse_policy: Option<&str>,
    v2_headers: bool,
) -> Result<Vec<Plan>, Issue> {
    let levels = [None, Some(scope)];
    let fail = |rule, code, reason| issue(scope, rule, code, reason);
    if value(
        source,
        scalar(source, scope, ids, "proxyrequests", &levels)?,
    )
    .is_some_and(|v| !v.eq_ignore_ascii_case("off"))
    {
        return Err(fail(
            None,
            "E_PROXY_POLICY",
            "forward proxying cannot be enabled",
        ));
    }
    let authority_policy = match value(
        source,
        scalar_identical(source, scope, ids, "proxypreservehost", &levels)?,
    ) {
        None => config::ProxyAuthority::Configured,
        Some(v) if v.eq_ignore_ascii_case("off") => config::ProxyAuthority::Configured,
        Some(v) if v.eq_ignore_ascii_case("on") => config::ProxyAuthority::ValidatedRequest,
        _ => {
            return Err(fail(
                None,
                "E_PROXY_POLICY",
                "unresolved Host preservation policy",
            ));
        }
    };
    let ws_location = super::tuning::websocket_location_plan(source, scope, ids, websocket_policy)?;
    let declarations: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| {
            matches!(name(source, r).as_str(), "proxypass" | "proxypassreverse")
                && !ws_location
                    .as_ref()
                    .is_some_and(|ws| ws.rules.contains(&r.id))
        })
        .collect();
    if declarations.is_empty() || declarations.iter().any(|r| !supports(source, r)) {
        return Err(fail(
            None,
            "E_PROXY_PATH",
            "literal proxy path contract requires qualified site-local HTTP/WS mappings; exclusions, groups, DNS, arbitrary options and custom contexts remain blocked",
        ));
    }
    let mut result: Vec<Plan> = vec![];
    let mut groups = BTreeMap::<String, Arc<balancers::Plan>>::new();
    let mut reverse_used = BTreeSet::new();
    for pass in declarations
        .iter()
        .filter(|r| name(source, r) == "proxypass")
    {
        if result.len() >= 32 {
            return Err(fail(
                Some(pass.id),
                "E_PROXY_PATH",
                "site exceeds 32 literal proxy mappings",
            ));
        }
        let a = args(source, pass.id);
        let reuse = apache_reuse(a) == Some(true);
        let (target_plan, target_path, websocket) = if let Some(identity) =
            balancers::identifier(&a[1])
        {
            if balancer_policy != Some("zubio_balancer_v1") || !reuse {
                return Err(fail(
                    Some(pass.id),
                    "E_BALANCER_CONTRACT",
                    "balancer routes require explicit zubio_balancer_v1 and member-defined pool policy",
                ));
            }
            let group = if let Some(group) = groups.get(identity) {
                group.clone()
            } else {
                let group = Arc::new(balancers::plan(source, scope, ids, &a[1])?);
                groups.insert(identity.to_owned(), group.clone());
                group
            };
            let websocket = group.websocket;
            (Target::Balanced(group), "/".to_owned(), websocket)
        } else {
            let (endpoint, authority, target_path, websocket) = target(&a[1]).ok_or_else(|| {
                fail(
                    Some(pass.id),
                    "E_PROXY_TARGET",
                    "fixed private numeric HTTP/WS target required",
                )
            })?;
            (
                Target::Direct {
                    endpoint,
                    authority,
                    pool: if reuse {
                        config::Pool::default()
                    } else {
                        closed_pool()
                    },
                },
                target_path,
                websocket,
            )
        };
        if result
            .iter()
            .any(|earlier| crate::routing::path_prefix(&a[0], &earlier.path))
        {
            return Err(fail(
                Some(pass.id),
                "E_PROXY_ORDER",
                "an earlier proxy prefix shadows this route; native longest-prefix order cannot replace source first-match behavior",
            ));
        }
        if result
            .iter()
            .any(|earlier| a[1].starts_with(&earlier.target_url) && earlier.target.reuse() != reuse)
        {
            return Err(fail(
                Some(pass.id),
                "E_PROXY_WORKER",
                "shared source workers have conflicting reuse policy",
            ));
        }
        let mut rules = BTreeSet::from([pass.id]);
        if let Target::Balanced(group) = &target_plan {
            rules.extend(group.rules.iter().copied());
        }
        for r in ids.iter().filter_map(|id| rule(source, *id)).filter(|r| {
            matches!(
                name(source, r).as_str(),
                "proxyrequests" | "proxypreservehost"
            )
        }) {
            rules.insert(r.id);
        }
        let access_ids: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !ws_location.as_ref().is_some_and(|ws| ws.rules.contains(id)))
            .collect();
        let (access, access_rules) = access::plan(source, scope, &access_ids, &levels)?;
        let (response_headers, header_rules) =
            response_headers::plan_with_policy(source, scope, ids, &levels, v2_headers)?;
        result.push(Plan {
            path: a[0].clone(),
            exact: false,
            original: false,
            pass_rule: pass.id,
            target_path,
            target_url: a[1].clone(),
            target: target_plan,
            upgrade: None,
            authority_policy,
            websocket,
            reverse: vec![],
            rules,
            access,
            access_rules,
            response_headers,
            header_rules,
        });
    }
    if result.is_empty() {
        return Err(fail(
            None,
            "E_PROXY_REVERSE",
            "proxy policy needs an explicit mapped route",
        ));
    }
    if let Some(ws_loc) = ws_location {
        if result.len() != 1
            || result[0].path != "/"
            || result[0].target_path != "/"
            || result[0].websocket
        {
            return Err(fail(
                None,
                "E_WEBSOCKET_LOCATION",
                "WebSocket <Location /> requires one ordinary HTTP root ProxyPass mapping",
            ));
        }
        let (endpoint, authority, _, ws) = target(&ws_loc.target).ok_or_else(|| {
            fail(
                None,
                "E_WEBSOCKET_LOCATION",
                "literal numeric WS destination required",
            )
        })?;
        if !ws {
            return Err(fail(
                None,
                "E_WEBSOCKET_LOCATION",
                "WebSocket <Location /> destination must use ws://",
            ));
        }
        result[0].rules.extend(ws_loc.rules);
        result[0].websocket = true;
        result[0].upgrade = Some(Target::Direct {
            endpoint,
            authority,
            pool: config::Pool::default(),
        });
    } else if let Some(upgrade) = websocket::plan(source, scope, ids, websocket_policy)? {
        if result.len() != 1
            || result[0].path != "/"
            || result[0].target_path != "/"
            || result[0].websocket
        {
            return Err(fail(
                None,
                "E_WEBSOCKET_REWRITE",
                "Upgrade rewrites currently require one ordinary HTTP root mapping with an unchanged root target; partial routes and overlapping WS policy remain blocking",
            ));
        }
        let target = if let Some(identity) = balancers::identifier(&upgrade.target) {
            if balancer_policy != Some("zubio_balancer_v1") {
                return Err(fail(
                    None,
                    "E_BALANCER_CONTRACT",
                    "WebSocket groups require explicit native balancer policy",
                ));
            }
            let group = if let Some(group) = groups.get(identity) {
                group.clone()
            } else {
                let group = Arc::new(balancers::plan(source, scope, ids, &upgrade.target)?);
                groups.insert(identity.to_owned(), group.clone());
                group
            };
            if !group.websocket {
                return Err(fail(
                    None,
                    "E_WEBSOCKET_REWRITE",
                    "Upgrade rewrite destination group must contain WS members",
                ));
            }
            result[0].rules.extend(group.rules.iter().copied());
            Target::Balanced(group)
        } else {
            let (endpoint, authority, _, ws) = target(&upgrade.target).ok_or_else(|| {
                fail(
                    None,
                    "E_WEBSOCKET_REWRITE",
                    "literal numeric WS destination required",
                )
            })?;
            if !ws {
                return Err(fail(
                    None,
                    "E_WEBSOCKET_REWRITE",
                    "Upgrade rewrite destination must use WS",
                ));
            }
            Target::Direct {
                endpoint,
                authority,
                pool: config::Pool::default(),
            }
        };
        result[0].rules.extend(upgrade.rules);
        result[0].websocket = true;
        result[0].upgrade = Some(target);
    }
    if reverse_policy.is_some_and(|p| p != "zubio_proxy_reverse_aliases_v1")
        || reverse_policy.is_some() && (result.len() != 1 || !result[0].fixed_root_http())
    {
        return Err(fail(
            None,
            "E_PROXY_REVERSE_CONTRACT",
            "reverse aliases require Apache zubio_proxy_reverse_aliases_v1 and one fixed root HTTP mapping without upgrades or balancers",
        ));
    }
    let mut reverse = vec![];
    let mut aliases = 0;
    for r in declarations
        .iter()
        .filter(|r| name(source, r) == "proxypassreverse")
    {
        let a = args(source, r.id);
        let paired = result
            .iter()
            .find(|plan| plan.path == a[0] && plan.target_url == a[1]);
        let Some(paired) = paired else {
            if reverse_policy.is_none() {
                return Err(fail(
                    Some(r.id),
                    "E_PROXY_REVERSE",
                    "unpaired response aliases require explicit zubio_proxy_reverse_aliases_v1; otherwise reverse rules must pair exactly with a qualified route",
                ));
            }
            if !reverse_reference(&a[1]) || !result.iter().any(|p| p.path == a[0]) {
                return Err(fail(
                    Some(r.id),
                    "E_PROXY_REVERSE",
                    "response aliases need a canonical literal HTTP/WS URL and the public prefix of a qualified request mapping",
                ));
            }
            reverse.push(config::ProxyReverse {
                from: a[1].clone(),
                to: a[0].clone(),
            });
            reverse_used.insert(r.id);
            aliases += 1;
            continue;
        };
        match &paired.target {
            Target::Direct { .. } => reverse.push(config::ProxyReverse {
                from: a[1].clone(),
                to: a[0].clone(),
            }),
            Target::Balanced(group) => {
                reverse.extend(group.members.iter().map(|member| config::ProxyReverse {
                    from: member.url.clone(),
                    to: a[0].clone(),
                }))
            }
        }
        reverse_used.insert(r.id);
    }
    if reverse_policy.is_some() && aliases == 0 {
        return Err(fail(
            None,
            "E_PROXY_REVERSE_CONTRACT",
            "reverse alias contract requires at least one unpaired literal response URL; paired tables retain the ordinary proxy path contract",
        ));
    }
    if reverse.len() > 32 {
        return Err(fail(
            None,
            "E_PROXY_REVERSE",
            "expanded virtual-host reverse policy exceeds 32 native references",
        ));
    }
    // Apache reverse rules are a response table for the whole vhost, independent
    // of which ProxyPass selected the request. Keep that table on every proxy.
    for plan in &mut result {
        plan.reverse = reverse
            .iter()
            .map(|mapping| config::ProxyReverse {
                from: mapping.from.clone(),
                to: mapping.to.clone(),
            })
            .collect();
        plan.rules.extend(reverse_used.iter().copied());
    }
    if (groups.is_empty() && balancer_policy.is_some())
        || ids.iter().filter_map(|id| rule(source, *id)).any(|r| {
            balancers::supports(source, r)
                && !groups.values().any(|group| group.rules.contains(&r.id))
        })
    {
        return Err(fail(
            None,
            "E_BALANCER_SCOPE",
            "balancer contract/declarations must have a corresponding qualified native group; unused worker state cannot be discarded",
        ));
    }
    Ok(result)
}

pub(super) fn emit_upstream(
    text: &mut String,
    plan: &Plan,
    name: &str,
    emitted: &mut BTreeSet<usize>,
    tunnels: &super::tunnels::Map,
) -> io::Result<()> {
    emit_target(text, &plan.target, name, emitted, tunnels)?;
    if let Some(target) = &plan.upgrade {
        emit_target(text, target, &format!("{name}_ws"), emitted, tunnels)?;
    }
    Ok(())
}

fn emit_target(
    text: &mut String,
    target: &Target,
    name: &str,
    emitted: &mut BTreeSet<usize>,
    tunnels: &super::tunnels::Map,
) -> io::Result<()> {
    let Target::Direct {
        endpoint,
        authority,
        pool,
    } = target
    else {
        if let Target::Balanced(group) = target
            && emitted.insert(group.id)
        {
            balancers::emit(text, group)?;
        }
        return Ok(());
    };
    text.push_str(&format!(
        "\nupstream {} http {{\n    authority {}\n",
        config::quote(name),
        config::quote(authority)
    ));
    emit_endpoint(text, endpoint)?;
    super::tunnels::emit(text, endpoint, tunnels)?;
    numeric_table(text, 4, "pool", pool)?;
    text.push_str("}\n");
    Ok(())
}

pub(super) struct SiteProxyOptions<'a> {
    pub(super) omit_shtml_etag: bool,
    pub(super) mime_table: Option<&'a str>,
    pub(super) default_charset: Option<&'a str>,
    pub(super) client_ip_header: Option<&'a str>,
    pub(super) forwarded_port_header: bool,
    pub(super) strip_request_headers: &'a [String],
}

pub(super) fn emit_route(
    text: &mut String,
    plan: &Plan,
    name: &str,
    options: &SiteProxyOptions<'_>,
) -> io::Result<()> {
    let directive = if plan.exact { "exact" } else { "route" };
    text.push_str(&format!(
        "\n    {directive} {} {{\n",
        config::quote(&plan.path)
    ));
    emit_headers(
        text,
        8,
        &plan.response_headers,
        !plan.header_rules.is_empty(),
    )?;
    emit_access(text, &plan.access, !plan.access_rules.is_empty())?;
    let ordinary_name = name;
    let name = match &plan.target {
        Target::Balanced(group) => group.name.as_str(),
        _ => name,
    };
    let use_original =
        plan.original && options.mime_table.is_none() && !options.omit_shtml_etag && !plan.exact;
    let request_target = if use_original {
        "original"
    } else {
        "canonical"
    };
    text.push_str(&format!(
        "        proxy {} {{\n            request_target {request_target}\n",
        config::quote(name),
    ));
    if !use_original && !plan.exact {
        text.push_str(&format!(
            "            path_prefix {}\n",
            config::quote(&plan.target_path),
        ));
    }
    text.push_str(&format!(
        "            websocket {}\n            authority_policy {}\n",
        plan.websocket,
        if plan.authority_policy == config::ProxyAuthority::ValidatedRequest {
            "validated_request"
        } else {
            "configured"
        }
    ));
    if !options.strip_request_headers.is_empty() {
        let stripped = options
            .strip_request_headers
            .iter()
            .map(|h| config::quote(h))
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(&format!("            strip_request_headers {stripped}\n"));
    }
    if let Some(target) = &plan.upgrade {
        let name = match target {
            Target::Balanced(group) => group.name.clone(),
            Target::Direct { .. } => format!("{ordinary_name}_ws"),
        };
        text.push_str(&format!(
            "            websocket_upstream {}\n",
            config::quote(&name)
        ));
    }
    for rule in &plan.reverse {
        text.push_str(&format!(
            "            reverse {} {}\n",
            config::quote(&rule.from),
            config::quote(&rule.to)
        ));
    }
    if options.omit_shtml_etag {
        text.push_str("            omit_etag_extensions \"shtml\"\n");
    }
    if let Some(table) = options.mime_table {
        text.push_str(&format!(
            "            mime_table {}\n",
            config::quote(table)
        ));
    }
    if let Some(label) = options.default_charset {
        text.push_str(&format!(
            "            default_charset {}\n",
            config::quote(label)
        ));
    }
    if let Some(header) = options.client_ip_header {
        text.push_str(&format!(
            "            client_ip_header {}\n",
            config::quote(header)
        ));
    }
    if options.forwarded_port_header {
        text.push_str("            forwarded_port_header true\n");
    }
    text.push_str("        }\n    }\n");
    Ok(())
}
