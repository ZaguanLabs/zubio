use std::{io, sync::Arc};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};

use super::{Generation, empty};
use crate::{
    config::{HeaderOperation, ResponseHeader, ValidatedConfig},
    static_files::Representation,
};

struct Rule {
    name: HeaderName,
    value: Option<HeaderValue>,
    operation: HeaderOperation,
    statuses: Option<Vec<u16>>,
}

pub(super) struct Policies {
    sites: Vec<Vec<Rule>>,
    routes: Vec<((usize, usize), Vec<Rule>)>,
    markdown: Vec<(usize, usize)>,
    markdown_html: Vec<(usize, usize)>,
}

impl Policies {
    #[inline]
    fn route_rules(&self, key: (usize, usize)) -> Option<&Vec<Rule>> {
        if self.routes.len() <= 8 {
            self.routes.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
        } else {
            self.routes
                .binary_search_by_key(&key, |&(k, _)| k)
                .ok()
                .map(|idx| &self.routes[idx].1)
        }
    }

    #[inline]
    fn is_markdown(&self, key: (usize, usize)) -> bool {
        if self.markdown.len() <= 8 {
            self.markdown.contains(&key)
        } else {
            self.markdown.binary_search(&key).is_ok()
        }
    }

    #[inline]
    fn is_markdown_html(&self, key: (usize, usize)) -> bool {
        if self.markdown_html.len() <= 8 {
            self.markdown_html.contains(&key)
        } else {
            self.markdown_html.binary_search(&key).is_ok()
        }
    }

    #[cold]
    pub(super) fn prepare(config: &ValidatedConfig) -> io::Result<Self> {
        fn compile(rules: &[ResponseHeader]) -> io::Result<Vec<Rule>> {
            rules
                .iter()
                .map(|r| {
                    Ok(Rule {
                        name: r.name.parse().map_err(io::Error::other)?,
                        value: r
                            .value
                            .as_ref()
                            .map(|v| v.parse())
                            .transpose()
                            .map_err(io::Error::other)?,
                        operation: r.operation,
                        statuses: r.statuses.clone(),
                    })
                })
                .collect()
        }
        let mut sites = vec![];
        let mut routes = Vec::new();
        let mut markdown = Vec::new();
        let mut markdown_html = Vec::new();
        for (site_index, site) in config.sites().enumerate() {
            sites.push(compile(&site.response_headers)?);
            for (route_index, route) in site.routes.iter().enumerate() {
                if let Some(representation) = route.get_ref().handler.static_representation() {
                    if representation.markdown_variants || representation.html_to_markdown {
                        markdown.push((site_index, route_index));
                    }
                    if representation.markdown_html.is_some() {
                        markdown_html.push((site_index, route_index));
                    }
                }

                if !route.get_ref().response_headers.is_empty() {
                    routes.push((
                        (site_index, route_index),
                        compile(&route.get_ref().response_headers)?,
                    ));
                }
            }
        }
        Ok(Self {
            sites,
            routes,
            markdown,
            markdown_html,
        })
    }

    fn apply_at(&self, site: usize, route: Option<usize>, response: &mut Representation) {
        let rules = self.sites.get(site).into_iter().flatten().chain(
            route
                .and_then(|route| self.route_rules((site, route)))
                .into_iter()
                .flatten(),
        );
        for rule in rules {
            if rule
                .statuses
                .as_ref()
                .is_some_and(|s| !s.contains(&response.status.as_u16()))
            {
                continue;
            }
            match (rule.operation, &rule.value) {
                (HeaderOperation::Remove, _) => {
                    response.headers.remove(&rule.name);
                }
                (HeaderOperation::Set, Some(value)) => {
                    response.headers.insert(rule.name.clone(), value.clone());
                }
                (HeaderOperation::Add, Some(value)) => {
                    response.headers.append(rule.name.clone(), value.clone());
                }
                (HeaderOperation::Prepend, Some(value)) => {
                    let old: Vec<_> = response
                        .headers
                        .get_all(&rule.name)
                        .iter()
                        .cloned()
                        .collect();
                    response.headers.remove(&rule.name);
                    response.headers.append(rule.name.clone(), value.clone());
                    for value in old {
                        response.headers.append(rule.name.clone(), value);
                    }
                }
                _ => {}
            }
        }
    }
}

pub(super) struct Selection {
    pub generation: Arc<Generation>,
    pub site: usize,
    pub route: Option<usize>,
    pub agent_policy: bool,
    pub head: bool,
    pub private_response: bool,
}

impl Selection {
    /// Returns true when the original body must be discarded before commitment.
    pub(super) fn apply(&self, response: &mut Representation) -> bool {
        apply_for_generation(
            &self.generation,
            self.site,
            self.route,
            self.agent_policy,
            self.head,
            self.private_response,
            response,
            false,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_for_generation(
    generation: &Generation,
    site: usize,
    route: Option<usize>,
    agent_policy: bool,
    head: bool,
    private_response: bool,
    response: &mut Representation,
    omit_etag: bool,
) -> bool {
    let local_page = generation.local_errors.apply(site, head, response);
    let private_response = agent_policy || private_response || local_page;
    let policies = &generation.response_headers;
    let charset = generation
        .config
        .sites()
        .nth(site)
        .and_then(|s| s.default_charset.as_deref());
    let had_vary_accept = varies_on(&response.headers, "Accept");
    let markdown = (!policies.markdown.is_empty()
        && route.is_some_and(|route| policies.is_markdown((site, route))))
        || (had_vary_accept
            && !policies.markdown_html.is_empty()
            && route.is_some_and(|route| policies.is_markdown_html((site, route))));
    let no_rules = policies.sites.get(site).is_none_or(Vec::is_empty)
        && (policies.routes.is_empty()
            || route
                .and_then(|route| policies.route_rules((site, route)))
                .is_none_or(Vec::is_empty));
    if no_rules && !markdown && !private_response && !local_page && !omit_etag && charset.is_none()
    {
        return false;
    }
    let limits = generation.config.limits();
    if let Some(label) = charset
        && !response.status.is_informational()
        && !matches!(
            response.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
        && default_charset(&mut response.headers, label, limits.header_bytes as usize).is_err()
    {
        let upstream = route
            .and_then(|route| generation.config.sites().nth(site)?.routes.get(route))
            .is_some_and(|route| match &route.get_ref().handler {
                crate::config::Handler::Proxy { .. }
                | crate::config::Handler::Fastcgi { .. }
                | crate::config::Handler::ApacheFallback { .. } => true,
                #[cfg(feature = "experimental-phpd")]
                crate::config::Handler::Phpd { .. } => true,
                _ => false,
            });
        *response = empty(if upstream {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        });
        policies.apply_at(site, route, response);
        mandatory(response, markdown, private_response);
        return true;
    }
    let vary_encoding = !no_rules
        && response.headers.get_all(header::VARY).iter().any(|v| {
            v.to_str().ok().is_some_and(|s| {
                s.split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("Accept-Encoding"))
            })
        });
    policies.apply_at(site, route, response);
    if vary_encoding && !varies_on(&response.headers, "Accept-Encoding") {
        response
            .headers
            .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if omit_etag && !response.status.is_informational() {
        response.headers.remove(http::header::ETAG);
    }
    mandatory(response, markdown, private_response);
    let bytes = response
        .headers
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
        });
    if response.headers.len() > limits.header_count as usize
        || bytes.is_none_or(|n| n > limits.header_bytes as usize)
    {
        // Drop an uncommitted backend payload and its admission lease. No replay.
        *response = empty(StatusCode::INTERNAL_SERVER_ERROR);
        policies.apply_at(site, route, response);
        if omit_etag {
            response.headers.remove(http::header::ETAG);
        }
        mandatory(response, markdown, private_response);
        return true;
    }
    false
}

/// Metadata-only Apache presence checks, shared by site and legacy proxy policy.
pub(in crate::server) fn default_charset(
    headers: &mut HeaderMap,
    charset: &str,
    limit: usize,
) -> Result<(), StatusCode> {
    if headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .nth(1)
        .is_some()
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return Ok(());
    };
    let value = value.to_str().map_err(|_| StatusCode::BAD_GATEWAY)?;
    let contains = |needle: &[u8]| {
        value
            .as_bytes()
            .windows(needle.len())
            .any(|v| v.eq_ignore_ascii_case(needle))
    };
    if contains(b"charset=") || !(contains(b"text/plain") || contains(b"text/html")) {
        return Ok(());
    }
    let extra = "; charset=".len() + charset.len();
    let size = headers.iter().try_fold(extra, |sum, (name, value)| {
        sum.checked_add(name.as_str().len() + value.as_bytes().len() + 4)
    });
    if size.is_none_or(|size| size > limit) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let output = HeaderValue::from_str(&format!("{value}; charset={charset}"))
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    headers.insert(header::CONTENT_TYPE, output);
    Ok(())
}

fn varies_on(headers: &HeaderMap, field: &str) -> bool {
    headers.get_all(header::VARY).iter().any(|value| {
        value.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|v| v.trim() == "*" || v.trim().eq_ignore_ascii_case(field))
        })
    })
}

fn mandatory(response: &mut Representation, markdown: bool, agent: bool) {
    use http::header;
    if markdown && !varies_on(&response.headers, "Accept") {
        response
            .headers
            .append(header::VARY, HeaderValue::from_static("Accept"));
    }
    if agent {
        protect_private_response(response);
    }
}

pub(super) fn protect_private_response(response: &mut Representation) {
    response
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    for name in [
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
        "surrogate-control",
        "x-accel-expires",
        "expires",
    ] {
        response.headers.remove(name);
    }
}
