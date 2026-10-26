use std::{collections::BTreeMap, io, sync::Arc};

use http::{HeaderName, HeaderValue, StatusCode};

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
    routes: BTreeMap<(usize, usize), Vec<Rule>>,
}

impl Policies {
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
        let mut routes = BTreeMap::new();
        for (site_index, site) in config.sites().enumerate() {
            sites.push(compile(&site.response_headers)?);
            for (route_index, route) in site.routes.iter().enumerate() {
                if !route.get_ref().response_headers.is_empty() {
                    routes.insert(
                        (site_index, route_index),
                        compile(&route.get_ref().response_headers)?,
                    );
                }
            }
        }
        Ok(Self { sites, routes })
    }

    fn apply_at(&self, site: usize, route: Option<usize>, response: &mut Representation) {
        let rules = self.sites.get(site).into_iter().flatten().chain(
            route
                .and_then(|route| self.routes.get(&(site, route)))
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
}

impl Selection {
    /// Returns true when the original body must be discarded before commitment.
    pub(super) fn apply(&self, response: &mut Representation) -> bool {
        let policies = &self.generation.response_headers;
        if policies.sites.get(self.site).is_none_or(Vec::is_empty)
            && self
                .route
                .and_then(|route| policies.routes.get(&(self.site, route)))
                .is_none_or(Vec::is_empty)
        {
            return false;
        }
        policies.apply_at(self.site, self.route, response);
        let limits = self.generation.config.limits();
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
            policies.apply_at(self.site, self.route, response);
            return true;
        }
        false
    }
}
