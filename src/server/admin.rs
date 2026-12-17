//! Opt-in operational pages. No filesystem, process execution or upstream I/O.
use super::{RequestContext, empty, failure, proxy};
use crate::{
    config::{Handler, Site},
    static_files::Representation,
    streaming::Payload,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, Full};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write, io, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
use zeroize::Zeroizing;

const MAX_PAGE: u32 = 131072;
const SCRIPT: &str = r#"document.querySelectorAll('form').forEach(form=>form.addEventListener('submit',async event=>{event.preventDefault();const result=document.getElementById('result');result.textContent='Applying change…';try{const response=await fetch(location.pathname+'?'+new URLSearchParams(new FormData(form)),{method:'POST',headers:{'X-Zubio-Admin-Token':document.querySelector('meta[name="zubio-token"]').content},body:'',credentials:'same-origin',cache:'no-store',redirect:'error'});if(response.status===204){location.reload();}else{result.textContent='Change rejected ('+response.status+'). Refresh this page before trying again.';}}catch(error){result.textContent='Change failed. Refresh to check the current state.';}}));"#;

pub(super) struct Page {
    groups: BTreeMap<String, Arc<proxy::balancer::Group>>,
    token: Option<Zeroizing<String>>,
    origin: String,
    csp: HeaderValue,
}

#[derive(Serialize)]
struct View<'a> {
    generation: u64,
    frontend_workers: usize,
    connections: usize,
    active_requests: usize,
    upstream_connections: usize,
    balancers: Vec<GroupView<'a>>,
}
#[derive(Serialize)]
struct GroupView<'a> {
    name: &'a str,
    #[serde(flatten)]
    stats: proxy::balancer::Snapshot,
}

impl Page {
    pub(super) fn prepare(
        site: &Site,
        handler: &Handler,
        groups: &BTreeMap<String, Arc<proxy::balancer::Group>>,
    ) -> io::Result<Option<Self>> {
        let names: Vec<&str> = match handler {
            Handler::ServerStatus => site
                .routes
                .iter()
                .flat_map(|r| match &r.get_ref().handler {
                    Handler::Proxy {
                        upstream,
                        websocket_upstream,
                        ..
                    } => Some(upstream.as_str())
                        .into_iter()
                        .chain(websocket_upstream.as_deref()),
                    _ => None.into_iter().chain(None),
                })
                .filter(|name| groups.contains_key(*name))
                .collect(),
            Handler::BalancerManager { balancers } => {
                balancers.iter().map(String::as_str).collect()
            }
            _ => return Ok(None),
        };
        let groups = names
            .into_iter()
            .map(|name| {
                let group = groups
                    .get(name)
                    .ok_or_else(|| failure("admin balancer reference missing"))?;
                Ok((name.to_owned(), group.clone()))
            })
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let token = if matches!(handler, Handler::BalancerManager { .. }) {
            let mut random = Zeroizing::new([0u8; 32]);
            crate::config::ring_provider()
                .secure_random
                .fill(random.as_mut())
                .map_err(|_| failure("admin random source unavailable"))?;
            let mut token = Zeroizing::new(String::with_capacity(64));
            for byte in random.iter() {
                write!(token, "{byte:02x}").map_err(|_| failure("admin token encoding failed"))?;
            }
            Some(token)
        } else {
            None
        };
        let hash_provider = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .ok_or_else(|| failure("admin SHA-256 provider unavailable"))?
            .common
            .hash_provider;
        let hash = STANDARD.encode(hash_provider.hash(SCRIPT.as_bytes()).as_ref());
        let csp = HeaderValue::from_str(&format!("default-src 'none'; img-src data:; script-src 'sha256-{hash}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"))
            .map_err(|_| failure("admin response policy rejected"))?;
        Ok(Some(Self {
            groups,
            token,
            origin: site.public_origin.trim_end_matches('/').to_owned(),
            csp,
        }))
    }

    pub(super) fn validate(&self, context: &RequestContext) -> Result<(), StatusCode> {
        if matches!(context.method, Method::GET | Method::HEAD) {
            return match context.uri.query() {
                None | Some("auto" | "format=json") => Ok(()),
                _ => Err(StatusCode::BAD_REQUEST),
            };
        }
        if context.method != Method::POST || self.token.is_none() {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if context.headers.get_all(header::ORIGIN).iter().count() != 1
            || !self.same_origin(context)
            || context
                .headers
                .get_all("x-zubio-admin-token")
                .iter()
                .count()
                != 1
            || !context.headers.get("x-zubio-admin-token").is_some_and(|v| {
                self.token.as_ref().is_some_and(|token| {
                    v.as_bytes().len() == token.len()
                        && v.as_bytes()
                            .iter()
                            .zip(token.as_bytes())
                            .fold(0u8, |sum, (a, b)| sum | (a ^ b))
                            == 0
                })
            })
            || {
                let mut sec_fetch = context.headers.get_all("sec-fetch-site").iter();
                match (sec_fetch.next(), sec_fetch.next()) {
                    (_, Some(_)) => true,
                    (Some(v), None) => v != "same-origin",
                    (None, None) => false,
                }
            }
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if context
            .headers
            .get(header::CONTENT_LENGTH)
            .map(HeaderValue::as_bytes)
            != Some(b"0")
            || context.headers.contains_key(header::TRANSFER_ENCODING)
            || context.headers.contains_key(header::EXPECT)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        self.update(context).map(|_| ())
    }

    fn same_origin(&self, context: &RequestContext) -> bool {
        let authority = crate::routing::validated_request_authority(
            &context.headers,
            &context.uri,
            context.version,
            &self.origin,
        )
        .ok()
        .and_then(|s| s.parse::<http::uri::Authority>().ok());
        let origin = context
            .headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.ends_with('/'))
            .and_then(|v| v.parse::<http::Uri>().ok());
        match (authority, origin) {
            (Some(authority), Some(origin)) => {
                origin.scheme_str() == Some("https")
                    && origin.path() == "/"
                    && origin.query().is_none()
                    && origin
                        .authority()
                        .is_some_and(|a| !a.as_str().contains('@'))
                    && origin
                        .host()
                        .is_some_and(|host| host.eq_ignore_ascii_case(authority.host()))
                    && origin.port_u16().unwrap_or(443) == authority.port_u16().unwrap_or(443)
            }
            _ => false,
        }
    }

    fn update<'a>(
        &'a self,
        context: &RequestContext,
    ) -> Result<(&'a Arc<proxy::balancer::Group>, usize, bool, u16), StatusCode> {
        let bad = StatusCode::BAD_REQUEST;
        let query = context.uri.query().filter(|s| s.len() <= 512).ok_or(bad)?;
        let mut fields = BTreeMap::new();
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or(bad)?;
            if !matches!(key, "group" | "member" | "enabled" | "weight")
                || fields.insert(key, value).is_some()
            {
                return Err(bad);
            }
        }
        if fields.len() != 4 {
            return Err(bad);
        }
        let group = self
            .groups
            .get(*fields.get("group").ok_or(bad)?)
            .ok_or(bad)?;
        let number = |key| -> Result<u16, StatusCode> {
            let raw = fields.get(key).ok_or(bad)?;
            let number = raw.parse::<u16>().map_err(|_| bad)?;
            if number.to_string() != *raw {
                return Err(bad);
            }
            Ok(number)
        };
        let member = usize::from(number("member")?);
        let enabled = match *fields.get("enabled").ok_or(bad)? {
            "0" => false,
            "1" => true,
            _ => return Err(bad),
        };
        let weight = number("weight")?;
        if !(1..=1000).contains(&weight) || member >= group.snapshot().members.len() {
            return Err(bad);
        }
        Ok((group, member, enabled, weight))
    }

    pub(super) fn secure_headers(&self, response: &mut Representation) {
        for name in [
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-allow-headers",
            "access-control-allow-methods",
        ] {
            response.headers.remove(name);
        }
        response
            .headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        response
            .headers
            .insert(header::CONTENT_SECURITY_POLICY, self.csp.clone());
        response.headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        response
            .headers
            .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        response.headers.insert(
            "cross-origin-resource-policy",
            HeaderValue::from_static("same-origin"),
        );
        response.headers.insert(
            header::ALLOW,
            HeaderValue::from_static(if self.token.is_some() {
                "GET, HEAD, POST"
            } else {
                "GET, HEAD"
            }),
        );
    }

    pub(super) fn respond(&self, context: &RequestContext) -> Result<Representation, StatusCode> {
        self.validate(context)?;
        if context.method == Method::POST {
            if context.generation.retired.is_cancelled() {
                return Err(StatusCode::CONFLICT);
            }
            let (group, member, enabled, weight) = self.update(context)?;
            group.administer(member, enabled, weight)?;
            let mut response = empty(StatusCode::NO_CONTENT);
            response.headers.remove(header::CONTENT_LENGTH);
            self.secure_headers(&mut response);
            return Ok(response);
        }
        let memory = context
            .lease
            .state
            .buffers
            .clone()
            .try_acquire_many_owned(MAX_PAGE + 65536)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let state = &context.lease.state;
        let view = View {
            generation: context.generation.id,
            frontend_workers: state.workers.len(),
            connections: state.limits.connections as usize - state.connections.available_permits(),
            active_requests: state.active_requests(),
            upstream_connections: state.limits.upstream_connections as usize
                - state.upstream_connections.available_permits(),
            balancers: self
                .groups
                .iter()
                .map(|(name, group)| GroupView {
                    name,
                    stats: group.snapshot(),
                })
                .collect(),
        };
        let json = context.uri.query().is_some();
        let output = if json {
            serde_json::to_vec(&view).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        } else {
            self.html(&view)?.into_bytes()
        };
        if output.len() > MAX_PAGE as usize {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut response = empty(StatusCode::OK);
        response.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(if json {
                "application/json"
            } else {
                "text/html; charset=utf-8"
            }),
        );
        response
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(output.len()));
        self.secure_headers(&mut response);
        if context.method != Method::HEAD {
            let body = Bytes::from_owner(Held {
                bytes: output,
                _memory: memory,
            });
            response.payload = Payload::Stream(
                Full::new(body)
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            );
        }
        Ok(response)
    }

    fn html(&self, view: &View<'_>) -> Result<String, StatusCode> {
        let title = if self.token.is_some() {
            "Balancer manager"
        } else {
            "Server status"
        };
        let token_meta = self
            .token
            .as_ref()
            .map(|token| format!("<meta name=\"zubio-token\" content=\"{}\">", token.as_str()))
            .unwrap_or_default();
        let mut page = Bounded::new(format!(
            "<!doctype html><html lang=\"en\"><head>{token_meta}<link rel=\"icon\" href=\"data:,\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title} · Zubio</title><style>body{{font:16px system-ui,sans-serif;margin:2rem auto;padding:0 1rem;max-width:70rem;color:#17212b;background:#f7f9fc}}h1{{margin-bottom:.5rem}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{padding:.7rem;text-align:left;border-bottom:1px solid #d9e0e8}}form{{display:flex;gap:.5rem;flex-wrap:wrap}}input{{width:5rem}}button,input,select{{font:inherit;padding:.3rem}}.scroll{{overflow:auto}}small{{color:#465668}}</style></head><body><header><small>ZUBIO / OPERATIONS</small><h1>{title}</h1><p>Generation {} · {} frontend workers</p></header><main><p>Connections: {} · Active requests: {} · Upstream connections: {}</p><p id=\"result\" role=\"status\"></p>",
            view.generation,
            view.frontend_workers,
            view.connections,
            view.active_requests,
            view.upstream_connections
        ));
        if self.token.is_some() {
            page.push_str("<p>Changes apply to this running generation. Reload or restart restores configured weights and enables all members. Disabling stops new selections; in-flight work can finish. Health checks remain authoritative.</p>");
        }
        for group in &view.balancers {
            let name = escape(group.name);
            page.push_str(&format!("<section><h2>{name}</h2><div class=\"scroll\"><table><thead><tr><th>Member</th><th>Enabled</th><th>Healthy</th><th>Weight</th><th>Selections</th><th>Failures</th>"));
            if self.token.is_some() {
                page.push_str("<th>Administration</th>");
            }
            page.push_str("</tr></thead><tbody>");
            for member in &group.stats.members {
                page.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>",
                    member.member,
                    member.enabled,
                    member.healthy,
                    member.weight,
                    member.selected,
                    member.passive_failures
                ));
                if self.token.is_some() {
                    page.push_str(&format!("<td><form method=\"post\"><input type=\"hidden\" name=\"group\" value=\"{name}\"><input type=\"hidden\" name=\"member\" value=\"{}\"><label>Enabled <select name=\"enabled\"><option value=\"1\" {}>Yes</option><option value=\"0\" {}>No</option></select></label><label>Weight <input name=\"weight\" type=\"number\" min=\"1\" max=\"1000\" value=\"{}\" required></label><button type=\"submit\">Apply</button></form></td>", member.member, if member.enabled { "selected" } else { "" }, if member.enabled { "" } else { "selected" }, member.weight));
                }
                page.push_str("</tr>");
            }
            page.push_str("</tbody></table></div></section>");
        }
        if self.token.is_some() {
            page.push_str(&format!("<script>{SCRIPT}</script>"));
        }
        page.push_str("</main></body></html>");
        page.finish()
    }
}

fn escape(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            _ => c.to_string(),
        })
        .collect()
}
struct Held {
    bytes: Vec<u8>,
    _memory: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct Bounded {
    text: String,
    exceeded: bool,
}
impl Bounded {
    fn new(text: String) -> Self {
        let mut bounded = String::with_capacity(MAX_PAGE as usize);
        let exceeded = text.len() > MAX_PAGE as usize;
        if !exceeded {
            bounded.push_str(&text);
        }
        Self {
            text: bounded,
            exceeded,
        }
    }
    fn push_str(&mut self, text: &str) {
        if self.text.len().saturating_add(text.len()) > MAX_PAGE as usize {
            self.exceeded = true;
        } else if !self.exceeded {
            self.text.push_str(text);
        }
    }
    fn finish(self) -> Result<String, StatusCode> {
        if self.exceeded {
            Err(StatusCode::SERVICE_UNAVAILABLE)
        } else {
            Ok(self.text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operational_html_escapes_labels_and_rejects_output_past_its_reserved_ceiling() {
        assert_eq!(escape("<a x=\"'\">&"), "&lt;a x=&quot;&#39;&quot;&gt;&amp;");
        let mut page = Bounded::new(String::new());
        page.push_str(&"x".repeat(MAX_PAGE as usize));
        assert_eq!(page.text.len(), MAX_PAGE as usize);
        page.push_str("x");
        assert_eq!(page.text.len(), MAX_PAGE as usize);
        assert_eq!(page.finish(), Err(StatusCode::SERVICE_UNAVAILABLE));
    }
}
