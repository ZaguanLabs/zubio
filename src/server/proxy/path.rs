//! Generation-compiled literal path mapping and reverse response references.
use crate::config::{Handler, Route, Site};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use std::{collections::BTreeMap, io, sync::Arc};

pub(in crate::server) struct Policy {
    replacement: Option<(String, String)>,
    reverse: Vec<Reverse>,
    default_charset: Option<String>,
    mime: Option<Arc<super::mime::Table>>,
    omit_etag_extensions: Vec<String>,
    preserve_encoded_slashes: bool,
}

struct Reverse {
    scheme: String,
    authority: String,
    path: String,
    destination: String,
}
impl Policy {
    pub(in crate::server) fn prepare(
        site: &Site,
        route: &Route,
        tables: &BTreeMap<String, Arc<super::mime::Table>>,
    ) -> io::Result<Option<Self>> {
        let Handler::Proxy {
            path_prefix,
            reverse,
            default_charset,
            mime_table,
            omit_etag_extensions,
            ..
        } = &route.handler
        else {
            return Ok(None);
        };
        if path_prefix.is_none()
            && reverse.is_empty()
            && default_charset.is_none()
            && mime_table.is_none()
            && omit_etag_extensions.is_empty()
        {
            return Ok(None);
        }
        let replacement = path_prefix
            .as_ref()
            .map(|destination| {
                Ok::<_, io::Error>((
                    route
                        .prefix
                        .clone()
                        .ok_or_else(|| io::Error::other("proxy source prefix missing"))?,
                    destination.clone(),
                ))
            })
            .transpose()?;
        let reverse = reverse
            .iter()
            .map(|mapping| {
                let from: Uri = mapping
                    .from
                    .parse()
                    .map_err(|_| io::Error::other("proxy reverse URL invalid"))?;
                Ok(Reverse {
                    scheme: from
                        .scheme_str()
                        .ok_or_else(|| io::Error::other("proxy reverse scheme missing"))?
                        .to_owned(),
                    authority: from
                        .authority()
                        .ok_or_else(|| io::Error::other("proxy reverse authority missing"))?
                        .as_str()
                        .to_owned(),
                    path: from.path().to_owned(),
                    destination: format!(
                        "{}{}",
                        site.public_origin.trim_end_matches('/'),
                        mapping.to
                    ),
                })
            })
            .collect::<io::Result<_>>()?;
        Ok(Some(Self {
            preserve_encoded_slashes: site.preserve_encoded_slashes,
            replacement,
            reverse,
            default_charset: default_charset.clone(),
            omit_etag_extensions: omit_etag_extensions.clone(),
            mime: mime_table
                .as_ref()
                .map(|name| {
                    tables
                        .get(name)
                        .cloned()
                        .ok_or_else(|| io::Error::other("proxy MIME reference missing"))
                })
                .transpose()?,
        }))
    }
    pub(super) fn mime_type(&self, path: &str) -> Option<&HeaderValue> {
        self.mime.as_ref()?.lookup(path)
    }
    pub(super) fn omit_etag(&self, path: &str) -> bool {
        if self.omit_etag_extensions.is_empty() {
            return false;
        }
        let filename = path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_start_matches('.');
        let Some((_, extensions)) = filename.split_once('.') else {
            return false;
        };
        extensions.split('.').any(|ext| {
            self.omit_etag_extensions
                .iter()
                .any(|v| ext.eq_ignore_ascii_case(v))
        })
    }
    pub(super) fn request(
        &self,
        path: String,
        limit: usize,
        well_known: &[String],
    ) -> Result<String, StatusCode> {
        let Some((source, destination)) = &self.replacement else {
            return Ok(path);
        };
        let suffix = path.strip_prefix(source).ok_or(StatusCode::BAD_REQUEST)?;
        if destination.len().saturating_add(suffix.len()) > limit {
            return Err(StatusCode::URI_TOO_LONG);
        }
        let output = format!("{destination}{suffix}");
        let mapped =
            crate::routing::target_with_encoded_slashes(&output, self.preserve_encoded_slashes)?;
        let canonical = if self.preserve_encoded_slashes {
            crate::routing::canonical_proxy_path_preserving_slashes(&mapped)?
        } else {
            crate::routing::canonical_proxy_path(&mapped)
        };
        if canonical != output {
            return Err(StatusCode::BAD_REQUEST);
        }
        if crate::routing::protected(mapped.file_path(), well_known) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(output)
    }
    pub(super) fn response(&self, headers: &mut HeaderMap, limit: usize) -> Result<(), StatusCode> {
        if self.reverse.is_empty() {
            return Ok(());
        }
        for name in [
            header::LOCATION,
            header::CONTENT_LOCATION,
            HeaderName::from_static("uri"),
            HeaderName::from_static("destination"),
        ] {
            if !headers.contains_key(&name) {
                continue;
            }
            let mut changed = false;
            let values = headers
                .get_all(&name)
                .iter()
                .map(|value| {
                    let Some(replacement) =
                        value.to_str().ok().and_then(|value| self.rewrite(value))
                    else {
                        return Ok(value.clone());
                    };
                    if replacement.len() > limit {
                        return Err(StatusCode::BAD_GATEWAY);
                    }
                    changed = true;
                    HeaderValue::from_str(&replacement).map_err(|_| StatusCode::BAD_GATEWAY)
                })
                .collect::<Result<Vec<_>, _>>()?;
            if changed {
                headers.remove(&name);
                for value in values {
                    headers.append(&name, value);
                }
            }
        }
        Ok(())
    }
    pub(super) fn charset(&self, headers: &mut HeaderMap, limit: usize) -> Result<(), StatusCode> {
        let Some(charset) = &self.default_charset else {
            return Ok(());
        };
        super::super::response_headers::default_charset(headers, charset, limit)
    }

    fn rewrite(&self, value: &str) -> Option<String> {
        let (reference, fragment) = value
            .split_once('#')
            .map_or((value, None), |(reference, fragment)| {
                (reference, Some(fragment))
            });
        let uri: Uri = reference.parse().ok()?;
        let scheme = uri.scheme_str()?;
        let authority = uri.authority()?.as_str();
        for mapping in &self.reverse {
            if !scheme.eq_ignore_ascii_case(&mapping.scheme)
                || !authority.eq_ignore_ascii_case(&mapping.authority)
            {
                continue;
            }
            let Some(suffix) = uri.path().strip_prefix(&mapping.path) else {
                continue;
            };
            let mut output = format!("{}{suffix}", mapping.destination);
            if let Some(query) = uri.query() {
                output.push('?');
                output.push_str(query);
            }
            if let Some(fragment) = fragment {
                output.push('#');
                output.push_str(fragment);
            }
            return Some(output);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn etag_omission_matches_canonical_filename_extensions_without_body_or_query_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut p = policy();
        p.omit_etag_extensions = vec!["shtml".into()];
        for (raw, expected) in [
            ("/page.shtml", true),
            ("/page.SHTML", true),
            ("/page.shtml.txt", true),
            ("/page..shtml", true),
            ("/page%2eshtml", true),
            ("/page.%73html", true),
            ("/page.shtml/extra", false),
            ("/directory.shtml/page.txt", false),
            ("/page.shtml/", false),
            ("/page.shtmlx", false),
            ("/page.shtml;extra", false),
            ("/page%252eshtml", false),
        ] {
            let target = crate::routing::target(raw).map_err(|e| e.to_string())?;
            assert_eq!(
                p.omit_etag(&crate::routing::canonical_proxy_path(&target)),
                expected,
                "{raw}"
            );
        }
        p.omit_etag_extensions.clear();
        assert!(!p.omit_etag("/page.shtml"));
        Ok(())
    }
    fn policy() -> Policy {
        Policy {
            preserve_encoded_slashes: false,
            default_charset: None,
            mime: None,
            omit_etag_extensions: vec![],
            replacement: Some(("/app/".into(), "/private/".into())),
            reverse: vec![Reverse {
                scheme: "http".into(),
                authority: "origin.internal:8080".into(),
                path: "/private/".into(),
                destination: "https://public.test/app/".into(),
            }],
        }
    }
    #[test]
    fn replacement_preserves_encoded_suffix_and_enforces_output_bound() {
        let policy = policy();
        assert_eq!(
            policy.request("/app/a%20b".into(), 100, &[]),
            Ok("/private/a%20b".into())
        );
        assert_eq!(
            policy.request("/other/a".into(), 100, &[]),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            policy.request("/app/a".into(), 3, &[]),
            Err(StatusCode::URI_TOO_LONG)
        );
    }
    #[test]
    fn partial_segment_replacement_cannot_introduce_dot_segments_or_hidden_paths() {
        let mut policy = policy();
        policy.replacement = Some(("/app".into(), "/".into()));
        for path in ["/app../private", "/app./private", "/app//private"] {
            assert_eq!(
                policy.request(path.into(), 100, &[]),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        assert_eq!(
            policy.request("/app.env".into(), 100, &[]),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(policy.request("/appok".into(), 100, &[]), Ok("/ok".into()));
    }
    #[test]
    fn reverse_matches_origin_and_path_and_preserves_query_and_fragment() {
        let policy = policy();
        for (input, expected) in [
            (
                "http://origin.internal:8080/private/a%20b?q=%25#part",
                Some("https://public.test/app/a%20b?q=%25#part"),
            ),
            (
                "http://ORIGIN.internal:8080/private/?",
                Some("https://public.test/app/?"),
            ),
            ("https://origin.internal:8080/private/a", None),
            ("http://origin.internal:8080.evil/private/a", None),
            ("http://origin.internal:8081/private/a", None),
            ("http://origin.internal:8080/private-other/a", None),
            ("http://user@origin.internal:8080/private/a", None),
            ("/private/a", None),
        ] {
            assert_eq!(policy.rewrite(input).as_deref(), expected, "{input}");
        }
    }
    #[test]
    fn reverse_keeps_repeated_values_and_unrelated_headers()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = policy();
        let mut headers = HeaderMap::new();
        for name in ["location", "content-location", "uri", "destination"] {
            headers.append(name, "http://origin.internal:8080/private/a".parse()?);
            headers.append(name, "https://unrelated.test/a".parse()?);
        }
        headers.insert("link", "<http://origin.internal:8080/private/a>".parse()?);
        policy
            .response(&mut headers, 8192)
            .map_err(|s| s.to_string())?;
        for name in ["location", "content-location", "uri", "destination"] {
            let values = headers.get_all(name).iter().collect::<Vec<_>>();
            assert_eq!(values.len(), 2);
            assert_eq!(values[0], "https://public.test/app/a");
            assert_eq!(values[1], "https://unrelated.test/a");
        }
        assert_eq!(headers["link"], "<http://origin.internal:8080/private/a>");
        for name in ["location", "content-location", "uri", "destination"] {
            let mut headers = HeaderMap::new();
            headers.insert(name, "http://origin.internal:8080/private/a".parse()?);
            assert_eq!(
                policy.response(&mut headers, 3),
                Err(StatusCode::BAD_GATEWAY)
            );
        }
        Ok(())
    }

    #[test]
    fn default_charset_preserves_apache_presence_checks_and_header_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = policy();
        policy.default_charset = Some("UTF-8".into());
        for (input, expected) in [
            ("text/plain", "text/plain; charset=UTF-8"),
            ("TEXT/HTML", "TEXT/HTML; charset=UTF-8"),
            (
                "text/plain; format=flowed",
                "text/plain; format=flowed; charset=UTF-8",
            ),
            (
                "text/html; CHARSET=iso-8859-1",
                "text/html; CHARSET=iso-8859-1",
            ),
            (
                "text/plain; note=charset=other",
                "text/plain; note=charset=other",
            ),
            ("application/json", "application/json"),
            (
                "application/x-test; note=text/html",
                "application/x-test; note=text/html; charset=UTF-8",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, input.parse()?);
            policy
                .charset(&mut headers, 8192)
                .map_err(|s| s.to_string())?;
            assert_eq!(headers[header::CONTENT_TYPE], expected);
        }
        let mut headers = HeaderMap::new();
        policy
            .charset(&mut headers, 8192)
            .map_err(|s| s.to_string())?;
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        headers.insert(header::CONTENT_TYPE, "text/plain".parse()?);
        let exact = "content-type".len() + "text/plain; charset=UTF-8".len() + 4;
        assert_eq!(
            policy.charset(&mut headers, exact - 1),
            Err(StatusCode::BAD_GATEWAY)
        );
        policy
            .charset(&mut headers, exact)
            .map_err(|s| s.to_string())?;
        headers.append(header::CONTENT_TYPE, "text/html".parse()?);
        assert_eq!(
            policy.charset(&mut headers, 8192),
            Err(StatusCode::BAD_GATEWAY)
        );
        headers.clear();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_bytes(b"text/plain; note=\xff")?,
        );
        assert_eq!(
            policy.charset(&mut headers, 8192),
            Err(StatusCode::BAD_GATEWAY)
        );
        policy.default_charset = None;
        policy
            .charset(&mut headers, 8192)
            .map_err(|s| s.to_string())?;
        assert_eq!(
            headers[header::CONTENT_TYPE].as_bytes(),
            b"text/plain; note=\xff"
        );
        Ok(())
    }
}
