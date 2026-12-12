//! Immutable local error bodies; an upstream status never opts into replacement.
use crate::{config::ValidatedConfig, static_files::Representation, streaming::Payload};
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use std::io;

pub(super) struct Pages(Vec<((usize, StatusCode), Page)>);
struct Page {
    body: Bytes,
    content_type: HeaderValue,
    length: HeaderValue,
}
impl Pages {
    #[inline]
    fn get(&self, key: (usize, StatusCode)) -> Option<&Page> {
        if self.0.len() <= 8 {
            self.0.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
        } else {
            self.0
                .binary_search_by_key(&key, |&(k, _)| k)
                .ok()
                .map(|idx| &self.0[idx].1)
        }
    }

    pub(super) fn body(&self, site: usize, head: bool, response: &Representation) -> Option<Bytes> {
        (!head && response.local_error)
            .then(|| {
                self.get((site, response.status))
                    .map(|page| page.body.clone())
            })
            .flatten()
    }
    pub(super) fn prepare(config: &ValidatedConfig) -> io::Result<Self> {
        let mut pages = Vec::new();
        for (site, s) in config.sites().enumerate() {
            for p in &s.local_errors {
                let status = StatusCode::from_u16(p.status).map_err(io::Error::other)?;
                let content_type =
                    HeaderValue::from_str(&p.content_type).map_err(io::Error::other)?;
                let length =
                    HeaderValue::from_str(&p.body.len().to_string()).map_err(io::Error::other)?;
                let key = (site, status);
                let page = Page {
                    body: Bytes::copy_from_slice(p.body.as_bytes()),
                    content_type,
                    length,
                };
                if let Some((_, slot)) = pages.iter_mut().find(|(k, _)| *k == key) {
                    *slot = page;
                } else {
                    pages.push((key, page));
                }
            }
        }
        pages.sort_unstable_by_key(|&(k, _)| k);
        Ok(Self(pages))
    }
    pub(super) fn apply(&self, site: usize, head: bool, response: &mut Representation) -> bool {
        if self.0.is_empty() || !response.local_error {
            return false;
        }
        let Some(page) = self.get((site, response.status)) else {
            return false;
        };
        response.headers.remove(header::TRANSFER_ENCODING);
        response
            .headers
            .insert(header::CONTENT_TYPE, page.content_type.clone());
        response
            .headers
            .insert(header::CONTENT_LENGTH, page.length.clone());
        response.payload = if head {
            Payload::Empty
        } else {
            Payload::Bytes(page.body.clone())
        };
        true
    }
}
