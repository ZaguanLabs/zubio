//! Bounded Accept policy over the existing MIME parser. No User-Agent inference.
use std::sync::OnceLock;

use http::{HeaderMap, StatusCode, header};

static MARKDOWN_MIME: OnceLock<mime_guess::mime::Mime> = OnceLock::new();

fn markdown_mime() -> Result<&'static mime_guess::mime::Mime, StatusCode> {
    if let Some(mime) = MARKDOWN_MIME.get() {
        return Ok(mime);
    }
    let parsed: mime_guess::mime::Mime = "text/markdown; charset=utf-8"
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(MARKDOWN_MIME.get_or_init(|| parsed))
}

fn fields(value: &str, separator: u8, maximum: usize) -> Result<Vec<&str>, StatusCode> {
    let mut result = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, byte) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte == separator {
            if result.len() >= maximum {
                return Err(StatusCode::BAD_REQUEST);
            }
            result.push(value[start..index].trim_matches([' ', '\t']));
            start = index + 1;
        }
    }
    if quoted || escaped || result.len() >= maximum {
        return Err(StatusCode::BAD_REQUEST);
    }
    result.push(value[start..].trim_matches([' ', '\t']));
    Ok(result)
}
pub(crate) fn quality(value: &str) -> Result<u16, StatusCode> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    match whole {
        "0" => Ok(fraction
            .bytes()
            .zip([100, 10, 1])
            .map(|(b, place)| u16::from(b - b'0') * place)
            .sum()),
        "1" if fraction.bytes().all(|b| b == b'0') => Ok(1000),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

struct Range {
    mime: mime_guess::mime::Mime,
    quality: u16,
}
pub(crate) struct Accept {
    ranges: Vec<Range>,
    markdown_quality: u16,
    explicit: bool,
}
impl Accept {
    pub(crate) fn for_request(
        headers: &HeaderMap,
        format: Option<&str>,
    ) -> Result<Self, StatusCode> {
        match format {
            Some("md" | "html") => Ok(Self {
                ranges: Vec::new(),
                markdown_quality: 1000,
                explicit: format == Some("md"),
            }),
            _ => Self::parse(headers),
        }
    }

    pub(crate) fn parse(headers: &HeaderMap) -> Result<Self, StatusCode> {
        let mut ranges = Vec::new();
        let mut count = 0;
        for line in headers.get_all(header::ACCEPT) {
            let line = line.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            for range in fields(line, b',', 128)? {
                count += 1;
                if count > 128 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if range.is_empty() {
                    continue;
                }
                let parts = fields(range, b';', 17)?;
                // Canonical OWS avoids the pinned MIME parser's UTF-8 shortcut
                // assuming an unquoted charset when another parameter follows.
                let mime: mime_guess::mime::Mime = parts
                    .join(";")
                    .parse()
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if mime.type_().as_str() == "*" && mime.subtype().as_str() != "*" {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let (mut q, mut seen) = (1000, false);
                for parameter in parts.iter().skip(1) {
                    let (name, value) = parameter.split_once('=').ok_or(StatusCode::BAD_REQUEST)?;
                    if name.trim_matches([' ', '\t']).eq_ignore_ascii_case("q") {
                        if seen {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        seen = true;
                        q = quality(value.trim_matches([' ', '\t']))?;
                    }
                }
                ranges.push(Range { mime, quality: q });
            }
        }
        if ranges.is_empty() {
            return Ok(Self {
                ranges,
                markdown_quality: 0,
                explicit: false,
            });
        }
        let markdown = markdown_mime()?;
        let explicit = ranges.iter().any(|r| {
            r.quality > 0
                && r.mime.type_() == markdown.type_()
                && r.mime.subtype() == markdown.subtype()
                && parameters_match(&r.mime, markdown)
        });
        let markdown_quality = offered_quality(&ranges, markdown);
        Ok(Self {
            ranges,
            markdown_quality,
            explicit,
        })
    }
    pub(crate) fn requests_markdown(&self) -> bool {
        self.explicit && self.markdown_quality > 0
    }
    /// Compare against the real configured fallback MIME, including parameters.
    pub(crate) fn prefers_markdown(&self, fallback: &str) -> bool {
        self.requests_markdown()
            && fields(fallback, b';', 17)
                .ok()
                .and_then(|parts| parts.join(";").parse::<mime_guess::mime::Mime>().ok())
                .is_some_and(|mime| self.markdown_quality > offered_quality(&self.ranges, &mime))
    }
}
fn parameters_match(range: &mime_guess::mime::Mime, offer: &mime_guess::mime::Mime) -> bool {
    range
        .params()
        .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("q"))
        .all(|(name, value)| {
            offer.get_param(name).is_some_and(|actual| {
                if name.as_str().eq_ignore_ascii_case("charset") {
                    actual.as_str().eq_ignore_ascii_case(value.as_str())
                } else {
                    actual == value
                }
            })
        })
}
fn offered_quality(ranges: &[Range], offer: &mime_guess::mime::Mime) -> u16 {
    let mut chosen: Option<((u8, usize), u16)> = None;
    for range in ranges {
        let specificity = if range.mime.type_().as_str() == "*" {
            0
        } else if range.mime.type_() == offer.type_() && range.mime.subtype().as_str() == "*" {
            1
        } else if range.mime.type_() == offer.type_() && range.mime.subtype() == offer.subtype() {
            2
        } else {
            continue;
        };
        if !parameters_match(&range.mime, offer) {
            continue;
        }
        let rank = (
            specificity,
            range
                .mime
                .params()
                .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("q"))
                .count(),
        );
        chosen = match chosen {
            Some((old, q)) if old > rank => Some((old, q)),
            Some((old, q)) if old == rank => Some((old, q.min(range.quality))),
            _ => Some((rank, range.quality)),
        };
    }
    chosen.map_or(0, |(_, q)| q)
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    fn accept(value: &str) -> Result<bool> {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, value.parse()?);
        Ok(Accept::parse(&headers)
            .map_err(|s| s.to_string())?
            .prefers_markdown("text/html"))
    }
    #[test]
    fn negotiation_requires_explicit_preferred_markdown_and_honors_vetoes() -> Result {
        for value in [
            "text/markdown",
            "text/markdown, text/html;q=0.9",
            "TEXT/MARKDOWN; CHARSET=\"UTF-8\";Q=0.75,text/html;q=0.5",
            ",text/markdown,,",
            "text/*;q=0.1,text/markdown;q=0.5",
        ] {
            assert!(accept(value)?, "{value}");
        }
        for value in [
            "",
            "*/*",
            "text/*",
            "text/html,text/markdown",
            "text/markdown;q=0",
            "text/markdown;q=0.1,*/*;q=0.9",
            "text/markdown;q=0,text/*",
            "text/markdown; charset=iso-8859-1",
            "text/markdown;q=0,text/markdown;q=1",
            "text/markdown;q=1,text/markdown;charset=utf-8;q=0",
        ] {
            assert!(!accept(value)?, "{value}");
        }
        assert!(
            !Accept::parse(&HeaderMap::new())
                .map_err(|s| s.to_string())?
                .prefers_markdown("text/html")
        );
        Ok(())
    }
    #[test]
    fn accept_is_bounded_and_rejects_invalid_qualities_instead_of_promoting_them() -> Result {
        for value in [
            "text/markdown;q=2",
            "text/markdown;q=.5",
            "text/markdown;q=0.1234",
            "text/markdown;q=1.001",
            "text/markdown;q=\"1\"",
            "text/markdown;q=0;q=1",
            "*/markdown",
            "text/markdown;note=\"unterminated",
        ] {
            assert!(accept(value).is_err(), "{value}");
        }
        assert!(accept(&vec!["text/markdown"; 129].join(",")).is_err());
        assert!(accept(&format!("text/markdown{}", ";charset=utf-8".repeat(17))).is_err());
        assert!(!accept("text/markdown;q=0.")?);
        assert!(accept("text/markdown;q=1.")?);
        Ok(())
    }
    #[test]
    fn selection_compares_actual_mime_parameters_and_overrides() -> Result {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT,
            "text/markdown;q=0.8,application/json;q=1".parse()?,
        );
        let accept = Accept::parse(&h).map_err(|s| s.to_string())?;
        assert!(!accept.prefers_markdown("application/json"));
        assert!(accept.prefers_markdown("text/html"));
        h.insert(
            header::ACCEPT,
            "text/markdown;q=0.8,text/html;charset=us-ascii;q=1".parse()?,
        );
        let accept = Accept::parse(&h).map_err(|s| s.to_string())?;
        assert!(!accept.prefers_markdown("text/html; charset=us-ascii"));
        assert!(accept.prefers_markdown("text/html; charset=utf-8"));
        Ok(())
    }
    #[test]
    fn multiple_accept_fields_and_quoted_lists_cannot_forge_a_preference() -> Result {
        let mut headers = HeaderMap::new();
        headers.append(header::ACCEPT, "text/html;q=0.1".parse()?);
        headers.append(header::ACCEPT, "text/markdown;q=0.9".parse()?);
        assert!(
            Accept::parse(&headers)
                .map_err(|s| s.to_string())?
                .prefers_markdown("text/html")
        );
        assert!(!accept(
            "text/plain;note=\"x,text/markdown;q=1;y\",text/html"
        )?);
        assert!(accept("text/plain;note=\"x,y;z\",text/markdown")?);
        Ok(())
    }
}
