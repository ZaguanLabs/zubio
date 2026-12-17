//! Bounded, zero-regex segment-template rewrites for FastCGI front controllers.
//! Every rewrite resolves exclusively to an administrator-approved script path.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastcgiRewrite {
    pub pattern: String,
    pub optional_slash: bool,
    pub if_missing: bool,
    pub script: String,
    pub query: Vec<(String, String)>,
    pub qsa: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SegmentPattern {
    Literal(String),
    Seg,
    Alnum,
    Digits(Option<usize>),
    DelimitedDigits { prefix: String, suffix: String },
    Rest { non_empty: bool },
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledRewrite {
    segments: Vec<SegmentPattern>,
    optional_slash: bool,
    pub if_missing: bool,
    pub script: String,
    query: Vec<(String, String)>,
    qsa: bool,
}

impl FastcgiRewrite {
    pub fn valid(&self) -> bool {
        self.compile().is_some()
    }

    pub(crate) fn compile(&self) -> Option<CompiledRewrite> {
        if self.pattern.is_empty()
            || self.pattern.len() > 256
            || !self.pattern.starts_with('/')
            || self.pattern.contains("//")
            || self.pattern.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || self.query.len() > 8
        {
            return None;
        }
        let body = self.pattern.trim_start_matches('/');
        let mut segments = Vec::new();
        let mut captures = 0usize;
        if !body.is_empty() {
            let parts: Vec<&str> = body.split('/').collect();
            if parts.len() > 16 {
                return None;
            }
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() || matches!(*part, "." | "..") {
                    return None;
                }
                let is_last = idx + 1 == parts.len();
                let seg = if *part == "{seg}" {
                    captures += 1;
                    SegmentPattern::Seg
                } else if *part == "{alnum}" {
                    captures += 1;
                    SegmentPattern::Alnum
                } else if *part == "{digits}" {
                    captures += 1;
                    SegmentPattern::Digits(None)
                } else if let Some(inner) = part
                    .strip_prefix("{digits:")
                    .and_then(|s| s.strip_suffix('}'))
                {
                    let len = inner.parse::<usize>().ok()?;
                    if !(1..=16).contains(&len) {
                        return None;
                    }
                    captures += 1;
                    SegmentPattern::Digits(Some(len))
                } else if *part == "{rest}" || *part == "{rest+}" {
                    if !is_last {
                        return None;
                    }
                    captures += 1;
                    SegmentPattern::Rest {
                        non_empty: *part == "{rest+}",
                    }
                } else if let Some(start) = part.find("{digits}") {
                    let prefix = &part[..start];
                    let suffix = &part[start + "{digits}".len()..];
                    if prefix.contains(['{', '}'])
                        || suffix.contains(['{', '}'])
                        || (prefix.is_empty() && suffix.is_empty())
                    {
                        return None;
                    }
                    captures += 1;
                    SegmentPattern::DelimitedDigits {
                        prefix: prefix.to_owned(),
                        suffix: suffix.to_owned(),
                    }
                } else if part.contains(['{', '}']) {
                    return None;
                } else {
                    SegmentPattern::Literal((*part).to_owned())
                };
                segments.push(seg);
            }
        }
        if captures > 8 {
            return None;
        }
        for (key, value) in &self.query {
            if key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                || value.len() > 256
                || value.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return None;
            }
            let bytes = value.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'$' {
                    let next = *bytes.get(i + 1)?;
                    if !next.is_ascii_digit() {
                        return None;
                    }
                    let slot = usize::from(next - b'0');
                    if slot == 0 || slot > captures {
                        return None;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
        Some(CompiledRewrite {
            segments,
            optional_slash: self.optional_slash,
            if_missing: self.if_missing,
            script: self.script.clone(),
            query: self.query.clone(),
            qsa: self.qsa,
        })
    }
}

impl CompiledRewrite {
    pub(crate) fn matches(&self, path: &str, existing_query: Option<&str>) -> Option<String> {
        let mut trimmed = path.strip_prefix('/')?;
        if self.optional_slash && trimmed.ends_with('/') {
            trimmed = &trimmed[..trimmed.len() - 1];
        }
        if self.segments.is_empty() {
            if !trimmed.is_empty() {
                return None;
            }
            return Some(self.build_query(&[], existing_query));
        }
        let mut captures: Vec<&str> = Vec::new();
        let mut remaining = trimmed;
        for (idx, seg) in self.segments.iter().enumerate() {
            let is_last = idx + 1 == self.segments.len();
            if let SegmentPattern::Rest { non_empty } = seg {
                if *non_empty && remaining.is_empty() {
                    return None;
                }
                captures.push(remaining);
                remaining = "";
                break;
            }
            if remaining.is_empty() {
                return None;
            }
            let (part, rest) = match remaining.find('/') {
                Some(pos) => (&remaining[..pos], &remaining[pos + 1..]),
                None => (remaining, ""),
            };
            if part.is_empty() {
                return None;
            }
            match seg {
                SegmentPattern::Literal(lit) => {
                    if part != lit {
                        return None;
                    }
                }
                SegmentPattern::Seg => captures.push(part),
                SegmentPattern::Alnum => {
                    if !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    {
                        return None;
                    }
                    captures.push(part);
                }
                SegmentPattern::Digits(exact_len) => {
                    if !part.bytes().all(|b| b.is_ascii_digit())
                        || exact_len.is_some_and(|n| part.len() != n)
                    {
                        return None;
                    }
                    captures.push(part);
                }
                SegmentPattern::DelimitedDigits { prefix, suffix } => {
                    let mid = part.strip_prefix(prefix)?.strip_suffix(suffix)?;
                    if mid.is_empty() || !mid.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    captures.push(mid);
                }
                SegmentPattern::Rest { .. } => unreachable!(),
            }
            if is_last && !rest.is_empty() {
                return None;
            }
            remaining = rest;
        }
        if !remaining.is_empty() {
            return None;
        }
        Some(self.build_query(&captures, existing_query))
    }

    fn build_query(&self, captures: &[&str], existing_query: Option<&str>) -> String {
        let mut out = String::new();
        for (key, template) in &self.query {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(key);
            out.push('=');
            let bytes = template.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'$'
                    && let Some(&digit) = bytes.get(i + 1)
                    && digit.is_ascii_digit()
                {
                    let slot = usize::from(digit - b'0');
                    if let Some(val) = slot.checked_sub(1).and_then(|s| captures.get(s)) {
                        encode_query_value(&mut out, val);
                    }
                    i += 2;
                } else {
                    out.push(char::from(bytes[i]));
                    i += 1;
                }
            }
        }
        if self.qsa
            && let Some(q) = existing_query
            && !q.is_empty()
        {
            // Strip client query parameters whose key collides with any validated
            // rewrite parameter (covering raw, percent-decoded, and PHP-normalized
            // keys so neither last-wins nor first-wins parsers can be overridden).
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let raw_key = pair.split_once('=').map_or(pair, |(k, _)| k);
                if self
                    .query
                    .iter()
                    .any(|(k, _)| query_key_collides(raw_key, k))
                {
                    continue;
                }
                if !out.is_empty() {
                    out.push('&');
                }
                out.push_str(pair);
            }
        }
        out
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn rest_has_closing_bracket(rest: &[u8]) -> bool {
    let mut i = 0;
    while let Some(&b) = rest.get(i) {
        if b == b']' {
            return true;
        }
        if b == b'%'
            && let Some(hi) = rest.get(i + 1).copied().and_then(hex_nibble)
            && let Some(lo) = rest.get(i + 2).copied().and_then(hex_nibble)
        {
            if hi * 16 + lo == b']' {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn query_key_collides(raw_key: &str, protected_key: &str) -> bool {
    if raw_key.eq_ignore_ascii_case(protected_key) {
        return true;
    }
    let param_bytes = protected_key.as_bytes();
    let bytes = raw_key.as_bytes();
    let mut exact_pos = 0usize;
    let mut exact_ok = true;
    let mut php_pos = 0usize;
    let mut php_ok = true;
    let mut php_leading = true;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let decoded = if b == b'%'
            && let Some(hi) = bytes.get(i + 1).copied().and_then(hex_nibble)
            && let Some(lo) = bytes.get(i + 2).copied().and_then(hex_nibble)
        {
            i += 3;
            hi * 16 + lo
        } else if b == b'+' {
            i += 1;
            b' '
        } else {
            i += 1;
            b
        };
        if exact_ok {
            if param_bytes
                .get(exact_pos)
                .is_some_and(|p| decoded.eq_ignore_ascii_case(p))
            {
                exact_pos += 1;
            } else {
                exact_ok = false;
            }
        }
        if php_ok {
            if php_leading && decoded == b' ' {
                continue;
            }
            php_leading = false;
            if decoded == b'['
                && php_pos == param_bytes.len()
                && rest_has_closing_bracket(&bytes[i..])
            {
                return true;
            }
            let mapped = match decoded {
                b'.' | b' ' | b'[' => b'_',
                other => other,
            };
            if param_bytes
                .get(php_pos)
                .is_some_and(|p| mapped.eq_ignore_ascii_case(p))
            {
                php_pos += 1;
            } else {
                php_ok = false;
            }
        }
        if !exact_ok && !php_ok {
            return false;
        }
    }
    (exact_ok && exact_pos == param_bytes.len()) || (php_ok && php_pos == param_bytes.len())
}

fn encode_query_value(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = value.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        // Preserve already-validated `%XX` sequences from `Target.route_path`
        // without double-encoding `%` into `%25`.
        if b == b'%'
            && let Some(hi) = bytes.get(i + 1).copied().and_then(hex_nibble)
            && let Some(lo) = bytes.get(i + 2).copied().and_then(hex_nibble)
        {
            out.push('%');
            out.push(char::from(HEX[usize::from(hi)]));
            out.push(char::from(HEX[usize::from(lo)]));
            i += 3;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zrep_and_nextcloud_templates_match_without_regex() {
        let blog = FastcgiRewrite {
            pattern: "/blog/{digits:4}/{digits:2}/{digits:2}/-{digits}-/{rest}".into(),
            optional_slash: true,
            if_missing: false,
            script: "/blog.php".into(),
            query: vec![
                ("file".into(), "$1$2$3-$4".into()),
                ("title".into(), "$5".into()),
            ],
            qsa: true,
        };
        let compiled = blog.compile();
        assert!(compiled.is_some());
        if let Some(c) = compiled {
            assert_eq!(
                c.matches("/blog/2025/05/19/-42-/hello-world/", Some("x=1")),
                Some("file=20250519-42&title=hello-world&x=1".into())
            );
            // Colliding client query keys (raw, encoded, PHP-normalized, array syntax) are stripped.
            assert_eq!(
                c.matches(
                    "/blog/2025/05/19/-42-/hello%20world/",
                    Some("file=evil&%66ile=evil&+file=evil&file[]=evil&title=spoof&keep=ok")
                ),
                Some("file=20250519-42&title=hello%20world&keep=ok".into())
            );
            assert_eq!(c.matches("/blog/202/05/19/-42-/hello", None), None);
        }

        let fallback = FastcgiRewrite {
            pattern: "/{rest}".into(),
            optional_slash: false,
            if_missing: true,
            script: "/index.php".into(),
            query: vec![("p".into(), "$1".into())],
            qsa: true,
        };
        let compiled = fallback.compile();
        assert!(compiled.is_some());
        if let Some(c) = compiled {
            assert_eq!(c.matches("/about/team", None), Some("p=about/team".into()));
            assert_eq!(c.matches("/", None), Some("p=".into()));
        }
    }
}
