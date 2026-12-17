//! Request-target policy. Protocol parsing remains the HTTP library's job.

mod local_access;
pub(crate) use local_access::check as check_url_access;
pub(crate) use local_access::check_and_guarded as check_and_guarded_url;
pub(crate) use local_access::guarded as guarded_url;

use std::collections::HashMap;

use http::{HeaderMap, StatusCode, Uri, Version, header};

use crate::config::{PrefixMatch, Route, Site};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub route_path: String,
    file_path: Option<String>,
    pub has_dot_segments: bool,
    pub has_encoded_dot_segments: bool,
}

impl Target {
    pub(crate) fn from_file_path(file_path: String) -> Self {
        Self {
            route_path: String::new(),
            file_path: Some(file_path),
            has_dot_segments: false,
            has_encoded_dot_segments: false,
        }
    }

    #[inline]
    pub(crate) fn file_path(&self) -> &str {
        self.file_path.as_deref().unwrap_or(&self.route_path)
    }

    #[inline]
    pub(crate) fn same_paths(&self) -> bool {
        match &self.file_path {
            None => true,
            Some(fp) => fp == &self.route_path,
        }
    }

    pub(crate) fn merge_slashes(&mut self) {
        for path in std::iter::once(&mut self.route_path).chain(self.file_path.iter_mut()) {
            let mut slash = false;
            path.retain(|c| {
                let keep = c != '/' || !slash;
                slash = c == '/';
                keep
            });
        }
    }
}

pub(crate) fn target(path: &str) -> Result<Target, StatusCode> {
    target_with_encoded_slashes(path, false)
}

/// Select only explicit script names, at a complete URL segment boundary.
/// PATH_INFO is application data and never becomes part of SCRIPT_FILENAME.
pub(crate) fn approved_script_name<'a>(
    path: &'a str,
    approved: &std::collections::BTreeSet<String>,
    path_info: bool,
) -> Option<&'a str> {
    if path_info {
        for (end, _) in path.match_indices('/').skip(1) {
            let name = &path[..end];
            if approved.contains(name) {
                return Some(name);
            }
        }
    }
    approved.contains(path).then_some(path)
}

pub(crate) fn target_with_encoded_slashes(
    path: &str,
    preserve: bool,
) -> Result<Target, StatusCode> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let bytes = path.as_bytes();
    // Fast path for clean ASCII paths with no percent-encoding, dot-segments,
    // double slashes, backslashes, control bytes, or query/fragment delimiters.
    let mut clean = true;
    let mut prev = b'/';
    for &byte in &bytes[1..] {
        if byte <= 0x20
            || byte >= 0x7f
            || matches!(byte, b'%' | b'\\' | b'#' | b'?')
            || (byte == b'/' && prev == b'/')
            || (byte == b'.' && prev == b'/')
        {
            clean = false;
            break;
        }
        prev = byte;
    }
    if clean {
        return Ok(Target {
            route_path: path.to_owned(),
            file_path: None,
            has_dot_segments: false,
            has_encoded_dot_segments: false,
        });
    }
    let raw_path = path;
    let mut unreserved = Vec::with_capacity(path.len());
    let mut has_percent = false;
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex);
            let lo = bytes.get(i + 2).copied().and_then(hex);
            let value = hi
                .zip(lo)
                .map(|(hi, lo)| hi * 16 + lo)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if value < 0x20 || value == 0x7f || value == b'\\' || value == b'/' && !preserve {
                return Err(StatusCode::BAD_REQUEST);
            }
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                unreserved.push(value);
            } else {
                has_percent = true;
                unreserved.extend_from_slice(bytes.get(i..i + 3).ok_or(StatusCode::BAD_REQUEST)?);
            }
            i += 3;
        } else {
            if byte <= 0x20 || byte == 0x7f || matches!(byte, b'\\' | b'#' | b'?') {
                return Err(StatusCode::BAD_REQUEST);
            }
            unreserved.push(byte);
            i += 1;
        }
    }
    let path = String::from_utf8(unreserved).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut has_dot_segments = false;
    let mut has_encoded_dot_segments = false;
    for (raw_seg, dec_seg) in raw_path.split('/').skip(1).zip(path.split('/').skip(1)) {
        if matches!(dec_seg, "." | "..") {
            has_dot_segments = true;
            if raw_seg != dec_seg {
                has_encoded_dot_segments = true;
            }
        }
    }
    if path.contains("//") && has_dot_segments {
        // URI empty segments and filesystem separator collapsing can disagree
        // about the parent removed. Reject this ambiguous combination.
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut segments = Vec::with_capacity(8);
    let mut parts = path
        .get(1..)
        .ok_or(StatusCode::BAD_REQUEST)?
        .split('/')
        .peekable();
    while let Some(segment) = parts.next() {
        match segment {
            "." => {
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            ".." => {
                if segments.pop().is_none() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            _ => segments.push(segment),
        }
    }
    let mut route_path = String::with_capacity(path.len());
    route_path.push('/');
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            route_path.push('/');
        }
        route_path.push_str(seg);
    }
    let file_path = if !has_percent {
        if route_path.chars().any(char::is_control) {
            return Err(StatusCode::BAD_REQUEST);
        }
        None
    } else {
        let mut decoded = Vec::with_capacity(route_path.len());
        let mut bytes = route_path.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let hi = bytes.next().and_then(hex).ok_or(StatusCode::BAD_REQUEST)?;
                let lo = bytes.next().and_then(hex).ok_or(StatusCode::BAD_REQUEST)?;
                decoded.push(hi * 16 + lo);
            } else {
                decoded.push(byte);
            }
        }
        let file_path = String::from_utf8(decoded).map_err(|_| StatusCode::BAD_REQUEST)?;
        if file_path.chars().any(char::is_control) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if file_path == route_path {
            None
        } else {
            Some(file_path)
        }
    };
    let effective_file_path = file_path.as_deref().unwrap_or(&route_path);
    // Encoded separators must not create hidden traversal or another decoding
    // layer. Guards below still inspect the fully decoded resource spelling.
    if preserve
        && (effective_file_path.contains('%')
            || effective_file_path.starts_with("//")
            || effective_file_path
                .split('/')
                .any(|p| matches!(p, "." | "..")))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Target {
        route_path,
        file_path,
        has_dot_segments,
        has_encoded_dot_segments,
    })
}

/// Encode the already validated, once-decoded path using RFC 3986 path
/// characters. Canonical proxy mode also merges adjacent path separators.
pub(crate) fn canonical_proxy_path(target: &Target) -> String {
    canonical_path(target, false)
}

pub(crate) fn canonical_proxy_path_preserving_slashes(
    target: &Target,
) -> Result<String, StatusCode> {
    let mut output = String::with_capacity(target.route_path.len());
    let mut slash = false;
    let mut bytes = target.route_path.bytes();
    while let Some(mut byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes.next().ok_or(StatusCode::BAD_REQUEST)?;
            let lo = bytes.next().ok_or(StatusCode::BAD_REQUEST)?;
            byte = hex(hi)
                .zip(hex(lo))
                .map(|(hi, lo)| hi * 16 + lo)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if byte == b'/' {
                output.push('%');
                output.push(char::from(hi));
                output.push(char::from(lo));
                slash = false;
                continue;
            }
        }
        canonical_byte(&mut output, byte, &mut slash, false);
    }
    Ok(output)
}

pub(crate) fn canonical_redirect_path(target: &Target) -> String {
    canonical_path(target, true)
}

fn canonical_path(target: &Target, lowercase_hex: bool) -> String {
    let file_path = target.file_path();
    let mut output = String::with_capacity(file_path.len());
    let mut slash = false;
    for byte in file_path.bytes() {
        canonical_byte(&mut output, byte, &mut slash, lowercase_hex);
    }
    output
}

fn canonical_byte(output: &mut String, byte: u8, slash: &mut bool, lowercase_hex: bool) {
    if byte == b'/' && *slash {
        return;
    }
    *slash = byte == b'/';
    if byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
    {
        output.push(char::from(byte));
    } else {
        output.push('%');
        let digit = |n: u8| {
            char::from(if n < 10 {
                b'0' + n
            } else {
                (if lowercase_hex { b'a' } else { b'A' }) + n - 10
            })
        };
        output.push(digit(byte >> 4));
        output.push(digit(byte & 15));
    }
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn request_authority<'a>(
    headers: &'a HeaderMap,
    uri: &'a Uri,
    version: Version,
) -> Result<&'a str, StatusCode> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = if version == Version::HTTP_2 {
        let authority = uri.authority().ok_or(StatusCode::BAD_REQUEST)?;
        if let Some(host) = host {
            let host = host.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !host.eq_ignore_ascii_case(authority.as_str()) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        authority.as_str()
    } else {
        if uri.scheme().is_some() || uri.authority().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        host.ok_or(StatusCode::BAD_REQUEST)?
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
    };
    if !crate::config::valid_authority(authority) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(authority)
}

#[inline]
pub(crate) fn hostname_cow<'a>(
    headers: &'a HeaderMap,
    uri: &'a Uri,
    version: Version,
) -> Result<std::borrow::Cow<'a, str>, StatusCode> {
    let authority = request_authority(headers, uri, version)?;
    // `request_authority` already validated syntax via `valid_authority`.
    // Extract host directly without a second `Authority::parse`.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: `[::1]` or `[::1]:8080`
        let end = rest.find(']').ok_or(StatusCode::BAD_REQUEST)?;
        &authority[..end + 2]
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        host
    } else {
        authority
    };
    let trimmed = host.trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Ok(std::borrow::Cow::Owned(trimmed.to_ascii_lowercase()))
    } else {
        Ok(std::borrow::Cow::Borrowed(trimmed))
    }
}

#[allow(dead_code)]
pub(crate) fn hostname(
    headers: &HeaderMap,
    uri: &Uri,
    version: Version,
) -> Result<String, StatusCode> {
    Ok(hostname_cow(headers, uri, version)?.into_owned())
}

/// Names were already matched to the owning site. Preserve spelling/aliases,
/// while refusing a client-selected public port outside the declared origin.
pub(crate) fn validated_request_authority(
    headers: &HeaderMap,
    uri: &Uri,
    version: Version,
    origin: &str,
) -> Result<String, StatusCode> {
    let raw = request_authority(headers, uri, version)?;
    let authority = raw
        .parse::<http::uri::Authority>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let origin = origin
        .parse::<Uri>()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let default_port = if origin.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    if authority.port_u16().unwrap_or(default_port) != origin.port_u16().unwrap_or(default_port) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(raw.to_owned())
}

enum ExactRouteMap {
    Small(Box<[(Box<str>, usize)]>),
    Large(HashMap<Box<str>, usize>),
}

impl ExactRouteMap {
    fn from_map(map: HashMap<Box<str>, usize>) -> Self {
        if map.len() <= 4 {
            Self::Small(map.into_iter().collect())
        } else {
            Self::Large(map)
        }
    }

    #[inline]
    fn get(&self, path: &str) -> Option<usize> {
        match self {
            Self::Small(entries) => entries
                .iter()
                .find(|(k, _)| k.as_ref() == path)
                .map(|&(_, v)| v),
            Self::Large(map) => map.get(path).copied(),
        }
    }
}

/// Pre-compiled per-site route dispatch index matching `select()` precedence
/// identically while avoiding O(R * H) linear scans on every request.
pub(crate) struct RouteIndex {
    has_method_routes: bool,
    exact_hosted: HashMap<Box<str>, Vec<usize>>,
    exact_unrestricted: ExactRouteMap,
    prefix_hosted: Box<[usize]>,
    prefix_unrestricted_by_segment: HashMap<Box<str>, Box<[usize]>>,
    prefix_unrestricted_fallback: Box<[usize]>,
}

fn first_segment(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return None;
    }
    Some(match rest.find('/') {
        Some(end) => &rest[..end],
        None => rest,
    })
}

impl RouteIndex {
    pub(crate) fn build(site: &Site) -> Self {
        let mut exact_hosted: HashMap<Box<str>, Vec<usize>> = HashMap::new();
        let mut exact_unrestricted: HashMap<Box<str>, usize> = HashMap::new();
        let mut prefix_hosted: Vec<usize> = Vec::new();
        let mut by_segment: HashMap<Box<str>, Vec<usize>> = HashMap::new();
        let mut fallback: Vec<usize> = Vec::new();

        for (index, entry) in site.routes.iter().enumerate() {
            let route = entry.get_ref();
            let hosted = !route.hosts.is_empty();
            if let Some(exact) = route.exact.as_deref() {
                if hosted {
                    exact_hosted.entry(exact.into()).or_default().push(index);
                } else {
                    // max_by_key breaks ties in favor of the last matching route.
                    exact_unrestricted.insert(exact.into(), index);
                }
            } else if let Some(prefix) = route.prefix.as_deref() {
                if hosted {
                    prefix_hosted.push(index);
                } else if route.prefix_match == PrefixMatch::Segment
                    && let Some(segment) = first_segment(prefix)
                {
                    by_segment.entry(segment.into()).or_default().push(index);
                } else {
                    fallback.push(index);
                }
            }
        }

        let sort_desc = |indices: &mut Vec<usize>| {
            indices.sort_unstable_by(|&a, &b| {
                let la = site.routes[a]
                    .get_ref()
                    .prefix
                    .as_ref()
                    .map_or(0, String::len);
                let lb = site.routes[b]
                    .get_ref()
                    .prefix
                    .as_ref()
                    .map_or(0, String::len);
                lb.cmp(&la).then_with(|| b.cmp(&a))
            });
        };
        sort_desc(&mut prefix_hosted);
        sort_desc(&mut fallback);
        let prefix_unrestricted_by_segment = by_segment
            .into_iter()
            .map(|(k, mut v)| {
                sort_desc(&mut v);
                (k, v.into_boxed_slice())
            })
            .collect();

        let has_method_routes = site
            .routes
            .iter()
            .any(|entry| !entry.get_ref().methods.is_empty());
        Self {
            has_method_routes,
            exact_hosted,
            exact_unrestricted: ExactRouteMap::from_map(exact_unrestricted),
            prefix_hosted: prefix_hosted.into_boxed_slice(),
            prefix_unrestricted_by_segment,
            prefix_unrestricted_fallback: fallback.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn select<'a>(
        &self,
        site: &'a Site,
        path: &str,
        host: &str,
        method: &str,
    ) -> Option<(usize, &'a Route)> {
        if self.has_method_routes {
            return select_for_method(site, path, host, Some(method));
        }
        // 1. Hosted exact routes (highest precedence).
        if !self.exact_hosted.is_empty()
            && let Some(indices) = self.exact_hosted.get(path)
        {
            for &index in indices.iter().rev() {
                let route = site.routes[index].get_ref();
                if route.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    return Some((index, route));
                }
            }
        }
        // 2. Hosted prefix routes (sorted by length desc, index desc).
        if !self.prefix_hosted.is_empty() {
            for &index in &self.prefix_hosted {
                let route = site.routes[index].get_ref();
                if route.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
                    && prefix_matches(route, path)
                {
                    return Some((index, route));
                }
            }
        }
        // 3. Unrestricted exact routes.
        if let Some(index) = self.exact_unrestricted.get(path) {
            return Some((index, site.routes[index].get_ref()));
        }
        // 4. Unrestricted prefix routes: best of segment bucket vs fallback bucket.
        let mut best: Option<(usize, usize, &'a Route)> = None;
        if let Some(segment) = first_segment(path)
            && let Some(indices) = self.prefix_unrestricted_by_segment.get(segment)
        {
            for &index in indices {
                let route = site.routes[index].get_ref();
                if prefix_matches(route, path) {
                    let len = route.prefix.as_ref().map_or(0, String::len);
                    best = Some((len, index, route));
                    break;
                }
            }
        }
        for &index in &self.prefix_unrestricted_fallback {
            let route = site.routes[index].get_ref();
            let len = route.prefix.as_ref().map_or(0, String::len);
            if let Some((best_len, best_idx, _)) = best
                && (len < best_len || (len == best_len && index < best_idx))
            {
                break;
            }
            if prefix_matches(route, path) {
                best = Some((len, index, route));
                break;
            }
        }
        best.map(|(_, index, route)| (index, route))
    }

    #[inline]
    pub(crate) fn select_target<'a>(
        &self,
        site: &'a Site,
        target: &Target,
        host: &str,
        method: &str,
    ) -> Result<Option<(usize, &'a Route)>, StatusCode> {
        let selected = self.select(site, &target.route_path, host, method);
        let file_path = target.file_path();
        if target.same_paths() && !file_path.contains("//") {
            return Ok(selected);
        }
        let resource_path = collapse_slashes(file_path);
        let resource = self.select(site, &resource_path, host, method);
        if selected.map(|(index, _)| index) != resource.map(|(index, _)| index) {
            if let Some((_, route)) = resource
                && non_ascii_exact_match(&target.route_path, &resource_path, route)
            {
                return Ok(resource);
            }
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(selected)
    }
}

#[inline]
fn prefix_matches(route: &Route, path: &str) -> bool {
    route.prefix.as_deref().is_some_and(|prefix| {
        if route.prefix_match == PrefixMatch::Literal {
            path.starts_with(prefix)
        } else {
            path_prefix(path, prefix)
        }
    })
}

/// Explicit host routes precede unrestricted routes. Within each class, exact
/// and longest-path selection retain their usual precedence. Callers pass only
/// the normalized name whose listener/site ownership has already been checked.
pub(crate) fn select_for_method<'a>(
    site: &'a Site,
    path: &str,
    host: &str,
    method: Option<&str>,
) -> Option<(usize, &'a Route)> {
    site.routes
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let route = entry.get_ref();
            if !route.hosts.is_empty() && !route.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
            {
                return None;
            }
            if !route.methods.is_empty() {
                let req_method = method?;
                if !route
                    .methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(req_method))
                {
                    return None;
                }
            }
            if route.exact.as_deref() == Some(path) {
                Some((true, path.len(), !route.methods.is_empty(), index, route))
            } else if route.prefix.as_deref().is_some_and(|prefix| {
                if route.prefix_match == crate::config::PrefixMatch::Literal {
                    path.starts_with(prefix)
                } else {
                    path_prefix(path, prefix)
                }
            }) {
                Some((
                    false,
                    route.prefix.as_ref().map_or(0, String::len),
                    !route.methods.is_empty(),
                    index,
                    route,
                ))
            } else {
                None
            }
        })
        .max_by_key(|(exact, length, method_specific, _, route)| {
            (!route.hosts.is_empty(), *exact, *length, *method_specific)
        })
        .map(|(_, _, _, index, route)| (index, route))
}

/// Every accepted spelling must select the same policy as its once-decoded,
/// separator-collapsed resource path. Preserve the configured routing/forwarding
/// spelling, but never let aliases switch handlers or bypass access guards.
pub(crate) fn select_target_for_method<'a>(
    site: &'a Site,
    target: &Target,
    host: &str,
    method: Option<&str>,
) -> Result<Option<(usize, &'a Route)>, StatusCode> {
    let selected = select_for_method(site, &target.route_path, host, method);
    let file_path = target.file_path();
    if target.same_paths() && !file_path.contains("//") {
        return Ok(selected);
    }
    let resource_path = collapse_slashes(file_path);
    let resource = select_for_method(site, &resource_path, host, method);
    if selected.map(|(index, _)| index) != resource.map(|(index, _)| index) {
        if let Some((_, route)) = resource
            && non_ascii_exact_match(&target.route_path, &resource_path, route)
        {
            return Ok(resource);
        }
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(selected)
}

fn non_ascii_exact_match(route_path: &str, resource_path: &str, route: &Route) -> bool {
    let Some(exact) = route.exact.as_deref() else {
        return false;
    };
    if exact.is_ascii() || route_path.contains("//") {
        return false;
    }
    let bytes = route_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(hi) = bytes.get(i + 1).copied().and_then(hex) else {
                return false;
            };
            let Some(lo) = bytes.get(i + 2).copied().and_then(hex) else {
                return false;
            };
            let value = hi * 16 + lo;
            if value < 0x80 {
                return false;
            }
            decoded.push(value);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    std::str::from_utf8(&decoded).ok() == Some(resource_path)
}

pub(crate) fn collapse_slashes(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains("//") {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut path = path.to_owned();
    let mut slash = false;
    path.retain(|c| {
        let keep = c != '/' || !slash;
        slash = c == '/';
        keep
    });
    std::borrow::Cow::Owned(path)
}

pub fn path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
}

#[inline]
fn ends_with_ascii_ignore_case(haystack: &str, suffix: &str) -> bool {
    let h = haystack.as_bytes();
    let s = suffix.as_bytes();
    h.len() >= s.len() && h[h.len() - s.len()..].eq_ignore_ascii_case(s)
}

fn is_protected_segment(
    index: usize,
    segment: &str,
    path: &str,
    allowed_well_known: &[String],
) -> bool {
    let bytes = segment.as_bytes();
    if bytes.first() == Some(&b'.') {
        return !(index == 0
            && segment == ".well-known"
            && allowed_well_known.iter().any(|p| path_prefix(path, p)));
    }
    if bytes.last() == Some(&b'~') {
        return true;
    }
    if !bytes.contains(&b'.') {
        return false;
    }
    const EXTENSIONS: [&str; 22] = [
        ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".sql", ".sql.gz", ".log",
        ".env", ".sqlite", ".db", ".toml", ".conf", ".ini", ".yaml", ".yml", ".pem", ".key",
        ".p12", ".pfx",
    ];
    if EXTENSIONS
        .iter()
        .any(|e| ends_with_ascii_ignore_case(segment, e))
    {
        return true;
    }
    const NAMES: [&str; 8] = [
        "config.php",
        "wp-config.php",
        "composer.json",
        "composer.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "cargo.lock",
    ];
    NAMES.iter().any(|n| segment.eq_ignore_ascii_case(n))
}

pub fn protected(path: &str, allowed_well_known: &[String]) -> bool {
    path.trim_start_matches('/')
        .split('/')
        .enumerate()
        .any(|(index, segment)| is_protected_segment(index, segment, path, allowed_well_known))
}

/// Checks whether any non-dot segment in a raw request path (after unreserved
/// `%xx` decoding, prior to dot-segment collapsing) names a protected resource.
/// Prevents verbatim proxy forwarding of paths like `/.env/../public`.
pub(crate) fn raw_path_has_protected_segment(raw_path: &str) -> bool {
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%'
            && let Some(hi) = bytes.get(i + 1).copied().and_then(hex)
            && let Some(lo) = bytes.get(i + 2).copied().and_then(hex)
        {
            let value = hi * 16 + lo;
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                decoded.push(value);
            } else {
                decoded.extend_from_slice(&bytes[i..i + 3]);
            }
            i += 3;
        } else {
            decoded.push(byte);
            i += 1;
        }
    }
    let Ok(decoded) = String::from_utf8(decoded) else {
        return true;
    };
    decoded
        .trim_start_matches('/')
        .split('/')
        .enumerate()
        .any(|(index, segment)| {
            !matches!(segment, "." | "..") && is_protected_segment(index, segment, &decoded, &[])
        })
}

pub fn script_source(path: &str) -> bool {
    if !path.as_bytes().contains(&b'.') {
        return false;
    }
    const EXTENSIONS: [&str; 9] = [
        ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar", ".inc",
    ];
    EXTENSIONS
        .iter()
        .any(|e| ends_with_ascii_ignore_case(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_slash_opt_in_preserves_wire_separators_and_decoded_security_views()
    -> Result<(), StatusCode> {
        for (raw, resource, wire) in [
            ("/repo%2Fpart", "/repo/part", "/repo%2Fpart"),
            ("/repo%2fpart", "/repo/part", "/repo%2fpart"),
            ("/a%20b%2Ffile", "/a b/file", "/a%20b%2Ffile"),
            ("/a//b%2Fc", "/a//b/c", "/a/b%2Fc"),
        ] {
            assert!(target(raw).is_err());
            let t = target_with_encoded_slashes(raw, true)?;
            assert_eq!(t.file_path(), resource);
            assert_eq!(canonical_proxy_path_preserving_slashes(&t)?, wire);
        }
        for raw in [
            "/%2Fauthority",
            "/a%2F..%2Fprivate",
            "/a%2F.%2Fb",
            "/%252fadmin",
            "/%2561dmin",
            "/100%25done",
            "/a%5Cb",
            "/a%2Fb%00",
            "/a%2Fb%0a",
            "/a%2Fb%7f",
            "/a%2Fb%",
        ] {
            assert!(target_with_encoded_slashes(raw, true).is_err(), "{raw}");
        }
        for raw in ["/a%2F.env", "/a%2F.git/config", "/a%2Fsettings.conf"] {
            assert!(protected(
                target_with_encoded_slashes(raw, true)?.file_path(),
                &[]
            ));
        }
        Ok(())
    }

    #[test]
    fn decoding_occurs_once_and_cannot_introduce_structural_escapes() -> Result<(), StatusCode> {
        let value = target("/a/%2E%2e/public%20file")?;
        assert_eq!(value.route_path, "/public%20file");
        assert_eq!(value.file_path(), "/public file");
        assert_eq!(target("/%252e%252e/file")?.file_path(), "/%2e%2e/file");
        assert_eq!(target("/a//b")?.route_path, "/a//b");
        for invalid in [
            "/../file",
            "/.%2e/file",
            "/a//../file",
            "/file%2fsecret",
            "/file%5csecret",
            "/%00",
            "/%FF",
            "/%",
            "/%0g",
            "//host/path",
        ] {
            assert!(target(invalid).is_err(), "accepted {invalid}");
        }
        Ok(())
    }

    #[test]
    fn secret_and_script_policies_use_the_filesystem_representation() -> Result<(), StatusCode> {
        assert!(protected(target("/%2eenv")?.file_path(), &[]));
        assert!(protected("/assets/settings.CONF", &[]));
        for suffix in ["save", "sql.gz", "log", "env"] {
            for prefix in ["/", "/assets/", "/.well-known/acme-challenge/"] {
                let path = format!("{prefix}application.{}", suffix.to_ascii_uppercase());
                assert!(
                    protected(&path, &["/.well-known/acme-challenge/".into()]),
                    "{path}"
                );
            }
        }
        assert!(protected("/.well-known/acme-challenge/token", &[]));
        let allowed = vec!["/.well-known/acme-challenge/".into()];
        assert!(!protected("/.well-known/acme-challenge/token", &allowed));
        assert!(protected("/.well-known/acme-challenge/.secret", &allowed));
        assert!(protected("/.well-known/private", &allowed));
        assert!(script_source("/INDEX.PHP"));
        assert!(!path_prefix("/apple", "/app"));
        assert!(path_prefix("/app/child", "/app"));
        Ok(())
    }
}
