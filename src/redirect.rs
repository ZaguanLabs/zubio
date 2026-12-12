//! Bounded redirect construction from explicit policy and validated paths.

use crate::{
    config::{Handler, RedirectAuthority, RedirectQuery, Route},
    routing::{self, Target},
};
use http::{HeaderValue, StatusCode, Uri};
use std::borrow::Cow;

fn authority<'a>(
    location: &'a str,
    policy: RedirectAuthority,
    validated_name: Option<&str>,
) -> Result<Cow<'a, str>, StatusCode> {
    if policy == RedirectAuthority::Configured {
        return Ok(Cow::Borrowed(location));
    }
    let name = validated_name
        .filter(|name| crate::config::valid_hostname(name))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let (scheme, rest) = location
        .split_once("://")
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..end]
        .parse::<http::uri::Authority>()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let port = authority
        .port_u16()
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    Ok(Cow::Owned(format!(
        "{scheme}://{name}{port}{}",
        &rest[end..]
    )))
}

pub(crate) fn directory_location(
    origin: &str,
    policy: RedirectAuthority,
    name: &str,
    target: &Target,
    uri: &Uri,
    limit: usize,
) -> Result<HeaderValue, StatusCode> {
    let origin = authority(origin.trim_end_matches('/'), policy, Some(name))?;
    let path = &target.route_path;
    let query = uri.query();
    let bytes = origin
        .len()
        .checked_add(path.len())
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(query.map_or(0, |q| q.len() + 1)))
        .filter(|n| *n <= limit)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut output = String::with_capacity(bytes);
    output.push_str(&origin);
    output.push_str(path);
    output.push('/');
    if let Some(query) = query {
        output.push('?');
        output.push_str(query);
    }
    HeaderValue::from_str(&output).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub(crate) fn location(
    route: &Route,
    target: &Target,
    uri: &Uri,
    validated_name: Option<&str>,
    limit: usize,
) -> Result<HeaderValue, StatusCode> {
    let Handler::Redirect {
        location,
        append_path,
        query,
        authority_policy,
        ..
    } = &route.handler
    else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let location = authority(location, *authority_policy, validated_name)?;
    let path = append_path.then(|| routing::canonical_redirect_path(target));
    let suffix = match path.as_deref() {
        Some(path) => path
            .strip_prefix(
                route
                    .prefix
                    .as_deref()
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
            )
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
        None => "",
    };
    let query = if *query == RedirectQuery::PreserveIfAbsent && !location.contains('?') {
        uri.query()
    } else {
        None
    };
    let bytes = location
        .len()
        .checked_add(suffix.len())
        .and_then(|n| n.checked_add(query.map_or(0, |q| q.len() + 1)))
        .filter(|n| *n <= limit)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    if suffix.is_empty() && query.is_none() {
        return HeaderValue::from_str(&location).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut output = String::with_capacity(bytes);
    output.push_str(&location);
    output.push_str(suffix);
    if let Some(query) = query {
        output.push('?');
        output.push_str(query);
    }
    HeaderValue::from_str(&output).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
