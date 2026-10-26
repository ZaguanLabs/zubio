//! Bounded redirect construction from explicit policy and validated paths.

use crate::{
    config::{Handler, RedirectQuery, Route},
    routing::{self, Target},
};
use http::{HeaderValue, StatusCode, Uri};

pub(crate) fn location(
    route: &Route,
    target: &Target,
    uri: &Uri,
    limit: usize,
) -> Result<HeaderValue, StatusCode> {
    let Handler::Redirect {
        location,
        append_path,
        query,
        ..
    } = &route.handler
    else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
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
    let mut output = String::with_capacity(bytes);
    output.push_str(location);
    output.push_str(suffix);
    if let Some(query) = query {
        output.push('?');
        output.push_str(query);
    }
    HeaderValue::from_str(&output).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
