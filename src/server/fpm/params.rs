use std::collections::{BTreeMap, BTreeSet};

use http::{StatusCode, header};

use super::super::{RequestContext, proxy};

pub(in crate::server) fn parameters(
    context: &RequestContext,
    length: u64,
) -> Result<Vec<(String, Vec<u8>)>, StatusCode> {
    let mapping = context
        .generation
        .fpm
        .get(&(context.site, context.route))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let info = mapping.path_info(&context.target.file_path)?;
    let site = context
        .generation
        .config
        .sites()
        .nth(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let origin: http::Uri = site
        .public_origin
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let authority = origin
        .authority()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
        .as_str();
    let headers = proxy::headers::request(
        context.headers.clone(),
        authority,
        authority,
        context.lease.peer,
        context.secure,
        false,
    )?;
    let request_uri = match context.uri.query() {
        Some(query) => format!("{}?{query}", context.target.route_path),
        None => context.target.route_path.clone(),
    };
    let mut params = BTreeMap::<String, Vec<u8>>::new();
    for (name, value) in [
        ("GATEWAY_INTERFACE", "CGI/1.1".to_owned()),
        ("SERVER_SOFTWARE", "zubio".to_owned()),
        ("REDIRECT_STATUS", "200".to_owned()),
        (
            "SCRIPT_FILENAME",
            mapping
                .script
                .to_str()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .to_owned(),
        ),
        ("SCRIPT_NAME", mapping.script_name.clone()),
        (
            "DOCUMENT_ROOT",
            mapping
                .document_root
                .to_str()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .to_owned(),
        ),
        ("PATH_INFO", info.to_owned()),
        ("DOCUMENT_URI", context.target.route_path.clone()),
        ("QUERY_STRING", context.uri.query().unwrap_or("").to_owned()),
        ("REQUEST_URI", request_uri),
        ("REQUEST_METHOD", context.method.to_string()),
        (
            "SERVER_PROTOCOL",
            match context.version {
                http::Version::HTTP_10 => "HTTP/1.0",
                http::Version::HTTP_2 => "HTTP/2.0",
                _ => "HTTP/1.1",
            }
            .to_owned(),
        ),
        (
            "HTTPS",
            if context.secure { "on" } else { "off" }.to_owned(),
        ),
        (
            "REQUEST_SCHEME",
            if context.secure { "https" } else { "http" }.to_owned(),
        ),
        (
            "SERVER_NAME",
            origin
                .host()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .to_owned(),
        ),
        (
            "SERVER_PORT",
            origin
                .port_u16()
                .unwrap_or(if origin.scheme_str() == Some("https") {
                    443
                } else {
                    80
                })
                .to_string(),
        ),
        ("REMOTE_ADDR", context.lease.peer.to_string()),
        ("REMOTE_PORT", context.endpoints.peer.port().to_string()),
        ("SERVER_ADDR", context.endpoints.local.ip().to_string()),
        ("CONTENT_LENGTH", length.to_string()),
    ] {
        params.insert(name.to_owned(), value.into_bytes());
    }
    // Detect distinct header names collapsing to the same CGI environment name
    // before combining repeated values of the same actual header.
    let mut environment_names = BTreeSet::new();
    for name in headers.keys() {
        if name == header::CONTENT_LENGTH
            || name == "proxy"
            || name == header::CONNECTION
            || (name == header::AUTHORIZATION && !mapping.authorization)
        {
            continue;
        }
        let environment = if name == header::CONTENT_TYPE {
            "CONTENT_TYPE".to_owned()
        } else {
            format!(
                "HTTP_{}",
                name.as_str().replace('-', "_").to_ascii_uppercase()
            )
        };
        if environment.len() > 256 {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        if environment == "HTTP_PROXY" || !environment_names.insert(environment.clone()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let values: Vec<_> = headers.get_all(name).iter().collect();
        if values.len() > 1
            && (name == header::CONTENT_TYPE
                || name == header::AUTHORIZATION
                || name == header::HOST)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut value = Vec::new();
        for field in values {
            if !value.is_empty() {
                value.extend_from_slice(if name == header::COOKIE { b"; " } else { b", " });
            }
            value.extend_from_slice(field.as_bytes());
        }
        params.insert(environment, value);
    }
    let size = params
        .iter()
        .try_fold(0usize, |size, (name, value)| {
            size.checked_add(name.len())?
                .checked_add(value.len())?
                .checked_add(8)
        })
        .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
    if params.len() > 128 || size > 65536 || params.values().any(|value| value.contains(&0)) {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    Ok(params.into_iter().collect())
}
