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
        .get(&context.route_key()?)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let selected = context.resolved_script.as_deref();
    let info = if let Some(name) = selected {
        if !mapping.approved_scripts.contains(name) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        context
            .target
            .file_path()
            .strip_prefix(name)
            .filter(|tail| mapping.path_info && tail.starts_with('/'))
            .unwrap_or("")
    } else {
        mapping.path_info(context.target.file_path())?
    };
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
    let crate::config::Handler::Fastcgi {
        server_name_policy,
        underscore_headers,
        ..
    } = &site
        .routes
        .get(context.route_key()?.1)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
        .get_ref()
        .handler
    else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let site_meta = context
        .generation
        .sites_meta
        .get(context.site)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let (authority, authority_header) = if let Some(authority) = &context.validated_authority {
        (
            authority.as_str(),
            http::HeaderValue::from_str(authority)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        )
    } else {
        (
            site_meta.origin_authority.as_str(),
            site_meta.origin_authority_header.clone(),
        )
    };
    let headers = proxy::headers::request(
        context.headers.clone(),
        proxy::headers::RequestForward {
            authority: &authority_header,
            public_authority: authority,
            public_authority_header: &authority_header,
            peer: context.client_ip,
            secure: context.secure,
            reuse: false,
            underscore_headers: *underscore_headers,
        },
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
            selected
                .map(|name| mapping.document_root.join(name.trim_start_matches('/')))
                .as_deref()
                .unwrap_or(&mapping.script)
                .to_str()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .to_owned(),
        ),
        (
            "SCRIPT_NAME",
            selected.unwrap_or(&mapping.script_name).to_owned(),
        ),
        (
            "DOCUMENT_ROOT",
            mapping
                .document_root
                .to_str()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                .to_owned(),
        ),
        ("DOCUMENT_URI", context.target.route_path.clone()),
        (
            "QUERY_STRING",
            context
                .rewritten_query
                .as_deref()
                .or_else(|| context.uri.query())
                .unwrap_or("")
                .to_owned(),
        ),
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
            match server_name_policy {
                crate::config::FastcgiServerName::Configured => {
                    origin.host().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                }
                crate::config::FastcgiServerName::ValidatedName => &context.host,
            }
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
        ("REMOTE_ADDR", context.client_ip.to_string()),
        ("REMOTE_PORT", context.endpoints.peer.port().to_string()),
        ("SERVER_ADDR", context.endpoints.local.ip().to_string()),
        ("CONTENT_LENGTH", length.to_string()),
    ] {
        params.insert(name.to_owned(), value.into_bytes());
    }
    // With cgi.fix_pathinfo=0, FPM prefers even an empty PATH_INFO over
    // SCRIPT_NAME when constructing PHP_SELF. Absence represents no extra path.
    if !info.is_empty() {
        params.insert("PATH_INFO".to_owned(), info.as_bytes().to_vec());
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
    for (name, value) in mapping.environment.iter() {
        if params
            .insert(name.clone(), value.as_bytes().to_vec())
            .is_some()
        {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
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
