#![forbid(unsafe_code)]

use std::io;
use tokio::io::{AsyncWriteExt, duplex};
use zubio_phpd::protocol::{MAX_BODY, Request, Response};

fn request() -> Request {
    Request {
        method: "POST".into(),
        target: "/form?x=1".into(),
        content_type: "application/octet-stream".into(),
        cookie: "session=fixture".into(),
        host: "example.test".into(),
        context: context(),
        body: b"\0binary\xff".to_vec(),
    }
}

#[tokio::test]
async fn version_three_metadata_is_fragmented_counted_and_never_downgraded() -> io::Result<()> {
    use zubio_php_protocol::transfer::{self, RequestHead, ResponseHead};
    let mut r = request();
    r.body.clear();
    let head = RequestHead {
        request: r,
        length: 2 * 1024 * 1024,
    };
    let (mut a, mut b) = duplex(1);
    let writer = tokio::spawn(async move {
        head.write(&mut a, 4 * 1024 * 1024).await?;
        transfer::commit(&mut a).await
    });
    let decoded = RequestHead::read(&mut b, 4 * 1024 * 1024).await?;
    assert_eq!(decoded.length, 2 * 1024 * 1024);
    assert!(decoded.request.body.is_empty());
    transfer::read_commit(&mut b).await?;
    writer.await??;
    for (offset, value) in [(3, b'2'), (4, 2), (5, 1), (6, 1)] {
        let mut bytes = Vec::new();
        decoded.write(&mut bytes, 4 * 1024 * 1024).await?;
        bytes[offset] = value;
        assert!(
            RequestHead::read(&mut bytes.as_slice(), 4 * 1024 * 1024)
                .await
                .is_err()
        );
    }
    let mut header = *b"ZPH3\x01\0\0\0\0\0\0\0\0\0\0\0";
    header[12..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(
        RequestHead::read(&mut header.as_slice(), 4 * 1024 * 1024)
            .await
            .is_err()
    );
    header[12..].fill(0);
    header[8..12].copy_from_slice(&16385u32.to_be_bytes());
    assert!(
        RequestHead::read(&mut header.as_slice(), 4 * 1024 * 1024)
            .await
            .is_err()
    );
    for (status, length, headers, valid) in [
        (200, 2, b"Content-Length: 2\r\n\r\n".as_slice(), true),
        (200, 3, b"Content-Length: 2\r\n\r\n", false),
        (204, 0, b"Content-Length: 0\r\n\r\n", false),
        (204, 1, b"\r\n", false),
        (304, 0, b"Content-Length: 99\r\n\r\n", true),
        (200, 0, b"Transfer-Encoding: chunked\r\n\r\n", false),
    ] {
        let head = ResponseHead {
            response: Response {
                status,
                headers: headers.to_vec(),
                body: vec![],
            },
            length,
        };
        assert_eq!(head.validate(4 * 1024 * 1024, "GET").is_ok(), valid);
    }
    assert!(
        ResponseHead {
            response: Response {
                status: 200,
                headers: b"\r\n".to_vec(),
                body: vec![]
            },
            length: 1
        }
        .validate(4 * 1024 * 1024, "HEAD")
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn webdav_methods_roundtrip_without_accepting_arbitrary_or_unsafe_verbs() -> io::Result<()> {
    for method in [
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "REPORT",
        "MKCALENDAR",
        "ACL",
        "SEARCH",
    ] {
        let mut request = request();
        request.method = method.into();
        let (mut a, mut b) = duplex(32);
        let writer = tokio::spawn(async move { request.write(&mut a).await });
        let parsed = Request::read(&mut b).await?;
        writer.await??;
        assert_eq!(parsed.method, method);
        assert_eq!(parsed.body, b"\0binary\xff");
    }
    for method in [
        "TRACE", "CONNECT", "PRI", "propfind", "Propfind", "CUSTOM", "",
    ] {
        let mut request = request();
        request.method = method.into();
        assert!(
            request.validate().is_err(),
            "unexpectedly admitted {method}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn fragmented_binary_request_roundtrips() -> io::Result<()> {
    let (mut a, mut b) = duplex(1);
    let writer = tokio::spawn(async move { request().write(&mut a).await });
    let parsed = Request::read(&mut b).await?;
    writer.await??;
    assert_eq!(parsed.body, request().body);
    assert_eq!(parsed.cookie, request().cookie);
    Ok(())
}

#[tokio::test]
async fn oversized_frames_rejected_before_payload_arrives() -> io::Result<()> {
    let (mut a, mut b) = duplex(32);
    let mut header = *b"ZPH2\x01\0\0\0\0\0\0\0\0\0\0\0";
    header[12..].copy_from_slice(
        &u32::try_from(MAX_BODY + 1)
            .map_err(io::Error::other)?
            .to_be_bytes(),
    );
    a.write_all(&header).await?;
    assert!(Request::read(&mut b).await.is_err());
    header[4] = 2;
    a.write_all(&header).await?;
    assert!(Response::read(&mut b).await.is_err());
    Ok(())
}

#[tokio::test]
async fn wrong_version_kind_flags_status_and_truncated_metadata_fail() -> io::Result<()> {
    for index in [0, 3, 4, 5, 6] {
        let mut header = *b"ZPH2\x01\0\0\0\0\0\0\0\0\0\0\0";
        header[index] ^= 0xff;
        let (mut a, mut b) = duplex(32);
        a.write_all(&header).await?;
        a.shutdown().await?;
        assert!(Request::read(&mut b).await.is_err());
    }
    for length in 0..16 {
        let (mut a, mut b) = duplex(32);
        a.write_all(&b"ZPH2\x01\0\0\0\0\0\0\0\0\0\0\0"[..length])
            .await?;
        a.shutdown().await?;
        assert!(Request::read(&mut b).await.is_err());
    }
    Ok(())
}

#[test]
fn control_bytes_and_ambiguous_targets_fail() {
    for target in [
        "//evil.test/",
        "/x%0d%0aInjected",
        "/x%00",
        "/x%7f",
        "/a b",
        "/x#fragment",
        "https://evil.test/",
    ] {
        let mut request = request();
        request.target = target.into();
        assert!(request.validate().is_err(), "{target}");
    }
    let mut request = request();
    request.cookie.push('\0');
    assert!(request.validate().is_err());
}

#[test]
fn response_smuggling_and_bodyless_payloads_fail() {
    for headers in [
        "Transfer-Encoding: chunked\r\n\r\n",
        "Connection: x\r\nX: a\r\n\r\n",
        "Content-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "Content-Length: +1\r\n\r\n",
        "Content-Length: 18446744073709551616\r\n\r\n",
        "X: bare-lf\n\n",
        "X: bare-lf\nOther: value\r\n\r\n",
        "X: a\r\n\r\ntrailing",
    ] {
        assert!(
            Response {
                status: 200,
                headers: headers.as_bytes().to_vec(),
                body: vec![0]
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        Response {
            status: 204,
            headers: b"\r\n".to_vec(),
            body: vec![0]
        }
        .validate()
        .is_err()
    );
    assert!(
        Response {
            status: 101,
            headers: b"\r\n".to_vec(),
            body: vec![]
        }
        .validate()
        .is_err()
    );
    assert!(
        Response {
            status: 200,
            headers: b"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n".to_vec(),
            body: vec![0]
        }
        .validate()
        .is_ok()
    );
}

fn context() -> zubio_phpd::context::FrontendContext {
    zubio_phpd::context::FrontendContext {
        secure: true,
        version: http::Version::HTTP_2,
        server_name: "example.test".into(),
        server_port: 443,
        peer: (std::net::Ipv4Addr::new(192, 0, 2, 44), 12345).into(),
        local_address: std::net::Ipv4Addr::LOCALHOST.into(),
        authorization: String::new(),
        headers: vec![],
    }
}

#[test]
fn frontend_identity_and_authorization_are_explicit_and_debug_is_redacted() -> io::Result<()> {
    let mut headers = http::HeaderMap::new();
    headers.insert("host", http::HeaderValue::from_static("example.test"));
    headers.insert(
        "authorization",
        http::HeaderValue::from_static("Basic Zml4dHVyZTpwYXNz"),
    );
    headers.insert(
        "x-forwarded-for",
        http::HeaderValue::from_static("203.0.113.99"),
    );
    headers.insert("x-forwarded-proto", http::HeaderValue::from_static("http"));
    headers.insert("x_forwarded_proto", http::HeaderValue::from_static("http"));
    headers.insert("x_real_ip", http::HeaderValue::from_static("203.0.113.99"));
    headers.insert(
        "proxy",
        http::HeaderValue::from_static("http://untrusted.invalid/"),
    );
    headers.insert(
        "cookie",
        http::HeaderValue::from_static("fixture=secret-cookie"),
    );
    headers.insert(
        "user-agent",
        http::HeaderValue::from_static("fixture-client"),
    );
    let a = Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], false)?;
    assert!(a.context.authorization.is_empty());
    assert_eq!(
        a.context.headers,
        [("user-agent".to_owned(), "fixture-client".to_owned())]
    );
    assert!(a.context.secure);
    assert_eq!(a.context.peer.ip(), std::net::Ipv4Addr::new(192, 0, 2, 44));
    let b = Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], true)?;
    assert_eq!(b.context.authorization, "Basic Zml4dHVyZTpwYXNz");
    assert!(!format!("{b:?} {:?}", b.context).contains("secret-cookie"));
    assert!(!format!("{b:?} {:?}", b.context).contains("Zml4dHVyZTpwYXNz"));
    headers.append("authorization", http::HeaderValue::from_static("second"));
    assert!(
        Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], false).is_err()
    );
    Ok(())
}

#[test]
fn context_rejects_collisions_reserved_fields_and_invalid_identity() {
    for headers in [
        vec![("x-a".into(), "one".into()), ("x_a".into(), "two".into())],
        vec![("proxy".into(), "x".into())],
        vec![("x-forwarded-proto".into(), "http".into())],
        vec![("x_forwarded_proto".into(), "http".into())],
        vec![("x-forwarded_for".into(), "203.0.113.99".into())],
        vec![("x_real_ip".into(), "203.0.113.99".into())],
        vec![("authorization".into(), "x".into())],
    ] {
        let mut context = context();
        context.headers = headers;
        assert!(context.validate().is_err());
    }
    let mut context = context();
    context.server_port = 0;
    assert!(context.validate().is_err());
}

#[test]
fn connection_nominations_cannot_remove_authority_and_application_headers_are_bounded()
-> io::Result<()> {
    let mut headers = http::HeaderMap::new();
    headers.insert("host", http::HeaderValue::from_static("example.test"));
    headers.insert("connection", http::HeaderValue::from_static("x-private"));
    headers.insert("x-private", http::HeaderValue::from_static("drop"));
    let a = Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], false)?;
    assert!(a.context.headers.is_empty());
    headers.insert("connection", http::HeaderValue::from_static("host"));
    assert!(
        Request::from_http(&http::Method::GET, "/", &headers, context(), vec![], false).is_err()
    );
    Ok(())
}

#[test]
fn frontend_rejects_ambiguous_or_mismatched_body_lengths() -> io::Result<()> {
    let mut headers = http::HeaderMap::new();
    headers.insert("host", http::HeaderValue::from_static("example.test"));
    headers.insert("content-length", http::HeaderValue::from_static("1"));
    assert!(
        Request::from_http(&http::Method::POST, "/", &headers, context(), vec![], false).is_err()
    );
    assert!(
        Request::from_http(
            &http::Method::POST,
            "/",
            &headers,
            context(),
            vec![0],
            false
        )
        .is_ok()
    );
    headers.insert(
        "transfer-encoding",
        http::HeaderValue::from_static("chunked"),
    );
    assert!(
        Request::from_http(
            &http::Method::POST,
            "/",
            &headers,
            context(),
            vec![0],
            false
        )
        .is_err()
    );
    headers.remove("transfer-encoding");
    headers.append("content-length", http::HeaderValue::from_static("1"));
    assert!(
        Request::from_http(
            &http::Method::POST,
            "/",
            &headers,
            context(),
            vec![0],
            false
        )
        .is_err()
    );
    Ok(())
}
