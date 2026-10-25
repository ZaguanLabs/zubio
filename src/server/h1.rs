use std::{io, net::IpAddr, sync::Arc};

use actix_http::{
    ConnectionType, KeepAlive, ServiceConfig,
    body::BodySize,
    h1::{Codec, Message, MessageType},
};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, StatusCode, Uri, Version, header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};

use super::{Generation, RequestContext, State, empty, failure, seconds};
use crate::static_files::Representation;

pub(super) async fn serve<T>(
    mut io: T,
    state: Arc<State>,
    peer: IpAddr,
    sni: Option<String>,
    generation: Arc<Generation>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let limits = &state.limits;
    let mut codec = Codec::new(ServiceConfig::new(
        KeepAlive::Timeout(seconds(limits.idle_timeout_seconds)),
        seconds(limits.header_timeout_seconds),
        seconds(limits.progress_timeout_seconds),
        sni.is_some(),
        None,
    ));
    let mut input = BytesMut::with_capacity(8192);
    let mut first = true;
    loop {
        if state.stop.is_cancelled() || generation.retired.is_cancelled() {
            break;
        }
        if !first && input.is_empty() {
            let mut byte = [0];
            let n = tokio::select! {
                _ = state.stop.cancelled() => break,
                _ = generation.retired.cancelled() => break,
                n = tokio::time::timeout(seconds(limits.idle_timeout_seconds), io.read(&mut byte)) => n??,
            };
            if n == 0 {
                break;
            }
            input.extend_from_slice(&byte[..n]);
        }
        first = false;
        let request = tokio::select! {
            _ = state.stop.cancelled() => break,
            _ = generation.retired.cancelled() => break,
            request = tokio::time::timeout(seconds(limits.header_timeout_seconds), head(&mut io, &mut codec, &mut input, limits.header_bytes as usize)) => request,
        };
        let request = match request {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => break,
            Ok(Err(status)) => {
                state.reject_request(status, "http1");
                send(&mut io, &mut codec, empty(status), true, &state, None).await?;
                break;
            }
            Err(_) => {
                state.reject_request(StatusCode::REQUEST_TIMEOUT, "http1");
                send(
                    &mut io,
                    &mut codec,
                    empty(StatusCode::REQUEST_TIMEOUT),
                    true,
                    &state,
                    None,
                )
                .await?;
                break;
            }
        };
        let request = convert(&request).and_then(|(method, uri, version, headers)| {
            // Reload retires this TLS identity and persistent connection. Never
            // reuse an old handshake to access a newly assigned site name.
            if state.generation().id != generation.id {
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            RequestContext::begin(&state, peer, sni.as_deref(), method, uri, version, headers)
        });
        let mut context = match request {
            Ok(context) => context,
            Err(status) => {
                state.reject_request(status, "http1");
                send(&mut io, &mut codec, empty(status), true, &state, None).await?;
                break;
            }
        };
        if codec.message_type() == MessageType::Stream {
            context.lease.status = 400;
            send(
                &mut io,
                &mut codec,
                empty(StatusCode::BAD_REQUEST),
                true,
                &state,
                None,
            )
            .await?;
            context.lease.complete = true;
            break;
        }
        if context.headers.contains_key(header::EXPECT) {
            let response = actix_http::Response::with_body(actix_http::StatusCode::CONTINUE, ());
            let mut output = BytesMut::new();
            codec.encode(Message::Item((response, BodySize::None)), &mut output)?;
            write(&mut io, &output, &state).await?;
        }
        if codec.message_type() == MessageType::Payload
            && let Err(status) = discard(&mut io, &mut codec, &mut input, &state).await
        {
            context.lease.status = status.as_u16();
            send(&mut io, &mut codec, empty(status), true, &state, None).await?;
            context.lease.complete = true;
            break;
        }
        let representation = context.representation().await.unwrap_or_else(empty);
        context.lease.status = representation.status.as_u16();
        let close =
            !codec.keep_alive() || state.stop.is_cancelled() || generation.retired.is_cancelled();
        send(
            &mut io,
            &mut codec,
            representation,
            close,
            &state,
            Some(&mut context),
        )
        .await?;
        context.lease.complete = true;
        if close {
            break;
        }
    }
    // TLS close_notify and transport shutdown are bounded too.
    let _ = tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        io.shutdown(),
    )
    .await;
    Ok(())
}

async fn head<T: AsyncRead + Unpin>(
    io: &mut T,
    codec: &mut Codec,
    input: &mut BytesMut,
    limit: usize,
) -> Result<Option<actix_http::Request>, StatusCode> {
    loop {
        let before = input.len();
        match codec.decode(input).map_err(|error| match error {
            actix_http::error::ParseError::TooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })? {
            Some(Message::Item(request)) => {
                if before.saturating_sub(input.len()) > limit {
                    return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                }
                return Ok(Some(request));
            }
            Some(Message::Chunk(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {}
        }
        if input.len() >= limit {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let mut buffer = [0; 8192];
        let count = buffer.len().min(limit - input.len());
        let n = io
            .read(&mut buffer[..count])
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(StatusCode::BAD_REQUEST)
            };
        }
        input.extend_from_slice(&buffer[..n]);
    }
}

type Head = (Method, Uri, Version, HeaderMap);
fn convert(request: &actix_http::Request) -> Result<Head, StatusCode> {
    let head = request.head();
    let method =
        Method::from_bytes(head.method.as_str().as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let uri = head
        .uri
        .to_string()
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let version = match head.version {
        actix_http::Version::HTTP_10 => Version::HTTP_10,
        actix_http::Version::HTTP_11 => Version::HTTP_11,
        _ => return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    };
    let mut headers = HeaderMap::new();
    for (name, value) in head.headers.iter() {
        headers.append(
            http::HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(|_| StatusCode::BAD_REQUEST)?,
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?,
        );
    }
    Ok((method, uri, version, headers))
}

async fn discard<T: AsyncRead + Unpin>(
    io: &mut T,
    codec: &mut Codec,
    input: &mut BytesMut,
    state: &State,
) -> Result<(), StatusCode> {
    let mut total = 0u64;
    let mut progress = tokio::time::Instant::now() + seconds(state.limits.progress_timeout_seconds);
    loop {
        match codec.decode(input).map_err(|_| StatusCode::BAD_REQUEST)? {
            Some(Message::Chunk(Some(chunk))) => {
                total = total
                    .checked_add(chunk.len() as u64)
                    .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
                if total > state.limits.body_bytes {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                if !chunk.is_empty() {
                    progress = tokio::time::Instant::now()
                        + seconds(state.limits.progress_timeout_seconds);
                }
            }
            Some(Message::Chunk(None)) => return Ok(()),
            Some(Message::Item(_)) => return Err(StatusCode::BAD_REQUEST),
            None => {
                if input.len() >= state.limits.stream_buffer_bytes as usize {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let mut buffer = [0; 8192];
                let count = buffer
                    .len()
                    .min(state.limits.stream_buffer_bytes as usize - input.len());
                let n = tokio::time::timeout_at(progress, io.read(&mut buffer[..count]))
                    .await
                    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if n == 0 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                input.extend_from_slice(&buffer[..n]);
            }
        }
    }
}

async fn write<T: AsyncWrite + Unpin>(io: &mut T, output: &[u8], state: &State) -> io::Result<()> {
    // write_all with one deadline prevents tiny socket writes extending it.
    tokio::time::timeout(
        seconds(state.limits.progress_timeout_seconds),
        io.write_all(output),
    )
    .await??;
    Ok(())
}

async fn send<T: AsyncWrite + Unpin>(
    io: &mut T,
    codec: &mut Codec,
    representation: Representation,
    close: bool,
    state: &State,
    mut context: Option<&mut RequestContext>,
) -> io::Result<()> {
    let mut response = actix_http::Response::with_body(
        actix_http::StatusCode::from_u16(representation.status.as_u16())
            .map_err(io::Error::other)?,
        (),
    );
    if close {
        response
            .head_mut()
            .set_connection_type(ConnectionType::Close);
    }
    for (name, value) in &representation.headers {
        response.headers_mut().append(
            actix_http::header::HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(io::Error::other)?,
            actix_http::header::HeaderValue::from_bytes(value.as_bytes())
                .map_err(io::Error::other)?,
        );
    }
    let mut output = BytesMut::with_capacity(8192);
    codec.encode(
        Message::Item((response, BodySize::Sized(representation.length))),
        &mut output,
    )?;
    write(io, &output, state).await?;
    output.clear();
    if let Some(file) = representation.file {
        let mut file = tokio::fs::File::from_std(file);
        file.seek(io::SeekFrom::Start(representation.offset))
            .await?;
        let mut remaining = representation.length;
        let mut buffer = vec![0; state.limits.stream_buffer_bytes as usize];
        while remaining > 0 {
            let count = buffer
                .len()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let n = tokio::time::timeout(
                seconds(state.limits.progress_timeout_seconds),
                file.read(&mut buffer[..count]),
            )
            .await??;
            if n == 0 {
                return Err(failure("file shortened during response"));
            }
            codec.encode(
                Message::Chunk(Some(Bytes::copy_from_slice(&buffer[..n]))),
                &mut output,
            )?;
            write(io, &output, state).await?;
            output.clear();
            remaining -= n as u64;
            if let Some(context) = context.as_deref_mut() {
                context.lease.bytes += n as u64;
            }
        }
    }
    codec.encode(Message::Chunk(None), &mut output)?;
    write(io, &output, state).await
}
