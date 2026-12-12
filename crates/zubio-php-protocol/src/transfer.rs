//! Version 3 counted, file-backed transfers. Never negotiated or downgraded to version 2.
//! Only metadata is allocated here; callers must reserve storage before reading payloads.

use crate::protocol::{MAX_METADATA, Request, Response, invalid};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Development ceiling; each endpoint must apply its own equal or smaller configured limit.
pub const MAX_TRANSFER: u32 = 64 * 1024 * 1024;

/// Validated metadata and counted payload size, independent of body storage.
#[derive(Debug)]
pub struct RequestHead {
    pub request: Request,
    pub length: u32,
}

impl RequestHead {
    pub fn validate(&self, maximum: u32) -> io::Result<()> {
        if !self.request.body.is_empty() || maximum > MAX_TRANSFER || self.length > maximum {
            return Err(invalid());
        }
        self.request.validate()
    }

    pub async fn read(input: &mut (impl AsyncRead + Unpin), maximum: u32) -> io::Result<Self> {
        let (status, metadata, length) = read_head(input, 1, maximum).await?;
        if status != 0 {
            return Err(invalid());
        }
        let head = Self {
            request: Request::decode_metadata(&metadata, vec![])?,
            length,
        };
        head.validate(maximum)?;
        Ok(head)
    }

    pub async fn write(
        &self,
        output: &mut (impl AsyncWrite + Unpin),
        maximum: u32,
    ) -> io::Result<()> {
        self.validate(maximum)?;
        write_head(output, 1, 0, &self.request.metadata()?, self.length).await
    }
}

/// Headers retain repeated Set-Cookie values. Bodyless and counted-length rules remain strict.
#[derive(Debug)]
pub struct ResponseHead {
    pub response: Response,
    pub length: u32,
}

impl ResponseHead {
    pub fn validate(&self, maximum: u32, method: &str) -> io::Result<()> {
        if !self.response.body.is_empty()
            || maximum > MAX_TRANSFER
            || self.length > maximum
            || (method == "HEAD" || matches!(self.response.status, 204 | 205 | 304))
                && self.length != 0
        {
            return Err(invalid());
        }
        self.response.validate()?;
        let mut storage = [httparse::EMPTY_HEADER; 64];
        let httparse::Status::Complete((_, headers)) =
            httparse::parse_headers(&self.response.headers, &mut storage).map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        for header in headers {
            if header.name.eq_ignore_ascii_case("content-length") {
                let declared = std::str::from_utf8(header.value)
                    .map_err(|_| invalid())?
                    .parse::<u64>()
                    .map_err(|_| invalid())?;
                if method != "HEAD"
                    && self.response.status != 304
                    && declared != u64::from(self.length)
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }

    pub async fn read(
        input: &mut (impl AsyncRead + Unpin),
        maximum: u32,
        method: &str,
    ) -> io::Result<Self> {
        let (status, headers, length) = read_head(input, 2, maximum).await?;
        let head = Self {
            response: Response {
                status,
                headers,
                body: vec![],
            },
            length,
        };
        head.validate(maximum, method)?;
        Ok(head)
    }

    pub async fn write(
        &self,
        output: &mut (impl AsyncWrite + Unpin),
        maximum: u32,
        method: &str,
    ) -> io::Result<()> {
        self.validate(maximum, method)?;
        write_head(
            output,
            2,
            self.response.status,
            &self.response.headers,
            self.length,
        )
        .await
    }
}

async fn read_head(
    input: &mut (impl AsyncRead + Unpin),
    kind: u8,
    maximum: u32,
) -> io::Result<(u16, Vec<u8>, u32)> {
    let mut frame = [0; 16];
    input.read_exact(&mut frame).await?;
    let size = u32::from_be_bytes(frame[8..12].try_into().map_err(|_| invalid())?);
    let length = u32::from_be_bytes(frame[12..16].try_into().map_err(|_| invalid())?);
    if &frame[..4] != b"ZPH3"
        || frame[4] != kind
        || frame[5] != 0
        || size as usize > MAX_METADATA
        || maximum > MAX_TRANSFER
        || length > maximum
    {
        return Err(invalid());
    }
    let mut metadata = vec![0; size as usize];
    input.read_exact(&mut metadata).await?;
    Ok((u16::from_be_bytes([frame[6], frame[7]]), metadata, length))
}

async fn write_head(
    output: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    status: u16,
    metadata: &[u8],
    length: u32,
) -> io::Result<()> {
    if metadata.len() > MAX_METADATA || length > MAX_TRANSFER {
        return Err(invalid());
    }
    let mut frame = [0; 16];
    frame[..4].copy_from_slice(b"ZPH3");
    frame[4] = kind;
    frame[6..8].copy_from_slice(&status.to_be_bytes());
    frame[8..12].copy_from_slice(&(metadata.len() as u32).to_be_bytes());
    frame[12..16].copy_from_slice(&length.to_be_bytes());
    output.write_all(&frame).await?;
    output.write_all(metadata).await
}

pub async fn commit(output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    output.write_all(b"ZPH3\x03\0\0\0\0\0\0\0\0\0\0\0").await
}

pub async fn read_commit(input: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut frame = [0; 16];
    input.read_exact(&mut frame).await?;
    if &frame != b"ZPH3\x03\0\0\0\0\0\0\0\0\0\0\0" {
        return Err(invalid());
    }
    Ok(())
}
