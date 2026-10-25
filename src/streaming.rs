//! Shared bounded response bodies. Streaming errors remain errors after headers.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::Stream;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;
pub(crate) trait TunnelIo:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TunnelIo for T {}

pub(crate) enum Payload {
    Empty,
    Stream(ResponseBody),
    Upgrade(Box<dyn TunnelIo>),
    File {
        file: std::fs::File,
        offset: u64,
        length: u64,
    },
}

impl Payload {
    pub(crate) async fn prepare(
        self,
        capacity: usize,
        timeout: Duration,
    ) -> io::Result<ResponseBody> {
        match self {
            Self::Empty => Ok(empty()),
            Self::Stream(body) => Ok(body),
            Self::Upgrade(_) => Err(io::Error::other("upgrade requires an HTTP1 tunnel")),
            Self::File {
                file,
                offset,
                length,
            } => {
                let mut file = tokio::fs::File::from_std(file);
                tokio::time::timeout(timeout, file.seek(io::SeekFrom::Start(offset))).await??;
                Ok(FileBody {
                    stream: ReaderStream::with_capacity(file.take(length), capacity),
                    remaining: length,
                }
                .boxed_unsync())
            }
        }
    }
}

pub(crate) fn empty() -> ResponseBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

struct FileBody {
    stream: ReaderStream<tokio::io::Take<tokio::fs::File>>,
    remaining: u64,
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let result = match std::task::ready!(Pin::new(&mut self.stream).poll_next(cx)) {
            Some(Ok(bytes)) => {
                if bytes.len() as u64 > self.remaining {
                    self.remaining = 0;
                    Err(io::Error::other(
                        "file body exceeds selected representation",
                    ))
                } else {
                    self.remaining -= bytes.len() as u64;
                    Ok(Frame::data(bytes))
                }
            }
            Some(Err(error)) => {
                self.remaining = 0;
                Err(error)
            }
            None => {
                self.remaining = 0;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shortened during response",
                ))
            }
        };
        Poll::Ready(Some(result))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use std::io::Write;

    #[tokio::test]
    async fn selected_file_bounds_survive_growth_and_report_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = fixtures::Scratch::new()?;
        let path = scratch.write("data", "0123456789")?;
        let payload = Payload::File {
            file: std::fs::File::open(&path)?,
            offset: 2,
            length: 5,
        };
        let body = payload.prepare(16384, Duration::from_secs(1)).await?;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(b"appended after selection")?;
        assert_eq!(body.collect().await?.to_bytes(), b"23456".as_slice());
        let payload = Payload::File {
            file: std::fs::File::open(&path)?,
            offset: 0,
            length: 10,
        };
        let mut body = payload.prepare(16384, Duration::from_secs(1)).await?;
        std::fs::write(&path, "X")?;
        assert_eq!(
            body.frame()
                .await
                .ok_or("missing data frame")??
                .into_data()
                .map_err(|_| "not data")?,
            b"X".as_slice()
        );
        let error = body
            .frame()
            .await
            .ok_or("missing truncation error")?
            .err()
            .ok_or("truncation was silently accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }
}
