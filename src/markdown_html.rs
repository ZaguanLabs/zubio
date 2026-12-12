//! Opt-in bounded rendering. Source files are trusted site content, not requests.
use crate::{
    config::MarkdownHtml, source::ReadRoot, static_files::Representation, streaming::Payload,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, Full};
use pulldown_cmark::{Event, Options, Parser};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Component,
    sync::Arc,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const TEMPLATE_BYTES: u32 = 65536;
const DEPTH: usize = 64;
pub(crate) const CONTENT_TYPE: &str = "text/html; charset=utf-8";
const HEADER: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"></head><body>\n";
const FOOTER: &str = "\n</body></html>\n";

pub(crate) fn workspace(options: &MarkdownHtml) -> Option<u32> {
    options
        .max_input_bytes
        .checked_mul(64)?
        .checked_add(2 * (TEMPLATE_BYTES + 1))
        .and_then(|work| work.checked_add(options.max_output_bytes))
}
pub(crate) fn valid(options: &MarkdownHtml, budget: u64) -> bool {
    (1..=1048576).contains(&options.max_input_bytes)
        && (256..=8388608).contains(&options.max_output_bytes)
        && workspace(options)
            .is_some_and(|n| u64::from(n) + u64::from(options.max_output_bytes) <= budget)
        && [&options.header, &options.footer]
            .into_iter()
            .flatten()
            .all(|path| {
                let text = path.to_string_lossy();
                !text.is_empty()
                    && text.len() <= 4096
                    && !path.is_absolute()
                    && path.components().all(|c| matches!(c, Component::Normal(_)))
                    && text
                        .split('/')
                        .all(|p| !p.is_empty() && !matches!(p, "." | "..") && !p.starts_with('.'))
                    && !crate::routing::protected(&format!("/{text}"), &[])
                    && !text
                        .bytes()
                        .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b'%' | b'?' | b'#'))
                    && path.extension().is_some_and(|e| e == "html" || e == "htm")
            })
}
pub(crate) fn preflight(root: &ReadRoot, options: &MarkdownHtml) -> io::Result<()> {
    let mut wrappers = 0;
    for path in [&options.header, &options.footer].into_iter().flatten() {
        let meta = root.open(path)?.metadata()?;
        if !meta.is_file() || meta.len() > u64::from(TEMPLATE_BYTES) {
            return Err(io::Error::other(
                "Markdown template must be a bounded regular file",
            ));
        }
        wrappers += meta.len();
    }
    wrappers += if options.header.is_none() {
        HEADER.len() as u64
    } else {
        0
    };
    wrappers += if options.footer.is_none() {
        FOOTER.len() as u64
    } else {
        0
    };
    if wrappers > u64::from(options.max_output_bytes) {
        return Err(io::Error::other("Markdown wrappers exceed output limit"));
    }
    Ok(())
}

struct Output {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("Markdown output limit"));
        }
        let needed = self.bytes.len() + bytes.len();
        if needed > self.bytes.capacity() {
            let capacity = needed
                .max(self.bytes.capacity().saturating_mul(2).max(256))
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(io::Error::other)?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct Held {
    bytes: Vec<u8>,
    _memory: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn text(file: File, limit: u32) -> Result<String, StatusCode> {
    let meta = file
        .metadata()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !meta.is_file() {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if meta.len() > u64::from(limit) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut text = String::with_capacity(meta.len() as usize);
    file.take(u64::from(limit) + 1)
        .read_to_string(&mut text)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if text.len() > limit as usize {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(text)
}

fn transform(file: File, root: &ReadRoot, options: &MarkdownHtml) -> Result<Vec<u8>, StatusCode> {
    let input = text(file, options.max_input_bytes)?;
    let template = |path: &Option<std::path::PathBuf>,
                    default: &'static str|
     -> Result<std::borrow::Cow<'static, str>, StatusCode> {
        match path {
            Some(path) => text(
                root.open(path)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                TEMPLATE_BYTES,
            )
            .map(std::borrow::Cow::Owned),
            None => Ok(std::borrow::Cow::Borrowed(default)),
        }
    };
    let head = template(&options.header, HEADER)?;
    let foot = template(&options.footer, FOOTER)?;
    let initial = head
        .len()
        .saturating_add(foot.len())
        .saturating_add(input.len())
        .min(options.max_output_bytes as usize);
    let mut output = Output {
        bytes: Vec::with_capacity(initial),
        limit: options.max_output_bytes as usize,
    };
    output
        .write_all(head.as_bytes())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut parser = Parser::new_ext(
        &input,
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_SMART_PUNCTUATION,
    );
    let mut depth = 0usize;
    let mut count = 0usize;
    let mut invalid = false;
    let events = std::iter::from_fn(|| {
        if invalid {
            return None;
        }
        let event = parser.next()?;
        count += 1;
        match &event {
            Event::Start(_) => depth += 1,
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth > DEPTH || count > input.len().saturating_mul(4).saturating_add(64) {
            invalid = true;
            return None;
        }
        Some(match event {
            Event::Html(text) | Event::InlineHtml(text) if !options.raw_html => Event::Text(text),
            other => other,
        })
    });
    pulldown_cmark::html::write_html_io(&mut output, events)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if invalid {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    output
        .write_all(foot.as_bytes())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(output.bytes)
}

pub(crate) async fn prepare(
    file: File,
    root: Arc<ReadRoot>,
    options: MarkdownHtml,
    method: &Method,
    blocking: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
) -> Result<Representation, StatusCode> {
    let policy = options.clone();
    let bytes = render_job(&policy, blocking, buffers, move || {
        transform(file, &root, &options)
    })
    .await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(Representation {
        local_error: false,
        status: StatusCode::OK,
        headers,
        close: false,
        payload: if method == Method::HEAD {
            Payload::Empty
        } else {
            Payload::Stream(
                Full::new(bytes)
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
        },
    })
}

async fn render_job(
    options: &MarkdownHtml,
    blocking: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    job: impl FnOnce() -> Result<Vec<u8>, StatusCode> + Send + 'static,
) -> Result<Bytes, StatusCode> {
    let block = blocking
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let work = buffers
        .clone()
        .try_acquire_many_owned(workspace(options).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let memory = buffers
        .try_acquire_many_owned(options.max_output_bytes)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let maximum = options.max_output_bytes as usize;
    tokio::task::spawn_blocking(move || {
        let _block = block;
        let _work = work;
        let bytes = job()?;
        if bytes.len() > maximum {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok::<_, StatusCode>(Bytes::from_owner(Held {
            bytes,
            _memory: memory,
        }))
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

pub(crate) fn conditions(headers: &HeaderMap) -> Result<StatusCode, StatusCode> {
    use headers::{HeaderMapExt, IfMatch, IfNoneMatch};
    if let Some(condition) = headers
        .typed_try_get::<IfMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        && !condition.is_any()
    {
        return Ok(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(condition) = headers
        .typed_try_get::<IfNoneMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        && condition == IfNoneMatch::any()
    {
        return Ok(StatusCode::NOT_MODIFIED);
    }
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn rendering_limits_cover_output_expansion_depth_encoding_and_authored_html() -> Result {
        let scratch = crate::fixtures::Scratch::new()?;
        let path = scratch.write("page.md", "# Test\n\n<script>fixture</script>\n")?;
        let root = ReadRoot::new(scratch.path())?;
        let mut options = MarkdownHtml::default();
        let rendered = String::from_utf8(
            transform(File::open(&path)?, &root, &options).map_err(|s| s.to_string())?,
        )?;
        assert!(rendered.contains("<h1>Test</h1>") && !rendered.contains("<script>"));
        assert!(
            rendered.capacity() <= 4096,
            "small pages must not allocate their full output ceiling"
        );
        options.raw_html = true;
        assert!(
            String::from_utf8(
                transform(File::open(&path)?, &root, &options).map_err(|s| s.to_string())?
            )?
            .contains("<script>")
        );
        options.max_input_bytes = 2;
        assert_eq!(
            transform(File::open(&path)?, &root, &options),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        options.max_input_bytes = 4096;
        options.max_output_bytes = 256;
        std::fs::write(&path, "&".repeat(256))?;
        assert_eq!(
            transform(File::open(&path)?, &root, &options),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        options.max_output_bytes = 4096;
        std::fs::write(&path, format!("{}nested", "> ".repeat(70)))?;
        assert_eq!(
            transform(File::open(&path)?, &root, &options),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        std::fs::write(&path, [0xff])?;
        assert_eq!(
            transform(File::open(&path)?, &root, &options),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_renderer_keeps_physical_work_and_memory_quotas() -> Result {
        use std::time::Duration;
        let options = MarkdownHtml {
            max_input_bytes: 4096,
            max_output_bytes: 4096,
            ..MarkdownHtml::default()
        };
        let total = workspace(&options).ok_or("workspace")? + options.max_output_bytes;
        let blocking = Arc::new(Semaphore::new(1));
        let buffers = Arc::new(Semaphore::new(total as usize));
        let (release, wait) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let work = blocking.clone();
        let memory = buffers.clone();
        let waiter = tokio::spawn(async move {
            render_job(&options, work, memory, move || {
                let _ = started.send(());
                let _ = wait.recv();
                Ok(vec![1])
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await??;
        waiter.abort();
        let _ = waiter.await;
        let held = blocking.available_permits() == 0 && buffers.available_permits() == 0;
        release.send(())?;
        let _work =
            tokio::time::timeout(Duration::from_secs(2), blocking.acquire_owned()).await??;
        let _memory =
            tokio::time::timeout(Duration::from_secs(2), buffers.acquire_many_owned(total))
                .await??;
        assert!(held);
        Ok(())
    }

    #[tokio::test]
    async fn rendered_output_memory_remains_charged_through_all_byte_clones() -> Result {
        let options = MarkdownHtml {
            max_input_bytes: 4096,
            max_output_bytes: 4096,
            ..MarkdownHtml::default()
        };
        let work = workspace(&options).ok_or("workspace")?;
        let total = work + options.max_output_bytes;
        let blocking = Arc::new(Semaphore::new(1));
        let buffers = Arc::new(Semaphore::new(total as usize));
        let bytes = render_job(&options, blocking.clone(), buffers.clone(), || {
            Ok(vec![1, 2, 3])
        })
        .await
        .map_err(|s| s.to_string())?;
        assert_eq!(blocking.available_permits(), 1);
        assert_eq!(buffers.available_permits(), work as usize);
        let copy = bytes.clone();
        drop(bytes);
        assert_eq!(buffers.available_permits(), work as usize);
        drop(copy);
        assert_eq!(buffers.available_permits(), total as usize);
        Ok(())
    }
}
