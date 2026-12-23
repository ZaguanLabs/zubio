//! Static HTML to Markdown. Tokenize literal data without constructing a DOM.
use crate::{config::MarkdownHtml, markdown_html, static_files::Representation};
use html5ever::tokenizer::{
    BufferQueue, CharacterTokens, EndTag, Tag, TagToken, Token, TokenSink, TokenSinkResult,
    Tokenizer, states::RawKind,
};
use http::{Method, StatusCode};
use std::{
    cell::RefCell,
    collections::VecDeque,
    fs::File,
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;

pub(crate) fn format_query(query: Option<&str>) -> Result<Option<&str>, StatusCode> {
    let mut format = None;
    for field in query.unwrap_or_default().split('&') {
        if let Some(value) = field.strip_prefix("fmt=")
            && format.replace(value).is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(format.filter(|v| matches!(*v, "md" | "html")))
}

pub(crate) async fn prepare(
    file: File,
    len: u64,
    limits: MarkdownHtml,
    method: &Method,
    blocking: Arc<Semaphore>,
    buffers: Arc<Semaphore>,
    auxiliary: Arc<Semaphore>,
) -> Result<Representation, StatusCode> {
    if len > u64::from(limits.max_input_bytes) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let input = len as u32;
    let max = limits.max_output_bytes as usize;
    let bytes = markdown_html::render_job(
        &limits,
        input,
        blocking,
        buffers,
        Some(auxiliary),
        move || {
            let html = markdown_html::text(file, input)?;
            cached(html, max)
        },
    )
    .await?;
    Ok(markdown_html::rendered(
        bytes,
        method,
        "text/markdown; charset=utf-8",
        false,
    ))
}

// The converter is a pure function of the exact source bytes. Always open and
// authorize the file first. Bound retained data to 16 * 128 KiB per process.
const ENTRY_BYTES: usize = 128 * 1024;
static CACHE: Mutex<VecDeque<(String, Vec<u8>)>> = Mutex::new(VecDeque::new());

fn cached(html: String, max: usize) -> Result<Vec<u8>, StatusCode> {
    if html.len() <= ENTRY_BYTES
        && let Ok(cache) = CACHE.try_lock()
        && let Some((_, bytes)) = cache.iter().find(|(source, _)| source == &html)
    {
        if bytes.len() > max {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        return Ok(bytes.clone());
    }
    let bytes = convert(&html, max)?;
    if html.capacity() + bytes.len() <= ENTRY_BYTES
        && let Ok(mut cache) = CACHE.try_lock()
    {
        if cache.len() == 16 {
            cache.pop_front();
        }
        cache.push_back((html, bytes.clone()));
    }
    Ok(bytes)
}

struct Sink(RefCell<Writer>);
#[derive(Default)]
struct Writer {
    out: String,
    max: usize,
    failed: bool,
    skip: Option<String>,
    space: bool,
    lines: usize,
    code: Option<(bool, String)>,
    link: Option<(usize, String)>,
    lists: Vec<Option<u64>>,
}

impl Writer {
    fn push(&mut self, s: &str) {
        if self.failed || self.out.len() + s.len() > self.max {
            self.failed = true;
            return;
        }
        self.out.push_str(s);
    }

    fn flush(&mut self) {
        if !self.out.is_empty() {
            if self.lines > 0 {
                for _ in 0..self.lines {
                    self.push("\n");
                }
            } else if self.space && !self.out.ends_with([' ', '\n']) {
                self.push(" ");
            }
        }
        self.lines = 0;
        self.space = false;
    }

    fn literal(&mut self, s: &str) {
        self.flush();
        self.push(s);
    }

    fn text(&mut self, text: &str) {
        if let Some((_, content)) = &mut self.code {
            if content.len() + text.len() > self.max {
                self.failed = true;
            } else {
                content.push_str(text);
            }
            return;
        }
        for c in text.chars() {
            if c.is_whitespace() {
                self.space = true;
            } else {
                self.flush();
                if matches!(
                    c,
                    '\\' | '*' | '_' | '[' | ']' | '`' | '<' | '>' | '#' | '|'
                ) {
                    self.push("\\");
                }
                self.push(c.encode_utf8(&mut [0; 4]));
            }
        }
    }

    fn close_code(&mut self) {
        let Some((block, text)) = self.code.take() else {
            return;
        };
        let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
        let fence = "`".repeat((longest + 1).max(if block { 3 } else { 1 }));
        let pad = text.starts_with('`') || text.ends_with('`');
        if block {
            self.lines = 2;
        }
        self.literal(&fence);
        if block {
            self.push("\n");
        } else if pad {
            self.push(" ");
        }
        self.push(&text);
        if block {
            if !text.ends_with('\n') {
                self.push("\n");
            }
        } else if pad {
            self.push(" ");
        }
        self.push(&fence);
        if block {
            self.lines = 2;
        }
    }

    fn close_link(&mut self) {
        if let Some((start, url)) = self.link.take() {
            // Card anchors can contain whole paragraphs. Make their final line
            // the label, keeping headings and paragraph boundaries intact.
            let start = self.out[start..]
                .rfind('\n')
                .map_or(start, |i| start + i + 1);
            if self.out.len() + url.len() + 6 > self.max {
                self.failed = true;
                return;
            }
            if self.out.len() == start {
                self.push("link");
            }
            self.out.insert(start, '[');
            self.push("](<");
            self.push(&url);
            self.push(">)");
        }
    }

    fn tag(&mut self, tag: &Tag) {
        let name = &*tag.name;
        let end = tag.kind == EndTag;
        let attr = |key: &str| {
            tag.attrs
                .iter()
                .find(|a| &*a.name.local == key)
                .map(|a| &*a.value)
        };
        if let Some(skip) = &self.skip {
            if end && skip == name {
                self.skip = None;
            }
            return;
        }
        if !end
            && matches!(
                name,
                "head" | "script" | "style" | "template" | "svg" | "noscript" | "iframe" | "title"
            )
        {
            if !tag.self_closing || name != "svg" {
                self.skip = Some(name.to_owned());
            }
            return;
        }
        if let Some((block, _)) = self.code.as_ref() {
            if end && name == if *block { "pre" } else { "code" } {
                self.close_code();
            }
            return;
        }
        match name {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.lines = 2;
                if !end {
                    self.literal(&"######"[..usize::from(name.as_bytes()[1] - b'0')]);
                    self.push(" ");
                }
            }
            "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav"
            | "table" | "figure" => self.lines = 2,
            "br" | "tr" => self.lines = self.lines.max(1),
            "td" | "th" if end => self.push(" | "),
            "hr" => {
                self.lines = 2;
                self.literal("---");
                self.lines = 2;
            }
            "blockquote" => {
                self.lines = 2;
                if !end {
                    self.literal("> ");
                }
            }
            "b" | "strong" | "em" | "i" => {
                let mark = if matches!(name, "b" | "strong") {
                    "**"
                } else {
                    "*"
                };
                if end {
                    self.push(mark);
                } else {
                    self.literal(mark);
                }
            }
            "pre" | "code" if !end => self.code = Some((name == "pre", String::new())),
            "ul" | "ol" => {
                if end {
                    self.lists.pop();
                } else if self.lists.len() >= 64 {
                    self.failed = true;
                } else {
                    self.lists.push(
                        (name == "ol")
                            .then(|| attr("start").and_then(|v| v.parse().ok()).unwrap_or(1)),
                    );
                }
                self.lines = if self.lists.is_empty() || (!end && self.lists.len() == 1) {
                    2
                } else {
                    1
                };
            }
            "li" if !end => {
                self.lines = self.lines.max(1);
                self.flush();
                for _ in 1..self.lists.len() {
                    self.push("    ");
                }
                if let Some(Some(n)) = self.lists.last_mut() {
                    let marker = format!("{n}. ");
                    *n = n.saturating_add(1);
                    self.push(&marker);
                } else {
                    self.push("- ");
                }
            }
            "a" => {
                self.close_link();
                if !end && let Some(url) = attr("href").and_then(destination) {
                    self.flush();
                    self.link = Some((self.out.len(), url));
                }
            }
            "small" | "span" if !end && self.out.ends_with(">)") => self.space = true,
            "img" if !end => {
                let alt = attr("alt").unwrap_or_default();
                if let Some(url) = attr("src").and_then(destination) {
                    self.literal("![");
                    self.text(alt);
                    self.push("](<");
                    self.push(&url);
                    self.push(">)");
                } else {
                    self.text(alt);
                }
            }
            _ => {}
        }
    }
}

fn destination(url: &str) -> Option<String> {
    let url = url.trim();
    (!url.is_empty()
        && !url.contains(['<', '>', '\\'])
        && !url.chars().any(char::is_control)
        && markdown_html::safe_url(url, true))
    .then(|| url.replace(' ', "%20"))
}

impl TokenSink for Sink {
    type Handle = ();
    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        let mut writer = self.0.borrow_mut();
        if writer.failed {
            return TokenSinkResult::Continue;
        }
        match token {
            TagToken(tag) => {
                writer.tag(&tag);
                if tag.kind != EndTag {
                    match &*tag.name {
                        "script" => return TokenSinkResult::RawData(RawKind::ScriptData),
                        "style" | "iframe" => return TokenSinkResult::RawData(RawKind::Rawtext),
                        "title" | "textarea" => return TokenSinkResult::RawData(RawKind::Rcdata),
                        _ => {}
                    }
                }
            }
            CharacterTokens(text) if writer.skip.is_none() => writer.text(&text),
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

fn convert(html: &str, max: usize) -> Result<Vec<u8>, StatusCode> {
    let input = BufferQueue::default();
    input.push_back(html.into());
    let tokenizer = Tokenizer::new(
        Sink(RefCell::new(Writer {
            max,
            ..Writer::default()
        })),
        Default::default(),
    );
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let mut writer = tokenizer.sink.0.into_inner();
    writer.close_code();
    writer.close_link();
    if !writer.out.is_empty() {
        writer.push("\n");
    }
    if writer.failed {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(writer.out.into_boxed_str().into_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards_lists_and_literal_data() {
        let html = r#"<head><script>hidden</script></head><style>hidden</style>
            <a href="report.html"><div><h2>R&amp;D</h2><p>Story</p><strong>Read</strong></div></a>
            <ol start="3"><li>One<li>Two</ol><script>if (a < b) hidden()</script>
            <a href="javascript:bad()">label</a> <img src="a b.svg" alt="Photo">"#;
        assert_eq!(convert(html, 1024), Ok(b"## R&D\n\nStory\n\n[**Read**](<report.html>)\n\n3. One\n4. Two\n\nlabel ![Photo](<a%20b.svg>)\n".to_vec()));
    }

    #[test]
    fn fences_preserve_code_and_whitespace() {
        assert_eq!(
            convert(
                "<code>a`b</code><pre><code>  &lt;x&gt;\n```\n</code></pre>",
                1024
            ),
            Ok(b"``a`b``\n\n````\n  <x>\n```\n````\n".to_vec())
        );
    }

    #[test]
    fn output_and_nesting_limits_apply_even_after_cache_fill() {
        let html = "<p>abcdefghij</p>";
        assert!(cached(html.into(), 100).is_ok());
        assert_eq!(
            cached(html.into(), 10),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            convert(&"<ul>".repeat(65), 1024),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }
}
