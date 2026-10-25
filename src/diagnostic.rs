//! Located diagnostics without source excerpts or secret-bearing input values.

use std::{fmt, ops::Range, path::Path};

use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub start: usize,
    pub end: usize,
}

impl Location {
    pub(crate) fn new(path: &Path, text: &str, span: Range<usize>) -> Self {
        let start = span.start.min(text.len());
        let prefix = text.get(..start).unwrap_or_default();
        Self {
            file: path.display().to_string(),
            line: prefix.bytes().filter(|b| *b == b'\n').count() + 1,
            column: prefix
                .rsplit('\n')
                .next()
                .map_or(1, |s| s.chars().count() + 1),
            start,
            end: span.end.min(text.len()).max(start),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub location: Location,
}

impl Diagnostic {
    pub(crate) fn new(
        code: &'static str,
        message: impl Into<String>,
        path: &Path,
        text: &str,
        span: Range<usize>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location: Location::new(path, text, span),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}: {}: {}",
            self.location.file.escape_debug(),
            self.location.line,
            self.location.column,
            self.code,
            self.message.escape_debug()
        )
    }
}

impl std::error::Error for Diagnostic {}
