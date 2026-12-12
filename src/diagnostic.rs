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

/// Precomputed newline byte offsets enabling O(log L) location lookups
/// across thousands of rules in a single source file.
pub struct LineIndex {
    newlines: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let mut newlines = Vec::new();
        for (i, b) in text.bytes().enumerate() {
            if b == b'\n' {
                newlines.push(i);
            }
        }
        Self { newlines }
    }

    pub fn location(&self, file: &str, text: &str, span: Range<usize>) -> Location {
        let start = span.start.min(text.len());
        let line_idx = self.newlines.partition_point(|&pos| pos < start);
        let line_start = if line_idx == 0 {
            0
        } else {
            self.newlines[line_idx - 1] + 1
        };
        let column = text
            .get(line_start..start)
            .map_or(1, |s| s.chars().count() + 1);
        Location {
            file: file.to_owned(),
            line: line_idx + 1,
            column,
            start,
            end: span.end.min(text.len()).max(start),
        }
    }
}

impl Location {
    pub fn new(path: &Path, text: &str, span: Range<usize>) -> Self {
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
    #[cold]
    #[inline(never)]
    fn new_owned(
        code: &'static str,
        message: String,
        path: &Path,
        text: &str,
        span: Range<usize>,
    ) -> Self {
        Self {
            code,
            message,
            location: Location::new(path, text, span),
        }
    }

    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        path: &Path,
        text: &str,
        span: Range<usize>,
    ) -> Self {
        Self::new_owned(code, message.into(), path, text, span)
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
