//! Bounded, fail-closed lexer and brace-block syntax tree for Zubio `.conf` files.

use std::ops::Range;

const MAX_DEPTH: usize = 16;
const MAX_STATEMENTS: usize = 65_536;
const MAX_ARGS_PER_STMT: usize = 8_192;

#[derive(Clone, Debug)]
pub(crate) struct Word {
    pub value: String,
    pub quoted: bool,
    pub span: Range<usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct Stmt {
    pub keyword: Word,
    pub args: Vec<Word>,
    pub block: Option<Vec<Stmt>>,
    pub span: Range<usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct SyntaxError {
    pub message: &'static str,
    pub span: Range<usize>,
}

impl SyntaxError {
    pub(crate) fn new(message: &'static str, span: Range<usize>) -> Self {
        Self { message, span }
    }
}

enum TokenKind {
    Word(String, bool),
    LBrace,
    RBrace,
    Newline,
}

struct Token {
    kind: TokenKind,
    span: Range<usize>,
}

/// Format a string token for canonical `.conf` output.
/// Quotes strings that are empty or contain whitespace/syntax characters.
pub fn format_token(value: &str) -> String {
    if !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b'#' | b'{' | b'}' | b'"' | b'\'' | b';' | b',' | b'=')
        })
    {
        value.to_owned()
    } else {
        quote(value)
    }
}

/// Always double-quote a string using Zubio `.conf` escapes.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn lex(input: &str) -> Result<Vec<Token>, SyntaxError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut tokens = Vec::new();

    while pos < len {
        let b = bytes[pos];
        match b {
            b' ' | b'\t' | b'\r' => {
                pos += 1;
            }
            b'\n' => {
                tokens.push(Token {
                    kind: TokenKind::Newline,
                    span: pos..pos + 1,
                });
                pos += 1;
            }
            b'#' => {
                pos += 1;
                while pos < len && bytes[pos] != b'\n' {
                    if bytes[pos] == 0 {
                        return Err(SyntaxError::new("NUL byte in comment", pos..pos + 1));
                    }
                    pos += 1;
                }
            }
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    span: pos..pos + 1,
                });
                pos += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    span: pos..pos + 1,
                });
                pos += 1;
            }
            b'"' => {
                let start = pos;
                pos += 1;
                let mut value = String::new();
                let mut closed = false;
                while pos < len {
                    let ch = bytes[pos];
                    if ch == b'"' {
                        pos += 1;
                        closed = true;
                        break;
                    }
                    if ch == b'\\' {
                        pos += 1;
                        if pos >= len {
                            return Err(SyntaxError::new(
                                "unterminated escape sequence",
                                start..pos,
                            ));
                        }
                        match bytes[pos] {
                            b'"' => {
                                value.push('"');
                                pos += 1;
                            }
                            b'\\' => {
                                value.push('\\');
                                pos += 1;
                            }
                            b'n' => {
                                value.push('\n');
                                pos += 1;
                            }
                            b'r' => {
                                value.push('\r');
                                pos += 1;
                            }
                            b't' => {
                                value.push('\t');
                                pos += 1;
                            }
                            b'u' => {
                                pos += 1;
                                let (decoded, next_pos) = parse_unicode_escape(input, pos)?;
                                value.push(decoded);
                                pos = next_pos;
                            }
                            _ => {
                                return Err(SyntaxError::new(
                                    "invalid escape sequence",
                                    pos - 1..pos + 1,
                                ));
                            }
                        }
                    } else if ch < 0x20 || ch == 0x7f {
                        return Err(SyntaxError::new(
                            "unescaped control character in string",
                            pos..pos + 1,
                        ));
                    } else {
                        let rest = &input[pos..];
                        let Some(c) = rest.chars().next() else {
                            break;
                        };
                        value.push(c);
                        pos += c.len_utf8();
                    }
                }
                if !closed {
                    return Err(SyntaxError::new("unterminated quoted string", start..pos));
                }
                tokens.push(Token {
                    kind: TokenKind::Word(value, true),
                    span: start..pos,
                });
            }
            b'\'' | b';' | b',' | b'=' => {
                return Err(SyntaxError::new(
                    "unexpected punctuation token (use spaces and double quotes)",
                    pos..pos + 1,
                ));
            }
            c if c < 0x20 || c == 0x7f => {
                return Err(SyntaxError::new(
                    "unexpected control character",
                    pos..pos + 1,
                ));
            }
            _ => {
                let start = pos;
                while pos < len {
                    let ch = bytes[pos];
                    if ch.is_ascii_whitespace()
                        || matches!(ch, b'#' | b'{' | b'}' | b'"' | b'\'' | b';' | b',' | b'=')
                    {
                        break;
                    }
                    if ch < 0x20 || ch == 0x7f {
                        return Err(SyntaxError::new(
                            "unexpected control character",
                            pos..pos + 1,
                        ));
                    }
                    pos += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Word(input[start..pos].to_owned(), false),
                    span: start..pos,
                });
            }
        }
    }
    Ok(tokens)
}

fn parse_unicode_escape(input: &str, pos: usize) -> Result<(char, usize), SyntaxError> {
    let bytes = input.as_bytes();
    if bytes.get(pos) == Some(&b'{') {
        let start = pos + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'}' {
            if !bytes[end].is_ascii_hexdigit() || end - start >= 6 {
                return Err(SyntaxError::new("invalid unicode escape", pos..end + 1));
            }
            end += 1;
        }
        if end == start || bytes.get(end) != Some(&b'}') {
            return Err(SyntaxError::new("unterminated unicode escape", pos..end));
        }
        let code = u32::from_str_radix(&input[start..end], 16)
            .map_err(|_| SyntaxError::new("invalid unicode escape", pos..end + 1))?;
        let ch = char::from_u32(code)
            .ok_or_else(|| SyntaxError::new("invalid unicode scalar value", pos..end + 1))?;
        Ok((ch, end + 1))
    } else if pos + 4 <= bytes.len() && bytes[pos..pos + 4].iter().all(u8::is_ascii_hexdigit) {
        let code = u32::from_str_radix(&input[pos..pos + 4], 16)
            .map_err(|_| SyntaxError::new("invalid unicode escape", pos..pos + 4))?;
        let ch = char::from_u32(code)
            .ok_or_else(|| SyntaxError::new("invalid unicode scalar value", pos..pos + 4))?;
        Ok((ch, pos + 4))
    } else {
        Err(SyntaxError::new(
            "invalid unicode escape",
            pos..(pos + 1).min(bytes.len()),
        ))
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    statements: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let idx = self.pos;
            self.pos += 1;
            // Move out by swapping with a dummy Newline token (zero allocation).
            Some(std::mem::replace(
                &mut self.tokens[idx],
                Token {
                    kind: TokenKind::Newline,
                    span: 0..0,
                },
            ))
        } else {
            None
        }
    }

    fn parse_block(
        &mut self,
        depth: usize,
        expect_rbrace: bool,
    ) -> Result<(Vec<Stmt>, usize), SyntaxError> {
        if depth > MAX_DEPTH {
            let span = self.peek().map_or(0..0, |t| t.span.clone());
            return Err(SyntaxError::new("block nesting depth exceeds limit", span));
        }
        let mut stmts = Vec::new();
        let mut close_end = 0usize;
        loop {
            while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Newline)) {
                self.next();
            }
            let Some(tok) = self.peek() else {
                if expect_rbrace {
                    return Err(SyntaxError::new("unclosed block; expected '}'", 0..0));
                }
                break;
            };
            match tok.kind {
                TokenKind::RBrace => {
                    if !expect_rbrace {
                        return Err(SyntaxError::new("unexpected '}'", tok.span.clone()));
                    }
                    close_end = tok.span.end;
                    self.next();
                    return Ok((stmts, close_end));
                }
                TokenKind::LBrace => {
                    return Err(SyntaxError::new(
                        "unexpected '{' without directive",
                        tok.span.clone(),
                    ));
                }
                TokenKind::Word(_, _) => {
                    let span = tok.span.clone();
                    self.statements = self.statements.saturating_add(1);
                    if self.statements > MAX_STATEMENTS {
                        return Err(SyntaxError::new(
                            "configuration statement count exceeds limit",
                            span,
                        ));
                    }
                    let stmt = self.parse_stmt(depth)?;
                    close_end = stmt.span.end;
                    stmts.push(stmt);
                }
                TokenKind::Newline => {
                    self.next();
                }
            }
        }
        Ok((stmts, close_end))
    }

    fn parse_stmt(&mut self, depth: usize) -> Result<Stmt, SyntaxError> {
        let first = self
            .next()
            .ok_or_else(|| SyntaxError::new("expected directive", 0..0))?;
        let TokenKind::Word(kw_val, kw_quoted) = first.kind else {
            return Err(SyntaxError::new("expected directive name", first.span));
        };
        let start = first.span.start;
        let mut end = first.span.end;
        let keyword = Word {
            value: kw_val,
            quoted: kw_quoted,
            span: first.span,
        };
        let mut args = Vec::new();
        let mut block = None;
        while let Some(tok) = self.peek() {
            match tok.kind {
                TokenKind::Newline => {
                    self.next();
                    break;
                }
                TokenKind::RBrace => {
                    // Single-line block terminator (e.g. `route / { deny }`).
                    break;
                }
                TokenKind::LBrace => {
                    self.next();
                    let (inner, close_end) = self.parse_block(depth + 1, true)?;
                    end = close_end;
                    block = Some(inner);
                    // Require newline, `}`, or EOF after closing `}`.
                    if let Some(after) = self.peek() {
                        match after.kind {
                            TokenKind::Newline => {
                                self.next();
                            }
                            TokenKind::RBrace => {}
                            _ => {
                                return Err(SyntaxError::new(
                                    "expected newline after '}'",
                                    after.span.clone(),
                                ));
                            }
                        }
                    }
                    break;
                }
                TokenKind::Word(_, _) => {
                    if args.len() >= MAX_ARGS_PER_STMT {
                        return Err(SyntaxError::new(
                            "too many arguments on one directive",
                            tok.span.clone(),
                        ));
                    }
                    if let Some(Token {
                        kind: TokenKind::Word(v, q),
                        span,
                    }) = self.next()
                    {
                        end = span.end;
                        args.push(Word {
                            value: v,
                            quoted: q,
                            span,
                        });
                    }
                }
            }
        }
        Ok(Stmt {
            keyword,
            args,
            block,
            span: start..end,
        })
    }
}

pub(crate) fn parse_ast(input: &str) -> Result<Vec<Stmt>, SyntaxError> {
    let tokens = lex(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        statements: 0,
    };
    Ok(parser.parse_block(0, false)?.0)
}
