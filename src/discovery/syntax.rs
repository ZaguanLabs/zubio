use std::ops::Range;

use super::SourceKind;

const MAX_TOKENS: usize = 20_000;
const MAX_TOKEN_BYTES: usize = 8192;
pub(super) const MAX_DEPTH: usize = 32;

#[derive(Debug)]
pub(super) struct Node {
    pub name: String,
    pub arguments: Vec<String>,
    pub span: Range<usize>,
    pub children: Vec<Node>,
    pub block: bool,
}

#[derive(Debug)]
pub(super) struct SyntaxError {
    pub span: Range<usize>,
    pub message: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Word(String),
    Newline,
    Open,
    Close,
    End,
    Left,
    Right,
}

#[derive(Debug)]
struct Token {
    kind: Kind,
    span: Range<usize>,
}

pub(super) fn parse(text: &str, format: SourceKind) -> Result<Vec<Node>, SyntaxError> {
    let tokens = lex(text, format)?;
    let mut frames: Vec<Node> = vec![Node {
        name: String::new(),
        arguments: vec![],
        span: 0..0,
        children: vec![],
        block: true,
    }];
    let mut statement: Vec<&Token> = Vec::new();
    for token in &tokens {
        match (&token.kind, format) {
            (Kind::Word(_), _) | (Kind::Left | Kind::Right, SourceKind::Apache) => {
                statement.push(token)
            }
            (Kind::Newline, SourceKind::Apache) | (Kind::End, SourceKind::Nginx) => {
                if statement.is_empty() {
                    continue;
                }
                if format == SourceKind::Apache
                    && matches!(statement.first().map(|t| &t.kind), Some(Kind::Left))
                {
                    if !matches!(statement.last().map(|t| &t.kind), Some(Kind::Right)) {
                        return Err(error(token.span.clone(), "unterminated Apache section"));
                    }
                    let header = statement
                        .get(1..statement.len().saturating_sub(1))
                        .unwrap_or_default();
                    let node = node(header, true)?;
                    if let Some(name) = node.name.strip_prefix('/') {
                        let Some(open) = frames.pop() else {
                            return Err(error(token.span.clone(), "unexpected section close"));
                        };
                        if frames.is_empty()
                            || !open.name.eq_ignore_ascii_case(name)
                            || !node.arguments.is_empty()
                        {
                            return Err(error(node.span, "mismatched Apache section close"));
                        }
                        append(&mut frames, open)?;
                    } else {
                        push(&mut frames, node)?;
                    }
                } else {
                    append(&mut frames, node(&statement, false)?)?;
                }
                statement.clear();
            }
            (Kind::Newline, SourceKind::Nginx) => {}
            (Kind::Open, SourceKind::Nginx) => {
                push(&mut frames, node(&statement, true)?)?;
                statement.clear();
            }
            (Kind::Close, SourceKind::Nginx) => {
                if !statement.is_empty() {
                    return Err(error(
                        token.span.clone(),
                        "directive before closing brace needs a semicolon",
                    ));
                }
                let Some(open) = frames.pop() else {
                    return Err(error(token.span.clone(), "unexpected closing brace"));
                };
                if frames.is_empty() {
                    return Err(error(token.span.clone(), "unexpected closing brace"));
                }
                append(&mut frames, open)?;
            }
            _ => return Err(error(token.span.clone(), "unexpected delimiter")),
        }
    }
    if !statement.is_empty() || frames.len() != 1 {
        return Err(error(
            text.len()..text.len(),
            "unterminated directive or section",
        ));
    }
    frames
        .pop()
        .map(|n| n.children)
        .ok_or_else(|| error(0..0, "missing parser frame"))
}

fn node(tokens: &[&Token], block: bool) -> Result<Node, SyntaxError> {
    let mut words = Vec::new();
    for token in tokens {
        if let Kind::Word(s) = &token.kind {
            words.push(s.clone());
        } else {
            return Err(error(token.span.clone(), "unexpected section delimiter"));
        }
    }
    if words.is_empty() {
        return Err(error(0..0, "directive/section name is required"));
    }
    let name = words.remove(0);
    if name.len() > 128 || !name.is_ascii() || name.bytes().any(|c| c.is_ascii_control()) {
        return Err(error(
            tokens.first().map_or(0..0, |t| t.span.clone()),
            "invalid directive/section name",
        ));
    }
    Ok(Node {
        name,
        arguments: words,
        span: tokens.first().map_or(0, |t| t.span.start)..tokens.last().map_or(0, |t| t.span.end),
        children: vec![],
        block,
    })
}

fn push(frames: &mut Vec<Node>, node: Node) -> Result<(), SyntaxError> {
    if frames.len() > MAX_DEPTH {
        return Err(error(node.span, "section depth exceeds 32"));
    }
    frames.push(node);
    Ok(())
}

fn append(frames: &mut [Node], node: Node) -> Result<(), SyntaxError> {
    let Some(parent) = frames.last_mut() else {
        return Err(error(node.span, "missing parent section"));
    };
    parent.children.push(node);
    Ok(())
}

fn error(span: Range<usize>, message: &'static str) -> SyntaxError {
    SyntaxError { span, message }
}

fn lex(text: &str, format: SourceKind) -> Result<Vec<Token>, SyntaxError> {
    if let Some((position, ch)) = text
        .char_indices()
        .find(|(_, ch)| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(error(
            position..position + ch.len_utf8(),
            "configuration contains a forbidden control character",
        ));
    }
    let mut chars = text.char_indices().peekable();
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut line_start = true;
    while let Some((offset, ch)) = chars.next() {
        if ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) {
            return Err(error(
                offset..offset + ch.len_utf8(),
                "configuration contains a forbidden control byte",
            ));
        }
        if word.len() > MAX_TOKEN_BYTES || tokens.len() >= MAX_TOKENS {
            return Err(error(start..offset, "token byte/count budget exceeded"));
        }
        if ch == '\\' {
            if !started {
                start = offset;
                started = true;
            }
            let Some((_, next)) = chars.next() else {
                return Err(error(offset..text.len(), "incomplete escape"));
            };
            if next == '\n' {
                continue;
            }
            if next == '\r' && chars.peek().is_some_and(|(_, c)| *c == '\n') {
                chars.next();
                continue;
            }
            if next == '\0' || next.is_control() && next != '\t' {
                return Err(error(offset..offset + 1, "invalid escaped control"));
            }
            // Preserve unknown escapes (regexes/Windows paths); never evaluate them.
            if !matches!(next, '\\' | '\'' | '"' | ' ' | '\t' | '#' | '{' | '}' | ';') {
                word.push('\\');
            }
            word.push(next);
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else if ch == '\n' && format == SourceKind::Apache {
                return Err(error(start..offset, "unterminated Apache quoted token"));
            } else {
                word.push(ch);
            }
            continue;
        }
        if matches!(ch, '\'' | '"') {
            if !started {
                start = offset;
                started = true;
            }
            quote = Some(ch);
            line_start = false;
            continue;
        }
        if ch == '#' && (format == SourceKind::Nginx || line_start) {
            while chars.peek().is_some_and(|(_, c)| *c != '\n') {
                chars.next();
            }
            continue;
        }
        if ch == '$' && chars.peek().is_some_and(|(_, c)| *c == '{') {
            if !started {
                start = offset;
                started = true;
            }
            word.push(ch);
            chars.next();
            word.push('{');
            let mut closed = false;
            for (_, c) in chars.by_ref() {
                if word.len() >= MAX_TOKEN_BYTES || c.is_control() {
                    break;
                }
                word.push(c);
                if c == '}' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(error(
                    start..offset + 1,
                    "unterminated or oversized variable reference",
                ));
            }
            line_start = false;
            continue;
        }
        let delimiter = match (ch, format) {
            ('\n', _) => Some(Kind::Newline),
            ('{', SourceKind::Nginx) => Some(Kind::Open),
            ('}', SourceKind::Nginx) => Some(Kind::Close),
            (';', SourceKind::Nginx) => Some(Kind::End),
            ('<', SourceKind::Apache) => Some(Kind::Left),
            ('>', SourceKind::Apache) => Some(Kind::Right),
            _ => None,
        };
        if ch.is_whitespace() || delimiter.is_some() {
            if started {
                tokens.push(Token {
                    kind: Kind::Word(std::mem::take(&mut word)),
                    span: start..offset,
                });
                started = false;
            }
            if let Some(kind) = delimiter {
                tokens.push(Token {
                    kind,
                    span: offset..offset + ch.len_utf8(),
                });
            }
            if ch == '\n' {
                line_start = true;
            }
        } else {
            if !started {
                start = offset;
                started = true;
            }
            word.push(ch);
            line_start = false;
        }
    }
    if quote.is_some() {
        return Err(error(start..text.len(), "unterminated quoted token"));
    }
    if word.len() > MAX_TOKEN_BYTES || tokens.len() >= MAX_TOKENS {
        return Err(error(start..text.len(), "token byte/count budget exceeded"));
    }
    if started {
        tokens.push(Token {
            kind: Kind::Word(word),
            span: start..text.len(),
        });
    }
    if format == SourceKind::Apache {
        tokens.push(Token {
            kind: Kind::Newline,
            span: text.len()..text.len(),
        });
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_arbitrary_unicode_and_delimiter_inputs_never_panic() {
        let alphabet: Vec<char> = "ab$%{}<>;#'\"\\/ \n\ré界\0".chars().collect();
        let mut state = 0x1234_5678_u64;
        for length in 0..512 {
            let mut input = String::new();
            for _ in 0..length {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let index = usize::from(state.to_le_bytes()[3]) % alphabet.len();
                if let Some(ch) = alphabet.get(index) {
                    input.push(*ch);
                }
            }
            let _ = parse(&input, SourceKind::Apache);
            let _ = parse(&input, SourceKind::Nginx);
        }
    }
}
