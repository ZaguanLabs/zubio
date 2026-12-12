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
    pub section_suffix: bool,
    /// Only an opening, bounded literal comment; closing annotations never qualify.
    pub safe_open_comment_suffix: bool,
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
    SectionSuffix,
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
        section_suffix: false,
        safe_open_comment_suffix: false,
    }];
    let mut statement: Vec<&Token> = Vec::new();
    for token in &tokens {
        match (&token.kind, format) {
            (Kind::Word(_), _)
            | (Kind::Left | Kind::Right | Kind::SectionSuffix, SourceKind::Apache) => {
                statement.push(token)
            }
            (Kind::Newline, SourceKind::Apache) | (Kind::End, SourceKind::Nginx) => {
                if statement.is_empty() {
                    continue;
                }
                if format == SourceKind::Apache
                    && matches!(statement.first().map(|t| &t.kind), Some(Kind::Left))
                {
                    let suffix =
                        matches!(statement.last().map(|t| &t.kind), Some(Kind::SectionSuffix));
                    let end = statement.len().saturating_sub(if suffix { 2 } else { 1 });
                    if !matches!(statement.get(end).map(|t| &t.kind), Some(Kind::Right)) {
                        return Err(error(token.span.clone(), "unterminated Apache section"));
                    }
                    let header = statement.get(1..end).unwrap_or_default();
                    let mut node = node(header, true)?;
                    node.section_suffix = suffix;
                    node.safe_open_comment_suffix = suffix
                        && statement
                            .last()
                            .and_then(|t| text.get(t.span.clone()))
                            .is_some_and(safe_section_comment);
                    if let Some(name) = node.name.strip_prefix('/') {
                        let Some(mut open) = frames.pop() else {
                            return Err(error(token.span.clone(), "unexpected section close"));
                        };
                        if frames.is_empty()
                            || !open.name.eq_ignore_ascii_case(name)
                            || !node.arguments.is_empty()
                        {
                            return Err(error(node.span, "mismatched Apache section close"));
                        }
                        open.section_suffix |= suffix;
                        open.safe_open_comment_suffix &= !suffix;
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
    if name.is_empty()
        || name.len() > 128
        || !name.is_ascii()
        || name.bytes().any(|c| c.is_ascii_control())
    {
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
        section_suffix: false,
        safe_open_comment_suffix: false,
    })
}

fn safe_section_comment(text: &str) -> bool {
    let text = text.strip_suffix('\r').unwrap_or(text);
    text.starts_with('#')
        && text.len() <= 256
        && !text.contains(['<', '>', '\\'])
        && !text.contains("${")
        && !text.contains("%{")
        && text
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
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
    let mut section_line = false;
    let mut after_section = false;
    let mut need_space = false;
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
        if need_space {
            if !ch.is_whitespace() && !matches!(ch, ';' | '{' | ')') {
                return Err(error(
                    offset..offset + ch.len_utf8(),
                    "nginx quoted token needs a delimiter",
                ));
            }
            need_space = false;
        }
        if format == SourceKind::Apache && ch == '<' && line_start && !started {
            section_line = true;
        }
        if !ch.is_whitespace() && ch != '#' {
            after_section = false;
        }
        if ch == '\\' {
            if format == SourceKind::Apache {
                let mut following = chars.clone();
                let first = following.next();
                if matches!(first, Some((_, '\n'))) {
                    chars.next();
                    continue;
                }
                if matches!(first, Some((_, '\r'))) && matches!(following.next(), Some((_, '\n'))) {
                    chars.next();
                    chars.next();
                    continue;
                }
            }
            if !started {
                start = offset;
                started = true;
            }
            line_start = false;
            if format == SourceKind::Apache
                && quote.is_none()
                && chars.peek().is_none_or(|(_, c)| *c != '\\')
            {
                // An unquoted backslash does not quote the following space/hash.
                word.push('\\');
                continue;
            }
            let Some((_, next)) = chars.next() else {
                return Err(error(offset..text.len(), "incomplete escape"));
            };
            match (format, next) {
                (_, '\\') => word.push('\\'),
                (SourceKind::Apache, ch) if quote == Some(ch) => word.push(ch),
                (SourceKind::Nginx, '\'' | '"') => word.push(next),
                (SourceKind::Nginx, 'n') => word.push('\n'),
                (SourceKind::Nginx, 'r') => word.push('\r'),
                (SourceKind::Nginx, 't') => word.push('\t'),
                (_, ch) => {
                    word.push('\\');
                    word.push(ch);
                }
            }
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
                tokens.push(Token {
                    kind: Kind::Word(std::mem::take(&mut word)),
                    span: start..offset + ch.len_utf8(),
                });
                started = false;
                need_space = format == SourceKind::Nginx;
            } else if ch == '\n' && format == SourceKind::Apache {
                return Err(error(start..offset, "unterminated Apache quoted token"));
            } else {
                word.push(ch);
            }
            continue;
        }
        if matches!(ch, '\'' | '"') && !started {
            start = offset;
            started = true;
            quote = Some(ch);
            line_start = false;
            continue;
        }
        let suffix =
            ch == '#' && format == SourceKind::Apache && section_line && after_section && !started;
        if ch == '#'
            && ((format == SourceKind::Nginx && !started)
                || (format == SourceKind::Apache && line_start)
                || suffix)
        {
            let mut end = offset + 1;
            loop {
                let mut previous = None;
                let mut last = None;
                while let Some(&(position, next)) = chars.peek() {
                    if next == '\n' {
                        break;
                    }
                    if suffix && matches!(next, '<' | '>') {
                        return Err(error(
                            offset..position + 1,
                            "ambiguous Apache section suffix",
                        ));
                    }
                    chars.next();
                    end = position + next.len_utf8();
                    previous = last;
                    last = Some(next);
                }
                if format == SourceKind::Apache
                    && (last == Some('\\') || (last == Some('\r') && previous == Some('\\')))
                    && chars.peek().is_some()
                {
                    chars.next();
                    continue;
                }
                break;
            }
            if suffix {
                tokens.push(Token {
                    kind: Kind::SectionSuffix,
                    span: offset..end,
                });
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
        // IfVersion's leading > or >= is an operand, not the section close.
        // Keep this exception local to that exact header position; other
        // unexpected section delimiters must retain their rejection.
        let version_operator = ch == '>'
            && (!started || word == "!")
            && tokens.len() >= 2
            && matches!(&tokens[tokens.len()-1].kind, Kind::Word(name) if name.eq_ignore_ascii_case("IfVersion"))
            && tokens[tokens.len() - 2].kind == Kind::Left;
        let delimiter = match (ch, format) {
            ('\n', _) => Some(Kind::Newline),
            ('{', SourceKind::Nginx) => Some(Kind::Open),
            ('}', SourceKind::Nginx) => Some(Kind::Close),
            (';', SourceKind::Nginx) => Some(Kind::End),
            ('<', SourceKind::Apache) if section_line && line_start && !started => Some(Kind::Left),
            ('>', SourceKind::Apache) if section_line && !version_operator => Some(Kind::Right),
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
                section_line = false;
                after_section = false;
            } else if format == SourceKind::Apache && ch == '>' && section_line {
                after_section = true;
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
    fn apache_version_comparisons_preserve_operators_without_evaluating_conditions()
    -> Result<(), Box<dyn std::error::Error>> {
        for operator in [
            ">", ">=", "<", "<=", "=", "==", "!>", "!>=", "!<", "!<=", "!=", "!~",
        ] {
            let text = format!("<IfVersion {operator} 2.4>\nRequire all denied\n</IfVersion>\n");
            let nodes = parse(&text, SourceKind::Apache).map_err(|e| e.message)?;
            assert_eq!(nodes[0].arguments, [operator, "2.4"]);
            assert_eq!(nodes[0].children[0].name, "Require");
        }
        let nodes = parse(
            "<iFvErSiOn >= 2.4> # annotation\nRequire all denied\n</iFvErSiOn>\n",
            SourceKind::Apache,
        )
        .map_err(|e| e.message)?;
        assert!(nodes[0].section_suffix);
        for bad in [
            "<FilesMatch > private>\n</FilesMatch>\n",
            "<IfVersion >= 2.4>>\n</IfVersion>\n",
            "<IfVersion >= 2.4> # ambiguous >\n</IfVersion>\n",
        ] {
            assert!(parse(bad, SourceKind::Apache).is_err());
        }
        Ok(())
    }

    #[test]
    fn apache_continuations_do_not_create_arguments_and_comments_continue() {
        let nodes = parse(
            "# private note \\\nInclude hidden.conf\nHeader set X-Fixture \\\n \"joined\\nvalue\"\n",
            SourceKind::Apache,
        );
        assert!(nodes.is_ok());
        if let Ok(nodes) = nodes {
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].name, "Header");
            assert_eq!(nodes[0].arguments, ["set", "X-Fixture", "joined\\nvalue"]);
        }
    }

    #[test]
    fn source_formats_keep_their_distinct_quote_and_escape_rules() {
        let apache = parse(
            r#"Header set X-Fixture "one""two" a\ b "c\ d" "n\n""#,
            SourceKind::Apache,
        );
        assert!(apache.is_ok());
        if let Ok(nodes) = apache {
            assert_eq!(
                nodes[0].arguments,
                [
                    "set",
                    "X-Fixture",
                    "one",
                    "two",
                    "a\\",
                    "b",
                    "c\\ d",
                    "n\\n"
                ]
            );
        }
        let nginx = parse(r#"set fixture "a\tb\nc\r";"#, SourceKind::Nginx);
        assert!(nginx.is_ok());
        if let Ok(nodes) = nginx {
            assert_eq!(nodes[0].arguments, ["fixture", "a\tb\nc\r"]);
        }
        assert!(parse(r#"set fixture "one""two";"#, SourceKind::Nginx).is_err());
        assert!(parse(r#"set fixture "one"suffix;"#, SourceKind::Nginx).is_err());
    }

    #[test]
    fn hashes_inside_nginx_tokens_and_unknown_escapes_remain_literal() {
        let parsed = parse(
            "set fixture bare#value; # discarded\nset other path\\ with\\#markers;",
            SourceKind::Nginx,
        );
        assert!(parsed.is_ok());
        if let Ok(nodes) = parsed {
            assert_eq!(nodes[0].arguments, ["fixture", "bare#value"]);
            assert_eq!(nodes[1].arguments, ["other", "path\\ with\\#markers"]);
        }
    }

    #[test]
    fn apache_section_annotations_are_explicit_and_ambiguous_tails_fail() {
        let parsed = parse(
            "<FilesMatch \"private\\.cfg$\"> # annotation with an unmatched quote \"\nRequire all denied\n</FilesMatch> # close\n",
            SourceKind::Apache,
        );
        assert!(parsed.is_ok());
        if let Ok(nodes) = parsed {
            assert_eq!(nodes[0].arguments, ["private\\.cfg$"]);
            assert!(nodes[0].section_suffix);
            assert_eq!(nodes[0].children[0].name, "Require");
        }
        assert!(
            parse(
                "<FilesMatch private> # ambiguous > tail\n</FilesMatch>\n",
                SourceKind::Apache
            )
            .is_err()
        );
        let parsed = parse(
            "Header set X-Fixture value # ordinary directive arguments\n",
            SourceKind::Apache,
        );
        assert!(parsed.is_ok());
        if let Ok(nodes) = parsed {
            assert_eq!(
                nodes[0].arguments,
                [
                    "set",
                    "X-Fixture",
                    "value",
                    "#",
                    "ordinary",
                    "directive",
                    "arguments"
                ]
            );
        }
    }

    #[test]
    fn opening_section_comment_facts_preserve_annotation_gates_and_reject_closing_tails()
    -> Result<(), Box<dyn std::error::Error>> {
        for (opening, closing, expected) in [
            (" # reviewed PHP handler", "", true),
            ("\t# reviewed\r", "", true),
            (" # reviewed", " # close", false),
            ("", " # close", false),
            ("", "", false),
        ] {
            let text = format!(
                "<FilesMatch \"fixture\">{opening}\nSetHandler value\n</FilesMatch>{closing}\n"
            );
            let nodes = parse(&text, SourceKind::Apache).map_err(|e| e.message)?;
            assert_eq!(
                nodes[0].safe_open_comment_suffix, expected,
                "{opening:?} {closing:?}"
            );
            assert_eq!(
                nodes[0].section_suffix,
                !opening.is_empty() || !closing.is_empty()
            );
        }
        Ok(())
    }

    #[test]
    fn opening_section_comment_facts_never_authorize_escapes_variables_unicode_or_long_tails()
    -> Result<(), Box<dyn std::error::Error>> {
        for tail in [
            " # a\\b".to_owned(),
            " # ${value}".to_owned(),
            " # %{value}".to_owned(),
            " # café".to_owned(),
            " # ".to_owned() + &"x".repeat(256),
            " # continued\\\nmore".to_owned(),
        ] {
            let text = format!("<FilesMatch fixture>{tail}\nSetHandler value\n</FilesMatch>\n");
            let nodes = parse(&text, SourceKind::Apache).map_err(|e| e.message)?;
            assert!(
                nodes[0].section_suffix && !nodes[0].safe_open_comment_suffix,
                "{tail:?}"
            );
        }
        for tail in [" # extra >", " # <unknown>"] {
            assert!(
                parse(
                    &format!("<FilesMatch fixture>{tail}\n</FilesMatch>\n"),
                    SourceKind::Apache
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn apache_crlf_continuations_and_comment_spans_keep_original_offsets() {
        let text = "# note \\\r\nInclude hidden.conf\r\nHeader set X-Fixture \\\r\n \"safe\"\r\n";
        let parsed = parse(text, SourceKind::Apache);
        assert!(parsed.is_ok());
        if let Ok(nodes) = parsed {
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].arguments, ["set", "X-Fixture", "safe"]);
            assert_eq!(
                &text[nodes[0].span.start..nodes[0].span.start + 6],
                "Header"
            );
        }
    }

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
