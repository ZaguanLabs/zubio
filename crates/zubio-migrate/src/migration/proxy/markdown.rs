//! Explicit adoption of bounded CommonMark, never implicit Discount equivalence.
use super::{Issue, args, issue, name, parent_name, rule, scalar};
use crate::{
    config::MarkdownHtml,
    discovery::{Report, Rule, SourceKind},
};
use std::path::{Component, Path, PathBuf};

fn absolute(text: &str) -> bool {
    Path::new(text).is_absolute()
        && text.len() <= 4096
        && !text.bytes().any(|b| {
            b.is_ascii_control()
                || matches!(b, b'\\' | b'%' | b'?' | b'#' | b'$' | b'*' | b'[' | b']')
        })
        && text
            .split('/')
            .skip(1)
            .all(|p| !p.is_empty() && !matches!(p, "." | ".."))
        && Path::new(text)
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

pub(super) fn supports(source: &Report, r: &Rule) -> bool {
    if source.source_kind != SourceKind::Apache || r.block {
        return false;
    }
    let context = r.parent.is_none()
        || parent_name(source, r).as_deref() == Some("virtualhost")
        || r.parent.and_then(|id| rule(source, id)).is_some_and(|p| {
            p.block
                && name(source, p) == "directory"
                && matches!(args(source,p.id),[path] if path == "/" || absolute(path))
                && (p.parent.is_none() || parent_name(source, p).as_deref() == Some("virtualhost"))
        });
    context
        && match name(source, r).as_str() {
            "addhandler" => args(source, r.id) == ["markdown", ".md"],
            "markdownheaderfile" | "markdownfooterfile" => {
                matches!(args(source,r.id),[path] if absolute(path))
            }
            _ => false,
        }
}

pub(super) fn plan(
    source: &Report,
    scope: usize,
    ids: &[usize],
    levels: &[Option<usize>],
    source_root: &Path,
    contract: Option<&str>,
) -> Result<Option<MarkdownHtml>, Issue> {
    let fail = || {
        issue(
            scope,
            Some(scope),
            "E_MARKDOWN_CONTRACT",
            "Markdown conversion requires explicit Apache zubio_commonmark_v1, one literal AddHandler markdown .md and only qualified filesystem contexts; it adopts native rendering/negotiation/HEAD/cache/budget differences, not Discount equivalence",
        )
    };
    let declarations: Vec<_> = ids
        .iter()
        .filter_map(|id| rule(source, *id))
        .filter(|r| supports(source, r))
        .collect();
    if declarations.is_empty() && contract.is_none() {
        return Ok(None);
    }
    if source.source_kind != SourceKind::Apache
        || contract != Some("zubio_commonmark_v1")
        || declarations
            .iter()
            .filter(|r| name(source, r) == "addhandler")
            .count()
            != 1
        || declarations.iter().any(|r| !levels.contains(&r.parent))
    {
        return Err(fail());
    }
    // Even shadowed declarations must stay within the approved source root.
    let relative = |r: &Rule| -> Result<PathBuf, Issue> {
        let [path] = args(source, r.id) else {
            return Err(fail());
        };
        Path::new(path)
            .strip_prefix(source_root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| issue(scope, Some(r.id), "E_MARKDOWN_TEMPLATE", "source Markdown templates must be literal files beneath the source document root; no external template import or symlink translation is inferred"))
    };
    for r in &declarations {
        if name(source, r) != "addhandler" {
            relative(r)?;
        }
    }
    let mut options = MarkdownHtml {
        raw_html: true,
        ..MarkdownHtml::default()
    };
    for (key, target) in [
        ("markdownheaderfile", &mut options.header),
        ("markdownfooterfile", &mut options.footer),
    ] {
        *target = scalar(source, scope, ids, key, levels)?
            .map(relative)
            .transpose()?;
    }
    Ok(Some(options))
}
