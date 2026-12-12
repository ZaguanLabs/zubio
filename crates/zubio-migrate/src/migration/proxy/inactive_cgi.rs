//! No CGI execution or user-directory translation is enabled by these facts.
use super::{args, name, parent_name, rule, static_files};
use crate::discovery::{Report, SourceKind};
use std::collections::BTreeSet;

pub(super) fn rules(source: &Report, ids: &[usize]) -> BTreeSet<usize> {
    if source.source_kind != SourceKind::Apache {
        return BTreeSet::new();
    }
    ids.iter().filter_map(|id|rule(source,*id)).filter(|r| {
        if r.block || !matches!(r.code,"R_BEHAVIOR"|"E_UNSUPPORTED") {return false;}
        let server=r.parent.is_none() || parent_name(source,r).as_deref()==Some("virtualhost");
        let directory=r.parent.and_then(|id|rule(source,id)).is_some_and(|p| {
            matches!(p.code,"R_BEHAVIOR"|"E_UNSUPPORTED") && static_files::directory(source,p)
        });
        let a=args(source,r.id);
        match name(source,r).as_str() {
            "scriptalias"=>server && matches!(a,[url,target] if crate::config::valid_redirect_prefix(url) && target.len()<=8192 && static_files::path(target)),
            "addhandler"=>(server||directory) && (2..=33).contains(&a.len()) && a[0]=="cgi-script"
                && a[1..].iter().all(|v| {
                    let v=v.strip_prefix('.').unwrap_or(v);
                    !v.is_empty() && v.len()<=32 && v.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))
                }),
            "require"=>directory && a==["local"],
            "userdir"=>server && a==["disabled"],
            _=>false,
        }
    }).map(|r|r.id).collect()
}
