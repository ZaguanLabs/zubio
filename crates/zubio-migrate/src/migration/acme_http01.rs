//! Explicit operational challenge overlay; never a source-policy exemption.
use super::{AcmeHttp01Deployment, Mode, Selection};
use crate::discovery::SourceKind;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Component,
};

pub(super) const PREFIX: &str = "/.well-known/acme-challenge/";

pub(super) fn validate(
    kind: SourceKind,
    policy: &AcmeHttp01Deployment,
    selected: &BTreeMap<usize, Selection>,
) -> Result<(), &'static str> {
    let mut scopes = BTreeSet::new();
    if kind != SourceKind::Apache
        || policy.policy != "zubio_acme_http01_v1"
        || policy.scopes.is_empty()
        || policy.scopes.len() > 128
        || selected.values().any(|s| s.mode != Mode::Native)
        || !policy.root.is_absolute()
        || policy
            .root
            .to_str()
            .is_none_or(|p| p.len() > 4096 || p.chars().any(char::is_control))
        || !matches!(
            policy.root.file_name().and_then(|n| n.to_str()),
            Some("acme-http01" | "acme-challenge")
        )
        || policy
            .root
            .components()
            .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
        || policy.scopes.iter().any(|id| {
            !scopes.insert(*id)
                || selected.get(id).is_none_or(|s| {
                    s.public_origin
                        .parse::<http::Uri>()
                        .ok()
                        .is_none_or(|u| u.scheme_str() != Some("http"))
                })
        })
    {
        return Err(
            "require Apache-only zubio_acme_http01_v1, exclusively native selections, 1..128 distinct selected HTTP scopes and an absolute purpose-only acme-http01/acme-challenge directory; no certificate or application inference is performed",
        );
    }
    Ok(())
}
