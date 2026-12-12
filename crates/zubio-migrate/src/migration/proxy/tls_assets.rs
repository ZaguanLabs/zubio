//! Source-bound relocation without secret copying or source-policy waivers.
use super::{Issue, issue};
use crate::discovery::{Report, SourceKind};
use std::path::{Path, PathBuf};

pub(super) struct Assets {
    pub certificate: Option<(PathBuf, PathBuf)>,
    pub chain_certificate: Option<PathBuf>,
}

fn absolute_file(path: &Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some_and(|s| {
            !s.bytes().any(|b| b.is_ascii_control())
                && s[1..]
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | ".."))
        })
}

pub(super) fn map(
    source: &Report,
    scope: usize,
    certificate: Option<(PathBuf, PathBuf)>,
    chain_certificate: Option<PathBuf>,
    deployment: Option<super::super::TlsDeployment>,
) -> Result<Assets, Issue> {
    let Some(target) = deployment else {
        return Ok(Assets {
            certificate,
            chain_certificate,
        });
    };
    let fail = |code, reason| issue(scope, Some(scope), code, reason);
    if source.source_kind != SourceKind::Apache
        || target.asset_policy != "zubio_tls_assets_v1"
        || certificate.is_none()
    {
        return Err(fail(
            "E_TLS_ASSET_CONTRACT",
            "TLS asset mapping requires Apache, enabled native source TLS and explicit zubio_tls_assets_v1; transport and certificate policy remain independently gated",
        ));
    }
    let Some((source_certificate, source_key)) = certificate else {
        return Err(fail(
            "E_TLS_ASSET_CONTRACT",
            "source TLS assets are missing",
        ));
    };
    if source_certificate.as_os_str() != target.source_certificate.as_os_str()
        || source_key.as_os_str() != target.source_key.as_os_str()
        || chain_certificate.as_deref().map(Path::as_os_str)
            != target
                .source_chain_certificate
                .as_deref()
                .map(Path::as_os_str)
        || chain_certificate.is_some() != target.chain_certificate.is_some()
    {
        return Err(fail(
            "E_TLS_ASSET_SOURCE",
            "declare the exact effective source certificate/key/optional chain paths and preserve chain presence; overridden, omitted and extra source assets cannot be substituted silently",
        ));
    }
    if ![
        &target.source_certificate,
        &target.source_key,
        &target.certificate,
        &target.key,
    ]
    .into_iter()
    .all(|p| absolute_file(p))
        || target
            .source_chain_certificate
            .as_deref()
            .is_some_and(|p| !absolute_file(p))
        || target
            .chain_certificate
            .as_deref()
            .is_some_and(|p| !absolute_file(p) || p == target.certificate || p == target.key)
        || target.certificate == target.key
    {
        return Err(fail(
            "E_TLS_ASSET_PATH",
            "TLS asset paths must be absolute UTF-8 file paths without control bytes, empty/dot components or colliding target roles",
        ));
    }
    Ok(Assets {
        certificate: Some((target.certificate, target.key)),
        chain_certificate: target.chain_certificate,
    })
}
