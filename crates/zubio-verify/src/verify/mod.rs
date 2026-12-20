//! Bounded explicit comparisons, read-only unless disposable tests are enabled.
//! No discovery, redirects or retries.

mod client;
mod manifest;

use std::{io, path::PathBuf, time::Duration};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::source::read_bounded;

/// Connection URLs require numeric IPs; public Host/SNI comes from each case.
pub struct Options {
    /// Enable only for independently provisioned disposable application data.
    /// Must agree with the manifest's explicit disposable declaration.
    pub disposable: bool,
    pub baseline: String,
    pub candidate: String,
    pub cases: PathBuf,
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub report_version: u32,
    pub protocol: &'static str,
    pub passed: bool,
    pub disposable: bool,
    pub tool_version: &'static str,
    pub baseline_target_sha256: String,
    pub candidate_target_sha256: String,
    pub manifest_sha256: String,
    pub ca_sha256: Option<String>,
    pub issues: Vec<Issue>,
    pub cases: Vec<CaseResult>,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Issue {
    pub code: &'static str,
    /// One-based manifest occurrence, never a source value.
    pub case: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct CaseResult {
    pub id: String,
    pub passed: bool,
    pub baseline: Option<Observation>,
    pub candidate: Option<Observation>,
    pub baseline_error: Option<&'static str>,
    pub candidate_error: Option<&'static str>,
    pub differences: Vec<&'static str>,
    pub header_differences: Vec<String>,
    pub trailer_differences: Vec<String>,
}

/// Values and body fingerprints are deliberately absent from public results.
#[derive(Debug, Serialize)]
pub struct Observation {
    pub status: u16,
    pub body_bytes: u64,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in hash {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Validate the entire manifest/trust material before opening either endpoint.
/// File I/O failures return an error; invalid manifests and network differences
/// return a failed, redacted report. This never writes or activates configuration.
pub fn run(options: Options) -> io::Result<Report> {
    run_with_protocol(options, false)
}

/// Require verified TLS and h2 ALPN for every comparison.
pub fn run_http2(options: Options) -> io::Result<Report> {
    run_with_protocol(options, true)
}

fn run_with_protocol(options: Options, http2: bool) -> io::Result<Report> {
    let bytes = read_bounded(&options.cases, 1_048_576)?;
    let mut report = Report {
        report_version: 1,
        protocol: if http2 { "HTTP/2" } else { "HTTP/1.1" },
        passed: false,
        disposable: options.disposable,
        tool_version: env!("CARGO_PKG_VERSION"),
        baseline_target_sha256: digest(options.baseline.as_bytes()),
        candidate_target_sha256: digest(options.candidate.as_bytes()),
        manifest_sha256: digest(&bytes),
        ca_sha256: None,
        issues: vec![],
        cases: vec![],
        limitations: vec![
            "one protocol per run, no redirects, DNS, cookie jar, decompression, reuse or retries",
            "disposable mode requires operator-provisioned isolated data; no automatic cleanup, cookie jar or rollback",
            "deterministic bounded cases only; dynamic/streaming protocols need dedicated fixtures",
            "a passing finite corpus does not prove complete equivalence or production readiness",
        ],
    };
    let inputs = (|| {
        let manifest = manifest::compile(&bytes, options.disposable)?;
        let baseline = client::Target::parse(&options.baseline, http2)?;
        let candidate = client::Target::parse(&options.candidate, http2)?;
        if http2 && !(baseline.tls && candidate.tls) {
            return Err(Issue {
                code: "E_VERIFY_HTTP2_TLS",
                case: None,
            });
        }
        Ok::<_, Issue>((manifest, baseline, candidate))
    })();
    let (manifest, baseline, candidate) = match inputs {
        Ok(inputs) => inputs,
        Err(issue) => {
            report.issues.push(issue);
            return Ok(report);
        }
    };
    report.disposable = manifest.disposable;
    let pem = options
        .ca_file
        .as_deref()
        .map(|path| read_bounded(path, 1_048_576))
        .transpose()?;
    report.ca_sha256 = pem.as_deref().map(digest);
    let tls = match client::tls_config(pem.as_deref(), baseline.tls || candidate.tls, http2) {
        Ok(tls) => tls,
        Err(issue) => {
            report.issues.push(issue);
            return Ok(report);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let work = async {
            for case in &manifest.cases {
                let (left, right) = tokio::join!(
                    client::fetch(&baseline, case, &manifest, tls.as_ref()),
                    client::fetch(&candidate, case, &manifest, tls.as_ref()),
                );
                report.cases.push(compare(case, left, right));
            }
        };
        tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(manifest.run_timeout_ms)) => {
                report.issues.push(Issue {
                    code: "E_VERIFY_RUN_TIMEOUT",
                    case: Some(report.cases.len() + 1),
                });
            }
            _ = work => {}
        }
    });
    report.passed = report.issues.is_empty()
        && report.cases.len() == manifest.cases.len()
        && report.cases.iter().all(|case| case.passed);
    Ok(report)
}

fn compare(
    case: &manifest::Case,
    left: Result<client::Response, &'static str>,
    right: Result<client::Response, &'static str>,
) -> CaseResult {
    let mut result = CaseResult {
        id: case.id.clone(),
        passed: false,
        baseline: None,
        candidate: None,
        baseline_error: left.as_ref().err().copied(),
        candidate_error: right.as_ref().err().copied(),
        differences: vec![],
        header_differences: vec![],
        trailer_differences: vec![],
    };
    for (response, observation) in [
        (&left, &mut result.baseline),
        (&right, &mut result.candidate),
    ] {
        match response {
            Ok(response) => {
                *observation = Some(Observation {
                    status: response.status,
                    body_bytes: response.body_bytes,
                });
                if response.status != case.expected_status {
                    result.differences.push("E_VERIFY_EXPECTED_STATUS");
                }
                if case
                    .expected_body_sha256
                    .as_ref()
                    .is_some_and(|expected| *expected != response.body_sha256)
                {
                    result.differences.push("E_VERIFY_EXPECTED_BODY");
                }
            }
            Err(code) => result.differences.push(code),
        }
    }
    if let (Ok(left), Ok(right)) = (left, right) {
        if left.status != right.status {
            result.differences.push("E_VERIFY_STATUS");
        }
        if left.body_bytes != right.body_bytes || left.body_sha256 != right.body_sha256 {
            result.differences.push("E_VERIFY_BODY");
        }
        for header in &case.compare_headers {
            if !left
                .headers
                .get_all(header)
                .iter()
                .eq(right.headers.get_all(header).iter())
            {
                result.header_differences.push(header.to_string());
            }
            if !left
                .trailers
                .get_all(header)
                .iter()
                .eq(right.trailers.get_all(header).iter())
            {
                result.trailer_differences.push(header.to_string());
            }
        }
    }
    result.differences.sort_unstable();
    result.differences.dedup();
    result.passed = result.differences.is_empty()
        && result.header_differences.is_empty()
        && result.trailer_differences.is_empty();
    result
}
