# Pinned dependency advisory refresh and current CI evidence

29 October 2026. **The unchanged fixed lockfile passes a fresh known-advisory
scan. Current CI also passes its dependency policy and source checks.** This
refreshes dated evidence; it is not independent review or public release approval.

Fixed source is `72d2562`; the deployed reproduced executable remains SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No dependency, feature, implementation, test, policy, service or package changes.

## Local scan with an isolated database

Clone the official [RustSec database](https://github.com/RustSec/advisory-db) into
an owned protected directory, keeping earlier/global database evidence unchanged.
Record clean Git revision `40f5be6fb12ed93fc591bf4ab23b7d793b3f2239`, commit time
28 October 2026, and tool/input identities. Run existing cargo-audit 0.22.2 with
that path, `--no-fetch`, the exact lockfile and JSON output. No ignore, severity,
architecture/OS filter or stale-data bypass is supplied.

| Observation | Result |
|---|---|
| Database | 1,381 advisory records |
| Lockfile | 170 packages including Zubio; 169 registry dependencies |
| Known vulnerabilities | Zero; command exits 0 |
| Informational warnings | None; unmaintained/unsound/notice categories enabled |
| Inputs | Cargo manifest/lockfile, deny policy and toolchain hashes unchanged |
| Database identity | Clean repository/HEAD unchanged before and after scan |

The tool's JSON leaves database commit/date fields empty; the separate Git
identity receipt anchors this scan. Do not infer missing metadata from the JSON.
RustSec scans published advisories against package versions; no finite result
proves soundness or covers every native/OS/application dependency.
[RustSec tooling and scope](https://rustsec.org/).

## Actual current CI, separately verified

Local cargo-deny is absent; its result here comes from the actual CI execution.
Authenticated read-only API queries and retained job logs verify
[workflow 1115](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1115), head
`63e6e85ac1a5634621d3feaf0aa67a801c959249`, both jobs/all 18 steps successful.
That commit differs from the fixed source only in documentation, including README;
build/test/dependency/policy/workflow inputs are unchanged.

- Rust job: 41 Python tests, formatting, ten owned crate roots and rejected
  compiler unsafe negative control, strict Clippy, 202 passing default Rust tests,
  eleven preexisting external fixtures ignored, optimized build.
- Dependency job: pinned cargo-audit 0.22.2/cargo-deny 0.20.2 installation and
  locked fetch; audit succeeds, then advisories/bans/licenses/sources all report OK.
- Six duplicate-version warnings remain: block-buffer, cpufeatures, crypto-common,
  digest, http and syn. Preserve their existing reviewed disposition; no new
  exception or advisory ignore is introduced.

CI's advisory database commit is not observed; do not equate it to the independently
pinned local database solely because both load 1,381 records. This is current CI
evidence for matching inputs, not a newly reproduced executable hash, new enabled
external-runtime run or independent security approval. Earlier CI 1078's endpoint
reservation failure remains failed/unexplained; this pass supplies no fixture fix.

## Handoff

Protected raw/derived job logs, API results, input/tool/database identities and
the isolated database snapshot are in `private/mvp-advisory-refresh-20261029/`.
No credential is printed or copied into public documentation; no workflow is
triggered or modified during inspection. Current accepted workload budgets,
independent review, deployment monitoring/response ownership, production renewal
and authorized public switch/inverse/observation remain separate M6 requirements.
