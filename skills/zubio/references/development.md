# Development, auditing and qualification

Work in the requested checkout and preserve unrelated changes. Read the matching
source and [architecture.md](architecture.md) for the affected boundary. Historical
reports name their own artifacts; a later dirty tree is a different candidate.

## Build and dependency boundaries

The source snapshot pins Rust 1.95.0, edition 2024. Inspect `rust-toolchain.toml`,
Cargo manifests and lockfile on the selected revision; do not update the compiler
or dependencies merely to accommodate the local machine. Build all workspace
binaries for integration work: runtime fixtures can need the separate operators.

```console
cargo build --workspace --bins --locked --offline -j 2
cargo run -p zubioctl --locked --offline -- check --config config/zubio.example.conf --schema-only --json
```

`--offline` requires an already populated trusted cache. If dependencies are
missing, report the missing input or use an authorized locked fetch; do not
silently change the lockfile. Offline Cargo resolution is not a sandbox for
build scripts. Use a task-specific `CARGO_TARGET_DIR` when isolation is useful.

All owned Rust, including tests/build scripts/generated roots, forbids unsafe.
Inherit the workspace lints and keep `#![forbid(unsafe_code)]` on owned crate
roots. Clippy denies unwrap/expect. Use safe reviewed dependency APIs rather than
local syscall/crypto/protocol implementations; check integer/length arithmetic
and make input, queue and allocation bounds explicit.

The serving package owns native `.conf` validation and runtime policy (`toml`
and `winnow` are excluded from the runtime graph). Operator packages
under `crates/` own CLI administration, migration/discovery and verification
(`zubio-migrate` and `zubio-verify` retain `toml` solely for their `--deployment`
and `--cases` manifests).
Do not pull clap, toml, migration parsers, glob, sha2 or operator crates into the
production runtime graph. `scripts/check_runtime_boundary.py` enforces that
boundary. Dependency changes need the project's source/license/advisory review,
not just a smaller binary. Do not weaken checks or add unexplained ignores.

## Checks appropriate to the change

For docs/skill changes, validate instructions, links, schemas and meaningful
examples. For Rust behavior changes, run affected integration suites and required
policy checks. Before a milestone push, use the full safety-policy gates:

```console
python3 -m unittest discover -s scripts/tests
cargo fmt --all -- --check
python3 scripts/check_safety.py
python3 scripts/check_runtime_boundary.py
cargo clippy --workspace --all-targets --locked --offline -j 2 -- -D warnings
cargo test --workspace --locked --offline -j 2
cargo build --workspace --bins --release --locked --offline -j 2
cargo audit
cargo deny check
```

Record source/dirty state, toolchain and artifact identities, failures, skipped
external fixtures and advisory database identity/freshness. Default-ignored PHP,
Node, browser or other application fixtures are **not passes**. Run the relevant
real application qualification separately when required. Test counts in dated
reports are observations, not future expected constants.

Keep `actix-http` at least 3.21.3 with all optional features disabled, `pulldown-cmark`
with only `html` enabled, and `hyper` pinned at `=1.12.0` (1.13.x strips
`Content-Length` when `Transfer-Encoding` is present, bypassing Zubio's
ambiguous-backend-framing rejection). The 7 November
security update reproduced malformed final-chunk request smuggling on 3.20.0 and
added plaintext/TLS and fragmented-input regressions. The 21 November update adds
bare-LF trailer and quoted-extension cases plus partial follow-up request deadline
coverage. Compression features were already disabled; the runtime boundary now
rejects their accidental unification. Refresh advisory data before freezing a
release rather than relying on a previous clean scan. See the repository's
`docs/DEPENDENCY_REVIEW.md` for source review.

The fixture-only `ZUBIO_TEST_FRONTEND_WORKERS=4` setting can exercise worker-aware
runtime/proxy/FPM/tarpit tests. It does not configure the installed daemon; native
`runtime.frontend_workers` does. Select actual test targets from the checkout.
Do not ignore flaky failures, loosen assertions, or raise test budgets without
preserving the behavior under test and separately covering intended shedding.

## Security review

Follow the complete request/response lifecycle across admission, parsers, routing,
paths, upstream protocols, cancellation and response commitment. Relevant
regressions include malformed framing/duplicate authority, partial FastCGI frames,
symlink/index/alternate-route disagreement, slow reads/writes, sustained byte
drips, cumulative headers and active-stream H2 CONTINUATION stalls, plus
reload/shutdown and quota release under errors. Demonstrate that physical storage
work and transport-owned bytes remain charged after future cancellation.

Keep local control private, upstream trust verified and destination bounds
explicit. Agent headers, User-Agent strings, Markdown negotiation and published
crawl budgets do not authenticate callers. Do not promote roadmap ideas such as
RFC 9421 verification or tiered upstream admission into claims of implementation.

An audit can reduce risk, not prove immunity from every attacker. Findings should
state concrete trigger, impact, affected artifact/boundary, reproduction and
remediation evidence. Keep probes on owned disposable listeners and use inert
payloads; protect infrastructure evidence and omit credentials/request bodies.

## Performance and resource qualification

Repository tools create local fixture processes/listeners and perform substantial
work. Review their options before running; do not treat them as read-only host
diagnostics. Give them an isolated workspace, available CPU/storage, explicit
process cleanup and an appropriate temporary cgroup when qualifying budgets.

Example benchmark after building an identified release (choose a new protected
output path and appropriate workload size):

```console
python3 scripts/benchmark_daemon.py --binary target/release/zubio \
  --output /protected/new-benchmark.json --workers 1 4 --processes 4 \
  --tls --fresh-connections --handlers static \
  --requests 16384 --concurrency 1 8 32 128
```

This script uses a benchmark admission profile, not service defaults. Compare
identical workload/configuration on the same host, exact artifact hashes,
validated response bodies/statuses/counters, throughput, latency tails, CPU,
RSS/FDs, cgroup memory and rejection/partial counts. Include low concurrency and
proxy/PHP workloads relevant to the deployment. Python/client/backend contention,
one H2 connection's worker affinity and shared admission can limit scaling;
multiple workers do not imply linear throughput or lower CPU per request.

Other scoped probes:

```console
python3 scripts/probe_daemon_security.py --binary target/release/zubio --workers 4 --expect-hardened --output /protected/new-security-probes.json
python3 scripts/probe_agent_serving.py --binary target/release/zubio --workers 4 --output /protected/new-agent-probes.json
python3 scripts/qualify_daemon_budget.py --binary target/release/zubio --workers 4 --tarpits --agent-serving --output /protected/new-budget.json
```

Budget qualification needs a fresh dedicated cgroup matching the intended
MemoryHigh/MemoryMax, TasksMax, FD and CPU profile; otherwise measurements can
include previous activity or lack enforcement. The default spool saturation can
consume roughly 512 MiB, including tmpfs charges. Do not run it in an existing
production service cgroup. These inert fixtures do not qualify actual Laravel,
Next.js, Nextcloud or other production application capacity.

## Release identity and reproducibility

`scripts/check_reproducible.py --revision COMMIT --output NEW_DIRECTORY` archives
one **committed** revision and builds all four binaries twice in fresh source and
target trees with pinned local tooling and a trusted offline cache. The output
parent must exist; the output directory must not. It retains private evidence and
artifact hashes. Uncommitted edits are excluded, so it cannot qualify a dirty
working tree. It does not install a compiler, fetch dependencies or deploy.

A matching result establishes repeatability on that host with recorded inputs,
not independent toolchain trust or deployment readiness. Retain the checker,
commit, lockfile, toolchain and all four executable identities with functional,
security and resource qualification. A known vulnerability, owned unsafe code,
failed required check or unreviewed significant dependency boundary blocks a
release under repository policy. Independent boundary review and deployment
scope remain separate from passing tests. Prepare a concrete rollback and
reviewable candidate before an authorized activation.
