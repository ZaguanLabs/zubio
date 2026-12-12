# Safety policy

Zubio-owned Rust forbids unsafe code. This includes the library, executable,
tests, examples, build scripts, benchmarks, fuzz harnesses and generated code in
project crates. No local helper, native implementation or fork may bypass this
ownership boundary. Maintained upstream dependencies may encapsulate unsafe or
native code behind safe APIs, subject to the dependency review.

The owner-approved [isolated PHP companion experiment](EXPERIMENTAL_PHPD.md)
adds an explicitly separate owned C SAPI executable under
`crates/zubio-phpd/worker/`. It is a new native security boundary requiring its
own review and sanitizer/application qualification; the Rust checks below do
not cover it. No Rust unsafe exception is introduced, and no main-daemon or
Rust-library target may compile/link/load this C code or PHP. This experiment
is outside the production release qualification and cannot be used to bypass
the daemon's ownership policy. Its supervisor is an optional workspace member;
ordinary builds never compile or download PHP.

`Cargo.toml` sets the workspace `unsafe_code` lint to `forbid`; each workspace
package must inherit it. Every owned crate root also declares
`#![forbid(unsafe_code)]`. Modules inherit the crate's prohibition.
`scripts/check_safety.py` checks all Cargo-discovered roots and inheritance,
compiles all targets, and demonstrates rejection of the inert negative-control
fixture. The fixture is text input to rustc, not an application module or target.
Clippy additionally denies unwrap/expect calls in owned Rust, including tests.

Use safe dependency APIs, checked lengths, bounded input and queues, and explicit
failure paths. Do not log source excerpts, credentials, key bytes, header values
or application bodies. Native TOML errors report source positions without
echoing parser messages that could contain input values. Validated configuration
Debug output omits source text. Discovery reports omit argument values entirely;
paths, directive names, file hashes and locations remain visible, so protect
reports as infrastructure metadata. Newly written reports use mode 0600 and
create-new semantics, never overwrite.

Private-key PEM reads use bounded, stable, single-allocation zeroizing buffers;
files with world permissions or group-write permission fail validation. Controlled
group-read access supports a restricted service/certificate-renewal arrangement.
This limits temporary key exposure; it does not promise erasure of every key copy
inside upstream providers, the allocator, registers or the operating system.

The compiler, standard library, OS, dependency internals, native code and build
toolchain remain trusted implementation. A clean lint/advisory check does not
prove soundness or complete security. Review changes crossing a security
boundary, retain adversarial tests and monitor the deployed dependency set.

Run before each milestone push:

```console
cargo fetch --locked
python3 -m unittest discover -s scripts/tests
cargo fmt --all -- --check
python3 scripts/check_safety.py
python3 scripts/check_runtime_boundary.py
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --bins --release --locked --offline
cargo audit
cargo deny check
```

The Gitea workflow in `.gitea/workflows/ci.yml` includes weekly advisory/source/
license checks and uses pinned, explicitly sourced external actions with
checkout credentials not persisted. It needs repository Actions enabled and an
`ubuntu-latest` runner supporting the declared actions/toolchain installation,
OpenSSL and a native build toolchain; the workflow provisions Python 3.12.
See [Gitea Actions](https://docs.gitea.com/usage/actions/quickstart/).
Runtime integration tests target Linux with readable `/proc` networking,
per-child FD/scheduler observations and permission to adjust the owned test
child's soft resource limit. Subprocess listeners select free unprivileged ports
outside the observed dynamic port range to avoid automatic allocation during
the close/rebind handoff. The helper reads both port-range and unprivileged-port
sysctls and uses a bounded search; it changes neither sysctl. An external process
explicitly binding the same port can still cause a visible failure. A shared
fixture process lock additionally protects reservations from sibling children
between fork and exec; all other subprocess launches in that integration binary
join the same lock. Request workloads remain concurrent. No startup retry or
ignored assertion hides failures. Parser-only suites do not need that helper.
See [subprocess fixture coordination](ADR_PROCESS_FIXTURES.md) for the launch
lock and readiness contract.

Authenticated observation on 27 October 2026 through an existing local `tea`
profile establishes actual remote execution. The original candidate
[run 1039](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1039) fails at
Python setup before its Rust checks; it remains failed evidence. The workflow
now selects a digest-pinned Ubuntu 24.04 runner image, explicitly runs as its
non-root user, limits compilation to two jobs and supplies a job-private 1 GiB
tmpfs. A preflight proves non-root execution and anonymous-file support. Existing
fixture privilege checks and mandatory anonymous-spool startup are preserved.
All original check commands/action pins remain unchanged.

[Run 1045](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1045), commit
`c1c1c1f99a71c614f0dd24b51d2f5a985ec69129`, passes both jobs and all 18 steps:
41 Python tests, formatting, ten owned roots/compiler unsafe negative control,
strict Clippy, **201 Rust tests**, optimized build and advisory/deny checks.
The **eleven preexisting external-runtime fixtures are ignored by default in
CI**; none is removed or newly ignored. Their separately enabled 212-test local
record and candidate-specific application checks remain distinct evidence.
All application inputs match the pinned `c77e42a` source outside docs/CI; no
server, test, Cargo graph or security control changes were needed.

Runner settings, host packages, production services and branch protection have
not been changed. Private failed/successful run/job/log and image metadata is
retained under ignored `private/mvp-acceptance-c77e42a/ci/`. CLI-managed
credentials remain outside reports and command arguments. The image/toolchain
trust boundary is recorded in [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md).

An applicable unresolved vulnerability, owned unsafe code, failed required test
or an unreviewed significant dependency boundary blocks a release. Fix or update
the dependency, or record precise non-applicability for review; never add an
unexplained advisory ignore. Project owner/deployer is initially responsible for
monitoring CI/advisories, patching and rerunning checks; actual deployment and
response windows must be recorded before cutover.

The [29 October refresh](MVP_ADVISORY_REFRESH.md) records a new pinned RustSec scan
with zero known vulnerabilities/warnings and verifies actual CI 1115: 202 default
Rust/41 Python tests, ten roots/negative control and all dependency-policy checks.
The eleven external fixtures retain separate enabled evidence. This does not
resolve earlier failed CI attribution or supply independent review/deployment
approval; the owned-unsafe ban and all existing policy checks remain unchanged.

The [binary extraction](BINARY_LAYOUT.md) extends this policy to four workspace
packages and 19 owned target roots. Production dependency checks exclude dev
edges deliberately; the complete workspace still receives dependency/advisory
review. The runtime boundary check prevents operator packages/parsers from
returning to the serving package. No existing unsafe or dependency-policy rule
is relaxed.
