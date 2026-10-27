# Safety policy

Zubio-owned Rust forbids unsafe code. This includes the library, executable,
tests, examples, build scripts, benchmarks, fuzz harnesses and generated code in
project crates. No local helper, native implementation or fork may bypass this
ownership boundary. Maintained upstream dependencies may encapsulate unsafe or
native code behind safe APIs, subject to the dependency review.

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
cargo clippy --all-targets --locked --offline -- -D warnings
cargo test --locked --offline
cargo build --release --locked --offline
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
profile establishes that Actions and a runner are available. For candidate
`c77e42a`, [run 1039](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1039)
passes its dependency job. The Rust job fails in setup-python: Python 3.12 is
not available for the runner's operating system. Fetch, Python tests, formatting,
owned-unsafe enforcement, Clippy, Rust tests and build are all skipped. The
latest documentation run repeats that failure. This is a release qualification
failure, not successful remote validation. Keep local results separate.

Runner settings and branch protection have not been changed. Fix and qualify the
existing CI runtime without dropping checks, lowering the required Python
version or weakening safety policy. Private run/job/log evidence is retained
under ignored `private/mvp-acceptance-c77e42a/ci/`. CLI-managed credentials remain
outside reports and command arguments.

An applicable unresolved vulnerability, owned unsafe code, failed required test
or an unreviewed significant dependency boundary blocks a release. Fix or update
the dependency, or record precise non-applicability for review; never add an
unexplained advisory ignore. Project owner/deployer is initially responsible for
monitoring CI/advisories, patching and rerunning checks; actual deployment and
response windows must be recorded before cutover.
