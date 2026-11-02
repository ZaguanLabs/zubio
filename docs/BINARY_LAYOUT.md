# Runtime and operator executables

1 November 2026. The server remains one executable with its existing HTTP, TLS,
static, proxy, FastCGI, resource, reload and control-server modules. Operator tools
are separate workspace packages. This extraction adds no protocol or conversion
feature and does not change native configuration or the private control protocol.

| Previous invocation | Current invocation |
|---|---|
| `zubio run …` | `zubio run …` |
| `zubio check …` | `zubioctl check …` |
| `zubio doctor …` | `zubioctl doctor …` |
| `zubio status …` | `zubioctl status …` |
| `zubio reload …` | `zubioctl reload …` |
| `zubio migrate apache …` | `zubio-migrate apache …` |
| `zubio migrate nginx …` | `zubio-migrate nginx …` |
| `zubio verify …` | `zubio-verify …` |

The runtime rejects the old operator subcommands. It does not dispatch to or
execute sibling tools. Startup and reload still perform complete native
validation/preflight inside the server; `zubioctl check` is an operator aid.
Exit codes, reports, limits, explicit disposable opt-in, create-new output and
unsupported/security-sensitive conversion gates retain their contracts.

## Package boundary

The root `zubio` package owns the serving modules. `crates/zubioctl` owns the
control client and local diagnostics; `crates/zubio-migrate` owns discovery and
conversion; `crates/zubio-verify` owns the comparison client and manifest parser.
Tools reuse native configuration, diagnostics, safe file access and policy
predicates through the runtime library. Security rules are not duplicated.

The runtime has no normal/build dependency on the operator packages. Its shared
workspace library API contains native primitives, not operator implementations.
`glob` and `sha2` belong outside its production dependency graph. They remain in
the full lockfile because the tools and integration tests need them. Root dev
dependencies exercise all four executables; those test-only edges do not enter
the runtime build. No new third-party crate/version or optional bypass is added.

Every package inherits workspace lints and every owned target forbids unsafe
Rust. The existing compiler-negative check covers the expanded target set.
`scripts/check_runtime_boundary.py` checks the resolved normal/build dependency
closure and rejects operator modules/imports in the runtime source.

## Build, test and install

```console
cargo build --release --locked --offline -p zubio --bin zubio
cargo build --release --locked --offline --workspace --bins
cargo test --workspace --locked --offline --jobs 2
python3 scripts/check_runtime_boundary.py
python3 scripts/check_safety.py
```

Use `--jobs 2` for workspace builds on memory-constrained workstations; concurrent
link jobs can be substantial even though the serving executable is smaller in scope.

The first command builds the runtime independently. Workspace tests retain all
existing assertions and build the three tool CLI artifacts used by cross-package
integration tests. Runtime integration also clears PATH to check that serving
does not require external operator commands.

Install `zubio` and `zubioctl` together for the supplied systemd unit. Its
ExecStart runs the server, while ExecStartPre and ExecReload use `zubioctl`.
Migration and verification tools can remain on the operator workstation. Retain
matched source/artifact identities for every installed executable. The updated
[reproducibility checker](REPRODUCIBLE_BUILD.md) compares all four binaries.

Existing canaries, sealed packages and historical receipts are not rewritten or
redeployed by this source change. Their old command lines and executable hashes
remain historical evidence. Updating a host requires the matched binary pair,
unit/hook command changes and the complete previous pair/unit for rollback.
Public routing and application data are outside this extraction.


## Extraction validation

The workspace passes 206 Rust tests and 41 Python tests. All 213 pre-existing
Rust test functions remain; four executable-boundary tests are added. Eleven
pre-existing external-runtime fixtures remain ignored in this run, with their
older results retaining their original identities. Existing runtime reload
checks now invoke the actual `zubioctl reload` executable, including rejected
reload exit codes. Serving integration runs with an empty PATH.

Formatting, strict workspace Clippy, all 19 owned-root unsafe checks and the
compiler negative control pass. Runtime-only and complete four-binary release
builds pass; release CLI/schema checks and operator-command rejection pass.
The resolved runtime normal/build closure has 163 packages and excludes all
three tools, `glob` and `sha2`. All 169 upstream lockfile entries retain exactly
their previous versions, sources and checksums. Serving protocol implementations
and the extracted discovery/migration/verifier modules are unchanged in content.

The first unconstrained local build was interrupted during linking under memory
pressure before executing tests; the two-job run passes without changing test
assertions or runtime limits. Evidence remains under ignored
`private/mvp-binary-extraction-20261101/`. No live host or canary is changed.

Two fresh offline release builds of committed source
`b362e69a1eb71af1be80d5ee7cd81d5c1afafc4e` also produce identical copies of
all four executables. The [artifact record](REPRODUCIBLE_BUILD.md#four-executable-extraction-b362e69)
contains their sizes, hashes and the scope of this same-host check. These clean
artifacts subsequently supply the matched runtime/admin pair for the
[private deployment and application checks](MVP_BINARY_DEPLOYMENT.md). Public
deployment and broader acceptance remain separate qualification.

On 2 November, the [daemon CLI replacement](DAEMON_CLI.md) removes clap from the
daemon while retaining it in the operator tools. The new production/build graph
has 157 packages; the 163-package count above describes the original extraction.
The deployed pair and its acceptance record keep their prior identities.
