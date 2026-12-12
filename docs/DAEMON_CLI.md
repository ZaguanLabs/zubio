# Daemon CLI without clap

2 November 2026. The daemon uses a small fixed parser built from the standard
library. `zubioctl`, `zubio-migrate` and `zubio-verify` retain `clap`. HTTP, TLS,
routing, file handling, startup validation and reload behavior are unchanged.

Supported invocations retain their exit-code contract:

```console
zubio run --config /absolute/path/zubio.conf
zubio run --config=/absolute/path/zubio.conf
zubio --help
zubio -h
zubio help run
zubio run --help
zubio --version
zubio -V
```

Configuration paths remain OS strings, including non-UTF-8 Unix filenames.
Dash-leading paths use `--config=PATH`; a literal `-` remains a filename, not
standard input. Empty/missing paths, duplicate options, unknown commands/options
and positional arguments fail with exit 2 before native validation. A trailing
`--` with no following argument retains its previous behavior. Help/version exit
0 and never start the server. Native startup failures retain exit 3. No operator
command is accepted or dispatched by the daemon.

Existing help/version precedence is retained, including immediate short flags
inside clusters. Help uses the fixed executable name `zubio` instead of the
caller-controlled executable name. Invalid invocations report static `E_CLI`
diagnostics without echoing arguments; wording/layout and command suggestions are
not byte-compatible with clap. The parser does not collect or clone the argument
list, introduce a generic parsing framework or use unsafe code.

## Dependency and validation scope

The daemon's resolved normal/build closure drops from **163 to 157 packages**.
It excludes `clap`, `clap_builder`, `clap_derive`, `clap_lex`, `anstyle` and `heck`;
the runtime boundary checker now enforces their exclusion. All 169 upstream
lockfile package/version/source/checksum identities stay unchanged. The only
lockfile edit removes the root package's clap edge. Tools still need those crates;
the complete workspace lockfile is not a daemon-only dependency inventory.

All existing tests remain. Three integration tests additionally exercise the
command grammar, non-UTF-8/dash-leading filenames through real native validation,
and argument/control-character redaction. A separate comparison against the
deployed clap-based binary checks 1,885 combinations from a fixed token alphabet
through length three: every exit code matches. Paths are absent in a protected
empty directory, so that comparison cannot launch a server. It is finite
compatibility evidence, not an exhaustive proof for arbitrary arguments.

Validation passes **209 Rust tests**, **41 Python tests**, formatting, strict
workspace Clippy, the dependency boundary, all 19 owned-root safety checks and
the compiler unsafe-negative control. Eleven existing external fixtures retain
their ignored status and previous artifact identities. `cargo audit` passes
against the refreshed advisory database; the existing CI dependency/source/license
policy remains required. Runtime-only and four-executable workspace release
builds pass, as do all four version checks and the operator's example-schema
check. The daemon release has no named clap symbols. Initial locked validation
correctly refuses the stale
own dependency edge; regenerate the lockfile offline without changing upstream
identities, then run the locked checks.

Protected inputs, baseline invocations, differential comparison and validation
logs remain under ignored `private/mvp-clap-removal-20261102/`. Binary savings
must come from actual release artifacts, not the earlier named-symbol estimate.
This change reduces local CLI machinery and dependency review scope; it does
not establish a measured reduction in remotely reachable attack surface.

Fidelity's private canaries retain the previous reproduced runtime/admin pair.
This source change does not deploy or restart services, change application data
or extend their previous live acceptance evidence to a new artifact.

## Measured release result

Two fresh offline builds of committed source
`e86f25f2c2fed8de3041543729bbd7ba0f956279` produce identical copies of all four
executables. The [artifact record](REPRODUCIBLE_BUILD.md#daemon-cli-replacement-e86f25f)
binds their sizes and hashes. Compared with the reproduced runtime deployed in
the private canaries:

| Runtime | Bytes |
|---|---:|
| Previous clap-based daemon (`b362e69`) | 8,372,368 |
| Standard-library CLI (`e86f25f`) | 7,881,376 |
| Reduction | **490,992 (5.86%; 479.48 KiB)** |

Both records use the same checker, recorded Rust/Cargo executable identities,
native-tool version strings, Cargo configuration hashes and release recipe on
this host. The serving source at the previous artifact matches this change's
parent. This is executable file size, not a throughput, memory-usage or security
measurement. Shared toolchain/cache/native implementation remains trusted.

[CI run 1207](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1207) succeeds
on that source, including the Rust and dependency jobs, full tests, safety/boundary
checks, Clippy, release build, cargo audit and cargo deny. Retain both job logs
privately. The clean reproducibility record remains under ignored
`private/mvp-clap-removal-repro-20261102/`; first-set version and operator schema
checks pass. The deployed canary artifacts remain unchanged.
