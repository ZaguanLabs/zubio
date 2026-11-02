# Offline release reproducibility

The [historical MVP handoff supplement](MVP_UAT_PACKAGE.md) includes the original
locked dependency archives, notices and verified vendor export. Its executable
contains B3 and is superseded. The current fixed-candidate build record below
has its own source/artifact identity; an updated handoff is still required.
Locked offline metadata resolution from the older unchanged dependency export
is not an additional build or a new reproducibility claim.

The [checker](../scripts/check_reproducible.py) builds one committed revision
twice with separate source and target directories. It compares all four executable
SHA-256 values and sizes, exact Rust/Cargo versions, compiler executable hashes, lockfile
and toolchain-file hashes. A mismatch or failed/incomplete build exits nonzero.
No release is activated or installed by this command.

Current report version 2 compares `zubio`, `zubioctl`, `zubio-migrate` and
`zubio-verify` in each clean build. The `binaries` map records each executable's
size/hash; runtime fields and the `zubio-a`/`zubio-b` artifact names remain for
receipt compatibility. Older single-binary reports retain their original scope.
A new checker does not qualify an older source revision that lacks these targets.

## Run and retain the evidence

Use Python 3.12 or newer, the exact installed Rust/Cargo release pinned by the
selected commit, an already populated reviewed Cargo cache and the host native
C/linker/archive tools. Rustup is optional: an installed matching Rustup toolchain
is used if available; otherwise the installed distro tools must match the exact
pin. The checker never installs a compiler or fetches dependencies.

```console
python3 scripts/check_reproducible.py \
  --revision HEAD \
  --output private/new-reproducibility-record
```

The output directory must not exist; its parent must already exist. It is
created 0700 and contains a 0600 source archive, checker copy, compiler logs and JSON report,
plus two sets of four 0700 executable artifacts. Protect the parent and retained evidence.
For a review/rollback record, use the report's resolved full commit hash rather
than relying on a moving branch name. Uncommitted files, existing build outputs,
private configuration, certificates and application data are excluded by
`git archive`. Only committed source is eligible. Tracked source is trusted;
review it and the dependency set before executing a build.

The checker retains its own bytes as `checker.py` and records their hash. When run from an uncommitted tool
change against an earlier commit, this distinguishes the checker implementation
from the exact application revision being built. Retain/review the checker that
matches that hash with the evidence. A release record must name both identities.

Each build extracts the same archive into a fresh private temporary directory
outside the calling checkout, uses its own empty Cargo target directory and
removes those temporary trees afterwards. No earlier target artifacts or compiler
wrapper cache is reused. The registry/source cache and toolchain are shared
trusted inputs, not independent implementations. Keep sufficient free space on
the temporary filesystem for a complete release build; the two builds run
sequentially, with at most two Cargo compilation jobs each. Supply absolute paths
for CARGO_HOME/RUSTUP_HOME if set. Temporary roots must
be outside this checkout and build/cache paths cannot contain whitespace.

Archive extraction permits only ordinary files/directories, rejects links and
special files and applies Python's data filter. Unpacked source bytes are capped
at 64 MiB. A failure retains a failed report/log where available; no successful
comparison is inferred from one build or a preexisting artifact.

## Fixed inputs and scope

The build uses `cargo build --release --locked --offline --jobs 2 --workspace --bins`,
with the commit's exact installed Rust/Cargo executables and explicit RUSTC.
It rejects a version mismatch instead of silently substituting another compiler.
The committed release profile continues to enable arithmetic overflow checks.

Ambient compiler flags/wrappers, cross-target overrides, credentials and proxy
variables are excluded from the child environment. Only PATH, HOME and optional
RUSTUP_HOME/CARGO_HOME are inherited. LC_ALL=C, TZ=UTC, CARGO_INCREMENTAL=0 and
SOURCE_DATE_EPOCH from the commit timestamp are fixed. Rust path remaps and the
host C compiler's file-prefix maps give both source trees, target directories and
the Cargo cache the same recorded logical path identities. Those remaps are part
of the release recipe; the result need not equal a prior ordinary developer
`cargo build --release` artifact.

The report binds the source archive, lockfile, toolchain file, checker and Rust/
Cargo executable hashes; it records Rust's full version/host/LLVM identity and
native cc/ld/ar version strings. Cargo-home config/config.toml content hashes,
when present, are recorded without exposing their contents. Cargo configuration,
source/cache contents, build scripts, compiler support libraries, native tools,
OS libraries and the kernel remain trusted. Offline mode prevents Cargo fetches;
it is not a network sandbox for arbitrary build scripts. The reviewed dependency
and native-boundary policy still applies.

Result `passed = true` means identical artifacts from these two clean builds on
this host with the recorded inputs. It does not establish another machine's
toolchain independence, cross-platform identity, compiler/OS soundness, artifact
signing, a complete hermetic toolchain or reproducibility of arbitrary ambient
environments. These limits must accompany the evidence.

Exit 0 means both complete builds and their identities match. Exit 1 means a
build/comparison failed; inspect `stage`, `builds`, stable error codes and private
compiler logs. Exit 2 means invocation/setup failed before a usable record could
be created, such as an unknown revision or existing output directory. Failed
records must not be relabeled as releases or overwritten; fix the cause and use
a new output directory.

## Recorded candidates and release gate

### Daemon CLI replacement e86f25f

On 2 November 2026, report version 2 builds committed source
`e86f25f2c2fed8de3041543729bbd7ba0f956279` twice in fresh offline source/target
directories. All four executables match in both builds:

| Executable | Bytes | SHA-256 |
|---|---:|---|
| `zubio` | 7,881,376 | `0c2ae4989253c8985a5ddcc185548b516f5c91096dab8527d979af4db6ebc664` |
| `zubioctl` | 3,319,312 | `8db3b2c0df287c61e0871c1d89e21fecaeaac44f4099843c696ebbdb0610f25c` |
| `zubio-migrate` | 4,586,336 | `d34e40da705f73de3998e36f7a96e8ba7016782a63056a465f0d823697a9f979` |
| `zubio-verify` | 4,336,600 | `4137fcfe506c8c17e98612516d5ff0cae2f26f8d6b0e7f996baa53887c819ba9` |

Checker SHA-256 remains
`07adf053d044cb3808739ca3a218ae5c8352121c05c7a08a94f43c24bf499737`;
source archive SHA-256 is
`d26e7e1fbb7a9af7d4589cd66927c2def2dd667871e82249d9d5b1f7b4a6f09a`.
All eight retained artifact sizes/hashes verify. The first set passes four
version checks and example-schema validation through zubioctl. Protected reports,
logs and executable sets are under ignored
`private/mvp-clap-removal-repro-20261102/`.

The [CLI change record](DAEMON_CLI.md#measured-release-result) compares the daemon
with the earlier extraction artifact: **490,992 bytes smaller (5.86%)**, using
the same checker, recorded Rust/Cargo executable identities, native-tool version
strings, Cargo configuration hashes and release recipe. The same-host trust
limits above apply. [CI 1207](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1207)
passes both jobs on this source. No new artifact is installed on fidelity and
earlier live application receipts retain their previous executable identities.

### Four-executable extraction b362e69

On 1 November 2026, report version 2 builds application revision
`b362e69a1eb71af1be80d5ee7cd81d5c1afafc4e` twice from fresh source/target
directories, offline with two Cargo jobs. Every executable matches:

| Executable | Bytes | SHA-256 |
|---|---:|---|
| `zubio` | 8,372,368 | `050e22ce8913c8359480693a08b65b63022307ea39c8f2b699c583f4fd9d4616` |
| `zubioctl` | 3,319,464 | `e942cdabe810a7feb5aa66c9d6fdaafc74b9a6d9197038580596a01a060518c9` |
| `zubio-migrate` | 4,586,848 | `1b4df6d2893320a8466b4aa8f3ea8f935dd55fb78c3b23625ac26a95266828f4` |
| `zubio-verify` | 4,336,616 | `d9bc0e954ce94c73f5538cb29cd186515bb695ab111b0a3c430f647c6abc06e8` |

Checker SHA-256 is
`07adf053d044cb3808739ca3a218ae5c8352121c05c7a08a94f43c24bf499737`;
source archive SHA-256 is
`59068481dd5367aab2c8d5ac569298ae49a702ae22c1b955f112b0ec2e3144d7`.
The first artifact set passes all four version checks and the shipped example's
schema check through `zubioctl`. Protected reports, logs and both artifact sets
remain under ignored `private/mvp-binary-extraction-repro-20261101/`.

The [extraction validation](BINARY_LAYOUT.md#extraction-validation) records the
workspace tests and safety checks. This result qualifies the four-artifact
recipe on this host with the shared-toolchain limits above. The subsequent
[private deployment record](MVP_BINARY_DEPLOYMENT.md) qualifies the matched
runtime/admin pair on the five selected canaries. Earlier monolithic application
receipts retain their original artifact identities; public release gates remain.

### Fixed candidate 72d2562

On 27 October 2026, two clean offline builds of
`72d2562c914f1d1e72a3ba03de685cfa5f44be85` match: **10,346,936 bytes**, SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
The unchanged checker hash is
`3410a529ab950a148dff151a48c90079a502061ff18555b7583e4bae4331de89`;
source archive SHA-256 is
`ac21af5180d96ef05553c8dbc5a7bc94b0cce0f3a64f860505b32a2edae3ff22`.
All 189 regular archive files match their Git blob identities. Both executables
pass version and UAT-template schema checks. Evidence is retained under ignored
`private/mvp-repro-72d2562/`.

[The fixed-candidate report](MVP_FIXED_CANDIDATE.md) binds successful CI run 1076
and twelve actual Next.js RSC delivery/cancellation/recovery cases to this
source/artifact, separately from the ordinary B3 build. The shared-host/toolchain
limits above apply. Broader qualification and release handoff remain open.

### Superseded c77e42a candidate

This historical executable contains the later reproduced B3 defect.

On 27 October 2026, the same checker/recipe builds application revision
`c77e42a36dcd76ea7dc6dc270da80b4b09a66321` twice from fresh source/target
directories. Both artifacts are **10,240,280 bytes**, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Checker SHA-256 remains
`3410a529ab950a148dff151a48c90079a502061ff18555b7583e4bae4331de89`;
source archive SHA-256 is
`652bb3130acb4d683f8f58ba87ec6dbd92eae95aa831152816bdbf6bab22a45d`.
Both artifacts pass version and UAT-template schema checks. Protected reports,
logs and executables are in ignored `private/mvp-repro-c77e42a/`.
This qualifies the recorded recipe on this host. Direct application checks of
this executable are recorded in [MVP_UAT.md](MVP_UAT.md); the ordinary optimized
build's full-suite results retain their own artifact identity.

### Earlier revision

Local qualification on 26 October 2026 builds application revision
`4028969ab412a3814692fb8eec2c2f7d78a4d9c0` with the final recipe. The two
independent artifacts are **10,088,240 bytes**, both SHA-256
`cdb4bfc7e064bd76a0c129e408a878f5b8fba72178db1b16be558fcbcb557f04`.
Both pass `--version` and the shipped example's schema-only check. The retained
checker hash is `3410a529ab950a148dff151a48c90079a502061ff18555b7583e4bae4331de89`;
source archive hash is
`657a90504fbef1251c5e333c9b51df96d227427fcdbe71d1a76ac62f02a35a40`.
Protected report/logs/artifacts are under ignored
`private/reproducibility-checkpoint22-final/`. This qualifies that exact application
revision and recipe on this host; it is not a deployment approval or a claim
that later commits have already been rebuilt.

### Requirements before activation

Keep the complete evidence directory with the approved release record, alongside
ownership safety/negative-control, formatting, Clippy, full applicable tests,
dependency/advisory reports and deployment qualification. These checks do not
run implicitly in the reproducibility tool. Use the same application revision
and reviewed lockfile throughout. Confirm the installed binary's hash against
the approved matching artifact before starting a service. Rebuild/requalify after
any source, lockfile, toolchain, recipe or significant native-tool change.

Actual site/application fixtures, budgets, service confinement, renewal/reload,
rollback and authorized cutover remain mandatory separate M0–M6 gates. A matching
binary pair does not mark the MVP complete.
