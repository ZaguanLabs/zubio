# MVP independent security review packet

**Historical baseline:** the pinned `c77e42a` source/executable below contains
the later reproduced H2 cancellation defect [B3](MVP_UAT_H2_CANCELLATION.md).
Review the fix and updated final-candidate evidence before release acceptance.
This frozen packet is not an updated review bundle or approval for the fix.
The [updated fixed-candidate handoff](MVP_FIXED_SECURITY_REVIEW.md) supplies a
current source inventory and preserves the same review questions and gates.
[The fixed-candidate record](MVP_FIXED_CANDIDATE.md) supplies current source,
reproduced-artifact, CI and scoped application identities for the next handoff.

27 October 2026. **Prepared for review; no independent review or public-release
approval has been obtained.** The MVP is feature-complete for UAT under the
[completion audit](MVP_COMPLETION_AUDIT.md). This packet scopes the existing
release gate; it adds no feature or migration-compatibility prerequisite.

## Candidate and handoff

| Input | Pinned identity |
|---|---|
| Application commit | `c77e42a36dcd76ea7dc6dc270da80b4b09a66321` |
| Reproduced executable, 10,240,280 bytes | SHA-256 `1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e` |
| Original source archive, 136 files | SHA-256 `652bb3130acb4d683f8f58ba87ec6dbd92eae95aa831152816bdbf6bab22a45d` |
| Qualified repaired CI | Commit `c1c1c1f99a71c614f0dd24b51d2f5a985ec69129`, run 1045 |
| Existing source/dependency/notice package | [Supplement 3](MVP_UAT_PACKAGE.md), archive SHA-256 `2fc66a1ec6a317d54b2205e9333e3d67c83d7ebd44eda6540f0d32f78728ec2b` |

The [93-file inventory](MVP_SECURITY_REVIEW_FILES.csv) hashes all non-`docs/`
files from the source archive. All 136 archive files match their Git objects.
At packet creation, non-documentation files also matched, except the explicitly
historical CI workflow; use the separately supplied repaired workflow for CI
inspection. The later B3 milestone changes the H2 runtime and its regression
test, so the frozen inventory does not describe the fixed source.
Current documentation and later acceptance results are supplements, not edits
to the pinned source archive. The separate MIME research worktree is excluded.

Protected `private/mvp-security-review-c77e42a-v2.tar.gz` contains the original
source archive and extracted non-documentation files, reproduced executable,
repaired workflow, this packet, current
public documentation/result exports and a per-file hash manifest. Its sibling
checksum file identifies the exact archive. It does not contain raw deployment
captures, secrets or third-party sources. Obtain the unchanged supplement-3
package above for locked dependency sources, notices and offline resolution.
Validate archive/member hashes before inspection or execution, and retain both
packages with the review. The protected bundle's documentation baseline and
file hashes identify its snapshot even when repository documentation advances.
Payload files are mode 0600 and directories 0700; enable executable permission
only after deciding to run the supplied binary in the review environment.

## Trust model and review boundaries

Assume hostile public HTTP/TLS clients, slow/disconnecting peers, malformed
backend responses and untrusted request data. Configuration, selected roots,
runtime directories and backend endpoint permissions require operator control.
Check what happens when those assumptions fail. TLS terminates in Zubio;
authority and peer identity must be validated before routing or forwarding.

Zubio-owned Rust forbids unsafe code, including tests/build/generated targets.
Reviewed dependencies may contain unsafe/native implementations behind safe
APIs. The compiler, standard library, allocator, native crypto, OS and shared
libraries remain trusted. See [safety policy](SAFETY_POLICY.md) and
[dependency decisions](DEPENDENCY_REVIEW.md); no unsafe-free executable or
complete dependency audit is claimed.

The following are review questions, not declarations that review has passed.
Use the source alongside the tests and their assertions. The inventory pins
bytes; it does not establish correctness.

| ID | Boundary and question | Source entry points | Existing behavioral evidence |
|---|---|---|---|
| R01 | HTTP framing: can ambiguous lengths, chunks, trailers, bodyless responses or pipelined data cross request boundaries or become successful truncated requests? | [framing](../src/framing.rs), [H1](../src/server/h1.rs), [H2](../src/server/h2.rs), [payload](../src/streaming.rs) | [runtime](../tests/runtime.rs), [proxy](../tests/proxy.rs), [FPM](../tests/fpm.rs); aborted-upload regression and incomplete-backend cases |
| R02 | Identity/routing: can Host/SNI/authority disagreement, path encoding, aliases or forged forwarding fields select another site's policy? | [routing](../src/routing.rs), [generation/dispatch](../src/server/mod.rs), [proxy headers](../src/server/proxy/headers.rs), [redirects](../src/redirect.rs) | Runtime authority/path/source-guard tests; TCP/Unix proxy identity and namespace tests |
| R03 | Files/secrets: do descriptor-relative opens, special-file rejection, races and key permission checks preserve confinement without source/key disclosure? | [file access](../src/source.rs), [static files](../src/static_files.rs), [discovery paths](../crates/zubio-migrate/src/discovery/paths.rs), [configuration](../src/config.rs) | Runtime symlink/replacement/special-file tests; configuration, discovery and secret-buffer controls |
| R04 | Resource ownership: do admission, buffers, pools, spooling, deadlines, cancellation and reload retain finite bounds until physical work ends? | [leases/control](../src/server/mod.rs), [accept](../src/server/acceptance.rs), [pool](../src/server/proxy/pool.rs), [spool](../src/server/fpm/spool.rs), streaming | Slow/disconnecting client, exhaustion, queue/reload and resource-release tests; [bounded pressure](MVP_UAT_PRESSURE.md) and [mixed-load limits](MVP_UAT_MIXED_LOAD.md) |
| R05 | Proxy transport: are targets fixed, pools isolated, headers sanitized, upgrades explicit and partial requests never replayed? Does Zubio leave Unix listener ownership to the backend? | [proxy](../src/server/proxy.rs), pool/headers, [WebSocket](../src/server/proxy/websocket.rs) | Parameterized TCP/Unix tests; [CoreX stream/crash cohort](MVP_UAT_COREX_STREAM_RESTART.md) and retained live observations |
| R06 | FastCGI: can CGI names, script selection, record boundaries, length conflicts, STDERR or missing END_REQUEST bypass policy or leak source/data? | [FastCGI framing](../src/fastcgi.rs), [adapter](../src/server/fpm.rs), [parameters](../src/server/fpm/params.rs), [CGI headers](../src/server/fpm/headers.rs) | FPM forms/session/upload/duplex/failure tests; [storage failure rehearsal](MVP_OPERATIONS_QUALIFICATION.md) |
| R07 | Privileged configuration/control: are candidate validation, reload publication, key handling, private control access and shutdown failure-safe? | [config](../src/config.rs), server generation/control, [CLI](../src/main.rs), [unit](../deploy/systemd/zubio.service) | Invalid config/key/certificate reload tests, access-log reload/redaction tests; isolated service/rollback rehearsal |
| R08 | Discovery/import/export: can unsupported security behavior, include/path escape, resource exhaustion or partial conversion produce deceptively runnable output? | [discovery](../crates/zubio-migrate/src/discovery/mod.rs), [syntax](../crates/zubio-migrate/src/discovery/syntax.rs), [migration](../crates/zubio-migrate/src/migration/mod.rs), [report writer](../crates/zubio-migrate/src/main.rs) | [Discovery](../tests/discovery.rs) and [migration](../tests/migration.rs) tests, bounded arbitrary parser inputs and independent server fixtures |
| R09 | Verification/tooling: can equal-but-wrong responses pass, redirects/retries leak credentials, or an alleged read-only corpus perform writes? | [verifier](../crates/zubio-verify/src/verify/mod.rs), [manifest](../crates/zubio-verify/src/verify/manifest.rs), [client](../crates/zubio-verify/src/verify/client.rs), [scripts](../scripts/check_safety.py) | [Verifier](../tests/verify.rs) wrong-result/opt-in/deadline tests; Python checker controls; private acceptance instrumentation needs separate scrutiny when relied on |
| R10 | Build/dependencies: are exact features, source checksums, macros/build scripts, crypto/native inputs and owned-unsafe enforcement understood and monitored? | [Cargo manifest](../Cargo.toml), [lockfile](../Cargo.lock), [deny policy](../deny.toml), safety checker, repaired CI | Dated advisory/license/source checks, compiler negative controls, offline source export and [two-build evidence](REPRODUCIBLE_BUILD.md) |

Review the public deployment profile separately when its actual account,
certificate paths, backend trust and renewal integration are ready. A pass on
the shared-UID disposable profile does not qualify final service permissions.
Complete automatic conversion of fidelity's configuration is not a requirement;
unsupported behavior must remain explicit and blocking, with reviewed native
configuration or whole-site Apache fallback where appropriate.

## Evidence and unresolved findings

The [UAT record](MVP_UAT.md) distinguishes the ordinary optimized build's
212 Rust/41 Python results, the reproduced executable's application cohorts and
CI's 201 Rust/41 Python results with eleven external fixtures ignored by default.
The eleven external fixtures have separately enabled local evidence. These are
different test/build scopes; do not substitute one for another. No new full
suite or security audit is claimed by assembling this packet.

Retain these unresolved observations and limitations in the review:

- The initial [live Unix H2 CoreX probe](MVP_UAT_COREX_HTTP2.md) fails an
  unclassified terminal assertion. Later strict passes and the controlled
  crash/reset cohort do not clear it. No reproducible Zubio defect is localized.
- An unsatisfiable range gets 500 from the actual Next.js origin and both
  frontends rather than the expected 416. This remains an application
  acceptance failure in [the read-only comparison](NEXTJS_READONLY.md).
- Twelve known Apache configuration files drifted from an older capture;
  [static UAT](MVP_UAT_STATIC.md) qualifies its explicit asset allowlist,
  not current complete inherited policy. Do not treat old captures as approval.
- Actual browser workflows, selected custom PHP application, deployed
  Nextcloud trust/clients/uploads, accepted capacity budgets, final service/
  certificate access and renewal/cutover observation are incomplete. Bounded
  protocol stress is not sustained fuzzing or proof of vulnerability absence.

None is silently converted to a pass or automatically classified as an
exploitable vulnerability. A reproducible original-feature or security defect
reopens the blocker list with its triggering case and expected behavior.

## Review procedure and required result

Use an independent reviewer who can assess Rust network services and protocol/
deployment boundaries. Preparation by the implementer or another run of the
same automated checks does not satisfy independence. No reviewer is assigned
by this packet, and no report has been submitted.

1. Verify source, executable and dependency identities; record reviewer,
   independence, date, host/toolchain, exact scope and time spent. Inspect
   source and tests before running build scripts or fixtures. Use the existing
   [reproduction recipe](REPRODUCIBLE_BUILD.md) and [safety check commands](SAFETY_POLICY.md).
   Default Cargo testing leaves external fixtures ignored; explicitly inspected
   external tools and their documented environment inputs are needed before
   using `--include-ignored`. Never point fixtures at production configuration.
2. Inspect R01–R10, trace failure/cancellation paths and challenge test oracles.
   For each boundary record **reviewed / finding / not reviewed**, with source
   references, commands/corpus/seeds/duration and result artifacts. Describe
   gaps rather than claiming complete fuzz coverage. Exercise only isolated
   or explicitly authorized endpoints with dummy keys/disposable data.
3. For every finding provide ID, severity rationale, reachable assumptions,
   reproducible trigger, actual/expected behavior, affected artifact and
   recommended minimum correction. Protect exploit details and any sensitive
   captures. Retain failed tests and require focused regression verification.
4. Produce a signed or otherwise attributable report and a release decision:
   **approved for the identified profile / changes required / insufficient
   evidence**. State exclusions and deployment conditions explicitly. The owner
   records dispositions and retest evidence; unreviewed boundaries, unresolved
   applicable vulnerabilities and failed required checks keep release pending.

The implementation plan requires independent review before public deployment.
The user's instruction to begin isolated testing does not supply that review.
This packet is ready for handoff and has not been sent to anyone. Public
deployment remains pending until the review and other release gates are met.

A later [seeded H1 framing/pipeline campaign](MVP_UAT_HTTP1_FRAMING.md) is a
separate R01/R05 evidence supplement. It is not inside the immutable prepared
archive, changes no candidate input and supplies no independent review approval.

The later [actual-build desktop browser corpus](MVP_UAT_NEXTJS_BROWSER.md)
adds selected navigation/search and public-resource observations for R02/R05.
Its failed controls, revised disposable profile, blocked effects and upstream
manifest failures remain explicit. It is also separate from the frozen handoff
and supplies no independent review or final deployment approval.
