# Fixed MVP candidate: build and scoped qualification

**31 October supersession:** this `72d2562` executable/package contains split-cookie
defect B4. Use the [current cookie-fix candidate](MVP_UAT_SPLIT_COOKIES.md) for
private authenticated acceptance. The older build/results below retain their
historical identities; their reproducibility is not inherited by the new build.

27 October 2026. **The committed B3 fix has matching clean offline builds,
successful CI and a passing actual-build cancellation repeat on the reproduced
executable.** This advances release qualification; it does not approve production
deployment or inherit all earlier application passes.

| Input | Identity |
|---|---|
| Application source | `72d2562c914f1d1e72a3ba03de685cfa5f44be85` |
| Reproduced executable, 10,346,936 bytes | SHA-256 `11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3` |
| Source archive, 189 regular files | SHA-256 `ac21af5180d96ef05553c8dbc5a7bc94b0cce0f3a64f860505b32a2edae3ff22` |
| Unchanged reproducibility checker | SHA-256 `3410a529ab950a148dff151a48c90079a502061ff18555b7583e4bae4331de89` |
| CI | [Run 1076](https://git.kekepower.com/ZaguanAI/zubio/actions/runs/1076), exact source commit above; both jobs succeed |

## Evidence

The [documented recipe](REPRODUCIBLE_BUILD.md) builds the committed source twice
using separate fresh source/target directories, sequentially, offline and with
two Cargo jobs. Both executable sizes/hashes, exact Rust/Cargo identities,
compiler hashes and lock/toolchain hashes agree. Verify all 189 archived files
against their Git blob identities. All 93 archived files outside `docs/`, including
the pinned root README, also match the inputs tested for
[B3 closure](MVP_UAT_H2_CANCELLATION.md). Later repository README/documentation
updates retain separate identities; the pinned source inventory is unchanged.

Both artifacts pass `--version` and the shipped UAT template's schema check.
The path-remapped release recipe differs from an ordinary optimized build;
the earlier B3 executable with SHA-256 `9588237c…` retains its separate identity.
This is same-host consistency with shared trusted toolchain/cache/native tools,
not independent-toolchain or fully hermetic reproducibility.

CI run 1076 records **202 passing Rust tests, eleven external fixtures ignored,
and 41 passing Python tests**. The new H2 regression passes. Unsafe-code checks
cover ten owned crate roots and reject the negative fixture; formatting, strict
Clippy and optimized build pass. The dependency job completes `cargo audit` and
`cargo deny check`. Logs and exact source/workflow identities are retained.
The separately enabled local external fixtures bring B3's source-validation
total to 213 Rust tests; those eleven did not run in CI.

The reproduced executable then passes the unchanged actual Next.js RSC corpus:
**twelve native cases and twelve relay controls**. H1/H2 frontends and TCP/Unix
upstreams cover early prefix delivery, cancellation and recovery. Eight complete
44,540-byte responses match their same-request upstream hashes; four cancelled
responses preserve only the expected 1,024-byte prefix. H2 resets stream 3 with
`CANCEL`, releases its upstream and completes stream 5 on the same TLS session.
All frontend requests verify the fixture certificate and negotiate TLS 1.3.

[Twelve redacted rows](MVP_FIXED_CANDIDATE_RSC_RESULTS.csv) belong to this
reproduced artifact, separately from B3's ordinary-build results. The relay code,
controls and core success assertions are unchanged. Source guards match the
original 55 records and expanded 70-file capture; all 354 copied build files and
three validated dependency links remain unchanged. Per transport, native
accounting is six requests/four complete/two partial, three connects/three reuses,
zero active/spool/waiters and one idle connection/196,608 buffer bytes before
shutdown. Owned actors stop and a fresh check finds no staging root/worker.

A later [fixed-artifact Nextcloud repeat](MVP_FIXED_NEXTCLOUD.md) also passes
268 disposable H1/H2 observations: 134 Apache baseline and 134 native, including
session/CSRF/DAV, exact binary/resumable uploads and native PHP probes. Original
checker assertions and runtime hashes match; cleanup passes. This is bounded
fresh-instance acceptance, not qualification of the deployed site's policy,
storage, sync clients or final service profile.

The same executable also passes the unchanged
[isolated operations corpus](MVP_FIXED_OPERATIONS.md): 15 lifecycle groups,
12 HTTP-backend observations, 32 FPM/storage cases and six Apache fallback cases.
Five sandbox preflights, private 2 MiB ENOSPC/recovery, rejected reloads,
binary/config/certificate restoration and fresh cleanup pass. Both restoration
builds use fixed source `72d2562`; source-version downgrade and final deployment
identity/certificate/cutover qualification remain open.

The [unchanged protocol-pressure corpus](MVP_UAT_PRESSURE.md#fixed-executable-repeat)
also passes on this executable: eleven cases and 244 checked ordinary H1/H2
responses, including stalls, zero-window/reset/control pressure and malformed
headers. All request/connection/buffer resources drain; the process never
restarts and fresh cleanup passes. Sampled RSS growth is 384 KiB, descriptors
return to baseline, and the largest ordinary-client observation is 72.188 ms.
Fixture bounds are not production capacity or latency acceptance.

The unchanged [controlled actual-CoreX streaming/restart corpus](MVP_UAT_COREX_STREAM_RESTART.md#fixed-executable-repeat)
also passes: 88 complete proxy streams, two interrupted streams and four down
probes over TCP/Unix and TLS H1/H2. A separate sixteen-positive frame diagnostic
observes H2 reset code 2 without successful END_STREAM on backend termination.
Causal delivery gates, persistent health, same-endpoint rebind, counters and
fresh cleanup pass with zero real inferences. This does not clear the earlier
unclassified live Unix/H2 finding or qualify final service/load conditions.

The [seeded plain-H1 framing repeat](MVP_UAT_HTTP1_FRAMING.md#fixed-executable-repeat)
also passes on this executable: 1,152 complete malformed connections each receive
one empty 400 and EOF without backend request/sentinel admission. All 44 proxied
and eight direct control responses pass; original corpus/oracles, counters and
fresh cleanup match. This is finite header/pipeline evidence, not exhaustive
fuzzing or security review.

Its [controlled three-way CoreX comparison](MVP_FIXED_COREX_BENCHMARK.md) now
passes 54 trials/42,205 measured requests/216 warmups, with zero response failures
or unexpected provider requests. Original assertions, connection/reuse accounting,
205 transferred evidence files and fresh cleanup pass. Three earlier host-CPU
preflight failures remain separate; the successful attempt starts after CI run
1086 completes and passes the unchanged gate at 0.688% CPU. Production capacity
and budgets remain unqualified.

The [pinned static-content repeat](MVP_UAT_STATIC.md#fixed-executable-repeat)
passes all 44 TLS H1/H2 cases with the original four-file capture and exact
allowlist. Content/header/validator/range/deny assertions, sandbox preflight,
resource drain and fresh cleanup pass. No new production baseline is queried;
current whole-site policy, public names and final file/certificate access remain
unqualified.

The [actual Next.js browser repeat](MVP_UAT_NEXTJS_HTTPS.md#fixed-executable-repeat)
also passes eighteen UI/ten complete API-object checks and four fresh certificate
controls. All 84 observed native browser responses use validated TLS 1.3/H2;
64 native completions and 26 rejections retain their distinct counter scope.
Original workflow assertions, source/build guards and fresh cleanup pass.
Unselected Fetch denials, manifest 404s, incomplete wire-capture scope and wider
application/deployment gates remain explicit.

## Handoff and remaining gates

Protected source/build reports, compiler logs and both executables are under
ignored `private/mvp-repro-72d2562/`. Candidate-specific CI receipts, tool copies,
application result and guards are under `private/mvp-acceptance-72d2562/`.
Actual-build controller result SHA-256:
`299e24f28a4026a932c4d1f396745943c5714947dd190f07e1e2507fc4ce48cd`.

The earlier `c77e42a` UAT/review archives remain superseded historical artifacts
containing B3. The [updated source/dependency/notice/review handoff](MVP_FIXED_SECURITY_REVIEW.md)
is prepared separately. Remaining candidate-specific workload/operational
qualification is still required. Existing unclassified failures retain their
recorded status.

Natural app Suspense timing, external provider accounts/integrations, actual
custom PHP workflows, deployed Nextcloud policy/clients, accepted demand and
capacity budgets, final service/certificate arrangements, independent security
review and authorized cutover/rollback remain open. The controlled RSC wire
pause does not establish these. No implementation, dependency, security policy
or production-service change occurs in this qualification milestone.


The [fixed live CoreX cohort](MVP_FIXED_COREX_LIVE.md) now passes three bounded
real-model streams: the original public TLS origin, native TCP to its selected
active member and native Unix to the separate third instance. All require exact
answer/stop/usage/DONE, actual incremental delivery and persistent H2 health.
Native pools each connect once/reuse once. Observed public routing, running
process/listener/socket identities and five-canary preservation are checked.
No production configuration/service/socket changes occur. These witnesses do
not classify the earlier missing-predicate failure, compare transport performance
across different instances or establish accepted capacity/public deployment.
