# Controlled actual-CoreX streaming and restart — 27 October 2026

**Result: the bounded TCP/Unix, TLS H1/H2 streaming and crash/rebind cohort
passes. No Zubio implementation change is indicated.** This is acceptance
evidence for the existing MVP, not production capacity or deployment approval.

Use unchanged application revision `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`
and its reproduced executable, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
The staged actual CoreX executable reports v0.53.10, is 88,826,018 bytes and
has SHA-256 `2129aa3d57d678b14fa39e6373ffd79ca34a329d4da7c01b7b89b3b5672a202e`.
This verifies executable identity; the earlier dirty-build/source provenance
and public-API instance-association limitations remain.

## Envelope and observations

Run on fidelity in an owned, unprivileged Bubblewrap fixture with separate
PID/network/mount namespaces, loopback only and nice 10. Read-only runtime
inputs and a private writable directory contain copied executables, two Zubio
instances, actual CoreX and an owned OpenAI-shaped SSE provider. There are no
production sockets, environment files or real credentials in the fixture.
Use dummy keys, a synthetic eight-byte answer and zero real model inferences.
The provider validates authorization, path, model and streaming flag.

Each Zubio instance has one fixed transport, two upstream connection slots,
four active-request slots and a 4 MiB buffer cap. TCP and Unix share the HTTP
proxy. Each complete client checks exact answer, stop/usage/DONE, incremental
delivery, protocol and health on the same frontend TLS connection. The strict
SSE parser is unchanged. Local controls retain rejection of coalesced delivery,
missing DONE, wrong answers and a newly connected health request.

The provider sends six answer bytes and waits until every client in its batch
has observed content in an actual stdout read. Only then does it wait another
0.5 seconds before sending the remaining answer and terminal events. This
establishes early delivery causally; it is not a throughput or model-latency
measurement. H2 clients use separate TLS connections, so this is not a
frontend H2 multiplexing test.

| Main cohort | Observed result |
|---|---|
| Direct actual-CoreX controls | TCP and Unix both pass strict incremental SSE and persistent health |
| Steady paired streams | Ten batches per transport/protocol, two streams per batch: 80 complete streams; every held-open batch records two active requests and two upstream connections |
| Crash during streaming | One H2 stream per transport has received six answer bytes when only the owned CoreX child is killed; both remain incomplete, with no DONE or successful answer |
| Backend down | Four H1/H2 × TCP/Unix health probes return empty 502 responses |
| Same-endpoint restart | CoreX rebinds its original TCP endpoint and Unix pathname; four paired batches yield eight complete streams and persistent health without Zubio reconfiguration |
| Provider accounting | 92 owned requests: two direct controls, 88 complete proxy streams and two interrupted streams; maximum two active, zero unexpected requests |

[The 88 complete-stream rows](MVP_UAT_COREX_STREAM_RESTART_RESULTS.csv) and
[eight negative observations](MVP_UAT_COREX_STREAM_RESTART_FAILURES.csv) retain
the distinction between a passing failure-handling case and a failed stream.
The main result SHA-256 is
`0f31a567667638ab88e876add6b3be19a77dba2e688b326f4a9e142e2a03beab`.

## Interrupted-stream check

Both interrupted curl clients return exit zero despite incomplete SSE. Their
strict results remain failed: status 200 was already committed, only six
answer bytes arrived and DONE is absent. Curl exit status alone is insufficient
for this acceptance decision.

A separate, smaller diagnostic cohort uses a bounded raw TLS/H2 probe for the
crash cases. Both transports receive HEADERS and DATA followed by
`RST_STREAM` code 2 (`INTERNAL_ERROR`), with no `END_STREAM`. The server does
not falsely mark these responses complete. Keep this observation alongside
the original curl results; no server fix is indicated.

That diagnostic has its own two direct controls, 16 complete proxy streams,
two interrupted streams and four down probes, with 20 owned provider requests.
It is separate from the main cohort and does not inflate the 88-row export.
Its result SHA-256 is
`07f086990ada87759a167773d14453cf1df3fd203d5626ea894b578e011e82cb`.

## Accounting, ownership and limits

Each main-cohort Zubio ends with 91 admitted requests, 90 completed and one
partial. Its pool records four successful connects, six attempts, two refused
attempts, 85 reuses and 88 complete upstream responses. Attempts plus reuses
reconcile to admitted requests. Active requests, spool reservations and waiters
return to zero. Two live idle connections and 393,216 reserved buffer bytes
remain per instance until shutdown; these are not leaked active requests.
Held-open paired snapshots reserve at most 1,048,576 bytes per instance.

Post-batch Zubio RSS samples reach 10,637,312 bytes for TCP and 10,563,584 for
Unix, with 13 descriptors each. Corresponding CoreX samples reach 56,856,576
and 59,064,320 bytes, with 12 and 14 descriptors. These are post-batch sample
maxima, not continuous live peaks or proof of long-term memory stability.

CoreX owns socket creation/replacement, including stale-path handling after
the crash. Its listening identity changes on restart, while ownership and mode
0660 remain stable. Zubio does not create, unlink or change the upstream socket.
The protected parent directory is mode 0700 and all fixture processes use the
same unprivileged account. Final cross-account service access is still untested.

Both Zubio processes exit zero; both owned CoreX generations stop, provider
activity reaches zero and fresh cleanup finds no staging roots or workers.
Before/after read-only checks match the original production executable,
process, listener and socket identities and persistent health/version behavior.
These production checks issue read-only application requests; they make no
model inference or production configuration, permission or service change.

Exact controllers, client controls, provider gates, frozen tool hashes, full
results, identity guards and cleanup receipts are retained in ignored
`private/mvp-acceptance-c77e42a/corex-stream-restart/`. Public exports exclude
real endpoints and credentials. Existing source, tests, dependencies and
security invariants are unchanged.

The earlier [failed/unclassified live Unix H2 probe](MVP_UAT_COREX_HTTP2.md)
remains open; controlled provider tests cannot clear it. Representative live
model traffic, sustained streaming demand, accepted production budgets, final
service/socket permissions, independent security review and public cutover/
rollback observation remain release qualification work. No new MVP feature
or importer compatibility requirement follows from this cohort.
