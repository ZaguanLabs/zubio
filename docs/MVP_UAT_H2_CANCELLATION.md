# B3: HTTP/2 cancellation while upstream delivery is stalled

27 October 2026. **A reproduced original-feature defect is fixed.** An H2 client
reset could leave its request and upstream connection active while Zubio waited
for upstream response data. The response loop now observes resets during those
waits and drops the incomplete operation. No feature/importer expansion,
dependency change, unsafe Rust or relaxed assertion is involved.

## Reproduction and regression

The unchanged `c77e42a` executable fails twice in disposable actual Next.js
16.3.4 fixtures. A transparent relay forwards the original RSC response headers,
framing and first 1,024 body bytes, then holds the rest. Both runs pass twelve
independent relay controls and H1 delivery/cancellation/recovery. H2 delivery
passes; H2 cancellation fails.

The diagnostic records client stream 3 reset with code 8 (`CANCEL`), verified
TLS 1.3/H2 and an exact prefix hash. Forty samples over approximately four
seconds retain one active request, one upstream connection and 524,288 reserved
buffer bytes. The relay gate stays closed and observes no upstream disconnect.
The first run lacks this diagnostic detail; preserve both failures separately.

The repository regression
`http2_reset_releases_stalled_upstream_and_preserves_connection` fails before
the fix. Its post-fix assertions pass for TCP/Unix and both stalled response
headers and stalled body data. Cancellation must release active/upstream
reservations within one second, while the backend gate remains closed and the
progress timeout is ten seconds. A subsequent request succeeds on the same H2
connection; exact backend counts/paths prove no replay.

Use the reviewed `h2` dependency's safe reset-polling APIs. Watch
`SendResponse::poll_reset` before final headers, and `SendStream::poll_reset`
while awaiting body frames. Keep existing framing, progress timeouts, flow
control and resource accounting. Do not close unrelated streams or declare the
cancelled request complete.

## Fixed executable and actual-build repeat

The new ordinary optimized executable is **10,351,352 bytes**, SHA-256
`9588237cf943bccb68bb980ca94f198776c9c7922bbac2122771e7f84ae05639`.
Its source changes are the H2 runtime and regression test in this milestone;
protected source/tool manifests pin exact inputs. This is not the earlier
reproduced executable or a new two-build reproducibility claim.

[All twelve actual-build cases](MVP_UAT_H2_CANCELLATION_RESULTS.csv) pass:
normal gated delivery, cancellation and recovery over H1/H2 frontends and
TCP/Unix upstream relays. Each completed response contains 44,540 bytes and
matches its own observed upstream body hash, without RSC normalization.
Eight held-prefix observations precede relay completion; normal delivery holds
the gate for at least 0.4 seconds after the client reports the prefix.

All four cancellations preserve the exact 1,024-byte prefix, observe upstream
closure without opening the gate and return active/pool reservations. H2 sends
`CANCEL` on stream 3 and completes recovery on stream 5 of the same TLS session.
H1 correctly opens a new frontend connection after cancellation.

[Twelve relay controls](MVP_UAT_RSC_GATE_CONTROLS.csv) cover TCP/Unix and declared/
chunked framing: early decoded prefix, a whole-response reader that cannot
finish before gate release, and cancellation. Whole-wire controls compare exact
raw responses, including chunk framing/trailers. These controls qualify the
test relay; they are separate from the twelve Zubio cases.

Per native transport run: six requests, four complete/two partial, three
upstream connects/three reuses and four complete upstream responses. Active
requests, spool and waiters return to zero. One idle connection/196,608 buffer
bytes remains until shutdown. Relays have no errors and stop; native exits zero,
the app stops on expected termination, and fresh checks find no owned staging
roots/workers across the failed and fixed cohorts. Generated fixture keys live
only in the disposable namespace. Production remains unchanged.

All 55 selected original source/manifest/index records and the expanded 70-file
source capture match before/after. The copied build's 354 regular files and
three dependency links also remain unchanged. Use the actual app without its
production environment files, credentials, sockets or network access.

## Qualification status

**213 Rust tests pass:** 202 ordinary tests plus all eleven separately enabled
external-runtime fixtures, with none left untested in that combined count.
All 41 Python tests, unsafe-code compiler negative controls, formatting, strict
Clippy and the optimized build pass. Dependencies remain unchanged; no new
advisory/license check is claimed by this source-only fix.

This proves forwarding of actual RSC bytes under an induced upstream wire pause
and cancellation/recovery under that pause. It does not prove the app's natural
Suspense production timing, slow-reader capacity or live provider workflows.
The upstream range/manifest findings and initial live CoreX Unix H2 finding
remain open under their recorded scopes.

The old `c77e42a` UAT/review packages remain immutable historical artifacts and
contain B3. They are superseded for release acceptance. Requalify and package the
fixed candidate with updated source/review/reproducibility evidence; earlier
application passes retain their exact executable identities.

Protected evidence: ignored `private/mvp-h2-cancellation/` and the two failed
`private/mvp-acceptance-c77e42a/nextjs-rsc-delivery*` cohorts. Fixed actual-build
controller result SHA-256:
`8582eda55b62f9a635bab416295524d572369090bdc64d43b3aeeb0c67d0248c`.
