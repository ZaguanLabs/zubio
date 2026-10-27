# Bounded protocol pressure and slow-client recovery

**Artifact note:** the original record below belongs to `c77e42a`. The separate
[fixed-executable repeat](#fixed-executable-repeat) passes the same corpus;
older results keep their original identity.

27 October 2026. The reproduced MVP executable passes eleven cases under the
restricted disposable service on fidelity. Each case serves ten ordinary H1
and ten ordinary H2 requests concurrently with pressure, then passes recovery
checks and returns connection/request/buffer counts to zero. There are **244
checked ordinary responses** including baseline and recovery; every status and
complete response body is correct. No production service is changed.

## Artifact and test envelope

Application: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Run as the existing non-root test identity with the shipped sandbox/resource
settings, private runtime and loopback TLS listener. Native check/doctor and the
in-sandbox privilege/filesystem probe pass; the verified process never restarts.

Use explicitly reduced, valid configuration limits: 16 connections, eight per
peer, four active requests/per-peer requests/handshakes, two H2 streams per
connection, 2,048 header bytes and 1 MiB aggregate buffer reservations. Handshake,
header and progress deadlines are two seconds; idle and shutdown are three.
These are fixture settings, not accepted production budgets.

Pressure uses fixed trusted header fixtures encoded locally by installed
`hpack` 4.1.0 with Huffman encoding disabled and no dynamic indexing. Record its
source hashes and fixture digest. The target needs only Python's standard
library; no package is installed or copied there. The small bounded frame reader
uses the [HTTP/2 frame format](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.1);
header fixture generation follows the [encoder API](https://python-hyper.org/projects/hpack/en/latest/api.html#hpack.Encoder.encode).
Both ordinary clients verify TLS/name and actual H1/H2 negotiation.

## Observations

| Case | Pressure and recovery observed |
|---|---|
| Stalled TLS | Two accepted TCP sockets send no handshake; both time out while ordinary traffic succeeds. |
| Slow H1 headers | An incomplete request head expires; ordinary traffic remains usable. |
| Slow H1 upload | A declared 65,536-byte GET body stops after one byte; its admitted request expires and releases resources. |
| Slow H1 reader | A 64 MiB sparse-file response is left unread; progress expiry releases its request and buffer. |
| Slow H2 uploads | Two declared bodies remain incomplete; both streams reset and active requests return to zero. |
| H2 zero-window reader | A large response with zero initial stream window expires; one stream reset is observed. |
| PING/SETTINGS burst | All 512 PINGs and 512 extra SETTINGS are acknowledged; 513 SETTINGS ACKs include the initial handshake. Connection stays open and ordinary traffic succeeds. |
| Reset burst | Send 128 request/reset pairs; the peer connection closes with GOAWAY code 11. Ordinary connections remain usable. This does not mean 128 application requests were admitted. |
| Excess streams | Send eight unfinished requests against the two-stream limit; six receive REFUSED_STREAM and the two admitted requests later time out/reset. |
| Invalid continuation | Interrupt an unfinished header block with a PING; GOAWAY code 1 closes that connection. |
| Oversized header | An uncompressed 8,192-byte custom field exceeds the configured header budget; GOAWAY code 11 closes that connection without serving the healthy body. |

GOAWAY codes 1 and 11 are PROTOCOL_ERROR and ENHANCE_YOUR_CALM in
[RFC 9113's error-code registry](https://www.rfc-editor.org/rfc/rfc9113.html#section-7).
The [eleven-row export](MVP_UAT_PRESSURE_RESULTS.csv) retains actual frame/reset/
ACK observations, ordinary-client timings and per-case resource measurements.
Blank protocol fields are inapplicable/unavailable, not zero.

## Resource and cleanup evidence

Across 1,073 process samples at approximately 20 ms intervals, RSS peaks at
9,830,400 bytes from a 9,568,256-byte baseline: 256 KiB observed growth.
Descriptors peak at 15 from 12 and return to 12 after every case. Sampled
buffer reservations peak at 532,480 bytes, within the configured 1 MiB ceiling.
All sampled admission/resource counts stay within their configured bounds.
The separate test safety envelope permits at most 32 MiB RSS growth and 32 extra
descriptors; those bounds are not production memory/FD targets.

The largest observed ordinary-client request time is 12.496 ms, including local
client setup/curl overhead. These finite diagnostic samples do not establish a
latency SLO or capacity. Two deliberately stalled large responses are recorded
as partial; every ordinary health response still completes exactly. At the end,
connections, active requests, handshakes, buffer reservations, upstream sockets
and spool reservations are zero.

Stop takes 28.307 ms. All health/sampler workers terminate, the runtime/staging
tree is removed and the transient unit unloads. A fresh target query confirms
the tree absent, unit not found and MainPID zero. Protected exact inputs,
controller/helper hashes, bounded journal and cleanup receipts are under ignored
`private/mvp-acceptance-c77e42a/pressure/`. Successful result SHA-256:
`66da06cf37bbf6e4bc81e3923dac3c4b495e36b3a60723505d0e3582117fc38e`.

No server, importer, existing test or security policy changes. This qualifies
the bounded static/ordinary-traffic envelope, not exhaustive protocol fuzzing,
production workload mixes, sustained application streaming/restart load or
independent security review. Actual application acceptance, agreed resource/
traffic limits and final deployment/cutover gates remain open.

## Fixed-executable repeat

27 October 2026. Repeat all eleven cases against application source
`72d2562c914f1d1e72a3ba03de685cfa5f44be85`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
The [candidate record](MVP_FIXED_CANDIDATE.md) pins its build and source.
**All cases pass, with 244 checked ordinary H1/H2 responses.**

Controller, all three helpers, case names and fixed encoded headers match the
original run byte for byte. Reuse the retained encoder receipt for identical
fixture bytes; no encoder or package is installed on fidelity. Verify every
input before launching the controller. The same reduced limits, service sandbox,
TLS trust/name/ALPN checks, timeouts and resource safety envelope apply. No source,
existing test, dependency or security-policy change.

The [eleven new rows](MVP_FIXED_PRESSURE_RESULTS.csv) retain current measurements
and actual frame results. Both incomplete H2 uploads reset; the zero-window
reader resets once. All 512 PINGs/512 extra SETTINGS receive ACKs. The reset burst
closes its connection with GOAWAY 11, excess streams receive six refusals and
two later resets, interrupted continuation closes with GOAWAY 1, and oversized
headers close with GOAWAY 11. Ordinary traffic and subsequent recovery succeed
in every case. These finite cases do not establish exhaustive conformance or
absence of vulnerabilities.

Across **1,073 process samples**, RSS grows from 9,306,112 to a peak of
9,699,328 bytes: **393,216 bytes (384 KiB)** observed growth. Descriptors peak
at 16 from 12 and return to 12 after each case. The largest sampled buffer
reservation is 663,552 bytes, within the 1 MiB limit. Sampled admission counts
remain within their configured bounds. The largest ordinary-client observation
is **72.188 ms**, including local client setup/overhead; preserve that measurement
without treating a pass under fixture bounds as an accepted production SLO.
This run is not a controlled performance comparison with the earlier run.

The process never restarts and generation remains one. Two intentionally stalled
large responses are partial; all ordinary health responses complete exactly.
Final connections, active requests, handshakes, upstreams, buffers, spool,
uploads and blocking tasks are zero. Stop takes 31.581 ms. The sandbox preflight
passes and all owned workers stop. A fresh read-only query confirms the runtime
tree absent, unit unloaded, MainPID zero and no matching workers. No production
service, listener, configuration, permission or data changes.

Protected evidence is under ignored
`private/mvp-acceptance-72d2562/pressure/`. Raw result SHA-256:
`c624ff04f1309d36778ea27ba38c32723c77ca89ebdd5c011d9c26489a6341dd`.
The new export is checked field by field against that result. Source and shipped
unit hashes remain unchanged. This supplements the unchanged
[sealed handoff](MVP_FIXED_CANDIDATE_PACKAGE.md), preserving all earlier findings.
Actual mixed application load, accepted capacity/resource budgets, independent
review and final deployment/cutover qualification remain open.
