# Real Next.js read-only proxy comparison

Status: MVP candidate repeat, 27 October 2026. Runtime comparison passes; the
wider application suite and deployment remain unqualified. Broader source
conversion is post-MVP under the [completion audit](MVP_COMPLETION_AUDIT.md).
The original checkpoint-39 evidence below is preserved; the validated-authority
repeat and its new artifact identity are recorded below. Checkpoint 42's
source-applicability work does not rerun or change those runtime results.

**Current checker inputs:** the split executables require explicit `zubioctl`
and `zubioctl_sha256` fields beside `zubio` and `zubio_sha256` in the strict
fixture specification. Both binaries are independently staged/hash-checked;
preflight uses `zubioctl check`, serving uses `zubio run`. Historical results
below predate this extraction and keep their original input/artifact identities.

## Application and boundary

Select source occurrence **379**, with installed Next.js **16.3.4**, in fingerprint
`43061c362aba89b83f70e29dfb43bd58176ff0ae0d1609c0d468eb93d78036c7`.
Its declared proxy target, live backend listener and Node process are associated with a four-process
parent chain to an active systemd main process. A held ordinary connection's
socket metadata independently confirms the responding PID. Three public assets
(*one CSS and two JavaScript files*) match bytes beneath that process's cwd; package/build/process identities stay
stable. These observations establish a useful application/artifact association,
not complete in-memory code attestation or effective Apache policy.

The earlier candidate, occurrence 1306/installed Next.js 16.4.0, remains in the
inventory. Three direct backend responses match its public assets and an owned
connection confirms its PID. Its reported process-title version agrees with the
package. The assets remain absent from the checked conventional locations and
14 previously observed Node working directories. Its serving-build origin is
unresolved; this checkpoint does not discard or qualify that deployment.

The selected application's existing processes keep running. The checker issues
no build/start/restart or database command, supplies no application credentials
and sends no mutating HTTP request.
The checker stages the exact checkpoint-37 Zubio binary locally, generates its
own temporary TLS material and starts one loopback Zubio instance. Private Unix
SSH forwards carry source TLS and backend HTTP to the inventoried endpoints.
Directories/sockets are private; the runtime has exact routes for the four
captured paths and denies other paths. The checker sends **GET/HEAD only**.

This carrier is **Unix → SSH → TCP**, not evidence that this Next.js deployment
accepts Unix sockets natively. It is not a transport performance experiment.
Generic TCP/Unix and CoreX qualification remain separate evidence.

## Final result

The final run passes **50 paired comparisons**: 25 per client protocol, giving
**100 Apache/Zubio responses**, plus 50 direct-backend references. Two additional
Zubio-only unknown-path GETs return 403. No automatic retries or external redirect
following occurs. Development attempts remain separately identified privately.

| Check | Observed result |
|---|---|
| Page/assets GET and HEAD | Expected status, exact bytes/bodyless semantics and selected response metadata agree. |
| ETag and modification-date validators | Both conditional paths return 304 without a body. |
| Satisfiable range | Both return 206 with the exact requested 31 bytes and matching range metadata. |
| Stale If-Range | Both return the complete 200 representation. |
| Unsatisfiable range | Direct Next.js and both frontends return **500**, with matching error bytes. The expected 416 application behavior is **not met**. |
| RSC representation | A 307 canonicalizes to the same root with a sole `_rsc` query, including its observed empty-value form; one bounded follow returns matching 200 `text/x-component` responses. |
| Headers | Application/cache/security fields agree after explicitly mapping the captured HSTS literal into this runtime fixture. Vary tokens are compared without treating case/order as a difference. Origin Vary is preserved. |
| HTTP/2 | curl proves HTTP version 2 and one fresh TLS connection per exchange; bodyless/length/header framing is checked. This does not exercise multiplexing. |
| Pooling | Four route pools record **6 connects, 44 reuses and 50 completed responses**, zero connect failures/waiters/partial responses. |
| Cleanup | Both owned children are reaped, temporary files/sockets/key removed, zero children remain. Production services/settings are unchanged. |

The proxy faithfully preserves the observed upstream range error. It does not
manufacture a 416 or label the application expectation passed. The result flags
are `runtime_passed = true`, `application_expectations_passed = false`,
`source_header_policy_parity = true`, `deployment_qualified = false`.
The application-expectation flag concerns this corpus, not the untested workflows.

One Zubio HTTP/1.1 frontend connection carries its whole sequence; Apache uses
four. These counts and the pool counters demonstrate observed reuse, not a
capacity or performance advantage. Direct references use HTTP/1.1; HTTP/2
frontends each use fresh connections. No interleaved stream, browser navigation,
incremental-delivery timing, authentication, form/action, newsletter/API mutation,
restart or load claim follows from the RSC response.

All 146 source/component paths, selected process/package/build metadata and the
three filesystem asset matches are rechecked after the runtime experiment.
No source private key is read/copied; only the public certificate is extracted.
TLS 1.3/hostname verification stays enabled. HTTP/1.1 pins the leaf DER hash;
HTTP/2 additionally pins its SPKI through curl. The temporary fixture certificate
is trusted only by the explicit test clients, never installed globally.

## Repeating the experiment

`python3 scripts/check_nextjs.py --spec /protected/nextjs-readonly.json --output
/protected/new-evidence` requires a new output directory and an operator-prepared
private specification. It contains the inventoried hostname/SSH host, source
IP/port, loopback backend IP/port, public certificate and verified four-response
receipt, exact Zubio path/hash, source fingerprint and occurrence ID. Unknown
specification fields fail. Source identity/freshness still needs the separate
inventory checks; the specification is not an attestation or an approval.

The checker stages the binary by hash, bounds inputs/bodies/processes, disables
ambient curl configuration/proxies, supplies no cookies/authorization, permits
only the captured root/assets and one root-only RSC cache-buster redirect, and
has a whole-run deadline. An ExitStack closes clients and reaps owned process
groups before removing their namespace on failures as well as success. Local
pool accounting must match the actual completed comparisons and denied paths.
No source rule is removed or marked equivalent by this tool.

Seven additional targeted tests bring the suite to **41 Python tests**, with
ResourceWarning treated as an error. They cover public-path/identity boundaries,
GET/HEAD-only corpus generation, range slices, exact response/cache/cookie/RSC
oracles, root-only redirects, origin error visibility, representation/range
metadata and HTTP/2 HEAD length semantics. That checkpoint changed no Rust/
runtime/dependencies; its latest full Rust suite was checkpoint 37's 195 tests
with all nine external fixtures enabled. Checkpoint 40's migration-only change
and expanded 197-test validation are recorded separately in PROGRESS.md.

## Post-MVP conversion research and historical evidence

The checkpoint-39 source-bound native proposal for occurrence 379 retains **224 findings**:
187 unmapped-rule, 33 conditional, three variable and one source-listener.
The listener cannot yet resolve to one unconditional literal Listen cohort.
Local unsupported policy includes ProxyPreserveHost/ProxyPass/ProxyPassReverse,
TLS/protocol/encoded-path declarations and other inherited behavior. **No native
configuration is emitted.** The successful runtime file is handwritten, with
an explicit captured HSTS mapping, and cannot qualify conversion.

Checkpoint 40 replays the identical source/contract with a corrected Listen
protocol qualifier. The listener finding clears; **223 findings** remain,
including an inherited static-contract gate before the actual proxy policy can
be planned. No native file is emitted. Current counts/hashes are in
[SITE_CANDIDATES.md](SITE_CANDIDATES.md). The runtime results above continue to
describe their exact checkpoint-37 binary, not the new conversion artifact.

Further conversion research would resolve effective filesystem applicability and
proxy policy, including Host/pooling/reverse-mapping behavior, without waiving
unknown rules. It is not a prerequisite for MVP UAT. Application acceptance uses
reviewed native policy or explicit whole-site fallback, with disposable data,
actual navigation/incremental timing and accepted resource/lifecycle budgets.
See [NEXTJS_STAGING.md](NEXTJS_STAGING.md).

[NEXTJS_READONLY_RESULTS.csv](NEXTJS_READONLY_RESULTS.csv) contains 100 redacted
response rows, including the unmet 416 expectations. Exact inputs, tool hashes,
responses/metadata, source guards, blocked proposal and separate development
attempts remain under ignored `private/fidelity-inventory/application-association39/`.
Directories are 0700; files are 0600.

Final runtime report SHA-256:
`64e6b74d973b6b5a27983260769348b2dbc5b3a864612ff5308aa2f82497437f`.
Blocked proposal report SHA-256:
`dc76bdf5a1338dc94652e9c997136e1f636c3f2d4ac419e42d3ad6c2e1babccd`.
Tested Zubio binary SHA-256:
`2a090ad71819830236a4887a6ef265efdcd9692631c2b476a440ebaff827bd44`.

## Validated-authority repeat: checkpoint 41

Repeat the identical bounded GET/HEAD corpus using the new optimized runtime and
explicit `authority_policy = "validated_request"` on all four handcrafted routes.
The fixed backend and native unknown/secret-path guards remain in force. This
exercises Host preservation through the shared validated-authority path; it does
not qualify source conversion or other public aliases absent from this corpus.

All **50 paired comparisons** pass again: 25 per frontend protocol, 100
Apache/Zubio responses plus 50 direct-origin references and two denied native
unknown paths. The result remains `runtime_passed = true`,
`source_header_policy_parity = true`, `application_expectations_passed = false`
and `deployment_qualified = false`. Direct origin and both frontends still return
the same **500** for the three unsatisfiable asset ranges in each protocol.
No expected 416 is relabeled as passed. The explicit captured HSTS fixture
mapping and semantic Vary comparison remain unchanged.

Four native pools settle at **6 connects, 44 reuses and 50 completed responses**,
with zero connection failures, waiters, partial responses or spool use. H1
frontend counts remain Apache four/Zubio one; the direct-origin reference uses
one H1 connection. H2 uses a fresh verified TLS connection per exchange. These
are reuse observations, not accepted capacity, performance, multiplexing or
incremental-delivery evidence.

Before/after guards match all 146 recorded source/component paths, selected
process/package/build identity and the three filesystem/public asset hashes.
Both owned children exit, the temporary namespace/key/sockets are removed and
zero children remain. No production service/configuration/permission change,
build, restart, application credentials or mutating request is introduced.

Full validation now passes **200 Rust tests**, all ten external-runtime fixtures
enabled, and **41 Python tests**, including resource-warning checks. Unsafe-code
negative controls, strict Clippy, optimized build, formatting, locked offline
fetch, audit and cargo-deny pass. Dependencies/features are unchanged.

The protected source/contracts replay with byte-identical inspection. Narrow
Apache Host/worker defaults now qualify; **221 findings** remain (184 unmapped,
33 conditional, three variable and one static-contract). Inherited filesystem
applicability, ProxyPassReverse and other unknown policy still block native
output. The runtime file remains handcrafted. Source conversion remains a
separate research track; disposable application workflows and accepted release
budgets remain acceptance/release work.

[NEXTJS_READONLY_AUTHORITY_RESULTS.csv](NEXTJS_READONLY_AUTHORITY_RESULTS.csv)
contains this repeat's 100 redacted response rows. Preserve the original
checkpoint-39 CSV and report separately. Private input/helper snapshots, before/
after guards, report and checksums are in ignored
`private/fidelity-inventory/checkpoint41-runtime/`; source replay and full
validation are in `checkpoint41/`, with 0700 directories and 0600 files.

Repeat report SHA-256:
`8905f8e6e98bbf82566cd3446d6d8f009b10ee9e2937c8c2a9a77612dd8f439a`.
Tested optimized binary SHA-256:
`876e97d8c52ea7275b87dac2e4e5b39d7a7f9b7f4476fabb536fdce0e3526609`.

## Filesystem applicability: checkpoint 42

The unchanged selected source now records 27 literal Directory/child occurrences
as inactive for its qualified full-root proxy model. All original occurrences,
parents, source bytes and other sites' policy remain in provenance. This removes
three formerly unmapped findings; **218** remain: 181 unmapped, 33 conditional,
three variable and one static-contract. Four server-level DirectoryIndex, one
TypesConfig and five AddType occurrences remain outside this inactive subset.
No native configuration is emitted.

Owned real Apache TCP/Unix fixtures show that directory restrictions/headers and
access files are bypassed for the proxy while URL access rules remain active.
Separate probes prove that server MIME/charset can decorate proxy responses.
Those active semantics must be represented before generated staging; they are
not waived by the successful handcrafted runtime experiment. See
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md).

This checkpoint changes migration/provenance and test fixtures, with **203 Rust
tests**, eleven external runtimes enabled, and **41 Python tests** passing.
The HTTP runtime and dependencies are unchanged. No new selected-application
request or target query/change is made. At checkpoint 42, checkpoint 41 remains
the latest live comparison with its own exact binary/report identities above.

## Feature-complete MVP candidate repeat

Run the unchanged checker and corpus against the reproduced executable from
application revision `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
All **50 paired comparisons** pass again: 25 per client protocol, 100 frontend
responses, 50 direct-origin references and two denied unknown paths. The six
unsatisfiable-range cases preserve the origin's 500; expected 416 remains unmet.
Runtime and source-header parity pass; application expectations and deployment
qualification remain false.

The four pools record six connects, 44 reuses and 50 completed responses, with
zero failures, waiters, partial/active requests or spool reservations. Both
owned children are reaped and their temporary namespace is removed. Before and
after guards match all 146 source/component paths, the selected process/package/
build metadata and all three public/filesystem asset hashes. No application
restart, authenticated/mutating request or production change occurs.

[MVP_UAT_NEXTJS_RESULTS.csv](MVP_UAT_NEXTJS_RESULTS.csv) retains this run's
100 redacted response rows separately from the historical results. Private
inputs, tool snapshots and guards are in
`private/mvp-acceptance-c77e42a/nextjs/`. Report SHA-256:
`6dc43bb664019b5c9582cad7db4d5810f9541894fde0b4fac1723b5e46cfade4`.
Actual navigation/hydration, applicable auth/forms/APIs, incremental-delivery
timing and accepted load/lifecycle budgets remain open.
