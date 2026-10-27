# CoreX transport qualification

Status: actual deployed executable identified; bounded live persistence and
Zubio TCP/Unix comparisons pass. Isolated TLS/HTTP2/authentication/restart fixture
implemented. The user-selected live model also passes bounded SSE checks through
both Zubio transports. Repeated controlled local and fidelity three-way cohorts
are recorded. Full representative workload/capacity qualification and production
migration remain open.

## Application identity and source review

CoreX is a Go application, module `git.kekepower.com/ZaguanAI/zaguancorex`.
The located checkout pins Go 1.26.0. Its reviewed clean HEAD is
`f56ed2e`; a private source-review manifest binds the inspected transport,
HTTP-server, configuration, middleware and routing files by SHA-256.
No CoreX source, configuration or build was modified, compiled or pushed.

The deployed **0.53.10** executable is **88,826,018 bytes** and matches the local
0.53.10 release artifact byte-for-byte. A bounded read-only transfer retained a
protected copy and verified its hash against the remote stream. Go build metadata
records revision `c2424be634b64dda787fcd018171b6b448218025` with
`vcs.modified = true`. That revision does not identify every byte of the build's
source. The current source review supplies design evidence; behavior is checked
against the exact deployed executable, rather than assuming its source equals
the current checkout.

The reviewed helper uses one Go HTTP server for TCP and pathname Unix listeners.
Its HTTP-server factory supplies the shared timeout configuration. Socket
creation/replacement and permissions belong to CoreX; Zubio validates and connects
to the supplied endpoint. The owned fixture gives CoreX a fresh private pathname,
not an imported live path. Source inspection alone does not prove persistence,
application connection-state independence or absence of deployment-specific
middleware; those need runtime evidence.

## Authorized live observations

The user's explicit API/SSH testing authorization was used for bounded functional
requests on 26 October 2026. Credentials were read from `ZAGUAN_API_KEY` in memory,
without printing them or placing them in command arguments or committed files.
Protected reports retain response counts/hashes, not response bodies or headers.

Public HTTPS observations:

| Request | Observed result |
|---|---|
| GET /healthz | 200, two-byte `ok` |
| GET /v1/models without authentication | 401 |
| GET /v1/models with the supplied key | 200, 859 model records |

SSH-side listener ownership associates the previously verified Unix socket with
one actual CoreX TCP listener. A fresh TCP connection and a fresh Unix connection
each serve `/healthz`, `/version`, `/healthz` sequentially on the same socket.
All six responses are 200, paired body hashes match, and neither connection is
closed between requests. This establishes persistence for these requests on that
instance; it does not qualify every AI handler or connection limit.

The verified Unix instance must not automatically be equated with the public
API's configured TCP target. Literal snapshot association finds two API vhost
blocks but does not establish that identity. Two other previously observed
pathname endpoints remain unresolved. No live socket was removed/rebound and no
CoreX instance was restarted.

## Zubio against the live instance

The checkpoint-22 reproducible binary, application revision `4028969`, runs on
fidelity and reports its expected version. Two temporary non-root Zubio processes
use loopback-only TLS listeners and the same actual CoreX instance: one through
its TCP listener, one through its verified Unix socket. Native configurations,
runtime directories and short-lived fixture certificates are private temporary
files. Clients validate the fixture certificate and public TLS name; certificate
checks remain enabled. Existing listeners, DNS, services and application
configuration are unchanged.

For each transport, compare direct CoreX and proxied requests for health, version,
unauthenticated models and authenticated models. Observed statuses are
200/200/401/200 for both paths. All paired comparisons pass; model bytes/hashes
and authentication behavior are preserved. Auth-error comparison permits only
validated per-request UUID fields to differ, preserving the complete remaining
JSON error; all other cases compare exact body hashes. This is a dedicated
application assertion, not a verifier body-ignore mode.

Each private Zubio pool records **one successful connection and three reuses**
for four requests. Both processes finish graceful shutdown and their temporary
directory, binary copy, keys/configuration and sockets are removed. The capture
and cleanup results remain protected. These are functional observations, not
throughput/latency percentiles, capacity budgets or a fair Apache/Zubio transport
benchmark.

## Repeatable isolated executable fixture

The ignored Rust test uses an explicitly inspected CoreX executable; it does not
connect to production or read the production API key/configuration:

```console
env ZUBIO_TEST_COREX=/protected/inspected-corex \
  cargo test --locked --offline --test proxy \
  real_corex_tcp_unix_persistence_auth_tls_h2_and_restart -- --ignored
```

Its original owned YAML starts one private loopback TCP/pathname-Unix instance,
with providers, database, Redis integration, health polling, credits and Realtime
disabled. The child has a cleared environment and explicit private HOME/config/
logs; it receives only a disposable authentication token. No CoreX compilation
or source edits are needed. The fixture's inspected release is the exact
deployed 0.53.10 artifact described above.

The same corpus runs directly and through Zubio over each transport, including
TLS HTTP/1.1 and a TLS HTTP/2 request sharing the HTTP upstream pool. It checks
repeat health/version requests, model JSON and explicit authentication/error
behavior. Simple-auth CoreX intentionally exempts model listing; the fixture
therefore checks authentication at chat completions. Missing credentials return
401; the disposable credential reaches the empty-body parser and returns 400
without invoking a provider. The inspected release's JSON auth error and plain
text parser error are preserved byte-for-byte; its response format is not forced
into another schema.

Seven proxied requests per transport use one upstream connection and six reuses.
An owned backend shutdown produces 502; TCP refusal and missing Unix path are
recorded separately. Restart of only the disposable backend recreates its owned
socket and both Zubio paths recover with a second connection. Socket mode 0660,
completed responses and settled pool/request counters are asserted. A failed
graceful shutdown fails qualification and has bounded process-group cleanup.

## Authorized live AI streaming

The user selected `fireworks/deepseek-v4p1-flash-1017` explicitly. Three bounded
inferences use the same owned prompt, `Reply with exactly zubio-ok and nothing
else.`, temperature 0, requested maximum 32 completion tokens, streaming enabled
and usage requested. One request goes through the existing public HTTPS API;
the others use temporary loopback Zubio TLS listeners on fidelity, respectively
proxying the identified live TCP/Unix instance. This is authorized functional
testing with synthetic input; it is not a replay of production request data.

All return 200/text-event-stream, the exact eight-byte answer `zubio-ok`, a
`stop` finish, usage and terminal `[DONE]`. The public run observes 13 body reads.
The Zubio TCP/Unix runs observe 28/27 reads and events, with nonempty answer
content arriving before the terminal marker in a later read. Reported completion
counts are 25/26/25 for public/TCP/Unix, within the requested bound. Reasoning/
event IDs/timestamps and usage can vary; these independent model generations
are checked against explicit application expectations rather than whole-response
byte equality. No blanket ignore mode is introduced in `zubio verify`.

After each proxied stream, a health request succeeds on the same frontend TLS
connection. Each Zubio pool records one connect, one reuse, two completed
responses and zero active requests. Both owned processes stop gracefully and
their binary/configuration/runtime/certificate/key files are removed. Existing
CoreX services/configuration and public listeners are not changed.

### Repeatable bounded stream checker

The [owned Python checker](../scripts/check_corex_stream.py) performs one real
inference and one subsequent health request. It requires explicit origin,
numeric connection target, approved model and a new output path; credentials
come only from `ZAGUAN_API_KEY`. Ordinary test/CI execution does not run inference.
The following uses an illustrative approved staging port and explicit trust:

```console
python3 scripts/check_corex_stream.py \
  --origin https://api.zaguanai.com \
  --connect 127.0.0.1:9443 \
  --model fireworks/deepseek-v4p1-flash-1017 \
  --ca-file /protected/staging-trust.pem \
  --output /protected/new-corex-stream-result.json
```

Use Linux and Python 3.12 or newer. Provision/approve the listener first; the
checker does not start a server or infer a target port. The HTTPS origin permits
only an empty/root path and absent/default 443 public port. The numeric dial
address/port is independent of Host/SNI. Certificate/name/time validation stays
enabled, with explicit bounded PEM roots or system roots. No redirects, DNS,
decompression, cookies, authentication negotiation or retries are used. Report
reservation happens before any connection/inference, so an existing report
cannot cause another inference before failing the create-new check.

| Bound / assertion | Contract |
|---|---|
| Requested output budget | 32 completion tokens; reject reported excess |
| Network wall time | 45 seconds including TLS/headers/body/health, enforced by a Linux process timer |
| TCP/TLS/read progress | 20 seconds, shortened by remaining body deadline; post-stream health uses 5 seconds |
| Trust input | 1 MiB |
| Decoded HTTP response body | 1 MiB |
| Complete or pending SSE event | 64 KiB |
| Data events | At most 256, one terminal marker |
| Accumulated answer | 64 KiB; success requires exactly `zubio-ok` |
| Framing / content | Reject duplicate lengths/codings, CL+TE, unsupported transfer/content coding and truncated declared lengths |
| Stream state | Parse LF/CRLF and multiline data across arbitrary reads, reject error chunks/data after DONE; require one stop and valid usage |
| Incrementality | Nonempty answer data is observed in a read before DONE; a coalesced single-read body cannot satisfy this assertion |

The incremental-read observation complements the runtime's gated SSE tests. It
does not establish provider execution timing, full absence of buffering at every
layer, load percentiles or superiority of either transport. Token count and
response differences above must not be attributed to Rust or Unix sockets.

Reports are create-new 0600 JSON and bind model/origin/connection/request/trust
inputs by SHA-256. They contain status, byte/event/read counts, bounded timings,
finish/usage and pass/fail metadata; no key, raw prompt/reasoning/answer, event
payload, URL or header value is copied into the report. Headers remain bounded
by Python's standard HTTP client. Exit 0 means the full stream and persistent
health assertions pass; 1 means network/protocol/application assertions failed;
2 means invocation/setup failed. Failed/partial streams cannot pass.

Seven original parser/input tests run in CI without network or production keys.
They cover every byte split, UTF-8 fragments, CRLF/comments/multiline data,
coalesced versus incremental reads, malformed shapes/budgets, premature/duplicate
terminal states and input/output rejection before dialing. A separate owned TLS
fixture sends a valid stream followed by continuous heartbeat progress: the real
checker fails at 45 seconds, returns a failed private report and closes physical
IO after exactly one connection. It makes no real inference.

## Feature-complete MVP candidate repeat

On 27 October 2026, repeat the existing bounded selected-model checker through
temporary non-root Zubio TLS/HTTP1 listeners on fidelity. The tested application
revision is `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`, reproduced binary
SHA-256 `1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Fresh read-only guards bind the actual CoreX TCP/Unix listeners to the same
expected deployed executable and process. Ordinary-user direct health/version/
health requests match across persistent TCP/Unix connections before and after.

Two inferences use `fireworks/deepseek-v4p1-flash-1017`, the same synthetic prompt,
temperature zero and maximum 32 completion tokens, with no retries. Both return
200 SSE, exactly `zubio-ok`, valid usage, a stop finish and terminal DONE. TCP/Unix
report 22/24 completion tokens and 24/26 body reads; content arrives in a read
before DONE. These are two functional observations, not comparative latency or
throughput evidence. Each checker then confirms health on its original frontend
TLS connection; each upstream pool records one connect, one reuse and two
completed responses, with no active requests, waiters, failures or spool use.

Both owned Zubio processes exit zero and their private namespace, binary,
configs, key and certificate are removed. Before/after executable/process-start/
socket identities match. Production CoreX and its sockets/permissions are not
changed. The API key exists only in memory/explicit checker environment; a local
check confirms it is absent from retained evidence. Raw stream payloads are not
retained. This still does not associate the identified instance with the public
API's configured target or qualify the final restricted service identity.

[MVP_UAT_COREX_RESULTS.csv](MVP_UAT_COREX_RESULTS.csv) contains the two redacted
observations. Private inputs, frozen checker/helper, direct persistence and
identity guards are in `private/mvp-acceptance-c77e42a/corex/`. Result SHA-256:
`3497a5a183adb31095e5d0b0b8fc990b788956f63f0ee1ef9a89677f373b6bc1`.
Generic protocol/auth/restart and controlled benchmark evidence above/below
retain their original artifact identities. Representative streaming/restart
load, accepted resource budgets and actual service/rollback remain open.

## Controlled local chat benchmark

The same inspected 0.53.10 executable serves normal authenticated chat requests
over both transports against an original owned loopback provider. Small answers,
1 MiB uploads and 1 MiB downloads are checked exactly. The 54-trial release-build
comparison completes 90,889 measured requests and 432 warmups with zero failures
or unexpected provider requests. It compares Apache/TCP, Zubio/TCP and Zubio/Unix,
with matched finite concurrency and separately verified warm/fresh behavior.
No real model inference, production key or service configuration is used.

[COREX_BENCHMARK.md](COREX_BENCHMARK.md) records the experiment, repeated ranges,
CPU/RSS/FD/pool evidence and limitations. The TCP/Unix throughput ranges overlap;
Unix superiority is not established. Apache port identities cannot supply exact
accept counts when numbers recycle, and its queue timing is unavailable. This
development-host experiment does not complete fidelity capacity/budget or
streaming/restart-load qualification.

The [controlled fidelity follow-up](COREX_TARGET_BENCHMARK.md) completes 54 trials,
42,217 measured requests and 216 warmups with the same exact CoreX/Zubio binaries
and harness, installed target Apache, one client/nice 10, and zero response failures. Python
3.9 compatibility is checked before the complete run. Its cohort, resource costs,
connection evidence, repeated ranges and remaining production gates are reported
separately. All 205 evidence files match the bounded transfer manifest. A fresh
cleanup check confirms zero owned fixture children, all owned temporary files
removed, and three CoreX processes observed running. No production service,
configuration, listener, socket lifecycle or permission is changed.

## Protected evidence and remaining gates

The reproduced MVP artifact also has [live HTTP/2 observations](MVP_UAT_COREX_HTTP2.md)
over TCP and Unix. Both transports have a successful strict streaming/persistence
probe, but the initial Unix probe fails an unclassified client assertion and
remains failed evidence. A passing follow-up does not clear that finding or
qualify sustained streaming/reliability. No production restart or socket change
is performed; all temporary resources are removed.

Evidence is ignored and protected under `private/`:

- `corex-tools/manifest.json`, `go-build-info.txt` and `source-review.json` bind
  executable/source identity and the dirty-build limitation.
- `fidelity-inventory/corex-public-api-1793036395477378404.json` records the
  authorized public HTTPS/auth checks.
- `fidelity-inventory/corex-live-persistence-1793036457048065729.json` records
  paired actual listener ownership and persistent requests.
- `fidelity-inventory/corex-api-endpoint-association.json` keeps the unresolved
  public-vhost/backend association explicit.
- `fidelity-inventory/zubio-target-binary-1793036991260702341.json` and
  `corex-live-zubio-staging-1793037370021374372.json` bind the deployed-host
  artifact, functional comparisons, pool counters and completed cleanup.
- `fidelity-inventory/corex-public-stream-1793038307023077354.json` and
  `corex-live-zubio-stream-1793039128778659166.json` bind the public and proxied
  selected-model SSE observations. The latter also binds exact checker/binary
  hashes, pool counters and completed temporary-process/file cleanup.
- `corex-stream-tools/deadline-result.json` and `deadline-proof.json` record the
  progressing-stream deadline rejection and physical connection closure.
- `corex-bench-tools/benchmark26-final/` and `benchmark26-final-inputs.json` bind
  the controlled benchmark's binaries, exact harness/fixture snapshots, release
  inputs, measured cases, counters, resource samples and logs. The separate
  preliminary archive/assessment records a corrected non-binding lifetime policy.
- `corex-bench-tools/fidelity-benchmark27/` and the accompanying bounded archive,
  capability/compatibility/controller/cleanup reports bind the controlled target
  cohort, transferred-file identity, observed resource/counter data and cleanup.

The 137 protected Apache snapshot files retain their captured hashes. API
credentials, real socket paths/PIDs, source paths, ownership, compiler flags and
raw application values remain outside git.

Still required: exact site/backend and service-permission association, the wider
applicable authenticated AI/Realtime and disconnect corpus, workload
connection-state assumptions and counter ownership, backlog/permission/restart
behavior for the intended deployment, accepted resource budgets and the
[target three-way benchmark](BASELINE.md). A live production restart/rebind and public
cutover are separate reviewed actions. Nextcloud/custom PHP/static-site and
remaining M0–M6 qualification are not replaced by these CoreX observations.
