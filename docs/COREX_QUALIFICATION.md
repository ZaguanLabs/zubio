# CoreX transport qualification

Status: actual deployed executable identified; bounded live persistence and
Zubio TCP/Unix comparisons pass. Isolated TLS/HTTP2/authentication/restart fixture
implemented. Full application corpus, three-way performance comparison and
production migration remain open.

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

## Protected evidence and remaining gates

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

The 137 protected Apache snapshot files retain their captured hashes. API
credentials, real socket paths/PIDs, source paths, ownership, compiler flags and
raw application values remain outside git.

Still required: exact site/backend and service-permission association, the
applicable authenticated AI/streaming/Realtime and disconnect corpus, workload
connection-state assumptions and counter ownership, backlog/permission/restart
behavior for the intended deployment, accepted resource budgets and the
[three-way benchmark](BASELINE.md). A live production restart/rebind and public
cutover are separate reviewed actions. Nextcloud/custom PHP/static-site and
remaining M0–M6 qualification are not replaced by these CoreX observations.
