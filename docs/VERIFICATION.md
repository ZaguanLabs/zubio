# Behavioral verification

`zubio-verify` compares an explicitly supplied deterministic corpus. The default
is read-only; an explicit disposable mode supports request bodies and mutations.
It opens fresh HTTP/1.1 connections by default to numeric addresses while sending
each case's public Host and, for HTTPS, checking its public TLS name. It never discovers
requests or activates configuration. A passing finite corpus is evidence about
those cases; application/security suites and production qualification remain
separate gates.

```console
zubio-verify \
  --baseline https://127.0.0.1:8443 \
  --candidate https://127.0.0.1:9443 \
  --ca-file /protected/public-trust-roots.pem \
  --cases /protected/site-cases.toml \
  --report /protected/new-verification.json
```

Add `--http2` to run the same corpus with HTTP/2. Both URLs must use HTTPS.
Each connection offers only `h2` through ALPN and requires the peer to select
it. Cleartext targets fail before any connection with `E_VERIFY_HTTP2_TLS`.
A failed handshake or missing negotiation reports `E_VERIFY_TLS` or
`E_VERIFY_ALPN`. There is no protocol fallback. The report's `protocol`
field identifies the requested mode. HTTP/2 uses the case authority and
public TLS name, disables push and checks bodies and trailers under the
same manifest limits. Run the corpus once per protocol to cover both.

The connection URLs accept HTTP/HTTPS, numeric IPv4 or bracketed IPv6, optional
nonzero ports and an optional single `/`. DNS, URL credentials, query strings,
fragments and path prefixes are rejected. Pinning connection endpoints avoids
changing public DNS or connecting to the public server by accident. Use the
actual approved baseline/candidate addresses. A name-based VirtualHost can also
depend on the accepted local address: on fidelity, a selected address-specific
site presents a different certificate when reached through loopback. Confirm
the configured address/listener cohort instead of assuming that 127.0.0.1 reaches
the desired site; keep public authority/SNI independent. The example ports are placeholders.
HTTPS requires explicit PEM trust roots, with ordinary chain/time/name validation
and TLS 1.2/1.3 through the reviewed provider. There is no insecure mode. TLS
resumption and early data are disabled so each endpoint receives a fresh checked
handshake. Public authority ports affect Host, not the pinned connection port;
the hostname without its port supplies the certificate name/SNI.

## Manifest version 1

[verify.example.toml](../config/verify.example.toml) is an executable schema
example for disposable fixtures, not an inventory or approval for a real site.
Choose cases from established source policy and the actual application corpus.

```toml
schema_version = 1
request_timeout_ms = 10000
run_timeout_ms = 60000
body_bytes = 1048576

[[cases]]
id = "public-asset"
authority = "public.example.test"
method = "GET"
path = "/assets/site.css?v=fixture"
expected_status = 200
compare_headers = ["x-application-policy"]

[[cases.headers]]
name = "If-None-Match"
value = "\"known-disposable-validator\""
```

Every case requires a unique public label, authority, method, origin-form path
and expected final status (200–599). Labels contain 1–64 ASCII letters/digits,
hyphens or underscores. Never put credentials in labels: reports include them.
By default only GET, HEAD and OPTIONS are accepted; the operator must establish
that these specific requests are read-only for the application. Request-body
fields, including explicitly empty ones, require disposable mode.
The entire manifest and trust inputs are checked before either target is dialed,
including cases at the end. Unknown fields, absolute/network-path request URLs,
fragments, invalid authorities and explicit invalid ports block the whole run.

Optional `headers` is a list of `{ name, value }` entries; duplicates retain their
order. Credentials remain memory-local and are not copied into results. Host is
always generated from `authority`. Connection/framing/upgrade/continue/trailer
fields cannot be supplied. There is no cookie jar, authentication negotiation,
redirect following, retry, connection reuse, automatic decompression or DNS.
Accept-Encoding defaults to `identity` unless explicitly specified. A redirect
case compares the redirect response itself; its destination requires a separate
case. Each endpoint gets the same request independently.

## Disposable uploads and WebDAV sequences

Provision two isolated test application/data instances with the same initial
state. Use dedicated disposable accounts and resource paths. Separate listener
ports alone do not establish independent storage; a live service on loopback is
still a live service. The tool cannot establish or create application isolation.

Both `--disposable` on the command and `disposable = true` at the manifest root
are required. A mismatch returns `E_VERIFY_DISPOSABLE` before any connection.
This keeps a supplied mutation manifest from changing the default invocation.

```console
zubio-verify --disposable \
  --baseline http://127.0.0.1:8443 \
  --candidate http://127.0.0.1:9443 \
  --cases /protected/disposable-cases.toml \
  --report /protected/new-disposable-result.json
```

[verify.disposable.example.toml](../config/verify.disposable.example.toml) gives
an explicit upload, download, deletion and absence sequence for an owned fixture.
It is not a Nextcloud endpoint template. In this mode POST, PUT, PATCH, DELETE,
MKCOL, PROPFIND, PROPPATCH, COPY, MOVE, LOCK, UNLOCK and REPORT are accepted in
addition to GET/HEAD/OPTIONS. CONNECT, TRACE and arbitrary extension methods
remain unsupported. PROPFIND/REPORT bodies also require disposable mode; the
verifier does not infer application side effects from method names.

Each case may supply either `request_body` (a UTF-8 TOML string, transmitted as
its exact UTF-8 bytes) or `request_body_base64` (canonical standard padded Base64
for arbitrary bytes). Both together or invalid encodings are rejected. Decoded
bodies are limited to 64 KiB per case and the complete manifest remains limited
to 1 MiB. HEAD cannot carry a nonempty body. Bodyless cases retain an empty body.
The client generates framing from the exact byte length; supplied Content-Length,
Transfer-Encoding and Expect remain forbidden. Content-Type, Authorization,
Depth, Destination, Overwrite and other application headers must be specified
explicitly where needed. Header values are not rewritten to the pinned address;
the operator must scope destination/resource headers to disposable data too.

Cases run in manifest order: baseline case 1, candidate case 1, then case 2, and
so on. The instances must not share mutable data. Include verification and
explicit deletion cases; ordinary comparison/network failures do not skip later
cases. Whole-run timeout, process termination or unavailable endpoints can leave
test data behind. There is no automatic cleanup, transaction or rollback, and
no retry after an ambiguous result. Inspect each instance and remove residual
disposable data manually after interrupted runs. Dynamic authentication, cookie
jars, extracted IDs/tokens and resumable upload protocols still require dedicated
application fixtures. Credentials/cookies can be supplied explicitly, but returned
cookies are never replayed automatically.

The same strict status, body and header comparison applies to mutations. Response
differences are not suppressed by disposable mode. This mode provides bounded
deterministic regression sequences, not large-upload capacity qualification.

Both final statuses must match `expected_status`, as well as each other. Bodies
must match in length and SHA-256 after HTTP transfer decoding, with no content
decompression. Optional `expected_body_sha256` pins both to a known fixture using
64 lowercase hexadecimal characters. HEAD comparisons retain representation
metadata and expect an empty wire body. Matching errors do not pass when a case
expects a successful response. Do not change expectations merely to silence a
difference; investigate and document the source/candidate behavior first.

The following headers, including repeated values in order, are always compared:
Location, Set-Cookie, Content-Type, Content-Length, Content-Encoding, Cache-Control,
ETag, Last-Modified, Accept-Ranges, Content-Range, WWW-Authenticate, Vary,
Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options,
X-Frame-Options and Referrer-Policy. `compare_headers` adds fields; it cannot remove
these checks. Selected trailer fields are compared separately. Date and Server
are not selected automatically. Field names are case-insensitive and values are
byte-sensitive; no sorting/cookie splitting or whitespace/value normalization
can hide a policy difference. Different validators, dynamic cookies and generated
pages will fail until tested with deterministic fixtures; there is no body-ignore
or header-ignore escape hatch.

## Bounds and reports

| Resource | Default | Accepted range / fixed bound |
|---|---:|---:|
| Manifest / PEM trust input | — | 1 MiB each |
| Cases | — | 1–128 |
| Whole request, including TCP/TLS/body | 10 s | 10 ms–60 s |
| Entire run | 60 s | 10 ms–15 min, at least request timeout |
| Response body per endpoint/case | 1 MiB | 1 B–16 MiB |
| Response header / trailer bytes | — | 64 KiB each |
| Response header count | — | 96 |
| Supplied request headers | — | 64 / 16 KiB aggregate |
| Decoded request body in disposable mode | empty | 0–64 KiB per case |
| Added comparison fields | — | 32 |
| Request target | — | 8192 bytes |

Cases and endpoints execute sequentially. Bodies are hashed incrementally rather
than retained. Strict shared framing policy rejects ambiguous lengths, CL+TE
and unsupported transfer codings before comparison. Malformed/oversized headers,
truncated bodies, refused endpoints and TLS failures produce explicit failure
codes. Both deadline levels cancel physical IO/dispatchers; partial runs cannot
report success. Limits include continuously progressing responses, so an
unending stream cannot keep verification alive indefinitely. This is neither a
load generator nor the CoreX transport benchmark.
Informational responses are limited to eight and cannot declare body framing;
their field values are not part of the current comparison corpus.

JSON result version 1 goes to stdout; `--report` also creates a new 0600 file and
never overwrites. Keep redirected stdout protected too. Results bind tool version,
manifest bytes, connection URL strings and optional trust bytes by SHA-256.
They include the requested disposable-mode flag, case labels, pass/fail,
status/body counts, endpoint error codes and
names of differing headers/trailers. They omit URLs, paths, request/response
values, body contents and body fingerprints. Parser errors use stable codes
instead of quoting source values. Report hashes/labels still constitute private
infrastructure metadata. Protect the manifest and reports; a manifest can contain
credentials.

Exit codes: 0 all cases pass; 1 manifest/trust incompatibility, incomplete run or
comparison/network failure; 2 CLI invocation error; 3 local file/runtime I/O
failure. Missing observations plus `baseline_error`/`candidate_error` identify
the failed endpoint. `E_VERIFY_EXPECTED_*` requires checking established fixture
expectations; body/header/status differences require inspecting protected results
at the affected site. `E_VERIFY_CONNECT`/`TLS`/`PROTOCOL`/`BODY_IO` identify the
connection, certificate, message framing or truncation boundary. Timeout/limit
codes require bounded-fixture review, not automatic limit increases. No raw
backend exception text is included.

Actual application authentication/disposable WebDAV/upload qualification,
dynamic assertions, multiplexed load, WebSockets and streaming milestone clients
remain required later verification work. The runtime's dedicated HTTP2/FPM/proxy/upgrade tests
cover implementation behavior but do not qualify the real deployed applications.
