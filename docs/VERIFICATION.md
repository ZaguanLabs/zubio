# Behavioral verification

`zubio verify` compares an explicitly supplied read-only, deterministic corpus.
It opens fresh HTTP/1 connections to numeric addresses while sending each case's
public Host and, for HTTPS, checking its public TLS name. It never discovers
requests or activates configuration. A passing finite corpus is evidence about
those cases; application/security suites and production qualification remain
separate gates.

```console
zubio verify \
  --baseline https://127.0.0.1:8443 \
  --candidate https://127.0.0.1:9443 \
  --ca-file /protected/public-trust-roots.pem \
  --cases /protected/site-cases.toml \
  --report /protected/new-verification.json
```

The connection URLs accept HTTP/HTTPS, numeric IPv4 or bracketed IPv6, optional
nonzero ports and an optional single `/`. DNS, URL credentials, query strings,
fragments and path prefixes are rejected. Pinning connection endpoints avoids
changing public DNS or connecting to the public server by accident. Use the
actual approved baseline/candidate addresses. The example ports are placeholders.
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
Only GET, HEAD and OPTIONS are accepted; the operator must establish that these
specific requests are read-only for the application. No request body is accepted.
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
They include case labels, pass/fail, status/body counts, endpoint error codes and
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

Dynamic assertions, authenticated mutations/disposable WebDAV/upload workflows,
HTTP/2 comparison, WebSockets and streaming milestone clients remain required
later verification work. The runtime's dedicated HTTP2/FPM/proxy/upgrade tests
cover implementation behavior but do not qualify the real deployed applications.
