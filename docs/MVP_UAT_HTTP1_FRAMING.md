# Seeded HTTP/1 framing and pipeline isolation

27 October 2026. **All 1,152 malformed connections are rejected with exactly
one empty 400 response and EOF; no unwanted backend request starts.** Recovery
controls pass. No server, existing test, dependency or security-policy change
is indicated. This is a finite acceptance/security test, not independent review
or proof that every request-smuggling variant is excluded.

Use unchanged application `c77e42a36dcd76ea7dc6dc270da80b4b09a66321` and the
reproduced executable, SHA-256
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Run locally under the existing unprivileged account at nice 10. All TCP listeners
bind loopback; pathname Unix sockets and runtime files are in an owned mode-0700
temporary directory. Native processes receive only explicit PATH/HOME/LC_ALL
fixture values. No production requests, credentials, model calls or service/
permission changes are involved.

## Predeclared corpus and independent observations

Generate 64 cases per family with seed `0x5A5542494F`, then send the same
576-case corpus through each fixed TCP/Unix upstream profile. Mutations vary
header-name case, permitted surrounding value whitespace, header/duplicate
order and selected invalid values. Each request has a unique path and a trailing
syntactically valid GET sentinel. Half use one application write and half use
four writes at seeded cut positions. This records write calls, not guaranteed
TCP packet boundaries or separate server reads.

| Rejection family | Selected malformed input |
|---|---|
| CL + TE | Content-Length together with chunked Transfer-Encoding |
| Duplicate equal CL | Two Content-Length fields, both zero |
| Duplicate conflicting CL | Content-Length zero and five |
| Duplicate TE | Two chunked Transfer-Encoding fields |
| Unsupported TE | identity, gzip, compress, deflate, br or unknown |
| Invalid CL | Signed, hexadecimal, comma-separated, internal-space or overflowing length |
| Duplicate Host | Two public.test Host fields |
| Missing Host | HTTP/1.1 request without Host |
| Whitespace before colon | Space/tab between Content-Length field name and colon |

Every complete malformed request, including its sentinel, is sent successfully.
Each receives exactly one empty 400 and a clean EOF. Backend instrumentation
records request lines before header/body parsing, as well as completed bodies:
neither the rejected path nor its sentinel appears. [The 18-group export](MVP_UAT_HTTP1_FRAMING_RESULTS.csv)
retains all family/transport counts, write modes and recovery observations.

Four direct-origin pipeline controls qualify the backend's fixed-length and
chunked body reader on TCP/Unix. Twenty-two proxy pipeline controls run initially
and after each family: **44 exact 200 responses**, plus eight direct responses.
Each pipeline has a POST with opaque bytes containing a request-looking string,
followed by a GET on the same connection. Require complete method/path/body
length/hash observations for both requests. The backend sees exactly 26 requests
per transport: four direct and 22 proxied; there are no extra requests.

The client uses the standard-library response parser. Oracle controls must
reject a 400 followed by 200, a lone 200 and a nonempty 400. Failed negative
requests cannot be hidden by response-count or body-ignore allowances.

## Accounting, fixture correction and scope

Each native instance records 587 frontend connections, 576 rejections,
22 admitted/completed requests and zero partials. Its upstream pool records
one connect, 21 reuses, 22 complete responses and no failures or queue waits.
All nine post-family snapshots have zero active requests and spool reservations.
One live idle connection and 139,264 buffer bytes remain per instance before
shutdown; do not report those reservations as zero.

Retain the first attempt: both initial direct TCP controls pass, then full
preflight rejects the fixture with `E_LIMIT_RELATION`. Its default H2 stream
limit exceeded the reduced per-peer request budget. No native process starts
and cleanup passes. A separate attempt sets that fixture stream limit to two
and adds failure traceback capture. It regenerates the identical request corpus,
passes full preflight and the entire campaign, and changes no server assertion
or implementation. Preserve that pass as the completed-body observer cohort.
A third cohort adds backend request-line capture before parsing, then repeats
the identical corpus to exclude incomplete unwanted requests too. It passes;
the export and counts in this report refer to that third cohort alone. The
campaign performs no automatic retry of a failed application request.

Both native processes exit zero, all backend listener/handler threads stop and
owned runtime trees disappear. A fresh query checks both attempts' runtime
paths and finds no matching native process. Binary and campaign hashes match.
Protected evidence, including exact hex requests, cut positions, observer
events, controls, configurations and full results, is in ignored
`private/mvp-acceptance-c77e42a/seeded-h1-framing/` and
`private/mvp-acceptance-c77e42a/seeded-h1-framing-002/` and
`private/mvp-acceptance-c77e42a/seeded-h1-framing-003/`.

Corpus SHA-256:
`d5ed83e126f32eaa434f329ce5e96e458b66194d4c45efaa2d15ac62dcedffb1`.
Passing result SHA-256:
`803b06654686a3bb1befdb185a56f68ae33ada640f5199a9a1fdb338ac2cc0c3`.

This campaign tests plain H1 ingress and H1 upstreams, sequentially. It does not
exercise TLS, H2, malformed body/chunk transitions, broad arbitrary bytes,
coverage-guided fuzzing, concurrency or sustained resource pressure. Those
boundaries retain their separate existing tests and remaining qualification.
Independent review, the initial live Unix H2 finding, actual application/profile
acceptance and production release gates remain open.
