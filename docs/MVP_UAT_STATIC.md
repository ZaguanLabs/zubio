# Native staging with actual static assets

**Artifact note:** the initial record below belongs to `c77e42a`. A separate
[fixed-executable repeat](#fixed-executable-repeat) now passes the unchanged
44-case corpus using the pinned asset capture. Historical live observations
are not promoted to current production-policy qualification.

27 October 2026. The reproduced MVP executable passes **44 H1/H2 checks** using
the selected site's four actual regular files: HTML, CSS, JavaScript and SVG,
45,065 bytes total. Fresh verified-TLS Apache responses and filesystem reads
match their earlier content hashes. This is an explicitly authored content
allowlist, not automatic conversion or whole-site migration approval.

## Profile and artifact

Application: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Use the shipped sandbox under the existing non-root test account, an owned
loopback listener/runtime and fixture TLS for `public.test`. Copies retain their
timestamps; no production private key is read or copied. Native check/doctor
and the in-sandbox privilege/filesystem probe pass.

Permit exactly the root page and four asset URLs; deny everything else. MIME
values are literals from the five observed Apache responses, with unchanged file
bytes. Set `no-cache`, retain native `nosniff` and use native weak ETags. These
are deliberate native-policy choices, not converted Apache cache/validator/error
semantics. Aliases, directories, new files and scripts gain no implicit exposure.

Protected `private/mvp-static-c77e42a/staging-template.toml` and its four-file
fixture provide a repeatable starting point. The portable template passes schema
validation; replace its paths and provide fixture TLS before full preflight.
Its test hostname does not qualify the public hostname. The instantiated
configuration remains in the private result record.

## Results

| Check | H1/H2 observations |
|---|---|
| Five URLs, GET and HEAD | Twenty correct statuses/bodies/lengths and literal MIME types; HEAD has no body. Full GET bytes match the actual files. |
| Root ETag/date conditions | Four 304 responses with no body, using native validators. |
| Root range, unsatisfiable range and weak If-Range | Six correct responses: exact 16-byte slices and Content-Range, 416 at EOF, and complete 200 when weak If-Range cannot authorize a range. |
| SVG range | Two exact binary slices; no transformation. |
| Six unlisted/protected/source-like paths | Twelve empty 403 responses; no fallback exposes another file or directory. |

The [44-row export](MVP_UAT_STATIC_RESULTS.csv) uses opaque asset/case IDs.
Names, addresses, source paths and content remain protected. Request, connection,
buffer and spool counts settle to zero. Stop takes 30.617 ms; the unit unloads
and its staging/runtime tree is removed. A fresh target query confirms both
attempts' units/trees and the extra runtime parent below are absent.

The first attempt passes behavior but fails cleanup: a private-harness variable
shadows the runtime directory name. Retain its failed result. Stop/unload the
unit, remove its owned staging tree and remove the extra empty runtime parent
after ownership, emptiness and creation-time checks bind it to the unit window.
Correct the fixture variable and add pre-launch/effective-property runtime-path
assertions. The complete rerun passes all 44 checks and cleanup. No server,
existing test or security invariant is changed.

Successful result SHA-256:
`a7d95f5e3a0b6073c3aee77fbddd0346218f7b4eff43b20ec25f4d9698a59884`.
Exact observations, fixture/profile, tool hashes, journal and corrective/final
cleanup receipts remain under ignored `private/mvp-static-c77e42a/`.

## Configuration drift and remaining decisions

Initial freshness stops before application requests: **12 of the 138 previously
captured configuration files changed**. The selected static site's file is
unchanged. Preserve failed checks and the older snapshot; its source-bound
module facts/fingerprint are not current live-host qualification. New observation
binds only the known 138 paths/current bytes, not a complete fresh include/module/
effective-policy view.

Before and after staging those known current paths stay stable; five public
GETs match the same four filesystem assets. Baseline TLS checks public chain,
time, name and pinned leaf at the verified configured local address. Public
assets establish no authentication or cookie policy.

This closes the bounded content/native-profile matrix. Public hostname/wildcard
ownership, inherited security, browser behavior, final service/content/certificate
access, renewal, accepted capacity and public switch/inverse remain unqualified.
Unsupported conversion findings remain blocking for their bound snapshots;
the importer is unchanged. Reviewed native policy or whole-site Apache fallback
remains possible without requiring complete automatic fidelity conversion.

## Fixed-executable repeat

27 October 2026. **All 44 TLS H1/H2 cases pass on the reproduced fixed binary.**
Application source: `72d2562c914f1d1e72a3ba03de685cfa5f44be85`.
Executable SHA-256:
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
The [candidate record](MVP_FIXED_CANDIDATE.md) pins the build.

Verify the corrected historical controller, all three helpers and the original
content capture against their retained hashes before launch. Reuse its four
captured HTML/CSS/JavaScript/SVG files, 45,065 bytes total, including timestamps
and literal MIME metadata. No fresh production HTTP/configuration/content
capture occurs. The same explicit five-URL native allowlist and deny remainder
apply; this adds no importer semantics or implicit file exposure.

Use an owned transient service on fidelity with fixture TLS, loopback listener
and private runtime. The shipped sandbox/resource controls remain; substitute
the existing unprivileged test identity and owned paths, adding the original
sandbox probe. Native check/doctor, effective runtime-path checks and the probe
pass. No persistent unit or production listener/service/configuration/key/
permission/data change occurs.

[44 new rows](MVP_FIXED_STATIC_RESULTS.csv) match the complete historical
case/protocol/method/status/length/body-hash sequence. GET/HEAD, literal MIME,
`nosniff`/`no-cache`, native weak-ETag/date conditions, exact ranges/416/weak
If-Range behavior and denied unlisted/protected paths retain their original
assertions. These native choices do not establish Apache representation or
whole-site policy equivalence.

Native accounting is 32 admitted/completed responses, twelve rejections and
zero partials. Final connections, active requests, buffers, spool, upstreams,
uploads, handshakes and blocking tasks are zero. Stop takes 51.409 ms; runtime
and fixture tree are removed and the unit unloads. A fresh read-only target
check finds no tree, loaded unit, MainPID or matching worker. This is bounded
functional evidence, not a performance budget.

Protected inputs, capture, exact controller/helpers, results, journal, exported-
field verification, acceptance ledger and cleanup are under ignored
`private/mvp-acceptance-72d2562/static/`. Raw result SHA-256:
`d09219ad10d3a888e03d6b0a85b716392c5cf30a4ce85b88a61e675dde6df9ab`.
Source/dependency/shipped-unit identities and the
[sealed handoff](MVP_FIXED_CANDIDATE_PACKAGE.md) remain unchanged.

The earlier configuration drift and incomplete effective-policy qualification
remain explicit. Public names/aliases, current inherited security/content policy,
browser behavior, final cross-account file/key access, renewal, accepted load,
independent review and authorized public switch/inverse remain open. No server,
existing test, dependency, importer behavior or security invariant changes.
