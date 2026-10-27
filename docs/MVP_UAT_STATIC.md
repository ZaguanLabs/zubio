# Native staging with actual static assets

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
