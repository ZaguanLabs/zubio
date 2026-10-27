# Fixed-candidate Nextcloud fallback qualification

27 October 2026. **All 268 disposable Nextcloud/PHP wire cases pass on the
reproduced fixed executable:** 134 Apache-baseline and 134 native observations,
with 134 H1 and 134 H2 responses overall. This replaces reliance on the older
artifact for this bounded corpus; deployed-site acceptance remains open.

Application source `72d2562c914f1d1e72a3ba03de685cfa5f44be85`; executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
The [candidate build record](MVP_FIXED_CANDIDATE.md) pins source and recipe.
No implementation, existing test, dependency or security-policy change.

## Fixture and assertions

Repeat the [existing Nextcloud corpus](NEXTCLOUD_FALLBACK.md) unchanged. The
five checker/fixture/support/probe files retain their original hashes, and the
complete ordered case/method/status/protocol sequence matches the earlier run.
Only the outer supervisor adds an early owned-root receipt and a total deadline;
it does not change success assertions or application requests.

Use unmodified Nextcloud 34.0.2 from the same 280,702,344-byte publisher release
archive, SHA-256
`41ce31df12cc81090c3d07fe0e8b90bde61c92b18ae80e4d648bad43d7991101`.
Reuse the retained publisher-signature verification for those identical local
bytes, then recheck the target download's size/hash. Preserve the fixture's
bounded extraction and validated internal license-link handling.

Before and after testing, installed PHP/FPM 8.3.36, Apache/curl executables,
20 selected PHP extensions and 17 Apache modules match their expected hashes.
Use new private configuration, SQLite database, data, sessions, uploads and
credentials, with unprivileged actors at nice 10 on owned loopback endpoints.
No production application configuration/data is loaded. App-store/update/
Internet checks, initial user files, previews and mail delivery stay disabled.

Baseline requests use checked TLS → private Apache → private FPM → Nextcloud.
Candidate requests use checked TLS → Zubio whole-site fallback → private Apache
HTTP → the same fresh Nextcloud instance. TLS 1.3, certificate trust/name and
requested H1/H2 are verified. A separate fixed-script PHP profile exercises
native FastCGI; its observed `cgi.fix_pathinfo=0` contract remains distinct from
Apache's `cgi.fix_pathinfo=1` pool.

## Results and accounting

[268 redacted rows](MVP_FIXED_NEXTCLOUD_RESULTS.csv) cover status/discovery,
protected paths, authenticated DAV collections/files/properties/moves/deletion,
exact binary uploads/reads/ranges/conditions, PHP forms/PATH_INFO/httpoxy,
persisted sessions and unknown-length multipart upload.

All four baseline/candidate H1/H2 session cohorts verify Secure/HttpOnly/SameSite
cookies, invalid-CSRF rejection, valid login identity, DAV CSRF checks and old
cookie revocation after logout. No password, token or cookie value is exported.
Dynamic bodies/cookies use the existing semantic assertions; cross-request body
hash equality is not substituted for those assertions.

All four resumable cohorts upload the last chunk first, resume the 5,242,880-byte
first chunk on a new checked TLS connection, assemble and verify the exact
5,296,141-byte file, then exercise abort/removal without corrupting the completed
file. Its SHA-256 remains
`b42fe73002b08567dc23cdaa265f1b488fd842ae36269ff6e2d089950f803927`.
Fixture upload/spool bounds remain test limits, not accepted production sizes.

Native accounting records **134 admitted/completed requests, zero partials,
12 connection attempts/connects and 122 reuses**. Active requests, spool,
uploads, blocking tasks and pool waiters return to zero. One idle connection/
196,608 buffer bytes remains before shutdown; this is not a capacity benchmark
or continuous resource-peak measurement.

Actors stop, the fixture runtime empties and the owned temporary tree—including
the downloaded vendor archive—is removed. A fresh read-only check finds neither
that tree nor matching workers. Runtime/source hashes remain unchanged.
Production services, sockets, permissions and data remain unchanged.

## Evidence and remaining work

Protected plans, sources, runtime guards, private result transfer and cleanup
are under ignored `private/mvp-acceptance-72d2562/nextcloud/`.
The published export preserves only case, method, status, size, hash and protocol.
Private checker result SHA-256:
`45436d09a3e1ab1fff0bd48fe1cb51ab57928487ad4acc8509d51cd90a6a5e1d`.

This is a supplement to the already sealed
[fixed-candidate handoff](MVP_FIXED_CANDIDATE_PACKAGE.md); the executable/source
identities are unchanged, and that archive is not silently rewritten to include
later results. The original candidate's rows retain their historical identity.

The deployed Nextcloud merged/environment trust policy, enabled apps, storage,
real sync clients and production-sized uploads remain unqualified. Controlled
session/CSRF checks are not browser/JavaScript UI acceptance. Final service/
certificate/renewal setup, accepted workload budgets, independent review and
authorized cutover/rollback remain open. This result adds no importer semantics
or native Nextcloud hosting requirement.
