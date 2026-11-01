# Nextcloud fallback qualification

Status: explicit Apache fallback passes an isolated Nextcloud 34.0.2 corpus of
**268 HTTP/1.1 and HTTP/2 cases** on fidelity, including browser-style session/CSRF
and chunked-upload assembly. The deployed application's complete fallback is not yet qualified.
Keep Apache responsible for the whole application. Native Nextcloud PHP hosting
remains outside this release's initial migration path.

The [deployed private canary](MVP_NEXTCLOUD_PRIVATE_CANARY.md) now passes scoped
anonymous/login/assets/DAV-denial checks and private backend removal/restoration.
Its deployed app inventory and storage metadata are recorded. Authenticated
login/DAV/uploads/sync and owner acceptance remain open.

The [reproduced B3-fixed candidate repeat](MVP_FIXED_NEXTCLOUD.md) now passes
the same 268-case corpus on commit `72d2562`'s executable. Runtime/source guards
and fresh cleanup pass. The earlier checkpoint records below retain their own
identities; neither cohort establishes deployed-site acceptance.

## Observed evidence

Read-only SSH inspection on 26 October 2026 examined 28 literal DocumentRoot/
Alias references from the protected include snapshot. One referenced installed
tree reports **34.0.2** in `version.php`; two independent application-code files
contain Nextcloud markers. File hashes, ownership/modes and resolved locations
are private. The optional Composer package-name check did not identify a package;
it is not being used as proof of identity. All 137 local captured configuration
files retain their recorded hashes.

This identifies installed code among referenced paths, not the active serving
virtual host, running opcode-cache version, enabled apps, PHP handler/pool or
effective configuration. No application PHP, `occ`, database command, production
HTTP request or mutation was executed. Active routing and runtime identity still
need independent evidence.

A subsequent **27 October** check adds current runtime evidence: checked TLS
against the configured local address and public Host/SNI returns the public
status for installed **34.0.2**, maintenance false and no database upgrade needed.
The literal source Unix FastCGI handler matches a captured pool whose listening
socket/master/unit/executable is independently associated with **FPM 8.3.36**.
The pool-file hash is unchanged. Full effective mapping, opcode-cache build,
enabled apps, trust/upload policy and the proposed fallback listener remain
unqualified. No authenticated production request or mutation occurs. See
[SITE_CANDIDATES.md](SITE_CANDIDATES.md#nextcloud-runtime-association-and-limits).

A later [literal trust-file observation](MVP_UAT_NEXTCLOUD_TRUST.md) verifies
the installed version/configuration-loader sources and reads only structural
summaries from one stable configuration file. It finds two trusted domains,
HTTPS overwrite settings and no literal trusted-proxy entry. Environment/merged
inputs, effective identity policy and actual fallback deployment remain
unqualified; no configuration, PHP execution or application request is made.

Private evidence indices under `private/fidelity-inventory/`:

- `application-version-probe-1792996507295569100.json`: literal version file,
  hashes and metadata; unresolved paths are retained as unresolved.
- `application-brand-probe-1792996730569550515.json`: independently hashed
  application markers without copying file contents.
- `nextcloud-34-docs/manifest.json`: retrieved documentation paths/hashes.

The matching documentation was read from upstream `stable34`, pinned at commit
`0a4dcc31fc296a1cfa3060448c8d37a52c6ff462`; the generic stable website can move to
another major. The two retrieved source hashes are:

- Reverse proxy: `b4f8f05964c52c8d704e28606120a5b6f84775fac0977d40efe7ce11c20f1b80`.
- System requirements: `2e6c5f646e8120c61b24668fa5e735631415d12f63a13ffa45208cb0c99708fe`.

Major 34 documents explicit proxy trust, a carefully selected client-IP header,
public host/protocol/path detection and conditional overwrite settings. DAV
discovery redirects need verification at the proxy boundary. These are required
inputs and tests, not values to infer from an example. [Pinned reverse-proxy documentation](https://github.com/nextcloud/documentation/blob/0a4dcc31fc296a1cfa3060448c8d37a52c6ff462/admin_manual/configuration_server/reverse_proxy_configuration.rst).

The major-34 requirements list PHP 8.2 as deprecated, with 8.3–8.5 supported.
The observed global FPM 8.2.35 service is not proof of Nextcloud's handler.
A subsequent read-only inventory also finds a running PHP-FPM 8.3.36 service;
that installed runtime runs the disposable application below. Neither observation
establishes the deployed application's handler. [Pinned system requirements](https://github.com/nextcloud/documentation/blob/0a4dcc31fc296a1cfa3060448c8d37a52c6ff462/admin_manual/installation/system_requirements.rst).

## Disposable target qualification — checkpoint 28

At checkpoint 28, the original [checker](../scripts/check_nextcloud.py) and
[fixture](../scripts/nextcloud_fixture.py) pass **88 wire cases** on fidelity:
44 against an isolated Apache baseline and 44 against Zubio. The
[case export](NEXTCLOUD_FIXTURE_RESULTS.csv) records methods, statuses, response
sizes and hashes. Dynamic cookies/tokens/body hashes need not match between
requests; explicit semantic assertions determine success.

| Input | Recorded identity |
|---|---|
| Nextcloud | Unmodified vendor 34.0.2; fresh SQLite database/configuration/data |
| Release archive | `41ce31df12cc81090c3d07fe0e8b90bde61c92b18ae80e4d648bad43d7991101`, 280,702,344 bytes |
| Version file | `1f45244541dfc3bbda642b2fa58674b914de9fc2cf60ed934cc9a47d05c33b0e`; matches the observed installed version file |
| PHP CLI/FPM | Installed 8.3.36, selected installed extensions, isolated ini/pools |
| Apache | Installed target 2.4.62/modules, original private configuration |
| Zubio | Optimized checkpoint-25 executable, SHA-256 `67267a0b4dc472a60f8dc4f3ab43fef1a3757be6f867de0d634a2fde72f04641` |
| Successful private report | SHA-256 `bd5a28071d01085031975f286fd411646931d85c35bf4fa5cf6c766f0bd6e2f5` |

The official archive's detached signature is verified using the publisher's
primary fingerprint `28806A878AE423A28372792ED75899B9A724937A` in a private
keyring; its SHA-256 is checked again on the target. The fingerprint and signing
instructions come from the [publisher's installation page](https://nextcloud.com/install/).
Extraction bounds archive/member/expanded sizes and member count, rejects
escaping paths, hardlinks/devices and existing application configuration, and
preserves only validated internal license symlinks after regular-file creation.
Four original archive tests cover these boundaries.

The baseline is checked TLS → private Apache → private FPM → Nextcloud.
The candidate is checked TLS → Zubio whole-site fallback → private Apache HTTP
→ the **same Nextcloud FPM pool**. TLS 1.3, certificate name/trust and HTTP/1.1
ALPN are checked. Apache uses explicit canonical HTTPS names/port so its own
discovery redirects do not expose the internal listener. No production Apache
configuration or application dataset is loaded.

The 39 application cases per side cover installed/version/maintenance status,
canonical HTTPS redirects, login **GET** with CSP/cookie presence, CalDAV/CardDAV
discovery, protected config/library/data paths, unauthenticated DAV rejection,
and generated-user authenticated MKCOL/PUT/GET/PROPFIND/MOVE/DELETE. Leading-dot,
configuration, key and backup filenames retain application-controlled DAV
semantics. A 2 MiB binary PUT/GET, range and conditional read verify exact bytes;
the disposable folder is removed afterward.

A separate `php.test` hostname contributes five original PHP cases per side:
effective runtime settings, forms/PATH_INFO/auth/httpoxy protection, two persisted
session visits and a hash-checked 65,792-byte unknown-length multipart upload.
Apache uses conventional `cgi.fix_pathinfo=1`; the native fixed-script adapter
uses a separate pool with **`cgi.fix_pathinfo=0`**. Both settings are verified
from PHP, not inferred from the configuration text. These profiles qualify
different adapter contracts; Nextcloud stays behind Apache on both paths.

All actors run unprivileged at nice 10 on new loopback listeners/private Unix
sockets. A generated password enters the CLI shim through stdin, never OS
arguments. App-store/update/Internet checks, previews, mail delivery and initial
user files are disabled; data, sessions, uploads, logs and keys use private
disposable paths. No production credentials/data are copied. Evidence stays
private: 114 payload files/315,197 bytes match their recorded hashes and modes.
After graceful actor shutdown, a fresh target check finds no owned children and
removes the complete temporary namespace, including the cached vendor archive.
No production process, listener, pool, socket permissions or service changes.

This is functional evidence, not a capacity result or deployment approval.
HTTP/2 with this application, form login/logout and CSRF/cookie semantics,
resumable/chunk assembly and sync clients, aliases/spoofed identity, broader DAV
href assertions, cancellation/restart/backpressure, enabled apps and actual
deployment configuration remain required. The real PHP site is also unqualified.
Checkpoint 29 below advances the session and resumable-upload gates.

## Sessions and resumable uploads — checkpoint 29

The expanded checker passes **134 cases**, 67 baseline/67 candidate, on the same
target/runtime/application/executable identities. This includes all original
cases plus twelve chunk-upload and eleven session cases per side. The
[new case export](NEXTCLOUD_SESSION_UPLOAD_RESULTS.csv) keeps the original
88-case cohort separate. Both sides have identical paired methods/statuses;
dynamic session/token bodies use semantic assertions rather than equality.
The private successful report SHA-256 is
`09d82c264aa893924b4dcd21a0c335624ea884089654fced96bb3f02b80466e7`.

Session checks send the generated user's credentials only to the disposable
instance. Initial session cookies must carry Secure, HttpOnly, path `/` and
SameSite Lax/Strict attributes. A login with an invalid CSRF token redirects
without authenticating: the cookie-only user API still returns 401. A valid
login returns **303 See Other** and the resulting authenticated page identifies
the generated user. Follow only validated public-origin redirects, at most four.
Read the post-login CSRF token from that page; the pre-login token is not reused.
The cookie-only user API must identify the user, DAV without a token must fail
401, and DAV with the authenticated token must return 207 with the correct href.
Logout then invalidates the saved pre-logout cookie set, verified by another 401.
Tokens, passwords and cookie values are never persisted in the numeric export.
These are HTTP-level browser-style flows, not a browser/JavaScript UI test.

The resumable sequence follows the version-matched
[v2 chunking contract](https://github.com/nextcloud/documentation/blob/0a4dcc31fc296a1cfa3060448c8d37a52c6ff462/developer_manual/client_apis/WebDAV/chunking.rst).
Start a private upload collection with explicit public Destination and total
length. Upload the final **53,261-byte** chunk first, then send the full
**5,242,880-byte** first chunk from a new checked TLS connection. Intermediate
chunk GET is denied (405). MOVE assembles the numbered chunks; GET verifies all
**5,296,141 bytes**, SHA-256
`b42fe73002b08567dc23cdaa265f1b488fd842ae36269ff6e2d089950f803927`.
The upload collection is gone afterward. Start another upload to the completed
destination, send its first chunk, DELETE the upload collection without a
Destination header, and verify collection removal plus unchanged completed
file bytes. Finally remove the owned application folder.

To accommodate a valid full-size chunk, only the disposable fixture's HTTP
request/response and per-file spool bounds increase to 8 MiB, with a 16 MiB
aggregate spool/two-upload cap. Production defaults and PHP multipart limits
are unchanged. This proves the bundled local-filesystem/SQLite implementation;
it does not qualify S3/external storage, production upload sizes, expired-upload
cleanup, abrupt process restart, mid-chunk cancellation, or actual sync clients.

DAV property checks now require the exact decoded public href, a successful
property status, length and ETag. Three additional local tests cover wrong
origins/hrefs/lengths, missing or duplicate page tokens, weakened session cookie
flags and an owned sleeping child. The latter verifies whole-deadline console
cleanup reaps its process and closes stdin. The TLS client also closes the wrapped socket
if its ALPN check fails. All **16 Python tests** pass.

The verified private archive contains **61 payload files/252,213 bytes**, including
all three attempts and the shared helper snapshot. Fixture development corrected
the expected redirect status and obtained the authenticated session's fresh
token instead of weakening CSRF checks. Final native counters show 67 completed
requests, 62 Apache responses using one connection/61 reuses, five native FPM
responses, and zero partial/active requests, spool reservations, queue waits or
connect failures. Graceful shutdown leaves no fixture children/runtime data;
a separate check removes the entire owned temporary namespace after evidence
hash/mode verification. Production services/configuration/data remain untouched.

At checkpoint 29, form login/logout, the tested CSRF/cookie contract and a controlled resumable
upload sequence now have target evidence. HTTP/2 with the application, actual
sync clients, aliases/spoofed identity, lifecycle/pressure, enabled apps and the
real deployment profile remain open. Native Nextcloud hosting stays out of scope.

## HTTP/2 application parity — checkpoint 30

The checker now accepts an optional explicit `--curl /absolute/path/curl` input
and repeats the complete corpus over HTTP/2. A controlled target run passes
**268 cases: 67 Apache and 67 Zubio cases over each frontend protocol**. All
four cohorts have matching paired methods/statuses and the same semantic/byte
assertions. The [new export](NEXTCLOUD_HTTP2_RESULTS.csv) records each case's
verified frontend HTTP version; prior exports retain their original cohorts.
The successful private report SHA-256 is
`5ec1dafaf4885acbec07cb4f80acd2490a256f21def46d7b0a4d17ffba4f1501`.

The same inspected target PHP/Apache/Zubio/Nextcloud identities remain in use.
Load installed Apache `mod_http2` only into the disposable baseline and enable
both frontend protocols on its private TLS vhosts; the candidate's Apache
fallback backend remains HTTP/1.1. The native PHP adapter remains a separate
private Unix FPM pool. No production configuration or new package is installed.

The original [HTTP/2 client adapter](../scripts/http2_fixture.py) stages the
installed target curl **7.76.1**, libcurl 7.76.1/OpenSSL 3.5.5/nghttp2 1.43.0.
Curl executable SHA-256:
`20caf5c2b813733b68de01bb05d74f8cef96c9be28f1c00c16a41440c9d1953e`.
It uses checked certificate/name verification, TLS 1.3 only, explicit public
authority and an owned numeric loopback destination. Require curl's final
negotiated version **2**, one actual connect per transfer, and HTTP/2 response
status framing. HTTP/1.1 fallback is a failure. No redirect/retry/insecure mode,
curlrc, inherited proxy/CA configuration or verbose request logging is used.
Configuration carrying credentials/cookies/tokens enters curl through stdin;
OS arguments contain only the executable and fixed configuration-input flags.
See the [curl configuration/header documentation](https://curl.se/docs/manpage.html?category=23)
for the maintained tool's option contract.

Each HTTP/2 case uses a **new TLS connection**. Cookie sessions, CSRF, logout,
DAV, ranges, conditional reads, filename policy and 5 MiB-plus chunk assembly/
abort all pass across reconnects. The native PHP multipart case omits request
Content-Length on HTTP/2, exercising counted unknown-length input without
HTTP/1.1 chunk framing. Request-body staging is private/create-new/0600 and
bounded to 8 MiB; it is removed after each exchange. Response/header/config
memory and process lifetimes have explicit bounds, with child reaping on every
exit. This is functional protocol parity, not a frontend connection-reuse,
multiplexed-concurrency, streaming-load or performance result.

Three additional local tests cover negotiation/connect-count proof, interim
responses, repeated cookies/exact binary bytes, framing/size failures, private
unknown-length uploads/config escaping and actual overflow-child termination.
All **19 Python tests** pass. The private archive's **23 payload files/174,652
bytes** match recorded hashes/modes, including all five checker/fixture/client/
support/probe source snapshots. Native status records 134 completed requests,
124 complete Apache responses (two connects/122 reuses), ten native FPM responses,
and zero partial/active requests, spool reservations, queue waits or connect
failures. All actors shut down gracefully; a separate check finds no owned
children/remaining runtime data and removes the entire owned target namespace.

HTTP/2 now has controlled application evidence. Actual sync clients, aliases/
spoofed identity, multiplexed pressure and lifecycle tests, production-size
upload/external-storage policy, actual enabled apps and the deployed fallback
profile remain required. These results do not complete M3 or authorize cutover.

## Repeat the controlled corpus

To repeat, authenticate the exact vendor archive independently first. Supply
inspected existing executables/modules explicitly; the checker never downloads
software or selects a production configuration. Run as an ordinary user with
Python 3.9+, OpenSSL, a writable private temporary filesystem supporting
O_TMPFILE, sufficient space for the bounded extraction, and the PHP extensions
listed in `nextcloud_fixture.py`. Output must be new; keep it private.

```console
python3 scripts/check_nextcloud.py \
  --archive /absolute/private/nextcloud-34.0.2.tar.bz2 \
  --archive-sha256 41ce31df12cc81090c3d07fe0e8b90bde61c92b18ae80e4d648bad43d7991101 \
  --php /absolute/path/php --fpm /absolute/path/php-fpm \
  --php-extensions /absolute/path/php/modules \
  --httpd /absolute/path/httpd --apache-modules /absolute/path/httpd/modules \
  --zubio /absolute/path/zubio --zubioctl /absolute/path/zubioctl \
  --output /absolute/private/new-results
```

Add `--curl /absolute/path/curl` to run both protocols. That requires an inspected
HTTP/2-capable curl and the installed Apache HTTP/2 module; neither is downloaded
by the checker. Omitting the flag retains the HTTP/1.1-only corpus.

The run has a 600-second overall deadline and finite actor/request/console
timeouts. Preserve the private failure report/logs if any assertion fails;
do not weaken the assertions to obtain a pass or retry against production.

## Required fallback contract

Before producing the real site's candidate, establish and record:

| Input | Required evidence |
|---|---|
| Active application | Effective public names/path, selected vhost, exact running core/apps build and PHP mapping |
| Private Apache endpoint | Actual TCP/Unix transport, listener exposure, access/ownership and restart behavior; no example port/path substitution |
| Host and HTTPS | Correct public authority including aliases/ports, TLS termination and trusted metadata at Apache and the application; no redirect loop |
| Client identity/access | Spoofed headers removed; real client identity and existing source address/auth restrictions preserved through both layers |
| Source policy | Complete site delegated to Apache, including auth, rewrites, PHP and inherited restrictions; unsupported rules remain retained, not called translated |
| Discovery/paths | Actual CalDAV/CardDAV and other required well-known behavior, public path prefixes, queries and redirects |
| Files/uploads | Qualified body/connection/progress limits, chunked/resumable and direct large uploads, spool/filesystem capacity where used |
| Deployment | Service user/groups, existing certificate references/renewal, listener changes, rollback and observation budgets |

Fallback must replace the site's whole routing plan, never activate only after
a native 404. Explicit endpoints/Host/HTTPS policy must pass schema/preflight and
the application suite before cutover. A private IP in a configuration alone does
not establish listener isolation or application trust. Backend configuration
changes remain drafts until the separately authorized deployment stage.

## Required application corpus

Use an isolated, disposable instance of the identified application version and
record its code, configuration and test-data hashes. Never copy production
credentials or user data. Keep the baseline and candidate environments equivalent.

- Read-only status/login redirects, public authority/aliases, HTTPS detection,
  repeated cookies and spoofed identity/forwarding fields.
- DAV discovery and authenticated read operations, expected XML/hrefs/statuses,
  unauthorized access, protected application/configuration paths and source denial.
- Disposable create/upload/download/move/delete and chunked/resumable flows,
  hash-verified bytes, cancellation, timeout, restart and reconnect cases.
- DAV filenames containing leading dots or configuration/key/backup extensions.
  The explicit whole-site fallback now delegates that namespace to Apache;
  native routes retain their guards. Verify actual allowed/denied names and
  application policy ownership; an ordinary GET cannot qualify file semantics.
- Dynamic session/CSRF/CSP values require narrow, documented assertions that
  preserve authentication and security-header meaning. No blanket body/header
  ignore mode or replay of authenticated writes against production.

The verifier defaults to deterministic read-only GET/HEAD/OPTIONS cases. Its
[explicit disposable mode](VERIFICATION.md#disposable-uploads-and-webdav-sequences)
can send bounded upload/WebDAV sequences. The dedicated Nextcloud checker above
adds authentication/dynamic assertions and a controlled resumable sequence;
production-size uploads and sync-client qualification remain open.
The converter now supports the explicit Apache fallback contract in
[CONVERSION.md](CONVERSION.md#explicit-whole-site-apache-fallback), including retained
source-rule provenance. TCP/Unix/TLS metadata fixtures and an isolated real Apache
file/auth/client-IP comparison pass. The dedicated disposable application checker
now supplies the limited target evidence above; it does not qualify the complete
production deployment. Record failures and keep
the site on Apache until applicable application/security/release qualification
passes. Broader conversion research is post-MVP under the
[completion audit](MVP_COMPLETION_AUDIT.md).

## Feature-complete MVP candidate repeat

The existing controlled suite passes all **268 cases**, 134 each over HTTP/1.1
and HTTP/2, on fidelity using the reproduced executable from application revision
`c77e42a36dcd76ea7dc6dc270da80b4b09a66321`. Tested binary SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
The five helper/probe source hashes match the committed checker inputs. The
same publisher-verified Nextcloud 34.0.2 archive and versioned PHP/FPM 8.3.36,
curl, Apache, 20 extensions and 17 Apache module identities match the earlier
qualified inputs. Generic PHP command names identify different executables;
the test selects the actual versioned runtime after hash verification.

Two separate disposable application/data instances exercise the existing
PHP, session/CSRF, DAV, binary and resumable-upload corpus. No production
application source, database, account or configuration is used. Zubio records
134 completed requests: 124 Apache responses over two connects/122 reuses and
ten FPM responses. Partial/active requests, spool reservations, waiters and
connect failures settle to zero. All actors stop; a separate ownership and
binary-identity check confirms no remaining children and removes the entire
temporary target namespace after transferring evidence.

[MVP_UAT_NEXTCLOUD_RESULTS.csv](MVP_UAT_NEXTCLOUD_RESULTS.csv) contains this
run's redacted observations. All 23 transferred evidence files, 175,043 bytes,
match their transfer manifest. Inputs, source snapshots, reports and cleanup
receipts remain under ignored `private/mvp-acceptance-c77e42a/nextcloud/`.
Retained report SHA-256:
`3182407444d67fdddc40b71b6de4c618a2b12cefbe0ddb611a98b37ab38e797e`.

This repeats controlled fallback qualification for the MVP artifact; it does
not establish the deployed site's trusted-proxy profile, enabled apps, external
storage, actual sync clients, production-size uploads, load capacity or rollback.
Native Nextcloud hosting remains outside the MVP.
