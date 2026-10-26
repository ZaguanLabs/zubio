# Nextcloud fallback qualification

Status: explicit Apache fallback passes an isolated Nextcloud 34.0.2 HTTP/1.1
corpus on fidelity. The deployed application's complete fallback is not yet qualified.
Keep Apache responsible for the whole application. Native Nextcloud PHP hosting
remains outside this release's initial migration path.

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

The original [checker](../scripts/check_nextcloud.py) and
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
  --zubio /absolute/path/zubio --output /absolute/private/new-results
```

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
can send bounded upload/WebDAV sequences; actual Nextcloud authentication,
dynamic assertions, large/resumable uploads and sync-client qualification remain open.
The converter now supports the explicit Apache fallback contract in
[CONVERSION.md](CONVERSION.md#explicit-whole-site-apache-fallback), including retained
source-rule provenance. TCP/Unix/TLS metadata fixtures and an isolated real Apache
file/auth/client-IP comparison pass. The dedicated disposable application checker
now supplies the limited target evidence above; it does not qualify the complete
production deployment. Record failures and keep
the site on Apache until all applicable [M3/M5/release gates](MVP_IMPLEMENTATION_PLAN.md) pass.
