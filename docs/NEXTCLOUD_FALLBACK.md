# Nextcloud fallback qualification

Status: explicit generic Apache fallback implemented; no qualified Nextcloud
fallback yet.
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
The observed global FPM 8.2.35 service is not proof of Nextcloud's handler. The
reviewed local PHP 8.4.26 fixture belongs to a documented family but has not run
this application. [Pinned system requirements](https://github.com/nextcloud/documentation/blob/0a4dcc31fc296a1cfa3060448c8d37a52c6ff462/admin_manual/installation/system_requirements.rst).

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
file/auth/client-IP comparison pass; no actual Nextcloud instance has run through
this path. Neither tool presently qualifies Nextcloud. Record failures and keep
the site on Apache until all applicable [M3/M5/release gates](MVP_IMPLEMENTATION_PLAN.md) pass.
