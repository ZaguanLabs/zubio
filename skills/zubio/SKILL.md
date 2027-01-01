---
name: zubio
description: Configure, operate, troubleshoot, migrate to, or develop the Zubio Rust web server and its zubioctl, zubio-migrate, and zubio-verify tools. Use for TLS, static sites, PHP and HTTP upstreams, resource limits, native agent serving, HTML-to-Markdown conversion, ?fmt=md, and daemon security or performance.
---

# Zubio

Zubio is a Rust web-server daemon with strict native `.conf` brace-block configuration. It serves static
files, explicitly mapped PHP-FPM scripts, fixed HTTP reverse proxies, and explicitly delegated
Apache sites. It is not an Apache/nginx configuration interpreter, application
process manager, certificate issuer, or automatic website converter.

Native installation and serving do not require Apache or nginx or their package
assets. Built-in error responses need no icons or templates. Optional Apache
fallback requires its explicitly configured backend; source comparison fixtures
are development tools. Keep certificate issuance/renewal independent of retired
servers before removing them. Preserve applications and explicitly retire only
approved inherited package routes during migration.

This skill is self-contained for ordinary administration. Source details below
were checked against the repository on **2027-01-01** (`v1.2.0`), including its strict native
`.conf` configuration format (`zubio.conf`), optional Apache-compatible file
logging (`access_log` / `error_log` + `zubioctl reopen-logs`), HAProxy-inspired
resilience/pool/balancer/telemetry controls (`zubioctl errors`, `zubioctl balancer`,
opt-in sequential FastCGI `FCGI_KEEP_CONN` reuse, adaptive H2 stream throttling,
H2 glitch protection, per-peer rate limiting, and `103 Early Hints`), and current
hardening/performance work.
They do not establish what is installed on a particular host. Examples use
synthetic names and paths.

## Start with the actual target

Determine whether the task concerns a checkout, a disposable fixture, or a live
installation. Inspect the requested host, service unit, effective overrides,
configuration path, service identity, executable paths and artifact identities.
Use existing session context; ask only for target information that cannot be
found and is necessary to proceed. Do not treat a loopback address as proof of
application/data isolation.

Use the actual executable's help and validation as the authority for that build.
Several revisions share `0.1.0` and schema version 1. An older installation may
have monolithic operator commands or lack newer fields. Record hashes and match
the runtime, operator, unit and renewal-hook command layout. A recent checkout,
old deployment receipt, successful `--version`, or earlier test count does not
prove the running build has a feature.

The four current executables have distinct jobs:

| Executable | Responsibility |
| --- | --- |
| `zubio` | `run --config PATH`; owns serving, startup preflight and reload validation |
| `zubioctl` | `check`, `doctor`, offline `capacity`, `explain` and `diff`, private `status`, `diagnose`, `errors`, `balancer`, confirmed `reload`, `reopen-logs` |
| `zubio-migrate` | Conservative Apache/nginx inspection and staging export |
| `zubio-verify` | Explicit, bounded comparison of two approved endpoints |

Read [commands.md](references/commands.md) before choosing invocations, exit-code
handling or network probes. Do not invent `zubio check`, `zubio reload`,
`--insecure`, a public admin API, or unsupported schema fields for the current
split-binary layout.

## Choose the relevant workflow

Read only the references needed for the task; they travel with this skill.
Repository paths in them are relative to the Zubio checkout, not to the installed
skill directory.

- **Configure a site, upstream or limits:** [configuration.md](references/configuration.md).
  Includes validated examples for static HTTP/TLS, HTTP proxy/WebSocket, fixed
  PHP/Laravel entrypoints, Apache fallback, Markdown, agent policy and tarpits.
- **Diagnose, start, reload, upgrade, renew TLS or recover:**
  [operations.md](references/operations.md). Separates local preflight, live
  readiness, application checks and rollback; includes a symptom/action table.
- **Import Apache/nginx or compare behavior:**
  [migration-verification.md](references/migration-verification.md).
  Inspection and staging never imply cutover or complete equivalence.
- **Change server code, audit, benchmark or qualify releases:**
  [development.md](references/development.md), then
  [architecture.md](references/architecture.md) for the affected boundary.
- **Find authoritative source, deeper schemas, or historical evidence:**
  [source-map.md](references/source-map.md). Use the selected artifact's source
and current task scope instead of treating roadmap or UAT prose as capability.

## Essential operating invariants

- Native configuration uses Zubio's strict brace-block `.conf` syntax (`zubio.conf`),
  not TOML (`toml` is removed from `zubio` and `zubioctl`; syntax errors report
  `E_SYNTAX`). Only `zubio-migrate --deployment` and `zubio-verify --cases`
  manifests remain TOML; `zubio-migrate --dry-run` emits `zubio.conf`.
- Native validation is strict and fails closed on unknown directives. `check
  --schema-only` proves syntax/semantics; ordinary `check` and `doctor` inspect
  local resources. None proves listener availability or application/upstream
  health. Run local preflight with the service's effective access and filesystem
  view; root success is insufficient.
  Apache access snapshots can be supplied explicitly to the migrator; capture,
  parsing and coverage do not establish effective overrides or compiled access
  controls. Native handlers never interpret `.htaccess` at request time.
- `status` reports private local state through `runtime.directory/control.sock`.
  It is not a public health endpoint. Both status and reload first parse the
  on-disk config; invalid files can prevent the client reaching a healthy daemon.
- Site/route/certificate/logging changes can reload transactionally. Listener, runtime,
  **any global limits**, worker/queue, and executable changes require restart.
  A refused reload retains the previous generation; it does not repair the file
  on disk. Confirm `reloaded: true`, generation advancement and fresh connections.
  For log rotation without reload/restart, use `zubioctl reopen-logs` (or `SIGUSR1`).
- Optional Apache-compatible `access_log` (`vcombined`, `combined`, `common`) and
  `error_log` file sinks run on one lazy bounded lossy background thread (`zubio-log`).
  Query strings are stripped by default (`include_query false`), client IPs use the
  trusted `client_ip` policy, credentials are never logged (`%u` is `-`), and all
  untrusted fields are escaped/capped. Log paths must be confined non-symlink
  regular files in non-world-writable directories outside document/runtime/spool
  roots; `check` and `doctor` verify them read-only without creating files.
- Keep runtime storage private (0700, service-owned) and outside document roots.
  Put configuration, certificates and application sockets outside runtime storage.
  Service stop can remove runtime contents. Never delete/replace an active
  control socket, upstream socket, certificate store or listener to hide a failure.
- Linux file-backed operations require permitted openat2 support (kernel 5.6 or
  a suitable backport), with no weaker fallback. Static opens reject symlinks,
  root aliases and special files. Routing and decoded-resource
  spellings must agree; automatic indexes and Markdown alternates must select
  the same native route. Fix the mapping rather than weakening these guards.
- Static CGI source denial defaults on, including compound `.cgi.txt` names,
  indexes and Markdown alternatives; no CGI interpreter is supplied. Explicit
  `deny_cgi_sources false` inside `representation { ... }` opts into intentional
  source downloads.
  PHP source protection remains mandatory. Review source-download URLs before
  an upgrade and retain the guard when converting disabled Apache CGI policy.
- Native protected-resource admission also denies `.save`, `.sql.gz`, `.log`
  and `.env` suffixes, including non-dot environment filenames, before proxy/FPM
  contact. Review application URLs before upgrading an older artifact.
- HTTPS origins reject plaintext before native handlers, including ACME paths.
  Public origin metadata does not create listeners or automatic redirect/challenge
  routes. TLS needs correct SNI/site authority and valid readable certificate/key
  material. Certificate issuance/renewal is external.
  Native keys must be unencrypted; there is no passphrase helper or prompt.
  Frontend sessions have global count/byte quotas and server expiry (300 seconds
  by default); new reload generations invalidate resumption for new connections.
  Stateless tickets and early data remain disabled.
  Per-site `tls.http_protocols` selects `http1` or the default `http2_http1`
  before ALPN negotiation. Plaintext HTTP/2 is unsupported.
- Upstreams are explicit Unix sockets or numeric private/loopback TCP addresses.
  Non-loopback TCP requires verified TLS with explicit CA/server name or explicit
  verified WireGuard interface pinning on Linux. The latter needs actual kernel
  and service-sandbox preflight; a private address alone is insufficient. Do not
  substitute public/DNS destinations, disable verification, expose private FPM,
  trust arbitrary forwarding headers, or replay an ambiguous upstream request.
- Admission is globally shared across frontend workers. Quota exhaustion is
  intentional rejection, not permission to remove limits. Byte reservations do
  not account for every allocator/kernel cost; tmpfs spools count toward cgroup
  memory. A running blocking syscall keeps its permits after async cancellation.
  Optional `runtime.spool_directory` separates disk storage from control state;
  provision it privately with explicit sandbox write access. FastCGI response
  buffering is per-route opt-in, shares request spool bytes and has separate
  bounded response slots. It releases PHP before slow delivery but changes
  incremental flush/SSE behavior; qualification is application-specific.
- TRACE and ASCII case variants are denied with 405 before authentication, body
  buffering and upstream dispatch on HTTP/1 and HTTP/2, including Apache fallback.
  There is no native enable switch. Application method overrides and authorization
  remain application responsibilities.
- Duplicate Authorization field occurrences are rejected with 400 before site,
  authentication, body/100 Continue and upstream work on H1/H2, including fallback.
  A single Digest value with commas remains opaque. This differs from Apache's
  joining behavior; do not combine fields or weaken the guard to accommodate clients.
- For Markdown clients on v1.1.2+, distinguish authored `markdown_variants`,
  generated `html_to_markdown`, and the reverse `markdown_html` renderer.
  `format_query true` lets browsers select `?fmt=md` or `?fmt=html` ahead of Accept.
  See [configuration.md](references/configuration.md#static-markdown-for-clients).
- Tarpits/reputation, Markdown variants and generated agent metadata are opt-in.
  IP/header/User-Agent heuristics are not cryptographic identity. Agent policy
  crawl/token budgets are advisory. HTTP Message Signature verification, agent
  tiers and outbound provenance are not implemented
  in this snapshot. Do not treat attestation headers as proof.

## Carry out the authorized work

Reading, local staging, validation and fixing repository files need no extra
confirmation within the user's task. An explicit instruction to operate an
identified service covers that requested operation; do not repeatedly ask for
permission already given. Keep deployment, publication, listener/DNS/firewall
changes, application writes and shared-service actions within the user's actual
authorization. Prepare a concrete candidate, validation and inverse before any
additional approval genuinely required for activation; identify the missing
scope or governing requirement clearly.

Use protected evidence paths and bound diagnostics. Do not print private keys,
credentials, cookies, request bodies, source excerpts containing secrets or
unredacted unit environments. Reports use exclusive output creation: choose a
new path rather than overwriting evidence. Do not interpret a tool name such as
`verify`, `dry-run` or `benchmark` as a guarantee of no side effects.

Finish with what changed, the exact artifact/target tested, commands or case
results that matter, remaining limitations and whether an authorized service
transition actually occurred. Distinguish a valid candidate, a healthy local
runtime, a passing application corpus and a qualified deployment.
