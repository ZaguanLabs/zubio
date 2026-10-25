# Zubio

**Initial Project Specification — Version 0.1 (Draft)**\
**Date:** 25 October 2026\
**Implementation language:** Rust\
**Initial deployment target:** `fidelity` (Hetzner-hosted Linux server)\
**Status:** Requirements and architectural proposal; not an implementation claim

> **Zubio is a lean, secure, high-performance web server written in Rust, designed to replace the Apache functionality actually needed on `fidelity` without inheriting the complexity of a general-purpose web-server platform.**

---

## 1. Purpose and motivation

Zubio is a personal infrastructure project first. It exists because the current deployment relies on Apache, while the actual hosting requirements are comparatively focused. The objective is **not** to reproduce every Apache or nginx directive or to compete with those projects on breadth of functionality.

The objective is to operate the existing sites and applications on `fidelity` reliably, securely, and with a configuration model that is understandable and easy to maintain. Zubio should use Rust's ecosystem for networking, concurrency, and TLS rather than reimplementing solved protocol problems.

**The defining convenience feature is configuration migration:** Zubio should discover and translate the Apache and nginx configurations already in use, report what cannot be translated safely, and help verify that existing sites behave the same way before cutover.

### Design principles

1. **Real workloads first.** Each major feature should correspond to an actual hosting need.
2. **Security before minimalism.** Do not strip out protections merely to reduce code or dependencies.
3. **No unnecessary reinvention.** Use mature Rust protocol libraries and the existing PHP-FPM ecosystem.
4. **Predictable concurrency.** Asynchronous I/O, bounded resource consumption, backpressure, and graceful shutdown.
5. **Explicit configuration.** Understandable, validated, version-controlled configuration with safe defaults.
6. **Safe migration.** Never silently discard an unsupported rule or modify the running Apache/nginx setup during discovery.
7. **Measure, don't assume.** Performance and memory claims must come from benchmarks on representative workloads.
8. **Safe application code, reviewed dependencies.** Forbid unsafe Rust in all Zubio-owned code. Use maintained libraries through safe APIs, with explicit review of dependency, native and build-time trust boundaries; third-party unsafe internals are permitted. Do not replace established protocol infrastructure solely to eliminate its unsafe code.

## 2. Existing environment and workloads

The following is the **currently known** inventory, not a complete audit of the machine:

| Workload | Existing need | Zubio handling |
|---|---|---|
| Static websites | Serve HTML, CSS, JavaScript, images, fonts, and downloads | Native static-file handler |
| React / Next.js applications | Send HTTP traffic to running application services | Native reverse proxy |
| CoreX | Reported HTTP-over-Unix-socket support; currently reached through TCP in this deployment | Native HTTP reverse proxy over a Unix domain socket; reference application for transport validation |
| One custom PHP website | Execute PHP through an established PHP runtime | FastCGI connection to PHP-FPM |
| One Nextcloud installation | PHP, WebDAV, rewrites, large uploads, protected paths, discovery endpoints | **Initially proxy to Apache**; migrate natively only after dedicated compatibility testing |

Additional facts must be established by auditing the live machine: hostnames, port assignments, vhosts, SSL certificate arrangements, rewrite rules, `.htaccess` files, authentication rules, virtual-host dependencies, PHP version and FPM pools, application services, and traffic characteristics. **Do not invent these values in the code or migration tooling.**

CoreX's deployed version, actual socket path, HTTP keep-alive/reuse behavior, permissions and service lifecycle require verification. `/run/corex/corex.sock` is an illustrative path, not an audited deployment value. Apache supports HTTP proxying over Unix sockets; the current TCP path must not be described as a general Apache limitation.

## 3. Initial functionality: must-have requirements

### 3.1 HTTP serving and virtual hosts

- Serve multiple domains/subdomains from one instance using hostname-based virtual hosts, including a defined default/unknown-host behavior.
- HTTP/1.1 and HTTP/2 on TLS-facing connections.
- Correct request methods, headers, keep-alive behavior, timeouts, redirects, and error responses.
- Deterministic route precedence; explicit host and path matching.
- Listener configuration for IPv4/IPv6, private upstream endpoints, and Unix sockets where appropriate.
- Graceful termination and a deploy-safe restart/reload strategy.

### 3.2 Static files

- Document roots per site; index files; optional directory-listing policy (off by default).
- Accurate, configurable MIME types, including UTF-8 text types where appropriate.
- Stream large files without reading them entirely into memory.
- `GET` and `HEAD`; `Content-Length`; conditional requests (`Last-Modified`, `ETag`, `304`); byte ranges where required.
- Cache-control and optional compression; preserve the correct representation and metadata.
- Prevent directory traversal, unintended symlink escapes, hidden-file exposure, and access to protected configuration/secrets.

### 3.3 Reverse proxy for Next.js and other services

- Forward incoming requests to configured HTTP upstreams over localhost/private TCP addresses **and pathname Unix domain stream sockets**. Both are first-class, required MVP transports.
- Provide the same HTTP reverse-proxy behavior over both transports: connection pooling, persistent connections when supported by the backend, bidirectional streaming, SSE, WebSocket upgrades, backpressure, timeouts, connection limits, header handling and failure reporting. Transport choice must not select a reduced-feature proxy implementation.
- Separate transport endpoints from HTTP authority/Host and request-target policy. A Unix socket path is not an HTTP hostname or URL path. Isolate pools by endpoint and compatible HTTP/security policy; reuse only fully consumed, valid responses. Never return an upgraded connection to an HTTP pool.
- Validate socket paths and deployment permissions; diagnose missing, refused, inaccessible and saturated endpoints. CoreX owns its socket and runtime directory: Zubio must not create, unlink, chmod or replace an upstream socket, or silently fall back to TCP. Test backend restart/socket replacement and stale pooled connections without replaying requests.
- Preserve streaming responses (important for Next.js), not blindly buffer everything.
- Support request-body streaming, response streaming, backpressure, and sane upstream connection management.
- Handle WebSocket upgrades, Server-Sent Events, cookies, redirects, HTTP methods, and hop-by-hop headers correctly.
- Configure connect/read/write/idle timeouts, body limits, and upstream failure behavior.
- Set forwarding headers deliberately and **never trust client-supplied proxy headers without a configured trusted-proxy policy**.
- Avoid turning Zubio into an open proxy: upstream targets must be explicitly configured.

### 3.4 PHP via PHP-FPM

- Implement a FastCGI client for an existing PHP-FPM installation; **do not embed or reimplement PHP**.
- Support Unix-domain socket and/or private TCP FastCGI upstreams.
- Map only approved PHP entry points to actual script files; reject nonexistent or forbidden scripts.
- Set the correct FastCGI parameters (`SCRIPT_FILENAME`, `SCRIPT_NAME`, `PATH_INFO`, request metadata, HTTPS state, etc.).
- Handle request bodies, response headers, stderr, content length, timeouts, and failed backends safely.
- Account for FastCGI/PHP-FPM upload buffering and known-length body requirements where applicable; bound memory and use controlled temporary storage when required.

### 3.5 TLS and certificate handling

- HTTPS using a maintained Rust TLS implementation, with SNI-based certificate selection and ALPN for HTTP/1.1 and HTTP/2.
- Read existing certificate/key files and support safe replacement/reload without exposing private-key material in logs.
- TLS 1.2/1.3 with secure defaults; redirects from HTTP to HTTPS by site policy.
- Certificate expiry diagnostics.
- Automated ACME issuance/renewal is useful, but **not required for the first production cutover** if existing certificate management can be reused safely.

### 3.6 Configuration and operations

- Human-readable **TOML** configuration (working proposal), suitable for git and review.
- Configuration validation before launch or reload; understandable errors identifying the source file and directive.
- Native configuration for sites, TLS, routes, handlers, upstreams, security limits, and logs.
- Structured error logging plus configurable access logs, with sensitive headers, credentials, and tokens excluded/redacted.
- Process exit codes and `systemd` integration for startup, graceful shutdown, restart, and health monitoring.
- Clear CLI for configuration checking, running, migration, and diagnostics.

### 3.7 Security requirements (non-negotiable)

- Enforce `#![forbid(unsafe_code)]` in every Zubio-owned Rust target, including build scripts, tests, examples, benchmarks, fuzz harnesses and generated code within project crates. No project-owned unsafe/FFI helper or fork may bypass the rule.
- Third-party crates may contain encapsulated unsafe/native implementation behind safe public APIs. Review significant runtime, transitive, build, procedural-macro and development trust boundaries; pin the resolved graph/features, monitor advisories and block release for applicable unresolved vulnerabilities. See [the implementation plan's dependency policy](MVP_IMPLEMENTATION_PLAN.md#2-safe-application-code-and-reviewed-dependencies). This is not a claim that the complete executable contains no unsafe implementation.
- Strict standards-compliant HTTP message framing; reject ambiguous or malformed requests that could cause request smuggling.
- Bound request-line length, header size/count, body size, timeouts, simultaneous connections, per-client concurrency, and buffered bytes.
- Protect against slow-reading and slow-writing clients, and prevent an overloaded upstream from consuming unbounded server resources.
- Prevent path traversal, symlink escape, accidental directory listing, and leakage of dotfiles, credentials, backup files, and configuration files.
- Strict separation of TLS keys, document roots, runtime directories, and application data; run without root privileges where feasible.
- No execution of shell commands built from request data.
- Restrictive defaults and minimal network exposure; use OS-level sandboxing/hardening where practical.
- Security controls in migrated configurations must be preserved or flagged as **blocking**, never silently omitted.
- Dependency auditing, fuzz/property-based testing of security-sensitive inputs, and reproducible release builds.

## 4. First-class feature: Apache and nginx migration

Migration is part of the project's identity, not a post-release extra. Its purpose is **behavioral equivalence for Zubio-supported features**, not lossless conversion of arbitrary server-specific syntax.

### 4.1 Discovery

The importer should inspect existing configurations and relevant include chains, with permission-aware file reads:

- **Apache:** virtual hosts, enabled modules, document roots, aliases, redirects, proxy settings, PHP integration, TLS settings, access restrictions, rewrites, and relevant `.htaccess` files. `apachectl -S` and `apachectl -M` can aid discovery but do not replace parsing the actual configuration.
- **nginx:** `server`, `location`, `upstream`, `include`, `root`/`alias`, FastCGI, proxy, TLS, headers, redirects and rewrite directives. `nginx -T` is a useful validated configuration dump.
- Identify variables and environment-dependent configuration that cannot be resolved confidently. Never execute arbitrary directives or shell snippets merely to discover their meaning.
- Capture source locations for every imported rule so findings can be traced to the original file and line.

### 4.2 Conversion pipeline

```text
Apache configs ─┐
                ├─> Parsers ─> Normalized site/routing model ─> Zubio TOML
nginx configs ──┘                    │
                                    └─> Compatibility + security report
```

The normalized intermediate representation should model **intent and behavior**: host selection, ordered routing, rewrite/redirect rules, static roots, upstreams, FastCGI parameters, response headers, access policies, and TLS settings.

Every feature discovered must receive an explicit result:

- **Supported:** translated with a known equivalent.
- **Review required:** probably translatable, but semantics or environment need verification.
- **Unsupported / blocking:** cannot be translated safely; no silent fallback.

### 4.3 Migration interface (proposed)

```console
zubio migrate apache --inspect
zubio migrate nginx --inspect
zubio migrate apache --dry-run --output ./migrated/
zubio migrate apache --report ./migration-report.json
zubio check --config ./migrated/zubio.toml
zubio migrate apache --verify --against http://127.0.0.1:8080
```

These commands define a **desired interface**, not an existing executable or settled flag syntax.

The default migration mode is read-only. Writing generated configs requires an explicit output path. It must not modify Apache/nginx configuration files, reload services, touch certificate keys, or swap live ports automatically.

### 4.4 Verification and fallback

- Run Apache and Zubio side by side on separate listeners during evaluation.
- Replay a representative set of requests, preserving `Host` headers and relevant methods.
- Compare status, `Location`, security headers, content types, body behavior, caching, access denial, WebSocket/streaming behavior, and PHP results where possible.
- Treat verification as risk reduction, **not proof of full semantic equivalence**. Dynamic responses, authentication, application state, and security-sensitive paths require dedicated checks.
- For sites that cannot safely migrate immediately, generate a **temporary reverse-proxy fallback** to existing Apache rather than forcing a risky conversion.
- Cut over domain by domain, with documented rollback.

## 5. Nextcloud compatibility policy

Nextcloud is a special case and must not determine the initial architecture for ordinary static or Next.js sites.

**Stage A:** Keep the current Nextcloud installation on Apache and place Zubio in front of it as a reverse proxy, after validating trusted-proxy settings and forwarded headers.

**Stage B:** Once Zubio's FastCGI, path/security rules, and rewrite model are mature, create a version-appropriate Nextcloud configuration profile and test it separately.

**Stage C:** Consider direct PHP-FPM serving only after tests cover:

- Login/logout, session/cookie behavior, admin warnings, and ordinary file operations.
- Sync clients and WebDAV (`PROPFIND`, `REPORT`, `PUT`, `MOVE`, `MKCOL`, etc.).
- CalDAV/CardDAV discovery under `/.well-known`.
- Large/resumable uploads and timeout/body-length handling.
- URL rewrites, `PATH_INFO`, correct FastCGI parameters, and protected/private paths.
- Trusted domains, trusted proxies, redirects, and HTTPS detection.

Use the **documentation matching the deployed Nextcloud version**, not a blindly copied sample from an unrelated release. Preserve a working Apache fallback until native behavior is established.

## 6. Proposed Rust architecture

```text
                          Internet
                             │
                    HTTP / HTTPS listeners
                             │
                TLS / ALPN + HTTP protocol stack
                             │
                 Limits + request normalization
                             │
                Virtual-host and route selection
                   ┌─────────┼─────────┐
                   │         │         │
                 Static     Proxy    FastCGI
                   │         │         │
                 Files    Next.js   PHP-FPM
                             │         │
                         Apache      PHP app
                       (fallback)

              Config / migration / logs / metrics
```

### Recommended building blocks (initial research choices)

| Concern | Candidate | Reason |
|---|---|---|
| Async runtime | `tokio` | Established multi-threaded asynchronous networking and timers |
| HTTP/1.1 and HTTP/2 | `actix-http` codec + `h2` | Maintained protocol implementations; see [protocol decision](ADR_HTTP_PROTOCOLS.md) for framing and 100-continue requirements |
| TLS | `rustls` + compatible Tokio integration | Modern TLS with SNI/ALPN support |
| Configuration | `serde` + `toml` | Typed configuration and validation |
| Logging/diagnostics | `tracing` | Structured diagnostics and instrumentation |
| MIME database | Curated MIME database or suitable crate | Correct media-type resolution with overrides |
| FastCGI | Audited client crate **or** a small dedicated protocol implementation | Limited scope; choose after reviewing maintenance and behavior |

Dependencies are **candidates**, not a locked `Cargo.toml`. Prefer small, maintained components and audit transitive dependencies. Avoid an internal plugin/module system until a real requirement justifies it.

### Reference implementations

Use these supplied source trees for behavioral study and design inspiration:

- Apache: `~/dev/mgarepo/apache/SOURCES/httpd-2.4.69/` — migration semantics, mature HTTP/file handling, compatibility quirks and security fixes.
- HAProxy: `~/dev/mgarepo/haproxy/SOURCES/haproxy-3.4.7/` — Unix transports, connection lifecycle, reuse isolation, bounded pools and overload handling.
- nginx: `~/dev/mgarepo/nginx/SOURCES/nginx-1.30.5/` — event-driven upstream handling, persistent connections, streaming/buffering boundaries, strict framing and configuration lifecycle.

Study ideas, failure cases and invariants; **never copy source code, comments, configuration samples or tests, or mechanically translate an implementation**. Write the Rust implementation and fixtures independently using reviewed library APIs. Do not inherit a source server's defaults, retry policies, process model or feature breadth without a Zubio requirement. The [implementation plan](MVP_IMPLEMENTATION_PLAN.md#9-reference-implementation-findings-and-consequences) records the inspected locations and resulting tasks; it is a selective study, not an audit or a claim that one source server is categorically superior.

### Suggested source layout

```text
zubio/
├── Cargo.toml
├── README.md
├── docs/
│   ├── PROJECT.md
│   ├── SECURITY.md
│   └── MIGRATION.md
├── config/
│   └── zubio.example.toml
├── src/
│   ├── main.rs
│   ├── config/
│   ├── server/
│   ├── routing/
│   ├── handlers/
│   │   ├── static_files.rs
│   │   ├── reverse_proxy.rs
│   │   └── fastcgi.rs
│   ├── tls/
│   ├── migration/
│   │   ├── apache/
│   │   ├── nginx/
│   │   └── model.rs
│   └── observability/
└── tests/
    ├── integration/
    ├── compatibility/
    └── security/
```

The layout should evolve as the code proves its boundaries. Keep abstractions modest.

## 7. Illustrative configuration model

This example is **conceptual TOML**, not a promise that the initial binary accepts these exact keys:

```toml
[server]
http_listen = "0.0.0.0:80"
https_listen = "0.0.0.0:443"
log_level = "info"

[limits]
request_header_bytes = 32768
request_body_bytes = 104857600
idle_timeout_seconds = 30

[[sites]]
names = ["static.example.test"]
tls_cert = "/etc/letsencrypt/live/static.example.test/fullchain.pem"
tls_key = "/etc/letsencrypt/live/static.example.test/privkey.pem"

[[sites.routes]]
path_prefix = "/"
handler = "static"
root = "/srv/www/static"

[[sites]]
names = ["app.example.test"]
tls_cert = "/etc/letsencrypt/live/app.example.test/fullchain.pem"
tls_key = "/etc/letsencrypt/live/app.example.test/privkey.pem"

[[sites.routes]]
path_prefix = "/"
handler = "reverse_proxy"
upstream = "http://127.0.0.1:3000"
```

Real configs must specify appropriate per-site limits and security policy. In particular, Nextcloud's large-upload requirements must not inherit an unsuitable global body limit. Certificates and test hostnames above are placeholders; they do not describe `fidelity`.

## 8. Performance and concurrency

The web server must support simultaneous connections without a process-per-request design. Use an asynchronous runtime with bounded queues, streaming I/O, connection/request limits, timeouts, and backpressure.

### Questions benchmarks must answer

- Concurrent open connections versus actual completed requests per second.
- p50/p95/p99 latency under mixed static, proxy, and PHP traffic.
- Memory consumption per idle connection and under load.
- Effect of large transfers and slow clients on unrelated connections.
- Throughput and memory compared with the **existing Apache configuration on `fidelity`**, and optionally nginx as a reference.
- Recovery from dead upstreams, partial uploads, connection resets, overload, and graceful shutdown.

No performance targets or superiority claims should be declared until the current traffic profile and baseline have been measured. **Correctness and predictable behavior under stress outrank benchmark bragging rights.**

### Required CoreX transport comparison

| Scenario | Purpose |
|---|---|
| Apache → TCP → CoreX | Record the current deployment baseline |
| Zubio → TCP → CoreX | Compare the proxy implementations with transport held constant |
| Zubio → Unix domain socket → CoreX | Compare Zubio's transports with the proxy implementation held constant |

Use the same CoreX build/state, requests, frontend protocol/TLS, concurrency, connection-reuse policy and resource limits. Record throughput, errors, p50/p95/p99 latency, proxy/CoreX CPU and memory, accepted upstream connections, requests per connection and reuse rates. Include fresh-connection and warmed-pool runs, repeated trials and restart recovery. Establish CoreX's actual persistence behavior rather than assuming reuse is available. Socket support and correct bounded behavior are release requirements; a performance improvement is not assumed or required. The implementation plan defines the detailed acceptance matrix.

## 9. Development milestones and acceptance criteria

### Milestone 0 — Inventory and baseline

- Export/record the current Apache site and module configuration, while keeping credentials protected.
- Enumerate real sites by type and record routing/TLS/PHP requirements.
- Inventory CoreX's TCP and Unix endpoints, HTTP persistence, ownership/permissions and restart lifecycle; prepare identical transport benchmark cases.
- Record traffic/performance baselines and identify a low-risk static site for first migration.

**Done when:** A site-by-site compatibility matrix exists, including unknowns and potentially risky directives.

### Milestone 1 — HTTP core, TLS, and static serving

- Async HTTP/1.1 + HTTP/2 runtime, TLS, vhosts, route selection, static handler.
- Basic CLI, TOML validation, logging, bounded resource use, basic security tests.

**Done when:** A static site can serve correctly on a staging listener with TLS and under concurrent/slow-client tests.

### Milestone 2 — Reverse proxy and first real deployment

- Next.js-compatible HTTP proxying, streaming, WebSocket upgrades, timeouts, and safe forwarding headers.
- First-class TCP/Unix-socket HTTP transport parity, with shared proxy semantics, bounded pools and CoreX integration tests.
- Controlled production migration of a static site and then one Next.js app.

**Done when:** The selected Next.js app passes functional and streaming tests with documented rollback; TCP/Unix transport parity and CoreX socket/restart tests pass, and the three-way CoreX comparison is recorded before production qualification.

### Milestone 3 — PHP-FPM and importer

- FastCGI handler and PHP-site integration tests.
- Apache/nginx discovery, normalized model, dry-run converter, reports and verification tooling.
- Migrate the simple PHP site only when its actual rules are supported.

**Done when:** Existing source configs can be inspected without modification, unsupported rules are visible, and the PHP site can be migrated with tested behavior.

### Milestone 4 — Nextcloud staging and progressive cutover

- Keep Nextcloud proxied to Apache initially.
- Implement only the missing capabilities proven necessary for native hosting.
- Validate WebDAV, discovery, uploads, protected paths, PHP, and app compatibility.

**Done when:** A version-matched Nextcloud compatibility suite passes and rollback remains available. Native Nextcloud migration is **not** required to consider Zubio useful in production.

## 10. Explicit non-goals for the first release

- Complete Apache or nginx directive/module compatibility.
- A runtime `.htaccess` interpreter or Apache module ABI.
- Reimplementing PHP, TLS cryptography, an async runtime, or an HTTP parser.
- A graphical administration panel, database, or orchestration framework.
- HTTP/3/QUIC, distributed clustering, edge caching/CDN, or elaborate traffic-balancing algorithms.
- Automatic edits to live production configurations or automatic port cutover.
- An extensible public plugin ecosystem before a real use case requires one.

## 11. Early decisions to make after inspecting `fidelity`

1. **Actual dependency inventory:** Which Apache modules, `.htaccess` rules, auth mechanisms, rewrites, and upstream protocols are in use?
2. **Certificate lifecycle:** Reuse existing certificate renewal or add native ACME later?
3. **PHP runtime:** Is PHP-FPM already running, or is PHP currently embedded in Apache?
4. **Nextcloud version and deployment model:** Webroot or subdirectory? Which WebDAV clients and upload sizes need testing?
5. **Reload model:** Full graceful process restart first, or atomic in-process config reload once warranted?
6. **Import depth:** Which Apache/nginx directives are common enough in the real inventory to implement first?
7. **Resource budget:** What are `fidelity`'s available CPU, memory, connection volumes and observed peaks?

These are audit questions, **not blockers to prototyping the core server**.

## 12. Definition of initial success

Zubio succeeds at its initial purpose when:

- It is running securely on `fidelity` and serving real static and Next.js sites with correct TLS, routing, and performance under expected load.
- It provides full HTTP proxy functionality over both TCP and Unix sockets, with CoreX validated over its actual socket and transport comparisons recorded.
- It can also serve the custom PHP site through PHP-FPM once tested.
- It can inspect current Apache/nginx configurations, generate supported Zubio equivalents, and clearly identify what needs human review.
- It allows Nextcloud to remain fully functional behind an Apache fallback until direct migration is genuinely safe.
- It is easier for its owner to understand, operate, and change than the subset of Apache it replaces.

**Zubio should be small because its scope is deliberate—not because important protocol, operational, or security behavior has been omitted.**

---

## Reference documentation

The following sources inform the proposed technical approach. Review their versions when implementation begins:

- Tokio runtime: https://tokio.rs/tokio/tutorial
- Hyper HTTP library: https://docs.rs/hyper/latest/hyper/
- Rustls TLS: https://docs.rs/rustls/latest/rustls/
- Next.js self-hosting: https://nextjs.org/docs/app/guides/self-hosting
- Nextcloud nginx/PHP-FPM configuration: https://docs.nextcloud.com/server/stable/admin_manual/installation/nginx.html
- Nextcloud reverse proxy configuration: https://docs.nextcloud.com/server/stable/admin_manual/configuration_server/reverse_proxy_configuration.html
- nginx command-line configuration dump (`-T`): https://nginx.org/en/docs/switches.html
- HTTP/1.1 request framing and request smuggling: https://www.rfc-editor.org/rfc/rfc9112.html
