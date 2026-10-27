# MVP completion audit

Date: 27 October 2026. **The audit identified two functional gaps. Access-log
control (B1) is now implemented; per-site upload caps (B2) remain before
feature-complete UAT. Production qualification is separate and incomplete.**

## Basis and evidence

Audit against the original [functional specification](ZUBIO_PROJECT_SPEC.md),
especially sections 3–5 and its explicit non-goals. The earliest committed
specification (`c6aa193250b1ac9b422587e2c5491ef8ea9bd099`) already requires
configurable access logs and appropriate per-site limits. Later importer
research does not add MVP prerequisites.

The verified baseline is checkpoint 42,
`fd0bd8420d7c466e8234db2955f09fbd47a62584`. Its optimized executable SHA-256 is
`3033eb0eaff17d86f6e40c4b8a526a69d5aac301c37551c0999512175a0f4348`.
Inspect the implementation, actual assertions and retained validation logs:
**203 Rust tests, eleven enabled external-runtime fixtures, zero ignored,
41 Python tests**, unsafe-code negative controls, Clippy, release build and
dependency checks passed. These are baseline results, not results for the
current working tree. The in-progress, uncommitted proxy MIME/charset prototype
is frozen, not fully validated and excluded from this assessment and UAT scope.
No implementation code or tests were changed during this audit.

Read-only schema probes against that exact executable accept the ordinary proxy
configuration and reject native logging controls and site body-limit overrides
with `E_TOML`. The private audit receipt also checks baseline source hashes and
the validation record. Evidence is retained under ignored
`private/mvp-completion-audit/`; no production query or change was needed.

## Implemented functional requirements

| Original requirement | Implementation and evidence | Remaining classification |
|---|---|---|
| HTTP, virtual hosts, routing (§3.1) | HTTP/1.1, TLS HTTP/2, IPv4/IPv6, explicit unknown-host/SNI behavior, exact/prefix precedence, methods, redirects, keep-alive, admission, reload and drain. [Runtime tests](../tests/runtime.rs) exercise framing, authority, listeners, reload, slow clients and resource failures. | Deployment/load qualification: category 2. |
| Static files (§3.2) | Confined regular-file serving, indexes, configurable MIME/UTF-8/cache policy, streaming, GET/HEAD, validators, single ranges and protected-path/symlink defenses. Tests assert response bytes/metadata, ranges, races and slow-reader budgets. | Real-site acceptance: category 2. Listings and dynamic compression remain deliberately disabled, not missing mandatory features. |
| Reverse proxy and CoreX (§3.3) | One fixed-target proxy over TCP/Unix, isolated bounded pools, persistence, duplex uploads/responses, SSE, H1 WebSockets, cookies, forwarding/header policy, failures, cancellation and no replay. [Proxy tests](../tests/proxy.rs) observe early stream delivery, connection counts and restart behavior. [CoreX evidence](COREX_QUALIFICATION.md) includes live TCP/Unix persistence and model SSE. | Wider application and lifecycle/load acceptance: category 2. |
| PHP-FPM (§3.4) | TCP/Unix FastCGI, approved scripts, explicit PATH_INFO/authorization, CGI metadata, duplex I/O, bounded anonymous spooling, stderr/framing/terminal validation. [FPM tests](../tests/fpm.rs) include real FPM forms, sessions, uploads and failures. | Identify/test the actual custom PHP application: category 2. |
| TLS (§3.5) | Rustls, TLS 1.2/1.3, SNI/ALPN, certificate/key checks, atomic replacement/reload and expiry diagnostics. Runtime/configuration/doctor tests cover these boundaries. | Target certificate access and renewal rehearsal: category 2. Native ACME: category 3. |
| Configuration, CLI, operations (§3.6) | Strict TOML/preflight; check/run/reload/status/doctor/migrate/verify; private control; structured bounded redacted events; non-root [systemd unit](../deploy/systemd/zubio.service) and operating/rollback guides. Access-log control now closes B1. | Actual service qualification: category 2. |
| Security and limits (§3.7) | Owned unsafe forbidden; reviewed pinned dependencies; strict framing; bounded global/per-peer/per-pool resources; confined files; no request-derived shell execution; protected keys/control; adversarial and bounded arbitrary-input tests. | Site-specific upload caps: **B2**. Further security/fuzz/stress review and final artifact checks: category 2. |
| Discovery/conversion (§§4.1–4.3) | Both syntaxes, bounded includes/contexts, source locations, deterministic documented subset, private create-new output and explicit findings. [Migration tests](../tests/migration.rs) and independent real Apache/nginx fixtures verify supported behavior and rejection of unknown security semantics. | Broader syntax/module/compatibility coverage: category 3. No complete fidelity conversion requirement. |
| Verification and Apache fallback (§4.4, §5) | Manifest comparisons, explicit disposable mutations, TLS/Host controls, no implicit retry or error fallthrough, explicit whole-site Apache fallback. [Verifier tests](../tests/verify.rs) reject matching-but-wrong results. Controlled Nextcloud evidence covers 268 H1/H2 cases. | Deployed Nextcloud trust, real clients/uploads and rollback: category 2. Native Nextcloud: category 3. |
| Performance and real deployment (§§8–9, §12) | Bounded async runtime, counters and controlled three-way CoreX comparisons exist. Native configuration does not depend on automatic source conversion. | Expected-load budgets, final measurements, operational rehearsals and progressive cutover: category 2. |

“Implemented” means the capability has source and behavioral evidence, not that
every deployment, application or adversarial condition has been qualified.

## 1. MVP blockers

**B1 — Configurable access logging: implemented.** The original §3.6 requires it.
At audit time native configuration had no logging policy and request events were
always emitted. B1 adds strict `[logging] access = true|false`, defaulting to
true, without changing JSON stderr, the bounded queue or diagnostic logging.

Minimum closure: explicit validated access-log enable/disable control, with
documented defaults and reload behavior. Keep the bounded JSON/journal path and
diagnostic logging. Verify the toggle, redaction and unchanged request behavior.
No custom log language, extra sinks or observability framework is required.

Closure evidence: configuration typing/default tests and an owned runtime test
verify enable/disable/re-enable, diagnostic events while disabled, unaffected
counters, redaction and rejection of invalid CLI/direct control reloads without
changing the working policy. Admitted requests retain their generation's policy;
pre-admission rejections use the current policy. See
[CONFIGURATION.md](CONFIGURATION.md) and the progress ledger for validation.

**B2 — Independent per-site upload caps are missing.** The original §7 calls for
appropriate per-site limits, explicitly distinguishing Nextcloud uploads from an
unsuitable shared body limit. `Site` has no body-limit setting. Admission, H1/H2
body counting and FPM spool admission use global `state.limits.body_bytes`.
Raising that value for one application raises it for every site.

Minimum closure: an optional site request-body cap inheriting the global default
and bounded by the global ceiling. Enforce it for declared and streamed lengths,
before 100-continue where possible, including proxy and FPM/spool paths. Test two
sites with different caps on both frontend protocols and applicable transports;
rejections must retain cleanup, framing and no-replay guarantees. A general
per-site override for every runtime limit is not required.

No other missing mandatory capability or reproducible Zubio defect is established
by this audit. That is not a guarantee that UAT will find none. A newly reproduced
failure of an original required feature becomes a blocker with its failing case.
The observed Next.js invalid-range 500 originates upstream and is preserved by
both frontends; it is not evidence of a missing Zubio range implementation.

## 2. Acceptance and release qualification

- Produce a clean, pinned UAT candidate after B1/B2, keeping the frozen MIME
  prototype outside it. Run the existing required checks and new focused tests;
  retain exact source/binary/configuration identities and limitations.
- Prepare reviewed native UAT profiles for static serving, Next.js/CoreX,
  PHP-FPM and whole-site Nextcloud fallback. Use controlled/disposable data for
  mutations. Handwritten native configuration is valid; it does not declare an
  unsupported source rule translated or authorize dropping security policy.
- Finish actual application tests: Next.js navigation/hydration/incremental
  delivery and applicable forms/auth/APIs; custom PHP entry points/uploads;
  CoreX socket permissions/restart/streaming; deployed Nextcloud trust, DAV,
  uploads, discovery and sync clients. Existing fixtures are evidence, not a
  substitute for these tests.
- Agree workload/resource budgets, then measure mixed traffic, slow clients,
  HTTP/2 pressure, memory/FD/spool ceilings and recovery on the final candidate.
  Controlled CoreX benchmark results do not establish production capacity.
- Complete security review and broader fuzz/stress runs, fresh advisory/license/
  source checks, real CI execution and reproducibility for the final revision.
  Reproducibility evidence for an older revision does not qualify the final one.
- Rehearse the restricted service, certificate renewal/reload, backend failures,
  restart, observability and rollback; obtain approval for concrete production
  changes, then cut over progressively with agreed observation windows.

These remain necessary for acceptance/production claims. They do not justify
adding speculative server features or expanding the importer.

## 3. Post-MVP improvements

- Full fidelity Apache conversion, more module/default/inheritance semantics,
  reverse URL/cookie rewriting, proxy MIME/charset emulation, broader aliases,
  wildcard routing, nested/regex rules and other conversion generalizations.
  The frozen MIME prototype belongs here unless an original-feature UAT defect
  demonstrates a narrowly necessary change.
- Native Nextcloud hosting, runtime `.htaccess`, native ACME, compression,
  multipart ranges, HTTP/3, load balancing/caching, additional transports and
  administration/plugin frameworks remain outside the agreed initial scope.

Unsupported rules remain **unsupported/blocking** in reports. Keep all existing
security invariants and tests. The current 218 selected Next.js findings are
compatibility outcomes, not 218 tasks that must be implemented to finish the
MVP. For a real site, explicitly review native policy or keep the complete site
on Apache fallback; never delete captured rules or mark an unresolved import
compatible to obtain a green result.

## Minimum delivery path

Freeze compatibility expansion → close B1 and B2 → validate/package a clean
candidate → deliver the four workload UAT profiles and acceptance checklist.
That is the minimum route to a **feature-complete MVP for user acceptance
testing**. Passing the category-2 workload/release gates is a later, separate
claim. The full project goal remains open.
