# Implementation progress

## Checkpoint 1 — configuration and read-only discovery foundations

Implemented locally:

- Rust 1.95/edition 2024 project, lockfile, workspace/owned-root unsafe prohibition,
  negative-control check, strict Clippy and release overflow checks.
- Native TOML schema, located/redacted diagnostics, typed TCP/Unix endpoints,
  authority/protocol/host/route/listener validation and finite resource budgets.
- Local file/socket/TLS key/certificate/name preflight without listener binding,
  upstream dialing or service modification.
- Independent Apache/nginx lexical/section parsing, bounded ordered includes,
  source hashes/provenance, rooted reads, intent/disposition reports, unresolved
  rule visibility and explicit deployment blocking.
- CLI `check` and `migrate ... --inspect`, redacted JSON, explicit private
  create-new report output and documented exit codes.
- Local safety/advisory/license/source checks and a pinned Gitea Actions workflow.
  Remote CI results must be checked after pushing; they are not assumed here.

This is the first implementable M1 foundation checkpoint. It does **not** mark
all M0/M1 environment and future integration gates complete. No existing server
source, sample or test implementation was copied or mechanically translated.

M0 remains open: read-only host/configuration inventory is now captured (see
[INVENTORY.md](INVENTORY.md)), but effective per-site policy, permissions, CoreX
behavior, measured baseline and production budgets are still pending. Runtime
directory schema/preflight is implemented; spool/FPM integration is pending.
`.htaccess` and effective policy/site normalization remain migration blockers.
The inspector never claims an unverified site can deploy natively.

## Checkpoint 2 — initial HTTP/TLS static runtime

Implemented locally:

- `run` with standard Tokio/LocalSet, finite connection/request/peer/handshake/
  buffer/blocking-work admission, explicit resource ranges and bounded I/O.
- Maintained Actix HTTP/1 codec and h2 integration, TLS 1.2/1.3/ALPN/SNI, strict
  authority ownership, shared path normalization/protected-path/route policies.
- Confined static GET/HEAD/index/MIME/cache serving, weak ETags, conditional
  precedence, single ranges and fixed-buffer file streaming. No PHP source,
  directory listing, symlink escape or fallthrough handler.
- Private UID-owned runtime directory/control socket, status/counters, bounded
  lossy JSON logs, candidate preparation/atomic reload, failed-candidate retention,
  persistent-connection retirement, finite retained generations and signal drain.
- Certificate chain date validity now checked before activation/reload. Listener,
  runtime and limit changes require restart; proxy/FPM activation is blocked.
- Redacted fidelity evidence index; discovered file count raises the inspector's
  finite read budget to 512 without relaxing its aggregate byte limit.

Verification: 42 tests pass, including seven wire/process integration tests for
CL+TE in both orders, duplicate framing/Host, malformed chunks, valid pipelining,
100-continue on HTTP1/2, declared/chunked size limits, slow headers, admission
exhaustion, private controls, static validators/ranges, path/symlink guards, TLS
alias/cross-site checks, reload failure preservation and graceful shutdown.
Formatting, strict Clippy, compiler unsafe negative control, offline release
build and advisory/license/source checks pass. The 163-dependency lockfile has
no known advisory findings or informational warnings at RustSec revision
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1`; reviewed duplicate-version warnings
remain in cargo-deny (see [DEPENDENCY_REVIEW.md](DEPENDENCY_REVIEW.md)).

This checkpoint **does not complete M2 or qualify production**. Remaining M2
evidence includes HTTP2 continuation/control-frame stress, slow writers, file
mutation/cancellation/RSS behavior, explicit IPv6 bind policy, complete rejected
request telemetry, certificate-expiry diagnostics/renewal rehearsal, access-rule
integration and adversarial/fuzz breadth. Remote CI/runner results are unverified.
TCP/Unix proxy parity, CoreX persistence/benchmarks and Nextcloud fallback remain
M3; FPM M4; safe conversion/verification M5; release/cutover qualification M6.
No existing server source, sample or test implementation was copied.

## Checkpoint 3 — peer guards and adversarial static-runtime checks

- Site/route CIDR guards compose using the observed peer, with explicit empty
  allow denying all and deny taking precedence. Forged forwarding fields do not
  change the peer. Invalid/noncanonical/mapped-family networks fail compilation.
- IPv6 listener sockets explicitly use IPV6_V6ONLY; wildcard IPv6 and separate
  IPv4 binds on the same port are verified.
- Private status exposes reserved buffers, active blocking tasks/handshakes and
  earliest TLS chain expiry/30-day warning; expiry clears readiness. Rejected
  HTTP heads emit bounded, redacted request-ID/status/protocol events.
- Root descriptor preparation now opens every absolute directory component with
  no-follow protection, closing the canonicalize/open ancestor-symlink race.
- Static UTF-8 charset tagging is now opt-in; legacy bytes are sent unchanged.
  MIME/header/index limits are explicit, and uppercase override keys are rejected.
- Tests add FIFO/missing-index protection, 100 racing symlink replacements,
  unfinished HTTP2 continuations without handler dispatch, bad-certificate reload
  preservation, and repeated slow-reader scenarios.
- Active fidelity configuration capture now follows all 135 include-dump paths
  with a logical/resolved manifest; a directory walk alone missed aliases.

48 tests pass. One isolated slow-reader measurement with eight clients requesting
512 MiB sparse files, a 4 MiB reservation budget and a two-second progress
timeout observed RSS rise from 13725696 to 15650816 bytes, with connections and
reservations released and no descriptor growth after repeated cycles. The
scenario-specific test ceiling is baseline RSS +64 MiB; it detects whole-file
buffering, **not** a production memory budget or comparative benchmark.

M2 remains open pending an inventoried static site's staging suite, broader
HTTP2 reset/control floods, active-stream reload/cancellation and certificate
renewal rehearsals, fuzz coverage and production resource evidence. M0/site
normalization, CoreX validation and later mandatory milestones remain open.
No production service changes or workload/capacity claims have been made.

Commit/push each successful implementation checkpoint after its required local
checks. Keep live-environment and production acceptance gates pending until
their evidence exists; do not equate a checkpoint commit with a production-ready
MVP.
