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

Remaining before completing M0/M1 in the full plan: actual `fidelity` inventory,
measured baseline/budgets, deployment-user resource permissions, runtime/spool
directory schema/preflight as those components are introduced, and final schema
integration with the runtime. `.htaccess` and effective policy/site normalization
remain explicit migration blockers until implemented and verified. The initial
inspector never claims a site can be deployed natively.

Next implementation checkpoint: M2's bounded Tokio/Hyper HTTP runtime, actual
authority/route enforcement, TLS/ALPN integration and race-resistant static
serving. TCP/Unix HTTP proxy parity/CoreX validation remain M3; FPM M4; conversion/
verification M5; production qualification/cutover M6. No `run` command, actual
HTTP handler, deployment, certificate renewal or performance claim is present.

Commit/push each successful implementation checkpoint after its required local
checks. Keep live-environment and production acceptance gates pending until
their evidence exists; do not equate a checkpoint commit with a production-ready
MVP.
