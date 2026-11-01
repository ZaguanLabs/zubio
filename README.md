# Zubio

A focused Rust web server for the workloads on `fidelity`, with conservative
Apache/nginx migration. Unix sockets and TCP are first-class HTTP upstreams.

Implemented checkpoints provide strict native configuration, bounded read-only
Apache/nginx inspection, HTTP/1.1 + TLS HTTP/2 static serving, and fixed HTTP
proxying over TCP/Unix sockets with bounded pooling, streaming and HTTP/1.1
WebSockets, plus fixed-script PHP-FPM with bounded uploads over both transports.
Private status/reload, local `doctor` diagnostics and bounded behavioral comparison
are available, with explicit disposable mode for deterministic uploads/WebDAV.
Initial conversion supports static files, literal redirects, approved PHP entries
and fixed-root HTTP proxies from Apache and nginx,
including the literal IP/response-header subsets, plus explicit whole-site Apache
fallback. Access logging and per-site upload caps are implemented. The
[MVP completion audit](docs/MVP_COMPLETION_AUDIT.md) now establishes a feature-
complete candidate for [user acceptance testing](docs/MVP_UAT.md). Use the
[current private candidate and validation record](docs/MVP_UAT_SPLIT_COOKIES.md);
older packages containing B3/B4 retain historical status. **MVP implementation is
complete; functional user acceptance is next.** All five private test profiles
have deployment evidence; public cutover remains pending. The order is functional
acceptance, controlled test deployment with rollback, then performance measurement
and tuning. Broader conversion is post-MVP.

**Current private acceptance candidate:** the [B4 cookie fix](docs/MVP_UAT_SPLIT_COOKIES.md)
passes source validation and actual Nextcloud login/file workflows in Brave.
The earlier `72d2562` executable/package contains B4 and retains historical
status; its reproducibility result does not qualify the new private build.

Zubio now builds four executables with separate package dependencies:
`zubio` serves traffic, `zubioctl` administers it, `zubio-migrate` imports source
configuration, and `zubio-verify` compares behavior. See
[the binary layout and command mapping](docs/BINARY_LAYOUT.md). Native validation
and all serving modules remain together in the runtime.

The non-root systemd service and deployment/rollback procedures are in
[OPERATIONS.md](docs/OPERATIONS.md) and [ROLLBACK.md](docs/ROLLBACK.md).

```console
cargo build --workspace --bins --locked
cargo run -p zubioctl --locked -- check --config config/zubio.example.toml --schema-only
cargo run -p zubio-migrate --locked -- nginx --source /snapshot/nginx/nginx.conf --inspect --json
```

The example uses placeholder `.test` names and endpoints. Current inspection
reports intentionally exit 1 and declare deployment blocked: configuration
conversion and effective security analysis remain incomplete. The verifier checks
only an explicit deterministic corpus, not complete equivalence.

- [Implementation progress](docs/PROGRESS.md)
- [Specification](docs/ZUBIO_PROJECT_SPEC.md)
- [MVP implementation plan](docs/MVP_IMPLEMENTATION_PLAN.md)
- [Configuration and CLI](docs/CONFIGURATION.md)
- [Safety policy](docs/SAFETY_POLICY.md) and [dependency review](docs/DEPENDENCY_REVIEW.md)
- [Offline release reproducibility](docs/REPRODUCIBLE_BUILD.md)
- [Inventory](docs/INVENTORY.md) and [baseline evidence](docs/BASELINE.md)
- [Migration workflow and current limits](docs/MIGRATION.md)
- [Initial native conversion and deployment contract](docs/CONVERSION.md)
- [Nextcloud fallback evidence and qualification](docs/NEXTCLOUD_FALLBACK.md)
- [CoreX identity, live transport checks and isolated fixture](docs/COREX_QUALIFICATION.md)
- [Behavioral verification and manifest](docs/VERIFICATION.md)

Use Rust 1.95.0 (2024 edition). Zubio-owned code forbids unsafe Rust; reviewed
dependencies may contain unsafe/native internals behind safe APIs. Before a
milestone push run formatting, safety enforcement, Clippy, tests, release build,
cargo-audit and cargo-deny as documented in the safety policy.
