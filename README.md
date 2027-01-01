# Zubio

A focused, security-first web server written in safe Rust (`#![forbid(unsafe_code)]`), with strict native `.conf` configuration, bounded resource budgets, and conservative Apache/nginx migration tooling.

Zubio serves static files, reverse proxies (Unix sockets, TCP, and verified HTTPS hosts), and PHP-FPM applications natively — with **no Apache or nginx runtime dependency**.

## Why "Zubio"?

In Basque (*Euskara*), ***zubi*** means **"bridge"** — traced by linguists to Proto-Basque *\*zur* ("wood") + *\*bide* ("path"), literally a sturdy crossing built to carry travelers safely from one side to the other. Tack on **I/O**, and you get **Zubio**: a bridge for input and output.

It turns out to be a fitting name for a web server:

- **Bridges connect two worlds**: Zubio spans the gap between the noisy, untrusted internet and your static files, Unix sockets, TCP/HTTPS upstreams, and PHP-FPM pools.
- **Bridges have load limits**: Rather than buckling under a spike, Zubio enforces strict bounds on connections, concurrency, buffers, and spooling — and fails closed when something looks off.
- **Standalone by nature**: Basque is Europe's only surviving language isolate, getting along just fine with no living relatives. Zubio takes the same hint — no Apache or nginx runtime required.

## Features

- **HTTP/1.1 & TLS HTTP/2**: Strict SNI enforcement, per-site ALPN, TLS 1.2/1.3 via `rustls`, stateful session resumption, HTTP/2 glitch protection and adaptive `MAX_CONCURRENT_STREAMS`, and bounded `103 Early Hints` forwarding.
- **Confined Static Serving**: `O_NOFOLLOW` / `openat2` path confinement, exact single-file mounts, shared `mime_table`, custom error documents, optional Markdown-to-HTML rendering, [HTML-to-Markdown conversion](docs/AGENT_SERVING.md#on-demand-html-conversion), and generated agent policy.
- **Reverse Proxying & Load Balancing**: First-class Unix socket, TCP, and verified HTTPS DNS upstreams (with SSRF/DNS-rebinding protection), dynamic/decaying connection pools, streaming/SSE, HTTP/1.1 WebSockets, weighted round-robin and `least_connections` health-checked balancers (with slowstart, backup members, drain statuses, shared group waiting, and optional state persistence across reloads), and optional WireGuard tunnel enforcement.
- **Native PHP-FPM (FastCGI)**: Unix socket and TCP transports, opt-in sequential `FCGI_KEEP_CONN` reuse, explicit `approved_scripts` allowlists, linear-time zero-regex segment rewrites, and bounded request/response spooling. *(An optional experimental [`zubio-phpd`](docs/EXPERIMENTAL_PHPD.md) embed companion is available outside default builds.)*
- **Defense in Depth**: Mandatory hidden/backup/script-source protection, bcrypt Basic Auth, trusted `client_ip` chain parsing, pre-body `url_access` guards, per-peer sliding-window rate limiting, opt-in `underscore_headers` and `abort_on_close` policies, optional tarpits, structured JSON logging with termination codes and phase timings, redacted `errors` capture, and a private Unix control socket for zero-downtime transactional reloads.
- **Bounded by Design**: Strict limits on connections, concurrency, headers, bodies, buffered bytes, and anonymous `O_TMPFILE` spooling. Unknown config keys and unsafe paths fail closed.

## Workspace Binaries

Zubio builds four separate executables so the serving runtime carries no migration or verification dependencies:

| Binary | Purpose |
| --- | --- |
| `zubio` | Web server daemon (`zubio run --config PATH`) |
| `zubioctl` | Local `check`, `doctor`, `capacity`, `explain` and `diff`, private `status`, `diagnose`, `errors`, and `balancer` control, transactional `reload` and `reopen-logs` |
| `zubio-migrate` | Offline Apache/nginx inspection (`--inspect`) and conservative config conversion (`--dry-run`) |
| `zubio-verify` | Bounded HTTP/1.1 or explicit TLS HTTP/2 comparisons against a baseline server |

See [BINARY_LAYOUT.md](docs/BINARY_LAYOUT.md) for package boundaries and installation details.

> **Note:** `zubio-phpd` is excluded from default workspace members and gated behind `--features experimental-phpd`. PHP-FPM is the supported production PHP backend.

## Quick Start

Requires **Rust 1.95.0** (2024 edition) on **Linux**.

### Build and validate

```console
cargo build --release --workspace --bins --locked
./target/release/zubioctl check --config config/zubio.example.conf --schema-only
```

### Example configuration

Zubio uses a strict brace-block `.conf` format (`#` comments, no `=` or `;` separators, fail-closed schema validation). See [config/zubio.example.conf](config/zubio.example.conf) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for the full reference.

```conf
schema 1

runtime {
    directory "/run/zubio"
}

listener http 127.0.0.1:8080

upstream app http {
    authority "app.example.test"
    tcp 127.0.0.1:3000
}

upstream corex http {
    authority "corex.example.test"
    unix "/run/corex/corex.sock"
}

site "app.example.test" {
    origin "http://app.example.test"

    route / {
        proxy app
    }
}

site "corex.example.test" {
    origin "http://corex.example.test"

    route / {
        proxy corex
    }
}
```

### Run and operate

```console
# Full preflight (verifies runtime dir, TLS files, static roots, sockets)
zubioctl check --config /etc/zubio/zubio.conf
zubioctl doctor --config /etc/zubio/zubio.conf

# Estimate base reservations for 128 client sockets and 32 proxied requests
zubioctl capacity --config /etc/zubio/zubio.conf --clients 128 --requests 32 --upstreams 32

# Start the server
zubio run --config /etc/zubio/zubio.conf

# Inspect status or perform a transactional reload over the private control socket
zubioctl status --config /etc/zubio/zubio.conf
zubioctl diagnose --config /etc/zubio/zubio.conf
zubioctl reload --config /etc/zubio/zubio.conf
```

For production systemd units, privilege separation, certificate renewal, and rollback procedures, see [OPERATIONS.md](docs/OPERATIONS.md) and [ROLLBACK.md](docs/ROLLBACK.md).

## Migrating from Apache or nginx

`zubio-migrate` reads offline configuration snapshots without binding ports, loading modules, or modifying source files:

```console
# Inspect an Apache or nginx snapshot
zubio-migrate apache --source /snapshot/httpd/conf/httpd.conf \
    --root /snapshot/httpd --server-root /snapshot/httpd --inspect

zubio-migrate nginx --source /snapshot/nginx/nginx.conf \
    --root /snapshot/nginx --inspect --json --report /protected/report.json

# Compile supported sites into a new private staging directory (no activation)
zubio-migrate apache --source /snapshot/httpd/conf/httpd.conf \
    --root /snapshot/httpd --server-root /snapshot/httpd \
    --dry-run --deployment /path/to/deployment.toml --output /path/to/staging
```

Native sites run without Apache or nginx installed (optional `apache_fallback` exists only for staged delegation). Certificate renewal uses an explicit ACME HTTP-01 route served by Zubio or an external provider. See [MIGRATION.md](docs/MIGRATION.md), [CONVERSION.md](docs/CONVERSION.md), and [VERIFICATION.md](docs/VERIFICATION.md).

## AI Agent Skill

A portable agent skill covering Zubio's CLI, configuration schema, operations, recovery, migration, and development workflow lives in [`skills/zubio/`](skills/zubio/SKILL.md).

Install the entire `skills/zubio` directory (keeping `references/` and `assets/` alongside `SKILL.md`):

```console
ln -s "$PWD/skills/zubio" "${CODEX_HOME:-$HOME/.codex}/skills/zubio"
```

## Development & Safety Checks

All Zubio-owned Rust crates forbid `unsafe` code (`#![forbid(unsafe_code)]`) and deny `unwrap()` / `expect()` via workspace Clippy lints (reviewed upstream dependencies may encapsulate unsafe code behind safe APIs).

Run the full verification suite before pushing:

```console
cargo fmt --all -- --check
python3 scripts/check_safety.py
python3 scripts/check_runtime_boundary.py
python3 -m unittest discover -s scripts/tests
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --bins --release --locked --offline
cargo audit
cargo deny check
```

## Documentation

### Configuration & Architecture
- [Configuration & CLI reference](docs/CONFIGURATION.md)
- [Binary layout & package boundaries](docs/BINARY_LAYOUT.md)
- [Daemon CLI grammar](docs/DAEMON_CLI.md)
- [HTTP standards and regression coverage](docs/HTTP_COMPLIANCE.md)
- [HTTP performance and resource measurements](docs/HTTP_PERFORMANCE.md)
- [Reproduce the 132-host mixed-load test](docs/HTTP_PERFORMANCE.md#mixed-load-across-132-hosts)
- [Explain routes and compare configuration changes](docs/CONFIGURATION.md#explain-and-compare-routes)
- [Build and serve precompressed releases](docs/CONFIGURATION.md#precompressed-static-releases)
- [Limit busy sites and reclaim idle backend sockets](docs/CONFIGURATION.md#isolating-busy-sites)
- [Frontend worker architecture](docs/FRONTEND_WORKERS.md)
- [Static Markdown & agent serving](docs/AGENT_SERVING.md)
- [Opt-in tarpits & canary routes](docs/TARPITS.md)
- [Experimental `zubio-phpd` companion](docs/EXPERIMENTAL_PHPD.md)
- [Project specification](docs/ZUBIO_PROJECT_SPEC.md)

### Operations & Security
- [Operations & systemd deployment](docs/OPERATIONS.md)
- [Rollback procedure](docs/ROLLBACK.md)
- [Safety policy](docs/SAFETY_POLICY.md) & [dependency review](docs/DEPENDENCY_REVIEW.md)
- [Daemon security & performance audit](docs/DAEMON_SECURITY_PERFORMANCE_AUDIT.md)
- [Post-audit hardening](docs/DAEMON_HARDENING.md)
- [Reproducible offline builds](docs/REPRODUCIBLE_BUILD.md)

### Migration & Verification
- [Migration workflow](docs/MIGRATION.md)
- [Native conversion contract](docs/CONVERSION.md)
- [Behavioral verification harness](docs/VERIFICATION.md)
- [Implementation history & progress](docs/PROGRESS.md)

## License

Licensed under the [Apache License, Version 2.0](Cargo.toml).
