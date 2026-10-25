# Initial dependency review

**Scope:** configuration/discovery foundations, reviewed 25 October 2026.
No production server/runtime is implemented or approved for cutover here.
`Cargo.lock` is the exact dependency and checksum inventory; enabled direct
features are in `Cargo.toml`. Initial development/check target is Linux x86-64;
the architecture and kernel on `fidelity` still require inventory.

| Direct dependency | Selected release | Purpose and trust decision |
|---|---|---|
| clap | 4.6.7 | Established typed CLI; derive/std/help/usage/error-context only; no env-derived options or external command dispatch |
| serde | 1.0.229 | Typed schema and report serialization; derive proc macro and its parser/compiler dependencies execute at build time |
| toml | 1.1.8+spec-1.1.0 | Mature parser with source spans and bounded default nesting; std/parse/serde, no unbounded parser feature or document display |
| serde_json | 1.0.154 | Versioned redacted reports; bounded report data, no unbounded-depth option; includes upstream float-formatting/build dependencies |
| http | 1.5.0 | Authority/URI types, avoiding a custom HTTP authority parser; introduces bytes as an explicit unsafe-internals trust boundary |
| glob | 0.3.4 | Pattern matching only; Zubio controls bounded directory enumeration and forbids recursive globs |
| sha2 | 0.11.1 | Fingerprint source snapshots; default optional features disabled; not a replacement TLS/cryptographic design |
| rustls | 0.23.46 | Stable 0.23 TLS API for certificate/key/name preflight; explicit std/ring/tls12, no default provider selection; 0.24 prerelease deliberately not selected |
| rustix | 1.1.5 | Safe OS file APIs: nonblocking regular-file reads and directory-descriptor-relative discovery opens; std/fs only |

The Rustls cryptographic provider is **ring 0.17.14**, including its native
crypto/compiler inputs. This is deliberate reuse of an established supported
provider with a straightforward Linux build. It is not a FIPS or post-quantum
claim, and not a claim of formal audit coverage for the complete graph. Keep
Rustls's supported algorithms/default security policy when HTTPS is implemented.
Revisit the provider if deployment requirements justify it; do not implement
cryptography inside Zubio.

Significant transitive boundaries include ring/getrandom/libc, rustls-webpki,
rustls-pki-types, rustix/linux-raw-sys, http/bytes, and proc-macro2/quote/syn used
by clap_derive/serde_derive. Upstream source packages include build scripts for
platform detection and ring's bundled native build. Cargo metadata inventories
these targets; they are not Zubio-owned unsafe exceptions. Fetching/metadata and
source/license review precede builds; builds do not need network access after
`cargo fetch --locked`. Offline mode alone is not an OS sandbox for a build
script; release builds should additionally restrict network/permissions.

Evidence used: exact registry metadata/licenses/features, the pinned dependency
graph, targeted source/API inspection, functional/adversarial tests and automated
advisory/source/license checks. This is a scoped maintenance/provenance review,
not an independent line-by-line audit of all upstream unsafe/native code. No
formal external audit of this complete selected graph has been established.

On the initial lockfile, cargo-audit 0.22.2 reported **zero known vulnerabilities
and no informational warnings**, using RustSec commit
`21d909e4c8bd4e14c7aea58bf980c881a0053ab1` (database updated 24 October 2026).
cargo-deny 0.20.2 passed advisories, bans, licenses and sources with no ignores.
These are dated observations, not permanent assurances. CI repeats the checks
on changes and weekly; review the actual deployed lockfile before each release.

`deny.toml` allows the licenses present in the selected graph, denies unknown
registries/git sources, wildcard requirements and yanked versions, and reports
duplicate versions. `Cargo.lock` includes conditional targets; cargo-audit scans
the lockfile while cargo-deny is scoped to the current Linux development target.
Update that target policy when the production architecture is confirmed.

Tokio, Hyper/hyper-util, tokio-rustls, tracing and a confined static-file API are
still planned M2/M3 integrations, not unused dependencies added to this crate.
Review exact versions/features, maintenance/security information and native/
build implications when introduced. Every dependency update requires a graph
diff, fresh advisory checks and the affected tests. Material new APIs, ownership
changes or maintenance concerns reopen the decision; ordinary updates do not
require proving every upstream unsafe block correct.

Primary documentation:

- [Serde attributes](https://serde.rs/attributes.html)
- [TOML API](https://docs.rs/toml/1.1.8+spec-1.1.0/toml/)
- [Rustls 0.23 providers](https://docs.rs/rustls/0.23.46/rustls/)
- [rustix filesystem APIs](https://docs.rs/rustix/1.1.5/rustix/fs/)
- [RustSec](https://rustsec.org/)
- [cargo-deny](https://embarkstudios.github.io/cargo-deny/)
