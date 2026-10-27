# Source-bound Apache module observations

Status: bounded positive-symbol IfModule resolution implemented. Module/default
behavior, source-file aliases, absence proofs, other condition kinds and actual
site migration remain unqualified.

The real capture has no `${...}` interpolation or Define declarations. Its
variable findings describe runtime rewrite/log/header expressions. Literal
substitution would not resolve them. It does have TypesConfig behind
`IfModule mime_module`, after a literal LoadModule declaration. Resolve that
case using explicit observations without executing a server/DSO/directive in
Zubio's inspector.

## Trust and binding

`migrate apache --apache-modules FILE` reads a **trusted operator input**.
Independently collect/review the corresponding source invocation's module list
and binary identity, preserving that observation privately. The JSON contains
the unresolved source fingerprint, server binary hash, observation hash and
positive module symbols. Hashes are audit references, **not remote attestation**,
signatures, verification of provenance truth or a server/DSO security audit.
Zubio never invokes the referenced server to obtain or validate those facts.

Require schema 1, exact lowercase SHA-256 fields, no unknown keys, at most 64 KiB
and 256 distinct ASCII symbol names of at most 128 bytes ending `_module`.
The source fingerprint must match a fresh unresolved inspection with no syntax/
discovery diagnostics. Unresolved policy findings are not approved by that
requirement. The second pass resolves only qualified contexts; previously read
configuration/MIME identities and hashes must remain present and unchanged.
Both passes retain the existing file/byte/depth/rule/work limits: this explicit
mode performs two bounded inspections rather than one.

The final fingerprint additionally binds exact evidence bytes, condition/load
occurrence links, captured active MIME assets and expanded source files.
Source/evidence changes require a fresh deployment binding. Reports keep only
evidence/server/observation hashes, observed count and condition results; raw
module lists and source values stay out of JSON/Debug.

## Condition rule

Resolve a literal symbol only when a positive observation names it and an
earlier eligible literal **global** LoadModule declared that exact symbol.
Declarations inside unresolved contexts or Directory/VirtualHost scopes do not
qualify. Proven true global wrappers are transparent for later declarations.
Preserve include/occurrence order: final presence alone never proves presence
before a later LoadModule.

For a qualified symbol, its positive condition is true and `!symbol` is false.
A false branch does not expand includes or emit child rules; its enclosing
file's complete hash still binds the bytes and the false condition is recorded.
A true branch preserves original parents/include chains in discovery.
Compilation uses a separate normalized effective view; reports retain source
provenance rather than replacing it with that view.

Missing observations, absent modules, static/command-line presence without an
earlier source declaration, filename aliases such as `mod_mime.c`, legacy
section suffixes and other condition kinds remain blocking. Unlisted does not
mean absent. There is no boolean condition override. Unknown/runtime expressions,
access, names, TLS and module behavior keep their conversion gates. LoadModule
gets no new native-equivalence mapping. Explicit Apache fallback may retain
application policy; it cannot waive critical frontend findings.

## Evidence and source reference

Review the supplied Apache 2.4.69 `server/core.c` module/condition lookup and
`modules/core/mod_so.c` loaded-symbol handling for identity/order distinctions.
Zubio implements the narrower declarative proof independently; no implementation,
comments, examples or tests were copied or translated.

Five new tests cover source/observation binding, stale/invalid/oversized/duplicate/
override rejection, portable hashes, MIME-byte binding, late/local loads,
unresolved outer contexts, no absence/filename inference, inactive includes,
raw provenance, CLI confinement/redaction and effective application-policy
ownership. The real Apache fallback test observes its own disposable module
configuration, then compares guarded behavior and the existing ten file/auth/
client-IP cases through Apache/Zubio. It uses no production application data.

The actual read-only target observation reports **94 modules**. All 137 captured
source hashes/alias targets match before and after that query. Evidence-aware
inspection resolves **11 true symbol conditions**, binds the 67,454-byte MIME
asset and retains 136 files/2,324 rules with no syntax diagnostics. No false
condition is proved in this target capture. The static proposal retains **245**
applicable findings and no runnable configuration. Exact identities and remaining
gates are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).
