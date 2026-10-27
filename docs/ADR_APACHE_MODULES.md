# Source-bound Apache module observations

Status: bounded positive-symbol and explicitly observed filename-alias IfModule
resolution implemented. Module/default behavior, unobserved aliases, absence
proofs, other condition kinds and actual site migration remain unqualified.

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

Accept schema 1 for symbols, or schema 2 with explicit alias facts. Require exact
lowercase SHA-256 fields, no unknown keys, at most 64 KiB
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
module lists and source values stay out of JSON/Debug. Schema 2 additionally
records the alias count and a one-based evidence index on alias-proved conditions.
Exact evidence bytes and those links bind the final fingerprint. Schema 1 omits
the new fields and preserves its earlier source-fingerprint calculation.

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
earlier source declaration, unobserved filename aliases, legacy
section suffixes and other condition kinds remain blocking. Unlisted does not
mean absent. There is no boolean condition override. Unknown/runtime expressions,
access, names, TLS and module behavior keep their conversion gates. LoadModule
gets no new native-equivalence mapping. Explicit Apache fallback may retain
application policy; it cannot waive critical frontend findings.

## Explicit filename aliases (schema 2)

Do not infer `mod_example.c` from an export symbol or DSO basename. A dynamic
module's compiled filename is a separate identity. Schema 2 retains all schema-1
fields and requires a nonempty `module_aliases` array. Each entry has:

| Field | Required evidence |
|---|---|
| `source_name` | Exact case-sensitive `mod_*.c` basename; bounded ASCII letters/digits/underscores |
| `symbol` | A symbol present in `loaded_modules` |
| `load_path` | Exact parsed literal operand of the first eligible source LoadModule for that symbol |
| `module_sha256` | Observed DSO bytes |
| `observation_sha256` | Private isolated identity-probe transcript |
| `server_sha256` | Same binary hash as the enclosing module evidence |

Allow at most 256 entries, subject to the shared 64 KiB input limit. Reject
duplicate source names or symbols, invalid/oversized/variable/control-bearing
load paths, invalid hashes, mismatched server identity and cross-version/null/
empty alias fields. These remain trusted operator facts and audit references,
not verification that a transcript is authentic or that native code is sound.

Resolve only after the earliest eligible global LoadModule for the observed
symbol, with that **exact literal load path**. A different first path, later or
local/unresolved load, unknown outer condition, case mismatch or missing
observation cannot establish the alias condition. A before-load negated alias
remains unknown: a probe's absence control is not source-wide absence evidence.
Proven positive presence can make a subsequent negation false, as for symbols.
Active child security/application policy still needs its own conversion mapping.

## Isolated identity probe

`scripts/probe_apache_module_alias.py --spec FILE --output NEW_DIRECTORY` runs an
explicitly reviewed Apache executable unprivileged with a generated disposable
configuration. It uses **no Listen**, source production configuration, certificate
or application data. Supply only the necessary explicit prerequisite modules
(for example an MPM), then test both the source filename and exported symbol
before and after one target LoadModule. Both must be absent before and present
after; both polarities are checked. Wrong aliases and aliases already present
through prerequisites produce no fact.

The strict schema-1 probe spec contains `source_sha256` (fresh unresolved source),
`httpd` (absolute executable), `source_name`, `symbol`, `load_path` (source operand),
`module` (absolute DSO derived from the source's effective ServerRoot), and
`base_modules` (up to 16 explicit `{symbol, module}` prerequisites). Preserve the
exact spec/receipt privately. The output's `alias_fact` supplies one schema-2
entry; verify source/binary identity before combining it with a corresponding
full-invocation positive module observation.

Specs are bounded at 16 KiB, component files at 32 MiB each and the native process
at 10 seconds/64 KiB combined output. Paths are quoted without shell execution;
control injection is rejected. Check executable/DSO/prerequisite hashes before
and after. Retain a private config/transcript/receipt; remove runtime storage,
reap the owned process group on failure and refuse a surviving group. Output is
create-new beneath a private owned directory. Zubio itself never calls this
tool or loads a DSO. Facts establish the isolated identity only; source-order,
snapshot, policy, resource and release gates remain independent.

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

The checkpoint-33 read-only target observation reported **94 modules**. All 137 captured
source hashes/alias targets match before and after that query. Evidence-aware
inspection resolves **11 true symbol conditions**, binds the 67,454-byte MIME
asset and retains 136 files/2,324 rules with no syntax diagnostics. No false
condition is proved in this target capture. The static proposal retains **245**
applicable findings and no runnable configuration. Exact identities and remaining
gates are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).

Checkpoint 36 adds three Rust identity/schema/order regressions and five Python
probe/control/injection/integrity/cleanup tests. The existing real Apache fallback
test now obtains its own differential alias proof, then compares the same ten
file/auth/client-IP cases under filename guards. The actual installed SSL module
also passes the isolated proof; no serving listener or production request is
introduced. Full-invocation module observation additionally checks the config,
MIME, binary and probed module/prerequisite bytes before/after. Current replay
results and exact evidence identities are in [SITE_CANDIDATES.md](SITE_CANDIDATES.md).
