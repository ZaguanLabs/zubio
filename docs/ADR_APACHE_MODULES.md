# Source-bound Apache module observations

Status: bounded positive-symbol, explicitly observed filename-alias and explicit
absence IfModule resolution and explicitly observed IfDirective availability
implemented. Module/default behavior, unobserved identities, other condition
kinds and actual site migration remain unqualified.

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

Accept schema 1 for symbols, schema 2 with explicit alias facts, schema 3 with
explicit absence observations, or schema 4 with ordered directive observations.
Require exact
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

Missing observations, unobserved absence, static/command-line presence without an
earlier source declaration, unobserved filename aliases, legacy
section suffixes and other unqualified condition kinds remain blocking. Unlisted does not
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

## Explicit observed absence (schema 3)

Schema 4 adds independently observed directive availability at exact module-load
checkpoints; see [ADR_APACHE_DIRECTIVES.md](ADR_APACHE_DIRECTIVES.md). It preserves
these existing module/alias/absence rules while allowing empty alias/absence
arrays when directive observations are supplied.

Schema 3 retains the schema-1 fields, requires `module_aliases` (which may be
empty), and requires 1..256 `absent_modules` entries within the same 64 KiB
evidence budget. Each entry contains exactly `source_name`, `server_sha256`,
`observation_sha256` and `module_inventory_sha256`. The source name is a bounded
case-sensitive ASCII `_module` identifier or `.c` basename; no path or negation
is accepted. All entries must bind the same server and module inventory, with
valid lowercase SHA-256 values. Duplicate names, known positive symbols/aliases,
unknown keys, null arrays and cross-version fields are rejected.

These are explicit trusted observations, not inference from a name missing in
`loaded_modules`. A proved absent identity makes its positive condition false
and its negation true. An earlier eligible literal LoadModule for that symbol
contradicts the absence and leaves the condition unresolved. Unknown outer
conditions and all active policy gates remain. Reports record the absence count
and one-based evidence index, with no fabricated `loaded_by` occurrence. Exact
evidence bytes and these links enter the final fingerprint. Legacy schema-1/2
positive conditions retain their fingerprint encoding and load-order rule.

`scripts/probe_apache_module_absence.py --spec FILE --output NEW_DIRECTORY`
provides a bounded observation workflow. Its strict schema-1 spec contains
`source_sha256`, an absolute `httpd`, the complete independently observed positive
`loaded_modules` list, an ordered `modules` array of explicit `{symbol,module}`
DSO inputs, and the `source_names` to prove absent. It runs unprivileged with a
generated private configuration containing no Listen, Include, TLS certificate
or application data. Both IfModule polarities produce mutually exclusive Define
markers. A second syntax-only `-M` observation must exactly match the independent
complete module list, including builtins. Every requested identity must prove
absent. No boolean override or arbitrary conditional expression is supported.

The tool checks executable/DSO hashes before and after, records the component
inventory digest and transcripts, and exports `absence_facts` for schema 3.
Use a freshly reviewed full-invocation observation from the same source/server;
an isolated subset of modules cannot establish source-wide absence. Keep alias
identity probes separate: unlisted filenames are never inferred from symbols.
Like the other facts, hashes are audit references rather than attestation.

Specs are bounded to 64 KiB, names/modules to 256 each, component files to 32 MiB
each and 256 MiB total, with at most two 10-second/64-KiB native invocations.
The existing owned-process-group deadline/output cleanup is reused. Outputs are
create-new below a private owned directory, runtime storage is removed on errors,
and no daemon serving listener is started. The importer never runs this tool or
loads a DSO. Preserve private failed evidence and rerun with a new output path.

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
