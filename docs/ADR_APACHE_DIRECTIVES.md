# Source-bound Apache directive availability

Status: bounded `IfDirective` branch resolution implemented in the operator
importer. No new runtime code or Apache directive interpreter is involved.

Apache tests directive availability when it processes the condition. A module
list observed after parsing the entire configuration cannot establish the result
of an earlier condition. See the [Apache core documentation](https://httpd.apache.org/docs/2.4/mod/core.html#ifdirective).
Presence also says nothing about equivalent native behavior of the guarded rule.

## Evidence and scope

`--apache-modules` schema 4 retains the existing source/server/observation hashes
and `loaded_modules`, requires `module_aliases` and `absent_modules` arrays (both
may be empty), and requires 1..64 `directive_checks`. Each check has exactly:

- `name`: literal ASCII alphanumeric/underscore identity, 1..128 bytes;
- `present`: a JSON boolean observed by paired Apache branch controls;
- `server_sha256`, `observation_sha256`, `module_inventory_sha256`: lowercase
  SHA-256 references, with server identity matching the enclosing evidence;
- `module_loads`: the complete ordered prefix of eligible source LoadModule
  declarations at the condition. Each record has `symbol`, `load_path` and
  `module_sha256`; paths are literal, bounded to 4096 bytes, without controls
  or source variable expressions. Symbols must belong to `loaded_modules`.

Existing 64 KiB evidence and 256 module limits remain. There are at most 4096
aggregate prefix entries, no duplicate symbols within a prefix, no duplicate
name/prefix observations, and no conflicting symbol/path/hash identities across
checks or existing aliases. Unknown keys, null arrays, hash errors and version
confusion fail. Schema 1..3 observations cannot resolve IfDirective.

The inspector does not execute Apache or verify the truth of operator evidence.
These hashes are audit bindings, not attestation. Preserve independently reviewed
binary/module identities and exact observation transcripts privately. Static
providers are bound by the server hash and the probe's complete inventory check.

Only a single literal operand with optional leading `!` qualifies. Match the
observed name exactly, conservatively retaining other spellings for review.
Require the same ordered `(symbol, load_path)` prefix as preceding eligible
global loads, including those under proven true wrappers. Unresolved conditional,
variable, scoped, malformed or duplicate loads, LoadFile, macro Use, and skipped
conditional/variable includes make the prefix uncertain; later checks remain
blocking. False observed branches prune their contents before load discovery.
Unknown outer conditions and legacy section suffixes remain unresolved.

True wrappers become transparent only in the compiler's effective view; original
parents and include chains remain in discovery. False wrappers omit child rules
and never open their includes. Active child directives retain their own native
conversion/security gates. Reports expose counts and one-based observation
indexes, not names, paths or values. Exact evidence bytes and witness links enter
the source fingerprint. Rebind access inventory, alias observations and deployment
profiles in their documented order after obtaining a fresh inspection; never
reuse a stale final fingerprint.

## Non-serving observation tool

`python3 scripts/probe_apache_directives.py --spec SPEC --output NEW_DIRECTORY`
requires a private owned output parent and unprivileged execution. Its strict
schema-1 spec contains `source_sha256`, absolute `httpd`, complete expected
`loaded_modules` at the checkpoint, ordered `modules` records with `symbol`,
physical absolute `module` and literal source `load_path`, plus 1..64 unique
`directives` (ASCII identifiers beginning with a letter).

The generated private config loads only the supplied components in order, then
tests both polarities of every requested name. A known core directive must be
present and a unique nonexistent control must be absent. Syntax-only DUMP_RUN_CFG
and `-M` invocations must succeed; the complete module inventory, including
builtins, must match exactly. Executable/DSO hashes must remain stable. The tool
starts no serving listener, reads no live site config or application files, and
uses the existing bounded process-group cleanup. Each invocation has a 10-second,
64 KiB output bound; components are at most 32 MiB each, 256 MiB total.

The receipt exports `directive_checks` plus inventory and fixture hashes; runtime
scratch is removed. Failed observations preserve private diagnostics and establish
no fact. Run it with explicit network/capability/resource confinement on a live
host. An isolated subset cannot qualify a source checkpoint with additional or
unresolved module loads. No arbitrary condition-result override is accepted.

## Qualification on 5 November 2026

Full checks passed 546 Rust tests (29 external fixtures ignored by default),
51 Python tests, format, strict Clippy, workspace binaries, unsafe-code ownership
and runtime dependency boundaries. No dependency or runtime serving changes were
introduced. Fresh advisory/license/source checks passed without reported
vulnerabilities or warnings.

On the target, three non-serving observations proved the source checkpoint's
91 shared modules plus three builtins, and absence/presence of a control directive
before/after loading its provider. The source's SSLVHostSNIPolicy is available:
its guarded authonly policy remains an active unmapped rule, rather than being
discarded. Nineteen tests passed under the service identity with zero capabilities
and private networking, including fourteen real Apache comparisons and five new
directive regressions. A separate current CLI export used fresh target evidence;
missing evidence, a mismatched prefix and a stale source hash were rejected.

All nine source/deployment replays select 130 sites; the strongest profile still
constructs 66 partial native handler plans and no complete candidate. Access and
alias observations were rebound in order with their content/coverage unchanged.
Application, remaining source-policy and release qualification are still open.
The public Apache service and public executable identities were unchanged.
