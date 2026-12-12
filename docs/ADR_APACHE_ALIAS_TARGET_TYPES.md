# Source-bound Apache alias target types

`zubio-migrate apache --apache-alias-targets MANIFEST` attaches supplied target
type observations after module and optional access-file discovery. The importer
opens only the bounded manifest. It never probes original alias paths, runs
Apache, executes a directive or guesses types from extensions.

```json
{
  "schema_version": 1,
  "source_sha256": "<fingerprint before attaching this manifest>",
  "observation_sha256": "<SHA-256 of the protected capture receipt>",
  "targets": [{"rule": 17, "kind": "directory"}]
}
```

Replace placeholders and rule ID with the selected snapshot's observations.
The fingerprint is the inspector result after the same module/access inputs,
before this new input. Entries name original Alias occurrences. Accepted kinds
are `directory`, `file` and `unqualified`. Each declaration must be a literal two-argument Alias
with a normal absolute target. ScriptAlias, AliasMatch, unknown IDs, duplicate
entries, unknown fields/kinds, stale fingerprints and repeated attachment fail.
Types do not resolve conditions or make inactive declarations active.

Explicit `file` or `unqualified` observations prevent directory inference even
for trailing-slash aliases. `unqualified` records a failed lookup, not a file
type. When deriving input from an incomplete receipt, retain failed lookups as
unqualified entries instead of discarding this negative evidence.

Capture only explicitly declared literal destinations with bounded read-only
metadata operations. Preserve the method, declared path, type, time and errors
in a protected receipt; retain descriptor identity metadata when available and
hash the receipt. Do not execute configuration, follow unknown
expressions or read application contents. A final-component type does not qualify
ancestor resolution, contents, authorization or source/target identity. Supplied
hashes bind inputs; they are not independent cryptographic attestation. Refresh
observations when types or source policy change.

The manifest is at most 64 KiB with 1..256 entries. Non-following reads reject
manifest links/special files. File/total-byte budgets include prior source, MIME,
proxy and access inputs, including the access manifest. Attach this input last;
adding access inventory afterward fails. Omission preserves existing fingerprints
and behavior. Attachment produces a new fingerprint, so rebind the deployment.
Physical manifest placement does not enter the fingerprint; its bytes and prior
source binding do.

`source.alias_targets` reports rule IDs, kinds, prior source fingerprint and
evidence/observation hashes. Alias arguments and paths remain redacted in JSON
and Debug. Inspection remains non-deployable and grants no source-rule waiver.

The explicit `zubio_alias_directories_v1` converter can use a `directory`
observation for a nonslash URL/destination pair. Matching separators remain
required. Trailing-slash pairs retain their previous path without this input.
The same type can establish that a reviewed alias is unused under a qualified
whole-root redirect. All directory/namespace/authorization, overlap, handler and
budget checks remain. A `file` observation records a type; it enables neither a
native file alias nor CGI execution.

## Explicit directory capture

For an actual live source namespace, the same operator can collect directory-only
observations with `--inspect --root ROOT --capture-alias-targets OUTPUT`.
Use the same approved module/access inputs as the subsequent import. The command
requires an explicit containment root, rejects snapshot mode and cannot combine
capture with import or dry-run. Choose a private output parent outside web roots.

```console
zubio-migrate apache --source /etc/httpd/conf/httpd.conf --root / \
  --server-root /etc/httpd --inspect \
  --capture-alias-targets /protected/new-alias-types.json --json
```

It inspects at most 256 eligible literal aliases. Each target must be under the
declared root and pass ReadRoot's complete no-symlink, directory-only open. There
are no file-content reads or child-directory walks. This avoids opening regular
files/devices and rejects final/ancestor links without fallback. Readability is
for the collecting process, not proof of another UID or service namespace.
Unknown conditions/nonliteral forms are skipped with original rule IDs retained.
They gain no source-policy waiver.

New 0600 `OUTPUT.observation.json` records method/results/skips/time. On a failed
directory check, this protected receipt remains and no manifest is published.
Otherwise new 0600 `OUTPUT` binds that receipt's hash and the prior fingerprint.
Existing files are never overwritten. Literal DocumentRoot/Alias output locations
are refused. The directory opens are individually confined, not a globally atomic
filesystem snapshot. A regular-file or symlink target is not reclassified.

Successful capture leaves inspection's source fingerprint unchanged and normally
still exits 1. Import the new manifest with `--apache-alias-targets OUTPUT` in a
separate call, then rebind the deployment to that new inspection fingerprint.
Capture errors exit 3 and may retain the observation file; choose fresh evidence
names on retry. The generic importer can record explicitly supplied file types,
but this capture command intentionally qualifies only readable directories.

The importer permits partial type tables. An operator may explicitly derive a
manifest containing successful directory observations and explicit unqualified
entries for failed lookups from an incomplete receipt, retain that receipt's hash
and record excluded rule IDs separately.
This does not turn failed capture into complete coverage: unobserved aliases
retain their gates, and directory-alias serving still requires every associated
declaration to qualify. Never relabel a failed lookup as a directory. Keep the
original failed receipt and use fresh names for derived input. For staging,
use a matching immutable source snapshot; exports stay outside its boundary.
