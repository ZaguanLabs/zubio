# Source-bound Apache access-file snapshots

`zubio-migrate apache --apache-access-files MANIFEST` reads explicitly supplied
snapshots after ordinary discovery and optional module resolution. It never
walks document roots, opens a logical live path, expands an access-file Include,
loads a module or executes a directive. The option is Apache-only and works with
inspection and staging export. Omission preserves existing reports/fingerprints.

An inventory is a capture input, separate from effective policy conversion.
`AllowOverride`/`AllowOverrideList`, conditional activation, filesystem aliases,
authorization merging, handlers and rewrites remain independent qualification
gates. Existing enabled-override blockers are retained. Existing proven disabled
overrides do not suddenly activate captured files, including malformed ones.
Neither a complete coverage flag nor parsed rules waive any source behavior.

## Manifest

The JSON schema is strict; unknown fields, duplicate logical roots/files/names,
invalid paths, stale source/content hashes and exceeded budgets fail without
emitting a partial inspection/candidate. Example values are synthetic:

```json
{
  "schema_version": 1,
  "source_sha256": "<SHA-256 from config inspection with the same module evidence>",
  "access_file_names": [".htaccess"],
  "roots": [
    {"root": "/srv/example/public", "complete": false}
  ],
  "files": [
    {
      "path": "/srv/example/public/private/.htaccess",
      "snapshot": "snapshots/private-access",
      "sha256": "<SHA-256 of the captured file>"
    }
  ]
}
```

Place `snapshots/private-access` beneath the manifest's parent. Paths in `root`
and `files.path` are normal absolute logical source paths. `snapshot` is a normal
relative path beneath the manifest directory; no absolute paths, parent traversal,
symlink components, special files or importing-host fallback are accepted. Asset
filenames must match a declared access filename. Assets must be beneath a coverage
root, or at an ancestor of it where access policy could apply. Access filenames
are bounded plain names; this declaration is not a proof of effective source
`AccessFileName` selection.

Coverage roots optionally record `resolved_root` when a capture inspected an
explicitly resolved alias. Asset paths then use that resolved namespace. The
mapping records evidence; it neither enables native symlink traversal nor proves
Alias/Directory authorization behavior. `complete=false` records unresolved
coverage; `true` is supplied capture evidence, not a recursive scan performed by
the importer. Record scanner budgets, skipped links, mutations and access errors
separately. A collection of stable individual files is not an atomic snapshot.

The manifest is capped at 1 MiB and additionally by the discovery per-file limit.
It and all assets share the ordinary file/aggregate-byte budgets with config,
MIME and proxy assets. Parsed access rules share the discovery rule budget;
lexer token/depth limits still apply. Defaults remain 512 files, 8 MiB aggregate,
1 MiB per file and 10000 rules. Root/name counts are bounded to 1024/8. Missing or
unreadable snapshots fail rather than silently marking them absent.

## Reports, fingerprints and policy boundaries

Additive `source.access_inventory` contains the base config fingerprint, names,
coverage roots, assets and `effective_policy_qualified=false`. Assets have normal
source size/hash/path metadata, local `rules` and local `diagnostics`. Rule IDs
are local to each asset and never enter the main server rule namespace. Parent
and `accessfile` context preserve nested policy without treating it as global.
Directive arguments stay private and redacted in JSON and Debug. Per-file syntax
errors remain in that asset; their effective applicability is not guessed.

Version-comparison operands in `<IfVersion>` are parsed, including unquoted
`>`/`>=` and their negated forms. The parser does not evaluate the condition or
select a branch. Other ambiguous section delimiters remain rejected. See
[Apache's syntax reference](https://httpd.apache.org/docs/2.4/mod/mod_version.html#ifversion).

The final `source_sha256` includes the config binding, canonicalized coverage
roots/alias mapping/completeness, access names and each logical asset path/hash.
Physical snapshot placement is excluded, so relocating identical snapshots is
stable. Any changed content, coverage or logical mapping requires a fresh
deployment binding. Module evidence still binds its own ordinary unresolved
config inspection; it is checked before access snapshots are attached.

Parsed access rules never enter generated or retained server rule IDs. The opt-in
[restrictive authorization contract](ADR_ACCESS_AUTHORIZATION_CONVERSION.md)
qualifies a flat all/IP subset under explicit permissions and complete coverage,
recording local rules in separate conversion provenance. Other override,
conditional/path merging and native translation remain required. Preserve source
inventory alongside staging reports and application qualification evidence.
