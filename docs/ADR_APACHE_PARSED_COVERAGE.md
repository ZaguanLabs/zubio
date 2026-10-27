# Apache parsed-file coverage

Status: positive parsed-file inventory check implemented. It does not resolve
module guards, approve source policy or establish deployability.

Verifying the hashes of captured files cannot detect an omitted active include.
A non-serving installed-Apache `-t -D DUMP_CONFIG` query, when `mod_info` is already
available, exposes positively parsed source-file/line markers. Compare those
file identities with the captured manifest before relying on the inventory.
Do not infer false conditions or inactive files from missing dump entries:
Apache elides execution-time configuration directives, including loaders and
includes. The dump is a parsed tree, not fully merged request policy or an
observation of the running master's cached configuration/modules.

`scripts/check_apache_dump.py` accepts a dump and the private capture manifest.
It checks a bounded UTF-8 dump profile: source/line markers, balanced named
sections and indentation, at most 2 MiB, 65,536 lines, 16 KiB per line and depth
32. It accepts the observed legacy trailing section annotations without approving
them. Manifest size is at most 1 MiB/512 files. Only exact observed logical or
resolved path spellings establish coverage; lexical `..` normalization cannot
prove identity across a symlink. Unrecognized layout fails explicitly.

The checker retains locations/directive names in memory, discards arguments,
redacts paths from diagnostics/Entry representations and records missing-path
hashes rather than names. It reads bounded regular files without following a
final symlink and writes a new mode-0600 report into an existing private owned
directory. It never executes Apache, changes the source snapshot or feeds
condition decisions into the compiler. Reports bind exact dump/manifest bytes
and always say `qualifies_policy: false` and `deployable: false`.

```console
python3 scripts/check_apache_dump.py \
  --dump /protected/evidence/httpd.stdout \
  --manifest /protected/evidence/files.json \
  --output /protected/evidence/coverage.json
```

Exit 0 means all positively observed file spellings are in the supplied
manifest; exit 1 identifies a coverage gap; exit 2 rejects malformed evidence,
unsupported layout or unsafe output/input files. These statuses are inventory
checks and cannot approve an application or deployment.

For checkpoint 35, two bounded read-only installed-server queries produce the
same **134,373-byte** dump: 2,158 parsed directive entries, 124 positively named
files and **125 VirtualHost occurrences**. Each query is syntax-test mode,
bounded by a privileged 15-second timeout/2-second kill grace, 2 MiB stdout and
64 KiB stderr limits. Configuration hashes/alias targets are checked before and
after. No listener starts, request is sent or target file is written. The second
query additionally captures/verifies one previously omitted 1,105-byte config.

The old 137-file manifest fails the coverage check. Its larger replacement has
**138 configuration files/166,774 bytes**, with zero uncaptured positive file
markers. Preserve both snapshots: default inspection now finds 137 files/2,344
rules/125 VirtualHost occurrences, with no syntax diagnostics; one captured
configuration file still remains outside that traversal. This does not prove
all future includes/environment or complete effective policy. All 138 config
hashes/alias targets and the separately captured MIME asset also receive a final
read-only byte check.

The 125 VirtualHost source file/line keys and their multiplicities also match
the dump after applying recorded logical/resolved aliases. This stronger
positive location correlation still does not compare arguments, merged policy
or request behavior, and cannot replace the compiler's condition gates.

A fresh source-bound 94-module observation retains the prior binary/module-list
hashes but binds the larger source set. It still resolves 11 positive symbol
conditions; filename aliases remain unresolved. Rebind source locations/include
chains rather than reusing occurrence numbers: static scope 1198 becomes 1218;
Nextcloud 1745 becomes 1765. Reject the old deployment fingerprint before
explicitly rebinding. The larger static proposal retains 229 findings and emits
no runnable file. Exact hashes and private evidence index are in
[SITE_CANDIDATES.md](SITE_CANDIDATES.md).

Read the supplied Apache 2.4.69 `modules/generators/mod_info.c` to understand
diagnostic format/elision boundaries. The checker and tests are independently
written; no upstream implementation, comments, examples or tests are copied.
