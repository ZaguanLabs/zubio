# Migration workflow and current limits

Discovery and initial conversion of static files, literal redirects, approved PHP entries and fixed-root
HTTP proxies are implemented for Apache and nginx. A bounded read-only
[manifest-based verifier](VERIFICATION.md)
compares deterministic cases. Explicit whole-site Apache fallback generation is
available with a complete operator contract. Literal address/response-header
conversion is implemented; broader PHP/routing/access/header policy and the
full application corpus remain required M5 work.
Current `migrate --inspect` commands always exit 1 with `deployable: false`;
a readable report with zero syntax diagnostics is not a migration approval.
There is no `--ignore-unsupported` option. `--dry-run` requires an explicit
snapshot-bound deployment contract and a new output directory; see
[CONVERSION.md](CONVERSION.md) for the exact subset and workflow.

## Preserve the source namespace

Use a controlled snapshot that unrelated users cannot modify. Preserve absolute
source paths beneath a single physical directory: an original
`/etc/httpd/conf/httpd.conf` becomes
`/protected/snapshot/etc/httpd/conf/httpd.conf`. Keep original include operands
and configuration bytes unchanged. Collect logical/resolved path metadata and
hashes; an include dump is supplemental evidence, not effective access policy.
Do not copy private keys or application credentials into a report or git.

```console
zubio-migrate apache --inspect \
  --source /protected/snapshot/etc/httpd/conf/httpd.conf \
  --snapshot-root /protected/snapshot \
  --server-root /etc/httpd \
  --report /protected/new-apache-report.json

zubio-migrate nginx --inspect \
  --source /protected/snapshot/etc/nginx/nginx.conf \
  --snapshot-root /protected/snapshot \
  --report /protected/new-nginx-report.json
```

`--source` is a local physical file; with `--snapshot-root`, absolute include and
Apache ServerRoot values refer to the original logical namespace. The example
ServerRoot is `/etc/httpd`, not the local snapshot's `/protected/...` directory.
A literal global ServerRoot can establish this too. Nothing falls back to files
on the importing machine if a snapshot path is missing. Relative Apache includes
use the current established ServerRoot; nginx uses the supplied entrypoint's
configuration prefix, including when the entrypoint is an alias.

Check the inventory as well as captured bytes: unchanged hashes do not detect an
omitted active include. The optional positive parsed-file checker in
[ADR_APACHE_PARSED_COVERAGE.md](ADR_APACHE_PARSED_COVERAGE.md) compares a privately
collected non-serving Apache dump with its capture manifest. Its output cannot
resolve conditions or approve policy, and missing dump entries cannot prove
inactive files. A larger snapshot requires fresh module/deployment fingerprints;
map selected sites by source location/include chain rather than reusing old IDs.

`--root` and `--snapshot-root` are mutually exclusive. `--root` retains ordinary
local-file semantics and acts as the include containment boundary. Choose it
only when source absolute paths already mean the local paths being inspected.
For either mode, symlink targets must remain inside the physical boundary, reads
use an anchored no-follow descriptor path after resolution, globs/depth/work are
bounded, and unreadable/incomplete source blocks migration. This is inspection
of a controlled snapshot, not a concurrent-mutation-safe view of a live tree.

Names containing glob syntax in the physical snapshot directory are not treated
as source patterns. Include match order follows logical names; sorting resolved
symlink targets would silently change first-match/override behavior. Canonical
physical identities detect alias cycles while reports retain logical provenance.
Leading-dot filenames require an explicit leading dot in the source pattern,
matching Apache's period rule and nginx's ordinary POSIX glob behavior. Escaped
glob components and locale-sensitive character classes currently block discovery;
they are never interpreted using a different pattern dialect.
Flattened snapshots need their separate original alias manifest: local
`resolved_path` describes the inspected physical copy, not a remote inode or an
original symlink relationship that was not reproduced.

## Read report version 2

Reports contain `snapshot_root` when mapping is active.

`source_sha256` additionally binds logical file bytes and expanded occurrence/
argument order and captured Apache MIME-file identities/hashes for a deployment contract. It contains no raw values and excludes
physical snapshot placement; see [CONVERSION.md](CONVERSION.md).

Each file records:

- `path`: logical source path in snapshot mode, ordinary local path otherwise.
- `snapshot_path`: physical source path, present only in snapshot mode.
- `resolved_path`: canonical physical identity used for contained reads/cycles.
- Byte length and SHA-256 of the read contents.

Literal global Apache TypesConfig data is captured separately in optional
`mime_files`, with owning rule and the same file metadata. It shares discovery
budgets and namespace containment, remains absent from JSON/Debug as content,
and is never parsed as executable configuration. Relative paths use the
established ServerRoot after config discovery. Changing MIME bytes changes
source_sha256; missing snapshot assets never fall back to host files. Static
target/override/representation requirements are in
[ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md).

Rules retain occurrence IDs, `block`, `parent`, source span and include chain.
An included file is expanded in its caller's scope. Two virtual hosts including
the same file therefore have different rule occurrences/parent IDs, even when
their source file/line/hash are identical. Follow IDs when analyzing inheritance;
context-name strings alone cannot distinguish sibling sites. Do not deduplicate
rules by source location and accidentally merge those policies.

Optional `module_resolution` records source-bound evidence/server/observation
hashes, observed count and condition/load occurrence links. Without explicit
evidence it is absent and condition handling remains conservative. Original
parents/include provenance remain even when compilation uses effective scope.
Schema-2 alias evidence adds an observed alias count and one-based alias evidence
indices, while keeping raw alias identities/load operands out of reports/Debug.

Argument values remain private in-memory data for conversion. JSON
and Debug reports omit them. Paths/directive names/hashes remain infrastructure
metadata, so keep reports protected. Explicit report writes create 0600 files
and never overwrite. Inspection neither binds/dials sockets, executes directives,
loads modules nor changes source files/services.

## Source-bound observed Apache modules

First inspect **without** evidence and retain its source fingerprint.
Independently collect/review the corresponding module observation and binary
identity. Create private JSON; these placeholder hashes must be replaced:

```json
{
  "schema_version": 1,
  "source_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "server_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "observation_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "loaded_modules": ["mime_module"]
}
```

This is trusted configuration input backed by the preserved observation. The
tool validates shape/source binding, not remote attestation or provenance truth.
It never executes a server/DSO. See the [exact trust boundary](ADR_APACHE_MODULES.md).

```console
zubio-migrate apache --inspect \
  --source /protected/snapshot/etc/httpd/conf/httpd.conf \
  --snapshot-root /protected/snapshot \
  --apache-modules /protected/observed-modules.json \
  --json --report /protected/new-module-aware-report.json
```

An observed positive symbol with an earlier qualifying literal global LoadModule
can resolve IfModule. Schema 2 additionally accepts explicit filename-alias
identity facts tied to that symbol and its first eligible literal load path;
the bounded isolated probe and exact fields are in
[ADR_APACHE_MODULES.md](ADR_APACHE_MODULES.md#explicit-filename-aliases-schema-2).
Schema 3 additionally accepts explicit source-bound absence observations, with
inventory-matched isolated syntax probes; see
[the exact absence contract](ADR_APACHE_MODULES.md#explicit-observed-absence-schema-3).
Unknown absence, static-only/late/local positive identities and unobserved aliases/other
conditions are not guessed. Negating proved presence can establish a false
branch; enclosing file hashes bind skipped bytes.
Active declarations retain original source parents/include chains.

Use the **new** fingerprint/current scope IDs for a deployment contract, and pass
the same `--apache-modules` file to `--dry-run`. IDs can change when branches are
omitted or includes expand. Old bindings are rejected. This Apache-only option
accepts at most 64 KiB/256 symbols (plus up to 256 aliases and 256 schema-3 absence
records within that same byte budget) and uses two separately bounded passes.
Native/fallback policy gates remain mandatory; there is no unresolved-rule override.

## Source syntax is version-sensitive

The two formats have distinct escape/quoting/comment rules. Regression fixtures
cover continued Apache comments, LF/CRLF continuations without phantom arguments,
separate adjacent Apache quoted arguments, literal unquoted backslashes, nginx
newline/tab/carriage-return escapes and hashes inside nginx tokens. Variable
recognition distinguishes Apache `${...}`/`%{...}` from regex end anchors; nginx
variable forms remain unresolved instead of being evaluated.

The documented [Apache comment/quoting rules](https://httpd.apache.org/docs/2.4/configuring.html)
do not make comments on directive lines generally valid. The inspected 2.4.69
core section handlers nevertheless trim at a closing angle bracket. Supplied
snapshots contain annotations after section ends; discovery records the unambiguous
form as `R_APACHE_SECTION_SUFFIX` and still blocks conversion. Ambiguous tails
with additional angle delimiters fail. This narrow legacy case never makes an
ordinary inline `#` comment or an unknown module's behavior safe to ignore.
The reference source review used `server/core.c` section handlers and
`server/util.c` argument handling, plus nginx `src/core/ngx_conf_file.c` token
boundaries/escape handling. Implementations and fixtures are independent.

## Gates for broader conversion and cutover

Beyond the documented fixed-proxy subset, conversion must establish effective site/listener/default-host
selection, inheritance/order, source variables/module conditions, roots and all
relevant `.htaccess`, MIME/charset/cache/validator policy, TLS lifecycle, explicit
TCP/Unix authority/path/pooling behavior, PHP entry points and access rules.
Unknown inherited security behavior blocks every affected site. Parsing a name
does not establish support. Source/runtime protocol-policy differences need
explicit evidence; do not guess a value because native configuration accepts it.

Emit runnable native configuration only for fully resolved sites or an explicit,
fully specified whole-site Apache fallback. Blocked proposals stay outside the
runnable file. Output/provenance/reports must be deterministic and create-new;
generated candidates must pass `check` and the dedicated application/security
suites. Fallback must preserve Host/HTTPS/trust policy and prevent loops, never
forward merely because a native route returned 404. Nextcloud remains an Apache
fallback workload.

The verifier requires explicit Host/SNI and defaults to read-only requests.
Its [disposable mode](VERIFICATION.md#disposable-uploads-and-webdav-sequences)
supports bounded deterministic PHP uploads and WebDAV mutation sequences against
independent test data; actual application qualification remains open. Actual baseline/resource
budgets, CoreX transport measurements, renewal/reload/rollback rehearsal and
authorized progressive deployment remain separate gates in the
[implementation plan](MVP_IMPLEMENTATION_PLAN.md).
