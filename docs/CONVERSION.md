# Initial native conversion

`migrate --dry-run` compiles the documented fixed-root HTTP proxy subset of both
source formats into staging configuration. It does not activate it or approve a
production migration. Static/PHP/CIDR/header/redirect conversion, `.htaccess`
analysis, explicit Apache fallback generation and the full real-site corpus are
still required M5 work. Unknown behavior never becomes a fallback automatically.

## Bind explicit deployment choices to the snapshot

First run `migrate apache --inspect --json` (or nginx) using the controlled
[source namespace](MIGRATION.md). Read `source_sha256` and the desired VirtualHost/
server occurrence IDs. The hash binds source kind, logical file names/content
hashes and expanded directive/parent/argument order. Source values remain absent
from JSON/Debug. Mapping a byte-identical absolute namespace beneath a different
physical snapshot directory preserves the fingerprint. Local-file mode includes
its actual logical/local file names. Changes to inputs or include expansion
require a new binding and review.

Create a private deployment contract, using
[migration.example.toml](../config/migration.example.toml) only as a schema example:

```toml
schema_version = 1
source_sha256 = "REPLACE_WITH_THIS_INSPECTION_FINGERPRINT"
frontend_policy = "zubio_strict_v1"
runtime_directory = "/run/zubio-staging"
listener = "127.0.0.1:19090"

[[sites]]
scope = 4
mode = "native"
public_origin = "http://public.example.test"
```

Every value above is illustrative. Choose actual discovered scope IDs, an
approved public origin and an explicit staging listener. The private runtime
directory must already exist with the same ownership/mode required by `check`.
The fingerprint must match exactly. The contract is strict UTF-8 TOML, at most
1 MiB, with 1–1024 distinct discovered selections. Unknown keys/profiles/modes
and repeated selections fail; there is no unresolved-rule override.

`zubio_strict_v1` explicitly chooses the documented Zubio frontend policy:
unknown/default hosts, generic error responses and malformed/ambiguous request
admission can differ from the source server. Normalized secret/dotfile guards,
fixed trusted forwarding metadata/public origin, no request replay, finite
runtime budgets and reviewed TLS policy stay mandatory. The contract explicitly
selects target exposure/origin; it does not claim to reproduce every source bind
or default-host behavior. Reports retain these intentional differences for
application/security qualification. They cannot be used to ignore an unknown
source auth, rewrite, include, path, TLS or header rule.

```console
zubio migrate apache --dry-run \
  --source /protected/snapshot/etc/httpd/conf/httpd.conf \
  --snapshot-root /protected/snapshot \
  --deployment /protected/site-deployment.toml \
  --output /protected/new-staging-export \
  --json
```

The nginx command uses the same flags. `--inspect` and `--dry-run` conflict;
`--output` and `--deployment` require dry-run mode. The inspector still always
returns 1 because inspection alone does not resolve a candidate. Dry-run reads
files and preflights locally; it never binds/dials sockets, executes source
directives/modules, changes services or writes into the source boundary.

## Current supported source shape

Both formats require literal nonoverlapping ASCII DNS names, one resolved source
address/port/TLS cohort for emitted sites and an explicitly selected target
listener. A source site with an indeterminate name can overlap another site;
even an unselected site's unresolved names therefore block native output.
Duplicate name ownership/default declarations and unresolved source validity
are blockers. Multiple address cohorts are not silently flattened.

Apache requires:

- One explicit global numeric-address/port `Listen` and one literal address in
  each selected top-level VirtualHost. Site-local ServerName and optional literal
  ServerAlias values; no wildcard/regex/IP/default name interpretation.
- Explicit effective `ProxyRequests Off` and `ProxyPreserveHost Off`. Global
  values inherit into the virtual host; scalar overrides are resolved by scope.
  Repeated scalars at one scope conservatively block instead of guessing.
- Exactly one site-local `ProxyPass / http://NUMERIC_PRIVATE_ADDRESS:PORT/
  disablereuse=on`, or `unix:/ABSOLUTE/SOCKET|http://LITERAL_AUTHORITY/` with the
  same explicit reuse flag. Transport and HTTP authority are separate.
- Optional effective SSLEngine On/Off and complete absolute literal
  SSLCertificateFile/SSLCertificateKeyFile references. Material is validated
  using native preflight; key bytes are never exported. Global ServerRoot/include
  declarations retain their already established discovery meaning.

nginx requires:

- Exactly one top-level events and HTTP context. Direct server children, one
  explicit numeric-address/port listen each (optional ssl/default_server),
  literal server_name values and exactly one root prefix `location /`.
- Explicit effective proxy_http_version 1.1, proxy_buffering off,
  proxy_request_buffering off, proxy_next_upstream off and proxy_redirect off.
  Inheritance follows http → server → location, with duplicate scalars blocked.
- Effective literal `proxy_set_header Host AUTHORITY` and
  `proxy_set_header Connection close`. nginx replaces the entire inherited header
  array when a child declares any proxy_set_header; the compiler does too.
  Declaring only Host in a child cannot accidentally retain Connection from its
  parent. Extra/dynamic headers block.
- URI-less fixed proxy_pass to a private numeric HTTP URL or
  `http://unix:/ABSOLUTE/SOCKET`. No named group, DNS resolution, URI replacement,
  regex/nested location or rewrite interpretation.
- Optional complete absolute ssl_certificate/ssl_certificate_key references on
  a TLS-enabled site. worker_processes/worker_connections are explicitly mapped
  operational settings replaced by the selected bounded runtime profile; this
  does not promise to reproduce source process counts.

Both mappings disable backend reuse and use bounded native pools. Connection
upgrades require separate qualification: generated routes explicitly set
`websocket = false`, preventing an ordinary nginx proxy from silently gaining
WebSocket capability. Native WebSocket routes require explicit opt-in; enabling
source upgrades is not part of this initial converter subset. Connection
limits/timeouts remain native profile values pending deployment budgets. Any
other directive/context/argument gets a located blocking finding, including
Directory/Files/Location policy, AllowOverride, DocumentRoot/root, auth modules,
ProxyPassReverse, source-specific headers, URI exclusions, source retry options
or FastCGI. A full-root proxy mapping introduces no native filesystem handler;
this does not waive future `.htaccess` analysis for file/PHP migration.

Apache canonical path mode quotes the once-decoded path using RFC 3986 path
characters, uppercase escapes and merged adjacent slashes, after normal safety
checks. Its fixed upstream Host is lowercased and omits default port 80. nginx's
URI-less mode preserves the accepted original path/query after normalized
safety/routing checks. These forms are explicit native `request_target` choices;
neither converts a socket path into an HTTP authority. Outgoing targets must fit
the configured request-target limit after rendering. The ordinary manual-config
default remains `normalized`.

## Effective findings, output and qualification

The analyzer derives owning site occurrences from parent IDs and expanded
includes. Global rules affect all sites; local rules affect their owning site.
Unknown inherited security rules block every affected site. Work is limited to
1024 site occurrences and 100000 rule/site affiliations, in addition to discovery
budgets. Directory/match/module/define semantics are never inferred from names.
Source module/build/environment facts still require inventory and qualification.

Report version 1 contains the original redacted discovery report, per-rule
evaluations with affected scopes/generated site pointers, per-site rule/issue
IDs, structured blockers, native diagnostics, policy differences and hashes of
deployment/candidate inputs. Nested discovery dispositions remain inspection
results; the outer evaluations describe conversion. No argument values or raw
native configuration are embedded in reports or Debug output. Resolve each
finding at its original source/include span and rerun against a new fingerprint.

The explicit output directory must be new and outside the physical source
boundary. Directory/file creation uses retained no-follow descriptors: mode 0700
for the directory, 0600 create-new files, no overwrite. Output consists of:

- `zubio.toml`, only when at least one fully resolved site passes native schema
  validation and local preflight. Blocked proposals never enter this file.
- `provenance.json`, mapping source occurrence IDs to output site pointers.
- `report.json`, written last with hashes and all remaining findings.

Partial export I/O failures return 3 and can leave a new incomplete directory;
discard it. Nothing activates automatically. A generated file with resolved sites
passes `check`; an unresolved report/proposal is not native configuration.
`candidate_ready` means such a staging candidate exists. `compatible` additionally
requires every discovered site to have a candidate with no findings; unselected
or blocked sites keep it false. Exit 0 means compatible staging export, 1 means
compatibility/input/preflight blockers (a safe subset can still be exported),
2 means invocation error, and 3 means local I/O failure. `deployable` stays false:
application/security comparisons, renewal, budgets, rollback and release gates
are separate evidence, not a converter switch.

Independent real-server fixture evidence is recorded in
[ADR_CONVERSION.md](ADR_CONVERSION.md). The positive corpus and the deliberately
failing strict-hidden-path comparison are distinct; a policy difference is never
turned into a passing comparison by suppressing body/header/status checks.
