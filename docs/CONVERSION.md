# Native configuration conversion

`migrate --dry-run` compiles the documented static, literal redirect, approved PHP and fixed-root
HTTP proxy subsets of both source formats, including literal address/response headers, or an
explicitly selected whole-site Apache fallback, into staging configuration. It
does not activate it or approve a production migration. Broader PHP/routing,
access/header policy and active `.htaccess` conversion are post-MVP compatibility
work. Real-site acceptance of the selected native policy or explicit whole-site
fallback remains required before deployment. Complete automatic conversion is
not a feature-completion gate; see the [completion audit](MVP_COMPLETION_AUDIT.md).
Unknown behavior remains blocking and never becomes a fallback automatically.

## Bind explicit deployment choices to the snapshot

First run `migrate apache --inspect --json` (or nginx) using the controlled
[source namespace](MIGRATION.md). Read `source_sha256` and the desired VirtualHost/
server occurrence IDs. The hash binds source kind, logical file names/content
hashes, captured Apache MIME assets and expanded directive/parent/argument order. Source values remain absent
from JSON/Debug. Mapping a byte-identical absolute namespace beneath a different
physical snapshot directory preserves the fingerprint. Local-file mode includes
its actual logical/local file names. Changes to inputs or include expansion
require a new binding and review.

For independently reviewed module observations, the optional Apache
[`--apache-modules` evidence input](MIGRATION.md#source-bound-observed-apache-modules)
can resolve qualified positive-symbol conditions. It produces a different final
fingerprint, binds active MIME/include inputs and preserves original discovery
parents. Rebind the deployment using that report and pass the same evidence to
dry-run. Unknown module/condition behavior is not waived; the inspector never
executes the observed server or DSO.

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
admission can differ from the source server. Native routes retain normalized
secret/dotfile guards and fixed trusted forwarding authority. Explicit Apache
fallback delegates the application namespace and preserves validated request
authority. Both retain target validation, trusted peer/scheme metadata, no request
replay, finite runtime budgets and reviewed TLS policy. The contract explicitly
selects target exposure/origin; it does not claim to reproduce every source bind
or default-host behavior. Reports retain these intentional differences for
application/security qualification. They cannot be used to ignore an unknown
source auth, rewrite, include, path, TLS or header rule. Explicit fallback records
application rules as retained by Apache instead of claiming native equivalence.

```console
zubio-migrate apache --dry-run \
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

Static conversion has its own explicit target-root/representation contract and
file-policy requirements, documented in
[ADR_STATIC_CONVERSION.md](ADR_STATIC_CONVERSION.md). It emits one native static
route with MIME/index inheritance, 301 canonical directory redirects and known
override/symlink restrictions. The HTTP proxy requirements below apply to proxy
handlers. Static declarations cannot be dropped by choosing a proxy-only contract.

Literal redirect conversion additionally requires `redirect_policy =
"zubio_redirect_v1"` on each affected native selection. The supported prefix/
exact forms, query/escaping/order rules, independent route header policies and
explicit native response differences are in
[ADR_REDIRECT_CONVERSION.md](ADR_REDIRECT_CONVERSION.md). Qualified additional
nginx redirect locations may accompany the single root content handler; broader
location selection remains blocked. Generated native sites enable slash merging
before route selection to preserve the source's qualified On/default behavior.

Approved PHP entries extend the explicit files contract with a
`[sites.php]` parameter policy and `[[sites.php.entries]]` source/target script
mappings. The initial Apache anchored-literal and nginx exact-location forms,
backend/parameter inheritance, counted upload policy and native CGI differences
are documented in [ADR_PHP_CONVERSION.md](ADR_PHP_CONVERSION.md). No extension or
front-controller discovery is inferred, and every source entry needs approval.

Both formats require literal nonoverlapping ASCII DNS names, one resolved source
address/port/TLS cohort for emitted sites and an explicitly selected target
listener. A source site with an indeterminate name can overlap another site;
even an unselected site's unresolved names therefore block native output.
Duplicate name ownership/default declarations and unresolved source validity
are blockers. Multiple address cohorts are not silently flattened.

Apache requires:

- One literal address in each selected top-level VirtualHost, resolving to
  exactly one unconditional literal global `Listen`. Multiple Listen declarations
  on distinct resolved endpoints/ports are supported; a port-only Listen can
  cover a specific numeric VirtualHost address. An optional literal `http` or
  `https` Listen protocol label is accepted case-insensitively. Address/port
  ambiguity is checked before qualifying that label, so an unknown protocol or
  malformed duplicate cannot disappear from matching. Hostname/unknown binds,
  nonzero IPv6 scope IDs, extra arguments and non-HTTP labels remain blocking,
  including fallback. The label is separate from effective SSLEngine/certificate
  policy; it does not independently enable native TLS. Implicit module-driven
  TLS activation with certificate references remains unqualified and cannot
  produce a plaintext export. Site-local ServerName and optional literal
  ServerAlias values for emission. ServerName may carry explicit HTTP(S) scheme
  and canonical port hints, preserved by public origin. Wildcard/regex/IP/default
  names are not emitted; see [ADR_SOURCE_NAMES.md](ADR_SOURCE_NAMES.md).
- Effective `ProxyRequests Off`, including its documented absent default.
  Effective `ProxyPreserveHost` may be Off (also its absent default) or On.
  Global values inherit into the virtual host; scalar overrides are resolved
  by scope. On selects native `authority_policy = "validated_request"`; Off
  selects `configured`. Repeated scalars, unresolved conditions and unsupported
  directory/location overrides still block instead of guessing.
- Exactly one site-local `ProxyPass / http://NUMERIC_PRIVATE_ADDRESS:PORT/
  [disablereuse=on|off]`, or `unix:/ABSOLUTE/SOCKET|http://LITERAL_AUTHORITY/`
  with the same optional flag. Absent/off enables bounded native reuse; on
  disables it. No other worker parameters qualify. Transport and HTTP authority
  are separate.
- Optional effective SSLEngine On/Off and complete absolute literal
  SSLCertificateFile/SSLCertificateKeyFile references. Material is validated
  using native preflight; key bytes are never exported. Global ServerRoot/include
  declarations retain their already established discovery meaning.

Host ownership is checked within a resolved **source port**, rather than across
all ports at once. The same literal DNS name on distinct explicit ports can be
selected independently, including HTTP/HTTPS pairs. This uses source listener
identity, never the public-origin port or the new staging listener. Decimal port
spellings are normalized: leading zeros cannot conceal a duplicate Listen or
name conflict. Each export still requires one source address/port/TLS cohort;
separate source ports are not silently merged into one native listener.
An unselected Apache VirtualHost with a literal different port is disjoint even
when no Listen activates it; declaring a VirtualHost does not bind a socket.
Selecting it still requires the unique matching Listen before output can exist.

Literal source destination address and port define separate name cohorts.
Exact-address namespaces precede wildcard/default fallback; equal names on
different numeric addresses do not collide. Normalize mapped IPv6, decimal ports
and IPv4 unspecified bind spellings; conservatively share one address-wildcard
cohort across families. Apache `_default_:PORT` has that wildcard meaning, while
port-only VirtualHost, scoped IPv6 and wildcard/omitted ports remain unsupported.
Same-cohort duplicate names block their involved scopes; DNS name/alias/first-host
precedence is not flattened or consolidated across cohorts.
Restricted Apache suffix aliases can prove disjointness for unselected sites;
selected wildcard sites remain blocked. Unknown site-local names/conditional
aliases fence their resolved cohort; global/ownerless identity and unknown
bindings still block the complete selection. Hostname-based binds and multiple
server-local listens remain unqualified. A selected Apache site additionally
requires its unique matching Listen. Distinct
ports do not waive an unknown security rule or authorize any live listener change.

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

Apache's qualified default/off worker reuse uses bounded native pool defaults;
explicit disablereuse=on and the nginx subset disable reuse. These native limits
do not reproduce Apache's process/thread-derived capacity and still need accepted
deployment budgets. Connection
upgrades require separate qualification: generated routes explicitly set
`websocket = false`, preventing an ordinary nginx proxy from silently gaining
WebSocket capability. Native WebSocket routes require explicit opt-in; enabling
source upgrades is not part of this initial converter subset. Connection
limits/timeouts remain native profile values pending deployment budgets. Any
other directive/context/argument gets a located blocking finding, including
unqualified directory/file policy, unrepresented Location or
override policy, other auth providers/modules, ProxyPassReverse, unmapped
headers, URI exclusions, source retry options or FastCGI outside its explicit
entry contract. A full-root proxy
mapping introduces no native filesystem handler; this does not waive active
`.htaccess` analysis for file/PHP migration.

For a narrowly qualified Apache full-root proxy, literal DocumentRoot and known
literal Directory policy are recorded as inactive for that selected site.
Reports retain every source occurrence with per-site `inactive_rule_ids` and
per-evaluation `inactive_scopes`/`inactive_reason`; they receive no generated
setting pointers. Unknown descendants and other contexts keep their findings.
Server-level MIME/charset rules can affect proxy responses and remain gated.
Shared rules keep their meaning for other sites. See
[ADR_PROXY_FILESYSTEM_APPLICABILITY.md](ADR_PROXY_FILESYSTEM_APPLICABILITY.md)
for the coverage checks, precise boundary and real Apache/TCP/Unix evidence.

Apache canonical path mode quotes the once-decoded path using RFC 3986 path
characters, uppercase escapes and merged adjacent slashes, after normal safety
checks. With Host preservation Off, its fixed upstream Host is lowercased and
omits default port 80. On preserves an owned request authority after the native
public-port check, without changing the backend endpoint or namespace guards.
nginx's
URI-less mode preserves the accepted original path/query after normalized
safety/routing checks. These forms are explicit native `request_target` choices;
neither converts a socket path into an HTTP authority. Outgoing targets must fit
the configured request-target limit after rendering. The ordinary manual-config
default remains `normalized`.

## Literal source address policies

The fixed-root native proxy shape can additionally carry these policies:

- Apache: one site-local literal `<Location />`, explicit `AuthMerging Off` and
  exactly one `Require all granted`, `Require all denied` or `Require ip` with
  full literal IP/CIDR arguments. Multiple IP arguments are alternatives. Global,
  overlapping/matched/method-limited sections, merged providers, DNS/partial IP/
  dotted masks/expressions, Directory/Files and `.htaccess` remain blockers.
- nginx: literal `allow`/`deny` IP/CIDR/`all` arrays through the known HTTP/server/
  root-location levels. A child array replaces its whole inherited array, keeping
  first-match order and default-allow behavior for unmatched peers when other
  auth is absent. Optional `satisfy all` is checked; other auth, `satisfy any`,
  Unix-peer rules and unknown identity transformations remain blocked.

This is address authorization, not authentication. Source Real-IP/trusted-proxy
changes are not guessed. Native guards use observed normalized socket peers and
ignore supplied forwarding headers for authorization. Explicit mapped-IPv6
network literals are not accepted. Actual frontend/module/proxy-chain behavior
still requires qualification.

nginx ordered rules are compiled into exact disjoint decisions before comparing
exact native allow-only, deny-only and mixed representations. Limits are 256
effective source rules, 1024 intermediate ranges per family and 256 emitted
networks combined across families; Apache permits at most 256 IP/network
arguments. Failure of the supported exact strategies to fit within those bounds
blocks output rather than weakening the policy. This is not a global CIDR
minimization promise. Host bits are canonicalized. Generated route access tables and
`sites[i].routes[0].access` pointers remain present for explicitly unrestricted
source policies too. `S_ACCESS_SUBSET` recognition is still subject to effective
scope/inheritance/budget checks.

See [ADR_SOURCE_ACCESS.md](ADR_SOURCE_ACCESS.md) for the algorithm, source
references, denial-page boundary and qualification evidence. This does not waive
filesystem/authentication policy or establish real-site equivalence.

## Literal response-header policies

Literal response headers can be translated alongside the proxy and address
policies. Apache supports unconditional global/VirtualHost always-set and
normal-unset rules with its two-table behavior preserved. nginx supports literal
add_header, status selection and inherited on/off/merge arrays through known
HTTP/server/root-location levels. Unsupported contexts, dynamic values,
protocol-owned fields and oversized output block generation. Provenance points
to real `sites[i].routes[0].response_headers` arrays, including empty ones.
See [ADR_RESPONSE_HEADERS.md](ADR_RESPONSE_HEADERS.md) for exact semantics,
bounds, normalization and comparison evidence. Wider PHP/header/
cache behavior remain separate work; the static subset is documented separately.

## Explicit whole-site Apache fallback

Only Apache input currently supports `mode = "apache_fallback"`. Unknown nginx
policy cannot be described as retained by Apache without a separate qualified
mapping. Select the source site and supply the complete contract explicitly:

```toml
[[sites]]
scope = 4
mode = "apache_fallback"
public_origin = "http://public.example.test"
[sites.fallback]
authority_policy = "validated_request"
https_policy = "trusted_forwarded"
client_ip_policy = "trusted_forwarded"
application_policy = "retained_apache"
[sites.fallback.endpoint]
transport = "tcp"
address = "127.0.0.1:28080"
```

These are schema examples, never actual deployment endpoints or trust evidence.
The endpoint can instead be a typed private Unix endpoint. TCP must be numeric
and private; existing direct-listener/control-socket loop checks and Unix file
preflight apply. Aliases, interface addresses, intermediary proxies and external
routing can create indirect loops; qualification must exclude those too.

An unconditional top-level literal VirtualHost, its literal public names, one
resolved Listen cohort and effective frontend TLS identity remain mandatory.
Missing includes/diagnostics, ambiguous names, definitions/macros affecting
identity, conditional frontend metadata and unhandled SSL directives still
block. Fallback cannot bypass those checks. Custom RemoteIP headers or PROXY
protocol also block: this profile supplies freshly generated X-Forwarded-For.

Application rules, including Directory/Files/Location, auth, rewrites, PHP,
headers and `.htaccess` policy, remain at Apache. Their original inspection and
conversion dispositions remain visible. `retained_scopes` and per-site
`retained_rule_ids` distinguish them from generated site pointers; an unsupported
rule is never relabeled translated. Retention applies only to explicitly selected
fallback scopes; unknown shared policy still blocks affected native scopes.
The converter does not run Apache, walk application trees or establish effective
module/configuration validity. Keep the original application policy intact and
qualify the private backend separately.

The emitted `apache_fallback` handler must be the site's only `/` prefix route.
There is no fallback after a native 404 or error. Upstream authority must match
public_origin; listeners must match its HTTP/HTTPS scheme. Each request's owned
Host/HTTP2 authority, including alias spelling and explicit default port, is
preserved as Host and trusted forwarded host. Its effective port must match the
configured public origin. Site ownership and TLS SNI checks still apply. Real
socket peer and actual TLS state generate client IP and HTTPS metadata; supplied
forwarding fields and underscore aliases are removed first.

Only this explicit handler delegates the normalized secret/dotfile/config/backup
namespace guard to Apache. It never opens those files locally. General target,
framing, site/route access, admission, body/timeout and no-replay rules remain.
The backend must enforce its original access and protected-path policy, correctly
trust this proxy and preserve application HTTPS/client identity. Contract strings
are declarations, not evidence that Apache or an application has been configured.

With no `[sites.fallback.pool]`, reuse is disabled with zero idle capacity. An
explicit pool table uses the native Pool schema/defaults; declare reuse/idle
policy deliberately and qualify persistence/restarts. Generated upgrades remain
disabled. An optional top-level `[limits]` uses the native strict Limits schema;
it and selected pools are emitted explicitly and validated/preflighted. Omitted
limits retain development defaults. Actual upload/load/resource budgets remain
operator inputs and release gates, not inferred production values.

See [NEXTCLOUD_FALLBACK.md](NEXTCLOUD_FALLBACK.md) for the outstanding real-site
trust, application and deployment evidence. A successful synthetic fallback
comparison does not qualify Nextcloud.

## Effective findings, output and qualification

The analyzer derives owning site occurrences from parent IDs and expanded
includes. Global rules affect all sites; local rules affect their owning site.
Unknown inherited security rules block every affected site. Work is limited to
1024 site occurrences and 100000 rule/site affiliations, in addition to discovery
budgets. Directory/match/module/define semantics are never inferred from names.
Source module/build/environment facts still require inventory and qualification.

Report version 1 contains the original redacted discovery report, per-rule
evaluations with affected scopes/generated site pointers and retained scopes,
per-site mode/retained-rule/rule/issue IDs, structured blockers, native diagnostics, policy differences and hashes of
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
