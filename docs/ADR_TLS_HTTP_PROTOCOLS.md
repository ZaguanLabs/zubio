# Per-site HTTP protocol negotiation

Apache's captured sites include both `Protocols http/1.1` and
`Protocols h2 http/1.1`. Offering HTTP/2 unconditionally does not preserve an
HTTP/1.1-only site's protocol restriction.

## Native configuration

```toml
[sites.tls]
certificate = "/etc/zubio/tls/public.pem"
key = "/etc/zubio/tls/public.key"
http_protocols = "http1"
```

`http1` offers only `http/1.1` over ALPN. The default, `http2_http1`, offers
`h2` followed by `http/1.1`, preferring HTTP/2 regardless of client ordering.
Both accept a client with no ALPN as HTTP/1. A nonempty offer without a common
protocol fails the handshake. Unknown values, including `h2c`, are rejected by
configuration parsing. TLS versions remain 1.2/1.3. Plaintext listeners still
support HTTP/1 only; this field does not enable cleartext HTTP/2.

Each listener's prepared frontend reads ClientHello with rustls's bounded
acceptor, resolves the SNI against that listener's owned names, then selects
one of at most two immutable TLS configurations. Unknown/missing SNI is closed
without a default-site fallback. Certificate resolution uses the same name
table and source ordering. Keys and the resolver are shared, and identical
listener cohorts share the frontend. Preparation occurs at startup/reload,
never by constructing a configuration per connection.

The existing handshake admission permit and the original accept-time absolute
deadline cover both ClientHello and the remaining handshake. Stop and generation
retirement cancel both stages. Rustls retains its 65535-byte handshake-message
limit; handshake memory remains subject to the separate handshake count, not
the retained-session byte quota.

Protocol configurations have separate session-cache namespaces within the one
global quota pool. Reload creates new namespaces even when only this field
changes; refused candidates preserve the active policy/cache. Request authority
must still belong to the SNI-selected site. The policy does not allow HTTP/2
connection reuse into another site or bypass the plaintext HTTPS-origin guard.

## Migration boundary

The separate Apache/all-native deployment choice is top-level:

```toml
http_protocol_policy = "zubio_http_protocols_v1"
```

It maps literal global/vhost `Protocols http/1.1` and
`Protocols h2 http/1.1` to the corresponding per-site TLS policy. A vhost list
replaces the global list; an absent list uses Apache's HTTP/1.1 default, including
on TLS sites. Plaintext remains HTTP/1 and qualifies only an effective HTTP/1
list/default. `ProtocolsHonorOrder On` or its absent default preserves server
preference. HTTP/2 requires enabled source TLS and source-bound module evidence
containing loaded `http2_module` and the qualified `mpm_event_module`, with no
conflicting MPM; a `LoadModule` line alone is insufficient. Other process models
need separate qualification. This bounded contract does not infer their behavior
from a module name or a different Apache version.

Only one declaration of each kind per scope qualifies. Repeats, reversed lists,
client ordering (`Off`), missing/extra/unknown protocol tokens, `h2c`, unsupported
scopes and unresolved conditions retain blocking gates, even when a local value
overrides an unsupported global declaration. Observed true wrappers can establish
effective scope while original source parents remain in discovery/report output.
Other TLS/cipher/mTLS/system-crypto and application gates remain independent.

Without the choice, conversion behavior is unchanged and protocol declarations
remain blocked. It does not apply to nginx or Apache fallback. Reports mark
recognized declarations `S_HTTP_PROTOCOL_COMPONENT`, with complete planning still
required, and bind emitted TLS policy (or the plaintext site) to its source rows.
Implicit defaults have no invented source row. The choice changes the deployment
hash, while module evidence remains bound into the source fingerprint.

Apache documents its [protocol list and inheritance](https://httpd.apache.org/docs/2.4/mod/core.html#protocols)
and [server/client ordering](https://httpd.apache.org/docs/2.4/mod/core.html#protocolshonororder).
The implemented schema intentionally exposes two known policies rather than
accepting arbitrary protocol strings.

## Regression coverage

Native TLS 1.2/1.3 tests exercise both policies on one listener, same-site aliases,
both client preference orders, single protocols, missing/unknown ALPN, cross-site
authority rejection, missing/unknown/unbound SNI, successful and refused reloads,
session invalidation and a slow ClientHello/unfinished second handshake stage.
Existing session-cohort, wildcard and H1/H2 suites remain regression requirements.

## Qualification on 5 November 2026

Full workspace checks passed 573 Rust tests (32 external cases ignored by
default), 51 Python tests, formatting, strict Clippy, binary builds, safety and
runtime dependency boundaries. Forty-seven selected fidelity tests passed as
the service identity with no capabilities in private networking. Seventeen use
real Apache, including the new TLS 1.2/1.3 negotiation comparison. That fixture
also positively distinguishes `ProtocolsHonorOrder Off` and reversed server
preference; these cannot be silently mapped to the native default.

The protocol fixture compares both client list orders, individual protocols,
no ALPN and incompatible offers against explicit HTTP/1-only and inherited dual
Apache sites. It sends synthetic requests only to owned fixture resources.
The target's actual execution cgroup capped memory at 256 MiB and CPU at one
core; peak memory was 29175808 bytes with no limit/OOM events. This is fixture
qualification, not a capacity result.

A sequential debug comparison with the previous TLS lifecycle artifact used
four frontend workers, fresh TLS connections, static 4-KiB bodies and concurrency
1/8/32. Both artifacts served all 1536 requests with correct payloads, no
rejections/partials, settled file descriptors and released transport quotas.
The Python driver and two-core CPU quota constrain this observation; one run
does not establish a throughput improvement or production capacity.

All eleven source/profile replays still select 130 sites and produce no complete
candidate. The most advanced profile has 66 partial native handler plans. Native
protocol support at that checkpoint had not waived any compiler gate. Public Apache remains active,
public Zubio inactive, and their installed binaries unchanged. The tested builds
are debug artifacts; production application and optimized release qualification
remain open.

## Compiler qualification on 5 November 2026

The subsequent compiler pass passed 580 Rust tests (33 external cases ignored
by default), 51 Python tests and the full format/Clippy/build/safety/boundary
checks. The target passed 55 selected cases, eighteen involving real Apache,
under the service identity with no capabilities and private networking. The new
generated-policy comparison freshly observes Apache's loaded modules with the
same source/module command in nonserving inventory mode, then checks TLS 1.2/1.3
negotiation and synthetic upstream payloads. Unsupported offers make no upstream
contact. Prior wildcard, listener, session, SNI and slow-handshake tests also pass.

The new internal observed-module inventory is excluded from serialized reports
and has a redacted Debug implementation. Full discovery checks caught and then
verified correction of an initial diagnostic leak; the failing run is retained.
No runtime parser or dependency was added.

A separate target CLI fixture uses a freshly observed five-module checkpoint,
exports `http_protocols = "http2_http1"` without starting a serving listener or
contacting an upstream, and rejects nine missing/wrong-contract, prefix and stale
input cases. Both target runs have a 256-MiB memory cap and no limit/OOM events;
the 55-case run peaked at 29200384 bytes, the CLI fixture at 29847552 bytes. These
measurements do not qualify production capacity.

All eleven earlier profiles produce identical reports. The twelfth adds only
the protocol contract, changes 68 recognized source evaluations (62 associated
with selected sites), and leaves five `h2c` declarations blocked. Three prior
planning failures now report their earlier protocol-scope failure instead of
a later charset-contract failure. Source reports/fingerprints remain identical.
The most advanced profile still has 66 partial native handler plans and no
complete candidate. Source cipher/TLS controls, filters/MIME magic, URL
authorization and application/resource/release qualification retain their gates.
Public Apache remains active; installed public binaries are unchanged.
