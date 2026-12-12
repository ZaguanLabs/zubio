# Explicit strict SNI migration policy

Status: operator-only conversion implemented. Native serving already requires
TLS SNI and H1 Host/H2 authority to select the same listener-bound site. This
change introduces no runtime switch, weaker TLS mode or request-time work.

## Behavioral choice

Apache's [SSLVHostSNIPolicy](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslvhostsnipolicy)
controls whether different virtual hosts can share a TLS connection. Its strict
mode rejects cross-vhost requests; secure and authonly compare selected TLS
settings; insecure permits reuse without those checks. A vendor backport may
provide the directive on an older version, so independently observe availability
rather than inferring it from the version string. The target's source observation
established that its guarded authonly directive is active.

An Apache deployment containing exclusively native selections may opt into:

```toml
sni_policy = "zubio_strict_sni_v1"
```

This top-level choice replaces **one literal global** SSLVHostSNIPolicy with
mandatory native same-site ownership. The supported source values are strict,
secure, authonly and insecure, case-insensitively. It deliberately rejects
cross-site connection reuse that a permissive source policy might allow, even
when certificates are identical or a certificate covers both names. H1/H2
requests for another owned site receive 421 before access checks, body admission
or upstream dispatch. Same-site aliases remain allowed. Missing/unknown SNI has
no default-site fallback; native TLS rejects it. Native plaintext/HTTPS isolation
and listener/name ownership remain mandatory.

This is a stronger migration policy with an observable compatibility difference,
not a claim that authonly and strict are equivalent. Clients may need a fresh TLS
connection for another site; qualify actual clients, applications and any
intermediary connection reuse before activation. Never change native isolation
to make a source comparison return 200.

## Conversion boundaries

Omission retains existing blockers. Unknown contract names, nginx and any
fallback selection fail the contract. Accept exactly one scalar declaration
with one literal known mode at effective global scope. Repeated declarations,
extra operands, variables, scoped/vhost/directory uses and unresolved conditions
remain blocking. A source-bound observed true IfDirective wrapper can establish
effective global scope; the original parent remains in discovery provenance.
Compute the eligible declaration once in a bounded source pass.

The report marks it S_NATIVE_SNI_POLICY and associates it with emitted sites;
it is not inactive source policy. No permissive configuration field is emitted.
The choice enters the deployment hash; it does not change the source fingerprint.
Keep prior profiles and stage a separately bound choice for review.

This contract does not qualify SSLVerifyClient, CA/client-authentication material,
SSLStrictSNIVHostCheck, protocols/ciphers, certificate references/renewal or any
other TLS/application policy. Such source rules keep their independent gates,
including a client-authentication directive in an otherwise isolated site.
The runtime does not implement mTLS by accepting this migration choice.

## Regression evidence

Compiler tests cover explicit opt-in/default rejection, every known mode,
unchanged emitted runtime behavior, original conditional provenance, unknown/
variable/duplicate/scoped policy, fallback/nginx rejection and independent TLS
authentication/cipher/protocol gates.

`tests/migration_runtime/sni_native.rs` uses two owned sites, aliases, shared or
different ephemeral certificates, GET/HEAD and spoofed identity headers. It checks
native H1 and persistent H2 cross-authority requests for all four source modes;
rejected requests do not contact the owned backend. Missing/unknown SNI is tested
with certificate-valid names so client name validation cannot mask the native
rejection. Four frontend workers are explicit in the compiled fixture.

The separately enabled real Apache comparison requires reviewed SSL, HTTP2 and
proxy modules with the directive available. It asserts both agreement under
strict/certificate-incompatible secure policy and the documented stricter native
result under permissive source modes. Apache's default-vhost behavior without a
matching SNI is recorded as a deliberate difference. No live site config,
certificate, application endpoint or production listener is used by this test.

Qualification on 5 November 2026: 551 Rust tests and 51 Python tests passed,
along with format, strict Clippy, binary builds, safety and dependency boundaries.
The thirty external fixtures ignored by default are reported separately. All
25 explicitly selected target tests passed as the service identity without
capabilities in private networking, including fifteen real Apache comparisons.
The new comparison covers 528 H1/H2 requests and sixteen rejected native TLS
handshakes across eight mode/certificate models. Backend counters match only
accepted requests. Its test ELF matches the full-check artifact.

A separate current CLI export used freshly observed target directive availability
and explicit module/SNI choices. Missing evidence, a mismatched module prefix,
stale source binding and missing/unknown SNI contracts were rejected. This CLI
proof starts no listener and dials no upstream. Live fixture accounting showed
the 256 MiB cap and no memory-limit/OOM events; it is not a production capacity
measurement.

All ten staging replays retain 130 selections and zero complete candidates. The
new opt-in profile changes only source rule 151's evaluation, clearing that
finding for 130 selected sites and six unselected source scopes. Source evidence,
fingerprint and every other rule evaluation are identical to the prior strongest
profile. It still has 66 partial native handler plans. Public Apache and public
executable identities remain unchanged; actual application and optimized release
qualification remain open.
