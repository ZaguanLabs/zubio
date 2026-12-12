# Explicit HTTP-01 overlay for native redirect sites

Certificate issuance and renewal remain external to the daemon. Native HTTPS
transport binding still rejects plaintext before its handlers. The migration
profile can explicitly add an HTTP challenge exception on separate plaintext
redirect selections:

```toml
acme_http01 = { policy = "zubio_acme_http01_v1", root = "/var/lib/zubio-acme/acme-http01", scopes = [12, 34] }
```

Scope numbers belong to the exact captured source fingerprint. The contract is
Apache-only and requires exclusively native selections, 1..128 distinct selected
HTTP scopes, and an absolute purpose-only directory named `acme-http01` or
`acme-challenge`. Each qualifying plan must have exactly one whole-root redirect,
without application handlers, competing routes or site authorization. Unknown
source policy continues to block emission. The overlay does not convert a
partial plan into a ready application.

The compiler appends a more specific `/.well-known/acme-challenge/` static route
with prefix stripping, `text/plain` fallback and `Cache-Control: no-store`, and
explicitly permits that well-known prefix. Existing redirect indexes and source
provenance remain unchanged. The existing native file handler enforces GET/HEAD,
mandatory script and secret denial, confined no-follow opens, framing limits,
admission quotas and transfer deadlines. It introduces no ACME client, application
backend, dynamic renderer, writable HTTP method or external executable.

Provision the directory for a privileged external certificate producer, with
read/traverse access for Zubio and no write access for the serving identity. Keep
keys, configuration, application content and runtime state outside this directory.
The producer must remove its tokens after validation. Verify creation, GET/HEAD,
deletion, method rejection and symlink/source denial inside the actual service
sandbox. Unselected sites retain their previous behavior.

A private-port token test establishes local serving behavior. It cannot establish
external CA reachability on public port 80. Qualify public DNS/firewall/CDN routing,
the external webroot profile, renewal hooks, atomic certificate/key publication
and transactional reload separately before retiring the old renewal workflow.
Production certificate material must remain unchanged during staging/dry runs.
