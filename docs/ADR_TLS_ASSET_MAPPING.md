# Explicit TLS asset relocation during Apache migration

Apache certificate stores can be inaccessible to Zubio's unprivileged service.
The migrator previously emitted source paths verbatim. Native Apache selections
may now supply `[sites.tls]` with `asset_policy='zubio_tls_assets_v1'`, exact
`source_certificate`, `source_key`, optional `source_chain_certificate`, and
approved target `certificate`, `key`, optional `chain_certificate` paths.

The source fields must match the effective literal source declarations exactly,
including vhost overrides. The optional chain must be present on both sides or
absent on both sides. Paths must be absolute UTF-8 file paths without control
bytes, empty/dot components or colliding target roles. Unknown fields/policies,
plaintext source sites, nginx and Apache fallback selections remain blocked.
Omission preserves existing configuration and report bytes.

This relocates resources only. Source discovery, fingerprints, directive IDs,
effective TLS activation, certificate declaration parsing, listener cohorts,
strict SNI, ALPN, ciphers and client authentication keep their existing checks.
Original certificate rules point to the real emitted native TLS fields; they
are not marked inactive. Deployment and candidate hashes bind the mapping.
The report includes an explicit provisioning and renewal qualification notice.

The converter neither copies secrets nor reads inaccessible source assets to
compare their contents. An operator must provision approved copies privately,
record byte identity separately, and test native preflight under the service's
actual filesystem view and identity. Root preflight alone is insufficient.
Native preflight still checks target certificate/key/chain material and site
identity. No insecure TLS mode or automatic permission change is introduced.

For deployment, create a separate private, service-readable certificate store,
copy the approved pair/chain with narrowly scoped permissions, compare bytes
without displaying secrets, and bind its paths explicitly. Keep Apache's files
and permissions intact. Qualification fixtures use owned keys; actual key
access, expiry, verified handshakes, renewal publication and transactional
reload must be checked for the target store. Renewal is external and must update
all required assets before invoking the ordinary validated reload workflow.
An immutable proof copy is not an operational renewal integration.

Regression coverage includes source-path mismatch, chain omission/addition,
unsafe paths, source policy gates, native invalid/missing keys, and verified
TLS 1.2/1.3 handshakes with two SNI owners and both HTTP protocol policies.
An opt-in Apache comparison serves the original owned files while Zubio serves
their relocated copies. This does not qualify production applications.
