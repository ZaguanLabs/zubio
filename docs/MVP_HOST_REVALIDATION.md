# Host revalidation after resuming qualification

29 October 2026. **The target environment changed while qualification was
waiting on owner inputs.** Preserve earlier receipts with their original runtime,
source and process identities. No new source MVP defect is established.
The later [private balancing update](MVP_NEXTJS_BALANCED_PRIVATE_CANARY.md)
supersedes the single-member state below with scoped current-build checks and
an exact private inverse; the observations below remain the initial drift record.

All five private units report ready at generation 1, active/running, disabled at
boot and zero automatic restarts. Each retains the fixed Zubio executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
Service identities are unchanged. Readiness is not backend/application acceptance.

## Changed environment

| Boundary | Fresh observation |
|---|---|
| Apache process | Different master PID/start identity; stable during inspection |
| Apache executable | Running/disk hashes agree, but differ from prior qualification; current SHA-256 `1f1a91cd3137714a4e2349dd90a7a7de81f6295f5a53deb1ff43bbf35803d292` |
| Package/version | Apache 2.4.62 (AlmaLinux), `httpd-core-2.4.62-13.el9_8.9.x86_64` |
| Package verification | `rpm -V --noscripts httpd-core` exits 1 and reports three configuration differences, no executable-file difference. This is not clean verification or independent provenance/security approval |
| Includes | Native syntax/include dump succeeds with the running invocation argument; 147 paths versus 145 previously. Of the earlier paths, 143 hashes match, two change, none disappear; two staging-vhost paths are added |
| Production Next.js | Selected public TLS vhost now defines a four-member Apache balancer with by-request scheduling and failure-status policy; four corresponding loopback listeners exist. Actual member distribution and build equivalence are unproved |
| Private Next.js | Existing private Apache endpoint still selects the original single member and records a superseded source hash |
| Proposed ingress | Persistent firewall source matches the prepared baseline; 8443 stays unbound |

The changed existing paths are the selected Next.js vhost and an unselected site's
file. Actual paths/names/process identities and hashes stay protected. Do not
silently replace old guards with a blanket compatibility claim.

## Scoped static repeat

Twelve read-only requests pass without configuration, service or reload changes:

- Five paired direct-Apache-origin/private-canary H1 cases: root GET, root HEAD,
  16-byte root range, protected-path HEAD and TLS-1.2 root GET. Other H1 cases use
  TLS 1.3. Require explicit statuses, exact body hashes and nine matching selected
  representation headers. The root retains its original 66,810-byte hash.
- One root request per path over H2: normal chain/hostname verification, 200 and
  exact root bytes. Use public trust for the origin and the existing explicit test
  chain for the canary, without verification bypass or public-edge cache substitution.

This is a fresh static smoke corpus, not a repeat of the entire earlier browser,
security/load corpus or qualification of other applications. Preserve a local
preparation failure that assumes a literal address in a wildcard vhost; it stops
before remote requests. Correct input uses the observed interface address.

## Remaining M6 consequence

The first public packet remains **unapplied**. Review the changed environment and
bind final guards to current evidence before an authorized window; retain old
guards as historical evidence.

The Next.js canary remains a private single-member test path, **unqualified for
the current production site's complete fallback profile**. Review/update only its
private Apache backend to retain the current balancing policy, then qualify the
actual serving builds/endpoints and workflows. Preserve earlier encoded-separator
and supplemental RSC exclusions. The existing whole-site Apache fallback is the
boundary; no Zubio balancer or automatic-conversion extension is required.

Owner workload targets/workflow fixtures, Cloudflare state, independent review,
production renewal/watcher and authorized public switch/inverse/observation remain
open. Resume alone does not supply those decisions. Protected read-only receipts
are under `private/mvp-release-hold/resume-20261029/`.
