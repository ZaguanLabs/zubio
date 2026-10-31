# First public site: conditional deployment packet

28 October 2026. **Prepared, not applied or approved for public activation.**
The fixed MVP remains feature-complete for UAT. This is category 2 deployment
qualification, not another feature or importer milestone. All five private
canaries remain available; see the [completion audit](MVP_COMPLETION_AUDIT.md).
The [29 October revalidation](MVP_HOST_REVALIDATION.md) records a changed Apache
executable and include inventory, plus a passing bounded static repeat. Earlier
master/binary/configuration guards must not be reused as current identities.

## Proposed result

Start with the selected static HTML site, through explicit whole-site Apache
fallback. Proposed traffic path:

```text
visitor HTTPS :443 → Cloudflare → Zubio origin :8443 → Apache loopback :18081
```

Apache retains its shared public 80/443 listeners and all other sites. A separate
`zubio-site1` unit/config/runtime uses the qualified locked `zubio` account and
the pinned executable; the existing `zubio-canary-site1` is untouched. No bind
capability is needed for 8443. Native static replacement, other sites and global
Apache listener replacement are outside this first switch.

Cloudflare documents destination-port overrides on all plans. A port-only
Origin Rule can leave the hostname, DNS destination and SNI untouched; later
matching rules can override the same setting. The actual zone must therefore be
reviewed before choosing rule placement. [Origin Rules](https://developers.cloudflare.com/rules/origin-rules/),
[parameters](https://developers.cloudflare.com/rules/origin-rules/parameters/).

## Observed host state

Read-only inspection and one removed private test fixture establish:

| Item | Result / limit |
|---|---|
| Runtime | Fixed source `72d2562`; reproduced executable SHA-256 `11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3` |
| Listener | Apache owns shared 80/443; 8443 is free at inspection, not reserved |
| Firewall | Active custom input-filter service loads `/etc/nftables/fidelity-input.nft`; input policy drops unaccepted traffic and has no 8443 allowance. Inactive firewalld/nftables service names do not mean filtering is absent |
| Certificate | Existing selected single-host public certificate, valid 23 October 2026–21 January 2027; public metadata and key metadata only inspected |
| Renewal | Certbot 3.1.0, existing webroot lineage, enabled/active renewal timer; latest renewal service failed. The bounded journal marks this selected lineage not due and contains no selected-lineage failure; it proves no successful renewal for this site |
| Existing hooks | Four executable Apache deploy hooks recorded by hash/selected behavior; none mentions Zubio. Preserve them |
| TLS symlinks | Native `check`/`doctor` pass as `zubio` against symlinks to its installed private test leaf/key; temporary links/config removed, original config/manifest and generation retained |

The symlink check proves loading/preflight only. It does not prove production-key
access, atomic Certbot rotation, real issuance or renewal alerting. No production
key bytes are read/copied into the packet; no certificate issuance/dry-run occurs.
The later [Certbot storage/hook rehearsal](MVP_CERTBOT_RENEWAL_REHEARSAL.md) now
passes actual installed storage/link replacement and an adapted hook's successful,
failed and inverse reloads using disposable test material. Real renewal and final
production paths remain separate.

## Protected review materials

Ignored `private/mvp-first-public/` contains actual paths, addresses and receipts:

- `proposed-zubio.toml` and `configuration-review.diff`: one public IPv4 listener
  on 8443, existing private Apache backend, actual fullchain/key symlink paths,
  separate runtime. Finite limits are inherited private test values, **not
  accepted production budgets**.
- `proposed-zubio-site1.service` and `unit-review.diff`: independent unit with the
  qualified identity and existing sandbox/empty capabilities/OS ceilings.
- `proposed-origin-rule.json`: exact selected hostname plus HTTPS, destination
  port only, **disabled**. No ruleset replacement or Host/SNI/DNS override.
- `proposed-renewal-hook.py`: exact selected-lineage match, reload only the new
  unit, exit nonzero on command failure. An adapted test hook is now qualified;
  the public hook remains uninstalled/unexecuted. Certbot logs hook failure
  without raising it to its caller; do not infer reload success from renewal status.
- Inspection/preflight receipts and a SHA-256 evidence manifest. Structural
  packet checks are not native final-path or Cloudflare API validation.

The separate protected `private/mvp-public-ingress/` packet now contains the
actual firewall baseline/candidate, two-addition diff, official public IP-list
response/provenance and native validation receipt. Both candidate and exact
baseline inverse pass installed nftables 1.0.9 `--check --file -` on fidelity.
The entire stateless kernel ruleset snapshot and persistent file remain unchanged;
8443 stays unbound. This is command validation, not an ingress/reachability test.
[nftables check semantics](https://www.netfilter.org/projects/nftables/manpage.html).

The candidate adds an interval set containing 15 IPv4 prefixes fetched from the
official unauthenticated Cloudflare IP-list API, plus one rule matching the
selected public interface, destination IPv4 address and TCP port 8443. Removing
exactly those additions recovers the original file bytes. Existing IPv6, default
drop, management/VPN/container and other-table policies remain intact. Refresh
and review the prefix snapshot before activation; no updater is installed.
Cloudflare source ranges are shared across customers, so this source filter
does not authenticate the owning zone. Preserve TLS/authority checks and review
actual account routing. [Cloudflare origin IP guidance](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/),
[public IP-list API](https://api.cloudflare.com/client/v4/ips).

## Minimum work before activation

This is a limited test deployment after functional acceptance, with finite limits,
monitoring and a rehearsed inverse. Numerical throughput/latency targets and
comparative benchmarks are deferred to later capacity qualification before
widening traffic. This does not waive TLS, resource/security safeguards,
independent review or explicit public-change authorization.

1. **Review actual Cloudflare state.** Obtain a protected snapshot of proxied DNS,
   selected origin address/family, SSL mode and matching Origin/Page/Configuration
   Rules, Workers and other routing. Require verified origin TLS under Full
   (strict); do not downgrade validation or change unrelated zone policy. The
   proposed IPv4-only listener cannot serve an IPv6 origin selection. Confirm
   that only this hostname reaches the intended address. Account state and rule
   conflicts remain unknown. [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/).
2. **Approve the concrete service/ingress diff.** Retain fixed binary identity,
   existing private backend and sandbox. Review finite native/OS resource limits,
   boot enablement and journal retention. Through the existing firewall owner,
   review the prepared persistent, destination/interface-specific 8443 allowance
   restricted to current verified Cloudflare source networks. Preserve IPv6 policy, SSH,
   VPN/container and deny chains. Do not open 8443 universally, flush rules or
   introduce a competing firewall manager. Candidate and inverse native checks
   now pass; recheck current source hashes, address/interface, source networks and
   syntax immediately before any authorized apply. The owner unit's ExecStop
   deletes its filter table: **do not stop/restart that unit** to apply this change.
   Use its reviewed single `nft -f` batch and preserve original file metadata.
3. **Qualify certificate access and renewal.** Save selected metadata/ACLs and
   resolved lineage targets for the inverse. Proposed access: execute-only named
   account ACLs on the two restricted traversal parents, root-owned selected key
   with `zubio` group and mode 0640, no group write/world read. Re-evaluate actual
   parent metadata first; do not broaden entire live/archive trees. Installed
   Certbot storage source preserves a renewed private key's previous group and
   permitted mode bits; file ACL inheritance is not assumed. Test actual-account
   readability and denial of writes/unrelated secrets. Preserve existing hooks
   and webroot challenge handling; install the narrowly matched new hook only
   with the approved unit. The disposable storage/access/reload/inverse exercise
   now passes; qualify actual production paths, then arrange an explicitly
   authorized real renewal test and an
   attributable expiry/hook-failure watcher. An enabled timer alone is inadequate.
   [Certbot certificate permissions and renewal hooks](https://eff-certbot.readthedocs.io/en/stable/using.html).
4. **Finish the scoped release decision.** Obtain independent review for the
   pinned artifact and this deployment profile, owner site acceptance, finite
   admission/body/spool/OS limits, functional failure/health rollback triggers,
   observation window and named rollback operator. Numerical throughput/latency
   targets are not prerequisites for this limited trial. Preserve existing
   failed/unclassified evidence. Dynamic-site account workflows are not added prerequisites for this static-only switch; they remain
   required for their later sites. Apache reload approval covers the approved
   private work and does not approve this public route/firewall change.

## Apply and verify after those gates and explicit authorization

Recheck hashes, certificate dates/targets, unit identity, backend readiness and
8443 ownership immediately before applying the reviewed packet. Install the
root-owned config/unit/hook/access changes and verify the unit definition. Start
only the new unit with external ingress still closed: systemd creates its private
RuntimeDirectory before running the existing `check`/`doctor` ExecStartPre commands
as the service account, before binding. A failed preflight must prevent startup.
Repeat manual account preflight after runtime creation. Verify fresh hostname/chain-checked TLS 1.2/1.3,
H1/H2 and the existing first-site corpus locally; check unknown-host/SNI denial,
redirects, protected paths, limits, idle counters and journal errors. Never use
TLS verification bypass as an acceptance workaround.

Apply the approved narrow ingress change and verify the allowed/denied paths.
Create the reviewed exact-host rule disabled; record its identifier and surrounding
rule order. Activate only that rule, leaving public URL port 443. Confirm rule
propagation and an actual uncached origin request using Cloudflare tracing plus
Zubio request/counter evidence; an edge cache hit cannot prove Zubio served it.
Compare the approved corpus, redirects, validators, headers and cache behavior
through the edge separately from the direct Apache origin. The effect of an
origin-only port override on the actual cache configuration is unqualified.

Observe only this site for the agreed window, functional checks and finite limits.
A deployment is not accepted merely because its first request succeeds. Enable the new unit at boot
only as part of the reviewed persistent deployment; record its exact prior state.

## Inverse and acceptance

For TLS/integrity/security failure, unhealthy readiness, broken accepted workflows
or a violated deployment limit, disable **only the new rule**, confirm fresh
origin-bound traffic again reaches Apache 443, and verify the original public corpus. Keep Zubio running
long enough for propagated/in-flight origin connections to drain. Then stop and
disable the new unit, restore only its added ingress/config/hook and selected
certificate permissions/ACLs from the guarded snapshot. Preserve renewal-managed
certificate contents: do not restore stale symlink targets over a genuine renewal.
Keep the old Apache hooks and all five private canaries intact.
Apply the firewall inverse through the same reviewed batch path. Existing
established-connection acceptance remains: restoring the old filter is not a
connection-kill operation. Drain/stop the candidate as ordered above, without
flushing conntrack or affecting other services.

Record propagation, interruption, restored listener ownership, real certificate
identity and the baseline recovery window. Exercise forward → inverse → forward
under the approved window before calling this site's public rollout accepted.
Until then, the packet is conditional and M6 remains open. The existing
[rollback policy](ROLLBACK.md#authorized-progression) governs activation.
