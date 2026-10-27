# Fixed candidate: live CoreX and public API association

28 October 2026. **Three bounded real-model streaming checks pass:** the existing
public TLS origin, fixed Zubio to its selected active TCP member, and fixed Zubio
to the separate existing Unix instance. This adds current live evidence; the
earlier unclassified Unix/H2 failure retains its unknown cause.

Application source `72d2562c914f1d1e72a3ba03de685cfa5f44be85`; reproduced executable
SHA-256 `11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
No implementation, importer, dependency or existing test changes occur.

## Actual deployment association

The current public API vhost balances two TCP members. The Unix socket used in
earlier tests belongs to a third instance, which is outside that public balancer.
All three running executables match the previously inspected CoreX SHA-256
`2129aa3d57d678b14fa39e6373ffd79ca34a329d4da7c01b7b89b3b5672a202e`.
Before/after guards bind process/start identities, actual owned TCP listeners,
the third instance's owned Unix socket and its unchanged inode/mode/ownership.
The existing CoreX build/source-provenance limitation remains.

Normal-chain/name-verified public-edge and direct TLS-origin health responses
identify different members from the configured pair. Apache replaces an incoming
client backend-marker value with its selected worker marker. The real origin
inference identifies one member; its subsequent health request identifies the
other, over the same frontend H2 connection. Native TCP then explicitly selects
the member that served that inference. This corroborates the observed public
route/member association; it does not test every possible route or give the third
Unix instance a public-balancer role.

## Predeclared scope and results

Use the authorized credential through stdin only and request
`fireworks/deepseek-v4p1-flash-1017`, at most 32 completion tokens per inference.
Predeclare three real requests, no retries and stop on first failure. Qualify the
adapted client against the existing owned synthetic provider first, with zero
real inferences. Native frontends are temporary non-root loopback processes using
explicit fixture certificate trust; the original TLS origin uses the normal
public CA bundle/name checks. No certificate bypass is used.

| Scope | Strict SSE result | Reported completion tokens | Persistence |
|---|---|---|---|
| Existing public TLS origin | Pass | 25 | Same frontend H2 connection for stream and health; different balancer members |
| Fixed Zubio → selected active TCP member | Pass | 25 | One frontend connection; one upstream connect and one reuse |
| Fixed Zubio → third instance's Unix socket | Pass | 24 | One frontend connection; one upstream connect and one reuse |

Each check requires the exact eight-byte answer, stop/usage/DONE, incremental
content observed in actual stdout reads, H2 negotiation and completed health on
the same frontend connection. The SSE parser and the H2 client's feed/result
verdicts remain unchanged; AST comparison verifies those methods. The private
adapter adds a fixed public-origin destination option and configured-worker
header metadata. It preserves normal certificate/name validation and the strict
oracle. Native status separately requires two completed responses, zero partial/
active/spool reservations, one upstream connect/reuse and no connect failures.

The three calls report 126 prompt and 74 completion tokens in total. These are
reported usage values, not a billing assertion. Raw model reasoning/answer bodies
and the credential are not retained. Protected reports contain counts, timing,
hashes, predicates and usage. All three checks pass their original verdicts.

## Cleanup and limits

No CoreX/Apache service, socket, permission or production configuration changes.
No persistent sixth canary is added. Both native test frontends stop gracefully;
synthetic/public/native temporary roots are removed. A fresh query finds zero
owned temporary roots/frontends. Before/after source/process/socket guards match,
and all five existing canaries retain readiness, installed hashes and generations.
The retained-file credential scan passes. Protected inputs/results and the
36-file evidence manifest are under `private/mvp-live-corex-72d2562/`.

These instances have the same executable but different deployment roles/state.
**This is not a transport-only benchmark or a capacity/reliability claim.** The
public inference covers one selected active member; the other member's health is
observed. The existing [controlled three-way benchmark](MVP_FIXED_COREX_BENCHMARK.md)
and [crash/rebind cohort](MVP_UAT_COREX_STREAM_RESTART.md#fixed-executable-repeat)
retain their separate controlled scopes. No production CoreX restart is tested.

Successful current checks do not recover the missing predicate from the earlier
[unclassified probe](MVP_UAT_COREX_HTTP2.md). Keep that finding open. Remaining
release work includes agreed sustained workloads/budgets, representative owner
workflows, final service/socket identities and renewal, independent review and
authorized public cutover/inverse/observation. The source MVP remains feature-
complete for UAT; no new feature or automatic-conversion prerequisite follows.
