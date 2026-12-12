# Literal URL-local conversion for root HTTP proxies

Apache Location authorization executes independently of local PHP/file handling.
The native predicate is documented in [ADR_URL_LOCAL_ACCESS.md](ADR_URL_LOCAL_ACCESS.md).
A native site selection may opt into `url_local_policy='zubio_url_local_v1'`.
Omission preserves the previous converter behavior and serialized reports.

The initial subset requires one unchanged whole-root HTTP proxy, using the fixed
root planner or separately qualified literal proxy-path planner. Unix HTTP
upstreams use the fixed planner. Redirects, rewrites, exclusions, path replacement,
balancing, upgrades, static/PHP and mixed handlers are excluded. Apache's early
translation redirects can return before Location authorization; an unconditional
native guard would change those responses. This contract does not waive that
difference. References: [Apache sections and merging](https://httpd.apache.org/docs/2.4/sections.html),
[local provider](https://github.com/apache/httpd/blob/2.4.62/modules/aaa/mod_authz_host.c).

Every active Location must be an ordinary global or selected-vhost literal
canonical ASCII prefix, at most 1024 bytes. There must be 1..32 disjoint sections,
each containing exactly one `Require local` and optionally one `AuthMerging Off`.
Duplicate or overlapping prefixes, LocationMatch, wildcard/encoded prefixes,
nested/request-conditional sections, unknown children, additional providers,
negation, repeated requirements and other active authorization contexts reject
the whole site policy. Independently proven inactive filesystem sections are
excluded before qualification; unresolved Directory authorization is not waived.
Transparent observed module/directive wrappers remain discovery's responsibility.

The converter emits a site `url_access` array in source section order. Existing
client-IP conversion remains separate: source RemoteIP requires its explicit
trusted-proxy contract. Native loopback/self-address admission and IPv6 scopes,
strict target agreement, protected-resource policy and denial response formatting
remain native behavior and need application/client qualification.

The report's optional `mapped_scopes` lists the site IDs for which a source
occurrence has a qualified active translation. It is distinct from
`inactive_scopes` and fallback `retained_scopes`. A global rule may be mapped for
one site and remain blocking for another; original classification and source
parent are retained. Findings are suppressed only for that exact qualified site.
Once a candidate is emitted, `generated` points each section/Require/merging row
to its exact `sites[N].url_access[M]`. A qualified component alone does not imply
a complete site or emitted configuration. Without this opt-in the new field is
omitted, preserving existing report bytes.

Implementation uses one indexed scan of section children, at most 32 guards per
site and bounded disjoint-prefix comparisons. There is no source regex execution,
script evaluation, handler process, DNS lookup or socket contact. Native schema
validation also enforces the 4096-rule combined limit. Main compilation rechecks
the same complete proof used for per-site report mappings.

Regressions cover opt-in, provenance, shared global rules, both root planners,
changed paths, redirects, malformed/extra/nested authorization, budgets and
unrelated active environment/SSI gates. Native/real-Apache fixtures compare TCP
and Unix HTTP upstreams across literal, encoded and repeated-slash paths, prefix
neighbors, trailing slashes, GET/HEAD/empty POST and trusted/untrusted forwarding
headers. Backend accept counts prove that each denial makes zero upstream
contacts. A source-only redirect control demonstrates why mixed phases stay
excluded. The real fixture is ignored by default and must run unprivileged with
reviewed modules in private networking; default-suite success does not qualify it.

The 2026-11-05 candidate passed 604 default Rust tests (37 ignored), 51 Python
tests and all formatting, strict Clippy, safety and runtime-boundary checks.
Fidelity private-network qualification passed 83 targeted tests, including
22 real-Apache comparisons. The new real fixture made 600 comparison requests
over two upstream transports, including 84 denials with zero upstream dispatch,
and two source-only early-redirect controls. Tests ran as UID 969/GID 968 with
zero capabilities under a 256 MiB limit, one CPU and 256 tasks; peak cgroup memory
was 29,900,800 bytes without limit/OOM events. Test ELFs used a staged private
compatibility loader; native children used fidelity's loader/libc.

The independent target CLI fixture qualified a fresh eleven-module checkpoint,
source-bound directive observations, export with two mapped URL-local source rows
and eleven negative evidence/policy cases. It started no serving listener and
made no upstream contact. Its 256 MiB/one-CPU/64-task scope peaked at 30,474,240
bytes without limit/OOM events. No public binary or service transition occurred.

All twelve prior 130-site reports remained byte-identical: 65/66 partial handler
plans and no complete candidates. A thirteenth profile opted only the real root
proxy into this contract. It remained blocked at inherited Directory rule 262,
whose `Require method` policy needs separate phase qualification; no URL-local
source row was marked mapped. That stricter opted-in trial had 65 partial handler
plans, distinct from the unchanged 66-plan protocol profile. This is not an
all-site deployment candidate or application authorization qualification.

The subsequent [physical directory method proof](ADR_PROXY_METHOD_DIRECTORIES.md)
qualifies that particular inherited section, allowing the URL-local rows to map
for the real proxy while retaining its remaining SSI/environment/cohort gates.

Only the offline migrator changed. The daemon's exact SHA-256 remained
`5dd5a23efabc073eb6e51d443212d2732a88456ae5b80846eefc2f6837116e7c`,
so the preceding bounded URL-local benchmark applies to that same native
artifact. No optimized/reproducible release or production capacity is qualified.
