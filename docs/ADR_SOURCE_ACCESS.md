# Source address-policy conversion

Status: implemented; checkpoint validation is recorded in PROGRESS.md. This extends fixed-root
HTTP proxy conversion; it does not qualify static/PHP files, authentication or
real production sites.

Apache's literal IP provider authorizes when a listed address/network matches.
Its authorization containers, other providers and merging have separate semantics.
[Apache IP authorization](https://httpd.apache.org/docs/2.4/mod/mod_authz_host.html),
[authorization merging](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html#authmerging).

nginx evaluates address rules in order, and a local allow/deny list replaces the
inherited list as a whole. Unmatched address checks decline to authorize/deny;
with no other authorization handler this leaves access allowed. Other handlers
and satisfy policies require separate analysis.
[nginx access module](https://nginx.org/en/docs/http/ngx_http_access_module.html).

## Supported source boundary

Apache native proxies may have one site-local literal root `<Location />` with
explicit `AuthMerging Off` and exactly one `Require all granted`, `Require all
denied` or `Require ip` containing full literal IP addresses/CIDRs. The IP list
uses OR semantics. Canonicalize host bits in CIDRs. Partial IPv4, dotted masks,
DNS/local/forward-DNS, expressions, negation, repeated providers, authorization
containers, method restrictions, global/overlapping/matched Location sections and
merged authorization remain blockers. Directory/Files and `.htaccess` policy
are not waived by recognizing this Location subset.

nginx native proxies accept literal `allow`/`deny` IP/CIDR/`all` lists inherited
through the known HTTP/server/root-location levels. Local arrays replace parent
arrays across both address families, in source occurrence order. Optional
`satisfy all` is a checked scalar; duplicates, `satisfy any`, Unix-peer rules,
authentication/subrequests, variables and other unrepresented policies block.
An `allow` rule without a following catch-all deny is not a whitelist.

Source Real-IP/trusted-proxy changes are not silently translated. Native guards
use the observed socket peer; HTTP forwarding fields do not select that peer.
Explicit IPv4-mapped IPv6 literals remain blocked. The runtime normalizes mapped
socket peers to IPv4 before native access checks; generated mapped-only IPv6
networks are omitted because those addresses are outside that normalized IPv6
peer domain. Ordinary IPv4 and IPv6 policies remain separate. Actual listener/
module/proxy chains and their identity behavior still need site qualification.

## Preserve ordered decisions within finite work

The native guard gives deny matches precedence and optionally applies an allow
list. Copying nginx arrays into those fields would change overlapping decisions.
Instead, independently partition the IPv4 and IPv6 address spaces into ordered
inclusive ranges. Assign a range's decision only on its first matching source
rule. Remaining ranges default to allowed after the supported source context has
excluded other authorization handlers. Merge adjacent equal decisions before
rendering canonical CIDRs with the already reviewed IpNet subnet iterators.

Compare three exact native strategies: allow-only, deny-only and mixed lists.
For the mixed strategy, cover explicit positive source networks and the enclosing
prefix of unmatched default-allowed ranges, then subtract only final denied
portions inside that cover. Every final allowed peer remains covered and every
unwanted covered peer has a deny match. Choose the smallest qualified output;
this bounded strategy is not a global CIDR minimizer. Never approximate, broaden
or truncate a policy to fit. Bound effective nginx rules to 256, intermediate
segments to 1024 per family, and combined emitted networks to 256. Apache permits
at most 256 IP/network arguments. These are additional to discovery and rule/site
association budgets; provenance membership uses ordered sets so inherited rule
counts do not create a quadratic mapping pass. Inclusive boundary arithmetic uses
checked addition/subtraction; rendering stops when its output budget is exceeded.

Generated route access tables are present even for an explicitly unrestricted
source policy, so source-to-output pointers name a real TOML table. Report code
`S_ACCESS_SUBSET` marks recognition, with effective checks still required;
`E_ACCESS_SCOPE`, `E_ACCESS_MERGE`, `E_ACCESS_POLICY`, `E_ACCESS_NETWORK` and
`E_ACCESS_BUDGET` explain semantic failures. Unrecognized rules keep their
existing located blocker. Fallback scopes retain their Apache policy and do
not gain these native guards.

## Qualification contract

- Compare the ordered compiler with an independent first-match oracle over
  overlapping, boundary and varied IPv4/IPv6 inputs. Verify default allow,
  normalized networks and input/output expansion limits.
- Test strict source contexts, inheritance, duplicate/unsupported authorization,
  no generated output on failure and real generated access-table pointers.
- Run the reviewed isolated Apache/nginx fixtures with real bound loopback peers
  over both TCP and Unix HTTP backends. Require expected authorization statuses,
  unchanged backend counts for denials, identical allowed-response bytes and
  resistance to spoofed forwarding headers. Cover IPv6 where available.
- Keep denial-page differences explicit: `zubio_strict_v1` chooses generic error
  responses. Matching deny status and absent backend admission prove this access
  decision boundary, not body/header equivalence of source error pages. The
  strict verifier must continue to report such body differences, not hide them.
- Pass the normal ownership safety, full tests, formatting/lint, release and
  dependency gates. Keep actual site/application/security qualification open.

The real-source fixture covers 13 scenarios over each backend transport: 26
source/candidate pairs and 86 paired peer cases (172 requests). It uses reviewed
isolated Apache 2.4.68 and nginx 1.30.4 binaries, with plain loopback frontends
and TCP/Unix HTTP backends. It qualifies these controlled address decisions;
deployed module combinations, TLS frontends and actual applications remain open.

Reviewed the supplied Apache 2.4.69 `modules/aaa/mod_authz_host.c` and nginx
1.30.5 `src/http/modules/ngx_http_access_module.c` for provider decisions, ordered
address checks, IPv4-mapped handling and array inheritance. Source code, comments,
samples and tests were not copied or translated. IpNet's existing safe subnet
iterators are reused; no dependency/feature, parser or owned unsafe code is added.
