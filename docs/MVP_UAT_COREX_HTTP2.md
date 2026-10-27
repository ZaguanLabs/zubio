# Live CoreX HTTP/2 streaming observations

27 October 2026. The reproduced MVP executable has successful selected-model
H2 streaming observations over TCP and Unix upstreams. **One initial Unix probe
failed a strict final assertion and remains failed/unclassified.** A subsequent
Unix-only probe and three bounded recurrence probes pass unchanged assertions;
they do not erase the earlier failure or establish reliability.

Application revision: `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.
Executable SHA-256:
`1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e`.
Read-only guards establish the same CoreX executable, PID/start identity and
owned TCP/Unix listeners before and after. Direct persistent health/version
responses remain identical. The dirty-build/source limitation and unproven
public-API instance association remain as documented in
[CoreX qualification](COREX_QUALIFICATION.md).

## Bounded results

Use six real inferences total across these recorded runs with user-selected
`fireworks/deepseek-v4p1-flash-1017`, requesting at most 32 completion tokens each.
Each uses a temporary non-root loopback Zubio TLS/H2 frontend, fixed upstream
transport, explicit fixture trust and hostname verification. No CoreX process,
socket, permissions or production configuration is changed.

| Probe | Result |
|---|---|
| Initial TCP | Pass: exact eight-byte answer, stop/usage/DONE and observed incremental content; 23 reported completion tokens. |
| Initial Unix | Fail: client reaches its done phase but fails an assertion. The original diagnostic does not identify the wire/SSE/answer/usage/timing predicate; cause and token usage remain unclassified. |
| Targeted Unix follow-up | Pass with unchanged assertions: exact answer, stop/usage/DONE and observed incremental content; 27 reported completion tokens. Diagnostic reporting expands without altering the oracle. |
| Bounded Unix recurrence probes | Three passes with unchanged assertions: exact answer, stop/usage/DONE and observed incremental content; 23, 22 and 26 reported completion tokens. The predeclared maximum was three probes, stopping on the first failure; none failed. |

The [six-row export](MVP_UAT_COREX_HTTP2_RESULTS.csv) retains all probes.
Blank fields were not recorded, not zero. The first two-probe run remains failed.
Neither provider behavior nor a Zubio defect is established as its Unix failure's
cause. The bounded investigation adds failure-only wire/SSE/timing predicates
and records native status before the unchanged verdict. The failure does not
recur, so its missing original predicate remains unknown. Further localization
is needed before attributing a server defect or clearing this finding.

For all five successful probes, curl negotiates H2 and opens one frontend connection
for the POST, then zero new connections for health. These are transfer-specific
[curl connection counters](https://curl.se/docs/manpage.html#--write-out).
Each native pool separately records one connect, one reuse and two completed
responses, with no waiters/connect failures/active requests/spool reservations.
Frontend and upstream observations retain their distinct counter scopes.
The recurrence probes each retain one idle upstream connection and 196,608 bytes
of buffer reservation before shutdown; these are live-pool observations, not a
claim of zero buffer reservation at that point. All owned processes then stop.

## Client and cleanup evidence

Qualify the client first against delayed synthetic SSE over the target curl/H2
stack. The original, diagnostic and expanded diagnostic clients pass. AST
comparison verifies the expanded client changes only exception metadata;
the controller moves the unchanged verdict after status collection.
Negative controls reject coalesced content/DONE as
incremental evidence, wrong protocol, a new health connection, wrong answer and
missing terminal. Actual stdout-read identities are attached to parsed events;
splitting parser events does not fabricate incremental timing.

Reuse the existing strict SSE parser with bounded bytes/events/time and no
redirects/retries/environment proxies. The key enters only SSH/curl stdin;
it does not enter argv or files. Reports retain bounded metadata, counts, timing
and hashes, without raw reasoning or response bodies.

All owned frontends and synthetic-provider workers stop and temporary roots are
removed. A fresh query finds zero owned test namespaces. CoreX identity and
persistence match before/after; retained files contain no API key. Evidence is
under ignored `private/mvp-acceptance-c77e42a/corex-h2/`. Result SHA-256s:

- Initial mixed-result run: `a9b42f167d489ba3efc5676271fa73b00670601ae970fd21ca2f38b0b04feab5`.
- Unix follow-up: `219e64abc4d1b9b68eb466a61a4d755389ae55f9f7ccd8992648c1495a716477`.

The separate recurrence supplement is under ignored
`private/mvp-acceptance-c77e42a/corex-h2-recurrence/`. All three before guards
match the final read-only identity and persistent-health guards. Fresh cleanup
finds zero owned namespaces; retained files contain no API key. Result SHA-256s:

- Probe 1: `8b51617456ebecc7a3ee3194719fc5eeea6828e99c4d606e293f8a9eafaf6fd6`.
- Probe 2: `c6ade97300a97faeef8bf68469ddc52ff2b67212ac2d12d18064527520883f64`.
- Probe 3: `2ef77f7de383ca755b9ad980ee30b596ec8bf70f38fbe842af72bd6c5039a992`.

This adds H2 success witnesses and a retained acceptance finding without server,
importer, existing test or security implementation changes. The unresolved
probe, actual workflows, sustained streaming/restart load, accepted budgets,
independent review and final deployment/cutover remain open.


## Later fixed-candidate live cohort

The separate [fixed live cohort](MVP_FIXED_COREX_LIVE.md) uses source `72d2562`'s
reproduced executable and passes three real-model streams, with current public
API member association and separate native TCP/Unix instance scopes. It preserves
the parser/feed/result verdicts and retains normal trust/name verification.
The original failed run above remains failed/unclassified; new success witnesses
do not recover its missing predicate or retroactively qualify the old artifact.
