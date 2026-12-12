# Authorization field admission and unused environment captures

The Apache comparison found a credential interpretation difference: Apache
2.4.62 joins duplicate Authorization fields into a comma-separated value, while
the previous native proxy forwarded separate occurrences. Applications can treat
those representations differently. No application-specific exploit is claimed.

Native shared admission now rejects more than one Authorization field with 400,
before site selection, authentication, body/100-continue, filesystem or upstream
work. This applies to H1/H2 and all handlers, including delegated sites, without
an enable switch. It counts field occurrences, not commas: a single Digest value
with comma-separated parameters remains opaque and valid for forwarding. It
does not validate application authentication schemes or split/rejoin credentials.
Relevant semantics: [RFC 9110 field order/combining](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3),
[Authorization](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.6.2).

The separate per-selection `proxy_authorization_policy='zubio_proxy_authorization_v1'`
allows a narrowly qualified unchanged root HTTP proxy to omit unused local
environment captures. Only ordinary global/vhost SetEnvIfNoCase declarations
with selector Authorization or `^Authorization$`, pattern `(.+)` or `(.*)`, and
one exact `HTTP_AUTHORIZATION=$1` assignment qualify. At most 32 captures apply.
Native already forwards the ordinary HTTP Authorization field; no synthetic
HTTP_AUTHORIZATION field, regex engine, environment interpreter or CGI dispatch
is introduced. Incoming ordinary HTTP_AUTHORIZATION fields remain client fields,
not proof of identity. The duplicate-field denial is an explicit stricter native
compatibility choice within the existing strict frontend policy.

The proof requires no possible active consumer in the bounded subset. It scans
other argument bytes case-insensitively for HTTP_AUTHORIZATION, rejects unknown
environment edits, nonliteral header edits, authorization expressions/providers,
request conditionals, custom filters, SSI controls and XBitHack. Known literal
transport flags remain a separate contract. SSI execution must be disabled by
the Apache default Options policy and every remaining server/vhost declaration;
Includes/IncludesNoExec/All enabling anywhere rejects the proof, even if a later
declaration disables it. Unknown/directory option contexts remain unresolved
unless independently proven inactive. Source-bound resolved true/false module
and directive wrappers retain their existing discovery rules.

An ordinary `AddOutputFilter INCLUDES .shtml` with disabled parsing cannot read
environment values from a body. It still changes response metadata, so its own
SSI finding remains blocking. This contract does not waive ETag/cache behavior,
enable SSI, or treat every proxy environment declaration as harmless.
References: [setenvif](https://github.com/apache/httpd/blob/2.4.62/modules/metadata/mod_setenvif.c),
[include setup versus execution](https://github.com/apache/httpd/blob/2.4.62/modules/filters/mod_include.c).

The compiler records the exact capture IDs as inactive only for the qualified
site, using `qualified_apache_root_proxy_has_no_authorization_environment_consumer`.
Other sites retain their findings and source parents/fingerprint remain intact.
Proof completion is held internally by the compiler, never accepted from the
deployment file. Missing/unknown contracts, missing captures/readers, files/PHP,
changed/partial/upgrade/balanced/mixed/rewrite/redirect phases cannot qualify.
All other source findings still prevent a candidate. Omitted contracts preserve
previous rule evaluations and candidates. Every report additionally records the
mandatory duplicate-field denial in policy_differences, including its stricter
400 behavior and the separate capture contract's limits.

Tests cover contract shape/budgets/ownership, consumer/regex/filter negatives,
the retained disabled-SSI gate, H1 denial before unfinished upload/upstream work,
H2 unfinished-body denial and connection reuse. The real Apache fixture compares
TCP/Unix and global/vhost captures with absent, empty, Basic, Bearer, Digest,
mixed-case, duplicate and forged ordinary environment-named input fields. It
counts upstream contact on URL-local/duplicate denials, preserves one-field
transport and keeps Apache's duplicate joining as a source-only control. Separate
source header/SSI controls prove captures really execute and can be consumed.
The real fixture is ignored by default and needs unprivileged private networking
with reviewed Apache modules; default test success does not qualify it.

The 2026-11-05 candidate passed 615 default Rust tests (39 ignored), 51 Python
tests and all formatting, strict Clippy, safety and runtime-boundary checks.
Fidelity private-network qualification passed 96 targeted tests, including
24 real-Apache comparisons. The new real fixture issued 512 comparison requests
and eight live capture-consumer controls. Native rejected 32 duplicate-field
requests before upstream contact; Apache's 24 forwarded duplicate cases joined
the values as documented. There were 56 additional native URL-local denials
without upstream contact, and 168 one-field/absent-field forwarded cases matched
Apache's backend values. Source-only header/SSI controls proved consumption.

The target scope used UID 969/GID 968 with zero capabilities, 256 MiB, one CPU
and 256 tasks; observed peak cgroup memory was 30,220,288 bytes without limit/OOM
events. Test ELFs used a staged compatibility loader; native children used
fidelity's loader/libc. The separate CLI fixture qualified a fresh twelve-module
checkpoint, two inactive captures and thirteen negative evidence/policy cases.
Its 256 MiB/one-CPU/64-task scope peaked at 30,658,560 bytes without limit/OOM
events, and started no serving listener or upstream contact.

All fourteen 130-site profiles were replayed. The prior thirteen retained every
rule evaluation, issue and candidate result, apart from the added global policy
notice. The fourteenth opted only proxy scope 436 into the capture contract:
rules 202/215 became inactive there, while SSI rule 144 and the dependent
ordered-name cohort constraint remained blocking. There are still 66 partial
handler plans in the advanced profile and no complete site candidate.

A short four-worker fresh-TLS/H1 static 4 KiB benchmark measured 512 requests at
concurrency 1/8/32 for both the prior and current artifacts: all 3,072 measured
requests completed, no rejection/partial counts, settled reservations and 12 FDs.
Latency varied, including a higher current 32-concurrency tail; one debug run
with TLS/Python/scheduling costs cannot establish a regression, capacity or
scaling result. Public Apache remained active and public binaries unchanged.
No optimized/reproducible release or actual application authorization/capacity
qualification is established by these fixtures.
