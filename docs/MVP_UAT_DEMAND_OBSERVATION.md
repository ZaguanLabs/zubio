# Bounded production-log demand observation

27 October 2026. **A partial actual-traffic baseline is captured privately;
production workload budgets remain unaccepted.** No load, application request,
service/configuration change or implementation change is performed.

## Scope and result

Use the protected source inventory only to navigate to selected Next.js and
Nextcloud source files and the main Apache configuration. Fresh read-only
fingerprints of those three files match their captured bytes. Read a bounded
known-file list for literal log-format declarations; this is not a refreshed
complete include/module inventory or proof of effective runtime policy.

The selected Nextcloud source has a literal access-log declaration. The selected
Next.js source has no local CustomLog. One server-log declaration cannot be
resolved within this inspector's subset and remains unsupported. Do not assign
server-wide traffic to Next.js or silently assume a log format.

One Nextcloud-associated current-file segment is readable and matches the
recognized combined-log shape, with recent records and no unparsed complete
lines. Retain aggregate lookback counts, minute-bucket peaks, status/method/
protocol classes and logged response-body bytes privately. Discard remote
addresses, users, request URLs, referrers and agents before serialization.
No raw log lines are copied into reports, local files or command arguments.

The reader accepts only explicitly recognized common/combined shapes. It does
not execute pipe loggers, expand configuration variables or follow arbitrary
includes. Relative log paths require one observed literal ServerRoot; unsupported
declarations remain unsupported. This is private inspection tooling and changes
neither importer compatibility nor server behavior.

## Bounds and interpretation

Run the reader at nice 10 with read-only, nonblocking, no-follow regular-file
opens. Observed reads stay within the declared budgets: 256 KiB per source file/
4 MiB source total, 8 MiB per log/16 MiB log total and at most four log paths,
with a 60-second deadline. Preserve
the observed end offset, sample fingerprint and append status. Reject detected
rotation/truncation during a read; discard incomplete boundary lines and count
unparsed/overlong records. Synthetic controls check parsing, escaped quotes,
boundary handling and suppression of fixture addresses/URLs/secrets.

The 15-minute, one-hour and one-day summaries describe only records present in
the bounded current-file sample. Rotated files, conditional or buffered logging,
other aliases/listeners, incomplete minute buckets and missing application
attribution prevent a complete offered-load claim. Logs can omit requests or
record a request more than once; do not sum unrelated files into purported
unique demand. Apache's timestamp and response-size fields also do not supply
concurrency, upload sizes or network throughput. These limitations follow the
[documented logging semantics](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html).
No request-duration field is available in this sample, so no latency percentile
is inferred.

Protected evidence is under ignored
`private/mvp-acceptance-c77e42a/observed-demand/`: exact source-navigation inputs,
bounded reader and controls, aggregate observation, validation and acceptance
snapshot. `BUDGET_REVIEW.md` contains the actual traffic figures, coverage limits,
an explicitly provisional future staging-rate proposal and the outstanding
per-workload decisions. Production figures and source/log paths stay out of git.

## Required decisions remain

The source-derived log sample helps inform a discussion; it cannot determine
future demand or accept a service objective. The owner still needs to identify
the custom PHP application and specify expected peak request rates, simultaneous
requests/streams, uploads/storage and latency/recovery needs for the real
workloads. The earlier [Next.js repeat-UAT proposal](MVP_UAT_MIXED_LOAD.md) remains
specific to its controlled GET/HEAD envelope; it is not a Nextcloud or model-
stream latency budget. Do not run a provisional proposal against production.

The [completion audit](MVP_COMPLETION_AUDIT.md) remains unchanged in substance:
feature-complete for UAT, no newly established feature blocker, broader
compatibility post-MVP. The original unclassified live Unix H2 failure lacks
sufficient saved predicates for retrospective attribution and remains open.
Independent review, actual browser/application/client acceptance, final service/
renewal profile and approved cutover/rollback observation remain release gates.
