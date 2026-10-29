# Fixed-candidate UAT and security-review handoff

27 October 2026. **The handoff is prepared for source `72d2562`, including the
B3 fix. Independent review and release approval remain open.** Preparing or
repeating automated tests does not satisfy the independent-review gate.

## Inputs and use

Use [the fixed candidate](MVP_FIXED_CANDIDATE.md): source commit
`72d2562c914f1d1e72a3ba03de685cfa5f44be85`, reproduced executable SHA-256
`11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3`.
[The current 93-file inventory](MVP_FIXED_CANDIDATE_FILES.csv) covers archived
inputs outside `docs/`, including the pinned root README, repaired CI workflow
and changed H2 runtime/regression test. The full source archive has 189 verified regular
files. Preserve its [two-build evidence and limits](REPRODUCIBLE_BUILD.md).

Protected `private/mvp-uat-72d2562.tar.gz` combines the exact source archive,
directly inspectable source files, reproduced executable, documentation,
redacted candidate evidence/acceptance ledger, original locked crate archives,
vendor export and notices. Its sibling checksum/receipt identifies the archive;
the payload manifest hashes its members and distinguishes source from the
documentation snapshot. Start with `UAT_HANDOFF.md` inside the bundle. Older
`c77e42a` packages remain historical and contain B3.

The dependency set is unchanged: 169 locked registry packages, preserved legal/
attribution files and exact upstream supplements. Offline Cargo metadata
resolution from the supplied vendor tree is checked separately; it is not
another build or proof of a hermetic toolchain. No raw production configuration,
application captures, screenshots or credential inputs are needed in this handoff.

Use [MVP_UAT.md](MVP_UAT.md) for isolated acceptance. Supply reviewed concrete
values and require full preflight; template schema success does not establish
filesystem access, backend trust or service-account readiness.

## Review scope and B3 focus

Apply the existing [R01–R10 boundary questions](MVP_SECURITY_REVIEW.md) to this
current source inventory, not the historical packet's executable. Retain the
same owned-unsafe prohibition, reviewed dependency boundary and unsupported/
blocking importer semantics. Complete fidelity conversion is not required.

For [B3](MVP_UAT_H2_CANCELLATION.md), inspect the H2 path and pool/response
ownership together: reset notification while awaiting representation/header
work, body preparation and later upstream frames; cancellation of physical
work; partial/completed accounting; and unaffected connection reuse. The new
regression fails before the fix and passes TCP/Unix, before/after headers,
one-second release against a ten-second progress timeout and same-H2-connection
recovery without replay. Challenge these assertions and their coverage.

The source has 213 passing local Rust tests including eleven explicitly enabled
external fixtures, plus 41 Python tests. Exact-commit CI run 1076 passes 202 Rust
tests/41 Python tests, leaving those eleven external fixtures ignored. The
reproduced executable separately passes twelve actual RSC wire-delay cases and
twelve relay controls. Do not treat the source tests, CI build, ordinary B3
executable and reproduced executable as one interchangeable artifact.

## Findings and required result

Keep the initial unclassified live CoreX Unix H2 assertion, upstream Next.js
range/manifest failures, source-policy drift and other recorded findings open.
B3's fix does not retrospectively classify those observations. Earlier browser,
Nextcloud, pressure, performance and operational passes retain their older
executable identities; the fixed candidate needs the remaining qualification.
Later supplements independently qualify the fixed executable for the
[268-case disposable Nextcloud corpus](MVP_FIXED_NEXTCLOUD.md) and
[isolated operations/recovery corpus](MVP_FIXED_OPERATIONS.md). They preserve
the older results and do not establish deployed profiles, capacity or review
approval.
Client membership display conditions are not proof of server authorization.

Review still needs a person or team independent of implementation, with an
attributable report naming source/artifact/profile, reviewer, independence,
date, methods, reviewed/not-reviewed boundaries and evidence. Each finding
needs a reproducible trigger, affected assumptions, severity rationale and
minimum correction/retest. The release decision must be **approved for the
identified profile / changes required / insufficient evidence**, with exclusions
and deployment conditions. No reviewer is assigned or approval implied here.

Actual provider accounts/integrations, custom PHP workflows, deployed Nextcloud
trust/clients, accepted workload budgets, final service/certificate/renewal
arrangements and authorized cutover/rollback remain separate gates. The updated
handoff does not authorize public deployment or weaken these requirements.

The [29 October advisory refresh](MVP_ADVISORY_REFRESH.md) supplements this handoff
with a clean pinned RustSec database scan and actual current CI job logs. Its
zero known vulnerabilities and passing policy checks cover the unchanged fixed
graph; the source-equivalent CI head has only later documentation differences.
Keep its artifact/tool/database scopes separate from independent review approval.
