# Fixed-candidate UAT and review package

27 October 2026. **The updated handoff is assembled and verified.** It preserves
fixed source, the reproduced executable, locked dependencies/notices and current
review instructions. Application acceptance and independent review remain open.

| Item | Identity |
|---|---|
| Protected archive | `private/mvp-uat-72d2562.tar.gz` |
| Archive size | 59,494,614 bytes |
| Archive SHA-256 | `a5616ef7466371e74964b41bee26b3ea5fc6a0f00130fbb1ddd33ce6ba3f2b45` |
| Payload manifest SHA-256 | `4d3a716637b547d9a480fbe42bf0a1987dc12fe5157b3d20f1a010bcb6caf4a6` |
| Application source | `72d2562c914f1d1e72a3ba03de685cfa5f44be85` |
| Executable SHA-256 | `11d8558d269cde61ab85eb74362c9d740a4c3ca0b61f7ed1dbcbb8261340f9d3` |
| Payload | 8,777 files plus the manifest |

[The delivery receipt](MVP_FIXED_PACKAGE_RECEIPT.csv) and the archive's sibling
`.sha256`/`.receipt.json` files bind its exact bytes. They remain outside the
archive to avoid a circular archive hash. The archive is retained in the
workspace; it has not been published as a release or sent for review.

## Included and verified

- Exact 189-file source archive and directly inspectable 93 archived files outside
  `docs/`, including the pinned root README, bound by
  [the source inventory](MVP_FIXED_CANDIDATE_FILES.csv).
- Reproduced executable, two-build report/checker and source/smoke verification;
  current redacted CI/qualification receipts and an explicit acceptance ledger.
- [Updated independent-review instructions](MVP_FIXED_SECURITY_REVIEW.md),
  including B3's cancellation regression and the existing R01–R10 boundaries.
- All 169 original registry archives, each matching the fixed `Cargo.lock`;
  unchanged vendor contents with 7,878 checksum-listed files verified.
- 320 named legal/attribution files, three commit-pinned upstream supplements
  and 26 toolchain notice files. The compiler/Cargo identities match the retained
  notice provenance. Inline upstream attributions remain in their source files.

Locked offline Cargo metadata resolves 170 packages, including the local crate,
from the supplied vendor tree. Source overrides cannot fall back to registry
paths in this check. This is graph/export verification, not another build or
hermetic-toolchain claim. Host shared libraries are listed, not redistributed.
The historical third-party inventory keeps its original artifact fields;
`third-party/CANDIDATE_BINDING.json` binds those unchanged sources and the actual
host-library needs to this new executable.

Every archive member hash and restrictive mode is checked by round trip. Only
regular files/directories are allowed. Directories and the executable are 0700;
other outer payload files are 0600. The executable and UAT template extracted
from the archive pass version/schema checks. No service is installed or started.
Raw production configuration/application captures, screenshots, runtime sockets
and credential inputs are outside the payload allowlist.

## Documentation and acceptance limits

Source stays at commit `72d2562`. The separately hashed documentation snapshot
uses base `0c219cd5d67d1693e4ab760a94705756d3c0959d` plus the exact handoff
supplements present during assembly. Its snapshot SHA-256 is
`dd12609a9c87db95f7ee292c58fb7181abc336f8f700baab46826520583efd27`. These are not presented as files
from the older application commit. This external delivery report/receipt is a
later supplement, excluded from the already sealed archive; the packaged
`UAT_HANDOFF.md` explains its layout and source overrides.

The current [operator instructions](MVP_UAT.md#candidate-and-preparation) are a
later supplement to that frozen documentation snapshot. They make the fixed
`bin/zubio` hash/path primary and place superseded validation in its historical
section. Version and template-schema commands are checked against the retained
fixed bundle; its archive and payload remain unchanged.

The [candidate record](MVP_FIXED_CANDIDATE.md) distinguishes ordinary-build source
validation, CI and the reproduced executable's own RSC checks. Earlier application
passes retain their artifact identities; packaging creates no new workflow pass.
The old `c77e42a` package remains unchanged and superseded because it contains B3.

A private assembler metadata-type preflight failure is retained separately; it
created no output bundle. The corrected run performs the same complete checks.
No native implementation, existing test, dependency version or security policy
changes in this milestone. Wider candidate-specific workload/operation checks,
owner application/load decisions, independent review and authorized deployment
remain open.
