# Qualified MVP UAT package

**Superseded for release acceptance:** this immutable historical package contains
the later reproduced H2 cancellation defect [B3](MVP_UAT_H2_CANCELLATION.md).
The fix and scoped repeat pass separately. Use the
[updated fixed-candidate handoff](MVP_FIXED_SECURITY_REVIEW.md) for current
source/artifact inputs; release qualification is still required. Do not promote
this historical archive as the fixed build.
[Current fixed-candidate identities and evidence](MVP_FIXED_CANDIDATE.md) are
recorded separately, including matching clean offline builds and CI run 1076.

27 October 2026. Supplement 3 packages the feature-complete candidate and its
bounded qualification evidence. It is ready for user acceptance testing;
acceptance and production deployment remain open.

| Item | Identity |
|---|---|
| Protected archive | `private/mvp-uat-qualified-c77e42a-v3.tar.gz` |
| Archive size | 58,909,807 bytes |
| Archive SHA-256 | `2fc66a1ec6a317d54b2205e9333e3d67c83d7ebd44eda6540f0d32f78728ec2b` |
| Application source | `c77e42a36dcd76ea7dc6dc270da80b4b09a66321` |
| Executable SHA-256 | `1a9b5a582967825814d72bc93ea8a22041b6fdc0f64d7d0983ed59e50c682a9e` |
| Packaged documentation | `a8b36e559323ab6984446ab6954bcca29d57a4ae` |
| Qualified CI workflow | `c1c1c1f99a71c614f0dd24b51d2f5a985ec69129`, run 1045 |

The archive preserves the exact original application source archive and the
reproduced executable. It also includes the current operating/UAT documents,
configuration template, restricted service unit, application/recovery result
CSVs, explicit acceptance ledger and separate qualification/CI records. The
historical workflow inside `source.tar` stays unchanged; the repaired workflow
is supplied separately. Prior ordinary-build full-suite results retain their
distinct artifact identity and recipe.

## Sources, notices and offline inspection

The [component inventory](MVP_UAT_DEPENDENCIES.csv) lists all **169 locked registry
packages**, including build/dev and conditional-platform dependencies. Each
original crate archive matches its `Cargo.lock` SHA-256. Preserve those archives,
the vendor tree and the indexed notice collection with the handoff.

The collection retains **320 named legal/attribution files** from those archives,
inline notices in the supplied sources, and **26 Rust toolchain/library notice
files**. Two subcrates omit workspace-level license texts. Three supplementary
texts come from the exact source commits recorded in their published packages:
[asn1-rs-impl's MIT](https://raw.githubusercontent.com/rusticata/asn1-rs/a20e5f7319c896737ad0f2557037817b91ad854f/LICENSE-MIT)
and [Apache](https://raw.githubusercontent.com/rusticata/asn1-rs/a20e5f7319c896737ad0f2557037817b91ad854f/LICENSE-APACHE)
texts, and [valuable's MIT text](https://raw.githubusercontent.com/tokio-rs/valuable/9efc29b6e58cef28f6566a47aa7e142a55fead77/LICENSE).
Their provenance and hashes are recorded separately; no vendor source is edited.

Every included vendor file matches its original archive bytes. Cargo's export
omits only 66 `.gitignore` and three `.gitattributes` files; the original archives
retain them. Its generated checksum files also verify. Locked offline Cargo
metadata resolves the same 170-package graph, including Zubio, entirely from the
supplied vendor directory. This verifies source resolution, not a new build or
reproducibility result. The existing [two-build recipe and evidence](REPRODUCIBLE_BUILD.md)
remain the authority for the supplied executable.

`third-party/THIRD_PARTY_NOTICES.md`, its inventory, original source archives and
the per-file manifest travel inside the archive. The ELF host requirements
(`libgcc_s`, `libm`, `libc` and the loader) are identified; system shared libraries
are not included. The pinned Rust/native toolchain remains a build prerequisite.

## Verification and use

All **8,633 payload files**, plus the manifest itself, pass archive round-trip
hash verification. Prior handoffs remain unchanged. Exact assemblers, source
comparison, offline-resolution and archive receipts are retained under ignored
`private/mvp-release-packaging-c77e42a/`; no credentials or private deployment
configuration are packaged. The archive is not committed to git.

Read `UAT_HANDOFF.md`, follow [MVP_UAT.md](MVP_UAT.md), replace template placeholders
with reviewed staging values and require full preflight. The ledger preserves
the upstream Next.js range expectation failure and untested actual workflows,
capacity/security acceptance, final identity/access/renewal and public cutover.
The [operational results](MVP_OPERATIONS_QUALIFICATION.md) qualify disposable
fixtures, not those remaining deployment decisions. Nothing installs or enables
a service, and no production change is made.

The later [candidate-specific performance supplement](MVP_UAT_COREX_BENCHMARK.md)
uses this exact executable and has its own result export/evidence. It is recorded
separately; the archive, manifest and checksum above remain unchanged.
