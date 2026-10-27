# Selected Next.js workflow applicability

27 October 2026. **The selected build has no registered Server Actions. Its
membership, newsletter and comment workflows are present and remain unaccepted.**
Source inspection narrows the acceptance queue without adding features or
turning an untested workflow into a pass.

The existing [H1 browser](MVP_UAT_NEXTJS_BROWSER.md),
[HTTPS/H2 browser](MVP_UAT_NEXTJS_HTTPS.md) and
[controlled analytics API](MVP_UAT_NEXTJS_ANALYTICS.md) results retain their
runtime identities. This cohort reads source/build metadata only; it adds no
new Zubio runtime or end-to-end provider result. The feature-complete MVP
baseline remains `c77e42a36dcd76ea7dc6dc270da80b4b09a66321`.

## Evidence and coverage

The earlier capture covered 44 files under selected source directories, plus
manifests/configuration/index records. Imports from the layout and header lead
to additional hooks and provider adapters outside those directories. Capture
all relevant source extensions beneath the complete `src` tree and known
alternative source roots, plus root code/configuration files. Two read-only
observations match: **70 files/193,126 bytes**, including 62 code files under
`src`. All 44 earlier source hashes match; a fresh repeat of the original
55-record capture also matches its source, manifests and index.

Use the existing process/cwd-anchored bounded reader. The expanded traversal
rejects source symlinks and caps depth, entries, files, per-file bytes, aggregate
bytes and elapsed work. No environment file or database is read, application
HTTP endpoint requested or service setting changed. No application code,
package script or build is executed. Source remains protected evidence.

The installed TypeScript 5.9.3 parser reads **67 code files with zero syntax
diagnostics**. Inspect AST imports, directives, exported HTTP methods, JSX
elements and selected calls, then review the relevant provider adapters.
Atlas reports the protected snapshot unindexed; its empty result is not used
as absence evidence. Build-manifest summaries export only selected counts and
hashes; arbitrary fields and key material must stay out of report exports.

## Decisions

| Area | Finding and minimum remaining work |
|---|---|
| Server Actions | Zero node/edge action registrations and zero `use server` directives in the inspected source. No Server Action workflow is required for this pinned build. Reassess if the build changes. |
| Local HTTP APIs | Two explicit handlers: search GET and analytics POST. Existing complete-object search and controlled-provider POST checks apply; they do not establish live-provider acceptance. |
| Membership/authentication | Application adapters read provider user/subscription state and open its account modal. Validate intended account/session transitions with disposable provider state. Authentication is not globally “not applicable.” |
| Newsletter/forms | A provider `NewsletterForm` is instantiated. Zero literal native form tags/action-submit attributes does not mean there are no forms. Controlled subscription and error behavior remain untested. |
| Comments | Provider comment components and membership-dependent display logic are present. Validate intended comments/membership behavior with disposable provider state. Client display conditions are not proof of server-side authorization. |
| Analytics | Existing owned-provider API evidence passes; final provider authorization, credentials, TLS and browser integration remain separate gates. |
| WebSockets/upgrades | No direct WebSocket/EventSource constructor or owned upgrade endpoint is identified in the inspected source. This does not audit external SDK channels. Keep upgrades disabled unless a concrete reviewed application endpoint needs them. |
| Incremental delivery | Still open. Source inspection and complete response equality do not prove delivery before completion. |

[Eight redacted applicability rows](MVP_UAT_NEXTJS_APPLICABILITY_RESULTS.csv)
retain observations separately from acceptance status. A declared dependency by
itself does not establish an active authentication path; absence of a literal
constructor does not prove absence of indirect dependency behavior.

## Limits and retained evidence

This is source/build applicability evidence, not whole-program reachability,
third-party SDK review, request-time environment inspection, content/MDX audit,
in-memory code identity or production policy approval. Public scripts and
provider code outside this capture retain their separate scope. Protected
source, parser tool, AST observations, fresh read-only guards and decisions live
under ignored `private/mvp-acceptance-c77e42a/nextjs-applicability/`.

AST result SHA-256:
`40cdc61a915cec03dc58dda29d56d35e6e7aae6281485c92dee199606c775c79`.
Freshness result SHA-256:
`d8f105cfb08564b1e9c11a97ead748fb33389f24e03e2ea9e1d4c464c935fcb2`.

The prior upstream range failure, manifest 404s, intentional unselected-path
denials, initial live CoreX Unix H2 finding and acceptance/release gates remain.
No server, existing test, dependency, unsafe-code policy or importer change.
