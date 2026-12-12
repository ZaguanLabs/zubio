# Explicit migration of unconditional root denial

`denial_policy='zubio_root_denial_v1'` is an Apache-only migration contract for a
plaintext vhost with one ordinary literal `<Location />`, one `Require all
denied`, and default or explicit `AuthMerging Off`. It emits a whole-root native
deny handler with an empty access allowlist. Native runtime already supports
these primitives; this contract adds no daemon handler or dependency.

The proof rejects competing proxy/rewrite/redirect translation, custom errors,
merged or conditional authorization, authentication providers, physical response
headers and unknown policy. Complete inherited literal Require-local sections
precede the explicit vhost-root replacement. Only finite reviewed filesystem,
content and handler declarations may be recorded inactive; their unknown
children keep their own coverage gates. Authorization captures require the
separate complete unused-consumer proof. Trusted client identity and literal
vhost response headers still require normal conversion.

The explicit policy replaces legacy default error bodies and representation
metadata with bounded native errors. It does not authorize dropping custom
ErrorDocument routes or authentication challenges. Package retirement remains
independent and bound to the approved source occurrences. Neither existing nor
future files become readable or executable through the denied namespace.

Native denial occurs before body acquisition and 100 Continue, filesystem opens
or upstream dispatch. Frontend framing, TRACE protection, body/header admission
and malformed-target guards remain authoritative and can reject earlier. This
is not a general interpreter for Apache Location or authorization expressions.

Regression fixtures cover default/explicit authorization merging, negative
routing/authentication contexts, active provenance, finite inherited metadata,
current/future files, methods and unfulfilled Expect uploads. External Apache
comparisons and target service-account preflight require actual receipts before
claiming a selected deployment is qualified.
