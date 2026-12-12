# Static separator rejection and unused upstream TLS

Two explicit Apache `[sites.files]` policies preserve a conservative native
transport boundary without adding runtime code or dependencies. They require
one unchanged root under `zubio_directory_tree_nofollow_v2`, complete physical
authorization/override planning and no aliases or active upstream handlers.

`encoded_slash_policy='zubio_static_encoded_slash_reject_v1'` accepts unique
ordinary global/vhost AllowEncodedSlashes Off/NoDecode declarations and emits
`preserve_encoded_slashes=false`. Native separator rejection stays enabled.
This deliberately rejects a single-encoded slash rather than preserving its
literal spelling: native 400 can replace source 404 or successful access to a
literal percent-named file. Ordinary paths and query data retain their handling.
On, duplicate declarations, unknown values and narrower contexts stay gated.
This policy is separate from the existing proxy-only preservation contract.

`upstream_tls_policy='zubio_unused_static_upstream_tls_v1'` proves finite
SSLProxyEngine On/Off, SSLProxyVerify none and disabled peer CN/name checks
unused only after complete static planning establishes no upstream handler.
Unknown directives, contexts and other SSLProxy fields prevent the proof.
The same finite declaration grammar is shared with the existing root-proxy
inactivity proof; it enables no transport or verification relaxation. Recognized
authorization capture writers do not create upstream handlers; their separate
reader/inactivity proof remains mandatory. Independently qualified global and
frontend policy is retained. Frontend TLS crypto, certificate identity, private
assets, Basic authentication and renewal never become inactive through this
contract.

The operator deployment's optional top-level `default_site_body_bytes` separates
ordinary site admission from a larger global ceiling. It emits a per-site limit
only when no explicit source body limit was converted, is nonzero and must fit
the global `limits.body_bytes`. Converted source limits always win; an unlimited
source declaration remains blocked. For example, a 100 MiB global ceiling can
preserve three explicit 100 MiB sites while the other generated sites retain
their previous 16 MiB caps. Buffer and spool quotas are separate and need not
increase. Omitting the field preserves previous compiler behavior. This adds
no runtime schema or implementation change.

Tests cover explicit opt-in, provenance and shared owners, unsafe directory
features, malformed/narrower separator settings, unknown consumers, extra TLS
fields, mixed handlers, separate frontend crypto and Basic authentication.
Native fixtures reject encoded separators while serving ordinary files and
make zero upstream connections. A real-Apache comparator records the stricter
separator behavior, with an explicit TLS proxy control that must contact its
owned local trap. Apache remains a development comparator only.
