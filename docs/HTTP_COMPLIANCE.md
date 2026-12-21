# HTTP behavior covered by regression tests

This working index covers selected rules. Each entry
identifies where Zubio acts as an origin or an HTTP gateway. Verify the
observable result at both ends of a gateway. Check the linked section and its
errata when changing a parser, a transport library or a policy.

| Role | Rule | Zubio behavior | Integration test |
|---|---|---|---|
| Origin | [Date, RFC 9110 §6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1) | Include Date on 2xx, 3xx and 4xx responses, including early denials. Use an existing date when present. | [runtime](../tests/runtime.rs) · `http2_route_aliases_and_indexes_preserve_guards_and_connection_reuse` |
| Gateway | [Max-Forwards, §7.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.2) | Stop OPTIONS at zero. Decrement positive counts and cap at the supported maximum. Keep absent counts absent. | [proxy](../tests/proxy_runtime/intermediary.rs) · `http1_options_stops_before_upload_and_appends_the_received_version`, `http2_options_limits_are_per_stream_and_do_not_dial_at_zero` |
| Gateway | [Via, §7.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3) | Append the received HTTP version and a pseudonym to forwarded requests. Response Via is optional for gateways. | [proxy](../tests/proxy_runtime/intermediary.rs) · both transports above |
| Gateway | [Content-Length, §8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6), [request length, RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) | Omit synthetic zero lengths on empty GET and HEAD. Preserve explicit lengths and reject unknown-length uploads for these methods. | [proxy](../tests/proxy_runtime/intermediary.rs) · `http1_omits_only_implicit_zero_lengths_on_get_and_head`, `http2_omits_only_implicit_zero_lengths_on_get_and_head` |
| Gateway | [OPTIONS, §9.3.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.7), [TRACE, §9.3.8](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.8) | Ordinary application OPTIONS still reaches its upstream. Local policy disables TRACE. | [proxy](../tests/proxy.rs) · `http2_trace_is_rejected_without_upstream_contact_and_keeps_connection_usable` and the OPTIONS tests above |
| Origin | [Conditions, §13.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2), [ranges, §14](https://www.rfc-editor.org/rfc/rfc9110.html#section-14) | Evaluate validators before ranges. A weak validator cannot authorize resuming a transfer. | [runtime](../tests/runtime.rs) · `static_files_validators_ranges_and_protected_paths` |
| Origin | [Accept-Encoding, §12.5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3), [Vary, RFC 9111 §4.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1) | Select the representation before checking validators and ranges. Include Accept-Encoding in Vary alongside existing negotiation fields. | [static releases](../tests/runtime_protocols/assets.rs) · `private_variants_are_negotiated_before_conditions_and_ranges_and_fail_closed_when_stale` |
| Gateway | [Body length, RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) | Preserve HEAD metadata and bodyless response framing. Reject ambiguous backend framing before commitment. | [proxy](../tests/proxy.rs) · `bodyless_statuses_and_head_metadata_keep_correct_framing`, `ambiguous_backend_framing_is_rejected_before_frontend_commitment` |
| Gateway | [Split cookies, RFC 9113 §8.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3) | Reassemble cookie values in order for HTTP/1.1 upstreams. | [proxy](../tests/proxy.rs) · `tls_http2_proxy_uploads_and_headers_match_both_transports` |
| HTTP/2 receiver | [Flow control, RFC 9113 §5.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.2) | Optional window increases consume connection-wide credit under two budgets. Retain the charge through stream cancellation and idle reuse. | [HTTP/2 uploads](../tests/proxy_runtime/h2_window.rs) · `progress_grows_once_for_multiplexed_uploads_and_retains_credit_until_close` |

Build the operator binaries first. Run the tests from the workspace root.

```console
cargo build --workspace --bins --locked --offline -j 2
cargo test -p zubio --locked --offline -j 2 --test proxy --test runtime
```
