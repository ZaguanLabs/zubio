# Buffered FastCGI dispatch waits for validated request termination

Status: correction implemented with local regression coverage. Actual application
and deployment qualification remain separate.

## Trigger and impact

The upload adapter exposes a counted HTTP body. For a known length its Body
interface can report completion once the remaining byte count reaches zero.
That does not prove the frontend accepted the complete HTTP/2 stream or its
trailers. The old buffered FastCGI collector consumed this interface and could
acquire PHP before that final validation. The behavior reproduced with
Content-Length0 and headers without END_STREAM: the test backend accepted a
request while the client still withheld stream termination. Positive known
lengths shared the same collector boundary.

This bypassed the stronger pre-dispatch guarantee of request buffering. A later
framing/trailer rejection could occur after application work had begun. The
probe establishes early backend acquisition, not arbitrary code execution,
filesystem disclosure or a FastCGI record-boundary bypass.

HTTP/2 terminates requests with END_STREAM and can carry a trailer section after
content; mismatched content lengths are malformed messages. These are distinct
from completing a payload byte count.
[RFC9113 sections8.1 and8.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1).

## Corrected boundary and empty-body cost

`Upload::validate_buffered_end` waits for the real frontend channel termination,
checks its validated-framing flag and rejects extra data, channel errors and
sender loss. Known-length Body semantics for ordinary streaming consumers remain
unchanged. The anonymous-file collector performs this check before returning
buffered input for dispatch, under its existing absolute deadline and quotas.

Known-empty buffered requests use `Input::Empty` after the same validation, under
bounded collection time, without a temporary file or spool reservation. They can
use available PHP capacity while another request holds the upload spool quota.
Neither a zero size hint nor a zero Content-Length permits early dispatch on an
unfinished stream. The FastCGI writer still emits the counted zero-length input
terminator. No response buffering or connection reuse is added by this change.

## Regression evidence

Unit cases show known-empty and positive counted bodies waiting for explicit
frontend completion, and reject cancellation, queued extra data and errors.
The H1 integration holds the sole spool slot with a partial positive upload;
empty requests succeed without taking that reservation. The TLS H2 integration
withholds END_STREAM for both zero and fully received positive lengths, verifies
zero premature backend acquisitions, then validates successful completion.
Oversized trailers, invalid zero-length content and stalled streams reach no PHP
connection. Resource counters settle after completion/cancellation.

These cases accompany the existing malformed-frame, upload-deadline, static-file,
backpressure and actual PHP fixtures. A production upgrade still needs the
complete source/application/access/transport/resource qualification; the local
correction does not establish readiness of an all-site migration.
