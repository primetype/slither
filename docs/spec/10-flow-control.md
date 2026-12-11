# 10 · Flow control

This file defines stream and connection credit and the stream limits.
Depends on [ST-2](09-streams.md#st-2), [ST-5](09-streams.md#st-5),
[ST-6](09-streams.md#st-6), [FR-4](08-frames.md#fr-4),
[FR-7](08-frames.md#fr-7), [DG-1](11-datagrams.md#dg-1),
[CL-3](13-close.md#cl-3), [CN-3](14-constants.md#cn-3). Normative unless
marked informative.

<a id="fc-1"></a>
## FC-1 · Model

[REQUIRED]

1. Limits are absolute byte offsets: a limit says "you may send up to
   offset X", never "X more bytes".
2. Stream level: the data of one stream may not go past the stream limit
   the peer advertised for it.
3. Connection level: the sum over all streams of the highest received
   offset may not go past the connection limit. A stream with a known
   final size contributes its final size; a reset stream contributes the
   `final_size` of its RESET_STREAM.
4. A sender respects both limits; the tighter binds.
5. Limits only increase. A received MAX_DATA, MAX_STREAM_DATA or
   MAX_STREAMS applies as a maximum with the current limit: a value not
   above it changes nothing, so duplicates and reordering are harmless.

<a id="fc-2"></a>
## FC-2 · Initial limits

[REQUIRED] Every connection starts with these limits, in both directions
and in all four stream spaces. They are never sent.

| Limit | Constant | Value |
|---|---|---|
| connection | INITIAL_MAX_DATA | 1 048 576 B |
| each stream | INITIAL_MAX_STREAM_DATA | 262 144 B |
| bidirectional streams | INITIAL_MAX_STREAMS_BIDI | 32 (cumulative) |
| unidirectional streams | INITIAL_MAX_STREAMS_UNI | 128 (cumulative) |

A receiver that wants larger windows advertises them with MAX_DATA and
MAX_STREAM_DATA. A sender MUST assume the initial values until such a
frame arrives. Credit never opens a stream ([FR-4](08-frames.md#fr-4)),
so a receiver sends MAX_STREAM_DATA only for a stream the peer already
knows.

Informative: the reference implementation can be configured to advertise
larger receive windows, never smaller ones. It then sends MAX_DATA in the
connection's first packet, and MAX_STREAM_DATA for a stream once the
peer has sent on it.

<a id="fc-3"></a>
## FC-3 · Advancing limits

1. Consumption, not arrival, earns credit: a receiver SHOULD raise a
   limit as the application reads, and SHOULD NOT raise it for bytes
   that are buffered but unread [RECOMMENDED].
2. When a receive half is freed (ST-5), all of its bytes count as
   consumed at the connection level: up to its final size if one is
   known, otherwise up to the highest stream limit advertised for it
   (the application abandoned the stream) [RECOMMENDED; without it the
   connection credit leaks].
3. A freed stream earns no further stream-level credit. A lost credit
   frame is sent again with the current limit ([FR-7](08-frames.md#fr-7)).

Informative: the reference implementation computes, per level,
`prospective = consumed + window` and sends MAX_STREAM_DATA or MAX_DATA
with `prospective` when `prospective - last advertised >= window / 2`
(CREDIT_REGRANT_DIVISOR = 2). A stream read as a message (ST-6) earns
connection credit but never stream credit.

<a id="fc-4"></a>
## FC-4 · Stream counts

[REQUIRED]

1. The stream limit of a space counts streams ever opened in it, not
   streams open now. Opening index `i` needs a limit greater than `i`.
2. The receiver raises the limit of a peer's space by one for each
   stream of that space that becomes fully closed (ST-5). Closing a
   stream it opened itself does not raise the peer's limit.
3. MAX_STREAMS carries the new cumulative limit. The largest legal value
   is 2^60.
4. A receiver SHOULD send MAX_STREAMS before the peer's remaining
   allowance runs out [RECOMMENDED].

Informative: the reference implementation sends MAX_STREAMS when
STREAMS_CREDIT_BATCH (8) grants are not yet advertised, or when the
peer's remaining allowance in that space is at most 8.

<a id="fc-5"></a>
## FC-5 · Violations

A receiver closes the connection ([CL-3](13-close.md#cl-3)) when
[REQUIRED]:

1. data exceeds a stream or connection limit it advertised (a
   RESET_STREAM's `final_size` counts as data): FLOW_CONTROL_ERROR;
2. a frame opens a stream beyond the space's limit: STREAM_LIMIT_ERROR;
3. a stream's stored discontiguous received ranges, after merging
   adjacent and overlapping ones, exceed
   `max(REASSEMBLY_CHUNKS_MAX, W / REASSEMBLY_MIN_CONFORMING_FRAME + 1)`,
   where W is the size of the receiver's stream window:
   PROTOCOL_VIOLATION. With the initial window this is 1024 ranges.

Limits 1 and 2 are exact. Limit 3 is a tolerance [RECOMMENDED]: a
receiver MAY allow more, and one that buffers each stream as a contiguous
span with a bitmap never reaches it. A sender SHOULD NOT send a stream in
STREAM frames smaller than REASSEMBLY_MIN_CONFORMING_FRAME (1024 B) except
at the stream's end; a sender that does not split finer than this stays
under the bound under any loss or reordering.

<a id="fc-6"></a>
## FC-6 · Exemptions

[REQUIRED]

1. DATAGRAM frames consume no credit at either level; they are
   congestion-controlled instead ([DG-1](11-datagrams.md#dg-1)).
2. Control frames (ACK, PING, PADDING, credit frames, PATH_CHALLENGE,
   PATH_RESPONSE, CLOSE) consume no credit.
3. Stream bytes sent again consume no new credit: credit counts the
   highest offset (FC-1), not bytes on the wire.
