# 08 · Frames

The frame layer inside a Data packet's plaintext: encoding, catalogue,
errors, packing. Depends on [SE-3](07-session.md#se-3) and
[CL-3](13-close.md#cl-3). Normative unless marked informative.

<a id="fr-1"></a>
## FR-1 · Varints

Every integer field below, the frame type included, is a varint (RFC 9000
section 16): the two high bits of the first byte give the length (`00` 1 B,
`01` 2 B, `10` 4 B, `11` 8 B), the rest is the value, big-endian. The
largest value is 2^62 - 1. A sender MUST use the shortest encoding; a
receiver MUST accept any length (`0x40 0x25` is 37; `0x40 0x01` is a PING).
A sender caps a CLOSE error code at 2^62 - 1.

<a id="fr-2"></a>
## FR-2 · Parsing

1. A non-empty plaintext is a sequence of frames running to its end; there
   is no length prefix. An empty plaintext is a keepalive and is not parsed
   ([SE-5](07-session.md#se-5)).
2. The receiver MUST parse the whole plaintext before applying any frame.
3. **Structural failure**: a type not in [FR-3](#fr-3) (`0x05` included), a
   varint or field running past the end, or a structural error of
   [FR-4](#fr-4). A live connection applies nothing from the packet, sends
   CLOSE with `PROTOCOL_VIOLATION` and enters closing
   ([CL-1](13-close.md#cl-1)); a closing one applies nothing and only
   answers under [CL-1](13-close.md#cl-1); a draining one ignores it.
4. **Semantic failure**: frames are applied in order. At the first frame
   that violates a rule of [FR-4](#fr-4), [FR-5](#fr-5) or
   [FC-5](10-flow-control.md#fc-5), the receiver sends CLOSE with that
   rule's code ([CL-3](13-close.md#cl-3)) and enters closing; earlier
   frames of the packet keep their effect, later ones are not applied.
5. Frames after a CLOSE frame in the same packet are not applied.

<a id="fr-3"></a>
## FR-3 · Frame table

| Type | Frame | Fields | Ack-eliciting | Retransmission |
|---|---|---|---|---|
| `0x00` | PADDING | none | no | never |
| `0x01` | PING | none | yes | never |
| `0x02` | ACK | largest, ack_delay, ranges | no | never |
| `0x04` | RESET_STREAM | stream_id, error_code, final_size | yes | regenerate |
| `0x05` | reserved, never sent | | | |
| `0x08`-`0x0f` | STREAM | stream_id, [offset], [length], data | yes | ranges |
| `0x10` | MAX_DATA | max | yes | regenerate |
| `0x11` | MAX_STREAM_DATA | stream_id, max | yes | regenerate |
| `0x12` | MAX_STREAMS_BIDI | max | yes | regenerate |
| `0x13` | MAX_STREAMS_UNI | max | yes | regenerate |
| `0x1a` | PATH_CHALLENGE | data (8 B, not a varint) | yes | never |
| `0x1b` | PATH_RESPONSE | data (8 B, not a varint) | yes | never |
| `0x1c` | CLOSE | error_code, reason_len, reason | no | never |
| `0x30`, `0x31` | DATAGRAM | [length], data | yes | never |

Every other type code is unknown (structural failure).

<a id="fr-4"></a>
## FR-4 · Layouts and error cases

`(v)` is a varint ([FR-1](#fr-1)); every type value is below 64, so a
sender writes it in one byte. Codes are those of [CL-3](13-close.md#cl-3).

```
PADDING          type(v)=0x00          any number, anywhere, no effect
PING             type(v)=0x01          no effect but eliciting an ACK
ACK              type(v)=0x02 ‖ largest(v) ‖ ack_delay(v) ‖ range_count(v)
                 ‖ first_range(v) ‖ [gap(v) ‖ range(v)] x range_count
RESET_STREAM     type(v)=0x04 ‖ stream_id(v) ‖ error_code(v)
                 ‖ final_size(v)
STREAM           type(v)=0x08|flags ‖ stream_id(v) ‖ [offset(v)]
                 ‖ [length(v)] ‖ data
MAX_DATA         type(v)=0x10 ‖ max(v)
MAX_STREAM_DATA  type(v)=0x11 ‖ stream_id(v) ‖ max(v)
MAX_STREAMS_*    type(v)=0x12 (BIDI) or 0x13 (UNI) ‖ max(v)
PATH_CHALLENGE   type(v)=0x1a ‖ data(8)
PATH_RESPONSE    type(v)=0x1b ‖ data(8)
CLOSE            type(v)=0x1c ‖ error_code(v) ‖ reason_len(v) ‖ reason(n)
DATAGRAM         type(v)=0x30 ‖ data(to end)
                 type(v)=0x31 ‖ length(v) ‖ data(length)
```

1. ACK ([RC-1](12-recovery.md#rc-1)): `ack_delay` is in microseconds. The
   first range covers `largest - first_range` to `largest`; each further
   range ends `gap + 2` below the previous range's smallest counter and
   covers `range + 1` counters. Structural: `range_count` above
   `MAX_ACK_RANGES` (64), or any range reaching below counter 0. A
   `largest` above every counter the receiver has sealed: the whole frame
   is ignored ([RC-4](12-recovery.md#rc-4)).
2. RESET_STREAM ([ST-4](09-streams.md#st-4)): steps 2 and 3 of
   [FR-5](#fr-5) apply first. On a unidirectional stream the receiver
   opened, the frame stops that stream's sending and nothing more is
   checked ([ST-6](09-streams.md#st-6)). Otherwise: `final_size` below the
   bytes received or unequal to a known final size: `FINAL_SIZE_ERROR`;
   above the stream's or the connection's limit, checked before any credit
   is adjusted: `FLOW_CONTROL_ERROR`.
3. STREAM ([ST-3](09-streams.md#st-3)): flags are `OFF` 0x04, `LEN` 0x02,
   `FIN` 0x01. Without `OFF` the offset is 0. Without `LEN` the data runs
   to the end of the plaintext and the frame MUST be the last one.
   Structural: `offset + data length` above 2^62 - 1. Semantic checks:
   [FR-5](#fr-5).
4. MAX_DATA and MAX_STREAMS_*: a value at or below the current limit is
   ignored. Structural: a MAX_STREAMS `max` above 2^60.
5. MAX_STREAM_DATA, in order: a unidirectional stream the receiver did not
   open: `STREAM_STATE_ERROR`; at or below the closed watermark and not
   open: no-op; own space, not yet opened: `STREAM_STATE_ERROR`; peer's
   space, not yet opened: ignored, never opens a stream; otherwise as
   item 4.
6. PATH_CHALLENGE and PATH_RESPONSE: 9 B each. Structural: fewer than 8
   bytes after the type. A PATH_RESPONSE that matches no challenge is not
   an error ([SE-7](07-session.md#se-7)).
7. CLOSE ([CL-2](13-close.md#cl-2)): structural if `reason_len` exceeds
   `CLOSE_REASON_MAX` (256). `reason` SHOULD be UTF-8 and is carried as
   bytes. Any `error_code` is accepted.
8. DATAGRAM ([DG-1](11-datagrams.md#dg-1)): `0x30` runs to the end and MUST
   be the last frame. No semantic errors.

<a id="fr-5"></a>
## FR-5 · STREAM check order

A receiver checks a STREAM frame in this order and stops at the first hit:

1. A unidirectional stream the receiver opened (the peer may not send on
   it): `STREAM_STATE_ERROR`.
2. At or below its space's closed watermark and not open
   ([ST-2](09-streams.md#st-2)): ignored (acknowledged, never reopened).
3. A stream in the receiver's own space that it never opened:
   `STREAM_STATE_ERROR`. A peer-space index at or above the receiver's
   cumulative stream limit: `STREAM_LIMIT_ERROR`, before any stream opens.
4. Data beyond a known final size, a FIN that disagrees with it, or a FIN
   below data already received: `FINAL_SIZE_ERROR`.
5. The stream's highest offset above its limit, then the connection total
   above its limit: `FLOW_CONTROL_ERROR`
   ([FC-5](10-flow-control.md#fc-5)).

<a id="fr-6"></a>
## FR-6 · Packing

A sender MUST put at most one frame that runs to the end (STREAM without
`LEN`, DATAGRAM `0x30`) in a packet, as its last frame, and MUST keep the
plaintext within `MAX_PLAINTEXT` (1170 B). It SHOULD pack in this order:
ACK; PATH_RESPONSE and PATH_CHALLENGE; credit frames; RESET_STREAM;
STREAM and DATAGRAM; PING last. PING is added only to a probe: to a PTO
probe ([RC-6](12-recovery.md#rc-6)) that would otherwise carry nothing
ack-eliciting, and always to the contested probe
([SE-5](07-session.md#se-5)), even after path frames. A CLOSE travels
alone in its packet ([CL-1](13-close.md#cl-1)). A sender SHOULD use
DATAGRAM `0x31` when it fits and `0x30` otherwise. Informative: the
reference implementation always sets `LEN` on STREAM and fills streams
round-robin, 1024 B per pass.

<a id="fr-7"></a>
## FR-7 · Ack-eliciting and retransmission

1. A packet is ack-eliciting if it contains at least one ack-eliciting
   frame ([FR-3](#fr-3)). Keepalives, ACK-only packets and CLOSE packets
   are not.
2. When a packet is declared lost ([RC-5](12-recovery.md#rc-5)):
   **ranges**, its stream bytes are sent again in new packets;
   **regenerate**, the frame is sent again with the current value;
   **never**, nothing is resent. A PATH_CHALLENGE stays owed until the
   address is validated ([SE-7](07-session.md#se-7)), a PATH_RESPONSE is
   sent once per challenge received, and a CLOSE is repeated only by the
   reply rule of [CL-1](13-close.md#cl-1).
