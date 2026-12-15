# 14 · Constants

This file lists every named constant and timer of wire version 1 with its
value, unit and class. Depends on: every other file of this
specification. Normative unless marked informative.

A value repeated elsewhere in this specification equals its row here.
Names are wire names; a value without one is named in plain words. The
cited section states the value and may not repeat the name. Two names
joined by "/" share a row, with their values in the same order.

<a id="cn-1"></a>
## CN-1 · Classes

| Class | Meaning |
|---|---|
| WIRE | A byte, a layout, a code point or a length. Exact. |
| REQUIRED | Behaviour both peers must share to interoperate. Exact. |
| RECOMMENDED | Behaviour a peer SHOULD match to work well with the reference implementation; a different value does not break interoperation. |
| LOCAL | Policy of the reference implementation that a peer cannot rely on. Informative. |
| REQUIRED (as an upper bound), REQUIRED (as a lower bound) | On a first-contact endpoint, a limit both peers rely on rather than an exact value: a value MUST NOT exceed an upper bound or fall below a lower bound; the cited section states what is bounded. |

Nothing here is negotiated on the wire.

<a id="cn-2"></a>
## CN-2 · Wire constants

| Name | Value | Unit | Class | Defined in |
|---|---|---|---|---|
| VERSION | 0x01 | byte | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PROLOGUE | `slither` then 0x01 (8 bytes) | bytes | WIRE | [NZ-5](03-noise.md#nz-5) |
| PKT_HANDSHAKE_INIT | 0x01 | type | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PKT_HANDSHAKE_RESP | 0x02 | type | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PKT_DATA | 0x03 | type | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PKT_RESERVED_UNUSED / PKT_RESERVED_COOKIE | 0x04 / 0x05, never sent | type | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PKT_INIT_FRAG / PKT_RESP_FRAG | 0x06 / 0x07 | type | WIRE | [PKT-1](01-packets.md#pkt-1) |
| PKT_FX1_FRAG / PKT_FX2_FRAG / PKT_FX3_FRAG / PKT_FX4_FRAG | 0x08 / 0x09 / 0x0a / 0x0b (first contact) | type | WIRE | [FX-4](16-first-contact.md#fx-4) |
| INIT_HEADER_LEN | 6 | B | WIRE | [PKT-3](01-packets.md#pkt-3) |
| RESP_HEADER_LEN | 10 | B | WIRE | [PKT-4](01-packets.md#pkt-4) |
| DATA_HEADER_LEN | 14 | B | WIRE | [PKT-5](01-packets.md#pkt-5) |
| INIT_FRAG_HEADER_LEN / RESP_FRAG_HEADER_LEN | 7 / 11 | B | WIRE | [PKT-6](01-packets.md#pkt-6) |
| INIT_FRAG_OVERHEAD / RESP_FRAG_OVERHEAD | 23 / 27 (header and mac1) | B | WIRE | [PKT-6](01-packets.md#pkt-6) |
| MAC1_LABEL | `slither mac1` (12 bytes) | bytes | WIRE | [MAC-1](02-mac1.md#mac-1) |
| MAC1_LEN | 16 | B | WIRE | [MAC-1](02-mac1.md#mac-1) |
| FX_MAC1_LABEL | `slither first-contact mac1` (26 bytes) | bytes | WIRE | [FX-6](16-first-contact.md#fx-6) |
| first-contact prologue | PROLOGUE, a length byte, then the context (10 to 264 bytes) | bytes | WIRE | [FX-2](16-first-contact.md#fx-2) |
| FX_CONTEXT_MAX | 255 (minimum 1) | B | WIRE | [FX-2](16-first-contact.md#fx-2) |
| TIMESTAMP_LEN / MSG1_PAYLOAD_LEN | 12 / 12 | B | WIRE | [NZ-8](03-noise.md#nz-8) |
| AEAD_TAG_LEN | 16 | B | WIRE | [NZ-4](03-noise.md#nz-4) |
| STATIC_PUBLIC_LEN | 65 (P-256) | B | WIRE | [NZ-2](03-noise.md#nz-2) |
| IK_MSG1_LEN / IK_MSG2_LEN | 174 / 81 (P-256 suites) | B | WIRE | [PKT-7](01-packets.md#pkt-7) |
| INIT_PACKET_LEN / RESP_PACKET_LEN | 196 / 107 (P-256 suites) | B | WIRE | [PKT-7](01-packets.md#pkt-7) |
| MLKEM768_INIT_FRAG_COUNT / MLKEM768_RESP_FRAG_COUNT | 3 / 2 | fragments | WIRE | [HK-2](05-handshake-kem.md#hk-2) |
| MLKEM1024_INIT_FRAG_COUNT / MLKEM1024_RESP_FRAG_COUNT | 5 / 3 | fragments | WIRE | [HK-2](05-handshake-kem.md#hk-2) |
| MLKEM768_FX_MSG1_LEN / MLKEM768_FX_MSG2_LEN / MLKEM768_FX_MSG3_LEN / MLKEM768_FX_MSG4_LEN | 1200 / 2304 / 2320 / 1120 | B | WIRE | [FX-3](16-first-contact.md#fx-3) |
| MLKEM1024_FX_MSG1_LEN / MLKEM1024_FX_MSG2_LEN / MLKEM1024_FX_MSG3_LEN / MLKEM1024_FX_MSG4_LEN | 1584 / 3168 / 3184 / 1600 | B | WIRE | [FX-3](16-first-contact.md#fx-3) |
| MLKEM768_FX1_FRAG_COUNT / MLKEM768_FX2_FRAG_COUNT / MLKEM768_FX3_FRAG_COUNT / MLKEM768_FX4_FRAG_COUNT | 2 / 2 / 2 / 1 | fragments | WIRE | [FX-5](16-first-contact.md#fx-5) |
| MLKEM1024_FX1_FRAG_COUNT / MLKEM1024_FX2_FRAG_COUNT / MLKEM1024_FX3_FRAG_COUNT / MLKEM1024_FX4_FRAG_COUNT | 2 / 3 / 3 / 2 | fragments | WIRE | [FX-5](16-first-contact.md#fx-5) |
| MAX_DATAGRAM / MAX_PLAINTEXT | 1200 / 1170 | B | WIRE | [PKT-8](01-packets.md#pkt-8) |
| MAX_DATAGRAM_PAYLOAD | 1169 | B | WIRE | [DG-2](11-datagrams.md#dg-2) |
| FRAME_PADDING | 0x00 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_PING | 0x01 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_ACK | 0x02 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_RESET_STREAM | 0x04 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_STOP_SENDING_RESERVED | 0x05, never sent | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_STREAM_BASE .. FRAME_STREAM_MAX | 0x08 .. 0x0f | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_MAX_DATA | 0x10 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_MAX_STREAM_DATA | 0x11 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_MAX_STREAMS_BIDI / FRAME_MAX_STREAMS_UNI | 0x12 / 0x13 | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_PATH_CHALLENGE / FRAME_PATH_RESPONSE | 0x1a / 0x1b | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_CLOSE | 0x1c | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| FRAME_DATAGRAM / FRAME_DATAGRAM_LEN | 0x30 / 0x31 (with length) | frame type | WIRE | [FR-3](08-frames.md#fr-3) |
| STREAM_OFF / STREAM_LEN / STREAM_FIN | 0x04 / 0x02 / 0x01 | flag bit | WIRE | [FR-4](08-frames.md#fr-4) |
| STREAM_FLAG_MASK | 0x07 | flag bits | WIRE | [FR-4](08-frames.md#fr-4) |
| NO_ERROR | 0x00 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| PROTOCOL_VIOLATION | 0x01 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| FLOW_CONTROL_ERROR | 0x02 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| STREAM_LIMIT_ERROR | 0x03 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| STREAM_STATE_ERROR | 0x04 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| FINAL_SIZE_ERROR | 0x05 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| MESSAGE_OVERFLOW | 0x06 | error code | WIRE | [CL-3](13-close.md#cl-3) |
| reserved error codes | 0x07 .. 0x0f, never sent | error code | WIRE | [CL-3](13-close.md#cl-3) |
| APPLICATION_ERROR_BASE | 0x10 | error code | WIRE | [CL-3](13-close.md#cl-3) |

"P-256 suites": IK and IKpsk1 over P-256, any cipher and hash.
[PKT-7](01-packets.md#pkt-7) gives every curve and the KEM fragments;
[FX-5](16-first-contact.md#fx-5) gives every first-contact fragment
length.

<a id="cn-3"></a>
## CN-3 · Behaviour constants

| Name | Value | Unit | Class | Defined in |
|---|---|---|---|---|
| REKEY_EPOCH_MSGS | 65 536 | counters per epoch | REQUIRED | [SE-1](07-session.md#se-1) |
| MAX_EPOCH_JUMP | 2 | epochs | REQUIRED | [SE-1](07-session.md#se-1) |
| REPLAY_WINDOW | 2048 | counters | RECOMMENDED | [SE-3](07-session.md#se-3) |
| AMPLIFICATION_FACTOR | 3 | bytes sent per byte received | REQUIRED | [SE-7](07-session.md#se-7) |
| INITIAL_MAX_DATA | 1 048 576 | B | REQUIRED | [FC-2](10-flow-control.md#fc-2) |
| INITIAL_MAX_STREAM_DATA | 262 144 | B | REQUIRED | [FC-2](10-flow-control.md#fc-2) |
| INITIAL_MAX_STREAMS_BIDI / INITIAL_MAX_STREAMS_UNI | 32 / 128 | streams, cumulative | REQUIRED | [FC-2](10-flow-control.md#fc-2) |
| MESSAGE_RECV_MAX | 262 144 | B | REQUIRED | [ST-6](09-streams.md#st-6) |
| REASSEMBLY_CHUNKS_MAX | 1024 | ranges per stream (floor) | RECOMMENDED | [FC-5](10-flow-control.md#fc-5) |
| REASSEMBLY_MIN_CONFORMING_FRAME | 1024 | B | RECOMMENDED | [FC-5](10-flow-control.md#fc-5) |
| CLOSE_REASON_MAX | 256 | B | REQUIRED | [FR-4](08-frames.md#fr-4) |
| MAX_ACK_RANGES | 64 | (gap, range) pairs | REQUIRED | [RC-1](12-recovery.md#rc-1) |
| MAX_ACK_DELAY | 25 | ms | REQUIRED (as a bound) | [RC-3](12-recovery.md#rc-3) |
| ACK_ELICITING_PER_ACK | 2 | packets | RECOMMENDED | [RC-3](12-recovery.md#rc-3) |
| K_INITIAL_RTT | 333 | ms | RECOMMENDED | [RC-5](12-recovery.md#rc-5) |
| K_PACKET_THRESHOLD | 3 | counters | RECOMMENDED | [RC-5](12-recovery.md#rc-5) |
| K_TIME_THRESHOLD_NUM / K_TIME_THRESHOLD_DEN | 9 / 8 | ratio of RTT | RECOMMENDED | [RC-5](12-recovery.md#rc-5) |
| K_GRANULARITY | 1 | ms | RECOMMENDED | [RC-5](12-recovery.md#rc-5) |
| PTO_BACKOFF_CAP | 8 | multiplier | RECOMMENDED | [RC-6](12-recovery.md#rc-6) |
| INITIAL_WINDOW | 12 000 | B | RECOMMENDED | [RC-7](12-recovery.md#rc-7) |
| MINIMUM_WINDOW | 2 400 | B | RECOMMENDED | [RC-7](12-recovery.md#rc-7) |
| LOSS_REDUCTION_FACTOR | 0.5 | factor | RECOMMENDED | [RC-7](12-recovery.md#rc-7) |
| PERSISTENT_CONGESTION_THRESHOLD | 3 | PTO periods | RECOMMENDED | [RC-7](12-recovery.md#rc-7) |
| FX_ATTEMPTS | 8 | distinct message 1s answered per first-contact window; also the most failed message 1s remembered | REQUIRED (as an upper bound) | [FX-7](16-first-contact.md#fx-7) |
| FX_DUPLICATE_ANSWERS | 8 | resends per stored message 2 | REQUIRED (as an upper bound) | [FX-7](16-first-contact.md#fx-7) |
| FX_FRESH_ATTEMPTS | 3 | fresh attempts per dial | REQUIRED (as an upper bound) | [FX-8](16-first-contact.md#fx-8) |
| first-contact initiator partials | 2 | partials per expected message | REQUIRED (as an upper bound) | [FX-8](16-first-contact.md#fx-8) |
| key-check comparison | 128 | bits, at least | REQUIRED (as a lower bound) | [FX-8](16-first-contact.md#fx-8) |

<a id="cn-4"></a>
## CN-4 · Timers

| Name | Value | Unit | Class | Defined in |
|---|---|---|---|---|
| RETRANSMIT_BASE | 5 | s | RECOMMENDED | [HD-1](04-handshake-dh.md#hd-1) |
| RETRANSMIT_JITTER_MAX | 333 | ms | RECOMMENDED | [HD-1](04-handshake-dh.md#hd-1), [HK-4](05-handshake-kem.md#hk-4) |
| HANDSHAKE_GIVEUP | 90 | s | RECOMMENDED | [HD-1](04-handshake-dh.md#hd-1) |
| DIAL_INTERVALS_MS | 1 000, 2 000, 4 000, 8 000, 16 000, 32 000, 64 000 | ms | RECOMMENDED | [HK-4](05-handshake-kem.md#hk-4) |
| DIAL_ATTEMPTS | 7 | attempts | RECOMMENDED | [HK-4](05-handshake-kem.md#hk-4) |
| DIAL_NOMINAL_END_MS | 127 000 | ms | RECOMMENDED | [HK-4](05-handshake-kem.md#hk-4) |
| CONFIRM_RESEND_MS | 250 | ms, first wait; doubles to 8x | RECOMMENDED | [HK-4](05-handshake-kem.md#hk-4), [FX-8](16-first-contact.md#fx-8) |
| FRAG_PARTIAL_TTL | 2 | s from the first fragment | RECOMMENDED | [HK-3](05-handshake-kem.md#hk-3), [FX-7](16-first-contact.md#fx-7) |
| RESP_PARTIAL_TTL | 2 | s from the first fragment | LOCAL | [HK-3](05-handshake-kem.md#hk-3) |
| RESP_PARTIAL_TTL on a first-contact initiator | 2 | s from the first fragment | RECOMMENDED | [FX-8](16-first-contact.md#fx-8) |
| UNCONFIRMED_LIFETIME | 4 | s from message 2 | RECOMMENDED | [HK-5](05-handshake-kem.md#hk-5) |
| FX_RESEND_MS | 250 | ms, first wait; doubles to 8x (2 000 ms); bounds each wait | REQUIRED (as a lower bound) | [FX-8](16-first-contact.md#fx-8) |
| FX_MSG4_WAIT_MS | 2 000 | ms from the first send of message 3 | REQUIRED (as an upper bound) | [FX-8](16-first-contact.md#fx-8) |
| FX_HALF_OPEN_MS | 4 000 | ms from the latest send of the attempt's message 2, ending at D at the latest (responder); from the attempt's first message 1, when a fresh attempt falls due (initiator) | REQUIRED (as a lower bound, on the responder; note 5) | [FX-7](16-first-contact.md#fx-7), [FX-8](16-first-contact.md#fx-8) |
| FX_CONFIRM_LIFETIME_MS | 4 000 | ms from the first send of message 4 | REQUIRED (note 5) | [FX-7](16-first-contact.md#fx-7) |
| FX_CONFIRM_WAIT_MS | 6 000 | ms from the moment message 4 is read | REQUIRED (as a lower bound; note 5) | [FX-8](16-first-contact.md#fx-8) |
| FX_WINDOW_MAX_S | 120 | s from the opening of the first-contact window or the start of the dial | REQUIRED (as an upper bound) | [FX-7](16-first-contact.md#fx-7), [FX-8](16-first-contact.md#fx-8) |
| KEEPALIVE_TIMEOUT / DEAD_TIMEOUT | 10 / 25 | s | REQUIRED relation (note 4) | [SE-5](07-session.md#se-5) |
| PERSISTENT_KEEPALIVE_DEFAULT / PERSISTENT_KEEPALIVE_MIN | 10 / 1 | s | RECOMMENDED | [SE-5](07-session.md#se-5) |
| CLOSE_LINGER / CLOSE_REPLY_MIN_INTERVAL | 5 / 1 | s | RECOMMENDED | [CL-1](13-close.md#cl-1) |
| INTRO_TTL | 15 | s from the last refresh | LOCAL | [AD-3](06-admission.md#ad-3) |
| TS_GUARD_ORPHAN_TTL | 15 (equal to INTRO_TTL) | s | LOCAL | [AD-4](06-admission.md#ad-4) |

1. Every classical and KEM attempt interval adds a uniform random delay
   in [0, RETRANSMIT_JITTER_MAX]; the confirmation resends
   ([HK-4](05-handshake-kem.md#hk-4)) add none. KEM attempts start 0, 1,
   3, 7, 15, 31 and 63 s into the dial, which ends at 127 s plus the jitter.
   First-contact resends and fresh attempts
   ([FX-8](16-first-contact.md#fx-8)) add none; a first-contact dial ends
   as [FX-8](16-first-contact.md#fx-8) states.
2. KEEPALIVE_TIMEOUT is also the wait of the contested-connection probe.
3. Persistent keepalive is off unless enabled; its interval lies in
   [PERSISTENT_KEEPALIVE_MIN, dead timeout).
4. The two values are defaults; peers MAY agree others out of band. A
   side's DEAD_TIMEOUT MUST exceed its peer's KEEPALIVE_TIMEOUT plus one
   round trip, or an idle connection on which a keepalive is owed dies.
   The reference refuses a pair unless DEAD_TIMEOUT exceeds twice
   KEEPALIVE_TIMEOUT plus K_INITIAL_RTT and a scheduling margin, which
   leaves room for one lost keepalive. A connection on which no keepalive
   is owed, such as a DH connection that has carried nothing since
   establishment, ends at DEAD_TIMEOUT.
5. The first-contact timers are not negotiated. A responder's
   FX_HALF_OPEN_MS is at least the value given, its
   FX_CONFIRM_LIFETIME_MS is exactly the value given, an initiator's
   FX_MSG4_WAIT_MS is at most the value given and its FX_CONFIRM_WAIT_MS
   at least the value given. Any two implementations then keep the
   relations of [FX-11](16-first-contact.md#fx-11)(4) for any round trip
   under 2 s. The responder's FX_HALF_OPEN_MS restarts at each send of
   the attempt's message 2 and ends at D at the latest
   ([FX-7](16-first-contact.md#fx-7)(3)).

<a id="cn-5"></a>
## CN-5 · Reference-implementation limits

Informative; a peer cannot rely on these. The first four are
configurable defaults; the unconfirmed-session bound follows from them.

| Name | Value | Unit | Class | Defined in |
|---|---|---|---|---|
| INTRO_QUEUE_CAP | 1024 | parked message 1s | LOCAL | [AD-3](06-admission.md#ad-3) |
| INTRO_MAX_PER_SOURCE | 4 | parked message 1s | LOCAL | [AD-3](06-admission.md#ad-3) |
| message-1 bucket rate | 50 | tokens per s | LOCAL | [AD-2](06-admission.md#ad-2) |
| message-1 bucket burst | 16 | tokens | LOCAL | [AD-2](06-admission.md#ad-2) |
| unconfirmed-session bound | 216 (burst + rate x UNCONFIRMED_LIFETIME) | sessions | LOCAL | [HK-5](05-handshake-kem.md#hk-5) |
| TS_GUARD_ORPHAN_CAP | 1024 | entries | LOCAL | [AD-4](06-admission.md#ad-4) |
| FRAG_TABLE_CAP | 256 | message-1 partials | LOCAL | [HK-3](05-handshake-kem.md#hk-3) |
| FRAG_PARTIALS_PER_SOURCE | 2 | message-1 partials | LOCAL | [HK-3](05-handshake-kem.md#hk-3) |
| RESP_PARTIALS_PER_ATTEMPT | 2 | message-2 partials | LOCAL | [HK-3](05-handshake-kem.md#hk-3) |
| FX_PARTIALS_CAP | 16 | first-contact message-1 partials; message-3 partials per attempt | LOCAL | [FX-7](16-first-contact.md#fx-7) |
| DECAP_ATTEMPTS | 3 | decapsulations per parked message 1 | LOCAL | [HK-5](05-handshake-kem.md#hk-5) |
| DATAGRAM_SEND_QUEUE / DATAGRAM_RECV_QUEUE | 64 / 64 | datagrams | LOCAL | [DG-3](11-datagrams.md#dg-3) |
| ACK_COALESCE_MAX | 32 | packets | LOCAL | [RC-3](12-recovery.md#rc-3) |
| STREAMS_CREDIT_BATCH | 8 | streams | LOCAL | [FC-4](10-flow-control.md#fc-4) |
| CREDIT_REGRANT_DIVISOR | 2 | divisor of the window | LOCAL | [FC-3](10-flow-control.md#fc-3) |
