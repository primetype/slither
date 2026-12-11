# 12 · Acknowledgement, loss recovery and congestion control

This file defines how Data packets are acknowledged, how a sender detects
loss and probes, and the congestion controller. Depends on
[SE-2](07-session.md#se-2) to [SE-7](07-session.md#se-7),
[FR-2](08-frames.md#fr-2), [FR-4](08-frames.md#fr-4),
[FR-7](08-frames.md#fr-7), [CN-3](14-constants.md#cn-3). Normative unless
marked informative.

The design is RFC 9002 over one packet-number space: the counter
([SE-2](07-session.md#se-2)) is the packet number. Only the differences
from RFC 9002 and the values in use are stated. WIRE and REQUIRED rules
are observable and must match; RECOMMENDED rules are the reference
behaviour; paragraphs marked informative are local policy.

<a id="rc-1"></a>
## RC-1 · ACK ranges

The ACK frame layout is in [FR-4](08-frames.md#fr-4). Its ranges follow
RFC 9000 Section 19.3.1 over counters [WIRE]:

1. The first block covers `largest - first_range ..= largest`.
2. For each further `(gap, range)` pair, with `prev_smallest` the
   smallest counter of the preceding block, the block's largest is
   `prev_smallest - gap - 2` and it covers
   `block_largest - range ..= block_largest`.
3. `range_count` is at most MAX_ACK_RANGES (64) pairs, so at most 65
   blocks. An ACK with more pairs, or with a block below counter 0, is
   malformed ([FR-2](08-frames.md#fr-2)).
4. There is no ACK delay exponent and there are no ECN counts.

A receiver acknowledges only packets it accepted as authenticated and
fresh ([SE-3](07-session.md#se-3)). It SHOULD list blocks newest first
and, when they do not fit in 64 pairs or in the packet, drop the oldest.

Informative: the reference implementation derives each ACK from its
replay window, so it never acknowledges a counter older than that window
(REPLAY_WINDOW, 2048 counters).

<a id="rc-2"></a>
## RC-2 · ack_delay

`ack_delay` is an integer number of microseconds [WIRE], from the arrival
of the packet bearing `largest` to the emission of the ACK. It is 0 when
that packet was a keepalive (empty plaintext).

<a id="rc-3"></a>
## RC-3 · Receiver obligations

1. Only an authenticated, fresh, ack-eliciting packet
   ([FR-7](08-frames.md#fr-7)) creates an obligation to acknowledge. A
   duplicate or replayed packet MUST NOT cause an ACK.
2. An ack-eliciting packet MUST be acknowledged within MAX_ACK_DELAY
   (25 ms) of its arrival [REQUIRED]; the peer's probe timeout (RC-6)
   assumes this bound.
3. An ack-eliciting packet whose counter is not exactly one greater than
   the greatest counter received before it SHOULD be acknowledged at
   once, as SHOULD one that arrives before any other packet.
4. Otherwise an ACK SHOULD follow at least every ACK_ELICITING_PER_ACK
   (2) ack-eliciting packets.
5. An owed ACK rides the next packet sent for another reason, else goes
   alone. A packet of only ACK and PADDING frames is not ack-eliciting,
   is not tracked for loss and ignores the congestion window. A receiver
   MUST NOT send a packet only to acknowledge non-ack-eliciting packets.

Informative: the reference implementation holds the ACK of rule 4 until
it has read every datagram already waiting on its socket, then sends one
ACK for the burst, or sends it at once after ACK_COALESCE_MAX (32)
unacknowledged ack-eliciting packets. Rules 2 and 3 still hold.

<a id="rc-4"></a>
## RC-4 · Processing an ACK

1. An ACK whose `largest` exceeds the highest counter its receiver has
   sealed on the connection MUST be ignored whole; the packet's other
   frames still apply. (RFC 9000 Section 13.1 would permit closing.)
2. Acknowledging a counter twice has no further effect.
3. Newly acknowledged packets leave the in-flight set and feed RC-5 and
   RC-7.

Informative: intersecting each block with the in-flight set, rather than
expanding it, keeps a legal ACK spanning billions of counters cheap.

<a id="rc-5"></a>
## RC-5 · RTT and loss detection

RFC 9002 Section 5 and Section 6.1 [RECOMMENDED], with:

1. Before the first sample, smoothed RTT is K_INITIAL_RTT (333 ms) and
   rttvar is half of it.
2. A sample is taken only when the ACK's `largest` is newly
   acknowledged. The peer's `ack_delay` is capped at MAX_ACK_DELAY
   (25 ms), a protocol constant rather than a value the peer advertises,
   and is subtracted only if the result stays at or above min_rtt.
3. A packet below the largest acknowledged counter is lost when that counter
   exceeds its own by K_PACKET_THRESHOLD (3) or more, whether or not the
   counters between are acknowledged, or when its age reaches 9/8 x max(smoothed
   RTT, latest RTT), at least K_GRANULARITY (1 ms).
4. A lost packet is never sent again as a packet. Its frames that still
   need delivery go in new packets under new counters, as
   [FR-7](08-frames.md#fr-7) classifies them.

<a id="rc-6"></a>
## RC-6 · Probe timeout

RFC 9002 Section 6.2 [RECOMMENDED], with:

1. PTO = smoothed RTT + max(4 x rttvar, 1 ms) + MAX_ACK_DELAY (25 ms),
   times 2^pto_count, the multiplier capped at PTO_BACKOFF_CAP (8).
2. Before the first RTT sample the first PTO is about 1 024 ms; the
   handshake round trip is not a sample. On a KEM dial the confirmation
   is resent on its own schedule until establishment
   ([HK-4](05-handshake-kem.md#hk-4)(5)); the PTO governs from
   establishment, with pto_count at 0.
3. The timer runs from the last ack-eliciting send, only while an
   ack-eliciting packet is in flight. pto_count returns to 0 when any
   packet is newly acknowledged.
4. Each expiry sends one ack-eliciting packet, the probe: frames owed for
   delivery if any, else a PING frame. While the peer address is
   unvalidated the probe carries the owed PATH_CHALLENGE
   ([SE-7](07-session.md#se-7)) and needs no PING.
5. A probe is a quiet send ([SE-4](07-session.md#se-4)), ignores the
   congestion window, counts as in flight, and is subject to the
   amplification limit of [SE-7](07-session.md#se-7).

Informative: while that limit leaves no room for a 39 B datagram (a
PATH_CHALLENGE alone), the reference implementation does not arm the
timer and pto_count does not grow.

<a id="rc-7"></a>
## RC-7 · Congestion control

NewReno as in RFC 9002 Section 7 [RECOMMENDED]. Nothing about it is on the wire.

1. Window and bytes in flight count whole datagrams: header, ciphertext
   and tag. Initial window INITIAL_WINDOW (12 000 B), minimum
   MINIMUM_WINDOW (2 400 B). A packet subject to the window is sent
   only if bytes in flight plus its size are at most the window.
2. In slow start, below the slow-start threshold (unbounded at first), the
   window grows by the bytes acknowledged. In congestion avoidance the window
   grows by MAX_DATAGRAM (1200 B) per window's worth of bytes acknowledged.
3. A loss event multiplies the window by LOSS_REDUCTION_FACTOR (0.5, an
   integer halving), not below the minimum, sets the slow-start
   threshold to the result and starts a recovery period. The packets
   declared lost together form one event, judged by the earliest sent:
   an event whose earliest packet was sent at or before the period's
   start causes no reduction. Acknowledgements of such packets do not
   grow the window.
4. Acknowledgements of packets sent while the sender had nothing more to
   send do not grow the window.
5. Persistent congestion: two ack-eliciting packets sent more than
   PTO x PERSISTENT_CONGESTION_THRESHOLD (3) apart are lost with no
   packet between them acknowledged, PTO computed with pto_count = 0 and
   only once an RTT sample exists. The window falls to the minimum,
   unless item 3 exempts the loss event.
6. When the peer address moves ([SE-6](07-session.md#se-6)) the
   controller returns to its initial state and a recovery period starts
   at that instant. Packets sent before the move give no RTT sample and
   do not count toward persistent congestion; min_rtt is measured
   afresh; smoothed RTT, rttvar and the probe state carry over.
7. Sent regardless of the window: packets that are not ack-eliciting
   (ACK only, CLOSE, keepalive), PTO probes, and the contested-connection
   probe ([SE-5](07-session.md#se-5)).
8. No pacing, no ECN.

Informative: after persistent congestion the reference implementation
keeps the recovery period the loss started, where RFC 9002 clears it.
