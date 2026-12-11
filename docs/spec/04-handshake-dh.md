# 04 · Handshake, DH family

Defines the initiator and responder behaviour of the IK and IKpsk1 suites.
Depends on [PKT-3](01-packets.md#pkt-3), [PKT-4](01-packets.md#pkt-4),
[MAC-3](02-mac1.md#mac-3), [NZ-6](03-noise.md#nz-6) and
[06-admission](06-admission.md). Normative unless marked informative.

<a id="hd-1"></a>
## HD-1 · Initiator

A dial is the initiator's whole sequence of attempts toward one peer static
key at one peer address. An attempt is one fresh message 1 and what follows it.

1. For each attempt the initiator MUST draw a random nonzero `sender_index`,
   which MUST differ from every index it uses ([PKT-2](01-packets.md#pkt-2)),
   generate a fresh ephemeral key, and take a timestamp per
   [NZ-8](03-noise.md#nz-8). It sends
   one HandshakeInit ([PKT-3](01-packets.md#pkt-3)) to the dialled address,
   mac1 keyed on the peer's static key ([MAC-1](02-mac1.md#mac-1)).
2. Every attempt MUST be a completely new message 1: new ephemeral, new
   `sender_index`, new strictly greater timestamp. Starting an attempt retires
   the previous attempt's `sender_index`.
3. The initiator SHOULD start a new attempt `RETRANSMIT_BASE` (5 s) plus a
   uniform random delay in [0, `RETRANSMIT_JITTER_MAX`] ([0, 333 ms]) after
   the send of the previous one, a fresh delay each time. The interval is
   fixed, not exponential.
4. The initiator SHOULD give up `HANDSHAKE_GIVEUP` (90 s) after its first
   attempt. A give-up that falls at the same instant as a new attempt wins:
   no attempt is sent at that instant.
5. The initiator processes a HandshakeResp only if its length is exact
   ([PKT-7](01-packets.md#pkt-7)), its `receiver_index` equals the current
   attempt's `sender_index`, and its mac1 verifies under the initiator's own
   static key. It MUST NOT process a second HandshakeResp for the same
   attempt: the first one that passes these checks spends the attempt, even
   if its Noise processing then fails; the dial then waits for its next
   scheduled attempt.
6. The source address of the HandshakeResp MUST be ignored. The connection's
   peer address is the dialled address, and it starts validated.
7. When message 2 completes the handshake the connection is established. The
   initiator's receive index is its own `sender_index`; the peer's receive
   index is the HandshakeResp's `sender_index`.

<a id="hd-2"></a>
## HD-2 · Responder

1. The responder drops silently every HandshakeInit that fails the packet gate
   ([PKT-1](01-packets.md#pkt-1), [PKT-7](01-packets.md#pkt-7)) or mac1
   ([MAC-3](02-mac1.md#mac-3)). Informative: a valid one is then subject to
   the rate limit and the parked queue of [AD-2](06-admission.md#ad-2) and
   [AD-3](06-admission.md#ad-3).
2. Processing `e`, `es` and `s` (decrypting `s`) yields the initiator's
   claimed static key. Processing `ss` (and `psk` on IKpsk1) and decrypting
   the payload proves possession of that key and yields the timestamp. A
   message 1 whose decryption fails, or for whose claimed static key the
   responder holds no PSK on IKpsk1, is dropped.
3. The responder then applies the timestamp guard
   ([AD-4](06-admission.md#ad-4)) and the one-connection-per-static rules
   ([AD-5](06-admission.md#ad-5), [AD-6](06-admission.md#ad-6)). A message 1
   refused by any of them gets no reply.
4. To answer, the responder draws a fresh random nonzero `sender_index`
   (same rule as HD-1(1)), writes message 2 (`e, ee, se`, empty payload,
   [NZ-6](03-noise.md#nz-6)) and sends one HandshakeResp
   ([PKT-4](01-packets.md#pkt-4)) with `receiver_index` set to the
   initiator's `sender_index` and mac1 keyed on the initiator's proven static
   key, to the source address of message 1.
5. The responder sends message 2 once and never retransmits it. A lost
   message 2 is recovered by the initiator's next attempt, which is a new
   message 1.
6. A refused or failed message 1 gets no reply of any kind.

<a id="hd-3"></a>
## HD-3 · Establishment

1. On the responder the connection is established when message 2 is sent.
   Its receive index is its own `sender_index`; the peer's receive index is
   the initiator's `sender_index`.
2. The responder's peer address is the source address of message 1. It
   starts unvalidated: the amplification limit and path validation of
   [SE-7](07-session.md#se-7) apply until it is validated.
3. Both sides then derive transport keys ([NZ-10](03-noise.md#nz-10)) and
   follow [07-session](07-session.md).
4. The initiator of the handshake that produced the connection is the
   connection initiator for stream identifiers ([ST-1](09-streams.md#st-1)),
   on both families.
5. The handshake adds no packet after message 2: on the DH family the
   initiator sends nothing at establishment, and the first Data packets are
   those [07-session](07-session.md) and the application produce.

<a id="hd-4"></a>
## HD-4 · Simultaneous open

A simultaneous open occurs when a message 1 arrives from a peer to whose
static key the receiver has a dial in progress.

1. The receiver processes the inbound message 1 through `ss` and the payload
   decryption, using the PSK of its own dial on IKpsk1, then checks the
   timestamp guard ([AD-4](06-admission.md#ad-4)). If either fails, the
   message 1 is dropped and the dial is untouched.
2. The tie-break rule ([AD-6](06-admission.md#ad-6)) then decides. If the
   receiver's static key is the smaller, it is the initiator: it MUST drop the
   inbound message 1 without reply, MUST record its timestamp in the
   timestamp guard, and its own dial continues.
3. Otherwise the receiver MUST cancel its dial (its current attempt's
   `sender_index` is retired and a later message 2 for it is dropped), record
   the inbound timestamp, and answer as responder per HD-2(4). The resulting
   connection has the responder role and the message 1 source as its peer
   address (HD-3).
4. Exactly one connection results on both sides: the side whose static key
   is smaller as initiator, from its message 1 and the other side's
   message 2.

Informative: the reference implementation detects the crossing in two
places. A message 1 whose source equals a dialled address has its claimed
static key read on arrival; any other message 1 is parked, and the
comparison runs when the parked message 1 is read or answered. Both apply the
same rule.

<a id="hd-5"></a>
## HD-5 · What the initiator observes on failure

Informative. Every refusal at the responder is silent: a gate or mac1
failure, an empty rate limit, a full queue, a failed decryption (including a
PSK mismatch, [NZ-9](03-noise.md#nz-9)), the timestamp guard, a refused
replacement, a message 1 dropped by the tie-break, or an application that
declines. The initiator sees no reply and gives up after `HANDSHAKE_GIVEUP`
(90 s).
