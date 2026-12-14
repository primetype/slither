# 05 · Handshake, KEM family

Defines the pqIK and pqIKpsk1 handshakes: fragments, reassembly, both roles
and the confirmation. Depends on [PKT-6](01-packets.md#pkt-6),
[PKT-7](01-packets.md#pkt-7), [NZ-7](03-noise.md#nz-7) and
[06-admission](06-admission.md). Normative unless marked informative.

<a id="hk-1"></a>
## HK-1 · Overview (informative)

Messages travel as fragments. Message 1 does not prove the initiator's
static key, so the responder holds an unconfirmed session until the
initiator's first Data packet opens under the new keys (the confirmation).
A first-contact endpoint's four-message handshake is defined in
[16-first-contact](16-first-contact.md); it reuses only the items of HK-2
to HK-5 that [FX-1](16-first-contact.md#fx-1)(6) lists.

<a id="hk-2"></a>
## HK-2 · Fragmentation

1. A message of `L` bytes in `n` fragments is `L mod n` chunks of
   `ceil(L / n)` bytes, then the rest of `floor(L / n)` bytes. Chunk `i` is
   the bytes starting where chunk `i - 1` ended, sent with `frag_index = i`.
   Nothing is padded.
2. `n` is the fewest fragments that fit `MAX_DATAGRAM` (1200 B): at most
   1177 B of chunk per INIT_FRAG (overhead 23 B), 1173 B per RESP_FRAG
   (overhead 27 B). Hence:

| Parameter set | Message | Count | Chunk lengths (offsets) | Datagram lengths | Total |
|---|---|---|---|---|---|
| ML-KEM-768 | message 1, 3500 B | 3 | 1167 (0), 1167 (1167), 1166 (2334) | 1190, 1190, 1189 | 3569 B |
| ML-KEM-768 | message 2, 2208 B | 2 | 1104 (0), 1104 (1104) | 1131, 1131 | 2262 B |
| ML-KEM-1024 | message 1, 4748 B | 5 | 950 (0), 950 (950), 950 (1900), 949 (2850), 949 (3799) | 973, 973, 973, 972, 972 | 4863 B |
| ML-KEM-1024 | message 2, 3168 B | 3 | 1056 (0), 1056 (1056), 1056 (2112) | 1083, 1083, 1083 | 3249 B |

3. All fragments of one message carry the same indices and each its own
   mac1 ([MAC-1](02-mac1.md#mac-1)). A sender SHOULD send them back to back,
   in `frag_index` order.

<a id="hk-3"></a>
## HK-3 · Reassembly

1. Responder: each INIT_FRAG passes the packet gate
   ([PKT-7](01-packets.md#pkt-7)) and mac1 ([MAC-3](02-mac1.md#mac-3))
   before it is buffered. Fragments are grouped by (source address,
   `sender_index`), so an initiator MUST send all fragments of one message 1
   from one socket. Any arrival order is accepted; for a repeated
   `frag_index` the first copy wins and later copies are ignored.
2. Message 1 is complete when every index has arrived; only then is it
   admitted ([AD-2](06-admission.md#ad-2)). A partial elicits nothing. A
   fragment arriving after its message completed starts a new partial.
3. A partial SHOULD be discarded `FRAG_PARTIAL_TTL` (2 s) after its first
   fragment, whatever arrives later. Informative: the reference
   implementation holds at most `FRAG_TABLE_CAP` (256) partials and
   `FRAG_PARTIALS_PER_SOURCE` (2) per source address; at either bound a new
   partial replaces the one with the fewest fragments (tie: oldest last
   accepted fragment).
4. Initiator: a RESP_FRAG is considered only if its `receiver_index` names
   the dial's current, unspent attempt and its mac1 verifies under the
   initiator's own static key; anything else, a RESP_FRAG for an abandoned
   attempt included, is dropped before it is buffered. Fragments are grouped
   by (`receiver_index`, `sender_index`), first copy winning. The first
   complete message 2 spends the attempt and the attempt's other partials
   are discarded. Informative: the reference implementation holds 2
   partials per attempt and completes none older than `RESP_PARTIAL_TTL`
   (2 s) from its first fragment.

<a id="hk-4"></a>
## HK-4 · Initiator

1. Each attempt follows [HD-1](04-handshake-dh.md#hd-1)(1)-(2): new random
   nonzero `sender_index`, new ephemeral keys, new strictly greater
   timestamp ([NZ-8](03-noise.md#nz-8)), a new set of INIT_FRAGs to the
   dialled address with mac1 keyed on the peer's static key.
2. The initiator SHOULD make at most 7 attempts. The `k`-th interval
   (`DIAL_INTERVALS_MS`: 1, 2, 4, 8, 16, 32 and 64 s) plus a uniform random
   delay in [0, 333 ms] runs from the send of attempt `k`, so attempts fall
   at nominally 0, 1, 3, 7, 15, 31 and 63 s plus the jitter so far. The
   dial gives up where an eighth attempt would be due (127 s to 129.331 s).
3. Starting an attempt MUST abandon the previous one completely and
   silently: its `sender_index`, partials and installed keys are discarded,
   and nothing (no CLOSE, no probe) is sent under them. A late message 2 or
   Data packet for an abandoned attempt is dropped.
4. The first complete message 2 of the current attempt is processed; if its
   Noise processing fails the attempt stays spent until the next one. As in
   [HD-1](04-handshake-dh.md#hd-1)(6), the RESP_FRAGs' source address is
   ignored: the peer address is the dialled address, validated.
5. On success the initiator installs the keys and at once sends exactly one
   Data packet whose plaintext is a single PING frame: the confirmation.
   Until establishment it sends nothing else under these keys but another
   such packet (next counter) after each wait, in place of the probe
   timeout ([RC-6](12-recovery.md#rc-6)): the `n`-th wait (`n` from 0) is
   `CONFIRM_RESEND_MS` x min(2^n, 8) from the previous send, no jitter, so
   at 250, 750, 1 750 and 3 750 ms after installation, then every 2 s,
   until establishment, abandonment (item 3), dial end or key end (item 6).
6. The dial is established when the first Data packet sealed by the
   responder opens under the attempt's keys and is fresh
   ([SE-3](07-session.md#se-3)), typically the ACK of the PING. Until then
   the schedule runs on and a new attempt abandons this one. Keys that
   receive nothing end silently at the dead timeout (`DEAD_TIMEOUT`, 25 s)
   after installation; the dial continues.

<a id="hk-5"></a>
## HK-5 · Responder

1. After reassembly and admission ([AD-2](06-admission.md#ad-2),
   [AD-3](06-admission.md#ad-3)) the responder decapsulates `skem` with its
   static key and reads message 1 through `s`: a claimed static key.
2. It completes message 1 (`psk` on pqIKpsk1, payload); a failure, a PSK
   mismatch included, ends it silently, and so does holding no PSK for the
   claimed static key. It checks the timestamp guard
   ([AD-4](06-admission.md#ad-4)) on the claimed timestamp without
   recording it; a failed check ends it silently.
3. To answer, it draws a fresh `sender_index` (the rule of
   [HD-1](04-handshake-dh.md#hd-1)(1)) and sends message 2 (`ekem, skem`)
   as RESP_FRAGs, `receiver_index` = the initiator's `sender_index`, mac1
   keyed on the claimed static key, to the source address of message 1.
   Message 2 is sent once, never retransmitted. A duplicate of an answered
   message 1 can be answered again; the initiator drops the second answer.
4. The session is then unconfirmed: it carries no connection, does not
   count as one for [AD-5](06-admission.md#ad-5), and the responder sends
   nothing under its keys.
5. The confirmation is the first Data packet to the session that opens under
   its receive key and is fresh in the replay window
   ([SE-3](07-session.md#se-3)). Any other packet is dropped, changing
   nothing. A confirmation is never refused. At it, in order: the guard
   entry becomes the greater of its value and the session's timestamp (no
   second check); the one-connection-per-static rule is applied (HK-6,
   HK-7); the connection is created, responder role; the confirming packet
   is processed as its first received packet.
6. The connection's peer address is the confirming packet's source, which
   can differ from message 1's. It starts unvalidated
   ([SE-7](07-session.md#se-7)). Message 1's fragments (3569 B or 4863 B)
   are credited, and message 2's charged, to its amplification budget only
   if the two addresses are equal.
7. An unconfirmed session SHOULD be discarded silently
   `UNCONFIRMED_LIFETIME` (4 s) after its message 2. Informative: the
   reference implementation holds at most 216 of them (oldest evicted), makes
   at most `DECAP_ATTEMPTS` (3) decapsulations per parked message 1.

<a id="hk-6"></a>
## HK-6 · Simultaneous open

The comparison is [AD-6](06-admission.md#ad-6)'s, acting at other moments
than on DH ([HD-4](04-handshake-dh.md#hd-4)).

1. A message 1 claims a static key the receiver is dialling. The receiver
   completes it (its dial's PSK on pqIKpsk1) and checks the guard without
   recording; on failure it is dropped, the dial untouched.
2. If the receiver's static key is the smaller, it MUST NOT answer and
   records nothing. Otherwise it answers (HK-5(3)) and MUST keep its own
   dial running.
3. When the receiver's current attempt reads a valid message 2, every
   unconfirmed session it answered for that peer is discarded.
4. When an answered session confirms, the receiver's dial to that peer is
   cancelled silently and the session becomes the connection, responder
   role. Unconfirmed sessions for that peer answered before it are
   discarded; those answered after it remain until they confirm or expire.
5. The connection's roles, stream identifiers included
   ([ST-1](09-streams.md#st-1)), are those of the handshake that confirmed:
   the side that sent its message 1 is the initiator, possibly the larger
   side ([AD-6](06-admission.md#ad-6)(2)).

Informative: if both sides' current attempts read a message 2 before
either confirmation lands, item 3 discards on each side the session the
other is confirming; both confirmations are dropped and a later attempt
completes.

<a id="hk-7"></a>
## HK-7 · Replacement and restart

1. A message 1 from a peer that has a connection is answered like any other
   (HK-5); the connection is untouched until that answer is confirmed.
2. At confirmation the existing connection is replaced, whichever side
   initiated it: it ends silently, nothing sent on it. Only the holder of
   the claimed static key's private key can confirm. There is no
   contested-connection probe ([SE-5](07-session.md#se-5)) on this family.

<a id="hk-8"></a>
## HK-8 · Failures

Informative. Every refusal is silent ([HD-5](04-handshake-dh.md#hd-5),
[NZ-9](03-noise.md#nz-9)); an unanswered initiator gives up at about 127 s.
