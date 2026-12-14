# 07 · Session

Every Data packet after the handshake: keys, counter, replay, liveness,
roaming. Depends on [NZ-10](03-noise.md#nz-10), [PKT-5](01-packets.md#pkt-5),
[FR-7](08-frames.md#fr-7). Normative unless marked informative.

<a id="se-1"></a>
## SE-1 · Data-path keys

Split ([NZ-10](03-noise.md#nz-10)) gives each direction a key `k0`; the two
directions are keyed independently.

1. The epoch of counter `c` is `floor(c / REKEY_EPOCH_MSGS)`
   (`REKEY_EPOCH_MSGS` = 65 536). The key of epoch `e` is `Rekey` applied
   `e` times to `k0`, where `Rekey(k)` is the first 32 bytes of
   `ENCRYPT(k, 2^64 - 1, empty ad, 32 zero bytes)` under the suite's cipher
   (Noise section 11.3; vector [TV-6](15-test-vectors.md#tv-6)).
2. Counter `c` is sealed under its epoch's key with nonce `c` (the full
   64-bit counter, encoded as the cipher encodes a Noise nonce,
   [NZ-4](03-noise.md#nz-4)) and associated data = the 14 header bytes.
3. A receiver keeps a committed epoch `E` (initially 0) and the keys of `E`
   and `E - 1` (while `E` = 0, only epoch 0's). A packet of epoch `e`: if
   `e` is `E` or `E - 1`, open with the retained key; if `e < E - 1`, drop;
   if `E < e <= E + MAX_EPOCH_JUMP` (2), derive candidate keys, and only if the
   packet opens commit `E = e` and keep the keys of `e` and `e - 1`; if
   `e > E + MAX_EPOCH_JUMP`, drop without deriving any key. Counter
   `2^64 - 1` is always dropped.
4. There is no other epoch recovery: a peer more than `MAX_EPOCH_JUMP`
   epochs ahead stays unopenable until the dead timeout ([SE-5](#se-5)).

<a id="se-2"></a>
## SE-2 · Counter

Each direction has one counter for the connection's life. The first Data
packet a side seals carries 0, and every sealed packet (keepalive, ACK-only
and CLOSE included) takes the next value; it never resets and is never
reused, and lost frames travel again under new counters
([FR-7](08-frames.md#fr-7)). It is the packet number ACK frames name
([RC-1](12-recovery.md#rc-1)). Counter `2^64 - 1` is never sealed: a sender
whose next counter would be `2^64 - 1` MUST end the connection without
transmitting anything.

<a id="se-3"></a>
## SE-3 · Replay

1. Route by `receiver_index`; no match: drop
   ([PKT-8](01-packets.md#pkt-8)).
2. Open ([SE-1](#se-1)). Failure: drop, change nothing.
3. Check and mark the window: the greatest authenticated counter `G` plus a
   bitmap of the `REPLAY_WINDOW` (2048) counters `G - 1` to `G - 2048`
   (RFC 6479). The window starts empty, with no `G`: the first
   authenticated packet, whatever its counter (0 included), is fresh and
   sets `G`. Then: above `G`: fresh, becomes `G`. Equal to `G` or already
   marked: duplicate. Below `G - 2048`: too old. Duplicates and too-old
   packets are dropped without delivery.
4. Deliver: an empty plaintext is a keepalive ([SE-5](#se-5)); anything
   else is frames ([FR-2](08-frames.md#fr-2)).

The check MUST come after authentication, so a forgery cannot mark the
window. Only an authenticated, fresh packet refreshes liveness
([SE-4](#se-4)), moves the peer address ([SE-6](#se-6)) or credits the
limit of [SE-7](#se-7). ACK frames are built from this window.

<a id="se-4"></a>
## SE-4 · Marking and quiet sends

A packet is a **marking send** if it is a keepalive, or carries a STREAM
frame sent for the first time (a FIN-only frame included) or a DATAGRAM
frame, and is not a PTO probe ([RC-6](12-recovery.md#rc-6)). Every other
packet is **quiet**: ACK-only, PTO probes, retransmitted STREAM data,
RESET_STREAM, the credit frames (MAX_DATA, MAX_STREAM_DATA,
MAX_STREAMS_BIDI, MAX_STREAMS_UNI), the path frames (PATH_CHALLENGE,
PATH_RESPONSE), CLOSE, the contested probe ([SE-5](#se-5)). A first-time
STREAM frame beside quiet frames makes a packet marking. Marking and
ack-eliciting are independent.

Each connection keeps `R` (last authenticated fresh receive), `S` (last
marking send), `armed` and `owed`. At establishment `R = S = now`,
`armed = true`, `owed = false`. Then:

1. Authenticated fresh receive: `R = now`, `armed = false`, `owed = true`.
2. Marking send: `S = now`, `armed = true`, `owed = false`.
3. Quiet ack-eliciting send: `armed = true`. Other quiet sends: no change.

<a id="se-5"></a>
## SE-5 · Keepalive and liveness

1. A keepalive is a Data packet with an empty plaintext (a 30 B datagram):
   marking, not ack-eliciting, never retransmitted.
2. Passive keepalive: while `owed`, a side MUST send a keepalive at
   `S + KEEPALIVE_TIMEOUT` (10 s) unless a marking send comes first; if
   that instant has already passed, at once.
3. Dead timeout: while `armed`, the connection ends at
   `R + DEAD_TIMEOUT` (25 s), transmitting nothing. A keepalive that is
   owed but held (the limit of [SE-7](#se-7) refuses its 30 B, or a
   contested probe is pending) counts as armed.
4. Persistent keepalive (per connection, off unless configured): a
   keepalive at `S + P` regardless of `owed`, `P` in `[1 s, dead timeout)`
   (`PERSISTENT_KEEPALIVE_MIN`), recommended 10 s
   (`PERSISTENT_KEEPALIVE_DEFAULT`). It never postpones the dead timeout.
5. Contested probe, DH family only: when a responder refuses a message 1
   proving the static of a live connection this side dialled
   ([AD-5](06-admission.md#ad-5)), it records `F`, the next counter it will
   seal, and sends one quiet packet carrying PING (plus owed path frames)
   as soon as the limit of [SE-7](#se-7) admits it; until then it sends
   nothing else to the peer address. If no valid ACK frame
   ([RC-4](12-recovery.md#rc-4)) with `largest >= F` arrives within
   `KEEPALIVE_TIMEOUT` of that send, the connection ends, transmitting
   nothing. Such an ACK before the send cancels the probe. A second probe
   never overlaps the first.
6. Nothing is sent at establishment for liveness. A DH connection on which
   neither side sends anything therefore ends on both sides at the dead
   timeout. From the first authenticated packet either side receives, rule
   2 keeps the connection open: each keepalive makes the other side owe one,
   so a pair crosses every `KEEPALIVE_TIMEOUT`. On KEM the initiator's
   confirmation packet ([HK-4](05-handshake-kem.md#hk-4)) starts this.
7. Each side's `DEAD_TIMEOUT` MUST exceed the peer's `KEEPALIVE_TIMEOUT`
   plus a round trip, or idle connections end. The defaults (10 s, 25 s;
   [CN-4](14-constants.md#cn-4)) leave room for one lost keepalive; peers
   that use other values agree on them out of band. The probe deadline of
   rule 5 is local.

<a id="se-6"></a>
## SE-6 · Roaming

1. When a live connection receives an authenticated, fresh Data packet (a
   keepalive included) from a source other than its peer address, it MUST
   make that source the peer address before applying the packet's frames.
2. Nothing else moves it: not handshake packets, not packets that fail to
   open or fail the replay check. A closing or draining connection does not
   roam ([CL-1](13-close.md#cl-1)).
3. A move resets congestion control ([RC-7](12-recovery.md#rc-7)) and
   starts path validation ([SE-7](#se-7)). Keys, counters, the replay
   window, streams and flow control are kept; ACKs for packets sent to the
   old address still count.
4. The first peer address is the dialled address for the initiator, the
   source of message 1 for a DH responder ([HD-3](04-handshake-dh.md#hd-3)),
   the source of the confirming Data packet for a KEM responder
   ([HK-5](05-handshake-kem.md#hk-5)) or a first-contact responder
   ([FX-7](16-first-contact.md#fx-7)(8)).
5. A side sends nothing because its own address changed; the peer moves
   when the next packet from the new address reaches it.

<a id="se-7"></a>
## SE-7 · Path validation and amplification limit

1. A responder's first peer address and every address reached by a roam
   start **unvalidated**; the initiator's dialled address starts validated.
2. While unvalidated, with `sent` the datagram bytes sent to the address
   and `recv` the bytes of authenticated fresh datagrams from it, a datagram
   of `n` bytes MAY leave only if `sent + n <= AMPLIFICATION_FACTOR x recv`
   (`AMPLIFICATION_FACTOR` = 3); otherwise it is held, not dropped. Every
   packet counts, ACK-only, keepalive, probe and CLOSE included.
3. Starting counts. Roam: `sent` = 0, `recv` = the triggering datagram.
   DH responder: `recv` = message 1's packet, `sent` = message 2's. KEM
   responder: `recv` = message 1's fragments (each once) and `sent` =
   message 2's fragments if the confirming packet came from message 1's
   source, else both 0; the confirming packet is then credited as usual.
   First-contact responder: [FX-9](16-first-contact.md#fx-9)(5).
4. At each start the side draws 8 random bytes, the challenge. While
   unvalidated, it adds a PATH_CHALLENGE with them, if it fits, to a packet
   it is building anyway for application data, an ACK, a PTO probe or the
   contested probe, at most once per sending opportunity. No packet is
   built for the challenge alone, and a keepalive or a CLOSE never carries
   one (a keepalive stays an empty plaintext). An ACK-only packet that
   carries the challenge becomes ack-eliciting.
5. A received PATH_CHALLENGE obliges one PATH_RESPONSE echoing its 8 bytes
   to the peer address (a newer challenge replaces an unanswered one); a
   packet MAY be built for the response alone.
6. The address is validated when an authenticated, fresh packet from it
   carries a PATH_RESPONSE equal to the current challenge. A non-matching
   PATH_RESPONSE, or one from another address, is ignored and is not an
   error; ACK frames never validate. A validated address has no limit
   until the next roam. An address that never validates stays limited;
   nothing reverts the peer address.

<a id="se-8"></a>
## SE-8 · One session per connection

No re-handshake, no key update beyond [SE-1](#se-1). A new handshake always
creates a new connection with fresh keys, counters, window, streams and
flow control; nothing carries over ([AD-7](06-admission.md#ad-7)).
