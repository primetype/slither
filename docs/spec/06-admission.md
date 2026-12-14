# 06 · Admission

Defines what a responder does with a message 1 before and while it answers:
cost order, rate limit, parked messages, the timestamp guard, one connection
per static key and the tie-break. Used by [04-handshake-dh](04-handshake-dh.md)
and [05-handshake-kem](05-handshake-kem.md). Normative unless marked
informative. This file does not apply to a first-contact endpoint, except
that a first-contact responder that holds AD-2's token bucket charges it
at the step [FX-7](16-first-contact.md#fx-7)(2)(4) gives: the cost order,
the replay rules and the single connection of that endpoint are
[FX-7](16-first-contact.md#fx-7)'s and [FX-9](16-first-contact.md#fx-9)'s.

<a id="ad-1"></a>
## AD-1 · Cost order

1. A responder MUST NOT spend anything on a handshake packet beyond the
   packet gate ([PKT-1](01-packets.md#pkt-1)) and one keyed hash until mac1
   passes ([MAC-3](02-mac1.md#mac-3)).
2. It MUST NOT send anything in reply to a message 1 until the initiator's
   static key is proven (DH, [HD-2](04-handshake-dh.md#hd-2)(2)), or claimed,
   completed and checked against the timestamp guard (KEM,
   [HK-5](05-handshake-kem.md#hk-5)(2)).
3. It MUST NOT keep durable state keyed on an unauthenticated field (source
   address, `sender_index`, claimed static key), except structures that are
   bounded and in which every entry ages out: the parked message 1s (AD-3)
   and the KEM reassembly table ([HK-3](05-handshake-kem.md#hk-3)).

Informative, cumulative cost per message 1:

| Step | DH family | KEM family |
|---|---|---|
| packet gate, mac1 | 0 DH | 0 KEM operations |
| read the claimed static key | 1 DH (`es`) | 1 decapsulation (`skem`) |
| prove (DH) or complete and check (KEM) | 2 DH (`ss`) | 1 decapsulation |
| write message 2 | 4 DH (`ee`, `se`) | 1 decapsulation, 2 encapsulations |

<a id="ad-2"></a>
## AD-2 · Message-1 rate limit

Informative. The reference implementation holds one token bucket per
endpoint, on every suite, keyed on nothing. Each complete, mac1-valid
message 1 (one HandshakeInit, or one reassembled KEM message 1) takes one
token before it is parked or read; when the bucket is empty it is dropped
silently. The defaults are 50 tokens per second and a capacity of 16, the
bucket starting full. Message 2, Data packets and outbound dials are not
charged. A message 1 crossing a simultaneous open is charged like any
other, so under a flood any message 1 can be dropped; the initiator's next
attempt is its next chance.

<a id="ad-3"></a>
## AD-3 · Parked message 1

A responder MAY hold a mac1-valid message 1 before reading or answering it,
for instance while its application decides (a parked message 1). A parked
message 1 that is never answered gets no reply; the initiator's next attempt
is a new message 1.

Informative, the reference implementation's values:

1. at most `INTRO_QUEUE_CAP` (1024) parked message 1s per endpoint, and
   `INTRO_MAX_PER_SOURCE` (4) per source IP address (per /64 on IPv6);
2. a message 1 from a source address (IP and port) that already has an
   unread parked message 1 replaces its bytes: the newest wins;
3. each is discarded `INTRO_TTL` (15 s) after its last refresh (its park or
   its latest replacement); at the per-source cap the source's least
   recently refreshed entry is evicted, at the global cap the endpoint's,
   and when every candidate is already being read the arrival is dropped;
4. when it answers, it can answer, in place of the parked message 1 its
   application accepted, a newer parked message 1 from the same source IP
   address (/64 on IPv6) that claims the same static key.

<a id="ad-4"></a>
## AD-4 · Timestamp guard

1. A responder records, per initiator static key, the greatest message-1
   timestamp ([NZ-8](03-noise.md#nz-8)) under item 2. It MUST refuse,
   silently, a message 1 whose timestamp is not strictly greater than the
   one recorded for its static key; with nothing recorded the check passes.
2. A timestamp is recorded only for an authenticated message 1: on the DH
   family when the responder answers it ([HD-2](04-handshake-dh.md#hd-2)(4))
   and, in a simultaneous open, by both sides
   ([HD-4](04-handshake-dh.md#hd-4)); on the KEM family only at
   confirmation ([HK-5](05-handshake-kem.md#hk-5)(5)). A message 1 that is
   refused or declined records nothing, and an initiator records nothing for
   its own dials.
3. Informative, retention in the reference implementation: an entry is kept
   while its static key has a connection, a dial or a message 1 in
   progress; afterwards it is discarded `TS_GUARD_ORPHAN_TTL` (15 s) later,
   at most `TS_GUARD_ORPHAN_CAP` (1024) such entries being kept (least
   recently admitted evicted). On the DH family an entry written in a
   simultaneous open is kept until `HANDSHAKE_GIVEUP` (90 s) after its
   connection or dial ends.

<a id="ad-5"></a>
## AD-5 · One connection per static key

1. An endpoint MUST hold at most one connection per peer static key, and
   therefore does not start a dial to a static key it already has a
   connection or a dial to.
2. DH family: when a proven message 1 that passed the guard names a static
   key that has a connection:
   1. if the endpoint is that connection's responder, the message 1 replaces
      it only if its timestamp is strictly greater than the one of the
      message 1 that established it. The old connection then ends silently
      (no CLOSE, nothing sent on it) as message 2 is sent;
   2. if the endpoint initiated that connection, the message 1 is refused
      silently, and the contested rule of [SE-5](07-session.md#se-5) applies
      to the existing connection.
3. KEM family: the existing connection is replaced at the candidate's
   confirmation, whichever side initiated it
   ([HK-7](05-handshake-kem.md#hk-7)).
4. A closing or draining connection ([CL-1](13-close.md#cl-1),
   [CL-2](13-close.md#cl-2)) counts until it ends; on the DH family the
   contested rule does not act on it, so a refused message 1 succeeds at a
   later attempt.
5. A message 1 naming a static key the endpoint is dialling is a
   simultaneous open: AD-6, through [HD-4](04-handshake-dh.md#hd-4) or
   [HK-6](05-handshake-kem.md#hk-6).

<a id="ad-6"></a>
## AD-6 · Tie-break rule

1. The two canonical static key encodings ([NZ-2](03-noise.md#nz-2)), of
   equal length within a suite, are compared as unsigned byte strings,
   byte by byte from the first. The rule acts only on a message 1 that is
   authenticated (DH) or completed and checked against the guard (KEM).
2. On the DH family the side whose key is smaller is always the initiator
   of the resulting connection. On the KEM family the rule decides only
   whether a crossing message 1 is answered
   ([HK-6](05-handshake-kem.md#hk-6)); the initiator is the side whose
   message 1 was confirmed, which is the larger side when the smaller one
   answered before it was itself dialling.
3. Two peers never hold equal keys; dialling one's own static key is outside
   this specification.

<a id="ad-7"></a>
## AD-7 · Restart and reconnection

1. A restarted peer dials again. Its message 1 carries a greater wall-clock
   timestamp ([NZ-8](03-noise.md#nz-8)), so at the responder it is either a
   new connection or a replacement (AD-5).
2. Informative: on the DH family, if the restarted peer was the responder of
   the old connection, its message 1 is refused and the contested rule ends
   the old connection within about the keepalive timeout (10 s); a later
   attempt then succeeds. An initiator whose clock went backwards across a
   restart is refused by the guard until its timestamps pass the recorded
   one or the entry ages out.
3. A connection whose peer restarted and does not reconnect ends at its dead
   timeout (`DEAD_TIMEOUT`, 25 s by default) when nothing authentic arrives
   ([SE-5](07-session.md#se-5)).
4. Informative: a lost message 2 is recovered only by the initiator's next
   attempt, so a responder that stops processing message 1s leaves that
   initiator without a connection.
