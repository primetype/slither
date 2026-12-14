# How slither works

This page explains the design from the top down. It is not the
specification: each section names the specification sections
([docs/spec/](spec/00-overview.md)) that hold the exact rules. What the
design guarantees against an attacker is in [security.md](security.md).

<a id="how-1"></a>
## HOW-1 · The shape

slither is an encrypted, authenticated transport between two peers over
UDP. A peer is a public key: you dial an address and the static key you
expect there, with no certificates. The one exception is first contact
([HOW-10](#how-10)): the initiator knows only the responder's address and
a one-time secret, and the handshake teaches each side the other's static
key. Every packet is one UDP datagram of at most 1 200 B, which fits the
IPv6 minimum MTU and so normally travels unfragmented.

Why UDP: the kernel keeps no connection state for it, so one socket can
dial and accept many peers at once, a peer that changes address keeps its
connection, and the protocol, not the kernel, decides retransmission and
ordering, so independent streams never block one another.

The design takes two proven shapes and stacks them. The handshake and the
packet layer are WireGuard-shaped: a Noise handshake with a cheap mac1
gate, fresh-ephemeral retransmission, a replay window, roaming, keepalive
timers. Inside the sealed packets rides a QUIC-shaped frame layer:
streams, messages, datagrams, acknowledgements, loss recovery, NewReno.

A datagram carries one packet. Its first two bytes are a type and the
version, `0x01` ([PKT-1](spec/01-packets.md#pkt-1)):

| Type | Packet | Family |
|---|---|---|
| `0x01`, `0x02` | HandshakeInit, HandshakeResp | DH |
| `0x06`, `0x07` | INIT_FRAG, RESP_FRAG (fragments of message 1 and 2) | KEM |
| `0x08` to `0x0b` | FX1_FRAG to FX4_FRAG (fragments of messages 1 to 4, [FX-4](spec/16-first-contact.md#fx-4)) | first contact |
| `0x03` | Data | every endpoint |

A Data packet is a 14-byte header (type, version, the receiver's 4-byte
index, an 8-byte counter), then the AEAD ciphertext of up to 1 170 B of
frames and its 16-byte tag: 30 B of overhead per packet
([PKT-5](spec/01-packets.md#pkt-5)). Nothing is negotiated: both peers
are configured with the same suite, and an endpoint speaks exactly one
([OV-5](spec/00-overview.md#ov-5)). Each kind of endpoint admits only
its own handshake types and Data, and drops any other type before any
cryptographic work ([PKT-1](spec/01-packets.md#pkt-1)).

<a id="how-2"></a>
## HOW-2 · Two sans-io cores and one shell

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/architecture-dark.svg">
  <img src="architecture.svg" alt="slither's architecture: two sans-io cores driven by one shell task" width="900">
</picture>

The protocol lives in two pure state machines, `core::Endpoint` and
`core::Connection`. They do no I/O and read no clock: every call that
changes them takes the current time as an argument, and after each call
the caller drains their output (datagrams to send, events) until it ends
with the next deadline. Given the same seed and inputs, they produce the
same outputs.

The shell runs both cores in one driver task. It owns the socket (anything
implementing the `Wire` trait; a tokio `UdpSocket` is one), feeds it
datagrams and timer expiries, and sends what the cores produce. Your code
holds handles: `Endpoint`, `Connection`, streams. Verbs that must reach
the endpoint core travel over a command channel; the data path reads and
writes state shared with the task directly.

The driver task is not `Send`. It runs on a current-thread runtime inside
a tokio `LocalSet`, because a static key may sit behind hardware whose
handle cannot cross threads, and every handshake's Diffie-Hellman or
decapsulation runs on that one task. Consequences for an application are
in [INT-1](integrating.md#int-1).

<a id="how-3"></a>
## HOW-3 · The handshake, DH family

The classical suites run Noise IK (or IKpsk1) over P-256, P-384, P-521,
X25519 or X448. The initiator already knows the responder's static key;
message 1 carries an ephemeral key, the initiator's static key encrypted,
and a 12-byte timestamp; message 2 carries the responder's ephemeral key.
On P-256 a HandshakeInit is 196 B and a HandshakeResp 107 B. Each ends in
mac1, a keyed BLAKE2b over the packet whose key is derived from the
recipient's public static key ([MAC-1](spec/02-mac1.md#mac-1)). A packet
with a wrong mac1 dies at one hash, before any curve arithmetic.

The responder does not answer automatically. Each message 1 is parked and
offered to the application, except one that crosses this endpoint's own
dial ([HOW-6](#how-6)); the application climbs a ladder and pays for each
rung only if it chooses to (classical suites):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/staged-accept-dark.svg">
  <img src="staged-accept.svg" alt="the staged accept ladder of the classical suites: Intro, Claimed, Proven, Connection" width="900">
</picture>

| Rung | Reached by | What the responder knows | DH spent |
|---|---|---|---|
| `Intro` | `accept()` | a mac1-valid message 1 arrived | 0 |
| `Claimed` | `read_identity()` | who the initiator says it is | 1 |
| `Proven` | `authenticate()` | that it holds that key; a fresh timestamp | 2 |
| `Connection` | `accept()` | message 2 sent; the connection is up | 4 |

Dropping any rung refuses in silence: nothing is sent
([HD-2](spec/04-handshake-dh.md#hd-2)). The responder sends message 2 once
and never repeats it. The initiator instead sends a completely new message
1 (new ephemeral, index and timestamp) every 5 s plus up to 333 ms of
jitter, and gives up after 90 s ([HD-1](spec/04-handshake-dh.md#hd-1)).
A lost message 2 is therefore repaired by the next attempt arriving as a
new `Intro`, which is why `accept()` is a loop for the endpoint's whole
life ([INT-2](integrating.md#int-2)).

<a id="how-4"></a>
## HOW-4 · The handshake, KEM family

The post-quantum suites run pqIK (or pqIKpsk1) over ML-KEM-768 or
ML-KEM-1024. Each side's static key is an ML-KEM encapsulation key, and
key agreement is by encapsulation alone, with no Diffie-Hellman. Message
1 is 3 500 B (ML-KEM-768) or 4 748 B (ML-KEM-1024), message 2 2 208 B or
3 168 B, so each travels in fragments: message 1 in 3 or 5 INIT_FRAGs,
message 2 in 2 or 3 RESP_FRAGs, every one at most 1 200 B and carrying its
own mac1 ([HK-2](spec/05-handshake-kem.md#hk-2)). The responder groups
fragments by source address and sender index and admits a message only
when it is complete ([HK-3](spec/05-handshake-kem.md#hk-3)).

A KEM proves a key only when its holder uses a secret encapsulated to it.
The initiator therefore proves its static key with its first Data packet,
not inside message 1, and the ladder has no `Proven` rung:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/img/kem-accept-dark.svg">
  <img src="img/kem-accept.svg" alt="the accept ladder of the post-quantum suites: Intro, Claimed, checked claim, answered, Connection at confirmation" width="900">
</picture>

| Rung | Reached by | What the responder knows | Spent |
|---|---|---|---|
| `Intro` | `accept()` | a complete, mac1-valid message 1 | nothing |
| `Claimed` | `read_identity()` | the claimed static key | 1 decapsulation |
| `CheckedClaim` | `check_claim()` | claimed key and timestamp, which passed the guard; on pqIKpsk1, the PSK matched | 1 decapsulation |
| `Answering` | `answer()` | nothing more; message 2 sent once | + 2 encapsulations |
| `Connection` | confirmation | the initiator holds its key | same |

Between `answer()` and the confirmation the responder holds an
*unconfirmed session*: no connection, nothing sent on it, discarded 4 s
after message 2 ([HK-5](spec/05-handshake-kem.md#hk-5)). On the other
side, the initiator that completes message 2 sends one Data packet
holding a single PING (the confirmation); its dial resolves when the
responder's first packet, normally the ACK of that PING, opens under the
new keys. A KEM dial therefore completes one round trip later than a DH
dial. Its attempts start at 0, 1, 3, 7, 15, 31 and 63 s, each a new
message 1, and it gives up at about 127 s; each new attempt silently
abandons the previous one ([HK-4](spec/05-handshake-kem.md#hk-4)).

<a id="how-5"></a>
## HOW-5 · Inside a connection

A Data packet's plaintext is a sequence of frames: PING, ACK, STREAM,
RESET_STREAM, flow-control limits, PATH_CHALLENGE and PATH_RESPONSE, CLOSE,
DATAGRAM ([FR-3](spec/08-frames.md#fr-3)). One connection carries three
kinds of traffic:

- **Streams**, bidirectional or unidirectional, ordered and reliable,
  opened implicitly by their first frame
  ([ST-1](spec/09-streams.md#st-1)).
- **Messages**: each is one unidirectional stream, written whole and
  closed, so messages are reliable, delivered exactly once, at most
  262 144 B, and never block one another
  ([ST-6](spec/09-streams.md#st-6)). An application uses either messages
  or its own streams on a connection, not both
  ([INT-6](integrating.md#int-6)).
- **Datagrams**: unreliable, unordered, never retransmitted, up to
  1 169 B, and exempt from flow control ([DG-1](spec/11-datagrams.md#dg-1)).

Flow control works on absolute byte offsets: a peer may send up to the
limit the receiver advertised, 1 048 576 B per connection and 262 144 B
per stream at the start ([FC-2](spec/10-flow-control.md#fc-2)).
Acknowledgements name ranges of counters, as in QUIC; loss detection and
the probe timeout follow RFC 9002, and congestion control is NewReno with
a 12 000 B initial window and no pacing
([RC-7](spec/12-recovery.md#rc-7)). A retransmission is new frames in a
new packet with a new counter. Closing sends a CLOSE frame and lingers
5 s to answer a peer that missed it ([CL-1](spec/13-close.md#cl-1)).

<a id="how-6"></a>
## HOW-6 · Addresses, roaming and NAT traversal

**Roaming.** A connection sends to one peer address. When an
authenticated, fresh Data packet arrives from a new source, the address
moves there ([SE-6](spec/07-session.md#se-6)); handshake packets never
move it. A new address is unvalidated: the connection sends it at most 3
times the bytes it received from it, and sends a PATH_CHALLENGE until the
peer echoes it ([SE-7](spec/07-session.md#se-7)).

**Liveness.** A side that has received packets but has sent nothing of its
own for 10 s sends a keepalive (an empty Data packet). A connection that
hears nothing authentic for 25 s ends in silence
([SE-5](spec/07-session.md#se-5)). Persistent keepalive, off by default
(any interval from 1 s to under the dead timeout; 10 s suggested), sends
regardless, which holds a NAT binding open ([INT-5](integrating.md#int-5)).

**Simultaneous open.** One endpoint, on one socket, both dials and
accepts. When two peers dial each other at once, their message 1s cross.
Both sides compare the two static keys as byte strings
([AD-6](spec/06-admission.md#ad-6)), and one connection results; its
initiator is the side whose message 1 it was built from:

- DH family: the smaller side drops the crossing message 1; the larger
  side cancels its dial and answers ([HD-4](spec/04-handshake-dh.md#hd-4)).
- KEM family: the smaller side does not answer; the larger side answers
  and keeps its own dial until the unconfirmed session it answered
  confirms ([HK-6](spec/05-handshake-kem.md#hk-6)). The first session
  to confirm is kept, so the initiator may be the larger side. The
  connection kept may then reach the application through `accept()`
  instead of the dial ([INT-8](integrating.md#int-8)).

If a NAT rewrote the source port, the crossing is recognised only when the
application reads the parked message 1's identity, so both sides must be
running their accept loop.

**NAT traversal, with help.** slither can connect two peers that are both
behind NATs, with the help of a third party. The third party (for example
a server both peers already reach, possibly over slither) tells each peer
the other's public address and static key; both peers then dial each other
from the socket they used to reach it. The crossing handshakes open both
NAT mappings, and the deterministic tie-break turns the two dials into one
connection. This works through NATs that map a socket to one public
address and port for every destination; slither provides no discovery
protocol and no relay, so peers behind destination-dependent (symmetric)
NATs need another path, and peers behind the same NAT also need it to
support hairpinning. This follows from the design; it has not been tested
against real NATs. Persistent keepalive keeps the mapping open afterwards.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/img/simultaneous-open-dark.svg">
  <img src="img/simultaneous-open.svg" alt="two peers behind NATs learn each other's address and key from a third party, dial at once, and the tie-break leaves one connection" width="900">
</picture>

- **slither** sends every attempt from the same socket (every 5 s on the
  DH family, at doubling intervals from 1 s on the KEM family), which
  keeps the local mapping open while the remote NAT drops the first
  message 1s; turns the crossing into one connection; follows later
  address changes. A third party that runs slither learns each client's
  public, mapped address from its connection's `remote_address()`.
- **The application or the third party** tells each peer the other's
  address and static key, keeps the accept loop running on both sides,
  and calls `connect()` on both at about the same time, so the two dials
  overlap within the dial window (90 s DH, about 127 s KEM).
- **slither does not** discover its own public address, tell a peer
  anyone's address, carry a rendezvous protocol or relay traffic
  ([OV-8](spec/00-overview.md#ov-8)).

<a id="how-7"></a>
## HOW-7 · Reconnection and restart

There is at most one connection per peer static key
([AD-5](spec/06-admission.md#ad-5)), and a restarted peer simply dials
again. On the DH family, if the live connection is one this side
accepted, the new message 1 (its timestamp strictly greater) replaces it
once the application accepts it, and the old connection ends silently,
reporting that it was replaced; if this side dialled it, the message 1 is
refused and the old connection ends at its dead timeout, or possibly
sooner, 10 s after a probe it sends goes unanswered; the peer's next
attempt then succeeds ([AD-7](spec/06-admission.md#ad-7)). On the KEM
family nothing is refused: when the new handshake confirms, it replaces
the existing connection, whichever side dialled it
([HK-7](spec/05-handshake-kem.md#hk-7)). Dialling a peer that already has
a live connection is refused locally. Nothing carries over: streams,
limits and counters start fresh ([SE-8](spec/07-session.md#se-8)). What
the application sees: [INT-7](integrating.md#int-7).

<a id="how-8"></a>
## HOW-8 · Keys over time

The handshake yields one key per direction. The counter in each Data
packet is the AEAD nonce, starts at 0 and only increases; every 65 536
packets a direction moves to its next epoch, whose key is Noise's Rekey of
the previous one. The schedule is a function of the counter, so no
signalling is needed; a receiver keeps the current and previous epoch's
keys and refuses, without deriving anything, a counter more than 2 epochs
ahead ([SE-1](spec/07-session.md#se-1)). There is no re-handshake inside a
connection: new key material means a new handshake, which is a new
connection ([SE-8](spec/07-session.md#se-8)). Why the ratchet is not
healing is in [SEC-6](security.md#sec-6).

<a id="how-9"></a>
## HOW-9 · Testing without a kernel

Because the cores read no clock and the socket is a trait, the whole
protocol runs without a kernel. The `test-util` feature exposes
`FlakyWire`, an in-memory network that loses, reorders, duplicates and
delays datagrams, partitions peers and fails sends on demand. Two
endpoints over it on tokio's paused clock resolve every timer (5 s, 10 s,
25 s, 90 s) in virtual time, deterministically. See
[INT-10](integrating.md#int-10).

<a id="how-10"></a>
## HOW-10 · First contact

Every handshake above starts from the responder's static key. First
contact is for the moment before that: two peers share a fresh 32-byte
secret and know nothing else of each other; the application carries the
secret, the responder's address and a context (1 to 255 bytes, identical
on both sides) from the responder to the initiator out of band. It is a
profile, not a third family: a first-contact endpoint (the
`first-contact` feature) speaks one pqXXpsk1 suite over each side's
ordinary ML-KEM key, serves one window (responder) or one dial
(initiator), yields at most one KEM-family connection, and is then
finished
([FX-1](spec/16-first-contact.md#fx-1)). One static key may serve it and
an ordinary KEM endpoint at once
([FX-10](spec/16-first-contact.md#fx-10)(1)).

Four messages, each in fragments that carry their own mac1, keyed on the
secret instead of a static key ([FX-4](spec/16-first-contact.md#fx-4),
[FX-6](spec/16-first-contact.md#fx-6)). Every payload is empty
([FX-3](spec/16-first-contact.md#fx-3)); sizes on ML-KEM-768
([FX-5](spec/16-first-contact.md#fx-5)):

| Message | From | Carries | Datagrams |
|---|---|---|---|
| 1 | initiator | an ephemeral key, and a tag only a holder of the secret can make | 2, 1 246 B |
| 2 | responder | an encapsulation to that ephemeral key; the responder's static key, encrypted | 2, 2 358 B |
| 3 | initiator | an encapsulation to the responder's static key; the initiator's static key, encrypted | 2, 2 374 B |
| 4 | responder | an encapsulation to the initiator's static key | 1, 1 147 B |

The responder answers each message 1 that opens under the secret on its
own, without the application: up to 8 per window, and a copy of one it
answered gets the same message 2 again, at most 8 times and only while
that attempt is half-open, never in the window's last 4 000 ms
([FX-7](spec/16-first-contact.md#fx-7)(2), (3)). The initiator resends message
1 at 250, 750, 1 750 and 3 750 ms, then every 2 s, and starts a fresh
attempt (new ephemeral, new index) after 4 s without message 2, at most 4
attempts per dial ([FX-8](spec/16-first-contact.md#fx-8)(2), (3)). On
reading message 2 it may check the claimed key against a hash carried
with the secret (`dial_checked`) before it goes on
([FX-8](spec/16-first-contact.md#fx-8)(6)).

**Commitment.** Sending message 3 commits the initiator: it sends one
message 3 per secret, erases the secret, and the secret is spent from then
on, whatever happens next ([FX-8](spec/16-first-contact.md#fx-8)(7),
[FX-9](spec/16-first-contact.md#fx-9)(8)). Reading a valid message 3
commits the responder: it writes message 4 once and the window is spent,
answering no further message 1
([FX-7](spec/16-first-contact.md#fx-7)(5), (6)). Message 4 proves the
responder; the initiator then confirms as a KEM initiator does, with a
PING in its first Data packet. The responder's connection exists when
that packet opens, and the initiator's when the responder's first packet
opens ([FX-7](spec/16-first-contact.md#fx-7)(8),
[FX-8](spec/16-first-contact.md#fx-8)(13)). Each side then holds the
other's proven static key. The session identifier, the handshake hash
after message 4, is the same on both sides; comparing it out of band, or
on the initiator a key check at message 2 (on the responder, word out of
band that the intended initiator connected after one), is how a side
learns that the key it proved is the intended peer's
([FX-9](spec/16-first-contact.md#fx-9)(9), [SEC-2](security.md#sec-2)).

**What ends it.** A window ends with the connection, or "expired" when
its deadline (at most 120 s) passes with nothing spent, or "unconfirmed"
when no confirmation arrives within 4 000 ms of message 4, or when the
application closes it ([FX-7](spec/16-first-contact.md#fx-7)(14)). A dial
ends with the connection, or "no answer" (its deadline, at most 120 s,
passed before message 3, or a failure used up its last attempt: a message
2 that did not open, or a local failure), "refused" (the key
check said no), "no proof" (no valid message 4 within 2 000 ms of the
first message 3) or "unconfirmed" (no reply to the confirmation within
6 000 ms of message 4) ([FX-8](spec/16-first-contact.md#fx-8)(12)). Only
"no answer" and "refused" leave the secret usable for another dial.

How to use it: the [first-contact guide](first-contact.md). Exact rules:
[chapter 16](spec/16-first-contact.md).
