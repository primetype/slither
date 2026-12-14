# Security

What a slither connection guarantees, to whom, and where it stops. Exact
rules: the [specification](spec/00-overview.md). Reporting:
[SECURITY.md](../SECURITY.md). Post-quantum patterns: hiss's
[docs/pqnoise.md](https://github.com/primetype/hiss/blob/main/docs/pqnoise.md).

<a id="sec-1"></a>
## SEC-1 · What a connection guarantees

- Every Data packet a connection accepts opened under keys only the two
  static-key holders derived; its 14 header bytes are the AEAD's
  associated data ([PKT-5](spec/01-packets.md#pkt-5)).
- It is accepted at most once (a 2 048-packet replay window,
  [SE-3](spec/07-session.md#se-3)); retransmissions use fresh counters.
- The peer holds a static private key: the one you dialled, or one your
  application chose to accept. slither keeps no list of allowed keys and
  re-checks nothing once a connection is up; revoking a peer means
  closing its connection.
- These guarantees hold only if the application does its part: keeps each
  static private key secret (its holder *is* that peer); obtains each
  peer's public key over a channel it trusts; on accept, compares the
  claimed key with the keys it expects; on a PSK suite, gives each peer
  pair its own random 32-byte key, out of band; on first contact, uses
  each secret once and checks whose key it learned (SEC-2); seeds
  generators from the operating system (SEC-7).
- Not covered: sizes, timing and the cleartext header are visible; data
  a connection had not delivered when it ended is lost.

<a id="sec-2"></a>
## SEC-2 · Authentication by family

**DH family (IK, IKpsk1).** The responder proves the initiator's static
key inside message 1, before it replies
([HD-2](spec/04-handshake-dh.md#hd-2)): reading the claimed key costs one DH
(`es`), proving it one more (`ss` and the message-1 tag), answering two
more (`ee`, `se`). The initiator authenticates the responder when message
2 opens. The message-1 payload, a 12-byte timestamp, is 0-RTT data (Noise
section 7.7): replayable, and forgeable by whoever holds the responder's
private key. The timestamp guard ([AD-4](spec/06-admission.md#ad-4))
stops replays.

**KEM family (pqIK, pqIKpsk1).** A KEM authenticates only the party that
decapsulates. One decapsulation gives the responder the initiator's
claimed static key, and completing message 1 a claimed timestamp:
**neither is proven**. Anyone who knows a public key can write a message 1
that claims it (on pqIKpsk1, one that completes also needs the PSK). The
responder may refuse the claim or answer it. Answering sends message
2 once and leaves an *unconfirmed session* on which the responder sends
nothing ([HK-5](spec/05-handshake-kem.md#hk-5)). The initiator's static
is proven only by the confirmation, its first Data packet opening under
the session's receive key. Only then does a connection exist, the
timestamp guard record the timestamp, one-connection-per-static apply
([AD-5](spec/06-admission.md#ad-5)) and the peer address get set, to that
packet's source. An unconfirmed session is discarded 4 s after its
message 2. The initiator authenticates the responder when message 2 opens
([HK-4](spec/05-handshake-kem.md#hk-4)). Refusing a claim costs nothing;
acting against the claimed peer acts on something unproven.

**Pre-shared key (IKpsk1, pqIKpsk1).** A 32-byte key per peer pair,
supplied by the application ([NZ-9](spec/03-noise.md#nz-9)), is mixed
into message 1 after the initiator's static. On IKpsk1, writing a valid
message 1 then needs a static private key (the initiator's, or the
responder's) and the PSK. On pqIKpsk1 a completed message 1 shows its
writer held the PSK (any holder, the responder included); the static is
still proven only at confirmation. In both, the PSK is mixed in after the
initiator's static key is encrypted, so it adds nothing to identity
hiding. A mismatch fails the responder's message-1 tag: nothing is sent
back, the dial times out, and the responder logs a WARN (target
`slither::policy`, event `psk_tag_failure`) that proves no sender.

**First contact (pqXXpsk1).** Two peers that share a one-time 32-byte
secret, and know nothing of each other's static key, run a four-message
KEM handshake and learn each other's key
([FX-1](spec/16-first-contact.md#fx-1)). Messages 1 and 2 show that a
holder of the secret wrote them; the responder's static key in message
2 is a claim. Message 4 proves the responder's static key to the
initiator, and the initiator's first Data packet that opens at the
responder proves the initiator's ([FX-9](spec/16-first-contact.md#fx-9)(1)).
"Proven" means the peer holds that key's private half, not that it is
the intended peer: any holder of the secret can complete the handshake.
The initiator knows the key is the intended peer's when a key check at
message 2 (at least 128 bits of a hash of the responder's key, carried
with the secret, [FX-8](spec/16-first-contact.md#fx-8)(6)) passed, or
when the session identifiers compared out of band match. A key check
does not protect the responder: it knows only through that comparison,
or by learning out of band that the intended initiator connected after
a key check ([FX-9](spec/16-first-contact.md#fx-9)(9)). The secret is 32
bytes from a secure generator, never a password, since a recorded
message 1 lets anyone test a guess offline
([FX-13](spec/16-first-contact.md#fx-13)(4)). It serves one window and
is spent once a dial with it may have sent message 3
([FX-9](spec/16-first-contact.md#fx-9)(8)). The application's duties
are listed in the [first-contact guide](first-contact.md#fxg-7); what an
attacker with or without the secret can do is in
[FX-13](spec/16-first-contact.md#fx-13)(1) and (3).

<a id="sec-3"></a>
## SEC-3 · Threat model

- **The network** may read, drop, delay, reorder, duplicate and inject
  packets, and spoof source addresses.
- **mac1 is a reject gate, not authentication.** On the DH and KEM
  families it is keyed on the recipient's *public* static key
  ([MAC-1](spec/02-mac1.md#mac-1)), so anyone who knows that key can
  compute it. On a first-contact endpoint it is keyed on the shared
  secret ([FX-6](spec/16-first-contact.md#fx-6)), so only a holder of the
  secret can compute it, and a copy of a genuine fragment still passes.
- **Identities are not hidden from an observer who can guess them.** No
  static key travels in clear. On the DH and KEM families the responder's
  never travels, and the initiator's travels in message 1 encrypted to the
  responder's key. An observer without candidate keys sees addresses, the
  family and curve or parameter set (from packet type and length),
  indices, sizes and timing. An observer holding a list of candidate
  public keys recomputes mac1 and learns, on both families, which
  candidate each message 1 (or each INIT_FRAG) is addressed to, the
  responder, and which candidate each message 2 (or RESP_FRAG) is
  addressed to, the initiator. Anyone who recorded message 1 and later
  obtains the responder's private key reads the initiator's static key.
- **First contact encrypts both keys under keys that depend on the
  secret** (its identity hiding is not analysed,
  [FX-13](spec/16-first-contact.md#fx-13)(9)). Both static keys travel
  encrypted ([FX-3](spec/16-first-contact.md#fx-3)(7)). The responder's reaches any
  holder of the secret who sends message 1; the initiator's reaches only
  the holder of the private key the responder claimed in message 2
  ([FX-13](spec/16-first-contact.md#fx-13)(6)). mac1 depends on the
  secret alone, so a list of candidate keys does not let an observer
  match it; the packet types and lengths still show a first-contact
  handshake and its parameter set. A leak of the secret or of either
  static key after the handshake does not open a recorded handshake or
  its session ([FX-13](spec/16-first-contact.md#fx-13)(5)).
- **Post-quantum means key agreement by ML-KEM alone** (no hybrid). An
  attacker who records traffic today and later runs a quantum computer
  reads a DH-family connection, handshake and data (on IKpsk1 the data
  stays closed while the PSK stays secret); to read a KEM-family one it
  must break ML-KEM. Whoever breaks ML-KEM breaks the KEM family outright,
  except what a secret, full-entropy PSK still keys on pqIKpsk1.
  KEM-family authentication rests on ML-KEM too: there are no signatures.

<a id="sec-4"></a>
## SEC-4 · Denial of service

- **Cheap rejects first** ([AD-1](spec/06-admission.md#ad-1)): type,
  version, exact length, the 1 200 B ceiling, then mac1 (one keyed
  BLAKE2b), before any DH, decapsulation or AEAD. Every KEM fragment
  carries mac1 and is checked before it is buffered
  ([MAC-3](spec/02-mac1.md#mac-3)), and so does every first-contact
  fragment ([FX-6](spec/16-first-contact.md#fx-6)(4)).
- **Message-1 rate limit** ([AD-2](spec/06-admission.md#ad-2)): one
  endpoint-wide token bucket, on every suite and keyed on nothing, takes a
  token per complete mac1-valid message 1 before it is queued or read
  (50 per second, burst 16, by default; empty: silent drop). Under a flood
  from anyone who knows your public key, a genuine message 1, a crossing
  one included, gets in with a probability of about rate / arrivals. A
  first-contact responder has a bucket of the same kind, its own, set by
  its own configuration and not shared with an ordinary endpoint that
  uses the same key. It charges it later: only a message 1 that opened under the secret
  takes a token, after its AEAD and before any KEM operation, and a copy
  of a message 1 it already answered takes none
  ([FX-7](spec/16-first-contact.md#fx-7)(2)).
- **Bounded, aged state**: parked message 1s, 1 024 per endpoint, 4 per
  source IP (per /64 on IPv6), 15 s each
  ([AD-3](spec/06-admission.md#ad-3)); KEM reassembly, 256 partial
  messages, 2 per source address, 2 s each
  ([HK-3](spec/05-handshake-kem.md#hk-3)); unconfirmed KEM sessions, 4 s
  each, at most 216 by default (rate x lifetime + burst). Parked message
  1s and unconfirmed sessions evict the oldest; reassembly evicts the
  least complete partial.
- **Work is the application's choice, except on a crossing.** A message 1
  costs nothing beyond mac1 until the application reads it, and up to 4 DH
  (DH family) or one decapsulation plus message 2 (KEM family) only as it
  accepts. The exception is a message 1 from an address this endpoint is
  dialling: it is read at once (1 DH or 1 decapsulation) and, if it claims
  the dialled peer, taken to the tie-break without the application. On
  the DH family it is proven with `ss` (2 DH), and if this endpoint holds
  the larger static it is answered (4 DH). On the KEM family the side with
  the larger static answers it on the claim alone (2 encapsulations and
  message 2): anyone who knows the dialled peer's public key and can send
  from its address triggers that answer, which never confirms and is
  discarded after 4 s. A first-contact responder does its work without
  the application: it answers each new message 1 that opens under the
  secret (one encapsulation, at most 8 per window), reads message 3 (one
  decapsulation) and writes message 4 (one encapsulation); the
  application refuses the initiator's key only by closing the connection
  ([FX-7](spec/16-first-contact.md#fx-7)(2), (5)).
- **No amplification on the DH and KEM families.** Nothing is sent
  before the static is proven (DH) or claimed and answered (KEM), and
  message 2 is smaller than message 1 on every DH and KEM suite (107
  against 196 B on P-256; 2 262 against 3 569 B on ML-KEM-768). A
  connection sends an unvalidated address at most 3 times what it
  received from it ([SE-7](spec/07-session.md#se-7)).
- **First contact amplifies, within caps.** Its message 2 is about twice
  its message 1 (2 358 against 1 246 B on ML-KEM-768, 3 249 against
  1 630 B on ML-KEM-1024), and is sent only for a message 1 that opened
  under the secret or a copy of one. Toward a spoofed source, one window
  sends at most 8 attempts x 9 sends = 72 message 2s, 233 928 B on
  ML-KEM-1024. Message 4 is smaller than the message 3 that asks for it,
  so answers to copies of message 3 reflect, they do not amplify
  ([FX-13](spec/16-first-contact.md#fx-13)(2)).
- **Inside a connection** flow control bounds buffering
  ([FC-2](spec/10-flow-control.md#fc-2)); a counter more than 2 epochs
  ahead is refused without deriving a key ([SE-1](spec/07-session.md#se-1)).
- **Not defended**: there is no cookie or mac2 challenge, so a
  spoofed-source flood of mac1-valid packets is bounded by the bucket, not
  priced per source as in WireGuard's full design.

<a id="sec-5"></a>
## SEC-5 · Replay and roaming

- **Data packets**: only an authenticated, window-fresh packet is
  delivered, moves the peer address, refreshes liveness or earns
  amplification budget ([SE-3](spec/07-session.md#se-3)).
- **Message 1**: accepted only with a timestamp strictly greater than the
  greatest recorded for its static ([AD-4](spec/06-admission.md#ad-4)),
  recorded only by a key holder: at proof (DH), at confirmation (KEM). A
  replay that passes (no entry: never admitted, aged out 15 s after the
  static's last connection, or evicted as least recently used beyond 1 024
  such entries) yields at most a connection the replayer
  cannot use, which carries nothing and ends at its dead timeout; if this
  endpoint was dialling that peer and holds the larger static, that
  connection takes the dial's place. It cannot replace a live connection,
  which needs a strictly greater timestamp. On the KEM family a replay may
  be answered, never confirms, and is discarded after 4 s.
- **First-contact handshake messages carry no timestamp**: a responder
  recognises a copy by its bytes. A copy of a message 1 it answered gets
  the stored message 2 back, byte for byte, at most 8 times, and never a
  new attempt, a token or a KEM operation; a copy of the accepted message
  3 gets the stored message 4 ([FX-7](spec/16-first-contact.md#fx-7)(2),
  (7)). A party that sees every message 1 and has a faster path to the
  responder can use up those answers before the genuine copies arrive:
  the dial ends with "no answer", and the secret may be used again
  ([FX-13](spec/16-first-contact.md#fx-13)(1)).
- **Roaming trusts the seal, not the source**: the peer address moves only
  on an authenticated, fresh Data packet, never on a handshake packet
  ([SE-6](spec/07-session.md#se-6)), and it gets at most 3 times what it
  sent until it answers a PATH_CHALLENGE. An on-path attacker who can drop
  and re-inject genuine packets can redirect a connection, as in WireGuard;
  an off-path one cannot.

<a id="sec-6"></a>
## SEC-6 · Forward secrecy and key lifetime

- **Transport keys** depend on per-handshake ephemeral secrets (`ee` on
  the DH family, the `ekem` encapsulation on the KEM family): stealing a
  static key later does not open the recorded data of a completed
  handshake.
- **Message 1 has no forward secrecy**: whoever recorded it and later
  obtains the responder's private key reads the initiator's static key and
  timestamp (the timestamp also needs the PSK on a PSK suite). Nothing else
  rides the handshake; message 2's payload is empty.
- **KEM family: no application data goes to an unproven peer.** The
  responder sends nothing before confirmation, and the initiator's dial
  resolves only after message 2 proved the responder.
- **First contact**: the transport keys and both static keys depend on
  the first encapsulation, which only the initiator's ephemeral key
  decapsulates, once, so a later leak of the secret or of either static
  key does not open a recorded handshake or session; message 1 carries no
  payload ([FX-13](spec/16-first-contact.md#fx-13)(5)). Neither side
  delivers data before its proof, the initiator at message 4, the
  responder at confirmation ([FX-9](spec/16-first-contact.md#fx-9)(2)).
  The initiator erases the secret when it sends message 3, the responder
  when the window ends at the latest; by the end of its window or dial
  each side has erased every Noise state, and the session's keys unless
  they went to the connection ([FX-12](spec/16-first-contact.md#fx-12)).
- **The epoch ratchet is not healing.** Every 65 536 packets a direction
  applies Noise's Rekey ([SE-1](spec/07-session.md#se-1)), a public
  function: whoever holds one epoch's key computes every later one. Fresh
  keys mean a new connection ([SE-8](spec/07-session.md#se-8)).

<a id="sec-7"></a>
## SEC-7 · Randomness

- **The endpoint's generator** (indices, jitter, each connection's seed)
  is seeded from the operating system at build; the builder's fixed-seed
  option is for tests only. The seed is not explicitly wiped after use.
- **The identity's generator** supplies the static key when the identity
  is generated, and, through a fresh sub-seed per handshake, every
  handshake's randomness. If the static key was generated from a
  predictable generator, the identity is compromised outright, on both
  families. If only handshake randomness is predictable:
- **DH family**: an initiator's predictable ephemeral exposes `es`, so
  message 1's static key; `ss` still protects the timestamp, the transport
  keys and authentication.
- **KEM family**: the generator supplies every coin (ephemeral keys, every
  encapsulation, both roles), and a predictable one costs authentication:
  anyone who knows the peer's public key can impersonate the initiator to
  a responder with predictable coins, or the responder to such an
  initiator, and read that initiator's message 1. On pqIKpsk1
  impersonation also needs the PSK; reading the initiator's static key
  does not. hiss does not harden coins against a weak generator by
  default. Seed it from the operating system at every start,
  never from a stored seed alone; a process restored from a snapshot,
  forked or cloned repeats its coins, undetectably.

<a id="sec-8"></a>
## SEC-8 · Known limitations and non-goals

- NewReno without pacing or ECN; a 12 000 B initial window bounds bursts
  ([RC-7](spec/12-recovery.md#rc-7)).
- Traffic analysis is out of scope: no padding, cleartext header fields.
- No persistence: nothing survives a process restart, and only the
  timestamp guard outlives a connection (15 s). The application must
  mark a first-contact secret it keeps across a restart as used, durably,
  before message 3 ([FX-9](spec/16-first-contact.md#fx-9)(8)).
- No address discovery, relay or NAT traversal protocol
  ([HOW-6](how-it-works.md#how-6)).
- Replacement is not paced: a key holder can replace its own connection as
  fast as the application accepts, and each replacement costs the
  responder a full handshake and a token of the message-1 bucket shared by
  all peers.
- KEM family (hiss docs/pqnoise.md, "What is unstandardised or unproven"):
  PQNoise has no standard and no standard test vectors; the
  `MLKEM768`/`MLKEM1024` name tokens are unofficial; `skem`'s
  MixKeyAndHash is outside the paper's proof; pqIKpsk1 and hiss's
  own-freshness rule have no proof; identity hiding is not analysed.
- First contact: pqXXpsk1 is not a pattern of the PQNoise paper, has no
  published security proof, and its identity hiding is not analysed
  ([FX-3](spec/16-first-contact.md#fx-3)(7),
  [FX-13](spec/16-first-contact.md#fx-13)(9)).
- SHA384 suites follow a rule outside the Noise specification and
  interoperate only with implementations making the same choice
  ([NZ-4](spec/03-noise.md#nz-4)).

<a id="sec-9"></a>
## SEC-9 · Audit status

slither has not been independently audited; borrowing WireGuard's and
QUIC's designs does not transfer their reviews. Report privately as
[SECURITY.md](../SECURITY.md) describes.
