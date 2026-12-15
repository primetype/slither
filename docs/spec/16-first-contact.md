# 16 · First contact

Defines the first-contact profile: a one-time KEM handshake between two
peers that share a fresh secret and know nothing else of each other,
after which they hold an ordinary connection and each other's static
key. Depends on [OV-5](00-overview.md#ov-5), [PKT-1](01-packets.md#pkt-1),
[PKT-2](01-packets.md#pkt-2), [PKT-6](01-packets.md#pkt-6),
[MAC-1](02-mac1.md#mac-1), [NZ-1](03-noise.md#nz-1),
[NZ-2](03-noise.md#nz-2), [NZ-3](03-noise.md#nz-3),
[NZ-5](03-noise.md#nz-5), [NZ-7](03-noise.md#nz-7),
[NZ-10](03-noise.md#nz-10), [HK-2](05-handshake-kem.md#hk-2),
[HK-3](05-handshake-kem.md#hk-3), [HK-4](05-handshake-kem.md#hk-4),
[HK-5](05-handshake-kem.md#hk-5), [HK-6](05-handshake-kem.md#hk-6),
[HK-7](05-handshake-kem.md#hk-7), [AD-2](06-admission.md#ad-2),
[SE-3](07-session.md#se-3), [SE-5](07-session.md#se-5),
[SE-6](07-session.md#se-6), [SE-7](07-session.md#se-7),
[ST-1](09-streams.md#st-1) and [RC-6](12-recovery.md#rc-6). Normative
unless marked informative.

<a id="fx-1"></a>
## FX-1 · Profile

1. A first-contact endpoint is a third kind of endpoint, beside the DH
   endpoint and the KEM endpoint ([OV-5](00-overview.md#ov-5)). Its
   handshake belongs to neither family: first contact is a profile. It
   speaks exactly one pqXXpsk1 suite ([FX-3](#fx-3)), takes one role for
   one **first-contact window** ("window" in this file; on the initiator,
   its dial, [FX-8](#fx-8)), and yields at most one connection, a
   KEM-family connection ([FX-9](#fx-9)).
2. The **responder** creates the secret ([FX-2](#fx-2)), opens the window
   and listens. The **initiator** is the peer that learned the secret; it
   dials the responder's address. The application carries the secret, the
   responder's address and the context from the responder to the
   initiator out of band; this specification does not define that
   channel. Neither side knows the other's static key beforehand.
3. `VERSION` is 0x01 in every packet and nothing is negotiated
   ([OV-5](00-overview.md#ov-5)(2)). The handshake uses packet types 0x08
   to 0x0b ([FX-4](#fx-4)). The connection it creates uses Data (0x03),
   and every rule of files 07 to 13 stated for the KEM family applies to
   it ([FX-9](#fx-9)).
4. An endpoint that is not a first-contact endpoint never sends 0x08 to
   0x0b and drops them at the receive gate
   ([PKT-1](01-packets.md#pkt-1)(3)). A first-contact endpoint never sends
   0x01, 0x02, 0x06 or 0x07 and drops them at the same gate.
5. A window (responder) or dial (initiator) ends at the first of the
   ending events of [FX-7](#fx-7) or [FX-8](#fx-8) respectively. A
   first-contact endpoint serves one window or one dial and is then
   finished: it opens no second window, and a dial again under
   [FX-8](#fx-8)(12) is made by a new first-contact endpoint. A secret
   serves one responder window only; an initiator dials again with a
   secret only as [FX-8](#fx-8)(12) and [FX-9](#fx-9)(8) allow.
6. Of file 05 only these items apply, and only as far as this file
   restates them: [HK-2](05-handshake-kem.md#hk-2)(1)-(2)
   ([FX-5](#fx-5)); [HK-3](05-handshake-kem.md#hk-3)(1)-(3), for message
   1 ([FX-7](#fx-7)(1)); the grouping of
   [HK-3](05-handshake-kem.md#hk-3)(4), for messages 2 and 4
   ([FX-8](#fx-8)(4)); [HK-4](05-handshake-kem.md#hk-4)(3)
   ([FX-8](#fx-8)(3)); [HK-4](05-handshake-kem.md#hk-4)(5) and
   [HK-4](05-handshake-kem.md#hk-4)(6), except that no new attempt
   follows and `FX_CONFIRM_WAIT_MS` ends the dial in place of the dead
   timeout ([FX-8](#fx-8)(13));
   [HK-5](05-handshake-kem.md#hk-5)(4) and the first three sentences of
   [HK-5](05-handshake-kem.md#hk-5)(5) ([FX-7](#fx-7)(8)). File 04, the
   rest of file 05, and file 06 except the token bucket of
   [AD-2](06-admission.md#ad-2) ([FX-7](#fx-7)(2)(4)) do not apply: there
   is no timestamp, timestamp guard, parked message 1, simultaneous open,
   tie-break or replacement on this endpoint.

<a id="fx-2"></a>
## FX-2 · Secret, context and prologue

1. The secret is 32 bytes drawn from a cryptographically secure random
   generator for one window. It MUST NOT be derived from a password, a
   passphrase or any other guessable value: anyone who records a message
   1 can test a guess of the secret offline ([FX-13](#fx-13)(4)).
2. The context is 1 to `FX_CONTEXT_MAX` (255) bytes supplied by the
   application, identical on both sides: in practice everything the
   application carries out of band except the secret. It is opaque to
   this specification and never sent.
3. Before it sends or accepts anything, an implementation MUST refuse
   locally an empty context, a context longer than 255 bytes, and a
   context that contains the 32 secret bytes as a contiguous run.
4. The prologue is

   ```
   PROLOGUE(8) ‖ len(1) ‖ context(len)
   ```

   that is `b"slither\x01"` ([NZ-5](03-noise.md#nz-5)), one byte holding
   the context's length (0x01 to 0xff), then the context: 10 to 264 bytes
   in all. A first-contact handshake calls `MixHash(prologue)` right after
   `InitializeSymmetric`, in place of [NZ-5](03-noise.md#nz-5)'s
   `MixHash(PROLOGUE)`. For example the context `b"abc"` gives the 12-byte
   prologue `736c69746865720103616263`.
5. A different context, cipher or hash on the two sides fails message
   1's AEAD open at the responder ([FX-7](#fx-7)(2)(3)), before any KEM
   operation; mac1 does not depend on the suite ([FX-6](#fx-6)). A
   different parameter set fails the length check of the receive gate
   ([FX-4](#fx-4)(4)).

<a id="fx-3"></a>
## FX-3 · Pattern and messages

```
pqXXpsk1:
  -> e, psk
  <- ekem, s
  -> skem, s
  <- skem
```

1. The protocol name is `"Noise_pqXXpsk1_" key "_" cipher "_" hash`, with
   `key` `MLKEM768` or `MLKEM1024` and the ciphers and hashes of
   [NZ-1](03-noise.md#nz-1): 20 suites, the longest name 43 bytes. There
   is no pre-message.
2. Tokens are processed as [NZ-7](03-noise.md#nz-7)'s table defines; the
   pattern contains `psk`, so each `e` is also `MixKey`ed. The `psk`
   token is `MixKeyAndHash(secret)`: the 32-byte secret itself, nothing
   derived from it. Every message ends with a payload and **every payload
   is empty**: `EncryptAndHash` of zero bytes, a 16-byte tag, since a
   cipher key is set from message 1's `e` on.
3. Writer's steps (the reader mirrors them, [NZ-7](03-noise.md#nz-7)):

   | Message | Steps |
   |---|---|
   | 1, initiator | new ephemeral key pair; write `ek_e`; `MixHash(ek_e)`; `MixKey(ek_e)`; `MixKeyAndHash(secret)`; `EncryptAndHash(empty)` |
   | 2, responder | `(ct_1, K_1) = Encaps(ek_e)`; write `ct_1`; `MixHash(ct_1)`; `MixKey(K_1)`; `EncryptAndHash(ek_R)`; `EncryptAndHash(empty)` |
   | 3, initiator | `(ct_2, K_2) = Encaps(ek_R)`; `EncryptAndHash(ct_2)`; `MixKeyAndHash(K_2)`; `EncryptAndHash(ek_I)`; `EncryptAndHash(empty)` |
   | 4, responder | `(ct_3, K_3) = Encaps(ek_I)`; `EncryptAndHash(ct_3)`; `MixKeyAndHash(K_3)`; `EncryptAndHash(empty)` |

   `ek_e` is the initiator's ephemeral encapsulation key, `ek_R` the
   responder's static key, `ek_I` the initiator's static key (each in its
   canonical encoding, [NZ-2](03-noise.md#nz-2)). The reader checks every
   key it reads ([NZ-3](03-noise.md#nz-3)(1)); the initiator decapsulates
   `ct_1` with its ephemeral key, once ([NZ-3](03-noise.md#nz-3)(3)); the
   responder decapsulates `ct_2` and the initiator `ct_3` with their
   static keys. Any failed check, decapsulation or `DecryptAndHash` fails
   the message.
4. Lengths, with the encapsulation-key length `PK` and the ciphertext
   length `CT` of [NZ-3](03-noise.md#nz-3) (1184 and 1088 B on
   ML-KEM-768, 1568 and 1568 B on ML-KEM-1024) and a 16-byte tag:

   | Message | Contents | Length | ML-KEM-768 | ML-KEM-1024 |
   |---|---|---|---|---|
   | 1 | `ek_e` ‖ tag | `PK` + 16 | 1184 + 16 = 1200 | 1568 + 16 = 1584 |
   | 2 | `ct_1` ‖ enc(`ek_R`) ‖ tag | `CT` + (`PK` + 16) + 16 | 1088 + 1200 + 16 = 2304 | 1568 + 1584 + 16 = 3168 |
   | 3 | enc(`ct_2`) ‖ enc(`ek_I`) ‖ tag | (`CT` + 16) + (`PK` + 16) + 16 | 1104 + 1200 + 16 = 2320 | 1584 + 1584 + 16 = 3184 |
   | 4 | enc(`ct_3`) ‖ tag | (`CT` + 16) + 16 | 1104 + 16 = 1120 | 1584 + 16 = 1600 |

   The cipher and the hash change no length.
5. After message 4 both sides call `Split()`
   ([NZ-10](03-noise.md#nz-10)): the first key seals initiator to
   responder. The **session identifier** is the handshake hash `h` after
   message 4, `HASHLEN` bytes (32 for SHA256 and BLAKE2s, 48 for SHA384,
   64 for SHA512 and BLAKE2b), equal on both sides. It binds the prologue,
   the secret, both static keys and every ciphertext. In this file a
   side's **Noise state** for one handshake is its `SymmetricState`
   (chaining key, handshake hash and cipher key) and any KEM shared
   secret it has not yet mixed in. The two keys `Split()` returns are the
   **session's keys**, not part of the Noise state, and the session
   identifier is a copy of the handshake hash, kept apart from it.
6. KEM operations: the initiator makes one key generation (message 1),
   one decapsulation (message 2), one encapsulation (message 3) and one
   decapsulation (message 4). The responder makes none to read a message
   1, one encapsulation to write each message 2, one decapsulation to
   read a message 3 and one encapsulation to write message 4.
7. pqXXpsk1 is not a pattern of "Post Quantum Noise" (ACM CCS 2022, IACR
   ePrint 2022/539) and has no published security proof. It is that
   paper's pqXX with a `psk` token after message 1's `e`, following
   Noise's `psk` modifier, under the conventions of
   [NZ-7](03-noise.md#nz-7) (per-token framing, hashed prologue,
   `MixKeyAndHash` for `skem`). Because `psk` comes before any `s`, both
   static keys travel encrypted under keys that depend on the secret.

<a id="fx-4"></a>
## FX-4 · Packets

| Type | Name | Carries | Sent by | Header |
|---|---|---|---|---|
| 0x08 | FX1_FRAG | message 1 | initiator | 7 B, the INIT_FRAG shape |
| 0x09 | FX2_FRAG | message 2 | responder | 11 B, the RESP_FRAG shape |
| 0x0a | FX3_FRAG | message 3 | initiator | 11 B, the RESP_FRAG shape |
| 0x0b | FX4_FRAG | message 4 | responder | 11 B, the RESP_FRAG shape |

```
FX1_FRAG: type(1)=0x08 ‖ version(1) ‖ sender_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
FX2_FRAG: type(1)=0x09 ‖ version(1) ‖ sender_index(4, LE) ‖ receiver_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
FX3_FRAG: type(1)=0x0a ‖ version(1) ‖ sender_index(4, LE) ‖ receiver_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
FX4_FRAG: type(1)=0x0b ‖ version(1) ‖ sender_index(4, LE) ‖ receiver_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
```

FX1_FRAG offsets: `sender_index` 2, `frag_index` 6, chunk at 7 (header
7 bytes, overhead with mac1 23). FX2_FRAG, FX3_FRAG and FX4_FRAG offsets:
`sender_index` 2, `receiver_index` 6, `frag_index` 10, chunk at 11
(header 11, overhead 27). Integers follow [PKT-2](01-packets.md#pkt-2).

1. `i` is the initiator's index for its current attempt and `r` the
   responder's index for one answered message 1, both chosen by
   [PKT-2](01-packets.md#pkt-2)'s rule (`i` in this file is the
   initiator's index, not the chunk counter of
   [HK-2](05-handshake-kem.md#hk-2)(1)). FX1_FRAG: `sender_index` = `i`.
   FX2_FRAG and FX4_FRAG: `sender_index` = `r`, `receiver_index` = `i`.
   FX3_FRAG: `sender_index` = `i`, `receiver_index` = `r`. Every fragment
   of one message carries the same indices.
2. `chunk` is a contiguous run of the message's bytes; `frag_index` runs
   from 0 to count - 1, the count a constant of the suite
   ([FX-5](#fx-5)). There is no other field and no padding.
3. Every fragment carries its own mac1 ([FX-6](#fx-6)).
4. Receive gate: the five checks of [PKT-1](01-packets.md#pkt-1), in
   order, with step 3 by role (a responder admits 0x08, 0x0a and 0x03; an
   initiator admits 0x09, 0x0b and 0x03) and step 5's exact lengths from
   [FX-5](#fx-5): each (type, `frag_index`) has exactly one legal length
   per parameter set, an index at or above the count has none, and Data
   is 30 to 1200 bytes. A datagram that fails is dropped silently.
5. Types 0x0c to 0xff are reserved and never sent.

<a id="fx-5"></a>
## FX-5 · Fragments and exact lengths

1. A message is split by [HK-2](05-handshake-kem.md#hk-2)(1)-(2)'s rule
   into the fewest fragments that fit `MAX_DATAGRAM` (1200 B): at most
   1177 B of chunk per FX1_FRAG (overhead 23 B), 1173 B per FX2_FRAG,
   FX3_FRAG or FX4_FRAG (overhead 27 B). A datagram's length is its chunk
   plus the overhead. Hence:

| Parameter set | Message | Count | Chunk lengths (offsets) | Datagram lengths | Total |
|---|---|---|---|---|---|
| ML-KEM-768 | message 1, 1200 B | 2 | 600 (0), 600 (600) | 623, 623 | 1246 B |
| ML-KEM-768 | message 2, 2304 B | 2 | 1152 (0), 1152 (1152) | 1179, 1179 | 2358 B |
| ML-KEM-768 | message 3, 2320 B | 2 | 1160 (0), 1160 (1160) | 1187, 1187 | 2374 B |
| ML-KEM-768 | message 4, 1120 B | 1 | 1120 (0) | 1147 | 1147 B |
| ML-KEM-1024 | message 1, 1584 B | 2 | 792 (0), 792 (792) | 815, 815 | 1630 B |
| ML-KEM-1024 | message 2, 3168 B | 3 | 1056 (0), 1056 (1056), 1056 (2112) | 1083, 1083, 1083 | 3249 B |
| ML-KEM-1024 | message 3, 3184 B | 3 | 1062 (0), 1061 (1062), 1061 (2123) | 1089, 1088, 1088 | 3265 B |
| ML-KEM-1024 | message 4, 1600 B | 2 | 800 (0), 800 (800) | 827, 827 | 1654 B |

2. A count of 1 is legal: message 4 on ML-KEM-768 is one FX4_FRAG with
   `frag_index` 0, and it is complete on arrival.
3. A sender SHOULD send the fragments of one message back to back, in
   `frag_index` order, and MUST send all fragments of one message 1 or
   of one message 3 from one socket ([FX-7](#fx-7)(1) and (4) group them
   by source address).
4. Informative, per handshake: on ML-KEM-768 the initiator sends 3620 B
   (1246 + 2374) and the responder 3505 B (2358 + 1147), 7 datagrams; on
   ML-KEM-1024 4895 B (1630 + 3265) and 4903 B (3249 + 1654), 10
   datagrams. Resends add to these.

<a id="fx-6"></a>
## FX-6 · mac1

```
key  = BLAKE2b(digest 32 B, unkeyed, input = FX_MAC1_LABEL ‖ secret)
mac1 = BLAKE2b(digest 16 B, key = key, input = every datagram byte before mac1)
```

1. `FX_MAC1_LABEL` is the 26 bytes `b"slither first-contact mac1"`, so the
   key input is 58 bytes. Both calls are plain BLAKE2b (RFC 7693), as in
   [MAC-1](02-mac1.md#mac-1)(3), and mac1 does not follow the suite's
   hash. The static-keyed mac1 of [MAC-1](02-mac1.md#mac-1) is not used on
   this endpoint.
2. One key serves the whole window: all four types, both directions. The
   type byte, which mac1 covers, and the admitted types of each role
   ([FX-4](#fx-4)(4)) keep the directions apart.
3. mac1 is the last 16 bytes of the datagram and covers `[0, d - 16)` for
   a datagram of `d` bytes. For example: FX1_FRAG on ML-KEM-768, `d` =
   623, input `[0, 607)`; FX4_FRAG on ML-KEM-768, `d` = 1147, input
   `[0, 1131)`; FX3_FRAG index 0 on ML-KEM-1024, `d` = 1089, input
   `[0, 1073)`.
4. A receiver MUST verify mac1 on every fragment after the gate and
   before the fragment is buffered, charged to a rate limit, answered, or
   causes any AEAD or KEM operation. A fragment whose mac1 fails is
   dropped silently and changes no state. A cheap check of the state or
   of the indices ([FX-7](#fx-7), [FX-8](#fx-8)) MAY come before or after
   mac1.
5. The key is secret: the tag MUST be compared in constant time, and the
   key is erased as [FX-12](#fx-12) states.
6. Informative: a valid mac1 shows that a holder of the secret made the
   fragment, or that it copies one. It says nothing of freshness; the
   duplicate rules of [FX-7](#fx-7) handle copies.

<a id="fx-7"></a>
## FX-7 · Responder

The responder holds the secret, the mac1 key, the context, its static key
and a deadline `D`, at most `FX_WINDOW_MAX_S` (120 s) after it opens the
window, on its own clock. The window is **open** until it is **spent**
(item 6) or **ended**. Each message 1 the responder answers creates an
**attempt** (in this section, the responder's record of one answered
message 1) with: the bytes of the reassembled message 1, `i`, `r`,
message 1's source address, the stored message 2 datagrams, a duplicate
count, the Noise state, and a half-open deadline (item 3). An attempt is
**half-open**, **dead** (only its message 1, `i` and `r` remain) or
**accepted** (the one that spent the window).

1. Message 1 reassembly, open window only: FX1_FRAGs that passed the gate
   and mac1 are grouped by (source address, `sender_index`) as
   [HK-3](05-handshake-kem.md#hk-3)(1)-(2) define: any order, first copy
   of an index wins, complete when every index has arrived, a fragment
   after completion starts a new partial. A partial SHOULD be discarded
   `FRAG_PARTIAL_TTL` (2 s) after its first fragment
   ([HK-3](05-handshake-kem.md#hk-3)(3)). The table of partials MUST be
   bounded and every entry MUST age out; at the bound a new partial SHOULD
   replace the one with the fewest fragments (on a tie, the one whose last
   accepted fragment is oldest).
2. A complete message 1 `m` from source address `a`, in an open window,
   passes these steps in order and stops at the first that drops it:
   1. **Duplicate.** If `m` is byte-identical to the message 1 of an
      attempt: when that attempt is half-open, its duplicate count is
      below `FX_DUPLICATE_ANSWERS` (8) and `D` is at least
      `FX_HALF_OPEN_MS` away, resend its stored message 2 datagrams, byte
      for byte, to `a`, add one to the count and restart the attempt's
      half-open deadline (item 3); otherwise drop. If `m` is
      byte-identical to a failed message 1 remembered at step 3, drop.
      Stop either way: no AEAD, no rate-limit charge, no KEM operation, no
      new attempt.
   2. **Attempt cap and deadline.** If the responder's attempt cap (at
      most `FX_ATTEMPTS`, 8, [FX-11](#fx-11)(1)) is reached in this
      window, or `D` is less than `FX_HALF_OPEN_MS` away, drop.
   3. **AEAD.** Read message 1 ([FX-3](#fx-3)(3)): key validation
      ([NZ-3](03-noise.md#nz-3)(1)) and the payload open, with no KEM
      operation. A failure drops `m`; no attempt is recorded and nothing
      is spent. The responder MAY remember failed message 1s (their bytes
      or a digest of them) until the window is spent or ends, so that a
      copy stops at step 1 without the AEAD; it MUST NOT remember more
      than `FX_ATTEMPTS` of them.
   4. **Rate limit.** If the endpoint has a message-1 token bucket
      ([AD-2](06-admission.md#ad-2)), `m`, which opened, takes one token;
      none left, drop, with no attempt recorded and `m` not remembered, so
      a copy of it is processed afresh.
   5. **Answer.** Draw `r` ([PKT-2](01-packets.md#pkt-2)), distinct also
      from the `r` of every attempt recorded in this window; write message
      2 (one encapsulation); split it ([FX-5](#fx-5)) into FX2_FRAGs with
      `sender_index` `r` and `receiver_index` `i`; send them to `a`;
      record the attempt, half-open, with its half-open deadline (item
      3). Message 2 is written once and never rewritten.

   Steps 3 to 5 are one indivisible step: no other arrival is processed
   between the read and the record of the attempt. Only a message 1 that
   opens reaches step 4, so a party without the secret reaches it only
   with a copy of a message 1 that a holder of the secret sent and the
   responder has not answered, and that copy takes only the token and the
   attempt the message 1 it copies would have taken. A copy of a failed
   message 1 costs at most one key validation and one AEAD open. Every
   copy of an answered message 1, from any source, stops at step 1, so
   replaying it consumes no attempt and no token. Informative: a copy is
   answered at its own source, so a copy that a third party races ahead
   of the genuine one does not by itself capture the attempt: the genuine
   copies that follow are duplicates and are answered at theirs. A party
   that sees the initiator's message 1 and delivers 1 +
   `FX_DUPLICATE_ANSWERS` copies of it before the genuine one arrives
   uses up the attempt's answers, and the genuine copies get none
   ([FX-13](#fx-13)(1)). [FX-13](#fx-13)(1) and (2) bound the cost.
3. **Half-open deadline.** An attempt's half-open deadline is
   `FX_HALF_OPEN_MS` (4 000 ms) after the latest send of its message 2,
   the answer of item 2(5) or a duplicate answer of item 2(1), and never
   later than `D`: the earlier of the two. One stored message 2 is sent
   at most 1 + `FX_DUPLICATE_ANSWERS` = 9 times, so an attempt is
   half-open for at most 9 x 4 000 ms = 36 s, and never past `D`. When the
   deadline passes, the attempt becomes dead: its Noise state is erased
   and its stored message 2 and message-3 partials are discarded
   ([FX-12](#fx-12)). Its message 1, `i` and `r` stay until the window is
   spent or ends, and it still counts toward the attempt cap. A message 3
   that completed before the deadline is read to the end
   ([FX-11](#fx-11)(6)).
4. **Message 3 reassembly.** An FX3_FRAG is considered only if its
   `receiver_index` is the `r` of a half-open attempt (open window) or of
   the accepted attempt (spent window) and its `sender_index` is that
   attempt's `i`; any other is dropped. Fragments are grouped by (source
   address, `receiver_index`), as message 1's are by source address
   (item 1): any order, first copy of an index wins, complete when every
   index has arrived, a fragment after completion starts a new partial. A
   partial SHOULD be discarded `FRAG_PARTIAL_TTL` after its first
   fragment. The table of message-3 partials MUST be bounded and every
   entry MUST age out; at the bound a new partial SHOULD replace one by
   item 1's rule. The source of a complete message 3 is the source
   address its fragments share, so a fragment copied from another address
   neither completes the initiator's message 3 nor redirects its answer.
5. **Message 3, open window.** A complete message 3 for a half-open
   attempt is read ([FX-3](#fx-3)(3): one decapsulation with the static
   key), which yields the initiator's claimed static key; a message 3
   that completes for an attempt no longer half-open is dropped. The
   responder does not consult the application before message 4: it
   reports the initiator's key at the confirmation ([FX-9](#fx-9)(2)),
   and the application refuses it by closing the connection.
   1. On failure the attempt becomes dead (item 3's erasure); nothing is
      spent and the window stays open, so a copy of that message 1 is
      still a duplicate (item 2(1)).
   2. On success, in one indivisible step, the responder writes message 4
      (one encapsulation to the claimed key), **once**, and spends the
      window (item 6); no other arrival is processed between the read and
      the spend.
6. **Spend.** The window becomes spent. In the same step the responder
   sends message 4's FX4_FRAGs (`sender_index` `r`, `receiver_index` `i`)
   to message 3's source; stores message 4's datagrams and message 3's
   bytes; derives the session's keys ([FX-3](#fx-3)(5)), erases the
   accepted attempt's Noise state and discards its stored message 2,
   keeping its message 1, `i`, `r` and message 1's source address
   ([FX-9](#fx-9)(5)); discards every other attempt, erasing its Noise
   state, with its message-3 partials, every remembered failed message 1,
   and every message-1 partial ([FX-12](#fx-12)); and holds the session's
   keys as an unconfirmed session ([OV-3](00-overview.md#ov-3)) until the
   confirmation deadline, `FX_CONFIRM_LIFETIME_MS` (4 000 ms) after this
   send. No further message 1 and no new message 3 is processed.
7. **Spent window, FX3_FRAG.** Fragments for the accepted attempt are
   reassembled as item 4 defines. Every complete message 3
   byte-identical to the stored one is answered with the stored message
   4 datagrams, byte for byte, to that message 3's own source address,
   until the window ends; no count bounds these answers, and the
   responder MAY rate-limit them per source address. A responder that
   does so MUST bound the per-source state it keeps, every entry of it
   MUST age out, and all of it is discarded when the window ends. Any
   other complete message 3 is dropped. Message 4 is never rewritten.
8. **Confirmation.** In a spent window, a Data packet whose
   `receiver_index` is `r` is handled as the first three sentences of
   [HK-5](05-handshake-kem.md#hk-5)(5) define: the first that opens under
   the session's receive key and is fresh in the replay window
   ([SE-3](07-session.md#se-3)) confirms it, any other is dropped,
   changing nothing, and a confirmation is never refused. There is no
   guard entry, and [HK-6](05-handshake-kem.md#hk-6) and
   [HK-7](05-handshake-kem.md#hk-7) do not apply. The connection is
   created, responder role, and the confirming packet is processed as its
   first received packet; its peer address is the confirming packet's
   source ([SE-6](07-session.md#se-6)(4)), unvalidated
   ([SE-7](07-session.md#se-7)(1), [FX-9](#fx-9)(5)). The first-contact
   window ends.
   Until the confirmation the responder sends nothing under the session's
   keys ([HK-5](05-handshake-kem.md#hk-5)(4)).
9. **Confirmation lapse.** If the confirmation deadline passes first, the
   window ends, spent, and nothing is sent.
10. **Deadline.** When `D` passes in an open window, the window ends with
    nothing spent, except that a message 3 that completed before `D` is
    first read to the end ([FX-11](#fx-11)(6)): its read and the spend
    are one indivisible step (item 5(2)), so on success the window is
    spent instead, and on failure it then ends. No attempt is half-open
    at `D`, since every half-open deadline falls at or before `D` (item
    3). `D` passing in a spent window changes nothing: items 8 and 9
    decide.
11. **Close.** When the application closes the window, it ends at once,
    silently.
12. **Ended window.** FX1_FRAGs and FX3_FRAGs are dropped without mac1
    work. Data packets go to the connection if one was created
    ([SE-3](07-session.md#se-3)(1)) and are dropped otherwise.
13. Every drop and every refusal is silent: nothing is sent in reply. A
    responder SHOULD log nothing for a mac1 failure, and at most one
    warning per window for a message 1 that passes mac1 and fails item
    2(3) (a suite or context mismatch, or a holder of the secret).
14. **Outcomes.** The window ends "connected" (item 8), "expired" (item
    10, nothing spent) or "unconfirmed" (item 9: message 4 was written
    and no confirmation came); a close (item 11) is the application's own.
    An implementation MUST report "unconfirmed" distinctly from "expired":
    the responder's static key reached a holder of the secret that did not
    confirm. The two sides' outcomes can differ: when message 4 reaches
    the initiator and then nothing from the responder does for
    `FX_CONFIRM_WAIT_MS`, while the initiator's packets still arrive, the
    responder ends "connected" and the initiator "unconfirmed"
    ([FX-8](#fx-8)(13)); the responder's connection then hears nothing
    more and ends by the liveness rules of [SE-5](07-session.md#se-5).
15. **Local failure.** A failure that comes from the responder itself (its
    static key, the store that holds it, or its random generator) rather
    than from the bytes it read is local. At step 5 of item 2, the step
    that uses them, it drops `m` with no attempt recorded and without
    remembering `m`, so a copy of `m` is processed afresh; the token `m`
    took at step 4 stays spent. While reading message 3 it makes the
    attempt dead (item 3). While writing message 4 it makes the attempt
    dead and spends nothing: no message 4 is sent and the window stays
    open. An implementation SHOULD report a local failure distinctly from
    a failure of the peer's bytes, and does not count it toward item 13's
    warning.

Arrivals after the gate, by window state:

| Arrival | Open | Spent | Ended |
|---|---|---|---|
| FX1_FRAG | mac1, items 1-2 | drop | drop |
| FX3_FRAG for a half-open attempt | mac1, items 4-5 | drop | drop |
| FX3_FRAG for the accepted attempt | - | mac1, items 4 and 7 | drop |
| any other FX3_FRAG | drop | drop | drop |
| Data, `receiver_index` `r` of the accepted attempt | - | item 8 | the connection, or drop |
| any other Data | drop | drop | the connection, or drop |

<a id="fx-8"></a>
## FX-8 · Initiator

The initiator's window is its dial. It holds the secret, the mac1 key,
the context, its static key, the responder's address `A` and a deadline
`D`, at most `FX_WINDOW_MAX_S` after the dial starts. Its states are
**awaiting message 2** (per attempt), **checking** (message 2 read, the
key check of item 6 running), **awaiting message 4**, **confirming** and
**established**; the dial ends with one of the outcomes of item 12.

1. **Attempt.** Draw `i` ([PKT-2](01-packets.md#pkt-2)), distinct also
   from the `i` of every earlier attempt of this dial, generate an
   ephemeral key pair, write message 1 ([FX-3](#fx-3)(3)), split it into
   FX1_FRAGs with `sender_index` `i`, and send them to `A`. An attempt's
   message 1 is written once.
2. **Resend.** Until a complete message 2 of the attempt is read, or the
   attempt is abandoned, the initiator resends message 1's datagrams byte
   for byte. The `n`-th wait (`n` from 0) runs from the previous send and
   is `FX_RESEND_MS` (250 ms) x min(2^`n`, 8), no jitter, and no wait is
   shorter: after the first send, at 0, resends at 250, 750, 1 750 and
   3 750 ms, then every 2 s.
3. **Fresh attempt.** Until it sends message 3, the initiator MAY abandon
   the current attempt and start a fresh one (item 1: a new `i`, a new
   ephemeral key pair), at most `FX_FRESH_ATTEMPTS` (3) times per dial, so
   at most 4 message 1s per dial. It SHOULD do so when `FX_HALF_OPEN_MS`
   has passed since the attempt's first send with no complete message 2,
   and does so at once after item 5's failure. Abandoning follows
   [HK-4](05-handshake-kem.md#hk-4)(3): the attempt's index, partials and
   ephemeral key are discarded and nothing is sent under them; a late
   FX2_FRAG for it is dropped. While awaiting message 2 with no fresh
   attempt left, the current attempt keeps resending until `D`.
   Informative: the responder answers copies of one message 1 a bounded
   number of times and only while its attempt is half-open, so a third
   party replaying a captured message 1 from another address can exhaust
   an attempt; a fresh message 1 is not a copy. A party that sees every
   message 1 the initiator sends and delivers copies of each before the
   genuine one arrives can exhaust every attempt, and the dial ends with
   the outcome "no answer" ([FX-13](#fx-13)(1)).
4. **Message 2 reception.** An FX2_FRAG is considered only while awaiting
   message 2, only if its `receiver_index` is the current attempt's `i`,
   and only if its mac1 verifies. Fragments are grouped by
   (`receiver_index`, `sender_index`), first copy winning; their source
   address is ignored. The first complete message 2 consumes the attempt;
   its other partials are discarded and any further message 2 for it is
   dropped (the grouping of [HK-3](05-handshake-kem.md#hk-3)(4)). The
   initiator's partials MUST be bounded: at most 2 for the expected
   message (message 2 here, message 4 in item 8), a new one replacing the
   one with the fewest fragments (on a tie, the one whose last accepted
   fragment is oldest), the rule of [FX-7](#fx-7)(1). Every partial MUST
   age out, at the latest when its message is read (message 2 consuming
   the attempt, or message 4), when the attempt is abandoned, or when the
   dial ends, and SHOULD be discarded `RESP_PARTIAL_TTL` (2 s) after its
   first fragment.
5. **Reading message 2** (one decapsulation with the ephemeral key)
   yields the responder's claimed static key. On failure the attempt is
   consumed and its resends stop; the initiator starts a fresh attempt at
   once if one is left (item 3), otherwise the dial ends with the outcome
   "no answer".
6. **Key check.** On success the initiator is checking: before it writes
   message 3 it gives the application the chance to refuse the claimed
   key, normally by comparing it with a hash of the responder's static
   key carried with the secret. A refused key ends the dial with the
   outcome "refused"; nothing more is sent. A comparison is a **key
   check**, in this file, only if it compares at least 128 bits of the
   output of a cryptographic hash function (such as SHA-256 or BLAKE2b)
   of the claimed key's canonical encoding ([NZ-2](03-noise.md#nz-2))
   with a value the application obtained out of band: the responder's
   static key may be known long before the window opens
   ([FX-10](#fx-10)(1)), so a party with time to search key pairs offline
   finds one that matches a shorter comparison. The check MUST NOT wait
   on a person: message 3 has to reach the responder before the
   attempt's half-open deadline, `FX_HALF_OPEN_MS` after the responder's
   latest send of message 2 and never later than its `D`
   ([FX-7](#fx-7)(3)), or it is dropped there and the dial ends with the
   outcome "no proof". A message 2 the initiator reads was sent no
   earlier than one network delay before, and the responder sends none
   when its `D` is less than `FX_HALF_OPEN_MS` away
   ([FX-7](#fx-7)(2)(1)-(2)), so the attempt it answers stays half-open
   for `FX_HALF_OPEN_MS` less that delay, which with the values of
   [FX-11](#fx-11) covers a prompt check, message 3 and its resends within
   `FX_MSG4_WAIT_MS`. A message 2 that the network delays for longer
   than the remaining half-open time still leads to a dropped message 3
   and the outcome "no proof". A comparison that needs a person belongs
   after establishment, on the session identifier ([FX-13](#fx-13)(3)).
7. **Message 3.** The initiator writes message 3 once (one encapsulation
   to the claimed key), splits it into FX3_FRAGs with `sender_index` `i`
   and `receiver_index` `r`, the `sender_index` of the message 2 it read,
   and sends them to `A`. Call that instant `t3`. It then erases the
   secret, keeping the mac1 key, and resends message 3's datagrams byte
   for byte on item 2's schedule counted from `t3`: at 250, 750 and
   1 750 ms after `t3`, until message 4 is read or the dial ends. It
   sends **at most one message 3 per secret, across dials**
   ([FX-9](#fx-9)(8)), and no message 1 after it.
8. **Message 4 reception.** An FX4_FRAG is considered only while awaiting
   message 4, only if its `sender_index` is `r` and its `receiver_index`
   is `i`, and only if its mac1 verifies; grouping is item 4's. A complete
   message 4 is read only if it completed before `t3` +
   `FX_MSG4_WAIT_MS` (2 000 ms). The wait runs from the **first** send of
   message 3 and is never restarted.
9. **Reading message 4** (one decapsulation with the static key): on
   success the responder is proven, the transport keys are derived
   ([FX-3](#fx-3)(5)) and the initiator enters confirming (item 13). On
   failure the dial ends with the outcome "no proof".
10. **Wait end.** At `t3` + `FX_MSG4_WAIT_MS` with no message 4
    completed, the dial ends with the outcome "no proof".
11. **Deadline.** `D` passing before message 3 is sent, in any state,
    ends the dial with the outcome "no answer". A message 2 that
    completed before `D` is still read ([FX-11](#fx-11)(6)), but the key
    check of item 6 lies between that read and message 3: once `D` has
    passed no message 3 is sent, and the dial ends with the outcome "no
    answer", even when message 2 completed before `D`. After message 3,
    `D` is not checked: items 10 and 13 bound the dial.
12. **Outcomes.** "established" (item 13) ends the dial with a
    connection. "no answer" and "refused" end it before any message 3 was
    sent. "no proof" ends it after message 3 was sent, without a proven
    responder; "unconfirmed" ends it after message 4, when
    `FX_CONFIRM_WAIT_MS` passes without establishment (item 13). An
    implementation MUST report "no proof" and "unconfirmed" distinctly
    from "no answer". After "no proof" or "unconfirmed" the secret MUST
    NOT be used again, and [FX-9](#fx-9)(8) extends this to a dial that
    ended with no outcome reported. After "no answer" or "refused" no
    message 3 was sent, and the application MAY dial again with the same
    secret while the responder's window may still be open. Each dial
    makes at most 4 message 1s; the responder's `FX_ATTEMPTS` bounds the
    message 1s it answers in its window, whatever the number of dials.
13. **Confirming.** From message 4 on the initiator follows
    [HK-4](05-handshake-kem.md#hk-4)(5) and
    [HK-4](05-handshake-kem.md#hk-4)(6) as a KEM initiator, except that no
    new attempt follows and `FX_CONFIRM_WAIT_MS` takes the place of the
    dead timeout: one Data packet carrying a single PING frame at once,
    resent on the `CONFIRM_RESEND_MS` schedule, nothing else under the
    keys until establishment; established when the first Data packet
    sealed by the responder opens under the keys and is fresh. If none
    has by `FX_CONFIRM_WAIT_MS` (6 000 ms) after message 4 is read, a
    wait never restarted, the dial ends with the outcome "unconfirmed".
14. Every refusal is silent. An FX2_FRAG after message 3 and any
    FX4_FRAG after message 4 is dropped.
15. **Cancel.** When the application cancels the dial, it ends at once,
    silently: before message 3 with the outcome "no answer", after
    message 3 with "no proof", after message 4 with "unconfirmed"; item
    12's rule on the secret applies.
16. **Local failure.** A failure that comes from the initiator itself (its
    static key, the store that holds it, or its random generator) rather
    than from the bytes it read is local. Before message 3 is sent it
    abandons the attempt as item 3 does, and the replacement counts
    toward `FX_FRESH_ATTEMPTS`; with no fresh attempt left the dial ends
    with the outcome "no answer". After message 3 is sent and before
    message 4 is read it ends the dial with the outcome "no proof"; after
    message 4 is read, with "unconfirmed". An implementation SHOULD
    report a local failure distinctly from a failure of the peer's bytes.

Arrivals after the gate, by state:

| Arrival | Awaiting message 2 | Checking | Awaiting message 4 | Confirming | Ended or established |
|---|---|---|---|---|---|
| FX2_FRAG, `receiver_index` `i` of the current attempt | mac1, items 4-6 | drop | drop | drop | drop |
| any other FX2_FRAG | drop | drop | drop | drop | drop |
| FX4_FRAG with (`r`, `i`) | drop | drop | mac1, items 8-9 | drop | drop |
| any other FX4_FRAG | drop | drop | drop | drop | drop |
| Data | drop | drop | drop | item 13 | the connection, or drop |

<a id="fx-9"></a>
## FX-9 · Authentication, session identifier and the connection

1. Message 1 proves to the responder that the writer holds the secret.
   Message 2 proves to the initiator that the writer holds the secret and
   answered this message 1; the responder's static key in it is a claim.
   Message 4 proves the responder's static key to the initiator. The
   initiator's first Data packet that opens fresh at the responder (the
   confirmation) proves the initiator's static key to the responder.
2. Neither side delivers application data, or reports the peer's static
   key as proven, before its proof: the initiator at message 4, the
   responder at the confirmation.
3. The session identifier is the handshake hash after message 4
   ([FX-3](#fx-3)(5)), the same on both sides.
4. The connection's roles, stream identifiers included
   ([ST-1](09-streams.md#st-1)), are the handshake's: the side that sent
   message 1 is the initiator.
5. The initiator's peer address is `A`, validated
   ([SE-7](07-session.md#se-7)(1)). The responder's starting counts for
   [SE-7](07-session.md#se-7)(3) are: `recv` = the fragments of the
   accepted attempt's message 1 and message 3, each once, and `sent` =
   the fragments of its message 2 and message 4, each once, if the source
   address recorded with the accepted attempt ([FX-7](#fx-7)), the
   accepted message 3's source and the confirming packet's source are
   equal; otherwise both 0; the confirming packet is then credited as
   usual ([SE-7](07-session.md#se-7)(2)). On ML-KEM-768 the starting
   counts are 3620 B and 3505 B; on ML-KEM-1024 4895 B and 4903 B.
6. The connection is a KEM-family connection from then on: every rule of
   files 07 to 13 stated for the KEM family applies, with the initiator's
   confirmation starting liveness ([SE-5](07-session.md#se-5)(6)) and its
   resends replacing the probe timeout until establishment
   ([RC-6](12-recovery.md#rc-6)(2)). The endpoint holds at most this one
   connection, so nothing of
   [AD-4](06-admission.md#ad-4) to [AD-7](06-admission.md#ad-7),
   [HK-6](05-handshake-kem.md#hk-6), [HK-7](05-handshake-kem.md#hk-7) or
   the contested probe ([SE-5](07-session.md#se-5)(5)) applies.
7. Informative: "proven" means that the peer holds the private key of the
   static key it presented. That this key belongs to the intended peer
   rests on the secret and on an out-of-band comparison of the session
   identifier ([FX-13](#fx-13)(3)). On the initiator, a key check of the
   responder's key at message 2 ([FX-8](#fx-8)(6)) can take the
   comparison's place; on the responder, learning out of band that the
   intended initiator reached "established" after such a key check can.
   A key check does not protect the responder itself (item 9).
8. One secret, one use. An implementation, and the application that
   gives it the secret, MUST NOT give a secret to a second responder
   window, a window reopened after a restart included; MUST NOT run two
   dials with one secret at the same time; and MUST NOT start a dial
   with a secret once any dial with it may have sent a message 3,
   whatever outcome was or was not reported (a dial cut short by a crash
   included). Where the secret is kept across a restart, it MUST be
   marked used, durably, before the first message 3 is sent: the point of
   [FX-8](#fx-8)(6) at which the application may refuse the claimed key
   is the last at which it runs before that, and an application that
   makes no comparison there marks the secret when the dial starts and
   clears the mark only on "no answer" (with no comparison, "refused"
   cannot occur). An application that marks the secret at the key check
   likewise clears the mark only on an outcome reached before any message
   3 was sent ("no answer" or "refused").
9. Unless the responder's key passed a key check at message 2
   ([FX-8](#fx-8)(6)), the initiator's application MUST NOT treat the
   responder's static key as the intended peer's before an out-of-band
   comparison of the session identifier has succeeded on both sides. The
   responder's application MUST NOT treat the initiator's static key as
   the intended peer's until such a comparison has succeeded or, when the
   intended initiator made a key check of the responder's key at message
   2, until it has learned out of band that the intended initiator
   reached "established". A key check does not protect the responder: to
   it, any holder of the secret that completes the handshake looks like
   the intended initiator. Without the initiator's key check, the initiator
   reaching "established" proves nothing to the responder: a holder of
   the secret that stands in the middle of the two handshakes
   ([FX-13](#fx-13)(3)) brings the initiator to "established" and the
   responder to "connected", each with itself. [FX-13](#fx-13)(3) gives
   figures for the number of bits to compare.

<a id="fx-10"></a>
## FX-10 · Static keys

1. Each side uses its ordinary static ML-KEM key of the suite's parameter
   set ([NZ-3](03-noise.md#nz-3)). The same key MAY serve an ordinary KEM
   endpoint at the same time; the protocol names differ, so no handshake
   of one is valid for the other.
2. A key whose use can wait on a person, such as a key that asks its
   owner to approve each use, MUST NOT be used on a first-contact
   endpoint: the responder's decapsulation for message 3 and
   encapsulation for message 4 fall inside the initiator's
   `FX_MSG4_WAIT_MS`, and the initiator's decapsulation of message 4
   falls inside the responder's `FX_CONFIRM_LIFETIME_MS`.

<a id="fx-11"></a>
## FX-11 · Timers and caps

| Name | Value | Side | Starts at | Restarted | When it passes |
|---|---|---|---|---|---|
| `FX_RESEND_MS` | 250 ms, `n`-th wait x min(2^`n`, 8) | initiator | each send of message 1 or message 3 | schedule back to `n` = 0 for a fresh attempt and for message 3 | next resend ([FX-8](#fx-8)(2), (7)) |
| `FX_HALF_OPEN_MS` | 4 000 ms, ending at `D` at the latest | responder | each send of the attempt's message 2 | by each duplicate answer | attempt dead ([FX-7](#fx-7)(3)) |
| `FX_HALF_OPEN_MS` | 4 000 ms | initiator | first send of the attempt's message 1 | for each fresh attempt | fresh attempt due if no message 2 ([FX-8](#fx-8)(3)) |
| `FX_MSG4_WAIT_MS` | 2 000 ms | initiator | first send of message 3 | never | "no proof" ([FX-8](#fx-8)(10)) |
| `FX_CONFIRM_LIFETIME_MS` | 4 000 ms | responder | first send of message 4 | never | window ends, spent ([FX-7](#fx-7)(9)) |
| `FX_CONFIRM_WAIT_MS` | 6 000 ms | initiator | message 4 read | never | "unconfirmed" ([FX-8](#fx-8)(13)) |
| deadline `D` | at most `FX_WINDOW_MAX_S` (120 s) | responder | opening of the window | never | open window ends, nothing spent ([FX-7](#fx-7)(10)); no message 1 is answered, not even by a duplicate answer, in the last `FX_HALF_OPEN_MS` before it ([FX-7](#fx-7)(2)(1)-(2)) |
| deadline `D` | at most `FX_WINDOW_MAX_S` (120 s) | initiator | start of the dial | never | "no answer" if message 3 not sent ([FX-8](#fx-8)(11)) |
| `FRAG_PARTIAL_TTL` | 2 s | responder | first fragment of a message-1 or message-3 partial | never | partial discarded ([FX-7](#fx-7)(1), (4)) |
| `RESP_PARTIAL_TTL` | 2 s | initiator | first fragment of a message-2 or message-4 partial | never | partial discarded ([FX-8](#fx-8)(4)) |
| `CONFIRM_RESEND_MS` | 250 ms, `n`-th wait x min(2^`n`, 8) | initiator | message 4 read, then each send of the confirmation | never | next confirmation ([FX-8](#fx-8)(13), [HK-4](05-handshake-kem.md#hk-4)(5)) |

| Cap | Value | Bounds |
|---|---|---|
| `FX_ATTEMPTS` | 8 | distinct message 1s the responder answers per window, never refunded; also the most failed message 1s it remembers ([FX-7](#fx-7)(2)(3)) |
| `FX_DUPLICATE_ANSWERS` | 8 | resends of one stored message 2 (per attempt) |
| `FX_FRESH_ATTEMPTS` | 3 | fresh attempts per dial: at most 4 message 1s per dial |
| `FX_CONTEXT_MAX` | 255 | context bytes |
| initiator partials | 2 | partials per expected message ([FX-8](#fx-8)(4)) |
| message 3 | 1 | written per secret by the initiator |
| message 4 | 1 | written per window by the responder |

What is stored, and until when:

| Side | Item | Kept until |
|---|---|---|
| responder | an attempt's message 1, `i`, `r` | the window is spent (other attempts) or ends (the accepted attempt) |
| responder | the accepted attempt's message 1 source address | the window ends |
| responder | an attempt's message 2 datagrams and Noise state | the attempt dies or the window is spent or ends (the accepted attempt's at the spend, [FX-7](#fx-7)(6)) |
| responder | remembered failed message 1s | the window is spent or ends |
| responder | the accepted message 3's bytes and message 4's datagrams | the window ends |
| responder | the session's keys, unconfirmed | the confirmation, which hands them to the connection, or the window ends |
| initiator | an attempt's message 1 datagrams and ephemeral key | its message 2 is read ([NZ-3](03-noise.md#nz-3)(3)), the attempt is abandoned, or the dial ends |
| initiator | an attempt's Noise state | the attempt is abandoned or the dial ends |
| initiator | message 3 datagrams | message 4 is read or the dial ends |
| initiator | the session's keys | the dial ends ("established" hands them to the connection) |

1. A responder MUST NOT answer more than `FX_ATTEMPTS` distinct message
   1s per window, and SHOULD answer at least `FX_FRESH_ATTEMPTS` + 1. It
   MUST NOT resend one stored message 2 more than `FX_DUPLICATE_ANSWERS`
   times, and MUST NOT remember more than `FX_ATTEMPTS` failed message
   1s.
2. An initiator MUST NOT start more than `FX_FRESH_ATTEMPTS` fresh
   attempts per dial, MUST NOT wait less than item 2 of [FX-8](#fx-8)
   gives between two sends of one message, and MUST NOT read a message 4
   completed at or after `t3` + `FX_MSG4_WAIT_MS`.
3. `D` MUST be at most `FX_WINDOW_MAX_S` after the opening of the window
   or the start of the dial.
4. The timers are not negotiated, so each is bounded on the side that
   runs it: a responder's `FX_HALF_OPEN_MS` MUST be at least 4 000 ms
   and its `FX_CONFIRM_LIFETIME_MS` MUST be 4 000 ms; an initiator's
   `FX_MSG4_WAIT_MS` MUST be at most 2 000 ms (item 2) and its
   `FX_CONFIRM_WAIT_MS` MUST be at least 6 000 ms. Any two
   implementations then keep three relations for any round trip under
   2 s. The responder's half-open time exceeds `FX_MSG4_WAIT_MS` plus
   one round trip, so that a prompt key check, message 3 and its resends
   reach an attempt that is still half-open ([FX-8](#fx-8)(6)). Its
   `FX_CONFIRM_LIFETIME_MS` exceeds `FX_MSG4_WAIT_MS` plus one round
   trip, so that a confirmation sent when message 4 is read at the end
   of the initiator's wait still arrives. The initiator's
   `FX_CONFIRM_WAIT_MS` is at least the responder's
   `FX_CONFIRM_LIFETIME_MS` plus one round trip, so that the initiator
   waits for every confirmation that can succeed: the responder accepts
   one only until `FX_CONFIRM_LIFETIME_MS` after its first send of
   message 4, which precedes the initiator's read of it. Since the
   responder's half-open deadline restarts at each send of message 2
   ([FX-7](#fx-7)(3)) and no message 2 is sent when `D` is less than
   `FX_HALF_OPEN_MS` away ([FX-7](#fx-7)(2)(1)-(2)), the attempt that a
   message 2 answers stays half-open after the initiator reads it for
   `FX_HALF_OPEN_MS` less one network delay ([FX-8](#fx-8)(6)). With the
   values above an attempt sends at most 5 copies of message 1 within
   `FX_HALF_OPEN_MS` (at 0, 250, 750, 1 750 and 3 750 ms), within 1 +
   `FX_DUPLICATE_ANSWERS`, and at most 4 copies of message 3 within
   `FX_MSG4_WAIT_MS` (at `t3` and 250, 750 and 1 750 ms after it).
5. A deadline `T` has passed at every instant `now` >= `T`: an event at
   `T` is late.
6. A deadline is checked against the moment a message completes. A
   message that completed before its deadline is read, and its outcome
   applied, even if the read ends after the deadline; no deadline ends a
   read under way. What follows a read is checked when it happens: on
   the responder the read of a message 3 and the spend are one step
   ([FX-7](#fx-7)(5)(2), (10)); on the initiator the key check lies
   between the read of message 2 and message 3, and no message 3 is sent
   once `D` has passed ([FX-8](#fx-8)(11)).

<a id="fx-12"></a>
## FX-12 · Erasure

1. Responder: when the window ends, whatever the outcome, the secret,
   the mac1 key, every attempt's Noise state and, unless a confirmation
   handed them to the connection, the session's keys are erased, and
   every stored message, attempt, remembered failed message 1, partial
   and per-source rate-limit entry ([FX-7](#fx-7)(7)) is discarded. The
   keys a confirmation hands to the connection are the connection's from
   then on. The secret MAY be erased at the spend, when no remaining step
   needs it.
2. Initiator: the secret is erased when message 3 is sent, or when the
   dial ends before that; an attempt's ephemeral key when its message 2
   is read ([NZ-3](03-noise.md#nz-3)(3)), when the attempt is abandoned
   or when the dial ends; an attempt's Noise state when the attempt is
   abandoned or the dial ends, whatever the outcome; the session's keys
   when the dial ends with any outcome but "established", which hands
   them to the connection; the mac1 key when message 4 is read or the
   dial ends, and the stored messages and every partial are discarded
   then.
3. Erased, for the secret, the mac1 key, a Noise state, the session's keys
   and an ephemeral key, means that every copy the implementation itself
   holds is overwritten in memory, not only released; a copy held inside a
   cryptographic library it calls, such as a hash function's internal
   state, is released when that library releases it. Stored messages,
   remembered message 1s and partials, which hold only ciphertext and
   public bytes, are discarded: released, with no overwriting required.
   When a secret may be used again is the rule of [FX-8](#fx-8)(12) and
   [FX-9](#fx-9)(8).

<a id="fx-13"></a>
## FX-13 · Security considerations (informative)

1. **A party without the secret** cannot make a fragment that passes mac1;
   what it forges costs one keyed hash and changes no state. It can replay
   captured datagrams. Copies of captured fragments occupy bounded, aging
   reassembly state ([FX-7](#fx-7)(1), (4)). It cannot make a message 1
   that opens, so nothing it sends reaches the rate limit
   ([FX-7](#fx-7)(2)(4)) except a copy of a message 1 that a holder of the
   secret sent and the responder has not answered, which takes only the
   token and the attempt that message 1 would have taken. A copy of an
   answered message 1, or of a failed one the responder remembers
   ([FX-7](#fx-7)(2)(3)), stops at the duplicate check; a copy of any
   other failed message 1 costs one key validation and one AEAD open;
   neither takes a token or causes a KEM operation. A failed message 1
   that passes mac1 exists only if a holder of the secret sent it, such as
   an initiator configured with another context or suite. A copy of an
   answered message 1 gets the stored message 2, at most
   `FX_DUPLICATE_ANSWERS` times per attempt, so it can use up those
   answers; the initiator then recovers with a fresh attempt
   ([FX-8](#fx-8)(3)) unless that attempt's answers are used up or its
   message 2 is lost too, and each such attempt counts toward
   `FX_ATTEMPTS`. A party that sees every message 1 the initiator sends
   and has a faster path to the responder can use up each attempt's
   answers before the genuine copies arrive ([FX-7](#fx-7)(2)): it denies
   the dial without the secret, the dial ends with the outcome "no
   answer", and since no message 3 was sent the application may dial again
   with the same secret ([FX-8](#fx-8)(12)). Each answer to a copy also
   restarts the attempt's half-open deadline, so replays can keep an
   attempt half-open for at most 9 x `FX_HALF_OPEN_MS` (36 s), never past
   `D` ([FX-7](#fx-7)(3)). A copy that completes before the genuine
   message 1 costs the responder one encapsulation and creates the attempt
   the genuine message would have created, whose answer the replayer
   cannot use. Every copy of the accepted message 3 gets the stored
   message 4 ([FX-7](#fx-7)(7)): a party that captured message 3 can
   direct copies of message 4 to addresses of its choice, and cannot stop
   the initiator's own resend of message 3 from being answered, since
   fragments from another address never complete the initiator's message 3
   ([FX-7](#fx-7)(4)). In an open window, a copy of message 3 that
   completes before the initiator's own spends the window with message 4
   sent to the copy's source; the initiator's own message 3 then gets the
   stored message 4, and the responder's starting counts are 0 unless the
   copy came from message 1's source ([FX-9](#fx-9)(5)). It cannot forge a
   message, learn either static key, influence the session identifier,
   spend the window except by delivering the initiator's own message 3, or
   open an attempt beyond the initiator's own (at most 4 per dial).
2. **Amplification.** Message 2 is about twice message 1: 3249 B against
   1630 B on ML-KEM-1024, 2358 B against 1246 B on ML-KEM-768. This is
   the one handshake in this specification whose answer is larger than
   its request. Toward a spoofed source on ML-KEM-1024 the caps bound the
   message 2s one window sends: at most `FX_ATTEMPTS` x (1 +
   `FX_DUPLICATE_ANSWERS`) = 72 message 2s, 72 x 3249 = 233 928 B. From
   replays of one dial's 4 message 1s, 36 message 2s (116 964 B);
   replays of several dials' message 1s reach the caps bound. Message 4
   is smaller than the message 3 that asks for it on both parameter sets
   (1147 B against 2374 B on ML-KEM-768, 1654 B against 3265 B on
   ML-KEM-1024), so the answers to copies of message 3, which no count
   bounds, return less than was received: they reflect, they do not
   amplify.
3. **A party with the secret** can complete a handshake itself and spend
   the window, or exhaust `FX_ATTEMPTS`: a denial. The initiator sees it
   as a failure or as differing session identifiers; the responder sees
   "connected" and learns of the substitution only out of band, through
   the comparison of the session identifiers or, when the intended
   initiator made a key check at message 2, through that initiator's
   report that it did not reach "established", since to it a holder of the
   secret that completes the handshake is indistinguishable from the
   intended initiator ([FX-9](#fx-9)(9)). It can also try to stand in the
   middle of two handshakes, as responder to the initiator and initiator
   to the responder; relaying alone fails, since message 3 needs the
   initiator's ephemeral private key. When the application makes a key
   check at message 2 ([FX-8](#fx-8)(6)), this attack is prevented on the
   initiator's side: message 4 needs the responder's static private key,
   and no key pair can be found whose key matches 128 bits of the hash. A
   shorter comparison does not prevent it: a party that knows the
   responder's static key before the window, which [FX-10](#fx-10)(1)
   allows, can search key pairs offline, with no time limit, for one that
   matches. A key check does not protect the responder. Without the
   initiator's key check the attack brings the initiator to "established"
   and the responder to "connected", each with the attacker, so the
   initiator's report that it reached "established" proves nothing to the
   responder. A "refused" outcome shows that a party other than the
   responder holds the secret, or that the value compared is wrong.
   Without a key check only an out-of-band comparison of the session
   identifiers detects the attack, and the attacker's one free choice is
   the message 4 it writes to the initiator, the last message, after the
   initiator's last contribution. It can grind candidate message 4s for a
   match on the compared bits only within `FX_MSG4_WAIT_MS` of the
   initiator's first message 3, less the time the messages take to travel.
   Every try needs one ML-KEM encapsulation to the initiator's static key
   plus the AEAD and the hashing of message 4 (of the order of tens of
   microseconds): the empty payloads leave no free bytes. When the
   initiator's static key is known before the window ([FX-10](#fx-10)(1)),
   those encapsulations can be computed in advance, and a try within the
   wait costs only the AEAD and the hashing (of the order of a few
   microseconds); an initiator whose static key no one knows beforehand
   makes every try cost an encapsulation within the wait. These are orders
   of magnitude, not measurements: of the order of 10^5 tries per
   processor core within the wait. The initiator sends one message 3 per
   secret and the responder writes one message 4 per window, so the
   attacker has one target and one bounded budget; with `N` tries in that
   time and `b` bits compared, its success probability is about `N` x
   2^-`b`. With 1 000 cores, about 10^8 (2^27) tries: a 20-bit comparison
   (six decimal digits) gives no protection, a 40-bit comparison leaves
   about one chance in 10 000, and a 64-bit comparison about one in 10^11.
   The application chooses `b` with these figures in mind, or makes the
   key check of [FX-8](#fx-8)(6), which removes the attack on the
   initiator's side.
4. **The secret is high-entropy by requirement.** A recorded message 1
   lets anyone test a guess of the secret offline (its mac1 and its AEAD
   tag). 32 random bytes make that infeasible; this is not a password
   protocol, and a short or chosen secret breaks it.
5. **Forward secrecy.** The transport keys and both static keys depend on
   `K_1`, which only the initiator's ephemeral key decapsulates, once. A
   leak of the secret, of either static key or of all three after the
   handshake does not open a recorded handshake or session. Message 1
   carries no payload to leak.
6. **Identity hiding.** Both static keys travel encrypted. The
   responder's reaches any holder of the secret who sends message 1; the
   initiator's reaches only the holder of the private key of the static
   key claimed in the message 2 it answered (it is encrypted after
   `MixKeyAndHash(K_2)`), which with the key check of [FX-8](#fx-8)(6) is
   the genuine responder.
7. **The application's duties** ([FX-9](#fx-9)(8), (9)). The profile is
   secure only if the application never uses a secret again once a message
   3 may have been sent with it ("no proof", "unconfirmed", or a dial cut
   short), never runs two dials with one secret at once, and never gives
   one to a second window; treats the peer's static key as the intended
   peer's only after an out-of-band comparison of the session identifier
   succeeded on both sides, except on the initiator when a key check was
   made at message 2, and on the responder when it learns out of band that
   the intended initiator reached "established" after such a key check;
   and checks any key exchanged inside the session against the peer's
   proven static key.
8. **Logging.** A mac1 failure is not logged; a message 1 that passes
   mac1 and fails decryption gives at most one warning per window
   ([FX-7](#fx-7)(13)), so the log cannot be flooded.
9. **Status.** pqXXpsk1 has no published security proof
   ([FX-3](#fx-3)(7)), and its identity hiding is not analysed.
