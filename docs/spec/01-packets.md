# 01 · Packets

This file defines the five packet types, their byte layouts and exact
lengths, and the gate every received datagram passes first. The five
are those of the DH and KEM families; [PKT-1](#pkt-1)'s table also lists
the four packet types of a first-contact endpoint, which
[FX-4](16-first-contact.md#fx-4) defines. It depends on
[MAC-1](02-mac1.md#mac-1), [NZ-6](03-noise.md#nz-6), [NZ-7](03-noise.md#nz-7)
and [HK-2](05-handshake-kem.md#hk-2). Normative unless marked informative.

<a id="pkt-1"></a>
## PKT-1 · Classification

Every packet is one UDP datagram and starts `type(1) ‖ version(1)`;
`version` is `VERSION` = 0x01 in every packet.

| Type | Name | Family | Layout |
|---|---|---|---|
| 0x01 | HandshakeInit | DH | [PKT-3](#pkt-3) |
| 0x02 | HandshakeResp | DH | [PKT-4](#pkt-4) |
| 0x03 | Data | both | [PKT-5](#pkt-5) |
| 0x06 | INIT_FRAG | KEM | [PKT-6](#pkt-6) |
| 0x07 | RESP_FRAG | KEM | [PKT-6](#pkt-6) |
| 0x08, 0x09, 0x0a, 0x0b | FX1_FRAG to FX4_FRAG | first-contact profile | [FX-4](16-first-contact.md#fx-4) |
| 0x04, 0x05, 0x0c-0xff | reserved | - | never sent |

A receiver MUST apply these checks in this order and MUST drop the
datagram silently, before any cryptographic work, at the first that fails:

1. the datagram is at most `MAX_DATAGRAM` = 1200 bytes long;
2. it is at least 2 bytes long;
3. its type is one its endpoint admits: 0x01, 0x02 and 0x03 on a DH
   endpoint; 0x06, 0x07 and 0x03 on a KEM endpoint; 0x08, 0x0a and 0x03
   on a first-contact responder, 0x09, 0x0b and 0x03 on a first-contact
   initiator ([FX-4](16-first-contact.md#fx-4));
4. its version is 0x01;
5. its length is the exact length [PKT-7](#pkt-7) gives for its type (for
   a fragment, for its `frag_index`: an index at or above the fragment
   count has no length and fails), or for Data is within its range.

A sender MUST NOT send a reserved type or a type of the other family. A
DH or KEM endpoint MUST NOT send 0x08 to 0x0b either, and a
first-contact endpoint MUST NOT send any type but Data and those
[FX-4](16-first-contact.md#fx-4) gives its role.

<a id="pkt-2"></a>
## PKT-2 · Integer encoding

Exactly three header fields are multi-byte integers, all little-endian:
`sender_index` (u32), `receiver_index` (u32) and `counter` (u64).
`frag_index` is a u8. Every other header field is one byte or an opaque
byte string. The two big-endian encodings, both inside the AEAD, are the
frame varints ([FR-1](08-frames.md#fr-1)) and the message-1 timestamp
([NZ-8](03-noise.md#nz-8)).

A session index (the `sender_index` one sends) MUST be random and nonzero,
and MUST differ from every index the endpoint currently uses, in a
connection or in a handshake in progress.

<a id="pkt-3"></a>
## PKT-3 · HandshakeInit (0x01)

```
type(1)=0x01 ‖ version(1) ‖ sender_index(4, LE) ‖ message1(MSG1_LEN) ‖ mac1(16)
```

Offsets: type 0, version 1, `sender_index` 2, message 1 at 6, mac1 at
6 + `MSG1_LEN`. `sender_index` is the initiator's index for this attempt;
message 1 is [NZ-6](03-noise.md#nz-6)'s; mac1 is keyed on the
responder's static key ([MAC-1](02-mac1.md#mac-1)).

<a id="pkt-4"></a>
## PKT-4 · HandshakeResp (0x02)

```
type(1)=0x02 ‖ version(1) ‖ sender_index(4, LE) ‖ receiver_index(4, LE) ‖ message2(MSG2_LEN) ‖ mac1(16)
```

Offsets: type 0, version 1, `sender_index` 2, `receiver_index` 6,
message 2 at 10, mac1 at 10 + `MSG2_LEN`. `sender_index` is the
responder's own index; `receiver_index` MUST equal the initiator's
`sender_index`; mac1 is keyed on the initiator's static key.

<a id="pkt-5"></a>
## PKT-5 · Data (0x03)

```
type(1)=0x03 ‖ version(1) ‖ receiver_index(4, LE) ‖ counter(8, LE) ‖ ciphertext(n)
```

Offsets: type 0, version 1, `receiver_index` 2, `counter` 6, ciphertext
at 14. Data is common to both families and carries no mac1.

1. `receiver_index` is the index the recipient chose in the handshake;
   `counter` is the sender's packet counter and the AEAD nonce
   ([SE-1](07-session.md#se-1)).
2. The 14 header bytes, verbatim, are the AEAD associated data. The
   ciphertext is the plaintext and a 16-byte tag; there is no length field.
3. An empty plaintext (a 30-byte datagram) is a keepalive
   ([SE-5](07-session.md#se-5)); any other plaintext is a sequence of
   frames ([FR-1](08-frames.md#fr-1)).

<a id="pkt-6"></a>
## PKT-6 · INIT_FRAG (0x06) and RESP_FRAG (0x07)

```
INIT_FRAG: type(1)=0x06 ‖ version(1) ‖ sender_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
RESP_FRAG: type(1)=0x07 ‖ version(1) ‖ sender_index(4, LE) ‖ receiver_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
```

INIT_FRAG offsets: `sender_index` 2, `frag_index` 6, chunk at 7 (header
7 bytes, overhead with mac1 23). RESP_FRAG offsets: `sender_index` 2,
`receiver_index` 6, `frag_index` 10, chunk at 11 (header 11, overhead 27).

1. A KEM message 1 travels as INIT_FRAGs and a message 2 as RESP_FRAGs.
   `chunk` is a contiguous run of the Noise message's bytes; the split rule and
   the fragment counts are [HK-2](05-handshake-kem.md#hk-2).
2. Every fragment of one message MUST carry the same `sender_index`, and
   every RESP_FRAG of one message the same `receiver_index`, equal to
   the initiator's `sender_index`. A receiver never combines fragments
   that carry different indexes ([HK-3](05-handshake-kem.md#hk-3)).
3. `frag_index` runs from 0 to count - 1; the count is a constant of the
   suite, not on the wire. There is no mac2, reserved byte or padding.
4. Each fragment carries its own mac1, keyed on the recipient's static key
   (the responder's for INIT_FRAG, the initiator's for RESP_FRAG).

<a id="pkt-7"></a>
## PKT-7 · Exact lengths

On the DH family, with `PK` the public-key length ([NZ-2](03-noise.md#nz-2)),
`MSG1_LEN` = `PK` + (`PK` + 16) + (12 + 16), `MSG2_LEN` = `PK` + 16,
HandshakeInit = 6 + `MSG1_LEN` + 16, HandshakeResp = 10 + `MSG2_LEN` + 16:

| Curve | `PK` | `MSG1_LEN` | `MSG2_LEN` | HandshakeInit | HandshakeResp |
|---|---|---|---|---|---|
| 25519 | 32 | 108 | 48 | 130 | 74 |
| 448 | 56 | 156 | 72 | 178 | 98 |
| P256 | 65 | 174 | 81 | 196 | 107 |
| P384 | 97 | 238 | 113 | 260 | 139 |
| P521 | 133 | 310 | 149 | 332 | 175 |

On the KEM family ([NZ-7](03-noise.md#nz-7)) each fragment has one exact
length per parameter set, type and `frag_index`:

| Parameter set | `MSG1_LEN` | INIT_FRAG, by index | `MSG2_LEN` | RESP_FRAG, by index |
|---|---|---|---|---|
| ML-KEM-768 | 3500 | 1190, 1190, 1189 | 2208 | 1131, 1131 |
| ML-KEM-1024 | 4748 | 973, 973, 973, 972, 972 | 3168 | 1083, 1083, 1083 |

On a first-contact endpoint the exact lengths are those of
[FX-5](16-first-contact.md#fx-5).

Data: 30 to 1200 bytes, that is a 14-byte header, 0 to `MAX_PLAINTEXT` =
1170 bytes of plaintext and a 16-byte tag.

Lengths depend only on the curve or the parameter set, never on the
cipher, the hash or the pattern (a `psk` token adds no bytes). Exact
lengths fix mac1's extent ([MAC-2](02-mac1.md#mac-2)), so no third party
can append bytes to a handshake packet. The first-contact lengths of
[FX-5](16-first-contact.md#fx-5) are those of another pattern,
pqXXpsk1, and differ from these on the same parameter set; they too
depend only on the parameter set, never on the cipher or the hash.

<a id="pkt-8"></a>
## PKT-8 · Failure handling

1. A datagram that fails [PKT-1](#pkt-1), or a handshake packet whose
   mac1 fails ([MAC-3](02-mac1.md#mac-3)), MUST be dropped silently:
   nothing is sent in reply.
2. A Data packet whose AEAD open fails MUST be dropped silently.
3. A Data packet that opens and whose plaintext then fails frame parsing
   MUST end the connection with CLOSE ([FR-2](08-frames.md#fr-2)).
4. No datagram of either family exceeds `MAX_DATAGRAM` = 1200 bytes, and
   no Data plaintext exceeds `MAX_PLAINTEXT` = 1170 bytes. No
   first-contact datagram exceeds `MAX_DATAGRAM` either
   ([FX-5](16-first-contact.md#fx-5)).
