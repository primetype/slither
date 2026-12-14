# 00 · Overview

This file states what the specification covers, its notation and terms,
and how its files fit together. It depends on no other file.
Normative unless marked informative.

<a id="ov-1"></a>
## OV-1 · Scope and conformance

This specification defines wire version 1 of slither, an encrypted and
mutually authenticated transport between two peers over UDP: packets,
handshakes of two families (Diffie-Hellman and KEM), the session, frames,
streams, flow control, datagrams, loss recovery and close. It also
defines a first-contact profile, a one-time KEM handshake between peers
that share only a secret, which an implementation MAY offer
([FX-1](16-first-contact.md#fx-1)). An
implementation conforms if it produces and accepts exactly these bytes
and meets every MUST. Values have four classes
([CN-1](14-constants.md#cn-1)): WIRE (a byte, layout, code point or
length; exact), REQUIRED (behaviour interoperation depends on; MUST),
RECOMMENDED (a value to match to work well with the reference
implementation; SHOULD) and LOCAL (the reference implementation's own
policy, invisible to a peer; informative).

<a id="ov-2"></a>
## OV-2 · Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are read as in BCP 14
  (RFC 2119, RFC 8174) when, and only when, in capitals.
- `‖` is concatenation; `x(n)` is a field of `n` bytes; `[x]` is an
  optional field whose condition follows its layout.
- LE is little-endian, BE big-endian; a varint is RFC 9000 section 16's.
- Ranges are half-open: `[a, b)`. Hex is `0x01`, byte strings
  `b"slither\x01"`, sizes in bytes (B), durations with units (5 s).
- A paragraph starting "Informative:", or a section whose heading ends
  "(informative)", states no requirement.

<a id="ov-3"></a>
## OV-3 · Terminology

| Term | Meaning |
|---|---|
| initiator, responder | the two handshake roles: the initiator sends message 1. A connection keeps, on both families, the role its side held in the handshake that created it; after a simultaneous open, [HD-4](04-handshake-dh.md#hd-4) and [HK-6](05-handshake-kem.md#hk-6) decide which handshake that is |
| message 1, message 2 | the Noise handshake messages, initiator to responder and back |
| message 3, message 4 | on a first-contact endpoint only, the third and fourth handshake messages ([FX-3](16-first-contact.md#fx-3)) |
| first-contact endpoint, first-contact window, secret, context | the endpoint of [FX-1](16-first-contact.md#fx-1), the one period it is open (on the initiator, its dial), the 32-byte value both peers share and the bytes bound into its prologue ([FX-2](16-first-contact.md#fx-2)) |
| HandshakeInit, HandshakeResp, INIT_FRAG, RESP_FRAG, Data | the packet types ([PKT-1](01-packets.md#pkt-1)) |
| FX1_FRAG to FX4_FRAG | the first-contact packet types ([FX-4](16-first-contact.md#fx-4)); each such datagram is also a fragment |
| fragment | one INIT_FRAG or RESP_FRAG datagram; the part of the message it carries is its chunk; on a first-contact endpoint, one FX1_FRAG to FX4_FRAG datagram |
| attempt | one fresh message 1 and what follows it |
| dial | the initiator's whole sequence of attempts toward one peer static key at one peer address; on a first-contact endpoint, toward one address only ([FX-8](16-first-contact.md#fx-8)) |
| static key | a peer's long-term public key; its bytes are its canonical encoding ([NZ-2](03-noise.md#nz-2)) |
| suite, family | a Noise protocol name ([NZ-1](03-noise.md#nz-1)); DH or KEM, the kind of handshake |
| connection | everything a completed handshake creates; "session keys" are its keys |
| counter | the Data header field, the AEAD nonce and the packet number |
| peer address | the address a connection sends to |
| keepalive | a Data packet with an empty plaintext; "persistent keepalive" is the periodic one |
| dead timeout | the silence after which a connection ends |
| confirmation | on KEM, the first initiator Data packet that opens at the responder; likewise on a first-contact endpoint ([FX-7](16-first-contact.md#fx-7)(8)) |
| unconfirmed session, candidate | on KEM, the responder's state between message 2 and confirmation; on a first-contact endpoint, between message 4 and confirmation ([FX-7](16-first-contact.md#fx-7)) |
| limit, window | the absolute offset a peer may send to, and its size (in [16-first-contact](16-first-contact.md), "window" alone is the first-contact window) |
| credit frames | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS_BIDI and MAX_STREAMS_UNI ([FR-4](08-frames.md#fr-4)) |
| path frames | PATH_CHALLENGE and PATH_RESPONSE ([FR-4](08-frames.md#fr-4)) |
| simultaneous open, tie-break | both peers dialling each other at once, and the rule that settles it |
| parked message 1 | a message 1 held while the application decides |
| timestamp guard | the per-static-key record of [AD-4](06-admission.md#ad-4) |

<a id="ov-4"></a>
## OV-4 · Layers and lifecycle (informative)

```
UDP datagram (at most 1200 B)
 +- packet: type, version ................................ 01-packets, 02-mac1
     +- DH handshake: HandshakeInit, HandshakeResp ....... 03-noise, 04-handshake-dh
     +- KEM handshake: INIT_FRAG, RESP_FRAG .............. 03-noise, 05-handshake-kem
     |    admission of message 1, both families .......... 06-admission
     +- first contact: FX1_FRAG to FX4_FRAG .............. 16-first-contact
     +- Data: header, AEAD(plaintext) under session keys . 07-session
          +- frames ...................................... 08-frames
              +- streams, messages, flow control ......... 09-streams, 10-flow-control
              +- datagrams ............................... 11-datagrams
              +- ACK, loss recovery, congestion .......... 12-recovery
```

The files are linked from [OV-7](#ov-7).

A connection's life: dial ([HD-1](04-handshake-dh.md#hd-1),
[HK-4](05-handshake-kem.md#hk-4), [FX-8](16-first-contact.md#fx-8)) ->
handshake -> established
([SE-1](07-session.md#se-1)) -> closing or draining
([CL-1](13-close.md#cl-1)) -> gone.

<a id="ov-5"></a>
## OV-5 · Version and families

1. Every packet carries the version byte 0x01
   ([PKT-1](01-packets.md#pkt-1)), and every handshake binds the
   prologue `b"slither\x01"` ([NZ-5](03-noise.md#nz-5)); a first-contact
   handshake follows it with a length byte and its context
   ([FX-2](16-first-contact.md#fx-2)).
2. Nothing is negotiated: not the version, the suite or any parameter.
   Both ends MUST be configured alike.
3. Two handshake families share version 1. The handshake packet type
   names the family (0x01 and 0x02 DH, 0x06 and 0x07 KEM); Data (0x03)
   is common to both. A first-contact endpoint, a third kind of endpoint,
   also uses version 1 and Data, with the packet types 0x08 to 0x0b; its
   handshake belongs to neither family, and the connection it creates is
   a KEM-family connection ([FX-1](16-first-contact.md#fx-1)).
4. An endpoint MUST speak exactly one suite, and so one family. A
   first-contact endpoint speaks one pqXXpsk1 suite; its handshake
   belongs to neither family ([FX-1](16-first-contact.md#fx-1)).
5. Within a family no byte names the suite. A packet of a mismatched
   suite fails silently: at the type check across families; within the
   DH family at the length check, at mac1, or at the first AEAD open;
   within the KEM family at the length or `frag_index` check, or at the
   first AEAD open; on a first-contact endpoint at the length or
   `frag_index` check, or at message 1's AEAD open at the responder
   ([FX-7](16-first-contact.md#fx-7)(2)(3)).

<a id="ov-6"></a>
## OV-6 · Suites at a glance

| Family | Patterns | Key types | Ciphers | Hashes |
|---|---|---|---|---|
| DH | IK, IKpsk1 | 25519, 448, P256, P384, P521 | ChaChaPoly, AESGCM | SHA256, SHA384, SHA512, BLAKE2s, BLAKE2b |
| KEM | pqIK, pqIKpsk1 | MLKEM768, MLKEM1024 | ChaChaPoly, AESGCM | the same five |
| first-contact profile (KEM connections) | pqXXpsk1 ([FX-3](16-first-contact.md#fx-3)) | MLKEM768, MLKEM1024 | ChaChaPoly, AESGCM | the same five |

Every combination is a suite ([NZ-1](03-noise.md#nz-1)). The reference
suite, used by the vectors of [TV-2](15-test-vectors.md#tv-2) to TV-5, is
`Noise_IK_P256_ChaChaPoly_BLAKE2b`.

<a id="ov-7"></a>
## OV-7 · Map of this specification

| File | Prefix | Defines |
|---|---|---|
| [00-overview](00-overview.md) | OV | scope, notation, terms |
| [01-packets](01-packets.md) | PKT | packet types, layouts, lengths, the receive gate |
| [02-mac1](02-mac1.md) | MAC | the handshake packets' keyed hash |
| [03-noise](03-noise.md) | NZ | suites, names, primitives, the four patterns |
| [04-handshake-dh](04-handshake-dh.md) | HD | the DH handshake: attempts, completion |
| [05-handshake-kem](05-handshake-kem.md) | HK | fragments, reassembly, confirmation, attempts |
| [06-admission](06-admission.md) | AD | admitting message 1, one connection per static key |
| [07-session](07-session.md) | SE | keys, counters, replay, addresses, liveness |
| [08-frames](08-frames.md) | FR | frame encoding and types |
| [09-streams](09-streams.md) | ST | streams and messages |
| [10-flow-control](10-flow-control.md) | FC | limits and windows |
| [11-datagrams](11-datagrams.md) | DG | unreliable datagrams |
| [12-recovery](12-recovery.md) | RC | ACK, loss detection, congestion control |
| [13-close](13-close.md) | CL | closing, error codes |
| [14-constants](14-constants.md) | CN | every constant, with its class |
| [15-test-vectors](15-test-vectors.md) | TV | byte vectors; the handshake transcripts in `vectors/` |
| [16-first-contact](16-first-contact.md) | FX | the first-contact profile: pqXXpsk1, its packets, both roles |

Each section has an identifier `PREFIX-n` and an anchor of the same name
in lower case (`pkt-5`). Identifiers are never renumbered or reused; a
retired section keeps its heading and anchor with the word "Removed.".
Cite a section by a link whose text is its identifier, for example
[PKT-5](01-packets.md#pkt-5), and an item of a numbered list as PKT-5(2)
(an item of a nested list as FX-7(2)(1)).

<a id="ov-8"></a>
## OV-8 · Out of scope

Version 1 has none of the following, and a peer MUST NOT wait for them:

- a cookie reply or mac2 (packet type 0x05 is reserved, never sent);
- STOP_SENDING (frame type 0x05 is reserved, never sent);
- BLOCKED frames, pacing, ECN;
- path MTU discovery: `MAX_DATAGRAM` is fixed at 1200 bytes;
- header protection or packet-number truncation;
- probing a new path before migrating to it;
- state that survives a process restart (on a first-contact endpoint,
  keeping a secret's single use across a restart is the application's
  duty, [FX-9](16-first-contact.md#fx-9)(8));
- address discovery, relaying or a hole-punching protocol: the
  application or a third party supplies peer addresses.
