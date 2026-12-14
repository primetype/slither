# 15 · Test vectors

This file gives byte vectors for single constructions (TV-2 to TV-9, and
TV-12 for the first-contact profile), two full handshake transcripts
(TV-11) and two first-contact handshake transcripts (TV-13). It depends
on the sections each vector cites. Informative: the normative rules are
in those sections.

<a id="tv-1"></a>
## TV-1 · How to use this file

Hex is lowercase, 16 bytes per line, no separators; `a..b` in a preimage
is the bytes `a`, `a + 1`, ... to `b` inclusive. TV-2 to TV-9 need only
BLAKE2b (RFC 7693) with 64-byte digests (`h`), 32-byte digests (the mac1
key) and keyed 16-byte digests (the mac1 tag), and the ChaCha20 block
function (RFC 8439); no curve or KEM arithmetic. TV-12 needs only
BLAKE2b. TV-11 needs a whole implementation. TV-13 needs ML-KEM
(FIPS 203), BLAKE2s, HMAC-BLAKE2s and ChaCha20-Poly1305, and no packet
code.

<a id="tv-2"></a>
## TV-2 · Prologue, label and initial handshake hash

```
PROLOGUE   = 736c697468657201                     b"slither\x01"
MAC1_LABEL = 736c6974686572206d616331             b"slither mac1"
```

On the reference suite, the initial `h` (not printed) is the 32-byte name
`Noise_IK_P256_ChaChaPoly_BLAKE2b` followed by 32 zero bytes (`HASHLEN` =
64), and `ck` equals it. Then `MixHash(PROLOGUE)`
([NZ-5](03-noise.md#nz-5)), then the pre-message `MixHash` of the
responder's static key, here the P-256 base point of [TV-5](#tv-5):

```
h after MixHash(PROLOGUE):           h after MixHash(responder static key):
1314e09a2c4015f22180513bc8747900     ed432ccacc1540098cfea79e560c80fc
614e2632b886e19c83358be76757df1c     301231aec3ea2c839a4c9932f77894ea
f2699c466138ba5b53b14752de0dfb21     1469a8bccbc4a1e4a2e4740de8c02f61
373edcd756eb187853e32582e175b6af     48202f225b7e2fd6e99a4568f4f7f9f0
```

<a id="tv-3"></a>
## TV-3 · Header encodings

```
HandshakeInit, sender_index 0x0a0b0c0d:                       01010d0c0b0a
HandshakeResp, sender_index 0x0a0b0c0d, receiver 0x11223344:  02010d0c0b0a44332211
Data, receiver_index 0xaabbccdd, counter 0x0102030405060708:  0301ddccbbaa0807060504030201
INIT_FRAG, sender_index 0x0a0b0c0d, frag_index 2:             06010d0c0b0a02
RESP_FRAG, sender 0x0a0b0c0d, receiver 0x11223344, index 1:   07010d0c0b0a4433221101
```

Integers are little-endian ([PKT-2](01-packets.md#pkt-2)). The Data header
is also its packet's AEAD associated data ([PKT-5](01-packets.md#pkt-5)).

<a id="tv-4"></a>
## TV-4 · Message-1 payload

`ts_secs` = 0x68000000, `ts_nanos` = 0x0a0b0c0d ([NZ-8](03-noise.md#nz-8)):

```
00000000680000000a0b0c0d
```

<a id="tv-5"></a>
## TV-5 · mac1

Recipient static key: the P-256 base point G of SEC 2, uncompressed (65 B).

```
static = 046b17d1f2e12c4247f8bce6e563a440
         f277037d812deb33a0f4a13945d898c2
         964fe342e2fe1a7f9b8ee7eb4a7c0f9e
         162bce33576b315ececbb6406837bf51
         f5
key    = c6980476c4ce2ee26d75978d7d291c1c       BLAKE2b-256(MAC1_LABEL ‖ static)
         376a393252b00c7ef783ca633620005e
```

1. HandshakeInit (196 B): preimage = the TV-3 HandshakeInit header ‖
   `00..ad` (174 bytes standing in for message 1; mac1 does not parse
   them), 180 bytes. mac1 = `c36a7ca198e62765a018c7519723c95f`.
2. HandshakeResp (107 B): preimage = the TV-3 HandshakeResp header ‖
   `80..d0` (81 bytes), 91 bytes. mac1 = `0d8f5f508d3db9fe81d40e8a711bf160`.
3. INIT_FRAG on ML-KEM-768, index 2 (1189 B). Recipient static key: 1184
   bytes where byte `i` is `i mod 251` (it stands in for an encapsulation
   key; mac1 does not parse it). Preimage = the TV-3 INIT_FRAG header ‖
   1166 bytes where byte `j` is `j mod 256`, 1173 bytes.

```
key    = 894316b991c4977188216bfc258e58fb
         2a242635c1ced5011caf9eb74ba8b29d
mac1   = 80cf3d7b5a03a77d22c2af4657669b91
```

<a id="tv-6"></a>
## TV-6 · Rekey

`Rekey(k)` on ChaChaPoly is the first 32 bytes of `ENCRYPT(k, 2^64 - 1,
empty, 32 zero bytes)` ([SE-1](07-session.md#se-1)): ChaCha20 with nonce
`00000000ffffffffffffffff` and block counter 1 over zeros. For `k` = 32
zero bytes:

```
Rekey(0^32) = 25ce5d37df19f3783185f2ffd5ab17fa
              3397c212f02d62fb1733e0b875b74c58
```

<a id="tv-7"></a>
## TV-7 · Varints

The four examples of RFC 9000 Appendix A.1 ([FR-1](08-frames.md#fr-1)):

```
c2197c5eff14e88c = 151 288 809 941 952 652    7bbd = 15 293
9d7f3e7d         = 494 878 333                25   = 37
```

A sender emits the shortest encoding; a receiver accepts a longer one
(`4025` decodes to 37).

<a id="tv-8"></a>
## TV-8 · Fragment arithmetic

A message of `L` bytes needs `n` = ceil(`L` / (1200 - overhead))
fragments, overhead 23 for INIT_FRAG and 27 for RESP_FRAG; the first
`L mod n` chunks are one byte longer ([HK-2](05-handshake-kem.md#hk-2)).

| Message | `L` | `n` | Chunk lengths | Chunk offsets | Datagram lengths |
|---|---|---|---|---|---|
| ML-KEM-768 message 1 | 3500 | 3 | 1167, 1167, 1166 | 0, 1167, 2334 | 1190, 1190, 1189 |
| ML-KEM-768 message 2 | 2208 | 2 | 1104, 1104 | 0, 1104 | 1131, 1131 |
| ML-KEM-1024 message 1 | 4748 | 5 | 950 x 3, 949 x 2 | 0, 950, 1900, 2850, 3799 | 973 x 3, 972 x 2 |
| ML-KEM-1024 message 2 | 3168 | 3 | 1056 x 3 | 0, 1056, 2112 | 1083 x 3 |

<a id="tv-9"></a>
## TV-9 · Protocol names

All 140 names follow [NZ-1](03-noise.md#nz-1)'s rule. The 20 pqXXpsk1
names of the first-contact profile, beyond those 140
([NZ-1](03-noise.md#nz-1)(4)), follow the same form
([FX-3](16-first-contact.md#fx-3)(1)). Examples, with their lengths in
bytes:

```
Noise_IK_P256_ChaChaPoly_BLAKE2b               32
Noise_pqIK_MLKEM768_AESGCM_SHA512              33
Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b         38
Noise_pqIKpsk1_MLKEM768_ChaChaPoly_BLAKE2b     42
Noise_pqIKpsk1_MLKEM1024_ChaChaPoly_BLAKE2b    43
Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s     42
```

The longest of the 140 names is 43 bytes, and so is the longest of the
20. Under `SHA256` and `BLAKE2s`
(`HASHLEN` 32) a name longer than 32 bytes is hashed; under the other
three hashes every name is zero-padded.

<a id="tv-10"></a>
## TV-10 · Not provided

No vector covers `Rekey` under `AESGCM`, the `SHA384` truncation of
[NZ-4](03-noise.md#nz-4), the IKpsk1 and pqIKpsk1 patterns, a pqIK
handshake on ML-KEM-1024, or frame encodings beyond what the transcripts
of TV-11 contain. For the first-contact profile, TV-12 covers mac1 and
the prologue and TV-13 the pqXXpsk1 handshake on both parameter sets,
under `ChaChaPoly` and `BLAKE2s` only; no vector lists the FX1_FRAG to
FX4_FRAG datagrams that carry its messages
([FX-4](16-first-contact.md#fx-4), [FX-5](16-first-contact.md#fx-5)).

<a id="tv-11"></a>
## TV-11 · Handshake transcripts

These are OUTPUT OF THE REFERENCE IMPLEMENTATION, not an independent
derivation: [vectors/ik-25519-chachapoly-blake2s.txt](vectors/ik-25519-chachapoly-blake2s.txt)
(`Noise_IK_25519_ChaChaPoly_BLAKE2s`) and
[vectors/pqik-mlkem768-chachapoly-blake2s.txt](vectors/pqik-mlkem768-chachapoly-blake2s.txt)
(`Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2s`), plain text, hex wrapped at 64
characters. Each lists both static key pairs (an ML-KEM private key as its
FIPS 203 seed `d`, `z`); every random value drawn, in order (X25519
ephemeral private keys; ML-KEM `d`, `z` and encapsulation coins `m`, as
FIPS 203's `ML-KEM.KeyGen_internal` and `ML-KEM.Encaps_internal` take
them); both `sender_index` values; the timestamp payload; both `Split`
keys; and every datagram in network order, each fragment included, with
each Data packet's plaintext (frames, [FR-4](08-frames.md#fr-4)).

To use one: feed message 1 (every fragment) to a responder built from B's
private key and check that it reads A's static key and the timestamp;
replay A with the listed random values, timestamp and `sender_index`, and
compare every datagram A sends, byte for byte; open each Data packet with
its direction's `Split` key ([SE-2](07-session.md#se-2)) and compare the
plaintext.

<a id="tv-12"></a>
## TV-12 · First-contact mac1 and prologue

Independent derivation, BLAKE2b only ([FX-6](16-first-contact.md#fx-6),
[FX-2](16-first-contact.md#fx-2)). The secret is the 32 bytes `00..1f`.

```
FX_MAC1_LABEL = 736c69746865722066697273742d636f    b"slither first-contact mac1"
                6e74616374206d616331
secret        = 000102030405060708090a0b0c0d0e0f
                101112131415161718191a1b1c1d1e1f
key           = 6cdda993f1720c1eebbba44677530487    BLAKE2b-256(FX_MAC1_LABEL ‖ secret)
                40ebcc070fcbff618c85ff3a3acc872f
```

1. FX1_FRAG on ML-KEM-768, `sender_index` 0x0a0b0c0d, `frag_index` 1
   (623 B): preimage = the header `08010d0c0b0a01` ‖ 600 bytes where byte
   `j` is `j mod 256`, 607 bytes. mac1 =
   `cd5e4b2f70d11d250ed6d43bf54552d7`.
2. FX4_FRAG on ML-KEM-768, `sender_index` 0x11223344, `receiver_index`
   0x0a0b0c0d, `frag_index` 0 (1147 B, the whole message 4): preimage =
   the header `0b01443322110d0c0b0a00` ‖ 1120 bytes where byte `j` is
   `j mod 256`, 1131 bytes. mac1 = `8f4b925deb647f302fc6d862b8cc60dc`.
3. Prologue for the context `b"abc"`: `736c69746865720103616263` (12
   bytes).

<a id="tv-13"></a>
## TV-13 · First-contact handshake transcripts

Independent derivation from primitives, equal byte for byte to the
reference implementation's output ([FX-2](16-first-contact.md#fx-2),
[FX-3](16-first-contact.md#fx-3)):
[vectors/fx-mlkem768-chachapoly-blake2s.txt](vectors/fx-mlkem768-chachapoly-blake2s.txt)
(`Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s`) and
[vectors/fx-mlkem1024-chachapoly-blake2s.txt](vectors/fx-mlkem1024-chachapoly-blake2s.txt)
(`Noise_pqXXpsk1_MLKEM1024_ChaChaPoly_BLAKE2s`), plain text in TV-11's
format, hex wrapped at 64 characters. A is the initiator, B the
responder.

1. Fixed inputs: the secret is TV-12's, the 32 bytes `00..1f`, and the
   context is `b"abc"`, so the prologue is TV-12(3)'s
   `736c69746865720103616263`. Both names are longer than 32 bytes, so
   `InitializeSymmetric` hashes them ([TV-9](#tv-9)).
2. Each file lists the context, the secret and the prologue; both static
   key pairs (an ML-KEM private key as its FIPS 203 seed `d`, `z`, and
   its encapsulation key); the five random values in the order they are
   drawn: A's ephemeral `d` and `z` (message 1), then the encapsulation
   coins `m` of B (message 2, `ekem`), A (message 3, `skem`) and B
   (message 4, `skem`), as `ML-KEM.KeyGen_internal` and
   `ML-KEM.Encaps_internal` take them. Then, message by message: A's
   ephemeral encapsulation key (message 1), the shared secret `K_1`,
   `K_2` or `K_3` of [FX-3](16-first-contact.md#fx-3)(3), the handshake
   hash `h` after each of messages 1 to 3, and the message itself. Last,
   both `Split` keys and the session identifier, `h` after message 4
   ([FX-3](16-first-contact.md#fx-3)(5)).
3. The messages are Noise messages only, with no packet header,
   fragmenting or mac1 ([FX-4](16-first-contact.md#fx-4) to
   [FX-6](16-first-contact.md#fx-6); TV-12 covers mac1).

To use one: start from `InitializeSymmetric` of the name and
`MixHash(prologue)`, apply the writer's steps of
[FX-3](16-first-contact.md#fx-3)(3) with the listed keys and random
values, and compare every shared secret, every `h` and every message,
byte for byte. To check an implementation, replay A and B with the listed
random values and compare every message each writes; each side reads the
other's static key, both reach the listed session identifier, and a
record sealed with the first `Split` key opens at B, one sealed with the
second at A ([NZ-10](03-noise.md#nz-10)).
