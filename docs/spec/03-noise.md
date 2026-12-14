# 03 · Noise

This file defines the suites, their protocol names and primitives, and the
four handshake patterns. It builds on the Noise Protocol Framework,
revision 34 ("Noise" below), whose `SymmetricState`, `CipherState`, HKDF
and `Split` it uses unchanged. A fifth pattern, pqXXpsk1, used only on a
first-contact endpoint, is defined in [FX-3](16-first-contact.md#fx-3).
Normative unless marked informative.

<a id="nz-1"></a>
## NZ-1 · Suites and protocol names

A suite is a pattern, a key type, a cipher and a hash. Its protocol name
is `"Noise_" pattern "_" key "_" cipher "_" hash`:

| Component | DH family | KEM family |
|---|---|---|
| pattern | `IK`, `IKpsk1` | `pqIK`, `pqIKpsk1` |
| key | `25519`, `448`, `P256`, `P384`, `P521` | `MLKEM768`, `MLKEM1024` |
| cipher | `ChaChaPoly`, `AESGCM` | the same two |
| hash | `SHA256`, `SHA384`, `SHA512`, `BLAKE2s`, `BLAKE2b` | the same five |

1. Every combination is a suite (100 DH, 40 KEM). The reference suite is
   `Noise_IK_P256_ChaChaPoly_BLAKE2b`. The name's ASCII bytes are the
   input of `InitializeSymmetric` (padded if at most `HASHLEN`, hashed
   otherwise).
2. `P256`, `P384`, `P521`, `MLKEM768`, `MLKEM1024`, `SHA384`, `pqIK` and
   `pqIKpsk1` are not Noise names; NZ-2, NZ-3, NZ-4 and NZ-7 define them.
3. Both peers MUST be configured with the same suite. No byte names it
   ([OV-5](00-overview.md#ov-5)): another name gives another handshake
   hash, and the first AEAD open fails.
4. A first-contact endpoint uses the pattern `pqXXpsk1` with the KEM key
   types, ciphers and hashes: 20 suites beyond the 140 above.
   `pqXXpsk1` is not a Noise name either;
   [FX-3](16-first-contact.md#fx-3) defines it.

<a id="nz-2"></a>
## NZ-2 · DH functions and the canonical static encoding

| Key | Public key | `DHLEN` | Definition |
|---|---|---|---|
| `25519` / `448` | 32 / 56 B | 32 / 56 | X25519 / X448 (RFC 7748), Noise 12.1 / 12.2, no key validation |
| `P256` / `P384` / `P521` | 65 / 97 / 133 B | 32 / 48 / 66 | secp256r1 / secp384r1 / secp521r1 (SEC 2), below |

1. A private key is a scalar `d` in [1, n - 1], n the group order.
2. A public key is the SEC 1 uncompressed point `0x04 ‖ X ‖ Y`, each
   coordinate big-endian and padded to 32, 48 or 66 bytes.
3. `DH(d, P)` is the x-coordinate of the point `d * P`, big-endian,
   padded to `DHLEN` bytes, with no hash or KDF applied.
4. A receiver MUST fail the handshake on a public key not in that exact
   form (compressed points are refused), with a coordinate not below the
   field prime, or not on the curve; and on a DH result at infinity.

A static key's canonical encoding is its public-key bytes, or on the KEM
family its encapsulation key: the input of mac1 ([MAC-1](02-mac1.md#mac-1))
and of the tie-break ([AD-6](06-admission.md#ad-6)). A first-contact
endpoint keys mac1 on the secret instead
([FX-6](16-first-contact.md#fx-6)).

<a id="nz-3"></a>
## NZ-3 · KEM

`MLKEM768` and `MLKEM1024` are ML-KEM-768 and ML-KEM-1024 of FIPS 203
(`ML-KEM.KeyGen`, `.Encaps`, `.Decaps`): encapsulation key 1184 / 1568 B,
ciphertext 1088 / 1568 B, shared secret 32 B. One parameter set serves
every key of a suite, ephemeral and static.

1. Every encapsulation key read from a message (`e`, and `s` after
   decryption) MUST pass FIPS 203 section 7.2's checks (length; every
   coefficient below q = 3329), or the handshake fails.
2. A ciphertext is checked by length only: a wrong one decapsulates to an
   unrelated secret (implicit rejection) and fails the next AEAD tag.
3. An ephemeral key is decapsulated at most once, then discarded.

<a id="nz-4"></a>
## NZ-4 · Ciphers and hashes

1. `ChaChaPoly` is ChaCha20-Poly1305 (RFC 8439), Noise 12.3, nonce 4 zero
   bytes ‖ LE64(n). `AESGCM` is AES-256-GCM (NIST SP 800-38D), Noise
   12.4, nonce 4 zero bytes ‖ BE64(n). Both: 32-byte key, 16-byte tag,
   `Rekey` as Noise section 4.2 ([SE-1](07-session.md#se-1) uses it).
2. `SHA256`, `SHA512` (FIPS 180-4), `BLAKE2s`, `BLAKE2b` (RFC 7693) are
   Noise 12.5 to 12.8. `HMAC-HASH` is RFC 2104 with the hash's block
   length, never BLAKE2's built-in keyed mode.
3. `SHA384` is SHA-384 (FIPS 180-4), `HASHLEN` 48, `BLOCKLEN` 128,
   HMAC-SHA-384; `h`, `ck` and HKDF outputs are 48 bytes. Where Noise
   truncates `temp_k` to 32 bytes for `HASHLEN` 64 (`MixKey`,
   `MixKeyAndHash`, `Split`), the first 32 of 48 bytes are kept. Only
   implementations applying this rule interoperate on `SHA384` suites.

<a id="nz-5"></a>
## NZ-5 · Prologue

`PROLOGUE` = `b"slither\x01"` (8 bytes). Every handshake of both families
calls `MixHash(PROLOGUE)` right after `InitializeSymmetric`. It is never
sent; its last byte is the version, so other versions fail the handshake.
A first-contact handshake mixes `PROLOGUE` followed by a length byte and
the application's context instead ([FX-2](16-first-contact.md#fx-2)).

<a id="nz-6"></a>
## NZ-6 · IK and IKpsk1 (DH family)

IK is `<- s ... -> e, es, s, ss / <- e, ee, se`; IKpsk1 is
`<- s ... -> e, es, s, ss, psk / <- e, ee, se`. Tokens are processed as
Noise sections 5.3 and 7.5 define, and section 9 for `psk` (in IKpsk1
each `e` is also `MixKey`ed). The pre-message is `MixHash` of the
responder's static key. Message 1 is `e` ‖ enc(`s`) ‖
enc(payload), `PK` + (`PK` + 16) + (12 + 16) bytes, its payload the
timestamp ([NZ-8](#nz-8)). Message 2 is `e` ‖ enc(empty), `PK` + 16
bytes. Lengths per curve: [PKT-7](01-packets.md#pkt-7).

<a id="nz-7"></a>
## NZ-7 · pqIK and pqIKpsk1 (KEM family)

pqIK is `<- s ... -> skem, e, s / <- ekem, skem`; pqIKpsk1 is
`<- s ... -> skem, e, s, psk / <- ekem, skem`. The pre-message is
`MixHash` of the responder's encapsulation key; then, token by token:

| Token | Writer | Reader |
|---|---|---|
| `e` | new key pair; `ek` in clear; `MixHash(ek)`; in pqIKpsk1 and pqXXpsk1 ([FX-3](16-first-contact.md#fx-3)) also `MixKey(ek)` | check `ek` ([NZ-3](#nz-3)); same mixing |
| `s` | `EncryptAndHash(own static ek)` | `DecryptAndHash`, check the key |
| `ekem` | `(ct, K) = Encaps(peer ephemeral ek)`; `ct` in clear; `MixHash(ct)`; `MixKey(K)` | `MixHash(ct)`; `K = Decaps(own ephemeral, ct)`; `MixKey(K)` |
| `skem` | `(ct, K) = Encaps(peer static ek)`; `EncryptAndHash(ct)`; then `MixKeyAndHash(K)` | `DecryptAndHash`; `K = Decaps(own static key, ct)`; `MixKeyAndHash(K)` |
| `psk` | `MixKeyAndHash(psk)` | the same |
| payload | `EncryptAndHash(payload)`, last in each message | `DecryptAndHash` |

Message 1's `skem` comes before any cipher key, so its `ct` is sent in
clear and `MixHash`ed (Noise 5.2). Message 1 is `ct` ‖ `ek_e` ‖
enc(`ek_s`) ‖ enc(timestamp, [NZ-8](#nz-8)): `CT` + `PK` + (`PK` + 16) +
28 = 3500 / 4748 bytes on ML-KEM-768 / 1024. Message 2 is `ct` ‖
enc(`ct`) ‖ enc(empty): `CT` + (`CT` + 16) + 16 = 2208 / 3168 bytes.
After it the initiator holds proof of the responder's static key; the
responder holds proof of the initiator's only once the initiator's first
Data packet opens ([HK-5](05-handshake-kem.md#hk-5)).

This file defines both patterns. They follow "Post Quantum Noise" (ACM
CCS 2022, IACR ePrint 2022/539) with Noise's per-token framing, hashed
prologue and pre-message, and `MixKeyAndHash` for `skem`; pqIKpsk1 is not
in that paper. Informative: the reference implementation's Noise library,
hiss, publishes the same token rules at
<https://github.com/primetype/hiss/blob/main/docs/pqnoise.md>.

<a id="nz-8"></a>
## NZ-8 · Message-1 payload

`payload(12) = ts_secs(8, BE) ‖ ts_nanos(4, BE)`, the wall-clock time
since the Unix epoch, in both families. Message 2 has no payload. A
first-contact handshake carries no timestamp: its four payloads are empty
([FX-3](16-first-contact.md#fx-3)).

1. An initiator MUST make every timestamp it emits strictly greater than
   every one it emitted before, across all peers and attempts; when the
   clock has not advanced it adds one nanosecond. A responder refuses a
   timestamp not greater than the one it holds for that static key
   ([AD-4](06-admission.md#ad-4)).
2. A receiver applies no range check: any 12 bytes are a timestamp, and
   timestamps compare as 12-byte big-endian strings.

<a id="nz-9"></a>
## NZ-9 · Pre-shared key

1. A psk is 32 bytes, agreed out of band, held per peer by both sides.
   The `psk` token follows the initiator's `s`, so a responder reads the
   claimed static key first and can choose the psk by it.
2. With different psks the responder fails to open message 1's payload
   and MUST send nothing; the dial ends by timeout. A responder that
   holds no psk for the claimed static key MUST also send nothing.
3. On a first-contact endpoint the psk is the window's secret, not a key
   held per peer, and the `psk` token follows `e`, before any static key;
   items 1 and 2 do not apply there ([FX-2](16-first-contact.md#fx-2),
   [FX-3](16-first-contact.md#fx-3)).

<a id="nz-10"></a>
## NZ-10 · Transport keys

After the last message both sides call `Split()`: the first key seals
initiator to responder, the second the reverse; then [SE-1](07-session.md#se-1).
