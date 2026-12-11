# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Post-quantum suites: pqIK and pqIKpsk1 over ML-KEM (rulings 288–305).**
  *Working draft of this entry; every KEM-family name below is provisional
  until its API review.* `kem_channel!` (pqIK) and `kem_channel_psk!`
  (pqIKpsk1) declare a suite over `hiss::noise::MlKem768` or `MlKem1024`
  with either cipher hiss offers (`AesGcm`, `ChaChaPoly`) and any of its five
  hashes, forty combinations in all, named by the Noise rule
  (`Noise_pqIK_MLKEM1024_AESGCM_SHA512`, …). slither declares none of them
  for you: the parameter set, the cipher and the hash are the consumer's
  choice (ruling 306). Declare one per module, as with `channel!`:

  ```rust
  use slither::prelude::*;
  slither::kem_channel! { pub PqSuite<hiss::noise::MlKem1024, AesGcm, Sha512>; }
  ```

  What becomes public: `identity::{SoftwareKemIdentity, SoftwareKem,
  SoftwareKemProvider}`; `shell::{CheckedClaim, Answering,
  UnconfirmedError}` with `Claimed::check_claim` and `check_claim_with`; the
  constants `PKT_INIT_FRAG` (`0x06`), `PKT_RESP_FRAG` (`0x07`),
  `INIT_FRAG_HEADER_LEN` (7) and `RESP_FRAG_HEADER_LEN` (11); and
  `examples/echo_kem.rs`, the classical echo on a KEM suite. The plumbing
  the macros' expansion names (a trait, four helper macros, the fragment
  arithmetic) is `#[doc(hidden)]` and not public API.

  A consumer's `Cargo.toml` is the classical one: `slither`, `hiss` on the
  0.5.4 line (the macros expand to `::hiss::…`), `tokio` with `rt`, `net`,
  `time`, `sync` and `macros`, and, for `SoftwareKemIdentity`,
  `rand_chacha = "0.10"` and `getrandom = "0.4"` to seed it.

  What differs from a classical suite:
  - The accept ladder has no `Proven` rung: `read_identity()`, then
    `check_claim()` (or `check_claim_with(psk)`), whose `CheckedClaim` you
    may only refuse (drop it) or `answer()`. `answer()` sends message 2 and
    returns an `Answering` handle that resolves to the `Connection` when the
    dialler's first record opens under the new keys and is fresh, or to
    `UnconfirmedError::NeverConfirmed`. Spawn each handle and keep accepting.
  - `connect()` and `connect_with()` are unchanged and resolve one round
    trip later than on a classical suite, when the answerer acknowledges
    the dialler's confirming PING. The dial retries the whole message 1 at
    1, 3, 7, 15, 31 and 63 s and gives up at 127 s, each plus §5.5's jitter
    (ruling 297).
  - The handshake travels as `INIT_FRAG` and `RESP_FRAG` datagrams (3 and 2
    on ML-KEM-768, 5 and 3 on ML-KEM-1024, each ≤ 1 200 B); message 1 and
    message 2 are 3500 / 2208 B and 4748 / 3168 B.
  - `SoftwareKemIdentity`'s generator also supplies every handshake's
    coins, so a predictable one costs authentication, not only
    confidentiality (ruling 303): seed it from the operating system at
    every start.

  Provisional values, each still to be fixed by measurement or by the
  maintainer: an answered session that is never confirmed is dropped 4 s
  after its message 2, and an endpoint holds at most 216 of them (the
  message 1 bucket's 50/s over 4 s, plus its burst of 16). Not provisional:
  a parked message 1 may spend three decapsulations on our static, the
  maintainer's choice (ruling 293).

  **The crate root gains six macro names**, as `#[macro_export]` places
  them: `kem_channel!`, `kem_channel_psk!` and the four hidden helpers
  their expansion calls, `__kem_channel_impl!`, `__kem_handshake_impl!`,
  `__kem_write_msg1!` and `__kem_complete!`. Invoked by path
  (`slither::kem_channel!`) they meet nothing of yours. Brought in by name
  or by a glob of the crate root (`use slither::*;`,
  `#[macro_use] extern crate slither;`), a macro of yours with one of those
  names can be shadowed by them or shadow them, the edge `channel!`,
  `channel_psk!` and their helpers already carry. The prelude gains
  `MlKem768` and `MlKem1024`, hiss's two parameter-set types, so
  `use slither::prelude::*;` names a KEM suite's parameter set as it names
  a curve; no suite joins it (ruling 306).

  **A crossed dial's kept session comes through `accept()`.** When our
  dial and the peer's initiation cross and the session kept is the peer's,
  confirming with no dial of ours left to receive it, it is offered through
  `Endpoint::accept()` as an ordinary `Intro` whose ladder resolves at once,
  with no KEM operation and nothing sent; the PSK given to
  `check_claim_with` is not checked for it. Dropping that `Intro` or any
  later object of its chain closes the connection (the peer sees
  `ConnectionLost::PeerClosed`); untaken, it is closed 15 s (`INTRO_TTL`,
  a provisional lifetime) after its confirmation. While it is on offer, as
  once it is taken, `connect()` to that peer answers
  `ConnectError::AlreadyConnected` (ruling 294).

- **A responder logs a PSK mismatch** (ruling 314). When a message 1 fails
  its tail tag under the PSK this endpoint supplied for the static it
  claims, on IKpsk1 and on pqIKpsk1, the responder emits one WARN event,
  `psk_tag_failure`, on `slither::policy`, with the route (`staged` or
  `internal`), the source address and a prefix of the claimed static. This
  is new on the classical IKpsk1 suites too; the verdict returned at every
  site is unchanged. The level, target, name and fields are provisional.

- **`SoftwareIdentity` holds a static key on P-384, P-521, X25519 or X448 as
  well as P-256.** The curve is the suite's: declare the suite with
  `channel!` (or `channel_psk!`) over
  `hiss::noise::{P384, P521, X25519, X448}` and `generate` and `from_scalar`
  work as they do on P-256. `from_scalar` takes the curve's canonical
  private-key encoding — `[u8; 32]`, `[u8; 48]` or `[u8; 66]` (big-endian
  scalars) on the NIST curves, the raw RFC 7748 bytes on X25519 (`[u8; 32]`)
  and X448 (`[u8; 56]`), where every byte string of that length is accepted,
  the all-zero one included, and clamped by hiss at use. The new sealed trait
  `identity::SoftwareCurve` names that encoding (`Secret`, buildable from
  stored bytes with `Secret::try_from(&bytes[..])`) and the import error
  (`KeyError`, `core::convert::Infallible` on X25519 and X448). Handshake
  packet lengths follow SPEC §2.3: 130 / 74 bytes on X25519, 178 / 98 on
  X448, 260 / 139 on P-384, 332 / 175 on P-521, against the reference
  suite's 196 / 107, so two endpoints on different curves drop each other's
  packets at the length check. A handshake costs about 1.7× the P-256 one on
  X448, 2.8× on P-521 and 3.3× on P-384 (M4 Max, release); X25519's cost was
  not measured for this entry. **These four curves are software-only**:
  hiss's Secure Enclave provider is P-256. Any other curve, or a hardware
  key, still implements `Identity` directly. No wire byte of a P-256 suite
  moves, and P-256 key generation is byte-identical for a given RNG.

  P-384 and P-521 arrive with hiss 0.5.0, the requirement raised under
  Changed below.

- **`P384`, `P521`, `X25519` and `X448` join the prelude** (ruling 287),
  beside `P256`: `use slither::prelude::*;` now covers a `channel!` or
  `channel_psk!` declaration on any of the five curves (with any hash since
  ruling 306, below), and slither still declares no suite type for the new
  curves: the consumer declares its own. A downstream item named
  `P384`, `P521`, `X25519` or `X448` in a module that glob-imports the
  prelude shadows the re-export; where it too comes in by glob, naming it
  is now an ambiguity error.

- **SHA-384 is usable as a suite's hash (hiss 0.5.4).** `channel!` and
  `channel_psk!` accept `hiss::noise::Sha384` with no change to slither — a
  P-384 / AES-256-GCM / SHA-384 suite is
  `channel! { pub S<P384, AesGcm, Sha384>; }`, its protocol name
  `Noise_IK_P384_AESGCM_SHA384`. The usable hashes are now hiss's five:
  `Blake2b`, `Blake2s`, `Sha256`, `Sha384` and `Sha512`, all five in the
  prelude (ruling 306, below). It is **not** one of the Noise
  specification's hashes: its HASHLEN is 48, outside the specification's 32
  or 64, and hiss takes each cipher key as the first 32 bytes of its 48-byte
  HKDF output (`h` and the chaining key stay 48 bytes), so a SHA-384 suite
  interoperates only with an implementation that makes hiss's choices. The
  hash moves no wire size (SPEC §2.3 follows the curve) and mac1 stays
  keyed-BLAKE2b (§4.4). **No wire byte of the reference suite, or of any
  existing suite, changes**: the golden-wire vectors are byte-identical.
  slither's suite-matrix tests take SHA-384 as their fifth hash: every
  curve, cipher, hash and pattern combination, 5 × 2 × 5 × 2 = 100, runs
  at Noise level and as a paused-clock shell story. The hiss requirement
  moves to 0.5.4 (Changed below).

- **The prelude carries all five of hiss's hashes** (ruling 306):
  `Blake2s`, `Sha256`, `Sha384` and `Sha512` join `Blake2b`, so
  `use slither::prelude::*;` covers every type a `channel!` or
  `channel_psk!` invocation can name — the five curves, the two ciphers
  and the five hashes — and that is the rule that bounds the list (`Psk`,
  there since ruling 280, is no invocation parameter: it is the key a
  `channel_psk!` consumer passes to `connect_with`).
  No suite or handshake type is pre-declared: which curve, cipher, hash
  and pattern to combine is the consumer's choice, and
  `slither::packet::ReferenceSuite` stays at its module, out of the
  prelude. `Sha384` keeps its caveat (above): not a Noise specification
  hash, interoperable only with an implementation that makes hiss's
  choices. A consumer still depends on `hiss` directly. Compatibility:
  these are common type names. A downstream `use other::Sha256;` shadows
  the prelude's glob and compiles unchanged; a different `Sha256` brought
  in by a second glob is an ambiguity error where the type is named — a
  compile error, never a silent change of type. Importing the same hiss
  item by two paths (`use slither::prelude::*;` beside
  `use hiss::noise::Sha512;`) is not a conflict: existing code keeps
  compiling.

- **`testutil::CountingProvider` and `CountingIdentity` work on every curve
  `SoftwareIdentity` does** (feature `test-util`), so the DH-cost assertions
  run on any suite.

- **Every endpoint holds one token bucket on inbound handshake initiations (ruling
  302).** `Config::with_intro_rate` (tokens per second) and `Config::with_intro_burst`
  (capacity) set it, beside the introduction-queue settings, and `Config::intro_rate`
  and `Config::intro_burst` read it back. The defaults, `Config::DEFAULT_INTRO_RATE` (50)
  and `Config::DEFAULT_INTRO_BURST` (16), are **provisional**: they are to be replaced by
  values measured on the slowest supported enclave device. `Endpoint::intro_rate_drops`
  returns how many message 1s the bucket has dropped since the endpoint was built: one
  endpoint-wide count, keyed on nothing, readable at any time; there is no trace event
  per drop.

### Changed

- **Breaking: `Intro::read_identity` returns `shell::ReadIdentityError`,
  which hands the `Intro` back after `IntroError::Local`.** When our own
  provider fails at the read, the parked entry survives, and the error now
  carries the handle that reaches it (`into_retry()`): calling
  `read_identity` on it again retries, on the entry's newest bytes, and
  dropping it is the silent reject, as for any `Intro`. The handle is there
  exactly when the entry is still parked; every other error carries none.
  Where the read decapsulates, decapsulation faults are bounded (three
  attempts on the same bytes), and the handle that comes back after the
  last allowed decapsulation fault reads again only if a distinct newer
  message 1 has replaced the entry's bytes; a fault of our own provider
  before the decapsulation (`Identity::open`, or the responder that would
  not build) is not counted and is retried without a bound. Previously the shell discarded
  the entry on any error, so a transient fault such as a locked enclave
  lost the initiation. `error()` and `into_error()` give the `IntroError`
  as before. Every use of the result's error as an `IntroError` stops
  compiling (a match on its variants, `?` or `From` into `IntroError` or
  into an error built from one, `==`, `clone()`, a tuple-variant
  `map_err`), and one migration fixes each:
  `.map_err(ReadIdentityError::into_error)`. `?` into `Box<dyn Error>` is
  unchanged for a concrete or `'static` identity type; code generic over
  the identity needs `I: 'static`. The new type holds an `Intro`, so like
  it, it is neither `Clone` nor `Send`: `?` into `anyhow::Error` or
  `Box<dyn Error + Send + Sync>` no longer compiles.
- **Breaking: `Seal`, `Open`, `next_counter`, `session_id`, `seal` and
  `open` moved from `packet::Handshake` to the new `packet::SessionKeys`**,
  which `Handshake` requires. Code bounded `S: Handshake` using `S::Seal`
  or `S::next_counter` is unchanged. Paths through `Handshake`
  (`<S as Handshake>::Seal`, E0576) and calls on a concrete suite with only
  `Handshake` imported (E0599) must name `SessionKeys`: write
  `<S as SessionKeys>::Seal`, or `use slither::packet::SessionKeys;`.
  `Connection`, the streams and the compat adapters are bounded on
  `SessionKeys`. `SessionKeys::RemoteStatic` is the peer's static key
  type; on every DH suite it is the curve's public key, so
  `Connection::remote_static` returns the same type as before.

- **Breaking: `SoftwareIdentity<S, R>` bounds `S` on the type**, as
  `S: Channel<Curve: SoftwareCurve>`; before, `S` was unbounded and only the
  `Identity` impl asked for a P-256 suite. Code that names a concrete suite
  compiles unchanged. Generic code that names `SoftwareIdentity<S>` or
  `testutil::CountingIdentity<S>` — a field, an `impl`, a function
  signature — must carry the same bound.

- **Breaking: the seven handshake steps moved from `packet::Handshake` to
  the new `packet::HandshakeSteps<P>`**, which takes the key provider as a
  type parameter and requires `Handshake`. `initiator`, `write_msg1`,
  `read_msg2`, `responder`, `read_msg1_intro`, `complete` and `write_msg2`
  are its methods; `Handshake` keeps the state types (`Initiator<P>`,
  `InitiatorSent<P>`, `Responder<P>`, `Msg1Intro<P>`, `ResponderRead<P>`,
  now bounded on `hiss::provider::CryptoKeyProvider`), `Psk`, `Transport`
  and `into_datagram`, so `S: Handshake` bounds and paths to the state
  types compile unchanged. Code that calls a step adds a bound naming its
  provider, `S: HandshakeSteps<P>`, one per provider type. A path through
  `Handshake` (`<S as Handshake>::responder`, E0576) or a call with only
  `Handshake` imported (E0599, on a generic or a concrete suite) must name
  the new trait: `<S as HandshakeSteps<P>>::responder`, or
  `use slither::packet::HandshakeSteps;`. The DH suites `channel!` and
  `channel_psk!` declare implement it for every `DhProvider` of their
  curve. A hand-written `Handshake` impl moves its seven steps into an
  `impl<P: DhProvider<…>> HandshakeSteps<P>` and must provide the
  per-family items `Handshake` now carries (E0046); those items are
  `#[doc(hidden)]` and not public API, and whether they stay so now that
  the KEM suites are published is not decided.

- **Breaking: `Identity::Suite` is bounded `HandshakeSteps<Self::Provider>`
  and `Identity::Provider` is bounded `CryptoKeyProvider<CurveOf<Self>>`**
  (they were `Handshake` and `DhProvider<CurveOf<Self>>`). An `Identity`
  impl generic over its suite adds `S: HandshakeSteps<…>` for its provider
  (E0277). Generic code that uses `I::Provider` as a DH provider states it:
  `I::Provider: DhProvider<CurveOf<I>>` with `CurveOf<I>: DhCurve`.
  `SoftwareIdentity<S>` implements `Identity` where
  `S: Handshake<Curve: SoftwareCurve> + HandshakeSteps<SoftwareProvider>`,
  and `testutil::CountingIdentity<S>` (feature `test-util`) also asks
  `S: HandshakeSteps<CountingProvider<SoftwareProvider>>`; every suite
  `channel!` declares satisfies both. Generic code over the suite that
  takes the handshake's claimed static as the peer's public key states
  `Handshake<ClaimedStatic = PublicKeyOf<I>>` (E0308); that associated
  type, and the other per-family items the trait now carries, are
  `#[doc(hidden)]` and not public API, and whether they stay so now that
  the KEM suites are published is not decided.

- **Breaking: `Channel::Curve` is bounded `hiss::curve::Curve` (it was
  `DhCurve`) and must belong to the suite's family**, which `channel!` and
  `channel_psk!` declare. Generic code that needs a DH curve states
  `S: Channel<Curve: DhCurve>` (E0277). A hand-written `Channel` impl adds
  `type Family = hiss::curve::Dh;` (E0046).

- **Breaking: `shell::Proven<I>`, `Claimed::authenticate` and
  `Claimed::authenticate_with` require `CurveOf<I>: hiss::curve::DhCurve`.**
  Generic code that names `Proven<I>` or calls `authenticate` carries that
  bound (E0277); code on a concrete suite is unchanged. No wire byte moves.

- **Breaking: `SoftwareIdentityError` is generic over the curve's key
  error**, `SoftwareIdentityError<E = hiss::curve::p256::Error>`. The bare
  name still means the P-256 error, so P-256 code compiles unchanged; on
  another curve name it as `<SoftwareIdentity<MySuite> as Identity>::Error`.
  Its `Display` text no longer says "secp256r1".

- **Breaking (`test-util`): a method call on a `CountingProvider` whose curve
  cannot be inferred needs the curve named**, e.g.
  `DhProvider::<P256>::dh(&provider, &key, &peer)`, because it now
  implements the provider traits for every curve its inner provider does.

- **`SoftwareIdentity` no longer keeps the private scalar as a plain array.**
  It holds hiss's private-key type, which wipes itself on drop; the buffers
  `from_scalar` and `generate` use on the way, and the sub-seed `open`
  draws, are wiped too. Transient stack copies made while importing a key
  are not; `open` imports nothing (see the shared-key entry).

- **Breaking: `SoftwareIdentity`'s handshake provider and key are slither types.**
  `<SoftwareIdentity<S, R> as Identity>::Provider` is now
  `identity::SoftwareProvider`, where it was hiss's
  `EphemeralOnly<ChaCha20Rng>`, and the key `open()` returns
  (`PrivateKeyOf<SoftwareIdentity<S, R>>`) is now `identity::SoftwareKey<C>`,
  where it was hiss's private-key type for the curve. The generator inside is
  unchanged and seeded exactly as before, so no ephemeral and no wire byte
  moves; what it wraps is no longer API, so a hardened generator can replace
  it later without a signature change. Code that names these through
  `Identity` (`<I as Identity>::Provider`, `PrivateKeyOf<I>`) compiles
  unchanged. Code that wrote the hiss types out, cloned the provider, called
  the hiss key's own methods on a key from `open()`, or used that provider
  with hiss's async or signing traits does not: the provider is not `Clone`,
  because two copies would draw the same ephemerals, and implements only
  `CryptoKeyProvider` and `DhProvider`. `testutil::CountingIdentity` follows
  (feature `test-util`). The `#[doc(hidden)]` items of `SoftwareCurve` changed
  with it.

- **`SoftwareIdentity` holds its static key once and shares it.** `open()`
  used to re-import the static key from its own bytes for every handshake;
  it now hands each handshake a handle to the one key the identity holds.
  The key is wiped once, when the identity and every handshake holding it
  are gone, so a dropped identity's key stays in memory until its unfinished
  handshakes complete or are dropped. A parked introduction is smaller for
  it (728 bytes against 776 on P-256). Each handshake's ephemeral key now
  sits in a small heap allocation of its own, on both sides.

- **`SoftwareIdentity` documents what a copied process does to it.** A
  process restored from a memory snapshot, forked or cloned repeats every
  handshake secret, so a recorded session can be replayed to it, and slither
  cannot detect it; the identity's generator must be seeded from the
  operating system at every start, never from a stored seed alone.
  Documentation only.

- **MSRV raised from 1.96 to 1.97.** The `stable − 3` policy applied with
  stable at 1.100, in lockstep with hiss 0.4.3; nothing in slither needs a
  1.97 language feature. A consumer on 1.96 is held at the previous slither
  release by cargo's MSRV-aware resolver, or gets its `rust-version` error if
  this release is required explicitly.

- **Breaking: hiss requirement raised from 0.4.1 to 0.5.4, with hiss's
  default features on.** slither 0.4.0 required
  `hiss = { version = "0.4.1", default-features = false }`; this release
  requires `hiss = "0.5.4"` (0.5.4 for SHA-384, under Added above; the
  facts below were established at 0.5.3 and 0.5.4 changes none of them).
  `slither::hiss` is a public re-export and hiss types appear in slither's
  API (`SessionId`, `Psk`, the curve, cipher and hash markers, the key
  types, the `DhProvider` seam), so a consumer that names `hiss` itself
  must move to 0.5 with this release: two hiss minors in one graph are two
  unrelated sets of types. hiss 0.5.0 adds P-384 and P-521
  as DH curves and the PQNoise handshakes over ML-KEM; slither uses the
  curves and the pqIK and pqIKpsk1 handshakes (both under Added above).
  None of hiss 0.5.0's six breaking changes reaches slither's own code. One
  of them is observable through the re-export only:
  `DatagramRecv::decrypt_at` now reports a datagram claiming counter
  `u64::MAX` as `DecryptionFailed` where 0.4 returned `NonceOverflow`;
  slither drops a packet on either.

  Default features. hiss's default feature `x25519-cryptoxide` selects
  cryptoxide as X25519's backend; without it hiss runs X25519 on its
  eccoxide fallback, for which 0.5.3 withdrew the rustdoc's constant-time
  wording (Security below). hiss's manifest states the two backends' output
  is byte-for-byte identical, so the choice changes only which dependency
  carries the primitive. Since `SoftwareIdentity` now offers X25519, slither's
  requirement leaves the default on, and because cargo unions a crate's
  features across a graph, it stays on in any graph slither is in: a
  consumer's own `hiss = { ..., default-features = false }` no longer turns
  it off.

  Dependency ranges, verified against hiss 0.5.3's and 0.5.4's manifests:
  slither's direct `cryptoxide` requirement (mac1's keyed BLAKE2b) moves
  from `>=0.6.3, <0.7` to `>=0.6.9, <0.7`, exactly hiss's range, so a graph
  that pins `cryptoxide` below 0.6.9 (`=0.6.8`, for instance) no longer
  resolves; `rand_core` stays 0.10; `eccoxide`, reached only through hiss,
  is now `>=0.6.0, <0.7`. Under slither 0.4.0 it was `>=0.4.3, <0.5`
  through hiss 0.4.1 or 0.4.2, and exactly 0.5.0 through hiss 0.4.3, which
  made `eccoxide` 0.5.1 anywhere else in a graph a resolution failure (hiss
  held that exact pin up to 0.5.2; 0.5.3 removed the failure). A graph in
  which something else names an older `eccoxide` minor now holds two
  copies, which no longer share features (hiss's changelog has the detail).
  The move from hiss 0.4.1 to 0.5.4 needed no change to slither's own code,
  and no slither API signature and no wire byte moves: the golden-wire
  vectors are byte-identical.

- **An endpoint can now drop a well-formed, mac1-valid `HandshakeInit` silently, on
  every suite, classical included.** Each complete, mac1-valid inbound message 1 takes
  one token from the endpoint's bucket before it is queued or read; when the bucket is
  empty the message is dropped with no reply, no error, no `Intro` and nothing recorded
  about its source, and only `Endpoint::intro_rate_drops` counts it. At the provisional
  defaults an endpoint admits at most 16 initiations at once and 50 per second
  sustained. A retransmit the bucket drops does not refresh its parked entry. Outbound
  dials, message 2 and established connections are not charged, the bucket arms no
  timer, and no wire byte moves. An endpoint that expects more initiations at once, such
  as a server restarting under its clients' redials, raises the burst;
  `with_intro_rate(u32::MAX).with_intro_burst(u32::MAX)` admits every message 1 in
  practice. `Config`'s `Debug` output gains `intro_rate` and `intro_burst`.

### Fixed

- **A staged `accept()` answers the peer's newest initiation** (SPEC §6.4's
  re-home walk, live chains — walk slice 1). An `accept()` made after the
  peer retransmitted its initiation used to answer the first one, whose
  index the peer had already retired: the call returned `Ok` for a
  connection the peer never installs. It now answers the peer's newest
  parked initiation from the same source, so the peer installs it. If the
  application has already read a newer introduction for the same peer, the
  older handle's `accept()` returns `Stale` instead of a connection the newer
  handle would replace. Rubbish datagrams, and a NAT neighbour's initiation
  from the same source, no longer change a fast `accept()`'s result: rubbish
  is dropped, a neighbour's initiation is left untouched, and the accept
  answers its own chain. The replay guard keeps a correct record when several
  handles exist for one peer: rejecting or dropping one handle no longer
  erases a newer handle's timestamp. An `accept()` costs at most 10 DH.
  **No wire byte, no constant and no public signature in the shell API
  changes.**

  This implements the maintainer's four answers of 2026-12-07 ahead of the
  walk's ruling and of the SPEC.md amendment: §6.4's text, which says an
  exhausted walk returns `Stale`, is not yet amended to match. The chain-age
  exemption (an `accept()` later than `INTRO_TTL`) is **not built yet**, so
  that case still returns `Stale`.

- **The anti-amplification budget is armed with the suite's own handshake
  lengths** (SPEC §7.3, §2.3). A responder credited every accepted
  initiation as 196 bytes received and 107 sent — the reference suite's
  lengths — whatever the suite's curve. On a suite whose public key is
  shorter than P-256's 65 bytes the initiation is shorter than 196, so the
  responder could send more than three times what an unvalidated address had
  sent it: 555 bytes against a 390-byte cap on an X25519 suite (4.27×), 579
  against 534 on X448 (3.25×). On a longer key it was stricter than the rule
  asks. Both the accept path and the tie-break loser's install now use
  `Channel::INIT_PACKET_LEN` and `RESP_PACKET_LEN`. **The reference suite
  and every other P-256 suite are unaffected** — their lengths are the
  constants that were used. Before this release the shipped
  `SoftwareIdentity` was P-256 only, so reaching the fault took a
  hand-written `Identity` over another curve; with `SoftwareIdentity` now
  holding X25519 and X448 keys (above), this fix is what keeps those suites
  inside the 3× cap. No wire byte moves.

- **`testutil::Capture` no longer misses an event whose callsite another
  thread reached first** (feature `test-util`). `tracing` caches a
  callsite's interest for the whole process the first time any thread
  reaches it, and while only one dispatcher is registered it asks only that
  thread's default. A parallel test thread with no subscriber could
  therefore cache `never` for a callsite a `Capture` on another thread was
  waiting on; the capture then recorded nothing, which made
  `a_packed_path_challenge_is_traced_under_roam` fail about one run in ten
  and could make a "nothing was traced" assertion pass untested.
  `Capture::install` now registers one standing dispatcher that keeps every
  callsite's interest open. Test harness only; nothing outside `testutil`
  changes.

### Security

- **hiss 0.5.3 withdraws constant-time statements about backends slither's
  software identity uses.** slither changed no cryptographic code, and its
  `SECURITY.md` defers side-channel posture to hiss's; this entry repeats
  what hiss 0.5.3's changelog says, and no more:
  - hiss 0.5.3 makes **no constant-time claim for its software P-256, P-384
    and P-521 backend**. Releases up to 0.5.2 claimed constant-time
    secret-scalar point multiplication for software P-256 only; hiss made no
    such claim for P-384 or P-521 on any release. 0.5.3 requires `eccoxide`
    0.6.0, which changes the field inversion again, and the claim is not
    carried over to it. hiss names who is concerned as "callers of the
    software NIST-curve backend, that is `EphemeralOnly` and the software
    private-key types for P-256, P-384 and P-521", and who is not as "the
    Secure Enclave P-256 path". `SoftwareIdentity` on those three curves
    holds those key types and runs its handshakes on `EphemeralOnly`. hiss
    keeps the claim withdrawn until its `SECURITY.md` records, for a named
    `eccoxide` release, a reading of the compiled code.
  - hiss's rustdoc **no longer says constant-time for X448, or for X25519
    without hiss's default features**: both run on `eccoxide`, and that
    statement is not carried over to `eccoxide` 0.6.0 (hiss's `SECURITY.md`
    never made it). `SoftwareIdentity` over X448 runs on that backend.
    X25519 under hiss's default features — which slither's requirement keeps
    on — runs on `cryptoxide`, and what hiss's rustdoc says of that backend
    is unchanged.

## [0.4.0] - 2026-08-31

### Added

- **Endpoint-wide established-session liveness profiles.**
  `config::TimingProfile` validates a passive-keepalive interval and
  receive-anchored dead timeout as one coherent value, and
  `Config::with_timing_profile` stamps it onto both outbound and inbound
  connections. The exact v1 10 s / 25 s behaviour remains the default;
  no wire field or negotiation was added.

### Changed

- **Persistent keepalive now follows the connection's effective dead
  timeout.** Its existing 1 s inclusive floor remains fixed, while its
  exclusive ceiling is the configured profile's dead timeout rather than
  always the 25 s v1 constant.

### Fixed

- **Monotonic deadlines are checked end to end.** Endpoint, connection,
  recovery, and `test-util` delay arithmetic no longer relies on panicking
  `Instant + Duration` or overflowing `Duration` intermediates. A logical
  timer beyond the platform clock horizon remains in its owning state but
  is not announced, fired early, clamped, or replaced by a fabricated
  instant. Ordinary deadlines and wire behaviour are unchanged.

## [0.3.0] - 2026-08-23

### Added

- **A second Noise pattern: `IKpsk1`, via `channel_psk!`.** slither's
  `channel!` stamps `IK`; the new macro stamps the same
  `<Curve, Cipher, Hash>` triple over a token block differing only by a
  **trailing `psk`** on msg1. It exists for the one requirement the
  `known` set cannot serve: admitting a **stranger** under a secret
  carried out of band — an in-person pairing ceremony, a QR across a
  table.

  The pre-shared key is supplied at the two staged points and never held
  by the endpoint: `Endpoint::connect_with(addr, static, psk)` on the
  dial, and `Claimed::authenticate_with(psk)` at §6.1's stage 2. So a
  responder selects the key **using the claimed static it has already
  paid one `es` for**. That ordering is why the pattern is `IKpsk1` and
  not a psk0 shape, and it is what makes the cost right: an unenrolled
  dialler is rejected at **1 DH**, with the peer named, against the 2 DH
  a lookup at the `psk` token would cost.

  **`IK` call sites on a concrete suite are untouched.** `connect()` and
  `authenticate()` are now defined on `impl` blocks bounded
  `Handshake<Psk = ()>`, so an ordinary consumer — one that declares a
  suite with `channel!` and dials with it — compiles byte-identically,
  while a psk suite gets only the explicit `_with` form with no
  PSK-shaped default to fall into. `hiss::psk::Psk` joins the prelude.
  Code **generic over the suite** does need a bound; see Breaking below.

### Breaking

- **Code generic over the suite must add `Handshake<Psk = ()>`.** The
  bound that keeps a pairing suite away from the no-PSK verbs is visible
  to any caller that is itself generic:

  ```rust
  // still compiles unchanged — the ordinary case
  fn dial(ep: &Endpoint<SoftwareIdentity<MySuite>>, ..) { ep.connect(a, k) }

  // needs the bound now
  fn dial<I: Identity>(ep: &Endpoint<I>, ..)
  where
      I::Suite: slither::packet::Handshake<Psk = ()>,   // <- added
  { ep.connect(a, k) }
  ```

  The same applies to `Claimed::authenticate()` and to the
  `tower::Service` impl on `Endpoint<I>`, which is now defined only for
  `Psk = ()` — a tower request is *(address, peer static)* and has no
  slot for a per-peer key.

- **`packet::Handshake` gained a required associated type `Psk`, and
  `write_msg1`/`complete` each take a `psk: &Self::Psk`.** The trait is
  documented *"Implemented by `channel!`, never by hand"* but it is not
  sealed, so a manual implementor breaks. Nothing in slither implements
  it by hand; `channel!` and `channel_psk!` stamp it.

  **Not a wire change for `IK`, and no wire byte for `IKpsk1` either.** A
  `psk` token mixes a key and emits nothing, so §2.3's derivation holds
  as written and all four sizes — `IK_MSG1_LEN` 174, `IK_MSG2_LEN` 81,
  `INIT_PACKET_LEN` 196, `RESP_PACKET_LEN` 107 — are identical to the
  reference suite's. The separation is the protocol **name**:
  `Noise_IKpsk1_P256_ChaChaPoly_BLAKE2b` seeds a different initial
  handshake hash, and a packet crossing between the two suites dies at
  msg1's first AEAD open having spent 1 DH — precisely §2.2's same-curve
  sibling case, which needs no new analysis.

  Requires **hiss 0.4.1**, whose staged read admits a trailing `psk`
  (`read_message_1_intro` + `complete(&psk)` on `IKpsk1`). `SPEC.md`
  §2.2 and Appendix A are amended in the same change; the Deferred
  table's `PSK patterns` row is discharged.

- **Three trace events §18.2 already promised.** An audit of all 28 emit
  sites against §18.2's rows found two rows carrying an obligation the
  code did not meet. `slither::policy` lists *guard rejections* separately
  from *internal tie-break outcomes*: the tie-break's was emitted, the
  **staged path's was not**, so the same §17.1 replay verdict was traced
  or silent depending on which route the packet took — and the staged
  route is the ordinary one. Now `guard_replay`. `slither::roam` promises
  *"the challenge drawn and sent at **each** arming"*: the accept-path
  arming emitted nothing and the **send** was traced nowhere at all. Now
  `path_challenge_armed` and `path_challenge_sent`.

  **The challenge value is withheld from both**, and the tests assert its
  absence: it is the secret that lifts §7.3's 3× amplification cap, so a
  challenge in a log file is a validation anyone with read access can
  forge. No new target, no new row, no level change — `slither` still
  emits nothing at INFO or ERROR — and no behaviour change.

### Changed

- **hiss `0.4.0` → `0.4.1`.** Purely additive; `cryptoxide`
  (`>=0.6.3, <0.7`), `rand_core` (0.10) and the 1.96 MSRV are unchanged,
  verified against 0.4.1's own manifest. Pulls `hiss-macros` 0.3.3,
  which emits the staged trailing-`psk` surface.

## [0.2.1] - 2026-08-20

### Fixed

- **Dark-mode diagrams on the crates.io page.** crates.io rewrites a
  README's relative `<img src>` to the repository's raw URL but leaves
  `<picture><source srcset>` untouched, so 0.2.0's two dark-theme SVG
  variants resolved against the crate page's own URL and 404'd for
  dark-mode readers. The two `srcset` URLs are now absolute, in the same
  `raw/HEAD` form crates.io generates for the light halves. No code
  change.

## [0.2.0] - 2026-08-20

A clean rewrite against `SPEC.md`, now **ratified** as slither's v1
wire (80 rulings across ten rounds, `cd12ed7`). Replaces the
pre-rewrite design described below in its entirety — different object
model, different handle API, different timers. See `SPEC.md` for the
specification; the ruling-by-ruling design record (280+ decisions) is
kept by the maintainers outside the repository.

### Added

- **Two sans-io cores plus one shell.** `core::Endpoint<I: Identity>`
  and `core::Connection` are pure state machines — `now: Instant` is an
  argument on every mutating call, neither reads a clock — driven by a
  single `!Send` shell actor (`tokio::task::spawn_local`, one `Wire`
  trait for the socket seam), so the whole protocol is drivable without
  a kernel on tokio's paused clock.
- **A. Connection lifecycle** — dial and close (`Endpoint::connect`,
  `Connection::close`/`closed`), a dial that never answers times out and
  reports why, a second `connect()` to a live peer is refused rather
  than silently superseding it, simultaneous dial-dial resolves to one
  connection, and an idle connection with no traffic is reaped rather
  than held open for free.
- **B. Inbound admission — the staged accept.** A four-rung ladder
  (`Intro` → `Claimed` → `Proven` → `Connection`, 0/1/2 DH) so an
  application can reject an inbound identity, or park the decision
  across event-loop turns, before spending a DH on it; a flood of
  inbound initiations does not disturb established connections.
- **C. Data transfer** — reliable unordered exactly-once messages
  (`send_message`/`recv_message`), multiple concurrent streams with no
  head-of-line blocking (`open_bi`/`open_uni`/`accept_bi`/`accept_uni`),
  stream abandonment without killing the connection, unreliable
  datagrams (`send_datagram`/`recv_datagram`), and backpressure via
  flow-control credit rather than unbounded buffering.
- **D. Mobility** — a connection survives the peer changing network or
  our own address changing (NAT rebind), and a peer that restarts gets
  a working connection back, all via authenticated-only roaming.
- **E. Identity and crypto** — the `Identity`/`DhProvider` seam admits a
  hardware-backed static key (no `Send` bound anywhere on the driver
  path), a pluggable crypto suite with fail-closed mismatches, and
  silent long-lived rekeying (message-count epochs, §7.7).
- **A second offered cipher suite** (ruling 279):
  `P256 / AesGcm / Blake2b` — Noise §12.4 AES-256-GCM via hiss 0.4.0,
  `AesGcm` re-exported in the prelude, declared with `channel!` like any
  suite. Same wire lengths as the reference suite in every packet;
  measured **1.63×** the reference's end-to-end stream throughput where
  the hardware carries AES (aarch64 with `target_feature="aes"` — Apple
  Silicon by default). The reference suite is unchanged: ChaCha20-Poly1305
  stays the portable default, fast and constant-time on every target
  (x86-64 and wasm have no cryptoxide AES hardware path today).
  `benches/throughput.rs` runs both suites; mismatched same-curve
  deployments fail closed at the identity probe (§2.2 as amended).
- **F. Operational** — the whole protocol drivable without a kernel
  (`testutil::FlakyWire` on tokio's paused clock), a caller-supplied
  `Wire` with explicable send failures, and clean teardown on dropping
  every handle.
- **G/H — death, contest and redial.** `Connection::closed()`/
  `notified()` for death/roam/contest events, `acked()` to wait for
  send-and-close, immediate redial after giving up on a dial, and loud
  (not silent) failure when an application mixes `send_message` with
  uni streams.
- **I. Composability** (`compat`, ratified ruling 209) —
  `AsyncRead`/`AsyncWrite` over a stream, a `Sink`/`Stream`-backed codec
  surface, and a `tower::Service` adapter.
- **J. Liveness of the accept loop** (ruling 252) — a responder that
  keeps calling `accept()` survives a lost msg2.
- **RFC 9002 loss recovery and NewReno congestion control** (`SPEC.md`
  §§13–14), fully implemented — not deferred, contrary to the previous
  `[Unreleased]` entry below.

### Changed

- Endpoint construction moved from a one-shot `start()` (below) to
  `Endpoint::builder().identity(..).wire(..).config(..).build()`.
- Session events moved from a single `Event` stream to per-connection
  `notified()`/`closed()` plus the staged-accept ladder.
- Peer admission moved from a `Config`-level allow-list to an
  application-driven decision mid-ladder (`Claimed::claimed_static()`).
- `hiss` pinned to `0.4.0` (was `0.3.1`), `cryptoxide` floor moved to
  `0.6.3` in lockstep. Your crate's **own** `hiss` dependency (the
  `channel!` expansion needs it) must sit on the same `0.4` line — two
  hiss majors in one graph will not type-check.
- **Documentation overhaul** (round 44, ruling 276): the README rewritten
  why-first (status block, install, requirements, quickstart, limits, two
  SVG diagrams); the crate docs how-first with a compile-tested quickstart
  and five new API examples; a runnable `examples/echo.rs`; the shell's
  module prose folded into the rendered `shell` page.
- **`slither::prelude` replaces the flat crate root** (ruling 278). One
  glob — `use slither::prelude::*;` — carries the golden path: `block_on`,
  `Config`, `Identity`/`SoftwareIdentity`, `Wire`, the handles, the staged
  ladder, the stream types, `Notification`, and hiss's `P256`/`ChaChaPoly`/
  `AesGcm`/`Blake2b` so the same line covers a `channel!` declaration. The root now
  keeps only the eight modules, `prelude`, `channel!`, `pub use hiss` and
  the four signature-reachability types (`SessionId`, `Dir`, `StreamId`,
  `Timestamp`); every other name has **one blessed spelling, at its
  module** — `slither::error::ReadError`, `slither::config::WallClock`,
  `slither::packet::Channel`. The ten error types stay module-only and are
  deliberately not in the prelude. The prelude itself changes only by
  ruling.
- **Building an endpoint outside a `LocalSet` now panics with slither's
  own message**, naming `slither::prelude::block_on` and the fix —
  previously tokio's bare `spawn_local` message, which named no slither
  symbol.
- **The lib compiles for `wasm32-wasip1`** (ruling 277), including
  `test-util`'s in-memory `FlakyWire`: `tokio/net` is now a
  target-conditional dependency (`cfg(not(target_family = "wasm"))`) and
  the `impl Wire for tokio::net::UdpSocket` carries the same `cfg`, so it
  exists everywhere except wasm. Native builds resolve identically —
  cargo unions base and target features. There is no UDP in wasm; the
  `Wire` seam is how a wasm host supplies its own transport.

### Removed

- `examples/udp_loopback.rs` — the v0.1 example was deleted with the
  v0.1 wire (slice 0); `examples/echo.rs` (round 44) is its replacement.

## [Unreleased]

Initial release, extracted from the bubble-reboot workspace (2026/08/13)
into its own repository.

### Added

- **Leg 1 — the sealed packet layer** (ratified 2026/07/16, frozen in
  `SPEC.md` §§1–8): a WireGuard-shaped Noise-over-UDP datagram session.
  The Noise **IK** handshake over **P-256 / ChaCha20-Poly1305 / BLAKE2b**
  (via [`hiss`](https://crates.io/crates/hiss) 0.3.1, `noise!`-declared,
  with the 12-byte timestamp riding the encrypted msg1 payload), the keyed
  BLAKE2b **mac1** DoS gate, fresh-ephemeral handshake retransmission, the
  RFC 6479-shaped anti-replay window, endpoint roaming, and the WireGuard
  timer set (retransmit 5 s, give-up 90 s, keepalive 10 s, dead 15 s,
  rekey 120 s), plus the Noise §11.3 key ratchet.
- **Leg 2 — the reliable frame layer** (ratified 2026/07/17, `SPEC.md` §9):
  reliable, unordered, exactly-once messages inside the sealed packets —
  DATA and ACK-range frames, RFC 9002 loss detection and PTO, no congestion
  control (out of scope for v1, with streams and fragmentation).
- **The endpoint actor**: one UDP socket behind a `Wire` trait, driven by a
  single `!Send` tokio task (`LocalSet`); sessions surface as an `Event`
  stream, inbound handshakes are gated by an allow-list of remote statics.
- **`examples/udp_loopback.rs`**: two endpoints over real UDP loopback
  sockets — handshake, one reliable message each way — runnable with
  `cargo run --example udp_loopback`.
- **`testutil`** (feature `test-util`): the `FlakyWire` in-memory network
  (loss, reorder, duplication, delay, partition) and a deterministic
  counting identity, so a consumer can drive the whole protocol without a
  kernel — the suite slither's own paused-clock tests run on.
