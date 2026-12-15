# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] - 2026-12-15

### Added

- First contact: a one-time pqXXpsk1 handshake over ML-KEM for two peers that
  share a fresh 32-byte secret and know nothing else of each other; it yields
  one ordinary KEM-family connection and each side's proven static key
  ([guide](docs/first-contact.md)). Behind the new `first-contact` feature, off
  by default.
- `first_contact_channel!`: the application declares its first-contact suite,
  ML-KEM-768 or ML-KEM-1024, either cipher, any of the five hashes (20 suites
  named like `Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s`), none pre-declared.
  With the feature on, this name and the hidden `__first_contact_impl!` are
  crate-root macros, and can shadow or be shadowed as `channel!` can.
- `first_contact::FirstContact`, the builder (`identity`, `wire`, `config`,
  `secret`, `context`, and `rng_seed` for tests), started by `listen(open_for)`,
  `dial(to, within)` or `dial_checked(to, within, check)`, which checks the
  responder's claimed key before message 3; window and dial at most 120 s.
  `secret` takes a `Psk` or a `Box<Psk>`. The key check is dropped, with what
  it captured, once message 3 has been sent or the dial has ended.
- `first_contact::FirstContactIdentity<F>`: the bound to write in code generic
  over the identity; met by every identity whose static key is of `F`'s ML-KEM
  parameter set, and by an `Rc` of one. Sealed.
- `first_contact::{Listening, Dialling}`: futures resolving to the
  `Connection`; `Listening::close`, `Dialling::cancel` (returns the
  `DialError`).
- `first_contact::{SetupError, ListenError, DialError}`: `ListenError::{Expired,
  Unconfirmed}` and `ListenError::window_spent()`; `DialError::{NoAnswer {
  local }, Refused, NoProof { local }, Unconfirmed { local }}` and
  `DialError::secret_spent()`: whether the secret must never be dialled again.
  It is false for "no answer" and "refused", even after a key check that
  accepted: no message 3 was sent. The enums are `#[non_exhaustive]`, and so are
  the `DialError` variants that carry `local`: match them with `..`.
- `impl Identity for Rc<I>` (with the feature): one static ML-KEM key serves an
  ordinary KEM endpoint and a first-contact endpoint at once.
- Log events, with the feature: WARN `first_contact_msg1_rejected` on
  `slither::policy`, at most once per window, and WARN
  `first_contact_local_failure` on `slither::io`
  ([what is logged](docs/first-contact.md#fxg-9)).
- `examples/first_contact.rs`: both roles on localhost, then an ordinary dial to
  the learned key (`cargo run --example first_contact --features
  first-contact`).
- Specification chapter [16](docs/spec/16-first-contact.md): packet types 0x08
  to 0x0b (FX1_FRAG to FX4_FRAG) inside wire version 0x01, sent and admitted
  only by a first-contact endpoint; mac1 keyed on the secret; the prologue bound
  to the application's context; both state machines, timers, caps, erasure and
  security considerations.
- Published first-contact test vectors: mac1 and prologue
  ([TV-12](docs/spec/15-test-vectors.md#tv-12)) and full handshake transcripts
  on ML-KEM-768 and ML-KEM-1024
  ([TV-13](docs/spec/15-test-vectors.md#tv-13)).
- Guide page [docs/first-contact.md](docs/first-contact.md); first contact in
  [how it works](docs/how-it-works.md#how-10) and
  [security](docs/security.md#sec-2).

### Changed

- With the feature off, the wire of the DH and KEM families, their constants and
  the public API are unchanged. Packet types 0x08 to 0x0b, reserved until now,
  belong to first contact; a DH or KEM endpoint still never sends them and drops
  them at the gate.
- Some error, log and panic messages are reworded; log event names, fields,
  levels and targets are unchanged.

## [0.5.0] - 2026-12-12

### Added

- Post-quantum suites: `kem_channel!` (pqIK) and `kem_channel_psk!` (pqIKpsk1)
  over ML-KEM-768 or ML-KEM-1024, either cipher, any of the five hashes: 40
  suites named like `Noise_pqIK_MLKEM1024_AESGCM_SHA512`, none pre-declared
  ([quickstart](docs/quickstart.md#qs-8)). A consumer's dependencies are the
  classical ones ([install](docs/quickstart.md#qs-1)).
- `identity::{SoftwareKemIdentity, SoftwareKem, SoftwareKemProvider}`,
  `shell::{CheckedClaim, Answering, UnconfirmedError}`, `Claimed::check_claim`,
  `check_claim_with`, `constants::{PKT_INIT_FRAG, PKT_RESP_FRAG,
  INIT_FRAG_HEADER_LEN, RESP_FRAG_HEADER_LEN}` (0x06, 0x07, 7, 11),
  `examples/echo_kem.rs`.
- KEM accept ladder: `read_identity()`, `check_claim()`, then drop or
  `answer()`, with no `Proven` step; `Answering` resolves to the `Connection` at
  the initiator's first packet, or to `UnconfirmedError::NeverConfirmed` ([how
  it works](docs/how-it-works.md#how-4)).
- An unconfirmed KEM session is dropped 4 s after its message 2; at most rate x
  4 s + burst of them (216 by default) are held. A parked KEM message 1 costs at
  most three decapsulations.
- A KEM dial resolves one round trip later than a classical one, sends a fresh
  message 1 at 0, 1, 3, 7, 15, 31 and 63 s (plus jitter) and gives up at 127 s.
  Until it resolves, its confirmation PING is resent 250, 750, 1 750 and
  3 750 ms after message 2, then every 2 s
  ([HK-4](docs/spec/05-handshake-kem.md#hk-4)).
- KEM handshakes travel in `INIT_FRAG` / `RESP_FRAG` datagrams of at most
  1 200 B: 3 + 2 on ML-KEM-768, 5 + 3 on ML-KEM-1024
  ([sizes](docs/spec/05-handshake-kem.md#hk-2)).
- `SoftwareKemIdentity`'s generator also supplies each handshake's randomness
  ([security](docs/security.md#sec-7)).
- A crossed KEM dial's kept connection that confirms after our dial ended
  arrives through `accept()`, its ladder resolving at once with no KEM operation
  and no PSK check; dropping it closes it (the peer sees `PeerClosed`); untaken,
  it closes 15 s after confirmation; meanwhile `connect()` to that peer returns
  `AlreadyConnected`.
- Six crate-root macro names: `kem_channel!`, `kem_channel_psk!` and the hidden
  `__kem_channel_impl!`, `__kem_handshake_impl!`, `__kem_write_msg1!`,
  `__kem_complete!`. Imported by name or by `use slither::*;` / `#[macro_use]
  extern crate slither;`, a macro of yours with one of those names can shadow
  them or be shadowed, as with `channel!`.
- PSK mismatch log on IKpsk1 and pqIKpsk1: WARN `psk_tag_failure` on
  `slither::policy` (fields `route`, `src`, `claimed`); a PSK dial ending
  `TimedOut` may be one ([tracing](docs/integrating.md#int-9)).
- `SoftwareIdentity` on P-384, P-521, X25519, X448 (software only; the Secure
  Enclave provider is P-256). `from_scalar` takes 32, 48 or 66 big-endian bytes
  on the NIST curves, any 32 or 56 raw RFC 7748 bytes on X25519 or X448 (clamped
  at use), typed by the sealed `identity::SoftwareCurve` (`Secret`, built with
  `Secret::try_from(&bytes[..])`; `KeyError`). P-256 keys and bytes unchanged.
- Handshake packets: 130 / 74 B on X25519, 178 / 98 on X448, 260 / 139 on P-384,
  332 / 175 on P-521, 196 / 107 on P-256; different curves drop each other's
  packets ([packets](docs/spec/01-packets.md#pkt-7)).
- Handshake cost against P-256, measured once on an M4 Max in release builds:
  about 1.7x on X448, 2.8x on P-521, 3.3x on P-384; X25519 not measured.
- Prelude: `P384`, `P521`, `X25519`, `X448`, `Blake2s`, `Sha256`, `Sha384`,
  `Sha512`, `MlKem768`, `MlKem1024`; no suite type, not `ReferenceSuite`.
- SHA-384 as a suite hash: not a Noise specification hash, interoperable only
  with hiss's choices ([Noise](docs/spec/03-noise.md)).
- `testutil::CountingProvider` and `CountingIdentity` on every curve.
- Message 1 rate limit: `Config::with_intro_rate` and `with_intro_burst`
  (`DEFAULT_INTRO_RATE` 50/s, `DEFAULT_INTRO_BURST` 16), `intro_rate`,
  `intro_burst`, `Endpoint::intro_rate_drops`; no per-drop trace ([denial of
  service](docs/security.md#sec-4)).

### Changed

- Every suite: a mac1-valid message 1 is dropped silently when the rate limit is
  spent, and a dropped retransmission does not refresh its parked entry; dials,
  message 2 and connections are not charged. `Config`'s `Debug` shows them.
- Breaking: `Intro::read_identity` returns `shell::ReadIdentityError`, which
  hands the `Intro` back (`into_retry()`) after a fault of our own provider;
  decapsulation faults are retried at most three times per message.
- `ReadIdentityError::error()` / `into_error()` give the `IntroError`;
  `into_retry()` gives the `Intro` while it is still parked: call
  `read_identity()` on it again to retry.
- Breaking: `Seal`, `Open`, `next_counter`, `session_id`, `seal`, `open` move to
  the new `packet::SessionKeys`; the seven handshake steps to the new
  `packet::HandshakeSteps<P>`.
- Breaking: new bounds on `Identity::Suite`, `Identity::Provider`,
  `Channel::Curve` (now `hiss::curve::Curve`), `Proven`, `authenticate`,
  `authenticate_with` and `SoftwareIdentity` (see Migrating).
- The per-family items that `Handshake` and `Channel` now carry, and
  `SoftwareCurve`'s hidden items, are `#[doc(hidden)]` and not public API.
- Breaking: `SoftwareIdentityError<E = hiss::curve::p256::Error>`; its message
  no longer says "secp256r1".
- Breaking: `SoftwareIdentity`'s provider is `identity::SoftwareProvider` (not
  `Clone`; `CryptoKeyProvider`, `DhProvider` only), key
  `identity::SoftwareKey<C>`.
- Breaking (`test-util`): `CountingProvider` covers its inner provider's curves.
- `SoftwareIdentity` shares one static key with its handshakes: a dropped
  identity's key lives until they end; ephemerals are heap-allocated.
- MSRV 1.97 (was 1.96); on 1.96, cargo's resolver keeps the previous release.
- Breaking: hiss 0.5.4 (was 0.4.1), default features always on; `cryptoxide
  >=0.6.9, <0.7`; `eccoxide >=0.6.0, <0.7`; `rand_core` 0.10.
- Via `slither::hiss`, `DatagramRecv::decrypt_at` reports counter `u64::MAX` as
  `DecryptionFailed` (was `NonceOverflow`).
- A build that also names an older `eccoxide` minor now holds two copies of it.
- The published crate contains `src/`, `README.md`, the two licence files and
  the Cargo files; the changelog, the specification and the guide are read in
  the repository.

### Removed

- The root specification file: see the guide under [docs/](docs/README.md) and
  the specification under [docs/spec/](docs/spec/00-overview.md).

### Migrating

- `.map_err(ReadIdentityError::into_error)`; the error is neither `Clone` nor
  `Send`, and generic code needs `I: 'static` for `Box<dyn Error>`.
- `<S as SessionKeys>::Seal`; bound `S: HandshakeSteps<P>` to call a step; or
  import the trait. A hand-written `Handshake` moves its steps to `impl<P:
  DhProvider<...>> HandshakeSteps<P>`.
- Generic bounds: `S: HandshakeSteps<...>` in `Identity` impls; `I::Provider:
  DhProvider<CurveOf<I>>`, `CurveOf<I>: DhCurve`; `Handshake<ClaimedStatic =
  PublicKeyOf<I>>`; `S: Channel<Curve: SoftwareCurve>` for
  `SoftwareIdentity<S>`. A hand-written `Channel` adds `type Family =
  hiss::curve::Dh;`.
- Name types through `Identity`: `<SoftwareIdentity<MySuite> as
  Identity>::Error`, `<I as Identity>::Provider`, `PrivateKeyOf<I>`; name the
  curve on `CountingProvider` calls (`DhProvider::<P256>::dh`).
- A server expecting many initiations at once (a restart under its clients'
  redials) raises the burst; `with_intro_rate(u32::MAX)` with
  `with_intro_burst(u32::MAX)` admits every message 1.
- Crates naming `hiss` move to 0.5 (two minors are unrelated types); a
  `cryptoxide` pin below 0.6.9 fails; a name from two glob imports is an
  ambiguity error, never a silent change.

### Fixed

- Staged `accept()` answers the peer's newest message 1 from the same source,
  not a retired one; an older handle returns `Stale` once a newer `Intro` was
  read; junk and a NAT neighbour's message 1 no longer change the result; a
  refused handle keeps a newer one's replay record; one call costs at most
  10 DH. Still `Stale`: an `accept()` later than a parked introduction's 15 s.
- Anti-amplification uses the suite's own handshake lengths (X25519, X448).
- `testutil::Capture` no longer misses an event another thread reached first.

### Security

- `SoftwareIdentity` wipes its private key and the buffers of `from_scalar`,
  `generate`, `open` (not transient stack copies on import).
- A process restored from a snapshot, forked or cloned repeats handshake
  secrets: seed generators from the operating system at every start.
- hiss 0.5.3 withdraws constant-time claims for software P-256, P-384, P-521,
  X448, and X25519 without default features; Enclave, default X25519 unaffected.

## [0.4.0] - 2026-08-31

### Added

- **Liveness profiles.** `config::TimingProfile` validates a passive
  keepalive interval and a receive-anchored dead timeout as one pair, and
  `Config::with_timing_profile` applies it to the endpoint's outbound and
  inbound connections. The 10 s / 25 s default is unchanged; no wire field or
  negotiation is added, so peers using a custom profile agree on it out of
  band.

### Changed

- **Persistent keepalive follows the connection's dead timeout.** Its 1 s
  inclusive floor is unchanged; its exclusive ceiling is the profile's dead
  timeout instead of always 25 s.

### Fixed

- **Deadlines are checked end to end.** Endpoint, connection, recovery and
  `test-util` timer arithmetic no longer uses a panicking
  `Instant + Duration` or overflowing `Duration` intermediates. A timer
  beyond the platform clock's range stays in its state and is not
  announced, fired early, clamped or replaced by an invented instant;
  ordinary deadlines and wire behaviour are unchanged.

## [0.3.0] - 2026-08-23

### Added

- **A second Noise pattern, IKpsk1, via `channel_psk!`**, over the same
  curve, cipher and hash as `channel!`, with a trailing `psk` token on
  message 1. It admits a peer under a secret
  shared out of band, such as a pairing code. The key is never held by the
  endpoint: it is given per dial (`Endpoint::connect_with(addr, static,
  psk)`) and per accept (`Claimed::authenticate_with(psk)`), after the
  claimed key is known, so an unenrolled initiator is refused after 1 DH,
  with the peer named (a lookup at the `psk` token would cost 2 DH).
  `hiss::psk::Psk` joins the prelude. `IK` code on a concrete suite is
  unchanged; a PSK suite has only the `_with` verbs.
- **Three trace events**: `guard_replay` on `slither::policy` (a replay
  refused on the staged path, which was silent), and
  `path_challenge_armed` and `path_challenge_sent` on `slither::roam`. The
  challenge value is never logged. No new target, no level change (slither
  still emits nothing at INFO or ERROR), no behaviour change.

### Changed

- **Breaking: code generic over the suite adds a bound** to call
  `connect()` or `Claimed::authenticate()`:
  `I::Suite: slither::packet::Handshake<Psk = ()>`. Code on a concrete
  suite compiles unchanged. The `tower::Service` impl on `Endpoint<I>`
  exists only for `Psk = ()`.
- **Breaking: `packet::Handshake` gains the associated type `Psk`, and
  `write_msg1` and `complete` take `psk: &Self::Psk`.** Only hand-written
  implementations break; `channel!` and `channel_psk!` implement it. No
  wire change: IKpsk1 packets have the same sizes as IK (`IK_MSG1_LEN` 174,
  `IK_MSG2_LEN` 81, `INIT_PACKET_LEN` 196, `RESP_PACKET_LEN` 107); the two
  are told apart by the protocol name
  (`Noise_IKpsk1_P256_ChaChaPoly_BLAKE2b`), and a packet crossing between
  them fails at message 1's first decryption, after 1 DH.
- **hiss 0.4.0 to 0.4.1**, additive; `cryptoxide` (`>=0.6.3, <0.7`),
  `rand_core` (0.10) and the 1.96 MSRV are unchanged; pulls `hiss-macros`
  0.3.3.

## [0.2.1] - 2026-08-20

### Fixed

- **Dark-mode diagrams on the crates.io page.** crates.io rewrites a
  README's relative `<img src>` but not `<source srcset>`, so the dark
  variants returned 404. Their URLs are now absolute, in the `raw/HEAD` form
  crates.io generates for the light ones. No code change.

## [0.2.0] - 2026-08-20

First published release.

### Added

- **Two sans-io cores and one driver.** `core::Endpoint<I: Identity>` and
  `core::Connection` are state machines that take `now` as an argument and
  never read a clock, driven by a single `!Send` task
  (`tokio::task::spawn_local`) over one `Wire` trait.
- **Connections**: `Endpoint::builder().identity(..).wire(..).config(..)
  .build()`, `Endpoint::connect`, `Connection::close` and `closed`. A dial
  that is never answered times out and says why; a second `connect()` to a
  live peer is refused; a simultaneous dial from both sides gives one
  connection; an idle connection is closed.
- **The staged accept**: `Intro`, `Claimed`, `Proven`, `Connection`, at 0,
  1 and 2 DH, so an application can refuse a peer (on
  `Claimed::claimed_static()`), or defer the decision, before spending a
  DH; a flood of initiations does not disturb established connections. A
  responder that keeps calling `accept()` survives a lost message 2.
- **Data**: reliable, unordered, exactly-once messages (`send_message`,
  `recv_message`); concurrent streams without head-of-line blocking
  (`open_bi`, `open_uni`, `accept_bi`, `accept_uni`), each abandonable
  without closing the connection; unreliable datagrams (`send_datagram`,
  `recv_datagram`); backpressure through flow control. Mixing
  `send_message` with unidirectional streams fails loudly.
- **Loss recovery and congestion control**: RFC 9002 and NewReno.
- **Mobility**: a connection survives either side changing address,
  through authenticated-only roaming, and a restarted peer gets a working
  connection back.
- **Identity and crypto**: the `Identity` / `DhProvider` seam admits a
  hardware-backed static key (no `Send` bound on the driver path); suite
  mismatches fail closed; keys are ratcheted by message count without a new
  handshake.
- **A second cipher suite**, `P256 / AesGcm / Blake2b` (Noise AES-256-GCM
  via hiss 0.4.0, `AesGcm` in the prelude), with the reference suite's wire
  lengths; measured 1.63 times the reference suite's stream throughput on
  aarch64 with AES instructions (Apple Silicon); `benches/throughput.rs`
  runs both suites. ChaCha20-Poly1305 stays the portable default, fast and
  constant-time on every target (x86-64 and wasm had no cryptoxide AES
  hardware path at this release). Same-curve deployments with mismatched
  suites fail closed at the identity probe.
- **Events and delivery**: `Connection::closed()` and `notified()` for
  death, roaming and contest events; `acked()` to wait for delivery before
  closing; immediate redial after a dial gives up.
- **Adapters** (features `sink`, `codec`, `tower`): `AsyncRead` /
  `AsyncWrite` over a stream, a `Sink` / `Stream` codec surface, and a
  `tower::Service`.
- **Testing** (feature `test-util`): `testutil::FlakyWire`, an in-memory
  network with loss, reordering, duplication, delay, partition and send
  failure, on tokio's paused clock; a caller-supplied `Wire` reports send
  failures; dropping every handle tears down cleanly.
- **`slither::prelude`**: one glob for the common path (`block_on`,
  `Config`, `Identity`, `SoftwareIdentity`, `Wire`, the handles, the
  accept ladder, the stream types, `Notification`, and hiss's `P256`,
  `ChaChaPoly`, `AesGcm`, `Blake2b`). Every other name has one spelling,
  at its module (`slither::error::ReadError`, `slither::config::WallClock`,
  `slither::packet::Channel`); the ten error types are not in the prelude.
  The crate root keeps the eight modules, `prelude`, `channel!`,
  `pub use hiss` and `SessionId`, `Dir`, `StreamId`, `Timestamp`.
- **Building an endpoint outside a `LocalSet` panics with a message**
  naming `slither::prelude::block_on`.
- **The library compiles for `wasm32-wasip1`**, `test-util` included.
  `tokio/net` and the `Wire` impl for `tokio::net::UdpSocket` exist on
  every target except wasm, where the host supplies its own `Wire`; native
  builds resolve identically.
- **Documentation**: the README, crate documentation with a compiled
  quickstart and five API examples, and `examples/echo.rs`.
- **Requires hiss 0.4.0** and `cryptoxide >=0.6.3, <0.7`. Your crate's own
  `hiss` dependency, which `channel!` needs, must be on the same 0.4 line.

[Unreleased]: https://github.com/primetype/slither/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/primetype/slither/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/primetype/slither/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/primetype/slither/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/primetype/slither/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/primetype/slither/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/primetype/slither/releases/tag/v0.2.0
