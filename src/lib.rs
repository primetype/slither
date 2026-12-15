//! An encrypted, authenticated peer-to-peer transport over UDP.
//!
//! A peer is identified by its static public key: there are no
//! certificates and no PKI. Every datagram is sealed by a Noise handshake
//! (IK on a classical curve, or pqIK on ML-KEM), and inside the sealed
//! plaintext slither carries reliable messages, ordered streams and
//! unreliable datagrams, with flow control, RFC 9002 loss recovery and
//! congestion control. Connections roam across address changes, and an
//! application sees the key a peer claims before deciding to spend any
//! more work on it.
//!
//! slither is `#![forbid(unsafe_code)]`; every Noise, curve and KEM
//! operation goes through [`hiss`].
//!
//! # Quick start
//!
//! Every slither type is generic over a crypto suite, which you declare
//! once, in a module of your crate, with [`channel!`]:
//!
//! ```
//! use slither::prelude::*;
//!
//! slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }
//! ```
//!
//! [`prelude`] is the one import the examples below need. Everything else
//! has one path at its module (`slither::error::ReadError`,
//! `slither::constants::NO_ERROR`).
//!
//! The driver is a single `!Send` task: run slither on a current-thread
//! tokio runtime inside a `LocalSet`. [`prelude::block_on`] builds both.
//! `examples/echo.rs` in the repository is a complete program
//! (`cargo run --example echo`).
//!
//! ## Listen
//!
//! Bind a socket, build an endpoint, and answer whoever arrives. Answering
//! is a ladder: read the identity the peer claims, let it prove the
//! claim, then accept.
//!
//! ```no_run
//! # use slither::prelude::*;
//! # use rand_chacha::ChaCha20Rng;
//! # use rand_chacha::rand_core::SeedableRng;
//! # slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }
//! # fn rng() -> ChaCha20Rng {
//! #     let mut seed = [0u8; 32];
//! #     getrandom::fill(&mut seed).expect("OS entropy");
//! #     ChaCha20Rng::from_seed(seed)
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # block_on(async {
//! let me: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(rng())?;
//! println!("my key: {:?}", me.public_static()); // the dialler needs this, out of band
//! let sock = tokio::net::UdpSocket::bind("0.0.0.0:51820").await?;
//! let ep = Endpoint::builder().identity(me).wire(sock).build();
//! // accept() is a loop for the endpoint's lifetime.
//! while let Some(intro) = ep.accept().await {
//!     let claimed = intro.read_identity().await?;   // 1 DH: still just a claim
//!     let conn = claimed.authenticate().await?      // proven ...
//!         .accept().await?;                          // ... and connected
//!     println!("got: {:?}", conn.recv_message().await?);
//! }
//! # Ok(())
//! # })
//! # }
//! ```
//!
//! ## Dial
//!
//! The answerer's static key reaches you out of band: slither never learns
//! one from the wire.
//!
//! ```no_run
//! # use slither::prelude::*;
//! # use rand_chacha::ChaCha20Rng;
//! # use rand_chacha::rand_core::SeedableRng;
//! # slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }
//! # fn rng() -> ChaCha20Rng {
//! #     let mut seed = [0u8; 32];
//! #     getrandom::fill(&mut seed).expect("OS entropy");
//! #     ChaCha20Rng::from_seed(seed)
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # block_on(async {
//! # let peer_key = *SoftwareIdentity::<MySuite>::generate(rng())?.public_static();
//! let me: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(rng())?;
//! let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
//! let ep = Endpoint::builder().identity(me).wire(sock).build();
//! // connect() spends no DH; awaiting Connecting runs the handshake.
//! let conn = ep.connect("203.0.113.7:51820".parse()?, peer_key)?.await?;
//! conn.send_message(b"hello").await?;
//! conn.acked().await?;                              // the peer has it
//! conn.close(slither::constants::NO_ERROR, b"done").await;
//! # Ok(())
//! # })
//! # }
//! ```
//!
//! ## Post-quantum suites (ML-KEM)
//!
//! A KEM suite is declared with [`kem_channel!`] (pattern pqIK) or
//! [`kem_channel_psk!`] (pqIKpsk1). What differs from the classical
//! suites:
//!
//! - The identity is a
//!   [`SoftwareKemIdentity`](identity::SoftwareKemIdentity) (not in the
//!   prelude), or your own [`Identity`](identity::Identity) over a hiss
//!   `KemProvider`. Its generator also supplies every handshake's coins,
//!   and on these suites a predictable one costs authentication: seed it
//!   from the operating system at every start.
//! - The accept ladder has no `Proven` rung, because nothing is proven
//!   before the dialler confirms.
//!   [`Claimed::check_claim`](shell::Claimed::check_claim) (or
//!   `check_claim_with` on pqIKpsk1) gives a
//!   [`CheckedClaim`](shell::CheckedClaim), which you either drop (refuse)
//!   or [`answer`](shell::CheckedClaim::answer). Answering sends message 2
//!   and returns an [`Answering`](shell::Answering) handle that resolves
//!   to the [`Connection`](shell::Connection) when the dialler's first
//!   record confirms the session, or to
//!   [`UnconfirmedError::NeverConfirmed`](shell::UnconfirmedError::NeverConfirmed).
//!   Spawn each handle and keep accepting.
//! - `connect()` and `connect_with()` are unchanged; the dial resolves one
//!   round trip later, when the answerer acknowledges the confirmation.
//! - The handshake messages travel as `INIT_FRAG` and `RESP_FRAG`
//!   fragments (`docs/spec/01-packets.md` PKT-6); nothing else on the wire
//!   changes.
//!
//! `examples/echo_kem.rs` is the complete program
//! (`cargo run --example echo_kem`).
//!
//! ```no_run
//! # use slither::prelude::*;
//! # use rand_chacha::ChaCha20Rng;
//! # use rand_chacha::rand_core::SeedableRng;
//! use slither::identity::SoftwareKemIdentity;
//!
//! slither::kem_channel! { pub PqSuite<MlKem768, AesGcm, Sha512>; }
//! # fn rng() -> ChaCha20Rng {
//! #     let mut seed = [0u8; 32];
//! #     getrandom::fill(&mut seed).expect("OS entropy");
//! #     ChaCha20Rng::from_seed(seed)
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # block_on(async {
//! let me = SoftwareKemIdentity::<PqSuite>::generate(rng()).expect("ML-KEM key generation");
//! let sock = tokio::net::UdpSocket::bind("0.0.0.0:51820").await?;
//! let ep = Endpoint::builder().identity(me).wire(sock).build();
//! while let Some(intro) = ep.accept().await {
//!     let claimed = intro.read_identity().await?;   // a claim: nothing is proven yet
//!     let checked = claimed.check_claim().await?;    // drop `checked` to refuse
//!     let answering = checked.answer().await?;       // message 2 is sent
//!     tokio::task::spawn_local(async move {
//!         if let Ok(conn) = answering.await {         // the dialler confirmed
//!             let _ = conn.recv_message().await;
//!         }
//!     });
//! }
//! # Ok(())
//! # })
//! # }
//! ```
//!
//! ## First contact
//!
//! Everything above starts from the answerer's static key, carried out of
//! band. When two peers have never met, the `first-contact` feature adds
//! the `slither::first_contact` module: a one-time pqXXpsk1 handshake over
//! ML-KEM between two peers that share a fresh 32-byte secret and nothing
//! else. The responder opens a window of at most 120 s on its address, the
//! initiator dials it with the secret, and on success each side holds an
//! ordinary KEM-family [`Connection`](shell::Connection) and the other's
//! proven static key, for its ordinary KEM endpoint from then on. The
//! suite is declared with `first_contact_channel!`; the static key is the
//! same ML-KEM key the ordinary endpoint uses. The application has duties:
//! one use per secret, and an out-of-band comparison of the session
//! identifier (on the initiator, a check of the responder's key can take
//! its place) before it trusts the learned key. Guide: [first contact](https://github.com/primetype/slither/blob/main/docs/first-contact.md); the module documentation
//! lists the duties; `examples/first_contact.rs` runs both roles
//! (`cargo run --example first_contact --features first-contact`).
//!
//! ## Install
//!
//! ```toml
//! [dependencies]
//! slither = "0.5"
//! # The suite macros expand to absolute `::hiss::…` paths, so your crate
//! # must depend on hiss directly, on the same minor line.
//! hiss = "0.5.4"
//! # slither's driver runs on your runtime; these are the features it uses.
//! tokio = { version = "1", features = ["rt", "net", "time", "sync", "macros"] }
//! rand_chacha = "0.10"   # the generator a software identity takes
//! getrandom = "0.4"      # …and something to seed it from
//! ```
//!
//! `rand_core` must be the **0.10** line hiss names ([`hiss::rand_core`]
//! re-exports it): two `rand_core` majors in one graph produce an
//! unsatisfiable `CryptoRng` bound, not a version error. MSRV **1.97**.
//!
//! # Choosing a suite
//!
//! A suite fixes the handshake pattern, the curve (or ML-KEM parameter
//! set), the cipher and the hash. slither declares none for you, and both
//! peers must declare the same one: a mismatch fails closed, usually as a
//! dial that times out.
//!
//! | Choice | Options | Guidance |
//! |---|---|---|
//! | Family and pattern | [`channel!`] (IK), [`channel_psk!`] (IKpsk1), [`kem_channel!`] (pqIK), [`kem_channel_psk!`] (pqIKpsk1) | Classical by default: one datagram each way. ML-KEM when traffic recorded today must resist a future quantum computer. |
//! | Curve | `P256`, `P384`, `P521`, `X25519`, `X448` | `P256` is the reference curve and the only one with a hardware-key path in hiss. Each curve has its own handshake lengths. |
//! | ML-KEM set | `MlKem768`, `MlKem1024` | The larger set sends more fragments per handshake message. |
//! | Cipher | `ChaChaPoly`, `AesGcm` | `ChaChaPoly` is the portable default; `AesGcm` suits hardware that accelerates it. |
//! | Hash | `Blake2b`, `Blake2s`, `Sha256`, `Sha384`, `Sha512` | No wire size changes. `Sha384` is not a Noise hash and interoperates only with an implementation making hiss's choices. |
//!
//! The psk patterns add a 32-byte secret agreed out of band
//! ([`hiss::psk::Psk`]); such a suite dials with `connect_with` and
//! answers with `authenticate_with` (`check_claim_with` on KEM). Every
//! curve, parameter set, cipher and hash above, and `Psk`, is in the
//! [`prelude`].
//!
//! # Before you integrate
//!
//! Six behaviours have no code fix. Each is easy to get wrong, so each is
//! stated here as well as at its call site.
//!
//! 1. **Reconnecting is `close()` then dial, not `connect()` again.**
//!    An endpoint holds one connection per peer static, and `connect()` to
//!    a static that already has a live connection returns
//!    [`ConnectError::AlreadyConnected`](error::ConnectError::AlreadyConnected).
//!    It does not replace the old connection, does not repair a wedged
//!    one, and leaves the first connection untouched. Release the static
//!    first, then dial:
//!
//!    ```no_run
//!    # use slither::prelude::*;
//!    # use std::net::SocketAddr;
//!    # async fn reconnect<I: Identity>(
//!    #     endpoint: &Endpoint<I>,
//!    #     stale: Connection<I::Suite>,
//!    #     peer: slither::identity::PublicKeyOf<I>,
//!    #     addr: SocketAddr,
//!    # ) -> Result<Connection<I::Suite>, slither::error::ConnectError>
//!    # where
//!    #     I::Suite: slither::packet::Handshake<Psk = ()>,
//!    # {
//!    // Wrong: the static is still live, so this is `AlreadyConnected`
//!    // and the wedged connection is still there afterwards.
//!    //
//!    //     endpoint.connect(addr, peer)?.await
//!
//!    // Right: end the old one, wait for it to be gone, then dial.
//!    stale.close(slither::constants::NO_ERROR, b"reconnecting").await;
//!    stale.closed().await;
//!    drop(stale);
//!    endpoint.connect(addr, peer)?.await
//!    # }
//!    ```
//!
//!    The `closed().await` matters: `close()` returns once the CLOSE is
//!    sealed, and the static is released only when the connection's state
//!    is dropped. Dialling before then races the release.
//! 2. **Do not punish on evidence a third party can manufacture.**
//!    Authorise on it; do not denylist, rate-limit or alert on it.
//!
//!    - **A claimed static is not an authenticated one.** The key
//!      `read_identity()` reveals is an assertion made before any DH proves
//!      possession. Denylisting on it lets an attacker claim any public key
//!      to get its owner banned.
//!    - **The source address and `sender_index` are cheaper still to
//!      abuse.** A spoofed source costs no DH, needs no public key and has
//!      no return-routability proof at that point; a source-address
//!      denylist under a flood bans spoofed victims. See
//!      [`Intro::source`](shell::Intro::source) and
//!      [`Intro::sender_index`](shell::Intro::sender_index).
//!    - **A proven static does not make an accusation true.**
//!      [`AuthError::Replay`](error::AuthError::Replay) arrives after the
//!      static is proven, yet one captured initiation lets anyone produce
//!      it, from any address, against a peer that did nothing. It means
//!      *this initiation is not fresh*, never *this peer misbehaved*.
//! 3. **A connection with nothing to say dies, in 25 s by default, in
//!    silence.** A connection that has received no authenticated packet
//!    since it was installed transmits nothing and ends one dead timeout
//!    (`DEAD_TIMEOUT`, 25 s by default) after install with
//!    [`ConnectionLost::TimedOut`](error::ConnectionLost::TimedOut).
//!    Connecting ahead of need does not keep a path warm.
//!
//!    Once one application message has flowed in either direction, the
//!    pair exchange passive keepalives (every 10 s by default) and sustain
//!    themselves with no per-connection setting.
//!    [`config::TimingProfile`] changes that cadence and the dead timeout
//!    together, endpoint-wide; peers do not negotiate it.
//!
//!    For a link that is **mutually idle** yet must stay open (a NAT
//!    binding, a firewall's idle timer), call
//!    [`Connection::set_persistent_keepalive`](shell::Connection::set_persistent_keepalive)
//!    on one side, with an interval in `[1 s, dead timeout)`; anything
//!    outside is rejected, not clamped. A beacon does not defer death: a
//!    connection whose beacons are never answered still ends one dead
//!    timeout after the last authenticated packet it received.
//! 4. **A connection lives as long as any handle to it.** It ends when the
//!    last handle is dropped, not when the endpoint is, so it is sensitive
//!    to the order in which your values fall out of scope.
//! 5. **Messages and one-way streams do not mix on one connection.**
//!    Messages are carried on automatically managed one-way streams, and
//!    the wire has no marker between the two uses. Using `send_message` /
//!    `recv_message` alongside `open_uni` / `accept_uni` on one connection
//!    can get an incoming one-way stream reset with `MESSAGE_OVERFLOW`. Bidirectional
//!    streams are safe beside messages.
//! 6. **`accept()` is a loop for the lifetime of the endpoint, in both
//!    roles.** Accepting once strands the cases the next `accept()`
//!    repairs:
//!
//!    - **A lost message 2.** Message 2 is never retransmitted: the dialler
//!      retries with a fresh message 1 every `RETRANSMIT_BASE` (5 s) until
//!      `HANDSHAKE_GIVEUP` (90 s), and each retry arrives as a new
//!      [`Intro`](shell::Intro). The responder already holds a connection
//!      the peer never saw, and no error prompts the retry: only the next
//!      `accept()` closes the gap.
//!    - **The same loss on a KEM suite.** No connection exists before the
//!      dialler confirms. The dialler's fresh message 1 (retried from 1 s,
//!      given up at about 127 s) arrives as a new `Intro`, and the first
//!      [`Answering`](shell::Answering) handle resolves to
//!      [`UnconfirmedError::NeverConfirmed`](shell::UnconfirmedError::NeverConfirmed)
//!      when the retry confirms, or after its own lifetime (4 s) if
//!      nothing does. Spawn each handle rather than awaiting it inside the
//!      loop, or the next `accept()` waits behind it.
//!    - **A restarted peer.** Its reconnection parks as an ordinary
//!      `Intro` against the still-live static, and the old connection
//!      keeps running until that `Intro` is accepted.
//!
//!    Accepting the fresh `Intro` is the replacement. If the old
//!    connection was one you **accepted**, the new initiation (with a
//!    strictly greater timestamp) replaces it: the old connection ends
//!    with [`ConnectionLost::Replaced`](error::ConnectionLost::Replaced).
//!    If it was one you **dialled**, no initiation can replace it:
//!    [`AcceptError::Stale`](error::AcceptError::Stale) comes back, and the
//!    stale connection ends at its liveness deadline, ordinarily within
//!    one dead timeout. Either way, keep accepting.
//!
//! # Modules
//!
//! - [`prelude`]: the one glob import for a working program. The crate
//!   root itself carries only [`hiss`], [`SessionId`], [`Dir`],
//!   [`StreamId`] and [`Timestamp`].
//! - [`identity`]: your static key. [`SoftwareIdentity`](identity::SoftwareIdentity)
//!   and [`SoftwareKemIdentity`](identity::SoftwareKemIdentity) hold one in
//!   memory; implement [`Identity`](identity::Identity) to keep it in
//!   hardware.
//! - [`shell`]: [`Endpoint`](shell::Endpoint), [`Connection`](shell::Connection),
//!   the staged accept ladder, the stream handles, and
//!   [`shell::wire::Wire`], the datagram seam (a tokio `UdpSocket` is
//!   one).
//! - [`config`]: endpoint configuration: intro-queue bounds, the message-1
//!   rate limit, flow-control windows, the liveness profile and the wall
//!   clock.
//! - [`error`]: every error type, each variant with its cause and what to
//!   do about it.
//! - [`packet`]: the suite macros ([`channel!`], [`channel_psk!`],
//!   [`kem_channel!`], [`kem_channel_psk!`]), the handshake traits, the
//!   packet headers and mac1.
//! - [`constants`]: every named protocol constant, in one place.
//! - [`compat`]: `AsyncRead`/`AsyncWrite` on stream handles and the
//!   `io::Error` conversions, always available; `Stream`/`Sink`,
//!   `tokio_util::codec` and `tower::Service` behind features. It adds no
//!   protocol behaviour.
//! - `first_contact` (feature `first-contact`): the first-contact
//!   endpoint, `FirstContact`, which listens or dials once with a shared
//!   secret and yields one connection and the peer's static key. Its suite
//!   is declared with `first_contact_channel!`.
//! - `testutil` (feature `test-util`): an in-memory network (`Network`,
//!   `FlakyWire`, `FlakyPolicy`) that runs the whole protocol without a
//!   kernel, deterministic under a caller-supplied seed, plus `Capture`
//!   for asserting on trace events.
//!
//! # How it is built
//!
//! Two pure state machines (an endpoint and a connection) do the protocol
//! work: they perform no I/O and never read a clock, taking `now` as an
//! argument. One `!Send` driver task owns them and the [`Wire`](shell::wire::Wire);
//! your handles talk to it. Nothing on that path requires `Send`, on
//! purpose: a hardware-backed static key (an iOS Secure Enclave `SecKey`)
//! is not `Send`, and requiring it would exclude the case the identity
//! seam exists for. Because the cores are pure and `Wire` is the only I/O
//! seam, two endpoints can run over the `testutil` network on tokio's
//! paused clock, with every timer resolving in virtual time.
//!
//! # Features
//!
//! Nothing is on by default.
//!
//! | Feature | What it adds |
//! |---|---|
//! | `test-util` | the `testutil` module, for driving slither in a downstream crate's tests |
//! | `sink` | `Stream` / `Sink` adapters |
//! | `codec` | `tokio_util::codec` support; implies `sink` |
//! | `tower` | `tower::Service` shapes: one bidirectional stream per call |
//! | `first-contact` | the `first_contact` module and `first_contact_channel!`: the first-contact profile ([guide](https://github.com/primetype/slither/blob/main/docs/first-contact.md), `docs/spec/16-first-contact.md`) |
//!
//! slither has no request/response correlation on the wire, so the
//! `tower` service correlates by stream: `call()` opens one bidirectional
//! stream, `finish()` ends the request and end-of-stream ends the response.
//!
//! # Status and further reading
//!
//! slither speaks wire version 1. It is pre-1.0 and **has not been
//! independently audited**; any public item may change in a breaking
//! release. The guide (quick start, integrating, first contact, how it
//! works, security, performance) and the wire specification live at
//! <https://github.com/primetype/slither/tree/main/docs>; where this crate
//! and the specification disagree, the specification is right.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod compat;
pub mod config;
pub mod constants;
pub mod error;
#[cfg(feature = "first-contact")]
pub mod first_contact;
pub mod identity;
pub mod packet;
pub mod prelude;
pub mod shell;
pub(crate) mod varint;

// The two sans-io cores. `pub(crate)` on purpose: they accept a
// caller-chosen RNG seed, which is security-relevant, so that seam stays
// unpublished while the crate is unaudited. Making them public later is
// additive; hiding them again would be breaking.
//
// NOTE for every file in this crate: a crate-level `mod core` makes a bare
// `use core::…` ambiguous against the `core` crate in the extern prelude.
// Write `::core::…` for the language core and `crate::core::…` for this
// module.
pub(crate) mod core;

#[cfg(any(test, feature = "test-util"))]
pub mod testutil;

#[cfg(doctest)]
mod doc_family_seam;

#[cfg(doctest)]
mod doc_kem_names;

#[cfg(doctest)]
#[cfg(feature = "first-contact")]
mod doc_first_contact;

#[cfg(doctest)]
#[cfg(feature = "first-contact")]
mod doc_first_contact_api;

/// A completed session's channel binding: hiss's
/// [`hiss::noise::SessionId`], re-exported.
///
/// hiss derives it from the handshake hash, and both peers of a session
/// produce the same value. It is public, meant for out-of-band comparison:
/// logging it, or a short-authentication-string check between peers. Read
/// it off a live connection with
/// [`Connection::session_id`](shell::Connection::session_id).
///
/// # Its `Eq` is not constant-time
///
/// It carries no secret material and **must not be used to compare one**:
/// do not use it as a session token or in an authentication comparison.
pub use hiss::noise::SessionId;

// Three identifiers from the `pub(crate)` core that public signatures name:
// [`Dir`], [`StreamId`] and [`Timestamp`] (`WallClock::now()` returns a
// [`Timestamp`]). They are re-exported so they are reachable; a public
// signature naming an unreachable type breaks rustdoc. The core's other
// identifiers appear in no public signature and stay `pub(crate)`, so
// nothing is frozen under semver for them.
pub use crate::core::{Dir, StreamId, Timestamp};

/// The `hiss` slither was built against, re-exported so the version you
/// must match is findable.
///
/// [`channel!`] expands to absolute `::hiss::…` paths — `hiss::noise!`
/// emits them and a `macro_rules` wrapper cannot rewrite them — so a crate
/// that invokes it **must depend on `hiss` itself**, on the same minor
/// line slither does:
///
/// ```toml
/// [dependencies]
/// slither = "0.5"
/// hiss = "0.5.4"
/// ```
///
/// **This re-export does not remove that requirement.** It exists so the
/// version can be read off slither's own docs, and so a type that crosses
/// the boundary (a `Curve::PublicKey`, a `DhProvider`) can be named
/// through one path when you would rather not name two.
pub use hiss;
