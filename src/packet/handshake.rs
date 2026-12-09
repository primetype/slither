//! §6.1's IK ladder, abstracted over the suite — the seam [`Channel`]
//! deliberately does not carry.
//!
//! [`Channel`]'s own rustdoc says why it holds no handshake surface:
//! *"That seam is designed where it is used; freezing a guess for it in a
//! public trait here would be the expensive kind of wrong."* The endpoint
//! core is where it is used, so it is designed here — as a **supertrait
//! extension**, so that every item [`Channel`] froze in slice 1 stays
//! exactly where it was and slice 1's tests keep passing unchanged.
//!
//! # What this abstracts, and why it must be abstracted at all
//!
//! `hiss::noise!` generates its transitions as *inherent* methods on a
//! family of per-state types (`IKInitiatorMsg1<P>`, `IKResponderMsg1Intro<P>`,
//! …). Inherent methods on generated types cannot be named generically, so
//! a `core::Endpoint<I>` that is generic over the suite cannot call them
//! without a trait to route through. [`crate::channel!`] stamps the impls
//! for each suite; nothing here is implemented by hand.
//!
//! # The staged pair is the point
//!
//! [`read_msg1_intro`](HandshakeSteps::read_msg1_intro) /
//! [`complete`](HandshakeSteps::complete) are hiss's suspending read
//! (`read_message_1_intro` → `IKResponderMsg1Intro::complete`). They are
//! what makes §6.1's **1 DH to inspect, 2 to authenticate** ladder real
//! rather than aspirational: the `es` is paid by the intro, the proving
//! `ss` waits in an owned, parkable mid-state, and dropping that mid-state
//! is the rejection.
//!
//! # The generic-associated-type shape
//!
//! Every state type is a GAT over the provider, bounded by the provider
//! trait both families share (`CryptoKeyProvider`), so the core's bound is
//! one clause rather than a provider parameter carried on every `impl`
//! block and every function. That clause is `I: Identity`,
//! whose `Suite` is bounded [`HandshakeSteps<Self::Provider>`](HandshakeSteps);
//! the ladder carries only the verbs, where the stamp's `DhProvider` or
//! `KemProvider` bound is in scope. [`Transport`](Handshake::Transport),
//! [`Seal`](SessionKeys::Seal) and [`Open`](SessionKeys::Open)
//! need no GAT: hiss's `Transport<Proto>` is generic over the *pattern*,
//! not the provider — the provider is consumed by the handshake and does
//! not survive into the
//! session. That is what lets an established session be provider-free.
//!
//! # The session half
//!
//! The established session's types and verbs are not on [`Handshake`] but
//! on [`SessionKeys`], which [`Handshake`] requires: the session half
//! names no curve, so a suite of the KEM family implements it too, and
//! [`Connection`](crate::shell::Connection) is bounded on it alone.

use std::num::NonZeroU64;

use hiss::curve::Curve;
use hiss::noise::HandshakeError;
use hiss::provider::CryptoKeyProvider;

use crate::constants;
use crate::packet::{Channel, DhOnlyOf, KemOnlyOf};

/// A suite's static public key type — §2.4's canonical encoding is
/// `AsRef<[u8]>` on it.
///
/// Not sugar: written out, the projection is a `clippy::type_complexity` on
/// sight, and it appears in three signatures below.
pub type PublicKeyFor<C> = <<C as Channel>::Curve as Curve>::PublicKey;

/// A suite's pre-shared key type — `()` on every `IK` suite.
///
/// The same convenience [`PublicKeyFor`] is: written out, the projection
/// through two traits is a `clippy::type_complexity` on sight.
pub type PskFor<C> = <C as Handshake>::Psk;

/// The session half of a suite: what an established session is made of —
/// its sealing and opening halves, the type of the peer's static key — and
/// the four verbs on those halves ([`next_counter`](Self::next_counter),
/// [`session_id`](Self::session_id), [`seal`](Self::seal),
/// [`open`](Self::open)).
///
/// It is split out of [`Handshake`] and does not require [`Channel`], so
/// that a suite of either family, Diffie-Hellman or KEM, can implement it
/// (ruling 307 (2)). [`Connection`](crate::shell::Connection), its streams
/// and the [`compat`](crate::compat) adapters are bounded on this trait,
/// not on [`Handshake`]. [`Handshake`] requires it, with
/// [`RemoteStatic`](Self::RemoteStatic) fixed to the curve's public key
/// ([`PublicKeyFor`]), so every DH suite implements both.
///
/// # Who implements it
///
/// Only slither's suite stamps: [`crate::channel!`] and
/// [`crate::channel_psk!`] for the DH suites, and [`crate::kem_channel!`]
/// and [`crate::kem_channel_psk!`] for the KEM suites. Never by hand.
///
/// The trait is not sealed, and that is deliberate: [`Handshake`] requires
/// it, and code bounded `S: Handshake` names its items (`S::Seal`,
/// `S::next_counter`), so a private sealing supertrait would reach every
/// such bound. "Stamped only" is a documented contract here, as it is for
/// [`Handshake`].
///
/// # What a consumer changes
///
/// These items were on [`Handshake`] before this trait existed. Code
/// bounded `S: Handshake` that writes `S::Seal`, `S::Open` or
/// `S::next_counter(..)` compiles unchanged: the shorthand resolves through
/// the supertrait. Two spellings must now name this trait instead:
///
/// - a path that goes through `Handshake` explicitly no longer finds the
///   item (E0576):
///
///   ```compile_fail,E0576
///   type SealOf<S> = <S as slither::packet::Handshake>::Seal;
///   ```
///
///   and is written
///
///   ```
///   type SealOf<S> = <S as slither::packet::SessionKeys>::Seal;
///   ```
///
/// - a call on a concrete suite, such as `MySuite::next_counter(seal)`,
///   with only `Handshake` in scope no longer finds the function (E0599);
///   bring this trait into scope with `use slither::packet::SessionKeys;`.
pub trait SessionKeys {
    /// The peer's static public key, as the session reports it: the
    /// curve's `PublicKey` on a DH suite ([`PublicKeyFor`]), the parameter
    /// set's encapsulation key on a KEM suite.
    ///
    /// `Clone` because hiss's `Curve::PublicKey` promises it, and
    /// [`Connection::remote_static`](crate::shell::Connection::remote_static)
    /// hands out a copy.
    type RemoteStatic: Clone;
    /// The sealing half of the datagram pair (§16.4's "seal").
    type Seal;
    /// The opening half of the datagram pair (§16.4's "open").
    type Open;

    /// The counter the next **successful** [`seal`](Self::seal) will
    /// use — Appendix A.2's `next_counter()`, routed through the suite.
    ///
    /// §3.4 makes the 14-byte Data header the AEAD associated data, so the
    /// header — which carries the counter — must be built *before* the
    /// seal. This is the accessor that makes that possible without
    /// mirroring hiss-owned state. A failed seal leaves it unchanged, and
    /// at `u64::MAX` it returns the counter that will never be used (§7.9).
    fn next_counter(seal: &Self::Seal) -> u64;

    /// hiss's channel binding for the session, off the sealing half.
    ///
    /// **[RATIFIED 2026/08/15 — ruling 89]** §16.2's `session_id()` is
    /// `hiss::noise::SessionId`, re-exported, and the ruling says it "is
    /// reachable from the seal half slither already holds
    /// (`DatagramSend::session_id`), so nothing is captured at install."
    /// That is true of hiss's concrete type and **not** of
    /// [`Seal`](Self::Seal), which is an associated type with no
    /// bounds — so the shell cannot reach it without this accessor. Routed
    /// through the suite for exactly the reason
    /// [`next_counter`](Self::next_counter) is.
    fn session_id(seal: &Self::Seal) -> &::hiss::noise::SessionId;

    /// Seal one Data packet's plaintext (§7.1).
    ///
    /// `ad` is the 14 header bytes verbatim (§3.4); `out` must have room
    /// for `plaintext.len() + AEAD_TAG_LEN`. Returns the counter the packet
    /// was sealed under — simultaneously the AEAD nonce, the packet number
    /// and the epoch selector — and the bytes written. **On any error the
    /// counter does not advance and nothing is written**, which is what
    /// §16.7's "on seal failure nothing moved" rests on.
    fn seal(
        seal: &mut Self::Seal,
        ad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), HandshakeError>;

    /// Open one Data packet at the counter its header carried (§7.2).
    ///
    /// Takes `&mut` because the §7.7 epoch ratchet commits on success.
    /// **No replay rejection happens here** — hiss imposes neither
    /// monotonicity nor uniqueness, by design, so §7.2's window is the
    /// caller's duty and is strictly post-AEAD. On an error `out` holds
    /// unauthenticated bytes that must not be read.
    fn open(
        open: &mut Self::Open,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HandshakeError>;
}

/// The suite's handshake ladder — `IK`'s, or `IKpsk1`'s, or their ML-KEM
/// counterparts'. Implemented by slither's suite stamps:
/// [`crate::channel!`] and [`crate::channel_psk!`] for the DH suites, and
/// [`crate::kem_channel!`] and [`crate::kem_channel_psk!`] for the KEM
/// suites. Never by hand.
///
/// The established session's halves and the verbs on them (`Seal`,
/// `Open`, `next_counter`, `session_id`, `seal`, `open`) are not here but
/// on [`SessionKeys`], which this trait requires: `S::Seal` still resolves
/// on an `S: Handshake`, while `<S as Handshake>::Seal` does not.
///
/// The `Vec<u8>` returns carry the **Noise message only** — the caller
/// frames it with a header and mac1. hiss returns owned fixed arrays
/// (`[u8; IK::MSG1_SIZE]`), but a generic trait cannot name `[u8;
/// Self::MSG1_LEN]` without `generic_const_exprs`, which is not stable.
/// The one allocation per handshake message is on no hot path: a flood
/// never reaches here — it dies at the length gate or mac1, at zero DH and
/// zero allocations.
///
/// Some of the items this doc describes have moved. The session half
/// (`Seal`, `Open`, `next_counter`, `session_id`, `seal`, `open`) is on
/// [`SessionKeys`], and the seven handshake steps (the provider-consuming
/// verbs, the ones returning `Vec<u8>`) live on
/// [`HandshakeSteps<P>`](HandshakeSteps). What stays here is provider-free
/// and session-free: the rung types (GATs over the provider),
/// [`Psk`](Self::Psk), [`Transport`](Self::Transport) and its split,
/// [`into_datagram`](Self::into_datagram). The trait also carries
/// per-family items that are not public API, and so are not rendered: the
/// step outputs sorted by family, their classifiers, the KEM responder's
/// unconfirmed end and its split. The KEM stamps implement them in the
/// caller's crate.
pub trait Handshake: Channel + SessionKeys<RemoteStatic = PublicKeyFor<Self>> {
    /// The initiator before msg1 is written. `IKInitiatorMsg1<P>`.
    ///
    /// The five rungs are GATs bounded by the provider trait
    /// both families share; only the transitions, on
    /// [`HandshakeSteps<P>`](HandshakeSteps), need `DhProvider` or `KemProvider`.
    type Initiator<P: CryptoKeyProvider<Self::Curve>>;
    /// The initiator after msg1, awaiting msg2. `IKInitiatorMsg2<P>`.
    type InitiatorSent<P: CryptoKeyProvider<Self::Curve>>;
    /// The responder before msg1 is read. `IKResponderMsg1<P>`.
    type Responder<P: CryptoKeyProvider<Self::Curve>>;
    /// The **suspended** responder: `es` paid, `ss` unpaid, the claimed
    /// static revealed. `IKResponderMsg1Intro<P>`. §6.1's stage 1.
    type Msg1Intro<P: CryptoKeyProvider<Self::Curve>>;
    /// The responder after msg1 is fully read, before msg2 is written.
    /// `IKResponderMsg2<P>`. §6.1's stage 2.
    type ResponderRead<P: CryptoKeyProvider<Self::Curve>>;

    /// The pre-shared key this suite's **pattern** requires:
    /// `()` for `IK`, [`hiss::psk::Psk`] for `IKpsk1`.
    ///
    /// # Why an associated type and not a parameter
    ///
    /// `core::Endpoint<I>` is generic over the
    /// suite and cannot branch on the pattern, so the ladder below is
    /// written **once** with a uniform signature and `()` is the
    /// inhabitant that means "this pattern has no PSK". The `IK` impl
    /// [`crate::channel!`] stamps takes `&()` and drops it.
    ///
    /// # It is also the switch on the public API
    ///
    /// §16.2's `connect()` and §6.2's `authenticate()` are defined on
    /// `impl` blocks bounded `Handshake<Psk = ()>`, with
    /// `connect_with`/`authenticate_with` alongside them for every suite.
    /// An `IK` consumer's call sites are therefore untouched, and a psk
    /// suite gets **only** the explicit form — there is no PSK-shaped
    /// default to fall into (ruling 280).
    type Psk;

    /// The completed handshake, before the datagram split. Provider-free.
    ///
    /// A transport whose peer is **proven** — the initiator's
    /// on both families, and the responder's on a DH suite only. The KEM
    /// responder never holds one (ruling 292 item 3): it ends in hiss's
    /// unconfirmed `PendingTransport` instead.
    type Transport;

    /// The KEM responder's **unconfirmed**
    /// end, hiss's `PendingTransport` (ruling 291). [`Never`] on a DH
    /// suite, so no DH value can ever be one.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type Pending;

    /// The initiator's static as message 1 names it. On a DH
    /// suite today's type, the public key itself (`complete` proves it). On
    /// a KEM suite hiss's `Claimed<PublicKey>` (ruling 291).
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type ClaimedStatic: Clone;
    /// Message 1's payload as `complete` returns it. On a DH
    /// suite today's `[u8; 12]`; on a KEM suite hiss's `Claimed<[u8; 12]>`.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type ClaimedPayload;
    /// What `write_msg2` leaves the responder with. On a DH
    /// suite today's [`Transport`](Self::Transport); on a KEM suite the
    /// unconfirmed [`Pending`](Self::Pending).
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type ResponderEnd;

    /// A read-only view of the claimed static, for refusal
    /// decisions only (ruling 290: before confirmation a KEM claim may be
    /// used only to refuse, and nothing lasting is written on it).
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    fn static_view(claimed: &Self::ClaimedStatic) -> &PublicKeyFor<Self>;
    /// Classify the claimed static by family.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    fn static_by_family(claimed: Self::ClaimedStatic) -> ClaimedStaticByFamily<Self>;
    /// Classify message 1's payload by family.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    fn payload_by_family(payload: Self::ClaimedPayload) -> ClaimedPayloadByFamily<Self>;
    /// Classify the responder's end by family.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    fn end_by_family(end: Self::ResponderEnd) -> ResponderEndByFamily<Self>;

    /// Split a completed handshake into §16.4's seal/open pair, ratcheting
    /// on a counter-derived epoch schedule (§7.7).
    fn into_datagram(
        transport: Self::Transport,
        epoch_size: NonZeroU64,
    ) -> (Self::Seal, Self::Open);

    /// The KEM responder's split, slice 2's
    /// unverified-halves split moved here unchanged — hiss's
    /// `PendingTransport::into_unverified` then `into_datagram_with_epoch`,
    /// in one expression (ruling 291), so the unverified transport never
    /// exists outside it. Its initiator is unproven until confirmation
    /// (ruling 290), which is the endpoint core's to take. On a DH suite
    /// [`Pending`](Self::Pending) is uninhabited and the body is
    /// `match pending {}`.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    fn into_unverified_halves(
        pending: Self::Pending,
        epoch_size: NonZeroU64,
    ) -> (Self::Seal, Self::Open);
}

/// The uninhabited type. A suite's witness for the family it is not, as
/// its [`FamilyKind`](crate::packet::FamilyKind) sets it.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Never {}

/// A ladder output, sorted by family. On any one suite exactly one arm is
/// inhabited, because the other arm's witness is [`Never`] ([`DhOnlyOf`] /
/// [`KemOnlyOf`]). The witnesses are read off the suite's
/// [`FamilyKind`](crate::packet::FamilyKind), which is sealed and tied to
/// the suite's curve, so this holds for every suite, stamped or not: a DH
/// suite cannot build the KEM arm. Generic code that does not fix the
/// suite's family cannot see which arm is inhabited (the projection is
/// opaque), so it must write both arms. Code that fixes it, bounded on
/// `Family = hiss::curve::Dh` or `Family = hiss::curve::Kem`, sees the other
/// arm's witness as [`Never`] and may leave that arm out of a match. The
/// endpoint core is generic over its identity and fixes no family, so there
/// the KEM arm of a path not built yet is mandatory and visible.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub enum ByFamily<S: Handshake + ?Sized, D, K> {
    /// A DH suite's value.
    Dh(D, DhOnlyOf<S>),
    /// A KEM suite's value.
    Kem(K, KemOnlyOf<S>),
}

impl<S: Handshake + ?Sized, D: Clone, K: Clone> Clone for ByFamily<S, D, K> {
    fn clone(&self) -> Self {
        match self {
            Self::Dh(d, w) => Self::Dh(d.clone(), *w),
            Self::Kem(k, w) => Self::Kem(k.clone(), *w),
        }
    }
}

impl<S: Handshake + ?Sized, T> ByFamily<S, T, ::hiss::noise::Claimed<T>> {
    /// The value for a refusal-only read (ruling 290): a DH value as is,
    /// a KEM claim through hiss's `Claimed::unverified`, the read ruling
    /// 291 recommends and the maintainer has not yet decided.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    pub fn unverified(&self) -> &T {
        match self {
            Self::Dh(t, _) => t,
            Self::Kem(c, _) => c.unverified(),
        }
    }
}

/// The claimed static, by family.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub type ClaimedStaticByFamily<S> =
    ByFamily<S, PublicKeyFor<S>, ::hiss::noise::Claimed<PublicKeyFor<S>>>;
/// Message 1's payload, by family.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub type ClaimedPayloadByFamily<S> = ByFamily<
    S,
    [u8; constants::MSG1_PAYLOAD_LEN],
    ::hiss::noise::Claimed<[u8; constants::MSG1_PAYLOAD_LEN]>,
>;
/// The responder's end, by family.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub type ResponderEndByFamily<S> =
    ByFamily<S, <S as Handshake>::Transport, <S as Handshake>::Pending>;

/// The provider-dependent half of §6.1's IK
/// ladder: every verb that consumes a provider. The provider is a **trait
/// parameter**, so each stamped impl has its own `DhProvider` or
/// `KemProvider` bound in scope where it calls hiss's inherent methods.
/// [`Handshake`] keeps the provider-free items, the rung types among them
/// (GATs there, so that code generic over the suite with two provider
/// bounds still infers the provider).
///
/// Code generic over the suite that calls steps with two provider types
/// carries one bound per provider type: `S: HandshakeSteps<P1> +
/// HandshakeSteps<P2>`. The DH stamp ([`crate::channel!`] and
/// [`crate::channel_psk!`]) implements this trait for every
/// `P: DhProvider<Curve>` of the suite's curve.
///
/// On a DH suite the step outputs named through [`Handshake`]'s
/// per-family items are today's types: `ClaimedStatic` is the curve's
/// public key, `ClaimedPayload` is `[u8; 12]`, and `ResponderEnd` is
/// [`Handshake::Transport`].
///
/// The `Vec<u8>` returns carry the **Noise message only**, as
/// [`Handshake`]'s own documentation explains.
pub trait HandshakeSteps<P>: Handshake
where
    P: CryptoKeyProvider<Self::Curve>,
{
    /// Begin an outbound initiation against a known peer static (§5.5).
    fn initiator(
        provider: P,
        prologue: &[u8],
        remote_static: PublicKeyFor<Self>,
    ) -> Self::Initiator<P>;

    /// Write msg1 — **2 DH** (`es`, `ss`) — over a fresh ephemeral hiss
    /// mints internally, carrying §5.2's 12-byte timestamp payload.
    ///
    /// `psk` is `&()` on an `IK` suite. On `IKpsk1` it is mixed at msg1's
    /// trailing `psk` token, which puts **no bytes on the wire**: §2.3's
    /// `MSG1_LEN` derivation is identical for both patterns.
    ///
    /// The argument sits **before** the payload because that is hiss's own
    /// order — the generated `write_message_1` builds its parameter list
    /// per token, and the declared payload's tail is appended last.
    fn write_msg1(
        state: Self::Initiator<P>,
        static_key: <P as CryptoKeyProvider<Self::Curve>>::PrivateKey,
        psk: &Self::Psk,
        payload: &[u8; constants::MSG1_PAYLOAD_LEN],
    ) -> Result<(Vec<u8>, Self::InitiatorSent<P>), HandshakeError>;

    /// Complete the initiation from msg2 — **2 DH** (`ee`, `se`).
    ///
    /// `msg2` must be exactly `Self::MSG2_LEN` bytes; §3.1's gate has
    /// already guaranteed that for anything that reaches here.
    fn read_msg2(
        state: Self::InitiatorSent<P>,
        msg2: &[u8],
    ) -> Result<Self::Transport, HandshakeError>;

    /// Begin a responder handshake. **0 DH** — this only installs our own
    /// static, so it is safe to build lazily at `read_identity()`.
    fn responder(
        provider: P,
        prologue: &[u8],
        static_key: <P as CryptoKeyProvider<Self::Curve>>::PrivateKey,
    ) -> Result<Self::Responder<P>, HandshakeError>;

    /// Read msg1 as far as the peer's **claimed** static — **1 DH**
    /// (`es`). §6.1's stage 1.
    ///
    /// The returned key is *claimed, not proven*: possession is only
    /// established when [`complete`](HandshakeSteps::complete) succeeds.
    fn read_msg1_intro(
        state: Self::Responder<P>,
        msg1: &[u8],
    ) -> Result<(Self::ClaimedStatic, Self::Msg1Intro<P>), HandshakeError>;

    /// Pay the proving `ss` — **1 DH** — and decrypt msg1's payload.
    /// §6.1's stage 2. Dropping the mid-state instead is the rejection.
    ///
    /// `psk` is `&()` on an `IK` suite. On `IKpsk1` the pre-shared key is
    /// mixed **here**, which is the pattern's entire point: the claimed
    /// static came back from
    /// [`read_msg1_intro`](HandshakeSteps::read_msg1_intro) one `es` ago, so the
    /// key is selected with the peer already named. A stranger with no
    /// enrolled PSK is rejected having cost this endpoint **1 DH** — half
    /// what a lookup at the `psk` token would cost, since that token sits
    /// after the proving `ss`.
    ///
    /// A wrong PSK fails the same way a wrong key does: msg1's tail tag
    /// does not verify, and the error carries no detail.
    fn complete(
        mid: Self::Msg1Intro<P>,
        psk: &Self::Psk,
    ) -> Result<(Self::ClaimedPayload, Self::ResponderRead<P>), HandshakeError>;

    /// Write msg2 — **2 DH** (`ee`, `se`) — and finish the handshake.
    /// §6.1's stage 3.
    fn write_msg2(
        state: Self::ResponderRead<P>,
    ) -> Result<(Vec<u8>, Self::ResponderEnd), HandshakeError>;
}
