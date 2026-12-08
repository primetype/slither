//! Rulings 291 and 292 — the KEM family's handshake seam (crate-private).
//!
//! `hiss::noise!` emits a KEM pattern's transitions as *inherent* methods on
//! per-state types (`PqIKInitiatorMsg1<P>`, `PqIKResponderMsg1Intro<P>`, and
//! so on), so code generic over a KEM suite cannot call them without a trait.
//! [`KemHandshake`] is that trait: the KEM family's counterpart of
//! [`Handshake`](crate::packet::Handshake). Every
//! [`kem_channel!`](super::kem_suite::kem_channel) and
//! [`kem_channel_psk!`](super::kem_suite::kem_channel_psk) declaration stamps
//! its one `impl`, in the caller's module; nothing implements it by hand.
//! Like `Handshake`, it names the ladder without stepping it: which verb runs
//! when, and what is parked in between, belongs to the endpoint core.
//!
//! # How it differs from the DH seam
//!
//! * **Every provider bound is `KemProvider`**, where the DH seam's is
//!   `DhProvider`. The KEM suites cannot be `Handshake` suites at all:
//!   `Channel::Curve` is bounded `DhCurve` (ruling 288 item 8).
//! * **The responder's claims stay hiss `Claimed` values.** The message-1
//!   read returns the initiator's static as [`ClaimedStatic`], and
//!   `complete` returns message 1's payload as [`ClaimedPayload`]. Ruling
//!   291: before confirmation a claim may be read for refusal only, through
//!   `Claimed::unverified()`, and never stored as the peer's identity;
//!   releasing one with `Claimed::into_unverified` needs the confirmation
//!   value, which does not exist yet. Nothing in this seam releases a claim.
//! * **The responder never holds a hiss `Transport`.** hiss's
//!   `write_message_2` ends the responder's handshake in a
//!   `PendingTransport` ([`KemHandshake::Pending`]). Ruling 291 has slither
//!   take `PendingTransport::into_unverified()` and split the result into
//!   the datagram halves at once, without hiss's `confirm`;
//!   [`KemHandshake::into_unverified_halves`] does both in one expression,
//!   so the unverified transport, whose `remote_static()` would return the
//!   claimed key as though it were the peer's, never exists outside it. The
//!   associated type [`KemHandshake::Transport`] is the initiator's alone:
//!   its responder is proven when message 2 opens. Ruling 292 item 3 is the
//!   reason the two are kept apart: no type reached before confirmation may
//!   say the initiator is proven. This seam calls none of hiss's `confirm`,
//!   `vouch` or `remote_static`.
//! * **No `Send` bound and no `Sync` bound**, on the trait, its associated
//!   types or any provider it is generic over: the identity seam's rule of
//!   no `Send` bound, stated in `src/identity.rs`'s module documentation
//!   ("No `Send`, deliberately"), holds here too. Ruling 291 refers to that
//!   rule: hiss-apple's provider is `Send` and `Sync`, which the rule
//!   neither requires nor forbids. A consumer's provider type owes neither;
//!   hiss itself requires the provider's error type to be
//!   `Send + Sync + 'static` and its private-key type to be `Send`.
//!
//! # What each verb costs
//!
//! Counted with a provider that records every call, against hiss 0.5.4, on
//! pqIK and pqIKpsk1 over both ML-KEM-768 and ML-KEM-1024 (the counts are
//! the same on all of them):
//!
//! | verb | provider calls | of which encapsulations / decapsulations |
//! |------|----------------|-------------------------------------------|
//! | [`initiator`](KemHandshake::initiator) | 0 | 0 / 0 |
//! | [`write_msg1`](KemHandshake::write_msg1) | 4 | 1 / 0 |
//! | [`responder`](KemHandshake::responder) | 1 | 0 / 0 |
//! | [`read_msg1_intro`](KemHandshake::read_msg1_intro) | 1 | 0 / 1 |
//! | [`complete`](KemHandshake::complete) | 0 | 0 / 0 |
//! | [`write_msg2`](KemHandshake::write_msg2) | 2 | 2 / 0 |
//! | [`read_msg2`](KemHandshake::read_msg2), genuine message 2 | 2 | 0 / 2 |
//! | the splits, `seal`, `open` | 0 | 0 / 0 |
//!
//! The calls that are neither are hiss's own: the responder's constructor
//! asks the provider for its static's public key, and `write_msg1` asks for
//! its static's public key, generates the ephemeral and asks for the
//! ephemeral's public key. Ruling 292's cost list names the message-1 read,
//! `complete` and message 2; it does not list the constructor's call, and
//! whether the KEM cost table will is still open. A message of the wrong
//! length makes no provider call at all (see `read_msg1_intro`).
//!
//! **Unattested name**: the seam's shape is ruling 291 open point 2's, which
//! the maintainer has not ruled. This is a crate-private shape that changes
//! no public item.

// Ruling 222's form: the seam's only callers are tests until the endpoint
// core drives a KEM handshake, so the lint stays live in the test build.
#![cfg_attr(not(test), allow(dead_code))]

use std::num::NonZeroU64;

use hiss::curve::Curve;
use hiss::noise::{Claimed, HandshakeError};
use hiss::provider::{CryptoKeyProvider, KemProvider};

use super::kem_suite::KemChannel;
use crate::constants;

/// A KEM suite's static public key: the parameter set's encapsulation key,
/// whose encoding mac1 keys on.
pub(crate) type KemPublicKeyFor<K> = <<K as KemChannel>::Kem as Curve>::PublicKey;

/// The private-key handle provider `P` mints for suite `K`'s parameter set.
pub(crate) type KemPrivateKeyFor<K, P> =
    <P as CryptoKeyProvider<<K as KemChannel>::Kem>>::PrivateKey;

/// The initiator's static as message 1 claims it, as hiss hands it over: a
/// `Claimed` value. Read only through `unverified()`, and only to refuse,
/// until the session is confirmed (ruling 291).
pub(crate) type ClaimedStatic<K> = Claimed<KemPublicKeyFor<K>>;

/// Message 1's 12-byte payload (§5.2's timestamp) as a hiss `Claimed`: it
/// is the claimed initiator's word until the session is confirmed (ruling
/// 291).
pub(crate) type ClaimedPayload = Claimed<[u8; constants::MSG1_PAYLOAD_LEN]>;

/// The KEM family's handshake ladder, pqIK's or pqIKpsk1's. Stamped by the
/// KEM declaration macros, never implemented by hand.
///
/// Every verb is one hiss call (two for the responder's split); a `Vec<u8>`
/// return carries the Noise message only, which the caller cuts into
/// fragments (ruling 289). No bound in this trait asks for `Send` or `Sync`.
pub(crate) trait KemHandshake: KemChannel {
    /// The initiator before message 1: hiss's `PqIKInitiatorMsg1<P>` or
    /// `PqIKpsk1InitiatorMsg1<P>`.
    type Initiator<P: KemProvider<Self::Kem>>;
    /// The initiator after message 1, waiting for message 2: hiss's
    /// `…InitiatorMsg2<P>`.
    type InitiatorSent<P: KemProvider<Self::Kem>>;
    /// The responder before message 1: hiss's `…ResponderMsg1<P>`.
    type Responder<P: KemProvider<Self::Kem>>;
    /// The responder suspended inside message 1, its one decapsulation paid
    /// and the initiator's static revealed as a claim: hiss's
    /// `…ResponderMsg1Intro<P>`. It still holds our static's private-key
    /// handle, and keeps it until message 2 is written or it is dropped.
    type Msg1Intro<P: KemProvider<Self::Kem>>;
    /// The responder after message 1 is fully read: hiss's
    /// `…ResponderMsg2<P>`.
    type ResponderRead<P: KemProvider<Self::Kem>>;

    /// `()` on pqIK, `hiss::psk::Psk` on pqIKpsk1 (ruling 280's shape for
    /// the DH suites, kept for the KEM ones).
    type Psk;

    /// hiss's `Transport<M>`: **the initiator's** transport after message 2,
    /// with the responder proven. The responder never holds one (see
    /// [`into_unverified_halves`](KemHandshake::into_unverified_halves)).
    type Transport;
    /// hiss's `PendingTransport<M>`: the responder after message 2, its
    /// initiator still a claim.
    type Pending;
    /// The sealing datagram half: hiss's `DatagramSend<M>`.
    type Seal;
    /// The opening datagram half: hiss's `DatagramRecv<M>`.
    type Open;

    /// Begin an initiation toward a responder whose static is
    /// `remote_static`. hiss's `initiator`; makes no provider call.
    fn initiator<P: KemProvider<Self::Kem>>(
        provider: P,
        prologue: &[u8],
        remote_static: KemPublicKeyFor<Self>,
    ) -> Self::Initiator<P>;

    /// Write message 1, carrying `payload`: hiss's `write_message_1`. Four
    /// provider calls: our static's public key, the ephemeral's generation
    /// and its public key, and one encapsulation to the responder's static.
    /// `psk` is `&()` on pqIK; on pqIKpsk1 it keys the message's tail.
    fn write_msg1<P: KemProvider<Self::Kem>>(
        state: Self::Initiator<P>,
        static_key: KemPrivateKeyFor<Self, P>,
        psk: &Self::Psk,
        payload: &[u8; constants::MSG1_PAYLOAD_LEN],
    ) -> Result<(Vec<u8>, Self::InitiatorSent<P>), HandshakeError>;

    /// Read message 2 and complete with the responder proven: hiss's
    /// `read_message_2`. A genuine message 2 costs two decapsulations, with
    /// our ephemeral then with our static; a forged one costs only the
    /// first, because its sealed second ciphertext does not open and our
    /// static is never used. A provider fault is
    /// `HandshakeError::Crypto` and ends this attempt: the state is taken
    /// by value, so the next attempt starts from a fresh message 1 (ruling
    /// 293).
    ///
    /// A `msg2` whose length is not the suite's `MSG2_LEN` is
    /// `HandshakeError::MessageTooShort`, returned before hiss is called,
    /// so it makes no provider call.
    fn read_msg2<P: KemProvider<Self::Kem>>(
        state: Self::InitiatorSent<P>,
        msg2: &[u8],
    ) -> Result<Self::Transport, HandshakeError>;

    /// Begin a responder handshake on our static: hiss's `responder`. No
    /// encapsulation or decapsulation, but one provider call: hiss asks for
    /// our static's public key, once per handshake attempt.
    fn responder<P: KemProvider<Self::Kem>>(
        provider: P,
        prologue: &[u8],
        static_key: KemPrivateKeyFor<Self, P>,
    ) -> Result<Self::Responder<P>, HandshakeError>;

    /// Read message 1 as far as the initiator's claimed static: hiss's
    /// `read_message_1_intro`. Exactly one provider call, the decapsulation
    /// with our static, paid before the claimed identity is known.
    ///
    /// A provider fault in that decapsulation is `HandshakeError::Crypto`;
    /// anything about the message's bytes is another variant (hiss's
    /// documented mapping, ruling 293). Either way the state is consumed,
    /// so a retry is a fresh
    /// [`responder`](KemHandshake::responder) and one more decapsulation
    /// (ruling 293).
    ///
    /// A `msg1` whose length is not the suite's `MSG1_LEN` is
    /// `HandshakeError::MessageTooShort`, returned before hiss is called,
    /// so it makes no provider call: the classical stamp's rule.
    fn read_msg1_intro<P: KemProvider<Self::Kem>>(
        state: Self::Responder<P>,
        msg1: &[u8],
    ) -> Result<(ClaimedStatic<Self>, Self::Msg1Intro<P>), HandshakeError>;

    /// Finish reading message 1 and return its payload, still a claim:
    /// hiss's `complete`. Makes no provider call. `psk` is `&()` on pqIK; on
    /// pqIKpsk1 a PSK other than the initiator's fails here, on the tail's
    /// tag, which shows only that message 1 was written with this PSK.
    fn complete<P: KemProvider<Self::Kem>>(
        mid: Self::Msg1Intro<P>,
        psk: &Self::Psk,
    ) -> Result<(ClaimedPayload, Self::ResponderRead<P>), HandshakeError>;

    /// Write message 2: hiss's `write_message_2`. Two encapsulations, one
    /// to the initiator's ephemeral and one to its claimed static, and no
    /// other provider call. Ends in [`Pending`](KemHandshake::Pending).
    fn write_msg2<P: KemProvider<Self::Kem>>(
        state: Self::ResponderRead<P>,
    ) -> Result<(Vec<u8>, Self::Pending), HandshakeError>;

    /// The responder's split: hiss's `PendingTransport::into_unverified`,
    /// then `into_datagram_with_epoch(epoch_size)`, in one expression
    /// (ruling 291). The halves it returns are the session's, but its
    /// initiator is unproven until confirmation, which ruling 290 defines
    /// (and ruling 291 restates) as the first record from the initiator
    /// that opens under the responder's receive half and is marked fresh by
    /// §7.2's replay window. Taking confirmation is the endpoint core's, not
    /// this seam's.
    ///
    /// Nothing here can release a claim: the datagram halves have no
    /// `vouch`, and the transport they are split from, having passed
    /// through `into_unverified`, belongs to no handshake, so its `vouch`
    /// would refuse every claim with `UnrelatedClaim` (ruling 291).
    fn into_unverified_halves(
        pending: Self::Pending,
        epoch_size: NonZeroU64,
    ) -> (Self::Seal, Self::Open);

    /// The initiator's split: hiss's
    /// `Transport::into_datagram_with_epoch(epoch_size)`, as the classical
    /// stamp splits its transport. There is no non-ratcheting split here:
    /// slither never uses one.
    fn into_datagram(
        transport: Self::Transport,
        epoch_size: NonZeroU64,
    ) -> (Self::Seal, Self::Open);

    /// The counter the next successful [`seal`](KemHandshake::seal) will
    /// use: hiss's `DatagramSend::next_counter`.
    fn next_counter(seal: &Self::Seal) -> u64;

    /// The session id, the same on both halves and at the peer: hiss's
    /// `DatagramSend::session_id`.
    fn session_id(seal: &Self::Seal) -> &hiss::noise::SessionId;

    /// Seal one record under the next counter: hiss's
    /// `DatagramSend::encrypt_next`. Returns the counter used and the
    /// number of bytes written.
    fn seal(
        seal: &mut Self::Seal,
        ad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), HandshakeError>;

    /// Open one record at `counter`: hiss's `DatagramRecv::decrypt_at`. A
    /// record that fails to open leaves the receive half usable.
    fn open(
        open: &mut Self::Open,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HandshakeError>;
}
