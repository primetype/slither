//! Rulings 291 and 292 — the KEM family's handshake seam (crate-private
//! helpers; the seam itself is now the public traits).
//!
//! `hiss::noise!` emits a KEM
//! pattern's transitions as *inherent* methods on per-state types
//! (`PqIKInitiatorMsg1<P>`, `PqIKResponderMsg1Intro<P>`, and so on). Every
//! [`kem_channel!`](super::kem_suite::kem_channel) and
//! [`kem_channel_psk!`](super::kem_suite::kem_channel_psk) declaration
//! routes them through the **same** public traits a DH suite implements:
//! [`Channel`](crate::packet::Channel), the session trait
//! [`SessionKeys`](crate::packet::SessionKeys),
//! [`Handshake`](crate::packet::Handshake) (the rungs, the PSK type, the
//! outputs and the splits) and
//! [`HandshakeSteps<P>`](crate::packet::HandshakeSteps) for every
//! `P: KemProvider` (the seven provider-consuming verbs). Slice 2's
//! separate crate-private ladder trait no longer exists. What remains in
//! this module is a set of type aliases and, under `cfg(test)`, an alias
//! trait with no items of its own that slice 2's tests are bounded on.
//!
//! # How it differs from the DH family
//!
//! * **Every ladder verb's provider bound is `KemProvider`**, where the DH
//!   stamp's is `DhProvider`; the rungs on `Handshake` are bounded by
//!   `CryptoKeyProvider`, which both families share.
//! * **The responder's claims stay hiss `Claimed` values.** On a KEM suite
//!   `Handshake::ClaimedStatic` is [`ClaimedStatic`] and
//!   `Handshake::ClaimedPayload` is [`ClaimedPayload`]. Ruling 290:
//!   before confirmation a claim may be used only to refuse, and nothing
//!   lasting is written on it. Ruling 291 recommends, and the maintainer
//!   has not yet decided, that such a read go through
//!   `Claimed::unverified()`. Nothing in this seam releases a claim.
//! * **The responder never holds a hiss `Transport`.** hiss's
//!   `write_message_2` ends the responder's handshake in a
//!   `PendingTransport` (`Handshake::Pending`, which is also its
//!   `ResponderEnd`). Ruling 291 has slither take
//!   `PendingTransport::into_unverified()` and split the result into the
//!   datagram halves at once, without hiss's `confirm`;
//!   `Handshake::into_unverified_halves` does both in one
//!   expression, so the unverified transport, whose `remote_static()` would
//!   return the claimed key as though it were the peer's, never exists
//!   outside it. `Handshake::Transport` is the initiator's alone: its
//!   responder is proven when message 2 opens. Ruling 292 item 3 is the
//!   reason the two are kept apart: no type reached before confirmation may
//!   say the initiator is proven, and `ByFamily`'s witnesses, read off
//!   the suite's sealed family, make the DH arm uninhabited on a KEM
//!   suite. This seam calls none of hiss's
//!   `confirm`, `vouch` or `remote_static`.
//! * **No `Send` bound and no `Sync` bound**, on the traits, their
//!   associated types or any provider they are generic over: the identity
//!   seam's rule of no `Send` bound, stated in `src/identity.rs`'s module
//!   documentation ("No `Send`, deliberately"), holds here too. Ruling 291
//!   refers to that rule: hiss-apple's provider is `Send` and `Sync`, which
//!   the rule neither requires nor forbids. A consumer's provider type owes
//!   neither; hiss itself requires the provider's error type to be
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
//! | [`initiator`](crate::packet::HandshakeSteps::initiator) | 0 | 0 / 0 |
//! | [`write_msg1`](crate::packet::HandshakeSteps::write_msg1) | 4 | 1 / 0 |
//! | [`responder`](crate::packet::HandshakeSteps::responder) | 1 | 0 / 0 |
//! | [`read_msg1_intro`](crate::packet::HandshakeSteps::read_msg1_intro) | 1 | 0 / 1 |
//! | [`complete`](crate::packet::HandshakeSteps::complete) | 0 | 0 / 0 |
//! | [`write_msg2`](crate::packet::HandshakeSteps::write_msg2) | 2 | 2 / 0 |
//! | [`read_msg2`](crate::packet::HandshakeSteps::read_msg2), genuine message 2 | 2 | 0 / 2 |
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
//! **Unattested names**: the seam's shape is the form ruling 308 answer 6
//! adopted, two new traits (the session trait, [`SessionKeys`], and a step
//! trait parameterised by the key provider, [`HandshakeSteps<P>`]), with
//! additions the maintainer has not ruled: the family item and the two
//! one-datagram length constants on `Channel`, the KEM outputs staying
//! hiss's `Claimed` and `PendingTransport`, and the classical-only
//! `Proven` rung. Every name is a working name.
//!
//! [`SessionKeys`]: crate::packet::SessionKeys
//! [`HandshakeSteps<P>`]: crate::packet::HandshakeSteps

// Everything below serves only the crate's tests: the KEM stamps name the
// suite traits directly, so the library itself uses none of it.
#[cfg(test)]
use hiss::curve::Curve;
#[cfg(test)]
use hiss::noise::Claimed;

#[cfg(test)]
use super::kem_suite::KemChannel;
#[cfg(test)]
use crate::constants;

/// A KEM suite's static public key: the parameter set's encapsulation key,
/// whose encoding mac1 keys on.
#[cfg(test)]
pub(crate) type KemPublicKeyFor<K> = <<K as KemChannel>::Kem as Curve>::PublicKey;

/// The initiator's static as message 1 claims it, as hiss hands it over: a
/// `Claimed` value, and a KEM suite's `Handshake::ClaimedStatic`. Read
/// only through `unverified()`, and only to refuse, until the session is
/// confirmed (ruling 291).
#[cfg(test)]
pub(crate) type ClaimedStatic<K> = Claimed<KemPublicKeyFor<K>>;

/// Message 1's 12-byte payload (§5.2's timestamp) as a hiss `Claimed`, a
/// KEM suite's `Handshake::ClaimedPayload`: it is the claimed
/// initiator's word until the session is confirmed (ruling 291).
#[cfg(test)]
pub(crate) type ClaimedPayload = Claimed<[u8; constants::MSG1_PAYLOAD_LEN]>;

/// A test-only **alias** with no items of its own: a KEM
/// suite of the public traits, with the outputs a KEM stamp emits, ladders
/// for the two providers slice 2's tests use (code generic over the
/// suite needs one `HandshakeSteps` bound per provider type), and nothing
/// else. Blanket-implemented; it is not a ladder.
#[cfg(test)]
pub(crate) trait KemHandshake:
    KemChannel<Kem: crate::identity::kem::SoftwareKem>
    + crate::packet::Handshake<
        ClaimedStatic = ClaimedStatic<Self>,
        ClaimedPayload = ClaimedPayload,
        ResponderEnd = <Self as crate::packet::Handshake>::Pending,
    > + crate::packet::HandshakeSteps<crate::identity::kem::SoftwareKemProvider>
    + crate::packet::HandshakeSteps<
        crate::testutil::kem::CountingKemProvider<crate::identity::kem::SoftwareKemProvider>,
    >
{
}

#[cfg(test)]
impl<S> KemHandshake for S where
    S: KemChannel<Kem: crate::identity::kem::SoftwareKem>
        + crate::packet::Handshake<
            ClaimedStatic = ClaimedStatic<S>,
            ClaimedPayload = ClaimedPayload,
            ResponderEnd = <S as crate::packet::Handshake>::Pending,
        > + crate::packet::HandshakeSteps<crate::identity::kem::SoftwareKemProvider>
        + crate::packet::HandshakeSteps<
            crate::testutil::kem::CountingKemProvider<crate::identity::kem::SoftwareKemProvider>,
        >
{
}
