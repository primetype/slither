//! How a KEM suite maps onto the handshake traits, and the crate-private
//! type aliases its tests use.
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
//! `P: KemProvider` (the seven provider-consuming verbs). This module holds
//! only type aliases and, under `cfg(test)`, an alias trait with no items
//! of its own that the crate's KEM tests are bounded on.
//!
//! # How it differs from the DH family
//!
//! * **Every ladder verb's provider bound is `KemProvider`**, where the DH
//!   suite's is `DhProvider`; the rungs on `Handshake` are bounded by
//!   `CryptoKeyProvider`, which both families share.
//! * **The responder's claims stay hiss `Claimed` values.** On a KEM suite
//!   `Handshake::ClaimedStatic` is [`ClaimedStatic`] and
//!   `Handshake::ClaimedPayload` is [`ClaimedPayload`]. Before
//!   confirmation a claim may be used only to refuse, and nothing lasting
//!   is written on it. Nothing in this module releases a claim.
//! * **The responder never holds a hiss `Transport`.** hiss's
//!   `write_message_2` ends the responder's handshake in a
//!   `PendingTransport` (`Handshake::Pending`, which is also its
//!   `ResponderEnd`). slither takes
//!   `PendingTransport::into_unverified()` and splits the result into the
//!   datagram halves at once, without hiss's `confirm`;
//!   `Handshake::into_unverified_halves` does both in one
//!   expression, so the unverified transport, whose `remote_static()` would
//!   return the claimed key as though it were the peer's, never exists
//!   outside it. `Handshake::Transport` is the initiator's alone: its
//!   responder is proven when message 2 opens. The two are kept apart
//!   because no type reached before confirmation may say the initiator is
//!   proven, and `ByFamily`'s witnesses, read off
//!   the suite's sealed family, make the DH arm uninhabited on a KEM
//!   suite. This module calls none of hiss's
//!   `confirm`, `vouch` or `remote_static`.
//! * **No `Send` bound and no `Sync` bound**, on the traits, their
//!   associated types or any provider they are generic over: the identity
//!   seam's rule of no `Send` bound (see the [`crate::identity`] module
//!   documentation) holds here too. A consumer's provider type owes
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
//! ephemeral's public key. A message of the wrong length makes no provider
//! call at all (see `read_msg1_intro`).

// Everything below serves only the crate's tests: the KEM suite macros
// name the suite traits directly, so the library itself uses none of it.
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
/// confirmed.
#[cfg(test)]
pub(crate) type ClaimedStatic<K> = Claimed<KemPublicKeyFor<K>>;

/// Message 1's 12-byte payload (the timestamp) as a hiss `Claimed`, a
/// KEM suite's `Handshake::ClaimedPayload`: it is the claimed
/// initiator's word until the session is confirmed.
#[cfg(test)]
pub(crate) type ClaimedPayload = Claimed<[u8; constants::MSG1_PAYLOAD_LEN]>;

/// A test-only **alias** with no items of its own: a KEM
/// suite of the public traits, with the outputs a KEM suite macro emits,
/// steps for the two providers the KEM tests use (code generic over the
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
