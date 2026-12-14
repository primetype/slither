//! The first-contact cores' shared helpers and the deferred provider:
//! `draw_index` (`docs/spec/01-packets.md` PKT-2), `datagram_total`
//! (`docs/spec/16-first-contact.md` FX-5), and `DeferredProvider`, the
//! provider cell a responder's handshake state is built on before its
//! identity is opened.
//!
//! Written from the specification, not from the code under test. Every
//! expected value is a literal from the chapter's tables or a value the test
//! derives itself from the same seeded stream. Each test's comment names
//! the specification item it checks and the broken implementation it exists
//! to turn red.

use std::collections::HashSet;
use std::num::NonZeroU64;

use hiss::provider::{CryptoKeyProvider, KemProvider};
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use super::test_identity::{FxProviderFault, FxTestIdentity, FxTestProvider};
use super::{datagram_total, draw_index};
use crate::constants::{PROLOGUE, REKEY_EPOCH_MSGS};
use crate::first_contact::{DeferredError, DeferredProvider, FirstContactSteps, FirstContactSuite};
use crate::identity::Identity;
use crate::identity::kem::SoftwareKem;
use crate::packet::HandshakeSteps;
use crate::packet::kem_handshake::KemHandshake;
use crate::testutil::kem::KemFault;

mod pq768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod pq1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx768 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx1024 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}

// ═══════════════════════════════════════════════════════════════════════
// draw_index (PKT-2)
// ═══════════════════════════════════════════════════════════════════════

/// PKT-2: an index is random and nonzero. 10 000 draws with nothing taken
/// never return 0, and are not all one value. Broken: a draw that can
/// return 0, or a constant.
#[test]
fn draw_index_never_returns_zero() {
    let mut rng = ChaCha20Rng::from_seed([0x71; 32]);
    let mut seen = HashSet::new();
    for _ in 0..10_000 {
        let v = draw_index(&mut rng, |_| false);
        assert_ne!(v, 0);
        seen.insert(v);
    }
    assert!(
        seen.len() > 9_990,
        "the draws are not random: {} distinct",
        seen.len()
    );
}

/// PKT-2: an index is distinct from every index in use. With the first
/// 1 000 values of a seed's stream taken, 10 000 draws from a fresh
/// generator on the same seed (whose first 1 000 draws are exactly the
/// taken set) return neither a taken value nor 0. Broken: a draw that
/// ignores the predicate.
#[test]
fn draw_index_avoids_taken_values() {
    let seed = [0x72; 32];
    let mut stream = ChaCha20Rng::from_seed(seed);
    let taken: HashSet<u32> = (0..1_000).map(|_| stream.next_u32()).collect();
    assert_eq!(taken.len(), 1_000);

    let mut rng = ChaCha20Rng::from_seed(seed);
    for _ in 0..10_000 {
        let v = draw_index(&mut rng, |v| taken.contains(&v));
        assert_ne!(v, 0);
        assert!(!taken.contains(&v), "{v:#010x} is taken");
    }
}

/// PKT-2: a zero or a taken draw is drawn again, not mapped to a nearby
/// value. The generator is put at a word of its stream that is 0 (seed
/// `[0x15; 32]`, word 648 451 343, found by search); the test first reads
/// the stream there itself: 0, then a, then b. With nothing taken the draw
/// is a; with a taken it is b. Broken: `max(v, 1)`, `v | 1`, `v + 1` on a
/// collision, or any draw that does not take the next value of the stream.
#[test]
fn draw_index_redraws_rather_than_maps() {
    const ZERO_AT: u128 = 648_451_343;
    let mut rng = ChaCha20Rng::from_seed([0x15; 32]);
    rng.set_word_pos(ZERO_AT);

    // The premise, read from a copy of the generator.
    let mut probe = rng.clone();
    let stream = [probe.next_u32(), probe.next_u32(), probe.next_u32()];
    assert_eq!(stream, [0, 0x7d2b_e4a4, 0x1def_bbff]);
    let (a, b) = (stream[1], stream[2]);

    let mut r = rng.clone();
    assert_eq!(draw_index(&mut r, |_| false), a, "a zero draw is redrawn");

    let mut r = rng.clone();
    assert_eq!(draw_index(&mut r, |v| v == a), b, "a taken draw is redrawn");
}

// ═══════════════════════════════════════════════════════════════════════
// datagram_total (FX-5)
// ═══════════════════════════════════════════════════════════════════════

/// FX-5(1)'s totals: a message's bytes on the wire, its length plus one
/// overhead per fragment. Also both sides of a count step: 1177 B over the
/// 23-byte overhead is one fragment (1200 B) and 1178 B is two (1224 B).
/// Broken: a total with one overhead per message, or the count off by one.
#[test]
fn datagram_totals_are_fx5s() {
    assert_eq!(datagram_total(1200, 23), 1246);
    assert_eq!(datagram_total(2304, 27), 2358);
    assert_eq!(datagram_total(2320, 27), 2374);
    assert_eq!(datagram_total(1120, 27), 1147);
    assert_eq!(datagram_total(1584, 23), 1630);
    assert_eq!(datagram_total(3168, 27), 3249);
    assert_eq!(datagram_total(3184, 27), 3265);
    assert_eq!(datagram_total(1600, 27), 1654);

    assert_eq!(datagram_total(1177, 23), 1200);
    assert_eq!(datagram_total(1178, 23), 1224);
    assert_eq!(datagram_total(1173, 27), 1200);
    assert_eq!(datagram_total(1174, 27), 1228);
}

// ═══════════════════════════════════════════════════════════════════════
// DeferredProvider
// ═══════════════════════════════════════════════════════════════════════

/// FX-2(4)'s prologue for the context `b"abc"`, written out.
const PROLOGUE_ABC: [u8; 12] = [
    0x73, 0x6c, 0x69, 0x74, 0x68, 0x65, 0x72, 0x01, 0x03, 0x61, 0x62, 0x63,
];

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(REKEY_EPOCH_MSGS).expect("the epoch length is not zero")
}

fn secret() -> Psk {
    Psk::from_bytes([0x5e; 32])
}

/// The fixture's own premise.
#[test]
fn the_prologue_fixture_is_the_specified_layout() {
    let mut p = PROLOGUE.to_vec();
    p.push(3);
    p.extend_from_slice(b"abc");
    assert_eq!(p, PROLOGUE_ABC);
}

/// An empty deferred provider answers every method with NotOpened and
/// reaches nothing; once filled, every call forwards to the filled provider
/// (its counter moves) and the filled provider's errors come back as
/// Provider. Broken: an empty cell that panics, answers from a default
/// provider, or a filled cell that swallows the inner error.
fn deferred_forwards<S>()
where
    S: KemHandshake<Kem: SoftwareKem> + HandshakeSteps<FxTestProvider>,
{
    let id = FxTestIdentity::<S>::seeded([0x81; 32]);
    let peer = id.public_static().clone();
    // A key handle and a ciphertext to hand the methods.
    let (mut real, key) = id.open().expect("opens");
    let (ct, _ss) = KemProvider::<S::Kem>::encapsulate(&mut real, &peer).expect("encapsulates");
    let before = id.counter().calls();

    let mut d = DeferredProvider::<FxTestProvider>::empty();
    assert!(matches!(
        CryptoKeyProvider::<S::Kem>::public_key(&d, &key),
        Err(DeferredError::NotOpened)
    ));
    assert!(matches!(
        CryptoKeyProvider::<S::Kem>::generate_static_key(&mut d),
        Err(DeferredError::NotOpened)
    ));
    assert!(matches!(
        CryptoKeyProvider::<S::Kem>::generate_ephemeral_key(&mut d),
        Err(DeferredError::NotOpened)
    ));
    assert!(matches!(
        KemProvider::<S::Kem>::encapsulate(&mut d, &peer),
        Err(DeferredError::NotOpened)
    ));
    assert!(matches!(
        KemProvider::<S::Kem>::decapsulate(&d, &key, &ct),
        Err(DeferredError::NotOpened)
    ));
    assert_eq!(
        id.counter().calls(),
        before,
        "an empty cell reaches nothing"
    );

    let (fill, _key2) = id.open().expect("opens");
    d.fill(fill);
    let read = CryptoKeyProvider::<S::Kem>::public_key(&d, &key).expect("forwards");
    assert_eq!(read.as_ref(), peer.as_ref());
    assert!(CryptoKeyProvider::<S::Kem>::generate_ephemeral_key(&mut d).is_ok());
    let (ct2, _) = KemProvider::<S::Kem>::encapsulate(&mut d, &peer).expect("forwards");
    assert!(KemProvider::<S::Kem>::decapsulate(&d, &key, &ct2).is_ok());
    assert_eq!(id.counter().calls(), before + 4, "four calls forwarded");
    assert_eq!(id.counter().encaps(), 2);
    assert_eq!(id.counter().decaps(), 1);

    id.counter().fail_next_encaps(1);
    assert!(matches!(
        KemProvider::<S::Kem>::encapsulate(&mut d, &peer),
        Err(DeferredError::Provider(FxProviderFault::Inner(
            KemFault::Injected
        )))
    ));
}

#[test]
fn deferred_provider_forwards_only_when_filled_768() {
    deferred_forwards::<pq768::Suite>();
}

#[test]
fn deferred_provider_forwards_only_when_filled_1024() {
    deferred_forwards::<pq1024::Suite>();
}

/// The deciding case for building a responder before its identity is
/// opened: a responder on an EMPTY deferred provider reads a genuine
/// message 1 (FX-3(6): no KEM operation, so hiss makes no provider call);
/// the cell is then filled with the identity's provider, message 2 is
/// written with the static key the same open returned, and the handshake
/// completes, each side reading the other's static key. The control: an
/// initiator on an empty cell fails message 1 with NotOpened, so the empty
/// cell does fail a step that needs it. Broken: a hiss or a step that
/// touches the provider before message 2, or a deferred provider whose
/// clone does not share the cell.
fn responder_reads_message_1_before_open<S, F>()
where
    S: KemHandshake<Kem: SoftwareKem> + HandshakeSteps<FxTestProvider>,
    F: FirstContactSuite<Kem = S::Kem>
        + FirstContactSteps<FxTestProvider>
        + FirstContactSteps<DeferredProvider<FxTestProvider>>,
    F::RemoteStatic: PartialEq + ::core::fmt::Debug,
{
    let ini = FxTestIdentity::<S>::seeded([0x91; 32]);
    let rsp = FxTestIdentity::<S>::seeded([0x92; 32]);
    let secret = secret();

    // The control.
    let empty = DeferredProvider::<FxTestProvider>::empty();
    let i0 =
        <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::initiator(empty, &PROLOGUE_ABC);
    match <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::write_msg1(i0, &secret) {
        Ok(_) => panic!("message 1 was written on an empty provider"),
        Err(hiss::noise::HandshakeError::Crypto(src)) => assert!(
            src
                .downcast_ref::<DeferredError<
                    FxProviderFault<
                        KemFault<
                            <crate::identity::kem::SoftwareKemProvider as CryptoKeyProvider<
                                S::Kem,
                            >>::Error,
                        >,
                    >,
                >>()
                .is_some_and(|e| matches!(e, DeferredError::NotOpened)),
            "the empty cell's error is NotOpened"
        ),
        Err(other) => panic!("expected the provider's error, got {other:?}"),
    }

    // The initiator runs on an opened identity.
    let (ip, ikey) = ini.open().expect("opens");
    let i = <F as FirstContactSteps<FxTestProvider>>::initiator(ip, &PROLOGUE_ABC);
    let (m1, i) =
        <F as FirstContactSteps<FxTestProvider>>::write_msg1(i, &secret).expect("message 1");

    // The responder is built on an empty cell; a clone keeps a handle on it.
    let cell = DeferredProvider::<FxTestProvider>::empty();
    let r = <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::responder(
        cell.clone(),
        &PROLOGUE_ABC,
    );
    let r = <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::read_msg1(r, &m1, &secret)
        .expect("message 1 is read with the cell still empty");
    assert_eq!(
        rsp.opens(),
        0,
        "the identity is not opened to read message 1"
    );

    // Now the identity is opened, and the cell filled.
    let (rp, rkey) = rsp.open().expect("opens");
    cell.fill(rp);
    let (m2, r) = <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::write_msg2(r, rkey)
        .expect("message 2 is written through the filled cell");
    assert_eq!(
        rsp.counter().encaps(),
        1,
        "message 2's encapsulation went through"
    );

    let (claimed_r, i) =
        <F as FirstContactSteps<FxTestProvider>>::read_msg2(i, &m2).expect("message 2");
    assert_eq!(&claimed_r, rsp.public_static());
    let (m3, i) = <F as FirstContactSteps<FxTestProvider>>::write_msg3(i, ikey).expect("message 3");
    let (claimed_i, r) =
        <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::read_msg3(r, &m3)
            .expect("message 3");
    assert_eq!(&claimed_i, ini.public_static());
    let (m4, _rs, _ro) =
        <F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::write_msg4(r, epoch())
            .expect("message 4");
    let (proven_r, _is, _io) =
        <F as FirstContactSteps<FxTestProvider>>::read_msg4(i, &m4, epoch()).expect("message 4");
    assert_eq!(&proven_r, rsp.public_static());

    // FX-3(6): the responder made two encapsulations and one
    // decapsulation, all through the cell.
    assert_eq!(rsp.counter().encaps(), 2);
    assert_eq!(rsp.counter().decaps(), 1);
}

#[test]
fn a_responder_reads_message_1_before_its_identity_opens_768() {
    responder_reads_message_1_before_open::<pq768::Suite, fx768::Fx>();
}

#[test]
fn a_responder_reads_message_1_before_its_identity_opens_1024() {
    responder_reads_message_1_before_open::<pq1024::Suite, fx1024::Fx>();
}
