//! Acceptance tests for the KEM handshake seam: the crate-private
//! `KemHandshake` stamp over hiss's pqIK and pqIKpsk1 state machines, the
//! software KEM identity, and the counting KEM test provider (rulings 288,
//! 291, 292, 293, 296, 298 and 303).
//!
//! The doc comments quote the rulings each test pins. Every expected
//! count is a literal; nothing is asserted against a formula the
//! implementation uses.
//!
//! Deterministic throughout: seeded `ChaCha20Rng` only, no clock, no sleep,
//! no network, no file access beyond `include_str!`.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::num::NonZeroU64;

use hiss::curve::mlkem::Error as MlKemError;
use hiss::noise::{
    DatagramRecv, DatagramSend, HandshakeError, PendingTransport, Protocol, Transport,
};
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::constants;
use crate::identity::Identity;
use crate::identity::kem::{
    KemPrivateKeyOf, SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider,
};
use crate::packet::fragment::{chunk_offset, frame_init_frags, frame_resp_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::{ClaimedPayload, ClaimedStatic, KemHandshake, KemPublicKeyFor};
use crate::packet::{Handshake, HandshakeSteps, Mac1Key};
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider, KemCounter, KemFault};

// ═══════════════════════════════════════════════════════════════════════
// The suites: pqIK and pqIKpsk1 x {ML-KEM-768, ML-KEM-1024} x
// {(ChaChaPoly, BLAKE2b), (AES-GCM, SHA-512)}, one invocation per module
// (each stamps its own `PqIK` or `PqIKpsk1` machine).
// ═══════════════════════════════════════════════════════════════════════

mod ik1024_aes {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod ik1024_chacha {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk1024_aes {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod psk1024_chacha {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod ik768_aes {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod ik768_chacha {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk768_aes {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod psk768_chacha {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

type Ik1024Aes = ik1024_aes::Suite;
type Ik1024Chacha = ik1024_chacha::Suite;
type Psk1024Aes = psk1024_aes::Suite;
type Psk1024Chacha = psk1024_chacha::Suite;
type Ik768Aes = ik768_aes::Suite;
type Ik768Chacha = ik768_chacha::Suite;
type Psk768Aes = psk768_aes::Suite;
type Psk768Chacha = psk768_chacha::Suite;

// ═══════════════════════════════════════════════════════════════════════
// Literals and helpers
// ═══════════════════════════════════════════════════════════════════════

/// The 12-byte message-1 payload every handshake here writes.
const PAYLOAD: [u8; constants::MSG1_PAYLOAD_LEN] = *b"kem-seam-s2!";

/// Associated data for every record sealed here (any fixed bytes do).
const AD: &[u8] = b"slither kem seam test ad";

/// The pqIKpsk1 PSK both ends share where a test does not say otherwise.
/// Not all-zero: a mutation that hard-codes a zero PSK must not agree
/// with it by accident.
const SHARED_PSK: [u8; 32] = [7; 32];

/// Initiator and responder identity seeds: distinct, so the two statics
/// differ.
const INI_SEED: [u8; 32] = [0x11; 32];
const RES_SEED: [u8; 32] = [0x22; 32];

/// The initiator's sender index on `INIT_FRAG`, and the responder's on
/// `RESP_FRAG`: asymmetric byte patterns, so a swapped field shows.
const INI_INDEX: u32 = 0x0403_0201;
const RES_INDEX: u32 = 0x0807_0605;

/// The counting provider every `CountingKemIdentity` hands out.
type Cp = CountingKemProvider<SoftwareKemProvider>;

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(constants::REKEY_EPOCH_MSGS).expect("REKEY_EPOCH_MSGS is non-zero")
}

fn epoch_one() -> NonZeroU64 {
    NonZeroU64::new(1).expect("1 is non-zero")
}

fn shared_psk() -> Psk {
    Psk::from_bytes(SHARED_PSK)
}

/// `(calls, encaps, decaps)` of a counter, the shape every count literal
/// below is written in.
fn tri(c: &KemCounter) -> (u32, u32, u32) {
    (c.calls(), c.encaps(), c.decaps())
}

/// An identity's `open()`, which is infallible for every identity here.
fn open_id<I: Identity>(id: &I) -> (I::Provider, KemPrivateKeyOf<I>) {
    match id.open() {
        Ok(pair) => pair,
        Err(e) => panic!("KemIdentity::open failed: {e}"),
    }
}

/// The error of a result whose `Ok` side has no `Debug` (the GAT states
/// and `Claimed` values do not).
fn err_of<T>(r: Result<T, HandshakeError>, what: &str) -> HandshakeError {
    match r {
        Ok(_) => panic!("{what}: expected an error, got Ok"),
        Err(e) => e,
    }
}

/// Initiator side, up to message 1: open the identity, build the state
/// toward `to`, write message 1 with `PAYLOAD`.
fn begin<S, I>(
    ini: &I,
    to: &KemPublicKeyFor<S>,
    psk: &S::Psk,
) -> (Vec<u8>, S::InitiatorSent<I::Provider>)
where
    S: KemHandshake + crate::packet::HandshakeSteps<I::Provider>,
    I: Identity<Suite = S>,
{
    let (provider, key) = open_id(ini);
    let state = S::initiator(provider, constants::PROLOGUE, to.clone());
    S::write_msg1(state, key, psk, &PAYLOAD).expect("write_msg1")
}

/// Responder side, up to the staged read: open the identity, build the
/// responder, read message 1's intro.
fn intro<S, I>(res: &I, msg1: &[u8]) -> (ClaimedStatic<S>, S::Msg1Intro<I::Provider>)
where
    S: KemHandshake + crate::packet::HandshakeSteps<I::Provider>,
    I: Identity<Suite = S>,
{
    let (provider, key) = open_id(res);
    let state = S::responder(provider, constants::PROLOGUE, key).expect("responder");
    S::read_msg1_intro(state, msg1).expect("read_msg1_intro")
}

/// Responder side, from the staged read to the split halves.
fn finish<
    S: KemHandshake + crate::packet::HandshakeSteps<P>,
    P: hiss::provider::KemProvider<S::Kem>,
>(
    mid: S::Msg1Intro<P>,
    psk: &S::Psk,
) -> (ClaimedPayload, Vec<u8>, S::Seal, S::Open) {
    let (payload, read) = S::complete(mid, psk).expect("complete");
    let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
    let (seal, open) = S::into_unverified_halves(pending, epoch());
    (payload, msg2, seal, open)
}

/// Seal `plaintext` through the seam; returns the counter and the record.
fn seal_rec<S: KemHandshake>(seal: &mut S::Seal, plaintext: &[u8]) -> (u64, Vec<u8>) {
    let mut out = vec![0u8; plaintext.len() + S::AEAD_TAG_LEN];
    let (counter, n) = S::seal(seal, AD, plaintext, &mut out).expect("seal");
    out.truncate(n);
    (counter, out)
}

/// Open a record through the seam.
fn open_rec<S: KemHandshake>(
    open: &mut S::Open,
    counter: u64,
    record: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let mut out = vec![0u8; record.len()];
    let n = S::open(open, counter, AD, record, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Pass every `INIT_FRAG` datagram through the KEM gate: each must
/// classify as an `INIT_FRAG` from `sender`, carry a mac1 that verifies
/// under the recipient's key, and land at its chunk offset. Returns the
/// joined message 1.
fn join_init<S: KemHandshake>(dgrams: &[Vec<u8>], sender: u32, recipient: &Mac1Key) -> Vec<u8> {
    let mut joined = vec![0u8; S::MSG1_LEN];
    let mut seen = vec![false; S::INIT_FRAG_COUNT];
    let mut classified = 0usize;
    for d in dgrams {
        match classify_kem::<S>(d) {
            Some(KemInbound::InitFrag {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert_eq!(header.sender_index, sender, "INIT_FRAG sender index");
                assert!(
                    recipient.verify(preimage, mac1),
                    "INIT_FRAG mac1 under the recipient's key"
                );
                let i = usize::from(header.frag_index);
                assert!(i < S::INIT_FRAG_COUNT, "INIT_FRAG index in range");
                assert!(!seen[i], "INIT_FRAG {i} seen twice");
                seen[i] = true;
                let start = chunk_offset(S::MSG1_LEN, S::INIT_FRAG_COUNT, i);
                let end = chunk_offset(S::MSG1_LEN, S::INIT_FRAG_COUNT, i + 1);
                assert_eq!(chunk.len(), end - start, "INIT_FRAG {i} chunk length");
                joined[start..end].copy_from_slice(chunk);
                classified += 1;
            }
            other => panic!("an INIT_FRAG datagram did not classify as one: {other:?}"),
        }
    }
    assert_eq!(classified, S::INIT_FRAG_COUNT, "INIT_FRAGs classified");
    joined
}

/// `join_init`'s twin for `RESP_FRAG`: `sender` is the responder's index,
/// `receiver` the initiator's.
fn join_resp<S: KemHandshake>(
    dgrams: &[Vec<u8>],
    sender: u32,
    receiver: u32,
    recipient: &Mac1Key,
) -> Vec<u8> {
    let mut joined = vec![0u8; S::MSG2_LEN];
    let mut seen = vec![false; S::RESP_FRAG_COUNT];
    let mut classified = 0usize;
    for d in dgrams {
        match classify_kem::<S>(d) {
            Some(KemInbound::RespFrag {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert_eq!(header.sender_index, sender, "RESP_FRAG sender index");
                assert_eq!(header.receiver_index, receiver, "RESP_FRAG receiver index");
                assert!(
                    recipient.verify(preimage, mac1),
                    "RESP_FRAG mac1 under the recipient's key"
                );
                let i = usize::from(header.frag_index);
                assert!(i < S::RESP_FRAG_COUNT, "RESP_FRAG index in range");
                assert!(!seen[i], "RESP_FRAG {i} seen twice");
                seen[i] = true;
                let start = chunk_offset(S::MSG2_LEN, S::RESP_FRAG_COUNT, i);
                let end = chunk_offset(S::MSG2_LEN, S::RESP_FRAG_COUNT, i + 1);
                assert_eq!(chunk.len(), end - start, "RESP_FRAG {i} chunk length");
                joined[start..end].copy_from_slice(chunk);
                classified += 1;
            }
            other => panic!("a RESP_FRAG datagram did not classify as one: {other:?}"),
        }
    }
    assert_eq!(classified, S::RESP_FRAG_COUNT, "RESP_FRAGs classified");
    joined
}

// ═══════════════════════════════════════════════════════════════════════
// A full handshake completes through the seam, the fragment codec and
// the gate (ruling 291: the responder splits the `into_unverified`
// transport into the datagram halves)
// ═══════════════════════════════════════════════════════════════════════

/// One full handshake on suite `S` with both ends on `CountingKemIdentity`
/// (a `!Send` provider), every datagram through the gate. `frags` is the
/// literal `(INIT_FRAG, RESP_FRAG)` count of the parameter set.
fn drive<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk, frags: (usize, usize)) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let ini_mac1 = Mac1Key::derive(ini.public_static().as_ref());
    let res_mac1 = Mac1Key::derive(res.public_static().as_ref());

    // Initiator: message 1, framed on the responder's key.
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
    assert_eq!(msg1.len(), S::MSG1_LEN);
    let dgrams = frame_init_frags::<S>(INI_INDEX, &msg1, &res_mac1).expect("frame_init_frags");
    assert_eq!(dgrams.len(), frags.0, "INIT_FRAG datagrams written");
    let joined = join_init::<S>(&dgrams, INI_INDEX, &res_mac1);
    assert_eq!(joined, msg1, "joined message 1");

    // Responder: the staged read; the claim is a hiss `Claimed`.
    let (provider, key) = open_id(&res);
    let state = S::responder(provider, constants::PROLOGUE, key).expect("responder");
    let (claimed, mid) = S::read_msg1_intro(state, &joined).expect("read_msg1_intro");
    let claimed: hiss::noise::Claimed<_> = claimed;
    assert_eq!(
        claimed.unverified().as_ref(),
        ini.public_static().as_ref(),
        "the claimed static is the initiator's"
    );
    let (payload, read) = S::complete(mid, psk).expect("complete");
    assert_eq!(
        *payload.unverified(),
        PAYLOAD,
        "the claimed payload is the one written"
    );
    let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
    assert_eq!(msg2.len(), S::MSG2_LEN);
    let (mut r_seal, mut r_open) = S::into_unverified_halves(pending, epoch());

    // Message 2, framed on the initiator's key.
    let dgrams =
        frame_resp_frags::<S>(RES_INDEX, INI_INDEX, &msg2, &ini_mac1).expect("frame_resp_frags");
    assert_eq!(dgrams.len(), frags.1, "RESP_FRAG datagrams written");
    let joined = join_resp::<S>(&dgrams, RES_INDEX, INI_INDEX, &ini_mac1);
    assert_eq!(joined, msg2, "joined message 2");

    let transport = S::read_msg2(sent, &joined).expect("read_msg2");
    let (mut i_seal, mut i_open) = S::into_datagram(transport, epoch());
    assert_eq!(
        S::session_id(&i_seal),
        S::session_id(&r_seal),
        "session ids"
    );

    // Records both ways.
    let next = S::next_counter(&i_seal);
    let (counter, record) = seal_rec::<S>(&mut i_seal, b"first initiator record");
    assert_eq!(counter, next, "next_counter predicts the sealed counter");
    assert_eq!(counter, 0, "the first record seals at counter 0");
    assert_eq!(
        S::next_counter(&i_seal),
        1,
        "next_counter advances after a seal"
    );
    let opened = open_rec::<S>(&mut r_open, counter, &record)
        .expect("initiator record opens at the responder");
    assert_eq!(opened, b"first initiator record");

    let (counter, record) = seal_rec::<S>(&mut r_seal, b"first responder record");
    let opened = open_rec::<S>(&mut i_open, counter, &record)
        .expect("responder record opens at the initiator");
    assert_eq!(opened, b"first responder record");
}

/// ML-KEM-1024, pqIK, both pairs: 5 `INIT_FRAG`s and 3 `RESP_FRAG`s
/// (ruling 289's counts).
#[test]
fn kem_handshake_completes_through_the_seam_1024_ik() {
    drive::<Ik1024Aes>(&(), (5, 3));
    drive::<Ik1024Chacha>(&(), (5, 3));
}

/// ML-KEM-1024, pqIKpsk1, both pairs.
#[test]
fn kem_handshake_completes_through_the_seam_1024_ikpsk1() {
    drive::<Psk1024Aes>(&shared_psk(), (5, 3));
    drive::<Psk1024Chacha>(&shared_psk(), (5, 3));
}

/// ML-KEM-768, pqIK, both pairs: 3 `INIT_FRAG`s and 2 `RESP_FRAG`s.
#[test]
fn kem_handshake_completes_through_the_seam_768_ik() {
    drive::<Ik768Aes>(&(), (3, 2));
    drive::<Ik768Chacha>(&(), (3, 2));
}

/// ML-KEM-768, pqIKpsk1, both pairs.
#[test]
fn kem_handshake_completes_through_the_seam_768_ikpsk1() {
    drive::<Psk768Aes>(&shared_psk(), (3, 2));
    drive::<Psk768Chacha>(&shared_psk(), (3, 2));
}

// ═══════════════════════════════════════════════════════════════════════
// Each verb's provider calls (ruling 292)
// ═══════════════════════════════════════════════════════════════════════

/// Every step's cumulative `(calls, encaps, decaps)` on both roles.
fn costs<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let ic = ini.counter();
    let rc = res.counter();

    let (provider, key) = open_id(&ini);
    let state = S::initiator(provider, constants::PROLOGUE, res.public_static().clone());
    assert_eq!(tri(&ic), (0, 0, 0), "I after initiator()");
    let (msg1, sent) = S::write_msg1(state, key, psk, &PAYLOAD).expect("write_msg1");
    assert_eq!(tri(&ic), (4, 1, 0), "I after write_msg1");

    let (provider, key) = open_id(&res);
    assert_eq!(tri(&rc), (0, 0, 0), "R after open()");
    let state = S::responder(provider, constants::PROLOGUE, key).expect("responder");
    assert_eq!(tri(&rc), (1, 0, 0), "R after responder()");
    let (_claimed, mid) = S::read_msg1_intro(state, &msg1).expect("read_msg1_intro");
    assert_eq!(tri(&rc), (2, 0, 1), "R after read_msg1_intro");
    let (_payload, read) = S::complete(mid, psk).expect("complete");
    assert_eq!(tri(&rc), (2, 0, 1), "R after complete");
    let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
    assert_eq!(tri(&rc), (4, 2, 1), "R after write_msg2");
    let (_r_seal, mut r_open) = S::into_unverified_halves(pending, epoch());
    assert_eq!(tri(&rc), (4, 2, 1), "R after into_unverified_halves");

    assert_eq!(tri(&ic), (4, 1, 0), "I before read_msg2");
    let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
    assert_eq!(tri(&ic), (6, 1, 2), "I after read_msg2");
    let (mut i_seal, _i_open) = S::into_datagram(transport, epoch());

    let (counter, record) = seal_rec::<S>(&mut i_seal, b"costs");
    open_rec::<S>(&mut r_open, counter, &record).expect("first record opens");
    assert_eq!(tri(&ic), (6, 1, 2), "I after the first record");
    assert_eq!(tri(&rc), (4, 2, 1), "R after the first record");
}

/// Ruling 292 (L718): "the message-1 read costs one decapsulation (the
/// enclave operation), `complete` costs no provider call, the final verb
/// costs two software encapsulations" and "These counts are the same on
/// ML-KEM-768 and ML-KEM-1024", under "To be fixed by measurement".
///
/// Measured here through the seam, counting every provider method. The
/// `complete` line is a pin of hiss 0.5.4: the seam holds no provider, so
/// a hiss upgrade that adds a call there is what turns it red. The
/// responder constructor's one `public_key` call is not in the ruling's
/// list; it is asserted because it is what hiss does.
#[test]
fn intro_costs_one_decapsulation_and_complete_none() {
    costs::<Ik1024Aes>(&());
    costs::<Ik1024Chacha>(&());
    costs::<Psk1024Aes>(&shared_psk());
    costs::<Psk1024Chacha>(&shared_psk());
    costs::<Ik768Aes>(&());
    costs::<Ik768Chacha>(&());
    costs::<Psk768Aes>(&shared_psk());
    costs::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// A pattern mismatch dies after one decapsulation (ruling 288 open point 3)
// ═══════════════════════════════════════════════════════════════════════

/// A message 1 of pattern `A` at a responder of pattern `B`, same
/// parameter set and pair, after a control at a responder of `A` opened
/// from the same identity.
fn mismatch<A, B>(psk_a: &A::Psk)
where
    A: KemHandshake<Kem: SoftwareKem>,
    B: KemHandshake<Kem = <A as crate::packet::kem_suite::KemChannel>::Kem>,
{
    let ini = CountingKemIdentity::<A>::seeded(INI_SEED);
    let res = CountingKemIdentity::<B>::seeded(RES_SEED);
    let rc = res.counter();
    let (msg1, _sent) = begin::<A, _>(&ini, res.public_static(), psk_a);

    // Control: the same bytes at a responder of the initiator's own
    // pattern, from the same responder identity.
    let (provider, key) = open_id(&res);
    let state = A::responder(provider, constants::PROLOGUE, key).expect("control responder");
    let before = tri(&rc);
    let (_claimed, mid) = A::read_msg1_intro(state, &msg1).expect("control read_msg1_intro");
    let after = tri(&rc);
    assert_eq!(after.2 - before.2, 1, "control: one decapsulation");
    assert_eq!(after.1 - before.1, 0, "control: no encapsulation");
    let (_payload, _read) = A::complete(mid, psk_a).expect("control complete");

    // The mismatched pattern.
    let (provider, key) = open_id(&res);
    let state = B::responder(provider, constants::PROLOGUE, key).expect("mismatched responder");
    let before = tri(&rc);
    let e = err_of(
        B::read_msg1_intro(state, &msg1),
        "mismatched read_msg1_intro",
    );
    let after = tri(&rc);
    eprintln!(
        "pattern mismatch {} -> {}: {e:?}",
        <A as crate::packet::Channel>::PROTOCOL_NAME,
        <B as crate::packet::Channel>::PROTOCOL_NAME
    );
    assert!(
        !matches!(e, HandshakeError::Crypto(_)),
        "no provider fault was injected: {e:?}"
    );
    assert_eq!(after.2 - before.2, 1, "mismatch: exactly one decapsulation");
    assert_eq!(after.1 - before.1, 0, "mismatch: no encapsulation");
    assert_eq!(after.0 - before.0, 1, "mismatch: exactly one provider call");
}

/// Ruling 288 (L130): "Both patterns' first message begins with the `skem`
/// token and then the encrypted `s` ... so by the documented token order
/// such a packet dies at the first AEAD open, after one decapsulation",
/// and (L187) "This is a fact to confirm by a test".
///
/// Each case first runs a control (L145: a cipher or hash mismatch gives
/// "the same error a responder gives a message 1 addressed to a different
/// static key", so a death without a control could be the test's own
/// mistake). The variant is printed, not pinned; only a provider fault
/// (`Crypto`, ruling 293) is excluded.
#[test]
fn pattern_mismatch_dies_after_exactly_one_decapsulation() {
    mismatch::<Ik1024Aes, Psk1024Aes>(&());
    mismatch::<Psk1024Aes, Ik1024Aes>(&shared_psk());
    mismatch::<Ik1024Chacha, Psk1024Chacha>(&());
    mismatch::<Psk1024Chacha, Ik1024Chacha>(&shared_psk());
    mismatch::<Ik768Aes, Psk768Aes>(&());
    mismatch::<Psk768Aes, Ik768Aes>(&shared_psk());
    mismatch::<Ik768Chacha, Psk768Chacha>(&());
    mismatch::<Psk768Chacha, Ik768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// Forged records never open and leave the receive half usable (ruling
// 291's spike, re-tested)
// ═══════════════════════════════════════════════════════════════════════

/// How the two ends split their transports.
#[derive(Clone, Copy, Debug)]
enum Split {
    /// Both through the seam, with `REKEY_EPOCH_MSGS`.
    Ratchet,
    /// hiss's plain split, called directly on the concrete types.
    Plain,
}

/// 1000 forged records, a reflected record, then the genuine one.
fn forged<S, M>(psk: &S::Psk, split: Split)
where
    M: Protocol,
    S: KemHandshake<
            Kem: SoftwareKem,
            Transport = Transport<M>,
            Pending = PendingTransport<M>,
            Seal = DatagramSend<M>,
            Open = DatagramRecv<M>,
        >,
{
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (_payload, read) = S::complete(mid, psk).expect("complete");
    let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
    let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
    let ((mut i_seal, _i_open), (mut r_seal, mut r_open)) = match split {
        Split::Ratchet => (
            S::into_datagram(transport, epoch()),
            S::into_unverified_halves(pending, epoch()),
        ),
        Split::Plain => (
            transport.into_datagram(),
            pending.into_unverified().into_datagram(),
        ),
    };

    // The genuine record, sealed first.
    let (genuine_ctr, genuine) = seal_rec::<S>(&mut i_seal, b"the genuine record");
    assert_eq!(genuine_ctr, 0);

    // 1000 forgeries over five counter classes, E = REKEY_EPOCH_MSGS.
    let e = constants::REKEY_EPOCH_MSGS;
    let mut rng = ChaCha20Rng::from_seed([0x5F; 32]);
    let mut per_class = [0u32; 5];
    let mut histogram: BTreeMap<String, u32> = BTreeMap::new();
    for i in 0..1000usize {
        let class = i % 5;
        let counter = match class {
            0 => rng.next_u64() % e,
            1 => e + rng.next_u64() % e,
            2 => 2 * e + rng.next_u64() % e,
            3 => 3 * e + rng.next_u64() % (u64::MAX - 3 * e),
            _ => u64::MAX,
        };
        let len = 16 + (rng.next_u32() % 49) as usize;
        let mut record = vec![0u8; len];
        rng.fill_bytes(&mut record);
        match open_rec::<S>(&mut r_open, counter, &record) {
            Ok(_) => {
                panic!("{split:?}: forged record {i} (counter {counter}, class {class}) opened")
            }
            Err(err) => *histogram.entry(format!("{err:?}")).or_default() += 1,
        }
        per_class[class] += 1;
    }
    assert!(
        per_class.iter().all(|&n| n >= 100),
        "every class has at least 100: {per_class:?}"
    );
    eprintln!(
        "{} {split:?}: forged-record errors {histogram:?}",
        S::PROTOCOL_NAME
    );

    // A record the responder sealed itself, fed to its own receive half.
    let (reflected_ctr, reflected) = seal_rec::<S>(&mut r_seal, b"reflected");
    assert!(
        open_rec::<S>(&mut r_open, reflected_ctr, &reflected).is_err(),
        "{split:?}: a reflected record opened"
    );

    // The receive half is still usable.
    let opened = open_rec::<S>(&mut r_open, genuine_ctr, &genuine)
        .expect("the genuine record opens after the forgeries");
    assert_eq!(opened, b"the genuine record");
}

/// Ruling 291 (L627): the spike's "1000 forged records (none opened, every
/// one `DecryptionFailed`) and the reflected record, in both datagram
/// modes", "The spike covers ML-KEM-1024 only ... The implementing
/// slice's blind test author re-tests it."
///
/// Ratchet mode: the split slither installs. The forged counters include
/// epochs 1 and 2, so the ratchet's future-epoch branch is driven, and a
/// ratchet that committed a candidate key on a failed open would refuse
/// the genuine counter-0 record afterwards. Only `is_err` is asserted; the
/// variants are printed.
#[test]
fn forged_records_never_open_and_leave_recv_usable_1024_ratchet() {
    forged::<Ik1024Aes, ik1024_aes::PqIK>(&(), Split::Ratchet);
    forged::<Psk1024Aes, psk1024_aes::PqIKpsk1>(&shared_psk(), Split::Ratchet);
}

/// Ruling 291 (L627), plain datagram mode, ML-KEM-1024.
#[test]
fn forged_records_never_open_and_leave_recv_usable_1024_plain() {
    forged::<Ik1024Aes, ik1024_aes::PqIK>(&(), Split::Plain);
    forged::<Psk1024Aes, psk1024_aes::PqIKpsk1>(&shared_psk(), Split::Plain);
}

/// Ruling 291 (L627), ratchet mode, ML-KEM-768 (which the spike did not
/// run).
#[test]
fn forged_records_never_open_and_leave_recv_usable_768_ratchet() {
    forged::<Ik768Chacha, ik768_chacha::PqIK>(&(), Split::Ratchet);
    forged::<Psk768Chacha, psk768_chacha::PqIKpsk1>(&shared_psk(), Split::Ratchet);
}

/// Ruling 291 (L627), plain datagram mode, ML-KEM-768.
#[test]
fn forged_records_never_open_and_leave_recv_usable_768_plain() {
    forged::<Ik768Chacha, ik768_chacha::PqIK>(&(), Split::Plain);
    forged::<Psk768Chacha, psk768_chacha::PqIKpsk1>(&shared_psk(), Split::Plain);
}

// ═══════════════════════════════════════════════════════════════════════
// Source fences: helpers
// ═══════════════════════════════════════════════════════════════════════

const KEM_HANDSHAKE_SRC: &str = include_str!("kem_handshake.rs");
const KEM_SUITE_SRC: &str = include_str!("kem_suite.rs");
const IDENTITY_KEM_SRC: &str = include_str!("../identity/kem.rs");

/// A file's non-comment code: each line cut at its first `//`.
fn code_of(src: &str) -> String {
    src.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The end offsets of every whole-word occurrence of `token` in `hay`.
fn word_ends(hay: &str, token: &str) -> Vec<usize> {
    let bytes = hay.as_bytes();
    hay.match_indices(token)
        .filter(|&(at, _)| {
            let end = at + token.len();
            (at == 0 || !is_word_byte(bytes[at - 1]))
                && (end == bytes.len() || !is_word_byte(bytes[end]))
        })
        .map(|(at, _)| at + token.len())
        .collect()
}

fn count_words(hay: &str, token: &str) -> usize {
    word_ends(hay, token).len()
}

/// Whole-word occurrences followed, after optional whitespace, by `(`.
fn count_calls(hay: &str, token: &str) -> usize {
    word_ends(hay, token)
        .into_iter()
        .filter(|&end| hay[end..].trim_start().starts_with('('))
        .count()
}

/// The non-comment code of the block from the line starting `start` to
/// the first line that is exactly `}`.
fn block_code(src: &str, start: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let from = lines
        .iter()
        .position(|l| l.starts_with(start))
        .unwrap_or_else(|| panic!("no line starts with {start:?}"));
    let to = lines[from..]
        .iter()
        .position(|l| *l == "}")
        .map(|n| from + n)
        .unwrap_or_else(|| panic!("no closing line for {start:?}"));
    code_of(&lines[from..=to].join("\n"))
}

/// Strip each line's doc marker, trim, join with single spaces, and
/// collapse every whitespace run to one space. Markdown is kept.
fn join_doc<'a>(lines: impl Iterator<Item = &'a str>, marker_len: usize) -> String {
    lines
        .map(|l| l.trim_start()[marker_len..].trim())
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ═══════════════════════════════════════════════════════════════════════
// The claim is read, never released, and hiss's confirmation path is
// not used (ruling 291)
// ═══════════════════════════════════════════════════════════════════════

/// Ruling 291 (L591): the responder "calls
/// `PendingTransport::into_unverified()`" and "hiss's `confirm` is not
/// used"; (L613) "Slither never reads it: it converts to the datagram
/// halves at once"; (L599) "Taking a claim **as the peer's**, that is,
/// releasing it with `Claimed::into_unverified` into any state, accessor or
/// handle that treats it as proven, requires the confirmation value and
/// happens nowhere else." (L612) `vouch` refuses every claim on this path.
///
/// Over the seam's three source files: no call of `confirm`, `vouch` or
/// `remote_static`, and exactly one whole-word `into_unverified` (the
/// pending transport's), so a released claim, by method or by path, adds
/// a second.
#[test]
fn responder_never_calls_confirm_vouch_or_remote_static() {
    let files = [
        ("src/packet/kem_handshake.rs", KEM_HANDSHAKE_SRC),
        ("src/packet/kem_suite.rs", KEM_SUITE_SRC),
        ("src/identity/kem.rs", IDENTITY_KEM_SRC),
    ];
    let mut into_unverified = 0;
    for (path, src) in files {
        let code = code_of(src);
        for token in ["confirm", "vouch", "remote_static"] {
            assert_eq!(count_calls(&code, token), 0, "{path} calls `{token}`");
        }
        into_unverified += count_words(&code, "into_unverified");
    }
    assert_eq!(
        into_unverified, 1,
        "whole-word `into_unverified` across the seam's code"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// A replayed message 1's answer does not open the original session
// (ruling 303)
// ═══════════════════════════════════════════════════════════════════════

fn replay<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);

    let (_ca, mid_a) = intro::<S, _>(&res, &msg1);
    let (_pa, msg2a, mut a_seal, mut a_open) = finish::<S, Cp>(mid_a, psk);
    let (_cb, mid_b) = intro::<S, _>(&res, &msg1);
    let (_pb, msg2b, mut b_seal, mut b_open) = finish::<S, Cp>(mid_b, psk);

    assert_ne!(msg2a, msg2b, "a replayed message 1 gets a new message 2");
    assert_ne!(
        S::session_id(&a_seal),
        S::session_id(&b_seal),
        "the two answers' session ids"
    );

    let transport = S::read_msg2(sent, &msg2a).expect("read_msg2 on the first answer");
    let (mut i_seal, mut i_open) = S::into_datagram(transport, epoch());
    assert_eq!(
        S::session_id(&i_seal),
        S::session_id(&a_seal),
        "the initiator's session is the first"
    );

    let (counter, record) = seal_rec::<S>(&mut i_seal, b"to the original session");
    assert!(
        open_rec::<S>(&mut b_open, counter, &record).is_err(),
        "the initiator's record opened under the replay's session"
    );
    let opened = open_rec::<S>(&mut a_open, counter, &record)
        .expect("the record opens under the original session");
    assert_eq!(opened, b"to the original session");

    let (counter, record) = seal_rec::<S>(&mut b_seal, b"from the replay's session");
    assert!(
        open_rec::<S>(&mut i_open, counter, &record).is_err(),
        "the replay's record opened at the initiator"
    );
    let (counter, record) = seal_rec::<S>(&mut a_seal, b"from the original session");
    open_rec::<S>(&mut i_open, counter, &record)
        .expect("the original session's record opens at the initiator");
}

/// Ruling 303 (L2039): "a replayed message 1 gets a new message 2, and the
/// original initiator's records open only under the original session ...
/// That is evidence, not a proof; the implementation slice re-tests it."
///
/// One message 1 answered by two fresh responders of one identity; the
/// initiator completes on the first answer.
#[test]
fn replayed_msg1_answer_is_unopenable_by_the_original_initiator() {
    replay::<Ik1024Aes>(&());
    replay::<Ik1024Chacha>(&());
    replay::<Psk1024Aes>(&shared_psk());
    replay::<Psk1024Chacha>(&shared_psk());
    replay::<Ik768Aes>(&());
    replay::<Ik768Chacha>(&());
    replay::<Psk768Aes>(&shared_psk());
    replay::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// A decapsulation fault surfaces as `Crypto` and ends that read, in
// either role (ruling 293)
// ═══════════════════════════════════════════════════════════════════════

fn is_injected(e: &HandshakeError) -> bool {
    match e {
        HandshakeError::Crypto(src) => matches!(
            src.downcast_ref::<KemFault<MlKemError>>(),
            Some(KemFault::Injected)
        ),
        _ => false,
    }
}

fn responder_fault<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let rc = res.counter();
    let (msg1, _sent) = begin::<S, _>(&ini, res.public_static(), psk);

    rc.fail_next_decaps(1);
    assert_eq!(rc.faults_armed(), 1, "armed");
    assert_eq!(rc.faults_fired(), 0, "nothing fired yet");
    let (provider, key) = open_id(&res);
    let state = S::responder(provider, constants::PROLOGUE, key).expect("responder");
    let e = err_of(S::read_msg1_intro(state, &msg1), "faulted read_msg1_intro");
    assert!(
        is_injected(&e),
        "the fault surfaces as Crypto(KemFault::Injected): {e:?}"
    );
    assert_eq!(rc.decaps(), 1, "the faulted decapsulation is counted");
    assert_eq!(rc.encaps(), 0, "no encapsulation");
    assert_eq!(rc.faults_fired(), 1, "fired");
    assert_eq!(rc.faults_armed(), 0, "disarmed");
    assert_eq!(rc.calls(), 2, "responder() and the faulted decapsulation");

    // The state was consumed; a fresh responder reads the same bytes.
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    assert_eq!(rc.decaps(), 2, "a retry costs one more decapsulation");
    assert_eq!(rc.faults_fired(), 1, "the retry is not faulted");
    let (_payload, _read) = S::complete(mid, psk).expect("complete after the retry");
}

/// Ruling 293 (L786): "hiss reports such a fault from
/// `read_message_1_intro` as `HandshakeError::Crypto`: a provider error from
/// `decapsulate` is mapped through `provider_failed`".
///
/// The error's source is the injected fault; the state is consumed by
/// value, and a fresh responder from the same identity reads the same
/// message 1 at the cost of one more decapsulation.
#[test]
fn decapsulate_fault_surfaces_as_crypto_and_consumes_the_state() {
    responder_fault::<Ik1024Aes>(&());
    responder_fault::<Psk1024Chacha>(&shared_psk());
    responder_fault::<Ik768Chacha>(&());
    responder_fault::<Psk768Aes>(&shared_psk());
}

fn initiator_fault<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let ic = ini.counter();

    // A genuine message 2, then a fault at the initiator's first
    // decapsulation.
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (_payload, msg2, _seal, _open) = finish::<S, Cp>(mid, psk);
    assert_eq!(ic.decaps(), 0);
    ic.fail_next_decaps(1);
    let e = err_of(S::read_msg2(sent, &msg2), "faulted read_msg2");
    assert!(
        is_injected(&e),
        "the fault surfaces as Crypto(KemFault::Injected): {e:?}"
    );
    assert_eq!(
        ic.decaps(),
        1,
        "the ekem decapsulation only; the static one is not reached"
    );
    assert_eq!(ic.faults_fired(), 1);
    assert_eq!(ic.faults_armed(), 0);

    // A forged message 2 at a fresh genuine initiator.
    let (_msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
    let before = ic.decaps();
    let forged = vec![0x5A; S::MSG2_LEN];
    let e = err_of(S::read_msg2(sent, &forged), "forged read_msg2");
    eprintln!("{} forged message 2: {e:?}", S::PROTOCOL_NAME);
    assert!(
        !matches!(e, HandshakeError::Crypto(_)),
        "no fault was injected: {e:?}"
    );
    assert_eq!(
        ic.decaps() - before,
        1,
        "a forger drives one decapsulation, never the static one"
    );
}

/// Ruling 293 (L807): "The initiator's decapsulation of message 2's
/// `skem`: hiss ends that handshake on a fault, and the next attempt
/// starts from a fresh message 1".
///
/// A pin of hiss's behaviour (the read state is consumed by value). It
/// also kills a fixture whose fault fires but still returns the inner
/// result.
#[test]
fn initiator_msg2_decap_fault_ends_that_read() {
    initiator_fault::<Ik1024Aes>(&());
    initiator_fault::<Psk1024Aes>(&shared_psk());
    initiator_fault::<Ik768Chacha>(&());
    initiator_fault::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// The static is shared by handle, never copied per handshake (ruling 296)
// ═══════════════════════════════════════════════════════════════════════

fn same<T>(_: PhantomData<T>, _: PhantomData<T>) {}

/// Sixteen handshakes parked after the staged read on one identity, the
/// identity dropped, then all sixteen finished. Smoke only.
fn parked_many<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let res = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(RES_SEED))
        .expect("generate responder");
    let ini = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(INI_SEED))
        .expect("generate initiator");
    let mut parked = Vec::new();
    let mut msg1s: Vec<Vec<u8>> = Vec::new();
    for _ in 0..16 {
        let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
        let (_claimed, mid) = intro::<S, _>(&res, &msg1);
        assert!(!msg1s.contains(&msg1), "sixteen distinct messages 1");
        msg1s.push(msg1);
        parked.push((sent, mid));
    }
    drop(res);
    for (sent, mid) in parked {
        let (_payload, msg2, _r_seal, mut r_open) = finish::<S, SoftwareKemProvider>(mid, psk);
        let transport = S::read_msg2(sent, &msg2).expect("read_msg2 after the identity is gone");
        let (mut i_seal, _i_open) = S::into_datagram(transport, epoch());
        let (counter, record) = seal_rec::<S>(&mut i_seal, b"parked");
        open_rec::<S>(&mut r_open, counter, &record).expect("record after the identity is gone");
    }
}

/// Ruling 296 (L1273): "each handshake receives a shared,
/// reference-counted handle to the one ML-KEM static private key instead of
/// its own copy".
///
/// (a) The key an open hands out is hiss's `SharedKemKey` handle, on both
/// parameter sets. (b) The identity's code neither duplicates the key nor
/// round-trips it through seed bytes, and hands out `self.key.handle()`.
/// (c) Smoke, not a pin: sixteen parked mid-states outlive their identity.
/// The heap per parked state is not measured here.
#[test]
fn shared_static_is_not_copied_per_mid_state() {
    same(
        PhantomData::<KemPrivateKeyOf<SoftwareKemIdentity<Ik1024Aes>>>,
        PhantomData::<hiss::provider::SharedKemKey<hiss::curve::mlkem::MlKem1024PrivateKey>>,
    );
    same(
        PhantomData::<KemPrivateKeyOf<SoftwareKemIdentity<Psk768Chacha>>>,
        PhantomData::<hiss::provider::SharedKemKey<hiss::curve::mlkem::MlKem768PrivateKey>>,
    );
    same(
        PhantomData::<KemPrivateKeyOf<CountingKemIdentity<Psk1024Chacha>>>,
        PhantomData::<hiss::provider::SharedKemKey<hiss::curve::mlkem::MlKem1024PrivateKey>>,
    );

    let code = code_of(IDENTITY_KEM_SRC);
    for forbidden in [
        ".duplicate(",
        "to_seed(",
        "from_seed(",
        "SharedKemStatic::new(",
    ] {
        assert_eq!(
            code.matches(forbidden).count(),
            0,
            "src/identity/kem.rs contains `{forbidden}`"
        );
    }
    assert!(
        code.contains("self.key.handle()"),
        "src/identity/kem.rs hands out `self.key.handle()`"
    );

    parked_many::<Ik1024Aes>(&());
    parked_many::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// A provider that is neither `Send` nor `Sync` drives a handshake
// (ruling 291)
// ═══════════════════════════════════════════════════════════════════════

/// Ruling 291 (L632): "a consumer must therefore be able to implement
/// slither's identity trait over hiss-apple's provider from outside the
/// crate", and that provider is `Send` and `Sync`, "which the identity
/// seam's rule of no `Send` bound neither requires nor forbids".
///
/// The in-crate half: the counting provider is neither `Send` nor `Sync`
/// (each line below compiles only if the impl is ambiguous, that is, only
/// if the bound does not hold), and it drives a full handshake and a first
/// record in both roles.
#[test]
fn not_send_provider_drives_a_handshake() {
    trait AmbiguousIfSend<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSend<()> for T {}
    impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}
    let _ = <CountingKemProvider<SoftwareKemProvider> as AmbiguousIfSend<_>>::some_item;

    trait AmbiguousIfSync<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSync<()> for T {}
    impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}
    let _ = <CountingKemProvider<SoftwareKemProvider> as AmbiguousIfSync<_>>::some_item;

    // Both roles on the counting identity.
    drive::<Psk1024Aes>(&shared_psk(), (5, 3));
    drive::<Ik768Chacha>(&(), (3, 2));

    // And a counting provider built by hand around the software one.
    type S = Ik1024Chacha;
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let ini =
        SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(INI_SEED)).expect("generate");
    let counter = KemCounter::new();
    assert_eq!(tri(&counter), (0, 0, 0));
    let (inner, key) = open_id(&ini);
    let provider: Cp = counter.provider(inner);
    let state = S::initiator(provider, constants::PROLOGUE, res.public_static().clone());
    let (msg1, sent) = S::write_msg1(state, key, &(), &PAYLOAD).expect("write_msg1");
    assert_eq!(
        tri(&counter),
        (4, 1, 0),
        "the hand-built counter sees the initiator's calls"
    );
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (_payload, msg2, mut r_seal, mut r_open) = finish::<S, Cp>(mid, &());
    let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
    assert_eq!(tri(&counter), (6, 1, 2));
    let (mut i_seal, mut i_open) = S::into_datagram(transport, epoch());
    let (counter_i, record) = seal_rec::<S>(&mut i_seal, b"!Send initiator");
    open_rec::<S>(&mut r_open, counter_i, &record).expect("initiator record");
    let (counter_r, record) = seal_rec::<S>(&mut r_seal, b"!Send responder");
    open_rec::<S>(&mut i_open, counter_r, &record).expect("responder record");
}

// ═══════════════════════════════════════════════════════════════════════
// The software KEM identity documents what a predictable generator costs
// and how it must be seeded (rulings 298, 303)
// ═══════════════════════════════════════════════════════════════════════

/// Ruling 298 (L1514): "the identity generator is seeded from the operating
/// system at every start, and a stored seed is never its only input."
/// Ruling 303 (L2033): a KEM identity "must document that a predictable
/// generator costs initiator authentication, not only confidentiality, and
/// must not copy `SoftwareIdentity`'s `ss` sentence"; (L2035) "an initiator
/// whose coins can be predicted can be made to accept an impersonated
/// responder, and its message 1 can be read", so the documentation states
/// "the cost for both roles". (L2013) hiss's wording for the responder:
/// "a responder whose coins can be predicted can be made to accept an
/// impersonated initiator".
///
/// The doc block directly above `pub(crate) struct SoftwareKemIdentity`
/// carries the eight phrases; the classical sentence appears nowhere in
/// the file.
#[test]
fn kem_identity_docs_state_auth_cost_and_os_seeding() {
    let lines: Vec<&str> = IDENTITY_KEM_SRC.lines().collect();
    let at = lines
        .iter()
        .position(|l| {
            l.trim_start()
                .starts_with("pub(crate) struct SoftwareKemIdentity")
        })
        .expect("src/identity/kem.rs declares `pub(crate) struct SoftwareKemIdentity`");
    let mut block: Vec<&str> = Vec::new();
    for line in lines[..at].iter().rev() {
        let t = line.trim_start();
        if t.starts_with("#[") {
            continue;
        }
        if t.starts_with("///") {
            block.push(line);
            continue;
        }
        break;
    }
    block.reverse();
    let doc = join_doc(block.into_iter(), 3);
    for phrase in [
        "seeded from the operating system",
        "every time the process starts",
        "never its only input",
        "costs authentication",
        "in both roles",
        "impersonated initiator",
        "impersonated responder",
        "message 1 can be read",
    ] {
        assert!(
            doc.contains(phrase),
            "SoftwareKemIdentity's doc lacks {phrase:?}; doc: {doc:?}"
        );
    }

    let all_docs = join_doc(
        IDENTITY_KEM_SRC
            .lines()
            .filter(|l| l.trim_start().starts_with("///") || l.trim_start().starts_with("//!")),
        3,
    );
    for forbidden in ["full transcript break", "still blocks"] {
        assert!(
            !IDENTITY_KEM_SRC.contains(forbidden),
            "src/identity/kem.rs contains {forbidden:?}"
        );
        assert!(
            !all_docs.contains(forbidden),
            "src/identity/kem.rs's docs contain {forbidden:?}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Fragments are keyed on the recipient (a self-check of this file's
// driver and the codec)
// ═══════════════════════════════════════════════════════════════════════

fn keyed_on_recipient<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let ini_mac1 = Mac1Key::derive(ini.public_static().as_ref());
    let res_mac1 = Mac1Key::derive(res.public_static().as_ref());
    let probe = b"one fixed preimage";
    assert_ne!(
        ini_mac1.tag(probe),
        res_mac1.tag(probe),
        "the two parties' mac1 keys differ"
    );

    let (msg1, _sent) = begin::<S, _>(&ini, res.public_static(), psk);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (_payload, msg2, _seal, _open) = finish::<S, Cp>(mid, psk);

    let init_frags = frame_init_frags::<S>(INI_INDEX, &msg1, &res_mac1).expect("frame_init_frags");
    for d in &init_frags {
        match classify_kem::<S>(d) {
            Some(KemInbound::InitFrag { preimage, mac1, .. }) => {
                assert!(
                    res_mac1.verify(preimage, mac1),
                    "INIT_FRAG verifies under the responder's key"
                );
                assert!(
                    !ini_mac1.verify(preimage, mac1),
                    "INIT_FRAG does not verify under the initiator's key"
                );
            }
            other => panic!("not an INIT_FRAG: {other:?}"),
        }
    }
    let resp_frags =
        frame_resp_frags::<S>(RES_INDEX, INI_INDEX, &msg2, &ini_mac1).expect("frame_resp_frags");
    for d in &resp_frags {
        match classify_kem::<S>(d) {
            Some(KemInbound::RespFrag { preimage, mac1, .. }) => {
                assert!(
                    ini_mac1.verify(preimage, mac1),
                    "RESP_FRAG verifies under the initiator's key"
                );
                assert!(
                    !res_mac1.verify(preimage, mac1),
                    "RESP_FRAG does not verify under the responder's key"
                );
            }
            other => panic!("not a RESP_FRAG: {other:?}"),
        }
    }
}

/// Fragments carry mac1 under the recipient's static (ruling 289). A
/// self-check of this file's own driver and the codec: the key choice is
/// made here, by the test, so no build of the seam can fail it; the pin at
/// a production call site belongs to the slice that adds one.
#[test]
fn fragments_are_keyed_on_the_recipient() {
    keyed_on_recipient::<Ik1024Aes>(&());
    keyed_on_recipient::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// Wrong lengths never reach the provider
// ═══════════════════════════════════════════════════════════════════════

fn wrong_lengths<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    // Message 1, one byte short and one byte long, each at a fresh
    // responder identity: (calls, encaps, decaps) stays at responder()'s.
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res_pk = CountingKemIdentity::<S>::seeded(RES_SEED)
        .public_static()
        .clone();
    let (msg1, _sent) = begin::<S, _>(&ini, &res_pk, psk);
    let short = msg1[..S::MSG1_LEN - 1].to_vec();
    let mut long = msg1.clone();
    long.push(0);
    for (what, bytes) in [("MSG1_LEN - 1", &short), ("MSG1_LEN + 1", &long)] {
        let res = CountingKemIdentity::<S>::seeded(RES_SEED);
        let rc = res.counter();
        let (provider, key) = open_id(&res);
        let state = S::responder(provider, constants::PROLOGUE, key).expect("responder");
        assert_eq!(tri(&rc), (1, 0, 0), "{what}: R before the read");
        let e = err_of(S::read_msg1_intro(state, bytes), what);
        assert!(
            matches!(e, HandshakeError::MessageTooShort),
            "{what}: {e:?}"
        );
        assert_eq!(
            tri(&rc),
            (1, 0, 0),
            "{what}: R after the read (no provider call)"
        );
    }

    // Message 2, one byte short and one byte long, built from a genuine
    // message 2 each time, at a fresh initiator.
    for long in [false, true] {
        let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
        let res = CountingKemIdentity::<S>::seeded(RES_SEED);
        let ic = ini.counter();
        let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
        let (_claimed, mid) = intro::<S, _>(&res, &msg1);
        let (_payload, msg2, _seal, _open) = finish::<S, Cp>(mid, psk);
        let bytes = if long {
            let mut b = msg2.clone();
            b.push(0);
            b
        } else {
            msg2[..S::MSG2_LEN - 1].to_vec()
        };
        let what = if long { "MSG2_LEN + 1" } else { "MSG2_LEN - 1" };
        assert_eq!(tri(&ic), (4, 1, 0), "{what}: I before the read");
        let e = err_of(S::read_msg2(sent, &bytes), what);
        assert!(
            matches!(e, HandshakeError::MessageTooShort),
            "{what}: {e:?}"
        );
        assert_eq!(
            tri(&ic),
            (4, 1, 0),
            "{what}: I after the read (no provider call)"
        );
    }
}

/// A message of the wrong length is refused as `MessageTooShort` before
/// hiss is called, so before any provider call: the decapsulation it would
/// cost (ruling 292, L718: "the message-1 read costs one decapsulation") is
/// never spent on a datagram that cannot be a message.
#[test]
fn seam_rejects_wrong_lengths_without_a_provider_call() {
    wrong_lengths::<Ik1024Aes>(&());
    wrong_lengths::<Ik1024Chacha>(&());
    wrong_lengths::<Psk1024Aes>(&shared_psk());
    wrong_lengths::<Psk1024Chacha>(&shared_psk());
    wrong_lengths::<Ik768Aes>(&());
    wrong_lengths::<Ik768Chacha>(&());
    wrong_lengths::<Psk768Aes>(&shared_psk());
    wrong_lengths::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// The seam's split honours its epoch (ruling 291)
// ═══════════════════════════════════════════════════════════════════════

fn epoch_split<S, M>()
where
    M: Protocol,
    S: KemHandshake<
            Kem: SoftwareKem,
            Psk = (),
            Transport = Transport<M>,
            Pending = PendingTransport<M>,
            Seal = DatagramSend<M>,
            Open = DatagramRecv<M>,
        >,
{
    for seam_responder in [false, true] {
        let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
        let res = CountingKemIdentity::<S>::seeded(RES_SEED);
        let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), &());
        let (_claimed, mid) = intro::<S, _>(&res, &msg1);
        let (_payload, read) = S::complete(mid, &()).expect("complete");
        let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
        let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
        let (mut i_seal, _i_open) = S::into_datagram(transport, epoch_one());
        let (_r_seal, mut r_open) = if seam_responder {
            S::into_unverified_halves(pending, epoch_one())
        } else {
            pending.into_unverified().into_datagram()
        };
        for expected in 0..3u64 {
            let (counter, record) = seal_rec::<S>(&mut i_seal, b"epoch");
            assert_eq!(counter, expected);
            let opened = open_rec::<S>(&mut r_open, counter, &record);
            if seam_responder || counter == 0 {
                assert_eq!(
                    opened.expect("opens when both ends ratchet on epoch 1"),
                    b"epoch",
                    "counter {counter}, seam responder {seam_responder}"
                );
            } else {
                assert!(
                    opened.is_err(),
                    "counter {counter} opened at a plain receiver: the initiator did not ratchet on epoch 1"
                );
            }
        }
    }
}

/// Ruling 291 (L591): the responder "splits the result into the datagram
/// halves with `into_datagram_with_epoch`, exactly as the classical path
/// splits its transport today".
///
/// With an epoch of 1, the seam's initiator split ratchets at counter 1, so
/// a plain receiver opens counter 0 only; with both ends split by the seam,
/// counters 0, 1 and 2 all open.
#[test]
fn seam_split_ratchets_on_the_epoch_it_is_given() {
    epoch_split::<Ik1024Aes, ik1024_aes::PqIK>();
    epoch_split::<Ik768Chacha, ik768_chacha::PqIK>();
}

// ═══════════════════════════════════════════════════════════════════════
// Source fences: no `Send` or `Sync` bound on the seam, and no second
// generator construction site
// ═══════════════════════════════════════════════════════════════════════

/// Ruling 291 (L632): the identity seam's "rule of no `Send` bound". Neither
/// trait of the seam names `Send` or `Sync` in its code: a bound on an
/// associated type no test instantiates with a `!Send` type would compile,
/// so this fence is what catches it.
#[test]
fn no_send_or_sync_bound_on_the_kem_seam() {
    const HANDSHAKE_SRC: &str = include_str!("handshake.rs");
    const IDENTITY_SRC: &str = include_str!("../identity.rs");
    for (path, src, start, anchor) in [
        (
            "src/packet/handshake.rs",
            HANDSHAKE_SRC,
            "pub trait SessionKeys",
            "fn open",
        ),
        (
            "src/packet/handshake.rs",
            HANDSHAKE_SRC,
            "pub trait Handshake",
            "fn into_unverified_halves",
        ),
        (
            "src/packet/handshake.rs",
            HANDSHAKE_SRC,
            "pub trait HandshakeSteps",
            "fn read_msg1_intro",
        ),
        (
            "src/identity.rs",
            IDENTITY_SRC,
            "pub trait Identity",
            "fn open",
        ),
    ] {
        let block = block_code(src, start);
        assert!(
            block.contains(anchor),
            "{path}: the `{start}` block lacks `{anchor}`"
        );
        assert_eq!(
            count_words(&block, "Send"),
            0,
            "{path}: `{start}` names Send"
        );
        assert_eq!(
            count_words(&block, "Sync"),
            0,
            "{path}: `{start}` names Sync"
        );
    }
}

/// The KEM identity builds no generator of its own: its per-handshake
/// provider comes from the one construction site the classical identity
/// already has, `SoftwareProvider::from_sub_seed`.
#[test]
fn kem_identity_has_no_second_generator_construction_site() {
    let code = code_of(IDENTITY_KEM_SRC);
    for forbidden in [
        "EphemeralOnly::new(",
        "ChaCha20Rng::from_seed(",
        "SeedableRng",
    ] {
        assert_eq!(
            code.matches(forbidden).count(),
            0,
            "src/identity/kem.rs contains `{forbidden}`"
        );
    }
    assert!(
        code.contains("SoftwareProvider::from_sub_seed("),
        "src/identity/kem.rs builds its provider through SoftwareProvider::from_sub_seed"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// One identity serves concurrent handshakes in both roles
// ═══════════════════════════════════════════════════════════════════════

fn concurrent<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);

    let (msg1_a, sent_a) = begin::<S, _>(&ini, res.public_static(), psk);
    let (msg1_b, sent_b) = begin::<S, _>(&ini, res.public_static(), psk);
    assert_ne!(
        msg1_a, msg1_b,
        "two initiations with one payload differ on the wire"
    );

    let (_ca, mid_a) = intro::<S, _>(&res, &msg1_a);
    let (_cb, mid_b) = intro::<S, _>(&res, &msg1_b);

    // Completed in reverse order.
    let (_pb, msg2_b, _b_seal, mut b_open) = finish::<S, Cp>(mid_b, psk);
    let (_pa, msg2_a, _a_seal, mut a_open) = finish::<S, Cp>(mid_a, psk);

    for (sent, msg2, r_open, tag) in [
        (sent_b, msg2_b, &mut b_open, &b"second"[..]),
        (sent_a, msg2_a, &mut a_open, &b"first"[..]),
    ] {
        let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
        let (mut i_seal, _i_open) = S::into_datagram(transport, epoch());
        let (counter, record) = seal_rec::<S>(&mut i_seal, tag);
        let opened = open_rec::<S>(r_open, counter, &record).expect("first record");
        assert_eq!(opened, tag);
    }
}

/// One identity per side serves two handshakes at once in each role: two
/// initiations with the same payload are byte-distinct (every coin comes
/// from a fresh sub-seed), and two parked responders completed in reverse
/// order both reach an opened record.
#[test]
fn one_identity_serves_concurrent_handshakes_in_both_roles() {
    concurrent::<Ik1024Aes>(&());
    concurrent::<Psk1024Chacha>(&shared_psk());
    concurrent::<Ik768Chacha>(&());
    concurrent::<Psk768Aes>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// Unequal PSKs fail at `complete` (ruling 303)
// ═══════════════════════════════════════════════════════════════════════

fn psk_runs<S: KemHandshake<Kem: SoftwareKem, Psk = Psk>>() {
    let a = Psk::from_bytes([9; 32]);
    let b = Psk::from_bytes([10; 32]);

    // (i) Unequal: the staged read succeeds, complete fails.
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let rc = res.counter();
    let (msg1, _sent) = begin::<S, _>(&ini, res.public_static(), &a);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    assert_eq!(rc.decaps(), 1, "the staged read decapsulated once");
    let e = err_of(S::complete(mid, &b), "complete with an unequal PSK");
    eprintln!("{} unequal PSKs at complete: {e:?}", S::PROTOCOL_NAME);
    assert!(
        !matches!(e, HandshakeError::Crypto(_)),
        "no fault was injected: {e:?}"
    );
    assert_eq!(rc.calls(), 2, "complete made no provider call");

    // (ii) Equal: complete succeeds and the handshake finishes.
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), &a);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (payload, msg2, _r_seal, mut r_open) = finish::<S, Cp>(mid, &Psk::from_bytes([9; 32]));
    assert_eq!(*payload.unverified(), PAYLOAD);
    let transport = S::read_msg2(sent, &msg2).expect("read_msg2 with equal PSKs");
    let (mut i_seal, _i_open) = S::into_datagram(transport, epoch());
    let (counter, record) = seal_rec::<S>(&mut i_seal, b"equal psks");
    open_rec::<S>(&mut r_open, counter, &record).expect("record with equal PSKs");
}

/// Ruling 303 (L2037): "A party without the PSK cannot write a message 1
/// whose payload opens".
///
/// On pqIKpsk1 the staged read succeeds without the PSK and `complete`,
/// which takes it, refuses a message 1 written under a different one; with
/// equal PSKs it succeeds. The variant is printed, not pinned. Neither PSK
/// is all-zero.
#[test]
fn ikpsk1_unequal_psks_fail_at_complete() {
    psk_runs::<Psk1024Aes>();
    psk_runs::<Psk1024Chacha>();
    psk_runs::<Psk768Aes>();
    psk_runs::<Psk768Chacha>();
}

// ═══════════════════════════════════════════════════════════════════════
// The prologue is bound into the handshake (SPEC §5.1)
// ═══════════════════════════════════════════════════════════════════════

/// A prologue one byte from the ratified one.
const OTHER_PROLOGUE: &[u8] = b"slither\x02";

/// How a handshake under one pair of prologues ended.
#[derive(Debug)]
enum PrologueRun {
    /// Every verb succeeded and a record opened each way; the session id.
    Completed(hiss::noise::SessionId),
    /// `verb` failed with `error`, after the responder had made
    /// `responder_decaps` decapsulations.
    Failed {
        verb: &'static str,
        error: HandshakeError,
        responder_decaps: u32,
    },
}

/// One handshake on suite `S`, the initiator built on `ini_prologue` and
/// the responder on `res_prologue`, from the fixed identity seeds: two runs
/// with the same prologues draw the same coins.
fn prologue_run<S: KemHandshake<Kem: SoftwareKem>>(
    psk: &S::Psk,
    ini_prologue: &[u8],
    res_prologue: &[u8],
) -> PrologueRun {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let rc = res.counter();
    let failed = |verb, error| PrologueRun::Failed {
        verb,
        error,
        responder_decaps: rc.decaps(),
    };

    let (provider, key) = open_id(&ini);
    let state = S::initiator(provider, ini_prologue, res.public_static().clone());
    let (msg1, sent) = S::write_msg1(state, key, psk, &PAYLOAD).expect("write_msg1");

    let (provider, key) = open_id(&res);
    let state = S::responder(provider, res_prologue, key).expect("responder");
    let mid = match S::read_msg1_intro(state, &msg1) {
        Ok((_claimed, mid)) => mid,
        Err(e) => return failed("read_msg1_intro", e),
    };
    let read = match S::complete(mid, psk) {
        Ok((_payload, read)) => read,
        Err(e) => return failed("complete", e),
    };
    let (msg2, pending) = match S::write_msg2(read) {
        Ok(pair) => pair,
        Err(e) => return failed("write_msg2", e),
    };
    let (mut r_seal, mut r_open) = S::into_unverified_halves(pending, epoch());
    let transport = match S::read_msg2(sent, &msg2) {
        Ok(transport) => transport,
        Err(e) => return failed("read_msg2", e),
    };
    let (mut i_seal, mut i_open) = S::into_datagram(transport, epoch());

    let (counter, record) = seal_rec::<S>(&mut i_seal, b"prologue initiator");
    open_rec::<S>(&mut r_open, counter, &record).expect("initiator record opens");
    let (counter, record) = seal_rec::<S>(&mut r_seal, b"prologue responder");
    open_rec::<S>(&mut i_open, counter, &record).expect("responder record opens");
    assert_eq!(
        S::session_id(&i_seal),
        S::session_id(&r_seal),
        "session ids"
    );
    PrologueRun::Completed(S::session_id(&i_seal).clone())
}

fn completed(run: PrologueRun, what: &str) -> hiss::noise::SessionId {
    match run {
        PrologueRun::Completed(id) => id,
        other => panic!("{what}: expected a completed handshake, got {other:?}"),
    }
}

fn prologue_cases<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let name = S::PROTOCOL_NAME;

    // Controls: equal prologues complete, the ratified one and another.
    let ratified = completed(
        prologue_run::<S>(psk, constants::PROLOGUE, constants::PROLOGUE),
        "both ends on constants::PROLOGUE",
    );
    let again = completed(
        prologue_run::<S>(psk, constants::PROLOGUE, constants::PROLOGUE),
        "both ends on constants::PROLOGUE, again",
    );
    assert_eq!(
        ratified, again,
        "{name}: the same prologue and the same coins give the same session"
    );
    let other = completed(
        prologue_run::<S>(psk, OTHER_PROLOGUE, OTHER_PROLOGUE),
        "both ends on one non-default prologue",
    );
    assert_ne!(
        ratified, other,
        "{name}: the same coins under another prologue give another session: \
         the prologue is in the handshake hash"
    );

    // The initiator on the ratified prologue, the responder on another.
    match prologue_run::<S>(psk, constants::PROLOGUE, OTHER_PROLOGUE) {
        PrologueRun::Completed(id) => {
            panic!("{name}: a handshake across unequal prologues completed: {id:?}")
        }
        PrologueRun::Failed {
            verb,
            error,
            responder_decaps,
        } => {
            eprintln!("{name} unequal prologues: {verb} failed with {error:?}");
            assert!(
                !matches!(error, HandshakeError::Crypto(_)),
                "{name}: no provider fault was injected: {error:?}"
            );
            assert_eq!(
                verb, "read_msg1_intro",
                "{name}: the responder refuses at the message-1 read"
            );
            assert_eq!(
                responder_decaps, 1,
                "{name}: the refusal cost the responder exactly one decapsulation"
            );
        }
    }
}

/// SPEC §5.1: the prologue binds the wire version into the transcript, so
/// a peer on another prologue fails the handshake cryptographically.
///
/// Measured on hiss 0.5.4, on all eight suites: an initiator on
/// `constants::PROLOGUE` toward a responder on another prologue is refused
/// at the message-1 read, after the responder's one decapsulation, with
/// `DecryptionFailed` (printed, not pinned; the sealed `s` is message 1's
/// first AEAD open). The verb and the decapsulation count are pinned.
/// Equal prologues complete, on the ratified value and on another, and
/// the same coins under the two give two sessions.
#[test]
fn unequal_prologues_fail_at_the_message_1_read() {
    prologue_cases::<Ik1024Aes>(&());
    prologue_cases::<Ik1024Chacha>(&());
    prologue_cases::<Psk1024Aes>(&shared_psk());
    prologue_cases::<Psk1024Chacha>(&shared_psk());
    prologue_cases::<Ik768Aes>(&());
    prologue_cases::<Ik768Chacha>(&());
    prologue_cases::<Psk768Aes>(&shared_psk());
    prologue_cases::<Psk768Chacha>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// Records are bound to their associated data
// ═══════════════════════════════════════════════════════════════════════

const AD_A: &[u8] = b"slither kem seam ad a";
const AD_B: &[u8] = b"slither kem seam ad b";

/// Seal one record under `AD_A`; it must not open under `AD_B`, and must
/// then open under `AD_A` at the same counter on the same receive half.
fn ad_one_way<S: KemHandshake>(seal: &mut S::Seal, open: &mut S::Open, way: &str) {
    let plaintext = b"associated data binds this record";
    let mut record = vec![0u8; plaintext.len() + S::AEAD_TAG_LEN];
    let (counter, n) = S::seal(seal, AD_A, plaintext, &mut record).expect("seal under AD a");
    record.truncate(n);

    let mut out = vec![0u8; record.len()];
    let wrong = S::open(open, counter, AD_B, &record, &mut out);
    eprintln!("{} {way}: open under AD b: {wrong:?}", S::PROTOCOL_NAME);
    assert!(
        wrong.is_err(),
        "{way}: a record sealed under AD a opened under AD b"
    );

    let mut out = vec![0u8; record.len()];
    let n = S::open(open, counter, AD_A, &record, &mut out)
        .unwrap_or_else(|e| panic!("{way}: the record no longer opens under AD a: {e:?}"));
    assert_eq!(&out[..n], plaintext, "{way}: plaintext");
}

fn ad_cases<S: KemHandshake<Kem: SoftwareKem>>(psk: &S::Psk) {
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let (msg1, sent) = begin::<S, _>(&ini, res.public_static(), psk);
    let (_claimed, mid) = intro::<S, _>(&res, &msg1);
    let (_payload, msg2, mut r_seal, mut r_open) = finish::<S, Cp>(mid, psk);
    let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
    let (mut i_seal, mut i_open) = S::into_datagram(transport, epoch());

    ad_one_way::<S>(&mut i_seal, &mut r_open, "initiator to responder");
    ad_one_way::<S>(&mut r_seal, &mut i_open, "responder to initiator");
}

/// A record sealed under one associated data does not open under another,
/// the refused open leaves the receive half usable, and the record then
/// opens under its own associated data. Both directions.
#[test]
fn records_open_only_under_their_associated_data() {
    ad_cases::<Ik1024Aes>(&());
    ad_cases::<Psk1024Chacha>(&shared_psk());
    ad_cases::<Ik768Chacha>(&());
    ad_cases::<Psk768Aes>(&shared_psk());
}

// ═══════════════════════════════════════════════════════════════════════
// The counting KEM provider does what its documentation says
// ═══════════════════════════════════════════════════════════════════════

type FixtureKem = hiss::noise::MlKem768;
type FixtureCiphertext = <FixtureKem as hiss::curve::KemCurve>::Ciphertext;
type FixtureKey = KemPrivateKeyOf<SoftwareKemIdentity<Ik768Aes>>;

/// A software provider, its identity's static-key handle, and a ciphertext
/// encapsulated to that static, for direct provider calls.
fn fixture_parts() -> (SoftwareKemProvider, FixtureKey, FixtureCiphertext) {
    let id = SoftwareKemIdentity::<Ik768Aes>::generate(ChaCha20Rng::from_seed(RES_SEED))
        .expect("generate");
    let (mut sender, _) = open_id(&id);
    let (ciphertext, _secret) =
        hiss::provider::KemProvider::<FixtureKem>::encapsulate(&mut sender, id.public_static())
            .expect("encapsulate");
    let (provider, key) = open_id(&id);
    (provider, key, ciphertext)
}

/// `fail_next_decaps` replaces the armed count rather than adding to it:
/// arming 2 then 1 leaves one fault, which fires once, and arming 0 disarms.
#[test]
fn fail_next_decaps_replaces_the_armed_count() {
    let (inner, key, ciphertext) = fixture_parts();
    let counter = KemCounter::new();
    let provider = counter.provider(inner);

    counter.fail_next_decaps(2);
    counter.fail_next_decaps(1);
    assert_eq!(
        counter.faults_armed(),
        1,
        "the second arming replaced the first"
    );
    let first =
        hiss::provider::KemProvider::<FixtureKem>::decapsulate(&provider, &key, &ciphertext);
    assert!(
        matches!(first, Err(KemFault::Injected)),
        "the one armed fault fires"
    );
    let second =
        hiss::provider::KemProvider::<FixtureKem>::decapsulate(&provider, &key, &ciphertext);
    assert!(second.is_ok(), "no second fault was armed");
    assert_eq!(
        (counter.faults_fired(), counter.faults_armed()),
        (1, 0),
        "fired, armed"
    );

    counter.fail_next_decaps(3);
    counter.fail_next_decaps(0);
    assert_eq!(counter.faults_armed(), 0, "arming 0 disarms");
    let third =
        hiss::provider::KemProvider::<FixtureKem>::decapsulate(&provider, &key, &ciphertext);
    assert!(third.is_ok(), "a disarmed counter fails nothing");
    assert_eq!(counter.faults_fired(), 1, "no fault fired after disarming");
}

/// `calls()` counts every provider method, `generate_static_key` included,
/// one call each; `encaps()` and `decaps()` count only their own method.
#[test]
fn counting_provider_counts_every_method_in_calls() {
    use hiss::provider::{CryptoKeyProvider, KemProvider};

    let (inner, _key, _ciphertext) = fixture_parts();
    let counter = KemCounter::new();
    let mut provider = counter.provider(inner);
    assert_eq!(tri(&counter), (0, 0, 0));

    let static_key = CryptoKeyProvider::<FixtureKem>::generate_static_key(&mut provider)
        .expect("generate_static_key");
    assert_eq!(tri(&counter), (1, 0, 0), "after generate_static_key");
    let _ephemeral = CryptoKeyProvider::<FixtureKem>::generate_ephemeral_key(&mut provider)
        .expect("generate_ephemeral_key");
    assert_eq!(tri(&counter), (2, 0, 0), "after generate_ephemeral_key");
    let public =
        CryptoKeyProvider::<FixtureKem>::public_key(&provider, &static_key).expect("public_key");
    assert_eq!(tri(&counter), (3, 0, 0), "after public_key");
    let (ciphertext, _secret) =
        KemProvider::<FixtureKem>::encapsulate(&mut provider, &public).expect("encapsulate");
    assert_eq!(tri(&counter), (4, 1, 0), "after encapsulate");
    KemProvider::<FixtureKem>::decapsulate(&provider, &static_key, &ciphertext)
        .expect("decapsulate");
    assert_eq!(tri(&counter), (5, 1, 1), "after decapsulate");
}

/// An armed fault fails the decapsulation without reaching the inner
/// provider: with two counters nested, the outer one armed, the inner one
/// sees no call; the next, unarmed decapsulation reaches it.
#[test]
fn armed_fault_never_reaches_the_inner_provider() {
    let (software, key, ciphertext) = fixture_parts();
    let inner = KemCounter::new();
    let outer = KemCounter::new();
    let provider = outer.provider(inner.provider(software));

    outer.fail_next_decaps(1);
    let faulted =
        hiss::provider::KemProvider::<FixtureKem>::decapsulate(&provider, &key, &ciphertext);
    assert!(
        matches!(faulted, Err(KemFault::Injected)),
        "the outer fault fires"
    );
    assert_eq!(tri(&outer), (1, 0, 1), "the outer counter saw the call");
    assert_eq!(
        tri(&inner),
        (0, 0, 0),
        "the faulted call never reached the inner provider"
    );

    let passed =
        hiss::provider::KemProvider::<FixtureKem>::decapsulate(&provider, &key, &ciphertext);
    assert!(passed.is_ok(), "the unarmed call succeeds");
    assert_eq!(tri(&outer), (2, 0, 2), "outer after the unarmed call");
    assert_eq!(
        tri(&inner),
        (1, 0, 1),
        "the unarmed call reached the inner provider"
    );
}
