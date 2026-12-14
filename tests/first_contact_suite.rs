//! The first-contact suite, declared the way an application declares it and
//! driven through its four steps from outside the crate
//! (`docs/spec/16-first-contact.md` FX-2, FX-3 and FX-5).
//!
//! Every suite here comes from `first_contact_channel!`; the handshake runs
//! through the hidden step traits `FirstContactSuite` and
//! `FirstContactSteps<P>`, on the provider and static key handle that a
//! `SoftwareKemIdentity` of an ordinary KEM suite over the same parameter
//! set hands out (one static key serves both, FX-10(1)).
//!
//! Every provider is wrapped in `Counting`, which records each key
//! generation, encapsulation, decapsulation and public-key read, so a test
//! can say how many KEM operations each step made. `Counting` holds an
//! `Rc`, so it is not `Send`: every test here also shows that the step
//! traits ask no `Send` of the provider.
//!
//! Each test's comment names the specification item it checks and the
//! broken build it exists to turn red. Every expected value is a literal
//! taken from the specification.

#![cfg(feature = "first-contact")]

use std::cell::Cell;
use std::num::NonZeroU64;
use std::rc::Rc;

use hiss::curve::{Curve, KemCurve};
use hiss::noise::HandshakeError;
use hiss::provider::{CryptoKeyProvider, KemProvider};
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::constants::{PROLOGUE, REKEY_EPOCH_MSGS};
use slither::first_contact::{FirstContactSteps, FirstContactSuite};
use slither::identity::{Identity, SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider};
use slither::packet::{Channel, HandshakeSteps, SessionKeys};

// ═══════════════════════════════════════════════════════════════════════
// The suites, one module each, declared the way an application declares them
// ═══════════════════════════════════════════════════════════════════════

mod fx768_chacha_blake2s {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
mod fx768_chacha_sha512 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Sha512>; }
}
mod fx768_aesgcm_blake2s {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, AesGcm, Blake2s>; }
}
mod fx768_aesgcm_sha512 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, AesGcm, Sha512>; }
}
mod fx1024_chacha_blake2s {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, ChaChaPoly, Blake2s>; }
}
mod fx1024_chacha_sha512 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, ChaChaPoly, Sha512>; }
}
mod fx1024_aesgcm_blake2s {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, AesGcm, Blake2s>; }
}
mod fx1024_aesgcm_sha512 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, AesGcm, Sha512>; }
}

/// The ordinary KEM suites whose software identities hold the static keys.
mod pq768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod pq1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
}

// ═══════════════════════════════════════════════════════════════════════
// The counting provider
// ═══════════════════════════════════════════════════════════════════════

/// Every provider call, by kind.
#[derive(Default)]
struct Counts {
    keygen: Cell<u32>,
    encaps: Cell<u32>,
    decaps: Cell<u32>,
    public_key: Cell<u32>,
}

/// The KEM operations of FX-3(6): key generations, encapsulations and
/// decapsulations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ops {
    keygen: u32,
    encaps: u32,
    decaps: u32,
}

impl Ops {
    const NONE: Ops = Ops {
        keygen: 0,
        encaps: 0,
        decaps: 0,
    };
    const KEYGEN: Ops = Ops {
        keygen: 1,
        encaps: 0,
        decaps: 0,
    };
    const ENCAPS: Ops = Ops {
        keygen: 0,
        encaps: 1,
        decaps: 0,
    };
    const DECAPS: Ops = Ops {
        keygen: 0,
        encaps: 0,
        decaps: 1,
    };

    fn since(self, before: Ops) -> Ops {
        Ops {
            keygen: self.keygen - before.keygen,
            encaps: self.encaps - before.encaps,
            decaps: self.decaps - before.decaps,
        }
    }
}

impl Counts {
    fn ops(&self) -> Ops {
        Ops {
            keygen: self.keygen.get(),
            encaps: self.encaps.get(),
            decaps: self.decaps.get(),
        }
    }

    /// Every call of any kind, the public-key read included.
    fn calls(&self) -> u32 {
        self.keygen.get() + self.encaps.get() + self.decaps.get() + self.public_key.get()
    }
}

fn bump(c: &Cell<u32>) {
    c.set(c.get() + 1);
}

/// A provider that delegates every operation and counts it. Not `Send`.
struct Counting<P> {
    inner: P,
    counts: Rc<Counts>,
}

impl<C: KemCurve, P: CryptoKeyProvider<C>> CryptoKeyProvider<C> for Counting<P> {
    type Error = P::Error;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        bump(&self.counts.public_key);
        self.inner.public_key(key)
    }
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        bump(&self.counts.keygen);
        self.inner.generate_static_key()
    }
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        bump(&self.counts.keygen);
        self.inner.generate_ephemeral_key()
    }
}

impl<C: KemCurve, P: KemProvider<C>> KemProvider<C> for Counting<P> {
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        bump(&self.counts.encaps);
        self.inner.encapsulate(peer)
    }
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        bump(&self.counts.decaps);
        self.inner.decapsulate(key, ciphertext)
    }
}

/// The provider every handshake here runs on.
type Prov = Counting<SoftwareKemProvider>;

/// The static key handle a software KEM identity hands out on `K`.
type Key<K> = <SoftwareKemProvider as CryptoKeyProvider<K>>::PrivateKey;

// ═══════════════════════════════════════════════════════════════════════
// The parties
// ═══════════════════════════════════════════════════════════════════════

/// One side's identity: its static public key's bytes and a way to open a
/// fresh provider and a handle to its static key for one handshake.
struct Party<K: SoftwareKem> {
    public: Vec<u8>,
    open: Box<dyn Fn() -> (SoftwareKemProvider, Key<K>)>,
}

impl<K: SoftwareKem> Party<K> {
    /// A counting provider, the static key handle, and the counters.
    fn open(&self) -> (Prov, Key<K>, Rc<Counts>) {
        let (inner, key) = (self.open)();
        let counts = Rc::new(Counts::default());
        let provider = Counting {
            inner,
            counts: Rc::clone(&counts),
        };
        (provider, key, counts)
    }
}

/// A software KEM identity of the ordinary suite `Q`, from a fixed seed.
fn party<Q>(seed: u8) -> Party<<Q as Channel>::Curve>
where
    Q: Channel<Curve: SoftwareKem> + HandshakeSteps<SoftwareKemProvider> + 'static,
    <<Q as Channel>::Curve as Curve>::PublicKey: AsRef<[u8]>,
{
    let id = SoftwareKemIdentity::<Q>::generate(ChaCha20Rng::from_seed([seed; 32]))
        .expect("a software KEM identity is generated");
    let public = id.public_static().as_ref().to_vec();
    Party {
        public,
        open: Box::new(move || id.open().expect("a software KEM identity opens")),
    }
}

fn parties768() -> (Party<hiss::noise::MlKem768>, Party<hiss::noise::MlKem768>) {
    (party::<pq768::S>(1), party::<pq768::S>(2))
}

fn parties1024() -> (Party<hiss::noise::MlKem1024>, Party<hiss::noise::MlKem1024>) {
    (party::<pq1024::S>(1), party::<pq1024::S>(2))
}

// ═══════════════════════════════════════════════════════════════════════
// Inputs
// ═══════════════════════════════════════════════════════════════════════

/// FX-2(4): `PROLOGUE(8) ‖ len(1) ‖ context(len)`.
fn prologue(context: &[u8]) -> Vec<u8> {
    let mut p = PROLOGUE.to_vec();
    p.push(u8::try_from(context.len()).expect("a context is at most 255 bytes"));
    p.extend_from_slice(context);
    p
}

fn secret(byte: u8) -> Psk {
    Psk::from_bytes([byte; 32])
}

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(REKEY_EPOCH_MSGS).expect("the epoch length is not zero")
}

const CONTEXT: &[u8] = b"abc";
const SECRET: u8 = 0x5e;

/// The helper's prologue is the specification's worked example, so every
/// test below hands the steps the prologue FX-2(4) defines.
#[test]
fn the_prologue_helper_is_the_specified_layout() {
    assert_eq!(
        prologue(b"abc"),
        [
            0x73, 0x6c, 0x69, 0x74, 0x68, 0x65, 0x72, 0x01, 0x03, 0x61, 0x62, 0x63
        ]
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The full handshake
// ═══════════════════════════════════════════════════════════════════════

/// Everything one completed handshake leaves behind.
struct Done<F: FirstContactSuite> {
    msgs: [Vec<u8>; 4],
    /// The responder's key as the initiator read it from message 2.
    claimed_by_initiator: F::RemoteStatic,
    /// The initiator's key as the responder read it from message 3.
    claimed_by_responder: F::RemoteStatic,
    /// The responder's key as message 4 proved it to the initiator.
    proven_by_initiator: F::RemoteStatic,
    init_seal: F::Seal,
    init_open: F::Open,
    resp_seal: F::Seal,
    resp_open: F::Open,
    /// KEM operations made by `initiator()` and `responder()`.
    constructors: (Ops, Ops),
    /// The initiator's KEM operations at write_msg1, read_msg2,
    /// write_msg3, read_msg4.
    init_steps: [Ops; 4],
    /// The responder's KEM operations at read_msg1, write_msg2, read_msg3,
    /// write_msg4.
    resp_steps: [Ops; 4],
}

fn handshake<F, K>(ini: &Party<K>, rsp: &Party<K>) -> Done<F>
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let pro = prologue(CONTEXT);
    let secret = secret(SECRET);
    let (ip, ikey, ic) = ini.open();
    let (rp, rkey, rc) = rsp.open();

    let i = F::initiator(ip, &pro);
    let r = F::responder(rp, &pro);
    let constructors = (ic.ops(), rc.ops());

    let i0 = ic.ops();
    let (m1, i) = F::write_msg1(i, &secret).expect("message 1 is written");
    let i1 = ic.ops();

    let r0 = rc.ops();
    let r = F::read_msg1(r, &m1, &secret).expect("message 1 is read");
    let r1 = rc.ops();
    let (m2, r) = F::write_msg2(r, rkey).expect("message 2 is written");
    let r2 = rc.ops();

    let (claimed_by_initiator, i) = F::read_msg2(i, &m2).expect("message 2 is read");
    let i2 = ic.ops();
    let (m3, i) = F::write_msg3(i, ikey).expect("message 3 is written");
    let i3 = ic.ops();

    let (claimed_by_responder, r) = F::read_msg3(r, &m3).expect("message 3 is read");
    let r3 = rc.ops();
    let (m4, resp_seal, resp_open) = F::write_msg4(r, epoch()).expect("message 4 is written");
    let r4 = rc.ops();

    let (proven_by_initiator, init_seal, init_open) =
        F::read_msg4(i, &m4, epoch()).expect("message 4 is read");
    let i4 = ic.ops();

    Done {
        msgs: [m1, m2, m3, m4],
        claimed_by_initiator,
        claimed_by_responder,
        proven_by_initiator,
        init_seal,
        init_open,
        resp_seal,
        resp_open,
        constructors,
        init_steps: [i1.since(i0), i2.since(i1), i3.since(i2), i4.since(i3)],
        resp_steps: [r1.since(r0), r2.since(r1), r3.since(r2), r4.since(r3)],
    }
}

/// Seal `plaintext` on one half and open it on the other; `None` when the
/// open fails.
fn carry<F: SessionKeys>(
    seal: &mut F::Seal,
    open: &mut F::Open,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let ad = [0x42u8; 14];
    let mut sealed = vec![0u8; plaintext.len() + 16];
    let (counter, n) = F::seal(seal, &ad, plaintext, &mut sealed).expect("a record seals");
    assert_eq!(
        n,
        plaintext.len() + 16,
        "a sealed record is its plaintext and a 16-byte tag"
    );
    let mut out = vec![0u8; n];
    match F::open(open, counter, &ad, &sealed[..n], &mut out) {
        Ok(m) => Some(out[..m].to_vec()),
        Err(_) => None,
    }
}

/// FX-3(3)-(5): both sides reach one session.
/// Each side learns the other's static key (claimed, then proven), the
/// session identifiers are equal and `HASHLEN` long, and one record crosses
/// each way. Broken: a mis-wired split (the initiator's seal opens nowhere),
/// a step returning the wrong key, or messages whose lengths differ from
/// FX-3(4)'s table.
fn completes<F, K>(ini: &Party<K>, rsp: &Party<K>, lens: [usize; 4], hashlen: usize)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
    <K as Curve>::PublicKey: AsRef<[u8]>,
{
    let mut done = handshake::<F, K>(ini, rsp);

    let emitted = [
        done.msgs[0].len(),
        done.msgs[1].len(),
        done.msgs[2].len(),
        done.msgs[3].len(),
    ];
    assert_eq!(emitted, lens, "the four messages have FX-3(4)'s lengths");

    assert_eq!(
        done.claimed_by_initiator.as_ref(),
        &rsp.public[..],
        "message 2 carries the responder's static key"
    );
    assert_eq!(
        done.claimed_by_responder.as_ref(),
        &ini.public[..],
        "message 3 carries the initiator's static key"
    );
    assert_eq!(
        done.proven_by_initiator.as_ref(),
        &rsp.public[..],
        "message 4 proves the responder's static key"
    );
    assert_ne!(ini.public, rsp.public, "the two identities differ");

    let sid_i = F::session_id(&done.init_seal).clone();
    let sid_r = F::session_id(&done.resp_seal).clone();
    assert_eq!(sid_i, sid_r, "both sides hold one session identifier");
    assert_eq!(
        sid_i.as_bytes().len(),
        hashlen,
        "the session identifier is HASHLEN bytes"
    );

    assert_eq!(
        carry::<F>(
            &mut done.init_seal,
            &mut done.resp_open,
            b"initiator to responder"
        ),
        Some(b"initiator to responder".to_vec()),
        "the initiator's seal opens at the responder"
    );
    assert_eq!(
        carry::<F>(
            &mut done.resp_seal,
            &mut done.init_open,
            b"responder to initiator"
        ),
        Some(b"responder to initiator".to_vec()),
        "the responder's seal opens at the initiator"
    );
}

const LENS_768: [usize; 4] = [1200, 2304, 2320, 1120];
const LENS_1024: [usize; 4] = [1584, 3168, 3184, 1600];

/// FX-3(3)-(5) on ML-KEM-768, both ciphers, two hashes. Broken: a mis-wired
/// split, a wrong key out of a read, or a message length off FX-3(4).
#[test]
fn a_full_handshake_completes_on_every_ml_kem_768_suite() {
    let (i, r) = parties768();
    completes::<fx768_chacha_blake2s::Fx, _>(&i, &r, LENS_768, 32);
    completes::<fx768_chacha_sha512::Fx, _>(&i, &r, LENS_768, 64);
    completes::<fx768_aesgcm_blake2s::Fx, _>(&i, &r, LENS_768, 32);
    completes::<fx768_aesgcm_sha512::Fx, _>(&i, &r, LENS_768, 64);
}

/// FX-3(3)-(5) on ML-KEM-1024, both ciphers, two hashes. Broken: as on
/// ML-KEM-768, and a step layer that holds for one parameter set only.
#[test]
fn a_full_handshake_completes_on_every_ml_kem_1024_suite() {
    let (i, r) = parties1024();
    completes::<fx1024_chacha_blake2s::Fx, _>(&i, &r, LENS_1024, 32);
    completes::<fx1024_chacha_sha512::Fx, _>(&i, &r, LENS_1024, 64);
    completes::<fx1024_aesgcm_blake2s::Fx, _>(&i, &r, LENS_1024, 32);
    completes::<fx1024_aesgcm_sha512::Fx, _>(&i, &r, LENS_1024, 64);
}

/// FX-3(5): the session keys are not each side's own. A record the
/// initiator seals does not open with the initiator's own opening half.
/// Broken: a split that gives both sides the same direction.
#[test]
fn a_record_does_not_open_on_the_side_that_sealed_it() {
    let (i, r) = parties768();
    let mut done = handshake::<fx768_chacha_blake2s::Fx, _>(&i, &r);
    assert_eq!(
        carry::<fx768_chacha_blake2s::Fx>(&mut done.init_seal, &mut done.init_open, b"loop"),
        None,
        "the initiator's own record does not open on its own opening half"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Names and lengths (FX-3(1), FX-3(4))
// ═══════════════════════════════════════════════════════════════════════

/// FX-3(1): `"Noise_pqXXpsk1_" key "_" cipher "_" hash`, on both parameter
/// sets, both ciphers and two hashes. Broken: a name built from `pqXX`
/// (no `psk`), or with the key field left out.
#[test]
fn the_protocol_name_is_noise_pqxxpsk1_key_cipher_hash() {
    let cases: [(&str, &str); 8] = [
        (
            <fx768_chacha_blake2s::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s",
        ),
        (
            <fx768_chacha_sha512::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_SHA512",
        ),
        (
            <fx768_aesgcm_blake2s::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM768_AESGCM_BLAKE2s",
        ),
        (
            <fx768_aesgcm_sha512::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM768_AESGCM_SHA512",
        ),
        (
            <fx1024_chacha_blake2s::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM1024_ChaChaPoly_BLAKE2s",
        ),
        (
            <fx1024_chacha_sha512::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM1024_ChaChaPoly_SHA512",
        ),
        (
            <fx1024_aesgcm_blake2s::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM1024_AESGCM_BLAKE2s",
        ),
        (
            <fx1024_aesgcm_sha512::Fx as FirstContactSuite>::PROTOCOL_NAME,
            "Noise_pqXXpsk1_MLKEM1024_AESGCM_SHA512",
        ),
    ];
    for (got, want) in cases {
        assert_eq!(got, want);
    }
}

fn lens<F: FirstContactSuite>() -> [usize; 4] {
    [F::MSG1_LEN, F::MSG2_LEN, F::MSG3_LEN, F::MSG4_LEN]
}

/// FX-3(4): 1200/2304/2320/1120 on ML-KEM-768 and 1584/3168/3184/1600 on
/// ML-KEM-1024, whatever the cipher and hash. Broken: a payload of `N`
/// bytes on any message (every length `N` more), or plain pqXX without the
/// `psk` token (message 1 is then the bare key: 1184, or 1568 on
/// ML-KEM-1024).
#[test]
fn the_message_lengths_are_the_specified_ones_whatever_the_cipher_and_hash() {
    assert_eq!(lens::<fx768_chacha_blake2s::Fx>(), [1200, 2304, 2320, 1120]);
    assert_eq!(lens::<fx768_chacha_sha512::Fx>(), [1200, 2304, 2320, 1120]);
    assert_eq!(lens::<fx768_aesgcm_blake2s::Fx>(), [1200, 2304, 2320, 1120]);
    assert_eq!(lens::<fx768_aesgcm_sha512::Fx>(), [1200, 2304, 2320, 1120]);
    assert_eq!(
        lens::<fx1024_chacha_blake2s::Fx>(),
        [1584, 3168, 3184, 1600]
    );
    assert_eq!(lens::<fx1024_chacha_sha512::Fx>(), [1584, 3168, 3184, 1600]);
    assert_eq!(
        lens::<fx1024_aesgcm_blake2s::Fx>(),
        [1584, 3168, 3184, 1600]
    );
    assert_eq!(lens::<fx1024_aesgcm_sha512::Fx>(), [1584, 3168, 3184, 1600]);
}

// ═══════════════════════════════════════════════════════════════════════
// Message 1 refused before any KEM operation (FX-2(5), FX-3(6))
// ═══════════════════════════════════════════════════════════════════════

/// The responder's side of one message 1: what `read_msg1` returned, and
/// every provider call the responder made, its constructor included.
struct Msg1Outcome {
    result: Result<(), HandshakeError>,
    responder_ops: Ops,
    responder_calls: u32,
}

/// The initiator `FI` writes message 1 with `(secret_i, context_i)`; a
/// fresh responder `FR` reads it with `(secret_r, context_r)`.
fn msg1_between<FI, FR, K>(
    ini: &Party<K>,
    rsp: &Party<K>,
    (secret_i, context_i): (u8, &[u8]),
    (secret_r, context_r): (u8, &[u8]),
) -> Msg1Outcome
where
    K: SoftwareKem,
    FI: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
    FR: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let (ip, _ikey, _ic) = ini.open();
    let (m1, _sent) = FI::write_msg1(FI::initiator(ip, &prologue(context_i)), &secret(secret_i))
        .expect("message 1 is written");
    let (rp, _rkey, rc) = rsp.open();
    let r = FR::responder(rp, &prologue(context_r));
    let result = FR::read_msg1(r, &m1, &secret(secret_r)).map(|_| ());
    Msg1Outcome {
        result,
        responder_ops: rc.ops(),
        responder_calls: rc.calls(),
    }
}

fn assert_refused_without_kem(outcome: &Msg1Outcome, what: &str) {
    match &outcome.result {
        Err(HandshakeError::DecryptionFailed) => {}
        Err(e) => panic!("{what}: message 1 fails its AEAD open, not {e:?}"),
        Ok(()) => panic!("{what}: message 1 is refused"),
    }
    assert_eq!(
        outcome.responder_ops,
        Ops::NONE,
        "{what}: the responder makes no KEM operation before the AEAD open"
    );
    assert_eq!(
        outcome.responder_calls, 0,
        "{what}: the responder makes no provider call at all"
    );
}

fn assert_accepted_without_kem(outcome: &Msg1Outcome, what: &str) {
    if let Err(e) = &outcome.result {
        panic!("{what}: message 1 is read, not {e:?}");
    }
    assert_eq!(
        outcome.responder_ops,
        Ops::NONE,
        "{what}: reading a message 1 makes no KEM operation"
    );
}

/// FX-3(2), FX-7(2)(3): a different secret fails message 1's AEAD open
/// before any KEM operation, and the same message read with the right
/// secret is accepted (so the refusal is the secret's). Broken: a
/// responder that encapsulates to `ek_e` before the AEAD open, or one that
/// ignores the secret.
#[test]
fn a_wrong_secret_fails_message_1_before_any_kem_operation() {
    let (i, r) = parties768();
    type F = fx768_chacha_blake2s::Fx;
    let wrong = msg1_between::<F, F, _>(&i, &r, (SECRET, CONTEXT), (SECRET ^ 1, CONTEXT));
    assert_refused_without_kem(&wrong, "ML-KEM-768, wrong secret");
    let right = msg1_between::<F, F, _>(&i, &r, (SECRET, CONTEXT), (SECRET, CONTEXT));
    assert_accepted_without_kem(&right, "ML-KEM-768, same secret");

    let (i, r) = parties1024();
    type G = fx1024_aesgcm_sha512::Fx;
    let wrong = msg1_between::<G, G, _>(&i, &r, (SECRET, CONTEXT), (SECRET ^ 1, CONTEXT));
    assert_refused_without_kem(&wrong, "ML-KEM-1024, wrong secret");
    let right = msg1_between::<G, G, _>(&i, &r, (SECRET, CONTEXT), (SECRET, CONTEXT));
    assert_accepted_without_kem(&right, "ML-KEM-1024, same secret");
}

/// FX-2(4)(5): the prologue binds the context, so a context differing in
/// one byte (`abd` against `abc`) fails message 1 before any KEM operation.
/// Broken: a step layer that drops or fixes the prologue, or a responder
/// that encapsulates before the AEAD open.
#[test]
fn a_different_context_fails_message_1_before_any_kem_operation() {
    let (i, r) = parties768();
    type F = fx768_aesgcm_blake2s::Fx;
    let wrong = msg1_between::<F, F, _>(&i, &r, (SECRET, b"abc"), (SECRET, b"abd"));
    assert_refused_without_kem(&wrong, "ML-KEM-768, context abd against abc");
    let right = msg1_between::<F, F, _>(&i, &r, (SECRET, b"abc"), (SECRET, b"abc"));
    assert_accepted_without_kem(&right, "ML-KEM-768, context abc on both sides");

    let (i, r) = parties1024();
    type G = fx1024_chacha_sha512::Fx;
    let wrong = msg1_between::<G, G, _>(&i, &r, (SECRET, b"abc"), (SECRET, b"abd"));
    assert_refused_without_kem(&wrong, "ML-KEM-1024, context abd against abc");
    let right = msg1_between::<G, G, _>(&i, &r, (SECRET, b"abc"), (SECRET, b"abc"));
    assert_accepted_without_kem(&right, "ML-KEM-1024, context abc on both sides");
}

/// FX-2(5): a different cipher or hash on the initiator fails message 1 at
/// the responder before any KEM operation (the lengths are the same, so the
/// failure is the AEAD's). Broken: a protocol name that leaves out the
/// cipher or the hash, or a responder that encapsulates before the AEAD
/// open.
#[test]
fn a_different_cipher_or_hash_fails_message_1_before_any_kem_operation() {
    let (i, r) = parties768();
    let ok = (SECRET, CONTEXT);
    assert_refused_without_kem(
        &msg1_between::<fx768_chacha_blake2s::Fx, fx768_aesgcm_blake2s::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-768, ChaChaPoly initiator, AESGCM responder",
    );
    assert_refused_without_kem(
        &msg1_between::<fx768_chacha_blake2s::Fx, fx768_chacha_sha512::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-768, BLAKE2s initiator, SHA512 responder",
    );
    assert_accepted_without_kem(
        &msg1_between::<fx768_aesgcm_blake2s::Fx, fx768_aesgcm_blake2s::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-768, the same suite on both sides",
    );

    let (i, r) = parties1024();
    assert_refused_without_kem(
        &msg1_between::<fx1024_aesgcm_sha512::Fx, fx1024_chacha_sha512::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-1024, AESGCM initiator, ChaChaPoly responder",
    );
    assert_refused_without_kem(
        &msg1_between::<fx1024_aesgcm_sha512::Fx, fx1024_aesgcm_blake2s::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-1024, SHA512 initiator, BLAKE2s responder",
    );
    assert_accepted_without_kem(
        &msg1_between::<fx1024_chacha_sha512::Fx, fx1024_chacha_sha512::Fx, _>(&i, &r, ok, ok),
        "ML-KEM-1024, the same suite on both sides",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Exact lengths at every read (FX-3(4))
// ═══════════════════════════════════════════════════════════════════════

/// How a message is changed before it is read.
#[derive(Clone, Copy, Debug)]
enum Len {
    /// As written.
    Exact,
    /// The last byte dropped.
    Short,
    /// One zero byte appended.
    Long,
}

fn reshape(msg: &[u8], len: Len) -> Vec<u8> {
    match len {
        Len::Exact => msg.to_vec(),
        Len::Short => msg[..msg.len() - 1].to_vec(),
        Len::Long => {
            let mut v = msg.to_vec();
            v.push(0);
            v
        }
    }
}

/// Run the handshake honestly up to message `n` (1 to 4), hand its reader
/// the message reshaped by `len`, and report what that read returned and
/// how many provider calls the reader made during it.
fn read_reshaped<F, K>(
    ini: &Party<K>,
    rsp: &Party<K>,
    n: u8,
    len: Len,
) -> (Result<(), HandshakeError>, u32)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let pro = prologue(CONTEXT);
    let secret = secret(SECRET);
    let (ip, ikey, ic) = ini.open();
    let (rp, rkey, rc) = rsp.open();
    let i = F::initiator(ip, &pro);
    let r = F::responder(rp, &pro);

    let (m1, i) = F::write_msg1(i, &secret).expect("message 1 is written");
    let m1 = reshape(&m1, if n == 1 { len } else { Len::Exact });
    let before = rc.calls();
    let r = F::read_msg1(r, &m1, &secret);
    if n == 1 {
        return (r.map(|_| ()), rc.calls() - before);
    }
    let r = r.expect("message 1 is read");

    let (m2, r) = F::write_msg2(r, rkey).expect("message 2 is written");
    let m2 = reshape(&m2, if n == 2 { len } else { Len::Exact });
    let before = ic.calls();
    let i = F::read_msg2(i, &m2);
    if n == 2 {
        return (i.map(|_| ()), ic.calls() - before);
    }
    let (_, i) = i.expect("message 2 is read");

    let (m3, i) = F::write_msg3(i, ikey).expect("message 3 is written");
    let m3 = reshape(&m3, if n == 3 { len } else { Len::Exact });
    let before = rc.calls();
    let r = F::read_msg3(r, &m3);
    if n == 3 {
        return (r.map(|_| ()), rc.calls() - before);
    }
    let (_, r) = r.expect("message 3 is read");

    let (m4, _, _) = F::write_msg4(r, epoch()).expect("message 4 is written");
    let m4 = reshape(&m4, if n == 4 { len } else { Len::Exact });
    let before = ic.calls();
    let i = F::read_msg4(i, &m4, epoch());
    (i.map(|_| ()), ic.calls() - before)
}

fn every_read_takes_only_its_exact_length<F, K>(ini: &Party<K>, rsp: &Party<K>)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    for n in 1..=4u8 {
        for len in [Len::Short, Len::Long] {
            let (result, calls) = read_reshaped::<F, K>(ini, rsp, n, len);
            match result {
                Err(HandshakeError::MessageTooShort) => {}
                Err(e) => panic!(
                    "{}: message {n}, {len:?}: refused as MessageTooShort, not {e:?}",
                    F::PROTOCOL_NAME
                ),
                Ok(()) => panic!("{}: message {n}, {len:?}: refused", F::PROTOCOL_NAME),
            }
            assert_eq!(
                calls,
                0,
                "{}: message {n}, {len:?}: no provider call before the length check",
                F::PROTOCOL_NAME
            );
        }
        let (result, _) = read_reshaped::<F, K>(ini, rsp, n, Len::Exact);
        if let Err(e) = result {
            panic!(
                "{}: message {n} at its exact length is read, not {e:?}",
                F::PROTOCOL_NAME
            );
        }
    }
}

/// FX-3(4): every read takes exactly its message's length; one byte short
/// and one byte long are both `MessageTooShort`, with no provider call,
/// and the exact length is read. Broken: a read that truncates a long
/// message or pads a short one, or that reaches the provider before
/// checking the length.
#[test]
fn every_read_refuses_one_byte_short_and_one_byte_long() {
    let (i, r) = parties768();
    every_read_takes_only_its_exact_length::<fx768_chacha_blake2s::Fx, _>(&i, &r);
    let (i, r) = parties1024();
    every_read_takes_only_its_exact_length::<fx1024_aesgcm_sha512::Fx, _>(&i, &r);
}

// ═══════════════════════════════════════════════════════════════════════
// KEM operations per step (FX-3(6))
// ═══════════════════════════════════════════════════════════════════════

fn kem_operations_are_the_specified_ones<F, K>(ini: &Party<K>, rsp: &Party<K>)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let done = handshake::<F, K>(ini, rsp);
    assert_eq!(
        done.constructors,
        (Ops::NONE, Ops::NONE),
        "{}: building either side makes no KEM operation",
        F::PROTOCOL_NAME
    );
    assert_eq!(
        done.init_steps,
        [Ops::KEYGEN, Ops::DECAPS, Ops::ENCAPS, Ops::DECAPS],
        "{}: the initiator generates at message 1, decapsulates at 2, encapsulates at 3, \
         decapsulates at 4",
        F::PROTOCOL_NAME
    );
    assert_eq!(
        done.resp_steps,
        [Ops::NONE, Ops::ENCAPS, Ops::DECAPS, Ops::ENCAPS],
        "{}: the responder makes none at message 1, encapsulates at 2, decapsulates at 3, \
         encapsulates at 4",
        F::PROTOCOL_NAME
    );
}

/// FX-3(6): the initiator makes one key generation (message 1), one
/// decapsulation (message 2), one encapsulation (message 3) and one
/// decapsulation (message 4); the responder none to read message 1, one
/// encapsulation for message 2, one decapsulation for message 3 and one
/// encapsulation for message 4. Broken: a responder that decapsulates or
/// encapsulates at message 1 (the pqIK habit), or any step that repeats an
/// operation.
#[test]
fn each_step_makes_exactly_its_kem_operations() {
    let (i, r) = parties768();
    kem_operations_are_the_specified_ones::<fx768_chacha_sha512::Fx, _>(&i, &r);
    let (i, r) = parties1024();
    kem_operations_are_the_specified_ones::<fx1024_aesgcm_blake2s::Fx, _>(&i, &r);
}

// ═══════════════════════════════════════════════════════════════════════
// Fresh coins per answer (FX-3(3))
// ═══════════════════════════════════════════════════════════════════════

fn two_answers_differ<F, K>(ini: &Party<K>, rsp: &Party<K>, ct_len: usize)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let pro = prologue(CONTEXT);
    let secret = secret(SECRET);
    let (ip, _ikey, _ic) = ini.open();
    let (m1, _sent) = F::write_msg1(F::initiator(ip, &pro), &secret).expect("message 1 is written");

    let mut answers = Vec::new();
    for _ in 0..2 {
        let (rp, rkey, _rc) = rsp.open();
        let r = F::read_msg1(F::responder(rp, &pro), &m1, &secret).expect("message 1 is read");
        let (m2, _answered) = F::write_msg2(r, rkey).expect("message 2 is written");
        answers.push(m2);
    }
    assert_eq!(answers[0].len(), answers[1].len());
    assert_ne!(
        answers[0][..ct_len],
        answers[1][..ct_len],
        "{}: each answer encapsulates afresh (ct_1 differs)",
        F::PROTOCOL_NAME
    );
}

/// FX-3(3): message 2 starts with `ct_1 = Encaps(ek_e)`, drawn afresh for
/// each answer, so two responders answering one message 1 write different
/// messages 2. Broken: a step layer that caches message 2 by message 1, or
/// encapsulates with fixed coins.
#[test]
fn two_answers_to_one_message_1_differ() {
    let (i, r) = parties768();
    two_answers_differ::<fx768_chacha_blake2s::Fx, _>(&i, &r, 1088);
    let (i, r) = parties1024();
    two_answers_differ::<fx1024_chacha_blake2s::Fx, _>(&i, &r, 1568);
}

// ═══════════════════════════════════════════════════════════════════════
// The rekey epoch handed to the split (FX-3(5), SE-1)
// ═══════════════════════════════════════════════════════════════════════

/// The four session halves of one handshake whose responder splits with
/// `resp_epoch` and whose initiator splits with `init_epoch`:
/// (initiator seal, initiator open, responder seal, responder open).
fn halves_with_epochs<F, K>(
    ini: &Party<K>,
    rsp: &Party<K>,
    resp_epoch: u64,
    init_epoch: u64,
) -> (F::Seal, F::Open, F::Seal, F::Open)
where
    K: SoftwareKem,
    F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
{
    let pro = prologue(CONTEXT);
    let secret = secret(SECRET);
    let (ip, ikey, _ic) = ini.open();
    let (rp, rkey, _rc) = rsp.open();
    let resp_epoch = NonZeroU64::new(resp_epoch).expect("an epoch is not zero");
    let init_epoch = NonZeroU64::new(init_epoch).expect("an epoch is not zero");

    let (m1, i) = F::write_msg1(F::initiator(ip, &pro), &secret).expect("message 1 is written");
    let r = F::read_msg1(F::responder(rp, &pro), &m1, &secret).expect("message 1 is read");
    let (m2, r) = F::write_msg2(r, rkey).expect("message 2 is written");
    let (_, i) = F::read_msg2(i, &m2).expect("message 2 is read");
    let (m3, i) = F::write_msg3(i, ikey).expect("message 3 is written");
    let (_, r) = F::read_msg3(r, &m3).expect("message 3 is read");
    let (m4, resp_seal, resp_open) = F::write_msg4(r, resp_epoch).expect("message 4 is written");
    let (_, init_seal, init_open) = F::read_msg4(i, &m4, init_epoch).expect("message 4 is read");
    (init_seal, init_open, resp_seal, resp_open)
}

/// Carry `n` records one way, at counters 0 to `n - 1`, and say which
/// opened.
fn opened<F: SessionKeys>(seal: &mut F::Seal, open: &mut F::Open, n: usize) -> Vec<bool> {
    (0..n)
        .map(|c| carry::<F>(seal, open, format!("record {c}").as_bytes()).is_some())
        .collect()
}

/// SE-1(1): the epoch of counter `c` is `floor(c / epoch)`, and the split
/// of FX-3(5) is given the epoch length by the caller. With an epoch of 2
/// on both sides, five records each way (counters 0 to 4, epochs 0, 1 and
/// 2) all open. Broken: write_msg4 or read_msg4 splitting with an epoch
/// other than its argument; the two sides then rekey at different
/// counters and the second record fails.
#[test]
fn records_cross_every_rekey_when_both_sides_split_with_one_small_epoch() {
    fn check<F, K>(ini: &Party<K>, rsp: &Party<K>)
    where
        K: SoftwareKem,
        F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
    {
        let (mut is, mut io, mut rs, mut ro) = halves_with_epochs::<F, K>(ini, rsp, 2, 2);
        assert_eq!(
            opened::<F>(&mut is, &mut ro, 5),
            [true; 5],
            "{}: initiator to responder across two rekeys",
            F::PROTOCOL_NAME
        );
        assert_eq!(
            opened::<F>(&mut rs, &mut io, 5),
            [true; 5],
            "{}: responder to initiator across two rekeys",
            F::PROTOCOL_NAME
        );
    }
    let (i, r) = parties768();
    check::<fx768_chacha_blake2s::Fx, _>(&i, &r);
    let (i, r) = parties1024();
    check::<fx1024_chacha_blake2s::Fx, _>(&i, &r);
}

/// SE-1(1) and FX-3(5), the other side of the bound: the epoch argument
/// is used, by both steps. A responder splitting with 2 and an initiator
/// splitting with 4 agree on counters 0 and 1 and disagree at counter 2,
/// in both directions. Broken: both write_msg4 and read_msg4 ignoring
/// their argument in favour of one fixed epoch, which the previous test
/// cannot see (every record would open here).
#[test]
fn mismatched_epochs_fail_at_the_counter_of_the_smaller_epoch() {
    fn check<F, K>(ini: &Party<K>, rsp: &Party<K>)
    where
        K: SoftwareKem,
        F: FirstContactSteps<Prov> + FirstContactSuite<Kem = K>,
    {
        let (mut is, mut io, mut rs, mut ro) = halves_with_epochs::<F, K>(ini, rsp, 2, 4);
        assert_eq!(
            opened::<F>(&mut is, &mut ro, 3),
            [true, true, false],
            "{}: initiator (epoch 4) to responder (epoch 2)",
            F::PROTOCOL_NAME
        );
        assert_eq!(
            opened::<F>(&mut rs, &mut io, 3),
            [true, true, false],
            "{}: responder (epoch 2) to initiator (epoch 4)",
            F::PROTOCOL_NAME
        );
    }
    let (i, r) = parties768();
    check::<fx768_chacha_blake2s::Fx, _>(&i, &r);
    let (i, r) = parties1024();
    check::<fx1024_chacha_blake2s::Fx, _>(&i, &r);
}
