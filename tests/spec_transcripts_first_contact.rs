//! The pqXXpsk1 handshake transcripts published in `docs/spec/vectors/`
//! (docs/spec/15-test-vectors.md, TV-13), derived from primitives.
//!
//! Each test runs the four handshake messages of a first-contact suite,
//! declared with `first_contact_channel!`, through the step traits, on two
//! software KEM identities whose generators record every draw. From the
//! recorded draws, this file then derives the same handshake a second time
//! with its own Noise state machine: BLAKE2s, HMAC-BLAKE2s, an HKDF written
//! here, ChaCha20-Poly1305 and ML-KEM, applying the writer's steps of
//! FX-3(3) token by token over the prologue of FX-2(4). No handshake,
//! symmetric-state or Noise-pattern code of the crate or of its Noise
//! library takes part in the derivation.
//!
//! Every byte of the four messages must agree, the handshake hash after
//! message 4 must equal the session identifier both sides report, and one
//! record each way must cross between the session the steps produced and
//! the keys `Split` yields in the derivation. The published text is written
//! from the derivation; its messages and session identifier are then read
//! back from the text and compared with the steps' output.
//!
//! To regenerate the files after a deliberate change, run this test with
//! `SLITHER_BLESS_TRANSCRIPTS=1`; it then writes the files instead of
//! comparing them (the derivation and the steps are still compared first).

#![cfg(feature = "first-contact")]

use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::num::NonZeroU64;
use std::rc::Rc;

use hiss::curve::Curve;
use hiss::noise::{Cipher, Hash};
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};
use slither::first_contact::{FirstContactSteps, FirstContactSuite};
use slither::identity::{Identity, SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider};
use slither::packet::{Channel, HandshakeSteps, SessionKeys};
use slither::prelude::*;

mod fx768 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
mod fx1024 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, ChaChaPoly, Blake2s>; }
}
/// The ordinary KEM suites whose software identities hold the static keys
/// (one static key serves both, FX-10).
mod pq768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod pq1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
}

/// `b"slither\x01"`, written here rather than taken from the crate.
const PROLOGUE: &[u8] = b"slither\x01";
/// The secret of TV-12: the bytes `00..1f`.
const SECRET: [u8; 32] = {
    let mut s = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        s[i] = i as u8;
        i += 1;
    }
    s
};
const CONTEXT: &[u8] = b"abc";
const GEN_A: [u8; 32] = [0x33; 32];
const GEN_B: [u8; 32] = [0x44; 32];
/// The rekey epoch handed to the split; any non-zero value serves here.
const EPOCH: u64 = 65_536;
/// Stand-in associated data for the records carried across the session.
const AD: [u8; 14] = [0x5a; 14];
const A_TO_B: &[u8] = b"first contact a->b";
const B_TO_A: &[u8] = b"first contact b->a";

const FILE_768: &str = "docs/spec/vectors/fx-mlkem768-chachapoly-blake2s.txt";
const FILE_1024: &str = "docs/spec/vectors/fx-mlkem1024-chachapoly-blake2s.txt";
const PUBLISHED_768: &str = include_str!("../docs/spec/vectors/fx-mlkem768-chachapoly-blake2s.txt");
const PUBLISHED_1024: &str =
    include_str!("../docs/spec/vectors/fx-mlkem1024-chachapoly-blake2s.txt");

// ═══════════════════════════════════════════════════════════════════════
// Inputs: a recording generator
// ═══════════════════════════════════════════════════════════════════════

/// A ChaCha20 generator that logs every draw, in order.
struct Recording {
    inner: ChaCha20Rng,
    log: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl Recording {
    fn new(seed: [u8; 32]) -> (Self, Rc<RefCell<Vec<Vec<u8>>>>) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let rng = Self {
            inner: ChaCha20Rng::from_seed(seed),
            log: log.clone(),
        };
        (rng, log)
    }
}

impl TryRng for Recording {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let v = self.inner.next_u32();
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let v = self.inner.next_u64();
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.inner.fill_bytes(dst);
        self.log.borrow_mut().push(dst.to_vec());
        Ok(())
    }
}
impl TryCryptoRng for Recording {}

/// The values a ChaCha20 generator seeded with `sub_seed` yields, in
/// order: the per-handshake (or per-static) generator a software KEM
/// identity seeds from one 32-byte draw of its own generator.
fn sub_stream(sub_seed: &[u8], lens: &[usize]) -> Vec<Vec<u8>> {
    let mut rng = ChaCha20Rng::from_seed(sub_seed.try_into().expect("32-byte sub-seed"));
    lens.iter()
        .map(|&n| {
            let mut v = vec![0u8; n];
            rng.fill_bytes(&mut v);
            v
        })
        .collect()
}

/// FX-2(4): `PROLOGUE(8) ‖ len(1) ‖ context(len)`.
fn prologue(context: &[u8]) -> Vec<u8> {
    let mut p = PROLOGUE.to_vec();
    p.push(u8::try_from(context.len()).expect("a context is at most 255 bytes"));
    p.extend_from_slice(context);
    p
}

// ═══════════════════════════════════════════════════════════════════════
// The parameter sets, through ML-KEM primitives only
// ═══════════════════════════════════════════════════════════════════════

/// A FIPS 203 operation on two byte strings that yields two: key
/// generation from `d`, `z`, or encapsulation to `ek` with coins `m`.
type KemPair = fn(&[u8], &[u8]) -> (Vec<u8>, Vec<u8>);

/// One ML-KEM parameter set: its name token, its sizes and its three
/// FIPS 203 operations on byte strings.
struct Set {
    /// The `key` component of the protocol name (FX-3(1)).
    key: &'static str,
    /// The parameter set as the transcript text names it.
    label: &'static str,
    /// Encapsulation-key and ciphertext lengths, `PK` and `CT`.
    pk: usize,
    ct: usize,
    /// FX-3(4)'s message lengths.
    lens: [usize; 4],
    /// `ML-KEM.KeyGen_internal(d, z)`: (encapsulation key, decapsulation key).
    keypair: KemPair,
    /// `ML-KEM.Encaps_internal(ek, m)`: (ciphertext, shared secret).
    encaps: KemPair,
    /// `ML-KEM.Decaps(dk, ct)`: the shared secret.
    decaps: fn(&[u8], &[u8]) -> Vec<u8>,
}

fn seed32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

const ML_KEM_768: Set = Set {
    key: "MLKEM768",
    label: "ML-KEM-768",
    pk: 1184,
    ct: 1088,
    lens: [1200, 2304, 2320, 1120],
    keypair: |d, z| {
        let (ek, dk) = cryptoxide::mlkem::keypair768(&seed32(d), &seed32(z));
        (ek.as_ref().to_vec(), dk.as_ref().to_vec())
    },
    encaps: |ek, m| {
        let ek = cryptoxide::mlkem::EncapsulationKey768::try_from(ek).expect("a valid key");
        let (ct, k) = cryptoxide::mlkem::encapsulate768(&ek, &seed32(m));
        (ct.as_ref().to_vec(), k.as_ref().to_vec())
    },
    decaps: |dk, ct| {
        let dk = cryptoxide::mlkem::DecapsulationKey768::try_from(dk).expect("a valid key");
        let ct = cryptoxide::mlkem::Ciphertext768::try_from(ct).expect("a ciphertext");
        cryptoxide::mlkem::decapsulate768(&dk, &ct)
            .as_ref()
            .to_vec()
    },
};

const ML_KEM_1024: Set = Set {
    key: "MLKEM1024",
    label: "ML-KEM-1024",
    pk: 1568,
    ct: 1568,
    lens: [1584, 3168, 3184, 1600],
    keypair: |d, z| {
        let (ek, dk) = cryptoxide::mlkem::keypair1024(&seed32(d), &seed32(z));
        (ek.as_ref().to_vec(), dk.as_ref().to_vec())
    },
    encaps: |ek, m| {
        let ek = cryptoxide::mlkem::EncapsulationKey1024::try_from(ek).expect("a valid key");
        let (ct, k) = cryptoxide::mlkem::encapsulate1024(&ek, &seed32(m));
        (ct.as_ref().to_vec(), k.as_ref().to_vec())
    },
    decaps: |dk, ct| {
        let dk = cryptoxide::mlkem::DecapsulationKey1024::try_from(dk).expect("a valid key");
        let ct = cryptoxide::mlkem::Ciphertext1024::try_from(ct).expect("a ciphertext");
        cryptoxide::mlkem::decapsulate1024(&dk, &ct)
            .as_ref()
            .to_vec()
    },
};

impl Set {
    /// FX-3(1): `"Noise_pqXXpsk1_" key "_" cipher "_" hash`.
    fn protocol_name(&self) -> String {
        format!("Noise_pqXXpsk1_{}_ChaChaPoly_BLAKE2s", self.key)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// An independent Noise state machine (BLAKE2s, ChaCha20-Poly1305)
// ═══════════════════════════════════════════════════════════════════════

struct Sym {
    ck: Vec<u8>,
    h: Vec<u8>,
    k: Option<[u8; 32]>,
    n: u64,
}

/// Noise's HKDF over HMAC-BLAKE2s, written out.
fn hkdf(ck: &[u8], ikm: &[u8], outputs: usize) -> Vec<Vec<u8>> {
    let temp = Blake2s::hmac(ck, ikm);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=outputs {
        let mut data = prev.clone();
        data.push(i as u8);
        prev = Blake2s::hmac(&temp, &data);
        out.push(prev.clone());
    }
    out
}

fn key32(v: &[u8]) -> [u8; 32] {
    v[..32].try_into().expect("32 bytes")
}

fn seal(k: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let key = ChaChaPoly::key(k);
    let mut out = vec![0u8; pt.len() + 16];
    let written = ChaChaPoly::encrypt(&key, n, ad, pt, &mut out).expect("AEAD seal");
    assert_eq!(written, out.len());
    out
}

fn open(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let key = ChaChaPoly::key(k);
    let mut out = vec![0u8; ct.len() - 16];
    ChaChaPoly::decrypt(&key, n, ad, ct, &mut out).ok()?;
    Some(out)
}

impl Sym {
    /// `InitializeSymmetric(name)`: the name padded to `HASHLEN` if it fits,
    /// hashed otherwise; `ck = h`; no cipher key.
    fn new(name: &str) -> Self {
        let h = if name.len() <= 32 {
            let mut h = name.as_bytes().to_vec();
            h.resize(32, 0);
            h
        } else {
            Blake2s::hash(name.as_bytes())
        };
        Self {
            ck: h.clone(),
            h,
            k: None,
            n: 0,
        }
    }
    fn mix_hash(&mut self, data: &[u8]) {
        self.h = Blake2s::hash_two(&self.h, data);
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let o = hkdf(&self.ck, ikm, 2);
        self.ck = o[0].clone();
        self.k = Some(key32(&o[1]));
        self.n = 0;
    }
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let o = hkdf(&self.ck, ikm, 3);
        self.ck = o[0].clone();
        self.mix_hash(&o[1].clone());
        self.k = Some(key32(&o[2]));
        self.n = 0;
    }
    /// `EncryptAndHash`: every call here comes after message 1's `e` has
    /// set a cipher key (FX-3(2)), so there is no plaintext branch.
    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Vec<u8> {
        let k = self.k.expect("a cipher key is set from message 1's e on");
        let ct = seal(&k, self.n, &self.h, pt);
        self.n += 1;
        self.mix_hash(&ct);
        ct
    }
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let o = hkdf(&self.ck, &[], 2);
        (key32(&o[0]), key32(&o[1]))
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The derivation: FX-3(3)'s writer steps, token by token
// ═══════════════════════════════════════════════════════════════════════

/// Which rules the derivation applies. `Rules::SPEC` is FX-2(4) and
/// FX-3(2)-(3); each other value breaks one rule, to show the comparison
/// separates it.
#[derive(Clone, Copy, Debug)]
struct Rules {
    /// FX-3(2): the pattern holds `psk`, so `e` is also `MixKey`ed.
    mix_key_e: bool,
    /// FX-3: `psk` follows message 1's `e`.
    psk_after_e: bool,
    /// FX-2(4): the length byte between `PROLOGUE` and the context.
    length_byte: bool,
}

impl Rules {
    const SPEC: Rules = Rules {
        mix_key_e: true,
        psk_after_e: true,
        length_byte: true,
    };
}

/// The fixed and recorded inputs of one handshake.
#[derive(Clone)]
struct Inputs {
    context: Vec<u8>,
    prologue: Vec<u8>,
    /// A's (the initiator's) static seed `d`, `z`.
    static_a: [Vec<u8>; 2],
    /// B's (the responder's) static seed `d`, `z`.
    static_b: [Vec<u8>; 2],
    /// A's ephemeral seed `d`, `z` (message 1, `e`).
    eph_a: [Vec<u8>; 2],
    /// B's coins for message 2's `ekem`.
    m_ekem_b: Vec<u8>,
    /// A's coins for message 3's `skem`.
    m_skem_a: Vec<u8>,
    /// B's coins for message 4's `skem`.
    m_skem_b: Vec<u8>,
}

/// Everything the derivation computes.
#[derive(Clone)]
struct Derived {
    ek_a: Vec<u8>,
    ek_b: Vec<u8>,
    ek_e: Vec<u8>,
    /// `K_1`, `K_2`, `K_3` of FX-3(3).
    shared: [Vec<u8>; 3],
    /// The handshake hash after each message; the last is the session
    /// identifier (FX-3(5)).
    h: [Vec<u8>; 4],
    msgs: [Vec<u8>; 4],
    k_ab: [u8; 32],
    k_ba: [u8; 32],
}

fn derive(set: &Set, inp: &Inputs, rules: Rules) -> Derived {
    let (ek_a, dk_a) = (set.keypair)(&inp.static_a[0], &inp.static_a[1]);
    let (ek_b, dk_b) = (set.keypair)(&inp.static_b[0], &inp.static_b[1]);
    let (ek_e, dk_e) = (set.keypair)(&inp.eph_a[0], &inp.eph_a[1]);

    let mut s = Sym::new(&set.protocol_name());
    if rules.length_byte {
        s.mix_hash(&inp.prologue);
    } else {
        let mut p = PROLOGUE.to_vec();
        p.extend_from_slice(&inp.context);
        s.mix_hash(&p);
    }

    // Message 1, initiator: e, psk, payload.
    if !rules.psk_after_e {
        s.mix_key_and_hash(&SECRET);
    }
    let mut m1 = ek_e.clone();
    s.mix_hash(&ek_e);
    if rules.mix_key_e {
        s.mix_key(&ek_e);
    }
    if rules.psk_after_e {
        s.mix_key_and_hash(&SECRET);
    }
    m1.extend(s.encrypt_and_hash(&[]));
    let h1 = s.h.clone();

    // Message 2, responder: ekem, s, payload.
    let (ct_1, k_1) = (set.encaps)(&ek_e, &inp.m_ekem_b);
    assert_eq!(
        (set.decaps)(&dk_e, &ct_1),
        k_1,
        "A's ephemeral decapsulates ct_1 to K_1"
    );
    let mut m2 = ct_1.clone();
    s.mix_hash(&ct_1);
    s.mix_key(&k_1);
    m2.extend(s.encrypt_and_hash(&ek_b));
    m2.extend(s.encrypt_and_hash(&[]));
    let h2 = s.h.clone();

    // Message 3, initiator: skem, s, payload.
    let (ct_2, k_2) = (set.encaps)(&ek_b, &inp.m_skem_a);
    assert_eq!(
        (set.decaps)(&dk_b, &ct_2),
        k_2,
        "B's static decapsulates ct_2 to K_2"
    );
    let mut m3 = s.encrypt_and_hash(&ct_2);
    s.mix_key_and_hash(&k_2);
    m3.extend(s.encrypt_and_hash(&ek_a));
    m3.extend(s.encrypt_and_hash(&[]));
    let h3 = s.h.clone();

    // Message 4, responder: skem, payload.
    let (ct_3, k_3) = (set.encaps)(&ek_a, &inp.m_skem_b);
    assert_eq!(
        (set.decaps)(&dk_a, &ct_3),
        k_3,
        "A's static decapsulates ct_3 to K_3"
    );
    let mut m4 = s.encrypt_and_hash(&ct_3);
    s.mix_key_and_hash(&k_3);
    m4.extend(s.encrypt_and_hash(&[]));
    let h4 = s.h.clone();

    let (k_ab, k_ba) = s.split();
    Derived {
        ek_a,
        ek_b,
        ek_e,
        shared: [k_1, k_2, k_3],
        h: [h1, h2, h3, h4],
        msgs: [m1, m2, m3, m4],
        k_ab,
        k_ba,
    }
}

/// The first differing message (1 to 4) and byte offset, or `None` when
/// all four messages are equal.
fn first_difference(a: &[Vec<u8>; 4], b: &[Vec<u8>; 4]) -> Option<(usize, usize)> {
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        if let Some(at) = x.iter().zip(y).position(|(p, q)| p != q) {
            return Some((i + 1, at));
        }
        if x.len() != y.len() {
            return Some((i + 1, x.len().min(y.len())));
        }
    }
    None
}

// ═══════════════════════════════════════════════════════════════════════
// The steps, on two software KEM identities
// ═══════════════════════════════════════════════════════════════════════

/// One handshake through the step traits, checked against the derivation.
struct Run {
    inputs: Inputs,
    derived: Derived,
    /// The messages the steps wrote.
    msgs: [Vec<u8>; 4],
    /// The session identifier, as the initiator's session reports it.
    session_id: Vec<u8>,
}

fn run<F, Q, K>(set: &Set, context: &[u8]) -> Run
where
    K: SoftwareKem,
    <K as Curve>::PublicKey: AsRef<[u8]>,
    Q: Channel<Curve = K> + HandshakeSteps<SoftwareKemProvider> + 'static,
    F: FirstContactSteps<SoftwareKemProvider> + FirstContactSuite<Kem = K>,
{
    assert_eq!(F::PROTOCOL_NAME, set.protocol_name(), "FX-3(1)'s name");

    let (rng_a, log_a) = Recording::new(GEN_A);
    let (rng_b, log_b) = Recording::new(GEN_B);
    let id_a = SoftwareKemIdentity::<Q, Recording>::generate(rng_a).expect("A's identity");
    let id_b = SoftwareKemIdentity::<Q, Recording>::generate(rng_b).expect("B's identity");
    let pk_a = id_a.public_static().as_ref().to_vec();
    let pk_b = id_b.public_static().as_ref().to_vec();
    let (prov_a, key_a) = id_a.open().expect("A opens a handshake");
    let (prov_b, key_b) = id_b.open().expect("B opens a handshake");

    let pro = prologue(context);
    let secret = Psk::from_bytes(SECRET);
    let epoch = NonZeroU64::new(EPOCH).expect("non-zero");

    let i = F::initiator(prov_a, &pro);
    let r = F::responder(prov_b, &pro);
    let (m1, i) = F::write_msg1(i, &secret).expect("message 1 is written");
    let r = F::read_msg1(r, &m1, &secret).expect("message 1 is read");
    let (m2, r) = F::write_msg2(r, key_b).expect("message 2 is written");
    let (claimed_b, i) = F::read_msg2(i, &m2).expect("message 2 is read");
    let (m3, i) = F::write_msg3(i, key_a).expect("message 3 is written");
    let (claimed_a, r) = F::read_msg3(r, &m3).expect("message 3 is read");
    let (m4, mut seal_b, mut open_b) = F::write_msg4(r, epoch).expect("message 4 is written");
    let (proven_b, mut seal_a, mut open_a) =
        F::read_msg4(i, &m4, epoch).expect("message 4 is read");
    assert_eq!(claimed_b.as_ref(), &pk_b[..], "message 2 carries B's key");
    assert_eq!(claimed_a.as_ref(), &pk_a[..], "message 3 carries A's key");
    assert_eq!(proven_b.as_ref(), &pk_b[..], "message 4 proves B's key");

    // The recorded draws: one sub-seed for each static, then one for each
    // handshake. A's handshake draws its ephemeral `d`, `z` (message 1)
    // and its coins for message 3; B's, its coins for messages 2 and 4.
    let log_a = log_a.borrow().clone();
    let log_b = log_b.borrow().clone();
    assert_eq!(log_a.len(), 2, "A's generator: the static, the handshake");
    assert_eq!(log_b.len(), 2, "B's generator: the static, the handshake");
    let [d_a, z_a]: [Vec<u8>; 2] = sub_stream(&log_a[0], &[32, 32]).try_into().expect("2");
    let [d_b, z_b]: [Vec<u8>; 2] = sub_stream(&log_b[0], &[32, 32]).try_into().expect("2");
    let [e_d, e_z, m_skem_a]: [Vec<u8>; 3] =
        sub_stream(&log_a[1], &[32, 32, 32]).try_into().expect("3");
    let [m_ekem_b, m_skem_b]: [Vec<u8>; 2] =
        sub_stream(&log_b[1], &[32, 32]).try_into().expect("2");
    let inputs = Inputs {
        context: context.to_vec(),
        prologue: pro,
        static_a: [d_a, z_a],
        static_b: [d_b, z_b],
        eph_a: [e_d, e_z],
        m_ekem_b,
        m_skem_a,
        m_skem_b,
    };

    let derived = derive(set, &inputs, Rules::SPEC);
    assert_eq!(derived.ek_a, pk_a, "A's static from its d, z");
    assert_eq!(derived.ek_b, pk_b, "B's static from its d, z");
    let msgs = [m1, m2, m3, m4];
    let lens = msgs.each_ref().map(Vec::len);
    assert_eq!(lens, set.lens, "FX-3(4)'s lengths");
    assert_eq!(
        first_difference(&derived.msgs, &msgs),
        None,
        "the steps' messages equal the derivation's (first difference: message, byte)"
    );

    let session_id = F::session_id(&seal_a).as_bytes().to_vec();
    assert_eq!(
        F::session_id(&seal_b).as_bytes(),
        &session_id[..],
        "both sides hold one session identifier"
    );
    assert_eq!(
        session_id, derived.h[3],
        "the session identifier is h after message 4"
    );

    // One record each way, in both senses: sealed by the session, opened
    // with the derivation's Split key, and the reverse.
    let carried = |sealed: (u64, Vec<u8>), key: &[u8; 32]| open(key, sealed.0, &AD, &sealed.1);
    let sealed_ab = seal_with::<F>(&mut seal_a, A_TO_B);
    assert_eq!(
        carried(sealed_ab, &derived.k_ab).as_deref(),
        Some(A_TO_B),
        "the first Split key opens A's record"
    );
    let sealed_ba = seal_with::<F>(&mut seal_b, B_TO_A);
    assert_eq!(
        carried(sealed_ba, &derived.k_ba).as_deref(),
        Some(B_TO_A),
        "the second Split key opens B's record"
    );
    assert_eq!(
        open_with::<F>(&mut open_b, 0, &seal(&derived.k_ab, 0, &AD, A_TO_B)).as_deref(),
        Some(A_TO_B),
        "B's session opens a record sealed with the first Split key"
    );
    assert_eq!(
        open_with::<F>(&mut open_a, 0, &seal(&derived.k_ba, 0, &AD, B_TO_A)).as_deref(),
        Some(B_TO_A),
        "A's session opens a record sealed with the second Split key"
    );

    Run {
        inputs,
        derived,
        msgs,
        session_id,
    }
}

fn seal_with<F: SessionKeys>(half: &mut F::Seal, pt: &[u8]) -> (u64, Vec<u8>) {
    let mut out = vec![0u8; pt.len() + 16];
    let (counter, n) = F::seal(half, &AD, pt, &mut out).expect("a record seals");
    out.truncate(n);
    (counter, out)
}

fn open_with<F: SessionKeys>(half: &mut F::Open, counter: u64, ct: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; ct.len()];
    let n = F::open(half, counter, &AD, ct, &mut out).ok()?;
    out.truncate(n);
    Some(out)
}

// ═══════════════════════════════════════════════════════════════════════
// The text
// ═══════════════════════════════════════════════════════════════════════

struct Text(String);

impl Text {
    fn line(&mut self, s: &str) {
        self.0.push_str(s);
        self.0.push('\n');
    }
    fn hex(&mut self, label: &str, bytes: &[u8]) {
        let _ = writeln!(self.0, "{label} ({} bytes)", bytes.len());
        if bytes.is_empty() {
            self.line("  (empty)");
        }
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        for chunk in hex.as_bytes().chunks(64) {
            let _ = writeln!(self.0, "  {}", std::str::from_utf8(chunk).expect("ascii"));
        }
        self.0.push('\n');
    }
}

fn render(set: &Set, r: &Run) -> String {
    let (inp, d) = (&r.inputs, &r.derived);
    let mut t = Text(String::new());
    t.line(&format!("Handshake transcript: {}", set.protocol_name()));
    t.line("");
    t.line("DERIVED FROM PRIMITIVES (ML-KEM, BLAKE2s, HMAC-BLAKE2s, HKDF,");
    t.line("ChaCha20-Poly1305) by the writer's steps of FX-3(3), and equal byte for");
    t.line("byte to the reference implementation's output. Defined in");
    t.line("docs/spec/15-test-vectors.md, TV-13. Hex is wrapped at 64 characters.");
    t.line("A is the initiator, B the responder. Values are listed in the order the");
    t.line("handshake consumes them. Messages are Noise messages only: no packet");
    t.line("header, fragmenting or mac1.");
    t.line("");
    t.hex("context", &inp.context);
    t.hex("secret", &SECRET);
    t.hex("prologue", &inp.prologue);
    t.line(&format!(
        "== Static keys ({}: private key as the FIPS 203 seed d, z) ==",
        set.label
    ));
    t.line("");
    t.hex("A static private key: d", &inp.static_a[0]);
    t.hex("A static private key: z", &inp.static_a[1]);
    t.hex("A static public key (encapsulation key)", &d.ek_a);
    t.hex("B static private key: d", &inp.static_b[0]);
    t.hex("B static private key: z", &inp.static_b[1]);
    t.hex("B static public key (encapsulation key)", &d.ek_b);
    t.line("== Random values drawn by the handshake, in order ==");
    t.line("");
    t.hex(
        "1. A ephemeral key pair: d (message 1, token e)",
        &inp.eph_a[0],
    );
    t.hex(
        "2. A ephemeral key pair: z (message 1, token e)",
        &inp.eph_a[1],
    );
    t.hex(
        "3. B encapsulation coins m (message 2, token ekem, to A's ephemeral)",
        &inp.m_ekem_b,
    );
    t.hex(
        "4. A encapsulation coins m (message 3, token skem, to B's static)",
        &inp.m_skem_a,
    );
    t.hex(
        "5. B encapsulation coins m (message 4, token skem, to A's static)",
        &inp.m_skem_b,
    );
    t.line("== Message 1, A -> B: e, psk, empty payload ==");
    t.line("");
    t.hex("A ephemeral public key (encapsulation key)", &d.ek_e);
    t.hex("h after message 1", &d.h[0]);
    t.hex("message 1", &d.msgs[0]);
    t.line("== Message 2, B -> A: ekem, s, empty payload ==");
    t.line("");
    t.hex("K_1 (ekem shared secret)", &d.shared[0]);
    t.hex("h after message 2", &d.h[1]);
    t.hex("message 2", &d.msgs[1]);
    t.line("== Message 3, A -> B: skem, s, empty payload ==");
    t.line("");
    t.hex("K_2 (skem shared secret, to B's static)", &d.shared[1]);
    t.hex("h after message 3", &d.h[2]);
    t.hex("message 3", &d.msgs[2]);
    t.line("== Message 4, B -> A: skem, empty payload ==");
    t.line("");
    t.hex("K_3 (skem shared secret, to A's static)", &d.shared[2]);
    t.hex("message 4", &d.msgs[3]);
    t.line("== Session (Split) ==");
    t.line("");
    t.hex("A -> B key", &d.k_ab);
    t.hex("B -> A key", &d.k_ba);
    t.hex("session identifier (h after message 4)", &d.h[3]);
    t.0
}

/// The bytes listed under `label` in a transcript text.
fn field(text: &str, label: &str) -> Vec<u8> {
    let head = format!("{label} (");
    let mut lines = text.lines().skip_while(|l| !l.starts_with(&head));
    assert!(lines.next().is_some(), "the text lists {label}");
    let hex: String = lines
        .take_while(|l| l.starts_with("  "))
        .map(str::trim)
        .collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Writes the text under `SLITHER_BLESS_TRANSCRIPTS`, else compares it with
/// the published file; then reads the messages and the session identifier
/// back from the file and compares them with the steps' output.
fn publish(path: &str, published: &str, r: &Run, text: &str) {
    let on_disk = if std::env::var_os("SLITHER_BLESS_TRANSCRIPTS").is_some() {
        let full = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(full, text).expect("write transcript");
        text
    } else {
        assert!(
            published == text,
            "{path} differs from the derived transcript"
        );
        published
    };
    for (i, m) in r.msgs.iter().enumerate() {
        assert_eq!(
            &field(on_disk, &format!("message {}", i + 1)),
            m,
            "{path}: message {} equals the steps' output",
            i + 1
        );
    }
    assert_eq!(
        field(on_disk, "session identifier"),
        r.session_id,
        "{path}: the session identifier equals the steps' output"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Both parameter sets, against the derivation and the files
// ═══════════════════════════════════════════════════════════════════════

/// Each broken derivation differs from the steps in message 1, after the
/// ephemeral key, at the empty payload's tag: the comparison separates a
/// derivation (or an implementation) that skips `MixKey(e)`, mixes the
/// secret before `e`, or drops the prologue's length byte.
fn broken_rules_are_separated(set: &Set, r: &Run) {
    let broken = [
        Rules {
            mix_key_e: false,
            ..Rules::SPEC
        },
        Rules {
            psk_after_e: false,
            ..Rules::SPEC
        },
        Rules {
            length_byte: false,
            ..Rules::SPEC
        },
    ];
    for rules in broken {
        let d = derive(set, &r.inputs, rules);
        assert_eq!(
            first_difference(&d.msgs, &r.msgs),
            Some((1, set.pk)),
            "{rules:?}: message 1 differs at its tag"
        );
    }
}

/// FX-3(3)-(5) on ML-KEM-768. The steps' four messages equal the
/// derivation byte for byte, the session identifier is the handshake hash
/// after message 4, one record crosses each way with the Split keys, and
/// the published file is the derivation. Broken: any token out of FX-3(3)'s
/// order or mixing, `e` not `MixKey`ed, the secret mixed before `e`, the
/// prologue without its length byte, or a mis-wired split.
#[test]
fn pqxxpsk1_mlkem768_chachapoly_blake2s() {
    let set = &ML_KEM_768;
    let r = run::<fx768::Fx, pq768::S, MlKem768>(set, CONTEXT);
    assert_eq!(set.ct, 1088);
    broken_rules_are_separated(set, &r);
    publish(FILE_768, PUBLISHED_768, &r, &render(set, &r));
}

/// The same on ML-KEM-1024.
#[test]
fn pqxxpsk1_mlkem1024_chachapoly_blake2s() {
    let set = &ML_KEM_1024;
    let r = run::<fx1024::Fx, pq1024::S, MlKem1024>(set, CONTEXT);
    assert_eq!(set.ct, 1568);
    broken_rules_are_separated(set, &r);
    publish(FILE_1024, PUBLISHED_1024, &r, &render(set, &r));
}

// ═══════════════════════════════════════════════════════════════════════
// The comparison is real
// ═══════════════════════════════════════════════════════════════════════

/// One flipped bit anywhere in any message is reported at that message and
/// offset. Broken: a comparison that checks lengths only, or stops after
/// message 1.
#[test]
fn a_one_bit_change_in_any_message_is_reported() {
    for (set, r) in [
        (
            &ML_KEM_768,
            run::<fx768::Fx, pq768::S, MlKem768>(&ML_KEM_768, CONTEXT),
        ),
        (
            &ML_KEM_1024,
            run::<fx1024::Fx, pq1024::S, MlKem1024>(&ML_KEM_1024, CONTEXT),
        ),
    ] {
        for m in 0..4 {
            let len = set.lens[m];
            for at in [0, len / 2, len - 1] {
                let mut changed = r.derived.msgs.clone();
                changed[m][at] ^= 0x01;
                assert_eq!(
                    first_difference(&changed, &r.msgs),
                    Some((m + 1, at)),
                    "{}: message {} byte {at}",
                    set.label,
                    m + 1
                );
            }
        }
        // The published text changes with it.
        let mut changed = Run {
            inputs: r.inputs.clone(),
            derived: r.derived.clone(),
            msgs: r.msgs.clone(),
            session_id: r.session_id.clone(),
        };
        changed.derived.msgs[3][0] ^= 0x01;
        assert_ne!(render(set, &changed), render(set, &r));
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The prologue
// ═══════════════════════════════════════════════════════════════════════

/// FX-2(4) and TV-12(3): `b"abc"` gives the 12-byte prologue
/// `736c69746865720103616263`; a 255-byte context gives 264 bytes whose
/// byte 8 is 0xff, and a handshake over it still equals the derivation.
/// Broken: a length byte counting something else, or a prologue capped
/// below the longest context.
#[test]
fn the_prologue_is_fx_2_4s() {
    assert_eq!(
        prologue(CONTEXT),
        [
            0x73, 0x6c, 0x69, 0x74, 0x68, 0x65, 0x72, 0x01, 0x03, 0x61, 0x62, 0x63
        ]
    );
    let long = [0x78u8; 255];
    let p = prologue(&long);
    assert_eq!(p.len(), 264);
    assert_eq!(p[8], 0xff);
    assert_eq!(&p[..8], PROLOGUE);
    assert_eq!(&p[9..], &long[..]);

    let r = run::<fx768::Fx, pq768::S, MlKem768>(&ML_KEM_768, &long);
    assert_eq!(r.inputs.prologue, p);
    let short = run::<fx768::Fx, pq768::S, MlKem768>(&ML_KEM_768, CONTEXT);
    assert_eq!(
        first_difference(&r.msgs, &short.msgs),
        Some((1, ML_KEM_768.pk)),
        "the context reaches message 1's tag"
    );
}
