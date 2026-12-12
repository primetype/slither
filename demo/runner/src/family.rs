//! The two handshake families a run can use.
//!
//! slither chooses the handshake at compile time, by the suite an
//! identity names: `channel!` declares a classical suite (Noise IK on an
//! elliptic curve), `kem_channel!` a post-quantum one (pqIK on ML-KEM).
//! The demo compiles both and picks one per run with `--family`, so every
//! scenario is the same application code over either.
//!
//! * **classical**: `testutil`'s reference suite, P-256 with ChaCha20-
//!   Poly1305 and BLAKE2b, through its counting identity.
//! * **mlkem768**: [`PqSuite`], ML-KEM-768 with the same cipher and hash,
//!   so the only thing that differs between the two runs is how the keys
//!   are agreed.
//!
//! Each family also brings its responder ladder, because that is where the
//! two differ for an application: the classical ladder proves the
//! initiator's key before it answers (`authenticate()`), the ML-KEM ladder
//! can only check a claim, answer, and wait for the dialler's confirmation
//! (docs/how-it-works.md, HOW-3 and HOW-4).

use std::cell::Cell;
use std::convert::Infallible;
use std::rc::Rc;

use hiss::curve::KemCurve;
use hiss::provider::{CryptoKeyProvider, KemProvider};
use hiss::rand_core::SeedableRng;
use slither::identity::{PrivateKeyOf, PublicKeyOf, SoftwareKemIdentity, SoftwareKemProvider};
use slither::packet::Handshake;
use slither::prelude::*;
use slither::testutil::{CountingIdentity, TestIdentity};

use crate::log::jstr;
use crate::sim::Stager;

slither::kem_channel! {
    /// The post-quantum suite: pqIK on ML-KEM-768, ChaCha20-Poly1305 and
    /// BLAKE2b, declared exactly as an application declares one.
    pub PqSuite<MlKem768, ChaChaPoly, Blake2b>;
}

/// A running count of one side's public-key operations: Diffie-Hellman
/// operations on the classical family, encapsulations plus decapsulations
/// on ML-KEM.
#[derive(Clone)]
pub struct Ops(Rc<dyn Fn() -> u32>);

impl Ops {
    pub fn get(&self) -> u32 {
        (self.0)()
    }
}

/// What the demo needs of a handshake family.
///
/// Implemented by the identity type itself, so `Endpoint<F>` and
/// `Connection<F::Suite>` are the ordinary slither types.
pub trait Family: Identity<Suite: Handshake<Psk = ()>> + Sized + 'static {
    /// Whether a dial ends with the dialler's confirmation (ML-KEM).
    const CONFIRMS: bool;

    /// A deterministic identity from `seed`, and its operation counter.
    fn make(seed: [u8; 32]) -> (Self, Ops);

    /// The public key's encoding, for the tie-break comparison (unsigned
    /// byte strings, docs/spec/06-admission.md, AD-6).
    fn key_bytes(key: &PublicKeyOf<Self>) -> Vec<u8>;

    /// Climb the responder's ladder from `intro`, logging every rung as a
    /// `stage` event for `side`.
    async fn ladder(
        st: &Stager,
        side: &'static str,
        intro: Intro<Self>,
    ) -> Result<Connection<Self::Suite>, String>;
}

// ── classical ──────────────────────────────────────────────────────────

impl Family for TestIdentity {
    const CONFIRMS: bool = false;

    fn make(seed: [u8; 32]) -> (Self, Ops) {
        let identity: TestIdentity = CountingIdentity::seeded(seed);
        let counter = identity.counter();
        (identity, Ops(Rc::new(move || counter.get())))
    }

    fn key_bytes(key: &PublicKeyOf<Self>) -> Vec<u8> {
        key.as_ref().to_vec()
    }

    /// Intro, Claimed, Proven, Connection: each rung is a step the
    /// application takes, and each costs Diffie-Hellman operations only
    /// when taken (docs/how-it-works.md, HOW-3).
    async fn ladder(
        st: &Stager,
        side: &'static str,
        intro: Intro<Self>,
    ) -> Result<Connection<Self::Suite>, String> {
        st.intro(side, &intro);
        let claimed = intro
            .read_identity()
            .await
            .map_err(|e| format!("read_identity: {e}"))?;
        st.stage(side, "claimed", "");
        let proven = claimed
            .authenticate()
            .await
            .map_err(|e| format!("authenticate: {e}"))?;
        st.stage(side, "proven", "");
        let conn = proven.accept().await.map_err(|e| format!("accept: {e}"))?;
        st.stage(side, "connection", "");
        Ok(conn)
    }
}

// ── ML-KEM ─────────────────────────────────────────────────────────────

/// The identity the ML-KEM runs use: slither's software KEM identity,
/// with every handshake's provider wrapped so its encapsulations and
/// decapsulations are counted.
///
/// slither's own counting KEM identity is internal to its tests, so this
/// is written from the outside with public traits only, the way an
/// application would wrap a hardware key store.
pub struct KemIdentity {
    inner: SoftwareKemIdentity<PqSuite>,
    ops: Rc<Cell<u32>>,
}

/// [`SoftwareKemProvider`], counted.
pub struct CountingKem {
    inner: SoftwareKemProvider,
    ops: Rc<Cell<u32>>,
}

impl CountingKem {
    fn bump(&self) {
        self.ops.set(self.ops.get() + 1);
    }
}

impl<C: KemCurve> CryptoKeyProvider<C> for CountingKem
where
    SoftwareKemProvider: CryptoKeyProvider<C>,
{
    type Error = <SoftwareKemProvider as CryptoKeyProvider<C>>::Error;
    type PrivateKey = <SoftwareKemProvider as CryptoKeyProvider<C>>::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner.public_key(key)
    }
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner.generate_static_key()
    }
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner.generate_ephemeral_key()
    }
}

impl<C: KemCurve> KemProvider<C> for CountingKem
where
    SoftwareKemProvider: KemProvider<C>,
{
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        self.bump();
        self.inner.encapsulate(peer)
    }
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.bump();
        self.inner.decapsulate(key, ciphertext)
    }
}

impl Identity for KemIdentity {
    type Suite = PqSuite;
    type Provider = CountingKem;
    type Error = Infallible;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(CountingKem, PrivateKeyOf<Self>), Infallible> {
        let (inner, key) = self.inner.open()?;
        Ok((
            CountingKem {
                inner,
                ops: Rc::clone(&self.ops),
            },
            key,
        ))
    }
}

impl Family for KemIdentity {
    const CONFIRMS: bool = true;

    fn make(seed: [u8; 32]) -> (Self, Ops) {
        // A seeded generator, because a demo run must be reproducible from
        // its seed. An application seeds this from the operating system at
        // every start (docs/quickstart.md, QS-8); a fixed seed is for tests
        // and demos only.
        let inner: SoftwareKemIdentity<PqSuite> =
            SoftwareKemIdentity::generate(SeedableRng::from_seed(seed))
                .expect("ML-KEM-768 key generation");
        let ops = Rc::new(Cell::new(0));
        let read = Rc::clone(&ops);
        (KemIdentity { inner, ops }, Ops(Rc::new(move || read.get())))
    }

    fn key_bytes(key: &PublicKeyOf<Self>) -> Vec<u8> {
        key.as_ref().to_vec()
    }

    /// Intro, Claimed, CheckedClaim, Answering, Connection. There is no
    /// `Proven` rung: a KEM proves a key only when its holder uses a secret
    /// encapsulated to it, so the dialler's key is proven by its first
    /// Data packet, the confirmation (docs/how-it-works.md, HOW-4).
    async fn ladder(
        st: &Stager,
        side: &'static str,
        intro: Intro<Self>,
    ) -> Result<Connection<Self::Suite>, String> {
        st.intro(side, &intro);
        let claimed = intro
            .read_identity()
            .await
            .map_err(|e| format!("read_identity: {e}"))?;
        st.stage(side, "claimed", "");
        let checked = claimed
            .check_claim()
            .await
            .map_err(|e| format!("check_claim: {e}"))?;
        st.stage(side, "checked", "");
        let answering = checked.answer().await.map_err(|e| format!("answer: {e}"))?;
        st.stage(side, "answered", "");
        let conn = answering.await.map_err(|e| format!("unconfirmed: {e}"))?;
        st.stage(side, "connection", "");
        Ok(conn)
    }
}

/// `"a"` or `"b"`: whose static key is the smaller unsigned byte string.
pub fn smaller<F: Family>(a: &PublicKeyOf<F>, b: &PublicKeyOf<F>) -> &'static str {
    if F::key_bytes(a) < F::key_bytes(b) {
        "a"
    } else {
        "b"
    }
}

/// A key as the first bytes of its hex encoding, for the event log.
pub fn key_prefix<F: Family>(key: &PublicKeyOf<F>) -> String {
    let bytes = F::key_bytes(key);
    let hex: String = bytes.iter().take(6).map(|b| format!("{b:02x}")).collect();
    jstr(&format!("{hex}… ({} B)", bytes.len()))
}
