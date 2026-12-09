//! KEM test providers: crate-private and compiled under `cfg(test)` only,
//! never `pub`, because `testutil` is also built under the `test-util`
//! feature, which docs.rs renders.
//!
//! * [`KemCounter`] and [`CountingKemProvider`] count every provider call,
//!   count encapsulations and decapsulations separately, and fail the next
//!   `n` decapsulations on demand: the provider fault of ruling 293, which a
//!   software provider never produces on its own. The counts live in an
//!   `Rc` of `Cell`s, so both types are `!Send` and `!Sync` by construction:
//!   a handshake driven on them shows that nothing on the KEM seam requires
//!   either. The rule is the identity seam's rule of no `Send` bound, stated
//!   in `src/identity.rs`'s module documentation ("No `Send`, deliberately");
//!   ruling 291 refers to it, and requires that a consumer can implement the
//!   identity trait over hiss-apple's provider from outside the crate. hiss
//!   still requires a provider's error type to be `Send + Sync + 'static` and
//!   its private-key type to be `Send`: the wrapper's error wraps the inner
//!   provider's, and its private key is the inner provider's.
//! * [`CountingKemIdentity`] is a seeded [`SoftwareKemIdentity`] whose every
//!   `open()` hands out a [`CountingKemProvider`] on the identity's one
//!   counter.

use std::cell::Cell;
use std::fmt;
use std::rc::Rc;

use hiss::curve::KemCurve;
use hiss::provider::{CryptoKeyProvider, KemProvider};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use crate::identity::kem::{
    KemPrivateKeyOf, SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider,
};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::kem_handshake::KemHandshake;

#[derive(Debug, Default)]
struct Counts {
    calls: Cell<u32>,
    encaps: Cell<u32>,
    decaps: Cell<u32>,
    faults_armed: Cell<u32>,
    faults_fired: Cell<u32>,
    encaps_faults_armed: Cell<u32>,
}

impl Counts {
    fn bump_call(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

/// Shared counts of KEM provider calls. Clones observe the same counts.
#[derive(Clone, Debug, Default)]
pub(crate) struct KemCounter(Rc<Counts>);

impl KemCounter {
    /// All counts at zero, no fault armed.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Every provider call observed: `public_key`, `generate_static_key`,
    /// `generate_ephemeral_key`, `encapsulate` and `decapsulate`, faulted
    /// ones included, each counted before delegating.
    pub(crate) fn calls(&self) -> u32 {
        self.0.calls.get()
    }

    /// `encapsulate` calls observed, each counted before delegating.
    pub(crate) fn encaps(&self) -> u32 {
        self.0.encaps.get()
    }

    /// `decapsulate` calls observed, **including** the ones an armed fault
    /// failed.
    pub(crate) fn decaps(&self) -> u32 {
        self.0.decaps.get()
    }

    /// Decapsulations failed by an armed fault so far.
    pub(crate) fn faults_fired(&self) -> u32 {
        self.0.faults_fired.get()
    }

    /// Armed faults not yet fired.
    pub(crate) fn faults_armed(&self) -> u32 {
        self.0.faults_armed.get()
    }

    /// Fail the next `n` `decapsulate` calls with [`KemFault::Injected`],
    /// without calling the inner provider. Replaces any armed count.
    pub(crate) fn fail_next_decaps(&self, n: u32) {
        self.0.faults_armed.set(n);
    }

    /// Fail the next `n` `encapsulate` calls with [`KemFault::Injected`],
    /// without calling the inner provider. Replaces any armed count.
    // INTEGRATION (S5): its caller is kem_responder_tests.rs, which
    // uncommenting `mod kem_responder_tests;` brings in; the allow goes then.
    #[allow(dead_code)]
    pub(crate) fn fail_next_encaps(&self, n: u32) {
        self.0.encaps_faults_armed.set(n);
    }

    /// Wrap `inner` so its provider calls land on this counter.
    pub(crate) fn provider<P>(&self, inner: P) -> CountingKemProvider<P> {
        CountingKemProvider {
            inner,
            counts: Rc::clone(&self.0),
        }
    }
}

/// The error a [`CountingKemProvider`] returns. hiss boxes it into
/// `HandshakeError::Crypto`, from which a test downcasts it.
#[derive(Debug)]
pub(crate) enum KemFault<E> {
    /// An armed fault ([`KemCounter::fail_next_decaps`]).
    Injected,
    /// The inner provider's own error.
    Provider(E),
}

impl<E: fmt::Display> fmt::Display for KemFault<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KemFault::Injected => f.write_str("injected decapsulation fault"),
            KemFault::Provider(e) => write!(f, "provider: {e}"),
        }
    }
}

impl<E: ::core::error::Error + 'static> ::core::error::Error for KemFault<E> {
    fn source(&self) -> Option<&(dyn ::core::error::Error + 'static)> {
        match self {
            KemFault::Injected => None,
            KemFault::Provider(e) => Some(e),
        }
    }
}

/// A KEM provider wrapper that counts calls and fails decapsulations on
/// demand. `!Send` and `!Sync`.
pub(crate) struct CountingKemProvider<P> {
    inner: P,
    counts: Rc<Counts>,
}

impl<C: KemCurve, P: CryptoKeyProvider<C>> CryptoKeyProvider<C> for CountingKemProvider<P> {
    type Error = KemFault<P::Error>;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.counts.bump_call();
        self.inner.public_key(key).map_err(KemFault::Provider)
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.counts.bump_call();
        self.inner.generate_static_key().map_err(KemFault::Provider)
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.counts.bump_call();
        self.inner
            .generate_ephemeral_key()
            .map_err(KemFault::Provider)
    }
}

impl<C: KemCurve, P: KemProvider<C>> KemProvider<C> for CountingKemProvider<P> {
    /// Counted first; then an armed encapsulation fault fails the call
    /// without reaching the inner provider.
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        self.counts.bump_call();
        self.counts.encaps.set(self.counts.encaps.get() + 1);
        let armed = self.counts.encaps_faults_armed.get();
        if armed > 0 {
            self.counts.encaps_faults_armed.set(armed - 1);
            return Err(KemFault::Injected);
        }
        self.inner.encapsulate(peer).map_err(KemFault::Provider)
    }

    /// Counted first; then an armed fault fails the call without reaching
    /// the inner provider.
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.counts.bump_call();
        self.counts.decaps.set(self.counts.decaps.get() + 1);
        let armed = self.counts.faults_armed.get();
        if armed > 0 {
            self.counts.faults_armed.set(armed - 1);
            self.counts
                .faults_fired
                .set(self.counts.faults_fired.get() + 1);
            return Err(KemFault::Injected);
        }
        self.inner
            .decapsulate(key, ciphertext)
            .map_err(KemFault::Provider)
    }
}

/// A seeded [`SoftwareKemIdentity`] whose providers all count on one
/// [`KemCounter`].
pub(crate) struct CountingKemIdentity<S: KemHandshake<Kem: SoftwareKem>> {
    inner: SoftwareKemIdentity<S>,
    counter: KemCounter,
}

impl<S: KemHandshake<Kem: SoftwareKem>> CountingKemIdentity<S> {
    /// The static key and every per-handshake sub-seed derived from `seed`,
    /// and a fresh counter. Key generation happens before the counter
    /// exists, so it is not counted.
    pub(crate) fn seeded(seed: [u8; 32]) -> Self {
        let inner = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(seed))
            .expect("ML-KEM key generation from a seeded stream");
        Self {
            inner,
            counter: KemCounter::new(),
        }
    }

    /// The identity's counter (clones observe the same counts).
    pub(crate) fn counter(&self) -> KemCounter {
        self.counter.clone()
    }
}

impl<S: KemHandshake<Kem: SoftwareKem>> Identity for CountingKemIdentity<S> {
    type Suite = S;
    type Provider = CountingKemProvider<SoftwareKemProvider>;
    type Error = ::core::convert::Infallible;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, KemPrivateKeyOf<Self>), Self::Error> {
        let (provider, key) = self.inner.open()?;
        Ok((self.counter.provider(provider), key))
    }
}
