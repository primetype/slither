//! The KEM family's identity seam and its software identity (crate-private;
//! rulings 291, 296, 298 and 303).
//!
//! [`KemIdentity`] is [`Identity`](super::Identity)'s counterpart for the
//! KEM suites, with the same factory shape and for the same reason: hiss
//! consumes a provider and our static private key **by value** in every
//! handshake, so the seam mints a fresh pair per handshake. Its provider is
//! bounded `KemProvider` where `Identity`'s is bounded `DhProvider`, and it
//! carries **no `Send` bound and no `Sync` bound**, by the identity seam's
//! rule of no `Send` bound (`src/identity.rs`'s module documentation, "No
//! `Send`, deliberately"). A consumer's hardware-backed identity therefore
//! owes neither; ruling 291 notes that hiss-apple's provider is `Send` and
//! `Sync` anyway, which this rule neither requires nor forbids. (hiss itself
//! requires every provider's error type to be `Send + Sync + 'static` and
//! every private-key type to be `Send`; those are hiss's bounds, not ones
//! slither adds.)
//!
//! [`SoftwareKemIdentity`] holds its static **once**, in hiss's
//! `SharedKemStatic`, and hands each handshake a `SharedKemKey` handle to
//! it. Ruling 296: *"each handshake receives a shared, reference-counted
//! handle to the one ML-KEM static private key instead of its own copy"*.
//! Its per-handshake generator is built by
//! [`SoftwareProvider`]'s one construction point,
//! so this module builds no generator of its own.

// Ruling 222's form: the KEM identity's only callers are tests until an
// endpoint runs on a KEM suite, so the lint stays live in the test build.
#![cfg_attr(not(test), allow(dead_code))]

use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt;

use hiss::curve::mlkem::Error as MlKemError;
use hiss::curve::{Curve, KemCurve};
use hiss::provider::{
    CryptoKeyProvider, EphemeralOnly, KemProvider, SharedKem, SharedKemKey, SharedKemStatic,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Rng};

use super::SoftwareProvider;
use crate::packet::kem_handshake::{KemHandshake, KemPublicKeyFor};
use crate::packet::kem_suite::KemChannel;

/// The private-key handle a KEM identity's provider mints: what
/// [`KemIdentity::open`] hands one handshake.
pub(crate) type KemPrivateKeyOf<I> = <<I as KemIdentity>::Provider as CryptoKeyProvider<
    <<I as KemIdentity>::Suite as KemChannel>::Kem,
>>::PrivateKey;

/// A KEM endpoint's long-term static identity, as a **factory** for the
/// `(provider, static private key)` pair one handshake consumes.
/// Crate-private.
///
/// The KEM counterpart of [`Identity`](super::Identity), and like it
/// `&self` and fallible: a hardware provider can fail, and the alternative
/// is a panic. No bound in this trait asks for `Send` or `Sync`.
pub(crate) trait KemIdentity {
    /// The KEM suite this identity's static belongs to.
    type Suite: KemHandshake;

    /// The KEM provider one handshake runs on. Neither `Send` nor `Sync` is
    /// required of it.
    type Provider: KemProvider<<Self::Suite as KemChannel>::Kem>;

    /// Why [`open`](KemIdentity::open) failed.
    type Error: ::core::error::Error + 'static;

    /// Our static public key: the parameter set's encapsulation key, whose
    /// encoding mac1 keys on. Cheap, cached and infallible.
    fn public_static(&self) -> &KemPublicKeyFor<Self::Suite>;

    /// Mint the provider and the static-key handle for **one** handshake.
    /// For a software identity this draws fresh coins and makes no
    /// provider call.
    fn open(&self) -> Result<(Self::Provider, KemPrivateKeyOf<Self>), Self::Error>;
}

mod sealed {
    /// Closes [`SoftwareKem`](super::SoftwareKem) to hiss's two ML-KEM
    /// parameter sets.
    pub(crate) trait Sealed {}
    impl Sealed for hiss::noise::MlKem768 {}
    impl Sealed for hiss::noise::MlKem1024 {}
}

/// A parameter set a [`SoftwareKemIdentity`] can hold a static on:
/// ML-KEM-768 or ML-KEM-1024. Sealed and crate-private; the KEM counterpart
/// of [`SoftwareCurve`](super::SoftwareCurve).
///
/// It exists because hiss implements its software provider's KEM traits
/// once per parameter set, not generically over `KemCurve`, so the generic
/// [`SoftwareKemProvider`] impls below need a per-set item to route each
/// operation to the right one.
pub(crate) trait SoftwareKem: KemCurve + sealed::Sealed {
    /// hiss's software private key for this parameter set. `Sync` because
    /// hiss's `SharedKem` requires it of the key it shares; `Send` because
    /// hiss requires it of every private key.
    type Key: Send + Sync;

    /// `CryptoKeyProvider::public_key` through `SharedKem`.
    fn public(
        p: &SoftwareKemProvider,
        key: &SharedKemKey<Self::Key>,
    ) -> Result<Self::PublicKey, MlKemError>;
    /// `CryptoKeyProvider::generate_static_key` through `SharedKem`: the
    /// new key lands in a shared allocation of its own.
    fn generate_static(p: &mut SoftwareKemProvider) -> Result<SharedKemKey<Self::Key>, MlKemError>;
    /// `CryptoKeyProvider::generate_ephemeral_key` through `SharedKem`: an
    /// owned, single-use key.
    fn generate_ephemeral(
        p: &mut SoftwareKemProvider,
    ) -> Result<SharedKemKey<Self::Key>, MlKemError>;
    /// `KemProvider::encapsulate` through `SharedKem`.
    fn encapsulate(
        p: &mut SoftwareKemProvider,
        peer: &Self::PublicKey,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret), MlKemError>;
    /// `KemProvider::decapsulate` through `SharedKem`, with the key behind
    /// the handle.
    fn decapsulate(
        p: &SoftwareKemProvider,
        key: &SharedKemKey<Self::Key>,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret, MlKemError>;
}

macro_rules! software_kem {
    ($marker:ty, $key:ty) => {
        impl SoftwareKem for $marker {
            type Key = $key;

            fn public(
                p: &SoftwareKemProvider,
                key: &SharedKemKey<$key>,
            ) -> Result<Self::PublicKey, MlKemError> {
                CryptoKeyProvider::<$marker>::public_key(&p.inner, key)
            }
            fn generate_static(
                p: &mut SoftwareKemProvider,
            ) -> Result<SharedKemKey<$key>, MlKemError> {
                CryptoKeyProvider::<$marker>::generate_static_key(&mut p.inner)
            }
            fn generate_ephemeral(
                p: &mut SoftwareKemProvider,
            ) -> Result<SharedKemKey<$key>, MlKemError> {
                CryptoKeyProvider::<$marker>::generate_ephemeral_key(&mut p.inner)
            }
            fn encapsulate(
                p: &mut SoftwareKemProvider,
                peer: &Self::PublicKey,
            ) -> Result<(Self::Ciphertext, Self::SharedSecret), MlKemError> {
                KemProvider::<$marker>::encapsulate(&mut p.inner, peer)
            }
            fn decapsulate(
                p: &SoftwareKemProvider,
                key: &SharedKemKey<$key>,
                ciphertext: &Self::Ciphertext,
            ) -> Result<Self::SharedSecret, MlKemError> {
                KemProvider::<$marker>::decapsulate(&p.inner, key, ciphertext)
            }
        }
    };
}
software_kem!(
    hiss::noise::MlKem768,
    hiss::curve::mlkem::MlKem768PrivateKey
);
software_kem!(
    hiss::noise::MlKem1024,
    hiss::curve::mlkem::MlKem1024PrivateKey
);

/// The provider every [`SoftwareKemIdentity`] handshake runs on: hiss's
/// `SharedKem` over the per-handshake generator, behind a type slither owns
/// (rulings 296 and 303), so that the generator inside can change without a
/// change to any signature.
///
/// Only [`SoftwareKemIdentity`] constructs one: `open()` mints one per
/// handshake from a fresh sub-seed, and `generate` one to make the static.
/// **Not `Clone`**: two copies of one provider would draw the same coins,
/// ephemerals and encapsulations alike.
pub(crate) struct SoftwareKemProvider {
    inner: SharedKem<EphemeralOnly<ChaCha20Rng>>,
}

impl SoftwareKemProvider {
    /// Seed the generator through
    /// [`SoftwareProvider`]'s single construction
    /// point, which wipes `seed`, and wrap it in hiss's `SharedKem`.
    fn from_sub_seed(seed: &mut [u8; 32]) -> Self {
        Self {
            inner: SharedKem::new(SoftwareProvider::from_sub_seed(seed).inner),
        }
    }
}

impl fmt::Debug for SoftwareKemProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The generator's state is never printed.
        f.debug_struct("SoftwareKemProvider")
            .finish_non_exhaustive()
    }
}

impl<C: SoftwareKem> CryptoKeyProvider<C> for SoftwareKemProvider {
    type Error = MlKemError;
    type PrivateKey = SharedKemKey<C::Key>;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        C::public(self, key)
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        C::generate_static(self)
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        C::generate_ephemeral(self)
    }
}

impl<C: SoftwareKem> KemProvider<C> for SoftwareKemProvider {
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        C::encapsulate(self, peer)
    }

    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        C::decapsulate(self, key, ciphertext)
    }
}

/// An in-memory ML-KEM static identity for KEM suite `S`. Crate-private.
///
/// The static is held once and every handshake gets a handle to it, never
/// a copy (ruling 296). A static is wiped once, when the identity and every
/// handshake holding a handle are gone, so a dropped identity's key stays
/// in memory until its unfinished handshakes complete or are dropped.
///
/// # The generator is a seed source, and what a predictable one costs
///
/// `R` is the source of the static, through the sub-seed
/// [`generate`](Self::generate) draws, and of every handshake's coins in
/// both directions, through the fresh sub-seed each `open()` draws: the
/// ephemeral keys and every encapsulation.
///
/// On these suites a predictable generator costs authentication, not only
/// confidentiality, and it does so in both roles (ruling 303). A responder
/// whose coins can be predicted can be made to accept an impersonated
/// initiator by anyone who knows that initiator's public key. An initiator
/// whose coins can be predicted can be made to accept an impersonated
/// responder, and its message 1 can be read. On pqIKpsk1 these failures, in
/// both directions, also need the PSK, assuming the PSK was not itself
/// produced by the generator that failed (ruling 303); what the PSK does not
/// cover is the initiator's identity, its static public key, which message 1
/// encrypts before the `psk` token, so a predictable initiator still exposes
/// it. This is where these suites part from the classical IK ones, which
/// keep both authentications in that case through their static-static
/// Diffie-Hellman term: pqIK and pqIKpsk1 have no such term, so
/// [`SoftwareIdentity`](super::SoftwareIdentity)'s account of the same
/// failure does not apply here. And if `generate`'s
/// generator is predictable, the static itself is recoverable.
///
/// # Seed it at every start, and never from a stored seed alone
///
/// `R` must be seeded from the operating system every time the process
/// starts (ruling 298). A stored seed may be mixed in, but it is never its
/// only input: a generator built from a stored seed alone draws the same
/// sub-seeds on every start and so repeats every handshake's coins. A
/// process restored from a snapshot, forked, or cloned with its machine
/// repeats them the same way, and slither cannot detect that it happened.
/// The `R: CryptoRng` bound describes the algorithm, not where its seed
/// came from. A seeded `R` belongs in tests.
pub(crate) struct SoftwareKemIdentity<S: KemChannel<Kem: SoftwareKem>, R = ChaCha20Rng> {
    /// The static key, held once (ruling 296): `open()` hands out
    /// `handle()`s, never a copy.
    key: SharedKemStatic<<S::Kem as SoftwareKem>::Key>,
    public: <S::Kem as Curve>::PublicKey,
    rng: RefCell<R>,
    suite: ::core::marker::PhantomData<fn() -> S>,
}

impl<S: KemChannel<Kem: SoftwareKem>, R> fmt::Debug for SoftwareKemIdentity<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is never printed.
        f.debug_struct("SoftwareKemIdentity")
            .finish_non_exhaustive()
    }
}

impl<S, R> SoftwareKemIdentity<S, R>
where
    S: KemChannel<Kem: SoftwareKem>,
    R: CryptoRng,
{
    /// Generate a fresh static key and keep `rng` as the sub-seed source
    /// for every later handshake.
    ///
    /// Draws one 32-byte sub-seed from `rng`, seeds a
    /// [`SoftwareKemProvider`] with it, and generates the static through
    /// hiss's `SharedKem`, which puts it in a shared allocation and returns
    /// a handle; reads the public key; then turns the handle into the
    /// owner with `into_shared`, which neither allocates nor copies the
    /// key. Fails only when hiss's key generation does: its pairwise
    /// consistency check, which a correct implementation fails only with
    /// ML-KEM's negligible decapsulation-failure probability.
    ///
    /// **`rng` must be seeded from the operating system**: see the type's
    /// documentation.
    pub(crate) fn generate(mut rng: R) -> Result<Self, MlKemError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut provider = SoftwareKemProvider::from_sub_seed(&mut seed);
        let handle = CryptoKeyProvider::<S::Kem>::generate_static_key(&mut provider)?;
        let public = CryptoKeyProvider::<S::Kem>::public_key(&provider, &handle)?;
        Ok(Self {
            key: handle.into_shared(),
            public,
            rng: RefCell::new(rng),
            suite: ::core::marker::PhantomData,
        })
    }
}

impl<S, R> KemIdentity for SoftwareKemIdentity<S, R>
where
    S: KemHandshake<Kem: SoftwareKem>,
    R: CryptoRng,
{
    type Suite = S;
    type Provider = SoftwareKemProvider;
    type Error = Infallible;

    fn public_static(&self) -> &KemPublicKeyFor<S> {
        &self.public
    }

    /// Draw a fresh 32-byte sub-seed from the identity's generator, as
    /// `SoftwareIdentity::open` does, seed this handshake's provider with
    /// it, and hand over a new handle to the one static: no allocation and
    /// no copy of the key, and no provider call.
    fn open(&self) -> Result<(SoftwareKemProvider, KemPrivateKeyOf<Self>), Infallible> {
        let mut seed = [0u8; 32];
        self.rng.borrow_mut().fill_bytes(&mut seed);
        Ok((
            SoftwareKemProvider::from_sub_seed(&mut seed),
            self.key.handle(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{SoftwareKemProvider, SoftwareProvider};

    /// The per-handshake generator's one construction point leaves the
    /// caller's sub-seed all zero: the seed lives on in the generator only.
    #[test]
    fn software_provider_from_sub_seed_wipes_the_seed() {
        let mut seed = [0x5a_u8; 32];
        let _provider = SoftwareProvider::from_sub_seed(&mut seed);
        assert_eq!(seed, [0u8; 32], "the caller's sub-seed is wiped");
    }

    /// The KEM provider is built through that construction point and
    /// leaves the caller's sub-seed all zero the same way.
    #[test]
    fn software_kem_provider_from_sub_seed_wipes_the_seed() {
        let mut seed = [0xa5_u8; 32];
        let _provider = SoftwareKemProvider::from_sub_seed(&mut seed);
        assert_eq!(seed, [0u8; 32], "the caller's sub-seed is wiped");
    }
}
