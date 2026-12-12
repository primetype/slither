//! Your static keypair, and the seam that lets it live in hardware.
//!
//! Every endpoint is built on an [`Identity`]: the long-term static key
//! peers know you by. Pick one:
//!
//! - [`SoftwareIdentity`]: the key in this process's memory, on any
//!   classical suite (P-256, P-384, P-521, X25519, X448). Mint one with
//!   [`SoftwareIdentity::generate`] or load a stored one with
//!   [`SoftwareIdentity::from_scalar`].
//! - [`SoftwareKemIdentity`]: the same for the ML-KEM suites; it can only
//!   generate a key, not import one.
//! - Your own [`Identity`] implementation: to keep the key in a Secure
//!   Enclave, an HSM or another provider. Only P-256 has a hardware-key
//!   provider in hiss (`hiss::provider::apple::AppleSecureEnclave`).
//!
//! [`Identity::public_static`] is what a peer needs to dial you; publish it
//! out of band. What must stay secret is the private key, and, for the
//! software identities, the generator you pass in: it produces every
//! handshake's ephemeral keys (see [`SoftwareIdentity`]'s notes on seeding).
//!
//! # Implementing `Identity`
//!
//! [`Identity::open`] is a **factory**, not a key accessor, because of
//! three facts about hiss:
//!
//! 1. Every handshake **consumes a provider by value**.
//! 2. Each also needs our static private key **by value**: the responder at
//!    construction, the initiator when it writes message 1.
//! 3. `CryptoKeyProvider::PrivateKey` is deliberately **not** `Clone`.
//!
//! An endpoint runs many handshakes at once (up to
//! [`INTRO_QUEUE_CAP`](crate::constants::INTRO_QUEUE_CAP) parked
//! introductions), so it asks for a fresh *(provider, private-key handle)*
//! pair per handshake. `open` takes `&self` so it can be called while the
//! introduction queue is borrowed, and is fallible because a hardware call
//! can fail (that surfaces as a `Local` error variant, not a panic).
//!
//! Nothing here asks for key *bytes*. An iOS Secure Enclave identity
//! returns a retained `SecKey` handle (a reference-count bump, not a copy),
//! so a non-exportable key stays non-exportable. [`SoftwareIdentity`] does
//! the same in software: each handshake gets a handle to the one key.
//!
//! When it is called: once per dial attempt on the initiator, and at
//! `read_identity()` on the responder, never when a message 1 is merely
//! parked.
//!
//! # No `Send`, deliberately
//!
//! Neither [`Identity`] nor its associated types carry a `Send` bound, and
//! none may be added: an enclave-backed key is not `Send`, and a bound here
//! would exclude the case the seam exists for. `hiss::provider::DhProvider`
//! carries no `Send` bound either, so the requirement holds end to end.
//!
//! # The provider must be synchronous
//!
//! A classical suite's provider must implement `DhProvider`, the
//! **synchronous** surface; `hiss::provider::DhProviderAsync` is not
//! supported. ([`Identity::Provider`] itself is bounded on
//! `CryptoKeyProvider` only; the suite's `HandshakeSteps<P>` impl requires
//! `P: DhProvider`, or `P: KemProvider` on a KEM suite, likewise
//! synchronous.) Three independent reasons:
//!
//! 1. **hiss cannot drive it.** The state machines `noise!` generates are
//!    bounded `CP: DhProvider<Curve>` at every entry point.
//! 2. **slither's state machines are synchronous.** An async DH would make
//!    `read_identity` / `authenticate` / `accept` return futures inside the
//!    core.
//! 3. **It would reintroduce `Send`.** `DhProviderAsync::dh_async` returns
//!    `impl Future<Output = …> + Send`, a `Send` requirement written into
//!    the trait, on the one seam built to be free of it.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use hiss::curve::p256::{P256, P256r1PrivateKey};
use hiss::curve::p384::{P384, P384r1PrivateKey};
use hiss::curve::p521::{P521, P521r1PrivateKey};
use hiss::curve::x448::{SoftwareX448PrivateKey, X448};
use hiss::curve::x25519::{SoftwareX25519PrivateKey, X25519};
use hiss::curve::{Curve, DhCurve};
use hiss::provider::{CryptoKeyProvider, DhProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Rng, SeedableRng};

use crate::packet::{Channel, Handshake, HandshakeSteps};
pub(crate) mod kem;

// The KEM family's software identity. The module stays crate-private; its
// three public items are re-exported here, beside their DH counterparts.
pub use self::kem::{SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider};

/// The curve an identity's suite uses: its DH curve, or its ML-KEM
/// parameter set, as [`Channel::Curve`] says.
pub type CurveOf<I> = <<I as Identity>::Suite as Channel>::Curve;

/// The static public key type an identity's suite uses. Its canonical
/// byte encoding is `AsRef<[u8]>` on it.
pub type PublicKeyOf<I> = <CurveOf<I> as Curve>::PublicKey;

/// The private-key handle an identity's provider mints.
pub type PrivateKeyOf<I> = <<I as Identity>::Provider as CryptoKeyProvider<CurveOf<I>>>::PrivateKey;

/// The pre-shared key an identity's suite requires — `()` on every
/// [`channel!`](crate::channel) suite, [`hiss::psk::Psk`] on a
/// [`channel_psk!`](crate::channel_psk) or
/// [`kem_channel_psk!`](crate::kem_channel_psk) one.
pub type PskOf<I> = <<I as Identity>::Suite as Handshake>::Psk;

/// An endpoint's long-term static identity, as a **factory** for the
/// per-handshake `(provider, static private key)` pair hiss consumes.
///
/// Use [`SoftwareIdentity`] or [`SoftwareKemIdentity`] unless the key must
/// live elsewhere. See the [module docs](self) for how to implement it, why
/// it is a factory rather than a key holder, and why it has no `Send`
/// bound.
pub trait Identity {
    /// The crypto suite this identity's key belongs to.
    ///
    /// Bounded on [`HandshakeSteps<Self::Provider>`](crate::packet::HandshakeSteps)
    /// rather than [`Channel`] so the core needs no second `where`
    /// clause: `HandshakeSteps` extends [`Handshake`], which extends [`Channel`]
    /// and `SessionKeys`, and `slither::channel!` stamps all four (as
    /// does `slither::kem_channel!`).
    type Suite: HandshakeSteps<Self::Provider>;

    /// The provider one handshake runs on. Bounded only on
    /// `CryptoKeyProvider`; which family's provider trait it must meet is
    /// carried by the suite's `HandshakeSteps<Self::Provider>` impl.
    ///
    /// **No `Send` bound, ever** — see the module docs.
    type Provider: CryptoKeyProvider<CurveOf<Self>>;

    /// Why [`open`](Identity::open) failed.
    type Error: ::core::error::Error + 'static;

    /// The canonical static public key: the value a peer passes to
    /// `connect()` to dial you.
    ///
    /// Cheap, cached and infallible: mac1 keying and every identity table
    /// read it, so it must not become a hardware round-trip.
    ///
    /// # Example
    ///
    /// This is the one value a peer needs before it can dial you.
    ///
    /// ```
    /// use slither::prelude::*;
    ///
    /// use rand_chacha::ChaCha20Rng;
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// slither::channel! {
    ///     pub MySuite<P256, ChaChaPoly, Blake2b>;
    /// }
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let mut seed = [0u8; 32];
    /// # getrandom::fill(&mut seed)?;
    /// let id = SoftwareIdentity::<MySuite>::generate(ChaCha20Rng::from_seed(seed))?;
    ///
    /// // A P-256 public key is `Copy`, so this is a read, not a clone of
    /// // anything secret. Publish it: it is what the peer passes as
    /// // `Endpoint::connect`'s `remote_static`, and it must reach them over
    /// // an out-of-band channel — slither never learns a key from the wire.
    /// let key = *id.public_static();
    /// # let _ = key;
    /// # Ok(())
    /// # }
    /// ```
    fn public_static(&self) -> &PublicKeyOf<Self>;

    /// Mint the provider and static-key handle for **one** handshake.
    ///
    /// Called lazily: at `read_identity()` on the responder path, and once
    /// per attempt on the initiator path, never when a message 1 is parked
    /// (an enclave static would otherwise hold up to 1024 concurrent
    /// provider handles for packets nobody has looked at yet).
    ///
    /// # Errors
    ///
    /// Return an error when the key is unavailable (a locked enclave, a
    /// hardware fault). slither reports it as a `Local` variant
    /// ([`ConnectError::Local`](crate::error::ConnectError::Local),
    /// [`IntroError::Local`](crate::error::IntroError::Local) or
    /// [`AuthError::Local`](crate::error::AuthError::Local)) and logs your
    /// error on the `slither::io` trace target.
    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error>;
}

// ═══════════════════════════════════════════════════════════════════════
// The software identity
// ═══════════════════════════════════════════════════════════════════════

mod sealed {
    /// Closes [`SoftwareCurve`](super::SoftwareCurve) to the five curves
    /// implemented below.
    pub trait Sealed {}
}

/// A curve [`SoftwareIdentity`] can hold a static key on.
///
/// **Sealed**: implemented for [`hiss::noise::P256`],
/// [`hiss::noise::P384`], [`hiss::noise::P521`], [`hiss::noise::X25519`]
/// and [`hiss::noise::X448`], and nothing else. hiss exposes no generic
/// "import a private key from bytes" seam, so each curve's import is
/// spelled out concretely here. A suite on any other
/// curve — or a key that must never leave hardware — gets its identity by
/// implementing [`Identity`] directly.
///
/// | Curve | `Secret` | Encoding | Zero accepted | `INIT` / `RESP` packet bytes |
/// |-------|----------|----------|---------------|------------------------------|
/// | P-256 | `[u8; 32]` | big-endian scalar in `[1, n-1]` | no | 196 / 107 |
/// | P-384 | `[u8; 48]` | big-endian scalar in `[1, n-1]` | no | 260 / 139 |
/// | P-521 | `[u8; 66]` | big-endian scalar in `[1, n-1]` | no | 332 / 175 |
/// | X25519 | `[u8; 32]` | raw RFC 7748 scalar bytes, clamped by hiss at use | yes — any 32 bytes, all-zero included | 130 / 74 |
/// | X448  | `[u8; 56]` | raw RFC 7748 scalar bytes, clamped by hiss at use | yes — any 56 bytes, all-zero included | 178 / 98 |
///
/// The packet lengths are the suite's `INIT_PACKET_LEN` and
/// `RESP_PACKET_LEN` (`docs/spec/01-packets.md` PKT-7); the curve's
/// public-key size is what moves them.
///
/// **Only P-256 has a hardware-key path in hiss** — the Apple Secure
/// Enclave provider (`hiss::provider::apple::AppleSecureEnclave`)
/// implements the provider traits for P-256 alone. A P-384, P-521, X25519
/// or X448 static is therefore software-only: it lives in this process's
/// memory, held by hiss's private-key type.
///
/// Only the associated types `Secret` and `KeyError` are API. The remaining
/// items are `#[doc(hidden)]`: being on a public trait they are callable,
/// but they are an implementation detail of [`SoftwareIdentity`] and carry
/// no stability promise.
///
/// # Loading a stored key
///
/// [`Secret`](Self::Secret) is `TryFrom<&[u8]>` (the error is
/// `core::array::TryFromSliceError`, raised on a length mismatch), so code
/// generic over the curve builds one from stored bytes with
/// `Secret::try_from(&bytes[..])`, then hands it to
/// [`SoftwareIdentity::from_scalar`]:
///
/// ```
/// use slither::identity::{SoftwareCurve, SoftwareIdentity};
/// use slither::packet::Channel;
///
/// use rand_chacha::ChaCha20Rng;
/// use rand_chacha::rand_core::SeedableRng;
///
/// mod p256 {
///     slither::channel! {
///         pub Suite<hiss::noise::P256, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
///     }
/// }
/// mod x448 {
///     slither::channel! {
///         pub Suite<hiss::noise::X448, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
///     }
/// }
///
/// /// One loader for every software curve.
/// fn load<S: Channel<Curve: SoftwareCurve>>(
///     bytes: &[u8],
///     rng: ChaCha20Rng,
/// ) -> Result<SoftwareIdentity<S>, Box<dyn std::error::Error>> {
///     let secret = <S::Curve as SoftwareCurve>::Secret::try_from(bytes)?;
///     Ok(SoftwareIdentity::<S>::from_scalar(secret, rng)?)
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let rng = || ChaCha20Rng::from_seed([7; 32]);
///
/// // A stored P-256 key is the 32-byte big-endian scalar…
/// let mut p256_key = [0u8; 32];
/// p256_key[31] = 1;
/// load::<p256::Suite>(&p256_key, rng())?;
///
/// // …an X448 key is 56 raw bytes.
/// load::<x448::Suite>(&[0x5a; 56], rng())?;
///
/// // The wrong length is refused by `try_from`, and a zero scalar by the
/// // NIST curves' import.
/// assert!(load::<p256::Suite>(&[1; 56], rng()).is_err());
/// assert!(load::<p256::Suite>(&[0; 32], rng()).is_err());
/// # Ok(())
/// # }
/// ```
pub trait SoftwareCurve: DhCurve<PublicKey: AsRef<[u8]>> + sealed::Sealed + Sized {
    /// The canonical private-key encoding
    /// [`SoftwareIdentity::from_scalar`] takes: `[u8; 32]` for P-256,
    /// `[u8; 48]` for P-384 and `[u8; 66]` for P-521 (each the big-endian
    /// scalar, zero rejected), and `[u8; 32]` for X25519 and `[u8; 56]` for
    /// X448 (the raw RFC 7748 bytes, every value accepted).
    ///
    /// Build one from stored bytes with `Secret::try_from(&bytes[..])`; it
    /// fails, with `core::array::TryFromSliceError`, exactly when the length
    /// is wrong.
    type Secret: AsRef<[u8]>
        + AsMut<[u8]>
        + for<'a> TryFrom<&'a [u8], Error = ::core::array::TryFromSliceError>;

    /// Why an encoding is not a valid private key on this curve:
    /// `hiss::curve::p256::Error`, `hiss::curve::p384::Error` or
    /// `hiss::curve::p521::Error` on the NIST curves (see
    /// [`hiss::curve::p256::Error`]), and `core::convert::Infallible` for
    /// X25519 and X448, where every 32-byte (X25519) or 56-byte (X448)
    /// string is a key.
    type KeyError: ::core::error::Error + Send + Sync + 'static;

    /// hiss's private-key type for this curve; wipes itself on drop.
    ///
    /// `Sync` as well as `Send`: a [`SoftwareKey`] shares it behind an
    /// `Arc`, which is `Send` only over a `Send + Sync` value, and hiss
    /// requires every provider's private key to be `Send`.
    #[doc(hidden)]
    type Key: Send + Sync;

    /// ANDed into the first (most significant) byte of every
    /// [`generate`](SoftwareIdentity::generate) draw: `0x01` on P-521,
    /// whose 521-bit order leaves seven bits of the top byte unused;
    /// `0xFF` — no change — everywhere else.
    #[doc(hidden)]
    const TOP_BYTE_MASK: u8;

    #[doc(hidden)]
    fn zero_secret() -> Self::Secret;

    /// Import an encoding. Copies it: the caller wipes its own buffer.
    #[doc(hidden)]
    fn import(secret: &Self::Secret) -> Result<Self::Key, Self::KeyError>;

    #[doc(hidden)]
    fn public(key: &Self::Key) -> Self::PublicKey;

    /// A fresh ephemeral key from the provider's per-handshake generator.
    #[doc(hidden)]
    fn generate_ephemeral(
        provider: &mut SoftwareProvider,
    ) -> Result<Self::Key, <Self as Curve>::Error>;

    /// A fresh static key from the provider's per-handshake generator.
    #[doc(hidden)]
    fn generate_static(
        provider: &mut SoftwareProvider,
    ) -> Result<Self::Key, <Self as Curve>::Error>;

    /// Diffie–Hellman between `key` and `peer`.
    #[doc(hidden)]
    fn dh(
        provider: &SoftwareProvider,
        key: &Self::Key,
        peer: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, <Self as Curve>::Error>;
}

/// The three NIST curves share one shape: a fallible big-endian import and
/// `public()`.
macro_rules! nist_software_curve {
    ($curve:ty, $key:ty, $error:ty, $len:literal, $mask:literal) => {
        impl sealed::Sealed for $curve {}

        impl SoftwareCurve for $curve {
            type Secret = [u8; $len];
            type KeyError = $error;
            type Key = $key;
            const TOP_BYTE_MASK: u8 = $mask;

            fn zero_secret() -> [u8; $len] {
                [0; $len]
            }

            fn import(secret: &[u8; $len]) -> Result<$key, $error> {
                <$key>::from_bytes(*secret)
            }

            fn public(key: &$key) -> Self::PublicKey {
                key.public()
            }

            fn generate_ephemeral(
                provider: &mut SoftwareProvider,
            ) -> Result<$key, <$curve as Curve>::Error> {
                CryptoKeyProvider::<$curve>::generate_ephemeral_key(&mut provider.inner)
            }

            fn generate_static(
                provider: &mut SoftwareProvider,
            ) -> Result<$key, <$curve as Curve>::Error> {
                CryptoKeyProvider::<$curve>::generate_static_key(&mut provider.inner)
            }

            fn dh(
                provider: &SoftwareProvider,
                key: &$key,
                peer: &Self::PublicKey,
            ) -> Result<Self::SharedSecret, <$curve as Curve>::Error> {
                DhProvider::<$curve>::dh(&provider.inner, key, peer)
            }
        }
    };
}

nist_software_curve!(P256, P256r1PrivateKey, hiss::curve::p256::Error, 32, 0xFF);
nist_software_curve!(P384, P384r1PrivateKey, hiss::curve::p384::Error, 48, 0xFF);
nist_software_curve!(P521, P521r1PrivateKey, hiss::curve::p521::Error, 66, 0x01);

impl sealed::Sealed for X448 {}

impl SoftwareCurve for X448 {
    type Secret = [u8; 56];
    type KeyError = ::core::convert::Infallible;
    type Key = SoftwareX448PrivateKey;
    const TOP_BYTE_MASK: u8 = 0xFF;

    fn zero_secret() -> [u8; 56] {
        [0; 56]
    }

    fn import(secret: &[u8; 56]) -> Result<SoftwareX448PrivateKey, Self::KeyError> {
        Ok(SoftwareX448PrivateKey::from_bytes(*secret))
    }

    fn public(key: &SoftwareX448PrivateKey) -> Self::PublicKey {
        key.public_key()
    }

    fn generate_ephemeral(
        provider: &mut SoftwareProvider,
    ) -> Result<SoftwareX448PrivateKey, <X448 as Curve>::Error> {
        CryptoKeyProvider::<X448>::generate_ephemeral_key(&mut provider.inner)
    }

    fn generate_static(
        provider: &mut SoftwareProvider,
    ) -> Result<SoftwareX448PrivateKey, <X448 as Curve>::Error> {
        CryptoKeyProvider::<X448>::generate_static_key(&mut provider.inner)
    }

    fn dh(
        provider: &SoftwareProvider,
        key: &SoftwareX448PrivateKey,
        peer: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, <X448 as Curve>::Error> {
        DhProvider::<X448>::dh(&provider.inner, key, peer)
    }
}

impl sealed::Sealed for X25519 {}

impl SoftwareCurve for X25519 {
    type Secret = [u8; 32];
    type KeyError = ::core::convert::Infallible;
    type Key = SoftwareX25519PrivateKey;
    const TOP_BYTE_MASK: u8 = 0xFF;

    fn zero_secret() -> [u8; 32] {
        [0; 32]
    }

    fn import(secret: &[u8; 32]) -> Result<SoftwareX25519PrivateKey, Self::KeyError> {
        Ok(SoftwareX25519PrivateKey::from_bytes(*secret))
    }

    fn public(key: &SoftwareX25519PrivateKey) -> Self::PublicKey {
        key.public_key()
    }

    fn generate_ephemeral(
        provider: &mut SoftwareProvider,
    ) -> Result<SoftwareX25519PrivateKey, <X25519 as Curve>::Error> {
        CryptoKeyProvider::<X25519>::generate_ephemeral_key(&mut provider.inner)
    }

    fn generate_static(
        provider: &mut SoftwareProvider,
    ) -> Result<SoftwareX25519PrivateKey, <X25519 as Curve>::Error> {
        CryptoKeyProvider::<X25519>::generate_static_key(&mut provider.inner)
    }

    fn dh(
        provider: &SoftwareProvider,
        key: &SoftwareX25519PrivateKey,
        peer: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, <X25519 as Curve>::Error> {
        DhProvider::<X25519>::dh(&provider.inner, key, peer)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The provider and key a software handshake runs on
// ═══════════════════════════════════════════════════════════════════════

/// The provider every [`SoftwareIdentity`] handshake runs on: the
/// per-handshake generator, behind a type slither owns.
///
/// [`Identity::open`] mints one per handshake, seeded from a fresh
/// sub-seed it draws from the identity's `R` (see [`SoftwareIdentity`]);
/// its one constructor is private to this module, so nothing outside the
/// module constructs one. It implements `CryptoKeyProvider` and
/// `DhProvider` for every [`SoftwareCurve`], and its private key is a
/// [`SoftwareKey`].
///
/// **Not `Clone`, deliberately.** Two copies of one provider would draw
/// the same ephemerals, and every retransmitted initiation must use a
/// completely fresh one. What the provider wraps is not API: the generator
/// inside may be replaced without a change to this type's signature.
pub struct SoftwareProvider {
    inner: EphemeralOnly<ChaCha20Rng>,
}

impl SoftwareProvider {
    /// The single construction point of the per-handshake generator.
    /// Seeds the generator with `*seed`, then wipes `seed` in place.
    fn from_sub_seed(seed: &mut [u8; 32]) -> Self {
        let provider = Self {
            inner: EphemeralOnly::new(ChaCha20Rng::from_seed(*seed)),
        };
        hiss::zeroize::zeroize_array(seed);
        provider
    }
}

impl fmt::Debug for SoftwareProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The generator's state is never printed.
        f.debug_struct("SoftwareProvider").finish_non_exhaustive()
    }
}

impl<C: SoftwareCurve> CryptoKeyProvider<C> for SoftwareProvider {
    type Error = <C as Curve>::Error;
    type PrivateKey = SoftwareKey<C>;

    fn public_key(&self, key: &SoftwareKey<C>) -> Result<C::PublicKey, Self::Error> {
        Ok(C::public(key.get()))
    }

    fn generate_static_key(&mut self) -> Result<SoftwareKey<C>, Self::Error> {
        C::generate_static(self).map(SoftwareKey::owned)
    }

    fn generate_ephemeral_key(&mut self) -> Result<SoftwareKey<C>, Self::Error> {
        C::generate_ephemeral(self).map(SoftwareKey::owned)
    }
}

impl<C: SoftwareCurve> DhProvider<C> for SoftwareProvider {
    fn dh(
        &self,
        key: &SoftwareKey<C>,
        peer: &C::PublicKey,
    ) -> Result<C::SharedSecret, Self::Error> {
        C::dh(self, key.get(), peer)
    }
}

/// A private key on curve `C`, as a [`SoftwareProvider`] handshake holds
/// it: the identity's static, shared with the identity and every other
/// unfinished handshake, or a handshake's own ephemeral.
///
/// **Not `Clone`**: each handle is handed out by [`Identity::open`] or
/// minted by the provider, never copied by the caller.
///
/// The key behind it is hiss's own private-key type, which wipes itself
/// on drop. A static is therefore wiped **once**, when the identity and
/// every handshake holding it are gone: a dropped identity's key stays in
/// memory until its unfinished handshakes complete or are dropped. Nothing
/// exposes whether a given handle is the last.
pub struct SoftwareKey<C: SoftwareCurve>(Arc<C::Key>);

impl<C: SoftwareCurve> SoftwareKey<C> {
    /// A handle that is the key's only owner.
    fn owned(key: C::Key) -> Self {
        Self(Arc::new(key))
    }

    /// A further handle on a key someone else holds too.
    fn shared(owner: &Arc<C::Key>) -> Self {
        Self(Arc::clone(owner))
    }

    fn get(&self) -> &C::Key {
        &self.0
    }
}

impl<C: SoftwareCurve> fmt::Debug for SoftwareKey<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is never printed.
        f.debug_struct("SoftwareKey").finish_non_exhaustive()
    }
}

/// Why a [`SoftwareIdentity`] could not be built.
///
/// `open()` names this type as its error because `Identity` requires one;
/// it never returns it.
///
/// `E` is the suite curve's [`SoftwareCurve::KeyError`]. The default type
/// parameter is P-256's error (`hiss::curve::p256::Error`), so a bare
/// `SoftwareIdentityError` names the error of a P-256 suite — and only of
/// one. On a suite over another curve, name the error as
/// `<SoftwareIdentity<MySuite> as Identity>::Error` rather than spelling
/// `E` out. On X25519 and X448, `E` is `core::convert::Infallible`
/// (rustdoc renders it `!`), so the one variant is uninhabited and nothing
/// here can fail.
#[derive(Debug, thiserror::Error)]
pub enum SoftwareIdentityError<E = hiss::curve::p256::Error> {
    /// The bytes are not a valid private key on the suite's curve: on
    /// P-256, P-384 and P-521, the scalar is zero or not below the group
    /// order. Never raised on X25519 or X448, which accept every 32-byte
    /// and every 56-byte string respectively.
    #[error("the scalar is not a valid private key for the suite's curve")]
    InvalidScalar(#[source] E),
}

/// The default identity: a static key held in memory, on the suite's curve
/// (P-256, P-384, P-521, X25519 or X448; see [`SoftwareCurve`]).
///
/// The suite's curve fixes the key's type and encoding; its *cipher* and
/// *hash* stay generic. hiss exposes no generic "import a private key from
/// bytes" seam, so [`SoftwareCurve`] is a sealed table of the five concrete
/// ones. [`Identity::open`] hands each handshake a [`SoftwareKey`] handle
/// to the one key the identity holds. The key is hiss's own private-key
/// type, wiped on drop once the identity and every handshake holding it
/// are gone — never a bare scalar.
/// A backend for any other curve implements [`Identity`] directly.
///
/// Generic code that names `SoftwareIdentity<S>` carries the same bound
/// the type does: `S: Channel<Curve: SoftwareCurve>` — and, to use it as
/// an [`Identity`], the impl's bound,
/// `S: Handshake<Curve: SoftwareCurve> + HandshakeSteps<SoftwareProvider>`
/// with `R: CryptoRng`.
///
/// # The RNG is a seed source, not the handshake RNG
///
/// `open()` draws a **fresh 32-byte sub-seed** from `R` and seeds the
/// handshake's [`SoftwareProvider`] with it.
/// Cloning `R` into each handshake would be a catastrophe: two clones of a
/// seeded RNG produce the *same* ephemeral, and every retransmitted
/// initiation must use a completely fresh one.
/// Drawing a sub-seed advances the parent, so every handshake gets a
/// distinct stream and a seeded parent still makes the whole sequence
/// reproducible.
///
/// # `R` must be seeded from OS entropy in production
///
/// **This type takes no OS default, and that is the one thing to know
/// about it.** `R` is not a convenience RNG: it is the source of the
/// static scalar in [`generate`](Self::generate) *and* of every handshake
/// ephemeral this identity ever produces, in both roles, through the
/// sub-seed `open()` draws. Reproducibility is a **testing** property
/// here, exactly as
/// [`EndpointBuilder::rng_seed`](crate::shell::EndpointBuilder::rng_seed) says it
/// is for the endpoint's own RNG, but that one defaults to OS entropy when
/// the caller says nothing, and this one has no default to fall back to,
/// because `R` is a constructor argument. The asymmetry is a trap: the
/// less critical RNG is the one that is safe by default.
///
/// What a predictable `R` costs, stated separately because the two
/// constructors lose different things:
///
/// - [`generate`](Self::generate) draws the **static private key** from
///   `R`. Predict `R` and the identity itself is recoverable — total
///   compromise, indefinitely, with no session to expire.
/// - [`from_scalar`](Self::from_scalar) keeps the static safe but still
///   feeds every ephemeral. Predict `R` and an initiator's ephemeral
///   private key follows, so `es = DH(e_i, S_r)` is computable from public
///   data alone, which decrypts message 1's static field and its
///   timestamp. Those are then readable by a passive observer, and lose
///   forward secrecy. (`ss` still blocks
///   a full transcript break, so this is identity and metadata exposure,
///   not immediate session compromise.)
///
/// **The `R: CryptoRng` bound does not carry this.** `ChaCha20Rng` is a
/// CSPRNG *given an unpredictable seed*; the bound describes the
/// algorithm and says nothing about where the seed came from.
///
/// The production shape, which is also what
/// [`EndpointBuilder::build`](crate::shell::EndpointBuilder::build) does for the
/// endpoint RNG:
///
/// ```no_run
/// use rand_chacha::ChaCha20Rng;
/// use rand_chacha::rand_core::SeedableRng;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut seed = [0u8; 32];
/// getrandom::fill(&mut seed)?;
/// let rng = ChaCha20Rng::from_seed(seed);
/// // …then `SoftwareIdentity::<MySuite>::generate(rng)`.
/// # let _ = rng;
/// # Ok(())
/// # }
/// ```
///
/// `rand_core` 0.10 ships no `OsRng` of its own (it moved to `rand` as
/// `SysRng`), so the two lines above — or `rand`'s equivalent — are the
/// whole of it. A seeded `R` belongs in tests, where the `testutil`
/// fabric uses exactly that and is right to.
///
/// # Seed it at every start, and never from a stored seed alone
///
/// Seed `R` from the operating system **every time the process starts**.
/// A stored seed may be mixed in, but it is never the only input: an `R`
/// built from a stored seed alone draws the same sub-seeds on every start,
/// and so repeats every handshake secret it produced the time before.
///
/// Copying a running process does the same thing without any stored seed.
/// A process image restored from a memory snapshot, a forked process, or a
/// cloned virtual machine or container carries `R` in the state it had when
/// it was copied, so every copy draws the same sub-seeds and repeats every
/// handshake secret: the same ephemeral keys, in both roles. A session
/// recorded with one copy can then be replayed to another, and that copy
/// accepts it as new.
///
/// **slither cannot detect this.** Nothing tells a process that it was
/// restored, forked or cloned, and a repeated secret looks exactly like a
/// fresh one. Meeting this requirement is the job of the code that builds
/// the identity.
pub struct SoftwareIdentity<S: Channel<Curve: SoftwareCurve>, R = ChaCha20Rng> {
    /// The static key, held once; every `open()` hands out a handle to it.
    /// hiss's private-key type, wiped on drop when the last handle goes.
    key: Arc<<S::Curve as SoftwareCurve>::Key>,
    public: <S::Curve as Curve>::PublicKey,
    rng: RefCell<R>,
    suite: ::core::marker::PhantomData<fn() -> S>,
}

impl<S: Channel<Curve: SoftwareCurve>, R> fmt::Debug for SoftwareIdentity<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is never printed.
        f.debug_struct("SoftwareIdentity").finish_non_exhaustive()
    }
}

/// The error [`SoftwareIdentity`]'s constructors and `open()` return for a
/// suite `S`.
type ErrorOf<S> = SoftwareIdentityError<<<S as Channel>::Curve as SoftwareCurve>::KeyError>;

impl<S, R> SoftwareIdentity<S, R>
where
    S: Channel<Curve: SoftwareCurve>,
    R: CryptoRng,
{
    /// Build an identity from the canonical encoding of a private key on
    /// the suite's curve ([`SoftwareCurve::Secret`]: the big-endian scalar
    /// on P-256, P-384 and P-521, the raw 32 bytes on X25519 and the raw 56
    /// bytes on X448), plus the CSPRNG sub-seeds are drawn from.
    ///
    /// Never retries: an encoding that is not a valid key — a zero scalar,
    /// or one not below the group order on the NIST curves — is
    /// [`SoftwareIdentityError::InvalidScalar`]. X25519 accepts every
    /// 32-byte string and X448 every 56-byte string.
    ///
    /// **What is wiped, and what is not.** `Secret` is a byte array, and
    /// arrays are `Copy`: passing one here copies it, so the caller's value
    /// is untouched and is the caller's to wipe. This function wipes its
    /// own parameter after the import, on success and on failure alike.
    /// The import itself hands hiss a by-value copy of the bytes, which
    /// hiss moves into its private-key type; that type wipes its storage
    /// on drop, but the transient copies a by-value move may leave in a
    /// stack frame on the way are not wiped by anyone. [`open`](Identity::open)
    /// copies no key bytes: it hands each handshake a handle to the key
    /// imported here.
    ///
    /// **`rng` must be seeded from OS entropy in production** — it feeds
    /// every handshake ephemeral this identity produces, and a predictable
    /// one makes message 1's static field and timestamp readable by a
    /// passive observer. See [the type's note](Self#r-must-be-seeded-from-os-entropy-in-production).
    pub fn from_scalar(
        mut scalar: <S::Curve as SoftwareCurve>::Secret,
        rng: R,
    ) -> Result<Self, ErrorOf<S>> {
        let key = <S::Curve as SoftwareCurve>::import(&scalar);
        hiss::zeroize::zeroize_bytes(scalar.as_mut());
        let key = key.map_err(SoftwareIdentityError::InvalidScalar)?;
        Ok(Self::from_key(key, rng))
    }

    fn from_key(key: <S::Curve as SoftwareCurve>::Key, rng: R) -> Self {
        let public = <S::Curve as SoftwareCurve>::public(&key);
        Self {
            key: Arc::new(key),
            public,
            rng: RefCell::new(rng),
            suite: ::core::marker::PhantomData,
        }
    }

    /// Generate a fresh static key from `rng`, and keep `rng` as the
    /// sub-seed source.
    ///
    /// **`rng` must be seeded from OS entropy.** This is the constructor
    /// that draws the **static private key** itself, so a predictable
    /// `rng` here does not degrade a property — it hands over the
    /// identity. See [the type's
    /// note](Self#r-must-be-seeded-from-os-entropy-in-production) for the
    /// two-line recipe and the argument behind it.
    ///
    /// Each attempt fills one [`SoftwareCurve::Secret`] from `rng` with a
    /// single `fill_bytes` call — on P-521 the top byte is then masked to
    /// its low bit, the order being 521 bits wide — and keeps it if it is a
    /// valid key, retrying otherwise. The bytes are not otherwise
    /// transformed, and X25519 and X448 never retry. The loop runs until it
    /// succeeds, so this never returns `Err`; the `Result` matches
    /// [`from_scalar`](Self::from_scalar).
    ///
    /// # Example
    ///
    /// The whole recipe, from OS entropy to an identity an endpoint can be
    /// built on. `rand_core` 0.10 ships no `OsRng` of its own, so
    /// `getrandom::fill` is the seed step.
    ///
    /// ```
    /// use slither::prelude::*;
    ///
    /// use rand_chacha::ChaCha20Rng;
    /// use rand_chacha::rand_core::SeedableRng;
    ///
    /// // One suite per module: the macro also defines a type named `IK`,
    /// // so two invocations in one module collide.
    /// slither::channel! {
    ///     pub MySuite<P256, ChaChaPoly, Blake2b>;
    /// }
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut seed = [0u8; 32];
    /// getrandom::fill(&mut seed)?;
    /// let rng = ChaCha20Rng::from_seed(seed);
    ///
    /// // `rng` is kept: it is the sub-seed source for every handshake
    /// // ephemeral this identity will produce, not just for the static.
    /// let identity = SoftwareIdentity::<MySuite>::generate(rng)?;
    /// # let _ = identity;
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(mut rng: R) -> Result<Self, ErrorOf<S>> {
        let mut secret = <S::Curve as SoftwareCurve>::zero_secret();
        let key = loop {
            rng.fill_bytes(secret.as_mut());
            if let Some(top) = secret.as_mut().first_mut() {
                *top &= <S::Curve as SoftwareCurve>::TOP_BYTE_MASK;
            }
            if let Ok(key) = <S::Curve as SoftwareCurve>::import(&secret) {
                break key;
            }
        };
        hiss::zeroize::zeroize_bytes(secret.as_mut());
        Ok(Self::from_key(key, rng))
    }
}

impl<S, R> Identity for SoftwareIdentity<S, R>
where
    S: Handshake<Curve: SoftwareCurve> + HandshakeSteps<SoftwareProvider>,
    R: CryptoRng,
{
    type Suite = S;
    type Provider = SoftwareProvider;
    type Error = ErrorOf<S>;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        &self.public
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let mut seed = [0u8; 32];
        self.rng.borrow_mut().fill_bytes(&mut seed);
        let provider = SoftwareProvider::from_sub_seed(&mut seed);
        Ok((provider, SoftwareKey::shared(&self.key)))
    }
}
