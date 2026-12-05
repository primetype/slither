//! Your static keypair, and the seam that lets it live in hardware.
//!
//! [`SoftwareIdentity`] is the in-memory default; implementing
//! [`Identity`] yourself puts the key behind a Secure Enclave or an HSM.
//! It is the `I` in §16.4's `core::Endpoint<I: Identity>`.
//!
//! §16.4 parameterises the endpoint core over an identity because "the
//! mid-state map is typed over `I::Provider`": a parked staged chain owns a
//! suspended hiss handshake, and that type carries the provider. So the
//! seam is not "a key" — it is the pair *(provider, static private handle)*
//! a single handshake consumes.
//!
//! # Why [`Identity::open`] is a factory
//!
//! Three facts about hiss force it:
//!
//! 1. Every handshake instance **consumes a provider by value** —
//!    `IK::initiator(provider, …)` and `IK::responder(provider, …)`.
//! 2. Each also needs our static private key **by value** — the responder
//!    at construction, the initiator at `write_message_1`.
//! 3. `CryptoKeyProvider::PrivateKey` is deliberately **not** `Clone`
//!    ("secret keys should not be silently duplicated").
//!
//! An endpoint runs many handshakes at once — up to `INTRO_QUEUE_CAP`
//! parked mid-states, each of which §17.5 says "holds the endpoint's static
//! provider". One provider and one key cannot serve them, so the seam mints
//! a fresh pair per handshake. `&self`, so it can be called while the
//! introduction queue is borrowed; fallible, because a hardware call can
//! fail and the alternative is a panic on the accept path.
//!
//! Nothing here asks for key *bytes*. That is the whole point: an iOS
//! Secure Enclave identity returns a retained `SecKey` handle — a refcount
//! bump, not a copy — so S21's "key material is non-exportable" survives
//! the seam intact.
//!
//! # No `Send`, deliberately
//!
//! Neither [`Identity`] nor its associated types carry a `Send` bound, and
//! none may be added: an enclave-backed key is not `Send`, and a bound here
//! would exclude the case the seam exists for (S21). `hiss::provider::DhProvider`
//! itself carries no `Send` bound either, so the requirement is
//! satisfiable end to end.
//!
//! # `DhProviderAsync` is excluded on purpose
//!
//! [`Identity::Provider`] is bounded on `DhProvider` — the **synchronous**
//! surface — and `hiss::provider::DhProviderAsync` is deliberately not
//! accommodated. Three independent reasons, so no one of them lapsing
//! reopens the question:
//!
//! 1. **hiss cannot drive it.** The state machines `noise!` generates are
//!    bounded `CP: DhProvider<Curve>` at every entry point; an async-only
//!    backend cannot run an IK handshake through hiss at all.
//! 2. **§16.4 forbids the shape.** The core's staged verbs are ratified
//!    *synchronous*. An async DH would make `read_identity` /
//!    `authenticate` / `accept` return futures inside the core, which is a
//!    spec change rather than an implementation choice.
//! 3. **It would reintroduce the very bound this seam exists to avoid.**
//!    `DhProviderAsync::dh_async` returns `impl Future<Output = …> + Send`
//!    — a `Send` requirement written into the trait. Accommodating it would
//!    import `Send` into the one seam built to be free of it.
//!
//! Reason 3 is the counter-intuitive one, and it is why "support both
//! surfaces" is the wrong instinct here.

use std::cell::RefCell;
use std::fmt;

use hiss::curve::p256::{P256, P256r1PrivateKey};
use hiss::curve::p384::{P384, P384r1PrivateKey};
use hiss::curve::p521::{P521, P521r1PrivateKey};
use hiss::curve::x448::{SoftwareX448PrivateKey, X448};
use hiss::curve::{Curve, DhCurve};
use hiss::provider::{CryptoKeyProvider, DhProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Rng, SeedableRng};

use crate::packet::{Channel, Handshake};

/// The DH curve an identity's suite uses.
pub type CurveOf<I> = <<I as Identity>::Suite as Channel>::Curve;

/// The static public key type an identity's suite uses — §2.4's canonical
/// encoding is `AsRef<[u8]>` on it.
pub type PublicKeyOf<I> = <CurveOf<I> as Curve>::PublicKey;

/// The private-key handle an identity's provider mints.
pub type PrivateKeyOf<I> = <<I as Identity>::Provider as CryptoKeyProvider<CurveOf<I>>>::PrivateKey;

/// The pre-shared key an identity's suite requires — `()` on every
/// [`channel!`](crate::channel) suite, [`hiss::psk::Psk`] on a
/// [`channel_psk!`](crate::channel_psk) one. Ruling 280.
pub type PskOf<I> = <<I as Identity>::Suite as Handshake>::Psk;

/// An endpoint's long-term static identity, as a **factory** for the
/// per-handshake `(provider, static private key)` pair hiss consumes.
///
/// See the [module docs](self) for why this is a factory rather than a key
/// holder, and for why the asynchronous DH surface is deliberately absent.
pub trait Identity {
    /// The crypto suite this identity's key belongs to.
    ///
    /// Bounded on [`Handshake`] rather than [`Channel`] so the core needs
    /// no second `where` clause: [`Handshake`] is a supertrait extension of
    /// [`Channel`], and `slither::channel!` stamps both.
    type Suite: Handshake;

    /// The DH provider one handshake runs on.
    ///
    /// **No `Send` bound, ever** — see the module docs.
    type Provider: DhProvider<CurveOf<Self>>;

    /// Why [`open`](Identity::open) failed.
    type Error: ::core::error::Error + 'static;

    /// The canonical static public key (§2.4).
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
    /// Called lazily — at `read_identity()` on the responder path, and once
    /// per attempt on the initiator path — never at park (§17.5: an
    /// enclave static would otherwise hold up to 1024 concurrent provider
    /// handles for packets nobody has looked at yet).
    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error>;
}

// ═══════════════════════════════════════════════════════════════════════
// The software identity
// ═══════════════════════════════════════════════════════════════════════

mod sealed {
    /// Closes [`SoftwareCurve`](super::SoftwareCurve) to the four curves
    /// implemented below.
    pub trait Sealed {}
}

/// The private-key handle a [`SoftwareCurve`]'s provider mints.
type KeyOf<C> = <<C as SoftwareCurve>::Provider as CryptoKeyProvider<C>>::PrivateKey;

/// A curve [`SoftwareIdentity`] can hold a static key on.
///
/// **Sealed**: implemented for [`hiss::noise::P256`],
/// [`hiss::noise::P384`], [`hiss::noise::P521`] and [`hiss::noise::X448`],
/// and nothing else — X25519 in particular is not implemented here. hiss
/// exposes no generic "import a private key from bytes" seam, so each
/// curve's import is spelled out concretely here. A suite on any other
/// curve — or a key that must never leave hardware — gets its identity by
/// implementing [`Identity`] directly.
///
/// | Curve | `Secret` | Encoding | Zero accepted | `INIT` / `RESP` packet bytes |
/// |-------|----------|----------|---------------|------------------------------|
/// | P-256 | `[u8; 32]` | big-endian scalar in `[1, n-1]` | no | 196 / 107 |
/// | P-384 | `[u8; 48]` | big-endian scalar in `[1, n-1]` | no | 260 / 139 |
/// | P-521 | `[u8; 66]` | big-endian scalar in `[1, n-1]` | no | 332 / 175 |
/// | X448  | `[u8; 56]` | raw RFC 7748 scalar bytes, clamped by hiss at use | yes — any 56 bytes, all-zero included | 178 / 98 |
///
/// The packet lengths are the suite's `INIT_PACKET_LEN` and
/// `RESP_PACKET_LEN` (§2.3); the curve's public-key size is what moves them.
///
/// **Only P-256 has a hardware-key path in hiss** — the Apple Secure
/// Enclave provider (`hiss::provider::apple::AppleSecureEnclave`)
/// implements the provider traits for P-256 alone. A P-384, P-521 or X448
/// static is therefore software-only: it lives in this process's memory,
/// held by hiss's private-key type.
///
/// Only the two associated types are API. The remaining items are
/// `#[doc(hidden)]`: being on a public trait they are callable, but they are
/// an implementation detail of [`SoftwareIdentity`] and carry no stability
/// promise.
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
    /// scalar, zero rejected), and `[u8; 56]` for X448 (the raw RFC 7748
    /// bytes, every value accepted).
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
    /// X448, where every 56-byte string is a key.
    type KeyError: ::core::error::Error + Send + Sync + 'static;

    #[doc(hidden)]
    type Provider: DhProvider<Self>;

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
    fn import(secret: &Self::Secret) -> Result<KeyOf<Self>, Self::KeyError>;

    /// A second owned handle on the same key, re-imported from the key's
    /// own bytes — the keys are deliberately not `Clone`.
    #[doc(hidden)]
    fn duplicate(key: &KeyOf<Self>) -> Result<KeyOf<Self>, Self::KeyError>;

    #[doc(hidden)]
    fn public(key: &KeyOf<Self>) -> Self::PublicKey;

    #[doc(hidden)]
    fn provider(rng: ChaCha20Rng) -> Self::Provider;
}

/// The three NIST curves share one shape: a fallible big-endian import, a
/// `to_bytes()` accessor for re-import, and `public()`.
macro_rules! nist_software_curve {
    ($curve:ty, $key:ty, $error:ty, $len:literal, $mask:literal) => {
        impl sealed::Sealed for $curve {}

        impl SoftwareCurve for $curve {
            type Secret = [u8; $len];
            type KeyError = $error;
            type Provider = EphemeralOnly<ChaCha20Rng>;
            const TOP_BYTE_MASK: u8 = $mask;

            fn zero_secret() -> [u8; $len] {
                [0; $len]
            }

            fn import(secret: &[u8; $len]) -> Result<$key, $error> {
                <$key>::from_bytes(*secret)
            }

            fn duplicate(key: &$key) -> Result<$key, $error> {
                <$key>::from_bytes(*key.to_bytes())
            }

            fn public(key: &$key) -> Self::PublicKey {
                key.public()
            }

            fn provider(rng: ChaCha20Rng) -> Self::Provider {
                EphemeralOnly::new(rng)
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
    type Provider = EphemeralOnly<ChaCha20Rng>;
    const TOP_BYTE_MASK: u8 = 0xFF;

    fn zero_secret() -> [u8; 56] {
        [0; 56]
    }

    fn import(secret: &[u8; 56]) -> Result<SoftwareX448PrivateKey, Self::KeyError> {
        Ok(SoftwareX448PrivateKey::from_bytes(*secret))
    }

    fn duplicate(key: &SoftwareX448PrivateKey) -> Result<SoftwareX448PrivateKey, Self::KeyError> {
        Ok(SoftwareX448PrivateKey::from_bytes(*key.as_bytes()))
    }

    fn public(key: &SoftwareX448PrivateKey) -> Self::PublicKey {
        key.public_key()
    }

    fn provider(rng: ChaCha20Rng) -> Self::Provider {
        EphemeralOnly::new(rng)
    }
}

/// Why a [`SoftwareIdentity`] could not be built or opened.
///
/// `E` is the suite curve's [`SoftwareCurve::KeyError`]. The default type
/// parameter is P-256's error (`hiss::curve::p256::Error`), so a bare
/// `SoftwareIdentityError` names the error of a P-256 suite — and only of
/// one. On a suite over another curve, name the error as
/// `<SoftwareIdentity<MySuite> as Identity>::Error` rather than spelling
/// `E` out. On X448, `E` is `core::convert::Infallible` (rustdoc renders it
/// `!`), so the one variant is uninhabited and nothing here can fail.
#[derive(Debug, thiserror::Error)]
pub enum SoftwareIdentityError<E = hiss::curve::p256::Error> {
    /// The bytes are not a valid private key on the suite's curve: on
    /// P-256, P-384 and P-521, the scalar is zero or not below the group
    /// order. Never raised on X448, which accepts every 56-byte string.
    #[error("the scalar is not a valid private key for the suite's curve")]
    InvalidScalar(#[source] E),
}

/// The crates.io-only default identity: a static key held in memory, on
/// the suite's curve — P-256, P-384, P-521 or X448 (see [`SoftwareCurve`]).
///
/// The suite's curve fixes the key's type and encoding; its *cipher* and
/// *hash* stay generic. hiss exposes no generic "import a private key from
/// bytes" seam, so [`SoftwareCurve`] is a sealed table of the four concrete
/// ones, and [`Identity::open`] must hand out a fresh owned key per
/// handshake, which a non-`Clone` handle can only satisfy by re-import
/// from the held key's own bytes. The key is held as hiss's own
/// private-key type, which wipes itself on drop — never as a bare scalar.
/// A backend for any other curve implements [`Identity`] directly.
///
/// Generic code that names `SoftwareIdentity<S>` carries the same bound
/// the type does: `S: Channel<Curve: SoftwareCurve>` — and
/// `S: Handshake<Curve: SoftwareCurve>` to use it as an [`Identity`].
///
/// # The RNG is a seed source, not the handshake RNG
///
/// `open()` draws a **fresh 32-byte sub-seed** from `R` and builds the
/// handshake's `EphemeralOnly` around a `ChaCha20Rng` seeded with it.
/// Cloning `R` into each handshake would be a catastrophe rather than a
/// convenience: two clones of a seeded RNG produce the *same* ephemeral,
/// and §5.5 requires a completely fresh ephemeral on every retransmit.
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
/// is for §16.6's endpoint RNG — but that one defaults to OS entropy when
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
///   data alone — which decrypts msg1's static field and its timestamp.
///   That voids §5.3's stated guarantee that those are *"opaque to any
///   passive observer"*, and forward secrecy with them. (`ss` still blocks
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
pub struct SoftwareIdentity<S: Channel<Curve: SoftwareCurve>, R = ChaCha20Rng> {
    /// hiss's private-key handle: wiped on drop, re-imported per `open()`.
    key: KeyOf<S::Curve>,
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
    /// on P-256, P-384 and P-521, the raw 56 bytes on X448), plus the
    /// CSPRNG sub-seeds are drawn from.
    ///
    /// Never retries: an encoding that is not a valid key — a zero scalar,
    /// or one not below the group order on the NIST curves — is
    /// [`SoftwareIdentityError::InvalidScalar`]. X448 accepts every 56-byte
    /// string.
    ///
    /// **What is wiped, and what is not.** `Secret` is a byte array, and
    /// arrays are `Copy`: passing one here copies it, so the caller's value
    /// is untouched and is the caller's to wipe. This function wipes its
    /// own parameter after the import, on success and on failure alike.
    /// The import itself hands hiss a by-value copy of the bytes, which
    /// hiss moves into its private-key type; that type wipes its storage
    /// on drop, but the transient copies a by-value move may leave in a
    /// stack frame on the way are not wiped by anyone. The same holds on
    /// every [`open`](Identity::open): it re-imports the held key from a
    /// by-value copy of its bytes to mint the handshake's owned key, itself
    /// a hiss private-key value and wiped on drop like the held one.
    ///
    /// **`rng` must be seeded from OS entropy in production** — it feeds
    /// every handshake ephemeral this identity produces, and a predictable
    /// one makes msg1's static field and timestamp readable by a passive
    /// observer (§5.3). See [the type's note](Self#r-must-be-seeded-from-os-entropy-in-production).
    pub fn from_scalar(
        mut scalar: <S::Curve as SoftwareCurve>::Secret,
        rng: R,
    ) -> Result<Self, ErrorOf<S>> {
        let key = <S::Curve as SoftwareCurve>::import(&scalar);
        hiss::zeroize::zeroize_bytes(scalar.as_mut());
        let key = key.map_err(SoftwareIdentityError::InvalidScalar)?;
        Ok(Self::from_key(key, rng))
    }

    fn from_key(key: KeyOf<S::Curve>, rng: R) -> Self {
        let public = <S::Curve as SoftwareCurve>::public(&key);
        Self {
            key,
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
    /// transformed, and X448 never retries. The loop runs until it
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
    /// // One suite per module (§2.2). The macro names the type; `IK` comes
    /// // with it, so two invocations in one module collide.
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
    S: Handshake<Curve: SoftwareCurve>,
    R: CryptoRng,
{
    type Suite = S;
    type Provider = <S::Curve as SoftwareCurve>::Provider;
    type Error = ErrorOf<S>;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        &self.public
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let mut seed = [0u8; 32];
        self.rng.borrow_mut().fill_bytes(&mut seed);
        let rng = ChaCha20Rng::from_seed(seed);
        hiss::zeroize::zeroize_array(&mut seed);
        let key = <S::Curve as SoftwareCurve>::duplicate(&self.key)
            .map_err(SoftwareIdentityError::InvalidScalar)?;
        Ok((<S::Curve as SoftwareCurve>::provider(rng), key))
    }
}
