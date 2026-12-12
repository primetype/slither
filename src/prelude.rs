//! The one import a working slither program needs.
//!
//! ```
//! use slither::prelude::*;
//! ```
//!
//! It carries the runtime helper ([`block_on`]), [`Config`], the identity
//! seam ([`Identity`], [`SoftwareIdentity`]), the datagram seam
//! ([`Wire`]), the endpoint and connection handles, the staged accept
//! ladder ([`Intro`], [`Claimed`], [`Proven`]), the stream types,
//! [`Notification`], and the hiss types a suite declaration names
//! ([below](#the-hiss-types)). It is a glob import, so it stays small: a
//! name added here can collide with one of yours.
//!
//! [`Identity`] and [`Wire`] are traits, and a trait must be in scope to be
//! used: [`Identity`] to call `public_static()`, [`Wire`] to implement a
//! transport.
//!
//! Everything else has one path at its module: `slither::error::ReadError`,
//! `slither::config::WallClock`, `slither::packet::Channel`,
//! `slither::identity::SoftwareKemIdentity`, `slither::compat::*` for the
//! adapters, and the KEM accept types under `slither::shell`. A quick-start
//! program never names an error type: `?` into
//! `Box<dyn std::error::Error>` covers it.
//!
//! # The hiss types
//!
//! The prelude carries every type a [`channel!`](crate::channel),
//! [`channel_psk!`](crate::channel_psk), [`kem_channel!`](crate::kem_channel)
//! or [`kem_channel_psk!`](crate::kem_channel_psk) invocation can name,
//! re-exported from hiss, so the one `use` line covers a suite over any
//! combination:
//!
//! - the five curves, [`P256`], [`P384`], [`P521`], [`X25519`] and
//!   [`X448`];
//! - the two ML-KEM parameter sets, [`MlKem768`] and [`MlKem1024`];
//! - the two ciphers, [`ChaChaPoly`] and [`AesGcm`];
//! - the five hashes, [`Blake2b`], [`Blake2s`], [`Sha256`], [`Sha384`] and
//!   [`Sha512`].
//!
//! Beside them is [`Psk`], the pre-shared key a psk suite's caller passes
//! to [`Endpoint::connect_with`](crate::shell::Endpoint::connect_with) and
//! to the responder's `authenticate_with` or `check_claim_with`.
//!
//! `P256` is the reference curve; each curve has its own handshake packet
//! lengths (`docs/spec/01-packets.md` PKT-7), so two endpoints on different
//! curves drop each other's handshake packets at the length check.
//! `ChaChaPoly` is the portable default cipher; `AesGcm` suits targets whose
//! hardware accelerates it (see [`packet::suite`](crate::packet::suite)).
//! `Blake2b` is the reference hash; the hash changes no wire size, only the
//! protocol name (see [`channel!`](crate::channel#the-usable-hashes)).
//! `Sha384` is not one of the Noise specification's hashes (its HASHLEN is
//! 48) and interoperates only with an implementation that makes hiss's
//! choices.
//!
//! **Your crate must still depend on `hiss` directly**: the macros expand
//! to absolute `::hiss::…` paths, which this re-export does not satisfy
//! (see [`slither::hiss`](crate::hiss)).
//!
//! Which pattern, curve, cipher and hash to combine is your choice; slither
//! declares no suite for you. A P-384 / AES-256-GCM / SHA-512 suite:
//!
//! ```
//! use slither::prelude::*;
//!
//! slither::channel! { pub Cnsa<P384, AesGcm, Sha512>; }
//! ```
//!
//! Every curve declares a suite through the one `use` line (one suite per
//! module: `channel!` also defines a type named `IK` beside the suite):
//!
//! ```
//! mod p256 { use slither::prelude::*; slither::channel! { pub S<P256, ChaChaPoly, Blake2b>; } }
//! mod p384 { use slither::prelude::*; slither::channel! { pub S<P384, ChaChaPoly, Blake2b>; } }
//! mod p521 { use slither::prelude::*; slither::channel! { pub S<P521, ChaChaPoly, Blake2b>; } }
//! mod x25519 { use slither::prelude::*; slither::channel! { pub S<X25519, ChaChaPoly, Blake2b>; } }
//! mod x448 { use slither::prelude::*; slither::channel! { pub S<X448, ChaChaPoly, Blake2b>; } }
//! ```
//!
//! and so does every hash:
//!
//! ```
//! mod blake2s { use slither::prelude::*; slither::channel! { pub S<X25519, ChaChaPoly, Blake2s>; } }
//! mod sha256 { use slither::prelude::*; slither::channel! { pub S<P256, AesGcm, Sha256>; } }
//! mod sha384 { use slither::prelude::*; slither::channel! { pub S<P384, AesGcm, Sha384>; } }
//! mod sha512 { use slither::prelude::*; slither::channel! { pub S<X448, ChaChaPoly, Sha512>; } }
//!
//! use slither::packet::Channel;
//! assert_eq!(<blake2s::S as Channel>::PROTOCOL_NAME, "Noise_IK_25519_ChaChaPoly_BLAKE2s");
//! assert_eq!(<sha256::S as Channel>::PROTOCOL_NAME, "Noise_IK_P256_AESGCM_SHA256");
//! assert_eq!(<sha384::S as Channel>::PROTOCOL_NAME, "Noise_IK_P384_AESGCM_SHA384");
//! assert_eq!(<sha512::S as Channel>::PROTOCOL_NAME, "Noise_IK_448_ChaChaPoly_SHA512");
//! ```
//!
//! A KEM suite declares through the same one line:
//!
//! ```
//! use slither::prelude::*;
//! use slither::packet::Channel;
//! mod pq {
//!     use slither::prelude::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! assert_eq!(<pq::S as Channel>::PROTOCOL_NAME, "Noise_pqIK_MLKEM768_AESGCM_SHA512");
//! ```
//!
//! No suite type is in the prelude. The one suite slither declares itself,
//! the reference suite, stays at its module as
//! [`slither::packet::ReferenceSuite`](crate::packet::ReferenceSuite):
//!
//! ```compile_fail
//! use slither::prelude::ReferenceSuite;
//! ```
//!
//! nor any handshake type: the `IK` that `channel!` defines lives beside
//! the suite that declared it:
//!
//! ```compile_fail
//! use slither::prelude::IK;
//! ```

pub use crate::compat::block_on;
pub use crate::config::Config;
pub use crate::identity::{Identity, SoftwareIdentity};
pub use crate::shell::wire::Wire;
pub use crate::shell::{
    BiStream, Claimed, Connecting, Connection, Endpoint, EndpointBuilder, Intro, Notification,
    Proven, RecvStream, SendStream,
};
pub use hiss::noise::{
    AesGcm, Blake2b, Blake2s, ChaChaPoly, MlKem768, MlKem1024, P256, P384, P521, Sha256, Sha384,
    Sha512, X448, X25519,
};
pub use hiss::psk::Psk;
