//! The golden path in one import.
//!
//! ```
//! use slither::prelude::*;
//! ```
//!
//! This module carries the bare-minimal surface a working slither program
//! needs and nothing else: the runtime helper, [`Config`], the identity
//! seam ([`Identity`], [`SoftwareIdentity`]), the datagram seam
//! ([`Wire`]), the handles, the staged-accept ladder, the stream types,
//! [`Notification`], and the hiss types a suite declaration names
//! ([below](#the-hiss-types)). It is a glob-import surface, so it is
//! deliberately small.
//!
//! Two of those are **traits** — [`Identity`] to call `public_static()`,
//! [`Wire`] to implement a transport — and a trait must be in scope to be
//! used at all. That is what a prelude is for, and why slither has one
//! where a type-only crate would not.
//!
//! Everything else keeps **one blessed spelling at its module**:
//! `slither::error::ReadError`, `slither::config::WallClock`,
//! `slither::packet::Channel`, `slither::compat::*` for the adapters.
//! Bare-minimal code never names an error type — `?` into
//! `Box<dyn std::error::Error>` covers the quickstart — and
//! `slither::error::ReadError` at a match site reads better than a
//! glob-imported bare name.
//!
//! # The hiss types
//!
//! The prelude carries **every type a [`channel!`](crate::channel),
//! [`channel_psk!`](crate::channel_psk), [`kem_channel!`](crate::kem_channel)
//! or [`kem_channel_psk!`](crate::kem_channel_psk) invocation can name, and
//! no suite** (ruling 306, extended to the two ML-KEM parameter sets on
//! 2026-12-11) — that is the rule that bounds the list. They are hiss's
//! own types, re-exported, so the one `use` line covers a suite declaration
//! over any combination:
//!
//! - the five curves, [`P256`], [`P384`], [`P521`], [`X25519`] and
//!   [`X448`];
//! - the two ML-KEM parameter sets, [`MlKem768`] and [`MlKem1024`];
//! - the two ciphers, [`ChaChaPoly`] and [`AesGcm`];
//! - the five hashes, [`Blake2b`], [`Blake2s`], [`Sha256`], [`Sha384`] and
//!   [`Sha512`].
//!
//! Beside them sits [`Psk`] (ruling 280), which no invocation names: it is
//! the key a [`channel_psk!`](crate::channel_psk) consumer passes to
//! [`Endpoint::connect_with`](crate::shell::Endpoint::connect_with), and it
//! is here on its own justification ([below](#growth-policy)).
//!
//! `P256` is the reference suite's curve; the other four are the offered
//! curves (ruling 287), each with its own handshake packet lengths (§2.3),
//! so two endpoints on different curves drop each other's handshake packets
//! at the length check.
//! `ChaChaPoly` is the reference suite's cipher and the portable default;
//! `AesGcm` is the offered alternative for targets whose hardware carries
//! it — see [`packet::suite`](crate::packet::suite) for the platform
//! reality.
//! `Blake2b` is the reference suite's hash; the hash moves no wire size,
//! only the protocol name (see
//! [`channel!`](crate::channel#the-usable-hashes)).
//! `Sha384` is not one of the Noise specification's hashes (its HASHLEN is
//! 48) and interoperates only with an implementation that makes hiss's
//! choices, which [`channel!`](crate::channel#the-usable-hashes) states.
//!
//! **Your crate must still depend on `hiss` directly** — the macro expands
//! to absolute `::hiss::…` paths, which this re-export does not satisfy;
//! see [`slither::hiss`](crate::hiss) for why. The re-export saves an
//! import line, not the dependency.
//!
//! Which curve, cipher, hash and pattern to combine is **your choice**,
//! made with `channel!` or `channel_psk!`: slither pre-declares no suite or
//! handshake type for you. A P-384 / AES-256-GCM / SHA-512 suite, for one,
//! is declared as
//!
//! ```
//! use slither::prelude::*;
//!
//! slither::channel! { pub Cnsa<P384, AesGcm, Sha512>; }
//! ```
//!
//! Every curve the prelude exports declares a suite through the one
//! `use` line and nothing else (one suite per module: `channel!` stamps a
//! type named `IK` beside the suite):
//!
//! ```
//! mod p256 { use slither::prelude::*; slither::channel! { pub S<P256, ChaChaPoly, Blake2b>; } }
//! mod p384 { use slither::prelude::*; slither::channel! { pub S<P384, ChaChaPoly, Blake2b>; } }
//! mod p521 { use slither::prelude::*; slither::channel! { pub S<P521, ChaChaPoly, Blake2b>; } }
//! mod x25519 { use slither::prelude::*; slither::channel! { pub S<X25519, ChaChaPoly, Blake2b>; } }
//! mod x448 { use slither::prelude::*; slither::channel! { pub S<X448, ChaChaPoly, Blake2b>; } }
//! ```
//!
//! and so does every hash beside `Blake2b` (ruling 306):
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
//! No suite type is in the prelude (ruling 306). slither declares one
//! suite of its own, the wire-pin reference suite, and it stays at its
//! module as [`slither::packet::ReferenceSuite`](crate::packet::ReferenceSuite);
//! the prelude does not carry it:
//!
//! ```compile_fail
//! use slither::prelude::ReferenceSuite;
//! ```
//!
//! nor any handshake type — the `IK` that `channel!` stamps lives beside
//! the suite that declared it:
//!
//! ```compile_fail
//! use slither::prelude::IK;
//! ```
//!
//! # Growth policy
//!
//! **[RATIFIED 2026/08/19 — ruling 278]** This module changes only by
//! ruling. A name added to a glob-visible module can collide with a
//! downstream identifier, so an addition here is an API event, not a
//! convenience edit. *(Exercised 2026/08/20 — ruling 279 added
//! [`AesGcm`]; 2026/08/23 — ruling 280 added [`Psk`]; 2026/12/07 —
//! ruling 287 added [`P384`], [`P521`], [`X25519`] and [`X448`], and left
//! `Sha512` and every suite type out; 2026/12/08 — ruling 306 added
//! [`Blake2s`], [`Sha256`], [`Sha384`] and [`Sha512`], so the list is
//! every parameter a suite declaration can name, and restated that no
//! suite or handshake type is exported.)*
//!
//! [`Psk`] is here on 278's own justification: a
//! [`channel_psk!`](crate::channel_psk) consumer cannot call
//! [`Endpoint::connect_with`](crate::shell::Endpoint::connect_with)
//! without naming the type, so leaving it out would mean the prelude
//! covers one of the two patterns. Collision surface considered — the
//! name is short, but it is also the Noise specification's own term for
//! the thing, and a downstream `Psk` would be the same concept.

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
