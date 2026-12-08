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
//! and [`Notification`]. It is a glob-import surface, so it is deliberately
//! small.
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
//! [`P256`], [`P384`], [`P521`], [`X25519`], [`X448`], [`ChaChaPoly`],
//! [`AesGcm`], [`Blake2b`] and [`Psk`] are hiss's, folded in so the one
//! `use` line also covers the [`channel!`](crate::channel) suite
//! declaration. `P256` is the reference suite's curve; the other four are
//! the offered curves (ruling 287), each with its own handshake packet
//! lengths (§2.3), so two endpoints on different curves drop each other's
//! handshake packets at the length check.
//! `ChaChaPoly` is the reference suite's cipher and the portable default;
//! `AesGcm` is the offered alternative for targets whose hardware carries
//! it — see [`packet::suite`](crate::packet::suite) for the platform
//! reality. **Your crate must still depend on `hiss` directly** — the
//! macro expands to absolute `::hiss::…` paths, which this re-export does
//! not satisfy; see [`slither::hiss`](crate::hiss) for why.
//!
//! The prelude carries hiss's **curves and ciphers, not suite types**: it
//! declares no suite over the offered curves, and any hash other than
//! `Blake2b` — `Blake2s`, `Sha256`, `Sha384` or `Sha512` — is imported
//! from `hiss::noise` (the usable hashes are listed at
//! [`channel!`](crate::channel#the-usable-hashes)). A P-384 / AES-256-GCM /
//! SHA-512 suite, for one, is declared as
//!
//! ```
//! use slither::prelude::*;
//! use hiss::noise::Sha512;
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
//! `Sha512` is not in the prelude (ruling 287):
//!
//! ```compile_fail
//! use slither::prelude::Sha512;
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
//! `Sha512` and every suite type out.)*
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
pub use hiss::noise::{AesGcm, Blake2b, ChaChaPoly, P256, P384, P521, X448, X25519};
pub use hiss::psk::Psk;
