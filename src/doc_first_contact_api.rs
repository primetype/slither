//! Compile-time pins of the public first-contact endpoint, run as doctests
//! only (`docs/spec/16-first-contact.md` FX-1, FX-8, FX-9, FX-10).
//!
//! Each block is written as a crate outside slither would write it, with
//! public paths only. Every `compile_fail` block has a compiling twin beside
//! it that differs only in the property the pair tests: a `compile_fail`
//! block passes on any error at all, so the twin is what proves the failing
//! block fails for the reason it names. The code in each label records the
//! error the block is written to produce. No function here is ever called:
//! the blocks only have to compile, or not.
//!
//! # A1: the suite and the identity are tied by the parameter set
//!
//! FX-10(1): each side uses its ordinary static ML-KEM key of the suite's
//! parameter set. An ML-KEM-1024 first-contact suite over an ML-KEM-768
//! identity does not compile: the identity's suite's curve is not the
//! first-contact suite's. Broken: the left block compiling (a key of the
//! wrong parameter set accepted), or either twin failing (the identity tied
//! to the suite's cipher and hash, or to the ordinary suite itself, rather
//! than to the parameter set).
//!
//! ```compile_fail,E0271
//! use std::rc::Rc;
//! use std::time::Duration;
//! use slither::first_contact::FirstContact;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768, MlKem1024};
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem1024, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn listen(id: Rc<SoftwareKemIdentity<pq::S>>, wire: tokio::net::UdpSocket) {
//!     let _ = FirstContact::<fx::Fx, _, _>::builder()
//!         .identity(id)
//!         .wire(wire)
//!         .listen(Duration::from_secs(60));
//! }
//! fn main() {}
//! ```
//!
//! twin, the identity of the suite's parameter set:
//!
//! ```
//! use std::rc::Rc;
//! use std::time::Duration;
//! use slither::first_contact::FirstContact;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768, MlKem1024};
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem1024, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
//! }
//! fn listen(id: Rc<SoftwareKemIdentity<pq::S>>, wire: tokio::net::UdpSocket) {
//!     let _ = FirstContact::<fx::Fx, _, _>::builder()
//!         .identity(id)
//!         .wire(wire)
//!         .listen(Duration::from_secs(60));
//! }
//! fn main() {}
//! ```
//!
//! second twin, a first-contact suite with another cipher and hash than the
//! ordinary suite over the same parameter set:
//!
//! ```
//! use std::rc::Rc;
//! use std::time::Duration;
//! use slither::first_contact::FirstContact;
//! use slither::hiss::noise::{AesGcm, Blake2s, ChaChaPoly, MlKem768, Sha512};
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, AesGcm, Sha512>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn listen(id: Rc<SoftwareKemIdentity<pq::S>>, wire: tokio::net::UdpSocket) {
//!     let _ = FirstContact::<fx::Fx, _, _>::builder()
//!         .identity(id)
//!         .wire(wire)
//!         .listen(Duration::from_secs(60));
//! }
//! fn main() {}
//! ```
//!
//! # A2: the builder holding the secret is not Clone
//!
//! The builder holds the secret until listen or dial hands it to the
//! endpoint once (FX-9(8): one secret, one use). Broken: a `Clone` builder,
//! which copies the secret and lets one secret start two endpoints.
//!
//! ```compile_fail,E0277
//! use std::rc::Rc;
//! use slither::first_contact::FirstContact;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! type Builder = FirstContact<fx::Fx, Rc<SoftwareKemIdentity<pq::S>>, tokio::net::UdpSocket>;
//! fn needs<T: Clone>() {}
//! fn main() {
//!     needs::<Builder>();
//! }
//! ```
//!
//! twin, the same type under a bound it meets:
//!
//! ```
//! use std::rc::Rc;
//! use slither::first_contact::FirstContact;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! type Builder = FirstContact<fx::Fx, Rc<SoftwareKemIdentity<pq::S>>, tokio::net::UdpSocket>;
//! fn needs<T: Sized>() {}
//! fn main() {
//!     needs::<Builder>();
//! }
//! ```
//!
//! # A3: no Send asked, none given
//!
//! The endpoint runs on the single-threaded shell, as every endpoint does.
//! An identity that is not `Send` (an `Rc` inside) and a key check that is
//! not `Send` are accepted; the two handles are not `Send` themselves.
//! Broken: a `Send` bound on the identity or the check (the twin fails), or
//! handles made `Send` (the left blocks compile).
//!
//! ```compile_fail,E0277
//! use slither::first_contact::Listening;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn needs_send<T: Send>(_: T) {}
//! fn hand_over(listening: Listening<fx::Fx>) {
//!     needs_send(listening);
//! }
//! fn main() {}
//! ```
//!
//! ```compile_fail,E0277
//! use slither::first_contact::Dialling;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn needs_send<T: Send>(_: T) {}
//! fn hand_over(dialling: Dialling<fx::Fx>) {
//!     needs_send(dialling);
//! }
//! fn main() {}
//! ```
//!
//! twin, the same handles moved without the bound, on an identity and a
//! check that hold an `Rc`:
//!
//! ```
//! use std::net::SocketAddr;
//! use std::rc::Rc;
//! use std::time::Duration;
//! use slither::first_contact::{Dialling, FirstContact, Listening};
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! use slither::hiss::psk::Psk;
//! use slither::identity::SoftwareKemIdentity;
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! type Id = Rc<SoftwareKemIdentity<pq::S>>;
//! fn hand_over<T>(_: T) {}
//! fn start(id: Id, a: tokio::net::UdpSocket, b: tokio::net::UdpSocket, to: SocketAddr) {
//!     let listening: Listening<fx::Fx> = FirstContact::<fx::Fx, Id, _>::builder()
//!         .identity(Rc::clone(&id))
//!         .wire(a)
//!         .secret(Psk::from_bytes([7; 32]))
//!         .context(b"ctx")
//!         .listen(Duration::from_secs(60))
//!         .expect("listen");
//!     hand_over(listening);
//!     let seen = Rc::new(std::cell::Cell::new(false));
//!     let dialling: Dialling<fx::Fx> = FirstContact::<fx::Fx, Id, _>::builder()
//!         .identity(id)
//!         .wire(b)
//!         .secret(Psk::from_bytes([7; 32]))
//!         .context(b"ctx")
//!         .dial_checked(to, Duration::from_secs(30), move |_key| {
//!             seen.set(true);
//!             true
//!         })
//!         .expect("dial");
//!     hand_over(dialling);
//! }
//! fn main() {}
//! ```
//!
//! # A4: the outcome types are open for growth
//!
//! The three outcome types are `#[non_exhaustive]`: a match outside the crate
//! needs a wildcard arm. Broken: the attribute dropped (the left blocks
//! compile), or a variant renamed or missing (the twin fails).
//!
//! ```compile_fail,E0004
//! use slither::first_contact::DialError;
//! fn spent(e: &DialError) -> bool {
//!     match e {
//!         DialError::NoAnswer { .. } | DialError::Refused => false,
//!         DialError::NoProof { .. } | DialError::Unconfirmed { .. } => true,
//!     }
//! }
//! fn main() {}
//! ```
//!
//! ```compile_fail,E0004
//! use slither::first_contact::ListenError;
//! fn expired(e: &ListenError) -> bool {
//!     match e {
//!         ListenError::Expired => true,
//!         ListenError::Unconfirmed => false,
//!     }
//! }
//! fn main() {}
//! ```
//!
//! ```compile_fail,E0004
//! use slither::first_contact::SetupError;
//! fn context(e: &SetupError) -> bool {
//!     match e {
//!         SetupError::MissingIdentity
//!         | SetupError::MissingWire
//!         | SetupError::MissingSecret
//!         | SetupError::WindowTooLong
//!         | SetupError::DeadTimeoutTooShort => false,
//!         SetupError::EmptyContext
//!         | SetupError::ContextTooLong
//!         | SetupError::ContextContainsSecret => true,
//!     }
//! }
//! fn main() {}
//! ```
//!
//! twin, every variant named with a wildcard arm beside them:
//!
//! ```
//! use slither::first_contact::{DialError, ListenError, SetupError};
//! fn spent(e: &DialError) -> Option<(bool, bool)> {
//!     match e {
//!         DialError::NoAnswer { local, .. } => Some((false, *local)),
//!         DialError::Refused => Some((false, false)),
//!         DialError::NoProof { local, .. } | DialError::Unconfirmed { local, .. } => {
//!             Some((true, *local))
//!         }
//!         _ => None,
//!     }
//! }
//! fn expired(e: &ListenError) -> Option<bool> {
//!     match e {
//!         ListenError::Expired => Some(true),
//!         ListenError::Unconfirmed => Some(false),
//!         _ => None,
//!     }
//! }
//! fn context(e: &SetupError) -> Option<bool> {
//!     match e {
//!         SetupError::MissingIdentity
//!         | SetupError::MissingWire
//!         | SetupError::MissingSecret
//!         | SetupError::WindowTooLong
//!         | SetupError::DeadTimeoutTooShort => Some(false),
//!         SetupError::EmptyContext
//!         | SetupError::ContextTooLong
//!         | SetupError::ContextContainsSecret => Some(true),
//!         _ => None,
//!     }
//! }
//! fn main() {
//!     let _ = (spent, expired, context);
//! }
//! ```
//!
//! # A5: the first-contact constants are not public
//!
//! The chapter's timers and caps are stated in the documentation as numbers;
//! no constant of the profile is a public item. Broken: a public module of
//! them (the left block compiles), or the released constants moved (the twin
//! fails).
//!
//! ```compile_fail,E0603
//! use slither::constants::first_contact::FX_CONFIRM_WAIT_MS;
//! fn main() {
//!     let _ = FX_CONFIRM_WAIT_MS;
//! }
//! ```
//!
//! twin, a released constant on the same path:
//!
//! ```
//! use slither::constants::PROLOGUE;
//! fn main() {
//!     let _ = PROLOGUE;
//! }
//! ```
