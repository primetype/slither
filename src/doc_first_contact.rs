//! Compile-time pins of the first-contact suite macro, run as doctests only
//! (`docs/spec/16-first-contact.md` FX-3, FX-10).
//!
//! Each block is written as a crate outside slither would write it, with
//! public paths only. Every `compile_fail` block has a compiling twin
//! beside it that differs only in the property the pair tests (the suite,
//! or the parameter set): a `compile_fail` block passes on any error at
//! all, so the twin is what proves the failing block fails for the reason
//! it names. The code in each label records the error the block is written
//! to produce.
//!
//! # F1: a first-contact suite is not an ordinary suite
//!
//! FX-10(1): the first-contact suite shares only its static key with an
//! ordinary KEM endpoint; it is not a `Channel`, so the software KEM
//! identity cannot even be named on it, and no endpoint of the ordinary
//! kind can be built on it. The left block's one error is the missing
//! `Channel` bound. Broken: the left block compiling (a `Channel` impl in
//! the macro's expansion), or the twin failing (the ordinary suite no
//! longer admitted).
//!
//! ```compile_fail,E0277
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn f(_: Option<slither::identity::SoftwareKemIdentity<fx::Fx>>) {}
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! fn f(_: Option<slither::identity::SoftwareKemIdentity<pq::S>>) {}
//! fn main() {}
//! ```
//!
//! # F2: a suite takes only a static key of its own parameter set
//!
//! FX-10(1): each side uses its static ML-KEM key of the suite's parameter
//! set. The software provider serves every parameter set, so the bound on
//! the provider is met either way; the key handle's type is what refuses
//! an ML-KEM-1024 identity's key on an ML-KEM-768 suite. Broken: the left
//! block compiling (a static key parameter that does not follow the
//! suite's parameter set), or the twin failing.
//!
//! ```compile_fail,E0308
//! use slither::first_contact::FirstContactSteps;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768, MlKem1024};
//! use slither::identity::{Identity, SoftwareKemIdentity, SoftwareKemProvider};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq768 {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq1024 {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
//! }
//! type Read = <fx::Fx as FirstContactSteps<SoftwareKemProvider>>::ResponderRead;
//! fn answer(state: Read, id: &SoftwareKemIdentity<pq1024::S>) {
//!     let (_provider, key) = id.open().unwrap();
//!     let _ = <fx::Fx as FirstContactSteps<SoftwareKemProvider>>::write_msg2(state, key);
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::first_contact::FirstContactSteps;
//! use slither::hiss::noise::{Blake2s, ChaChaPoly, MlKem768, MlKem1024};
//! use slither::identity::{Identity, SoftwareKemIdentity, SoftwareKemProvider};
//! mod fx {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq768 {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
//! }
//! mod pq1024 {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
//! }
//! type Read = <fx::Fx as FirstContactSteps<SoftwareKemProvider>>::ResponderRead;
//! fn answer(state: Read, id: &SoftwareKemIdentity<pq768::S>) {
//!     let (_provider, key) = id.open().unwrap();
//!     let _ = <fx::Fx as FirstContactSteps<SoftwareKemProvider>>::write_msg2(state, key);
//! }
//! fn main() {}
//! ```
//!
//! # F3: two first-contact suites in one crate
//!
//! One invocation per module: each expansion declares its own handshake
//! machine, so two suites in two modules of one crate do not collide, and
//! the macro takes outer attributes such as a doc comment. Broken: an
//! expansion that declares an item at a fixed path outside its module, or
//! a grammar that refuses an attribute.
//!
//! ```
//! use slither::first_contact::FirstContactSuite;
//! use slither::hiss::noise::{AesGcm, Blake2s, ChaChaPoly, MlKem768, MlKem1024, Sha512};
//! mod first {
//!     use super::*;
//!     slither::first_contact_channel! {
//!         /// The ML-KEM-768 first-contact suite.
//!         pub Fx<MlKem768, ChaChaPoly, Blake2s>;
//!     }
//! }
//! mod second {
//!     use super::*;
//!     slither::first_contact_channel! { pub Fx<MlKem1024, AesGcm, Sha512>; }
//! }
//! fn main() {
//!     assert_eq!(
//!         <first::Fx as FirstContactSuite>::PROTOCOL_NAME,
//!         "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s"
//!     );
//!     assert_eq!(
//!         <second::Fx as FirstContactSuite>::PROTOCOL_NAME,
//!         "Noise_pqXXpsk1_MLKEM1024_AESGCM_SHA512"
//!     );
//! }
//! ```
