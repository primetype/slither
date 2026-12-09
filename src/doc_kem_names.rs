//! Compile-time pins of the published KEM surface, run as doctests only.
//!
//! Each block is written as a crate outside slither would write it, with
//! public paths only. Every `compile_fail` block has a compiling twin
//! beside it: a `compile_fail` block passes on any error at all (rustdoc
//! does not check the error code in the label), so the twin is what proves
//! the failing block fails for the reason it names. The code in each label
//! records the error the block is written to produce.
//!
//! Broken, for each pair: the left block compiling (an item made public, a
//! bound dropped, a module made public, the tripwire removed, the stamp
//! emitting items that do not collide), or the twin failing (a published
//! path moved or renamed).
//!
//! # N1: the DH check rung does not exist on a KEM suite
//!
//! ```compile_fail,E0277
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c.authenticate().await;
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c.check_claim().await;
//! }
//! fn main() {}
//! ```
//!
//! # N2: nothing on a KEM suite is named "proven"
//!
//! ```compile_fail,E0277
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! fn f(_: Option<slither::shell::Proven<Id>>) {}
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! fn f(_: Option<slither::shell::CheckedClaim<Id>>) {}
//! fn main() {}
//! ```
//!
//! # N3: the KEM check rung does not exist on a DH suite
//!
//! ```compile_fail,E0599
//! type Id = slither::identity::SoftwareIdentity<slither::packet::ReferenceSuite>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c.check_claim().await;
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! type Id = slither::identity::SoftwareIdentity<slither::packet::ReferenceSuite>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c.authenticate().await;
//! }
//! fn main() {}
//! ```
//!
//! # N4: a pqIKpsk1 suite has no PSK-less check
//!
//! ```compile_fail,E0271
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel_psk! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c.check_claim().await;
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel_psk! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! async fn f(c: slither::shell::Claimed<Id>) {
//!     let _ = c
//!         .check_claim_with(slither::hiss::psk::Psk::from_bytes([7; 32]))
//!         .await;
//! }
//! fn main() {}
//! ```
//!
//! # N5: the accept handle is polled as a Future only
//!
//! ```compile_fail,E0624
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! fn f(h: &mut slither::shell::Answering<Id>, cx: &mut std::task::Context<'_>) {
//!     let _ = h.poll_confirmed(cx);
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use std::future::Future;
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! fn f(h: &mut slither::shell::Answering<Id>, cx: &mut std::task::Context<'_>) {
//!     let _ = std::pin::Pin::new(h).poll(cx);
//! }
//! fn main() {}
//! ```
//!
//! # N6: the handle's lifetime is not a public constant
//!
//! ```compile_fail,E0425
//! fn main() {
//!     let _ = slither::constants::UNCONFIRMED_LIFETIME;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! fn main() {
//!     let _ = slither::constants::PKT_INIT_FRAG;
//! }
//! ```
//!
//! # N7: the KEM constants module is not public
//!
//! ```compile_fail,E0603
//! fn main() {
//!     let _ = slither::constants::kem::PKT_INIT_FRAG;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! fn main() {
//!     let _: usize = slither::constants::INIT_FRAG_HEADER_LEN;
//! }
//! ```
//!
//! # N8: a KEM suite's one-datagram INIT length is a tripwire
//!
//! ```compile_fail,E0080
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! fn main() {
//!     const N: usize = <pq::S as slither::packet::Channel>::INIT_PACKET_LEN;
//!     let _ = N;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! use slither::packet::Channel;
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! fn main() {
//!     const N: usize = <pq::S as Channel>::MSG1_LEN;
//!     assert_eq!(N, 4748);
//! }
//! ```
//!
//! # N9: the parameter sets are named through hiss
//!
//! ```
//! use slither::hiss::noise::MlKem1024;
//! fn main() {
//!     let _ = std::mem::size_of::<MlKem1024>();
//! }
//! ```
//!
//! # N10: the software KEM identity refuses a DH suite
//!
//! ```compile_fail,E0277
//! type Id = slither::identity::SoftwareKemIdentity<slither::packet::ReferenceSuite>;
//! fn f(_: Option<Id>) {}
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem1024, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
//! }
//! type Id = slither::identity::SoftwareKemIdentity<pq::S>;
//! fn f(_: Option<Id>) {}
//! fn main() {}
//! ```
//!
//! # N11: a KEM suite's one-datagram RESP length is a tripwire
//!
//! ```compile_fail,E0080
//! use slither::hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel_psk! { pub S<MlKem768, ChaChaPoly, Blake2b>; }
//! }
//! fn main() {
//!     const N: usize = <pq::S as slither::packet::Channel>::RESP_PACKET_LEN;
//!     let _ = N;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//! use slither::packet::Channel;
//! mod pq {
//!     use super::*;
//!     slither::kem_channel_psk! { pub S<MlKem768, ChaChaPoly, Blake2b>; }
//! }
//! fn main() {
//!     const N: usize = <pq::S as Channel>::MSG2_LEN;
//!     assert_eq!(N, 2208);
//! }
//! ```
//!
//! # N12: one KEM declaration per module
//!
//! ```compile_fail,E0428
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//!     slither::kem_channel! { pub T<MlKem768, AesGcm, Sha512>; }
//! }
//! fn main() {}
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! mod pq2 {
//!     use super::*;
//!     slither::kem_channel! { pub T<MlKem768, AesGcm, Sha512>; }
//! }
//! fn main() {}
//! ```
//!
//! # N13: the never-confirmed error is matched exhaustively from outside
//!
//! ```
//! fn f(e: slither::shell::UnconfirmedError) {
//!     match e {
//!         slither::shell::UnconfirmedError::NeverConfirmed => (),
//!     }
//! }
//! fn main() {
//!     f(slither::shell::UnconfirmedError::NeverConfirmed);
//! }
//! ```
//!
//! # N14: the KEM identity and its ladder carry no `Send` bound
//!
//! Added after the slice's review. The software KEM identity over a
//! generator that is not `Send` is an `Identity`, builds an endpoint, dials,
//! and climbs the KEM ladder to its handle. The `const` item compiles only
//! because the generator really is not `Send`: for a `Send` type both impls
//! of `AmbiguousIfSend` apply and the item is ambiguous.
//!
//! Broken: a `Send` bound on the identity's `Identity` impl, its generator,
//! the endpoint's builder or verbs, or a rung of the KEM ladder.
//!
//! ```
//! use std::rc::Rc;
//! use rand_chacha::ChaCha20Rng;
//! use rand_chacha::rand_core::{SeedableRng, TryCryptoRng, TryRng};
//! use slither::hiss::noise::{AesGcm, MlKem768, Sha512};
//! use slither::prelude::*;
//! mod pq {
//!     use super::*;
//!     slither::kem_channel! { pub S<MlKem768, AesGcm, Sha512>; }
//! }
//! /// ChaCha20 behind an `Rc`: the same stream, not `Send`.
//! struct NotSendRng(ChaCha20Rng, Rc<()>);
//! impl TryRng for NotSendRng {
//!     type Error = std::convert::Infallible;
//!     fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
//!         self.0.try_next_u32()
//!     }
//!     fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
//!         self.0.try_next_u64()
//!     }
//!     fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
//!         self.0.try_fill_bytes(dst)
//!     }
//! }
//! impl TryCryptoRng for NotSendRng {}
//! trait AmbiguousIfSend<A> {
//!     fn some_item() {}
//! }
//! impl<T: ?Sized> AmbiguousIfSend<()> for T {}
//! struct IsSend;
//! impl<T: ?Sized + Send> AmbiguousIfSend<IsSend> for T {}
//! const _: fn() = || {
//!     let _ = <Id as AmbiguousIfSend<_>>::some_item;
//! };
//! type Id = slither::identity::SoftwareKemIdentity<pq::S, NotSendRng>;
//! fn is_identity<I: slither::identity::Identity>() {}
//! fn build(id: Id, wire: tokio::net::UdpSocket) -> Endpoint<Id> {
//!     Endpoint::builder().identity(id).wire(wire).config(Config::new()).build()
//! }
//! async fn both_ends(
//!     ep: Endpoint<Id>,
//!     to: std::net::SocketAddr,
//!     key: slither::identity::PublicKeyOf<Id>,
//! ) {
//!     if let Ok(dial) = ep.connect(to, key) {
//!         let _ = dial.await;
//!     }
//!     let Some(intro) = ep.accept().await else { return };
//!     let Ok(claimed) = intro.read_identity().await else { return };
//!     let Ok(checked) = claimed.check_claim().await else { return };
//!     let Ok(handle) = checked.answer().await else { return };
//!     let _ = handle.await;
//! }
//! fn main() {
//!     is_identity::<Id>();
//!     let id = Id::generate(NotSendRng(ChaCha20Rng::from_seed([5; 32]), Rc::new(())))
//!         .expect("an ML-KEM-768 identity");
//!     assert_eq!(id.public_static().as_ref().len(), 1184);
//!     let _ = (build, both_ends);
//! }
//! ```
