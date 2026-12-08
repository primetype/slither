//! Compile-time pins of the family seam, run as doctests only.
//!
//! Every `compile_fail` block below has a compiling twin beside it: a
//! `compile_fail` block passes on any error at all, so the twin is what
//! proves the failing block fails for the reason it names.
//!
//! KEM curve declared classical:
//!
//! ```compile_fail,E0277
//! use slither::hiss;
//! struct Liar;
//! impl slither::packet::Channel for Liar {
//!     type Family = hiss::curve::Dh;
//!     type Curve = hiss::noise::MlKem768;
//!     type Cipher = hiss::noise::ChaChaPoly;
//!     type Hash = hiss::noise::Blake2b;
//!     const PROTOCOL_NAME: &'static str = "liar";
//!     const STATIC_PUBLIC_LEN: usize = 1184;
//!     const AEAD_TAG_LEN: usize = 16;
//!     const MSG1_LEN: usize = 3500;
//!     const MSG2_LEN: usize = 2208;
//!     const INIT_PACKET_LEN: usize = 0;
//!     const RESP_PACKET_LEN: usize = 0;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss;
//! struct Honest;
//! impl slither::packet::Channel for Honest {
//!     type Family = hiss::curve::Kem;
//!     type Curve = hiss::noise::MlKem768;
//!     type Cipher = hiss::noise::ChaChaPoly;
//!     type Hash = hiss::noise::Blake2b;
//!     const PROTOCOL_NAME: &'static str = "honest";
//!     const STATIC_PUBLIC_LEN: usize = 1184;
//!     const AEAD_TAG_LEN: usize = 16;
//!     const MSG1_LEN: usize = 3500;
//!     const MSG2_LEN: usize = 2208;
//!     const INIT_PACKET_LEN: usize = 0;
//!     const RESP_PACKET_LEN: usize = 0;
//! }
//! ```
//!
//! Proven on a KEM-curve identity:
//!
//! ```compile_fail,E0277
//! use slither::hiss;
//! use slither::identity::{CurveOf, Identity};
//! fn names<I: Identity>(_: Option<slither::shell::Proven<I>>)
//! where
//!     CurveOf<I>: hiss::curve::KemCurve,
//! {
//! }
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss;
//! use slither::identity::{CurveOf, Identity};
//! fn names<I: Identity>(_: Option<slither::shell::Proven<I>>)
//! where
//!     CurveOf<I>: hiss::curve::DhCurve,
//! {
//! }
//! ```
//!
//! authenticate on a KEM-curve identity:
//!
//! ```compile_fail,E0277
//! use slither::hiss;
//! use slither::identity::{CurveOf, Identity};
//! use slither::packet::Handshake;
//! async fn go<I: Identity>(c: slither::shell::Claimed<I>)
//! where
//!     I::Suite: Handshake<Psk = ()>,
//!     CurveOf<I>: hiss::curve::KemCurve,
//! {
//!     let _ = c.authenticate().await;
//! }
//! ```
//!
//! twin:
//!
//! ```
//! use slither::hiss;
//! use slither::identity::{CurveOf, Identity};
//! use slither::packet::Handshake;
//! async fn go<I: Identity>(c: slither::shell::Claimed<I>)
//! where
//!     I::Suite: Handshake<Psk = ()>,
//!     CurveOf<I>: hiss::curve::DhCurve,
//! {
//!     let _ = c.authenticate().await;
//! }
//! ```
//!
//! B2 Curve loosened:
//!
//! ```compile_fail
//! fn needs_dh<C: slither::hiss::curve::DhCurve>() {}
//! fn f<S: slither::packet::Channel>() { needs_dh::<S::Curve>(); }
//! ```
//!
//! ```
//! fn needs_dh<C: slither::hiss::curve::DhCurve>() {}
//! fn f<S: slither::packet::Channel<Curve: slither::hiss::curve::DhCurve>>() { needs_dh::<S::Curve>(); }
//! ```
//!
//! B3 Provider loosened:
//!
//! ```compile_fail
//! use slither::hiss::{curve::DhCurve, provider::DhProvider};
//! use slither::identity::{CurveOf, Identity};
//! fn needs<C: DhCurve, P: DhProvider<C>>() {}
//! fn f<I: Identity>()
//! where
//!     CurveOf<I>: DhCurve,
//! {
//!     needs::<CurveOf<I>, I::Provider>();
//! }
//! ```
//!
//! ```
//! use slither::hiss::{curve::DhCurve, provider::DhProvider};
//! use slither::identity::{CurveOf, Identity};
//! fn needs<C: DhCurve, P: DhProvider<C>>() {}
//! fn f<I: Identity>()
//! where
//!     CurveOf<I>: DhCurve,
//!     I::Provider: DhProvider<CurveOf<I>>,
//! {
//!     needs::<CurveOf<I>, I::Provider>();
//! }
//! ```
//!
//! B4a step path through Handshake:
//!
//! ```compile_fail
//! use slither::hiss::provider::{CryptoKeyProvider, DhProvider};
//! use slither::packet::Handshake;
//! fn f<S: Handshake<Curve: slither::hiss::curve::DhCurve>, P: DhProvider<S::Curve>>(
//!     p: P,
//!     k: <P as CryptoKeyProvider<S::Curve>>::PrivateKey,
//! ) {
//!     let _ = <S as Handshake>::responder(p, b"", k);
//! }
//! ```
//!
//! ```
//! use slither::hiss::provider::{CryptoKeyProvider, DhProvider};
//! use slither::packet::HandshakeSteps;
//! fn f<S: HandshakeSteps<P, Curve: slither::hiss::curve::DhCurve>, P: DhProvider<S::Curve>>(
//!     p: P,
//!     k: <P as CryptoKeyProvider<S::Curve>>::PrivateKey,
//! ) {
//!     let _ = <S as HandshakeSteps<P>>::responder(p, b"", k);
//! }
//! ```
//!
//! B4b step call under S: Handshake alone:
//!
//! ```compile_fail
//! use slither::hiss::provider::{CryptoKeyProvider, DhProvider};
//! use slither::packet::Handshake;
//! fn f<S: Handshake<Curve: slither::hiss::curve::DhCurve>, P: DhProvider<S::Curve>>(
//!     p: P,
//!     k: <P as CryptoKeyProvider<S::Curve>>::PrivateKey,
//! ) {
//!     let _ = S::responder(p, b"", k);
//! }
//! ```
//!
//! ```
//! use slither::hiss::provider::{CryptoKeyProvider, DhProvider};
//! use slither::packet::{Handshake, HandshakeSteps};
//! fn f<S: Handshake<Curve: slither::hiss::curve::DhCurve> + HandshakeSteps<P>, P: DhProvider<S::Curve>>(
//!     p: P,
//!     k: <P as CryptoKeyProvider<S::Curve>>::PrivateKey,
//! ) {
//!     let _ = S::responder(p, b"", k);
//! }
//! ```
//!
//! B4c step call on a concrete suite with only Handshake imported:
//!
//! ```compile_fail
//! use slither::hiss::provider::CryptoKeyProvider;
//! use slither::hiss::noise::P256;
//! use slither::identity::SoftwareProvider;
//! use slither::packet::{Handshake, ReferenceSuite};
//! fn f(p: SoftwareProvider, k: <SoftwareProvider as CryptoKeyProvider<P256>>::PrivateKey) {
//!     let _ = ReferenceSuite::responder(p, b"", k);
//! }
//! ```
//!
//! ```
//! use slither::hiss::provider::CryptoKeyProvider;
//! use slither::hiss::noise::P256;
//! use slither::identity::SoftwareProvider;
//! use slither::packet::{HandshakeSteps, ReferenceSuite};
//! fn f(p: SoftwareProvider, k: <SoftwareProvider as CryptoKeyProvider<P256>>::PrivateKey) {
//!     let _ = ReferenceSuite::responder(p, b"", k);
//! }
//! ```
//!
//! B5 identity generic over its suite:
//!
//! ```compile_fail
//! use std::marker::PhantomData;
//! use slither::hiss::noise::P256;
//! use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareProvider};
//! use slither::packet::Handshake;
//! struct MyId<S>(PhantomData<S>);
//! impl<S: Handshake<Curve = P256>> Identity for MyId<S> {
//!     type Suite = S;
//!     type Provider = SoftwareProvider;
//!     type Error = std::convert::Infallible;
//!     fn public_static(&self) -> &PublicKeyOf<Self> { todo!() }
//!     fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> { todo!() }
//! }
//! ```
//!
//! ```
//! use std::marker::PhantomData;
//! use slither::hiss::noise::P256;
//! use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareProvider};
//! use slither::packet::{Handshake, HandshakeSteps};
//! struct MyId<S>(PhantomData<S>);
//! impl<S: Handshake<Curve = P256> + HandshakeSteps<SoftwareProvider>> Identity for MyId<S> {
//!     type Suite = S;
//!     type Provider = SoftwareProvider;
//!     type Error = std::convert::Infallible;
//!     fn public_static(&self) -> &PublicKeyOf<Self> { todo!() }
//!     fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> { todo!() }
//! }
//! ```
//!
//! B5b SoftwareIdentity over a generic suite:
//!
//! ```compile_fail
//! use slither::identity::{Identity, SoftwareCurve, SoftwareIdentity};
//! use slither::packet::Handshake;
//! fn needs_identity<I: Identity>() {}
//! fn f<S: Handshake<Curve: SoftwareCurve>>() { needs_identity::<SoftwareIdentity<S>>(); }
//! ```
//!
//! ```
//! use slither::identity::{Identity, SoftwareCurve, SoftwareIdentity, SoftwareProvider};
//! use slither::packet::{Handshake, HandshakeSteps};
//! fn needs_identity<I: Identity>() {}
//! fn f<S: Handshake<Curve: SoftwareCurve> + HandshakeSteps<SoftwareProvider>>() {
//!     needs_identity::<SoftwareIdentity<S>>();
//! }
//! ```
//!
//! B6 step outputs opaque in generic code:
//!
//! ```compile_fail
//! use slither::identity::{Identity, PublicKeyOf};
//! use slither::packet::{Handshake, HandshakeSteps};
//! fn claimed<I: Identity>(
//!     r: <I::Suite as Handshake>::Responder<I::Provider>,
//!     m: &[u8],
//! ) -> PublicKeyOf<I> {
//!     let (c, _mid) = <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(r, m).expect("intro");
//!     c
//! }
//! ```
//!
//! ```
//! use slither::identity::{Identity, PublicKeyOf};
//! use slither::packet::{Handshake, HandshakeSteps};
//! fn claimed<I: Identity>(
//!     r: <I::Suite as Handshake>::Responder<I::Provider>,
//!     m: &[u8],
//! ) -> PublicKeyOf<I>
//! where
//!     I::Suite: Handshake<ClaimedStatic = PublicKeyOf<I>>,
//! {
//!     let (c, _mid) = <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(r, m).expect("intro");
//!     c
//! }
//! ```
//!
//! B7 generic code naming Proven:
//!
//! ```compile_fail
//! fn f<I: slither::identity::Identity>(_: Option<slither::shell::Proven<I>>) {}
//! ```
//!
//! ```
//! fn f<I: slither::identity::Identity>(_: Option<slither::shell::Proven<I>>)
//! where
//!     slither::identity::CurveOf<I>: slither::hiss::curve::DhCurve,
//! {
//! }
//! ```
//!
//! B8 hand-written Channel without Family:
//!
//! ```compile_fail
//! use slither::hiss;
//! struct Mine;
//! impl slither::packet::Channel for Mine {
//!     type Curve = hiss::noise::P256;
//!     type Cipher = hiss::noise::ChaChaPoly;
//!     type Hash = hiss::noise::Blake2b;
//!     const PROTOCOL_NAME: &'static str = "mine";
//!     const STATIC_PUBLIC_LEN: usize = 33;
//!     const AEAD_TAG_LEN: usize = 16;
//!     const MSG1_LEN: usize = 174;
//!     const MSG2_LEN: usize = 81;
//!     const INIT_PACKET_LEN: usize = 196;
//!     const RESP_PACKET_LEN: usize = 107;
//! }
//! ```
//!
//! ```
//! use slither::hiss;
//! struct Mine;
//! impl slither::packet::Channel for Mine {
//!     type Family = hiss::curve::Dh;
//!     type Curve = hiss::noise::P256;
//!     type Cipher = hiss::noise::ChaChaPoly;
//!     type Hash = hiss::noise::Blake2b;
//!     const PROTOCOL_NAME: &'static str = "mine";
//!     const STATIC_PUBLIC_LEN: usize = 33;
//!     const AEAD_TAG_LEN: usize = 16;
//!     const MSG1_LEN: usize = 174;
//!     const MSG2_LEN: usize = 81;
//!     const INIT_PACKET_LEN: usize = 196;
//!     const RESP_PACKET_LEN: usize = 107;
//! }
//! ```
//!
