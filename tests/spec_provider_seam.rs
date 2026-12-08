//! **The provider seam: `SoftwareIdentity`'s handshake provider and key are
//! slither types, the per-handshake generator is built in one place and
//! derived exactly as before, and the static key is held once and shared.**
//!
//! What this file pins (the binding contract's properties P1a–P5, provider
//! seam preparation, base `ed20c51`):
//!
//! - **P1a** (type level): `<SoftwareIdentity<S, R> as Identity>::Provider`
//!   is `slither::identity::SoftwareProvider` for every suite and every
//!   parent generator `R`; `PrivateKeyOf<SoftwareIdentity<S, R>>` is
//!   `slither::identity::SoftwareKey<S::Curve>`; the provider's error is
//!   still hiss's per-curve `Error`.
//! - **P1b** (type level): neither `SoftwareProvider` nor any
//!   `SoftwareKey<C>` is `Clone`.
//! - **P1c** (source tripwire): `src/identity.rs` builds the per-handshake
//!   generator at exactly one site, and no item of `SoftwareCurve` names it.
//! - **P2** (derivation, five curves): the n-th `open()` hands out a
//!   provider whose ephemerals are hiss's `EphemeralOnly` over
//!   `ChaCha20Rng::from_seed(the n-th 32 bytes of R)` — reconstructed
//!   independently from hiss's public API **and** pinned as literals — and
//!   `open()` draws exactly 32 bytes from `R`, nothing more.
//! - **P3** (lifetime): a handshake opened before its identities are dropped
//!   completes after the drop, byte for byte as with the identities alive.
//! - **P4** (concurrency): one identity serves two concurrent handshakes,
//!   as responder (both parked, completed in reverse order) and as
//!   initiator (distinct ephemerals).
//! - **P5** (source tripwire, partial): `src/identity.rs` keeps no route to a
//!   key's bytes for re-import.
//!
//! Never asserted, on purpose: wipes, strong counts, which handle is last,
//! `size_of`, allocation counts, `Send`/`Sync`. The first three are not
//! public behaviour; the next two pin a representation, not a property;
//! the last is not a property of this change (contract risk R3).
//!
//! # Imports
//!
//! This file does **not** use `slither::testutil`, so cargo auto-discovers
//! it with no `[[test]]` stanza and it runs under both `cargo test` and
//! `cargo test --all-features`. It drives the IK ladder through the public
//! `slither::packet::Handshake` verbs, with no shell and no endpoint.
//!
//! # Literals, and where they come from
//!
//! The P2 literals (each curve's static public key and the first two opened
//! ephemerals) were computed by a scratch program that uses **hiss 0.5.2's
//! public API only** — no slither: the static is hiss's private-key type
//! imported from [`secret`]'s bytes, and `E_n` is
//! `EphemeralOnly::new(ChaCha20Rng::from_seed(sub_n)).generate_ephemeral_key()`
//! where `sub_n` is the n-th 32 bytes of `ChaCha20Rng::from_seed(P2_SEED)`.
//! That is the base commit's derivation (`ed20c51`'s `open()`), reconstructed
//! from hiss rather than measured from slither — and cross-checked: the
//! unmodified `ed20c51` `open()`, run on the same fixture in a scratch
//! export, produced the same twelve values byte for byte. The same reconstruction is
//! also performed live in each test, so a hiss change that moves the
//! literals is told apart from a slither change that moves the derivation.
//!
//! The X25519 literals were added later, by the X25519 slice's blind test
//! author, the same way: a scratch program over **hiss 0.5.3's public API
//! and rand_chacha 0.10 only** (no slither) — `SoftwareX25519PrivateKey`
//! imported from [`secret`]'s bytes, and `E_n` as above. Run over X448,
//! the same program reproduces this file's existing X448 `static_public`,
//! `e1` and `e2` byte for byte, which checks it against the derivation the
//! earlier literals came from. They were cross-checked a
//! second time by a from-scratch Python ChaCha20 block function (RFC 8439
//! layout, 64-bit counter, zero nonce, as rand_chacha) and RFC 7748
//! Montgomery ladder, which share no code with hiss or rand_chacha and
//! agreed byte for byte. There was no X25519 slither at that base to
//! measure, so the "unmodified `open()`" cross-check above has no X25519
//! counterpart; the live reconstruction in each test is the X25519 half.
//!
//! # Authorship (working rule 6)
//!
//! Written by the test author from the binding contract (sections "Public
//! API after" and "Properties for the test author") and the public API at
//! base `ed20c51` — blind to the implementation. It cannot compile at the
//! base: `SoftwareProvider` and `SoftwareKey` do not exist there.

use std::marker::PhantomData;

use hiss::curve::Curve;
use hiss::noise::{P256, P384, P521, X448, X25519};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Rng, SeedableRng};
use slither::constants::{MSG1_PAYLOAD_LEN, PROLOGUE};
use slither::identity::{
    Identity, PrivateKeyOf, PublicKeyOf, SoftwareCurve, SoftwareIdentity, SoftwareKey,
    SoftwareProvider,
};
use slither::packet::{Channel, Handshake};

// ══════════════════════════════════════════════════════════════════════
// The five suites, declared exactly as a consumer declares them
// ══════════════════════════════════════════════════════════════════════
//
// One `slither::channel!` per module: the macro stamps a `hiss::noise!`
// machine named `IK` into the invoking module.

mod suite_p256 {
    slither::channel! {
        /// `P256 / ChaChaPoly / Blake2b`.
        pub P256Suite<hiss::noise::P256, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod suite_p384 {
    slither::channel! {
        /// `P384 / ChaChaPoly / Blake2b`.
        pub P384Suite<hiss::noise::P384, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod suite_p521 {
    slither::channel! {
        /// `P521 / ChaChaPoly / Blake2b`.
        pub P521Suite<hiss::noise::P521, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod suite_x25519 {
    slither::channel! {
        /// `X25519 / ChaChaPoly / Blake2b`.
        pub X25519Suite<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod suite_x448 {
    slither::channel! {
        /// `X448 / ChaChaPoly / Blake2b`.
        pub X448Suite<hiss::noise::X448, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

use suite_p256::P256Suite;
use suite_p384::P384Suite;
use suite_p521::P521Suite;
use suite_x448::X448Suite;
use suite_x25519::X25519Suite;

// ══════════════════════════════════════════════════════════════════════
// Fixtures
// ══════════════════════════════════════════════════════════════════════

/// The parent generator's seed for P2 (and the Debug check).
const P2_SEED: [u8; 32] = [0x5E; 32];
/// Fixed parent seeds for the handshake tests.
const SEED_A: [u8; 32] = [0xA1; 32];
const SEED_B: [u8; 32] = [0xB2; 32];
const SEED_R: [u8; 32] = [0xC3; 32];
/// Fixed scalar tags (see [`secret`]).
const TAG_A: u8 = 0x0A;
const TAG_B: u8 = 0x0B;
const TAG_R: u8 = 0x0C;

/// msg1's 12-byte payload (§5.2's timestamp slot; any bytes do here).
const PAYLOAD: [u8; MSG1_PAYLOAD_LEN] = *b"seam-payload";

/// A valid private-key encoding on every one of the five curves:
/// `[0x00, tag, tag, …]`, `PRIVATE_KEY_SIZE` bytes. On the NIST curves the
/// leading zero byte keeps the big-endian scalar below the group order, and
/// it is non-zero; on X448 every 56-byte string is a key, and distinct tags
/// stay distinct after RFC 7748 clamping (which touches byte 0's low bits
/// and byte 55's top bit only); on X25519 every 32-byte string is a key, and
/// distinct tags stay distinct after RFC 7748 clamping (which touches byte
/// 0's low three bits and byte 31's top two bits only).
fn secret<C: SoftwareCurve>(tag: u8) -> C::Secret {
    let mut bytes = vec![tag; C::PRIVATE_KEY_SIZE];
    bytes[0] = 0;
    match <C::Secret as TryFrom<&[u8]>>::try_from(&bytes[..]) {
        Ok(s) => s,
        Err(e) => panic!(
            "fixture: Secret is not PRIVATE_KEY_SIZE ({}) bytes: {e}",
            C::PRIVATE_KEY_SIZE
        ),
    }
}

/// `SoftwareIdentity::<S>::from_scalar(secret(tag), ChaCha20Rng::from_seed(seed))`.
fn ident<S>(tag: u8, seed: [u8; 32]) -> SoftwareIdentity<S>
where
    S: Channel<Curve: SoftwareCurve>,
{
    match SoftwareIdentity::<S>::from_scalar(secret::<S::Curve>(tag), ChaCha20Rng::from_seed(seed))
    {
        Ok(id) => id,
        Err(e) => panic!("fixture: from_scalar rejected a valid scalar: {e}"),
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bytes_of<K: AsRef<[u8]>>(k: &K) -> Vec<u8> {
    k.as_ref().to_vec()
}

/// `SoftwareIdentity<S>` with the default parent generator, as the `I` of
/// the generic ladder helpers.
type Soft<S> = SoftwareIdentity<S>;

/// Compiles only if both arguments have the same type.
fn same<T>(_: PhantomData<T>, _: PhantomData<T>) {}

// ── The IK ladder over the public `Handshake` verbs ──────────────────

/// What `Identity::open` returns.
type Opened<I> = (<I as Identity>::Provider, PrivateKeyOf<I>);
/// The initiator after msg1.
type Sent<I> = <<I as Identity>::Suite as Handshake>::InitiatorSent<<I as Identity>::Provider>;
/// The parked responder (§6.1 stage 1), the type S10 measures.
type Parked<I> = <<I as Identity>::Suite as Handshake>::Msg1Intro<<I as Identity>::Provider>;

fn open<I: Identity>(id: &I) -> Opened<I> {
    match id.open() {
        Ok(opened) => opened,
        Err(e) => panic!("open() failed: {e}"),
    }
}

/// `initiator` + `write_msg1`.
fn dial<I>(opened: Opened<I>, remote: PublicKeyOf<I>) -> (Vec<u8>, Sent<I>)
where
    I: Identity<Suite: Handshake<Psk = ()>>,
{
    let (provider, key) = opened;
    let state = <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::initiator(
        provider, PROLOGUE, remote,
    );
    match <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::write_msg1(
        state,
        key,
        &(),
        &PAYLOAD,
    ) {
        Ok(out) => out,
        Err(e) => panic!("write_msg1 failed: {e:?}"),
    }
}

/// `responder` + `read_msg1_intro`: the claimed static and the parked state.
fn intro<I>(opened: Opened<I>, msg1: &[u8]) -> (PublicKeyOf<I>, Parked<I>)
where
    I: Identity<Suite: Handshake<Psk = (), ClaimedStatic = PublicKeyOf<I>>>,
{
    let (provider, key) = opened;
    let state = match <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::responder(
        provider, PROLOGUE, key,
    ) {
        Ok(state) => state,
        Err(e) => panic!("responder failed: {e:?}"),
    };
    match <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::read_msg1_intro(state, msg1) {
        Ok(out) => out,
        Err(e) => panic!("read_msg1_intro failed: {e:?}"),
    }
}

/// `complete` + `write_msg2`: msg2. Also checks msg1's payload arrived.
fn finish<I>(parked: Parked<I>) -> Vec<u8>
where
    I: Identity<Suite: Handshake<Psk = (), ClaimedPayload = [u8; MSG1_PAYLOAD_LEN]>>,
{
    let (payload, read) =
        match <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::complete(parked, &()) {
            Ok(out) => out,
            Err(e) => panic!("complete failed: {e:?}"),
        };
    assert_eq!(
        payload, PAYLOAD,
        "complete() decrypted the wrong msg1 payload"
    );
    match <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::write_msg2(read) {
        Ok((msg2, _transport)) => msg2,
        Err(e) => panic!("write_msg2 failed: {e:?}"),
    }
}

/// `read_msg2` must succeed.
fn accept<I>(sent: Sent<I>, msg2: &[u8])
where
    I: Identity<Suite: Handshake<Psk = ()>>,
{
    if let Err(e) =
        <I::Suite as slither::packet::HandshakeSteps<I::Provider>>::read_msg2(sent, msg2)
    {
        panic!("read_msg2 failed: {e:?}");
    }
}

/// One full IK exchange's wire.
struct Trace {
    msg1: Vec<u8>,
    msg2: Vec<u8>,
}

/// A full IK exchange from two `open()` outputs, checking on the way that
/// the responder sees the initiator's static and that msg2 authenticates.
fn exchange<I>(
    initiator: Opened<I>,
    responder: Opened<I>,
    responder_static: PublicKeyOf<I>,
    initiator_static: &[u8],
) -> Trace
where
    I: Identity<
        Suite: Handshake<
            Psk = (),
            ClaimedStatic = PublicKeyOf<I>,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        >,
    >,
{
    let (msg1, sent) = dial::<I>(initiator, responder_static);
    let (claimed, parked) = intro::<I>(responder, &msg1);
    assert_eq!(
        bytes_of(&claimed),
        initiator_static,
        "the responder read a static other than the initiator's"
    );
    let msg2 = finish::<I>(parked);
    accept::<I>(sent, &msg2);
    Trace { msg1, msg2 }
}

// ══════════════════════════════════════════════════════════════════════
// P1a — the provider, key and error types (generic half)
// ══════════════════════════════════════════════════════════════════════

/// P1a for **every** `S` and **every** parent `R`, proven once in a generic
/// body (the concrete instantiations are in [`per_suite!`]).
///
/// Fails to compile on: `Provider` left as `EphemeralOnly<ChaCha20Rng>`; a
/// `SoftwareProvider<R>` generic over the parent generator (the parent
/// leaking into the type); the key left as hiss's concrete private-key
/// type; the provider's error changed (to `KeyError`, say — `Infallible` on
/// X448 — which would break `HandshakeError::Crypto` downcasts).
fn types_are_slither_owned_for_every_suite_and_parent<S, R>()
where
    S: Handshake<Curve: SoftwareCurve>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
    R: CryptoRng,
{
    same(
        PhantomData::<<SoftwareIdentity<S, R> as Identity>::Provider>,
        PhantomData::<SoftwareProvider>,
    );
    same(
        PhantomData::<PrivateKeyOf<SoftwareIdentity<S, R>>>,
        PhantomData::<SoftwareKey<S::Curve>>,
    );
    same(
        PhantomData::<<SoftwareProvider as CryptoKeyProvider<S::Curve>>::Error>,
        PhantomData::<<S::Curve as Curve>::Error>,
    );
}

// ══════════════════════════════════════════════════════════════════════
// P1b — neither the provider nor the key is `Clone`
// ══════════════════════════════════════════════════════════════════════

/// `static_assertions`' `assert_not_impl_any!` pattern, inlined (no new
/// dependency): for a type that is not `Clone` only the `()` impl applies
/// and `<T as AmbiguousIfClone<_>>::some_item` resolves; for a `Clone` type
/// both impls apply, the `_` is ambiguous, and the file fails to compile
/// (E0283).
trait AmbiguousIfClone<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}

/// **P1b.** `SoftwareProvider` and `SoftwareKey<C>` (all five curves) are
/// not `Clone`. A compile-time assertion: the test body does nothing at
/// run time.
///
/// Fails (to compile, E0283) on: `#[derive(Clone)]` on `SoftwareProvider`;
/// a hand-written `impl Clone` on `SoftwareKey<C>` (an `Arc::clone`). A
/// `Clone` provider hands two handshakes the same generator state, so both
/// draw the same ephemeral — the catastrophe `SoftwareIdentity`'s "The RNG
/// is a seed source" rustdoc already names; a `Clone` key would make every
/// owner implicit instead of an explicit handle `open()` mints.
///
/// Note, measured against a scratch build: `#[derive(Clone)]` on
/// `SoftwareKey<C>(Arc<C::Key>)` does **not** make it `Clone` — the derive
/// bounds its impl by `C::Key: Clone`, which no hiss private-key type
/// satisfies — so that edit leaves this test green, correctly: the type is
/// still not `Clone`. The degenerate that matters for the key is the
/// hand-written impl, and that one fails here.
#[test]
fn provider_and_keys_are_not_clone() {
    let _ = <SoftwareProvider as AmbiguousIfClone<_>>::some_item;
    let _ = <SoftwareKey<P256> as AmbiguousIfClone<_>>::some_item;
    let _ = <SoftwareKey<P384> as AmbiguousIfClone<_>>::some_item;
    let _ = <SoftwareKey<P521> as AmbiguousIfClone<_>>::some_item;
    let _ = <SoftwareKey<X448> as AmbiguousIfClone<_>>::some_item;
    let _ = <SoftwareKey<X25519> as AmbiguousIfClone<_>>::some_item;

    // CONTROL — the trick bites. hiss's `EphemeralOnly<ChaCha20Rng>` IS
    // `Clone` (`#[derive(Clone)]`, hiss src/provider/mod.rs), so the line
    // below does NOT compile (E0283, type annotations needed). It must
    // stay commented out; uncomment it once to see the assertion fire.
    //
    // let _ = <EphemeralOnly<ChaCha20Rng> as AmbiguousIfClone<_>>::some_item;
}

// ══════════════════════════════════════════════════════════════════════
// P1c / P5 — source tripwires over src/identity.rs
// ══════════════════════════════════════════════════════════════════════

const IDENTITY_RS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/identity.rs"));

/// `src/identity.rs` minus every line whose trimmed start is `//` (doc
/// comments `///` and `//!`, and plain comments).
fn code_lines() -> Vec<&'static str> {
    IDENTITY_RS
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect()
}

fn occurrences(needle: &str) -> usize {
    code_lines().iter().map(|l| l.matches(needle).count()).sum()
}

/// **P1c (i).** The per-handshake generator has exactly one construction
/// site in `src/identity.rs`: `ChaCha20Rng::from_seed(` and
/// `EphemeralOnly::new(` each occur once in non-comment code.
///
/// **A tripwire, not a proof.** A construction moved to another file
/// evades it; P1a is the type-level half, and the reviewer greps the crate
/// for `EphemeralOnly::new` outside `#[cfg(test)]` (contract R4).
///
/// Fails on: the base commit's shape (`EphemeralOnly::new` at two sites,
/// the NIST macro's `provider` and X448's); any per-curve construction; a
/// second construction site anywhere in the file (a test module included).
#[test]
fn the_per_handshake_generator_has_one_construction_site() {
    assert_eq!(
        occurrences("ChaCha20Rng::from_seed("),
        1,
        "P1c: src/identity.rs must seed the per-handshake ChaCha20Rng at exactly one site"
    );
    assert_eq!(
        occurrences("EphemeralOnly::new("),
        1,
        "P1c: src/identity.rs must build the per-handshake EphemeralOnly at exactly one site"
    );
}

/// **P1c (ii).** No item of `SoftwareCurve` names the generator: from the
/// line starting `pub trait SoftwareCurve` to the first line that is exactly
/// `}`, non-comment code mentions neither `EphemeralOnly` nor `ChaCha20Rng`.
///
/// Also a tripwire (see P1c (i)). The block is checked to contain the
/// trait's `TOP_BYTE_MASK` and `fn import` first, so a renamed or moved
/// trait cannot pass by matching an empty or wrong range.
///
/// Fails on: the base commit's shape — `fn provider(rng: ChaCha20Rng)` in
/// the trait. (The base's `type Provider: DhProvider<Self>;` line names
/// neither token, so a surviving `type Provider` alone would not trip this;
/// P1a catches what it would resolve to.)
#[test]
fn no_software_curve_item_names_the_generator() {
    let lines = code_lines();
    let start = lines
        .iter()
        .position(|l| l.trim_start().starts_with("pub trait SoftwareCurve"))
        .expect("P1c: `pub trait SoftwareCurve` not found in src/identity.rs");
    let len = lines[start..]
        .iter()
        .position(|l| l.trim_end() == "}")
        .expect("P1c: the SoftwareCurve trait block has no closing `}` line");
    let block = &lines[start..=start + len];
    assert!(
        block.iter().any(|l| l.contains("TOP_BYTE_MASK"))
            && block.iter().any(|l| l.contains("fn import")),
        "P1c: the located block is not SoftwareCurve's item list:\n{}",
        block.join("\n")
    );
    for line in block {
        assert!(
            !line.contains("EphemeralOnly") && !line.contains("ChaCha20Rng"),
            "P1c: a SoftwareCurve item names the per-handshake generator: {line}"
        );
    }
}

/// **P5, the part a test can reach.** `src/identity.rs`'s non-comment code
/// contains no `.to_bytes()`, no `.as_bytes()` and no `fn duplicate` —
/// hiss's only routes to a private key's bytes for re-import, and the
/// base commit's per-`open()` re-import function.
///
/// **A tripwire, and a partial one.** It does not catch a copy made through
/// some other route (or in another file). The property itself — `open()`
/// imports nothing and produces the key handle only by sharing the
/// identity's one key — is a **review obligation**: it is not observable
/// through the public contract without wipe or last-handle observation,
/// which this file deliberately never does.
///
/// Fails on: the base commit's `duplicate` (`*key.to_bytes()` on the NIST
/// curves, `*key.as_bytes()` on X448), i.e. a re-import per `open()`.
#[test]
fn identity_rs_keeps_no_route_to_reimport_a_key() {
    for needle in [".to_bytes()", ".as_bytes()", "fn duplicate"] {
        assert_eq!(
            occurrences(needle),
            0,
            "P5: src/identity.rs non-comment code contains `{needle}` — a route to re-import the static per open()"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════
// P2 — the sub-seed derivation, five curves
// ══════════════════════════════════════════════════════════════════════

/// **P2.** With `id = from_scalar(secret(TAG_A), ChaCha20Rng::from_seed(P2_SEED))`
/// (from_scalar draws nothing), the n-th `open()`:
///
/// - hands out the identity's own static: the opened key's public key,
///   through the opened provider, is `id.public_static()` (and the pinned
///   literal);
/// - hands out a provider whose first ephemeral is
///   `EphemeralOnly::new(ChaCha20Rng::from_seed(sub_n))`'s, where `sub_n` is
///   the n-th 32 bytes of a twin of the parent — checked against a live
///   reconstruction from hiss's public API **and** against the literal.
///
/// And the two opens' ephemerals differ (working rule 9: the "not all
/// equal" side — equality to two distinct literals already implies it, the
/// explicit check names it).
///
/// Fails on: seeding from anything but the next 32 bytes of `R` (a 64-byte
/// draw fails the second open, a parent clone or a fixed seed fails the
/// first or the inequality, a different generator fails both); reusing one
/// sub-seed; an extra draw before the generator is built; an `open()` that
/// hands out a fresh key instead of the identity's static.
fn sub_seed_derivation<S>(static_pin: &str, ephemeral_pins: [&str; 2])
where
    S: Handshake<Curve: SoftwareCurve>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<S::Curve>,
{
    let id = ident::<S>(TAG_A, P2_SEED);
    assert_eq!(
        to_hex(id.public_static().as_ref()),
        static_pin,
        "fixture: from_scalar(secret(TAG_A))'s public key is not hiss's for the same bytes"
    );

    let mut twin = ChaCha20Rng::from_seed(P2_SEED);
    let mut seen = Vec::new();
    for (n, pin) in ephemeral_pins.iter().enumerate() {
        let mut sub = [0u8; 32];
        twin.fill_bytes(&mut sub);

        let (mut provider, key) = open(&id);

        let key_public = CryptoKeyProvider::<S::Curve>::public_key(&provider, &key)
            .expect("public_key of the opened static");
        assert_eq!(
            to_hex(key_public.as_ref()),
            static_pin,
            "P2: open #{} handed out a key that is not the identity's static",
            n + 1
        );

        let e = CryptoKeyProvider::<S::Curve>::generate_ephemeral_key(&mut provider)
            .expect("ephemeral from the opened provider");
        let e_public = CryptoKeyProvider::<S::Curve>::public_key(&provider, &e)
            .expect("public_key of the opened ephemeral");

        // Independent reconstruction from hiss's public API.
        let mut reference = EphemeralOnly::new(ChaCha20Rng::from_seed(sub));
        let r = CryptoKeyProvider::<S::Curve>::generate_ephemeral_key(&mut reference)
            .expect("reference ephemeral");
        let r_public = CryptoKeyProvider::<S::Curve>::public_key(&reference, &r)
            .expect("reference public key");

        assert_eq!(
            to_hex(e_public.as_ref()),
            to_hex(r_public.as_ref()),
            "P2: open #{}'s ephemeral is no longer EphemeralOnly(ChaCha20Rng(the next 32 bytes of R))",
            n + 1
        );
        assert_eq!(
            to_hex(e_public.as_ref()),
            *pin,
            "P2: open #{}'s ephemeral moved from the literal (if the live reconstruction above \
             agreed, hiss's generation moved, not slither's derivation)",
            n + 1
        );
        seen.push(to_hex(e_public.as_ref()));
    }
    assert_ne!(
        seen[0], seen[1],
        "P2: two opens drew the same ephemeral — one sub-seed reused"
    );
}

/// **P2, static-generation half (the X25519 slice's contract C2).** The
/// key-provider verbs a `SoftwareProvider` exposes delegate 1:1 to the
/// per-handshake `EphemeralOnly`: on a fresh `open()`, the provider's
/// `generate_static_key` is `EphemeralOnly::new(ChaCha20Rng::from_seed(sub_1))`'s
/// `generate_static_key`, and a second call is that reference's second
/// call. No handshake path reaches `generate_static_key` (Noise IK never
/// mints a static, and `SoftwareIdentity::generate` imports a drawn
/// `Secret` instead), so this is the only test that pins it.
///
/// Fails on: a `SoftwareCurve::generate_static` that ignores the provider
/// (a fixed or OS-entropy key — measured: a fixed key leaves every other
/// test in this file, `spec_curves` and `story_curves` green), one that
/// draws from a different generator, or one that draws an extra time.
fn static_generation_follows_the_sub_seed<S>()
where
    S: Handshake<Curve: SoftwareCurve>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<S::Curve>,
{
    let id = ident::<S>(TAG_A, P2_SEED);
    let mut sub = [0u8; 32];
    ChaCha20Rng::from_seed(P2_SEED).fill_bytes(&mut sub);

    let (mut provider, _key) = open(&id);
    let mut reference = EphemeralOnly::new(ChaCha20Rng::from_seed(sub));
    let mut seen = Vec::new();
    for n in 1..=2 {
        let k = CryptoKeyProvider::<S::Curve>::generate_static_key(&mut provider)
            .expect("static from the opened provider");
        let k_public = CryptoKeyProvider::<S::Curve>::public_key(&provider, &k)
            .expect("public_key of the generated static");
        let r = CryptoKeyProvider::<S::Curve>::generate_static_key(&mut reference)
            .expect("reference static");
        let r_public = CryptoKeyProvider::<S::Curve>::public_key(&reference, &r)
            .expect("reference public key");
        assert_eq!(
            to_hex(k_public.as_ref()),
            to_hex(r_public.as_ref()),
            "C2: the opened provider's static #{n} is not EphemeralOnly(ChaCha20Rng(sub_1))'s"
        );
        seen.push(to_hex(k_public.as_ref()));
    }
    assert_ne!(
        seen[0], seen[1],
        "C2: two static generations from one provider returned one key"
    );
}

/// **P2, consumption half.** Three `open()`s on an identity whose parent is
/// a borrowed `ChaCha20Rng` advance it by exactly 24 words (32-bit words: 8
/// per 32-byte draw); `from_scalar` draws nothing.
///
/// Fails on: any draw from `R` other than one 32-byte sub-seed per open —
/// a 64-byte draw (48), an extra draw after the generator is built (> 24),
/// a generator not seeded from `R` at all (0).
fn open_draws_exactly_one_sub_seed<S>()
where
    S: Handshake<Curve: SoftwareCurve>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let mut parent = ChaCha20Rng::from_seed(P2_SEED);
    {
        let id = match SoftwareIdentity::<S, &mut ChaCha20Rng>::from_scalar(
            secret::<S::Curve>(TAG_A),
            &mut parent,
        ) {
            Ok(id) => id,
            Err(e) => panic!("fixture: from_scalar rejected a valid scalar: {e}"),
        };
        for _ in 0..3 {
            let _opened = open(&id);
        }
    }
    assert_eq!(
        parent.get_word_pos(),
        24,
        "P2: three open()s must draw exactly 3 × 32 bytes from R"
    );
}

/// Debug of what `open()` hands out contains no key byte (the one `Debug`
/// check the contract allows): neither the static scalar nor the sub-seed,
/// as lower/upper hex or as a decimal byte list. The annotation on the
/// `open()` result is also P1a's generic half once more.
///
/// Fails on: a hand-written `Debug` that prints the key's or the seed's
/// bytes. (A derived `Debug` cannot exist on the provider: hiss's
/// `EphemeralOnly` is not `Debug`.)
fn debug_prints_no_key_bytes<S>()
where
    S: Handshake<Curve: SoftwareCurve>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let scalar = secret::<S::Curve>(TAG_A);
    let scalar_bytes = scalar.as_ref().to_vec();
    let id = match SoftwareIdentity::<S>::from_scalar(scalar, ChaCha20Rng::from_seed(P2_SEED)) {
        Ok(id) => id,
        Err(e) => panic!("fixture: from_scalar rejected a valid scalar: {e}"),
    };
    let mut sub = [0u8; 32];
    ChaCha20Rng::from_seed(P2_SEED).fill_bytes(&mut sub);

    let (provider, key): (SoftwareProvider, SoftwareKey<S::Curve>) = open(&id);
    let dbg = format!("{provider:?} {provider:#?} {key:?} {key:#?}");
    for (what, bytes) in [("static scalar", &scalar_bytes[..]), ("sub-seed", &sub[..])] {
        let lower = to_hex(bytes);
        assert!(
            !dbg.contains(&lower),
            "Debug prints the {what} as hex: {dbg}"
        );
        assert!(
            !dbg.contains(&lower.to_uppercase()),
            "Debug prints the {what} as HEX: {dbg}"
        );
        assert!(
            !dbg.contains(&format!("{bytes:?}")),
            "Debug prints the {what} as a byte list: {dbg}"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════
// P3 — a handshake outlives its identities
// ══════════════════════════════════════════════════════════════════════

/// The CONTROL run: both identities alive throughout.
fn control_trace<S>() -> Trace
where
    S: Handshake<
            Psk = (),
            Curve: SoftwareCurve,
            ClaimedStatic = <<S as Channel>::Curve as Curve>::PublicKey,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        > + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let ida = ident::<S>(TAG_A, SEED_A);
    let idb = ident::<S>(TAG_B, SEED_B);
    let a = open(&ida);
    let b = open(&idb);
    exchange::<SoftwareIdentity<S>>(
        a,
        b,
        idb.public_static().clone(),
        &bytes_of(ida.public_static()),
    )
}

/// **P3, dropped before the handshake starts.** Open both identities, drop
/// both, then run the whole IK exchange: it completes (`read_msg2` Ok) and
/// msg1 and msg2 are byte-identical to the control's.
///
/// Fails on: a key handle that borrows from the identity (compile error at
/// the `drop`); a weak handle that no longer upgrades at DH (msg1 or a later
/// step errors); an identity whose `Drop` invalidates or scrubs the shared
/// key (DH outputs change: msg1/msg2 differ from the control or msg2 fails
/// to authenticate). That the dropped identity's key stays in memory until
/// the handshake ends is **not** asserted — that would be wipe observation;
/// this is its behavioural half.
fn completes_after_identities_dropped_before_start<S>()
where
    S: Handshake<
            Psk = (),
            Curve: SoftwareCurve,
            ClaimedStatic = <<S as Channel>::Curve as Curve>::PublicKey,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        > + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let control = control_trace::<S>();

    let ida = ident::<S>(TAG_A, SEED_A);
    let idb = ident::<S>(TAG_B, SEED_B);
    let a = open(&ida);
    let b = open(&idb);
    let b_static = idb.public_static().clone();
    let a_static = bytes_of(ida.public_static());
    drop(ida);
    drop(idb);

    let dropped = exchange::<SoftwareIdentity<S>>(a, b, b_static, &a_static);
    assert_eq!(
        dropped.msg1, control.msg1,
        "P3: msg1 changed once the initiator identity was dropped"
    );
    assert_eq!(
        dropped.msg2, control.msg2,
        "P3: msg2 changed once the responder identity was dropped"
    );
}

/// **P3, dropped mid-flight.** The initiator identity is dropped right after
/// `write_msg1` (its handshake still needs the static for `se` in
/// `read_msg2`); the responder identity right after `read_msg1_intro`, with
/// the responder parked (it still needs the static for `ss` at `complete`
/// and `se` at `write_msg2`). The handshake completes and its wire equals
/// the control's.
///
/// Fails on: the same degenerate handles as the variant above, at the
/// point a real endpoint would hit them — a parked introduction outliving
/// a retired identity, and a dial in flight when its identity goes.
fn completes_after_identities_dropped_mid_flight<S>()
where
    S: Handshake<
            Psk = (),
            Curve: SoftwareCurve,
            ClaimedStatic = <<S as Channel>::Curve as Curve>::PublicKey,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        > + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let control = control_trace::<S>();

    let ida = ident::<S>(TAG_A, SEED_A);
    let idb = ident::<S>(TAG_B, SEED_B);
    let a = open(&ida);
    let b = open(&idb);
    let a_static = bytes_of(ida.public_static());

    let (msg1, sent) = dial::<Soft<S>>(a, idb.public_static().clone());
    drop(ida);
    let (claimed, parked) = intro::<Soft<S>>(b, &msg1);
    drop(idb);
    assert_eq!(
        bytes_of(&claimed),
        a_static,
        "the responder read a static other than the initiator's"
    );
    let msg2 = finish::<Soft<S>>(parked);
    accept::<Soft<S>>(sent, &msg2);

    assert_eq!(
        msg1, control.msg1,
        "P3 (mid-flight): msg1 differs from the control"
    );
    assert_eq!(
        msg2, control.msg2,
        "P3 (mid-flight): msg2 differs from the control"
    );
}

// ══════════════════════════════════════════════════════════════════════
// P4 — one identity, two concurrent handshakes
// ══════════════════════════════════════════════════════════════════════

/// **P4, responder side.** One responder identity is opened twice before
/// either handshake progresses; two initiators (A, B) dial it; both
/// introductions are parked, then completed in reverse order (B's first);
/// both initiators accept their msg2. The two msg2 carry different
/// responder ephemerals (bytes `0..STATIC_PUBLIC_LEN`).
///
/// Fails on: a take-once handle (`Option::take` in `open()` — the second
/// open fails, or the second handshake has no key); a key moved out of the
/// identity on first use; a provider shared or identically seeded across
/// opens (equal responder ephemerals).
fn one_responder_identity_serves_two_parked_handshakes<S>()
where
    S: Handshake<
            Psk = (),
            Curve: SoftwareCurve,
            ClaimedStatic = <<S as Channel>::Curve as Curve>::PublicKey,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        > + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let srv = ident::<S>(TAG_R, SEED_R);
    let ida = ident::<S>(TAG_A, SEED_A);
    let idb = ident::<S>(TAG_B, SEED_B);

    // Both responder opens happen before either handshake progresses.
    let r1 = open(&srv);
    let r2 = open(&srv);

    let (m1a, sent_a) = dial::<Soft<S>>(open(&ida), srv.public_static().clone());
    let (m1b, sent_b) = dial::<Soft<S>>(open(&idb), srv.public_static().clone());

    let (claim_a, parked_a) = intro::<Soft<S>>(r1, &m1a);
    let (claim_b, parked_b) = intro::<Soft<S>>(r2, &m1b);
    assert_eq!(
        bytes_of(&claim_a),
        bytes_of(ida.public_static()),
        "P4: wrong claimed static (A)"
    );
    assert_eq!(
        bytes_of(&claim_b),
        bytes_of(idb.public_static()),
        "P4: wrong claimed static (B)"
    );

    // Reverse order: the second-parked completes first.
    let m2b = finish::<Soft<S>>(parked_b);
    let m2a = finish::<Soft<S>>(parked_a);

    let pk = S::STATIC_PUBLIC_LEN;
    assert_ne!(
        m2a[..pk],
        m2b[..pk],
        "P4: two opens of one responder identity drew the same ephemeral"
    );

    accept::<Soft<S>>(sent_b, &m2b);
    accept::<Soft<S>>(sent_a, &m2a);
}

/// **P4, initiator side.** One initiator identity opened twice dials the
/// same responder twice: the two msg1 carry different ephemerals (bytes
/// `0..STATIC_PUBLIC_LEN` of the Noise msg1), and both handshakes complete,
/// in reverse order.
///
/// Fails on: a provider shared or identically seeded across opens (equal
/// ephemerals — §5.5's fresh-ephemeral-per-initiation requirement broken);
/// a take-once or moved-out static (the second dial fails).
fn one_initiator_identity_dials_twice<S>()
where
    S: Handshake<
            Psk = (),
            Curve: SoftwareCurve,
            ClaimedStatic = <<S as Channel>::Curve as Curve>::PublicKey,
            ClaimedPayload = [u8; MSG1_PAYLOAD_LEN],
        > + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>,
{
    let srv = ident::<S>(TAG_R, SEED_R);
    let ida = ident::<S>(TAG_A, SEED_A);

    let a1 = open(&ida);
    let a2 = open(&ida);
    let (m1_1, sent_1) = dial::<Soft<S>>(a1, srv.public_static().clone());
    let (m1_2, sent_2) = dial::<Soft<S>>(a2, srv.public_static().clone());

    let pk = S::STATIC_PUBLIC_LEN;
    assert_ne!(
        m1_1[..pk],
        m1_2[..pk],
        "P4: two opens of one initiator identity put the same ephemeral in msg1"
    );

    let (claim_1, parked_1) = intro::<Soft<S>>(open(&srv), &m1_1);
    let (claim_2, parked_2) = intro::<Soft<S>>(open(&srv), &m1_2);
    let a_static = bytes_of(ida.public_static());
    assert_eq!(
        bytes_of(&claim_1),
        a_static,
        "P4: wrong claimed static (dial 1)"
    );
    assert_eq!(
        bytes_of(&claim_2),
        a_static,
        "P4: wrong claimed static (dial 2)"
    );

    let m2_2 = finish::<Soft<S>>(parked_2);
    let m2_1 = finish::<Soft<S>>(parked_1);
    accept::<Soft<S>>(sent_2, &m2_2);
    accept::<Soft<S>>(sent_1, &m2_1);
}

// ══════════════════════════════════════════════════════════════════════
// Per-suite instantiation
// ══════════════════════════════════════════════════════════════════════

/// One module of tests per suite. `$curve` and `$error` are written out so
/// that P1a's concrete half names hiss's types directly.
macro_rules! per_suite {
    (
        $m:ident, $suite:ty, $curve:ty, $error:ty;
        static_public = $static:literal;
        e1 = $e1:literal;
        e2 = $e2:literal;
    ) => {
        mod $m {
            use super::*;

            type S = $suite;

            /// **P1a, concrete.** See
            /// [`types_are_slither_owned_for_every_suite_and_parent`]; this
            /// instance names hiss's curve and error types directly, and
            /// covers a borrowed parent (`&mut ChaCha20Rng`).
            #[test]
            fn provider_key_and_error_types_are_slither_owned() {
                same(PhantomData::<<S as Channel>::Curve>, PhantomData::<$curve>);
                same(
                    PhantomData::<<SoftwareIdentity<S> as Identity>::Provider>,
                    PhantomData::<SoftwareProvider>,
                );
                same(
                    PhantomData::<
                        <SoftwareIdentity<S, &'static mut ChaCha20Rng> as Identity>::Provider,
                    >,
                    PhantomData::<SoftwareProvider>,
                );
                same(
                    PhantomData::<PrivateKeyOf<SoftwareIdentity<S>>>,
                    PhantomData::<SoftwareKey<$curve>>,
                );
                same(
                    PhantomData::<<SoftwareProvider as CryptoKeyProvider<$curve>>::Error>,
                    PhantomData::<$error>,
                );
                types_are_slither_owned_for_every_suite_and_parent::<S, ChaCha20Rng>();
                types_are_slither_owned_for_every_suite_and_parent::<S, &'static mut ChaCha20Rng>();
            }

            #[test]
            fn opened_ephemerals_follow_the_sub_seed_derivation() {
                sub_seed_derivation::<S>($static, [$e1, $e2]);
            }

            #[test]
            fn opened_provider_static_generation_follows_the_sub_seed() {
                static_generation_follows_the_sub_seed::<S>();
            }

            #[test]
            fn open_draws_exactly_one_32_byte_sub_seed() {
                open_draws_exactly_one_sub_seed::<S>();
            }

            #[test]
            fn debug_of_opened_provider_and_key_prints_no_key_bytes() {
                debug_prints_no_key_bytes::<S>();
            }

            #[test]
            fn handshake_completes_byte_identically_after_identities_dropped_before_start() {
                completes_after_identities_dropped_before_start::<S>();
            }

            #[test]
            fn handshake_completes_byte_identically_after_identities_dropped_mid_flight() {
                completes_after_identities_dropped_mid_flight::<S>();
            }

            #[test]
            fn one_responder_identity_serves_two_parked_handshakes_completed_in_reverse() {
                one_responder_identity_serves_two_parked_handshakes::<S>();
            }

            #[test]
            fn one_initiator_identity_dials_twice_with_distinct_ephemerals() {
                one_initiator_identity_dials_twice::<S>();
            }
        }
    };
}

per_suite! {
    p256, P256Suite, P256, hiss::curve::p256::Error;
    static_public = "04c64b48c0e8ea588efb2225dda5b5ae0296fdce83b31190a742b9dda1b9d018b9dec977fe0e19d2d5ec6f50ac8e18de62f576dcd05c86e86eada259e42aefee5c";
    e1 = "04aa36bc633e46532b9b63a5f4391b47a12f2acc851340cc7078ac582502d24b24ce0f0e8b095efd2d4a6373075eee693cc23a6fd179999d8af4e341eabeef5177";
    e2 = "04477b941cbf016335b8ea99b4deed30cc2d45522e64865e58a624a8e5b508195a9224e277bf8b5196c82d3546c21c9ba709a17d70079986dce6c8c170a2319ad0";
}

per_suite! {
    p384, P384Suite, P384, hiss::curve::p384::Error;
    static_public = "04ef47523b836eb2760c7761f97efc9356f4e66cfbc7a2bba87cf7ab3ca1c009a117bb03b7c6de767b81f55325dbacdc8ba6bbf8dee070ea2d010c58a5aad1e45375ec35b5d86486d23e382a88b690a0a7384a070c3c0ac0835c3971f2856afbdb";
    e1 = "04cca3d034530505bcdcca0ba46a50fbfe9ea0e58948ae585d3654dbb89e105dded24851573275c3336ed07f0c041e297b89134864d683bd50ffa0d08a9f1b1cd12e1af75f064141cf028be4a249338be9fb7858019c98b94ca661a9c0e767e9e1";
    e2 = "0487358f880d034deaeb0b046c2e8259a81bb0e461d2b0dc1583888f3ae56d8ee7bec97112f214eb8e614b07c74d89ea5b68f17d63f5f43876fcbae6916e3b6db662cd8cd96e881ba88f3a566dad4b742009314cea3e15a1f777fed4c550e3ed42";
}

per_suite! {
    p521, P521Suite, P521, hiss::curve::p521::Error;
    static_public = "04016fd7bd413d29ed5b356fa1f9d2774045a29d5358bd3c060d5de7bcab01165d913377cca247c2c636baadd58b229ee278ab35c1c84b3e71cb17d5eaff204ed293b900b69faff560a6dd0c387ea4514ad6ce8dc64c4634d1ef21df8ba1fb6d7e05aa17ce4cd823c8fdb6ef2a1ddfc29d1c314499d138d801939bbe4f8733efcc5ed7ce7c";
    e1 = "040015398738700dc077a32adfb864465b7f691a9ab08ebcd71cda4bc837f7945faea0730ca940f00ca7ef56fb3f3d4261d0595c057879b5123ecd48dcadebe2a0534400ebf802264188e129f670b73778c291e2daeb2986cce39d7d72c0543574e1a8461334b5d64d1dd28fd19123708cfc8fbae09636a18342352a1d00b26451f082880b";
    e2 = "0401ec3d1abaab583162416866bb02722b428a1124b3c5910cfe3417f2b8ed44209aaf30decf09b48f3176108bf725801ac3602db5ea96e042d5fb22b7542437025b12009924cab3a2880826dc9b3c4714e9f845f6b57d2a5ee7520f6acf34933feacc5c77673f85dd305523811b2ceead533e1010fae6a400870ff6124b20c46aca04cd58";
}

per_suite! {
    x448, X448Suite, X448, hiss::curve::x448::Error;
    static_public = "c466d4af52b3f6fe29d0ff0ed25cce36b9535baa9bae36aeb82897df94b7997c91653d323d2cfd93704ef82a959e69320403fc0efa603e29";
    e1 = "d5398baa711589f53de544753fbcf7a47faffdaac058766c2383881ece4a9d600f565269297477597a17ffa196d3e9acc09808b4186220f4";
    e2 = "b6c0a8b49d7e774e115a68e9b97000ea833d945f5775340666c405ea0f7174d57951f248fa1121e27d7bfb550bf00b3854f740a425858988";
}

per_suite! {
    x25519, X25519Suite, X25519, hiss::curve::x25519::Error;
    static_public = "6c01eb150e9d00778728c5ab4416da158dc2e33078a52e8ed28be8b710b98156";
    e1 = "a6a008389f956f0350afc74a697e4482c115bbeb768795e2667dc79aeab1a65f";
    e2 = "b67d3e8a08057c28748ebcb160c8240e3eae3584308db7bb7431172781b73217";
}
