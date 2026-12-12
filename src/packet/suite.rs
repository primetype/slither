//! Declaring a crypto suite: the [`Channel`] trait, the four suite macros,
//! and slither's [`ReferenceSuite`].
//!
//! A suite fixes the handshake pattern and its primitives. Declare one with
//! a macro, in a module of its own:
//!
//! | Macro | Pattern | Parameters | Pre-shared key |
//! |---|---|---|---|
//! | [`channel!`](crate::channel) | `IK` | `<Curve, Cipher, Hash>` | none |
//! | [`channel_psk!`](crate::channel_psk) | `IKpsk1` | `<Curve, Cipher, Hash>` | [`Psk`](hiss::psk::Psk) |
//! | [`kem_channel!`](crate::kem_channel) | `pqIK` | `<ParameterSet, Cipher, Hash>` | none |
//! | [`kem_channel_psk!`](crate::kem_channel_psk) | `pqIKpsk1` | `<ParameterSet, Cipher, Hash>` | [`Psk`](hiss::psk::Psk) |
//!
//! - **Curve** (classical Diffie-Hellman family): `P256`, `P384`, `P521`,
//!   `X25519`, `X448`.
//! - **Parameter set** (post-quantum ML-KEM family): `MlKem768`,
//!   `MlKem1024`.
//! - **Cipher**: `ChaChaPoly`, `AesGcm`.
//! - **Hash**: `Blake2b`, `Blake2s`, `Sha256`, `Sha384`, `Sha512`.
//!
//! Any cipher and hash combine with any curve or parameter set, and all of
//! these names are in [`crate::prelude`]. The prelude declares no suite:
//! the combination is yours. The macros hardcode the token block and
//! message 1's 12-byte timestamp payload, so these four patterns are the
//! only ones.
//!
//! ```
//! use slither::prelude::*;
//!
//! mod classical {
//!     use slither::prelude::*;
//!     slither::channel! { pub Suite<P256, ChaChaPoly, Blake2b>; }
//! }
//! mod post_quantum {
//!     use slither::prelude::*;
//!     slither::kem_channel! { pub Suite<MlKem768, ChaChaPoly, Blake2b>; }
//! }
//!
//! use slither::packet::Channel;
//! assert_eq!(classical::Suite::PROTOCOL_NAME, "Noise_IK_P256_ChaChaPoly_BLAKE2b");
//! assert_eq!(post_quantum::Suite::PROTOCOL_NAME, "Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b");
//! ```
//!
//! **Your crate must depend on `hiss`**: the expansion names `::hiss::…`
//! paths (see [`channel!`](crate::channel)).
//!
//! # Pre-shared keys
//!
//! A `_psk` suite mixes a 32-byte secret agreed out of band, built with
//! [`Psk::from_bytes`](hiss::psk::Psk::from_bytes). Its endpoint has no
//! `connect()`: dial with
//! [`Endpoint::connect_with`](crate::shell::Endpoint::connect_with)`(addr,
//! key, psk)`, and answer with
//! [`Claimed::authenticate_with`](crate::shell::Claimed::authenticate_with)`(psk)`
//! on a DH suite or
//! [`Claimed::check_claim_with`](crate::shell::Claimed::check_claim_with)`(psk)`
//! on a KEM suite. A PSK suite is a separate endpoint, never a second
//! pattern on one socket.
//!
//! # No suite identifier on the wire
//!
//! Within a family, endpoints are monomorphic per suite, and a
//! mismatched-suite packet dies silently: at the length gate or at mac1
//! when the curves differ, at the first AEAD open for a sibling suite on
//! the same curve. Across families the packet type byte differs (the KEM
//! handshake travels as `INIT_FRAG`/`RESP_FRAG`) and the packet dies at
//! the type gate; a KEM fragment of the other parameter set dies at its
//! exact length or `frag_index` check. The version byte does not encode
//! the suite. See `docs/spec/03-noise.md` NZ-1.
//!
//! # Choosing a cipher
//!
//! The reference suite is `P256 / ChaChaPoly / Blake2b`; `P256 / AesGcm /
//! Blake2b` is declared the same way. cryptoxide's AES fast path exists on
//! `aarch64` with `target_feature="aes"` (on by default on Apple targets,
//! opt-in via `-C target-feature=+aes` on `aarch64-unknown-linux-gnu`),
//! where it measured 1.63× the reference suite's end-to-end stream
//! throughput. Everywhere else (x86-64, where cryptoxide 0.6.x has no
//! hardware path; wasm) AES-GCM runs a constant-time software fallback
//! and ChaChaPoly is the better choice, which is why it is the reference.
//! The two suites share every wire length, and mismatched deployments fail
//! closed.
//!
//! # What a suite varies
//!
//! Only the derived sizes on [`Channel`]: on a DH suite the static key,
//! tag, message and packet lengths; on a KEM suite the static key, tag and
//! message lengths (its handshake packets are fragments, and
//! [`Channel::INIT_PACKET_LEN`] / [`Channel::RESP_PACKET_LEN`] are
//! compile-time errors there). The packet headers of each family,
//! `MAX_DATAGRAM`, `MAX_PLAINTEXT`, mac1 and the whole frame layer are
//! suite-independent: mac1 in particular is fixed keyed-BLAKE2b for every
//! suite and does **not** follow [`Channel::Hash`].
//!
//! # Hand-written implementations
//!
//! [`Channel`], [`SessionKeys`](crate::packet::SessionKeys),
//! [`Handshake`](crate::packet::Handshake) and
//! [`HandshakeSteps`](crate::packet::HandshakeSteps) are not sealed, but
//! the macros are the only supported way to implement them. What a
//! hand-written implementation can rely on:
//!
//! - its family is checked: [`Channel::Curve`] must implement hiss's sealed
//!   `CurveFamily` for the declared family, so a KEM parameter set
//!   declared as a DH suite does not compile, and the family decides which
//!   per-family outputs a suite can produce.
//!
//! What it does not get:
//!
//! - the build-time checks the macros emit (every size written as its
//!   derivation and asserted against hiss's computed message sizes, the
//!   datagram and fragment bounds). A wrong `PROTOCOL_NAME` or size is a
//!   silent interoperability break or a moved wire byte;
//! - stability: every `#[doc(hidden)]` item on these traits is required to
//!   implement them and may change in any release.

use hiss::noise::{Blake2b, ChaChaPoly, P256};

use crate::constants;

/// The handshake family a suite belongs to: hiss's [`Dh`](hiss::curve::Dh)
/// marker for the classical IK / IKpsk1 suites, [`Kem`](hiss::curve::Kem)
/// for the ML-KEM pqIK / pqIKpsk1 suites. Sealed: only those two markers
/// implement it.
///
/// It also carries the two family witnesses that sort a ladder output into
/// its arm of [`ByFamily`](crate::packet::ByFamily). A suite's family alone
/// decides which arm is inhabited: no suite, macro-declared or hand-written, can
/// choose its witnesses. Two seals each hold the family to hiss's two
/// markers on their own. This trait's seal admits no other implementor,
/// and [`Channel::Curve`] must implement hiss's sealed `CurveFamily` for the
/// suite's family, which hiss does for those two markers only. The curve tie
/// also fixes which of the two a suite is: a DH curve's suite is a DH
/// suite.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub trait FamilyKind: family_kind_sealed::Sealed {
    /// `true` on [`Kem`](hiss::curve::Kem), `false` on
    /// [`Dh`](hiss::curve::Dh).
    const IS_KEM: bool;
    /// The witness of [`ByFamily::Dh`](crate::packet::ByFamily::Dh): `()` on
    /// [`Dh`](hiss::curve::Dh), [`Never`](crate::packet::Never) on
    /// [`Kem`](hiss::curve::Kem).
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type DhOnly: Copy;
    /// The witness of [`ByFamily::Kem`](crate::packet::ByFamily::Kem):
    /// [`Never`](crate::packet::Never) on [`Dh`](hiss::curve::Dh), `()` on
    /// [`Kem`](hiss::curve::Kem).
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type KemOnly: Copy;
}

impl FamilyKind for hiss::curve::Dh {
    const IS_KEM: bool = false;
    type DhOnly = ();
    type KemOnly = crate::packet::Never;
}

impl FamilyKind for hiss::curve::Kem {
    const IS_KEM: bool = true;
    type DhOnly = crate::packet::Never;
    type KemOnly = ();
}

/// A suite's witness for the DH arm of
/// [`ByFamily`](crate::packet::ByFamily): `()` on a DH suite,
/// [`Never`](crate::packet::Never) on a KEM suite. Read off the suite's
/// sealed family.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub type DhOnlyOf<S> = <<S as Channel>::Family as FamilyKind>::DhOnly;

/// A suite's witness for the KEM arm of
/// [`ByFamily`](crate::packet::ByFamily): [`Never`](crate::packet::Never) on
/// a DH suite, `()` on a KEM suite. Read off the suite's sealed family.
///
/// Not public API: may change until the KEM publication slice.
#[doc(hidden)]
pub type KemOnlyOf<S> = <<S as Channel>::Family as FamilyKind>::KemOnly;

mod family_kind_sealed {
    /// Seals [`FamilyKind`](super::FamilyKind) to hiss's two family markers.
    pub trait Sealed {}
    impl Sealed for hiss::curve::Dh {}
    impl Sealed for hiss::curve::Kem {}
}

/// A crypto suite: a `<Curve, Cipher, Hash>` triple (on a KEM suite the
/// curve is the ML-KEM parameter set), its Noise protocol name, and the
/// wire sizes derived from them. Declared by one of the four suite macros;
/// see the [module documentation](self).
///
/// Every item is *derived*, and the macros derive all of them. A
/// hand-written `PROTOCOL_NAME` that disagreed with the one hiss seeds the
/// handshake hash with would be a silent interoperability break, and a
/// hand-written size would move a wire byte.
///
/// This trait carries no handshake: the handshake steps are on
/// [`Handshake`](crate::packet::Handshake) and
/// [`HandshakeSteps`](crate::packet::HandshakeSteps), the established
/// session on [`SessionKeys`](crate::packet::SessionKeys).
pub trait Channel {
    /// The suite's handshake family: `hiss::curve::Dh` on a classical suite,
    /// `hiss::curve::Kem` on an ML-KEM suite. [`Curve`](Self::Curve) is
    /// checked against it by hiss's sealed `CurveFamily`, so a KEM curve
    /// declared with the classical family does not compile. The endpoint's
    /// packet gate, its dial (which hands a KEM dial to its own code), its
    /// staged verbs, its simultaneous-open route and the anti-amplification
    /// credit read it, and so does [`ByFamily`](crate::packet::ByFamily):
    /// its two witnesses are [`FamilyKind`]'s.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    type Family: FamilyKind;

    /// The suite's curve: its DH curve, or its ML-KEM parameter set, of
    /// the family `Family` names. `channel!` and `channel_psk!` declare a
    /// DH curve; `kem_channel!` and `kem_channel_psk!` a parameter set.
    ///
    /// `PublicKey: AsRef<[u8]>` is the canonical-encoding requirement
    /// (`docs/spec/03-noise.md` NZ-2), expressed slither-side because
    /// `hiss::curve::Curve` bounds `PublicKey` by `Clone` alone. Those
    /// octets *are* the canonical encoding: mac1 is keyed over them, the
    /// simultaneous-open tie-break compares them, and identity maps key on
    /// them. `Ord` is deliberately **not** required: the tie-break compares
    /// equal-length octet strings, which needs no ordering on the key
    /// type.
    type Curve: hiss::curve::Curve<PublicKey: AsRef<[u8]>> + hiss::curve::CurveFamily<Self::Family>;

    /// The AEAD.
    type Cipher: hiss::noise::Cipher;

    /// The hash the *Noise handshake* uses. **mac1 does not follow it**.
    type Hash: hiss::noise::Hash;

    /// `Noise_<pattern>_<curve>_<cipher>_<hash>`: the string that seeds the
    /// initial handshake hash. The reference suite's is
    /// `Noise_IK_P256_ChaChaPoly_BLAKE2b` (`docs/spec/03-noise.md` NZ-1).
    ///
    /// Built at compile time from hiss's own `NAME` constants, never
    /// spelled out: see [`protocol_name`].
    const PROTOCOL_NAME: &'static str;

    /// `Curve::PUBLIC_KEY_SIZE`: the length of the canonical static
    /// encoding.
    const STATIC_PUBLIC_LEN: usize;

    /// `Cipher::TAG_SIZE`.
    const AEAD_TAG_LEN: usize;

    /// Bytes in the handshake's first Noise message. On a DH suite
    /// `PK + (PK + TAG) + (MSG1_PAYLOAD_LEN + TAG)`; on a KEM suite 3500
    /// (ML-KEM-768) or 4748 (ML-KEM-1024), carried as `INIT_FRAG`s
    /// (`docs/spec/01-packets.md` PKT-7).
    const MSG1_LEN: usize;

    /// Bytes in the handshake's second Noise message. On a DH suite
    /// `PK + TAG`; on a KEM suite 2208 (ML-KEM-768) or 3168 (ML-KEM-1024),
    /// carried as `RESP_FRAG`s.
    const MSG2_LEN: usize;

    /// Bytes on the wire for a complete HandshakeInit packet:
    /// `INIT_HEADER_LEN + MSG1_LEN + MAC1_LEN`. The gate accepts a
    /// HandshakeInit of **exactly** this length and nothing else.
    ///
    /// A KEM suite has no single initiation packet: the KEM macros define
    /// this as a `const` panic, so evaluating it there fails to compile.
    const INIT_PACKET_LEN: usize;

    /// Bytes on the wire for a complete HandshakeResp packet:
    /// `RESP_HEADER_LEN + MSG2_LEN + MAC1_LEN`. The gate accepts a
    /// HandshakeResp of **exactly** this length and nothing else.
    ///
    /// A KEM suite has no single response packet: the KEM macros define
    /// this as a `const` panic, so evaluating it there fails to compile.
    const RESP_PACKET_LEN: usize;

    /// The length the gate admits for a `PKT_HANDSHAKE_INIT` on this
    /// suite: `None` on a suite whose initiation packet is not one
    /// datagram, and [`INIT_PACKET_LEN`](Self::INIT_PACKET_LEN) on every
    /// DH suite.
    ///
    /// Defaults to `Some(INIT_PACKET_LEN)`, and **every DH-family suite
    /// must keep the default**: on a DH-family suite the packet gate and
    /// the anti-amplification credit read this constant in place of
    /// `INIT_PACKET_LEN`, so `None` there drops every classical Init and
    /// credits an accepted initiation nothing. The KEM macros set `None`
    /// and leave `INIT_PACKET_LEN` a compile-time error. This constant lets
    /// the endpoint core, which is generic over every identity, drop a
    /// classical packet on a KEM suite without evaluating
    /// `INIT_PACKET_LEN`.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    const INIT_DATAGRAM_LEN: Option<usize> = Some(Self::INIT_PACKET_LEN);

    /// [`INIT_DATAGRAM_LEN`](Self::INIT_DATAGRAM_LEN)'s twin for a
    /// `PKT_HANDSHAKE_RESP`: `None` on a suite whose response packet is not
    /// one datagram, and [`RESP_PACKET_LEN`](Self::RESP_PACKET_LEN) on
    /// every DH suite. Defaults to `Some(RESP_PACKET_LEN)`, and **every
    /// DH-family suite must keep the default**: on a DH-family suite the
    /// packet gate and the anti-amplification credit read this constant
    /// in place of `RESP_PACKET_LEN`, so `None` there drops every
    /// classical Resp and credits an accepted initiation nothing.
    ///
    /// Not public API: may change until the KEM publication slice.
    #[doc(hidden)]
    const RESP_DATAGRAM_LEN: Option<usize> = Some(Self::RESP_PACKET_LEN);
}

// ═══════════════════════════════════════════════════════════════════════
// The protocol-name builder (`channel!`'s, not a public surface)
// ═══════════════════════════════════════════════════════════════════════

/// The largest protocol name [`crate::channel!`] will build, in bytes.
///
/// Not public API. It is `pub` because [`crate::channel!`] expands in the
/// **caller's** crate, so every path the expansion names must be publicly
/// reachable from there — forced, not chosen.
#[doc(hidden)]
pub const PROTOCOL_NAME_CAP: usize = 96;

/// Build `Noise_<pattern>_<curve>_<cipher>_<hash>` in a `const` context,
/// returning a padded buffer and the used length.
///
/// Not public API; see [`PROTOCOL_NAME_CAP`] for why it is `pub`.
///
/// The name is **derived** from hiss's own `NAME` constants — including
/// the pattern's, read off the type `hiss::noise!` generated — rather than
/// written out as a literal. That string seeds the initial handshake hash,
/// so a spelling that drifted from hiss's would break interoperability
/// without failing anything locally.
///
/// A `&'static str` cannot be returned directly: there is no `const`
/// string concatenation on stable Rust, and a `const fn` cannot return a
/// reference into its own frame. The caller turns the pair into a
/// `&'static str` in its own `const` block.
#[doc(hidden)]
pub const fn protocol_name(
    pattern: &str,
    curve: &str,
    cipher: &str,
    hash: &str,
) -> ([u8; PROTOCOL_NAME_CAP], usize) {
    let mut out = [0u8; PROTOCOL_NAME_CAP];
    let mut len = 0;

    len = append(&mut out, len, b"Noise_");
    len = append(&mut out, len, pattern.as_bytes());
    len = append(&mut out, len, b"_");
    len = append(&mut out, len, curve.as_bytes());
    len = append(&mut out, len, b"_");
    len = append(&mut out, len, cipher.as_bytes());
    len = append(&mut out, len, b"_");
    len = append(&mut out, len, hash.as_bytes());

    (out, len)
}

/// Append `src` at `len`, returning the new length. Overflow is a build
/// failure, not a truncation.
const fn append(out: &mut [u8; PROTOCOL_NAME_CAP], mut len: usize, src: &[u8]) -> usize {
    assert!(
        len + src.len() <= PROTOCOL_NAME_CAP,
        "the suite's Noise protocol name exceeds PROTOCOL_NAME_CAP"
    );

    let mut i = 0;
    while i < src.len() {
        out[len] = src[i];
        i += 1;
        len += 1;
    }
    len
}

// ═══════════════════════════════════════════════════════════════════════
// `channel!` and `channel_psk!`
// ═══════════════════════════════════════════════════════════════════════

/// Declare a crypto suite over the **`IK`** pattern
/// (`docs/spec/03-noise.md` NZ-6).
///
/// ```
/// use slither::prelude::*;
///
/// slither::channel! {
///     /// My application's suite.
///     pub MySuite<P256, ChaChaPoly, Blake2b>;
/// }
/// ```
///
/// The three parameters are the curve (`P256`, `P384`, `P521`, `X25519`,
/// `X448`), the cipher (`ChaChaPoly`, `AesGcm`) and the hash (`Blake2b`,
/// `Blake2s`, `Sha256`, `Sha384`, `Sha512`), all in the prelude. The
/// prelude declares no suite: the combination is yours. **It does not
/// remove the Cargo.toml requirement below**: the expansion names `::hiss`
/// absolutely.
///
/// # The usable hashes
///
/// The hash is any of hiss's five: `Blake2b` (the reference suite's),
/// `Blake2s`, `Sha256`, `Sha384` and `Sha512`. The hash moves **no wire
/// size**: the lengths follow the curve alone, and mac1 is keyed-BLAKE2b
/// whatever the suite. It does move the protocol name, and so the initial
/// handshake hash: two suites differing only in hash fail closed at msg1's
/// first AEAD open.
///
/// `Sha384` (hiss 0.5.4) is for a policy that requires SHA-384, such as a
/// P-384 / AES-256-GCM / SHA-384 suite:
///
/// ```
/// use slither::prelude::*;
///
/// slither::channel! { pub Cnsa384<P384, AesGcm, Sha384>; }
///
/// # use slither::packet::Channel;
/// assert_eq!(<Cnsa384 as Channel>::PROTOCOL_NAME, "Noise_IK_P384_AESGCM_SHA384");
/// ```
///
/// It is **not** one of the Noise specification's hashes, and its HASHLEN
/// of 48 lies outside the specification's 32 or 64: hiss runs the
/// specification's functions at HASHLEN 48 — `h`, the chaining key and
/// every HKDF output are 48 bytes — and takes each cipher key as the first
/// 32 bytes of its HKDF output (in `MixKey`, `MixKeyAndHash` and `Split`).
/// A `Sha384` suite therefore interoperates only with an implementation
/// that makes hiss's choices — `hiss::noise::hash` states them. Without
/// such a policy, use `Blake2b`.
///
/// The invocation expands, in the invoking module, to the suite type you
/// named (a unit struct), its impls of [`Channel`], [`Handshake`],
/// [`HandshakeSteps<P>`](crate::packet::HandshakeSteps) (for every
/// `P: DhProvider`) and [`SessionKeys`](crate::packet::SessionKeys), and a
/// type called `IK`: the `hiss::noise!` state machine for the handshake.
/// The token block and msg1's 12-byte payload are hardcoded; there is no
/// pattern parameter to pass.
///
/// # The other pattern
///
/// [`channel_psk!`](crate::channel_psk) declares the same suite over
/// **`IKpsk1`** (msg1 gains a trailing `psk` token), for admitting a peer
/// under a secret carried out of band. A PSK suite's endpoint is a
/// *separate* endpoint, never a second pattern on one socket.
///
/// [`Handshake`]: crate::packet::Handshake
///
/// # Your crate must depend on `hiss`
///
/// `hiss::noise!` emits absolute `::hiss::…` paths, and a `macro_rules`
/// wrapper cannot rewrite them, so the expansion resolves `hiss` in
/// **your** crate:
///
/// ```toml
/// [dependencies]
/// slither = "0.5"
/// hiss = "0.5.4"   # required, see below
/// ```
///
/// hiss's default features match what slither itself asks for: the
/// default `x25519-cryptoxide` selects cryptoxide as the backend of an
/// X25519 suite. Without it, hiss runs X25519 on its eccoxide fallback,
/// whose rustdoc hiss no longer calls constant-time (since 0.5.3). Writing
/// `default-features = false` here does not reach that fallback: cargo
/// unions a crate's features across the graph, and slither's own `hiss`
/// requirement keeps the default on.
///
/// slither re-exports the version it was built against as
/// [`slither::hiss`](crate::hiss) so you can check the two agree.
/// **The re-export does not remove the requirement**: a `use
/// slither::hiss` brings no `::hiss` crate root into scope, and the
/// expansion names `::hiss`.
///
/// # One invocation per module
///
/// The generated state machine must be named `IK`, because
/// `hiss::noise!` uses the declared identifier as the pattern's `NAME`
/// and that string seeds the initial handshake hash. Two invocations in
/// one module therefore collide on `IK` — and a `channel!` beside a
/// [`channel_psk!`](crate::channel_psk) does **not** collide, since the
/// latter generates `IKpsk1`. Put each suite in its own module. One socket
/// cannot serve two suites anyway: endpoints are monomorphic per suite
/// and there is no suite byte to switch on.
#[macro_export]
macro_rules! channel {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $curve:ty, $cipher:ty, $hash:ty > ;
    ) => {
        ::hiss::noise! {
            /// The IK handshake for this suite, carrying the 12-byte
            /// timestamp payload on msg1 and no payload on msg2.
            $vis IK<$curve, $cipher, $hash> {
                <- s
                ...
                -> e, es, s, ss [12]
                <- e, ee, se
            }
        }

        $crate::__channel_impl! {
            $(#[$meta])*
            $vis $name < $curve, $cipher, $hash >;
            kind          = no_psk;
            psk_ty        = ();
            machine       = IK;
            initiator     = IKInitiatorMsg1;
            initiator_sent= IKInitiatorMsg2;
            responder     = IKResponderMsg1;
            intro         = IKResponderMsg1Intro;
            responder_read= IKResponderMsg2;
        }
    };
}

/// Declare a crypto suite over the **`IKpsk1`** pattern: msg1's token
/// block gains a trailing `psk` (`docs/spec/03-noise.md` NZ-6, NZ-9).
///
/// ```
/// use slither::prelude::*;
///
/// slither::channel_psk! {
///     /// The suite my in-person pairing window speaks.
///     pub PairingSuite<P256, ChaChaPoly, Blake2b>;
/// }
/// ```
///
/// Identical to [`channel!`](crate::channel) in every respect below —
/// same triple, same hardcoded `[12]` payload, same Cargo.toml
/// requirement, same one-invocation-per-module rule — except that the
/// generated state machine is named `IKpsk1` and
/// [`Handshake::Psk`](crate::packet::Handshake::Psk) is
/// [`hiss::psk::Psk`] instead of `()`.
///
/// # What the pattern buys
///
/// A pre-shared key established out of band (a QR code shown across a
/// table, say) admits a peer you hold no key for in advance: a
/// **stranger**. The `psk` token sits **after** msg1's `s`, so the staged
/// ladder still reveals the claimed static at 1 DH and the key is selected
/// with the peer already named — an unenrolled dialler is rejected having
/// cost the responder **one `es`**, and never the proving `ss`.
///
/// # What changes at the call sites
///
/// A suite declared here has `Psk = hiss::psk::Psk`, so `connect()` and
/// `authenticate()`, which exist only for `Psk = ()`, are **not
/// available** on its endpoint. Build the key with
/// [`Psk::from_bytes`](hiss::psk::Psk::from_bytes) from 32 random bytes
/// agreed out of band (never a password), then use
/// [`Endpoint::connect_with`](crate::shell::Endpoint::connect_with)`(addr,
/// static, psk)` and
/// [`Claimed::authenticate_with`](crate::shell::Claimed::authenticate_with)`(psk)`.
/// There is no PSK-shaped default to fall into. A wrong PSK fails like a
/// wrong key: the dialler sees no answer.
///
/// # The wire separates itself
///
/// The pattern name seeds the Noise protocol name, so this suite speaks
/// `Noise_IKpsk1_<curve>_<cipher>_<hash>` — a different string, and
/// therefore a different initial handshake hash, from the `IK` suite over
/// the same triple. The `psk` token puts **no bytes on the wire**: all
/// four sizes are identical to that suite's, and a packet crossing
/// between them dies at msg1's first AEAD open having spent 1 DH.
#[macro_export]
macro_rules! channel_psk {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $curve:ty, $cipher:ty, $hash:ty > ;
    ) => {
        ::hiss::noise! {
            /// The IKpsk1 handshake for this suite, carrying the 12-byte
            /// timestamp payload on msg1 and no payload on msg2.
            /// The trailing `psk` puts no bytes on the wire.
            $vis IKpsk1<$curve, $cipher, $hash> {
                <- s
                ...
                -> e, es, s, ss, psk [12]
                <- e, ee, se
            }
        }

        $crate::__channel_impl! {
            $(#[$meta])*
            $vis $name < $curve, $cipher, $hash >;
            kind          = psk;
            psk_ty        = ::hiss::psk::Psk;
            machine       = IKpsk1;
            initiator     = IKpsk1InitiatorMsg1;
            initiator_sent= IKpsk1InitiatorMsg2;
            responder     = IKpsk1ResponderMsg1;
            intro         = IKpsk1ResponderMsg1Intro;
            responder_read= IKpsk1ResponderMsg2;
        }
    };
}

/// The shared body of [`channel!`](crate::channel) and
/// [`channel_psk!`](crate::channel_psk). Not public API.
///
/// # Why the state type names are passed in
///
/// `hiss::noise!` names its per-state types `{Pattern}{Role}Msg{n}[Intro]`,
/// so this body needs `IKInitiatorMsg1` for one caller and
/// `IKpsk1InitiatorMsg1` for the other. `macro_rules` **cannot concatenate
/// identifiers** — there is no stable `concat_idents!` — so the five names
/// are spelled out at each call site rather than built from `machine`.
/// They are mechanical, and the `const _` assertions at the bottom of this
/// expansion fail the build if a caller ever spells one wrong.
#[doc(hidden)]
#[macro_export]
macro_rules! __channel_impl {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $curve:ty, $cipher:ty, $hash:ty >;
        kind          = $kind:ident;
        psk_ty        = $psk_ty:ty;
        machine       = $mach:ident;
        initiator     = $init:ident;
        initiator_sent= $init_sent:ident;
        responder     = $resp:ident;
        intro         = $intro:ident;
        responder_read= $resp_read:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        $vis struct $name;

        impl $crate::packet::Channel for $name {
            type Family = ::hiss::curve::Dh;
            type Curve = $curve;
            type Cipher = $cipher;
            type Hash = $hash;

            const PROTOCOL_NAME: &'static str = {
                const RAW: ([u8; $crate::packet::suite::PROTOCOL_NAME_CAP], usize) =
                    $crate::packet::suite::protocol_name(
                        <$mach as ::hiss::noise::Pattern>::NAME,
                        <$curve as ::hiss::curve::Curve>::NAME,
                        <$cipher as ::hiss::noise::Cipher>::NAME,
                        <$hash as ::hiss::noise::Hash>::NAME,
                    );
                const BYTES: &[u8] = &RAW.0;

                match ::core::str::from_utf8(BYTES.split_at(RAW.1).0) {
                    ::core::result::Result::Ok(name) => name,
                    ::core::result::Result::Err(_) => {
                        ::core::panic!("the suite's Noise protocol name is not UTF-8")
                    }
                }
            };

            const STATIC_PUBLIC_LEN: usize =
                <$curve as ::hiss::curve::Curve>::PUBLIC_KEY_SIZE;
            const AEAD_TAG_LEN: usize =
                <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;

            // The size formulas, executed rather than tabulated. Writing the
            // four sizes AS the derivation — instead of writing literals and
            // asserting them against it — means a suite cannot be declared
            // whose sizes disagree with the formula.
            //
            // The formula is pattern-independent, and that is a fact about
            // the wire rather than an omission: a `psk` token mixes a key
            // and emits nothing, so IKpsk1's four sizes equal IK's over
            // the same triple. The `const _` pins below check that against
            // hiss's own computed sizes for whichever machine was generated.
            const MSG1_LEN: usize = Self::STATIC_PUBLIC_LEN
                + (Self::STATIC_PUBLIC_LEN + Self::AEAD_TAG_LEN)
                + ($crate::constants::MSG1_PAYLOAD_LEN + Self::AEAD_TAG_LEN);
            const MSG2_LEN: usize = Self::STATIC_PUBLIC_LEN + Self::AEAD_TAG_LEN;
            const INIT_PACKET_LEN: usize = $crate::constants::INIT_HEADER_LEN
                + Self::MSG1_LEN
                + $crate::constants::MAC1_LEN;
            const RESP_PACKET_LEN: usize = $crate::constants::RESP_HEADER_LEN
                + Self::MSG2_LEN
                + $crate::constants::MAC1_LEN;
        }

        // The handshake steps, routed through the suite so a generic
        // `core::Endpoint<I>` can call them. `hiss::noise!` generates its
        // transitions as INHERENT methods on per-state types, which no
        // generic caller can name; this block is the only place those
        // names are written down.
        impl $crate::packet::Handshake for $name {
            type Initiator<P: ::hiss::provider::CryptoKeyProvider<$curve>> = $init<P>;
            type InitiatorSent<P: ::hiss::provider::CryptoKeyProvider<$curve>> = $init_sent<P>;
            type Responder<P: ::hiss::provider::CryptoKeyProvider<$curve>> = $resp<P>;
            type Msg1Intro<P: ::hiss::provider::CryptoKeyProvider<$curve>> = $intro<P>;
            type ResponderRead<P: ::hiss::provider::CryptoKeyProvider<$curve>> = $resp_read<P>;

            type Psk = $psk_ty;

            type Transport = ::hiss::noise::Transport<$mach>;

            // The DH family's outputs are the plain key, payload and
            // transport; the pending end is uninhabited.
            type Pending = $crate::packet::Never;
            type ClaimedStatic = <$curve as ::hiss::curve::Curve>::PublicKey;
            type ClaimedPayload = [u8; $crate::constants::MSG1_PAYLOAD_LEN];
            type ResponderEnd = ::hiss::noise::Transport<$mach>;

            fn static_view(
                claimed: &<$curve as ::hiss::curve::Curve>::PublicKey,
            ) -> &<$curve as ::hiss::curve::Curve>::PublicKey {
                claimed
            }

            fn static_by_family(
                claimed: <$curve as ::hiss::curve::Curve>::PublicKey,
            ) -> $crate::packet::ClaimedStaticByFamily<Self> {
                $crate::packet::ByFamily::Dh(claimed, ())
            }

            fn payload_by_family(
                payload: [u8; $crate::constants::MSG1_PAYLOAD_LEN],
            ) -> $crate::packet::ClaimedPayloadByFamily<Self> {
                $crate::packet::ByFamily::Dh(payload, ())
            }

            fn end_by_family(
                end: ::hiss::noise::Transport<$mach>,
            ) -> $crate::packet::ResponderEndByFamily<Self> {
                $crate::packet::ByFamily::Dh(end, ())
            }

            fn into_datagram(
                transport: ::hiss::noise::Transport<$mach>,
                epoch_size: ::core::num::NonZeroU64,
            ) -> (
                ::hiss::noise::DatagramSend<$mach>,
                ::hiss::noise::DatagramRecv<$mach>,
            ) {
                transport.into_datagram_with_epoch(epoch_size)
            }

            fn into_unverified_halves(
                pending: $crate::packet::Never,
                _epoch_size: ::core::num::NonZeroU64,
            ) -> (
                ::hiss::noise::DatagramSend<$mach>,
                ::hiss::noise::DatagramRecv<$mach>,
            ) {
                match pending {}
            }
        }

        // The provider-dependent half, one impl per provider
        // family. The `DhProvider` bound is in scope here, so hiss's
        // inherent methods are callable.
        impl<P: ::hiss::provider::DhProvider<$curve>> $crate::packet::HandshakeSteps<P> for $name {
            fn initiator(
                provider: P,
                prologue: &[u8],
                remote_static: <$curve as ::hiss::curve::Curve>::PublicKey,
            ) -> $init<P> {
                $mach::initiator(provider, prologue, remote_static)
            }

            fn write_msg1(
                state: $init<P>,
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$curve>>::PrivateKey,
                psk: &Self::Psk,
                payload: &[u8; $crate::constants::MSG1_PAYLOAD_LEN],
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $init_sent<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) =
                    $crate::__channel_write_msg1!($kind, state, static_key, psk, payload)?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg2(
                state: $init_sent<P>,
                msg2: &[u8],
            ) -> ::core::result::Result<
                ::hiss::noise::Transport<$mach>,
                ::hiss::noise::HandshakeError,
            > {
                // hiss takes a fixed-size array; the length gate has
                // already guaranteed the size for anything that reaches
                // here, so this conversion cannot fail in practice — but
                // it is a `TryFrom`, and the honest error is the one hiss
                // would give for a truncated message.
                let exact: &[u8; $mach::MSG2_SIZE] = match ::core::convert::TryFrom::try_from(msg2) {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                state.read_message_2(exact)
            }

            fn responder(
                provider: P,
                prologue: &[u8],
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$curve>>::PrivateKey,
            ) -> ::core::result::Result<$resp<P>, ::hiss::noise::HandshakeError> {
                $mach::responder(provider, prologue, static_key)
            }

            fn read_msg1_intro(
                state: $resp<P>,
                msg1: &[u8],
            ) -> ::core::result::Result<
                (
                    <$curve as ::hiss::curve::Curve>::PublicKey,
                    $intro<P>,
                ),
                ::hiss::noise::HandshakeError,
            > {
                let exact: &[u8; $mach::MSG1_SIZE] = match ::core::convert::TryFrom::try_from(msg1) {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                state.read_message_1_intro(exact)
            }

            fn complete(
                mid: $intro<P>,
                psk: &Self::Psk,
            ) -> ::core::result::Result<
                (
                    [u8; $crate::constants::MSG1_PAYLOAD_LEN],
                    $resp_read<P>,
                ),
                ::hiss::noise::HandshakeError,
            > {
                $crate::__channel_complete!($kind, mid, psk)
            }

            fn write_msg2(
                state: $resp_read<P>,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, ::hiss::noise::Transport<$mach>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, transport) = state.write_message_2()?;
                ::core::result::Result::Ok((bytes.to_vec(), transport))
            }
        }

        impl $crate::packet::handshake::SessionKeys for $name {
            type RemoteStatic = <$curve as ::hiss::curve::Curve>::PublicKey;
            type Seal = ::hiss::noise::DatagramSend<$mach>;
            type Open = ::hiss::noise::DatagramRecv<$mach>;

            fn next_counter(seal: &::hiss::noise::DatagramSend<$mach>) -> u64 {
                seal.next_counter()
            }

            fn session_id(
                seal: &::hiss::noise::DatagramSend<$mach>,
            ) -> &::hiss::noise::SessionId {
                seal.session_id()
            }

            fn seal(
                seal: &mut ::hiss::noise::DatagramSend<$mach>,
                ad: &[u8],
                plaintext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<(u64, usize), ::hiss::noise::HandshakeError> {
                seal.encrypt_next(ad, plaintext, out)
            }

            fn open(
                open: &mut ::hiss::noise::DatagramRecv<$mach>,
                counter: u64,
                ad: &[u8],
                ciphertext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<usize, ::hiss::noise::HandshakeError> {
                open.decrypt_at(counter, ad, ciphertext, out)
            }
        }

        // slither's size arithmetic against hiss's own computed sizes, for
        // EVERY suite either macro declares. Three things ride on this pair:
        //
        //  * a hiss change to the point encoding or the tag size turns the
        //    BUILD red in every suite, not one golden test in one suite;
        //  * `MSG1_PAYLOAD_LEN` is spelled `[12]` in the token block above
        //    because `hiss::noise!` takes a literal there. This is what
        //    ties that literal to `constants::MSG1_PAYLOAD_LEN`: disagree,
        //    and `MSG1_LEN` no longer equals the machine's `MSG1_SIZE`;
        //  * on a `channel_psk!` suite it is also what pins "the `psk`
        //    token puts no bytes on the wire" — the derivation above has
        //    no psk term at all, so if hiss ever gave one a wire cost,
        //    this equality would fail.
        const _: () = assert!(
            <$name as $crate::packet::Channel>::MSG1_LEN == $mach::MSG1_SIZE,
            "slither's §2.3 MSG1_LEN disagrees with hiss's computed MSG1_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::packet::Channel>::MSG2_LEN == $mach::MSG2_SIZE,
            "slither's §2.3 MSG2_LEN disagrees with hiss's computed MSG2_SIZE"
        );

        // Neither DH handshake packet may exceed one datagram (the KEM
        // family's handshake is fragmented, checked in `kem_suite.rs`).
        const _: () = assert!(
            <$name as $crate::packet::Channel>::INIT_PACKET_LEN
                <= $crate::constants::MAX_DATAGRAM
        );
        const _: () = assert!(
            <$name as $crate::packet::Channel>::RESP_PACKET_LEN
                <= $crate::constants::MAX_DATAGRAM
        );
    };
}

/// `write_message_1`'s per-pattern argument list. Not public API.
///
/// The `IK` arm drops `$psk` on the floor — it is `&()`. The `psk` arm
/// passes it **before** the payload, which is hiss's own order: the
/// generated parameter list is built per token, and a declared payload's
/// tail is appended last.
#[doc(hidden)]
#[macro_export]
macro_rules! __channel_write_msg1 {
    (no_psk, $state:expr, $key:expr, $psk:expr, $payload:expr) => {{
        // Not merely a discard: the annotation makes `kind = no_psk`
        // *mean* `Psk = ()` at compile time, so a caller that paired
        // `no_psk` with a real key type fails the build here rather than
        // silently ignoring a PSK it was handed.
        let _: &() = $psk;
        $state.write_message_1($key, $payload)
    }};
    (psk, $state:expr, $key:expr, $psk:expr, $payload:expr) => {
        $state.write_message_1($key, $psk, $payload)
    };
}

/// The mid-state's `complete()` per pattern. Not public API.
///
/// On `IKpsk1` this is where the pre-shared key is mixed — after the
/// claimed static is already in hand, which is the ordering the whole
/// pattern exists for.
#[doc(hidden)]
#[macro_export]
macro_rules! __channel_complete {
    (no_psk, $mid:expr, $psk:expr) => {{
        let _: &() = $psk;
        $mid.complete()
    }};
    (psk, $mid:expr, $psk:expr) => {
        $mid.complete($psk)
    };
}

// ═══════════════════════════════════════════════════════════════════════
// The reference suite
// ═══════════════════════════════════════════════════════════════════════

crate::channel! {
    /// slither's reference suite: `P256 / ChaChaPoly / Blake2b`, whose
    /// Noise protocol name is `Noise_IK_P256_ChaChaPoly_BLAKE2b`. The
    /// crate's own tests and test vectors use it.
    ///
    /// Declared with [`crate::channel!`], as any consumer would declare a
    /// suite.
    pub ReferenceSuite<P256, ChaChaPoly, Blake2b>;
}

// ── The reference suite against the constants ──────────────────────────
//
// The bridge between the macro's derivation and the literals
// `constants.rs` carries. `constants.rs` also pins `STATIC_PUBLIC_LEN`
// against `P256::PUBLIC_KEY_SIZE` directly, which keeps it
// self-contained.
const _: () =
    assert!(<ReferenceSuite as Channel>::STATIC_PUBLIC_LEN == constants::STATIC_PUBLIC_LEN);
const _: () = assert!(<ReferenceSuite as Channel>::AEAD_TAG_LEN == constants::AEAD_TAG_LEN);
const _: () = assert!(<ReferenceSuite as Channel>::MSG1_LEN == constants::IK_MSG1_LEN);
const _: () = assert!(<ReferenceSuite as Channel>::MSG2_LEN == constants::IK_MSG2_LEN);
const _: () = assert!(<ReferenceSuite as Channel>::INIT_PACKET_LEN == constants::INIT_PACKET_LEN);
const _: () = assert!(<ReferenceSuite as Channel>::RESP_PACKET_LEN == constants::RESP_PACKET_LEN);
