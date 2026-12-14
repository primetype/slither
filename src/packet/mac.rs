//! mac1: the cheap reject gate on handshake packets
//! (`docs/spec/02-mac1.md` MAC-1 to MAC-4).
//!
//! ```text
//! key  = BLAKE2b-256(MAC1_LABEL ‖ recipient_static_canonical)
//! mac1 = keyed-BLAKE2b-128(key, all packet bytes preceding the tag)
//! ```
//!
//! **Both BLAKE2b invocations are plain**: no salt, no personalisation,
//! matching WireGuard's plain keyed BLAKE2s. Domain
//! separation is by **concatenation**: [`MAC1_LABEL`] is a prefix on the
//! key preimage, never the primitive's personalisation parameter. The key
//! preimage is `MAC1_LABEL.len() + STATIC_PUBLIC_LEN` = 12 + 65 = 77 bytes
//! on the reference suite (P-256).
//!
//! `recipient_static_canonical` is the **recipient's** static key in its
//! canonical encoding (`docs/spec/03-noise.md` NZ-2): on a HandshakeInit
//! or INIT_FRAG the responder's, on a HandshakeResp or RESP_FRAG the
//! initiator's.
//!
//! mac1 is verified **before any curve, DH, decapsulation or AEAD work**
//! (MAC-3): a garbage flood, a wrong-key packet or a packet from a suite on
//! another curve dies at one keyed hash and never reaches the key
//! provider. A packet from a sibling suite on the same curve is mac1-valid
//! (the key preimage carries no suite) and fails at the first AEAD open.
//! Data packets carry no mac1.
//!
//! # The one raw primitive
//!
//! This module takes BLAKE2b from `cryptoxide` **directly**, which is the
//! single exception to "every Noise/curve operation flows through hiss":
//! mac1 is a keyed hash, not session cryptography. Its key is derived from
//! public data on the DH and KEM families (MAC-4); on a first-contact
//! endpoint it is derived from the first-contact secret
//! (`docs/spec/16-first-contact.md` FX-6) and is secret, so that key type
//! compares in constant time and erases itself. It must not become two
//! exceptions. In particular **no `hiss::noise` hash
//! type appears here**, because that would silently make mac1 follow the
//! suite's `Hash`: mac1 is fixed keyed-BLAKE2b for every suite.

use cryptoxide::hashing::blake2b::Blake2b;

use crate::constants;

/// A mac1 key: `BLAKE2b-256(MAC1_LABEL ‖ recipient_static_canonical)`.
///
/// **Not secret** (`docs/spec/02-mac1.md` MAC-4). Anyone holding the recipient's public static can
/// compute it and mint mac1-valid packets; mac1 is an anti-amplification
/// and cheap-reject gate, and the real authentication is the Noise
/// handshake underneath. There is deliberately no `Zeroize` and no `Drop`
/// impl: either would imply a security property mac1 explicitly does not
/// have. The first-contact key is a separate type, `FxMac1Key`, which is
/// secret.
///
/// # Why a key type rather than a free function
///
/// The derivation happens **once per static**, not once per packet, and
/// the type is what makes that the easy thing to write. On the receive
/// path the recipient is always us, so the key is a constant of the
/// endpoint; on the send path it is a constant of the peer. A garbage
/// flood must cost one keyed hash, not a hash plus a key derivation,
/// and a free function keyed by a public key hands
/// every caller the chance to re-derive per packet, which nothing would
/// ever notice.
#[derive(Clone)]
pub(crate) struct Mac1Key([u8; 32]);

impl Mac1Key {
    /// Derive from the recipient's canonical static encoding: for a DH
    /// suite, the `as_ref()` octets of the recipient's `Curve::PublicKey`.
    ///
    /// Plain BLAKE2b-256 over `MAC1_LABEL ‖ static_canonical`; the two
    /// `update` calls are one hash over the concatenation.
    pub(crate) fn derive(static_canonical: &[u8]) -> Self {
        Self(
            Blake2b::<256>::new()
                .update(constants::MAC1_LABEL)
                .update(static_canonical)
                .finalize(),
        )
    }

    /// The 16-byte tag over `preimage`, every packet byte preceding the
    /// tag. With exact packet lengths that is `[0, 180)` for a P-256
    /// HandshakeInit and `[0, 91)` for a P-256 HandshakeResp.
    ///
    /// Plain keyed BLAKE2b-128. `finalize_at`, not `finalize`: cryptoxide
    /// emits the array-returning `finalize` for 224/256/384/512 only, so a
    /// 128-bit context writes into a caller-owned buffer.
    pub(crate) fn tag(&self, preimage: &[u8]) -> [u8; constants::MAC1_LEN] {
        let mut tag = [0u8; constants::MAC1_LEN];
        Blake2b::<128>::new_keyed(&self.0)
            .update(preimage)
            .finalize_at(&mut tag);
        tag
    }

    /// `true` iff `candidate` is the mac1 of `preimage` under this key.
    ///
    /// The comparison folds the whole difference before testing it.
    /// Constant time is **not required** here (the key is derived from
    /// public data, so a timing leak reveals nothing an attacker cannot
    /// already compute); it is written this way anyway so that no reader
    /// has to check that claim. The first-contact key is a separate type,
    /// `FxMac1Key`, which is secret.
    pub(crate) fn verify(&self, preimage: &[u8], candidate: &[u8]) -> bool {
        if candidate.len() != constants::MAC1_LEN {
            return false;
        }

        let expected = self.tag(preimage);
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(candidate) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

// `Blake2b::<128>` above takes its output width as a const-generic
// *literal*, which is the one place `MAC1_LEN` could drift from the
// primitive that produces it: `finalize_at` checks the buffer length at
// run time, and a run-time panic in the DoS gate is not a failure mode
// worth having. This makes the disagreement a build failure instead.
// (`Mac1Key::derive` needs no such tie: `Blake2b::<256>::finalize` returns
// `[u8; 32]`, and the field's type is that array. `FxMac1Key::derive` writes
// with `finalize_at`, so the second assertion ties its array to the width.)
const _: () = assert!(constants::MAC1_LEN * 8 == 128);
#[cfg(feature = "first-contact")]
const _: () = assert!(::core::mem::size_of::<FxMac1Key>() * 8 == 256);

/// The first-contact mac1 key: `BLAKE2b-256(FX_MAC1_LABEL ‖ secret)`
/// (`docs/spec/16-first-contact.md` FX-6).
///
/// **Secret**, unlike [`Mac1Key`]: anyone holding it can mint fragments a
/// first-contact endpoint accepts, and it is one hash away from the secret
/// itself. So it differs from `Mac1Key` in four ways, each a requirement:
///
/// * the tag is compared in **constant time** (FX-6(5)): [`verify`]
///   folds every byte with no early exit;
/// * it **erases itself** on drop (FX-12(3)): the 32 bytes are overwritten
///   with volatile writes, not only released;
/// * it is **neither `Clone` nor `Copy`**, so there is no clone a caller
///   can forget to erase;
/// * its `Debug` prints no key byte.
///
/// The two BLAKE2b calls are plain, as for `Mac1Key` (FX-6(1)): mac1 does
/// not follow the suite's hash. One key serves a whole window, all four
/// first-contact packet types and both directions (FX-6(2)).
///
/// [`verify`]: FxMac1Key::verify
#[cfg(feature = "first-contact")]
pub(crate) struct FxMac1Key([u8; 32]);

#[cfg(feature = "first-contact")]
// Used by the first-contact cores.
#[cfg_attr(not(test), allow(dead_code))]
impl FxMac1Key {
    /// Derive from the first-contact secret: plain BLAKE2b-256 over
    /// `FX_MAC1_LABEL ‖ secret`, a 58-byte input; the two `update` calls are
    /// one hash over the concatenation.
    ///
    /// The digest is written straight into the key's own array with
    /// `finalize_at`: `finalize` would return it by value first, leaving a
    /// copy in a temporary that nothing erases (FX-12(3)).
    pub(crate) fn derive(secret: &hiss::psk::Psk) -> Self {
        let mut key = Self([0u8; 32]);
        Blake2b::<256>::new()
            .update(constants::first_contact::FX_MAC1_LABEL)
            .update(secret.as_bytes())
            .finalize_at(&mut key.0);
        key
    }

    /// The 16-byte tag over `preimage`, every datagram byte preceding the
    /// tag (FX-6(3)): plain keyed BLAKE2b-128, as [`Mac1Key::tag`].
    pub(crate) fn tag(&self, preimage: &[u8]) -> [u8; constants::MAC1_LEN] {
        let mut tag = [0u8; constants::MAC1_LEN];
        Blake2b::<128>::new_keyed(&self.0)
            .update(preimage)
            .finalize_at(&mut tag);
        tag
    }

    /// `true` iff `candidate` is the mac1 of `preimage` under this key.
    ///
    /// **Constant time in the tag's contents** (FX-6(5)): the length is
    /// checked first (a length is public: the gate has already fixed it),
    /// then every byte's difference is folded into one byte with no early
    /// exit, and that byte passes through `core::hint::black_box` before it
    /// is tested, so the fold cannot be turned into a byte-by-byte
    /// comparison.
    pub(crate) fn verify(&self, preimage: &[u8], candidate: &[u8]) -> bool {
        if candidate.len() != constants::MAC1_LEN {
            return false;
        }

        let expected = self.tag(preimage);
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(candidate) {
            diff |= a ^ b;
        }
        ::core::hint::black_box(diff) == 0
    }
}

#[cfg(feature = "first-contact")]
impl Drop for FxMac1Key {
    /// Overwrite the key in memory (FX-12(3)). A copy inside BLAKE2b's own
    /// state is released when cryptoxide releases it.
    fn drop(&mut self) {
        hiss::zeroize::zeroize_array(&mut self.0);
    }
}

#[cfg(feature = "first-contact")]
impl ::core::fmt::Debug for FxMac1Key {
    /// Prints the type's name only: no byte of the key.
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.write_str("FxMac1Key(..)")
    }
}
