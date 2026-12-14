//! The wire: packet headers, mac1, the message-1 payload codec, the
//! pre-AEAD gate, and the handshake suite a user declares.
//!
//! Public here are the suite traits and macros' targets: [`Channel`],
//! [`SessionKeys`], [`Handshake`], [`HandshakeSteps`] and
//! [`ReferenceSuite`]. A user declares a suite with [`crate::channel!`],
//! [`crate::channel_psk!`], [`crate::kem_channel!`] or
//! [`crate::kem_channel_psk!`]; see [`suite`] for what a declaration looks
//! like. Headers, mac1, payloads, fragments and the gate are crate-internal:
//! no public API exposes a header.
//!
//! Nothing here drives a handshake, holds a key, opens a session, or reads
//! a clock. No DH is performed, no index is minted, no timestamp guard is
//! consulted, no frame is parsed.
//!
//! [`Handshake`] declares the shape of hiss's handshake state machine and
//! [`HandshakeSteps`] its transitions, so that the suite-generic endpoint
//! core can call transitions that `hiss::noise!` emits as inherent methods
//! on generated types. The suite macros stamp both impls in the caller's
//! module, beside the caller's own handshake type. When each step runs,
//! what is kept between steps and what a rejection costs is decided by the
//! endpoint core.
//!
//! # The gate is the crate's only silent-drop tier
//!
//! A datagram longer than [`MAX_DATAGRAM`](crate::constants::MAX_DATAGRAM),
//! outside its type's accepted length, or bearing an unknown type or
//! version is **silently dropped before any further work**
//! (`docs/spec/01-packets.md` PKT-1). A packet that fails here may be
//! corruption, so nothing is signalled. A packet that passes the AEAD and
//! then fails structurally is a peer bug or an attack, and gets a
//! signalled death.
//!
//! "Silently" is complete: no error, no `tracing` event, no counter. The
//! crate's `tracing` targets are a fixed, documented set
//! (`docs/integrating.md` INT-9), and the gate is not among them; adding a
//! drop event or counter here would change that set.

pub mod handshake;
pub mod suite;

pub(crate) mod header;
pub(crate) mod mac;
pub(crate) mod payload;

// The KEM packet family and its handshake support: crate-private, never
// called from the DH path. A KEM suite implements the same public traits a
// DH suite does (`Channel`, `SessionKeys`, `Handshake`, `HandshakeSteps<P>`);
// `kem_handshake` keeps only type aliases and a test-only alias trait. The
// items the KEM macros name in the caller's crate are re-exported below,
// `#[doc(hidden)]`.
pub(crate) mod fragment;
pub(crate) mod kem_gate;
pub(crate) mod kem_handshake;
pub(crate) mod kem_suite;

// The first-contact profile's wire: crate-private, behind its feature, and
// never called from the DH or KEM paths.
#[cfg(feature = "first-contact")]
// Used by the first-contact cores.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod first_contact;

#[cfg(test)]
mod golden_vectors;
#[cfg(test)]
mod kem_seam_tests;
#[cfg(test)]
mod kem_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_step_trait;

use packtool::{Packed, View};

use crate::constants;

// The wire types are crate-internal: no public API exposes a header, a
// mac1 key or a payload codec. Widening later is not a breaking change;
// narrowing would be.
pub(crate) use self::header::{DataHeader, InitHeader, RespHeader};
pub(crate) use self::{mac::Mac1Key, payload::Msg1Payload};

pub use self::handshake::{
    ByFamily, ClaimedPayloadByFamily, ClaimedStaticByFamily, Handshake, HandshakeSteps, Never,
    ResponderEndByFamily, SessionKeys,
};
#[doc(hidden)]
pub use self::suite::DhOnlyOf;
#[doc(hidden)]
pub use self::suite::FamilyKind;
#[doc(hidden)]
pub use self::suite::KemOnlyOf;
pub use self::suite::{Channel, ReferenceSuite};
// Macro plumbing for `kem_channel!` / `kem_channel_psk!`: their expansion
// names these in the caller's crate. Not public API.
#[doc(hidden)]
pub use self::fragment::{chunk_len, frag_count};
#[doc(hidden)]
pub use self::kem_suite::KemChannel;

/// A datagram that survived the pre-AEAD gate ([`classify`]).
///
/// Borrowed throughout: every slice points into the caller's datagram, so
/// the gate allocates nothing and copies nothing. It is the cheapest thing
/// in the crate and must stay that way.
///
/// **`ad` and `preimage` are the received bytes, verbatim.** The AEAD
/// associated data is the 14 header bytes as received
/// (`docs/spec/01-packets.md` PKT-5) and mac1's preimage is every packet
/// byte before the tag (`docs/spec/02-mac1.md` MAC-2); both are taken as
/// subslices rather than rebuilt by re-encoding a decoded header, so a
/// future encoding change cannot make them diverge from what was received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inbound<'a> {
    /// A HandshakeInit of exactly the suite's init datagram length.
    Init {
        /// The decoded 6-byte header.
        header: InitHeader,
        /// hiss's IK msg1, between the header and mac1.
        msg1: &'a [u8],
        /// mac1's preimage: the datagram less its trailing
        /// [`MAC1_LEN`](crate::constants::MAC1_LEN) bytes — header **and**
        /// msg1, tag excluded.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here: mac1 is a separate
        /// step on a separate key, and this function must stay usable by a
        /// caller that holds no static at all.
        mac1: &'a [u8],
    },
    /// A HandshakeResp of exactly the suite's response datagram length.
    Resp {
        /// The decoded 10-byte header.
        header: RespHeader,
        /// hiss's IK msg2, between the header and mac1.
        msg2: &'a [u8],
        /// mac1's preimage: the datagram less its trailing
        /// [`MAC1_LEN`](crate::constants::MAC1_LEN) bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag.
        mac1: &'a [u8],
    },
    /// A Data packet, `DATA_HEADER_LEN + AEAD_TAG_LEN ..= MAX_DATAGRAM`
    /// bytes. Carries no mac1: the protocol defines none on the data path.
    Data {
        /// The decoded 14-byte header.
        header: DataHeader,
        /// The AEAD associated data: the leading
        /// [`DATA_HEADER_LEN`](crate::constants::DATA_HEADER_LEN) bytes of
        /// the datagram, verbatim.
        ad: &'a [u8],
        /// The sealed plaintext with its trailing tag. At least
        /// [`AEAD_TAG_LEN`](crate::constants::AEAD_TAG_LEN) bytes; exactly
        /// that for an empty-plaintext keepalive.
        ciphertext: &'a [u8],
    },
}

/// The pre-AEAD gate for a DH suite: classify a received datagram, or
/// drop it (`docs/spec/01-packets.md` PKT-1).
///
/// `None` **is** the drop. It is not an error, it is not traced, it is not
/// counted, and it never reaches the application (see the module docs).
/// The error type deliberately has no variant for it: a drop reason
/// returned to a caller invites the caller to act on it, and nothing
/// should.
///
/// Generic over the suite because the handshake datagram lengths are
/// per-suite while the headers and caps are not. There is no suite byte on
/// the wire: the gate asks only "is this the length my suite says it is".
/// A packet from a suite on another curve dies here or at mac1, like
/// garbage; one from a suite on the same curve passes both and dies at the
/// first AEAD open of the handshake. A KEM suite (whose handshake uses
/// fragment packets, gated elsewhere) gets `None` for both handshake types.
///
/// # Order
///
/// Size cap, the two-byte minimum, the type byte, the version byte, then
/// the type's length rule. The type is read before the length is tested
/// because the accepted length is a property *of the type*.
pub(crate) fn classify<C: Channel>(dgram: &[u8]) -> Option<Inbound<'_>> {
    // 1. Oversize. Type-independent, so it comes first.
    if dgram.len() > constants::MAX_DATAGRAM {
        return None;
    }

    // 2. Too short to read the type and version every packet starts with.
    if dgram.len() < 2 {
        return None;
    }

    // 3. The type byte. Reserved `0x04` and `0x05`, the KEM fragment types
    //    `0x06`/`0x07` and every other value die here on the same path as
    //    an unknown type: nothing is logged, nothing is answered.
    let packet_type = dgram[0];
    if !matches!(
        packet_type,
        constants::PKT_HANDSHAKE_INIT | constants::PKT_HANDSHAKE_RESP | constants::PKT_DATA
    ) {
        return None;
    }

    // 4. The version byte. There is no negotiation, ever.
    if dgram[1] != constants::VERSION {
        return None;
    }

    // 5. Length, per the type: exact for the two fixed-size handshake
    //    types, a range for Data.
    match packet_type {
        constants::PKT_HANDSHAKE_INIT => {
            // KEM arm, built by slice S4. A KEM suite has no classical
            // initiation packet, so the family check is the drop: the gate
            // never reads a KEM suite's placeholder `INIT_PACKET_LEN`.
            if <C::Family as FamilyKind>::IS_KEM {
                return None;
            }
            let init_packet_len = C::INIT_DATAGRAM_LEN?;
            if dgram.len() != init_packet_len {
                return None;
            }

            let (preimage, mac1) = dgram.split_at(dgram.len() - constants::MAC1_LEN);
            let header = unpack::<InitHeader>(&preimage[..constants::INIT_HEADER_LEN])?;

            Some(Inbound::Init {
                header,
                msg1: &preimage[constants::INIT_HEADER_LEN..],
                preimage,
                mac1,
            })
        }

        constants::PKT_HANDSHAKE_RESP => {
            // KEM arm, built by slice S6. A KEM suite has no classical
            // response packet, so the family check is the drop: the gate
            // never reads a KEM suite's placeholder `RESP_PACKET_LEN`.
            if <C::Family as FamilyKind>::IS_KEM {
                return None;
            }
            let resp_packet_len = C::RESP_DATAGRAM_LEN?;
            if dgram.len() != resp_packet_len {
                return None;
            }

            let (preimage, mac1) = dgram.split_at(dgram.len() - constants::MAC1_LEN);
            let header = unpack::<RespHeader>(&preimage[..constants::RESP_HEADER_LEN])?;

            Some(Inbound::Resp {
                header,
                msg2: &preimage[constants::RESP_HEADER_LEN..],
                preimage,
                mac1,
            })
        }

        constants::PKT_DATA => {
            // The Data length rule, shared with `classify_data`.
            data_row(dgram)
        }

        // Unreachable: step 3 admitted exactly the three arms above.
        // Written as a drop rather than an `unreachable!()` because a
        // panic in the DoS gate is a worse failure than a dropped packet.
        _ => None,
    }
}

/// Decode a fixed-size packtool header out of an exactly-sized slice.
///
/// The `Err` is a length error only, and the gate has already excluded it,
/// so this never fails in practice — it is still written as a drop rather
/// than an `unwrap`, for the same reason as the `_` arm above.
fn unpack<T: Packed>(bytes: &[u8]) -> Option<T> {
    View::<'_, T>::try_from_slice(bytes).ok().map(View::unpack)
}

/// `classify` restricted to Data packets, for the connection core, which
/// acts on nothing else and so needs no suite (no `Channel`). Same gate
/// order as `classify`: size cap, the two-byte minimum, the type byte
/// (anything but `PKT_DATA` is `None`; the connection core drops `Init`
/// and `Resp` identically), the version byte, then the Data length rule,
/// which both functions take from [`data_row`].
pub(crate) fn classify_data(dgram: &[u8]) -> Option<Inbound<'_>> {
    if dgram.len() > constants::MAX_DATAGRAM {
        return None;
    }
    if dgram.len() < 2 {
        return None;
    }
    if dgram[0] != constants::PKT_DATA {
        return None;
    }
    if dgram[1] != constants::VERSION {
        return None;
    }
    data_row(dgram)
}

/// The Data length rule, once: the caller has checked the size cap, the
/// type byte and the version.
fn data_row(dgram: &[u8]) -> Option<Inbound<'_>> {
    // An empty-plaintext keepalive is exactly this minimum: a
    // tag-only ciphertext. It is not special-cased here — it is an
    // ordinary Data packet that happens to be the shortest one,
    // and telling it apart is post-AEAD work.
    if dgram.len() < constants::DATA_HEADER_LEN + constants::AEAD_TAG_LEN {
        return None;
    }

    let (ad, ciphertext) = dgram.split_at(constants::DATA_HEADER_LEN);
    let header = unpack::<DataHeader>(ad)?;

    Some(Inbound::Data {
        header,
        ad,
        ciphertext,
    })
}
