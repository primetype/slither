//! The first-contact wire (`docs/spec/16-first-contact.md` FX-2, FX-4,
//! FX-5, FX-6): the four fragment headers, the receive gate by role, the
//! framer, and the context with the prologue it yields.
//!
//! ```text
//! FX1_FRAG: type(1)=0x08 ‖ version(1) ‖ sender_index(4) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
//! FX2_FRAG: type(1)=0x09 ‖ version(1) ‖ sender_index(4) ‖ receiver_index(4) ‖ frag_index(1)
//!           ‖ chunk ‖ mac1(16)
//! FX3_FRAG: type(1)=0x0a ‖ … the FX2_FRAG shape
//! FX4_FRAG: type(1)=0x0b ‖ … the FX2_FRAG shape
//! ```
//!
//! `FX1_FRAG` has the KEM family's `INIT_FRAG` shape (header 7 bytes,
//! overhead 23) and the other three its `RESP_FRAG` shape (header 11,
//! overhead 27). A message is split by the same near-equal rule as a KEM
//! message ([`frag_count`], [`chunk_len`], [`chunk_offset`]); each fragment
//! carries its own mac1, keyed on the window's secret ([`FxMac1Key`]).
//!
//! The headers are `#[derive(Packed)]` with plain integer fields, as
//! [`super::fragment`]'s are: packtool packs little-endian, so the derive is
//! the encoder and no conversion is written here.
//!
//! # The gate
//!
//! A first-contact endpoint has its own gate, [`classify_fx`]: the five
//! checks of PKT-1 in order, with the admitted types fixed by the role
//! (FX-4(4)). A responder admits `FX1_FRAG`, `FX3_FRAG` and Data; an
//! initiator `FX2_FRAG`, `FX4_FRAG` and Data. Every fragment has exactly one
//! legal length per (type, `frag_index`) on its suite's parameter set. The
//! released gates, [`classify`](super::classify) and
//! [`classify_kem`](super::kem_gate::classify_kem), are not touched and
//! drop `0x08` to `0x0b` as unknown types (FX-1(4)).
//!
//! "Silent" is complete, as for the other gates: no error, no `tracing`
//! event, no counter. mac1 is not verified here; the core verifies it on
//! its own key before it buffers a fragment (FX-6(4)).
//!
//! # No panic for any suite
//!
//! [`first_contact_channel!`](crate::first_contact_channel) checks each
//! message's fragment count (1 to 8) at compile time, but the functions
//! here do not rely on it: a count of 0 or above 8 answers `None`, and every
//! slice is taken with a checked accessor.
//!
//! **Crate-private.** No item here is `pub`.

use hiss::psk::Psk;
use packtool::{Packed, Packet};

use super::fragment::{chunk_len, chunk_offset, frag_count};
use super::mac::FxMac1Key;
use super::{Inbound, classify_data, unpack};
use crate::constants::{self, first_contact as fx, kem};
use crate::first_contact::FirstContactSuite;

/// The most fragments of one first-contact message: the reassembly tables
/// keep one bit per fragment in a `u8`.
const MAX_FRAGS: usize = 8;

// ═══════════════════════════════════════════════════════════════════════
// Headers
// ═══════════════════════════════════════════════════════════════════════

/// `FX1_FRAG` header: `type(1) ‖ version(1) ‖ sender_index(4) ‖
/// frag_index(1)`, 7 bytes, the `INIT_FRAG` shape (FX-4).
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FxInitHeader {
    /// `PKT_FX1_FRAG`. Private: a settable packet-type field is a struct
    /// literal away from a packet that lies about what it is.
    packet_type: u8,
    /// `VERSION`. Private, for the same reason.
    version: u8,
    /// The initiator's index `i` for its current attempt, the same on every
    /// fragment of one message (FX-4(1)). Little-endian on the wire.
    pub(crate) sender_index: u32,
    /// This fragment's position, `0 ..= count − 1` (FX-4(2)).
    pub(crate) frag_index: u8,
}

impl FxInitHeader {
    /// The `FX1_FRAG` header: the only way to build one. The type and
    /// version bytes come from [`crate::constants`].
    pub(crate) const fn fx1(sender_index: u32, frag_index: u8) -> Self {
        Self {
            packet_type: fx::PKT_FX1_FRAG,
            version: constants::VERSION,
            sender_index,
            frag_index,
        }
    }
}

/// `FX2_FRAG`, `FX3_FRAG` and `FX4_FRAG` header: `type(1) ‖ version(1) ‖
/// sender_index(4) ‖ receiver_index(4) ‖ frag_index(1)`, 11 bytes, the
/// `RESP_FRAG` shape (FX-4).
///
/// `sender_index` is always the sender's own index and `receiver_index`
/// the peer's (FX-4(1)): on `FX2_FRAG` and `FX4_FRAG` the responder's `r`
/// then the initiator's `i`; on `FX3_FRAG` `i` then `r`.
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FxRespHeader {
    /// `PKT_FX2_FRAG`, `PKT_FX3_FRAG` or `PKT_FX4_FRAG`. Private.
    packet_type: u8,
    /// `VERSION`. Private.
    version: u8,
    /// The sender's own index — **ours** when we send it. Little-endian.
    pub(crate) sender_index: u32,
    /// The peer's index — **theirs** when we send it. Little-endian.
    pub(crate) receiver_index: u32,
    /// This fragment's position, `0 ..= count − 1`.
    pub(crate) frag_index: u8,
}

impl FxRespHeader {
    const fn with_type(
        packet_type: u8,
        sender_index: u32,
        receiver_index: u32,
        frag_index: u8,
    ) -> Self {
        Self {
            packet_type,
            version: constants::VERSION,
            sender_index,
            receiver_index,
            frag_index,
        }
    }

    /// The `FX2_FRAG` header: the responder's `r`, then the initiator's
    /// `i`.
    pub(crate) const fn fx2(sender_index: u32, receiver_index: u32, frag_index: u8) -> Self {
        Self::with_type(fx::PKT_FX2_FRAG, sender_index, receiver_index, frag_index)
    }

    /// The `FX3_FRAG` header: the initiator's `i`, then the responder's
    /// `r`.
    pub(crate) const fn fx3(sender_index: u32, receiver_index: u32, frag_index: u8) -> Self {
        Self::with_type(fx::PKT_FX3_FRAG, sender_index, receiver_index, frag_index)
    }

    /// The `FX4_FRAG` header: the responder's `r`, then the initiator's
    /// `i`.
    pub(crate) const fn fx4(sender_index: u32, receiver_index: u32, frag_index: u8) -> Self {
        Self::with_type(fx::PKT_FX4_FRAG, sender_index, receiver_index, frag_index)
    }
}

// packtool's layout is the one source of each header's size; these tie it
// to the KEM fragment header lengths whose shapes FX-4 reuses.
const _: () = assert!(<FxInitHeader as Packed>::SIZE == kem::INIT_FRAG_HEADER_LEN);
const _: () = assert!(<FxRespHeader as Packed>::SIZE == kem::RESP_FRAG_HEADER_LEN);

// ═══════════════════════════════════════════════════════════════════════
// Roles, kinds and lengths
// ═══════════════════════════════════════════════════════════════════════

/// Which side of a first-contact handshake an endpoint takes. It fixes the
/// packet types the gate admits (FX-4(4)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FxRole {
    /// Admits `FX1_FRAG`, `FX3_FRAG` and Data.
    Responder,
    /// Admits `FX2_FRAG`, `FX4_FRAG` and Data.
    Initiator,
}

/// The message a [`frame_fx`] call frames. It fixes the type byte, the
/// header (7 bytes for [`Fx1`](FxKind::Fx1), 11 otherwise) and the overhead
/// (23 or 27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FxKind {
    /// Message 1, initiator to responder: `FX1_FRAG`.
    Fx1,
    /// Message 2, responder to initiator: `FX2_FRAG`.
    Fx2,
    /// Message 3, initiator to responder: `FX3_FRAG`.
    Fx3,
    /// Message 4, responder to initiator: `FX4_FRAG`.
    Fx4,
}

impl FxKind {
    /// The header's length: 7 for `FX1_FRAG`, 11 for the other three.
    pub(crate) const fn header_len(self) -> usize {
        match self {
            Self::Fx1 => kem::INIT_FRAG_HEADER_LEN,
            Self::Fx2 | Self::Fx3 | Self::Fx4 => kem::RESP_FRAG_HEADER_LEN,
        }
    }

    /// The bytes a fragment adds around its chunk, header and mac1: 23 for
    /// `FX1_FRAG`, 27 for the other three (FX-5(1)).
    pub(crate) const fn overhead(self) -> usize {
        match self {
            Self::Fx1 => kem::INIT_FRAG_OVERHEAD,
            Self::Fx2 | Self::Fx3 | Self::Fx4 => kem::RESP_FRAG_OVERHEAD,
        }
    }

    /// The message's length on suite `F`.
    pub(crate) const fn msg_len<F: FirstContactSuite>(self) -> usize {
        match self {
            Self::Fx1 => F::MSG1_LEN,
            Self::Fx2 => F::MSG2_LEN,
            Self::Fx3 => F::MSG3_LEN,
            Self::Fx4 => F::MSG4_LEN,
        }
    }
}

/// The message's fragment count, or `None` when it is outside 1 to 8.
fn fx_frag_count(msg_len: usize, overhead: usize) -> Option<usize> {
    let count = frag_count(msg_len, overhead);
    (1..=MAX_FRAGS).contains(&count).then_some(count)
}

/// The exact datagram length of fragment `index` of a `msg_len`-byte message
/// sent with `overhead` bytes of header and mac1: its chunk plus the
/// overhead (FX-5(1)).
///
/// `None` for an index at or above the count, which is the one fragment
/// index bound of the gate, and for a count outside 1 to 8. Never panics.
pub(crate) fn fx_frag_len(msg_len: usize, overhead: usize, index: usize) -> Option<usize> {
    let count = fx_frag_count(msg_len, overhead)?;
    if index >= count {
        return None;
    }
    chunk_len(msg_len, count, index).checked_add(overhead)
}

// ═══════════════════════════════════════════════════════════════════════
// The gate
// ═══════════════════════════════════════════════════════════════════════

/// A datagram that survived a first-contact endpoint's gate
/// ([`classify_fx`]).
///
/// Borrowed throughout: every slice points into the caller's datagram.
/// `preimage` is the received bytes verbatim, never a re-encode of a decoded
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FxInbound<'a> {
    /// An `FX1_FRAG` at exactly the length its `frag_index` prescribes.
    Fx1 {
        /// The decoded 7-byte header.
        header: FxInitHeader,
        /// This fragment's chunk of message 1, between the header and mac1.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing 16 bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here.
        mac1: &'a [u8],
    },
    /// An `FX2_FRAG` at exactly the length its `frag_index` prescribes.
    Fx2 {
        /// The decoded 11-byte header.
        header: FxRespHeader,
        /// This fragment's chunk of message 2.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing 16 bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here.
        mac1: &'a [u8],
    },
    /// An `FX3_FRAG` at exactly the length its `frag_index` prescribes.
    Fx3 {
        /// The decoded 11-byte header.
        header: FxRespHeader,
        /// This fragment's chunk of message 3.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing 16 bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here.
        mac1: &'a [u8],
    },
    /// An `FX4_FRAG` at exactly the length its `frag_index` prescribes.
    Fx4 {
        /// The decoded 11-byte header.
        header: FxRespHeader,
        /// This fragment's chunk of message 4.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing 16 bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here.
        mac1: &'a [u8],
    },
    /// A Data packet, exactly as [`classify_data`] admits it: the rule is
    /// the released one, called rather than written again.
    Data(Inbound<'a>),
}

/// The pre-AEAD gate of a first-contact endpoint of suite `F` in `role`:
/// classify a received datagram, or drop it (FX-4(4)).
///
/// `None` **is** the drop: no error, no trace, no counter.
///
/// # Order
///
/// PKT-1's five checks: the size cap, the two leading bytes' presence, the
/// type byte by role, the version byte, then the type's length rule. Data
/// goes to [`classify_data`], which repeats the first four checks on the
/// same bytes and applies the Data length rule. A fragment reads its
/// `frag_index` and must be exactly [`fx_frag_len`] of that index long; an
/// index at or above the count has no length and is dropped.
pub(crate) fn classify_fx<F: FirstContactSuite>(
    role: FxRole,
    dgram: &[u8],
) -> Option<FxInbound<'_>> {
    // 1. Oversize. Type-independent, so it comes first.
    if dgram.len() > constants::MAX_DATAGRAM {
        return None;
    }

    // 2. Too short to read the type and version bytes.
    let [packet_type, version, ..] = *dgram else {
        return None;
    };

    // 3. The type byte, by role. Every DH and KEM code, the reserved codes
    //    and the other role's two codes die here.
    let kind = match (role, packet_type) {
        (_, constants::PKT_DATA) => None,
        (FxRole::Responder, fx::PKT_FX1_FRAG) => Some(FxKind::Fx1),
        (FxRole::Responder, fx::PKT_FX3_FRAG) => Some(FxKind::Fx3),
        (FxRole::Initiator, fx::PKT_FX2_FRAG) => Some(FxKind::Fx2),
        (FxRole::Initiator, fx::PKT_FX4_FRAG) => Some(FxKind::Fx4),
        _ => return None,
    };

    // 4. The version byte. There is no negotiation, ever.
    if version != constants::VERSION {
        return None;
    }

    // 5. Length, per the type.
    let Some(kind) = kind else {
        // Data: the released rule, once.
        return classify_data(dgram).map(FxInbound::Data);
    };

    let header_len = kind.header_len();
    let frag_index = *dgram.get(header_len.checked_sub(1)?)?;
    let len = fx_frag_len(
        kind.msg_len::<F>(),
        kind.overhead(),
        usize::from(frag_index),
    )?;
    if dgram.len() != len {
        return None;
    }

    let (preimage, mac1) = dgram.split_at_checked(len.checked_sub(constants::MAC1_LEN)?)?;
    let chunk = preimage.get(header_len..)?;
    let header = preimage.get(..header_len)?;

    match kind {
        FxKind::Fx1 => Some(FxInbound::Fx1 {
            header: unpack::<FxInitHeader>(header)?,
            chunk,
            preimage,
            mac1,
        }),
        FxKind::Fx2 => Some(FxInbound::Fx2 {
            header: unpack::<FxRespHeader>(header)?,
            chunk,
            preimage,
            mac1,
        }),
        FxKind::Fx3 => Some(FxInbound::Fx3 {
            header: unpack::<FxRespHeader>(header)?,
            chunk,
            preimage,
            mac1,
        }),
        FxKind::Fx4 => Some(FxInbound::Fx4 {
            header: unpack::<FxRespHeader>(header)?,
            chunk,
            preimage,
            mac1,
        }),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The framer
// ═══════════════════════════════════════════════════════════════════════

/// Split a first-contact message into its fragments, in `frag_index`
/// order, each `header ‖ chunk ‖ mac1` with mac1 under `key` (FX-4, FX-5,
/// FX-6).
///
/// `sender_index` is the sender's own index and `receiver_index` the
/// peer's (FX-4(1)); for [`FxKind::Fx1`] `receiver_index` is ignored. Every
/// fragment of one message carries the same indices.
///
/// `None` iff `msg.len() != msg_len`, or the count for `msg_len` is outside
/// 1 to 8. Never panics.
///
/// mac1's preimage is the buffer built so far, every datagram byte before
/// the tag, rather than a re-encoding.
pub(crate) fn frame_fx(
    kind: FxKind,
    sender_index: u32,
    receiver_index: u32,
    msg: &[u8],
    msg_len: usize,
    key: &FxMac1Key,
) -> Option<Vec<Vec<u8>>> {
    if msg.len() != msg_len {
        return None;
    }
    let count = fx_frag_count(msg_len, kind.overhead())?;

    let mut frags = Vec::with_capacity(count);
    for index in 0..count {
        let frag_index = u8::try_from(index).ok()?;
        let start = chunk_offset(msg_len, count, index);
        let end = start.checked_add(chunk_len(msg_len, count, index))?;
        let chunk = msg.get(start..end)?;

        let mut out = Vec::with_capacity(fx_frag_len(msg_len, kind.overhead(), index)?);
        let (s, r, f) = (sender_index, receiver_index, frag_index);
        match kind {
            FxKind::Fx1 => out.extend_from_slice(Packet::pack(&FxInitHeader::fx1(s, f)).as_ref()),
            FxKind::Fx2 => {
                out.extend_from_slice(Packet::pack(&FxRespHeader::fx2(s, r, f)).as_ref())
            }
            FxKind::Fx3 => {
                out.extend_from_slice(Packet::pack(&FxRespHeader::fx3(s, r, f)).as_ref())
            }
            FxKind::Fx4 => {
                out.extend_from_slice(Packet::pack(&FxRespHeader::fx4(s, r, f)).as_ref())
            }
        }
        out.extend_from_slice(chunk);
        let tag = key.tag(&out);
        out.extend_from_slice(&tag);
        frags.push(out);
    }
    Some(frags)
}

// ═══════════════════════════════════════════════════════════════════════
// Context and prologue
// ═══════════════════════════════════════════════════════════════════════

/// Why a context was refused locally (FX-2(3)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContextError {
    /// The context is empty.
    Empty,
    /// The context is longer than `FX_CONTEXT_MAX` (255) bytes.
    TooLong,
    /// The context contains the 32 secret bytes as a contiguous run.
    ContainsSecret,
}

/// A context checked against FX-2(3): 1 to 255 bytes that do not contain
/// the secret. It yields the handshake's prologue (FX-2(4)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FxContext {
    /// The context's length, which the prologue carries in one byte.
    len: u8,
    /// The context bytes, as the application supplied them.
    context: Vec<u8>,
}

impl FxContext {
    /// Check `context` against `secret`: an empty context, one longer than
    /// 255 bytes and one that contains the 32 secret bytes as a contiguous
    /// run are refused, in that order.
    ///
    /// The search for the secret visits every window and folds each
    /// comparison, with no early exit in the source. Constant time is not
    /// required here: the check runs once, locally, on a context the
    /// application supplies, before anything is sent.
    pub(crate) fn new(context: &[u8], secret: &Psk) -> Result<Self, ContextError> {
        if context.is_empty() {
            return Err(ContextError::Empty);
        }
        if context.len() > fx::FX_CONTEXT_MAX {
            return Err(ContextError::TooLong);
        }
        let Ok(len) = u8::try_from(context.len()) else {
            return Err(ContextError::TooLong);
        };

        let secret = secret.as_bytes();
        let mut found = false;
        for window in context.windows(secret.len()) {
            let mut diff = 0u8;
            for (a, b) in window.iter().zip(secret) {
                diff |= a ^ b;
            }
            found |= ::core::hint::black_box(diff) == 0;
        }
        if found {
            return Err(ContextError::ContainsSecret);
        }

        Ok(Self {
            len,
            context: context.to_vec(),
        })
    }

    /// The prologue: `PROLOGUE(8) ‖ len(1) ‖ context(len)`, 10 to 264 bytes
    /// (FX-2(4)). For the context `b"abc"` it is the 12 bytes
    /// `736c69746865720103616263`.
    pub(crate) fn prologue(&self) -> Vec<u8> {
        let mut prologue = Vec::with_capacity(constants::PROLOGUE.len() + 1 + self.context.len());
        prologue.extend_from_slice(constants::PROLOGUE);
        prologue.push(self.len);
        prologue.extend_from_slice(&self.context);
        prologue
    }
}

#[cfg(test)]
mod mac1_fence;
#[cfg(test)]
mod tests;
