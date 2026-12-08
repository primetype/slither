//! Ruling 289 — the KEM family's fragment codec.
//!
//! ```text
//! INIT_FRAG: type(1) ‖ version(1) ‖ sender_index(4) ‖ frag_index(1) ‖ chunk ‖ mac1(16)
//! RESP_FRAG: type(1) ‖ version(1) ‖ sender_index(4) ‖ receiver_index(4) ‖ frag_index(1)
//!            ‖ chunk ‖ mac1(16)
//! ```
//!
//! A KEM handshake message is too large for one datagram, so it is split
//! into a per-suite constant number of fragments (ruling 289 item 5) whose
//! chunk lengths differ by at most one byte, with no padding (item 4).
//! **Each fragment carries its own mac1**, over all of that fragment's
//! bytes preceding the tag and keyed on the **recipient's** static: an
//! `INIT_FRAG` on the responder's, a `RESP_FRAG` on the initiator's. There
//! is no mac2 field and no reserved byte (item 7).
//!
//! The headers are `#[derive(Packed)]` with plain integer fields, exactly as
//! [`super::header`]'s are: packtool packs little-endian, so **the derive is
//! the encoder** and ruling 64's byte order reaches both index fields (item
//! 6) with no hand-written conversion anywhere in this file.
//!
//! **Crate-private**, and unreachable from the DH path: nothing outside
//! the KEM family's own modules and tests calls it.

// Ruling 222's form: the writers' only callers are tests until the
// endpoint slice drives a KEM handshake.
#![cfg_attr(not(test), allow(dead_code))]

use packtool::{Packed, Packet};

use super::Mac1Key;
use super::kem_suite::{KemChannel, init_frag_len, resp_frag_len};
use crate::constants::{self, kem};

/// Ruling 289's `INIT_FRAG` header: `type(1) ‖ version(1) ‖
/// sender_index(4) ‖ frag_index(1)` — 7 bytes.
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitFragHeader {
    /// `PKT_INIT_FRAG`. Private: a settable packet-type field is a struct
    /// literal away from a packet that lies about what it is.
    packet_type: u8,
    /// `VERSION`. Private, for the same reason.
    version: u8,
    /// The initiator's session index, the same on every fragment of one
    /// message. Little-endian on the wire (ruling 64, ruling 289 item 6).
    pub(crate) sender_index: u32,
    /// This fragment's position, `0 ..= count − 1`. One byte (ruling 289
    /// item 6); the count is a per-suite constant and is not on the wire.
    pub(crate) frag_index: u8,
}

impl InitFragHeader {
    /// The only way to build one. `packet_type` and `version` come from
    /// [`crate::constants`]; no byte value is re-declared here.
    pub(crate) const fn new(sender_index: u32, frag_index: u8) -> Self {
        Self {
            packet_type: kem::PKT_INIT_FRAG,
            version: constants::VERSION,
            sender_index,
            frag_index,
        }
    }
}

/// Ruling 289's `RESP_FRAG` header: `type(1) ‖ version(1) ‖
/// sender_index(4) ‖ receiver_index(4) ‖ frag_index(1)` — 11 bytes.
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RespFragHeader {
    /// `PKT_RESP_FRAG`. Private.
    packet_type: u8,
    /// `VERSION`. Private.
    version: u8,
    /// The responder's own session index — **ours**. Little-endian.
    pub(crate) sender_index: u32,
    /// The initiator's index this response answers — **theirs**.
    /// Little-endian.
    pub(crate) receiver_index: u32,
    /// This fragment's position, `0 ..= count − 1`. Ruling 289 item 6.
    pub(crate) frag_index: u8,
}

impl RespFragHeader {
    /// The only way to build one. Note the order: **ours, then theirs**,
    /// as in the DH family's `RespHeader`.
    pub(crate) const fn new(sender_index: u32, receiver_index: u32, frag_index: u8) -> Self {
        Self {
            packet_type: kem::PKT_RESP_FRAG,
            version: constants::VERSION,
            sender_index,
            receiver_index,
            frag_index,
        }
    }
}

// packtool's layout is the one source of each header's size; these tie it
// to ruling 289's grammar, so a field added, removed or resized fails the
// build.
const _: () = assert!(<InitFragHeader as Packed>::SIZE == kem::INIT_FRAG_HEADER_LEN);
const _: () = assert!(<RespFragHeader as Packed>::SIZE == kem::RESP_FRAG_HEADER_LEN);

/// Split a Noise message 1 into `K::INIT_FRAG_COUNT` `INIT_FRAG` datagrams,
/// in `frag_index` order, each sealed with mac1 under `responder_mac1` —
/// the **responder's** static, the recipient's. Ruling 289.
///
/// `None` iff `msg1.len() != K::MSG1_LEN`. Never panics.
pub(crate) fn frame_init_frags<K: KemChannel>(
    sender_index: u32,
    msg1: &[u8],
    responder_mac1: &Mac1Key,
) -> Option<Vec<Vec<u8>>> {
    frame_frags(
        msg1,
        K::MSG1_LEN,
        K::INIT_FRAG_COUNT,
        init_frag_len::<K>,
        |frag_index| Packet::pack(&InitFragHeader::new(sender_index, frag_index)),
        responder_mac1,
    )
}

/// Split a Noise message 2 into `K::RESP_FRAG_COUNT` `RESP_FRAG` datagrams,
/// in `frag_index` order, each sealed with mac1 under `initiator_mac1` —
/// the **initiator's** static, the recipient's. Ruling 289.
///
/// `sender_index` is ours and `receiver_index` theirs, as in
/// [`RespFragHeader::new`]. `None` iff `msg2.len() != K::MSG2_LEN`. Never
/// panics.
pub(crate) fn frame_resp_frags<K: KemChannel>(
    sender_index: u32,
    receiver_index: u32,
    msg2: &[u8],
    initiator_mac1: &Mac1Key,
) -> Option<Vec<Vec<u8>>> {
    frame_frags(
        msg2,
        K::MSG2_LEN,
        K::RESP_FRAG_COUNT,
        resp_frag_len::<K>,
        |frag_index| {
            Packet::pack(&RespFragHeader::new(
                sender_index,
                receiver_index,
                frag_index,
            ))
        },
        initiator_mac1,
    )
}

/// The writers' shared body: `header ‖ chunk ‖ mac1` per fragment, the
/// same shape as `core::endpoint::handshake::frame_init`. Ruling 289 items
/// 4 and 5.
///
/// mac1's preimage is the buffer built so far — §4.1's "all packet bytes
/// preceding the tag" — rather than a re-encoding, so there is no second
/// encoding to disagree with the first. Every step that could fail is a
/// `?` rather than an index or an `unwrap`: under the stamp's compile-time
/// ties none of them can, and the honest outcome if one ever did is `None`,
/// not a panic.
fn frame_frags<H: AsRef<[u8]>>(
    msg: &[u8],
    msg_len: usize,
    count: usize,
    frag_len: fn(usize) -> Option<usize>,
    header: impl Fn(u8) -> H,
    recipient_mac1: &Mac1Key,
) -> Option<Vec<Vec<u8>>> {
    if msg.len() != msg_len {
        return None;
    }

    let mut frags = Vec::with_capacity(count);
    for index in 0..count {
        let frag_index = u8::try_from(index).ok()?;
        let start = kem::chunk_offset(msg_len, count, index);
        let end = start.checked_add(kem::chunk_len(msg_len, count, index))?;
        let chunk = msg.get(start..end)?;

        let header = header(frag_index);
        let mut out = Vec::with_capacity(frag_len(index)?);
        out.extend_from_slice(header.as_ref());
        out.extend_from_slice(chunk);
        let tag = recipient_mac1.tag(&out);
        out.extend_from_slice(&tag);
        frags.push(out);
    }
    Some(frags)
}
