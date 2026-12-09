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
//! The fragment arithmetic lives here too: [`frag_count`], [`chunk_len`]
//! and [`chunk_offset`] (ruling 289 items 4 and 5), used by the writers
//! below, by the suite stamp's derived counts and compile-time ties, and by
//! the length gate through [`init_frag_len`] / [`resp_frag_len`].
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

use super::kem_suite::{init_frag_len, resp_frag_len};
use super::{Channel, Mac1Key};
use crate::constants::{self, MAX_DATAGRAM, kem};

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

// ═══════════════════════════════════════════════════════════════════════
// Fragment arithmetic (ruling 289 items 4 and 5)
// ═══════════════════════════════════════════════════════════════════════

/// The fewest fragments of `MAX_DATAGRAM - overhead` chunk bytes that
/// carry `msg_len`. Ruling 289 item 5: *"The counts are arithmetic,
/// not a choice."*
///
/// Returns 0 when `overhead` leaves no room for a chunk at all, rather
/// than dividing by zero: a suite whose count is 0 then fails its
/// stamp's `>= 2` assertion at build time.
pub(crate) const fn frag_count(msg_len: usize, overhead: usize) -> usize {
    match MAX_DATAGRAM.checked_sub(overhead) {
        Some(room) if room > 0 => msg_len.div_ceil(room),
        _ => 0,
    }
}

/// The length of chunk `index` when `msg_len` bytes are split into
/// `count` chunks. Ruling 289 item 4: near-equal, no padding — the
/// first `msg_len % count` chunks are one byte longer than the rest.
///
/// Precondition `index < count`; returns 0 otherwise and never panics.
/// That 0 is a no-panic fallback, **not** the fragment-index gate:
/// the gate is [`init_frag_len`](crate::packet::kem_suite::init_frag_len)
/// and [`resp_frag_len`](crate::packet::kem_suite::resp_frag_len)
/// returning `None`.
pub(crate) const fn chunk_len(msg_len: usize, count: usize, index: usize) -> usize {
    if index >= count {
        return 0;
    }
    let short = msg_len / count;
    if index < msg_len % count {
        short + 1
    } else {
        short
    }
}

/// The byte offset of chunk `index`: the sum of the chunks before it.
/// Ruling 289 item 4.
///
/// Written closed-form — `index` short chunks plus one byte for each
/// long chunk before it. An `index` at or above `count` gives
/// `msg_len`, the end of the last chunk; a `count` of 0 gives 0.
pub(crate) const fn chunk_offset(msg_len: usize, count: usize, index: usize) -> usize {
    if count == 0 {
        return 0;
    }
    let index = if index < count { index } else { count };
    let long = msg_len % count;
    let long_before = if index < long { index } else { long };
    (msg_len / count) * index + long_before
}

// The four message lengths are ruling 288 item 7's figures. They appear
// here and nowhere else in the library: every per-suite size in the crate
// is derived from hiss by the stamp, which asserts its own against hiss's
// MSG1_SIZE / MSG2_SIZE. These four tie the named counts in
// `constants::kem` to item 5's arithmetic, so a count that is not the
// fewest that fit fails the build.
const _: () = assert!(frag_count(4748, kem::INIT_FRAG_OVERHEAD) == kem::MLKEM1024_INIT_FRAG_COUNT);
const _: () = assert!(frag_count(3168, kem::RESP_FRAG_OVERHEAD) == kem::MLKEM1024_RESP_FRAG_COUNT);
const _: () = assert!(frag_count(3500, kem::INIT_FRAG_OVERHEAD) == kem::MLKEM768_INIT_FRAG_COUNT);
const _: () = assert!(frag_count(2208, kem::RESP_FRAG_OVERHEAD) == kem::MLKEM768_RESP_FRAG_COUNT);

// ═══════════════════════════════════════════════════════════════════════
// The writers
// ═══════════════════════════════════════════════════════════════════════

/// Split a Noise message 1 into the suite's `INIT_FRAG` count of datagrams,
/// in `frag_index` order, each sealed with mac1 under `responder_mac1` —
/// the **responder's** static, the recipient's. Ruling 289.
///
/// `None` iff `msg1.len() != K::MSG1_LEN`. Never panics.
///
/// Bound on [`Channel`] rather than `KemChannel` (slice S6, as slice S5 did
/// for [`frame_resp_frags`]) so the endpoint core, generic over its
/// identity's suite, can call it; the count is computed from the same two
/// inputs `KemChannel::INIT_FRAG_COUNT` is.
pub(crate) fn frame_init_frags<K: Channel>(
    sender_index: u32,
    msg1: &[u8],
    responder_mac1: &Mac1Key,
) -> Option<Vec<Vec<u8>>> {
    frame_frags(
        msg1,
        K::MSG1_LEN,
        frag_count(K::MSG1_LEN, kem::INIT_FRAG_OVERHEAD),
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
///
/// Bound on [`Channel`] rather than `KemChannel` (slice S5, as slice S4 did
/// for [`resp_frag_len`]) so the endpoint core, generic over its identity's
/// suite, can call it; the count is computed from the same two inputs
/// `KemChannel::RESP_FRAG_COUNT` is, so every `KemChannel` caller gets the
/// same fragments.
pub(crate) fn frame_resp_frags<K: Channel>(
    sender_index: u32,
    receiver_index: u32,
    msg2: &[u8],
    initiator_mac1: &Mac1Key,
) -> Option<Vec<Vec<u8>>> {
    frame_frags(
        msg2,
        K::MSG2_LEN,
        frag_count(K::MSG2_LEN, kem::RESP_FRAG_OVERHEAD),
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
        let start = chunk_offset(msg_len, count, index);
        let end = start.checked_add(chunk_len(msg_len, count, index))?;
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
