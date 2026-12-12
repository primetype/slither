//! Message 1's 12-byte encrypted payload: the initiator's timestamp
//! (`docs/spec/03-noise.md` NZ-8). Both families use it.
//!
//! ```text
//! msg1 payload (12 B, encrypted in msg1's tail):
//!     ts_secs(8, BE) ‖ ts_nanos(4, BE)
//! msg2: no payload (its encrypted tail is the empty payload's tag alone)
//! ```
//!
//! # This file is big-endian, and every other byte in `packet` is not
//!
//! The packet **headers** are little-endian, and that reaches exactly
//! three fields: `sender_index`, `receiver_index` and `counter`
//! (`docs/spec/01-packets.md` PKT-2). This timestamp is not one of them:
//! it is a payload, sealed inside msg1's AEAD tail. It is big-endian
//! **deliberately**: the responder's strictly-greater test is an
//! ordering, and big-endian timestamps order correctly compared as octet
//! strings.
//!
//! The responder decrypts msg1 while still holding the little-endian
//! header bytes, so the two byte orders meet in one place. That is why
//! this module is the only place in `src/packet/` where an integer's octet
//! order is written by hand.
//!
//! # What is not here
//!
//! No clock read, no monotonic forcing, no orphan cap, no `SystemTime`.
//! The initiator's strictly-increasing rule and the responder's
//! per-static timestamp guard (`docs/spec/06-admission.md` AD-4) both
//! consume this codec and neither belongs to it; the wall-clock read is
//! not made in the packet layer. This module encodes and decodes, and
//! that is all it does.

use crate::constants;

/// The 12-byte payload carried in msg1's encrypted tail.
///
/// [`Ord`] is derived over `(secs, nanos)` in that field order, which is
/// chronological order and the same order as comparing the encoded bytes:
/// the initiator's strictly-increasing rule and the responder's timestamp
/// guard both need that comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Msg1Payload {
    /// Seconds since the Unix epoch. **Big-endian on the wire.**
    pub(crate) secs: u64,
    /// The sub-second remainder, in nanoseconds. **Big-endian.**
    pub(crate) nanos: u32,
}

impl Msg1Payload {
    /// A payload from a wall-clock reading taken elsewhere.
    pub(crate) const fn new(secs: u64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// `ts_secs(8, BE) ‖ ts_nanos(4, BE)`.
    pub(crate) const fn encode(&self) -> [u8; constants::MSG1_PAYLOAD_LEN] {
        let s = self.secs.to_be_bytes();
        let n = self.nanos.to_be_bytes();

        [
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3],
        ]
    }

    /// The inverse of [`encode`](Self::encode). Total: every 12-byte
    /// string is a payload, and nothing here rejects one.
    pub(crate) const fn decode(bytes: &[u8; constants::MSG1_PAYLOAD_LEN]) -> Self {
        let secs = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let nanos = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        Self { secs, nanos }
    }
}

// The payload is the timestamp and nothing else: `constants.rs` already
// asserts `MSG1_PAYLOAD_LEN == TIMESTAMP_LEN`, and `encode`'s return type
// ties this codec to the same constant. The layout below is what makes
// the two halves add up.
const _: () = assert!(
    constants::MSG1_PAYLOAD_LEN == ::core::mem::size_of::<u64>() + ::core::mem::size_of::<u32>()
);
