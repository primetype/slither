//! The three DH-family and Data packet headers (`docs/spec/01-packets.md`
//! PKT-3, PKT-4, PKT-5). The KEM fragment headers live in
//! [`super::fragment`].
//!
//! Every packet opens with `type: u8, version: u8`, and **all multi-byte
//! header fields are little-endian** (PKT-2). That is exactly three
//! fields: `sender_index`, `receiver_index` and `counter`; everything else
//! in every header is a single byte.
//!
//! Little-endian is why these are `#[derive(Packed)]` structs with plain
//! `u32` / `u64` fields: packtool packs raw integers little-endian, so
//! **the derive is the encoder**. No field is an `[u8; N]`, and no
//! per-field byte-order conversion is written by hand anywhere in this
//! module, so there is no site for one to be wrong at. The message-1
//! timestamp is big-endian and lives in [`super::payload`], which is not
//! a header.
//!
//! # The asymmetry, stated because no compile check catches it
//!
//! [`RespHeader`] carries `sender_index` **then** `receiver_index`;
//! [`DataHeader`] carries `receiver_index` **only**. A `DataHeader` whose
//! `u32` is filled from *our* index instead of the peer's routes every
//! packet to the wrong session and produces no type error.

use packtool::Packed;

use crate::constants;

/// HandshakeInit header: `type(1) ‖ version(1) ‖ sender_index(4)`, 6 bytes
/// (`docs/spec/01-packets.md` PKT-3).
///
/// `sender_index` is the initiator's random nonzero `u32` index.
/// **This type enforces nothing about it**: the nonzero rule is a
/// *minting* rule, and a header that rejected index 0 would put a session
/// table invariant in the packet layer.
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitHeader {
    /// `PKT_HANDSHAKE_INIT`. Private: a settable packet-type field is a
    /// struct literal away from a packet that lies about what it is.
    packet_type: u8,
    /// `VERSION`. Private, for the same reason.
    version: u8,
    /// The initiator's session index. Little-endian on the wire.
    pub(crate) sender_index: u32,
}

impl InitHeader {
    /// The only way to build one. `packet_type` and `version` come from
    /// [`crate::constants`]; no length or byte value is re-declared here.
    pub(crate) const fn new(sender_index: u32) -> Self {
        Self {
            packet_type: constants::PKT_HANDSHAKE_INIT,
            version: constants::VERSION,
            sender_index,
        }
    }
}

/// HandshakeResp header: `type(1) ‖ version(1) ‖ sender_index(4) ‖
/// receiver_index(4)`, 10 bytes (`docs/spec/01-packets.md` PKT-4).
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RespHeader {
    /// `PKT_HANDSHAKE_RESP`.
    packet_type: u8,
    /// `VERSION`.
    version: u8,
    /// The responder's own session index. Little-endian on the wire.
    pub(crate) sender_index: u32,
    /// The initiator's index this response answers. Little-endian.
    pub(crate) receiver_index: u32,
}

impl RespHeader {
    /// The only way to build one. Note the order: **ours, then theirs.**
    pub(crate) const fn new(sender_index: u32, receiver_index: u32) -> Self {
        Self {
            packet_type: constants::PKT_HANDSHAKE_RESP,
            version: constants::VERSION,
            sender_index,
            receiver_index,
        }
    }
}

/// Data header: `type(1) ‖ version(1) ‖ receiver_index(4) ‖ counter(8)`,
/// 14 bytes (`docs/spec/01-packets.md` PKT-5).
///
/// **These 14 bytes are the AEAD associated data, verbatim.** The receive
/// path hands the AEAD the received bytes, never a re-encode of a decoded
/// header — see [`super::Inbound::Data`].
#[derive(Packed, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataHeader {
    /// `PKT_DATA`.
    packet_type: u8,
    /// `VERSION`.
    version: u8,
    /// The **recipient's** session index — theirs, not ours. Routes the
    /// packet to a session before decryption. Little-endian.
    pub(crate) receiver_index: u32,
    /// Exactly the value the seal returned: the hiss-owned monotonic send
    /// counter, which is at once the AEAD nonce, the packet number and the
    /// rekey epoch selector. Full 8 bytes, in clear, no truncation.
    /// Little-endian.
    pub(crate) counter: u64,
}

impl DataHeader {
    /// The only way to build one. The index is the **peer's**.
    // The connection core's seal path calls this, so the `dead_code` allow
    // below no longer suppresses anything.
    #[allow(dead_code)]
    pub(crate) const fn new(receiver_index: u32, counter: u64) -> Self {
        Self {
            packet_type: constants::PKT_DATA,
            version: constants::VERSION,
            receiver_index,
            counter,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Header sizes, checked at build time
// ═══════════════════════════════════════════════════════════════════════
//
// packtool's layout is the one source of each header's size; these tie it
// to the constants. A field added, removed, widened or narrowed fails the
// BUILD. The constants module ties the header lengths into the packet
// lengths and `MAX_DATAGRAM` / `MAX_PLAINTEXT`, so the lengths are pinned
// end to end from the packtool layout up to the datagram cap.

const _: () = assert!(<InitHeader as Packed>::SIZE == constants::INIT_HEADER_LEN);
const _: () = assert!(<RespHeader as Packed>::SIZE == constants::RESP_HEADER_LEN);
const _: () = assert!(<DataHeader as Packed>::SIZE == constants::DATA_HEADER_LEN);

// header ‖ ciphertext ‖ tag exactly fills one datagram at the maximum
// plaintext.
const _: () = assert!(
    <DataHeader as Packed>::SIZE + constants::AEAD_TAG_LEN + constants::MAX_PLAINTEXT
        == constants::MAX_DATAGRAM
);
