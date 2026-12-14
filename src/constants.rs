//! The named constants of wire version 1.
//!
//! Each constant's documentation gives its meaning and unit, its class, and
//! where the specification defines it. The classes are those of
//! `docs/spec/14-constants.md` CN-1:
//!
//! - **Wire**: a byte, a layout, a code point or a length. An independent
//!   implementation must use exactly this value.
//! - **Required**: behaviour both peers must share to interoperate. Also
//!   exact.
//! - **Recommended**: a peer should match it to work well with slither; a
//!   different value does not break interoperation.
//! - **Local**: slither's own policy or default. A peer cannot rely on it.
//!
//! Nothing here is negotiated on the wire. The liveness timers
//! ([`KEEPALIVE_TIMEOUT`], [`DEAD_TIMEOUT`]) are defaults that a
//! [`TimingProfile`](crate::config::TimingProfile) may replace per endpoint.
//!
//! # Citations
//!
//! "Spec: CN-2, PKT-1" names section identifiers of the specification in
//! `docs/spec/`. CN-2 to CN-5 are the tables of `14-constants.md`; the other
//! prefixes are PKT- `01-packets.md`, MAC- `02-mac1.md`, NZ- `03-noise.md`,
//! HD- `04-handshake-dh.md`, HK- `05-handshake-kem.md`, AD-
//! `06-admission.md`, SE- `07-session.md`, FR- `08-frames.md`, ST-
//! `09-streams.md`, FC- `10-flow-control.md`, DG- `11-datagrams.md`, RC-
//! `12-recovery.md` and CL- `13-close.md`.
//!
//! # Types follow the wire
//!
//! Lengths that index a buffer are `usize`. Frame types and error codes are
//! `u64`, because they are varints. Packet-type bytes and [`VERSION`] are
//! `u8`, because they are fixed-width header fields. Flow-control values are
//! `u64`. In-memory caps are `usize`.
//!
//! # Compile-time checks
//!
//! Every value that the specification states as a derivation (for example
//! `INIT_PACKET_LEN = INIT_HEADER_LEN + IK_MSG1_LEN + MAC1_LEN`) is
//! re-derived in a `const` assertion at the foot of this file, so a wrong
//! value fails the build, not a test run. Every [`Duration`] is built from a
//! private millisecond integer, because `Duration` has no `const` comparison
//! and the timer-ordering assertions need one; only the `Duration`s are
//! public.

use std::time::Duration;

// ═══════════════════════════════════════════════════════════════════════
// Identity and versioning
// ═══════════════════════════════════════════════════════════════════════

/// The wire version byte, carried in every packet header.
///
/// **Wire.** Spec: CN-2, PKT-1.
pub const VERSION: u8 = 0x01;

/// The Noise prologue, mixed into the handshake hash.
///
/// Its last byte **is** [`VERSION`], so a version change cannot leave the
/// prologue behind: a peer speaking a different version fails to
/// authenticate rather than half-negotiating.
///
/// **Wire.** Spec: CN-2, NZ-5.
pub const PROLOGUE: &[u8; 8] = b"slither\x01";

// ═══════════════════════════════════════════════════════════════════════
// Packet types
// ═══════════════════════════════════════════════════════════════════════

/// Packet type byte of a handshake initiation (`HandshakeInit`).
///
/// **Wire.** Spec: CN-2, PKT-1, PKT-3.
pub const PKT_HANDSHAKE_INIT: u8 = 0x01;

/// Packet type byte of a handshake response (`HandshakeResp`).
///
/// **Wire.** Spec: CN-2, PKT-1, PKT-4.
pub const PKT_HANDSHAKE_RESP: u8 = 0x02;

/// Packet type byte of a sealed data packet.
///
/// **Wire.** Spec: CN-2, PKT-1, PKT-5.
pub const PKT_DATA: u8 = 0x03;

/// Reserved packet type: never sent, never accepted.
///
/// **Wire.** Spec: CN-2, PKT-1.
pub const PKT_RESERVED_UNUSED: u8 = 0x04;

/// Reserved packet type for a future cookie (mac2) mechanism: never sent.
///
/// Wire version 1 carries mac1 only; the byte is reserved so a later
/// version can use it without colliding.
///
/// **Wire.** Spec: CN-2, PKT-1.
pub const PKT_RESERVED_COOKIE: u8 = 0x05;

// ═══════════════════════════════════════════════════════════════════════
// Packet header sizes
// ═══════════════════════════════════════════════════════════════════════

/// Bytes of the handshake-initiation header, before the Noise message.
///
/// **Wire.** Spec: CN-2, PKT-3.
pub const INIT_HEADER_LEN: usize = 6;

/// Bytes of the handshake-response header, before the Noise message.
///
/// **Wire.** Spec: CN-2, PKT-4.
pub const RESP_HEADER_LEN: usize = 10;

/// Bytes of the data-packet header, before the sealed ciphertext.
///
/// **Wire.** Spec: CN-2, PKT-5.
pub const DATA_HEADER_LEN: usize = 14;

// The KEM family's packet type codes (0x06, 0x07) and fragment header
// lengths (7, 11), public beside the DH ones above. They are declared, with
// their derivations, in the crate-private `kem` block at the end of this
// file.
pub use self::kem::{INIT_FRAG_HEADER_LEN, PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN};
// Macro plumbing: the exported KEM macros name these two. Not public API.
#[doc(hidden)]
pub use self::kem::{INIT_FRAG_OVERHEAD, RESP_FRAG_OVERHEAD};

// ═══════════════════════════════════════════════════════════════════════
// mac1, the cheap gate in front of the handshake
// ═══════════════════════════════════════════════════════════════════════

/// Domain-separation label for the mac1 keyed hash.
///
/// **Wire.** Spec: CN-2, MAC-1.
pub const MAC1_LABEL: &[u8; 12] = b"slither mac1";

/// Bytes of keyed-BLAKE2b output carried as mac1. **Wire.** Spec: CN-2, MAC-1.
pub const MAC1_LEN: usize = 16;

// ═══════════════════════════════════════════════════════════════════════
// Handshake sizes (P-256 suites)
// ═══════════════════════════════════════════════════════════════════════

/// Bytes of the TAI64N timestamp inside the initiation.
///
/// **Wire.** Spec: CN-2, NZ-8.
pub const TIMESTAMP_LEN: usize = 12;

/// Bytes of Noise payload in IK message 1: the timestamp.
///
/// **Wire.** Spec: CN-2, NZ-8.
pub const MSG1_PAYLOAD_LEN: usize = 12;

/// Bytes of an uncompressed SEC1 P-256 public key.
///
/// Checked against hiss's P-256 key size at compile time.
///
/// **Wire.** Spec: CN-2, NZ-2.
pub const STATIC_PUBLIC_LEN: usize = 65;

/// Bytes of an AEAD authentication tag. **Wire.** Spec: CN-2, NZ-4.
pub const AEAD_TAG_LEN: usize = 16;

/// Bytes of IK message 1 on the P-256 suites: ephemeral key, encrypted
/// static key, encrypted timestamp.
///
/// **Wire.** Spec: CN-2, PKT-7.
pub const IK_MSG1_LEN: usize = 174;

/// Bytes of IK message 2 on the P-256 suites: ephemeral key and an empty
/// encrypted payload.
///
/// **Wire.** Spec: CN-2, PKT-7.
pub const IK_MSG2_LEN: usize = 81;

/// Bytes on the wire of a handshake-initiation packet on the P-256
/// suites: header, message 1 and mac1.
///
/// **Wire.** Spec: CN-2, PKT-7.
pub const INIT_PACKET_LEN: usize = 196;

/// Bytes on the wire of a handshake-response packet on the P-256 suites:
/// header, message 2 and mac1.
///
/// **Wire.** Spec: CN-2, PKT-7.
pub const RESP_PACKET_LEN: usize = 107;

// ═══════════════════════════════════════════════════════════════════════
// Datagram sizing
// ═══════════════════════════════════════════════════════════════════════

/// The largest UDP payload slither sends, in bytes.
///
/// 1200 bytes fits within the IPv6 minimum MTU (1280) after the IP and UDP
/// headers.
///
/// **Wire.** Spec: CN-2, PKT-8.
pub const MAX_DATAGRAM: usize = 1200;

/// The largest plaintext one data packet can seal, in bytes:
/// [`MAX_DATAGRAM`] minus the data header and the tag.
///
/// **Wire.** Spec: CN-2, PKT-8.
pub const MAX_PLAINTEXT: usize = 1170;

// ═══════════════════════════════════════════════════════════════════════
// Session
// ═══════════════════════════════════════════════════════════════════════

/// Counters per key epoch: after this many messages the session keys
/// ratchet. Handed to hiss's `into_datagram_with_epoch`.
///
/// **Required.** Spec: CN-3, SE-1.
pub const REKEY_EPOCH_MSGS: u64 = 65_536;

/// The furthest ahead, in epochs, a received counter's epoch may be.
///
/// Fixed by hiss; checked equal to hiss's value at compile time.
///
/// **Required.** Spec: CN-3, SE-1.
pub const MAX_EPOCH_JUMP: u64 = 2;

/// The anti-replay window, in counters (bits of the window bitmap).
///
/// **Recommended.** Spec: CN-3, SE-3.
pub const REPLAY_WINDOW: usize = 2048;

// ═══════════════════════════════════════════════════════════════════════
// Frame types
// ═══════════════════════════════════════════════════════════════════════

/// PADDING frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_PADDING: u64 = 0x00;

/// PING frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_PING: u64 = 0x01;

/// ACK frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_ACK: u64 = 0x02;

/// RESET_STREAM frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_RESET_STREAM: u64 = 0x04;

/// STOP_SENDING frame type — **reserved, never sent**.
///
/// The code point is reserved so a later version can add STOP_SENDING
/// without colliding with anything in wire version 1.
///
/// **Wire.** Spec: CN-2, FR-3.
pub const FRAME_STOP_SENDING_RESERVED: u64 = 0x05;

/// The lowest STREAM frame type — all three flag bits clear.
///
/// **Wire.** Spec: CN-2, FR-3.
pub const FRAME_STREAM_BASE: u64 = 0x08;

/// The highest STREAM frame type — all three flag bits set.
///
/// **Wire.** Spec: CN-2, FR-3.
pub const FRAME_STREAM_MAX: u64 = 0x0f;

/// MAX_DATA frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_MAX_DATA: u64 = 0x10;

/// MAX_STREAM_DATA frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_MAX_STREAM_DATA: u64 = 0x11;

/// MAX_STREAMS (bidirectional) frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_MAX_STREAMS_BIDI: u64 = 0x12;

/// MAX_STREAMS (unidirectional) frame type. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_MAX_STREAMS_UNI: u64 = 0x13;

/// PATH_CHALLENGE frame type: eight opaque bytes that validate a new peer
/// address.
///
/// `0x1a`/`0x1b` are QUIC's code points for the same two frames.
///
/// **Wire.** Spec: CN-2, FR-3, SE-7.
pub const FRAME_PATH_CHALLENGE: u64 = 0x1a;

/// PATH_RESPONSE frame type: [`FRAME_PATH_CHALLENGE`]'s eight bytes,
/// echoed verbatim.
///
/// A response matching the outstanding challenge validates the address and
/// lifts its amplification limit.
///
/// **Wire.** Spec: CN-2, FR-3, SE-7.
pub const FRAME_PATH_RESPONSE: u64 = 0x1b;

/// CLOSE frame type. **Wire.** Spec: CN-2, FR-3, CL-1.
pub const FRAME_CLOSE: u64 = 0x1c;

/// DATAGRAM frame type, without an explicit length. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_DATAGRAM: u64 = 0x30;

/// DATAGRAM frame type, with an explicit length. **Wire.** Spec: CN-2, FR-3.
pub const FRAME_DATAGRAM_LEN: u64 = 0x31;

// ═══════════════════════════════════════════════════════════════════════
// STREAM frame flag bits
// ═══════════════════════════════════════════════════════════════════════

/// STREAM flag: an explicit offset field is present.
///
/// **Wire.** Spec: CN-2, FR-4.
pub const STREAM_OFF: u64 = 0x04;

/// STREAM flag: an explicit length field is present.
///
/// **Wire.** Spec: CN-2, FR-4.
pub const STREAM_LEN: u64 = 0x02;

/// STREAM flag: this frame carries the end of the stream.
///
/// **Wire.** Spec: CN-2, FR-4.
pub const STREAM_FIN: u64 = 0x01;

/// Every STREAM flag bit, or-ed together. **Wire.** Spec: CN-2, FR-4.
pub const STREAM_FLAG_MASK: u64 = 0x07;

// ═══════════════════════════════════════════════════════════════════════
// Flow control
//
// Three kinds of value, and the kind decides what changing one costs:
//
// - the initial limits are **Required**: they are not negotiated, so both
//   ends must assume the same value, and changing one corrupts the peer's
//   accounting immediately. `tests/spec_constants.rs` pins them.
// - `STREAMS_CREDIT_BATCH` and `CREDIT_REGRANT_DIVISOR` are **Local**
//   receiver policy: peers with different values interoperate and neither
//   can tell.
// - the two reassembly values are **Recommended** receiver policy that a
//   peer *can* observe: a sender that fragments past one receiver's
//   ceiling is closed by it and not by a receiver with a higher one.
// ═══════════════════════════════════════════════════════════════════════

/// Initial connection-level receive credit, in bytes (1 MiB).
///
/// **Required.** Spec: CN-3, FC-2.
pub const INITIAL_MAX_DATA: u64 = 1_048_576;

/// Initial per-stream receive credit, in bytes (256 KiB).
///
/// **Required.** Spec: CN-3, FC-2.
pub const INITIAL_MAX_STREAM_DATA: u64 = 262_144;

/// Initial **cumulative** bidirectional stream allowance: streams the
/// peer may open before it receives a MAX_STREAMS.
///
/// **Required.** Spec: CN-3, FC-2, FC-4.
pub const INITIAL_MAX_STREAMS_BIDI: u64 = 32;

/// Initial **cumulative** unidirectional stream allowance: streams the
/// peer may open before it receives a MAX_STREAMS.
///
/// **Required.** Spec: CN-3, FC-2, FC-4.
pub const INITIAL_MAX_STREAMS_UNI: u64 = 128;

/// Stream grants that accumulate before a MAX_STREAMS is sent; also the
/// remaining allowance at or below which one is sent regardless.
///
/// Both triggers use this one constant; no code path writes a bare `8`.
///
/// **Local** receiver policy. Spec: CN-5, FC-4.
pub const STREAMS_CREDIT_BATCH: u64 = 8;

/// Credit is re-granted once this fraction of the window is consumed —
/// the divisor, so `2` means half the window.
///
/// **Local** receiver policy: peers re-granting at different fractions
/// interoperate, and neither can observe the other's. Spec: CN-5, FC-3.
pub const CREDIT_REGRANT_DIVISOR: u64 = 2;

/// The largest message the receiver will reassemble, in bytes.
///
/// Equal to [`INITIAL_MAX_STREAM_DATA`] by construction: a message larger
/// than one stream's credit could never arrive whole.
///
/// **Required.** Spec: CN-3, ST-6.
pub const MESSAGE_RECV_MAX: u64 = 262_144;

/// The **floor** of the per-stream reassembly ceiling: the out-of-order
/// ranges every receiver tolerates per stream, whatever its window. See
/// [`REASSEMBLY_MIN_CONFORMING_FRAME`] for the ceiling itself.
///
/// **Recommended**, and observable: a sender that fragments past one
/// receiver's ceiling is closed by it and not by a receiver with a higher
/// one. Spec: CN-3, FC-5.
pub const REASSEMBLY_CHUNKS_MAX: usize = 1024;

/// The conforming STREAM-frame size, in bytes, that the credit-derived
/// reassembly ceiling divides the advertised stream window by.
///
/// A receiver tolerates
/// `max(REASSEMBLY_CHUNKS_MAX, window / REASSEMBLY_MIN_CONFORMING_FRAME + 1)`
/// stored out-of-order ranges per stream, so the ceiling grows with the
/// window and per-stream reassembly state stays proportional to credit. A
/// flat ceiling would close a conforming sender that stays inside a raised
/// window on a path that loses packets in the pattern a saturated receive
/// socket produces.
///
/// Dividing by a frame size separates the honest case (holes ≤ window ÷
/// frame size) from the adversarial one (one-byte frames at alternating
/// offsets, up to credit ÷ 2): that flood is **512× above** the derived
/// value and is still closed. The value equals the sender's STREAM fill
/// quantum (1 024) but is deliberately its own constant: it is the
/// receiver's number, not derived from the local sender's choice.
///
/// **Recommended**, observable like [`REASSEMBLY_CHUNKS_MAX`]. Spec: CN-3,
/// FC-5.
pub const REASSEMBLY_MIN_CONFORMING_FRAME: u64 = 1024;

// ═══════════════════════════════════════════════════════════════════════
// Unreliable datagrams
// ═══════════════════════════════════════════════════════════════════════

/// The largest application datagram one packet can carry, in bytes:
/// [`MAX_PLAINTEXT`] minus the one-byte frame type.
///
/// **Wire.** Spec: CN-2, DG-2.
pub const MAX_DATAGRAM_PAYLOAD: usize = 1169;

/// Outbound datagrams queued per connection; when full, the oldest is
/// dropped.
///
/// **Local.** Spec: CN-5, DG-3.
pub const DATAGRAM_SEND_QUEUE: usize = 64;

/// Received datagrams queued per connection for the application; when
/// full, the oldest is dropped.
///
/// **Local.** Spec: CN-5, DG-3.
pub const DATAGRAM_RECV_QUEUE: usize = 64;

// ═══════════════════════════════════════════════════════════════════════
// Close
// ═══════════════════════════════════════════════════════════════════════

/// The longest CLOSE reason phrase, in bytes. A CLOSE with a reason this
/// long still fits one packet.
///
/// **Required.** Spec: CN-3, FR-4.
pub const CLOSE_REASON_MAX: usize = 256;

/// How long a closing endpoint keeps answering with CLOSE (5 s).
///
/// **Recommended.** Spec: CN-4, CL-1.
pub const CLOSE_LINGER: Duration = Duration::from_millis(CLOSE_LINGER_MS);

/// The minimum interval between two CLOSE replies (1 s).
///
/// **Recommended.** Spec: CN-4, CL-1.
pub const CLOSE_REPLY_MIN_INTERVAL: Duration = Duration::from_millis(CLOSE_REPLY_MIN_INTERVAL_MS);

// ═══════════════════════════════════════════════════════════════════════
// Acknowledgement
// ═══════════════════════════════════════════════════════════════════════

/// The most (gap, range) pairs one ACK frame carries.
///
/// **Required.** Spec: CN-3, RC-1.
pub const MAX_ACK_RANGES: usize = 64;

/// An ACK becomes due on every Nth unacknowledged ack-eliciting packet.
///
/// Due means **pending**: the ACK is coalesced into one emission per
/// receive drain (see [`ACK_COALESCE_MAX`]) rather than built inside the
/// receive that crossed the threshold. Building it there would put one
/// ACK-only datagram on the wire for every two data datagrams, because the
/// driver delivers one datagram per loop turn.
///
/// **Recommended.** Spec: CN-3, RC-3.
pub const ACK_ELICITING_PER_ACK: u64 = 2;

/// The most unacknowledged ack-eliciting packets coalescing holds before
/// it emits an ACK regardless.
///
/// Coalescing defers the ACK until the driver's receive drain ends. Any
/// peer obeying a congestion window eventually stops sending and waits, so
/// the deferral is self-limiting even without a bound — but by way of a
/// sender stall, which is a throughput hazard, and a scheduler that keeps a
/// receiver's socket non-empty holds the reverse path silent for as long as
/// it does so.
///
/// 32 caps that silence at 32 data packets — ~38 kB at [`MAX_DATAGRAM`],
/// one order below any plausible congestion window, and the same batch depth
/// every GSO/GRO-capable stack drains a socket in. It also floors the
/// ACK-only share of wire traffic at 1/32 ≈ 3.1 %.
///
/// **Local.** Spec: CN-5, RC-3.
pub const ACK_COALESCE_MAX: u64 = 32;

/// The longest an ACK may be deferred (25 ms).
///
/// **Required** as a bound. Spec: CN-3, RC-3.
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(MAX_ACK_DELAY_MS);

// ═══════════════════════════════════════════════════════════════════════
// Loss recovery
// ═══════════════════════════════════════════════════════════════════════

/// Reordering threshold, in packets, before a packet is declared lost.
///
/// **Recommended.** Spec: CN-3, RC-5.
pub const K_PACKET_THRESHOLD: u64 = 3;

/// Numerator of the time-reordering threshold, `9⁄8` of the RTT.
///
/// **Recommended.** Spec: CN-3, RC-5.
pub const K_TIME_THRESHOLD_NUM: u32 = 9;

/// Denominator of the time-reordering threshold, `9⁄8` of the RTT.
///
/// **Recommended.** Spec: CN-3, RC-5.
pub const K_TIME_THRESHOLD_DEN: u32 = 8;

/// The timer granularity floor (1 ms). **Recommended.** Spec: CN-3, RC-5.
pub const K_GRANULARITY: Duration = Duration::from_millis(K_GRANULARITY_MS);

/// The RTT assumed before any sample has been taken (333 ms).
///
/// **Recommended.** Spec: CN-3, RC-5.
pub const K_INITIAL_RTT: Duration = Duration::from_millis(K_INITIAL_RTT_MS);

/// The cap on the probe-timeout backoff **multiplier**, `2³` — a
/// multiplier, not an exponent.
///
/// The cap is sized to [`DEAD_TIMEOUT`]'s window, not to overflow: with a
/// larger cap the later probes could not fire within 25 s at any warm RTT,
/// and the probe train would stop probing exactly when the connection's
/// survival depends on it.
///
/// The compile-time check at the foot of this file is load-bearing:
/// storing the exponent and computing `1u32 << 8` gives a legal 256, an
/// eight-fold error in a timer with no other symptom.
///
/// **Recommended.** Spec: CN-3, RC-6.
pub const PTO_BACKOFF_CAP: u32 = 8;

// ═══════════════════════════════════════════════════════════════════════
// Congestion control
// ═══════════════════════════════════════════════════════════════════════

/// Initial congestion window, in bytes: RFC 9002's `kInitialWindow` at
/// slither's datagram size, `10 ×` [`MAX_DATAGRAM`].
///
/// **Recommended.** Spec: CN-3, RC-7.
pub const INITIAL_WINDOW: u64 = 12_000;

/// The floor the congestion window never drops below, in bytes: RFC 9002's
/// `kMinimumWindow`, `2 ×` [`MAX_DATAGRAM`].
///
/// **Recommended.** Spec: CN-3, RC-7.
pub const MINIMUM_WINDOW: u64 = 2_400;

/// The factor the congestion window is multiplied by on loss.
///
/// **Implementation note.** The arithmetic is an integer halving: halve
/// with `cwnd / 2`, never `(cwnd as f64 * LOSS_REDUCTION_FACTOR) as u64` —
/// the float matches the specification's notation and is not meant to be
/// multiplied by.
///
/// **Recommended.** Spec: CN-3, RC-7.
pub const LOSS_REDUCTION_FACTOR: f64 = 0.5;

/// Consecutive probe-timeout periods without an acknowledgement that
/// mean persistent congestion.
///
/// **Recommended.** Spec: CN-3, RC-7.
pub const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;

// ═══════════════════════════════════════════════════════════════════════
// Handshake timers
// ═══════════════════════════════════════════════════════════════════════

/// The base interval between handshake retransmissions on the DH suites
/// (5 s).
///
/// **Recommended.** Spec: CN-4, HD-1.
pub const RETRANSMIT_BASE: Duration = Duration::from_millis(RETRANSMIT_BASE_MS);

/// The largest uniform random delay added to each handshake attempt
/// interval, on both the DH and the KEM suites (333 ms).
///
/// **Recommended.** Spec: CN-4, HD-1, HK-4.
pub const RETRANSMIT_JITTER_MAX: Duration = Duration::from_millis(RETRANSMIT_JITTER_MAX_MS);

/// How long a DH-suite handshake is retried before the dial fails (90 s).
///
/// **Recommended.** Spec: CN-4, HD-1.
pub const HANDSHAKE_GIVEUP: Duration = Duration::from_millis(HANDSHAKE_GIVEUP_MS);

// ═══════════════════════════════════════════════════════════════════════
// Liveness timers
// ═══════════════════════════════════════════════════════════════════════

/// The default silence after which a passive keepalive is sent (10 s).
///
/// A [`TimingProfile`](crate::config::TimingProfile) may replace the
/// effective value endpoint-wide.
///
/// **Required** relation: a side's [`DEAD_TIMEOUT`] must exceed its peer's
/// keepalive timeout plus one round trip. Spec: CN-4 (note 4), SE-5.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_millis(KEEPALIVE_TIMEOUT_MS);

/// The default silence after which a connection is declared dead (25 s).
///
/// A [`TimingProfile`](crate::config::TimingProfile) may replace the
/// effective value endpoint-wide.
///
/// **Required** relation: see [`KEEPALIVE_TIMEOUT`]. Spec: CN-4 (note 4),
/// SE-5.
pub const DEAD_TIMEOUT: Duration = Duration::from_millis(DEAD_TIMEOUT_MS);

/// The recommended persistent-keepalive interval (10 s).
///
/// Persistent keepalive is off by default. A custom
/// [`TimingProfile`](crate::config::TimingProfile) may have a lower dead
/// timeout, in which case this recommendation is outside that connection's
/// admissible band and the caller must choose a shorter interval.
///
/// **Recommended.** Spec: CN-4, SE-5.
pub const PERSISTENT_KEEPALIVE_DEFAULT: Duration =
    Duration::from_millis(PERSISTENT_KEEPALIVE_DEFAULT_MS);

/// The **inclusive** floor of the admissible persistent-keepalive
/// interval (1 s): below it, keepalives become a load generator.
///
/// The ceiling has no constant of its own: it is the connection's effective
/// dead timeout, exclusive, and the validator reads that connection's
/// [`TimingProfile`](crate::config::TimingProfile) so the two cannot drift.
///
/// **Recommended.** Spec: CN-4, SE-5.
pub const PERSISTENT_KEEPALIVE_MIN: Duration = Duration::from_millis(PERSISTENT_KEEPALIVE_MIN_MS);

// ═══════════════════════════════════════════════════════════════════════
// Anti-amplification and the introduction queue
// ═══════════════════════════════════════════════════════════════════════

/// Bytes sendable per byte received from an unvalidated address.
///
/// **Required.** Spec: CN-3, SE-7.
pub const AMPLIFICATION_FACTOR: u64 = 3;

/// The most parked handshake initiations (message 1s) held at once.
///
/// **Local.** Spec: CN-5, AD-3.
pub const INTRO_QUEUE_CAP: usize = 1024;

/// The most parked handshake initiations held for one source address.
///
/// **Local.** Spec: CN-5, AD-3.
pub const INTRO_MAX_PER_SOURCE: usize = 4;

/// How long a parked handshake initiation lives after its last refresh
/// (15 s).
///
/// **Local.** Spec: CN-4, AD-3.
pub const INTRO_TTL: Duration = Duration::from_millis(INTRO_TTL_MS);

/// The most orphaned timestamp-guard entries retained.
///
/// **Local.** Spec: CN-5, AD-4.
pub const TS_GUARD_ORPHAN_CAP: usize = 1024;

/// How long an orphaned timestamp-guard entry survives before aging out.
///
/// **Defined as [`INTRO_TTL`], not a second literal**, so there is one place
/// the value lives and the two cannot drift apart.
///
/// **Local.** Spec: CN-4, AD-4.
pub const TS_GUARD_ORPHAN_TTL: Duration = INTRO_TTL;

// ═══════════════════════════════════════════════════════════════════════
// Driver
// ═══════════════════════════════════════════════════════════════════════

/// The bound on how late the driver may fire a core deadline (250 ms).
///
/// [`TimingProfile`](crate::config::TimingProfile) validation adds it twice
/// to a dead timeout's minimum: the scheduling margin of CN-4 note 4.
///
/// **Local**: not part of the wire.
pub const SHELL_LATENESS_BOUND: Duration = Duration::from_millis(SHELL_LATENESS_BOUND_MS);

// ═══════════════════════════════════════════════════════════════════════
// Transport error codes
// ═══════════════════════════════════════════════════════════════════════
//
// The registry is `0x00`–`0x06` transport, `0x07`–`0x0f` **reserved**, and
// `≥ 0x10` application. The reserved gap deliberately gets no constants: a
// `RESERVED_*` name for each would invite one to be sent.

/// No error — a graceful close. **Wire.** Spec: CN-2, CL-3.
pub const NO_ERROR: u64 = 0x00;

/// The peer violated the protocol. **Wire.** Spec: CN-2, CL-3.
pub const PROTOCOL_VIOLATION: u64 = 0x01;

/// The peer exceeded a flow-control limit. **Wire.** Spec: CN-2, CL-3.
pub const FLOW_CONTROL_ERROR: u64 = 0x02;

/// The peer exceeded a stream limit. **Wire.** Spec: CN-2, CL-3.
pub const STREAM_LIMIT_ERROR: u64 = 0x03;

/// A frame arrived for a stream in a state that forbids it.
///
/// **Wire.** Spec: CN-2, CL-3.
pub const STREAM_STATE_ERROR: u64 = 0x04;

/// The peer contradicted a stream's final size. **Wire.** Spec: CN-2, CL-3.
pub const FINAL_SIZE_ERROR: u64 = 0x05;

/// A message exceeded [`MESSAGE_RECV_MAX`]. **Wire.** Spec: CN-2, CL-3.
pub const MESSAGE_OVERFLOW: u64 = 0x06;

/// The lowest code an application may use.
///
/// Everything below it is transport-owned: `0x00`–`0x06` is the registry
/// above, and `0x07`–`0x0f` is reserved and never sent.
///
/// **Wire.** Spec: CN-2, CL-3.
pub const APPLICATION_ERROR_BASE: u64 = 0x10;

// ═══════════════════════════════════════════════════════════════════════
// Private millisecond companions
// ═══════════════════════════════════════════════════════════════════════
//
// `Duration` has no `const` comparison operators, so the timer-ordering
// assertions below are impossible without these. They stay private: the
// public surface is the `Duration`s.

const CLOSE_LINGER_MS: u64 = 5_000;
const CLOSE_REPLY_MIN_INTERVAL_MS: u64 = 1_000;
const MAX_ACK_DELAY_MS: u64 = 25;
const K_GRANULARITY_MS: u64 = 1;
const K_INITIAL_RTT_MS: u64 = 333;
const RETRANSMIT_BASE_MS: u64 = 5_000;
const RETRANSMIT_JITTER_MAX_MS: u64 = 333;
const HANDSHAKE_GIVEUP_MS: u64 = 90_000;
const KEEPALIVE_TIMEOUT_MS: u64 = 10_000;
const DEAD_TIMEOUT_MS: u64 = 25_000;
const PERSISTENT_KEEPALIVE_DEFAULT_MS: u64 = 10_000;
const PERSISTENT_KEEPALIVE_MIN_MS: u64 = 1_000;
const INTRO_TTL_MS: u64 = 15_000;
const SHELL_LATENESS_BOUND_MS: u64 = 250;

// ═══════════════════════════════════════════════════════════════════════
// Compile-time assertions
// ═══════════════════════════════════════════════════════════════════════
//
// Every value above that the specification states as a derivation is
// re-derived here, so a mis-transcribed size is a build failure rather than
// a silent wire bug. The golden-wire vectors pin the same values at test
// time.

// ── Identity and versioning ────────────────────────────────────────────
const _: () = assert!(PROLOGUE.len() == 8);
const _: () = assert!(PROLOGUE[7] == VERSION); // §5.1 pins the tail
const _: () = assert!(MAC1_LABEL.len() == 12); // §4.1

// ── Suite-derived sizes ───────────────────────────────────────────────
// The one assertion that reaches outside slither: it pins slither's
// handshake arithmetic to hiss's curve, so a hiss change that moved the
// point encoding turns the BUILD red, not a test.
const _: () =
    assert!(STATIC_PUBLIC_LEN == <hiss::curve::p256::P256 as hiss::curve::Curve>::PUBLIC_KEY_SIZE);
const _: () = assert!(MSG1_PAYLOAD_LEN == TIMESTAMP_LEN);
const _: () = assert!(
    IK_MSG1_LEN
        == STATIC_PUBLIC_LEN
            + (STATIC_PUBLIC_LEN + AEAD_TAG_LEN)
            + (MSG1_PAYLOAD_LEN + AEAD_TAG_LEN)
);
const _: () = assert!(IK_MSG2_LEN == STATIC_PUBLIC_LEN + AEAD_TAG_LEN);
const _: () = assert!(INIT_PACKET_LEN == INIT_HEADER_LEN + IK_MSG1_LEN + MAC1_LEN);
const _: () = assert!(RESP_PACKET_LEN == RESP_HEADER_LEN + IK_MSG2_LEN + MAC1_LEN);
const _: () = assert!(INIT_PACKET_LEN <= MAX_DATAGRAM); // a DH handshake packet must not fragment
const _: () = assert!(RESP_PACKET_LEN <= MAX_DATAGRAM);

// ── Data-path sizes ───────────────────────────────────────────────────
const _: () = assert!(MAX_PLAINTEXT == MAX_DATAGRAM - DATA_HEADER_LEN - AEAD_TAG_LEN);
const _: () = assert!(MAX_DATAGRAM_PAYLOAD == MAX_PLAINTEXT - 1);
// A CLOSE with a maximum reason must fit one packet:
// 1 type byte + worst-case 8-byte varint code + 8-byte varint len + reason.
const _: () = assert!(1 + 8 + 8 + CLOSE_REASON_MAX <= MAX_PLAINTEXT);
// Each datagram queue holds at most about 73 KiB.
const _: () = assert!(DATAGRAM_SEND_QUEUE * MAX_DATAGRAM_PAYLOAD < 80 * 1024);
const _: () = assert!(DATAGRAM_RECV_QUEUE * MAX_DATAGRAM_PAYLOAD < 80 * 1024);

// ── Frame grammar ─────────────────────────────────────────────────────
const _: () = assert!(STREAM_FLAG_MASK == STREAM_OFF | STREAM_LEN | STREAM_FIN);
const _: () = assert!(FRAME_STREAM_MAX == FRAME_STREAM_BASE | STREAM_FLAG_MASK);
const _: () = assert!(FRAME_STREAM_BASE & STREAM_FLAG_MASK == 0); // flags don't collide
const _: () = assert!(FRAME_DATAGRAM_LEN == FRAME_DATAGRAM | 0x01);

// ── Flow control ──────────────────────────────────────────────────────
const _: () = assert!(MESSAGE_RECV_MAX == INITIAL_MAX_STREAM_DATA);
const _: () = assert!(INITIAL_MAX_STREAM_DATA <= INITIAL_MAX_DATA);
const _: () = assert!(INITIAL_MAX_DATA <= crate::varint::VarInt::MAX_VALUE);
const _: () = assert!(INITIAL_MAX_STREAM_DATA <= crate::varint::VarInt::MAX_VALUE);
const _: () = assert!(MESSAGE_RECV_MAX <= crate::varint::VarInt::MAX_VALUE);

// ── Session ───────────────────────────────────────────────────────────
const _: () = assert!(REPLAY_WINDOW.is_multiple_of(64)); // whole u64 words
const _: () = assert!(MAX_EPOCH_JUMP == hiss::noise::datagram::MAX_EPOCH_JUMP);

// ── Recovery and congestion ───────────────────────────────────────────
const _: () = assert!(PTO_BACKOFF_CAP == 1 << 3); // the spec writes 2³ [ruling 254]
const _: () = assert!(INITIAL_WINDOW == 10 * MAX_DATAGRAM as u64); // RFC 9002
const _: () = assert!(MINIMUM_WINDOW == 2 * MAX_DATAGRAM as u64); // RFC 9002
const _: () = assert!(MINIMUM_WINDOW < INITIAL_WINDOW);
const _: () = assert!(K_TIME_THRESHOLD_NUM > K_TIME_THRESHOLD_DEN); // > 1, or it's not a threshold

// ── Timer ordering ────────────────────────────────────────────────────
// These are the reason the private `_MS` companions exist.
const _: () = assert!(KEEPALIVE_TIMEOUT_MS < DEAD_TIMEOUT_MS);
const _: () = assert!(MAX_ACK_DELAY_MS < KEEPALIVE_TIMEOUT_MS);
const _: () = assert!(K_GRANULARITY_MS <= MAX_ACK_DELAY_MS);

// ---------------------------------------------------------------------
// Values the specification writes in exponent notation ("2³",
// "65 536 (2¹⁶)") are checked against their power of two. Storing the
// exponent instead of the value is a self-consistent mistake that nothing
// else catches: for `PTO_BACKOFF_CAP`, `1u32 << 8` is a legal 256, a
// multiplier eight times too large on a timer whose only symptom is a
// probe train that thins.
const _: () = assert!(REKEY_EPOCH_MSGS == 1 << 16); // §7.7 "65 536 (2¹⁶)"

// A close reply may not be rate-limited more slowly than the linger it
// runs inside, or the linger would expire with replies still owed.
const _: () = assert!(CLOSE_REPLY_MIN_INTERVAL_MS < CLOSE_LINGER_MS);

// The per-source cap is a share of the queue, not a second, larger bound —
// inverting them would make the per-source limit unreachable.
const _: () = assert!(INTRO_MAX_PER_SOURCE <= INTRO_QUEUE_CAP);

// The amplification budget must admit at least one response to one initiation, or a
// responder could never answer an unvalidated address at all.
const _: () = assert!(AMPLIFICATION_FACTOR as usize * INIT_PACKET_LEN >= RESP_PACKET_LEN);
// The challenge must fit inside the budget its own arming creates, or an
// address roamed to by a bare keepalive could never be validated at all.
// The smallest arming credit is the empty-plaintext keepalive — a 30-byte
// datagram — so `AMPLIFICATION_FACTOR ×` it must
// cover one datagram carrying a `PATH_CHALLENGE`: 14 B of header, 1 B of
// type code, 8 B of challenge and a 16 B tag. This is what fails if anyone
// later grows `DATA_HEADER_LEN`, shrinks `AMPLIFICATION_FACTOR`, or widens
// the challenge past eight bytes.
const _: () = assert!(
    AMPLIFICATION_FACTOR as usize * (DATA_HEADER_LEN + AEAD_TAG_LEN)
        >= DATA_HEADER_LEN + 1 + 8 + AEAD_TAG_LEN
);
const _: () = assert!(RETRANSMIT_BASE_MS + RETRANSMIT_JITTER_MAX_MS < HANDSHAKE_GIVEUP_MS);
const _: () = assert!(INTRO_TTL_MS < HANDSHAKE_GIVEUP_MS);
const _: () = assert!(PERSISTENT_KEEPALIVE_MIN_MS <= PERSISTENT_KEEPALIVE_DEFAULT_MS);
const _: () = assert!(PERSISTENT_KEEPALIVE_DEFAULT_MS < DEAD_TIMEOUT_MS); // ruling 40's ceiling
// The valve sits at or above the trigger, or coalescing never happens:
// `since_ack` reaches both thresholds on the same packet and the pending
// state is unreachable — silently, and invisibly to everything but a
// datagram census.
const _: () = assert!(ACK_ELICITING_PER_ACK <= ACK_COALESCE_MAX);

// ═══════════════════════════════════════════════════════════════════════
// The KEM packet family
// ═══════════════════════════════════════════════════════════════════════

/// The KEM packet family: the post-quantum suites (`pqIK` and `pqIKpsk1`
/// over ML-KEM-768 or ML-KEM-1024), told apart from the DH family by packet
/// type code alone. [`VERSION`] and [`PROLOGUE`] are shared and no byte of
/// the DH family differs. A KEM handshake message never fits one datagram,
/// so it travels as fragments, each carrying its own mac1
/// (`docs/spec/05-handshake-kem.md` HK-2).
///
/// The module is crate-private. Its four wire constants are re-exported
/// beside the DH packet types ([`PKT_INIT_FRAG`], [`PKT_RESP_FRAG`],
/// [`INIT_FRAG_HEADER_LEN`], [`RESP_FRAG_HEADER_LEN`]); the two fragment
/// overheads are re-exported `#[doc(hidden)]` because the exported KEM
/// macros name them; the timers and caps are not public.
///
/// The fragment arithmetic over these constants is in
/// [`fragment`](crate::packet::fragment), which also ties the named counts
/// to it at compile time; the per-suite sizes are derived from hiss in
/// [`kem_suite`](crate::packet::kem_suite).
pub(crate) mod kem {
    use super::{
        Duration, MAC1_LEN, PKT_DATA, PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP, PKT_RESERVED_COOKIE,
        PKT_RESERVED_UNUSED,
    };

    /// Packet type byte of a message-1 fragment (`INIT_FRAG`, KEM suites).
    ///
    /// `0x05` is not used for it: that byte stays reserved for a future cookie
    /// mechanism.
    ///
    /// **Wire.** Spec: CN-2, PKT-1, PKT-6.
    pub const PKT_INIT_FRAG: u8 = 0x06;

    /// Packet type byte of a message-2 fragment (`RESP_FRAG`, KEM suites).
    ///
    /// **Wire.** Spec: CN-2, PKT-1, PKT-6.
    pub const PKT_RESP_FRAG: u8 = 0x07;

    /// Bytes of an `INIT_FRAG` header: `type(1) ‖ version(1) ‖
    /// sender_index(4) ‖ frag_index(1)`.
    ///
    /// **Wire.** Spec: CN-2, PKT-6.
    pub const INIT_FRAG_HEADER_LEN: usize = 7;

    /// Bytes of a `RESP_FRAG` header: `type(1) ‖ version(1) ‖
    /// sender_index(4) ‖ receiver_index(4) ‖ frag_index(1)`.
    ///
    /// **Wire.** Spec: CN-2, PKT-6.
    pub const RESP_FRAG_HEADER_LEN: usize = 11;

    /// Bytes an `INIT_FRAG` adds around its chunk: header and mac1, 23. No
    /// mac2 field and no reserved bytes.
    ///
    /// **Wire.** Spec: CN-2, PKT-6.
    pub const INIT_FRAG_OVERHEAD: usize = INIT_FRAG_HEADER_LEN + MAC1_LEN;

    /// Bytes a `RESP_FRAG` adds around its chunk: header and mac1, 27.
    ///
    /// **Wire.** Spec: CN-2, PKT-6.
    pub const RESP_FRAG_OVERHEAD: usize = RESP_FRAG_HEADER_LEN + MAC1_LEN;

    /// `INIT_FRAG`s per message 1 on ML-KEM-1024. **Wire.** Spec: CN-2, HK-2.
    pub(crate) const MLKEM1024_INIT_FRAG_COUNT: usize = 5;

    /// `RESP_FRAG`s per message 2 on ML-KEM-1024. **Wire.** Spec: CN-2, HK-2.
    pub(crate) const MLKEM1024_RESP_FRAG_COUNT: usize = 3;

    /// `INIT_FRAG`s per message 1 on ML-KEM-768. **Wire.** Spec: CN-2, HK-2.
    pub(crate) const MLKEM768_INIT_FRAG_COUNT: usize = 3;

    /// `RESP_FRAG`s per message 2 on ML-KEM-768. **Wire.** Spec: CN-2, HK-2.
    pub(crate) const MLKEM768_RESP_FRAG_COUNT: usize = 2;

    /// The most message-1 partials a KEM responder's reassembly table holds
    /// at once; when it is full, a new partial evicts the least complete.
    ///
    /// **Local.** Spec: CN-5, HK-3.
    pub(crate) const FRAG_TABLE_CAP: usize = 256;

    /// The most message-1 partials one source `SocketAddr` holds at once; a
    /// new partial from a source that holds this many replaces the less
    /// complete of them.
    ///
    /// **Local.** Spec: CN-5, HK-3.
    pub(crate) const FRAG_PARTIALS_PER_SOURCE: usize = 2;

    const FRAG_PARTIAL_TTL_MS: u64 = 2_000;

    /// How long a message-1 partial lives: it is removed this long after its
    /// **first** fragment arrived, whatever arrives later.
    ///
    /// Not [`INTRO_TTL`](super::INTRO_TTL)'s rule: an intro's lifetime runs
    /// from its last refresh, and a later fragment does not extend a
    /// partial's.
    ///
    /// **Recommended.** Spec: CN-4, HK-3.
    pub(crate) const FRAG_PARTIAL_TTL: Duration = Duration::from_millis(FRAG_PARTIAL_TTL_MS);

    const UNCONFIRMED_LIFETIME_MS: u64 = 4_000;

    /// How long an unconfirmed responder session lives, counted from its
    /// message 2.
    ///
    /// 4 s covers a round trip and the initiator's first resends of its
    /// confirmation, which go 250, 750, 1 750 and 3 750 ms after it installs
    /// its keys ([`CONFIRM_RESEND_MS`]); the fourth arrives in time only while
    /// the one-way delay is under 125 ms. The endpoint's bound on unconfirmed
    /// sessions is derived from it and from the message-1 token bucket
    /// (`unconfirmed::default_cap`). Tests set their own.
    ///
    /// **Recommended.** Spec: CN-4, HK-5.
    pub(crate) const UNCONFIRMED_LIFETIME: Duration =
        Duration::from_millis(UNCONFIRMED_LIFETIME_MS);

    /// Decapsulations one parked message 1 may spend on its static key: the
    /// first attempt and two retries.
    /// The attempt that would exceed it makes none, discards the entry and
    /// reports `Local` (on the eager hint-set read, which reports to no verb,
    /// the arriving message 1 is dropped with the entry). The count resets when
    /// the parked entry's bytes are replaced with a newer, distinct message 1
    /// (AD-3), not when the same bytes arrive again.
    ///
    /// **Local.** Spec: CN-5, HK-5.
    pub(crate) const DECAP_ATTEMPTS: u8 = 3;

    /// The KEM suites' re-dial schedule: the nominal interval after each of
    /// the seven attempts, in milliseconds.
    ///
    /// Attempts start at 0, 1, 3, 7, 15, 31 and 63 s after `connect()`; the
    /// seventh waits 64 s and the dial ends where an eighth would fire. Each
    /// interval also adds a uniform random delay in
    /// `[0, RETRANSMIT_JITTER_MAX]`. Fixed constants of the KEM suites, not
    /// part of the `TimingProfile`; the DH suites' `RETRANSMIT_BASE` and
    /// `HANDSHAKE_GIVEUP` are unaffected.
    ///
    /// **Recommended.** Spec: CN-4, HK-4.
    pub(crate) const DIAL_INTERVALS_MS: [u64; DIAL_ATTEMPTS] =
        [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000];

    /// Attempts per KEM dial: seven, never an eighth.
    ///
    /// **Recommended.** Spec: CN-4, HK-4.
    pub(crate) const DIAL_ATTEMPTS: usize = 7;

    /// How soon an ML-KEM dial resends its confirmation PING, in
    /// milliseconds.
    ///
    /// While an installed attempt awaits establishment, this value replaces
    /// the probe timeout's no-sample interval; the backoff is the probe
    /// timeout's own, doubling per resend up to
    /// [`PTO_BACKOFF_CAP`](super::PTO_BACKOFF_CAP) times this value. The
    /// confirmation therefore goes at 0, 250, 750, 1 750 and 3 750 ms after
    /// the keys are installed, then every 2 s, until the dial is
    /// established or the attempt ends.
    ///
    /// **Recommended.** Spec: CN-4, HK-4.
    pub(crate) const CONFIRM_RESEND_MS: u64 = 250;

    /// The sum of [`DIAL_INTERVALS_MS`]: a dial that is never answered ends
    /// at 127 s plus the seven jitter draws (at most about 129.3 s).
    ///
    /// **Recommended.** Spec: CN-4, HK-4.
    pub(crate) const DIAL_NOMINAL_END_MS: u64 = 127_000;

    /// How long a message-2 partial of the KEM initiator's table can still
    /// complete, from its first fragment.
    ///
    /// Its own constant, equal in value to and independent of the responder's
    /// `FRAG_PARTIAL_TTL`: no initiator timer is tied to a responder timer.
    ///
    /// **Local.** Spec: CN-4, HK-3.
    pub(crate) const RESP_PARTIAL_TTL: Duration = Duration::from_millis(RESP_PARTIAL_TTL_MS);
    const RESP_PARTIAL_TTL_MS: u64 = 2_000;

    // The dial schedule, tied at compile time: the intervals double from
    // 1 s, and they sum to 127 s.
    const _: () = {
        let mut i = 0;
        let mut sum = 0;
        while i < DIAL_ATTEMPTS {
            assert!(DIAL_INTERVALS_MS[i] == 1_000 << i);
            sum += DIAL_INTERVALS_MS[i];
            i += 1;
        }
        assert!(sum == DIAL_NOMINAL_END_MS);
    };

    // ── Compile-time ties ─────────────────────────────────────────────────
    //
    // The KEM codes take none of the DH family's codes
    // nor either reservation, sit below `0x08` (where the first-contact
    // codes `0x08..=0x0b` begin, with `0x0c..` reserved above them), and
    // differ from each other.
    const _: () = assert!(
        PKT_INIT_FRAG != PKT_HANDSHAKE_INIT
            && PKT_INIT_FRAG != PKT_HANDSHAKE_RESP
            && PKT_INIT_FRAG != PKT_DATA
            && PKT_INIT_FRAG != PKT_RESERVED_UNUSED
            && PKT_INIT_FRAG != PKT_RESERVED_COOKIE
            && PKT_INIT_FRAG < 0x08
    );
    const _: () = assert!(
        PKT_RESP_FRAG != PKT_HANDSHAKE_INIT
            && PKT_RESP_FRAG != PKT_HANDSHAKE_RESP
            && PKT_RESP_FRAG != PKT_DATA
            && PKT_RESP_FRAG != PKT_RESERVED_UNUSED
            && PKT_RESP_FRAG != PKT_RESERVED_COOKIE
            && PKT_RESP_FRAG < 0x08
    );
    const _: () = assert!(PKT_INIT_FRAG != PKT_RESP_FRAG);

    // `frag_index` is one byte, so no count may need a
    // 257th value.
    const _: () = assert!(MLKEM1024_INIT_FRAG_COUNT <= u8::MAX as usize + 1);
    const _: () = assert!(MLKEM1024_RESP_FRAG_COUNT <= u8::MAX as usize + 1);
    const _: () = assert!(MLKEM768_INIT_FRAG_COUNT <= u8::MAX as usize + 1);
    const _: () = assert!(MLKEM768_RESP_FRAG_COUNT <= u8::MAX as usize + 1);

    // The per-source bound admits at least one partial and is no larger
    // than the table's capacity.
    const _: () =
        assert!(FRAG_PARTIALS_PER_SOURCE >= 1 && FRAG_PARTIALS_PER_SOURCE <= FRAG_TABLE_CAP);
}

// ═══════════════════════════════════════════════════════════════════════
// The first-contact profile
// ═══════════════════════════════════════════════════════════════════════

/// The first-contact profile's constants (`docs/spec/16-first-contact.md`):
/// its four packet types, its mac1 label, its timers and its caps.
///
/// A first-contact handshake travels in fragments of the KEM family's two
/// shapes: an `FX1_FRAG` has the `INIT_FRAG` header (7 bytes, overhead 23)
/// and `FX2_FRAG` to `FX4_FRAG` the `RESP_FRAG` header (11 bytes, overhead
/// 27), FX-4. [`VERSION`] and [`PROLOGUE`] are shared; the first-contact
/// prologue is built from [`PROLOGUE`], not a new value of it (FX-2(4)).
///
/// The module and every item in it are crate-private. The lengths and
/// counts are tied at compile time: each length to the FX-3(4) formula over
/// hiss's ML-KEM key and ciphertext sizes, each count to
/// [`frag_count`](crate::packet::frag_count) over that length and its
/// fragment overhead.
#[cfg(feature = "first-contact")]
// Used by the first-contact cores.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod first_contact {
    use super::{AEAD_TAG_LEN, kem};

    /// Packet type byte of a message-1 fragment (`FX1_FRAG`, first contact).
    /// Sent by the initiator; admitted only by a first-contact responder.
    ///
    /// **Wire.** Spec: CN-2, FX-4.
    pub(crate) const PKT_FX1_FRAG: u8 = 0x08;

    /// Packet type byte of a message-2 fragment (`FX2_FRAG`, first contact).
    /// Sent by the responder; admitted only by a first-contact initiator.
    ///
    /// **Wire.** Spec: CN-2, FX-4.
    pub(crate) const PKT_FX2_FRAG: u8 = 0x09;

    /// Packet type byte of a message-3 fragment (`FX3_FRAG`, first contact).
    /// Sent by the initiator; admitted only by a first-contact responder.
    ///
    /// **Wire.** Spec: CN-2, FX-4.
    pub(crate) const PKT_FX3_FRAG: u8 = 0x0a;

    /// Packet type byte of a message-4 fragment (`FX4_FRAG`, first contact).
    /// Sent by the responder; admitted only by a first-contact initiator.
    ///
    /// **Wire.** Spec: CN-2, FX-4.
    pub(crate) const PKT_FX4_FRAG: u8 = 0x0b;

    /// The first-contact mac1 key's domain label, 26 bytes: the key is
    /// `BLAKE2b-256(FX_MAC1_LABEL ‖ secret)`, a 58-byte input. Distinct from
    /// [`MAC1_LABEL`](super::MAC1_LABEL), so the two keys never coincide.
    ///
    /// **Wire.** Spec: CN-2, FX-6.
    pub(crate) const FX_MAC1_LABEL: &[u8] = b"slither first-contact mac1";

    /// The longest context, in bytes; the shortest is 1. The prologue
    /// carries the context's length in one byte.
    ///
    /// **Wire.** Spec: CN-2, FX-2.
    pub(crate) const FX_CONTEXT_MAX: usize = 255;

    /// Distinct message 1s a responder answers per window, never refunded;
    /// also the most failed message 1s it remembers.
    ///
    /// **Required (upper bound).** Spec: CN-3, FX-7, FX-11.
    pub(crate) const FX_ATTEMPTS: usize = 8;

    /// Resends of one stored message 2, per attempt.
    ///
    /// **Required (upper bound).** Spec: CN-3, FX-7, FX-11.
    pub(crate) const FX_DUPLICATE_ANSWERS: usize = 8;

    /// Fresh attempts per dial: at most four message 1s in one dial.
    ///
    /// **Required (upper bound).** Spec: CN-3, FX-8, FX-11.
    pub(crate) const FX_FRESH_ATTEMPTS: usize = 3;

    /// The initiator's first wait between two sends of message 1 or of
    /// message 3, in milliseconds; the `n`-th wait is this times
    /// `min(2^n, 8)`.
    ///
    /// **Required (lower bound).** Spec: CN-4, FX-8, FX-11.
    pub(crate) const FX_RESEND_MS: u64 = 250;

    /// How long an answered attempt stays half-open on the responder,
    /// restarted by each send of its message 2 and ending at the window's
    /// deadline at the latest; on the initiator, when a fresh attempt falls
    /// due. Milliseconds.
    ///
    /// **Required (lower bound, responder).** Spec: CN-4, FX-7, FX-8,
    /// FX-11.
    pub(crate) const FX_HALF_OPEN_MS: u64 = 4_000;

    /// How long the initiator waits for message 4 from its first send of
    /// message 3, in milliseconds.
    ///
    /// **Required (upper bound).** Spec: CN-4, FX-8, FX-11.
    pub(crate) const FX_MSG4_WAIT_MS: u64 = 2_000;

    /// How long the responder accepts a confirmation from its first send of
    /// message 4, in milliseconds.
    ///
    /// **Required.** Spec: CN-4, FX-7, FX-11.
    pub(crate) const FX_CONFIRM_LIFETIME_MS: u64 = 4_000;

    /// How long the initiator waits for its confirmation to be acknowledged
    /// from the moment message 4 is read, in milliseconds.
    ///
    /// **Required (lower bound).** Spec: CN-4, FX-8, FX-11.
    pub(crate) const FX_CONFIRM_WAIT_MS: u64 = 6_000;

    /// The longest window or dial, in seconds, from the opening of the
    /// window or the start of the dial.
    ///
    /// **Required (upper bound).** Spec: CN-4, FX-7, FX-8, FX-11.
    pub(crate) const FX_WINDOW_MAX_S: u64 = 120;

    /// The most partial messages a first-contact responder's reassembly
    /// table holds at once (message-1 partials; and message-3 partials per
    /// attempt).
    ///
    /// **Local.** Spec: FX-7.
    // Used by the first-contact responder core. A local value: no test
    // pins it, so the test build needs the allowance too.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) const FX_PARTIALS_CAP: usize = 16;

    /// Bytes of message 1 on ML-KEM-768. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM768_FX_MSG1_LEN: usize = 1200;
    /// Bytes of message 2 on ML-KEM-768. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM768_FX_MSG2_LEN: usize = 2304;
    /// Bytes of message 3 on ML-KEM-768. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM768_FX_MSG3_LEN: usize = 2320;
    /// Bytes of message 4 on ML-KEM-768. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM768_FX_MSG4_LEN: usize = 1120;

    /// Bytes of message 1 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM1024_FX_MSG1_LEN: usize = 1584;
    /// Bytes of message 2 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM1024_FX_MSG2_LEN: usize = 3168;
    /// Bytes of message 3 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM1024_FX_MSG3_LEN: usize = 3184;
    /// Bytes of message 4 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-3.
    pub(crate) const MLKEM1024_FX_MSG4_LEN: usize = 1600;

    /// `FX1_FRAG`s per message 1 on ML-KEM-768. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM768_FX1_FRAG_COUNT: usize = 2;
    /// `FX2_FRAG`s per message 2 on ML-KEM-768. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM768_FX2_FRAG_COUNT: usize = 2;
    /// `FX3_FRAG`s per message 3 on ML-KEM-768. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM768_FX3_FRAG_COUNT: usize = 2;
    /// `FX4_FRAG`s per message 4 on ML-KEM-768: one, complete on arrival.
    /// **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM768_FX4_FRAG_COUNT: usize = 1;

    /// `FX1_FRAG`s per message 1 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM1024_FX1_FRAG_COUNT: usize = 2;
    /// `FX2_FRAG`s per message 2 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM1024_FX2_FRAG_COUNT: usize = 3;
    /// `FX3_FRAG`s per message 3 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM1024_FX3_FRAG_COUNT: usize = 3;
    /// `FX4_FRAG`s per message 4 on ML-KEM-1024. **Wire.** Spec: CN-2, FX-5.
    pub(crate) const MLKEM1024_FX4_FRAG_COUNT: usize = 2;

    // ── Compile-time ties ─────────────────────────────────────────────────
    //
    // The four codes are 0x08 to 0x0b in message order, above every code of
    // the DH and KEM families.
    const _: () = assert!(
        PKT_FX1_FRAG == kem::PKT_RESP_FRAG + 1
            && PKT_FX2_FRAG == PKT_FX1_FRAG + 1
            && PKT_FX3_FRAG == PKT_FX2_FRAG + 1
            && PKT_FX4_FRAG == PKT_FX3_FRAG + 1
    );

    // The label is a different string from the static-keyed mac1's.
    const _: () = assert!(FX_MAC1_LABEL.len() == 26);
    const _: () = assert!(FX_MAC1_LABEL.len() != super::MAC1_LABEL.len());

    // The context's length travels in one byte.
    const _: () = assert!(FX_CONTEXT_MAX == u8::MAX as usize);

    // The responder answers at least one message 1 per allowed fresh
    // attempt, and one for the first (FX-11(1)).
    const _: () = assert!(FX_ATTEMPTS > FX_FRESH_ATTEMPTS);

    // The lengths are FX-3(4)'s formulas over hiss's sizes, with a 16-byte
    // tag: message 1 `PK + 16`, message 2 `CT + (PK + 16) + 16`, message 3
    // `(CT + 16) + (PK + 16) + 16`, message 4 `(CT + 16) + 16`.
    const fn msg_lens(pk: usize, ct: usize) -> [usize; 4] {
        let tag = AEAD_TAG_LEN;
        [
            pk + tag,
            ct + (pk + tag) + tag,
            (ct + tag) + (pk + tag) + tag,
            (ct + tag) + tag,
        ]
    }
    const MLKEM768_LENS: [usize; 4] = msg_lens(
        <hiss::noise::MlKem768 as hiss::curve::Curve>::PUBLIC_KEY_SIZE,
        <hiss::noise::MlKem768 as hiss::curve::KemCurve>::CIPHERTEXT_SIZE,
    );
    const MLKEM1024_LENS: [usize; 4] = msg_lens(
        <hiss::noise::MlKem1024 as hiss::curve::Curve>::PUBLIC_KEY_SIZE,
        <hiss::noise::MlKem1024 as hiss::curve::KemCurve>::CIPHERTEXT_SIZE,
    );
    const _: () = assert!(
        MLKEM768_FX_MSG1_LEN == MLKEM768_LENS[0]
            && MLKEM768_FX_MSG2_LEN == MLKEM768_LENS[1]
            && MLKEM768_FX_MSG3_LEN == MLKEM768_LENS[2]
            && MLKEM768_FX_MSG4_LEN == MLKEM768_LENS[3]
    );
    const _: () = assert!(
        MLKEM1024_FX_MSG1_LEN == MLKEM1024_LENS[0]
            && MLKEM1024_FX_MSG2_LEN == MLKEM1024_LENS[1]
            && MLKEM1024_FX_MSG3_LEN == MLKEM1024_LENS[2]
            && MLKEM1024_FX_MSG4_LEN == MLKEM1024_LENS[3]
    );

    // Each count is the fewest fragments that fit `MAX_DATAGRAM` (FX-5(1)):
    // `FX1_FRAG` at the `INIT_FRAG` overhead, the other three at the
    // `RESP_FRAG` overhead.
    const _: () = {
        use crate::packet::frag_count;
        assert!(
            frag_count(MLKEM768_FX_MSG1_LEN, kem::INIT_FRAG_OVERHEAD) == MLKEM768_FX1_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM768_FX_MSG2_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM768_FX2_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM768_FX_MSG3_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM768_FX3_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM768_FX_MSG4_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM768_FX4_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM1024_FX_MSG1_LEN, kem::INIT_FRAG_OVERHEAD) == MLKEM1024_FX1_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM1024_FX_MSG2_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM1024_FX2_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM1024_FX_MSG3_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM1024_FX3_FRAG_COUNT
        );
        assert!(
            frag_count(MLKEM1024_FX_MSG4_LEN, kem::RESP_FRAG_OVERHEAD) == MLKEM1024_FX4_FRAG_COUNT
        );
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `Duration` in the table is a whole number of milliseconds, so
    /// tokio's paused clock can land exactly on each deadline. A
    /// sub-millisecond timer would make the paused-clock tests flaky by
    /// construction.
    #[test]
    fn timers_are_expressible_in_virtual_time() {
        let timers: &[(&str, Duration)] = &[
            ("CLOSE_LINGER", CLOSE_LINGER),
            ("CLOSE_REPLY_MIN_INTERVAL", CLOSE_REPLY_MIN_INTERVAL),
            ("MAX_ACK_DELAY", MAX_ACK_DELAY),
            ("K_GRANULARITY", K_GRANULARITY),
            ("K_INITIAL_RTT", K_INITIAL_RTT),
            ("RETRANSMIT_BASE", RETRANSMIT_BASE),
            ("RETRANSMIT_JITTER_MAX", RETRANSMIT_JITTER_MAX),
            ("HANDSHAKE_GIVEUP", HANDSHAKE_GIVEUP),
            ("KEEPALIVE_TIMEOUT", KEEPALIVE_TIMEOUT),
            ("DEAD_TIMEOUT", DEAD_TIMEOUT),
            ("PERSISTENT_KEEPALIVE_DEFAULT", PERSISTENT_KEEPALIVE_DEFAULT),
            ("PERSISTENT_KEEPALIVE_MIN", PERSISTENT_KEEPALIVE_MIN),
            ("INTRO_TTL", INTRO_TTL),
            ("SHELL_LATENESS_BOUND", SHELL_LATENESS_BOUND),
        ];

        for (name, d) in timers {
            assert_eq!(
                d.subsec_nanos() % 1_000_000,
                0,
                "{name} is not a whole number of milliseconds: {d:?}"
            );
            assert!(!d.is_zero(), "{name} is zero");
        }
    }

    /// Every frame type is distinct, and nothing but the STREAM range
    /// itself falls inside `FRAME_STREAM_BASE..=FRAME_STREAM_MAX`.
    #[test]
    fn frame_types_are_distinct() {
        let frames: &[(&str, u64)] = &[
            ("FRAME_PADDING", FRAME_PADDING),
            ("FRAME_PING", FRAME_PING),
            ("FRAME_ACK", FRAME_ACK),
            ("FRAME_RESET_STREAM", FRAME_RESET_STREAM),
            ("FRAME_STOP_SENDING_RESERVED", FRAME_STOP_SENDING_RESERVED),
            ("FRAME_STREAM_BASE", FRAME_STREAM_BASE),
            ("FRAME_STREAM_MAX", FRAME_STREAM_MAX),
            ("FRAME_MAX_DATA", FRAME_MAX_DATA),
            ("FRAME_MAX_STREAM_DATA", FRAME_MAX_STREAM_DATA),
            ("FRAME_MAX_STREAMS_BIDI", FRAME_MAX_STREAMS_BIDI),
            ("FRAME_MAX_STREAMS_UNI", FRAME_MAX_STREAMS_UNI),
            // Nothing fails if this table misses a type — which is exactly what makes an omission
            // here a defect rather than a red test.
            ("FRAME_PATH_CHALLENGE", FRAME_PATH_CHALLENGE),
            ("FRAME_PATH_RESPONSE", FRAME_PATH_RESPONSE),
            ("FRAME_CLOSE", FRAME_CLOSE),
            ("FRAME_DATAGRAM", FRAME_DATAGRAM),
            ("FRAME_DATAGRAM_LEN", FRAME_DATAGRAM_LEN),
        ];
        assert_eq!(frames.len(), 16, "the frame table has 16 named types");

        for (i, (name_a, a)) in frames.iter().enumerate() {
            for (name_b, b) in &frames[i + 1..] {
                assert_ne!(a, b, "{name_a} and {name_b} collide at {a:#04x}");
            }
        }

        // Nothing outside the STREAM range's own two endpoints may land
        // inside it: a frame type there would be indistinguishable from a
        // STREAM frame with some flag combination.
        for (name, t) in frames {
            let in_stream_range = (FRAME_STREAM_BASE..=FRAME_STREAM_MAX).contains(t);
            let is_stream_endpoint = *t == FRAME_STREAM_BASE || *t == FRAME_STREAM_MAX;
            assert_eq!(
                in_stream_range, is_stream_endpoint,
                "{name} ({t:#04x}) collides with the STREAM range"
            );
        }
    }

    /// The seven transport error codes are unique, contiguous `0x00..=0x06`
    /// and below [`APPLICATION_ERROR_BASE`]; `0x07..0x10` is the reserved
    /// gap and no constant occupies it.
    ///
    /// This is the standing guard against a restatement of the registry
    /// drifting from the registry.
    #[test]
    fn error_codes_are_distinct_and_below_the_application_base() {
        let codes: &[(&str, u64)] = &[
            ("NO_ERROR", NO_ERROR),
            ("PROTOCOL_VIOLATION", PROTOCOL_VIOLATION),
            ("FLOW_CONTROL_ERROR", FLOW_CONTROL_ERROR),
            ("STREAM_LIMIT_ERROR", STREAM_LIMIT_ERROR),
            ("STREAM_STATE_ERROR", STREAM_STATE_ERROR),
            ("FINAL_SIZE_ERROR", FINAL_SIZE_ERROR),
            ("MESSAGE_OVERFLOW", MESSAGE_OVERFLOW),
        ];
        assert_eq!(codes.len(), 7, "the transport registry has seven codes");

        // Contiguous 0x00..=0x06, in order, each below the application base.
        for (i, (name, code)) in codes.iter().enumerate() {
            assert_eq!(*code, i as u64, "{name} is not at {i:#04x}");
            assert!(
                *code < APPLICATION_ERROR_BASE,
                "{name} is not below APPLICATION_ERROR_BASE"
            );
        }

        // The reserved gap is 0x07..0x10 and it is a gap: nothing named
        // occupies it, so nothing named can be sent from it.
        assert_eq!(APPLICATION_ERROR_BASE, 0x10);
        for (name, code) in codes {
            assert!(
                !(0x07..APPLICATION_ERROR_BASE).contains(code),
                "{name} falls in the reserved gap"
            );
        }
    }

    /// A belt-and-braces runtime mirror of the `MAX_EPOCH_JUMP` const
    /// assertion. The const assertion holds (hiss's constant is
    /// `const`-reachable under `default-features = false`), so this is
    /// redundant on purpose: if a future hiss made the constant
    /// non-const-reachable and the assertion had to be dropped, this test
    /// would become the only pin.
    #[test]
    fn epoch_jump_matches_hiss() {
        assert_eq!(MAX_EPOCH_JUMP, hiss::noise::datagram::MAX_EPOCH_JUMP);
    }
}
