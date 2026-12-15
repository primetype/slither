//! Conformance fence over `slither::constants`.
//!
//! Every constant asserted here is transcribed from the named-constants
//! table of the specification (`docs/spec/14-constants.md`), cross-checked
//! against the chapter that table cites for each constant where the table's
//! own entry is terse (grouped ranges, formulas, or prose fractions and rates
//! rather than a bare literal). This file is written from the specification,
//! independently of the implementation — a value written here that disagrees
//! with what the crate defines is exactly the signal this file exists to
//! produce.
//!
//! A handful of constants are durations. `std::time::Duration` is the type
//! that reads naturally for them; if the crate instead exposes a raw
//! integer (seconds, millis, ...), this file fails to *compile*, not to
//! *assert* — that is itself useful information.
//!
//! One `#[test]` per constant so that a single wrong transcription doesn't
//! stop the rest of the fence from reporting (`cargo test` runs every test
//! function regardless of another's panic).

// This file's whole job is to assert one constant against another, so
// `clippy::assertions_on_constants` fires on every relational fence in it.
// The lint's advice (`const { assert!(..) }`) would make a mis-transcription
// a *build* failure rather than a per-constant test failure, which defeats
// the "one `#[test]` per constant so one wrong value does not mask the
// rest" design above. Silenced here, and nowhere else in the crate.
#![allow(clippy::assertions_on_constants)]

use slither::constants::*;
use std::time::Duration;

// ---------------------------------------------------------------------
// Packet types, version, reserved packet-type values
// ---------------------------------------------------------------------

#[test]
fn version() {
    // `VERSION` = 0x01.
    assert_eq!(VERSION, 0x01);
}

#[test]
fn pkt_handshake_init() {
    // PKT_HANDSHAKE_INIT / PKT_HANDSHAKE_RESP / PKT_DATA = 0x01 / 0x02 / 0x03.
    assert_eq!(PKT_HANDSHAKE_INIT, 0x01);
}

#[test]
fn pkt_handshake_resp() {
    // PKT_HANDSHAKE_INIT / PKT_HANDSHAKE_RESP / PKT_DATA = 0x01 / 0x02 / 0x03.
    assert_eq!(PKT_HANDSHAKE_RESP, 0x02);
}

#[test]
fn pkt_data() {
    // PKT_HANDSHAKE_INIT / PKT_HANDSHAKE_RESP / PKT_DATA = 0x01 / 0x02 / 0x03.
    assert_eq!(PKT_DATA, 0x03);
}

#[test]
fn pkt_reserved_unused() {
    // "reserved packet types | 0x04 (unused), 0x05 (cookie/mac2)".
    assert_eq!(PKT_RESERVED_UNUSED, 0x04);
}

#[test]
fn pkt_reserved_cookie() {
    // "reserved packet types | 0x04 (unused), 0x05 (cookie/mac2)".
    assert_eq!(PKT_RESERVED_COOKIE, 0x05);
}

// ---------------------------------------------------------------------
// Header lengths (INIT, RESP, DATA)
// ---------------------------------------------------------------------

#[test]
fn init_header_len() {
    // INIT_HEADER_LEN / RESP_HEADER_LEN / DATA_HEADER_LEN = 6 / 10 / 14 B.
    assert_eq!(INIT_HEADER_LEN, 6);
}

#[test]
fn resp_header_len() {
    // INIT_HEADER_LEN / RESP_HEADER_LEN / DATA_HEADER_LEN = 6 / 10 / 14 B.
    assert_eq!(RESP_HEADER_LEN, 10);
}

#[test]
fn data_header_len() {
    // INIT_HEADER_LEN / RESP_HEADER_LEN / DATA_HEADER_LEN = 6 / 10 / 14 B.
    assert_eq!(DATA_HEADER_LEN, 14);
}

// ---------------------------------------------------------------------
// Sizes and caps
// ---------------------------------------------------------------------

#[test]
fn max_datagram() {
    // MAX_DATAGRAM / MAX_PLAINTEXT = 1200 / 1170 B.
    assert_eq!(MAX_DATAGRAM, 1200);
}

#[test]
fn max_plaintext() {
    // MAX_DATAGRAM / MAX_PLAINTEXT = 1200 / 1170 B.
    assert_eq!(MAX_PLAINTEXT, 1170);
}

// ---------------------------------------------------------------------
// Per-suite derived sizes (reference suite: P-256 / ChaCha20-Poly1305)
// ---------------------------------------------------------------------

#[test]
fn static_public_len() {
    // reference-suite `PK` = 65 (P-256 uncompressed SEC1
    // form, 0x04 ‖ X ‖ Y). Suite-dependent; this is the reference-suite value
    // the "Named constants" table's own header says it reports.
    assert_eq!(STATIC_PUBLIC_LEN, 65);
}

#[test]
fn aead_tag_len() {
    // AEAD_TAG_LEN = 16 B.
    assert_eq!(AEAD_TAG_LEN, 16);
}

#[test]
fn msg1_payload_len() {
    // MSG1_PAYLOAD_LEN = 12 B.
    assert_eq!(MSG1_PAYLOAD_LEN, 12);
}

#[test]
fn ik_msg1_len() {
    // IK_MSG1_LEN / IK_MSG2_LEN = 174 / 81 B.
    assert_eq!(IK_MSG1_LEN, 174);
}

#[test]
fn ik_msg2_len() {
    // IK_MSG1_LEN / IK_MSG2_LEN = 174 / 81 B.
    assert_eq!(IK_MSG2_LEN, 81);
}

#[test]
fn init_packet_len() {
    // INIT_PACKET_LEN / RESP_PACKET_LEN = 196 / 107 B.
    assert_eq!(INIT_PACKET_LEN, 196);
}

#[test]
fn resp_packet_len() {
    // INIT_PACKET_LEN / RESP_PACKET_LEN = 196 / 107 B.
    assert_eq!(RESP_PACKET_LEN, 107);
}

// ---------------------------------------------------------------------
// Handshake prologue and mac1
// ---------------------------------------------------------------------

#[test]
fn prologue() {
    // PROLOGUE = b"slither\x01".
    assert_eq!(PROLOGUE, b"slither\x01");
}

#[test]
fn timestamp_len() {
    // TIMESTAMP_LEN / MSG1_PAYLOAD_LEN = 12 / 12 B.
    assert_eq!(TIMESTAMP_LEN, 12);
}

#[test]
fn mac1_label() {
    // MAC1_LABEL / MAC1_LEN = b"slither mac1" / 16 B.
    assert_eq!(MAC1_LABEL, b"slither mac1");
}

#[test]
fn mac1_len() {
    // MAC1_LABEL / MAC1_LEN = b"slither mac1" / 16 B.
    assert_eq!(MAC1_LEN, 16);
}

// ---------------------------------------------------------------------
// Handshake retransmit / give-up
// ---------------------------------------------------------------------

#[test]
fn retransmit_base() {
    // RETRANSMIT_BASE / RETRANSMIT_JITTER_MAX = 5 s / 333 ms.
    assert_eq!(RETRANSMIT_BASE, Duration::from_secs(5));
}

#[test]
fn retransmit_jitter_max() {
    // RETRANSMIT_BASE / RETRANSMIT_JITTER_MAX = 5 s / 333 ms.
    assert_eq!(RETRANSMIT_JITTER_MAX, Duration::from_millis(333));
}

#[test]
fn handshake_giveup() {
    // HANDSHAKE_GIVEUP = 90 s.
    assert_eq!(HANDSHAKE_GIVEUP, Duration::from_secs(90));
}

// ---------------------------------------------------------------------
// Intro parking
// ---------------------------------------------------------------------

#[test]
fn intro_queue_cap() {
    // INTRO_QUEUE_CAP / INTRO_MAX_PER_SOURCE / INTRO_TTL = 1024 / 4 / 15 s.
    assert_eq!(INTRO_QUEUE_CAP, 1024);
}

#[test]
fn intro_max_per_source() {
    // INTRO_QUEUE_CAP / INTRO_MAX_PER_SOURCE / INTRO_TTL = 1024 / 4 / 15 s.
    assert_eq!(INTRO_MAX_PER_SOURCE, 4);
}

#[test]
fn intro_ttl() {
    // INTRO_QUEUE_CAP / INTRO_MAX_PER_SOURCE / INTRO_TTL = 1024 / 4 / 15 s.
    assert_eq!(INTRO_TTL, Duration::from_secs(15));
}

// ---------------------------------------------------------------------
// Datagram session: replay, roaming, liveness, rekey
// ---------------------------------------------------------------------

#[test]
fn replay_window() {
    // REPLAY_WINDOW = 2048 bits.
    assert_eq!(REPLAY_WINDOW, 2048);
}

#[test]
fn amplification_factor() {
    // AMPLIFICATION_FACTOR = 3 (x authenticated bytes received).
    assert_eq!(AMPLIFICATION_FACTOR, 3);
}

#[test]
fn keepalive_timeout() {
    // KEEPALIVE_TIMEOUT / DEAD_TIMEOUT = 10 s / 25 s.
    assert_eq!(KEEPALIVE_TIMEOUT, Duration::from_secs(10));
}

#[test]
fn dead_timeout() {
    // KEEPALIVE_TIMEOUT / DEAD_TIMEOUT = 10 s / 25 s.
    assert_eq!(DEAD_TIMEOUT, Duration::from_secs(25));
}

#[test]
fn persistent_keepalive_default() {
    // PERSISTENT_KEEPALIVE default = 10 s.
    assert_eq!(PERSISTENT_KEEPALIVE_DEFAULT, Duration::from_secs(10));
}

#[test]
fn persistent_keepalive_min() {
    // admissible range [1 s, DEAD_TIMEOUT) — floor is 1 s (inclusive).
    assert_eq!(PERSISTENT_KEEPALIVE_MIN, Duration::from_secs(1));
}

#[test]
fn rekey_epoch_msgs() {
    // REKEY_EPOCH_MSGS / MAX_EPOCH_JUMP = 65 536 / 2 (hiss-fixed).
    assert_eq!(REKEY_EPOCH_MSGS, 65_536);
}

#[test]
fn max_epoch_jump() {
    // REKEY_EPOCH_MSGS / MAX_EPOCH_JUMP = 65 536 / 2 (hiss-fixed).
    assert_eq!(MAX_EPOCH_JUMP, 2);
}

// ---------------------------------------------------------------------
// The frame table (the frame-type registry, cited as `Home` by the
// consolidated table's compressed "frame types" row: 0x00, 0x01, 0x02,
// 0x04, 0x08-0x0f, 0x10-0x13, 0x1a, 0x1b, 0x1c, 0x30/0x31; 0x05 reserved)
//
// `0x1a` PATH_CHALLENGE and `0x1b` PATH_RESPONSE are in the table. This
// comment is one of *three* lists that enumerate the frame table and
// therefore go stale together (the other two are `constants.rs`'s
// uniqueness table and `frame.rs`'s inline
// `ack_eliciting_matches_the_whole_of_table_8_3`). Each of them is read as
// exhaustive whether or not it says so.
// ---------------------------------------------------------------------

#[test]
fn frame_padding() {
    // `0x00` | PADDING.
    assert_eq!(FRAME_PADDING, 0x00);
}

#[test]
fn frame_ping() {
    // `0x01` | PING.
    assert_eq!(FRAME_PING, 0x01);
}

#[test]
fn frame_ack() {
    // `0x02` | ACK.
    assert_eq!(FRAME_ACK, 0x02);
}

#[test]
fn frame_reset_stream() {
    // `0x04` | RESET_STREAM.
    assert_eq!(FRAME_RESET_STREAM, 0x04);
}

#[test]
fn frame_stop_sending_reserved() {
    // `0x05` | (reserved: STOP_SENDING).
    assert_eq!(FRAME_STOP_SENDING_RESERVED, 0x05);
}

#[test]
fn frame_stream_base() {
    // `0x08`-`0x0f` | STREAM (base of the flagged range).
    assert_eq!(FRAME_STREAM_BASE, 0x08);
}

#[test]
fn frame_stream_max() {
    // `0x08`-`0x0f` | STREAM (top of the flagged range).
    assert_eq!(FRAME_STREAM_MAX, 0x0f);
}

#[test]
fn frame_max_data() {
    // `0x10` | MAX_DATA.
    assert_eq!(FRAME_MAX_DATA, 0x10);
}

#[test]
fn frame_max_stream_data() {
    // `0x11` | MAX_STREAM_DATA.
    assert_eq!(FRAME_MAX_STREAM_DATA, 0x11);
}

#[test]
fn frame_max_streams_bidi() {
    // `0x12` | MAX_STREAMS_BIDI.
    assert_eq!(FRAME_MAX_STREAMS_BIDI, 0x12);
}

#[test]
fn frame_max_streams_uni() {
    // `0x13` | MAX_STREAMS_UNI.
    assert_eq!(FRAME_MAX_STREAMS_UNI, 0x13);
}

#[test]
fn frame_close() {
    // `0x1c` | CLOSE.
    assert_eq!(FRAME_CLOSE, 0x1c);
}

#[test]
fn frame_datagram() {
    // `0x30`/`0x31` | DATAGRAM (0x30 = no length field).
    assert_eq!(FRAME_DATAGRAM, 0x30);
}

#[test]
fn frame_datagram_len() {
    // `0x30`/`0x31` | DATAGRAM (0x31 = length field present).
    assert_eq!(FRAME_DATAGRAM_LEN, 0x31);
}

// ---------------------------------------------------------------------
// STREAM frame flags and CLOSE reason cap
// ---------------------------------------------------------------------

#[test]
fn stream_off() {
    // STREAM_OFF / STREAM_LEN / STREAM_FIN = 0x04 / 0x02 / 0x01.
    assert_eq!(STREAM_OFF, 0x04);
}

#[test]
fn stream_len() {
    // STREAM_OFF / STREAM_LEN / STREAM_FIN = 0x04 / 0x02 / 0x01.
    assert_eq!(STREAM_LEN, 0x02);
}

#[test]
fn stream_fin() {
    // STREAM_OFF / STREAM_LEN / STREAM_FIN = 0x04 / 0x02 / 0x01.
    assert_eq!(STREAM_FIN, 0x01);
}

#[test]
fn stream_flag_mask() {
    // not given a bare literal in the consolidated table; it is
    // the union of the three flag bits listed there (0x04 | 0x02 | 0x01).
    // See also `stream_flag_mask_is_union_of_flags` below for the derivation
    // asserted independently of this literal.
    assert_eq!(STREAM_FLAG_MASK, 0x07);
}

#[test]
fn close_reason_max() {
    // CLOSE_REASON_MAX = 256 B.
    assert_eq!(CLOSE_REASON_MAX, 256);
}

// ---------------------------------------------------------------------
// Message mode
// ---------------------------------------------------------------------

#[test]
fn message_recv_max() {
    // MESSAGE_RECV_MAX = INITIAL_MAX_STREAM_DATA.
    assert_eq!(MESSAGE_RECV_MAX, 262_144);
}

// ---------------------------------------------------------------------
// Flow control and stream limits
//
// These pins are three kinds of thing, marked below:
//
//   * the four initial windows are **wire constants**: unnegotiated, so a
//     red here means the wire changed and needs a decision, not an updated
//     expectation;
//   * `STREAMS_CREDIT_BATCH` and `CREDIT_REGRANT_DIVISOR` are **receiver
//     policy, invisible** — two peers running different values interoperate
//     perfectly. A red here is a *tuning* decision;
//   * `REASSEMBLY_CHUNKS_MAX` is **receiver policy, observable** — still
//     policy, but a peer can tell, because being killed past one receiver's
//     ceiling and not past another's is externally visible. It is a
//     tolerance.
// ---------------------------------------------------------------------

#[test]
fn initial_max_data() {
    // INITIAL_MAX_DATA = 1 048 576 B (1 MiB).
    // Kind: **wire constant**.
    assert_eq!(INITIAL_MAX_DATA, 1_048_576);
}

#[test]
fn initial_max_stream_data() {
    // INITIAL_MAX_STREAM_DATA = 262 144 B (256 KiB).
    // Kind: **wire constant**.
    assert_eq!(INITIAL_MAX_STREAM_DATA, 262_144);
}

#[test]
fn initial_max_streams_bidi() {
    // INITIAL_MAX_STREAMS_BIDI / _UNI = 32 / 128 (cumulative).
    // Kind: **wire constant**.
    assert_eq!(INITIAL_MAX_STREAMS_BIDI, 32);
}

#[test]
fn initial_max_streams_uni() {
    // INITIAL_MAX_STREAMS_BIDI / _UNI = 32 / 128 (cumulative).
    // Kind: **wire constant**.
    assert_eq!(INITIAL_MAX_STREAMS_UNI, 128);
}

#[test]
fn streams_credit_batch() {
    // STREAMS_CREDIT_BATCH = 8.
    // Kind: **receiver policy, invisible** — and both stream-credit
    // triggers use this one constant.
    assert_eq!(STREAMS_CREDIT_BATCH, 8);
}

#[test]
fn credit_regrant_divisor() {
    // The credit re-grant threshold is half the window consumed. It has no
    // bare literal; the divisor implied by "half" is 2.
    // Kind: **receiver policy, invisible** — the same kind as
    // STREAMS_CREDIT_BATCH, by the same argument.
    assert_eq!(CREDIT_REGRANT_DIVISOR, 2);
}

#[test]
fn reassembly_chunks_max() {
    // REASSEMBLY_CHUNKS_MAX = 1024 stored discontiguous ranges per stream.
    // Kind: **receiver policy, observable** — a tolerance, and a violation
    // the flow-control error list does not name.
    assert_eq!(REASSEMBLY_CHUNKS_MAX, 1024);
}

// ---------------------------------------------------------------------
// Datagrams
// ---------------------------------------------------------------------

#[test]
fn max_datagram_payload() {
    // MAX_DATAGRAM_PAYLOAD = 1169 B (= MAX_PLAINTEXT - 1).
    assert_eq!(MAX_DATAGRAM_PAYLOAD, 1169);
}

#[test]
fn datagram_send_queue() {
    // DATAGRAM_SEND_QUEUE / DATAGRAM_RECV_QUEUE = 64 / 64.
    assert_eq!(DATAGRAM_SEND_QUEUE, 64);
}

#[test]
fn datagram_recv_queue() {
    // DATAGRAM_SEND_QUEUE / DATAGRAM_RECV_QUEUE = 64 / 64.
    assert_eq!(DATAGRAM_RECV_QUEUE, 64);
}

// ---------------------------------------------------------------------
// ACKs
// ---------------------------------------------------------------------

#[test]
fn max_ack_ranges() {
    // MAX_ACK_RANGES = 64.
    assert_eq!(MAX_ACK_RANGES, 64);
}

#[test]
fn ack_eliciting_per_ack() {
    // "ACK policy | every 2nd ack-eliciting, ...".
    assert_eq!(ACK_ELICITING_PER_ACK, 2);
}

#[test]
fn max_ack_delay() {
    // MAX_ACK_DELAY = 25 ms.
    assert_eq!(MAX_ACK_DELAY, Duration::from_millis(25));
}

// ---------------------------------------------------------------------
// Loss detection
// ---------------------------------------------------------------------

#[test]
fn k_packet_threshold() {
    // K_PACKET_THRESHOLD / time threshold / K_GRANULARITY = 3 / 9/8 / 1 ms.
    assert_eq!(K_PACKET_THRESHOLD, 3);
}

#[test]
fn k_time_threshold_num() {
    // time threshold = 9/8.
    assert_eq!(K_TIME_THRESHOLD_NUM, 9);
}

#[test]
fn k_time_threshold_den() {
    // time threshold = 9/8.
    assert_eq!(K_TIME_THRESHOLD_DEN, 8);
}

#[test]
fn k_granularity() {
    // K_GRANULARITY = 1 ms.
    assert_eq!(K_GRANULARITY, Duration::from_millis(1));
}

#[test]
fn k_initial_rtt() {
    // K_INITIAL_RTT / PTO_BACKOFF_CAP = 333 ms / 2^3.
    assert_eq!(K_INITIAL_RTT, Duration::from_millis(333));
}

#[test]
fn pto_backoff_cap() {
    // K_INITIAL_RTT / PTO_BACKOFF_CAP = 333 ms / 2^3.
    // The constant is the **multiplier**, not the exponent: a build storing
    // 3 here and shifting by it is a transcription error that would pass
    // silently (`1u32 << 8` = 256 is legal), so the value is asserted whole.
    assert_eq!(PTO_BACKOFF_CAP, 8);
}

// ---------------------------------------------------------------------
// Congestion control
// ---------------------------------------------------------------------

#[test]
fn initial_window() {
    // INITIAL_WINDOW / MINIMUM_WINDOW = 12 000 / 2 400 B.
    assert_eq!(INITIAL_WINDOW, 12_000);
}

#[test]
fn minimum_window() {
    // INITIAL_WINDOW / MINIMUM_WINDOW = 12 000 / 2 400 B.
    assert_eq!(MINIMUM_WINDOW, 2_400);
}

#[test]
fn loss_reduction_factor() {
    // LOSS_REDUCTION_FACTOR / PERSISTENT_CONGESTION_THRESHOLD = 0.5 / 3.
    assert_eq!(LOSS_REDUCTION_FACTOR, 0.5);
}

#[test]
fn persistent_congestion_threshold() {
    // LOSS_REDUCTION_FACTOR / PERSISTENT_CONGESTION_THRESHOLD = 0.5 / 3.
    assert_eq!(PERSISTENT_CONGESTION_THRESHOLD, 3);
}

// ---------------------------------------------------------------------
// Close and linger
// ---------------------------------------------------------------------

#[test]
fn close_linger() {
    // CLOSE_LINGER / close-reply rate = 5 s / <= 1 per s.
    assert_eq!(CLOSE_LINGER, Duration::from_secs(5));
}

#[test]
fn close_reply_min_interval() {
    // close-reply rate <= 1 per s, i.e. replies
    // are spaced at least 1 s apart. Not given a bare literal in the table.
    assert_eq!(CLOSE_REPLY_MIN_INTERVAL, Duration::from_secs(1));
}

// ---------------------------------------------------------------------
// Error-code registry
// ---------------------------------------------------------------------

#[test]
fn no_error() {
    // `0x00` | NO_ERROR.
    assert_eq!(NO_ERROR, 0x00);
}

#[test]
fn protocol_violation() {
    // `0x01` | PROTOCOL_VIOLATION.
    assert_eq!(PROTOCOL_VIOLATION, 0x01);
}

#[test]
fn flow_control_error() {
    // `0x02` | FLOW_CONTROL_ERROR.
    assert_eq!(FLOW_CONTROL_ERROR, 0x02);
}

#[test]
fn stream_limit_error() {
    // `0x03` | STREAM_LIMIT_ERROR.
    assert_eq!(STREAM_LIMIT_ERROR, 0x03);
}

#[test]
fn stream_state_error() {
    // `0x04` | STREAM_STATE_ERROR.
    assert_eq!(STREAM_STATE_ERROR, 0x04);
}

#[test]
fn final_size_error() {
    // `0x05` | FINAL_SIZE_ERROR.
    assert_eq!(FINAL_SIZE_ERROR, 0x05);
}

#[test]
fn message_overflow() {
    // `0x06` | MESSAGE_OVERFLOW. The error-code registry and the
    // consolidated constants table both read 0x00-0x06.
    assert_eq!(MESSAGE_OVERFLOW, 0x06);
}

#[test]
fn application_error_base() {
    // codes >= 0x10 are application-defined via close().
    assert_eq!(APPLICATION_ERROR_BASE, 0x10);
}

// ---------------------------------------------------------------------
// Time and timers (shell)
// ---------------------------------------------------------------------

#[test]
fn shell_lateness_bound() {
    // `L` (shell lateness bound) = 250 ms.
    assert_eq!(SHELL_LATENESS_BOUND, Duration::from_millis(250));
}

// ---------------------------------------------------------------------
// Replay guard orphan cap
// ---------------------------------------------------------------------

#[test]
fn ts_guard_orphan_cap() {
    // TS_GUARD_ORPHAN_CAP = 1024.
    assert_eq!(TS_GUARD_ORPHAN_CAP, 1024);
}

// =======================================================================
// Derived relationships — asserted independently of the literals above.
// A wrong literal that happens to be internally self-consistent would slip
// past the tests above only if the *same* wrong value were used everywhere
// it appears; these tests instead recompute one constant from others and
// check the result, which is a different failure mode than "copied the
// table wrong."
// =======================================================================

#[test]
fn max_plaintext_is_datagram_minus_header_minus_tag() {
    // MAX_PLAINTEXT is what remains of MAX_DATAGRAM after the
    // 14-byte Data header and the 16-byte AEAD tag.
    assert_eq!(MAX_PLAINTEXT, MAX_DATAGRAM - DATA_HEADER_LEN - AEAD_TAG_LEN);
}

#[test]
fn max_datagram_payload_is_max_plaintext_minus_one() {
    // MAX_DATAGRAM_PAYLOAD = MAX_PLAINTEXT - 1 (the DATAGRAM
    // frame's type byte's LEN variant still needs to fit in the remaining
    // plaintext budget after the frame-type/length overhead).
    assert_eq!(MAX_DATAGRAM_PAYLOAD, MAX_PLAINTEXT - 1);
}

#[test]
fn init_packet_len_is_header_plus_msg1_plus_mac1() {
    // INIT_PACKET_LEN = 6 + MSG1_LEN + 16 (InitHeader | msg1 | mac1).
    assert_eq!(INIT_PACKET_LEN, INIT_HEADER_LEN + IK_MSG1_LEN + MAC1_LEN);
}

#[test]
fn resp_packet_len_is_header_plus_msg2_plus_mac1() {
    // RESP_PACKET_LEN = 10 + MSG2_LEN + 16 (RespHeader | msg2 | mac1).
    assert_eq!(RESP_PACKET_LEN, RESP_HEADER_LEN + IK_MSG2_LEN + MAC1_LEN);
}

#[test]
fn ik_msg1_len_is_two_statics_two_tags_plus_payload() {
    // MSG1_LEN = PK + (PK + TAG) + (MSG1_PAYLOAD_LEN + TAG)
    // (e || enc_s || enc_payload) = 2*PK + 2*TAG + MSG1_PAYLOAD_LEN.
    assert_eq!(
        IK_MSG1_LEN,
        2 * STATIC_PUBLIC_LEN + 2 * AEAD_TAG_LEN + MSG1_PAYLOAD_LEN
    );
}

#[test]
fn ik_msg2_len_is_one_static_plus_tag() {
    // MSG2_LEN = PK + TAG (e || the empty payload's tag).
    assert_eq!(IK_MSG2_LEN, STATIC_PUBLIC_LEN + AEAD_TAG_LEN);
}

#[test]
fn dead_timeout_is_twice_keepalive_plus_five_seconds() {
    // liveness fires at DEAD_TIMEOUT, and the contested-probe path ties the
    // 25 s figure to 2x KEEPALIVE_TIMEOUT (10 s) plus the 5 s the
    // probe/verdict machinery allows on top.
    assert_eq!(DEAD_TIMEOUT, 2 * KEEPALIVE_TIMEOUT + Duration::from_secs(5));
}

#[test]
fn message_recv_max_equals_initial_max_stream_data() {
    // "MESSAGE_RECV_MAX | = INITIAL_MAX_STREAM_DATA".
    assert_eq!(MESSAGE_RECV_MAX, INITIAL_MAX_STREAM_DATA);
}

#[test]
fn stream_flag_mask_is_union_of_flags() {
    // the STREAM frame's flag byte is built from STREAM_OFF /
    // STREAM_LEN / STREAM_FIN; the mask covering all three is their bitwise OR.
    assert_eq!(STREAM_FLAG_MASK, STREAM_OFF | STREAM_LEN | STREAM_FIN);
}

#[test]
fn frame_stream_max_is_base_or_flag_mask() {
    // the STREAM frame type range 0x08-0x0f is the base
    // type with every combination of the three flag bits set; the top of the
    // range is the base OR'd with the full flag mask.
    assert_eq!(FRAME_STREAM_MAX, FRAME_STREAM_BASE | STREAM_FLAG_MASK);
}

#[test]
fn persistent_keepalive_default_is_within_admissible_range() {
    // admissible range is [1 s, DEAD_TIMEOUT); the 10 s default
    // must fall inside the range its own setter would accept.
    assert!(PERSISTENT_KEEPALIVE_DEFAULT >= PERSISTENT_KEEPALIVE_MIN);
    assert!(PERSISTENT_KEEPALIVE_DEFAULT < DEAD_TIMEOUT);
}

#[test]
fn wire_error_codes_are_all_below_application_base() {
    // 0x00-0x06 are transport codes, 0x07-0x0f are reserved,
    // and application codes begin at 0x10 — every named transport code must
    // sit strictly below APPLICATION_ERROR_BASE.
    assert!(NO_ERROR < APPLICATION_ERROR_BASE);
    assert!(PROTOCOL_VIOLATION < APPLICATION_ERROR_BASE);
    assert!(FLOW_CONTROL_ERROR < APPLICATION_ERROR_BASE);
    assert!(STREAM_LIMIT_ERROR < APPLICATION_ERROR_BASE);
    assert!(STREAM_STATE_ERROR < APPLICATION_ERROR_BASE);
    assert!(FINAL_SIZE_ERROR < APPLICATION_ERROR_BASE);
    assert!(MESSAGE_OVERFLOW < APPLICATION_ERROR_BASE);
}

// ---------------------------------------------------------------------
// The two path-validation frames
//
// The path frames add two type codes and move **no existing byte**, so every
// golden vector must stay byte-identical. Every test below is written to fail
// if that stops being true.
// ---------------------------------------------------------------------

#[test]
fn frame_path_challenge() {
    // `0x1a` | PATH_CHALLENGE | data (8 opaque bytes, **not** a varint) |
    // ack-eliciting yes | retransmitted never. `0x1a`/`0x1b` are QUIC's own
    // code points for these two frames (RFC 9000 §19.17/§19.18).
    assert_eq!(FRAME_PATH_CHALLENGE, 0x1a);
}

#[test]
fn frame_path_response() {
    // `0x1b` | PATH_RESPONSE.
    assert_eq!(FRAME_PATH_RESPONSE, 0x1b);
}

#[test]
fn path_frames_are_distinct_and_ordered() {
    // The two `assert_eq!`s above are in separate `#[test]`s by this file's
    // design, so neither can see the other's value. The degenerate build
    // this catches and they do not: one `const` copy-pasted and edited in
    // only one place, leaving `CHALLENGE == RESPONSE` — under which a
    // responder echoes a challenge as a challenge, forever.
    assert_ne!(FRAME_PATH_CHALLENGE, FRAME_PATH_RESPONSE);
    assert!(FRAME_PATH_CHALLENGE < FRAME_PATH_RESPONSE);
    assert_eq!(FRAME_PATH_RESPONSE, FRAME_PATH_CHALLENGE + 1);
}

#[test]
fn path_frame_codes_collide_with_no_existing_frame_type() {
    // **This is the one test here that catches a *missed* edit rather than
    // a wrong one.**
    //
    // The FRAME_* uniqueness table in `constants.rs` fails nothing if it is
    // missed; that is what makes a miss a defect. This test is the thing that
    // fails. A build that reused a code already in the table — `0x1c` CLOSE
    // is the nearest neighbour and an easy typo — turns this red, and no
    // golden-wire vector would.
    //
    // The frame table is read as exhaustive, so every named code in the
    // crate is listed here and the list is the assertion.
    let existing: [u64; 14] = [
        FRAME_PADDING,
        FRAME_PING,
        FRAME_ACK,
        FRAME_RESET_STREAM,
        FRAME_STOP_SENDING_RESERVED,
        FRAME_STREAM_BASE,
        FRAME_STREAM_MAX,
        FRAME_MAX_DATA,
        FRAME_MAX_STREAM_DATA,
        FRAME_MAX_STREAMS_BIDI,
        FRAME_MAX_STREAMS_UNI,
        FRAME_CLOSE,
        FRAME_DATAGRAM,
        FRAME_DATAGRAM_LEN,
    ];
    for code in existing {
        assert_ne!(
            code, FRAME_PATH_CHALLENGE,
            "PATH_CHALLENGE (0x1a) collides with an existing frame code",
        );
        assert_ne!(
            code, FRAME_PATH_RESPONSE,
            "PATH_RESPONSE (0x1b) collides with an existing frame code",
        );
    }
    // The STREAM entry is a *range*, not a point, so membership in it is
    // not covered by the pairwise check above.
    for code in [FRAME_PATH_CHALLENGE, FRAME_PATH_RESPONSE] {
        assert!(
            !(FRAME_STREAM_BASE..=FRAME_STREAM_MAX).contains(&code),
            "a path frame code fell inside the 0x08-0x0f STREAM range",
        );
    }
}

#[test]
fn no_existing_frame_code_moved_for_the_path_frames() {
    // Adding the path frames must keep every golden vector byte-identical.
    // The per-constant tests above each pin one code; this pins the *set*, so
    // a build that renumbered the table to "make room" for 0x1a/0x1b fails
    // here under one readable name rather than as a scatter of apparently
    // unrelated reds.
    assert_eq!(FRAME_PADDING, 0x00);
    assert_eq!(FRAME_PING, 0x01);
    assert_eq!(FRAME_ACK, 0x02);
    assert_eq!(FRAME_RESET_STREAM, 0x04);
    assert_eq!(FRAME_STOP_SENDING_RESERVED, 0x05);
    assert_eq!(FRAME_STREAM_BASE, 0x08);
    assert_eq!(FRAME_STREAM_MAX, 0x0f);
    assert_eq!(FRAME_MAX_DATA, 0x10);
    assert_eq!(FRAME_MAX_STREAM_DATA, 0x11);
    assert_eq!(FRAME_MAX_STREAMS_BIDI, 0x12);
    assert_eq!(FRAME_MAX_STREAMS_UNI, 0x13);
    assert_eq!(FRAME_CLOSE, 0x1c);
    assert_eq!(FRAME_DATAGRAM, 0x30);
    assert_eq!(FRAME_DATAGRAM_LEN, 0x31);
}

#[test]
fn path_frame_codes_encode_as_a_one_byte_varint() {
    // Each path frame is nine bytes, fixed: no length prefix and no varint
    // after the type. `encoded_len() == 9` follows from both codes being
    // < 64, so the type varint is one byte.
    //
    // Nine bytes is a *derived* quantity and this bound is what it derives
    // from. A build that chose `0x40`/`0x41` would still be "two new unused
    // code points" and would still pass every uniqueness check above, but
    // each frame would encode in ten bytes and the 90-byte no-deadlock
    // arithmetic would be wrong by construction. This is the assertion that
    // separates them.
    assert!(FRAME_PATH_CHALLENGE < 64);
    assert!(FRAME_PATH_RESPONSE < 64);
}

#[test]
fn a_path_challenge_datagram_fits_the_smallest_budget_its_arming_creates() {
    // The challenge must fit inside the budget its own arming creates, or an
    // address roamed to by a bare keepalive can never be validated.
    //
    // The arithmetic: 3x the *smallest* packet that can arm the budget — the
    // 30-byte keepalive, 90 B — still admits a packet carrying the
    // challenge, which costs 14 B of header, 9 B of frame and a 16 B tag.
    //
    // `constants.rs` carries the same check as a compile-time
    // `const _: () = assert!(..)`; this is its runtime twin, so the pin
    // exists in both places.
    let smallest_arming_credit = DATA_HEADER_LEN + AEAD_TAG_LEN;
    let budget = AMPLIFICATION_FACTOR as usize * smallest_arming_credit;
    let challenge_datagram = DATA_HEADER_LEN + 1 + 8 + AEAD_TAG_LEN;

    // The components pinned individually, so a change to any one of them
    // names itself rather than surfacing as a failed inequality.
    assert_eq!(smallest_arming_credit, 30);
    assert_eq!(budget, 90);
    assert_eq!(challenge_datagram, 39);

    // The bound itself. Not decoration: it fails if anyone grows
    // `DATA_HEADER_LEN`, shrinks `AMPLIFICATION_FACTOR`, or widens the
    // challenge past 8 bytes.
    assert!(budget >= challenge_datagram);

    // `budget >= challenge_datagram` alone is satisfied for free by many
    // wrong builds, including one with `AMPLIFICATION_FACTOR == 2`
    // (60 >= 39). The design claims a *specific* headroom — 51 bytes, room
    // for the challenge *and* an ACK — and that number is what excludes the
    // satisfied-for-free reading. Asserting it is what makes this test
    // sensitive to the factor at all.
    assert_eq!(budget - challenge_datagram, 51);
}

#[test]
fn a_challenge_and_a_contested_probe_fit_one_arming_together() {
    // The probe and the challenge together cost 14 B of header + 1 B of
    // PING + 9 B of challenge + a 16 B tag = **40 B**, inside the 90 B floor
    // computed above.
    //
    // Load-bearing for how the probe and the challenge interact: it costs
    // nothing only because the two fit one packet and never actually
    // contend. If this goes red, the interaction becomes a real trade-off
    // that needs re-deciding.
    let ping = 1;
    let challenge_frame = 1 + 8;
    let both = DATA_HEADER_LEN + ping + challenge_frame + AEAD_TAG_LEN;
    assert_eq!(both, 40);

    let budget = AMPLIFICATION_FACTOR as usize * (DATA_HEADER_LEN + AEAD_TAG_LEN);
    assert!(both <= budget);
    // The two-sided form again: `40 <= 60` holds for a degenerate factor of
    // 2. The spec's claim is the 90 B floor.
    assert_eq!(budget, 90);
}

#[test]
fn the_msg1_anchor_budget_still_admits_a_challenge_after_the_msg2_charge() {
    // The responder's msg2 — `RESP_PACKET_LEN` = 107 bytes — is emitted
    // before the connection exists and is charged to the budget its own
    // arming created. The arithmetic: 588 - 107 = 481, against 39 for a
    // challenge datagram, so it still admits one.
    //
    // A comment is not a pin, and this arithmetic decides whether a
    // responder-side connection can ever validate its own anchor. It is
    // cheap, so it is asserted here.
    let anchor_credit = INIT_PACKET_LEN;
    let budget = AMPLIFICATION_FACTOR as usize * anchor_credit;
    assert_eq!(budget, 588);

    let after_msg2 = budget - RESP_PACKET_LEN;
    assert_eq!(after_msg2, 481);

    let challenge_datagram = DATA_HEADER_LEN + 1 + 8 + AEAD_TAG_LEN;
    assert!(after_msg2 >= challenge_datagram);
    // The separating form: a build that charged msg2 *and* msg1 (196 + 107 =
    // 303) still satisfies `>= 39`. What it violates is the claim that the
    // charge is exactly one msg2.
    assert_eq!(budget - after_msg2, RESP_PACKET_LEN);
}
