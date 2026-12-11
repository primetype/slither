//! A RESET_STREAM that arrives while the receive half is still missing
//! bytes below its final size.
//!
//! `docs/spec/09-streams.md`, ST-4(2): *"A RESET_STREAM for a receive half
//! that already has every byte up to its final size and the FIN is ignored
//! if the sizes agree [...] A receive half still missing bytes takes the
//! reset."*
//!
//! The two cases are told apart by the bytes **in hand**, not by the
//! highest offset seen. A FIN-carrying frame that lands beyond a gap pins
//! the final size and raises the highest received offset to it, while the
//! bytes in the gap are still missing: such a half is not complete, and a
//! reset with the same final size must be taken. The first group of tests
//! pins that; the second pins the other side, so that a receive half that
//! simply takes every reset fails as well.

use super::recv::{ReadOutcome, RecvHalf};

/// Read until the half stops yielding bytes, and report what stopped it.
fn read_all(half: &mut RecvHalf) -> (Vec<u8>, ReadOutcome) {
    let mut out = Vec::new();
    let mut buf = [0u8; 4];
    loop {
        match half.read(&mut buf).0 {
            ReadOutcome::Data(0) => return (out, ReadOutcome::Data(0)),
            ReadOutcome::Data(n) => out.extend_from_slice(&buf[..n]),
            other => return (out, other),
        }
    }
}

// ── the half is missing bytes: the reset is taken ──────────────────────────

/// The FIN frame carries `[10, 20)`; `[0, 10)` never arrived. A reset with
/// final size 20 must reach the reader as the reset, with its code, and the
/// buffered `[10, 20)` must be released.
#[test]
fn a_reset_after_a_fin_beyond_a_leading_gap_is_taken() {
    let mut half = RecvHalf::new();
    half.apply_stream(10, b"klmnopqrst", true).unwrap();
    assert_eq!(half.final_size(), Some(20));
    assert_eq!(half.high_water(), 20);
    assert!(half.capacity() > 0, "the FIN frame's bytes are buffered");
    assert_eq!(
        read_all(&mut half),
        (Vec::new(), ReadOutcome::Data(0)),
        "byte 0 is missing, so the reader has nothing yet"
    );

    assert_eq!(half.check_reset(20), Ok(()), "the sizes agree");
    let (delta, newly) = half.apply_reset(20, 7);
    assert!(
        newly,
        "ST-4(2): a receive half still missing bytes takes the reset"
    );
    assert_eq!(
        delta, 0,
        "the FIN frame already counted offset 20 against connection credit"
    );
    assert_eq!(half.capacity(), 0, "the buffered bytes are released");

    assert!(
        half.is_readable(),
        "a reader parked on the gap must be woken"
    );
    let mut buf = [0u8; 8];
    assert_eq!(
        half.read(&mut buf).0,
        ReadOutcome::Reset(7),
        "the reader observes the reset and its code, not a wait"
    );
    assert!(half.is_retired());
}

/// A prefix was delivered and read, then the FIN frame lands beyond a gap
/// in the middle. The reset is taken the same way.
#[test]
fn a_reset_after_a_fin_beyond_a_middle_gap_is_taken_once_the_prefix_was_read() {
    let mut half = RecvHalf::new();
    half.apply_stream(0, b"abcde", false).unwrap();
    assert_eq!(
        read_all(&mut half),
        (b"abcde".to_vec(), ReadOutcome::Data(0))
    );
    half.apply_stream(10, b"klmno", true).unwrap();
    assert_eq!(
        read_all(&mut half),
        (Vec::new(), ReadOutcome::Data(0)),
        "[5, 10) is missing"
    );

    assert_eq!(half.check_reset(15), Ok(()));
    let (delta, newly) = half.apply_reset(15, 9);
    assert!(newly, "ST-4(2): bytes [5, 10) are still missing");
    assert_eq!(delta, 0);
    assert_eq!(half.capacity(), 0, "the buffered [10, 15) is released");

    let mut buf = [0u8; 8];
    assert_eq!(half.read(&mut buf).0, ReadOutcome::Reset(9));
}

/// The same middle gap with the prefix received but not yet read: the
/// reset still wins over the unread prefix, because the half as a whole is
/// incomplete and the peer withdrew it.
#[test]
fn a_reset_after_a_fin_beyond_a_middle_gap_is_taken_over_an_unread_prefix() {
    let mut half = RecvHalf::new();
    half.apply_stream(0, b"abcde", false).unwrap();
    half.apply_stream(10, b"klmno", true).unwrap();

    let (delta, newly) = half.apply_reset(15, 3);
    assert!(newly, "ST-4(2): bytes [5, 10) are still missing");
    assert_eq!(delta, 0);
    assert_eq!(half.capacity(), 0, "both buffered ranges are released");

    let mut buf = [0u8; 8];
    assert_eq!(half.read(&mut buf).0, ReadOutcome::Reset(3));
}

/// After the reset is taken, a retransmission of the missing range (ST-4(2):
/// *"Later STREAM frames for the reset half are checked the same way and
/// discarded"*) stores nothing and does not turn the reset back into data.
#[test]
fn the_missing_range_arriving_after_the_reset_is_discarded() {
    let mut half = RecvHalf::new();
    half.apply_stream(10, b"klmnopqrst", true).unwrap();
    let (_, newly) = half.apply_reset(20, 5);
    assert!(newly, "ST-4(2): bytes [0, 10) are still missing");

    assert_eq!(half.check_stream(0, 10, false), Ok(20));
    half.apply_stream(0, b"abcdefghij", false).unwrap();
    assert_eq!(half.capacity(), 0, "late data is stored nowhere");

    let mut buf = [0u8; 32];
    assert_eq!(half.read(&mut buf).0, ReadOutcome::Reset(5));
}

/// A repeated RESET_STREAM (the sender re-sends it until acknowledged,
/// ST-4(1)) is surfaced once.
#[test]
fn a_repeated_reset_for_a_gapped_half_is_surfaced_once() {
    let mut half = RecvHalf::new();
    half.apply_stream(10, b"klmnopqrst", true).unwrap();
    assert_eq!(half.apply_reset(20, 7), (0, true));
    assert_eq!(half.apply_reset(20, 7), (0, false), "already surfaced");

    let mut buf = [0u8; 8];
    assert_eq!(half.read(&mut buf).0, ReadOutcome::Reset(7));
}

// ── every byte is in hand: the reset is ignored ────────────────────────────

/// Every byte up to the final size arrived, **out of order**: the FIN frame
/// first, the gap filled after it. A reset with the same final size is
/// ignored, and the reader gets every byte and then a clean end.
///
/// This separates a fix that takes the reset whenever the FIN frame came
/// first from one that looks at what is actually in hand.
#[test]
fn a_reset_after_the_gap_was_filled_is_ignored() {
    let mut half = RecvHalf::new();
    half.apply_stream(5, b"fghij", true).unwrap();
    half.apply_stream(0, b"abcde", false).unwrap();

    assert_eq!(half.check_reset(10), Ok(()));
    let (delta, newly) = half.apply_reset(10, 4);
    assert_eq!(delta, 0);
    assert!(
        !newly,
        "ST-4(2): every byte up to the final size and the FIN are in hand"
    );

    assert_eq!(
        read_all(&mut half),
        (b"abcdefghij".to_vec(), ReadOutcome::End),
        "every byte, then end of stream rather than the reset"
    );
    assert!(half.is_retired());
}

/// Part of the stream was already read, the rest (with the FIN) arrived and
/// is unread. A reset with the same final size is ignored, and the reader
/// gets the unread bytes and a clean end.
#[test]
fn a_reset_after_a_partial_read_with_the_rest_in_hand_is_ignored() {
    let mut half = RecvHalf::new();
    half.apply_stream(0, b"abcde", false).unwrap();
    assert_eq!(
        read_all(&mut half),
        (b"abcde".to_vec(), ReadOutcome::Data(0))
    );
    half.apply_stream(5, b"fghij", true).unwrap();

    let (delta, newly) = half.apply_reset(10, 4);
    assert_eq!(delta, 0);
    assert!(
        !newly,
        "ST-4(2): every byte up to the final size and the FIN are in hand"
    );

    assert_eq!(read_all(&mut half), (b"fghij".to_vec(), ReadOutcome::End));
}
