//! **Budget-aware output sizing.**
//!
//! # The behaviour under test
//!
//! When the amplification budget (SE-7) is armed and *tight*, the pump must
//! **size its output to the room that remains** rather than build a
//! full-size candidate and hold it: bound the packing target by the
//! remaining budget, `min(MAX_DATAGRAM, room)`, so the first post-roam
//! packet is small, ack-eliciting and carries the path challenge.
//!
//! The two observable consequences, and they are what is asserted here:
//! application data **moves promptly** after a roam, and what moves is
//! **ack-eliciting**.
//!
//! # What disarms the budget
//!
//! An ACK does not. An ACK is an assertion by whoever holds the key, and the
//! roaming threat model *is* the key holder, so what disarms the budget is a
//! `PATH_RESPONSE` echoing the arming's eight-byte challenge (SE-7(6)).
//! Several tests here therefore deliver an ACK and assert the budget stays
//! **armed**. The packet that must fit the budget is the one carrying the
//! challenge, and it is 39 bytes against a 90-byte floor.
//!
//! # The degenerate case
//!
//! *A bound is only a test if the degenerate case violates it.* "The packet
//! fits the budget" is satisfied by a build that sends nothing at all. So
//! **every fit assertion here is paired with a progress assertion from the
//! other side**, and the boundary tests are two-sided (testing `LEN` and
//! `LEN-1` and never `LEN+1` would leave one side open).
//!
//! The wrong builds, and the assertion that separates each:
//!
//! * Holds a full-size candidate: `!sizes.is_empty()` in every test.
//! * Loosens `admits`, or exempts post-roam output: `total <= room`, and the
//!   running `sent <= 3 × recv`.
//! * Shrinks to a bare ACK: `is_ack_eliciting`, and the Solo/Pair round trip
//!   that validates.
//! * Caps *plaintext* at the remaining *datagram* bytes: `first > room -
//!   OVERHEAD`. The 30-byte overshoot re-refuses its own packet, so nothing
//!   leaves.
//! * Sizes to a fixed small constant: `the_packet_grows_with_the_room…`, two
//!   rooms, two sizes.
//! * Drops the `MAX_DATAGRAM` half of the `min`: `s <= MAX_DATAGRAM` at a
//!   room of 1203.
//!
//! # What is deliberately **not** asserted
//!
//! Whether the pump owes a PING when the admitted room holds nothing
//! ack-eliciting is an open question, so nothing here pins an answer to it.
//!
//! Which frames fill the admitted room, and in what order, is not asserted
//! here either.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::constants;
use crate::core::connection::Connection;
use crate::core::connection::stream_id::Dir;
use crate::core::connection::testfix::{
    Drained, Pair, Solo, Wire, drain, put, t0, tick, v4, write_all,
};
use crate::packet::ReferenceSuite;

type Suite = ReferenceSuite;

// ═══════════════════════════════════════════════════════════════════════
// Vocabulary
// ═══════════════════════════════════════════════════════════════════════

/// The per-packet overhead, in datagram bytes: header + AEAD tag.
///
/// **The units trap.** The budget is charged in *datagram* bytes and
/// `Packing` is bounded in *plaintext* bytes, and the two differ by exactly
/// this. A fix that caps the plaintext at the remaining datagram bytes
/// overshoots by 30 and re-refuses its own packet.
const OVERHEAD: u64 = (constants::DATA_HEADER_LEN + constants::AEAD_TAG_LEN) as u64;

/// A third address — where the peer moves to. Deliberately not `a_addr()`
/// or `b_addr()`, which the fixture already uses as the two anchors.
fn c_addr() -> SocketAddr {
    v4(9, 41_000)
}

/// The remaining amplification room, in **datagram** bytes: `3 × recv − sent`.
///
/// Read through the existing `amplification_budget()` accessor rather than
/// hardcoded, so a fixture whose arming credit drifts turns the *premise*
/// assertion red rather than silently weakening every bound below it.
fn room(conn: &Connection<Suite>) -> u64 {
    let (sent, recv) = conn
        .amplification_budget()
        .expect("this test needs an armed, unvalidated budget");
    constants::AMPLIFICATION_FACTOR
        .saturating_mul(recv)
        .saturating_sub(sent)
}

/// Every datagram a drain produced, by length.
fn sizes(d: &Drained) -> Vec<u64> {
    d.transmits().iter().map(|t| t.data.len() as u64).collect()
}

/// How many bytes of STREAM payload a decoded drain carried.
///
/// **The progress side of every bound in this file.** "A packet went out"
/// is true of a build that emits a bare ACK; "application data moved" is
/// not.
fn stream_bytes(packets: &[Vec<Wire>]) -> usize {
    packets
        .iter()
        .flatten()
        .filter_map(|f| match f {
            Wire::Stream { data, .. } => Some(data.len()),
            _ => None,
        })
        .sum()
}

/// Whether a packet can elicit an ACK.
///
/// Written as *everything except the three quiet frames*: pure-ACK packets
/// are not ack-eliciting (no ACK-of-ACK loops), nor are PADDING and CLOSE
/// (FR-3, FR-7(1)). Deliberately **not** `frame::packet_is_ack_eliciting`: a
/// classifier that agrees with the implementation it is testing asserts
/// nothing, which is why the test fixture re-decodes the wire by hand.
///
/// The open direction is the safe one here: an unknown frame counts as
/// eliciting, so this predicate can only ever fail a build that emits
/// *nothing but* quiet frames, which is exactly the bare-ACK failure.
fn is_ack_eliciting(frames: &[Wire]) -> bool {
    frames
        .iter()
        .any(|f| !matches!(f, Wire::Padding | Wire::Ack { .. } | Wire::Close { .. }))
}

/// The counter field, straight off the datagram header.
fn counter_of(dgram: &[u8]) -> u64 {
    u64::from_le_bytes(
        dgram[6..14]
            .try_into()
            .expect("the 8-byte counter at offset 6"),
    )
}

/// A `PATH_RESPONSE`: the type byte and eight opaque bytes, no length
/// prefix.
///
/// Hand-built here rather than taken from the fixture for the same reason
/// [`is_ack_eliciting`] re-decodes by hand: a builder that shares the
/// implementation's encoder cannot separate a build that mis-encodes from
/// one that mis-parses.
fn path_response_frame(value: [u8; 8]) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, constants::FRAME_PATH_RESPONSE);
    f.extend_from_slice(&value);
    f
}

/// Whether any datagram in `d` carries a `PATH_CHALLENGE` with exactly
/// `value` — searched in the **decrypted plaintext bytes**, not through a
/// frame decoder.
///
/// The nine bytes are fixed-width and self-delimiting, so a byte scan
/// cannot be fooled here by a length field; and staying off the fixture's
/// decoder means this assertion holds whatever that decoder does or does
/// not yet know.
fn carries_challenge(solo: &mut Solo, d: &Drained, value: [u8; 8]) -> bool {
    let mut needle = vec![constants::FRAME_PATH_CHALLENGE as u8];
    needle.extend_from_slice(&value);
    d.transmits().iter().any(|t| {
        let pt = solo.peer.open_dgram(&t.data);
        pt.windows(needle.len()).any(|w| w == needle)
    })
}

/// An ACK covering exactly one counter.
fn ack_frame(largest: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, constants::FRAME_ACK);
    put(&mut f, largest);
    put(&mut f, 0); // ack_delay
    put(&mut f, 0); // range_count
    put(&mut f, 0); // first_range
    f
}

/// A core that has just **roamed**, its amplification budget armed by a
/// packet whose plaintext is `plaintext` bytes of PADDING and nothing else.
///
/// PADDING rather than anything ack-eliciting on purpose: the roaming packet
/// then owes no ACK, so the *only* thing the pump can put on the wire
/// afterwards is application data. That removes the one way a stalled build
/// could look alive — emitting the ACK it happened to owe — and makes
/// `!sizes.is_empty()` a statement about the defect and nothing else.
///
/// `plaintext = 0` is the 30-byte keepalive case: a keepalive is an empty
/// plaintext, a 30-byte datagram, and `3 × 30` is a budget of 90 bytes.
fn roamed_with(now: Instant, plaintext: usize) -> Solo {
    let mut solo = Solo::installed_at(now);
    assert!(
        solo.conn.amplification_budget().is_none(),
        "fixture premise: this core starts **validated** (the \
         budget arms on the msg1 anchor or on a roam, and this constructor \
         is neither), so the roam below is demonstrably what arms it"
    );

    let pad = vec![constants::FRAME_PADDING as u8; plaintext];
    let _ = solo.deliver_from(now, c_addr(), &pad);

    let credit = OVERHEAD + plaintext as u64;
    assert_eq!(
        solo.conn.amplification_budget(),
        Some((0, credit)),
        "fixture premise: `commit_roam` arms at exactly the roaming \
         datagram's length and nothing has been spent — a \
         PADDING-only plaintext is not ack-eliciting, so no ACK is owed"
    );
    solo
}

// ═══════════════════════════════════════════════════════════════════════
// 1 — the headline: a tight budget still moves data, at once
// ═══════════════════════════════════════════════════════════════════════

/// The tight-budget scenario, at its exact numbers.
///
/// A connection roams on a 30-byte keepalive. Its budget is 90 datagram
/// bytes. 2 KiB of application data is pending. A ~90-byte packet would fit
/// immediately, be ack-eliciting, and validate the address in one round
/// trip; a build where nothing shrinks to fit sends nothing for ~20 rounds.
///
/// **What the broken build does:** builds a 1 200-byte candidate,
/// `admits(1200)` refuses it against 90 bytes of room, `restore` + `break`.
/// Zero transmits. The units error lands in the same place from the other
/// direction: plaintext capped at 90 gives a 120-byte datagram, which is
/// also refused.
#[test]
fn a_tight_budget_after_a_roam_still_moves_application_data_at_once() {
    let now = t0();
    let mut solo = roamed_with(now, 0);

    let before = room(&solo.conn);
    assert_eq!(before, 90, "3 × a 30-byte keepalive");

    let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut solo.conn, now, r, &[0xC3u8; 2048]);
    let d = drain(&mut solo.conn);
    let s = sizes(&d);

    // ── the progress side. This is the assertion a bare
    //    "the packet fits" bound would pass vacuously, because a build that
    //    sends nothing satisfies every upper bound for free.
    assert!(
        !s.is_empty(),
        "a ~90-byte packet fits *now*, and holding a full-size \
         candidate is the one behaviour that prevents the escape the budget \
         exists to permit"
    );

    // ── the fit side. The admission predicate does not move.
    assert!(
        s.iter().all(|&n| n <= before),
        "the budget binds all output: {s:?} against {before} bytes of room"
    );
    assert!(
        s.iter().sum::<u64>() <= before,
        "the budget binds the *episode*, not just each packet: {s:?} sums past \
         {before}"
    );

    // ── and what moved was application data, not a bare ACK.
    let packets = solo.packets(&d);
    assert!(
        stream_bytes(&packets) > 0,
        "the point of the fix is that **application data** moves; a packet \
         carrying no STREAM bytes leaves the stall exactly where it was, one \
         indirection later"
    );
    assert!(
        is_ack_eliciting(&packets[0]),
        "an ACK does not validate anything; what ends the \
         unvalidated state is a PATH_RESPONSE, and the challenge that asks \
         for one is itself ack-eliciting — so a non-ack-eliciting first \
         packet means neither mechanism is running"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// 2 — the round trip the shrunken packet exists to buy
// ═══════════════════════════════════════════════════════════════════════

/// The purpose, end to end on one core: the shrunken packet **carries the
/// challenge** whose echo disarms the budget — *"validates the address at
/// once"*.
///
/// An ACK of the shrunken packet does not disarm the budget: an ACK is four
/// plaintext integers under AEAD and the peer holds the key, so `largest`
/// proves nothing. The ACK arrives here and the budget must **still be
/// armed**. What disarms it is a `PATH_RESPONSE` echoing the eight bytes
/// the shrunken packet carried.
///
/// **What the broken builds do:** with no transmit there is nothing to
/// carry the challenge and the connection cannot leave the unvalidated
/// state at all. A build that shrinks to a bare ACK fails
/// `is_ack_eliciting`. A build that packs a PING where the challenge
/// belongs passes both of those and then stalls forever on an ACK that
/// proves nothing — which is why the challenge is asserted for by
/// **value**, against the arming's own bytes.
///
/// The closing assertion is the other half: once validated, the cap is
/// genuinely **gone**, not merely enlarged. A build that shrank correctly
/// but kept sizing to a stale room would still be crawling.
#[test]
fn the_shrunken_packet_carries_the_challenge_whose_echo_validates() {
    let now = t0();
    let mut solo = roamed_with(now, 0);
    let before = room(&solo.conn);
    let challenge = solo
        .conn
        .outstanding_challenge()
        .expect("the roam armed the budget and drew a challenge");

    let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut solo.conn, now, r, &[0x5Au8; 2048]);
    let d = drain(&mut solo.conn);
    let ts = d.transmits();
    assert!(
        !ts.is_empty(),
        "nothing left the sender, so nothing carried the challenge and \
         the proof can never be asked for"
    );

    let counter = counter_of(&ts[0].data);
    let packets = solo.packets(&d);
    assert!(
        is_ack_eliciting(&packets[0]),
        "a packet sized to fit the budget is useless if what \
         fits is a bare ACK"
    );
    assert!(
        carries_challenge(&mut solo, &d, challenge),
        "the shrunken packet must carry the arming's own challenge; a PING \
         here elicits an ACK that validates nothing and reproduces the \
         stall one indirection later"
    );

    // The peer ACKs it — **from the address the session roamed to**. That
    // is not enough to validate it.
    let d_ack = solo.deliver_from(now, c_addr(), &ack_frame(counter));
    assert!(
        solo.conn.amplification_budget().is_some(),
        "an ACK is an assertion by whoever holds the key, and the roaming \
         threat model *is* the key holder: the budget stays armed"
    );

    // …and the echo is.
    let _ = solo.deliver_from(now, c_addr(), &path_response_frame(challenge));
    assert!(
        solo.conn.amplification_budget().is_none(),
        "a PATH_RESPONSE echoing the arming's challenge, \
         from the address in question, is return routability proven"
    );

    // The cap is gone, not merely wider.
    let _ = write_all(&mut solo.conn, now, r, &[0x5Au8; 8192]);
    let d_after = drain(&mut solo.conn);
    let biggest = sizes(&d_ack)
        .into_iter()
        .chain(sizes(&d_after))
        .max()
        .unwrap_or(0);
    assert!(
        biggest > before,
        "after validation nothing is bound by the old {before}-byte room; \
         the largest packet was {biggest}"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// 3 — the sweep: every tight room admits a packet, and nearly fills it
// ═══════════════════════════════════════════════════════════════════════

/// The units trap gets its own bound, at six different rooms.
///
/// A single room can hide an off-by-30: `min(MAX_DATAGRAM, room)` and
/// `min(MAX_DATAGRAM, room) - 30` differ by an amount that is a large
/// fraction of a 90-byte room and a rounding error in a 1 140-byte one. So
/// the fit is asserted **two-sided at each room**: at most `room`, and
/// strictly more than `room - OVERHEAD`.
///
/// **Why the lower bound is principled and not an arbitrary slack.** The
/// overhead is exactly 30 bytes. Landing 30 or more bytes short of the room
/// means one whole packet's overhead was subtracted twice: the units error
/// in its surviving form, the one where the packet is not re-refused but is
/// silently smaller than it should be. A byte or two of varint
/// self-reference in the STREAM header cannot reach 30.
///
/// **What the broken builds do:** one that holds everything, at every room,
/// sends nothing. The double-subtracting build lands at `room - 30` or
/// below.
#[test]
fn every_tight_room_admits_a_data_bearing_packet_that_nearly_fills_it() {
    for plaintext in [0usize, 10, 30, 90, 200, 350] {
        let now = t0();
        let mut solo = roamed_with(now, plaintext);
        let before = room(&solo.conn);
        assert!(
            before < constants::MAX_DATAGRAM as u64,
            "premise: room {before} must be *tight*, or the sizing rule is \
             not exercised at all"
        );

        let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
        let _ = write_all(&mut solo.conn, now, r, &[0x11u8; 4096]);
        let d = drain(&mut solo.conn);
        let s = sizes(&d);

        assert!(
            !s.is_empty(),
            "room {before}: nothing left the sender, with 4 KiB pending"
        );
        assert!(
            s.iter().sum::<u64>() <= before,
            "room {before}: the budget is exceeded by {s:?}"
        );
        assert!(
            s[0] > before.saturating_sub(OVERHEAD),
            "room {before}: the first packet is {} bytes, which is a whole \
             {OVERHEAD}-byte overhead short; the two units \
             differ by exactly the overhead",
            s[0]
        );

        let packets = solo.packets(&d);
        assert!(
            stream_bytes(&packets) > 0,
            "room {before}: the packet that fits carried no application data"
        );
        assert!(
            is_ack_eliciting(&packets[0]),
            "room {before}: the first packet must be ack-eliciting"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 4 — the `min` has two halves, and both are tested from both sides
// ═══════════════════════════════════════════════════════════════════════

/// `min(MAX_DATAGRAM, room)` — one room under the crossover, one exactly on
/// it, one over.
///
/// Both sides of the boundary are tested deliberately: testing only rooms
/// below `MAX_DATAGRAM` exercises the `room` half of the `min` and never
/// the `MAX_DATAGRAM` half, and a build that dropped the latter would emit
/// a **1 203-byte datagram** — over the 1 200-byte datagram limit, and
/// *admitted*, because the budget genuinely has 1 203 bytes of room.
/// Nothing else in this file would catch it.
///
/// The rooms are chosen so `3 × credit` lands exactly: a PADDING plaintext
/// of 369/370/371 bytes is a 399/400/401-byte datagram, funding 1 197 /
/// 1 200 / 1 203.
///
/// **What the broken builds do:** at 1 197 a build that caps only at
/// `MAX_DATAGRAM` builds 1 200, is refused, and sends nothing. At 1 203 a
/// build that caps only at `room` sends 1 203.
#[test]
fn the_packing_target_is_min_of_max_datagram_and_the_room_on_both_sides() {
    for (plaintext, expected) in [(369usize, 1_197u64), (370, 1_200), (371, 1_203)] {
        let now = t0();
        let mut solo = roamed_with(now, plaintext);
        let before = room(&solo.conn);
        assert_eq!(before, expected, "premise: the room straddles MAX_DATAGRAM");

        let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
        let _ = write_all(&mut solo.conn, now, r, &[0x99u8; 8192]);
        let d = drain(&mut solo.conn);
        let s = sizes(&d);

        assert!(
            !s.is_empty(),
            "room {before}: nothing left the sender, with 8 KiB pending"
        );
        assert!(
            s.iter().all(|&n| n <= constants::MAX_DATAGRAM as u64),
            "room {before}: the MAX_DATAGRAM half of `min(MAX_DATAGRAM, \
             room)` — {s:?} exceeds the 1 200-byte datagram limit"
        );
        assert!(
            s.iter().all(|&n| n <= before),
            "room {before}: the `room` half of the `min` — {s:?}"
        );
        assert!(
            s.iter().sum::<u64>() <= before,
            "room {before}: the budget over the episode — {s:?}"
        );

        let target = before.min(constants::MAX_DATAGRAM as u64);
        assert!(
            s[0] > target - OVERHEAD,
            "room {before}: the first packet is {} against a target of \
             {target}; a whole {OVERHEAD}-byte overhead is missing",
            s[0]
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 5 — the size follows the room, and is not a constant that happens to fit
// ═══════════════════════════════════════════════════════════════════════

/// **The assertion that survives if the saturation bound above is judged too
/// strict.**
///
/// An upper bound alone, like *"no interval exceeds base + jitter"*, passes
/// a core with no jitter at all; the fix is to assert from the side that
/// separates, *not all intervals equal*. The same shape applies here. A
/// build that emits one small fixed-size packet whenever the budget is
/// tight satisfies every upper bound in this file, moves data, is
/// ack-eliciting, and validates the address, and is still not the rule.
/// Three rooms, three strictly increasing first packets, and no absolute
/// size claimed anywhere.
#[test]
fn the_packet_grows_with_the_room_rather_than_sitting_at_a_fixed_size() {
    let mut observed: Vec<(u64, u64)> = Vec::new();

    for plaintext in [0usize, 90, 300] {
        let now = t0();
        let mut solo = roamed_with(now, plaintext);
        let before = room(&solo.conn);

        let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
        let _ = write_all(&mut solo.conn, now, r, &[0x22u8; 4096]);
        let d = drain(&mut solo.conn);
        let s = sizes(&d);
        assert!(!s.is_empty(), "room {before}: nothing left the sender");
        observed.push((before, s[0]));
    }

    for w in observed.windows(2) {
        let (small_room, small) = w[0];
        let (big_room, big) = w[1];
        assert!(
            big_room > small_room,
            "the fixture must present a strictly larger room: {small_room} \
             then {big_room}"
        );
        assert!(
            big > small,
            "the packing target is bounded by the *room*, so a \
             larger room must produce a larger first packet: {small} bytes \
             at room {small_room}, {big} bytes at room {big_room}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 6 — shrinking is not a licence: the predicate still refuses
// ═══════════════════════════════════════════════════════════════════════

/// The change is to what the pump **builds**, never to what the budget
/// **permits**.
///
/// The cumulative bound is unconditional and cannot produce a false red: a
/// build that exempts post-roam output from `admits`, or that treats a
/// shrunken packet as admissible by construction, pushes 4 KiB through a
/// 90-byte room and fails it. The emptiness check that follows is guarded by
/// the room it needs, because an over-conservative-but-correct build would
/// legitimately have room left for a second packet, and a test that reddens
/// on that is asserting something the rule does not say.
///
/// The `is_some` assertion is load-bearing: no `PATH_RESPONSE` has arrived,
/// so **nothing** may have validated this address. A build that disarmed
/// the budget to make its own packet fit would reopen the reflector the
/// amplification limit exists to close, and would pass every size bound in
/// this file.
#[test]
fn shrinking_to_fit_does_not_loosen_what_the_budget_permits() {
    let now = t0();
    let mut solo = roamed_with(now, 0);
    let before = room(&solo.conn);

    let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut solo.conn, now, r, &[0x33u8; 4096]);
    let first = drain(&mut solo.conn);
    let spent: u64 = sizes(&first).iter().sum();

    assert!(spent > 0, "something must move");
    assert!(
        solo.conn.amplification_budget().is_some(),
        "the address validates on a matching `PATH_RESPONSE` and on nothing \
         else. None has arrived, so the budget must still be armed; a build \
         that disarmed it to make its own packet fit passes every size bound \
         here and is the reflector the amplification limit exists to close"
    );

    let after = room(&solo.conn);
    assert!(
        after < before,
        "the shrunken packet must be **charged**: {after} against {before}"
    );

    // A second pass at the same instant, with ~4 KiB still pending.
    tick(&mut solo.conn, now);
    let second = drain(&mut solo.conn);
    let more: u64 = sizes(&second).iter().sum();

    assert!(
        spent + more <= before,
        "the budget over the whole episode: {spent} + {more} against \
         {before} bytes of room (the predicate does not move)"
    );

    if after < OVERHEAD + 1 {
        assert!(
            second.transmits().is_empty(),
            "{after} bytes of room cannot hold the minimum {}-byte datagram, \
             and the budget **holds** what does not fit — it does not truncate and \
             does not send anyway",
            OVERHEAD + 1
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 7 — the ~20 stalled rounds, round by round
// ═══════════════════════════════════════════════════════════════════════

/// Without sizing, 2 048 bytes of application data cannot leave for ~20
/// keepalive rounds (~200 s). This is that episode, asserted **per round**.
///
/// Each round delivers one further keepalive-sized packet from the same,
/// still-unvalidated address: pure budget credit, no `PATH_RESPONSE`, so
/// the budget never disarms. Every round therefore nets exactly `3 × 30`
/// bytes of fresh room, and every round must move application data.
///
/// **What the broken build does:** moves nothing, in every round — the
/// candidate is full-size each time and refused each time. A build that
/// shrinks only *once*, on the packet immediately after the roam, moves data
/// in round 0 and stalls from round 1; the loop catches that too, which a
/// single-shot test would not.
///
/// The per-round `sent <= 3 × recv` check is the amplification limit's
/// actual invariant, re-read from the accessor each round rather than
/// inferred from the sizes.
#[test]
fn each_credited_round_moves_application_data_instead_of_banking_it() {
    let now = t0();
    let mut solo = roamed_with(now, 0);

    let r = solo.conn.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut solo.conn, now, r, &[0x44u8; 8192]);
    let _ = drain(&mut solo.conn);

    let mut delivered = 0usize;
    for round in 0..6 {
        // A keepalive is an empty plaintext: no frames, so no ACK is owed
        // and none is sent. Same source address: this credits the budget,
        // it does not roam and does not validate.
        let d = solo.deliver_from(now, c_addr(), &[]);
        let moved_on_recv = stream_bytes(&solo.packets(&d));

        // A build that plans on the timeout path rather than the receive
        // path is not wrong; take both before judging the round.
        tick(&mut solo.conn, now);
        let d2 = drain(&mut solo.conn);
        let moved_on_tick = stream_bytes(&solo.packets(&d2));

        let moved = moved_on_recv + moved_on_tick;
        assert!(
            moved > 0,
            "round {round}: 90 further bytes of room arrived and a \
             data-bearing packet fits them. The budget exists \
             to be *escaped* by a round trip, and holding a full packet is \
             the one behaviour that prevents the escape"
        );
        delivered += moved;

        let (sent, recv) = solo
            .conn
            .amplification_budget()
            .expect("no ACK has been sent, so the address is still unvalidated");
        assert!(
            sent <= constants::AMPLIFICATION_FACTOR.saturating_mul(recv),
            "round {round}: the amplification inequality, {sent} sent against {recv} \
             received"
        );
    }

    // Not `> 0`: that is already implied by the loop and would assert
    // nothing. Six rounds each opening 90 datagram bytes of room means ~60
    // plaintext bytes per round, so a build that moves the room's worth
    // each time lands in the hundreds, and one that dribbles a byte per
    // round to satisfy the loop lands at 6.
    assert!(
        delivered > 60,
        "six credited rounds moved {delivered} application bytes in total — \
         less than the plaintext room of a *single* round, so the sizing is \
         not tracking the budget"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// 8 — two real cores: the roam, and the round trip that ends it
// ═══════════════════════════════════════════════════════════════════════

/// The whole point, with no synthesised frames anywhere: `b` roams, `b` has
/// application data, and `b`'s address is validated one round trip later.
///
/// **What the broken build does, and why this test needs `Pair`.** The
/// roaming packet here *is* ack-eliciting, so `b` owes an ACK, and a broken
/// build can still emit that ACK on its standalone path. So "a packet went
/// out" proves nothing on this fixture, and the assertion has to be the end
/// state: `b.amplification_budget()` becoming `None`. That end state has
/// one route and only one: `b`'s output carries a `PATH_CHALLENGE` and `a`
/// echoes it. A build that emits a bare ACK, or a PING, or nothing at all
/// fails here.
#[test]
fn two_cores_validate_the_roamed_address_within_one_round_trip() {
    let now = t0();
    let mut p = Pair::installed_at(now);
    assert!(
        p.b.amplification_budget().is_none(),
        "fixture premise: both halves of `installed_at` start validated"
    );

    // `a` moves. A small ack-eliciting packet from the new source is the
    // roam predicate in full (at core level the source is simply the
    // address handed to `handle_datagram`).
    let ra = p.a.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut p.a, now, ra, &[0x77u8; 64]);
    let _ = p.drain_a();
    let _ = p.flush_a_to_b_from(now, c_addr());

    let before = room(&p.b);
    assert!(
        before < constants::MAX_DATAGRAM as u64,
        "premise: the roam leaves a room of {before}, which must be tight \
         enough that a full-size candidate does not fit"
    );

    // Now `b` has application data and an unvalidated address.
    let rb = p.b.open(Dir::Uni).expect("a uni stream opens");
    let _ = write_all(&mut p.b, now, rb, &[0x88u8; 4096]);
    let d = p.drain_b();
    let s = sizes(&d);

    assert!(
        !s.is_empty(),
        "room {before}: `b` put nothing on the wire with 4 KiB pending"
    );
    assert!(
        s.iter().sum::<u64>() <= before,
        "room {before}: the budget binds `b`'s output — {s:?}"
    );

    // One round trip. The clock advances past the delayed-ACK ceiling twice
    // so the test holds whether `a` acknowledges immediately (the
    // out-of-order rule, RC-3(3)) or on the delayed-ACK timer.
    let later = now + constants::MAX_ACK_DELAY + Duration::from_millis(1);
    let _ = p.flush_b_to_a(later);
    let settled = later + constants::MAX_ACK_DELAY + Duration::from_millis(1);
    // `a`'s reply has to reach `b` **from `b`'s anchor**. `apply_live`
    // gates `on_path_response` on `from_anchor`, so a response carrying
    // `a`'s *original* source validates nothing however correct its bytes:
    // a peer that echoes from its old address has proved nothing about the
    // new one. `a` never rebound, because at core level the roam was
    // expressed by handing `b` a different source address, not by moving
    // `a`.
    //
    // What crosses here is the `PATH_RESPONSE`, not an ACK. `b`'s post-roam
    // packet carries its `PATH_CHALLENGE`; `a` answers with a
    // `PATH_RESPONSE` on the receive, which `drain_a` queues; this delivery
    // is what carries it back.
    //
    // `pump()` drives both legs with the **default** addresses and
    // therefore cannot express this exchange at all; only the `_from`
    // helper can.
    //
    // `a` owes its ACK on the **delayed-ACK timer**: `b` sent one
    // ack-eliciting packet and `ACK_ELICITING_PER_ACK` is 2, so nothing is
    // owed immediately. `flush_b_to_a` calls `handle_datagram` and
    // `drain_a` but never `handle_timeout`, so the timer never fires and
    // `a` emits nothing at all.
    p.a.handle_timeout(settled);
    let _ = p.drain_a();
    let db = p.flush_a_to_b_from(settled, c_addr());

    assert!(
        p.b.amplification_budget().is_none(),
        "`b`'s post-roam output must carry its `PATH_CHALLENGE`, so that \
         `a`'s echo disarms the budget within one round trip. Still armed \
         means the output was a bare ACK, a PING where the challenge \
         belongs, or nothing at all"
    );

    // And the escape is real, not merely recorded: once the budget is gone
    // `b` puts more on the wire than the budget would ever have permitted.
    // Counted from `b`'s own transmits rather than from `a`'s reader, so
    // this does not also depend on the order in which streams are claimed.
    let total: u64 = s.iter().sum::<u64>() + sizes(&db).iter().sum::<u64>();
    assert!(
        total > before,
        "the address validated, so more than the {before}-byte budget must \
         have left `b`: {total} bytes did"
    );
}
