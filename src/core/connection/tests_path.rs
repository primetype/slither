//! Path validation: the `PATH_CHALLENGE` / `PATH_RESPONSE` exchange that lifts
//! the amplification limit on a new peer address (SE-6, SE-7).
//!
//! # What every test in this file is defending
//!
//! An ACK is not a proof of receipt on a new path: `largest` is an
//! **assertion by whoever holds the key**, and the roaming threat model *is*
//! the key holder. A connected peer could announce a move to a victim, wait
//! for one sealed packet, and return a **forged ACK** spoofed from the
//! victim: two packets, after which reflection at the victim would be
//! unbounded. So ACK frames never validate an address; only a matching
//! `PATH_RESPONSE` does.
//!
//! The load-bearing assertions here are therefore the **negative** ones. A
//! build that adds `PATH_CHALLENGE`/`PATH_RESPONSE` correctly *and leaves
//! `on_ack_covering` wired to the budget* passes every "the challenge
//! works" test in this file and is still defeated by that attack.
//! [`an_ack_covering_everything_validates_nothing`] and its siblings are
//! what separate those two builds.
//!
//! # Two places where the rules interact
//!
//! 1. **The rank of the path frames against the contested probe.** The
//!    probe ranks above the owed path frames, and the two are **coalesced**
//!    into one packet when the remaining room admits it. See
//!    [`a_pending_contested_probe_does_not_block_the_challenge`] and
//!    [`the_challenge_precedes_the_probes_ping_in_the_packet_carrying_both`].
//! 2. **Whether the challenge rides a packet that already elicits.** The
//!    challenge is owed whenever the budget admits a packet and the address
//!    is still unvalidated, including a packet that is ack-eliciting anyway.
//!    See [`a_packet_leaving_for_an_unvalidated_address_carries_the_challenge`].

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::constants;
use crate::core::connection::stream_id::Dir;
use crate::core::connection::testfix::{
    Drained, Pair, Solo, WIRE_PATH_CHALLENGE, WIRE_PATH_RESPONSE, Wire, a_addr, assert_alive,
    b_addr, drain, path_challenge_frame, path_frame_with_body, path_response_frame, put, t0, v4,
    write_all,
};
use crate::core::connection::{ConnEvent, ConnOutput};
use crate::error::ConnectionLost;

// ═══════════════════════════════════════════════════════════════════════
// fixtures local to this file
// ═══════════════════════════════════════════════════════════════════════

/// A **stable** origin instant, for the same reason `tests_roam.rs` has
/// one: `testfix::t0()` is `Instant::now()` and hands back a different
/// value on every call.
fn origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(t0)
}

/// A third address, for the peer to move to.
fn c_addr() -> SocketAddr {
    v4(9, 41_000)
}

/// A fourth, for the second move — the challenge is re-armed at each address
/// change, and one move cannot show that.
fn d_addr() -> SocketAddr {
    v4(11, 42_000)
}

/// An ACK frame, as raw bytes. One block; `largest` is the only field any
/// test here varies.
fn ack_frame(largest: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, constants::FRAME_ACK);
    put(&mut out, largest);
    put(&mut out, 0); // ack_delay
    put(&mut out, 0); // range_count
    put(&mut out, 0); // first_range
    out
}

/// A PING — the cheapest ack-eliciting thing a raw peer can send, so the
/// core under test owes an ACK and a packet leaves.
fn ping_frame() -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, constants::FRAME_PING);
    out
}

/// The greatest counter the core has actually sealed.
///
/// **An ACK naming anything above this is discarded whole**: the connection
/// checks `if ack.largest <= highest_sealed` and ignores the whole frame
/// otherwise. Every test here that needs an ACK to **reach** the
/// code under test must therefore build it from this value, not from a
/// large literal, or it asserts nothing; see
/// [`an_ack_covering_everything_validates_nothing`].
fn highest_sealed(solo: &Solo) -> u64 {
    let next = solo
        .conn
        .next_counter()
        .expect("a live session has a next counter");
    assert!(
        next >= 1,
        "the core has sealed nothing, so no ACK can cover anything — the \
         test's setup, not the core, is wrong",
    );
    next - 1
}

/// How many more bytes the amplification budget will admit right now, or
/// `None` on a validated address.
///
/// Needed because the interesting states are *bands* of remaining room —
/// below 31 the probe parks, 31 to 39 it leaves bare, 40 and up it carries
/// the owed path frame — and the check is against the **remaining** room at
/// pump time, never against the arming floor.
fn room(solo: &Solo) -> u64 {
    let (sent, recv) = solo
        .conn
        .amplification_budget()
        .expect("the address is unvalidated, so a budget is armed");
    (constants::AMPLIFICATION_FACTOR * recv).saturating_sub(sent)
}

/// Every `PATH_CHALLENGE` value in a frame list, in order.
fn challenges(frames: &[Wire]) -> Vec<[u8; 8]> {
    frames
        .iter()
        .filter_map(|f| match f {
            Wire::PathChallenge(v) => Some(*v),
            _ => None,
        })
        .collect()
}

/// Every `PATH_RESPONSE` value in a frame list, in order.
fn responses(frames: &[Wire]) -> Vec<[u8; 8]> {
    frames
        .iter()
        .filter_map(|f| match f {
            Wire::PathResponse(v) => Some(*v),
            _ => None,
        })
        .collect()
}

/// Roam `solo` to `to` with an ack-eliciting packet, and return every
/// challenge the core put on the wire in response.
///
/// The packet carries a PING rather than being an empty keepalive **on
/// purpose**: a keepalive-only dance carries no frames, elicits nothing, and
/// validates nothing. A roam test built on an empty plaintext pins that
/// stall, not this mechanism.
fn roam_and_collect(solo: &mut Solo, now: Instant, to: SocketAddr) -> Vec<[u8; 8]> {
    let d = solo.deliver_from(now, to, &ping_frame());
    let mut frames = solo.drain_frames(&d);

    // Settle the delayed-ACK timer before collecting.
    //
    // The challenge is re-offered on *a packet the budget admits*, and a
    // roam does not always build one on the instant it lands: the ACK is owed
    // on the delayed timer unless the packet is out of order, so
    // the *first* roam of a run emits immediately and later ones emit one
    // `MAX_ACK_DELAY` later. Measured, not assumed — the second delivery in
    // `the_same_arming_re_offers_the_same_challenge` produced **zero**
    // frames on its instant.
    //
    // Collecting only the instant's output would report "no challenge" for a
    // build that emits one a few milliseconds later, which is a fixture
    // artefact and not the property any caller here is about. The alternative,
    // manufacturing a packet for the challenge, is forbidden by
    // `an_idle_unvalidated_connection_owing_nothing_emits_no_challenge`.
    let later = now + constants::MAX_ACK_DELAY + Duration::from_millis(1);
    solo.conn.handle_timeout(later);
    let d = drain(&mut solo.conn);
    frames.extend(solo.drain_frames(&d));

    challenges(&frames)
}

// ═══════════════════════════════════════════════════════════════════════
// The frame codec, and its one structural error
//
// A boundary needs both sides tested: `LEN` and `LEN-1`, and also `LEN+1`.
// "Fewer than 8 bytes remain" is the **only** structural error either frame
// has (FR-4), so 7 is the error and 8 **and 9** must both parse.
//
// The two seven-byte tests would also pass on a build that treats the type
// as unknown, because an unknown frame type kills the connection too, so
// the right verdict is reached by the wrong route. They are not separators
// on their own. What separates a correct codec is the pair: they must stay
// green *while* `a_path_challenge_body_of_eight_bytes_parses` and
// `a_path_challenge_does_not_consume_the_rest_of_the_packet` are green, and
// a build that treats the type as unknown fails those two.
// ═══════════════════════════════════════════════════════════════════════

/// A seven-byte body is a structural error (`Structural::LengthOverrun`,
/// the existing variant).
#[test]
fn a_path_challenge_body_of_seven_bytes_is_a_structural_error() {
    let mut solo = Solo::installed_at(origin());
    let d = solo.deliver(
        origin(),
        &path_frame_with_body(WIRE_PATH_CHALLENGE, &[0xAB; 7]),
    );
    assert_eq!(
        d.closed(),
        Some(ConnectionLost::ProtocolViolation {
            code: constants::PROTOCOL_VIOLATION
        }),
        "fewer than 8 bytes after the type byte is the frame's only \
         structural error, and a structural error is answered with \
         PROTOCOL_VIOLATION",
    );
}

/// The same for `PATH_RESPONSE`. Written out rather than folded into a
/// loop because the rule is stated for *both* frames and a two-item list is
/// read as exhaustive in both directions: a build that bounds-checks the
/// challenge and indexes blindly into the response passes the test above and
/// panics on this one.
#[test]
fn a_path_response_body_of_seven_bytes_is_a_structural_error() {
    let mut solo = Solo::installed_at(origin());
    let d = solo.deliver(
        origin(),
        &path_frame_with_body(WIRE_PATH_RESPONSE, &[0xAB; 7]),
    );
    assert_eq!(
        d.closed(),
        Some(ConnectionLost::ProtocolViolation {
            code: constants::PROTOCOL_VIOLATION
        }),
        "the structural error applies to both path frames",
    );
}

/// Eight bytes parse, and oblige a response.
#[test]
fn a_path_challenge_body_of_eight_bytes_parses() {
    let mut solo = Solo::installed_at(origin());
    let value = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let d = solo.deliver(origin(), &path_challenge_frame(value));
    assert_alive(&d);

    let frames = solo.drain_frames(&d);
    assert_eq!(
        responses(&frames),
        vec![value],
        "a received PATH_CHALLENGE obliges a PATH_RESPONSE carrying \
         its eight bytes **verbatim**",
    );
}

/// **The other side of the boundary.** A 9-byte body parses the frame and
/// leaves one byte for the next frame (which is then an unknown type or a
/// valid frame — the parse does not "consume the rest"). Test 7 **and** 9,
/// not only 7.
///
/// The ninth byte here is `0x00`, PADDING, so a parser that stops after
/// eight leaves a legal frame behind and the connection survives.
/// **The degenerate build this separates**: one that implemented the body
/// as "the rest of the plaintext" — `extends_to_end() == true`. That build
/// passes [`a_path_challenge_body_of_eight_bytes_parses`] exactly, and
/// here it swallows the padding byte into a nine-byte challenge and echoes
/// the wrong value.
#[test]
fn a_path_challenge_does_not_consume_the_rest_of_the_packet() {
    let mut solo = Solo::installed_at(origin());
    let value = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let mut frames = path_challenge_frame(value);
    frames.extend_from_slice(&[constants::FRAME_PADDING as u8]);

    let d = solo.deliver(origin(), &frames);
    assert_alive(&d);

    let out = solo.drain_frames(&d);
    assert_eq!(
        responses(&out),
        vec![value],
        "the challenge is exactly eight bytes wide; the trailing PADDING is \
         a separate frame and not part of its body",
    );
}

/// The echo is **byte-exact**, and the value chosen makes every plausible
/// mangling visible.
///
/// `[0u8; 8]` would be echoed correctly by a build that returns a zero
/// array, a build that reverses the bytes, and a build that echoes its own
/// outstanding challenge when it has none. This value is non-zero,
/// non-palindromic, and has no repeated byte, so each of those three fails.
#[test]
fn the_response_echoes_the_challenge_byte_for_byte() {
    let mut solo = Solo::installed_at(origin());
    let value = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

    let d = solo.deliver(origin(), &path_challenge_frame(value));
    let frames = solo.drain_frames(&d);

    let got = responses(&frames);
    assert_eq!(got.len(), 1, "exactly one response to one challenge");
    assert_eq!(got[0], value, "verbatim — not reversed, not re-drawn");
    assert_ne!(got[0], [0u8; 8], "and not a zeroed placeholder");
}

/// A challenge is answered even by a connection that never issued one.
///
/// The challenge value is opaque: any 8 bytes are legal, and a challenge
/// from a peer we have not challenged is answered normally. Echoing is
/// unconditional; it is the peer's budget, not ours, that the response
/// unlocks.
///
/// `Solo::installed_at` is the **dialled** constructor, so its own budget
/// is validated and it has no outstanding challenge of its own. A build
/// that gated the echo on having armed would answer nothing here.
#[test]
fn a_validated_connection_still_answers_a_challenge() {
    let mut solo = Solo::installed_at(origin());
    assert_eq!(
        solo.conn.amplification_budget(),
        None,
        "precondition: dialled ⇒ validated ⇒ no challenge of our own",
    );

    let value = [0x9a; 8];
    let d = solo.deliver(origin(), &path_challenge_frame(value));
    let frames = solo.drain_frames(&d);
    assert_eq!(
        responses(&frames),
        vec![value],
        "the obligation is unconditional — it is not gated on our having \
         armed, roamed, or expected anything",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// An ACK is not a proof of receipt
//
// **These are the tests a plausible-but-wrong build fails and nothing else
// catches.** Every test above passes a build that implements the two path
// frames perfectly and leaves `Amplification::on_ack_covering` feeding the
// budget. Leaving both in place would give an attacker the old path as a
// bypass.
// ═══════════════════════════════════════════════════════════════════════

/// **The single most important assertion in this file.**
///
/// An ACK covering everything the connection could ever have sealed
/// validates **nothing**. The path response replaces the ACK predicate; it
/// does not supplement it.
///
/// # The `largest` this ACK carries is load-bearing, and the obvious
/// choice is wrong
///
/// An ACK with `largest = u32::MAX` would seem to cover any floor a
/// surviving `validation_floor` could hold. But the connection guards the
/// whole predicate with `if ack.largest <= highest_sealed` and ignores whole
/// an ACK naming a counter above the highest sealed. Such an ACK is
/// discarded before reaching the code under test, so a build that validates
/// on exactly this ACK would still pass, and the test would assert nothing.
///
/// The `largest` must therefore be a counter that has genuinely been sealed:
/// high enough to clear the floor, low enough to be processed at all.
#[test]
fn an_ack_covering_everything_validates_nothing() {
    let mut solo = Solo::installed_from_msg1_at(origin());
    assert!(
        solo.conn.amplification_budget().is_some(),
        "precondition: a connection anchored from a msg1 source begins \
         unvalidated",
    );

    // Make the core seal a packet, so an ACK can legitimately cover one.
    // The floor is "the counter the next seal will use", recorded at the
    // arming, so anything sealed after the arming is at or above it.
    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver(now, &ping_frame());
    let sealed = highest_sealed(&solo);

    let now = now + Duration::from_millis(10);
    let d = solo.deliver(now, &ack_frame(sealed));
    assert_alive(&d);

    assert!(
        solo.conn.amplification_budget().is_some(),
        "`largest` is not evidence of receipt, it is an \
         assertion by whoever holds the key, and the peer holds the key. \
         A build that still routes ACKs into `Amplification` fails here \
         and passes every other test in this file.",
    );
}

/// The same, in the shape of the attack: the peer announces a move to a
/// victim address and returns a forged ACK **spoofed from that address**.
///
/// This is distinct from the test above, and both are needed: that one
/// pins the msg1 anchor, this one pins the roam, and the budget is armed on
/// *both* triggers. A build that unwired the ACK predicate on one arming
/// path only passes one of the two.
///
/// The `largest` is chosen the same way and for the same reason — see the
/// note on [`an_ack_covering_everything_validates_nothing`].
#[test]
fn a_forged_ack_from_the_new_address_does_not_lift_the_budget() {
    let mut solo = Solo::installed_at(origin());

    // The peer roams the session to the victim's address. Our reply to the
    // PING is the "one sealed packet" the attack waits for, and its counter
    // is at or above the floor the roam just recorded.
    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver_from(now, c_addr(), &ping_frame());
    let armed = solo
        .conn
        .amplification_budget()
        .expect("the roam arms the budget");
    let sealed = highest_sealed(&solo);

    // ... then returns a forged ACK from the victim's address. Two packets.
    let now = now + Duration::from_millis(20);
    let d = solo.deliver_from(now, c_addr(), &ack_frame(sealed));
    assert_alive(&d);

    let still = solo
        .conn
        .amplification_budget()
        .expect("the forged ACK must not disarm the budget");

    // Two-sided. "Still `Some`" alone is satisfied by a build that never
    // validates at all, and by one whose counters froze. The credit must
    // have *moved* — the ACK's own bytes are authenticated and window-fresh,
    // so they fund the budget — while the validated flag must not have.
    assert!(
        still.1 > armed.1,
        "the ACK's bytes still fund the budget: {} → {}",
        armed.1,
        still.1,
    );
}

/// A `PATH_RESPONSE` whose bytes match nothing is a **semantic no-op** —
/// not a protocol violation.
///
/// Killing the connection on it would hand any off-path party that can
/// guess a frame boundary a **remote kill primitive** requiring no key,
/// which is a strictly worse defect than the one this mechanism exists to
/// fix.
///
/// **This test is two-sided by construction.** The `assert_alive` half fails
/// a build that raises `PROTOCOL_VIOLATION`; the budget half fails a build
/// that validates on any response at all. A build that does *neither* right
/// cannot pass both.
#[test]
fn a_mismatched_path_response_validates_nothing_and_is_not_an_error() {
    let mut solo = Solo::installed_from_msg1_at(origin());
    let now = origin() + Duration::from_millis(10);

    let d = solo.deliver(now, &path_response_frame([0xff; 8]));
    assert_alive(&d);
    assert_eq!(
        d.closed(),
        None,
        "a mismatched response is a semantic no-op — PROTOCOL_VIOLATION \
         here would be a keyless remote kill primitive",
    );
    assert!(
        solo.conn.amplification_budget().is_some(),
        "an invented response is what an off-path attacker's guess looks \
         like, and it must validate nothing",
    );
}

/// **The positive control the test above needs.**
///
/// Without this, `a_mismatched_path_response_validates_nothing` is passed
/// by a build in which *nothing whatsoever* validates — which is working
/// rule 9's "a bound the degenerate case satisfies for free" exactly. The
/// pair is what separates "the wrong bytes are rejected" from "no bytes are
/// ever accepted".
#[test]
fn the_matching_path_response_validates_and_disarms_the_budget() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(
        issued.len(),
        1,
        "the roam draws and offers exactly one challenge (one per \
         arming)",
    );
    assert!(
        solo.conn.amplification_budget().is_some(),
        "unvalidated until the echo arrives",
    );

    let now = now + Duration::from_millis(20);
    let d = solo.deliver_from(now, c_addr(), &path_response_frame(issued[0]));
    assert_alive(&d);

    assert_eq!(
        solo.conn.amplification_budget(),
        None,
        "the address validates and the budget disarms at the first \
         authenticated, window-fresh packet from it carrying a matching \
         PATH_RESPONSE",
    );
}

/// A response drawn from a **superseded arming** validates nothing.
///
/// A `PATH_RESPONSE` that does not match — stale, drawn from a prior
/// arming, or invented — validates nothing. The peer here is
/// replaying a value it genuinely received, at the correct address, which
/// is the case an equality check against a *set* of past challenges would
/// wrongly accept.
#[test]
fn a_challenge_from_a_superseded_arming_no_longer_validates() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let first = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(first.len(), 1, "one challenge for the first arming");

    // A second address change supersedes it.
    let now = now + Duration::from_millis(20);
    let second = roam_and_collect(&mut solo, now, d_addr());
    assert_eq!(second.len(), 1, "one challenge for the second arming");

    // The peer echoes the *first* arming's value, from the current address.
    let now = now + Duration::from_millis(20);
    let d = solo.deliver_from(now, d_addr(), &path_response_frame(first[0]));
    assert_alive(&d);

    assert!(
        solo.conn.amplification_budget().is_some(),
        "an earlier challenge is discarded at a roam and a PATH_RESPONSE \
         echoing it validates nothing thereafter. \
         A build keeping a *set* of live challenges fails here.",
    );

    // And the current one still works — otherwise this test is passed by a
    // build that validates on nothing at all.
    let now = now + Duration::from_millis(20);
    let _ = solo.deliver_from(now, d_addr(), &path_response_frame(second[0]));
    assert_eq!(
        solo.conn.amplification_budget(),
        None,
        "the *current* arming's challenge still validates",
    );
}

/// An echo arriving from an address other than the one being validated
/// validates nothing.
///
/// A response must arrive **from the address being validated** (the
/// `from_anchor` check), or a peer could echo from its old address and
/// validate the new one. This is the whole predicate.
///
/// **Limitation: this test does not isolate what its name says.** Two
/// independent mechanisms make it pass, and the fixtures available do not
/// separate them. Delivering the echo from the old address is itself an
/// authenticated, window-fresh packet from a new source, so the connection
/// **roams back** before `from_anchor` is computed (that is deliberate),
/// which re-arms and draws a fresh challenge — so the stale echo fails on
/// the *value* even in a build with no `from_anchor` gate at all. The
/// assertion below is still correct and still worth having; it is the
/// `from_anchor` gate specifically that it does not pin. The test that does isolate it is
/// [`a_closing_connection_does_not_credit_a_third_address`]'s shape, on a
/// connection that is closing and so may not roam.
#[test]
fn an_echo_from_the_old_address_does_not_validate_the_new_one() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(issued.len(), 1);

    let now = now + Duration::from_millis(20);
    let d = solo.deliver_from(now, a_addr(), &path_response_frame(issued[0]));
    assert_alive(&d);

    assert!(
        solo.conn.amplification_budget().is_some(),
        "the echo did not come from the address under validation",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// One challenge per **arming** — the two halves that must both hold
//
// "These two challenges differ" alone is passed by a build that redraws on
// **every transmission**; "these two are equal" alone is passed by a build
// that draws **once, forever**. Neither degenerate passes both tests below,
// and that is the whole design of this section.
// ═══════════════════════════════════════════════════════════════════════

/// A second address change draws **fresh** bytes.
///
/// A challenge is per-arming and never reused across armings. A roam back
/// to a previously-challenged address draws a new value; re-arming with the
/// previous value would let a peer bank a response.
#[test]
fn each_arming_draws_a_fresh_challenge() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let first = roam_and_collect(&mut solo, now, c_addr());
    let now = now + Duration::from_millis(20);
    let second = roam_and_collect(&mut solo, now, d_addr());
    // A roam **back**, the case where reuse would be tempting.
    let now = now + Duration::from_millis(20);
    let third = roam_and_collect(&mut solo, now, c_addr());

    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert_eq!(third.len(), 1);

    assert_ne!(first[0], second[0], "a new arming draws new bytes");
    assert_ne!(
        first[0], third[0],
        "and a roam **back** to a previously-challenged address draws new \
         bytes too — otherwise a peer banks the earlier response",
    );
    assert_ne!(second[0], third[0]);
}

/// Within **one** arming the same eight bytes are re-offered.
///
/// `PATH_CHALLENGE` is **owed for as long as the arming lasts**: the sender
/// re-emits it — with the **same** eight bytes, since there is one challenge
/// per arming — whenever the budget admits a packet and the address is still
/// unvalidated.
///
/// **This is the test that makes [`each_arming_draws_a_fresh_challenge`]
/// mean something.** A build redrawing on every transmission satisfies
/// "fresh per arming" trivially and fails here — and it is not a harmless
/// bug: the peer's in-flight response would then always echo a superseded
/// value, and the address could never validate at all.
#[test]
fn the_same_arming_re_offers_the_same_challenge() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let first = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(first.len(), 1);

    // A second ack-eliciting packet from the same address: still the same
    // arming, because the source has not changed.
    // The challenge does not come back on the same instant: the ACK is owed
    // on the **delayed-ACK timer**, so no packet is built on the delivery
    // (the second delivery emits zero frames), and the challenge is
    // re-offered on *a packet the budget admits*, not on a receive.
    //
    // The re-offer happens one `MAX_ACK_DELAY` later, when the timer builds
    // the ACK, so the clock is advanced to that packet. This test pins that
    // the **bytes are stable** across re-offers, which is what makes
    // `each_arming_draws_a_fresh_challenge` mean anything.
    let now = now + Duration::from_millis(20);
    let _ = solo.deliver_from(now, c_addr(), &ping_frame());
    let now = now + constants::MAX_ACK_DELAY + Duration::from_millis(1);
    solo.conn.handle_timeout(now);
    let d = drain(&mut solo.conn);
    let again = challenges(&solo.drain_frames(&d));
    assert_eq!(
        again.len(),
        1,
        "the standing obligation re-offers the challenge while the arming \
         lasts",
    );
    assert_eq!(
        again[0], first[0],
        "**the same** eight bytes: there is one challenge per \
         *arming*, not per transmission",
    );
}

/// The challenge stops being owed the instant the address validates.
///
/// Without this, [`the_same_arming_re_offers_the_same_challenge`] is passed by a
/// build that re-offers the challenge forever, which is a slow leak of
/// nine bytes on every packet for the life of the connection.
#[test]
fn the_challenge_stops_being_offered_once_the_address_validates() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(issued.len(), 1);

    let now = now + Duration::from_millis(20);
    let _ = solo.deliver_from(now, c_addr(), &path_response_frame(issued[0]));
    assert_eq!(solo.conn.amplification_budget(), None, "validated");

    let now = now + Duration::from_millis(20);
    let after = roam_and_collect(&mut solo, now, c_addr());
    assert!(
        after.is_empty(),
        "a validated address is owed no challenge: {after:?}",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The response obligation — bounded, and kept across a roam
// ═══════════════════════════════════════════════════════════════════════

/// Two challenges in one packet produce **one** response, to the newest.
///
/// There is **at most one outstanding response**, overwritten rather than
/// queued, since the newer challenge is the only one whose answer can still
/// validate anything.
///
/// **The degenerate build this catches**, and the reason the rule exists:
/// one that queues them. Overwriting is what stops a challenge flood
/// becoming a response flood. Both
/// challenges ride **one** datagram, so no drain can happen between them —
/// a test that delivered them in two packets would be passed by a queueing
/// build that simply got to flush in between.
#[test]
fn two_challenges_in_one_packet_produce_one_response_to_the_newest() {
    let mut solo = Solo::installed_at(origin());

    let older = [0x0a; 8];
    let newer = [0x0b; 8];
    let mut frames = path_challenge_frame(older);
    frames.extend_from_slice(&path_challenge_frame(newer));

    let d = solo.deliver(origin(), &frames);
    assert_alive(&d);

    let out = solo.drain_frames(&d);
    let got = responses(&out);
    assert_eq!(
        got.len(),
        1,
        "at most one response is outstanding, never a list: {got:?}",
    );
    assert_eq!(
        got[0], newer,
        "the **newer** challenge wins — it is the only one whose answer can \
         still validate anything",
    );
}

/// A response owed to the peer survives the roam that re-arms our own
/// budget.
///
/// The response obligation is **kept** across a roam: it answers the peer's
/// question about **its** path, which our endpoint moving does not change.
///
/// The challenge and the roam are the **same packet** here, which is the
/// tightest form of the case: the roam's per-connection resets run on the
/// very datagram that created the obligation. A build that clears owed
/// response state as part of the roam's reset emits nothing.
#[test]
fn a_response_obligation_survives_the_roam_that_created_it() {
    let mut solo = Solo::installed_at(origin());

    let value = [0x5c; 8];
    let now = origin() + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &path_challenge_frame(value));
    assert_alive(&d);

    let frames = solo.drain_frames(&d);
    assert_eq!(
        responses(&frames),
        vec![value],
        "the obligation is kept across the roam and is sent to the \
         new endpoint",
    );

    // And our own budget re-armed on the same packet — the two pieces of
    // state are independent, which is the intended design.
    assert!(
        solo.conn.amplification_budget().is_some(),
        "our arming and the peer's answer are separate obligations",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// A non-live connection credits only its anchor
//
// A test that only exercises a **live** connection passes against the
// broken build, because on a live connection `None` already implies
// `src == anchor`.
// ═══════════════════════════════════════════════════════════════════════

/// A **closing** connection does not let a third address fund its budget.
///
/// The connection's `roamed` value is `None` under two conditions — `src ==
/// anchor` **or** `!live` — and a closing connection may not roam (SE-6), so
/// every source yields `None` there and a datagram from anywhere would
/// credit an unvalidated address it did not come from. The budget is funded
/// from the total bytes **received from** the unvalidated address (SE-7).
///
/// The `close()` is what makes this test mean anything: without it the
/// packet from `d_addr` roams, `roamed` is `Some`, and the broken branch is
/// never reached.
#[test]
fn a_closing_connection_does_not_credit_a_third_address() {
    let mut solo = Solo::installed_from_msg1_at(origin());
    let now = origin() + Duration::from_millis(10);

    solo.conn.close(now, constants::NO_ERROR, b"");
    let _ = drain(&mut solo.conn);

    let before = solo
        .conn
        .amplification_budget()
        .expect("still unvalidated while closing");

    // Authenticated and window-fresh, from an address that is not the
    // anchor. A closing connection may not roam, so this is the `None` arm.
    let now = now + Duration::from_millis(10);
    let _ = solo.deliver_from(now, d_addr(), &ping_frame());

    let after = solo.conn.amplification_budget().expect("still unvalidated");
    assert_eq!(
        after.1, before.1,
        "the budget is funded from bytes **received from** the unvalidated \
         address; this datagram came from somewhere else",
    );
}

/// The control the test above needs: on a **live** connection the same
/// delivery does move the counters, by roaming.
///
/// Without this pair, `a_closing_connection_does_not_credit_a_third_address`
/// is passed by a build in which `on_recv` never fires at all.
#[test]
fn a_live_connection_still_credits_the_address_it_roams_to() {
    let mut solo = Solo::installed_from_msg1_at(origin());
    let now = origin() + Duration::from_millis(10);

    let d = solo.deliver_from(now, d_addr(), &ping_frame());
    assert_eq!(
        d.count_events(|e| matches!(e, ConnEvent::AddressMoved { .. })),
        1,
        "the live path roams, which is what the closing path must not do",
    );

    let (_, credited) = solo
        .conn
        .amplification_budget()
        .expect("the roam re-arms the budget");
    assert_eq!(
        credited,
        (constants::DATA_HEADER_LEN + 1 + constants::AEAD_TAG_LEN) as u64,
        "the roaming packet — a 1-byte PING plaintext — and only it, credits \
         the fresh counter",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The contested-probe floor is a **second** consumer of
// `on_ack_coverage`, and the path-validation change does not reach it
//
// Deleting `on_ack_coverage` wholesale would delete the contested probe's
// two exits from the pending state and silently disable the contested
// machinery, which `tests_contested.rs` covers and which **no wire test
// would notice**. This section restates the property those assertions were
// protecting, in this file, in the shape of the path-validation change.
// ═══════════════════════════════════════════════════════════════════════

/// An ACK still clears a pending contested mark, even though it no longer
/// validates an address.
///
/// **This is the test that catches the wholesale deletion.** Path validation
/// removes the ACK's *amplification* role only; its role in the contested
/// probe's floor stays.
///
/// The two halves are asserted together on purpose. A build that deletes
/// `on_ack_coverage` entirely passes every path-validation test in this
/// file — nothing on the wire changes — and silently turns the contested
/// probe's clear-exit off.
///
/// # The name and the state
///
/// The mark below lands `Armed`, not `Pending`: the roam leaves 49 bytes of
/// room and the coalesced probe costs 40, so it goes out at the mark. The
/// assertion holds because `Contested::floor()` is `Some` for **both** live
/// states (`mobility.rs`) and a covering ACK clears the mark from either —
/// the property under test is the ACK's *clearing* role, which spans the
/// pair. The name says `Pending` for the state this property was first
/// written against; the property is the same either way.
#[test]
fn an_ack_still_clears_a_pending_contested_mark() {
    let mut solo = Solo::installed_at(origin());

    // The `Pending` state is reachable only on a connection that has
    // roamed or has not yet validated — the mark and the transmission
    // coincide on a validated address. So: roam first.
    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver_from(now, c_addr(), &ping_frame());

    // Something must be in flight for an ACK to cover: seal a packet, then
    // mark. The mark records the counter the next seal will use.
    let now = now + Duration::from_millis(10);
    solo.conn.mark_contested(now);
    let floor = solo
        .conn
        .contested()
        .floor()
        .expect("the mark records a probe floor");

    // An ACK covering the probe floor, from the current address.
    let now = now + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &ack_frame(floor));
    assert_alive(&d);

    assert_eq!(
        solo.conn.contested().floor(),
        None,
        "an ACK covering the probe floor is one of the two exits from the \
         pending state, and path validation does not touch it. A build that \
         deleted `on_ack_coverage` wholesale fails here and nowhere else.",
    );

    // The other half, and the reason this test is in *this* file: the same
    // ACK must **not** have validated the address.
    assert!(
        solo.conn.amplification_budget().is_some(),
        "one ACK, two floors, and it feeds exactly one of them",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The rank, and the pump's early return
//
// The contested probe ranks above the owed `PATH_RESPONSE` and
// `PATH_CHALLENGE`, because the probe's deadline is a **liveness verdict**
// that a delay converts into a death. Ranking the path frames above the
// probe would demote that verdict below a frame whose delay merely prolongs
// a cap. The send pump may therefore emit the probe and continue building on
// the same pass; the defect to avoid is the pump's early return after the
// probe, which would block the one frame that ends the state the probe
// protects.
//
// The two ranks interact: the probe and an owed path frame are **coalesced**
// into one packet when the remaining room at pump time admits it (40 B with
// one owed, 49 B with both), and the bare 31 B PING leaves otherwise. So
// "the probe does not block the challenge" and "the challenge precedes the
// PING" are the same fact, because there is one packet to be in. Both tests
// below assert over the packet that carries the PING, and both fail on a
// build whose pre-pass emits the path frames in a datagram of their own
// above the probe, leaving that packet as `[Ping]`.
// ═══════════════════════════════════════════════════════════════════════

/// A pending contested probe must not prevent the challenge being built —
/// and it **cannot**, because they are one packet.
///
/// The probe and the challenge together cost 14 B of header + 1 B of PING +
/// 9 B of challenge + a 16 B tag = **40 B** — one header, one tag, one
/// packet — so the probe outranking the challenge does not mean the
/// challenge is never built, only that it yields when the budget cannot hold
/// both, and here the budget can. The pump coalesces them, checked against
/// the **remaining** room at pump time.
///
/// # The state, built to the byte
///
/// The mark has to be genuinely `Pending`, and that means room below **31**,
/// not below 40 — a budget in the 31..40 band emits the bare PING and leaves
/// the mark `Armed`. So the room the roam credits is spent down with stream
/// bytes first, and the precondition is asserted rather than assumed. (The
/// roam leaves `budget = (44, 31)`, i.e. 49 bytes of room — enough for the
/// coalesced probe, so without the spend-down this test's own precondition
/// would fail against a correct build.)
///
/// # What the broken build does
///
/// A build that returns early on a pending mark builds nothing ranked below
/// it on that pass; its pre-pass then emits the challenge in a **dedicated**
/// datagram *above* the probe. The packet carrying the PING is therefore
/// `[Ping]`, and the assertion below names that. The two states co-occur by
/// construction rather than by coincidence: an attacker who roams the
/// session to a fresh source is also the reason the mark was taken.
#[test]
fn a_pending_contested_probe_does_not_block_the_challenge() {
    let mut solo = Solo::installed_at(origin());

    // Roam: the address is now unvalidated, which is the only state in
    // which `Contested::Pending` is reachable at all.
    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(issued.len(), 1, "the arming's challenge");

    // Spend the roam's credit down, so that the budget refuses even the
    // bare 31-byte probe and the mark is `Pending` under **any** reading of
    // the admission rank.
    let now = now + Duration::from_millis(10);
    let r = solo.conn.open(Dir::Uni).expect("a uni stream");
    let _ = write_all(&mut solo.conn, now, r, &[0x5u8; 512]);
    let _ = drain(&mut solo.conn);
    assert!(
        room(&solo) < 31,
        "premise: the budget refuses even a bare PING, so the mark must park \
         (room {})",
        room(&solo),
    );

    let now = now + Duration::from_millis(10);
    solo.conn.mark_contested(now);
    assert!(
        solo.conn.contested().is_pending(),
        "precondition: the mark is pending, not yet transmitted",
    );

    // Drive one pump with the probe still pending. The peer's PING is
    // 31 bytes and credits three times that, which admits the coalesced
    // 40-byte probe with room to spare.
    let now = now + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &ping_frame());
    let packets = solo.packets(&d);

    let probes: Vec<&Vec<Wire>> = packets
        .iter()
        .filter(|p| p.iter().any(|f| matches!(f, Wire::Ping)))
        .collect();
    assert_eq!(
        probes.len(),
        1,
        "premise: the pending probe leaves here, exactly once. Packets: \
         {packets:?}",
    );
    assert!(
        probes[0]
            .iter()
            .any(|f| matches!(f, Wire::PathChallenge(v) if *v == issued[0])),
        "the pump's early return may not block the one frame that ends the \
         state it is protecting, and the resolution is that the probe \
         **carries** it — same eight bytes, one packet, one header, one tag. \
         A build with a separate pre-pass leaves this packet as `[Ping]` and \
         the challenge in a datagram above it. \
         Packets: {packets:?}",
    );
}

/// The other half, on its own: inside the packet that carries both, the
/// challenge is **packed first**.
///
/// The packing order (FR-6) puts `PATH_RESPONSE` and `PATH_CHALLENGE` before
/// the credit and stream frames, and PING last, even after path frames when
/// the PING is the contested probe. The packing order and the admission
/// rank answer different questions: the rank decides *what is built when the
/// budget cannot hold everything*; the packing order decides *where bytes go
/// inside a packet that is being built*. So this is not a rank at all.
///
/// The assertion does not guard itself with `if let Some(ping_at)`: the
/// challenge and the PING are in one packet by construction, so the PING's
/// presence is part of the claim and the `expect` below is the pin.
///
/// # What the broken build does
///
/// A build with a separate pre-pass emits `[…, PathChallenge]` and then
/// `[Ping]`: the packet carrying the PING has no challenge to be ahead of,
/// and the `expect` fails naming it. A build that coalesces but packs PING
/// first fails the ordering assertion instead.
#[test]
fn the_challenge_precedes_the_probes_ping_in_the_packet_carrying_both() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let _ = roam_and_collect(&mut solo, now, c_addr());

    let now = now + Duration::from_millis(10);
    solo.conn.mark_contested(now);

    let now = now + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &ping_frame());

    // Packing order is a statement about **one packet** and is unassertable
    // once flattened, so the per-packet form is used.
    let packets = solo.packets(&d);
    let carrying = packets
        .iter()
        .find(|p| p.iter().any(|f| matches!(f, Wire::Ping)))
        .expect("some packet carries the probe's PING");

    let ping_at = carrying
        .iter()
        .position(|f| matches!(f, Wire::Ping))
        .expect("just found it");
    let challenge_at = carrying
        .iter()
        .position(|f| matches!(f, Wire::PathChallenge(_)))
        .unwrap_or_else(|| {
            panic!(
                "the probe coalesces the owed `PATH_CHALLENGE`, \
                 so the packet carrying the PING carries it too. The \
                 separate-pre-pass build sends it in a datagram of its own \
                 and this packet is `[Ping]`. Packets: {packets:?}"
            )
        });

    assert!(
        challenge_at < ping_at,
        "packing order (not the admission rank, which leaves the probe above \
         the challenge): the path frames are first among the control frames, \
         ahead of the probe's PING. Packet: {carrying:?}",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The escape from a scarce budget — the no-deadlock argument
//
// The challenge is owed whenever the budget admits a packet and the address
// is still unvalidated, including a packet that **already elicits**. The
// pump's offer is `owe_challenge && (owes_output() || ack.is_owed() ||
// probe)`, with no `!elicits` term: the one `!elicits` left in the pump is
// the bare-PING rule for a PTO probe, which decides whether a probe needs a
// PING, not whether a packet carries a challenge.
//
// A guard that withholds the challenge from eliciting packets would be
// unsound, because eliciting no longer validates anything: an ACK never
// validates an address. A shrunk packet carrying STREAM data would elicit,
// carry no challenge, draw an ACK, and validate nothing — the stall the
// challenge exists to end. The no-deadlock argument depends on the packet
// the budget admits being enough to elicit the `PATH_RESPONSE` that ends the
// scarcity, which requires the challenge to be **in** the packet.
//
// What stays is the ban on **manufacture**: no packet is built for the
// challenge alone, which
// [`an_idle_unvalidated_connection_owing_nothing_emits_no_challenge`] below
// pins. That is why the offer is a disjunct rather than unconditional.
// ═══════════════════════════════════════════════════════════════════════

/// A packet leaving for an unvalidated address carries the challenge, even
/// when it already elicits.
///
/// The challenge is owed whenever the budget admits a packet and the address
/// is still unvalidated. See the section header.
///
/// **The degenerate build**: one retaining `!elicits`. Here the core owes
/// an ACK for the peer's PING, so the packet elicits nothing by itself but
/// the *next* one carrying stream data does — and under `!elicits` neither
/// carries a challenge while any ack-eliciting frame is present.
#[test]
fn a_packet_leaving_for_an_unvalidated_address_carries_the_challenge() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver_from(now, c_addr(), &ping_frame());
    assert!(
        solo.conn.amplification_budget().is_some(),
        "precondition: unvalidated",
    );

    // Owed application data, so the pump has an ack-eliciting reason to
    // build a packet.
    let r = solo.conn.open(Dir::Uni).expect("a uni stream");
    let now = now + Duration::from_millis(10);
    let _ = write_all(&mut solo.conn, now, r, &[0x7u8; 512]);

    let d = drain(&mut solo.conn);
    let frames = solo.drain_frames(&d);

    assert!(
        !challenges(&frames).is_empty(),
        "the no-deadlock argument needs the escape **inside** the packet the \
         budget allowed: an ACK no longer ends the scarcity, so a packet \
         that merely elicits is not an escape. Frames: {frames:?}",
    );
}

/// The full escape, end to end, under the smallest budget an arming can
/// create.
///
/// 3× the **smallest** packet that can arm the budget — the 30-byte
/// keepalive, 90 B — still admits a packet carrying the challenge. The roam
/// here is an empty-plaintext keepalive, so the budget is exactly 90 bytes,
/// and the connection has 2 KiB of application data it cannot send until the
/// address validates.
///
/// This is the keepalive-only stall scenario with the path-response
/// predicate, and it is the one test here that fails for a build that is
/// individually correct everywhere and never actually escapes.
#[test]
fn a_ninety_byte_budget_still_lets_the_address_validate() {
    let mut solo = Solo::installed_at(origin());

    // The smallest possible arming: an empty-plaintext keepalive.
    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver_from(now, c_addr(), &[]);
    let (_, credited) = solo
        .conn
        .amplification_budget()
        .expect("the keepalive roam arms the budget");
    assert_eq!(
        credited,
        (constants::DATA_HEADER_LEN + constants::AEAD_TAG_LEN) as u64,
        "precondition: a 30-byte credit, so a 90-byte budget",
    );

    // Application data far larger than the budget.
    let r = solo.conn.open(Dir::Uni).expect("a uni stream");
    let now = now + Duration::from_millis(10);
    let _ = write_all(&mut solo.conn, now, r, &[0x9u8; 2048]);

    let d = drain(&mut solo.conn);
    let frames = solo.drain_frames(&d);
    let issued = challenges(&frames);
    assert!(
        !issued.is_empty(),
        "the budget admits a challenge datagram (39 B against 90 B) and the \
         pump must size to it: {frames:?}",
    );

    // The peer answers, and the cap lifts.
    let now = now + Duration::from_millis(20);
    let _ = solo.deliver_from(now, c_addr(), &path_response_frame(issued[0]));
    assert_eq!(
        solo.conn.amplification_budget(),
        None,
        "one round trip ends the scarcity — which is what the budget is for",
    );
}

/// An **idle** unvalidated connection with nothing owed emits no challenge.
///
/// The challenge is owed on a packet the budget admits; the pump is not asked
/// to manufacture one. An idle unvalidated connection gets no PING:
/// validation is not a goal in itself — it is what lets held output leave,
/// and there is none.
///
/// Without this, every test above is passed by a build that emits a
/// challenge on every pump unconditionally — which is an unprompted probe
/// train on an idle connection, and no packet may be built for the challenge
/// alone (SE-7).
#[test]
fn an_idle_unvalidated_connection_owing_nothing_emits_no_challenge() {
    let mut solo = Solo::installed_at(origin());

    // Roam with an empty keepalive: nothing is ack-eliciting, so nothing is
    // owed in reply.
    let now = origin() + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &[]);
    let frames = solo.drain_frames(&d);
    assert!(
        challenges(&frames).is_empty(),
        "nothing is owed, so no packet is manufactured to \
         carry a challenge: {frames:?}",
    );

    // And it stays quiet across a timer pass, with nothing owed.
    let now = now + Duration::from_millis(50);
    solo.conn.handle_timeout(now);
    let d = drain(&mut solo.conn);
    let frames = solo.drain_frames(&d);
    assert!(
        challenges(&frames).is_empty(),
        "still nothing owed, still no challenge: {frames:?}",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// No core ever announces a deadline in the past
//
// The test asserts on the announced deadline rather than on CPU use: on a
// paused clock a livelock never advances virtual time, so a test that tried
// to detect it by running would hang rather than fail.
// ═══════════════════════════════════════════════════════════════════════

/// The pin: with a keepalive held by the budget, the announced deadline is
/// `None` or strictly in the future.
///
/// Two builds must be separated: a build that suppresses the keepalive
/// correctly passes, a build that suppresses **the death clock too** also
/// passes the first assertion, so a **second** assertion is required. That
/// second assertion is the `Liveness` timer half below.
///
/// # What state this needs
///
/// `transmit_keepalive`'s guard is `contested.is_pending() ||
/// !amplification.admits(30)`. The state where a keepalive is held by the
/// budget needs one of those disjuncts to become true, which depends on the
/// pump sizing its packets to the budget:
///
/// * `admits(30)` is `sent + 30 <= 3 × recv`. Every received packet raises
///   the ceiling by 3× its size while the ACK it provokes spends 1×, so the
///   headroom grows monotonically on every exchange. The only thing that
///   could outrun it is held application data — and a pump that does not
///   size to the budget builds a full-size packet, has it refused, and
///   sends **nothing**, so `sent` never advances.
/// * `Contested::Pending` requires the probe to be *held*, which is the
///   same predicate. With the budget admitting, `mark_contested` transmits
///   immediately and lands in `Armed`, never `Pending`.
///
/// So the livelock's precondition is created by the pump's sizing to the
/// budget; a build without that sizing cannot reach the state, and this test
/// is then inert rather than red. The reachable state space bounds the
/// coverage.
#[test]
fn a_held_keepalive_never_announces_a_deadline_in_the_past() {
    let mut solo = Solo::installed_at(origin());

    // Roam on the smallest possible credit, so the budget holds output.
    let now = origin() + Duration::from_millis(10);
    let _ = solo.deliver_from(now, c_addr(), &[]);
    assert!(
        solo.conn.amplification_budget().is_some(),
        "precondition: the budget is armed and scarce",
    );

    // Well past `last_send + KEEPALIVE_TIMEOUT`.
    let now = now + constants::KEEPALIVE_TIMEOUT + Duration::from_secs(1);
    solo.conn.handle_timeout(now);
    let d = drain(&mut solo.conn);

    match d.deadline {
        None => {}
        Some(at) => assert!(
            at > now,
            "a core announced a deadline at or \
             before `now` ({:?} before now), which the driver sleeps on and \
             which completes immediately, re-firing the same timer forever",
            now.saturating_duration_since(at),
        ),
    }

    // The second assertion. Suppressing the death clock along with the
    // keepalive turns a spinning connection into an **immortal** one, which
    // is worse. The connection must still be scheduled to die.
    solo.conn
        .handle_timeout(now + constants::DEAD_TIMEOUT + Duration::from_secs(1));
    let d = drain(&mut solo.conn);
    assert_eq!(
        d.closed(),
        Some(ConnectionLost::TimedOut),
        "the death clock is **not** suppressed: an address that never \
         answers still kills the session at DEAD_TIMEOUT, with no new timer, \
         no new event and no new error variant",
    );
}

/// `ConnectionLost::TimedOut` and no new variant.
///
/// Path validation adds no `PathValidationFailed` variant, no validation
/// timer and no challenge retry counter.
///
/// This test cannot assert the *absence* of an enum variant — that is a
/// compile-time fact. What it can assert is the observable consequence: the
/// unanswered challenge produces the **existing** timeout and nothing else.
#[test]
fn an_unanswered_challenge_dies_as_an_ordinary_timeout() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(issued.len(), 1, "a challenge went out and is unanswered");

    let now = now + constants::DEAD_TIMEOUT + Duration::from_secs(1);
    solo.conn.handle_timeout(now);
    let d = drain(&mut solo.conn);

    assert_eq!(
        d.closed(),
        Some(ConnectionLost::TimedOut),
        "the behaviour for an address that never answers, and the \
         correct one: an address that cannot answer is one to stop sending to",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Two cores, both real — the same properties without a raw peer
// ═══════════════════════════════════════════════════════════════════════

/// Two real cores complete a roam through challenge and response.
///
/// `Solo` drives one core against a hand-rolled peer, so every test above
/// asserts what the core **emits** and what it **accepts** — but not that
/// the two halves agree. This does, and it is the only test here that would
/// catch a core whose emitter and parser share one mistake.
///
/// It uses [`Pair::pump_from`], a helper in `testfix.rs` written for
/// this: `pump` drives both cores' timers but hard-codes the default
/// addresses, so a roamed peer's packets arrive from the address it has
/// already left and the session roams back on every round.
#[test]
fn two_real_cores_validate_a_roamed_address() {
    let mut pair = Pair::installed_at(origin());

    // A owes something, so packets flow.
    let r = pair.a.open(Dir::Uni).expect("a uni stream");
    let now = origin() + Duration::from_millis(10);
    let _ = write_all(&mut pair.a, now, r, &[0x3u8; 256]);

    // A moves. Every A→B packet now arrives from `c_addr`; B→A is
    // unchanged.
    let now = now + Duration::from_millis(10);
    let (_, db) = pair.step_from(now, c_addr(), b_addr());
    let moved = db.count_events(|e| matches!(e, ConnEvent::AddressMoved { .. }));
    assert_eq!(moved, 1, "B sees the move");
    assert!(
        pair.b.amplification_budget().is_some(),
        "B arms a budget against A's new address",
    );

    // Let the two settle. The challenge goes out, the response comes back.
    let now = now + Duration::from_millis(20);
    let _ = pair.pump_from(now, c_addr(), b_addr());

    assert_eq!(
        pair.b.amplification_budget(),
        None,
        "**the end-to-end property**: B challenged, A echoed, and B's cap \
         lifted. A build whose emitter and parser share one mistake — a \
         swapped code point, a reversed body — passes every one-sided test \
         above and fails here.",
    );
    assert_eq!(
        pair.b.remote_address(),
        Some(c_addr()),
        "and it validated the address it actually moved to",
    );
}

/// Neither core ever announces a deadline in the past across a full roam
/// and validation.
///
/// The `debug_assert!` in `Driver::deadline` is shell-side and unreachable
/// from a core test; this is the core-side twin, applied to the whole
/// exchange rather than to one contrived state. A spin is invisible on the
/// wire, so the fixture has to assert on the deadlines themselves.
///
/// # A sweep, not a separator
///
/// Like [`a_held_keepalive_never_announces_a_deadline_in_the_past`], this
/// can pass on a build without the budget sizing, for the reason set out
/// there: the held state is unreachable without it. It is kept deliberately
/// and its value is different in kind — it asserts the invariant over
/// **every** deadline both cores announce across a multi-round roam, so it
/// catches a *future* instance of the spin class (a deadline at or before
/// `now`, which the driver sleeps on and which completes immediately) rather
/// than this one. A sweep converts the whole class into a test failure,
/// including for instances nobody has found yet.
#[test]
fn no_core_announces_a_past_deadline_across_a_roam() {
    let mut pair = Pair::installed_at(origin());

    let r = pair.a.open(Dir::Uni).expect("a uni stream");
    let mut now = origin() + Duration::from_millis(10);
    let _ = write_all(&mut pair.a, now, r, &[0x3u8; 4096]);

    for _ in 0..8 {
        now += Duration::from_millis(25);
        let (da, db) = pair.step_from(now, c_addr(), b_addr());
        for (side, d) in [("A", &da), ("B", &db)] {
            if let Some(at) = d.deadline {
                assert!(
                    at > now,
                    "{side} announced a deadline at or before `now` — \
                     the spin class",
                );
            }
        }
    }
}

/// `ConnOutput` gains nothing for path validation: no new timer, no new
/// event, no new error variant.
///
/// The absence of an enum variant cannot be asserted, but it can be asserted
/// that a full challenge/response exchange produces only the outputs the
/// core already defines — so a build that minted a
/// `ConnEvent::PathValidated` shows up as an unexpected event here.
#[test]
fn path_validation_emits_no_new_connection_event() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let d = solo.deliver_from(now, c_addr(), &ping_frame());
    let issued = challenges(&solo.drain_frames(&d));
    assert_eq!(issued.len(), 1);

    let now = now + Duration::from_millis(20);
    let d = solo.deliver_from(now, c_addr(), &path_response_frame(issued[0]));

    // Observability is `remote_address()` plus the `slither::roam`
    // trace; the only event a roam emits is `AddressMoved`, and that fired
    // on the roam, not here.
    let events = count_all_events(&d);
    let moved = d.count_events(|e| matches!(e, ConnEvent::AddressMoved { .. }));
    assert_eq!(
        events, moved,
        "validation is not an event: the only events on this drain are the \
         ones the core already defines. Outputs: {:?}",
        d.outs,
    );
}

/// Total `ConnOutput::Event` count on a drain.
fn count_all_events(d: &Drained) -> usize {
    d.outs
        .iter()
        .filter(|o| matches!(o, ConnOutput::Event(_)))
        .count()
}

// ── The challenge packet itself is lost ──────────────────────────────────
//
// The challenge is a standing obligation, on the one path the tests above
// cannot reach: **the challenge packet itself is lost**. Every re-offer
// asserted above rides a packet the connection was building anyway — real
// output, a contested probe, or the delayed ACK. None of them exercises the
// loss case, and the fixture bounds the coverage: `Solo` has no peer, so
// *every* packet it emits is lost, and that is exactly the fixture this
// needs.
//
// A build that fails it emits `[Ping]` on the PTO probe and the connection
// dies at `DEAD_TIMEOUT` with the address never validated: the challenge is
// sent once and lost forever, which the no-deadlock argument cannot survive.

/// A PTO probe to an unvalidated address carries the challenge, not a
/// bare PING.
///
/// # What the degenerate build does
///
/// A build whose challenge only ever rides output it already owed passes
/// every other test in this file and fails here on the first probe: it sends
/// `[Ping]`, because `packing.ping()` fires exactly when the first three
/// packing stages produced nothing that elicits. Asserting "the probe
/// is ack-eliciting" would **not** separate them — the PING satisfies that
/// for free. The assertion has to name the frame.
#[test]
fn a_pto_probe_to_an_unvalidated_address_carries_the_challenge() {
    let mut solo = Solo::installed_at(origin());

    let now = origin() + Duration::from_millis(10);
    let issued = roam_and_collect(&mut solo, now, c_addr());
    assert_eq!(issued.len(), 1, "the arming offers its challenge once");

    // Nothing answers. The challenge packet is ack-eliciting, so it sits in
    // the sent map and the PTO is armed on it.
    let d = drain(&mut solo.conn);
    let deadline = d.deadline.expect("an unanswered challenge arms a deadline");
    solo.conn.handle_timeout(deadline);
    let d = drain(&mut solo.conn);
    let frames = solo.drain_frames(&d);

    assert_eq!(
        challenges(&frames),
        vec![issued[0]],
        "`PATH_CHALLENGE` is **owed for as long as the arming lasts** \
         and is re-emitted with the **same** eight bytes. The probe carried \
         {frames:?} instead — a build that emits the challenge once and lets \
         loss end it is the challenge sent once and lost forever, which the \
         no-deadlock argument cannot survive.",
    );
    assert!(
        !frames.iter().any(|f| matches!(f, Wire::Ping)),
        "a PING is owed only when the first three packing stages produced \
         nothing that elicits; the challenge elicits, so no PING is owed \
         beside it. Frames: {frames:?}",
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Per session — two connections at one peer address
// ═══════════════════════════════════════════════════════════════════════
//
// Two connections anchored to the same peer address hold two independent
// budgets: exhausting one must not throttle the other, and funding one must
// not credit the other. `N` sessions anchored or roamed to the **same**
// address carry `N` independent budgets, so a peer holding `N` sessions
// against one victim address multiplies the reflector by `N`.
//
// # Why this needs a test at all, given the field is per-connection
//
// `Amplification` is a plain `Copy` field on `Connection`, so independence
// looks true by construction — and every budget test written before this
// one drives **one** connection, so the whole suite is satisfied by a build
// whose counters live anywhere at all: a `static`, a thread-local, an
// endpoint-side per-address table. There is no endpoint-side per-address
// table; it is the natural "optimisation" for anyone who reads the residual
// above as a defect to be fixed, and **nothing in the suite goes red for
// it**. The assertion has to be one that a shared counter violates, which
// means it has to involve two connections at one address.

/// Two sessions at one peer address, both halves of the obligation.
///
/// Mutation caught: **any build in which the two connections share budget
/// state** — a `static`/thread-local counter pair, or the endpoint-side
/// per-address table that must not exist.
///
/// Measured against such a build (a thread-local counter pair seeded by the
/// first arming): it fails at **three independent points**, each one
/// reached by deleting the one before it. A's spending shows up in B's
/// counters (`Some((588, 196))` where B's own are `Some((214, 196))`); B's
/// own small write is then refused outright, because A has already spent
/// the shared cap; and the credit later delivered to B is immediately spent
/// paying for the write B was refused earlier. A build sharing only `recv`
/// or only `sent` reaches a different one of the three, which is why they
/// are all kept.
///
/// The two halves are not redundant. A build sharing only `sent` passes the
/// funding half; a build sharing only `recv` passes the spending half.
#[test]
fn two_sessions_at_one_peer_address_hold_two_independent_budgets() {
    let mut a = Solo::installed_from_msg1_at(origin());
    let mut b = Solo::installed_from_msg1_at(origin());

    // ── preconditions ────────────────────────────────────────────────
    //
    // Both cores are msg1-anchored, so both begin unvalidated
    // with a budget armed, and both anchor on the **same** address — which
    // is what makes this the shared-address scenario rather than two
    // unrelated connections.
    let armed_a = a.conn.amplification_budget().expect("A is unvalidated");
    let armed_b = b.conn.amplification_budget().expect("B is unvalidated");
    assert_eq!(
        armed_a, armed_b,
        "precondition: two identically armed budgets, so any later \
         difference is something one of them did",
    );
    let (spent, credit) = armed_a;
    assert!(
        credit > 0,
        "precondition: the msg1 anchor funded each budget, so each has a \
         non-zero cap of its own to be independent *of*",
    );
    let cap = constants::AMPLIFICATION_FACTOR * credit;
    assert!(
        spent < cap,
        "precondition: each has spent only its own response packet \
         ({spent} of {cap}) and has room left to be exhausted",
    );

    let now = origin() + Duration::from_millis(10);
    let ra = a.conn.open(Dir::Uni).expect("a uni stream");
    let rb = b.conn.open(Dir::Uni).expect("a uni stream");
    let _ = write_all(&mut a.conn, now, ra, &[0x5u8; 4096]);
    let da = drain(&mut a.conn);
    assert!(
        !da.transmits().is_empty(),
        "premise: A's own budget admitted something",
    );
    for t in da.transmits() {
        assert_eq!(
            t.to,
            a_addr(),
            "precondition: A is anchored at the address B is anchored at",
        );
    }

    // ── half 1: exhausting A must not throttle B ─────────────────────
    assert!(
        room(&a) < 31,
        "premise: A has spent its whole 3× cap and now refuses even a bare \
         31-byte PING datagram (room {}, cap {cap})",
        room(&a),
    );
    assert_eq!(
        b.conn.amplification_budget(),
        Some(armed_b),
        "B's counters are its own. A shared counter shows A's spending \
         here, and this is the only assertion in the suite that sees it.",
    );

    // B writes a **small** payload — one packet's worth, comfortably inside
    // its own untouched cap. Small on purpose: it drains B's send queue
    // completely, which is the state half 2 needs, and it is still the
    // whole of half 1's claim, because under a shared counter A has already
    // spent the shared cap and *nothing* leaves B here.
    let _ = write_all(&mut b.conn, now, rb, &[0x5u8; 200]);
    let db = drain(&mut b.conn);
    assert!(
        !db.transmits().is_empty(),
        "exhausting one must not throttle the other. B has spent nothing of \
         its own and must still be admitted: {:?}",
        db.outs,
    );
    for t in db.transmits() {
        assert_eq!(t.to, a_addr(), "and B's packets go to the same address");
    }
    let (b_spent, b_recv) = b.conn.amplification_budget().expect("still unvalidated");
    assert_eq!(b_recv, credit, "B's received side never moved");
    assert!(
        b_spent > spent && b_spent <= cap,
        "B spent inside **its own** cap: {b_spent} of {cap}",
    );

    // ── half 2: funding one must not credit the other ────────────────
    //
    // **The direction is chosen, not incidental.** The
    // obligation is symmetric and the two cores are constructed
    // identically, so either may be the funded one — but the *exhausted*
    // core still holds thousands of unsent bytes, and funding **it** would
    // have its own pump consume the whole credit before any assertion runs.
    // A shared counter would then look identical to a private one on the
    // behavioural half. Funding the core with an **empty** send queue is
    // what leaves the credit sitting there to be wrongly spent.
    //
    // 600 bytes of PADDING is authenticated and window-fresh, so it
    // funds B; PADDING is not ack-eliciting, so B owes nothing back
    // and spends none of it.
    let before_a = a.conn.amplification_budget().expect("still unvalidated");
    let later = now + Duration::from_millis(10);
    let db = b.deliver(later, &[constants::FRAME_PADDING as u8; 600]);
    let (_, b_recv) = b.conn.amplification_budget().expect("still unvalidated");
    assert!(
        b_recv >= credit + 600,
        "premise: the receive really did fund **B** — its received counter \
         moved from {credit} to {b_recv}",
    );
    assert!(
        db.transmits().is_empty(),
        "premise: and B spent none of it, so the credit is still there to \
         be wrongly spent by A: {:?}",
        db.outs,
    );
    assert!(
        room(&b) > 31,
        "premise: B's own window is genuinely open again (room {})",
        room(&b),
    );

    assert_eq!(
        a.conn.amplification_budget(),
        Some(before_a),
        "*funding one must not credit the other*. A shared `recv` \
         counter moves A's here.",
    );

    // The counters are the state; this is the behaviour. A still holds
    // unsent bytes from `write_all` above, so a pump is all it takes — and
    // under a shared counter B's credit pays for them.
    let (a_sent, _) = before_a;
    assert!(
        a_sent < 4096,
        "premise: A must still hold unsent stream bytes for the \
         behavioural half to test anything — stream payload on the wire \
         cannot exceed A's total wire spend ({a_sent}), which is below the \
         4096 written",
    );
    a.conn.flush(later);
    let da = drain(&mut a.conn);
    assert!(
        da.transmits().is_empty(),
        "A's budget is still exhausted, so nothing may leave it on credit \
         **B** earned: {:?}",
        da.outs,
    );
}
