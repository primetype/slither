//! The anti-amplification budget (docs/spec/07-session.md SE-7) on
//! **non-reference suites**.
//!
//! # What is under test
//!
//! The rule: while an address is unvalidated, the bytes sent to it must not
//! exceed `AMPLIFICATION_FACTOR` (= 3) × the bytes received from it,
//! authenticated and fresh, and the anchoring initiation counts as
//! received. The handshake packet lengths are **per-suite**: `PK` (the
//! public key length) is the only per-suite quantity, and 196/107 are the
//! reference-suite (P-256, `PK` = 65) values:
//!
//! ```text
//! INIT_PACKET_LEN = 6  + (PK + (PK + 16) + 28) + 16
//! RESP_PACKET_LEN = 10 + (PK + 16)             + 16
//! ```
//!
//! | Suite curve | `PK` | INIT | RESP | 3 × INIT |
//! |---|---|---|---|---|
//! | X25519 | 32 | 130 | 74 | 390 |
//! | X448 | 56 | 178 | 98 | 534 |
//! | P-256 (reference) | 65 | 196 | 107 | 588 |
//! | P-384 | 97 | 260 | 139 | 780 |
//! | P-521 | 133 | 332 | 175 | 996 |
//!
//! So a responder that has just accepted an X25519 initiation has received
//! 130 bytes from the anchor and sent it 74 (msg2, endpoint-side), and its
//! budget must read `(74, 130)` — not the reference suite's `(107, 196)`,
//! which would let it send up to 588 − 74 = 514 bytes against a received
//! 130, a ratio of 3.95×.
//!
//! The two rows **longer** than the reference test the other direction.
//! A build that clamps the budget at the reference suite's figures — a
//! hidden `min(…, 588)`, or `RESP`/`INIT` read off `crate::constants` —
//! is *safe* on X25519 and X448 (it only ever under-spends there) and so
//! passes their upper bound for free; only on P-384 and P-521, whose caps
//! of 780 and 996 lie above 588, does such a ceiling show, as a core that
//! stops ~200–400 bytes short of its allowance and fails the lower half of
//! the two-sided bound — and, if the counters themselves are the
//! reference's, as `(107, 196)` where `(139, 260)` / `(175, 332)` belong.
//!
//! # The two arming paths
//!
//! * **accept** — `Connection::established(…, Role::Responder)`, the call
//!   `endpoint/staged.rs` makes for a staged accept;
//! * **tie-break loser** — `Connection::connecting` then an `Install` with
//!   `role: Responder, anchor_from_msg1: true`, the event
//!   `endpoint/routing.rs` emits for it (we dialled, lost the tie-break,
//!   wrote msg2 and install as responder anchored at the msg1 source).
//!
//! # Why literals
//!
//! Every expected number below is written as a literal, never as an
//! expression over a suite's associated constants or `crate::constants`: a
//! pin written in terms of the constant adapts to the very drift it exists
//! to catch. The fixture pins the physical msg1/msg2 lengths hiss produced
//! (also as literals) so that a wrong row in the table above fails at the
//! fixture rather than in a downstream bound.

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::Instant;

use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

use super::stream_id::Dir;
use super::*;
use crate::constants::{MSG1_PAYLOAD_LEN, PROLOGUE, REKEY_EPOCH_MSGS};
use crate::core::{EstablishedSession, Install, Role};
use crate::packet::{Handshake, ReferenceSuite};

mod x25519_suite {
    crate::channel! {
        pub(crate) XSuite<hiss::curve::x25519::X25519, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}
use x25519_suite::XSuite as X25519Suite;

mod x448_suite {
    crate::channel! {
        pub(crate) XSuite<hiss::curve::x448::X448, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}
use x448_suite::XSuite as X448Suite;

mod p384_suite {
    crate::channel! {
        pub(crate) PSuite<hiss::curve::p384::P384, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}
use p384_suite::PSuite as P384Suite;

mod p521_suite {
    crate::channel! {
        pub(crate) PSuite<hiss::curve::p521::P521, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}
use p521_suite::PSuite as P521Suite;

// ═══════════════════════════════════════════════════════════════════════
// Fixture
// ═══════════════════════════════════════════════════════════════════════

const A_INDEX: u32 = 0x1111_1111;
const B_INDEX: u32 = 0x2222_2222;

/// The initiator's address: the msg1 source the responder anchors at.
fn a_addr() -> SocketAddr {
    "10.0.0.1:4001".parse().expect("literal address")
}

fn provider(seed: u8) -> EphemeralOnly<ChaCha20Rng> {
    EphemeralOnly::new(ChaCha20Rng::from_seed([seed; 32]))
}

/// One complete IK handshake over suite `C`, returning **the responder's**
/// session (anchored at the initiator's address, as an accepted initiation
/// is) and the physical msg1/msg2 Noise-message lengths.
fn responder_session<C>(
    mut pa: EphemeralOnly<ChaCha20Rng>,
    mut pb: EphemeralOnly<ChaCha20Rng>,
) -> (EstablishedSession<C>, usize, usize)
where
    C: Handshake<Psk = (), ResponderEnd = <C as Handshake>::Transport>,
    C: crate::packet::HandshakeSteps<EphemeralOnly<ChaCha20Rng>>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<C::Curve>,
{
    let epoch = NonZeroU64::new(REKEY_EPOCH_MSGS).expect("REKEY_EPOCH_MSGS is nonzero");
    let ask = pa.generate_static_key().expect("initiator static");
    let bsk = pb.generate_static_key().expect("responder static");
    let b_pub = pb.public_key(&bsk).expect("responder public");

    let init = C::initiator(pa, PROLOGUE, b_pub);
    let (msg1, sent) = C::write_msg1(init, ask, &(), &[0u8; MSG1_PAYLOAD_LEN]).expect("msg1");

    let resp = C::responder(pb, PROLOGUE, bsk).expect("responder");
    let (_claimed, mid) = C::read_msg1_intro(resp, &msg1).expect("msg1 intro");
    let (_payload, read) = C::complete(mid, &()).expect("complete");
    let (msg2, b_transport) = C::write_msg2(read).expect("msg2");
    // The initiator half is completed only to prove the handshake is a
    // real one; the responder core is the subject.
    let _a_transport = C::read_msg2(sent, &msg2).expect("read msg2");

    let (seal, open) = C::into_datagram(b_transport, epoch);
    (
        EstablishedSession {
            seal,
            open,
            our_index: B_INDEX,
            peer_index: A_INDEX,
            anchor: a_addr(),
        },
        msg1.len(),
        msg2.len(),
    )
}

/// Which arming path of the amplification budget builds the responder core.
#[derive(Clone, Copy, Debug)]
enum Path {
    /// `Connection::established` — the staged accept.
    Accept,
    /// `connecting()` + `Install { Responder, anchor_from_msg1: true }` —
    /// the tie-break loser.
    TieBreakLoser,
}

/// The physical packet lengths, written as literals per suite.
struct Expect {
    /// Noise msg1 length (`PK + (PK + 16) + 28`).
    msg1: usize,
    /// Noise msg2 length (`PK + 16`).
    msg2: usize,
    /// `INIT_PACKET_LEN` for the suite: received from the anchor.
    init: u64,
    /// `RESP_PACKET_LEN` for the suite: already sent to the anchor.
    resp: u64,
    /// `3 × init`.
    cap: u64,
}

const X25519_EXPECT: Expect = Expect {
    msg1: 108,
    msg2: 48,
    init: 130,
    resp: 74,
    cap: 390,
};

const X448_EXPECT: Expect = Expect {
    msg1: 156,
    msg2: 72,
    init: 178,
    resp: 98,
    cap: 534,
};

const P256_EXPECT: Expect = Expect {
    msg1: 174,
    msg2: 81,
    init: 196,
    resp: 107,
    cap: 588,
};

const P384_EXPECT: Expect = Expect {
    msg1: 238,
    msg2: 113,
    init: 260,
    resp: 139,
    cap: 780,
};

const P521_EXPECT: Expect = Expect {
    msg1: 310,
    msg2: 149,
    init: 332,
    resp: 175,
    cap: 996,
};

fn build<C>(now: Instant, path: Path, expect: &Expect) -> Connection<C>
where
    C: Handshake<Psk = (), ResponderEnd = <C as Handshake>::Transport>,
    C: crate::packet::HandshakeSteps<EphemeralOnly<ChaCha20Rng>>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<C::Curve>,
{
    let (session, msg1, msg2) = responder_session::<C>(provider(0x41), provider(0x42));
    // Fixture self-check: the per-suite table in this file's header is
    // what hiss actually produced. Header + mac1 are 6 + 16 and 10 + 16.
    assert_eq!(
        (msg1, msg2),
        (expect.msg1, expect.msg2),
        "fixture: hiss's msg1/msg2 lengths for this suite"
    );
    assert_eq!(
        (msg1 as u64 + 22, msg2 as u64 + 26),
        (expect.init, expect.resp),
        "fixture: the INIT/RESP framing over the physical messages"
    );
    match path {
        Path::Accept => Connection::established(now, [0x5au8; 32], session, Role::Responder),
        Path::TieBreakLoser => {
            let mut conn = Connection::connecting([0xa5u8; 32]);
            conn.handle_endpoint_event(
                now,
                Install {
                    session,
                    role: Role::Responder,
                    anchor_from_msg1: true,
                },
            );
            conn
        }
    }
}

/// Drain to the terminal `Timeout`, returning `(bytes, datagrams)` of every
/// transmit. Every transmit must go to the anchor: the budget is
/// per-address and there is no other address in this fixture.
fn drain_bytes<C: Handshake>(conn: &mut Connection<C>) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut count = 0usize;
    for _ in 0..200_000 {
        match conn.poll_output() {
            ConnOutput::Timeout(_) => return (bytes, count),
            ConnOutput::Transmit(t) => {
                assert_eq!(t.to, a_addr(), "every transmit goes to the anchor");
                bytes += t.data.len() as u64;
                count += 1;
            }
            _ => {}
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

// ═══════════════════════════════════════════════════════════════════════
// 1 — the state pin
// ═══════════════════════════════════════════════════════════════════════

/// The budget's counters straight after the responder core exists, before
/// anything is drained. `Some((resp, init))` is the only reading consistent
/// with the budget rule and the per-suite lengths: msg2 is the only byte
/// sent, msg1 the only byte received.
///
/// Read **before** draining so the reading is the arming itself. Should a
/// conforming build ever seal a `PATH_CHALLENGE` inside the constructor
/// (sealing is synchronous), `sent` would include it here. It does not, for
/// any of the suites: the reference control below reads exactly `(107,
/// 196)`.
fn state_pin<C>(path: Path, expect: &Expect, want: (u64, u64))
where
    C: Handshake<Psk = (), ResponderEnd = <C as Handshake>::Transport>,
    C: crate::packet::HandshakeSteps<EphemeralOnly<ChaCha20Rng>>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<C::Curve>,
{
    let now = Instant::now();
    let conn = build::<C>(now, path, expect);
    assert_eq!(
        conn.amplification_budget(),
        Some(want),
        "{path:?}: a msg1-anchored responder's budget must credit this \
         suite's INIT_PACKET_LEN ({}) and charge its RESP_PACKET_LEN ({}) \
         — the budget counts bytes actually received and sent, and both \
         lengths are per-suite",
        expect.init,
        expect.resp,
    );
}

#[test]
fn x25519_accept_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<X25519Suite>(Path::Accept, &X25519_EXPECT, (74, 130));
}

#[test]
fn x25519_tie_break_loser_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<X25519Suite>(Path::TieBreakLoser, &X25519_EXPECT, (74, 130));
}

#[test]
fn x448_accept_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<X448Suite>(Path::Accept, &X448_EXPECT, (98, 178));
}

#[test]
fn x448_tie_break_loser_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<X448Suite>(Path::TieBreakLoser, &X448_EXPECT, (98, 178));
}

// The two curves longer than the reference: a budget armed with the
// reference suite's (107, 196) reads short on both counters here.

#[test]
fn p384_accept_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<P384Suite>(Path::Accept, &P384_EXPECT, (139, 260));
}

#[test]
fn p384_tie_break_loser_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<P384Suite>(Path::TieBreakLoser, &P384_EXPECT, (139, 260));
}

#[test]
fn p521_accept_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<P521Suite>(Path::Accept, &P521_EXPECT, (175, 332));
}

#[test]
fn p521_tie_break_loser_budget_is_armed_with_the_suites_own_lengths() {
    state_pin::<P521Suite>(Path::TieBreakLoser, &P521_EXPECT, (175, 332));
}

/// Control: the reference suite is unaffected.
#[test]
fn reference_accept_budget_is_armed_with_196_and_107() {
    state_pin::<ReferenceSuite>(Path::Accept, &P256_EXPECT, (107, 196));
}

/// Control: the reference suite is unaffected.
#[test]
fn reference_tie_break_loser_budget_is_armed_with_196_and_107() {
    state_pin::<ReferenceSuite>(Path::TieBreakLoser, &P256_EXPECT, (107, 196));
}

// ═══════════════════════════════════════════════════════════════════════
// 2 — the behavioural bound, two-sided
// ═══════════════════════════════════════════════════════════════════════

/// How far below the 3× cap a conforming core may stop.
///
/// The core cannot spend its allowance to the byte: the last packet it
/// declines is one that does not fit the room left, and the smallest packet
/// that carries anything is a data packet's flat 30-byte overhead (14-byte
/// header + 16-byte tag) plus a frame. So a conforming core may leave up to
/// one minimal packet's worth unspent. 64 bytes covers 30 bytes of
/// overhead, a STREAM frame header (type + stream id + offset + length
/// varints, under 16 bytes at these offsets) and a few payload bytes, with
/// headroom. The reference control sends **one** 481-byte datagram (the
/// `PATH_CHALLENGE` and the STREAM fill packed together, budget-shaped to
/// the room) on both paths, leaving **0** bytes unspent (107 + 481 = 588).
/// The budget-shaped sizing fills the room to the byte, so 64 is generous,
/// not tight — a conforming build cannot fail it by packet granularity
/// alone.
///
/// The degenerate core this separates out is one that, for example, sends
/// only the `PATH_CHALLENGE` (39 bytes) and nothing else: for X25519 that is
/// 74 + 39 = 113, far below 390 − 64 = 326.
const UNSPENT_SLACK: u64 = 64;

/// Queue far more stream data than any of these budgets admits, drain
/// everything, and bound the total bytes sent to the anchor from both
/// sides: `resp + Σ transmits ≤ cap` (the rule's upper bound) **and**
/// `resp + Σ transmits ≥ cap − UNSPENT_SLACK` (the core actually used its
/// allowance, so a core that sends nothing cannot pass).
///
/// `resp` and `cap` arrive as literals at each call site.
fn behavioural<C>(path: Path, expect: &Expect, resp: u64, cap: u64)
where
    C: Handshake<Psk = (), ResponderEnd = <C as Handshake>::Transport>,
    C: crate::packet::HandshakeSteps<EphemeralOnly<ChaCha20Rng>>,
    EphemeralOnly<ChaCha20Rng>: CryptoKeyProvider<C::Curve>,
{
    let now = Instant::now();
    let mut conn = build::<C>(now, path, expect);

    // Whatever the install already produced (a PATH_CHALLENGE, say) is a
    // send to the anchor and counts.
    let (mut sent, mut datagrams) = drain_bytes(&mut conn);

    let r = conn
        .open(Dir::Uni)
        .expect("a fresh responder can open a stream");
    // 16 KiB in one write: 30× the largest cap here. The core accepts it
    // into the send buffer and pumps; the budget is what must stop it.
    let payload = vec![0x5au8; 16 * 1024];
    let accepted = conn.write(now, r, &payload).expect("write must not error");
    assert!(
        accepted as u64 > cap,
        "fixture: the write must queue more than the cap ({accepted} accepted)"
    );
    let (more, more_n) = drain_bytes(&mut conn);
    sent += more;
    datagrams += more_n;

    // The address is still unvalidated: nothing echoed a challenge.
    assert!(
        conn.amplification_budget().is_some(),
        "{path:?}: the address must still be unvalidated"
    );

    let total = resp + sent;
    assert!(
        total <= cap,
        "{path:?}: amplification limit violated — {resp} (msg2) + {sent} (in {datagrams} \
         datagrams) = {total} bytes sent to an unvalidated address that has \
         sent {} bytes; the cap is 3 × {} = {cap} (ratio {:.2}×)",
        expect.init,
        expect.init,
        total as f64 / expect.init as f64,
    );
    assert!(
        total >= cap - UNSPENT_SLACK,
        "{path:?}: the core used too little of its allowance — {resp} + \
         {sent} = {total} bytes against a cap of {cap} (slack \
         {UNSPENT_SLACK}); a core that does not send at all must not pass \
         this test"
    );
}

#[test]
fn x25519_accept_never_sends_more_than_3x_the_initiation() {
    behavioural::<X25519Suite>(Path::Accept, &X25519_EXPECT, 74, 390);
}

#[test]
fn x25519_tie_break_loser_never_sends_more_than_3x_the_initiation() {
    behavioural::<X25519Suite>(Path::TieBreakLoser, &X25519_EXPECT, 74, 390);
}

#[test]
fn x448_accept_never_sends_more_than_3x_the_initiation() {
    behavioural::<X448Suite>(Path::Accept, &X448_EXPECT, 98, 534);
}

#[test]
fn x448_tie_break_loser_never_sends_more_than_3x_the_initiation() {
    behavioural::<X448Suite>(Path::TieBreakLoser, &X448_EXPECT, 98, 534);
}

// P-384 and P-521: the caps lie ABOVE the reference's 588, so these are
// the rows where the lower half of the bound does the work. A core with a
// hidden ceiling at 588 (or one armed with the reference's 107/196) stops
// at 588 − 139 = 449 / 588 − 175 = 413 bytes of fill, i.e. a total of
// 588 against a floor of 780 − 64 = 716 / 996 − 64 = 932, and fails here;
// X25519 and X448, whose caps are below 588, pass such a core for free.

#[test]
fn p384_accept_spends_its_3x_allowance_and_no_more() {
    behavioural::<P384Suite>(Path::Accept, &P384_EXPECT, 139, 780);
}

#[test]
fn p384_tie_break_loser_spends_its_3x_allowance_and_no_more() {
    behavioural::<P384Suite>(Path::TieBreakLoser, &P384_EXPECT, 139, 780);
}

#[test]
fn p521_accept_spends_its_3x_allowance_and_no_more() {
    behavioural::<P521Suite>(Path::Accept, &P521_EXPECT, 175, 996);
}

#[test]
fn p521_tie_break_loser_spends_its_3x_allowance_and_no_more() {
    behavioural::<P521Suite>(Path::TieBreakLoser, &P521_EXPECT, 175, 996);
}

/// Control: the reference suite's cap is 588 and it is met.
#[test]
fn reference_accept_never_sends_more_than_3x_the_initiation() {
    behavioural::<ReferenceSuite>(Path::Accept, &P256_EXPECT, 107, 588);
}

/// Control: the reference suite's cap is 588 and it is met.
#[test]
fn reference_tie_break_loser_never_sends_more_than_3x_the_initiation() {
    behavioural::<ReferenceSuite>(Path::TieBreakLoser, &P256_EXPECT, 107, 588);
}

/// The table's `cap` column is `3 × init` and its rows are the per-suite
/// length formulas, checked once here in plain arithmetic over `PK` so a
/// typo in a literal above is caught by something other than the subject
/// under test.
#[test]
fn the_literal_table_is_the_length_formula_arithmetic() {
    for (pk, e) in [
        (32u64, &X25519_EXPECT),
        (56, &X448_EXPECT),
        (65, &P256_EXPECT),
        (97, &P384_EXPECT),
        (133, &P521_EXPECT),
    ] {
        let msg1 = pk + (pk + 16) + (12 + 16);
        let msg2 = pk + 16;
        assert_eq!(e.msg1 as u64, msg1, "PK {pk}: msg1");
        assert_eq!(e.msg2 as u64, msg2, "PK {pk}: msg2");
        assert_eq!(e.init, 6 + msg1 + 16, "PK {pk}: INIT");
        assert_eq!(e.resp, 10 + msg2 + 16, "PK {pk}: RESP");
        assert_eq!(e.cap, 3 * e.init, "PK {pk}: cap");
    }
}
