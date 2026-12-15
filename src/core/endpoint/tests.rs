//! Acceptance tests for the endpoint core's **routing rule** and its
//! **internal tie-break completion**.
//!
//! The routing rule decides what happens to an inbound `HandshakeInit`:
//!
//! * step 1: the length gate and mac1;
//! * step 2: the source is not in the hint set, so the packet parks at
//!   stage 0 and surfaces an `Intro`;
//! * step 3: the source is in the hint set, so the endpoint reads the claim
//!   eagerly. A claim that is a pending dial of ours goes to the internal
//!   tie-break completion; any other claim is demoted: the packet parks and
//!   surfaces an `Intro`, carrying its paid mid-state;
//! * step 4: the backstop. A parked `Intro` whose claimed static turns out
//!   to be one we are dialling is intercepted when the application reads it.
//!
//! The tie-break completion handles an inbound initiation whose claimed
//! static is a pending dial of ours. Step 1 authenticates the claim (`ss`),
//! step 2 applies the per-static timestamp guard, step 3 compares the two
//! statics and the winner drops the initiation silently, and step 4 has the
//! loser admit the initiation and write message 2.
//!
//! The staged ordering is the application's own path: `read_identity()`,
//! then `connect()`, then `accept()`. Other test modules keep their own
//! private fixtures; this file reuses their idiom (plain `#[test]`, `now` as
//! arithmetic on a base `Instant`, no tokio, no paused clock) without
//! sharing code.
//!
//! # What the broken build does
//!
//! Without the routing rule and the internal completion, `read_identity()`
//! → `connect()` → `accept()` on one peer ends with **both sides `TimedOut`
//! at 90 s**, because neither side's kept pending can finish.
//! [`the_ordinary_api_ordering_completes_both_sides_when_we_win`] and its
//! mirror are that failure turned into an assertion.
//!
//! # Every test names its mutation
//!
//! Every test below names, in its doc comment, the **mutation it catches**:
//! the concretely broken build that passes everything else and fails here. A
//! test whose degenerate build passes for free has been deleted or paired
//! with the mirror that separates them; where the force of an assertion comes
//! from its mirror, the doc comment says which test that is.
//!
//! **Both key orders are exercised throughout.** The tie-break compares the
//! two canonical static encodings, so every outcome has a mirror, and a suite
//! that only ever puts the local endpoint on one side of the comparison
//! passes a build that ignores the comparison and always takes one branch.
//! [`seeds_by_key_order`] derives the order from the keys at run time rather
//! than assuming it, so changing the seeds cannot silently collapse the
//! coverage.
//!
//! # What this file does not cover
//!
//! The cases it leaves out are listed at the bottom, under `NOT COVERED`.

#![allow(clippy::items_after_statements)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::intro_queue::SourceKey;
use super::*;

use crate::config::{Config, WallClock};
use crate::constants::{
    HANDSHAKE_GIVEUP, INIT_PACKET_LEN, MAC1_LEN, PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP,
    RESP_PACKET_LEN, RETRANSMIT_BASE, RETRANSMIT_JITTER_MAX, TS_GUARD_ORPHAN_CAP,
    TS_GUARD_ORPHAN_TTL, VERSION,
};
use crate::core::{ConnectionId, Disposition, EndpointOutput, Role, Timestamp};
use crate::error::{AcceptError, AuthError, ConnectError, IntroError};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::mac::Mac1Key;
use crate::testutil::{CountingIdentity, DhCounter};

type Suite = crate::packet::ReferenceSuite;
type Id = CountingIdentity<Suite>;
type Pk = PublicKeyOf<Id>;

// ═══════════════════════════════════════════════════════════════════════
// Harness
// ═══════════════════════════════════════════════════════════════════════

/// Everything one `poll_output()` loop produced, plus the deadline it ended
/// on. Generation order is normative, so the outputs are collected
/// in order rather than matched one at a time.
#[derive(Debug, Default)]
struct Drained {
    outs: Vec<EndpointOutput<Suite>>,
    deadline: Option<Instant>,
}

impl Drained {
    fn transmits(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::Transmit(t) => Some((t.to, t.data.clone())),
                _ => None,
            })
            .collect()
    }

    fn intros(&self) -> Vec<(IntroId, SocketAddr)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::IntroReady(id, src) => Some((*id, *src)),
                _ => None,
            })
            .collect()
    }

    fn installs(&self) -> Vec<ConnectionId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::ToConnection(id, _) => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// The role each `Install` carries.
    fn install_roles(&self) -> Vec<Role> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::ToConnection(_, ev) => Some(ev.role),
                _ => None,
            })
            .collect()
    }

    fn failures(&self) -> Vec<(ConnectionId, ConnectError)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::HandshakeFailed(id, e) => Some((*id, e.clone())),
                _ => None,
            })
            .collect()
    }

    fn one_transmit(&self) -> (SocketAddr, Vec<u8>) {
        let v = self.transmits();
        assert_eq!(v.len(), 1, "expected exactly one Transmit, got {}", v.len());
        v[0].clone()
    }

    fn one_intro(&self) -> (IntroId, SocketAddr) {
        let v = self.intros();
        assert_eq!(v.len(), 1, "expected exactly one IntroReady, got {v:?}");
        v[0]
    }

    /// Nothing but the terminal `Timeout`: the shape a silent drop has to
    /// have, and the shape routing step 3 demands of the internal path (the
    /// application never sees the packet).
    fn is_silent(&self) -> bool {
        self.outs.is_empty()
    }

    /// Whether any `HandshakeFailed` in this drain reports a give-up.
    /// The both-sides-time-out failure, phrased as a predicate.
    fn timed_out(&self) -> bool {
        self.failures()
            .iter()
            .any(|(_, e)| *e == ConnectError::TimedOut)
    }
}

/// A wall clock frozen at one reading, so every initiation timestamp this
/// file asserts on is a value the test computed rather than observed.
struct FrozenClock(Timestamp);

impl WallClock for FrozenClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

/// One endpoint core plus what a test needs to know about it.
struct Ep {
    ep: Endpoint<Id>,
    /// Endpoint-wide and cumulative — exactly what the DH ladder prices.
    dhs: DhCounter,
    public_static: Pk,
    addr: SocketAddr,
    /// This endpoint's frozen wall-clock reading, so
    /// [`nth_timestamp`](Ep::nth_timestamp) can name the timestamp of the
    /// n-th initiation it emits without observing it.
    wall: Timestamp,
}

impl Ep {
    fn new(now: Instant, key_seed: u8, rng_seed: u8, addr: SocketAddr, wall: Timestamp) -> Self {
        let identity: Id = CountingIdentity::seeded([key_seed; 32]);
        let dhs = identity.counter();
        let public_static = *identity.public_static();
        let config = Config::default().with_clock(Rc::new(FrozenClock(wall)));
        let ep = Endpoint::new(now, config, identity, [rng_seed; 32]);
        Ep {
            ep,
            dhs,
            public_static,
            addr,
            wall,
        }
    }

    /// The canonical static encoding: the octets the tie-break compares.
    fn canonical(&self) -> &[u8] {
        self.public_static.as_ref()
    }

    fn mac1_key(&self) -> Mac1Key {
        Mac1Key::derive(self.canonical())
    }

    /// The timestamp of the `n`-th initiation (1-based) this endpoint emits.
    ///
    /// The clock is frozen, so timestamp forcing does all the work: the first
    /// initiation reads the clock and every later one is `succ()` of the
    /// last. Monotone forcing is endpoint-global, so `n` counts
    /// **every** msg1 this endpoint has built, across all peers.
    fn nth_timestamp(&self, n: usize) -> Timestamp {
        assert!(n >= 1, "initiations are 1-based");
        let mut t = self.wall;
        for _ in 1..n {
            t = next_timestamp(t);
        }
        t
    }

    /// Drain to the terminal `Timeout`.
    fn drain(&mut self) -> Drained {
        let mut d = Drained::default();
        for _ in 0..100_000 {
            match self.ep.poll_output() {
                EndpointOutput::Timeout(t) => {
                    d.deadline = t;
                    return d;
                }
                other => d.outs.push(other),
            }
        }
        panic!("poll_output() did not reach the terminal Timeout in 100_000 outputs");
    }

    fn datagram(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) -> (Disposition, Drained) {
        let disp = self.ep.handle_datagram(now, src, dgram);
        (disp, self.drain())
    }

    fn feed(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) -> Drained {
        self.datagram(now, src, dgram).1
    }

    fn timeout(&mut self, now: Instant) -> Drained {
        self.ep.handle_timeout(now);
        self.drain()
    }

    /// A full dial: `mint_pending` (0 DH) then `start_attempt` (2 DH). The
    /// `Connection` handle is dropped: the core observes nothing about it,
    /// and cancellation rides `handle_connection_event`.
    fn dial(&mut self, now: Instant, remote: SocketAddr, peer: &Pk) -> (ConnectionId, Drained) {
        let (id, _conn) = self
            .ep
            .mint_pending(now, remote, *peer, ())
            .expect("mint_pending should succeed for a static with no connection");
        self.ep.start_attempt(now, id);
        (id, self.drain())
    }

    /// `mint_pending` alone — the pending exists and is in the hint set, but
    /// no msg1 has been built. This is a reachable state.
    fn mint_only(&mut self, now: Instant, remote: SocketAddr, peer: &Pk) -> ConnectionId {
        let (id, _conn) = self
            .ep
            .mint_pending(now, remote, *peer, ())
            .expect("mint_pending should succeed for a static with no connection");
        id
    }

    /// DH spent since the last [`reset_dh`](Ep::reset_dh).
    fn dh(&self) -> u32 {
        self.dhs.get()
    }

    fn reset_dh(&self) {
        self.dhs.reset();
    }

    fn present(&self, id: IntroId) -> bool {
        self.ep.intro_source(id).is_some()
    }

    /// The hint set, as routing step 2 consults it.
    fn hints(&self) -> Vec<SocketAddr> {
        self.ep.hints()
    }

    /// The hint set's basis: `None` = no connection, `Some(None)` = we dialled,
    /// `Some(Some(t))` = we responded at initiation timestamp `t`.
    fn basis(&self, peer: &[u8]) -> Option<Option<Timestamp>> {
        self.ep.replacement_basis(peer)
    }

    fn greatest(&self, peer: &[u8]) -> Option<Timestamp> {
        self.ep.greatest(peer)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Free helpers
// ═══════════════════════════════════════════════════════════════════════

const T_BASE_SECS: u64 = 1_700_000_000;

fn t0() -> Instant {
    Instant::now()
}

fn v4(a: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)), port)
}

/// The smallest strictly greater timestamp: +1 ns, carrying into seconds.
/// Mirrors `Timestamp::succ`, which is `pub(crate)` to the core and not part
/// of what this file is entitled to assume; recomputing it here means the
/// expected values are the test's, not the implementation's.
fn next_timestamp(t: Timestamp) -> Timestamp {
    if t.nanos() >= 999_999_999 {
        Timestamp::new(t.secs() + 1, 0)
    } else {
        Timestamp::new(t.secs(), t.nanos() + 1)
    }
}

/// The `sender_index` a HandshakeInit carries: little-endian at offset 2.
fn init_sender_index(dgram: &[u8]) -> u32 {
    u32::from_le_bytes(dgram[2..6].try_into().expect("init header"))
}

/// The `(sender_index, receiver_index)` of a HandshakeResp — **theirs,
/// then ours** in field order: offset 2 is the writer's index, offset 6 the
/// index the writer is answering.
fn resp_indices(dgram: &[u8]) -> (u32, u32) {
    (
        u32::from_le_bytes(dgram[2..6].try_into().expect("resp header")),
        u32::from_le_bytes(dgram[6..10].try_into().expect("resp header")),
    )
}

/// A syntactically valid, **mac1-valid**, cryptographically meaningless
/// HandshakeInit addressed to `recipient`.
///
/// Reaches routing step 1 intact — the length gate and mac1 both pass — and
/// fails at the eager split intro read of step 3, which is the only way this
/// file can reach that failure.
fn forged_init(recipient: &Ep, sender_index: u32, filler: u8) -> Vec<u8> {
    let mut d = vec![filler; INIT_PACKET_LEN];
    d[0] = PKT_HANDSHAKE_INIT;
    d[1] = VERSION;
    d[2..6].copy_from_slice(&sender_index.to_le_bytes());
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    let t = recipient.mac1_key().tag(preimage);
    tag.copy_from_slice(&t);
    d
}

/// A **real** msg1 whose payload tail has been corrupted and whose mac1 has
/// been recomputed: tie-break step 1's "a forged claim of a pending static".
///
/// Noise IK msg1 is `e ‖ ENCRYPTED(s) ‖ ENCRYPTED(payload)`, so flipping a
/// bit in the final octet before mac1 lands inside the **payload** AEAD and
/// leaves `e ‖ ENCRYPTED(s)` untouched. The eager `es` therefore still
/// succeeds and still reveals the genuine claimed static — which is exactly
/// the shape step 1 exists to kill: an attacker who can name a pending
/// static but cannot produce its key.
fn forge_tail(genuine_msg1: &[u8], recipient: &Ep) -> Vec<u8> {
    let mut d = genuine_msg1.to_vec();
    let last_msg1_byte = INIT_PACKET_LEN - MAC1_LEN - 1;
    d[last_msg1_byte] ^= 0xFF;
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    let t = recipient.mac1_key().tag(preimage);
    tag.copy_from_slice(&t);
    d
}

/// A real msg1 from `initiator` to `responder`, captured off the wire. The
/// initiator keeps its pending, which is what makes it a *crossing*
/// initiation rather than a replayed one.
fn real_msg1(initiator: &mut Ep, now: Instant, responder: &Ep) -> Vec<u8> {
    let peer = responder.public_static;
    let (_id, drained) = initiator.dial(now, responder.addr, &peer);
    let (to, data) = drained.one_transmit();
    assert_eq!(
        to, responder.addr,
        "the first attempt goes to the dialled address"
    );
    assert_eq!(
        data.len(),
        INIT_PACKET_LEN,
        "a HandshakeInit has its exact length"
    );
    data
}

/// The seeds of this file's two identities, **ordered by the tie-break
/// comparison**, smaller first.
///
/// The tie-break compares the canonical static encodings as unsigned octet
/// strings, which is exactly `Ord` on `[u8]`. Which of the two seeds wins
/// is a property of P-256 key generation, not of this file, so it is
/// **determined here rather than assumed**: if the seeds ever change, this
/// helper keeps returning the right pair and no assertion below moves.
/// `the_two_seeded_statics_differ_and_the_fixture_orders_them` is the guard
/// that stops this going degenerate.
const SEED_X: u8 = 7;
const SEED_Y: u8 = 9;

fn static_bytes(seed: u8) -> Vec<u8> {
    let id: Id = CountingIdentity::seeded([seed; 32]);
    id.public_static().as_ref().to_vec()
}

fn seeds_by_key_order() -> (u8, u8) {
    let x = static_bytes(SEED_X);
    let y = static_bytes(SEED_Y);
    assert_ne!(x, y, "two distinct seeds must give two distinct statics");
    if x < y {
        (SEED_X, SEED_Y)
    } else {
        (SEED_Y, SEED_X)
    }
}

/// `(winner, loser)` for the tie-break comparison: the endpoint whose canonical
/// static is lexicographically **smaller** is the winning initiator.
///
/// The two frozen clocks differ, so every assertion about "whose timestamp
/// was recorded" can only pass for the right one.
const WALL_WINNER: Timestamp = Timestamp::new(T_BASE_SECS, 0);
const WALL_LOSER: Timestamp = Timestamp::new(T_BASE_SECS, 500);

fn tie_pair(now: Instant) -> (Ep, Ep) {
    let (small, large) = seeds_by_key_order();
    let winner = Ep::new(now, small, 0x11, v4(1, 1), WALL_WINNER);
    let loser = Ep::new(now, large, 0x22, v4(2, 2), WALL_LOSER);
    assert!(
        winner.canonical() < loser.canonical(),
        "the fixture must hand back the smaller static first"
    );
    (winner, loser)
}

/// A third identity, for the routing step 3 case where the eager read's claim
/// is **not** a pending outbound remote.
fn third_party(now: Instant) -> Ep {
    Ep::new(
        now,
        0x5B,
        0x33,
        v4(3, 3),
        Timestamp::new(T_BASE_SECS, 900_000),
    )
}

/// Long enough that a retransmit is certainly due (base + U[0, jitter]).
fn past_retransmit() -> Duration {
    RETRANSMIT_BASE + RETRANSMIT_JITTER_MAX + Duration::from_millis(1)
}

/// Long enough that a give-up is certainly due.
fn past_giveup() -> Duration {
    HANDSHAKE_GIVEUP + Duration::from_secs(1)
}

// ═══════════════════════════════════════════════════════════════════════
// 1. Fixture sanity — so nothing below can go quietly degenerate
// ═══════════════════════════════════════════════════════════════════════

/// The two seeded statics are distinct and the fixture hands them back in
/// the tie-break comparison's order.
///
/// **Mutation caught:** two seeds that collide, or a `tie_pair` that returns
/// them unordered. Either would make every "winner side" test below actually
/// exercise the loser side (or the same side twice), and the whole
/// both-orders claim of this file would be false while every test stayed
/// green. A name is not a pin; this is the pin.
#[test]
fn the_two_seeded_statics_differ_and_the_fixture_orders_them() {
    let (winner, loser) = tie_pair(t0());
    assert_ne!(
        winner.canonical(),
        loser.canonical(),
        "equal statics cannot occur"
    );
    assert!(
        winner.canonical() < loser.canonical(),
        "the lexicographically smaller static is the winning initiator, \
         and tie_pair must return it first"
    );
    // And the two frozen clocks differ, so "whose timestamp was recorded"
    // is a question with a wrong answer available.
    assert_ne!(winner.nth_timestamp(1), loser.nth_timestamp(1));

    // The third party is a third static, not an alias of either — otherwise
    // every routing step 3 demotion test would silently be a tie-break test.
    let other = third_party(t0());
    assert_ne!(other.canonical(), winner.canonical());
    assert_ne!(other.canonical(), loser.canonical());
}

/// Timestamp forcing, as this file models it: the n-th initiation from a
/// frozen-clock endpoint is `succ()^(n-1)` of the clock reading.
///
/// **Mutation caught:** a fixture whose `nth_timestamp` drifts from the
/// core's `draw_timestamp`, which would make every exact-timestamp assertion
/// below either vacuous or wrong for a reason that has nothing to do with
/// the routing rule or the tie-break completion.
#[test]
fn the_fixture_predicts_the_initiation_timestamps_it_asserts_on() {
    let now = t0();
    let (mut a, b) = tie_pair(now);
    let first = real_msg1(&mut a, now, &b);
    assert_eq!(first.len(), INIT_PACKET_LEN);

    // Force a retransmit: every attempt is a completely new initiation with
    // a strictly greater timestamp (HD-1(2)).
    let d = a.timeout(now + past_retransmit());
    let (_, second) = d.one_transmit();
    assert_ne!(first, second, "every retransmit is fresh (HD-1(2))");

    assert_eq!(a.nth_timestamp(1), a.wall);
    assert_eq!(a.nth_timestamp(2), next_timestamp(a.wall));
    assert!(
        a.nth_timestamp(2) > a.nth_timestamp(1),
        "timestamps are strictly increasing (NZ-8(1))"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// 2. The routing rule
// ═══════════════════════════════════════════════════════════════════════

/// Routing step 2: `src` ∉ hint set ⇒ park at stage 0 and surface an `Intro`,
/// at **0 DH**.
///
/// The control for
/// [`an_init_from_a_hint_source_spends_one_dh_on_the_eager_read`]: the two
/// differ *only* in whether the source is in the hint set, and they must
/// disagree on the DH count.
///
/// **Mutation caught:** a core that runs the eager split intro read
/// unconditionally — the "hint check" collapsed to nothing. It would spend 1
/// DH here.
#[test]
fn an_init_from_a_non_hint_source_parks_at_zero_dh() {
    let now = t0();
    let (mut local, mut peer) = tie_pair(now);
    let msg1 = real_msg1(&mut peer, now, &local);

    assert!(
        local.hints().is_empty(),
        "the local endpoint has dialled nobody, so the routing rule's hint set is empty"
    );

    local.reset_dh();
    let d = local.feed(now, peer.addr, &msg1);
    assert_eq!(local.dh(), 0, "parking is 0 DH, routing step 2");
    let (_id, src) = d.one_intro();
    assert_eq!(src, peer.addr);
    assert!(d.transmits().is_empty(), "parking writes nothing");
}

/// Routing step 3: `src` ∈ hint set ⇒ the endpoint immediately runs the split
/// intro read, **1 DH (`es`)** — even when the claim turns out not to be a
/// pending outbound remote and the packet is demoted.
///
/// The claim here is a *third party*'s: a peer sharing a source with a
/// dialled address. It must still surface as an `Intro`.
///
/// **Mutation caught:** the hint check omitted (0 DH, no eager read), which is
/// a core without the routing rule exactly. Paired with
/// [`an_init_from_a_non_hint_source_parks_at_zero_dh`], the two counts separate
/// a core that consults the hint set from one that does not — an assertion
/// neither could carry alone, since "0 DH" and "1 DH" are each individually
/// satisfiable by a core with no hint set at all.
#[test]
fn an_init_from_a_hint_source_spends_one_dh_on_the_eager_read() {
    let now = t0();
    let (mut local, peer) = tie_pair(now);
    let mut other = third_party(now);

    // The third party's msg1 is addressed to `local` — mac1 keys on the
    // recipient — but will be delivered from the address `local` dialled.
    let msg1 = real_msg1(&mut other, now, &local);
    local.dial(now, peer.addr, &peer.public_static);
    assert!(
        local.hints().contains(&peer.addr),
        "an in-flight outbound pending's dialled address is a hint"
    );

    local.reset_dh();
    let d = local.feed(now, peer.addr, &msg1);
    assert_eq!(
        local.dh(),
        1,
        "Routing step 3: the eager split intro read is 1 DH (`es`)"
    );
    let (_id, src) = d.one_intro();
    assert_eq!(
        src, peer.addr,
        "Routing step 3: a peer sharing a source with a dialled address still \
         surfaces as an Intro"
    );
    assert!(
        d.transmits().is_empty(),
        "a demotion writes nothing on the wire"
    );
}

/// Routing step 3: the demoted packet carries its **paid mid-state**, tagged
/// identity-already-read, so `read_identity()` on it returns the cached claim
/// at **0 incremental DH**.
///
/// **Mutation caught:** a demotion that drops the mid-state and re-parks the
/// raw bytes. The chain would still work and still return the right static —
/// at 1 more DH, which is the whole cost routing step 3 has already paid.
/// Nothing but a DH count can see this.
#[test]
fn a_demoted_intro_returns_its_cached_claim_at_zero_incremental_dh() {
    let now = t0();
    let (mut local, peer) = tie_pair(now);
    let mut other = third_party(now);
    let msg1 = real_msg1(&mut other, now, &local);
    local.dial(now, peer.addr, &peer.public_static);

    let d = local.feed(now, peer.addr, &msg1);
    let (id, _) = d.one_intro();

    local.reset_dh();
    let claimed = local
        .ep
        .read_identity(now, id)
        .expect("the demoted chain's claim is already read");
    assert_eq!(
        local.dh(),
        0,
        "Routing step 3: read_identity() on a demoted intro is 0 incremental DH"
    );
    assert_eq!(
        claimed.as_ref(),
        other.canonical(),
        "the cached claim is the third party's static, not the dialled peer's"
    );
}

/// The DH ladder is **cumulative**, and a demotion does not perturb it:
/// 1 DH once the identity is known, 2 after `authenticate()`, 4 after
/// `accept()` — counted from the packet's arrival, eager read included.
///
/// **Mutation caught:** a demotion that pays the eager `es` and then lets the
/// staged path pay it again — cumulative 2 / 3 / 5. The ladder is the
/// protocol's price list; overcharging by one DH per demoted packet is a
/// denial-of-service amplifier that no functional test would notice.
#[test]
fn a_demoted_intro_keeps_section_6_1s_cumulative_ladder() {
    let now = t0();
    let (mut local, peer) = tie_pair(now);
    let mut other = third_party(now);
    let msg1 = real_msg1(&mut other, now, &local);
    local.dial(now, peer.addr, &peer.public_static);

    local.reset_dh();
    let d = local.feed(now, peer.addr, &msg1);
    let (id, _) = d.one_intro();
    assert_eq!(local.dh(), 1, "arrival + eager read: 1 DH cumulative");

    local.ep.read_identity(now, id).expect("claim already read");
    assert_eq!(local.dh(), 1, "read_identity is 1 DH cumulative");

    local
        .ep
        .authenticate(now, id, ())
        .expect("a genuine msg1 authenticates");
    assert_eq!(local.dh(), 2, "authenticate is 2 DH cumulative");

    let (_conn, _c) = local.ep.accept(now, id).expect("NONE static, fresh accept");
    let _ = local.drain();
    assert_eq!(local.dh(), 4, "accept is 4 DH cumulative");
}

/// Routing step 2: the hint set is the **pending outbound remotes** alone.
/// An established connection's address is not a hint, so an initiation
/// from it parks at 0 DH like any stranger's.
///
/// **Mutation caught:** a hint set derived from the whole static map rather
/// than from the pending tables' `dialled` addresses. It would spend the
/// eager 1 DH here — and, worse, the rule that no established connection is
/// probed would be false, turning a bounded in-flight-dial oracle into a
/// configuration oracle.
#[test]
fn an_established_connections_address_is_not_a_hint() {
    let now = t0();
    let (mut local, mut peer) = tie_pair(now);

    // Establish, the ordinary staged way: peer dials, local accepts.
    let msg1 = real_msg1(&mut peer, now, &local);
    let d = local.feed(now, peer.addr, &msg1);
    let (id, _) = d.one_intro();
    local.ep.authenticate(now, id, ()).expect("genuine msg1");
    local.ep.accept(now, id).expect("NONE static, fresh accept");
    let _ = local.drain();
    assert!(
        local.basis(peer.canonical()).is_some(),
        "the accept installed a connection for that static"
    );
    assert!(
        !local.hints().contains(&peer.addr),
        "established connections contribute no hints"
    );

    // A second initiation from the very same address.
    let msg1b = next_retransmit_init(&mut peer, now + past_retransmit());
    local.reset_dh();
    let d = local.feed(now + past_retransmit(), peer.addr, &msg1b);
    assert_eq!(
        local.dh(),
        0,
        "Routing step 2: not a hint, so no eager read — 0 DH"
    );
    assert_eq!(
        d.intros().len(),
        1,
        "it parks and surfaces as an ordinary Intro"
    );
}

/// The peer's next initiation, off its retransmit train.
fn next_retransmit_init(peer: &mut Ep, now: Instant) -> Vec<u8> {
    let d = peer.timeout(now);
    let (_, data) = d.one_transmit();
    assert_eq!(data.len(), INIT_PACKET_LEN);
    data
}

/// The hint check's false negative: a peer dialling out from an address
/// other than the one we dialled misses the hint set, and its crossing msg1
/// parks as an ordinary `Intro`. The hint is matched on the **full address**;
/// the usual case is a peer dialling from a rewritten source port.
///
/// **Mutation caught:** hint matching on the IP alone (or on the stage-0
/// queue's `SourceKey`, which is IP-scoped). That build would take the eager
/// path here, run the tie-break, and — on the loser side — cancel a pending
/// and write msg2 in a case that must park. It would also make the
/// `read_identity()` backstop, which exists for exactly this miss,
/// unreachable and therefore untested for ever after.
#[test]
fn a_source_port_rewrite_misses_the_hint_set_and_parks() {
    let now = t0();
    let (mut local, mut peer) = tie_pair(now);
    let msg1 = real_msg1(&mut peer, now, &local);

    local.dial(now, peer.addr, &peer.public_static);
    let rewritten = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    assert_ne!(rewritten, peer.addr);
    assert!(!local.hints().contains(&rewritten));

    local.reset_dh();
    let d = local.feed(now, rewritten, &msg1);

    assert_eq!(
        local.dh(),
        0,
        "Routing step 2: not a hint, so no eager read"
    );
    let (_id, src) = d.one_intro();
    assert_eq!(src, rewritten, "it parks as an ordinary Intro");
    assert!(
        d.transmits().is_empty(),
        "no tie-break ran, so no msg2 was written"
    );
    assert_eq!(
        local.greatest(peer.canonical()),
        None,
        "The tie-break completion never ran, so nothing was recorded"
    );
    assert_eq!(
        local.basis(peer.canonical()),
        Some(None),
        "our own pending is untouched: still ours, still dialled"
    );
}

/// Routing step 4, the backstop: a **parked** `Intro` whose claimed static turns
/// out to be a pending outbound remote is intercepted at `read_identity()`,
/// which returns `Err(IntroError::Internal)` — "the application learns no
/// identity and makes no decision".
///
/// Run in **both key orders**: the interception itself is
/// order-independent, and a build that only intercepts on one side of the
/// tie-break comparison fails one half of this.
///
/// **Mutation caught:** no interception at all — `read_identity()` returns
/// `Ok(peer_static)` and the application proceeds to `accept()`, which is
/// precisely the state in which both sides end `TimedOut` at 90 s.
#[test]
fn read_identity_intercepts_a_parked_intro_whose_claim_is_a_pending_remote() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (winner, loser) = tie_pair(now);
        let (mut local, mut peer) = if local_is_winner {
            (winner, loser)
        } else {
            (loser, winner)
        };

        // The msg1 arrives BEFORE the dial, so it parks (routing step 2) —
        // the state step 4 exists for.
        let msg1 = real_msg1(&mut peer, now, &local);
        let d = local.feed(now, peer.addr, &msg1);
        let (id, _) = d.one_intro();

        // Now the claim becomes a pending outbound remote.
        local.dial(now, peer.addr, &peer.public_static);

        let err = local
            .ep
            .read_identity(now, id)
            .expect_err("Routing step 4: the interception denies the application an identity");
        let d = local.drain();

        assert_eq!(
            err,
            IntroError::Internal,
            "Routing step 4 names the variant, and it means \
             'the initiation belonged to a pending outbound dial and was consumed' \
             (local_is_winner = {local_is_winner})"
        );
        // The interception is not merely an error code: routing step 4 says the
        // endpoint "performs the same internal tie-break", so the same
        // outcome must follow as by the eager route.
        assert_eq!(
            local.greatest(peer.canonical()),
            Some(peer.nth_timestamp(1)),
            "the tie-break really ran (local_is_winner = {local_is_winner})"
        );
        if local_is_winner {
            assert!(
                d.is_silent(),
                "Tie-break step 3: the winner drops it silently"
            );
        } else {
            assert_eq!(
                d.transmits().len(),
                1,
                "Tie-break step 4: the loser writes msg2"
            );
            assert_eq!(d.installs().len(), 1, "and completes its own Connecting");
        }
    }
}

/// The staged ordering: the interception fires on a **parked**
/// intro, so a chain the application already holds is *not* intercepted — a
/// second `read_identity()` after the static became PENDING returns the same
/// static at 0 incremental DH, and runs no tie-break.
///
/// This is the precondition for the PENDING branch of the staged ordering
/// existing at all: the routing rule's interception cannot fire on a chain
/// the application already holds, and that is why the branch is needed to
/// close the `read_identity()` → `connect()` → `accept()` ordering. A core
/// that intercepts here deletes that ordering's whole argument.
///
/// **Mutation caught:** hoisting the "claim ∈ pending outbound remotes" test
/// to the top of `read_identity()`, unconditional on chain state. Every
/// step-4 test above still passes; the PENDING branch becomes dead code;
/// and the application that followed the staged ordering gets
/// `Internal` on a chain it has already been given.
#[test]
fn a_second_read_identity_after_the_static_became_pending_does_not_intercept() {
    let now = t0();
    let (mut local, mut peer) = tie_pair(now);
    let msg1 = real_msg1(&mut peer, now, &local);
    let d = local.feed(now, peer.addr, &msg1);
    let (id, _) = d.one_intro();

    let first = local
        .ep
        .read_identity(now, id)
        .expect("an ordinary parked intro reveals its claim");
    assert_eq!(first.as_ref(), peer.canonical());

    // The staged ordering: read_identity(), then connect().
    local.dial(now, peer.addr, &peer.public_static);

    local.reset_dh();
    let second = local
        .ep
        .read_identity(now, id)
        .expect("idempotent: the interception cannot fire on a chain already held");
    let d = local.drain();

    assert_eq!(second.as_ref(), peer.canonical(), "the same claim, again");
    assert_eq!(local.dh(), 0, "0 DH, opening no provider");
    assert!(d.is_silent(), "no tie-break ran: nothing was written");
    assert_eq!(
        local.greatest(peer.canonical()),
        None,
        "no tie-break ran, so nothing was recorded"
    );
    assert!(local.present(id), "the chain is still the application's");
}

/// `authenticate()` is **idempotent**: a second call on the same `IntroId`
/// returns the *same* `(peer, timestamp)` and pays **0 incremental DH**.
///
/// For `read_identity()` the rule is stated outright: a second call on an
/// already `Claimed` or `Proven` chain returns the revealed static and pays
/// **0 DH** (the test directly above this one). The same must hold for
/// `authenticate()`, not only in its *still-parked* direction. The `Proven`
/// arm in `src/core/endpoint/staged.rs` implements the second call, and this
/// is its test.
///
/// The **core** verb is the only seam where this is reachable at all. The
/// handle typestate self-consumes, so no application can call the staged verb
/// twice; the core is keyed by `IntroId` and takes `&mut self`, which is why
/// these rules belong to the core.
///
/// # Mutations this separates
///
/// **(a) The `Proven` arm deleted.** `ChainState::Proven` then falls through
/// to the `_ => return Err(AuthError::Expired)` three lines below it, and the
/// second call errors — the `expect` on `second_peer` goes red.
///
/// **(b) The arm re-driving the work** instead of answering from the recorded
/// state (an `ss` charged twice for one proof). The tuple halves still pass —
/// it recomputes the same answer — and only `local.dh() == 0` separates it.
/// Neither half catches both, which is why both are asserted: the DH ladder
/// is cumulative, so a verb that silently recharges is the same class of
/// defect as `a_demoted_intro_keeps_section_6_1s_cumulative_ladder`
/// above.
#[test]
fn a_second_authenticate_is_idempotent_at_zero_incremental_dh() {
    let now = t0();
    let (mut local, mut peer) = tie_pair(now);
    let msg1 = real_msg1(&mut peer, now, &local);
    let d = local.feed(now, peer.addr, &msg1);
    let (id, _) = d.one_intro();
    local.ep.read_identity(now, id).expect("readable");
    let _ = local.drain();

    let (first_peer, first_ts) = local
        .ep
        .authenticate(now, id, ())
        .expect("a genuine msg1 authenticates");
    let _ = local.drain();

    // Preconditions, stated rather than assumed: the chain really is at
    // `Proven`, it proved the peer we think it did, and it carries the
    // initiation timestamp the fixture predicts. Without these three, "the
    // same tuple again" could hold over a pair of *wrong* answers, and the
    // 0-DH assertion could hold because no work was ever done at all.
    assert_eq!(local.dh(), 2, "authenticate is 2 DH cumulative");
    assert_eq!(first_peer.as_ref(), peer.canonical(), "the proven static");
    assert_eq!(
        first_ts,
        peer.nth_timestamp(1),
        "the initiation's own timestamp, not some default"
    );
    assert!(local.present(id), "the chain is still staged");

    local.reset_dh();
    let (second_peer, second_ts) = local
        .ep
        .authenticate(now, id, ())
        .expect("authenticate() is idempotent at Proven");
    let d = local.drain();

    assert_eq!(
        second_peer.as_ref(),
        first_peer.as_ref(),
        "the same peer, again"
    );
    assert_eq!(second_ts, first_ts, "the same timestamp, again");
    assert_eq!(local.dh(), 0, "zero incremental DH");
    assert!(d.is_silent(), "an idempotent read writes nothing");
    assert!(
        local.present(id),
        "and the chain is still the application's"
    );
}

/// Routing step 3: an initiation whose claim **is** a pending outbound
/// remote never touches the accept queue, and the application never sees it.
/// Both key orders — the routing decision is taken at `es`, before the
/// tie-break comparison is even applied, so neither outcome may surface an
/// `Intro`.
///
/// **Mutation caught:** an implementation that runs the tie-break *and* parks
/// the packet (belt and braces). The application would then be offered an
/// `Intro` for a peer it is already dialling, `accept()` it, and install a
/// second session for one static — the one-connection-per-static invariant,
/// broken by an over-cautious core rather than a missing one.
#[test]
fn an_internally_routed_init_never_surfaces_as_an_intro() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (winner, loser) = tie_pair(now);
        let (mut local, mut peer) = if local_is_winner {
            (winner, loser)
        } else {
            (loser, winner)
        };

        let msg1 = real_msg1(&mut peer, now, &local);
        local.dial(now, peer.addr, &peer.public_static);
        let (disp, d) = local.datagram(now, peer.addr, &msg1);

        assert!(
            d.intros().is_empty(),
            "Routing step 3: the application never sees it (local_is_winner = {local_is_winner})"
        );
        assert_eq!(
            disp,
            Disposition::Done,
            "the endpoint consumed it; nothing routes to a connection core"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 3. The tie-break completion
// ═══════════════════════════════════════════════════════════════════════

/// Routing step 3's precondition, built once: `local` holds an in-flight
/// outbound pending to `peer`, and `peer`'s crossing msg1 — its **first**
/// initiation, so its timestamp is `peer.nth_timestamp(1)` — is in hand.
///
/// The peer keeps its own pending, which is what makes this a *crossing*
/// initiation and not a replay.
fn crossing(now: Instant, local: &mut Ep, peer: &mut Ep) -> (ConnectionId, Vec<u8>) {
    let msg1 = real_msg1(peer, now, local);
    let (conn, d) = local.dial(now, peer.addr, &peer.public_static);
    assert_eq!(d.transmits().len(), 1, "our own msg1 went out");
    assert!(local.hints().contains(&peer.addr), "it is now a hint");
    (conn, msg1)
}

/// `(local, peer)` with `local` on the requested side of the tie-break comparison.
fn sides(now: Instant, local_is_winner: bool) -> (Ep, Ep) {
    let (winner, loser) = tie_pair(now);
    if local_is_winner {
        (winner, loser)
    } else {
        (loser, winner)
    }
}

/// Routing step 3 (1 DH, `es`) + tie-break step 1 (`ss`, +1 DH) and **no
/// more** when we win: step 3's winner writes no msg2, so `ee`/`se` are never paid.
///
/// **Mutation caught:** a winner side that reads the inbound to completion
/// and builds msg2 before deciding to discard it — 4 DH for a packet that is
/// thrown away. The winner's mid-state is *discarded*, not spent; the
/// difference is invisible except in the count.
#[test]
fn winning_the_internal_tie_break_costs_two_dh() {
    let now = t0();
    let (mut local, mut peer) = sides(now, true);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);

    local.reset_dh();
    let _ = local.feed(now, peer.addr, &msg1);
    assert_eq!(
        local.dh(),
        2,
        "Routing step 3's `es` plus tie-break step 1's `ss`, and nothing else"
    );
}

/// Routing step 3 (1) + tie-break step 1 (`ss`, +1) + step 4's msg2 (`ee`,
/// `se`, +2) = **4 DH** when we lose.
///
/// Paired with [`winning_the_internal_tie_break_costs_two_dh`]: a build that
/// always takes one branch of the tie-break fails whichever of the two
/// tests covers the branch it does not take.
#[test]
fn losing_the_internal_tie_break_costs_four_dh() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);

    local.reset_dh();
    let _ = local.feed(now, peer.addr, &msg1);
    assert_eq!(
        local.dh(),
        4,
        "Routing step 3's `es`, tie-break step 1's `ss`, and step 4's `ee` + `se`"
    );
}

/// Tie-break step 3: our static smaller ⇒ the authenticated inbound is
/// **silently dropped** — no msg2, no `Intro`, no `Install`, no failure.
///
/// **Mutation caught:** a winner side that answers anyway. Both peers would
/// then install as responder over the other's msg1, hold two key sets, and go
/// mutually dark until `DEAD_TIMEOUT`, which is the reason the
/// tie-break exists.
#[test]
fn winning_the_internal_tie_break_drops_the_inbound_silently() {
    let now = t0();
    let (mut local, mut peer) = sides(now, true);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);

    let d = local.feed(now, peer.addr, &msg1);
    assert!(
        d.is_silent(),
        "Tie-break step 3: a winner-side drop emits nothing at all, got {:?}",
        d.outs
    );
}

/// On the winner side our own outbound completes normally: the
/// pending is untouched, so its retransmit train keeps running.
///
/// **Mutation caught:** a winner side that cancels its pending (the loser's
/// action, applied to the wrong branch). Nothing would be on the wire, and
/// the peer — which lost, cancelled, and is waiting for our msg1's answer —
/// would wait for ever. The drain being silent cannot see this; only the
/// next retransmit can.
#[test]
fn winning_the_internal_tie_break_leaves_the_pending_retransmitting() {
    let now = t0();
    let (mut local, mut peer) = sides(now, true);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);
    let _ = local.feed(now, peer.addr, &msg1);

    let later = now + past_retransmit();
    let d = local.timeout(later);
    assert!(
        d.deadline.is_some(),
        "a live pending arms a retransmit and a give-up"
    );
    let (to, data) = d.one_transmit();
    assert_eq!(to, peer.addr, "the retransmit goes to the dialled address");
    assert_eq!(data.len(), INIT_PACKET_LEN);
    assert_eq!(data[0], PKT_HANDSHAKE_INIT, "it is a fresh initiation");
    assert!(
        d.failures().is_empty(),
        "no give-up: the pending is alive and well"
    );
    assert_eq!(
        local.basis(peer.canonical()),
        Some(None),
        "still ours, still dialled"
    );
    assert!(
        local.hints().contains(&peer.addr),
        "an in-flight outbound pending is still a hint"
    );
}

/// Tie-break step 3: the winner-side drop is silent but **not
/// record-free** — the loser's timestamp is recorded in the guard.
///
/// This is the write that denies a later replay of that same initiation the
/// vacuous guard pass it would otherwise enjoy.
///
/// **Mutation caught:** a winner side that simply discards the mid-state and
/// returns. The connection still forms, every functional test still passes,
/// and the single-use bound on a captured msg1 silently evaporates.
#[test]
fn winning_the_internal_tie_break_records_the_losers_timestamp() {
    let now = t0();
    let (mut local, mut peer) = sides(now, true);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);
    assert_eq!(
        local.greatest(peer.canonical()),
        None,
        "nothing recorded before the tie-break"
    );

    let _ = local.feed(now, peer.addr, &msg1);

    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "Tie-break step 3: the winner records the loser's timestamp"
    );
}

/// The two sides of the tie-break write **complementary** bases. The winner is
/// the connection initiator, so its basis stays `None`; the loser admitted as
/// responder, so its basis is `Some(t)` for the admitted timestamp.
///
/// Asserted as a pair in one body **deliberately**: `Some(None)` alone is
/// also what an untouched pending shows, so a winner-side basis assertion
/// tested on its own would pass a core that did nothing at all. It is the
/// *difference* between the two orders that carries the pin.
///
/// **Mutation caught:** writing `Some(t)` on the winner side (a
/// tie-break we won teaches us no timestamp of the peer's), or leaving
/// `None` on the loser side — which would make the replacement rule refuse
/// every future genuine reconnect from that peer, permanently.
#[test]
fn the_replacement_basis_is_complementary_across_the_two_key_orders() {
    let now = t0();

    let (mut w_local, mut w_peer) = sides(now, true);
    let (_c, w_msg1) = crossing(now, &mut w_local, &mut w_peer);
    let _ = w_local.feed(now, w_peer.addr, &w_msg1);
    let winner_basis = w_local.basis(w_peer.canonical());

    let (mut l_local, mut l_peer) = sides(now, false);
    let (_c, l_msg1) = crossing(now, &mut l_local, &mut l_peer);
    let _ = l_local.feed(now, l_peer.addr, &l_msg1);
    let loser_basis = l_local.basis(l_peer.canonical());

    assert_eq!(
        winner_basis,
        Some(None),
        "`None` when we dialled, and a tie-break we won is one of those"
    );
    assert_eq!(
        loser_basis,
        Some(Some(l_peer.nth_timestamp(1))),
        "the tie-break loser's admit step (tie-break step 4) writes `Some(t)`"
    );
    assert_ne!(
        winner_basis, loser_basis,
        "the two key orders must reach different states, or the comparison \
         is not being applied at all"
    );
}

/// Tie-break step 4: the loser mints a responder index and writes msg2. The
/// session anchors at the **msg1 source**, which is where msg2 goes, and
/// the HandshakeResp's `receiver_index` is the inbound initiation's
/// `sender_index`.
///
/// **Mutation caught:** answering the *pending's* index instead of the
/// inbound initiation's. The dialling side matches a msg2 by index
/// (HD-1(5)), so the peer would drop it and both sides would wait out
/// `HANDSHAKE_GIVEUP` — the exact both-sides-time-out failure, reintroduced
/// one field to the left.
#[test]
fn losing_the_internal_tie_break_writes_msg2_answering_the_inbound_index() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);

    let d = local.feed(now, peer.addr, &msg1);
    let (to, data) = d.one_transmit();

    assert_eq!(to, peer.addr, "anchored at the msg1 source");
    assert_eq!(
        data.len(),
        RESP_PACKET_LEN,
        "a HandshakeResp has its exact length"
    );
    assert_eq!(data[0], PKT_HANDSHAKE_RESP);
    let (_ours, theirs) = resp_indices(&data);
    assert_eq!(
        theirs,
        init_sender_index(&msg1),
        "the receiver_index answers the initiation we read"
    );
}

/// The anchor is the **msg1 source**, which is not always the address we
/// dialled. Reached through routing step 4's backstop, since a source that
/// differs from the dialled address is exactly what misses the hint set.
///
/// **Mutation caught:** anchoring msg2 at the pending's dialled address —
/// invisible in every test where the two coincide, and a silent failure to
/// answer a NAT-rewritten peer, which is the case the backstop exists for.
#[test]
fn the_losers_msg2_anchors_at_the_msg1_source_not_the_dialled_address() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let msg1 = real_msg1(&mut peer, now, &local);

    local.dial(now, peer.addr, &peer.public_static);
    let rewritten = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    let d = local.feed(now, rewritten, &msg1);
    let (id, _) = d.one_intro();

    let err = local
        .ep
        .read_identity(now, id)
        .expect_err("Routing step 4 intercepts");
    assert_eq!(err, IntroError::Internal);
    let d = local.drain();

    let (to, data) = d.one_transmit();
    assert_eq!(
        to, rewritten,
        "the responder anchors at the initiation's msg1 source"
    );
    assert_ne!(to, peer.addr, "and that is not the address we dialled");
    assert_eq!(data.len(), RESP_PACKET_LEN);
}

/// Tie-break step 4: the admission completes the connection as
/// an `Install`, resolving its `Connecting` exactly as a msg2 completion
/// would. The connection is **the pending's own** — connect resolution is
/// edge-triggered exactly once per connection lifecycle.
///
/// **Mutation caught:** minting a fresh `ConnectionId` for the admission and
/// leaving the pending's `Connecting` unresolved. The session would be
/// perfectly good and completely unreachable: the application is awaiting the
/// `Connecting`, which now resolves only at `HANDSHAKE_GIVEUP` with
/// `TimedOut`, 90 seconds later, with a working session sitting beside it.
#[test]
fn losing_the_internal_tie_break_completes_the_pendings_own_connection() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (conn, msg1) = crossing(now, &mut local, &mut peer);

    let d = local.feed(now, peer.addr, &msg1);
    let installs = d.installs();
    assert_eq!(installs.len(), 1, "exactly one Install, got {installs:?}");
    assert_eq!(
        installs[0], conn,
        "the tie-break's Install resolves the pending's own Connecting"
    );
    assert!(
        d.failures().is_empty(),
        "the loser cancels its pending with no give-up and no error"
    );
}

/// The loser's pending and its index are dropped, so it neither
/// retransmits nor ever gives up.
///
/// **Mutation caught:** admitting the inbound while leaving the outbound
/// pending in place. Both peers would hold a session, and 90 seconds later
/// the loser would fire `HandshakeFailed(TimedOut)` on a connection that has
/// been established the whole time — resolving one `Connecting` twice, which
/// must never happen.
#[test]
fn losing_the_internal_tie_break_cancels_the_pending_so_it_neither_retransmits_nor_gives_up() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);
    let _ = local.feed(now, peer.addr, &msg1);

    let d = local.timeout(now + past_retransmit());
    assert!(
        d.transmits().is_empty(),
        "the pending is gone: nothing to retransmit, got {:?}",
        d.transmits()
    );

    let d = local.timeout(now + past_giveup());
    assert!(
        !d.timed_out(),
        "the pending is gone: nothing to give up on, got {:?}",
        d.failures()
    );
}

/// Routing step 2: once the pending is cancelled and the connection
/// installed, its address must leave the hint set, since established
/// connections contribute no hints.
///
/// **Mutation caught:** flipping the static map row from PENDING to LIVE
/// without clearing its dialled address. The hint set would then contain an
/// established connection's address for the rest of the endpoint's life,
/// making every later initiation from that peer take the eager path — 1 DH
/// each, off a `HandshakeInit` anyone can send — and turning the
/// in-flight-dial oracle into an oracle for the whole configuration.
#[test]
fn losing_the_internal_tie_break_drops_the_dialled_address_from_the_hint_set() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);
    assert!(local.hints().contains(&peer.addr), "a hint while dialling");

    let _ = local.feed(now, peer.addr, &msg1);

    assert!(
        !local.hints().contains(&peer.addr),
        "established connections contribute no hints, got {:?}",
        local.hints()
    );
}

/// Tie-break step 4: the strictly-greater timestamp is recorded **as a full
/// admission**.
///
/// **Mutation caught:** admitting without recording. The very next replay of
/// that same captured initiation would pass the guard vacuously again.
#[test]
fn losing_the_internal_tie_break_records_the_admitted_timestamp() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);

    let _ = local.feed(now, peer.addr, &msg1);

    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "Tie-break step 4 records the admitted timestamp"
    );
}

/// The guard entry an admission writes is **pinned** while the
/// connection it belongs to is live, so it survives orphan aging.
///
/// The loser side is the interesting one: the pin the in-flight pending held
/// is released when the pending is cancelled, and the installed connection's
/// pin has to take over **in the same call**.
///
/// **Mutation caught:** cancelling the pending (releasing its key-holder pin
/// on the timestamp guard) without the new connection taking one. The record survives
/// the call and every assertion in
/// [`losing_the_internal_tie_break_records_the_admitted_timestamp`], then
/// ages out silently at `TS_GUARD_ORPHAN_TTL` — 15 seconds later, with no
/// output, no error, and the single-use bound gone.
#[test]
fn losing_the_internal_tie_break_pins_the_record_against_orphan_aging() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (_conn, msg1) = crossing(now, &mut local, &mut peer);
    let _ = local.feed(now, peer.addr, &msg1);

    assert!(
        local.ep.guard_pins(peer.canonical()) >= 1,
        "the installed connection pins its static's guard entry"
    );

    let _ = local.timeout(now + TS_GUARD_ORPHAN_TTL + Duration::from_millis(1));
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "a pinned entry is never evicted or aged"
    );
}

/// The timestamp guard's **post-mortem pin**, both halves and both sides of its
/// horizon, and the only place `TS_GUARD_ORPHAN_CAP` is exercised
/// behaviourally.
///
/// An entry written by the internal tie-break's admit step (tie-break step
/// 4) or by a **winner-side record** stays exempt from orphan aging **and**
/// LRU eviction for `HANDSHAKE_GIVEUP` (90 s) after the connection it
/// belongs to dies (AD-4(3)). Only when the extension lapses does the entry
/// demote to an ordinary orphan and enter the LRU. The single-use bound on a
/// captured msg1 is **conditional on that entry surviving**, so both halves
/// are security properties, not bookkeeping.
///
/// One mechanism carries both: `GuardEntry::exempt_until`, read by
/// `GuardEntry::age_deadline` (the aging half) and by `GuardEntry::pinned`
/// (the LRU half). The test therefore drives *both* readers against one
/// entry, and pins the replay on both sides of the 90 s — which
/// [`losing_the_internal_tie_break_pins_the_record_against_orphan_aging`]
/// above cannot reach: that test's entry is protected by a live `pins > 0`,
/// so it says nothing about `exempt_until`.
///
/// # The precondition that makes this a test of the exemption
///
/// After the connection is retired the entry holds **zero pins**, so
/// `age_deadline`'s `pins > 0` short-circuit and `pinned`'s `pins > 0` half
/// are both out of the picture and `exempt_until` is the only thing left that
/// can protect it. The endpoint's announced deadline is asserted to be
/// exactly `now + HANDSHAKE_GIVEUP` rather than `now + TS_GUARD_ORPHAN_TTL`,
/// which is a direct reading of the stamp: `age_deadline` is
/// `max(orphaned_at + TS_GUARD_ORPHAN_TTL, exempt_until)`, and 90 s can only
/// be the second.
///
/// # Filling the tier: `record()`, not authenticate-then-drop
///
/// A flood of ≈ 1024 authenticate-then-drop statics comes to mind.
/// **That flood creates no entries at all**: the guard hands every
/// unaccepted chain a `ProvisionalRecord` and `TimestampGuard::revert`
/// removes an entry the record created, which `revert`'s own comment names as the
/// point ("makes the authenticate-then-drop flood mint orphans after all,
/// which is the exact attack this forbids"). Measured, not assumed:
/// authenticate-then-`reject()` leaves `greatest = None` and `pins = 0`. The
/// tier is filled here through `TimestampGuard::record` — the admission
/// primitive itself, and the sole caller of `evict_if_over_cap` — which is
/// what a flush *is*, at 1025 distinct statics and no fictional crypto.
///
/// The exempt entry is recorded at `now` and every filler strictly later, so
/// the exempt entry is the LRU-**oldest**: it is the first victim
/// `evict_if_over_cap`'s `min_by(last_admitted)` would take. Without that
/// ordering the LRU half would pass vacuously on a build with no exemption at
/// all, by evicting a filler instead.
///
/// # Mutations this separates
///
/// **(a) `GuardEntry::pinned` loses its `exempt_until` half** (`self.pins > 0`
/// alone). The exempt entry then counts in the unpinned tier, and being the
/// LRU-oldest it is the first thing the flush takes — "survived the flush"
/// goes red. Nothing else in the suite reaches this: no other test puts an
/// unpinned-but-exempt entry in front of a full tier.
///
/// **(b) `evict_if_over_cap` early-returns** (or the cap is raised). The
/// flush never happens, `filler(0)` is still present, and the
/// precondition-style assertion that the flush *actually occurred* goes red —
/// without it, (a) would be untestable because there would be no flush to
/// survive.
///
/// **(c) `age_deadline` drops its `exempt_until` maximum.** The entry ages at
/// `TS_GUARD_ORPHAN_TTL` and the 15 s survival assertion goes red.
///
/// **(d) The cap's value.** Asserted from both sides: at exactly
/// `TS_GUARD_ORPHAN_CAP` unpinned entries nothing is evicted, at one more
/// exactly one is. A cap of 1023 fails the low side, a cap of 1025 the high.
///
/// **(e) The exemption made unconditional or infinite.** The post-90 s half
/// goes red: the replay is refused forever and the single-use bound stops
/// being conditional.
#[test]
fn the_post_mortem_pin_survives_orphan_aging_and_a_full_lru_flush() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (conn, msg1) = crossing(now, &mut local, &mut peer);

    // Tie-break step 4: we lose the tie-break, so the inbound is admitted, its
    // timestamp recorded permanently, and the pending's own connection
    // installed. Such a write is exempt from aging.
    let d = local.feed(now, peer.addr, &msg1);
    assert_eq!(d.installs(), vec![conn], "the tie-break installed");
    let (ours, _theirs) = resp_indices(&d.one_transmit().1);
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "Tie-break step 4 recorded the admitted timestamp"
    );
    assert_eq!(
        local.ep.guard_pins(peer.canonical()),
        1,
        "the live connection pins its static's entry"
    );

    // The connection it belongs to dies. The 90 s run from here.
    local
        .ep
        .handle_connection_event(now, conn, ToEndpoint::Retired { our_index: ours });
    let d = local.drain();

    // The preconditions, all three, before anything is asserted to survive:
    assert_eq!(
        local.ep.guard_pins(peer.canonical()),
        0,
        "the entry is unpinned — only `exempt_until` can protect it from here"
    );
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "the record outlived the connection"
    );
    assert_eq!(
        d.deadline,
        Some(now + HANDSHAKE_GIVEUP),
        "the exemption is stamped at death + HANDSHAKE_GIVEUP, and it \
         dominates the ordinary orphan window — a bare TS_GUARD_ORPHAN_TTL \
         deadline here would mean no exemption was written at all"
    );

    // ── Half one: orphan aging. Past TS_GUARD_ORPHAN_TTL, inside the 90 s.
    let aged = now + TS_GUARD_ORPHAN_TTL + Duration::from_nanos(1);
    let d = local.timeout(aged);
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "the exemption survives orphan aging"
    );
    assert_eq!(
        d.deadline,
        Some(now + HANDSHAKE_GIVEUP),
        "and the announced deadline is still the exemption's"
    );

    // ── Half two: a full LRU flush of the unpinned tier.
    //
    // Every filler is recorded strictly after the exempt entry, so the exempt
    // entry is the LRU-oldest and would be victim number one.
    let ts = peer.nth_timestamp(1);
    let fill_from = aged + Duration::from_millis(1);
    for i in 0..TS_GUARD_ORPHAN_CAP {
        let record = local.ep.guard.record(
            &filler_static(i),
            ts,
            fill_from + Duration::from_millis(i as u64),
        );
        local.ep.guard.commit(record);
    }

    // The cap's low side: exactly TS_GUARD_ORPHAN_CAP unpinned entries is not
    // over the cap, so nothing has been evicted yet.
    assert!(
        local.ep.guard.greatest(&filler_static(0)).is_some(),
        "the LRU evicted below TS_GUARD_ORPHAN_CAP"
    );

    // One more: the tier is over cap and the flush must run.
    let record = local.ep.guard.record(
        &filler_static(TS_GUARD_ORPHAN_CAP),
        ts,
        fill_from + Duration::from_millis(TS_GUARD_ORPHAN_CAP as u64),
    );
    local.ep.guard.commit(record);
    assert!(
        local.ep.guard.greatest(&filler_static(0)).is_none(),
        "the flush did not happen — nothing below is a test of surviving it"
    );
    assert!(
        local.ep.guard.greatest(&filler_static(1)).is_some(),
        "exactly one victim: the cap evicts down to TS_GUARD_ORPHAN_CAP, not further"
    );

    // The obligation's LRU half.
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "the exempt entry survived a full LRU flush, as the oldest \
         entry in the tier"
    );

    // ── Inside the horizon: the captured initiation still dies at the guard.
    //
    // A fresh source address, so this is a new parked intro rather than a
    // same-address refresh of one.
    let inside = now + HANDSHAKE_GIVEUP - Duration::from_secs(1);
    let d = local.feed(inside, v4(9, 1), &msg1);
    let (replay, _) = d.one_intro();
    assert_eq!(
        local.ep.authenticate(inside, replay, ()),
        Err(AuthError::Replay),
        "the captured initiation is single-use while its entry survives"
    );
    let _ = local.drain();

    // ── Past the horizon: the extension lapses, the entry goes, and the
    // re-admission happens. The single-use bound is conditional and this is
    // the side of it that says so.
    let after = now + HANDSHAKE_GIVEUP + Duration::from_nanos(1);
    let _ = local.timeout(after);
    assert_eq!(
        local.greatest(peer.canonical()),
        None,
        "the extension lapsed and the ordinary orphan — already \
         TS_GUARD_ORPHAN_TTL past its stamp — aged out"
    );
    let d = local.feed(after, v4(9, 2), &msg1);
    let (again, _) = d.one_intro();
    assert!(
        local.ep.authenticate(after, again, ()).is_ok(),
        "the single-use bound is conditional: past the horizon the same \
         captured initiation is re-admitted"
    );
}

/// A distinct 33-byte static for the LRU flush. Only the guard's `Vec<u8>`
/// key-space is exercised, so these need to be distinct and nothing else.
fn filler_static(i: usize) -> Vec<u8> {
    let mut key = vec![0xF0; 33];
    key[1] = (i & 0xFF) as u8;
    key[2] = ((i >> 8) & 0xFF) as u8;
    key
}

/// The mirror, stated as one assertion: the same crossing initiation, the
/// same code path, opposite outcomes — decided only by which static is
/// smaller.
///
/// **Mutation caught:** a core that ignores the tie-break comparison and
/// always takes one branch. Every single-order test in this file can be satisfied by
/// such a core; only comparing the two orders side by side cannot. That
/// build is not hypothetical — it is what a first implementation reaches for
/// when the comparison looks like a detail.
#[test]
fn the_internal_tie_break_takes_opposite_branches_in_the_two_key_orders() {
    let now = t0();

    let (mut w_local, mut w_peer) = sides(now, true);
    let (_c, w_msg1) = crossing(now, &mut w_local, &mut w_peer);
    let w = w_local.feed(now, w_peer.addr, &w_msg1);

    let (mut l_local, mut l_peer) = sides(now, false);
    let (_c, l_msg1) = crossing(now, &mut l_local, &mut l_peer);
    let l = l_local.feed(now, l_peer.addr, &l_msg1);

    assert!(w.is_silent(), "smaller static ⇒ winner ⇒ silent drop");
    assert_eq!(l.transmits().len(), 1, "larger static ⇒ loser ⇒ msg2");
    assert_eq!(l.installs().len(), 1, "larger static ⇒ loser ⇒ Install");
    assert!(w.installs().is_empty(), "the winner installs nothing here");
}

/// Tie-break step 4 installs a peer that **dialled** as the **responder**,
/// and stream-ID parity is fixed for the life of the connection by this
/// outcome.
///
/// The two `Install` routes must therefore carry **opposite** roles: a msg2
/// completion is the initiator, a lost tie-break's admission is the
/// responder — on a connection `connect()` created, which is what makes the
/// obvious inference wrong.
///
/// **Mutation caught:** a connection core deriving its role from "I was
/// created by `connect()`". Every single-route test passes under it, and so
/// does every single-route test in this file, because both ends still agree
/// on the parity of every stream they open *themselves*. It diverges only on
/// the streams the **peer** opens, and only on this one path — a silent,
/// half-of-one-route defect that no admission test can see and that stream
/// tests would blame on stream-ID parity.
#[test]
fn the_tie_break_loser_installs_as_responder_and_a_msg2_completion_as_initiator() {
    let now = t0();

    // Tie-break step 4: we dialled, lost, and admit the inbound.
    let (mut l_local, mut l_peer) = sides(now, false);
    let (_c, l_msg1) = crossing(now, &mut l_local, &mut l_peer);
    let l = l_local.feed(now, l_peer.addr, &l_msg1);
    assert_eq!(
        l.install_roles(),
        vec![Role::Responder],
        "a dialling peer that loses the tie-break installs as responder"
    );

    // The ordinary route: our msg1, their staged accept, their msg2, our
    // completion. The responder walks the staged DH ladder rather than answering
    // msg1 directly, so the msg2 comes out of `accept`, not out of `feed`.
    let (mut a, mut b) = sides(now, true);
    let msg1 = real_msg1(&mut a, now, &b);
    let (id, _) = b.feed(now, a.addr, &msg1).one_intro();
    b.ep.authenticate(now, id, ()).expect("genuine msg1");
    b.ep.accept(now, id).expect("NONE static, fresh accept");
    let msg2 = b.drain().one_transmit().1;
    let d = a.feed(now, b.addr, &msg2);
    assert_eq!(
        d.install_roles(),
        vec![Role::Initiator],
        "a dial completed by msg2 installs as initiator"
    );
}

/// Tie-break step 1: a forged claim of a pending static dies here at the msg1
/// tail's AEAD tag, and a failure leaves the in-flight outbound pending
/// untouched. The consequence: **a forgery cannot cancel a pending.**
///
/// Both key orders, because the loser side is where the damage would be: a
/// build that decided the tie-break at `es` — where the claim is merely
/// *claimed* — would cancel a live dial on an unauthenticated packet anyone
/// can construct.
///
/// **Mutation caught:** running the tie-break comparison on the `es` match
/// rather than after `ss`. The match at `es` selects the tie-break path but
/// decides nothing; a core that decides there hands any off-path
/// attacker who knows two statics a one-packet denial of every dial between
/// them.
#[test]
fn a_forged_tail_dies_at_step_one_and_cannot_cancel_a_pending() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (mut local, mut peer) = sides(now, local_is_winner);
        let (_conn, genuine) = crossing(now, &mut local, &mut peer);
        let forged = forge_tail(&genuine, &local);
        assert_ne!(forged, genuine);

        local.reset_dh();
        let d = local.feed(now, peer.addr, &forged);

        assert!(
            d.is_silent(),
            "a step-1 failure is a silent drop (local_is_winner = \
             {local_is_winner}), got {:?}",
            d.outs
        );
        assert_eq!(
            local.dh(),
            2,
            "Routing step 3's `es` plus tie-break step 1's `ss`; the tag fails after both"
        );
        assert_eq!(
            local.greatest(peer.canonical()),
            None,
            "nothing recorded on a step-1 failure"
        );
        assert_eq!(
            local.basis(peer.canonical()),
            Some(None),
            "the pending is untouched"
        );

        let d = local.timeout(now + past_retransmit());
        assert_eq!(
            d.transmits().len(),
            1,
            "the pending is untouched, so it retransmits (local_is_winner = \
             {local_is_winner})"
        );
    }
}

/// Tie-break step 2: the per-static greatest-timestamp guard admits **strictly
/// greater**, or the initiation dies there — and a step-2 failure records
/// nothing.
///
/// Exercised on the winner side, where a step-2 death and a step-3 winner
/// drop are both silent, so the *only* thing separating them is the guard's
/// contents afterwards. `TimestampGuard::record` overwrites rather than
/// taking a maximum, so a core that skips step 2 walks `greatest` backwards
/// to the older initiation — re-arming the replay of everything in between.
///
/// **Mutation caught:** omitting step 2 entirely, or ordering it before step
/// 1 (a `<=` guard test on an unauthenticated claim would be a write ordered
/// on attacker-chosen bytes, which the rule that a timestamp is recorded only
/// for an authenticated message 1 forbids, AD-4(2)).
#[test]
fn the_guard_step_refuses_an_older_initiation_without_recording_it() {
    let now = t0();
    let (mut local, mut peer) = sides(now, true);

    // The peer's first initiation, then its retransmit; the second is
    // strictly greater (HD-1(2)).
    let first = real_msg1(&mut peer, now, &local);
    let second = {
        let d = peer.timeout(now + past_retransmit());
        let (_, data) = d.one_transmit();
        data
    };
    assert_ne!(first, second);
    local.dial(now, peer.addr, &peer.public_static);

    // Feed the NEWER one first: the winner records its timestamp.
    let d = local.feed(now, peer.addr, &second);
    assert!(d.is_silent());
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(2)),
        "the winner recorded the newer initiation"
    );

    // Now the older one. Genuine, authentic, and no longer admissible.
    local.reset_dh();
    let d = local.feed(now, peer.addr, &first);

    assert!(d.is_silent(), "a step-2 failure is a silent drop");
    assert_eq!(local.dh(), 2, "step 1 still ran: `es` + `ss`");
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(2)),
        "a step-2 failure records nothing — `greatest` must not walk back"
    );
    assert_eq!(
        local.basis(peer.canonical()),
        Some(None),
        "the pending is untouched"
    );
}

/// A packet whose **eager** split intro read fails. This test asserts that
/// nothing is written, installed or recorded and that the pending is
/// untouched, and deliberately says nothing about whether an `Intro`
/// surfaces: a local failure parks the packet, a malformed one drops it.
///
/// **Mutation caught:** an eager-read failure that falls through into the
/// internal path anyway — cancelling a pending, or writing a msg2, off
/// unreadable bytes. That is the same class of defect as deciding at `es`,
/// and reachable by anyone who can compute one keyed hash.
#[test]
fn a_malformed_init_from_a_hint_source_writes_nothing_and_leaves_the_pending_alone() {
    let now = t0();
    let (mut local, peer) = sides(now, false);
    local.dial(now, peer.addr, &peer.public_static);

    let junk = forged_init(&local, 0x1234_5678, 0xAB);
    let d = local.feed(now, peer.addr, &junk);

    assert!(
        d.transmits().is_empty(),
        "unreadable bytes must not produce a msg2"
    );
    assert!(d.installs().is_empty(), "nor an Install");
    assert!(d.failures().is_empty(), "nor a failure on our own dial");
    assert_eq!(
        local.greatest(peer.canonical()),
        None,
        "nothing authenticated, so nothing recorded"
    );
    assert_eq!(
        local.basis(peer.canonical()),
        Some(None),
        "our pending is untouched"
    );

    let d = local.timeout(now + past_retransmit());
    assert_eq!(d.transmits().len(), 1, "the dial is still running");
    // Deliberately unasserted: whether `d.intros()` is empty.
}

/// Routing step 4 names `read_identity()` as the interception point, but
/// `authenticate()` can drive the very same stage-0 read on a parked chain.
///
/// The internal route and the PENDING branch of the staged ordering are
/// different routes to the same comparison, and they can never disagree. So
/// this test asserts the **conclusion** rather than the error, in both key
/// orders, which is the strongest claim the tie-break completion makes and
/// the one no single-route test can reach.
///
/// **Mutation caught:** a core in which the two routes disagree — the
/// interception firing on one side of the comparison and the staged branch on
/// the other, or either route reaching the opposite verdict. Nothing else in
/// this file tests the two routes against each other.
#[test]
fn both_routes_to_the_comparison_reach_the_same_conclusion() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (mut local, mut peer) = sides(now, local_is_winner);

        // Parked first, so the chain exists before the dial — then the
        // application follows the staged ordering with `authenticate()`.
        let msg1 = real_msg1(&mut peer, now, &local);
        let d = local.feed(now, peer.addr, &msg1);
        let (id, _) = d.one_intro();
        local.dial(now, peer.addr, &peer.public_static);

        let authed = local.ep.authenticate(now, id, ());
        if let Err(e) = &authed {
            assert_ne!(
                *e,
                AuthError::HandshakeFailed,
                "`HandshakeFailed` is a security signal and must not be \
                 pointed at a peer whose msg1 is genuine"
            );
            assert_ne!(*e, AuthError::Replay, "the guard admitted this timestamp");
        }
        if authed.is_ok() {
            // The staged ordering's PENDING branch. Whatever it returns, the conclusion
            // below is the same one the tie-break completion's internal route reaches.
            let _ = local.ep.accept(now, id);
        }
        let _ = local.drain();

        if local_is_winner {
            assert_eq!(
                local.basis(peer.canonical()),
                Some(None),
                "winner, by either route: the pending stands and we stay the \
                 initiator"
            );
            assert_eq!(
                local.greatest(peer.canonical()),
                Some(peer.nth_timestamp(1)),
                "winner, by either route: the candidate's timestamp is recorded \
                 (the staged ordering's `Stale`, the one that keeps its record, and \
                 the tie-break's winner-side record are the same write)"
            );
            assert!(
                local.hints().contains(&peer.addr),
                "winner, by either route: the pending is still in flight"
            );
        } else {
            assert_eq!(
                local.basis(peer.canonical()),
                Some(Some(peer.nth_timestamp(1))),
                "loser, by either route: we installed as responder at that \
                 initiation's timestamp"
            );
            assert!(
                !local.hints().contains(&peer.addr),
                "loser, by either route: the pending is cancelled"
            );
            let d = local.timeout(now + past_giveup());
            assert!(
                !d.timed_out(),
                "loser, by either route: no pending is left to give up"
            );
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// 4. The staged ordering's PENDING branch — the other route to the same comparison
// ═══════════════════════════════════════════════════════════════════════

/// The ordinary API ordering up to the `accept()`: the peer's msg1 is
/// parked and read, *then* we dial the same peer, *then* we authenticate.
/// Returns the intro, our pending's `ConnectionId`, and our own msg1.
fn ordinary_ordering(
    now: Instant,
    local: &mut Ep,
    peer: &mut Ep,
) -> (IntroId, ConnectionId, Vec<u8>) {
    let msg1 = real_msg1(peer, now, local);
    let d = local.feed(now, peer.addr, &msg1);
    let (intro, _) = d.one_intro();

    let claimed = local
        .ep
        .read_identity(now, intro)
        .expect("read_identity() on a parked intro");
    assert_eq!(claimed.as_ref(), peer.canonical());

    let (conn, d) = local.dial(now, peer.addr, &peer.public_static);
    let (_, ours) = d.one_transmit();

    local
        .ep
        .authenticate(now, intro, ())
        .expect("a genuine crossing msg1 authenticates");
    (intro, conn, ours)
}

/// The staged ordering: our static smaller ⇒ `accept()` returns
/// `AcceptError::Stale`, the pending is left in place, and the candidate's
/// timestamp is **recorded**.
///
/// This is the **one** `Stale` that keeps its guard record. No other
/// `Stale` leaves a record behind. The contrast case is in the
/// same body on purpose — a core that never reverts anything would satisfy
/// the first half alone, so the pin is the two halves disagreeing.
///
/// **Mutation caught:** applying the staged ordering clause uniformly and
/// reverting here too. That deletes the winner-side record by the staged
/// route while leaving it intact by the internal route — the two routes
/// disagreeing, which can never happen.
///
/// Both halves are pinned: the winner's exception in (a), the ordinary revert
/// in (b). The basis-refused `accept()` arm is covered by `endpoint::routing`'s
/// `a_dialled_live_rows_stale_reverts_its_record_and_marks_contested`; the *"a
/// timestamp **between** the two is still admitted"* clause is asserted on the
/// `reject()` path at `core::tests`'
/// `authenticate_then_reject_restores_a_prior_value` and on the basis-refused
/// `accept()` path at `core::tests`'
/// `a_basis_refused_accept_restores_a_prior_value`.
#[test]
fn the_pending_branch_winner_returns_stale_and_is_the_one_stale_that_keeps_its_record() {
    let now = t0();

    // (a) The winner-side PENDING branch: Stale, and the record stands.
    let (mut local, mut peer) = sides(now, true);
    let (intro, pending_conn, _ours) = ordinary_ordering(now, &mut local, &mut peer);
    let refused = local.ep.accept(now, intro);
    let d = local.drain();

    assert_eq!(
        refused.err(),
        Some(AcceptError::Stale),
        "the tie-break winner refuses the accept"
    );
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(1)),
        "this `Stale` keeps its record"
    );
    assert!(d.transmits().is_empty(), "a refused accept writes no msg2");
    assert!(d.installs().is_empty(), "and installs no second connection");
    assert_eq!(
        local.basis(peer.canonical()),
        Some(None),
        "the pending is left in place"
    );

    // The pending really is alive: it retransmits, on the connection the
    // dial minted.
    let d = local.timeout(now + past_retransmit());
    let (to, _) = d.one_transmit();
    assert_eq!(to, peer.addr);
    assert!(
        resolutions(&d, pending_conn).is_empty(),
        "a refused accept resolves nothing — the dial is still running"
    );

    // (b) The contrast: an ordinary chain that never accepts reverts its
    // provisional record. Same endpoint pair, same verbs, opposite outcome for
    // the guard.
    let now2 = t0();
    let (mut plain, mut stranger) = tie_pair(now2);
    let msg1 = real_msg1(&mut stranger, now2, &plain);
    let d = plain.feed(now2, stranger.addr, &msg1);
    let (id, _) = d.one_intro();
    plain
        .ep
        .authenticate(now2, id, ())
        .expect("genuine msg1 authenticates");
    assert_eq!(
        plain.greatest(stranger.canonical()),
        Some(stranger.nth_timestamp(1)),
        "the record is provisional but real while the chain lives"
    );
    plain.ep.reject(now2, id);
    let _ = plain.drain();
    assert_eq!(
        plain.greatest(stranger.canonical()),
        None,
        "every other end-without-accepting reverts"
    );
}

/// The staged ordering: the peer's static smaller ⇒ the `accept()` **cancels** the
/// pending, its `Connecting` resolves `Err(ConnectError::AlreadyConnected)`,
/// and the accept proceeds as an ordinary fresh install with this endpoint as
/// responder.
///
/// The value delivered to the cancelled `Connecting` is
/// `ConnectError::AlreadyConnected`, carried in the drain by
/// `EndpointOutput::HandshakeFailed(ConnectionId, ConnectError)`. The assertion
/// is that the pending's connection is resolved exactly once, with that value.
///
/// **Mutation caught:** cancelling the pending without resolving its
/// `Connecting`. The dial's future then hangs until `HANDSHAKE_GIVEUP` and
/// resolves `TimedOut` — 90 s later, on a peer we are connected to. The
/// both-sides-time-out failure again, one branch over.
#[test]
fn the_pending_branch_loser_cancels_the_pending_and_installs_as_responder() {
    let now = t0();
    let (mut local, mut peer) = sides(now, false);
    let (intro, pending_conn, _ours) = ordinary_ordering(now, &mut local, &mut peer);

    let accepted = local.ep.accept(now, intro);
    let d = local.drain();

    let (new_conn, _c) = accepted.expect("the tie-break loser accepts");
    assert_ne!(
        new_conn, pending_conn,
        "the accept is an ordinary fresh install, not the pending's \
         connection — the pending was cancelled, not completed"
    );

    let (to, data) = d.one_transmit();
    assert_eq!(to, peer.addr, "anchored at the msg1 source");
    assert_eq!(data.len(), RESP_PACKET_LEN);
    assert_eq!(data[0], PKT_HANDSHAKE_RESP);

    assert_eq!(
        d.failures(),
        vec![(pending_conn, ConnectError::AlreadyConnected)],
        "the cancelled pending's `Connecting` resolves \
         `Err(ConnectError::AlreadyConnected)` — exactly once"
    );
    assert!(
        d.installs().is_empty(),
        "the accept's connection is returned, not installed: the core emits \
         `ToConnection` only for a `connect()`-created connection"
    );
    assert_eq!(
        local.basis(peer.canonical()),
        Some(Some(peer.nth_timestamp(1))),
        "we responded, at that initiation's timestamp"
    );
    assert!(
        !local.hints().contains(&peer.addr),
        "the cancelled pending contributes no hint"
    );

    let d = local.timeout(now + past_giveup());
    assert!(!d.timed_out(), "there is no pending left to give up on");
}

// ═══════════════════════════════════════════════════════════════════════
// 5. The headline — the both-sides-time-out failure, as an assertion
// ═══════════════════════════════════════════════════════════════════════

/// `read_identity()` → `connect()` → `accept()` on one peer, driven on both
/// endpoints, with the crossing msg1s delivered in both directions.
///
/// This is the ordinary API ordering. A core without the routing rule and
/// the internal tie-break completion ends this script with **both sides
/// `TimedOut` at 90 s**, because neither side's kept pending can finish.
fn ordinary_api_ordering(local_is_winner: bool) {
    let now = t0();
    let (mut local, mut peer) = sides(now, local_is_winner);

    // 1. The peer dials us first; its msg1 crosses.
    let (peer_conn, d) = peer.dial(now, local.addr, &local.public_static);
    let (to, msg1_peer) = d.one_transmit();
    assert_eq!(to, local.addr);

    // 2. Routing step 2: we have dialled nobody, so it parks.
    let d = local.feed(now, peer.addr, &msg1_peer);
    let (intro, _) = d.one_intro();

    // 3–5. The documented ordering.
    let claimed = local
        .ep
        .read_identity(now, intro)
        .expect("read_identity() on a parked intro");
    assert_eq!(claimed.as_ref(), peer.canonical());
    let (local_conn, d) = local.dial(now, peer.addr, &peer.public_static);
    let (to, msg1_local) = d.one_transmit();
    assert_eq!(to, peer.addr);

    // Our msg1 reaches a peer that is holding a pending to us:
    // Routing step 3 → the internal tie-break completion.
    let dp = peer.feed(now, local.addr, &msg1_local);

    // 6–7. On the chain we already hold: the staged ordering's PENDING branch.
    local
        .ep
        .authenticate(now, intro, ())
        .expect("a genuine crossing msg1 authenticates");
    let accepted = local.ep.accept(now, intro);
    let dl = local.drain();

    if local_is_winner {
        // We win by the staged ordering's route; the peer loses by the
        // tie-break completion's.
        assert_eq!(
            accepted.err(),
            Some(AcceptError::Stale),
            "the winner refuses"
        );
        assert!(dl.transmits().is_empty() && dl.installs().is_empty());

        assert_eq!(
            dp.installs(),
            vec![peer_conn],
            "Tie-break step 4: the loser's admission completes its own Connecting"
        );
        let (to, msg2) = dp.one_transmit();
        assert_eq!(to, local.addr, "anchored at our msg1's source");
        assert_eq!(msg2.len(), RESP_PACKET_LEN);

        // Our own outbound completes normally (the tie-break comparison).
        let d = local.feed(now, peer.addr, &msg2);
        assert_eq!(
            d.installs(),
            vec![local_conn],
            "the winner's own outbound completes, on its own connection"
        );
    } else {
        // We lose by the staged ordering's route; the peer wins by the tie-break completion's.
        let (_new_conn, _c) = accepted.expect("the loser accepts");
        let (to, msg2) = dl.one_transmit();
        assert_eq!(to, peer.addr);
        assert_eq!(msg2.len(), RESP_PACKET_LEN);

        assert!(
            dp.is_silent(),
            "Tie-break step 3: the winner drops our msg1 silently, got {:?}",
            dp.outs
        );
        assert_eq!(
            peer.greatest(local.canonical()),
            Some(local.nth_timestamp(1)),
            "and records its timestamp anyway"
        );

        // The peer's own outbound completes on our msg2.
        let d = peer.feed(now, local.addr, &msg2);
        assert_eq!(
            d.installs(),
            vec![peer_conn],
            "the winner's own outbound completes, on its own connection"
        );
    }

    // ── Both sides, both orders ───────────────────────────────────────
    let (winner_side, loser_side) = if local_is_winner {
        (&local, &peer)
    } else {
        (&peer, &local)
    };
    assert_eq!(
        winner_side.basis(loser_side.canonical()),
        Some(None),
        "the tie-break winner is the connection initiator"
    );
    assert!(
        matches!(loser_side.basis(winner_side.canonical()), Some(Some(_))),
        "the loser installed as responder"
    );
    assert!(
        local.hints().is_empty() && peer.hints().is_empty(),
        "nothing is dialling any more — local {:?}, peer {:?}",
        local.hints(),
        peer.hints()
    );

    // ── the both-sides-time-out failure ───────────────────────────────────
    let late = now + past_giveup();
    let dl = local.timeout(late);
    let dp = peer.timeout(late);
    assert!(
        !dl.timed_out(),
        "a core without the routing rule ends here with `TimedOut` on this \
         side (local_is_winner = {local_is_winner}), got {:?}",
        dl.failures()
    );
    assert!(
        !dp.timed_out(),
        "and with `TimedOut` on the other side too, got {:?}",
        dp.failures()
    );
}

/// The headline, with the accepting side on the winning half of the
/// tie-break comparison.
///
/// **Mutation caught:** the whole of the routing rule and the tie-break completion missing: the
/// both-sides-time-out state. It fails at the first `assert` that needs the peer to have
/// routed our msg1 internally, and again, definitively, at the give-up.
#[test]
fn the_ordinary_api_ordering_completes_both_sides_when_we_win() {
    ordinary_api_ordering(true);
}

/// The mirror. Same script, the accepting side on the losing half.
///
/// **Mutation caught:** everything the winning case catches, plus a core that
/// implements only one branch of the tie-break comparison — which passes the winning
/// case in full.
#[test]
fn the_ordinary_api_ordering_completes_both_sides_when_we_lose() {
    ordinary_api_ordering(false);
}

/// The one-connection-per-static invariant, restated as the outcome of the
/// ordering: either way, the ordering against one static yields exactly one
/// connection.
///
/// **Mutation caught:** a core that installs the accept's session *and*
/// completes the pending — two sessions, two key sets, one static. The
/// `StaticMap` refuses the second row, so the failure mode is a lost session
/// rather than a visible duplicate; counting the resolutions is what sees it.
#[test]
fn the_ordinary_api_ordering_yields_exactly_one_resolution_per_dial() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (mut local, mut peer) = sides(now, local_is_winner);

        let (peer_conn, d) = peer.dial(now, local.addr, &local.public_static);
        let (_, msg1_peer) = d.one_transmit();
        let d = local.feed(now, peer.addr, &msg1_peer);
        let (intro, _) = d.one_intro();
        local.ep.read_identity(now, intro).expect("stage 1");
        let (local_conn, d) = local.dial(now, peer.addr, &peer.public_static);
        let (_, msg1_local) = d.one_transmit();

        let mut local_events = Vec::new();
        let mut peer_events = Vec::new();

        let dp = peer.feed(now, local.addr, &msg1_local);
        peer_events.extend(resolutions(&dp, peer_conn));

        local.ep.authenticate(now, intro, ()).expect("genuine");
        let accepted = local.ep.accept(now, intro).is_ok();
        let dl = local.drain();
        local_events.extend(resolutions(&dl, local_conn));

        // Deliver whichever msg2 exists, in whichever direction.
        for (to, data) in dl.transmits() {
            if data.len() == RESP_PACKET_LEN {
                assert_eq!(to, peer.addr);
                let d = peer.feed(now, local.addr, &data);
                peer_events.extend(resolutions(&d, peer_conn));
            }
        }
        for (to, data) in dp.transmits() {
            if data.len() == RESP_PACKET_LEN {
                assert_eq!(to, local.addr);
                let d = local.feed(now, peer.addr, &data);
                local_events.extend(resolutions(&d, local_conn));
            }
        }

        assert_eq!(
            local_events.len(),
            1,
            "connect resolution is edge-triggered exactly once per \
             connection lifecycle (local_is_winner = {local_is_winner}), got \
             {local_events:?}"
        );
        assert_eq!(
            peer_events.len(),
            1,
            "and once on the peer, got {peer_events:?}"
        );

        // Exactly one connection to that static on each side: the accept's
        // return counts on the side that took the staged ordering's loser branch.
        assert!(local.basis(peer.canonical()).is_some());
        assert!(peer.basis(local.canonical()).is_some());
        assert_eq!(
            accepted, !local_is_winner,
            "the winner refuses the accept and the loser takes it"
        );
    }
}

/// How a dial's `Connecting` was resolved in one drain: an `Install` or a
/// `HandshakeFailed`, both keyed on the dial's own `ConnectionId`.
#[derive(Debug, PartialEq, Eq)]
enum Resolution {
    Installed,
    Failed(ConnectError),
}

fn resolutions(d: &Drained, conn: ConnectionId) -> Vec<Resolution> {
    let mut v: Vec<Resolution> = d
        .installs()
        .into_iter()
        .filter(|c| *c == conn)
        .map(|_| Resolution::Installed)
        .collect();
    v.extend(
        d.failures()
            .into_iter()
            .filter(|(c, _)| *c == conn)
            .map(|(_, e)| Resolution::Failed(e)),
    );
    v
}

// ═══════════════════════════════════════════════════════════════════════
// 6. Invariants that hold on every route
// ═══════════════════════════════════════════════════════════════════════

/// `connect()` is split into `mint_pending` (0 DH) and `start_attempt`
/// (2 DH), so a pending can exist, hold its static and sit in the pending
/// tables with **no initiation in flight**. The hint set is the pending
/// tables' dialled addresses, so such a pending is already a hint.
///
/// This test asserts nothing about which route the crossing msg1 takes. It
/// asserts the one-connection-per-static invariant, which every route owes:
/// **one static, one connection**, and one resolution of the dial.
///
/// **Mutation caught:** a probed set and a staged-ordering PENDING test that disagree
/// about this state — the packet routed to the staged path because no
/// initiation is in flight, and then admitted by an `accept()` whose PENDING
/// check reads the same emptiness. Two sessions for one static, which is the
/// invariant the comparison exists to hold.
#[test]
fn a_minted_but_unattempted_pending_still_yields_one_connection_for_one_static() {
    for local_is_winner in [true, false] {
        let now = t0();
        let (mut local, mut peer) = sides(now, local_is_winner);
        let msg1 = real_msg1(&mut peer, now, &local);

        // `mint_pending` without `start_attempt` is reachable, and a dial
        // cancelled before the driver ran leaves it.
        let conn = local.mint_only(now, peer.addr, &peer.public_static);
        let _ = local.drain();

        let d = local.feed(now, peer.addr, &msg1);
        let mut resolved = resolutions(&d, conn);

        // If it surfaced, the application follows the staged ordering on it.
        if let Some((id, _)) = d.intros().first().copied() {
            if local.ep.read_identity(now, id).is_ok()
                && local.ep.authenticate(now, id, ()).is_ok()
                && let Ok((accept_conn, _c)) = local.ep.accept(now, id)
            {
                assert_ne!(accept_conn, conn, "an accept never returns the dial's id");
            }
            let d = local.drain();
            resolved.extend(resolutions(&d, conn));
        }

        assert!(
            local.basis(peer.canonical()).is_some(),
            "exactly one row for that static, whichever route ran \
             (local_is_winner = {local_is_winner})"
        );
        assert!(
            resolved.len() <= 1,
            "a dial resolves at most once, got {resolved:?}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// NOT COVERED
// ═══════════════════════════════════════════════════════════════════════
//
// Cases the tie-break completion creates that this file does not reach.
//
// The winner variant of the guard's pin extension. A winner-side record
//   stays exempt from orphan aging and LRU eviction for 90 s after its
//   connection dies, and if that outbound never completed the 90 s runs
//   from its own HANDSHAKE_GIVEUP expiry. The post-mortem test above drives
//   the loser's admit step; the winner variant needs a give-up and is not
//   driven here.
//
// A demoted packet that meets a full stage-0 queue (after 1 DH has been
//   spent on it) is not driven here.

/// The `slither::policy` trace target carries **guard rejections**, from the
/// staged path as well as from the tie-break.
///
/// Guard rejections and internal tie-break outcomes are **separate** items.
/// The tie-break's is emitted by `tiebreak_replay` in `routing.rs`; this one
/// is the ordinary, application-driven refusal of a replayed initiation, and
/// by far the commoner route. If it emitted nothing, the same guard verdict
/// would be traced or not depending on which path the packet took, and an
/// operator counting replays would see only the half that crossed a dial.
///
/// **Mutation caught:** deleting the `tracing::debug!` at
/// `staged.rs`'s guard check. Every other assertion about that branch is
/// about the returned [`AuthError::Replay`], which a build emitting
/// nothing satisfies perfectly.
#[test]
fn the_staged_guard_rejection_is_traced_under_policy() {
    use crate::testutil::Capture;

    let now = t0();
    let (mut local, mut peer) = sides(now, true);

    // The retransmit's timestamp is strictly greater (HD-1(2)), so
    // `first` is the older of the two.
    let first = real_msg1(&mut peer, now, &local);
    let second = {
        let d = peer.timeout(now + past_retransmit());
        let (_, data) = d.one_transmit();
        data
    };
    assert_ne!(first, second, "fixture check: two distinct initiations");

    // The NEWER one, admitted on the staged path — this is what records
    // the peer's greatest timestamp.
    let d = local.feed(now, v4(9, 1), &second);
    let (newer, _) = d.one_intro();
    local.ep.read_identity(now, newer).expect("readable");
    let _ = local.drain();
    local
        .ep
        .authenticate(now, newer, ())
        .expect("the newer initiation authenticates");
    let _ = local.drain();
    assert_eq!(
        local.greatest(peer.canonical()),
        Some(peer.nth_timestamp(2)),
        "fixture check: the newer initiation is recorded, so the older one \
         below is a genuine replay rather than a first sighting"
    );

    // Now the OLDER one, from a fresh source so it parks as its own chain.
    let capture = Capture::install();
    let d = local.feed(now, v4(9, 2), &first);
    let (older, _) = d.one_intro();
    local.ep.read_identity(now, older).expect("readable");
    let _ = local.drain();
    let outcome = local.ep.authenticate(now, older, ());
    let _ = local.drain();

    assert_eq!(
        outcome,
        Err(AuthError::Replay),
        "fixture check: the older initiation must die at the timestamp guard, or \
         the assertions below are measuring a path that never ran"
    );

    let traced = capture.with_target("slither::policy");
    let replays: Vec<_> = traced
        .iter()
        .filter(|e| e.field("event") == Some("guard_replay"))
        .collect();
    assert_eq!(
        replays.len(),
        1,
        "the `slither::policy` target carries guard rejections, and the \
         staged path must emit one per rejection. Captured on this target: \
         {traced:?}"
    );
}

/// The `slither::roam` trace target carries an event for the challenge drawn
/// and sent at **each** arming, including the accept-path arming.
///
/// There are two armings. The amplification budget's roam re-home is traced
/// as the re-home event; the other is every accepted connection, the
/// commoner of the two. If it emitted nothing, an operator reading the
/// target would see budgets arm only when a peer moved.
///
/// **The challenge value is deliberately absent from the event**, and
/// that is asserted here rather than left to habit: it is the secret an
/// unvalidated peer must echo to lift the amplification budget's 3× cap, so a
/// challenge in a log file is a validation anyone with read access can
/// forge. The event — a rate — is what the operator needs.
///
/// **Mutation caught:** deleting the emit; or "helpfully" adding the
/// eight bytes to it.
#[test]
fn the_accept_path_arming_is_traced_under_roam_without_the_challenge() {
    use crate::testutil::Capture;

    let t = t0();
    let (mut b, mut a) = sides(t, true);
    let msg1 = real_msg1(&mut a, t, &b);

    let capture = Capture::install();
    let id = b.feed(t, a.addr, &msg1).one_intro().0;
    b.ep.read_identity(t, id).expect("readable");
    let _ = b.drain();
    b.ep.authenticate(t, id, ()).expect("authenticates");
    let _ = b.drain();
    let _ = b.ep.accept(t, id).expect("a fresh static accepts");
    let _ = b.drain();

    let armed: Vec<_> = capture
        .with_target("slither::roam")
        .into_iter()
        .filter(|e| e.field("event") == Some("path_challenge_armed"))
        .collect();
    assert_eq!(
        armed.len(),
        1,
        "the `slither::roam` target carries an event for the challenge drawn at each arming, and an accept arms exactly one budget"
    );
    assert_eq!(
        armed[0].field("arming"),
        Some("accept"),
        "the two armings must be tellable apart"
    );
    for (name, value) in &armed[0].fields {
        assert!(
            !(value.len() >= 16 && value.chars().all(|c| c.is_ascii_hexdigit())),
            "the field `{name}` looks like the challenge itself ({value}). The amplification limit is lifted by echoing that value: a log that carries it hands the validation to anyone who can read the log"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The guard undo. The matching core-level tests live in
// `src/core/rehome_tests.rs`; these drive the same defect through the endpoint
// so this file's suite goes red on the absolute undo by itself.
// ═══════════════════════════════════════════════════════════════════════

/// Two handles for one peer: `#0` read, then the peer's retransmit parks
/// as `#1` (the stage-0 queue never refreshes a consumed entry), and both
/// are authenticated. Returns `(local, peer, id0, id1)` with `#0` holding
/// the peer's first timestamp and `#1` its second.
fn two_handles_for_one_peer(now: Instant) -> (Ep, Ep, IntroId, IntroId) {
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut peer = third_party(now);
    let m1 = real_msg1(&mut peer, now, &local);
    let id0 = local.feed(now, peer.addr, &m1).one_intro().0;
    local.ep.read_identity(now, id0).expect("readable");
    let _ = local.drain();
    let later = now + past_retransmit();
    let m2 = next_retransmit_init(&mut peer, later);
    let id1 = local.feed(later, peer.addr, &m2).one_intro().0;
    assert_ne!(
        id0, id1,
        "the stage-0 queue never refreshes a consumed entry"
    );
    for id in [id0, id1] {
        local.ep.authenticate(later, id, ()).expect("authenticates");
        let _ = local.drain();
    }
    (local, peer, id0, id1)
}

/// The guard undo, through the endpoint, with an empty guard.
///
/// **Mutation caught:** the absolute undo. Rejecting the older handle wrote
/// back "no record" under the newer handle's pin, erasing `t2` — after
/// which a replay of the newer initiation passes the guard vacuously.
#[test]
fn rejecting_the_older_of_two_handles_keeps_the_newer_handles_record() {
    let now = t0();
    let (mut local, peer, id0, id1) = two_handles_for_one_peer(now);
    let (t1, t2) = (peer.nth_timestamp(1), peer.nth_timestamp(2));
    let p = peer.canonical().to_vec();
    assert_eq!(local.greatest(&p), Some(t2));
    assert_eq!(local.ep.guard_outstanding(&p), 2);
    assert!(t1 < t2);

    let at = now + past_retransmit();
    local.ep.reject(at, id0);
    assert_eq!(local.greatest(&p), Some(t2), "only #0's record goes");
    assert_eq!(local.ep.guard_outstanding(&p), 1);

    local.ep.reject(at, id1);
    assert_eq!(local.greatest(&p), None, "nothing committed, nothing left");
    assert_eq!(local.ep.guard_outstanding(&p), 0);
    assert_eq!(local.ep.guard_pins(&p), 0);
}

/// The other order, and an accept: accepting the newer handle commits its
/// record; rejecting the older one afterwards cannot pull `greatest` back
/// below it (the absolute undo restored `None` here, the record of a state
/// before either chain, while a live connection held `t2`).
#[test]
fn rejecting_an_older_handle_after_accepting_the_newer_keeps_the_commit() {
    let now = t0();
    let (mut local, peer, id0, id1) = two_handles_for_one_peer(now);
    let t2 = peer.nth_timestamp(2);
    let p = peer.canonical().to_vec();
    let at = now + past_retransmit();

    let _ = local.ep.accept(at, id1).expect("a fresh static accepts");
    let _ = local.drain();
    assert_eq!(
        local.ep.guard_outstanding(&p),
        1,
        "#0's is still outstanding"
    );
    local.ep.reject(at, id0);
    assert_eq!(local.greatest(&p), Some(t2), "the committed record stands");
    assert_eq!(local.ep.guard_outstanding(&p), 0);
}

// ═══════════════════════════════════════════════════════════════════════
// Park order, the READ bit and the walk's queries. These read the intro
// queue's state directly.
// ═══════════════════════════════════════════════════════════════════════

fn park_order(ep: &Ep, id: IntroId) -> u64 {
    ep.ep.intros.get(id).expect("present").park_order()
}

fn is_read(ep: &Ep, id: IntroId) -> bool {
    ep.ep.intros.get(id).expect("present").is_read()
}

/// Park order is taken at a new park **and** at every in-place refresh,
/// and frozen at consume — so it can invert `IntroId` order.
///
/// **Mutation caught:** park order as `IntroId` order (or not advanced on a
/// refresh): `#a`, parked first and refreshed last, would rank oldest.
#[test]
fn park_order_follows_the_bytes_held_not_the_intro_id() {
    let now = t0();
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut peer = third_party(now);
    let m1 = real_msg1(&mut peer, now, &local);
    let a = local.feed(now, peer.addr, &m1).one_intro().0;
    let b = local
        .feed(now, v4(3, 9), &forged_init(&local, 7, 0xAB))
        .one_intro()
        .0;
    assert!(a < b && park_order(&local, a) < park_order(&local, b));

    let later = now + past_retransmit();
    let m2 = next_retransmit_init(&mut peer, later);
    let d = local.feed(later, peer.addr, &m2);
    assert!(d.intros().is_empty(), "refreshed in place, no surfacing");
    assert!(
        park_order(&local, a) > park_order(&local, b),
        "the refresh re-takes park order; IntroId order is unchanged"
    );

    let before = park_order(&local, a);
    local.ep.read_identity(later, a).expect("readable");
    let _ = local.drain();
    assert_eq!(park_order(&local, a), before, "frozen at consume");
}

/// READ is set by `read_identity()`'s success and by `authenticate()`
/// — including its drive from `Parked` — and not by a park or by
/// the routing rule's eager demotion, which consumes the entry but tells the
/// application nothing.
///
/// **Mutation caught:** READ as `consumed` (the demoted entry would be READ
/// at park), and READ set only in `read_identity()` (a chain driven by
/// `authenticate()` would be a `Proven` UNREAD entry).
#[test]
fn the_read_bit_marks_what_the_application_was_told() {
    let now = t0();
    // Demotion: an init from a dialled (hint) address is eagerly read.
    let (mut local, peer) = tie_pair(now);
    let mut other = third_party(now);
    let msg1 = real_msg1(&mut other, now, &local);
    local.dial(now, peer.addr, &peer.public_static);
    let demoted = local.feed(now, peer.addr, &msg1).one_intro().0;
    assert!(
        local.ep.intros.get(demoted).expect("present").consumed,
        "Routing step 3 consumes at park"
    );
    assert!(!is_read(&local, demoted), "consumed but UNREAD");
    local.ep.read_identity(now, demoted).expect("cached claim");
    assert!(
        is_read(&local, demoted),
        "the early return of a repeated `read_identity()` reads"
    );

    // authenticate() straight from Parked.
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut p = third_party(now);
    let m = real_msg1(&mut p, now, &local);
    let id = local.feed(now, p.addr, &m).one_intro().0;
    assert!(!is_read(&local, id), "false at park");
    local.ep.authenticate(now, id, ()).expect("authenticates");
    assert!(is_read(&local, id), "authenticate() reads");

    // And the plain read.
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut p = third_party(now);
    let m = real_msg1(&mut p, now, &local);
    let id = local.feed(now, p.addr, &m).one_intro().0;
    local.ep.read_identity(now, id).expect("readable");
    assert!(is_read(&local, id), "read_identity() reads");
}

/// The walk's two queries over the two-handle flow, plus one unread
/// newer entry and one unread older entry from the same source key.
#[test]
fn the_walks_queries_select_by_read_bit_park_order_and_static() {
    let now = t0();
    let (mut local, peer, id0, id1) = two_handles_for_one_peer(now);
    let p = peer.canonical().to_vec();
    let (t1, t2) = (peer.nth_timestamp(1), peer.nth_timestamp(2));
    let (s0, s1) = (park_order(&local, id0), park_order(&local, id1));
    assert!(s0 < s1);
    let q = &local.ep.intros;

    // (a) READ Proven claiming P.
    assert_eq!(q.read_proven_claiming(&p, id0, s0, t1), vec![id1]);
    assert_eq!(
        q.read_proven_claiming(&p, id1, s1, t2),
        Vec::<IntroId>::new()
    );
    assert_eq!(
        q.read_proven_claiming(&p, id1, s1, Timestamp::new(0, 0)),
        vec![id0],
        "an older-parked entry counts by its greater timestamp"
    );
    assert!(
        q.read_proven_claiming(b"another static", id0, s0, t1)
            .is_empty()
    );
    // Neither handle is merely Claimed.
    assert!(q.read_claimed_claiming(&p, id0, s0).is_empty());

    // (b) UNREAD from the source key, newer than a park order.
    let at = now + past_retransmit();
    let same_key = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    let newer = local
        .feed(at, same_key, &forged_init(&local, 9, 0xCD))
        .one_intro()
        .0;
    let elsewhere = local
        .feed(at, v4(9, 9), &forged_init(&local, 10, 0xCE))
        .one_intro()
        .0;
    let q = &local.ep.intros;
    let key = SourceKey::of(peer.addr);
    assert_eq!(q.unread_newer_from(key, id0, s0, 4), vec![newer]);
    assert_eq!(q.unread_newer_from(key, id0, s0, 0), Vec::<IntroId>::new());
    assert_eq!(
        q.unread_newer_from(key, newer, s0, 4),
        Vec::<IntroId>::new()
    );
    assert_eq!(
        q.unread_newer_from(SourceKey::of(v4(9, 9)), id0, 0, 4),
        vec![elsewhere],
        "another source key's entries only"
    );

    // (a) READ Claimed: `newer` is rubbish and fails its `es`, so read a
    // second genuine retransmit, from a third port of the same key (the
    // second port's unread `newer` would be refreshed in place by the
    // stage-0 queue).
    let mut peer = peer;
    let later = at + past_retransmit();
    let m3 = next_retransmit_init(&mut peer, later);
    let third_port = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x00F0);
    let id2 = local.feed(later, third_port, &m3).one_intro().0;
    local.ep.read_identity(later, id2).expect("readable");
    let _ = local.drain();
    let q = &local.ep.intros;
    assert_eq!(q.read_claimed_claiming(&p, id1, s1), vec![id2]);
    assert!(
        q.unread_newer_from(key, id1, s1, 4) == vec![newer],
        "a READ entry is never a candidate"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The staged ordering's re-home walk. The matching acceptance tests live
// in `src/core/rehome_tests.rs`. In these tests `c` is the chain being
// accepted and `x` a newer entry from the same source.
// ═══════════════════════════════════════════════════════════════════════

/// A peer whose first initiation was authenticated (READ, `Proven`) and
/// whose retransmit then parked as a new UNREAD entry from the same source.
fn a_proven_chain_and_its_retransmit(now: Instant) -> (Ep, Ep, IntroId, Vec<u8>, Vec<u8>) {
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut peer = third_party(now);
    let m1 = real_msg1(&mut peer, now, &local);
    let c = local.feed(now, peer.addr, &m1).one_intro().0;
    local.ep.authenticate(now, c, ()).expect("authenticates");
    let _ = local.drain();
    let later = now + past_retransmit();
    let m2 = next_retransmit_init(&mut peer, later);
    (local, peer, c, m1, m2)
}

/// A newer UNREAD retransmit that proves the peer is answered in
/// place of the inspected chain — its current index, its source, its
/// timestamp as the basis — and the peer installs.
///
/// **Mutation caught:** a fall-back-only accept: the RESP answers the
/// superseded index, which the peer has retired.
#[test]
fn walk_a_newer_unread_retransmit_is_answered_in_place_of_the_chain() {
    let now = t0();
    let (mut local, mut peer, c, m1, m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + past_retransmit();
    let x = local.feed(later, peer.addr, &m2).one_intro().0;
    let p = peer.canonical().to_vec();
    let t2 = peer.nth_timestamp(2);

    local.reset_dh();
    let (conn, _) = local.ep.accept(later, c).expect("re-homed");
    let d = local.drain();
    assert_eq!(local.dh(), 4, "es + ss on the candidate, ee + se");
    let (to, resp) = d.one_transmit();
    assert_eq!(to, peer.addr, "anchored at the candidate's source");
    assert_eq!(resp_indices(&resp).1, init_sender_index(&m2), "X's index");
    assert_ne!(init_sender_index(&m1), init_sender_index(&m2));
    assert_eq!(local.basis(&p), Some(Some(t2)), "basis Some(t_X)");
    assert_eq!(local.greatest(&p), Some(t2), "X's record committed");
    assert_eq!(local.ep.guard_outstanding(&p), 0, "c's record reverted");
    assert!(!local.present(c) && !local.present(x), "both entries end");
    let _ = conn;

    let d = peer.feed(later, local.addr, &resp);
    assert_eq!(d.installs().len(), 1, "the peer installs the re-homed RESP");
}

/// One newer mac1-valid rubbish datagram from the chain's source key is
/// removed and the approved chain is answered.
///
/// **Mutation caught:** answering `Stale` on exhaustion, and a walk that leaves the malformed
/// candidate parked.
#[test]
fn walk_rubbish_is_removed_and_the_chain_is_answered() {
    let now = t0();
    let (mut local, peer, c, m1, _m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + Duration::from_millis(50);
    let rubbish_src = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    // A valid ephemeral and a corrupted encrypted static: `es` runs (1 DH)
    // and hiss refuses the static's AEAD. (A `forged_init` filler point is
    // refused before any DH — 0, not 1; reported, not pinned here.)
    let mut stranger = Ep::new(now, 0x6D, 0x56, v4(5, 5), WALL_LOSER);
    let mut garbage = real_msg1(&mut stranger, now, &local);
    garbage[crate::constants::INIT_HEADER_LEN + 70] ^= 0xFF;
    let (preimage, tag) = garbage.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    tag.copy_from_slice(&local.mac1_key().tag(preimage));
    let r = local.feed(later, rubbish_src, &garbage).one_intro().0;

    local.reset_dh();
    local.ep.accept(later, c).expect("fall-back");
    let d = local.drain();
    assert_eq!(local.dh(), 3, "1 (es, then hiss refuses) + 2");
    let (to, resp) = d.one_transmit();
    assert_eq!(to, peer.addr);
    assert_eq!(resp_indices(&resp).1, init_sender_index(&m1), "c's own");
    assert!(!local.present(r), "the malformed candidate is removed");
    // The fixture's peer has already retransmitted (its m2 was never fed
    // here), so this answer is Ok but dead, and the peer's installing it is
    // not what this test pins.
    let _ = peer;
}

/// A NAT neighbour's initiation — another static, same source key — costs its
/// `es` and is left exactly as found.
///
/// **Mutation caught:** a walk that removes, consumes or reads a candidate
/// claiming another static, or runs its `ss` (2 DH).
#[test]
fn walk_a_neighbours_initiation_is_skipped_and_left_parked() {
    let now = t0();
    let (mut local, peer, c, m1, _m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + Duration::from_millis(50);
    let mut neighbour = Ep::new(
        now,
        0x6C,
        0x55,
        SocketAddr::new(peer.addr.ip(), 7),
        Timestamp::new(T_BASE_SECS, 1),
    );
    let nm = real_msg1(&mut neighbour, now, &local);
    let n = local.feed(later, neighbour.addr, &nm).one_intro().0;
    let before = park_order(&local, n);

    local.reset_dh();
    local.ep.accept(later, c).expect("fall-back");
    let d = local.drain();
    assert_eq!(local.dh(), 3, "1 (es, other static) + 2");
    assert_eq!(resp_indices(&d.one_transmit().1).1, init_sender_index(&m1));
    let entry = local.ep.intros.get(n).expect("left parked");
    assert!(matches!(entry.state, super::staged::ChainState::Parked) && !entry.consumed);
    assert!(!entry.is_read());
    assert_eq!(entry.park_order(), before);
    let claimed = local.ep.read_identity(later, n).expect("still readable");
    assert_eq!(claimed.as_ref(), neighbour.canonical());
}

/// A replay of the chain's own msg1 from another port of its source
/// key proves the peer but fails the guard: removed, and the chain answered.
///
/// **Mutation caught:** a walk that skips the guard (it would answer the
/// replay, whose index is the chain's own, at the wrong source).
#[test]
fn walk_a_replayed_candidate_fails_the_guard_and_is_removed() {
    let now = t0();
    let (mut local, peer, c, m1, _m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + Duration::from_millis(50);
    let replay_src = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    let r = local.feed(later, replay_src, &m1).one_intro().0;
    let p = peer.canonical().to_vec();

    local.reset_dh();
    local.ep.accept(later, c).expect("fall-back");
    let d = local.drain();
    assert_eq!(local.dh(), 4, "2 (same static) + 2");
    let (to, _) = d.one_transmit();
    assert_eq!(to, peer.addr, "c's source, not the replay's");
    assert!(!local.present(r), "removed");
    assert_eq!(local.greatest(&p), Some(peer.nth_timestamp(1)));
    assert_eq!(local.ep.guard_outstanding(&p), 0);
}

/// The floor (`t_X > t_c`) refusing a candidate the guard passed — a
/// case that looks unreachable on a live chain — IS reachable when
/// the LRU evicted the chain's own record at its `authenticate()`: the
/// record creates the peer's entry unpinned, `evict_if_over_cap` runs before
/// the pin is taken, and with the unpinned tier full of entries admitted at
/// the same instant the tie on recency is broken by key bytes. The chain is
/// then `Proven` with no record, and a replay of its own msg1 passes the
/// (empty) guard. It must be refused by the floor, removed, and the chain
/// answered — not a debug-build panic.
///
/// **Mutation caught:** the `debug_assert!(false)` this replaced; and a
/// walk without the floor (it would answer the replay at its source).
#[test]
fn walk_a_chain_whose_record_the_lru_evicted_refuses_a_replay_at_the_floor() {
    let now = t0();
    let mut local = Ep::new(now, SEED_X, 0x44, v4(4, 4), WALL_WINNER);
    let mut peer = third_party(now);
    let p = peer.canonical().to_vec();
    assert!(
        p < filler_static(0),
        "fixture: the peer's static sorts below every filler"
    );
    let m1 = real_msg1(&mut peer, now, &local);
    let c = local.feed(now, peer.addr, &m1).one_intro().0;
    for i in 0..TS_GUARD_ORPHAN_CAP {
        let record = local.ep.guard.record(&filler_static(i), WALL_WINNER, now);
        local.ep.guard.commit(record);
    }
    local.ep.authenticate(now, c, ()).expect("authenticates");
    let _ = local.drain();
    assert_eq!(
        local.greatest(&p),
        None,
        "fixture: the chain's own record was the LRU's victim"
    );

    let later = now + Duration::from_millis(50);
    let replay_src = SocketAddr::new(peer.addr.ip(), peer.addr.port() ^ 0x0F00);
    let r = local.feed(later, replay_src, &m1).one_intro().0;

    local.reset_dh();
    local.ep.accept(later, c).expect("fall-back");
    let d = local.drain();
    let (to, resp) = d.one_transmit();
    assert_eq!(to, peer.addr, "c's source, not the replay's");
    assert_eq!(resp_indices(&resp).1, init_sender_index(&m1));
    assert!(!local.present(r), "the floor removed the replay");
    assert_eq!(local.dh(), 4, "2 (same static) + 2");
}

/// A READ `Proven` newer handle makes the older one `Stale` at 0 DH, touches
/// nothing of the newer, and reverts the older's record only.
#[test]
fn walk_a_read_proven_newer_handle_makes_the_older_stale_at_zero_dh() {
    let now = t0();
    let (mut local, peer, id0, id1) = two_handles_for_one_peer(now);
    let p = peer.canonical().to_vec();
    let at = now + past_retransmit();
    local.reset_dh();
    assert_eq!(local.ep.accept(at, id0).err(), Some(AcceptError::Stale));
    assert!(local.drain().is_silent());
    assert_eq!(local.dh(), 0);
    assert!(!local.present(id0) && local.present(id1));
    assert_eq!(local.greatest(&p), Some(peer.nth_timestamp(2)));
    assert_eq!(local.ep.guard_outstanding(&p), 1, "only #0 reverted");
    local.ep.accept(at, id1).expect("the newer handle accepts");
}

/// A READ `Claimed` newer entry counts only after a read-only verification —
/// genuine: `Stale` at 2 DH, the entry untouched.
///
/// **Mutation caught:** a walk that ignores Claimed entries (answers the
/// superseded chain), or one that consumes the verified entry's mid-state.
#[test]
fn walk_a_verified_read_claimed_newer_handle_makes_the_older_stale() {
    let now = t0();
    let (mut local, peer, c, _m1, m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + past_retransmit();
    let y = local.feed(later, peer.addr, &m2).one_intro().0;
    local.ep.read_identity(later, y).expect("readable");
    let _ = local.drain();

    local.reset_dh();
    assert_eq!(local.ep.accept(later, c).err(), Some(AcceptError::Stale));
    assert!(local.drain().is_silent());
    assert_eq!(local.dh(), 2, "a fresh es + ss");
    let entry = local.ep.intros.get(y).expect("Y untouched");
    assert!(matches!(entry.state, super::staged::ChainState::Claimed { .. }) && entry.is_read());
    local.reset_dh();
    local
        .ep
        .authenticate(later, y, ())
        .expect("Y's own mid-state");
    assert_eq!(local.dh(), 1, "Y's cached es was not spent by the walk");
    local.ep.accept(later, y).expect("the newer handle accepts");
}

/// A READ entry that only CLAIMS the peer (a forged tail) fails verification,
/// is not counted, and the chain is answered.
///
/// **Mutation caught:** counting a READ `Claimed` entry unverified — one
/// datagram naming the peer's public static would deny the accept.
#[test]
fn walk_a_read_claim_that_fails_verification_cannot_deny_the_accept() {
    let now = t0();
    let (mut local, peer, c, m1, m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + past_retransmit();
    let forger = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)), 5);
    let y = local
        .feed(later, forger, &forge_tail(&m2, &local))
        .one_intro()
        .0;
    let claimed = local.ep.read_identity(later, y).expect("claims P");
    assert_eq!(claimed.as_ref(), peer.canonical());
    let _ = local.drain();

    local.reset_dh();
    local.ep.accept(later, c).expect("not denied");
    let d = local.drain();
    assert_eq!(local.dh(), 4, "2 (verification) + 2");
    assert_eq!(resp_indices(&d.one_transmit().1).1, init_sender_index(&m1));
    assert!(local.present(y), "the walk never removes a READ entry");
}

/// The walk examines at most four entries per call, so five READ forged claims
/// of the peer cost 4 × 2 + 2 = 10 DH and the fifth is never verified.
///
/// **Mutation caught:** an unbounded walk, or a limit wired to the
/// per-source cap (the five sit on five source keys).
#[test]
fn walk_the_per_call_ceiling_is_ten_dh() {
    let now = t0();
    let (mut local, peer, c, m1, m2) = a_proven_chain_and_its_retransmit(now);
    let later = now + past_retransmit();
    for a in 0..5u8 {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, a)), 5);
        let y = local
            .feed(later, src, &forge_tail(&m2, &local))
            .one_intro()
            .0;
        local.ep.read_identity(later, y).expect("claims P");
        let _ = local.drain();
    }
    local.reset_dh();
    local.ep.accept(later, c).expect("not denied");
    let d = local.drain();
    assert_eq!(local.dh(), 10, "the per-call ceiling");
    assert_eq!(resp_indices(&d.one_transmit().1).1, init_sender_index(&m1));
    let _ = peer;
}
