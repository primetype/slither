//! Acceptance tests for **ruling 302's endpoint-wide token bucket** on
//! inbound message 1s (slice S3, T1–T14 of its contract).
//!
//! # Authorship (CLAUDE.md working rule 6)
//!
//! Written blind, from the slice contract's decisions, item signatures and
//! acceptance list alone, against the tree before the slice. The author has
//! not read the implementation. The fixtures below are this file's own: the
//! fixtures of `src/core/endpoint/tests.rs` and `src/core/tests.rs` are
//! private to their modules, and no code is shared.
//!
//! # What is driven
//!
//! The core [`Endpoint`] only: `handle_datagram`, `poll_output` drained to
//! the terminal `Timeout` (§16.4), `next_deadline`, `handle_timeout`, the
//! dial and staged verbs, and the two crate-private bucket functions
//! `charge_message1` and `intro_rate_drops`. Never the bucket struct itself:
//! a test of the struct would pass a build that keyed one bucket per source
//! in the endpoint. Time is a base `Instant` plus arithmetic; nothing here
//! sleeps and the core reads no clock.
//!
//! # Working rule 9, applied
//!
//! Every test names, in its doc comment, the broken build it separates.
//! Every count is a literal (16, 48, 116 ...), never derived from the
//! constants under test (ruling 271's valve-pin lesson), except where a
//! test asserts the constant itself. Where an upper bound would pass a
//! degenerate build for free, the test also asserts the side that build
//! fails.

#![allow(clippy::items_after_statements)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::*;

use crate::config::Config;
use crate::constants::{INIT_PACKET_LEN, MAC1_LEN, PKT_HANDSHAKE_INIT, VERSION};
use crate::core::{ConnectionId, EndpointOutput};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::mac::Mac1Key;
use crate::testutil::{CountingIdentity, DhCounter};

type Suite = crate::packet::ReferenceSuite;
type Id = CountingIdentity<Suite>;
type Pk = PublicKeyOf<Id>;

// ═══════════════════════════════════════════════════════════════════════
// Fixture
// ═══════════════════════════════════════════════════════════════════════

/// The responder's key seed. Two endpoints built on it share one static, so
/// one forged or real message 1 is mac1-valid at both.
const KEY_B: u8 = 0x22;
/// The third party that mints REAL message 1s.
const KEY_C: u8 = 0x5B;
/// An identity nobody runs: its static keys the wrong mac1 (T6) and stands
/// in for a dialled remote (T2 (b)).
const KEY_OTHER: u8 = 0x44;

/// INTRO_TTL's 15 s, as a literal: the deadline a parked entry carries.
const TTL_15S: Duration = Duration::from_secs(15);

/// Everything one drain produced, and the deadline it ended on.
#[derive(Default)]
struct Drained {
    outs: Vec<EndpointOutput<Suite>>,
    deadline: Option<Instant>,
}

impl Drained {
    fn intros(&self) -> Vec<IntroId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::IntroReady(id, _) => Some(*id),
                _ => None,
            })
            .collect()
    }

    fn transmits(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::Transmit(t) => Some((t.to, t.data.clone())),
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
}

/// One core endpoint and what the tests read off it.
struct Ep {
    ep: Endpoint<Id>,
    dhs: DhCounter,
    pk: Pk,
    addr: SocketAddr,
}

impl Ep {
    fn new(now: Instant, config: Config, key_seed: u8, rng_seed: u8, addr: SocketAddr) -> Self {
        let identity: Id = CountingIdentity::seeded([key_seed; 32]);
        let dhs = identity.counter();
        let pk = *identity.public_static();
        let ep = Endpoint::new(now, config, identity, [rng_seed; 32]);
        Ep { ep, dhs, pk, addr }
    }

    /// The responder every test builds: key [`KEY_B`].
    fn responder(now: Instant, config: Config) -> Self {
        Self::new(now, config, KEY_B, 0x02, own_addr(2))
    }

    /// §16.4's drain contract, mechanised.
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
        panic!("poll_output() did not reach the terminal Timeout (§16.4)");
    }

    fn feed(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) -> Drained {
        let _ = self.ep.handle_datagram(now, src, dgram);
        self.drain()
    }

    /// How many `IntroReady` one datagram surfaced.
    fn surfaced(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) -> usize {
        self.feed(now, src, dgram).intros().len()
    }

    fn drops(&self) -> u64 {
        self.ep.intro_rate_drops()
    }

    fn forged(&self, sender_index: u32) -> Vec<u8> {
        forged_init(self.pk.as_ref(), sender_index)
    }
}

fn unlimited() -> Config {
    Config::new()
        .with_intro_rate(u32::MAX)
        .with_intro_burst(u32::MAX)
}

/// One distinct IPv4 source per `n` (10.0.0.0/8, port 4000), so §6.3's
/// per-source cap and same-address dedup never interfere.
fn ip(n: u32) -> SocketAddr {
    assert!(n < 0x00FF_0000, "fixture: source space exhausted");
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0A01_0000 + n)), 4000)
}

/// An endpoint's own address, outside [`ip`]'s range.
fn own_addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)), 5000)
}

/// A mac1-valid, cryptographically meaningless HandshakeInit for the
/// endpoint whose static is `recipient_static`: it parks at 0 DH, and its
/// static read would fail, so it is used to count admissions, never reads.
fn forged_init(recipient_static: &[u8], sender_index: u32) -> Vec<u8> {
    assert_ne!(sender_index, 0, "fixture: sender_index is nonzero");
    let mut d = vec![0xA5; INIT_PACKET_LEN];
    d[0] = PKT_HANDSHAKE_INIT;
    d[1] = VERSION;
    d[2..6].copy_from_slice(&sender_index.to_le_bytes());
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    tag.copy_from_slice(&Mac1Key::derive(recipient_static).tag(preimage));
    d
}

/// A REAL message 1 from `initiator` to `responder` (its static read costs
/// exactly 1 DH at the responder).
fn real_msg1(initiator: &mut Ep, now: Instant, responder: &Ep) -> Vec<u8> {
    let (id, _conn) = initiator
        .ep
        .mint_pending(now, responder.addr, responder.pk, ())
        .expect("fixture: mint_pending");
    initiator.ep.start_attempt(now, id);
    let tx = initiator.drain().transmits();
    assert_eq!(tx.len(), 1, "fixture: one message 1 on the wire");
    assert_eq!(
        tx[0].0, responder.addr,
        "fixture: sent to the dialled address"
    );
    assert_eq!(tx[0].1.len(), 196, "fixture: an INIT packet is 196 bytes");
    tx[0].1.clone()
}

fn other_static() -> Vec<u8> {
    let id: Id = CountingIdentity::seeded([KEY_OTHER; 32]);
    id.public_static().as_ref().to_vec()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn ns(n: u64) -> Duration {
    Duration::from_nanos(n)
}

/// Feed `count` forged INITs at `now` from `ip(first..first + count)`,
/// sender indices `first + 1 ..`; returns how many surfaced.
fn flood(e: &mut Ep, now: Instant, first: u32, count: u32) -> usize {
    (first..first + count)
        .map(|n| {
            let d = e.forged(n + 1);
            e.surfaced(now, ip(n), &d)
        })
        .sum()
}

// ═══════════════════════════════════════════════════════════════════════
// T1–T14
// ═══════════════════════════════════════════════════════════════════════

/// **T1.** Refill is computed from the arrival's `now`; the bucket arms no
/// deadline.
///
/// Broken: a timer-driven refill arms a deadline at t + 20 ms, so X's
/// `Timeout` differs from Y's (Y's bucket never empties); a bucket that
/// never refills drops the arrival at t + 20 ms; a refill that rounds the
/// credited count up admits at t + 19.999999 ms; no bucket surfaces 17 on X.
#[test]
fn bucket_refills_lazily_without_a_timer() {
    let t = Instant::now();
    let mut x = Ep::responder(t, Config::new());
    let mut y = Ep::responder(t, unlimited());

    let (mut sx, mut sy) = (0usize, 0usize);
    let (mut dx, mut dy) = (None, None);
    for n in 0..17u32 {
        let d = x.forged(n + 1);
        let ox = x.feed(t, ip(n), &d);
        sx += ox.intros().len();
        dx = Some(ox.deadline);
        let oy = y.feed(t, ip(n), &d);
        sy += oy.intros().len();
        dy = Some(oy.deadline);
    }
    assert_eq!(
        sx, 16,
        "the default bucket admits its burst of 16 at one instant"
    );
    assert_eq!(x.drops(), 1, "the 17th is dropped and counted");
    assert_eq!(sy, 17, "an unlimited bucket admits all 17");
    assert_eq!(y.drops(), 0);
    assert_eq!(
        dx,
        Some(Some(t + TTL_15S)),
        "X's drain ends on the parked entries' 15 s deadline, nothing earlier"
    );
    assert_eq!(dy, Some(Some(t + TTL_15S)));
    assert_eq!(
        x.ep.next_deadline(),
        y.ep.next_deadline(),
        "an empty bucket contributes no deadline (302 item 1: no timer, no Timeout)"
    );

    let d = x.forged(101);
    assert_eq!(
        x.surfaced(t + ns(19_999_999), ip(100), &d),
        0,
        "1 ns short of one token at 50/s: nothing is credited"
    );
    assert_eq!(x.drops(), 2);
    let d = x.forged(102);
    assert_eq!(
        x.surfaced(t + ms(20), ip(101), &d),
        1,
        "at t + 20 ms one token has refilled, with no timer having fired"
    );
    assert_eq!(x.drops(), 2);
    let d = x.forged(103);
    assert_eq!(x.surfaced(t + ms(20), ip(102), &d), 0, "only one token");
    assert_eq!(x.drops(), 3);
}

/// **T2.** A flood of copies of one genuine message 1 costs the responder
/// exactly burst static-key reads, parked or eager.
///
/// Broken: no bucket reads 64 in (a) and 40 in (b); a bucket charged only
/// on the eager path lets every parked copy through, (a) reads 64; one
/// charged only on the park path reads 40 in (b); a per-source bucket reads
/// 64 in (a). (c) is the control that shows (a)'s 16 is not free.
#[test]
fn flood_reads_exactly_burst_on_a_dh_suite() {
    let t = Instant::now();
    let mut c = Ep::new(t, Config::new(), KEY_C, 0x03, own_addr(3));

    // (a) PARKED, auto-accepting.
    let mut b = Ep::responder(t, Config::new());
    let msg1 = real_msg1(&mut c, t, &b);
    b.dhs.reset();
    let mut ids = Vec::new();
    for n in 0..64u32 {
        ids.extend(b.feed(t, ip(n), &msg1).intros());
    }
    for id in &ids {
        let _ = b.ep.read_identity(t, *id);
    }
    assert_eq!(ids.len(), 16, "(a) the bucket admits 16 of 64 copies");
    assert_eq!(
        b.dhs.get(),
        16,
        "(a) 16 static-key reads, one per admitted copy"
    );
    assert_eq!(b.drops(), 48, "(a) 48 copies dropped");

    // (b) EAGER: every copy comes from a hinted source.
    let mut b2 = Ep::new(t, Config::new(), KEY_B, 0x04, own_addr(4));
    let h = ip(9_000);
    let other: Pk = *CountingIdentity::<Suite>::seeded([KEY_OTHER; 32]).public_static();
    let (dial, _conn) = b2
        .ep
        .mint_pending(t, h, other, ())
        .expect("fixture: mint_pending");
    b2.ep.start_attempt(t, dial);
    let _ = b2.drain();
    assert!(b2.ep.hints().contains(&h), "fixture: H is hinted");
    b2.dhs.reset();
    for _ in 0..40u32 {
        let _ = b2.feed(t, h, &msg1);
    }
    assert_eq!(
        b2.dhs.get(),
        16,
        "(b) 16 eager reads, one per admitted copy"
    );
    assert_eq!(b2.drops(), 24, "(b) 24 copies dropped");

    // (c) CONTROL: (a) on an unlimited bucket.
    let mut u = Ep::new(t, unlimited(), KEY_B, 0x05, own_addr(5));
    u.dhs.reset();
    let mut ids = Vec::new();
    for n in 0..64u32 {
        ids.extend(u.feed(t, ip(n), &msg1).intros());
    }
    for id in &ids {
        let _ = u.ep.read_identity(t, *id);
    }
    assert_eq!(ids.len(), 64, "(c) control: all 64 copies park");
    assert_eq!(u.dhs.get(), 64, "(c) control: 64 reads");
    assert_eq!(u.drops(), 0);
}

/// **T3.** One source or many, the endpoint-wide bucket drains the same.
///
/// Broken: a bucket keyed on the source address or IP (§6.1's forbidden
/// form) leaves Y at 0 drops and admits the genuine message on Y; no bucket
/// reads 0 and 0, and the genuine message surfaces.
#[test]
fn spoofed_single_source_and_many_sources_drain_identically() {
    let t = Instant::now();
    let mut x = Ep::responder(t, Config::new());
    let mut y = Ep::responder(t, Config::new());
    let one = ip(0);
    for n in 0..40u32 {
        let d = x.forged(n + 1);
        let _ = x.feed(t, one, &d);
        let _ = y.feed(t, ip(n), &d);
    }
    assert_eq!(x.drops(), 24, "one spoofed source: 40 - 16 dropped");
    assert_eq!(y.drops(), 24, "40 sources: the same 24 dropped");

    let mut c = Ep::new(t, Config::new(), KEY_C, 0x03, own_addr(3));
    let msg1 = real_msg1(&mut c, t, &x);
    let s = ip(5_000);
    assert_eq!(x.surfaced(t, s, &msg1), 0, "X's bucket is empty");
    assert_eq!(y.surfaced(t, s, &msg1), 0, "Y's bucket is empty too");
    assert_eq!(x.drops(), 25);
    assert_eq!(y.drops(), 25);
}

/// **T4.** The initiator's message 2 and its own outbound message 1 are not
/// charged: a dial completes on an empty bucket.
///
/// Broken: charging the Resp arm drops message 2 on a's empty bucket (no
/// `ToConnection`, and the count moves); charging the outbound message 1
/// moves the count.
#[test]
fn dial_completes_with_an_empty_bucket() {
    let t = Instant::now();
    let a_cfg = Config::new().with_intro_rate(0).with_intro_burst(1);
    let mut a = Ep::new(t, a_cfg, 0x11, 0x01, own_addr(1));
    let mut b = Ep::responder(t, unlimited());

    let d = a.forged(1);
    let _ = a.feed(t, ip(0), &d);
    let d = a.forged(2);
    let _ = a.feed(t, ip(1), &d);
    assert_eq!(a.drops(), 1, "a's bucket is empty");

    let (conn, _c) =
        a.ep.mint_pending(t, b.addr, b.pk, ())
            .expect("mint_pending");
    a.ep.start_attempt(t, conn);
    let tx = a.drain().transmits();
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0, b.addr);

    let ids = b.feed(t, a.addr, &tx[0].1).intros();
    assert_eq!(ids.len(), 1, "b surfaces a's message 1");
    let id = ids[0];
    assert!(b.ep.read_identity(t, id).is_ok());
    assert!(b.ep.authenticate(t, id, ()).is_ok());
    assert!(b.ep.accept(t, id).is_ok());
    let msg2: Vec<_> = b
        .drain()
        .transmits()
        .into_iter()
        .filter(|(to, _)| *to == a.addr)
        .collect();
    assert_eq!(msg2.len(), 1, "b answers with one message 2");

    let out = a.feed(t, b.addr, &msg2[0].1);
    assert!(
        out.installs().contains(&conn),
        "a's dial completes on an empty bucket: message 2 is not charged"
    );
    assert_eq!(
        a.drops(),
        1,
        "neither a's message 1 nor its message 2 is counted"
    );
}

/// **T5.** The counter counts drops and only drops.
///
/// Broken: a counter of admissions reads 16 after the first batch; one of
/// all arrivals reads 25; one never incremented reads 0; one touched by
/// timeouts or data packets moves off 9.
#[test]
fn the_drop_counter_counts_drops_and_only_drops() {
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());
    assert_eq!(e.drops(), 0, "no input, no drop");
    for n in 0..16u32 {
        let d = e.forged(n + 1);
        assert_eq!(e.surfaced(t, ip(n), &d), 1, "admission {n} surfaces");
        assert_eq!(e.drops(), 0, "an admission is not a drop");
    }
    for k in 1..=9u32 {
        let n = 15 + k;
        let d = e.forged(n + 1);
        assert_eq!(e.surfaced(t, ip(n), &d), 0, "drop {k} surfaces nothing");
        assert_eq!(e.drops(), u64::from(k), "drop {k} is counted once");
    }
    e.ep.handle_timeout(t + ms(1));
    let _ = e.drain();
    let _ = e.feed(t + ms(2), ip(500), &[0x03; 64]);
    assert_eq!(e.drops(), 9, "a timeout and a data datagram are not drops");
    let d = e.forged(1_000);
    assert_eq!(e.surfaced(t + ms(20), ip(501), &d), 1);
    assert_eq!(e.drops(), 9, "a refilled admission is not a drop");
}

/// **T6.** A mac1-invalid message 1 is not charged: mac1 comes first.
///
/// Broken: charging before mac1 lets the 100 invalid messages empty the
/// bucket; none of the 17 valid ones surfaces and the count is far above 1.
#[test]
fn a_mac1_invalid_message_1_is_not_charged() {
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());
    let wrong = other_static();
    let mut surfaced = 0;
    for n in 0..100u32 {
        surfaced += e.surfaced(t, ip(n), &forged_init(&wrong, n + 1));
    }
    assert_eq!(surfaced, 0, "mac1 over another static: nothing surfaces");
    assert_eq!(e.drops(), 0, "and nothing is charged or counted");
    assert_eq!(flood(&mut e, t, 1_000, 17), 16, "the full burst is intact");
    assert_eq!(e.drops(), 1);
}

/// **T7.** A datagram §3.1's classification drops is not charged.
///
/// Broken: a charge before classification (on every datagram, or on every
/// 0x01-typed one) empties the bucket on the rejects; none of the 17
/// surfaces.
#[test]
fn a_message_dropped_by_an_earlier_tier_is_not_charged() {
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());

    let mut wrong_version = e.forged(7);
    wrong_version[1] = 0x02;
    {
        let (preimage, tag) = wrong_version.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
        tag.copy_from_slice(&Mac1Key::derive(e.pk.as_ref()).tag(preimage));
    }
    let mut truncated = e.forged(8);
    truncated.truncate(195);
    let mut bad_type = vec![0x5A; 196];
    bad_type[0] = 0x08;
    let kinds: [Vec<u8>; 5] = [
        truncated,
        wrong_version,
        bad_type,
        vec![0x03; 64],
        vec![0x02; 107],
    ];
    let mut n = 0u32;
    let mut surfaced = 0;
    for kind in &kinds {
        for _ in 0..50 {
            surfaced += e.surfaced(t, ip(n), kind);
            n += 1;
        }
    }
    assert_eq!(surfaced, 0, "no reject surfaces");
    assert_eq!(e.drops(), 0, "no reject is charged or counted");
    assert_eq!(flood(&mut e, t, 1_000, 17), 16, "the full burst is intact");
    assert_eq!(e.drops(), 1);
}

/// **T8.** The builder settings reach the core, with 1/7 s's rounding.
///
/// Broken: settings not passed (defaults used) or rate and burst swapped in
/// the wiring surface 5 at t; a builder ignoring its argument fails the
/// getters; a refill rounding the token time down admits at
/// t + 142_857_142 ns; one waiting a whole millisecond refuses at
/// t + 142_857_143 ns.
#[test]
fn the_builder_settings_reach_the_core() {
    let t = Instant::now();
    let c = Config::new().with_intro_rate(7).with_intro_burst(3);
    assert_eq!(c.intro_rate(), 7);
    assert_eq!(c.intro_burst(), 3);
    let mut e = Ep::responder(t, c);
    assert_eq!(flood(&mut e, t, 0, 5), 3, "burst 3");
    assert_eq!(e.drops(), 2);
    let d = e.forged(100);
    assert_eq!(
        e.surfaced(t + ns(142_857_142), ip(100), &d),
        0,
        "1/7 s is 142_857_142.857 ns: not yet a whole token"
    );
    assert_eq!(e.drops(), 3);
    let d = e.forged(101);
    assert_eq!(e.surfaced(t + ns(142_857_143), ip(101), &d), 1, "one token");
    assert_eq!(e.drops(), 3);
}

/// **T9.** The provisional defaults: 50 per second, burst 16.
///
/// Broken: swapped defaults (16/s, burst 50) surface 17 at t; any other
/// default fails the literals; a `Default` impl that skips the two fields
/// fails `Config::default()`.
#[test]
fn the_defaults_are_50_per_second_and_burst_16() {
    assert_eq!(Config::DEFAULT_INTRO_RATE, 50);
    assert_eq!(Config::DEFAULT_INTRO_BURST, 16);
    assert_eq!(Config::new().intro_rate(), 50);
    assert_eq!(Config::new().intro_burst(), 16);
    assert_eq!(Config::default().intro_rate(), 50);
    assert_eq!(Config::default().intro_burst(), 16);

    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());
    assert_eq!(flood(&mut e, t, 0, 17), 16);
    assert_eq!(e.drops(), 1);
    assert_eq!(flood(&mut e, t + ms(20), 100, 2), 1, "one token in 20 ms");
    assert_eq!(e.drops(), 2);
}

/// A tiny deterministic generator for T10 (c)'s schedules.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// **T10.** Admissions over a window equal burst + rate × t, exactly when
/// offered at every instant, and never more.
///
/// Broken: a refill that drops the fractional remainder (moves the refill
/// instant to `now` when it credits) admits 111 in (b) while passing (a);
/// no refill admits 16 in (a); a bucket without the burst cap, or one that
/// banks credit while full, can break (c)'s bound (T11 is the named test);
/// a counter of admissions breaks (c)'s last line; a bucket that never
/// refills passes (c)'s upper bound but not its lower side.
#[test]
fn admissions_over_a_window_equal_burst_plus_rate_times_t() {
    let t = Instant::now();

    // (a) one arrival every 1 ms for 2 s.
    let mut a = Ep::responder(t, Config::new());
    let mut surfaced = 0;
    for k in 0..=2000u32 {
        let d = a.forged(k + 1);
        surfaced += a.surfaced(t + ms(u64::from(k)), ip(k), &d);
    }
    assert_eq!(surfaced, 116, "(a) 16 + 50 x 2");
    assert_eq!(a.drops(), 1885, "(a) 2001 - 116");

    // (b) one arrival every 7 ms; the last at t + 2002 ms.
    let mut b = Ep::responder(t, Config::new());
    let mut surfaced = 0;
    for k in 0..=286u32 {
        let d = b.forged(k + 1);
        surfaced += b.surfaced(t + ms(7 * u64::from(k)), ip(k), &d);
    }
    assert_eq!(
        surfaced, 116,
        "(b) the fractional remainder is kept as time"
    );
    assert_eq!(b.drops(), 171, "(b) 287 - 116");

    // (c) the upper side, as a property over pseudo-random schedules.
    for (case, (rate, burst)) in [(50u32, 16u32), (3, 1), (1000, 5), (7, 0), (0, 4)]
        .into_iter()
        .enumerate()
    {
        let cfg = Config::new().with_intro_rate(rate).with_intro_burst(burst);
        let mut e = Ep::responder(t, cfg);
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15 ^ (case as u64 + 1));
        let calls = 4000u64;
        let mut now_ns: u64 = 0;
        let mut admitted: Vec<u64> = Vec::new();
        for _ in 0..calls {
            let r = rng.next();
            // Gaps in 0..9 ms at nanosecond grain, a quarter of them 0
            // (repeated instants).
            if !r.is_multiple_of(4) {
                now_ns += (r >> 8) % 9_000_000;
            }
            if e.ep.charge_message1(t + ns(now_ns)) {
                admitted.push(now_ns);
            }
        }
        for i in 0..admitted.len() {
            for j in i..admitted.len() {
                let window = u128::from(admitted[j] - admitted[i]);
                let allowed = u128::from(burst) + u128::from(rate) * window / 1_000_000_000;
                let count = (j - i + 1) as u128;
                assert!(
                    count <= allowed,
                    "(c) rate {rate} burst {burst}: {count} admissions in {window} ns, \
                     bound {allowed}"
                );
            }
        }
        let total = admitted.len() as u64;
        if rate == 0 {
            assert_eq!(total, u64::from(burst), "(c) rate 0 admits exactly burst");
        } else if burst > 0 {
            assert!(
                total > u64::from(burst),
                "(c) rate {rate} burst {burst}: the bucket refilled at all"
            );
        }
        assert_eq!(e.drops(), calls - total, "(c) drops = calls - admissions");
    }
}

/// **T11.** A long idle never fills the bucket past its burst.
///
/// Broken: refill without the cap admits all 40; a bucket that does not
/// move its refill instant while full (banks idle time) admits more than 16
/// in the second part; a bucket that starts empty admits fewer at t.
#[test]
fn a_long_idle_never_fills_past_burst() {
    let t = Instant::now();
    let hour = Duration::from_secs(3600);

    let mut e = Ep::responder(t, Config::new());
    assert_eq!(flood(&mut e, t, 0, 16), 16, "a fresh bucket is full");
    assert_eq!(e.drops(), 0);
    assert_eq!(
        flood(&mut e, t + hour, 100, 40),
        16,
        "an hour refills 16, no more"
    );
    assert_eq!(e.drops(), 24);

    let mut f = Ep::responder(t, Config::new());
    assert_eq!(
        flood(&mut f, t + hour, 0, 40),
        16,
        "an idle full bucket banks nothing"
    );
    assert_eq!(f.drops(), 24);
}

/// **T12.** A dropped retransmit does not refresh its parked entry: the
/// charge comes before §6.3's dedup.
///
/// Broken: a charge after the dedup refreshes the entry to t + 25 s; so
/// does no bucket.
#[test]
fn a_dropped_retransmit_does_not_refresh_its_parked_entry() {
    let t = Instant::now();
    let s = ip(0);
    let mut e = Ep::responder(t, Config::new().with_intro_rate(0).with_intro_burst(1));
    let first = e.forged(1);
    let out = e.feed(t, s, &first);
    assert_eq!(out.intros().len(), 1);
    assert_eq!(out.deadline, Some(t + TTL_15S));
    let second = e.forged(2);
    let out = e.feed(t + Duration::from_secs(10), s, &second);
    assert_eq!(out.intros().len(), 0, "the retransmit is dropped");
    assert_eq!(out.deadline, Some(t + TTL_15S), "and refreshes nothing");
    assert_eq!(e.drops(), 1);

    let mut u = Ep::responder(t, unlimited());
    let _ = u.feed(t, s, &first);
    let out = u.feed(t + Duration::from_secs(10), s, &second);
    assert_eq!(
        out.deadline,
        Some(t + Duration::from_secs(25)),
        "control: an admitted same-source retransmit refreshes the entry"
    );
}

/// **T13.** The staged verbs are never charged.
///
/// Broken: charging a staged verb fails it on the empty bucket or moves
/// the count; refunding a token on accept admits the last INIT.
#[test]
fn staged_verbs_are_never_charged() {
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());
    let mut c = Ep::new(t, Config::new(), KEY_C, 0x03, own_addr(3));
    let msg1 = real_msg1(&mut c, t, &e);
    let ids = e.feed(t, ip(0), &msg1).intros();
    assert_eq!(ids.len(), 1);
    let id1 = ids[0];
    assert_eq!(
        flood(&mut e, t, 1, 16),
        15,
        "15 of 16 fit in the remaining tokens"
    );
    assert_eq!(e.drops(), 1, "the bucket is now empty");

    assert!(
        e.ep.read_identity(t, id1).is_ok(),
        "read_identity on an empty bucket"
    );
    assert!(
        e.ep.authenticate(t, id1, ()).is_ok(),
        "authenticate on an empty bucket"
    );
    assert!(e.ep.accept(t, id1).is_ok(), "accept on an empty bucket");
    assert!(!e.drain().transmits().is_empty(), "accept sends message 2");
    assert_eq!(e.drops(), 1, "the three verbs are not charged");
    assert_eq!(flood(&mut e, t, 100, 1), 0, "no token was refunded");
    assert_eq!(e.drops(), 2);
}

/// **T14.** The degenerate settings mean what they say.
///
/// Broken: a bucket treating 0 as "unlimited" fails (a) and (b); one
/// without the burst cap fails (a); an overflow at `u32::MAX` panics or
/// refuses in (c).
#[test]
fn degenerate_settings_burst_zero_and_rate_zero() {
    let t = Instant::now();

    // (a) burst 0, rate 50: nothing, ever.
    let mut a = Ep::responder(t, Config::new().with_intro_burst(0));
    let mut surfaced = 0;
    for k in 0..5u32 {
        let d = a.forged(k + 1);
        surfaced += a.surfaced(t + Duration::from_secs(100 * u64::from(k)), ip(k), &d);
    }
    assert_eq!(surfaced, 0, "(a) burst 0 admits nothing");
    assert_eq!(a.drops(), 5);

    // (b) rate 0, burst 2: two in the endpoint's lifetime.
    let mut b = Ep::responder(t, Config::new().with_intro_rate(0).with_intro_burst(2));
    let mut surfaced = 0;
    for k in 0..=5u32 {
        let d = b.forged(k + 1);
        surfaced += b.surfaced(t + Duration::from_secs(1000 * u64::from(k)), ip(k), &d);
    }
    assert_eq!(surfaced, 2, "(b) rate 0 never refills");
    assert_eq!(b.drops(), 4);

    // (c) u32::MAX for both: every message 1, no overflow.
    let mut c = Ep::responder(t, unlimited());
    for i in 0..100_000u32 {
        assert!(c.ep.charge_message1(t), "(c) call {i} refused");
    }
    assert_eq!(c.drops(), 0);
}

// ═══════════════════════════════════════════════════════════════════════
// Added after the slice's mutation run (not written blind)
// ═══════════════════════════════════════════════════════════════════════
//
// Each test below kills one mutation that the whole suite let through:
// its doc comment names the mutation, and each was run against that
// mutation in a throwaway copy of the tree.

/// The crossing message 1 of a simultaneous open is charged, and the token
/// is not given back when it reaches §6.6's tie-break.
///
/// Broken: a refund on the tie-break path leaves the token for the forged
/// INIT that follows, which then surfaces; every copy of a crossing message
/// 1 from the dialled address would then cost the eager read and the
/// tie-break's DHs outside the bucket.
#[test]
fn a_crossing_message_1_is_charged_and_stays_charged() {
    let t = Instant::now();
    let mut a = Ep::new(
        t,
        Config::new().with_intro_rate(0).with_intro_burst(1),
        0x11,
        0x01,
        own_addr(1),
    );
    let mut b = Ep::new(t, unlimited(), KEY_B, 0x02, own_addr(2));
    let (dial, _conn) = a.ep.mint_pending(t, b.addr, b.pk, ()).expect("a dials b");
    a.ep.start_attempt(t, dial);
    let _ = a.drain();

    let crossing = real_msg1(&mut b, t, &a);
    let dh_before = a.dhs.get();
    let out = a.feed(t, b.addr, &crossing);
    assert!(
        out.intros().is_empty(),
        "the crossing message 1 is routed to the tie-break, not surfaced"
    );
    assert!(
        a.dhs.get() >= dh_before + 2,
        "it reached the eager read and the tie-break"
    );
    assert_eq!(a.drops(), 0);

    let f = a.forged(77);
    assert_eq!(
        a.surfaced(t, ip(9), &f),
        0,
        "the crossing message 1 took the only token"
    );
    assert_eq!(a.drops(), 1);
}

/// An identity whose `open()` fails on demand: a local provider fault.
struct FaultyIdentity {
    inner: Id,
    fail: std::rc::Rc<std::cell::Cell<bool>>,
}

/// The fault [`FaultyIdentity`] reports.
#[derive(Debug)]
struct ProviderFault;

impl std::fmt::Display for ProviderFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test provider fault")
    }
}

impl std::error::Error for ProviderFault {}

impl Identity for FaultyIdentity {
    type Suite = Suite;
    type Provider = <Id as Identity>::Provider;
    type Error = ProviderFault;

    fn public_static(&self) -> &Pk {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, crate::identity::PrivateKeyOf<Self>), Self::Error> {
        if self.fail.get() {
            return Err(ProviderFault);
        }
        self.inner.open().map_err(|_| ProviderFault)
    }
}

/// A message 1 parked after a local provider fault on the eager path keeps
/// its charge.
///
/// Broken: a refund when the eager read faults (ruling 72's park fallback)
/// leaves the token for the forged INIT that follows, which then surfaces.
#[test]
fn a_message_1_parked_after_a_local_fault_stays_charged() {
    let t = Instant::now();
    let fail = std::rc::Rc::new(std::cell::Cell::new(false));
    let identity = FaultyIdentity {
        inner: CountingIdentity::seeded([KEY_B; 32]),
        fail: std::rc::Rc::clone(&fail),
    };
    let pk = *identity.public_static();
    let mut ep = Endpoint::new(
        t,
        Config::new().with_intro_rate(0).with_intro_burst(1),
        identity,
        [0x02; 32],
    );
    let drain = |ep: &mut Endpoint<FaultyIdentity>| -> Vec<EndpointOutput<Suite>> {
        let mut outs = Vec::new();
        for _ in 0..100_000 {
            match ep.poll_output() {
                EndpointOutput::Timeout(_) => return outs,
                other => outs.push(other),
            }
        }
        panic!("poll_output() did not reach the terminal Timeout (§16.4)");
    };
    let intros = |outs: &[EndpointOutput<Suite>]| {
        outs.iter()
            .filter(|o| matches!(o, EndpointOutput::IntroReady(..)))
            .count()
    };

    // The dialled peer `h`: its address is hinted, so its message 1 takes
    // the eager path, and its static is a pending outbound remote, so a
    // read that succeeded would route it to §6.6's tie-break and surface
    // nothing. An `IntroReady` therefore means the read faulted.
    let mut h = Ep::new(t, unlimited(), KEY_C, 0x03, own_addr(3));
    let (dial, _conn) = ep.mint_pending(t, h.addr, h.pk, ()).expect("dial h");
    ep.start_attempt(t, dial);
    let _ = drain(&mut ep);

    let (hid, _conn) =
        h.ep.mint_pending(t, own_addr(2), pk, ())
            .expect("h dials the endpoint");
    h.ep.start_attempt(t, hid);
    let tx = h.drain().transmits();
    assert_eq!(tx.len(), 1, "fixture: one message 1 on the wire");
    let msg1 = tx[0].1.clone();

    fail.set(true);
    let _ = ep.handle_datagram(t, h.addr, &msg1);
    let outs = drain(&mut ep);
    assert_eq!(intros(&outs), 1, "the local fault parks the message 1");
    assert_eq!(ep.intro_rate_drops(), 0);

    fail.set(false);
    let f = forged_init(pk.as_ref(), 77);
    let _ = ep.handle_datagram(t, ip(9), &f);
    let outs = drain(&mut ep);
    assert_eq!(intros(&outs), 0, "the parked message 1 took the only token");
    assert_eq!(ep.intro_rate_drops(), 1);
}

/// The second credit counts from the token time rounded **up**.
///
/// Rate 7, burst 3: the first token falls due at 142_857_142.857 ns and is
/// credited at t + 142_857_143 ns; the second falls due at
/// 285_714_285.714 ns. Broken: rounding the refill instant down (to
/// t + 142_857_142 ns) moves the second token to t + 285_714_285 ns, a
/// nanosecond early. Burst 3 keeps each credit below the burst, where the
/// rounding acts (a credit that fills the bucket moves the instant to
/// `now`).
#[test]
fn the_second_credit_counts_from_the_rounded_up_token_time() {
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new().with_intro_rate(7).with_intro_burst(3));
    assert_eq!(flood(&mut e, t, 0, 3), 3);
    assert_eq!(flood(&mut e, t + ns(142_857_143), 3, 1), 1);
    assert_eq!(
        flood(&mut e, t + ns(285_714_285), 4, 1),
        0,
        "the second token is not due yet"
    );
    assert_eq!(flood(&mut e, t + ns(285_714_286), 5, 1), 1);
    assert_eq!(e.drops(), 1);
}

/// A drop emits no trace event (ruling 308, answer 3).
///
/// Broken: an event per drop, at any level and on any target.
#[test]
fn a_drop_emits_no_trace_event() {
    let capture = crate::testutil::Capture::install();
    let t = Instant::now();
    let mut e = Ep::responder(t, Config::new());
    assert_eq!(flood(&mut e, t, 0, 16), 16);
    capture.clear();
    assert_eq!(flood(&mut e, t, 16, 4), 0);
    assert_eq!(e.drops(), 4);
    assert!(
        capture.is_empty(),
        "{} events traced for 4 drops",
        capture.len()
    );
}

/// A credit of 2^32 whole tokens or more fills the bucket.
///
/// Rate 2^31, burst 1: two seconds earn 2^32 tokens. Broken: a truncating
/// `as u32` conversion credits 0 and refuses the second charge.
#[test]
fn a_credit_past_u32_max_fills_the_bucket() {
    let t = Instant::now();
    let mut e = Ep::responder(
        t,
        Config::new()
            .with_intro_rate(2_147_483_648)
            .with_intro_burst(1),
    );
    assert!(e.ep.charge_message1(t));
    assert!(
        e.ep.charge_message1(t + Duration::from_secs(2)),
        "2^32 tokens earned"
    );
    assert_eq!(e.drops(), 0);
}

/// A `now` earlier than the refill instant neither credits nor moves the
/// instant backwards.
///
/// Built at t + 10 s, rate 1, burst 1. Broken: without the guard, the charge
/// at t moves the refill instant back to t, and the charge at t + 10 s is
/// credited ten seconds the endpoint never had.
#[test]
fn an_earlier_now_does_not_move_the_refill_instant_back() {
    let t = Instant::now();
    let t10 = t + Duration::from_secs(10);
    let mut e = Ep::responder(t10, Config::new().with_intro_rate(1).with_intro_burst(1));
    assert!(e.ep.charge_message1(t));
    assert!(
        !e.ep.charge_message1(t10),
        "no credit for time before the endpoint was built"
    );
    assert_eq!(e.drops(), 1);
}

/// A refill of a nearly full `u32::MAX` bucket does not overflow.
///
/// Broken: computing the room test as `tokens + whole < burst` overflows
/// `u32` here and panics in a debug build.
#[test]
fn a_refill_of_a_u32_max_bucket_does_not_overflow() {
    let t = Instant::now();
    let mut e = Ep::responder(t, unlimited());
    assert!(e.ep.charge_message1(t));
    assert!(e.ep.charge_message1(t + ms(1)));
    assert_eq!(e.drops(), 0);
}
