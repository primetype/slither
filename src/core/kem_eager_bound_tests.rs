//! Ruling 293's retry bound on §6.5's eager hint-set read: a KEM message 1
//! from a source we are dialling is read at arrival, endpoint-paid, and a
//! decapsulation fault there parks the entry and counts as one attempt in
//! the entry's one per-entry count, shared with the staged read. The bound
//! is [`DECAP_ATTEMPTS`](crate::constants::kem::DECAP_ATTEMPTS), three
//! decapsulations per message 1 per entry (ruling 293: "Core counts, 2
//! retries"; "Exceeding the bound discards the entry").
//!
//! Acceptance tests written apart from the code they test.
//!
//! What ruling 293's text decides: a per-entry count kept in the core, a
//! bound of 2 retries after the first attempt, an eager-path fault
//! counting as the entry's first attempt, and a count that resets when
//! §6.3 replaces the entry's bytes with a newer same-source initiation.
//! That the same bytes arriving again add one rather than reset is the
//! reading the staged read was built on, recorded with ruling 312, and is
//! pinned here on the eager path as on the staged one.
//!
//! What no ruling decides, pinned here as a PROVISIONAL working call: what
//! becomes of the entry and of the arrival on the eager path at the bound.
//! The working call is the staged read's shape: the bound is checked
//! before the read opens our provider, the entry is discarded with its
//! count, the arrival is dropped, and nothing is sent or traced. The tests
//! whose assertions pin that discard say so in their doc.
//!
//! # How they drive
//!
//! Two real KEM core endpoints, by hand, on explicit instants (`t0` plus a
//! literal `Duration`, or a deadline a core announced through
//! `next_deadline()`); nothing sleeps. A dials B, which makes B's address
//! hinted at A; B dials A, and B's first-attempt burst is fed to A from
//! B's address, once per arrival. A's provider is armed to fault every
//! decapsulation. After every endpoint call the endpoint is drained to its
//! terminal `Timeout` and its KEM dial signals are taken.
//!
//! Every body runs on ML-KEM-768 (ChaCha20-Poly1305, BLAKE2b, no PSK) and
//! on ML-KEM-1024 (AES-256-GCM, SHA-512, PSK `[7; 32]`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use crate::config::Config;
use crate::core::{Connection, ConnectionId, Endpoint, EndpointOutput, IntroId};
use crate::error::IntroError;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::Handshake;
use crate::packet::kem_handshake::KemHandshake;
use crate::testutil::Capture;
use crate::testutil::kem::{CountingKemIdentity, KemCounter};

mod k768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

/// One parameter set and its PSK.
trait Fx: KemHandshake {
    fn psk() -> <Self as Handshake>::Psk;
}
impl Fx for k768::Suite {
    fn psk() -> <Self as Handshake>::Psk {}
}
impl Fx for k1024p::Suite {
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([7; 32])
    }
}

/// Runs one generic body on both suites.
macro_rules! both {
    ($body:ident) => {
        $body::<k768::Suite>();
        $body::<k1024p::Suite>();
    };
}

type Ep<S> = Endpoint<CountingKemIdentity<S>>;
type Pk<S> = PublicKeyOf<CountingKemIdentity<S>>;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// `10.7.0.a:(7000 + a)`.
fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, a)), 7000 + u16::from(a))
}

/// A's provider faults every decapsulation from here on.
const ALWAYS: u32 = 1000;

// ═══════════════════════════════════════════════════════════════════════
// Nodes
// ═══════════════════════════════════════════════════════════════════════

/// What one or more endpoint calls produced, drained to `Timeout`.
struct Out {
    tx: Vec<(SocketAddr, Vec<u8>)>,
    intros: Vec<(IntroId, SocketAddr)>,
}

impl Out {
    fn new() -> Self {
        Self {
            tx: Vec::new(),
            intros: Vec::new(),
        }
    }

    fn data(&self) -> Vec<Vec<u8>> {
        self.tx.iter().map(|(_, d)| d.clone()).collect()
    }

    fn one_intro(&self) -> IntroId {
        assert_eq!(self.intros.len(), 1, "exactly one IntroReady");
        self.intros[0].0
    }
}

/// One endpoint, its address, its static, its provider's counter and the
/// dial connection cores the application holds.
struct Node<S: Fx> {
    ep: Ep<S>,
    at: SocketAddr,
    pk: Pk<S>,
    counter: KemCounter,
    /// The dial cores minted here, held as the application would hold
    /// them; no attempt installs in these tests, so none is driven.
    _cores: Vec<Connection<S>>,
}

impl<S: Fx> Node<S> {
    fn new(t0: Instant, seed: [u8; 32], rng: [u8; 32], at: SocketAddr) -> Self {
        let identity = CountingKemIdentity::<S>::seeded(seed);
        let counter = identity.counter();
        let pk = identity.public_static().clone();
        let ep = Endpoint::new(t0, Config::default(), identity, rng);
        let mut n = Self {
            ep,
            at,
            pk,
            counter,
            _cores: Vec::new(),
        };
        let _ = n.after();
        n
    }

    /// Drain to the terminal `Timeout`, then take every KEM dial signal.
    fn after(&mut self) -> Out {
        let mut out = Out::new();
        let mut terminal = false;
        for _ in 0..100_000 {
            match self.ep.poll_output() {
                EndpointOutput::Timeout(_) => {
                    terminal = true;
                    break;
                }
                EndpointOutput::Transmit(t) => out.tx.push((t.to, t.data)),
                EndpointOutput::IntroReady(id, src) => out.intros.push((id, src)),
                EndpointOutput::ToConnection(..)
                | EndpointOutput::HandshakeFailed(..)
                | EndpointOutput::Replaced(_)
                | EndpointOutput::Contested(_) => {}
            }
        }
        assert!(terminal, "poll_output() did not reach the terminal Timeout");
        while self.ep.take_kem_dial_signal().is_some() {}
        out
    }

    /// Each frame from `from` at `now`, drained after each datagram.
    fn feed(&mut self, now: Instant, from: SocketAddr, frames: &[Vec<u8>]) -> Out {
        let mut out = Out::new();
        for f in frames {
            let _ = self.ep.handle_datagram(now, from, f);
            let o = self.after();
            out.tx.extend(o.tx);
            out.intros.extend(o.intros);
        }
        out
    }

    fn timeout(&mut self, now: Instant) -> Out {
        self.ep.handle_timeout(now);
        self.after()
    }

    /// A KEM dial (mint, then the first attempt); answers the dial and its
    /// first-attempt burst.
    fn dial(&mut self, now: Instant, to: &Node<S>) -> (ConnectionId, Vec<Vec<u8>>) {
        let (conn, core) = self
            .ep
            .mint_kem_pending(now, to.at, to.pk.clone(), S::psk())
            .expect("mint_kem_pending");
        let _ = self.after();
        self._cores.push(core);
        self.ep.start_attempt(now, conn);
        let out = self.after();
        assert!(!out.tx.is_empty(), "the first attempt is sent");
        assert!(
            out.tx.iter().all(|(t, _)| *t == to.at),
            "the burst goes to the dialled address"
        );
        (conn, out.data())
    }
}

/// A (seed [3; 32], rng [4; 32], at 10.7.0.2:7002) and B (seed [1; 32],
/// rng [2; 32], at 10.7.0.1:7001).
fn pair<S: Fx>(t0: Instant) -> (Node<S>, Node<S>) {
    let a = Node::<S>::new(t0, [3; 32], [4; 32], addr(2));
    let b = Node::<S>::new(t0, [1; 32], [2; 32], addr(1));
    (a, b)
}

/// The common start: A dials B (B's address is hinted at A), B dials A
/// (`bc`, its first-attempt `burst`), A's provider always faults.
/// `base` is A's decapsulation count before the first feed.
struct Hinted<S: Fx> {
    t0: Instant,
    a: Node<S>,
    b: Node<S>,
    bc: ConnectionId,
    burst: Vec<Vec<u8>>,
    base: u32,
}

impl<S: Fx> Hinted<S> {
    fn new() -> Self {
        let t0 = Instant::now();
        let (mut a, mut b) = pair::<S>(t0);
        let _ = a.dial(t0, &b);
        let (bc, burst) = b.dial(t0, &a);
        a.counter.fail_next_decaps(ALWAYS);
        let base = a.counter.decaps();
        Self {
            t0,
            a,
            b,
            bc,
            burst,
            base,
        }
    }

    /// B's burst, again, at `t0 + at_ms`.
    fn arrive(&mut self, at_ms: u64) -> Out {
        let (now, from) = (self.t0 + ms(at_ms), self.b.at);
        self.a.feed(now, from, &self.burst)
    }

    fn decaps(&self) -> u32 {
        self.a.counter.decaps() - self.base
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T1
// ═══════════════════════════════════════════════════════════════════════

/// Arrivals 1 to 3 of the same burst each decapsulate once and count; the
/// 4th makes no decapsulation, the entry is gone and the arrival is
/// dropped. Answers the id the first arrival surfaced.
fn four_arrivals<S: Fx>(h: &mut Hinted<S>) -> IntroId {
    let out = h.arrive(10);
    let id = out.one_intro();
    assert_eq!(out.intros[0].1, h.b.at, "IntroReady names B's address");
    assert!(out.tx.is_empty(), "arrival 1: no Transmit");
    assert_eq!(h.decaps(), 1, "arrival 1: one decapsulation");
    assert_eq!(h.a.ep.kem_decap_faults(id), 1, "arrival 1: count 1");

    for (k, at) in [(2u32, 20u64), (3, 30)] {
        let out = h.arrive(at);
        assert!(out.intros.is_empty(), "arrival {k}: no second surfacing");
        assert!(out.tx.is_empty(), "arrival {k}: no Transmit");
        assert_eq!(h.decaps(), k, "arrival {k}: one more decapsulation");
        assert_eq!(
            u32::from(h.a.ep.kem_decap_faults(id)),
            k,
            "arrival {k}: the same bytes add one"
        );
    }

    let out = h.arrive(40);
    assert_eq!(h.decaps(), 3, "arrival 4: no decapsulation past the bound");
    assert!(out.intros.is_empty(), "arrival 4: no IntroReady");
    assert!(out.tx.is_empty(), "arrival 4: no Transmit");
    assert_eq!(
        h.a.ep.intro_source(id),
        None,
        "arrival 4: the entry is discarded"
    );
    id
}

fn t1<S: Fx>() {
    let mut h = Hinted::<S>::new();
    let id = four_arrivals(&mut h);
    assert_eq!(
        h.a.ep.read_identity(h.t0 + ms(45), id).err(),
        Some(IntroError::Expired),
        "a handle to the discarded entry answers Expired"
    );
    assert_eq!(
        h.decaps(),
        3,
        "the read past the discard decapsulates nothing"
    );
}

/// The 4th identical hinted arrival, our provider faulting, makes no
/// decapsulation and discards the entry. PROVISIONAL (working call): pins
/// the discard at the bound.
///
/// Broken builds it separates: no bound on the eager path (decaps 4, the
/// entry present with count 4); a bound checked after the eager read
/// (decaps 4); a bound that drops the arrival but keeps the entry
/// (`intro_source` is `Some`), the alternative the working call did not
/// take; a bound at 2 (decaps 2 at arrival 3) or at 4 (decaps 4 at arrival
/// 4).
#[test]
fn the_fourth_identical_hinted_arrival_makes_no_decapsulation_and_discards_the_entry() {
    both!(t1);
}

// ═══════════════════════════════════════════════════════════════════════
// T2
// ═══════════════════════════════════════════════════════════════════════

fn t2<S: Fx>() {
    let mut h = Hinted::<S>::new();
    let id = four_arrivals(&mut h);
    let out = h.arrive(50);
    let id2 = out.one_intro();
    assert_ne!(id2, id, "a new entry, under a new id");
    assert_eq!(h.decaps(), 4, "arrival 5 decapsulates once");
    assert_eq!(
        h.a.ep.kem_decap_faults(id2),
        1,
        "the new entry's count starts at 1"
    );
    assert!(out.tx.is_empty(), "arrival 5: no Transmit");
}

/// After the discard, the same bytes from the same source park a new
/// entry with a fresh count. PROVISIONAL (working call): pins the discard
/// at the bound.
///
/// Broken builds it separates: a fix that remembers the discarded bytes
/// and drops them forever (decaps 3, no IntroReady); a fix that carries
/// the old row to the new id (count 4, so the next arrival would not
/// decapsulate).
#[test]
fn after_the_discard_the_same_bytes_park_a_new_entry() {
    both!(t2);
}

// ═══════════════════════════════════════════════════════════════════════
// T3
// ═══════════════════════════════════════════════════════════════════════

fn t3<S: Fx>() {
    let mut decaps = Vec::new();
    let mut surfaced = Vec::new();
    for n in 1..=8u64 {
        let mut h = Hinted::<S>::new();
        let mut intros = 0usize;
        for k in 1..=n {
            intros += h.arrive(10 * k).intros.len();
        }
        decaps.push(h.decaps());
        surfaced.push(intros);
    }
    assert_eq!(
        decaps,
        [1, 2, 3, 3, 4, 5, 6, 6],
        "decapsulations for 1..=8 identical hinted arrivals"
    );
    assert_eq!(
        surfaced,
        [1, 1, 1, 1, 2, 2, 2, 2],
        "IntroReady totals for 1..=8 identical hinted arrivals"
    );
}

/// Decapsulations and surfacings for one to eight identical hinted
/// arrivals, each on a fresh pair. PROVISIONAL (working call): pins the
/// discard at the bound.
///
/// Broken builds it separates: no bound (decaps 1 to 8, one surfacing
/// throughout); a bound that keeps the entry and drops the arrival (decaps
/// 1, 2, 3, 3, 3, 3, 3, 3); any bound not kept per entry and per message 1.
#[test]
fn decapsulations_for_one_to_eight_identical_hinted_arrivals() {
    both!(t3);
}

// ═══════════════════════════════════════════════════════════════════════
// T4
// ═══════════════════════════════════════════════════════════════════════

fn t4<S: Fx>() {
    let mut h = Hinted::<S>::new();
    let id = h.arrive(10).one_intro();
    let out = h.arrive(20);
    assert!(out.intros.is_empty(), "the second arrival refreshes");
    assert_eq!(h.a.ep.kem_decap_faults(id), 2, "two eager faults");
    assert_eq!(h.decaps(), 2, "two eager decapsulations");

    let t0 = h.t0;
    assert_eq!(
        h.a.ep.read_identity(t0 + ms(30), id).err(),
        Some(IntroError::Local),
        "read 1: our fault"
    );
    let _ = h.a.after();
    assert_eq!(h.decaps(), 3, "read 1 decapsulates once");
    assert_eq!(
        h.a.ep.kem_decap_faults(id),
        3,
        "read 1 is the third attempt"
    );

    assert_eq!(
        h.a.ep.read_identity(t0 + ms(40), id).err(),
        Some(IntroError::Local),
        "read 2: past the bound"
    );
    let _ = h.a.after();
    assert_eq!(h.decaps(), 3, "read 2 makes no decapsulation");
    assert_eq!(h.a.ep.intro_source(id), None, "read 2 discards the entry");

    assert_eq!(
        h.a.ep.read_identity(t0 + ms(50), id).err(),
        Some(IntroError::Expired),
        "read 3: the entry is gone"
    );
    let _ = h.a.after();
    assert_eq!(h.decaps(), 3, "read 3 makes no decapsulation");
}

/// Two eager faults, then the staged read: one count, so the staged read
/// has one attempt left, then discards.
///
/// Broken build it separates: an eager count kept apart from the staged
/// read's (the staged read would decapsulate three more times). Green
/// without the fix too: it guards the one shared row, not the defect.
#[test]
fn the_eager_and_staged_reads_share_one_count_eager_first() {
    both!(t4);
}

// ═══════════════════════════════════════════════════════════════════════
// T5
// ═══════════════════════════════════════════════════════════════════════

fn t5<S: Fx>() {
    let t0 = Instant::now();
    let (mut a, mut b) = pair::<S>(t0);
    // B dials A first: A is not dialling B, so B's address is not hinted
    // and the message 1 parks with no decapsulation.
    let (_, burst) = b.dial(t0, &a);
    let base = a.counter.decaps();
    let decaps = |a: &Node<S>| a.counter.decaps() - base;
    let out = a.feed(t0 + ms(10), b.at, &burst);
    let id = out.one_intro();
    assert_eq!(decaps(&a), 0, "parked unread: no decapsulation");

    a.counter.fail_next_decaps(ALWAYS);
    for at in [20u64, 30] {
        assert_eq!(
            a.ep.read_identity(t0 + ms(at), id).err(),
            Some(IntroError::Local),
            "a staged read on our faulting provider"
        );
        let _ = a.after();
    }
    assert_eq!(a.ep.kem_decap_faults(id), 2, "two staged faults");
    assert_eq!(decaps(&a), 2, "two staged decapsulations");

    // Now A dials B: B's address becomes hinted.
    let _ = a.dial(t0 + ms(40), &b);

    let out = a.feed(t0 + ms(50), b.at, &burst);
    assert_eq!(decaps(&a), 3, "eager arrival 1: the third attempt");
    assert_eq!(a.ep.kem_decap_faults(id), 3, "eager arrival 1: count 3");
    assert_eq!(a.ep.intro_source(id), Some(b.at), "eager arrival 1: kept");
    assert!(out.intros.is_empty(), "eager arrival 1: no IntroReady");

    let out = a.feed(t0 + ms(60), b.at, &burst);
    assert_eq!(decaps(&a), 3, "eager arrival 2: no decapsulation");
    assert_eq!(a.ep.intro_source(id), None, "eager arrival 2: discarded");
    assert!(out.intros.is_empty(), "eager arrival 2: no IntroReady");
    assert!(out.tx.is_empty(), "eager arrival 2: no Transmit");

    let out = a.feed(t0 + ms(70), b.at, &burst);
    assert_eq!(
        decaps(&a),
        4,
        "eager arrival 3: a new entry's first attempt"
    );
    let id2 = out.one_intro();
    assert_ne!(id2, id, "a new entry, under a new id");
}

/// Two staged faults, then hinted arrivals of the same bytes: the eager
/// path reads the same count, so one decapsulation is left, then the
/// entry goes.
///
/// Broken builds it separates: no bound on the eager path (decaps 4 at
/// eager arrival 2, the entry kept); an eager bound reading a row of its
/// own (decaps 4 at eager arrival 2). Its "discarded" and "a new entry"
/// assertions pin the discard at the bound, which is PROVISIONAL (working
/// call), as in the tests above.
#[test]
fn the_eager_and_staged_reads_share_one_count_staged_first() {
    both!(t5);
}

// ═══════════════════════════════════════════════════════════════════════
// T6
// ═══════════════════════════════════════════════════════════════════════

fn t6<S: Fx>() {
    let mut h = Hinted::<S>::new();
    let id = h.arrive(10).one_intro();
    let _ = h.arrive(20);
    let _ = h.arrive(30);
    assert_eq!(h.a.ep.kem_decap_faults(id), 3, "count 3 on the first bytes");
    assert_eq!(h.decaps(), 3, "three decapsulations on the first bytes");

    let d = h.b.ep.next_deadline().expect("B's retry is scheduled");
    let retry = h.b.timeout(d).data();
    assert_eq!(
        h.b.ep.kem_dial_attempts(h.bc),
        Some(2),
        "B's retry is a new attempt"
    );
    let from = h.b.at;

    let out = h.a.feed(d + ms(1), from, &retry);
    assert!(out.intros.is_empty(), "retry 1 refreshes the same entry");
    assert_eq!(h.decaps(), 4, "retry 1: the newer bytes decapsulate");
    assert_eq!(h.a.ep.kem_decap_faults(id), 1, "retry 1: count starts at 1");

    let _ = h.a.feed(d + ms(2), from, &retry);
    assert_eq!(h.decaps(), 5, "retry 2");
    assert_eq!(h.a.ep.kem_decap_faults(id), 2, "retry 2: count 2");

    let _ = h.a.feed(d + ms(3), from, &retry);
    assert_eq!(h.decaps(), 6, "retry 3");
    assert_eq!(h.a.ep.kem_decap_faults(id), 3, "retry 3: count 3");

    let out = h.a.feed(d + ms(4), from, &retry);
    assert_eq!(h.decaps(), 6, "retry 4: no decapsulation past the bound");
    assert_eq!(h.a.ep.intro_source(id), None, "retry 4: the entry is gone");
    assert!(out.intros.is_empty(), "retry 4: no IntroReady");
}

/// A distinct newer message 1 from the same source starts its count again
/// at 1, even when the entry's count for its old bytes is at the bound.
///
/// Broken builds it separates: a bound read on the entry's count whatever
/// its bytes (retry 1 dropped: decaps 3, the entry gone); no bound on the
/// eager path (retry 4: decaps 7, count 4). Its "the entry is gone"
/// assertion pins the discard at the bound, which is PROVISIONAL (working
/// call), as in the tests above.
#[test]
fn a_distinct_newer_message1_starts_again_at_one() {
    both!(t6);
}

// ═══════════════════════════════════════════════════════════════════════
// T7
// ═══════════════════════════════════════════════════════════════════════

fn t7<S: Fx>() {
    let capture = Capture::install();
    let mut h = Hinted::<S>::new();
    // Arrival k at t0 + 10k ms; `None`: no event at all.
    let expected = [Some("1"), Some("2"), Some("3"), None, Some("1")];
    for (k, attempt) in (1u64..).zip(expected) {
        capture.clear();
        let _ = h.arrive(10 * k);
        let io = capture.with_target("slither::io");
        let Some(attempt) = attempt else {
            assert!(io.is_empty(), "arrival {k}: no slither::io event: {io:?}");
            let policy = capture.with_target("slither::policy");
            assert!(
                policy.is_empty(),
                "arrival {k}: no slither::policy event: {policy:?}"
            );
            continue;
        };
        assert_eq!(io.len(), 1, "arrival {k}: exactly one slither::io event");
        let e = &io[0];
        assert_eq!(e.level, "WARN", "arrival {k}: WARN");
        assert_eq!(e.field("stage"), Some("read_msg1_intro"), "arrival {k}");
        assert_eq!(e.field("verb"), Some("handle_datagram"), "arrival {k}");
        assert_eq!(
            e.field("attempt"),
            Some(attempt),
            "arrival {k}: the attempt this fault counts as"
        );
    }
}

/// The eager fault's trace names the attempt it counts as (1, 2, 3), the
/// arrival at the bound traces nothing, and the new entry's first fault is
/// attempt 1 again. The "nothing at the bound" half is PROVISIONAL
/// (working call), as the discard is.
///
/// Broken builds it separates: no bound and a hard-coded attempt (attempt
/// "1" three times, and a WARN at arrival 4); a bound arm that traces.
#[test]
fn the_eager_fault_trace_names_its_attempt_and_the_bound_traces_nothing() {
    both!(t7);
}

// ═══════════════════════════════════════════════════════════════════════
// An unhinted arrival at a spent count
// ═══════════════════════════════════════════════════════════════════════

fn t8<S: Fx>() {
    let t0 = Instant::now();
    let (mut a, mut b) = pair::<S>(t0);
    // B dials A and A never dials B: B's address is not hinted at A
    // throughout, so every arrival below parks with no read.
    let (_, burst) = b.dial(t0, &a);
    let base = a.counter.decaps();
    let decaps = |a: &Node<S>| a.counter.decaps() - base;
    let out = a.feed(t0 + ms(10), b.at, &burst);
    let id = out.one_intro();
    assert_eq!(decaps(&a), 0, "parked unread: no decapsulation");

    a.counter.fail_next_decaps(ALWAYS);
    for (k, at) in [(1u32, 20u64), (2, 30), (3, 40)] {
        assert_eq!(
            a.ep.read_identity(t0 + ms(at), id).err(),
            Some(IntroError::Local),
            "staged read {k} on our faulting provider"
        );
        let _ = a.after();
        assert_eq!(decaps(&a), k, "staged read {k}: one decapsulation");
    }
    assert_eq!(a.ep.kem_decap_faults(id), 3, "three staged faults: count 3");
    assert_eq!(a.ep.intro_source(id), Some(b.at), "count 3: the entry kept");

    let out = a.feed(t0 + ms(50), b.at, &burst);
    assert_eq!(decaps(&a), 3, "the unhinted arrival makes no decapsulation");
    assert_eq!(
        a.ep.intro_source(id),
        Some(b.at),
        "the unhinted arrival leaves the entry in place"
    );
    assert_eq!(
        a.ep.kem_decap_faults(id),
        3,
        "the unhinted arrival leaves the count as it was"
    );
    assert!(out.intros.is_empty(), "the unhinted arrival: no IntroReady");
    assert!(out.tx.is_empty(), "the unhinted arrival: no Transmit");

    assert_eq!(
        a.ep.read_identity(t0 + ms(60), id).err(),
        Some(IntroError::Local),
        "the next staged read: past the bound"
    );
    let _ = a.after();
    assert_eq!(decaps(&a), 3, "the next staged read makes no decapsulation");
    assert_eq!(
        a.ep.intro_source(id),
        None,
        "the next staged read discards the entry"
    );

    assert_eq!(
        a.ep.read_identity(t0 + ms(70), id).err(),
        Some(IntroError::Expired),
        "then the entry is gone"
    );
    let _ = a.after();
    assert_eq!(
        decaps(&a),
        3,
        "the read past the discard decapsulates nothing"
    );
}

/// The bound is the eager read's alone: an unhinted arrival of the same
/// bytes, at an entry whose count three staged faults have spent, parks as
/// any unhinted arrival does. It makes no decapsulation and leaves the
/// entry and its count in place, so the next staged read, not the arrival,
/// meets the bound: `Local`, the entry discarded, then `Expired`.
///
/// Broken build it separates: the bound checked before the hint check (the
/// unhinted arrival discards the entry, so `intro_source` is `None` after
/// it and the next staged read answers `Expired`, not `Local`).
#[test]
fn an_unhinted_arrival_at_a_spent_count_leaves_the_entry_to_the_staged_read() {
    both!(t8);
}
