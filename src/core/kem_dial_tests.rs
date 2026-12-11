//! Acceptance tests of the KEM initiator dial (rulings 289, 293, 294, 297,
//! 299 and 300): fresh whole-message attempts on the doubling schedule,
//! reassembly of message 2 keyed on both indices, install at message 2 with
//! one bare PING, resolution only on a record that opens under the
//! attempt's keys, and two KEM core endpoints completing end to end.
//!
//! Written from the slice's acceptance contract, blind to the
//! implementation. Every test runs on both parameter sets: ML-KEM-768 with
//! ChaCha20-Poly1305 and BLAKE2b (no PSK), and ML-KEM-1024 with AES-256-GCM
//! and SHA-512 (a PSK). Expected values are literals, recomputed by hand
//! where they are sums:
//!
//! * `INIT_FRAG` datagrams 1190, 1190, 1189 B (768; 3 569 B) and 973, 973,
//!   973, 972, 972 B (1024; 4 863 B); `RESP_FRAG` datagrams 2 x 1131 B
//!   (768; 2 262 B) and 3 x 1083 B (1024; 3 249 B).
//! * The bare PING is one 31-byte datagram; the reply to it is 44 B.
//! * The dial's nominal attempt instants are 0, 1, 3, 7, 15, 31 and 63 s
//!   (intervals 1, 2, 4, 8, 16, 32, 64 s; their sum is 127 s), each later
//!   by at most 333 ms of jitter per interval. With the dialler's RNG seeded
//!   `[9; 32]` the attempts fall at 0.000, 1.290, 3.495, 7.541, 15.587,
//!   31.764 and 64.015 s and the dial times out at 128.101 s; seven bursts
//!   are 7 x 4 863 = 34 041 B (1024) and 7 x 3 569 = 24 983 B (768).
//! * An unanswered PING is resent at install + 0.250, 0.750, 1.750 and
//!   3.750 s, then every 2 s to 23.750 s (docs/spec/05-handshake-kem.md
//!   HK-4), and the attempt's session ends silently at install + 25 s.
//!
//! The cores are driven by hand: `t0` is read once per test and every later
//! instant is `t0` plus an explicit `Duration`, or a deadline a core
//! announced. Nothing sleeps. The dial is reached through
//! `mint_kem_pending` and `start_attempt`; the forwarding a shell would do
//! (an abandoned attempt's signal to its connection, the connection's
//! acknowledgement latch to the endpoint) is done here by hand.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use crate::config::Config;
use crate::constants;
use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::{
    ConnEvent, ConnOutput, Connection, ConnectionId, Disposition, Endpoint, EndpointOutput,
    Install, IntroId, Timestamp, ToEndpoint,
};
use crate::error::ConnectError;
use crate::identity::kem::SoftwareKemProvider;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::fragment::{chunk_offset, frame_init_frags, frame_resp_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{Channel, Handshake, HandshakeSteps, Mac1Key};
use crate::testutil::CountingIdentity;
use crate::testutil::kem::CountingKemProvider;

type DhId = CountingIdentity<crate::packet::ReferenceSuite>;
use crate::testutil::kem::CountingKemIdentity;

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

type Id<S> = CountingKemIdentity<S>;
type Ep<S> = Endpoint<Id<S>>;
type Conn<S> = Connection<S>;
type Prov = CountingKemProvider<SoftwareKemProvider>;

/// One parameter set's literals and its PSK.
trait Fx: KemHandshake {
    /// The `INIT_FRAG` datagram lengths, in `frag_index` order.
    const INIT: &'static [usize];
    /// The `RESP_FRAG` datagram lengths, in `frag_index` order.
    const RESP: &'static [usize];
    /// Noise message 2's length (the forged message 2 is this long).
    const L_MSG2: usize;
    /// The ephemeral ML-KEM encapsulation key, message 1's first field.
    const E_LEN: usize;
    /// Seven bursts: fragments and bytes.
    const SEVEN: (usize, usize);
    fn psk() -> <Self as Handshake>::Psk;
}

impl Fx for k768::Suite {
    const INIT: &'static [usize] = &[1190, 1190, 1189];
    const RESP: &'static [usize] = &[1131, 1131];
    const L_MSG2: usize = 2208;
    const E_LEN: usize = 1184;
    const SEVEN: (usize, usize) = (21, 24_983);
    fn psk() -> <Self as Handshake>::Psk {}
}

impl Fx for k1024p::Suite {
    const INIT: &'static [usize] = &[973, 973, 973, 972, 972];
    const RESP: &'static [usize] = &[1083, 1083, 1083];
    const L_MSG2: usize = 3168;
    const E_LEN: usize = 1568;
    const SEVEN: (usize, usize) = (35, 34_041);
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([7; 32])
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Fixture
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 0, a)), 6000 + u16::from(a))
}

/// `d` seconds, printed with three decimals.
fn secs3(d: Duration) -> String {
    format!("{:.3}", d.as_secs_f64())
}

const A_SEED: [u8; 32] = [3; 32];
const B_SEED: [u8; 32] = [1; 32];
const A_RNG: [u8; 32] = [4; 32];
const A_RNG_T1: [u8; 32] = [9; 32];
const B_RNG: [u8; 32] = [2; 32];

struct Pair<S: Fx> {
    t0: Instant,
    a: Ep<S>,
    b: Ep<S>,
    a_pk: Vec<u8>,
    b_pk: PublicKeyOf<Id<S>>,
}

fn pair_with<S: Fx>(t0: Instant, a_cfg: Config, a_rng: [u8; 32]) -> Pair<S> {
    let ia = Id::<S>::seeded(A_SEED);
    let ib = Id::<S>::seeded(B_SEED);
    let a_pk = ia.public_static().as_ref().to_vec();
    let b_pk = ib.public_static().clone();
    let mut a = Endpoint::new(t0, a_cfg, ia, a_rng);
    let mut b = Endpoint::new(t0, Config::default(), ib, B_RNG);
    let _ = drain(&mut a);
    let _ = drain(&mut b);
    Pair {
        t0,
        a,
        b,
        a_pk,
        b_pk,
    }
}

fn pair<S: Fx>(a_rng: [u8; 32]) -> Pair<S> {
    pair_with(Instant::now(), Config::default(), a_rng)
}

/// One endpoint drain, sorted by kind.
struct Drained<S: Fx> {
    tx: Vec<(SocketAddr, Vec<u8>)>,
    installs: Vec<(ConnectionId, Install<S>)>,
    failed: Vec<(ConnectionId, ConnectError)>,
    intros: Vec<(IntroId, SocketAddr)>,
    other: usize,
    deadline: Option<Instant>,
}

impl<S: Fx> Drained<S> {
    fn is_empty(&self) -> bool {
        self.tx.is_empty()
            && self.installs.is_empty()
            && self.failed.is_empty()
            && self.intros.is_empty()
            && self.other == 0
    }
    fn frames(&self) -> Vec<Vec<u8>> {
        self.tx.iter().map(|(_, d)| d.clone()).collect()
    }
}

fn drain<S: Fx>(ep: &mut Ep<S>) -> Drained<S> {
    let mut d = Drained {
        tx: Vec::new(),
        installs: Vec::new(),
        failed: Vec::new(),
        intros: Vec::new(),
        other: 0,
        deadline: None,
    };
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(t) => {
                d.deadline = t;
                return d;
            }
            EndpointOutput::Transmit(t) => d.tx.push((t.to, t.data)),
            EndpointOutput::ToConnection(c, i) => d.installs.push((c, i)),
            EndpointOutput::HandshakeFailed(c, e) => d.failed.push((c, e)),
            EndpointOutput::IntroReady(id, src) => d.intros.push((id, src)),
            _ => d.other += 1,
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

/// One connection drain: transmits, events, `ToEndpoint` count, deadline,
/// and whether the very first output was `Established`.
struct CDrained {
    tx: Vec<Vec<u8>>,
    events: Vec<ConnEvent>,
    to_ep: usize,
    deadline: Option<Instant>,
    first_is_established: bool,
}

impl CDrained {
    fn is_silent(&self) -> bool {
        self.tx.is_empty() && self.events.is_empty() && self.to_ep == 0
    }
    fn closed(&self) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, ConnEvent::Closed { .. }))
    }
}

fn drain_conn<S: Fx>(c: &mut Conn<S>) -> CDrained {
    let mut d = CDrained {
        tx: Vec::new(),
        events: Vec::new(),
        to_ep: 0,
        deadline: None,
        first_is_established: false,
    };
    let mut first = true;
    for _ in 0..100_000 {
        let out = c.poll_output();
        if first {
            d.first_is_established = matches!(out, ConnOutput::Event(ConnEvent::Established));
            first = false;
        }
        match out {
            ConnOutput::Timeout(t) => {
                d.deadline = t;
                return d;
            }
            ConnOutput::Transmit(t) => d.tx.push(t.data),
            ConnOutput::Event(e) => d.events.push(e),
            ConnOutput::ToEndpoint(_) => d.to_ep += 1,
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

fn lens(frames: &[Vec<u8>]) -> Vec<usize> {
    frames.iter().map(Vec::len).collect()
}

/// The dial: ruling 90's two halves, then the drain (the first burst).
fn dial<S: Fx>(p: &mut Pair<S>, now: Instant) -> (ConnectionId, Conn<S>, Drained<S>) {
    let (conn, c) =
        p.a.mint_kem_pending(now, addr(1), p.b_pk.clone(), S::psk())
            .expect("mint_kem_pending");
    p.a.start_attempt(now, conn);
    let d = drain(&mut p.a);
    assert!(d.tx.iter().all(|(to, _)| *to == addr(1)), "to B");
    (conn, c, d)
}

/// An `INIT_FRAG`'s sender index (the attempt's index).
fn init_index<S: Fx>(dgram: &[u8]) -> u32 {
    match classify_kem::<S>(dgram) {
        Some(KemInbound::InitFrag { header, .. }) => header.sender_index,
        _ => panic!("an INIT_FRAG"),
    }
}

/// A `RESP_FRAG`'s sender index (the responder's index).
fn resp_index<S: Fx>(dgram: &[u8]) -> u32 {
    match classify_kem::<S>(dgram) {
        Some(KemInbound::RespFrag { header, .. }) => header.sender_index,
        _ => panic!("a RESP_FRAG"),
    }
}

/// B parks a burst, reads, authenticates and answers it: message 2's
/// `RESP_FRAG`s.
fn respond<S: Fx>(b: &mut Ep<S>, now: Instant, frags: &[Vec<u8>]) -> Vec<Vec<u8>> {
    for f in frags {
        assert_eq!(b.handle_datagram(now, addr(2), f), Disposition::Done);
    }
    let d = drain(b);
    assert_eq!(d.intros.len(), 1, "one IntroReady at B");
    let (id, from) = d.intros[0];
    assert_eq!(from, addr(2));
    b.read_identity(now, id).expect("read_identity");
    b.authenticate(now, id, S::psk()).expect("authenticate");
    let _ = drain(b);
    b.answer_kem(now, id).expect("answer_kem");
    let d = drain(b);
    assert!(d.tx.iter().all(|(to, _)| *to == addr(2)));
    let frames = d.frames();
    assert_eq!(lens(&frames), S::RESP, "message 2's RESP_FRAGs");
    frames
}

/// One datagram to A's endpoint; every `Install` handed to `aconn`. The
/// disposition and the number of installs.
fn feed_a<S: Fx>(
    a: &mut Ep<S>,
    aconn: &mut Conn<S>,
    now: Instant,
    dgram: &[u8],
) -> (Disposition, usize) {
    let disp = a.handle_datagram(now, addr(1), dgram);
    let d = drain(a);
    let n = d.installs.len();
    for (_, install) in d.installs {
        aconn.handle_endpoint_event(now, install);
    }
    (disp, n)
}

/// A datagram for A's connection: endpoint first, then the connection.
fn to_a<S: Fx>(
    a: &mut Ep<S>,
    aconn: &mut Conn<S>,
    conn: ConnectionId,
    now: Instant,
    dgram: &[u8],
) -> Disposition {
    let disp = a.handle_datagram(now, addr(1), dgram);
    if disp == Disposition::ForConnection(conn) {
        aconn.handle_datagram(now, addr(1), dgram);
    }
    disp
}

/// The PING reaches B: B's confirmed connection.
fn ping_to_b<S: Fx>(b: &mut Ep<S>, now: Instant, ping: &[u8]) -> (ConnectionId, Conn<S>) {
    assert_eq!(b.handle_datagram(now, addr(2), ping), Disposition::Done);
    match b.take_kem_outcome() {
        Some(KemOutcome::Confirmed(id, born)) => (id, *born),
        _ => panic!("B confirms on the PING"),
    }
}

/// The burst is answered by B at `+40 ms`; A takes message 2 in order at
/// `+80 ms` (one Install, at the last fragment); the PING is drained.
/// (install instant, attempt index, PING, message 2).
fn answer_install<S: Fx>(
    p: &mut Pair<S>,
    aconn: &mut Conn<S>,
    at: Instant,
    burst: &[Vec<u8>],
) -> (Instant, u32, Vec<u8>, Vec<Vec<u8>>) {
    let msg2 = respond(&mut p.b, at + ms(40), burst);
    let install = at + ms(80);
    let mut installs = Vec::new();
    for f in &msg2 {
        let (disp, n) = feed_a(&mut p.a, aconn, install, f);
        assert_eq!(disp, Disposition::Done);
        installs.push(n);
    }
    let mut expect = vec![0; msg2.len()];
    *expect.last_mut().expect("fragments") = 1;
    assert_eq!(installs, expect, "Install only at the last fragment");
    let cd = drain_conn(aconn);
    assert_eq!(lens(&cd.tx), vec![31], "one bare PING at install");
    assert!(cd.events.is_empty(), "no event at install (no Established)");
    assert_eq!(cd.to_ep, 0);
    let idx = aconn.session().expect("installed").our_index;
    assert_eq!(idx, init_index::<S>(&burst[0]));
    (install, idx, cd.tx[0].clone(), msg2)
}

/// Fire A's next deadline, which must be a retry: (instant, burst).
fn retry<S: Fx>(p: &mut Pair<S>) -> (Instant, Vec<Vec<u8>>) {
    let at = p.a.next_deadline().expect("a retry is armed");
    p.a.handle_timeout(at);
    let d = drain(&mut p.a);
    assert!(d.failed.is_empty(), "no HandshakeFailed at a retry");
    let burst = d.frames();
    assert_eq!(lens(&burst), S::INIT, "a whole fresh burst");
    (at, burst)
}

/// Every attempt of an unanswered dial: (instant, burst, attempts after),
/// and the give-up (instant, verdict).
struct Unanswered {
    bursts: Vec<(Instant, Vec<Vec<u8>>, Option<usize>)>,
    gave_up: (Instant, ConnectError),
}

fn unanswered<S: Fx>(p: &mut Pair<S>) -> Unanswered {
    let t0 = p.t0;
    let (conn, _c, d) = dial(p, t0);
    let mut bursts = vec![(t0, d.frames(), p.a.kem_dial_attempts(conn))];
    let mut next = d.deadline;
    for _ in 0..100 {
        let at = next.expect("a deadline until the give-up");
        p.a.handle_timeout(at);
        let d = drain(&mut p.a);
        if !d.failed.is_empty() {
            assert_eq!(d.failed.len(), 1, "exactly one HandshakeFailed");
            assert!(d.tx.is_empty(), "no Transmit in the give-up's drain");
            assert_eq!(d.failed[0].0, conn);
            assert_eq!(d.deadline, None, "nothing armed after the give-up");
            return Unanswered {
                bursts,
                gave_up: (at, d.failed[0].1.clone()),
            };
        }
        if !d.tx.is_empty() {
            bursts.push((at, d.frames(), p.a.kem_dial_attempts(conn)));
        }
        next = d.deadline;
    }
    panic!("the dial never gave up");
}

/// Message 1 reassembled from a burst's chunks.
fn msg1_of<S: Fx>(burst: &[Vec<u8>]) -> Vec<u8> {
    let chunks: Vec<(usize, Vec<u8>)> = burst
        .iter()
        .map(|f| match classify_kem::<S>(f) {
            Some(KemInbound::InitFrag { header, chunk, .. }) => {
                (usize::from(header.frag_index), chunk.to_vec())
            }
            _ => panic!("an INIT_FRAG"),
        })
        .collect();
    let len: usize = chunks.iter().map(|(_, c)| c.len()).sum();
    let mut msg = vec![0u8; len];
    for (i, c) in chunks {
        let off = chunk_offset(len, burst.len(), i);
        msg[off..off + c.len()].copy_from_slice(&c);
    }
    msg
}

/// Message 2 reassembled from B's `RESP_FRAG`s.
fn msg2_of<S: Fx>(frags: &[Vec<u8>]) -> Vec<u8> {
    let mut msg = vec![0u8; S::L_MSG2];
    for f in frags {
        match classify_kem::<S>(f) {
            Some(KemInbound::RespFrag { header, chunk, .. }) => {
                let off = chunk_offset(S::L_MSG2, frags.len(), usize::from(header.frag_index));
                msg[off..off + chunk.len()].copy_from_slice(chunk);
            }
            _ => panic!("a RESP_FRAG"),
        }
    }
    msg
}

/// A forged message 2 (all `0x5a`), framed under `responder_index` to the
/// attempt `receiver_index`, mac1 under `key`: passes the gate and mac1
/// when `key` is A's, and fails `read_msg2`.
fn forged<S: Fx>(responder_index: u32, receiver_index: u32, key: &[u8]) -> Vec<Vec<u8>> {
    frame_resp_frags::<S>(
        responder_index,
        receiver_index,
        &vec![0x5a; S::L_MSG2],
        &Mac1Key::derive(key),
    )
    .expect("framed")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    A,
    B,
}

/// T14's exchange, carried to the acknowledgement, with its log.
struct E2e<S: Fx> {
    p: Pair<S>,
    conn: ConnectionId,
    aconn: Conn<S>,
    bid: ConnectionId,
    born: Conn<S>,
    install: Instant,
    /// Every datagram either side emitted: (instant, sender, bytes).
    log: Vec<(Instant, Side, Vec<u8>)>,
    /// Datagrams emitted and not yet delivered: (instant, sender, bytes).
    inflight: VecDeque<(Instant, Side, Vec<u8>)>,
    /// Closed events seen on either connection.
    closed: Vec<Side>,
}

/// T14: dial at t0; B answers at +40 ms; A takes message 2 at +80 ms in
/// reversed order and then a duplicate of it; the PING reaches B at +120
/// ms; B's reply reaches A at +160 ms and acknowledges. `strict` asserts A's
/// endpoint deadlines (off when the fixture parks other state on A).
fn e2e<S: Fx>(mut p: Pair<S>, strict: bool) -> E2e<S> {
    let t0 = p.t0;
    let mut log = Vec::new();
    let (conn, mut aconn, d0) = dial(&mut p, t0);
    let burst = d0.frames();
    assert_eq!(lens(&burst), S::INIT);
    for f in &burst {
        log.push((t0, Side::A, f.clone()));
    }
    let first_retry = d0.deadline.expect("the first retry is armed");
    assert!(first_retry >= t0 + ms(1_000) && first_retry <= t0 + ms(1_333));

    let msg2 = respond(&mut p.b, t0 + ms(40), &burst);
    for f in &msg2 {
        log.push((t0 + ms(40), Side::B, f.clone()));
    }

    // Reversed: the Install comes only with the last fragment fed.
    let install = t0 + ms(80);
    let mut counts = Vec::new();
    for f in msg2.iter().rev() {
        let (disp, n) = feed_a(&mut p.a, &mut aconn, install, f);
        assert_eq!(disp, Disposition::Done);
        counts.push(n);
    }
    let mut expect = vec![0; msg2.len()];
    *expect.last_mut().expect("fragments") = 1;
    assert_eq!(counts, expect, "one Install, at the last fragment fed");
    let a_index = aconn.session().expect("installed").our_index;
    assert_eq!(a_index, init_index::<S>(&burst[0]));
    assert_eq!(
        aconn.session().expect("installed").peer_index,
        resp_index::<S>(&msg2[0])
    );

    // A duplicate message 2 is dropped: no output at all.
    for f in &msg2 {
        assert_eq!(p.a.handle_datagram(install, addr(1), f), Disposition::Done);
        let d = drain(&mut p.a);
        assert!(d.is_empty(), "a duplicate message 2 is dropped");
        if strict {
            assert_eq!(d.deadline, Some(first_retry), "the retry stays armed");
        }
    }

    // At install: one bare PING, no event, nothing to the endpoint.
    let cd = drain_conn(&mut aconn);
    assert_eq!(lens(&cd.tx), vec![31], "one 31-byte datagram at install");
    assert_eq!(cd.tx[0][0], 0x03);
    assert!(cd.events.is_empty(), "no event at install (no Established)");
    assert_eq!(cd.to_ep, 0);
    let ping = cd.tx[0].clone();
    log.push((install, Side::A, ping.clone()));

    // The PING reaches B at +120 ms; B's reply is 44 B.
    let (bid, mut born) = ping_to_b(&mut p.b, t0 + ms(120), &ping);
    let bd = drain_conn(&mut born);
    assert_eq!(lens(&bd.tx), vec![44], "B's reply to the PING");
    assert_eq!(bd.tx[0][0], 0x03);
    for f in &bd.tx {
        log.push((t0 + ms(120), Side::B, f.clone()));
    }

    // B's reply reaches A at +160 ms: Established first, acknowledged.
    let at = t0 + ms(160);
    assert_eq!(
        to_a(&mut p.a, &mut aconn, conn, at, &bd.tx[0]),
        Disposition::ForConnection(conn)
    );
    let latched = aconn.take_kem_acknowledged();
    let cd = drain_conn(&mut aconn);
    assert!(
        cd.first_is_established,
        "Established is the call's first output"
    );
    assert_eq!(
        cd.events
            .iter()
            .filter(|e| matches!(e, ConnEvent::Established))
            .count(),
        1
    );
    assert_eq!(latched, Some(a_index));
    assert!(p.a.kem_acknowledged(at, conn, a_index));
    let d = drain(&mut p.a);
    assert!(d.is_empty());
    if strict {
        assert_eq!(d.deadline, None, "nothing armed once acknowledged");
    }
    assert_eq!(p.a.take_kem_dial_signal(), None, "no Abandon");
    assert!(aconn.is_established() && born.is_established());

    let mut inflight = VecDeque::new();
    for f in cd.tx {
        log.push((at, Side::A, f.clone()));
        inflight.push_back((at, Side::A, f));
    }
    E2e {
        p,
        conn,
        aconn,
        bid,
        born,
        install,
        log,
        inflight,
        closed: Vec::new(),
    }
}

impl<S: Fx> E2e<S> {
    /// Deliver one datagram at `at`; the receiver's outputs go in flight.
    fn deliver(&mut self, at: Instant, from: Side, dgram: &[u8]) {
        let (to_side, cd) = match from {
            Side::A => {
                let disp = self.p.b.handle_datagram(at, addr(2), dgram);
                assert!(drain(&mut self.p.b).tx.is_empty());
                if disp != Disposition::ForConnection(self.bid) {
                    return;
                }
                self.born.handle_datagram(at, addr(2), dgram);
                (Side::B, drain_conn(&mut self.born))
            }
            Side::B => {
                let disp = self.p.a.handle_datagram(at, addr(1), dgram);
                assert!(drain(&mut self.p.a).tx.is_empty());
                if disp != Disposition::ForConnection(self.conn) {
                    return;
                }
                self.aconn.handle_datagram(at, addr(1), dgram);
                (Side::A, drain_conn(&mut self.aconn))
            }
        };
        self.absorb(at, to_side, cd);
    }

    fn absorb(&mut self, at: Instant, side: Side, cd: CDrained) {
        if cd.closed() {
            self.closed.push(side);
        }
        for f in cd.tx {
            self.log.push((at, side, f.clone()));
            self.inflight.push_back((at, side, f));
        }
    }

    /// Both connections on their timers, every datagram delivered at the
    /// instant it is emitted, until `until` inclusive.
    fn run(&mut self, until: Instant) {
        for _ in 0..1_000_000 {
            if let Some((at, from, d)) = self.inflight.pop_front() {
                self.deliver(at, from, &d);
                continue;
            }
            let next = [
                self.aconn.next_deadline(),
                self.born.next_deadline(),
                self.p.a.next_deadline(),
                self.p.b.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(next) = next.filter(|n| *n <= until) else {
                return;
            };
            if self.aconn.next_deadline() == Some(next) {
                self.aconn.handle_timeout(next);
                let cd = drain_conn(&mut self.aconn);
                self.absorb(next, Side::A, cd);
            }
            if self.born.next_deadline() == Some(next) {
                self.born.handle_timeout(next);
                let cd = drain_conn(&mut self.born);
                self.absorb(next, Side::B, cd);
            }
            if self.p.a.next_deadline() == Some(next) {
                self.p.a.handle_timeout(next);
                assert!(drain(&mut self.p.a).tx.is_empty());
            }
            if self.p.b.next_deadline() == Some(next) {
                self.p.b.handle_timeout(next);
                assert!(drain(&mut self.p.b).tx.is_empty());
            }
        }
        panic!("the idle run did not settle");
    }
}

/// Advance an unanswered dial by `n` retries: the last (instant, burst).
fn retries<S: Fx>(p: &mut Pair<S>, n: usize) -> (Instant, Vec<Vec<u8>>) {
    let mut last = None;
    for _ in 0..n {
        last = Some(retry(p));
    }
    last.expect("n >= 1")
}

// ═══════════════════════════════════════════════════════════════════════
// T1  seven_attempts_on_the_doubling_schedule
// ═══════════════════════════════════════════════════════════════════════

fn t1<S: Fx>() {
    let mut p = pair::<S>(A_RNG_T1);
    let t0 = p.t0;
    let run = unanswered(&mut p);
    assert_eq!(run.bursts.len(), 7, "exactly seven attempts");
    let nominal_s = [0u64, 1, 3, 7, 15, 31, 63];
    for (k, (at, burst, attempts)) in run.bursts.iter().enumerate() {
        let since = *at - t0;
        let lo = Duration::from_secs(nominal_s[k]);
        let hi = lo + ms(333) * u32::try_from(k).expect("small");
        assert!(since >= lo && since <= hi, "burst {k} at {since:?}");
        assert_eq!(lens(burst), S::INIT, "burst {k}'s fragments");
        assert_eq!(*attempts, Some(k + 1), "attempts after burst {k}");
    }
    let printed: Vec<String> = run.bursts.iter().map(|(at, ..)| secs3(*at - t0)).collect();
    assert_eq!(
        printed,
        [
            "0.000", "1.290", "3.495", "7.541", "15.587", "31.764", "64.015"
        ]
    );
    assert_eq!(secs3(run.gave_up.0 - t0), "128.101");
    assert_eq!(run.gave_up.1, ConnectError::TimedOut);
    let frags: usize = run.bursts.iter().map(|(_, b, _)| b.len()).sum();
    let bytes: usize = run
        .bursts
        .iter()
        .flat_map(|(_, b, _)| b.iter().map(Vec::len))
        .sum();
    assert_eq!((frags, bytes), S::SEVEN);
    // Jitter: not every interval overshoots its nominal by the same amount.
    let over: Vec<Duration> = (0..6)
        .map(|i| {
            let gap = run.bursts[i + 1].0 - run.bursts[i].0;
            gap - Duration::from_secs(1 << i)
        })
        .collect();
    assert!(
        over.iter().any(|o| *o != over[0]),
        "the six overshoots differ (jitter is drawn per interval): {over:?}"
    );
}

#[test]
fn seven_attempts_on_the_doubling_schedule() {
    t1::<k768::Suite>();
    t1::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T2  timed_out_at_127_not_90_and_no_eighth_attempt
// ═══════════════════════════════════════════════════════════════════════

fn t2<S: Fx>() {
    let mut p = pair::<S>(A_RNG_T1);
    let t0 = p.t0;
    let (conn, _c, d) = dial(&mut p, t0);
    assert_eq!(d.tx.len(), S::INIT.len());
    // Serve every deadline before 90 s: six retries (the last at 64.015 s).
    let mut bursts = 1;
    while let Some(at) = p.a.next_deadline().filter(|at| *at < t0 + ms(90_000)) {
        p.a.handle_timeout(at);
        let d = drain(&mut p.a);
        assert!(d.failed.is_empty());
        if !d.tx.is_empty() {
            bursts += 1;
        }
    }
    assert_eq!(bursts, 7);
    // At 90 s (the DH give-up) and at 127 s + 1 s: nothing.
    for extra in [ms(90_000), ms(128_000)] {
        p.a.handle_timeout(t0 + extra);
        let d = drain(&mut p.a);
        assert!(d.failed.is_empty(), "no HandshakeFailed at {extra:?}");
        assert!(d.tx.is_empty());
        assert!(d.deadline.is_some(), "a deadline is still announced");
    }
    // The last announced deadline: exactly one TimedOut, no eighth burst.
    let last = p.a.next_deadline().expect("armed");
    assert_eq!(secs3(last - t0), "128.101");
    p.a.handle_timeout(last);
    let d = drain(&mut p.a);
    assert_eq!(d.failed, vec![(conn, ConnectError::TimedOut)]);
    assert!(d.tx.is_empty(), "no eighth attempt");
    assert_eq!(d.deadline, None);
    // The row is released.
    assert!(
        p.a.mint_kem_pending(last, addr(1), p.b_pk.clone(), S::psk())
            .is_ok()
    );

    // A late driver: after the first burst the next call is at 95 s.
    let mut p = pair::<S>(A_RNG_T1);
    let t0 = p.t0;
    let (conn, _c, _d) = dial(&mut p, t0);
    p.a.handle_timeout(t0 + ms(95_000));
    let d = drain(&mut p.a);
    assert!(d.failed.is_empty(), "no HandshakeFailed at 95 s");
    assert_eq!(lens(&d.frames()), S::INIT, "exactly one fresh burst");
    assert_eq!(p.a.kem_dial_attempts(conn), Some(2), "attempt 2");
}

#[test]
fn timed_out_at_127_not_90_and_no_eighth_attempt() {
    t2::<k768::Suite>();
    t2::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T3  retry_abandons_the_previous_attempt_completely
// ═══════════════════════════════════════════════════════════════════════

fn t3<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let (_install, old, ping, msg2) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    // The PING is not delivered. The retry fires.
    let (at, burst) = retry(&mut p);
    assert_ne!(init_index::<S>(&burst[0]), old);
    assert_eq!(
        p.a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: old
        })
    );
    assert_eq!(p.a.take_kem_dial_signal(), None);
    aconn.abandon_kem_attempt(old);
    let cd = drain_conn(&mut aconn);
    assert!(cd.is_silent(), "the abandon is silent");
    assert_eq!(cd.deadline, None);
    assert!(aconn.session().is_none());

    // (i) Attempt 1's message 2 again: nothing.
    for f in &msg2 {
        let (disp, n) = feed_a(&mut p.a, &mut aconn, at, f);
        assert_eq!(disp, Disposition::Done);
        assert_eq!(n, 0);
    }
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
    // (ii) The old PING confirms at B; B's reply no longer routes at A.
    let (_bid, mut born) = ping_to_b(&mut p.b, at, &ping);
    let reply = drain_conn(&mut born).tx;
    assert!(!reply.is_empty());
    for r in &reply {
        assert_eq!(p.a.handle_datagram(at, addr(1), r), Disposition::Done);
    }
    // (iii) The old index acknowledges nothing.
    assert!(!p.a.kem_acknowledged(at, conn, old));
    // (iv) aconn's timers to t0 + 30 s: nothing transmitted.
    while let Some(next) = aconn.next_deadline().filter(|n| *n <= t0 + ms(30_000)) {
        aconn.handle_timeout(next);
        assert!(drain_conn(&mut aconn).tx.is_empty());
    }
}

#[test]
fn retry_abandons_the_previous_attempt_completely() {
    t3::<k768::Suite>();
    t3::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T4  every_retry_is_fresh_beyond_the_header
// ═══════════════════════════════════════════════════════════════════════

fn t4<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (_conn, _c, d) = dial(&mut p, t0);
    let mut bursts = vec![d.frames()];
    bursts.push(retry(&mut p).1);
    bursts.push(retry(&mut p).1);
    let idx: Vec<u32> = bursts.iter().map(|b| init_index::<S>(&b[0])).collect();
    assert!(idx[0] != idx[1] && idx[1] != idx[2] && idx[0] != idx[2]);
    let es: Vec<Vec<u8>> = bursts
        .iter()
        .map(|b| msg1_of::<S>(b)[..S::E_LEN].to_vec())
        .collect();
    assert!(
        es[0] != es[1] && es[1] != es[2] && es[0] != es[2],
        "a fresh ephemeral every attempt"
    );
    // At B, the claimed timestamps strictly increase.
    let mut seen = Vec::new();
    for (k, b) in bursts.iter().enumerate() {
        let now = t0 + ms(100 * (k as u64 + 1));
        for f in b {
            assert_eq!(p.b.handle_datagram(now, addr(2), f), Disposition::Done);
        }
        let d = drain(&mut p.b);
        assert_eq!(d.intros.len(), 1);
        let id = d.intros[0].0;
        p.b.read_identity(now, id).expect("read_identity");
        let _ = drain(&mut p.b);
        seen.push(claimed_timestamp::<S>(&msg1_of::<S>(b)));
    }
    assert!(seen[0] < seen[1] && seen[1] < seen[2], "{seen:?}");
}

#[test]
fn every_retry_is_fresh_beyond_the_header() {
    t4::<k768::Suite>();
    t4::<k1024p::Suite>();
}

/// The timestamp message 1 claims, read as B reads it (B's identity, the
/// responder steps), since no endpoint accessor exposes it.
fn claimed_timestamp<S: Fx>(msg1: &[u8]) -> Timestamp {
    let (provider, key) = match Id::<S>::seeded(B_SEED).open() {
        Ok(opened) => opened,
        Err(e) => match e {},
    };
    let responder = <S as HandshakeSteps<Prov>>::responder(provider, constants::PROLOGUE, key)
        .expect("responder");
    let (_claimed, mid) =
        <S as HandshakeSteps<Prov>>::read_msg1_intro(responder, msg1).expect("read_msg1_intro");
    let (payload, _read) = <S as HandshakeSteps<Prov>>::complete(mid, &S::psk()).expect("complete");
    let payload = <S as Handshake>::payload_by_family(payload);
    Timestamp::decode(payload.unverified())
}

// ═══════════════════════════════════════════════════════════════════════
// T5  first_packet_is_one_bare_ping_never_re_set
// ═══════════════════════════════════════════════════════════════════════

fn t5<S: Fx>() {
    let mut e = e2e(pair::<S>(A_RNG), true);
    let install = e.install;
    let acked = e.p.t0 + ms(160);
    e.run(install + ms(90_000));
    let a_sent: Vec<&(Instant, Side, Vec<u8>)> =
        e.log.iter().filter(|(_, s, _)| *s == Side::A).collect();
    let pings: Vec<Instant> = a_sent
        .iter()
        .filter(|(_, _, d)| d.len() == 31)
        .map(|(at, ..)| *at)
        .collect();
    assert_eq!(
        pings,
        vec![install],
        "exactly one 31-byte datagram: the install PING"
    );
    let after: Vec<(String, usize, u8)> = a_sent
        .iter()
        .filter(|(at, ..)| *at >= acked)
        .map(|(at, _, d)| (secs3(*at - install), d.len(), d[0]))
        .collect();
    let mut expect = vec![("0.080".to_string(), 44, 0x03)];
    for k in 1..=9u64 {
        expect.push((format!("{k}0.000"), 30, 0x03));
    }
    assert_eq!(after, expect, "A's datagrams after the acknowledgement");
}

#[test]
fn first_packet_is_one_bare_ping_never_re_set() {
    t5::<k768::Suite>();
    t5::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T6  lost_ping_is_reprobed_within_the_attempt
// ═══════════════════════════════════════════════════════════════════════

fn t6<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, _d) = dial(&mut p, t0);
    let (at4, burst4) = retries(&mut p, 3);
    assert_eq!(p.a.kem_dial_attempts(conn), Some(4));
    let (install, idx, _lost_ping, _) = answer_install(&mut p, &mut aconn, at4, &burst4);
    let next_retry = p.a.next_deadline().expect("armed");
    // The first resend, 250 ms after install (docs/spec/05-handshake-kem.md
    // HK-4).
    assert_eq!(aconn.next_deadline(), Some(install + ms(250)));
    assert!(install + ms(250) < next_retry);
    aconn.handle_timeout(install + ms(250));
    let cd = drain_conn(&mut aconn);
    assert_eq!(lens(&cd.tx), vec![31], "the probe re-sends the PING");
    let now = install + ms(250);
    let (_bid, mut born) = ping_to_b(&mut p.b, now, &cd.tx[0]);
    let reply = drain_conn(&mut born).tx;
    for r in &reply {
        to_a(&mut p.a, &mut aconn, conn, now, r);
    }
    let cd = drain_conn(&mut aconn);
    assert!(cd.events.contains(&ConnEvent::Established));
    assert_eq!(aconn.take_kem_acknowledged(), Some(idx));
    assert!(p.a.kem_acknowledged(now, conn, idx));
    let d = drain(&mut p.a);
    assert_eq!(d.deadline, None, "no fifth burst remains armed");
    p.a.handle_timeout(next_retry);
    assert!(drain(&mut p.a).tx.is_empty());
}

#[test]
fn lost_ping_is_reprobed_within_the_attempt() {
    t6::<k768::Suite>();
    t6::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T7  any_opened_record_acknowledges
// ═══════════════════════════════════════════════════════════════════════

fn t7<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, _d) = dial(&mut p, t0);
    let (at6, burst6) = retries(&mut p, 5);
    assert_eq!(p.a.kem_dial_attempts(conn), Some(6));
    let (install, idx, ping, _) = answer_install(&mut p, &mut aconn, at6, &burst6);
    let seventh = p.a.next_deadline().expect("the seventh attempt is armed");
    let t_c = install + ms(40);
    let (_bid, mut born) = ping_to_b(&mut p.b, t_c, &ping);
    let mut b_log: Vec<(String, usize)> = drain_conn(&mut born)
        .tx
        .iter()
        .map(|d| (secs3(Duration::ZERO), d.len()))
        .collect();
    let mut keepalive = None;
    for _ in 0..10_000 {
        let next = [aconn.next_deadline(), born.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("a timer");
        if aconn.next_deadline() == Some(next) {
            aconn.handle_timeout(next);
            let cd = drain_conn(&mut aconn);
            assert!(cd.events.is_empty() && cd.to_ep == 0);
            // A's datagrams are all lost.
        }
        if born.next_deadline() == Some(next) {
            born.handle_timeout(next);
            for d in drain_conn(&mut born).tx {
                b_log.push((secs3(next - t_c), d.len()));
                if d.len() == 30 {
                    keepalive = Some((next, d));
                }
            }
        }
        if keepalive.is_some() {
            break;
        }
    }
    let (at, ka) = keepalive.expect("B's passive keepalive");
    assert_eq!(
        b_log,
        vec![
            ("0.000".to_string(), 44),
            ("1.024".to_string(), 39),
            ("3.072".to_string(), 39),
            ("7.168".to_string(), 39),
            ("10.000".to_string(), 30),
        ]
    );
    assert!(at < seventh, "before A's seventh attempt");
    assert_eq!(
        to_a(&mut p.a, &mut aconn, conn, at, &ka),
        Disposition::ForConnection(conn)
    );
    let latched = aconn.take_kem_acknowledged();
    let cd = drain_conn(&mut aconn);
    assert!(cd.first_is_established, "Established first");
    assert_eq!(latched, Some(idx));
    assert!(p.a.kem_acknowledged(at, conn, idx));
}

#[test]
fn any_opened_record_acknowledges() {
    t7::<k768::Suite>();
    t7::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T8  attempt_session_dies_at_install_plus_d_eff_dial_stays_pending
// ═══════════════════════════════════════════════════════════════════════

fn t8<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, _d) = dial(&mut p, t0);
    let (at6, burst6) = retries(&mut p, 5);
    let (install, idx, _lost, _) = answer_install(&mut p, &mut aconn, at6, &burst6);
    let end = install + ms(25_000);
    let mut probes = Vec::new();
    while let Some(next) = aconn.next_deadline().filter(|n| *n < end) {
        aconn.handle_timeout(next);
        let cd = drain_conn(&mut aconn);
        assert!(cd.events.is_empty() && cd.to_ep == 0);
        for _ in cd.tx {
            probes.push(secs3(next - install));
        }
    }
    assert_eq!(
        probes,
        [
            "0.250", "0.750", "1.750", "3.750", "5.750", "7.750", "9.750", "11.750", "13.750",
            "15.750", "17.750", "19.750", "21.750", "23.750"
        ]
    );
    assert_eq!(
        aconn.next_deadline(),
        Some(end),
        "the silent end at install + 25 s"
    );
    aconn.handle_timeout(end);
    let cd = drain_conn(&mut aconn);
    assert!(cd.is_silent(), "no Closed, no Retired, nothing sent");
    assert!(aconn.session().is_none());
    // A: the dial is still pending; the seventh attempt goes out.
    assert!(drain(&mut p.a).is_empty());
    let (_at7, burst7) = retry(&mut p);
    assert_ne!(init_index::<S>(&burst7[0]), idx);
    assert_eq!(
        p.a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: idx
        })
    );
    aconn.abandon_kem_attempt(idx);
    assert!(drain_conn(&mut aconn).is_silent());
}

#[test]
fn attempt_session_dies_at_install_plus_d_eff_dial_stays_pending() {
    t8::<k768::Suite>();
    t8::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T9  msg2_reassembly_keyed_on_both_indices
// ═══════════════════════════════════════════════════════════════════════

fn t9<S: Fx>(order: &[(char, usize)], installs: &[usize]) {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let burst = d.frames();
    let x = respond(&mut p.b, t0 + ms(40), &burst);
    let y = respond(&mut p.b, t0 + ms(41), &burst);
    let (xi, yi) = (resp_index::<S>(&x[0]), resp_index::<S>(&y[0]));
    assert_ne!(xi, yi, "B answered the duplicate under a new index");
    let mut counts = Vec::new();
    for (k, (who, i)) in order.iter().enumerate() {
        let f = if *who == 'X' { &x[*i] } else { &y[*i] };
        let now = t0 + ms(80 + k as u64);
        counts.push(feed_a(&mut p.a, &mut aconn, now, f).1);
    }
    assert_eq!(counts, installs);
    assert_eq!(aconn.session().expect("installed").peer_index, xi);
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
}

#[test]
fn msg2_reassembly_keyed_on_both_indices() {
    t9::<k768::Suite>(&[('X', 0), ('Y', 1), ('X', 1), ('Y', 0)], &[0, 0, 1, 0]);
    t9::<k1024p::Suite>(
        &[('X', 0), ('Y', 1), ('X', 1), ('Y', 2), ('X', 2), ('Y', 0)],
        &[0, 0, 0, 0, 1, 0],
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T10 first_complete_msg2_spends_the_attempt
// ═══════════════════════════════════════════════════════════════════════

fn t10<S: Fx>() {
    // (i) A forged complete message 2 first spends the attempt.
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let burst = d.frames();
    let ai = init_index::<S>(&burst[0]);
    let genuine = respond(&mut p.b, t0 + ms(40), &burst);
    let a_pk = p.a_pk.clone();
    for f in &forged::<S>(0x5a5a_0001, ai, &a_pk) {
        let (disp, n) = feed_a(&mut p.a, &mut aconn, t0 + ms(50), f);
        assert_eq!((disp, n), (Disposition::Done, 0));
    }
    assert_eq!(p.a.kem_dial_attempts(conn), Some(1), "the dial is pending");
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
    let (_, n) = feed_a(&mut p.a, &mut aconn, t0 + ms(80), &genuine[0]);
    assert_eq!(n, 0);
    assert_eq!(
        p.a.kem_dial_partials(conn),
        Some(0),
        "the spent attempt buffers nothing"
    );
    for f in &genuine[1..] {
        assert_eq!(feed_a(&mut p.a, &mut aconn, t0 + ms(80), f).1, 0);
    }
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
    assert!(aconn.session().is_none());
    let (at2, burst2) = retry(&mut p);
    answer_install(&mut p, &mut aconn, at2, &burst2);

    // (ii) A lone forged fragment spends nothing.
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (_conn, mut aconn, d) = dial(&mut p, t0);
    let burst = d.frames();
    let ai = init_index::<S>(&burst[0]);
    let genuine = respond(&mut p.b, t0 + ms(40), &burst);
    let lone = forged::<S>(0x5a5a_0002, ai, &p.a_pk.clone());
    assert_eq!(feed_a(&mut p.a, &mut aconn, t0 + ms(50), &lone[0]).1, 0);
    let n: usize = genuine
        .iter()
        .map(|f| feed_a(&mut p.a, &mut aconn, t0 + ms(80), f).1)
        .sum();
    assert_eq!(n, 1, "the genuine message 2 installs");
}

#[test]
fn first_complete_msg2_spends_the_attempt() {
    t10::<k768::Suite>();
    t10::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T11 stale_partials_discarded_at_retry
// ═══════════════════════════════════════════════════════════════════════

fn t11<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let msg2 = respond(&mut p.b, t0 + ms(40), &d.frames());
    let (last, head) = msg2.split_last().expect("fragments");
    for f in head {
        assert_eq!(feed_a(&mut p.a, &mut aconn, t0 + ms(80), f).1, 0);
    }
    assert_eq!(p.a.kem_dial_partials(conn), Some(1));
    let (at, _burst) = retry(&mut p);
    assert_eq!(p.a.kem_dial_partials(conn), Some(0), "cleared at the retry");
    let (disp, n) = feed_a(&mut p.a, &mut aconn, at, last);
    assert_eq!((disp, n), (Disposition::Done, 0));
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
}

#[test]
fn stale_partials_discarded_at_retry() {
    t11::<k768::Suite>();
    t11::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T12 second_connect_during_unacknowledged_dial_is_already_connected
// ═══════════════════════════════════════════════════════════════════════

fn refused<S: Fx>(p: &mut Pair<S>, now: Instant) {
    let r = p.a.mint_kem_pending(now, addr(1), p.b_pk.clone(), S::psk());
    assert!(matches!(r, Err(ConnectError::AlreadyConnected)));
    assert!(drain(&mut p.a).is_empty(), "no output");
}

fn t12<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    refused(&mut p, t0 + ms(1));
    let (install, idx, ping, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    refused(&mut p, install + ms(1));
    let (_bid, mut born) = ping_to_b(&mut p.b, install + ms(40), &ping);
    let now = install + ms(80);
    for r in drain_conn(&mut born).tx {
        to_a(&mut p.a, &mut aconn, conn, now, &r);
    }
    assert_eq!(aconn.take_kem_acknowledged(), Some(idx));
    assert!(p.a.kem_acknowledged(now, conn, idx));
    refused(&mut p, now + ms(1));

    // After a give-up the row is released.
    let mut p = pair::<S>(A_RNG);
    let run = unanswered(&mut p);
    assert_eq!(run.gave_up.1, ConnectError::TimedOut);
    assert!(
        p.a.mint_kem_pending(run.gave_up.0, addr(1), p.b_pk.clone(), S::psk())
            .is_ok()
    );
}

#[test]
fn second_connect_during_unacknowledged_dial_is_already_connected() {
    t12::<k768::Suite>();
    t12::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T13 no_initiator_timer_reads_a_responder_value
// ═══════════════════════════════════════════════════════════════════════

fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn t13<S: Fx>() {
    let mut p1 = pair_with::<S>(Instant::now(), Config::default(), A_RNG);
    let mut p2 = pair_with::<S>(p1.t0, Config::default(), A_RNG);
    p2.a.set_unconfirmed_limits(1, ms(1));
    let r1 = unanswered(&mut p1);
    let r2 = unanswered(&mut p2);
    let i1: Vec<Instant> = r1.bursts.iter().map(|b| b.0).collect();
    let i2: Vec<Instant> = r2.bursts.iter().map(|b| b.0).collect();
    assert_eq!(i1, i2, "identical burst instants");
    assert_eq!(r1.gave_up, r2.gave_up, "identical give-up");
}

#[test]
fn no_initiator_timer_reads_a_responder_value() {
    for (name, src) in [
        ("kem_dial.rs", include_str!("endpoint/kem_dial.rs")),
        (
            "resp_frag_table.rs",
            include_str!("endpoint/resp_frag_table.rs"),
        ),
    ] {
        let code = strip_line_comments(src);
        for token in [
            "UNCONFIRMED",
            "unconfirmed",
            "FRAG_PARTIAL_TTL",
            "FRAG_PARTIALS_PER_SOURCE",
            "FRAG_TABLE_CAP",
            "kem_responder",
            "self.kem.",
        ] {
            assert!(!code.contains(token), "{name} reads {token}");
        }
    }
    t13::<k768::Suite>();
    t13::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T14 kem_pair_completes_end_to_end_on_the_paused_clock
// ═══════════════════════════════════════════════════════════════════════

fn t14<S: Fx>() {
    let e = e2e(pair::<S>(A_RNG), true);
    let lens_of = |side: Side| -> Vec<usize> {
        e.log
            .iter()
            .filter(|(_, s, _)| *s == side)
            .map(|(_, _, d)| d.len())
            .collect()
    };
    let mut a_expect = S::INIT.to_vec();
    a_expect.extend([31, 44]);
    assert_eq!(lens_of(Side::A), a_expect);
    let mut b_expect = S::RESP.to_vec();
    b_expect.push(44);
    assert_eq!(lens_of(Side::B), b_expect);
}

#[test]
fn kem_pair_completes_end_to_end_on_the_paused_clock() {
    t14::<k768::Suite>();
    t14::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T15 kem_pair_emits_only_0x03_0x06_0x07_and_never_over_1200
// ═══════════════════════════════════════════════════════════════════════

fn t15<S: Fx>() {
    let mut e = e2e(pair::<S>(A_RNG), true);
    let until = e.install + ms(30_000);
    e.run(until);
    let mut all: Vec<Vec<u8>> = e.log.iter().map(|(_, _, d)| d.clone()).collect();
    let mut p = pair::<S>(A_RNG);
    let run = unanswered(&mut p);
    for (_, b, _) in &run.bursts {
        all.extend(b.iter().cloned());
    }
    let mut seen = [false; 3];
    for d in &all {
        assert!(d.len() <= 1200, "{} B", d.len());
        match d[0] {
            0x03 => seen[0] = true,
            0x06 => {
                seen[1] = true;
                assert!(S::INIT.contains(&d.len()));
            }
            0x07 => {
                seen[2] = true;
                assert!(S::RESP.contains(&d.len()));
            }
            t => panic!("type {t:#04x} on a KEM pair"),
        }
    }
    assert_eq!(seen, [true; 3]);
}

#[test]
fn kem_pair_emits_only_0x03_0x06_0x07_and_never_over_1200() {
    t15::<k768::Suite>();
    t15::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T16 dh_and_kem_endpoints_never_meet
// ═══════════════════════════════════════════════════════════════════════

fn t16<S: Fx>() {
    // A DH endpoint dials the KEM endpoint B.
    let t0 = Instant::now();
    let mut p = pair_with::<S>(t0, Config::default(), A_RNG);
    let dh_peer = *DhId::seeded([1; 32]).public_static();
    let mut dh = Endpoint::new(t0, Config::default(), DhId::seeded([3; 32]), A_RNG);
    let (conn, _c) = dh
        .mint_pending(t0, addr(1), dh_peer, ())
        .expect("mint_pending");
    dh.start_attempt(t0, conn);
    let mut now = t0;
    let failed = loop {
        let mut out = Vec::new();
        let mut verdict = None;
        loop {
            match dh.poll_output() {
                EndpointOutput::Timeout(t) => {
                    if verdict.is_none() {
                        now = t.expect("armed until the give-up");
                    }
                    break;
                }
                EndpointOutput::Transmit(t) => out.push(t.data),
                EndpointOutput::HandshakeFailed(c, e) => verdict = Some((c, e)),
                _ => {}
            }
        }
        for d in out {
            assert_eq!(p.b.handle_datagram(now, addr(2), &d), Disposition::Done);
            assert!(
                drain(&mut p.b).intros.is_empty(),
                "B never surfaces a DH message 1"
            );
        }
        if let Some(v) = verdict {
            break (now, v);
        }
        dh.handle_timeout(now);
    };
    assert_eq!(failed.1, (conn, ConnectError::TimedOut));
    assert_eq!(
        failed.0,
        t0 + ms(90_000),
        "the DH dial ends at exactly 90 s"
    );

    // The KEM A dials a DH endpoint.
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let mut dh_b = Endpoint::new(t0, Config::default(), DhId::seeded([1; 32]), B_RNG);
    let run = unanswered(&mut p);
    for (at, b, _) in &run.bursts {
        for f in b {
            assert_eq!(dh_b.handle_datagram(*at, addr(2), f), Disposition::Done);
            loop {
                match dh_b.poll_output() {
                    EndpointOutput::Timeout(_) => break,
                    EndpointOutput::IntroReady(..) => panic!("a DH endpoint surfaced a KEM dial"),
                    EndpointOutput::Transmit(_) => panic!("a DH endpoint answered"),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(run.gave_up.1, ConnectError::TimedOut);
    let at = run.gave_up.0 - t0;
    assert!(at >= ms(127_000) && at <= ms(129_331), "{at:?}");
}

#[test]
fn dh_and_kem_endpoints_never_meet() {
    t16::<k768::Suite>();
    t16::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T18 msg2_partials_are_bounded_per_attempt
// ═══════════════════════════════════════════════════════════════════════

/// A dial whose first attempt B answered: (pair, conn, aconn, attempt
/// index, B's message 2).
fn answered<S: Fx>() -> (Pair<S>, ConnectionId, Conn<S>, u32, Vec<Vec<u8>>) {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, aconn, d) = dial(&mut p, t0);
    let burst = d.frames();
    let ai = init_index::<S>(&burst[0]);
    let msg2 = respond(&mut p.b, t0 + ms(20), &burst);
    (p, conn, aconn, ai, msg2)
}

fn t18_i<S: Fx>() {
    let (mut p, conn, mut aconn, ai, y) = answered::<S>();
    let t = p.t0 + ms(80);
    let a_pk = p.a_pk.clone();
    let x = forged::<S>(0x0000_0a01, ai, &a_pk);
    let z = forged::<S>(0x0000_0a03, ai, &a_pk);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &x[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(1), &y[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(2), &z[0]).1, 0);
    assert_eq!(p.a.kem_dial_partials(conn), Some(2), "bounded at two");
    let n: usize = y[1..]
        .iter()
        .map(|f| feed_a(&mut p.a, &mut aconn, t + ms(3), f).1)
        .sum();
    assert_eq!(n, 1, "the genuine partial survived and completes");
}

fn t18_ii_iii() {
    type S = k1024p::Suite;
    // (ii) the least complete is evicted, though newer.
    let (mut p, conn, mut aconn, ai, x) = answered::<S>();
    let t = p.t0 + ms(80);
    let a_pk = p.a_pk.clone();
    let y = forged::<S>(0x0000_0b02, ai, &a_pk);
    let z = forged::<S>(0x0000_0b03, ai, &a_pk);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &x[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(1), &x[1]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(2), &y[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(3), &z[0]).1, 0);
    assert_eq!(p.a.kem_dial_partials(conn), Some(2));
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(4), &x[2]).1, 1);

    // (iii) the tie: equally complete, the one idle longest is evicted.
    let (mut p, conn, mut aconn, ai, x) = answered::<S>();
    let t = p.t0 + ms(80);
    let a_pk = p.a_pk.clone();
    let y = forged::<S>(0x0000_0c02, ai, &a_pk);
    let z = forged::<S>(0x0000_0c03, ai, &a_pk);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &x[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(1), &y[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(2), &y[1]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(3), &x[1]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(4), &z[0]).1, 0);
    assert_eq!(p.a.kem_dial_partials(conn), Some(2));
    assert_eq!(feed_a(&mut p.a, &mut aconn, t + ms(5), &x[2]).1, 1);
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
}

#[test]
fn msg2_partials_are_bounded_per_attempt() {
    t18_i::<k768::Suite>();
    t18_i::<k1024p::Suite>();
    t18_ii_iii();
}

// ═══════════════════════════════════════════════════════════════════════
// T19 a_msg2_partial_ages_out_within_an_attempt
// ═══════════════════════════════════════════════════════════════════════

/// Attempt 1 answered; f0 at `t0 + 40 ms` under the lifetime `ttl` (if
/// given); the rest at `t0 + 40 ms + rest`. Installs counted.
fn age_attempt1<S: Fx>(ttl: Option<Duration>, rest: Duration) -> usize {
    let (mut p, conn, mut aconn, _ai, msg2) = answered::<S>();
    if let Some(ttl) = ttl {
        assert!(p.a.kem_dial_set_partial_limits(conn, 2, ttl));
    }
    let t = p.t0 + ms(40);
    let mut n = feed_a(&mut p.a, &mut aconn, t, &msg2[0]).1;
    for f in &msg2[1..] {
        n += feed_a(&mut p.a, &mut aconn, t + rest, f).1;
    }
    n
}

/// Attempt 3 answered at its burst + 20 ms; fragment `i` at `t + at[i]`
/// with `t` = burst + 40 ms (defaults). Installs counted.
fn age_attempt3<S: Fx>(at: &[Duration]) -> usize {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, _d) = dial(&mut p, t0);
    let (b3, burst3) = retries(&mut p, 2);
    assert_eq!(p.a.kem_dial_attempts(conn), Some(3));
    let next = p.a.next_deadline().expect("armed");
    let msg2 = respond(&mut p.b, b3 + ms(20), &burst3);
    let t = b3 + ms(40);
    assert!(t + ms(2_000) < next, "inside the attempt's 4 s interval");
    msg2.iter()
        .zip(at)
        .map(|(f, d)| feed_a(&mut p.a, &mut aconn, t + *d, f).1)
        .sum()
}

fn t19<S: Fx>() {
    // (i) a set lifetime of 500 ms: 499 ms installs, 500 ms does not.
    assert_eq!(age_attempt1::<S>(Some(ms(500)), ms(499)), 1);
    assert_eq!(age_attempt1::<S>(Some(ms(500)), ms(500)), 0);
    // (ii) the default lifetime (2 s), on attempt 3.
    let n = S::RESP.len();
    let mut early = vec![ms(1_999); n];
    early[0] = Duration::ZERO;
    let mut late = vec![ms(2_000); n];
    late[0] = Duration::ZERO;
    assert_eq!(age_attempt3::<S>(&early), 1);
    assert_eq!(age_attempt3::<S>(&late), 0);
}

#[test]
fn a_msg2_partial_ages_out_within_an_attempt() {
    t19::<k768::Suite>();
    t19::<k1024p::Suite>();
    // (iii) 1024, defaults, attempt 3: counted from the FIRST fragment.
    assert_eq!(
        age_attempt3::<k1024p::Suite>(&[Duration::ZERO, ms(1_500), ms(2_000)]),
        0
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T20 msg2_partials_are_discarded_at_completion
// ═══════════════════════════════════════════════════════════════════════

fn t20<S: Fx>() {
    let (mut p, conn, mut aconn, ai, y) = answered::<S>();
    let t = p.t0 + ms(80);
    let x = forged::<S>(0x0000_0d01, ai, &p.a_pk.clone());
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &x[0]).1, 0);
    let n: usize = y
        .iter()
        .map(|f| feed_a(&mut p.a, &mut aconn, t + ms(1), f).1)
        .sum();
    assert_eq!(n, 1);
    assert_eq!(
        p.a.kem_dial_partials(conn),
        Some(0),
        "every partial discarded"
    );
}

#[test]
fn msg2_partials_are_discarded_at_completion() {
    t20::<k768::Suite>();
    t20::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T21 idle_kem_pair_survives_past_install_plus_d_eff
// ═══════════════════════════════════════════════════════════════════════

fn t21<S: Fx>() {
    let mut e = e2e(pair::<S>(A_RNG), true);
    let until = e.install + ms(90_000);
    e.run(until);
    assert!(
        e.closed.is_empty(),
        "no Closed on either side: {:?}",
        e.closed
    );
    assert!(e.aconn.is_established() && e.born.is_established());
    // Both sides kept talking past install + 25 s.
    for side in [Side::A, Side::B] {
        assert!(
            e.log
                .iter()
                .any(|(at, s, _)| *s == side && *at > e.install + ms(80_000)),
            "{side:?} still sends after install + 80 s"
        );
    }
}

#[test]
fn idle_kem_pair_survives_past_install_plus_d_eff() {
    t21::<k768::Suite>();
    t21::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T22 resp_frag_mac1_is_keyed_on_the_initiators_static
// ═══════════════════════════════════════════════════════════════════════

fn t22<S: Fx>() {
    let (mut p, conn, mut aconn, ai, msg2) = answered::<S>();
    let t = p.t0 + ms(80);
    // (i) Every INIT_FRAG A emits is keyed on B's static, not A's.
    let mut q = pair::<S>(A_RNG);
    let run_frames: Vec<Vec<u8>> = {
        let t0 = q.t0;
        let (_c, _a, d) = dial(&mut q, t0);
        let mut v = d.frames();
        v.extend(retry(&mut q).1);
        v
    };
    let kb = Mac1Key::derive(p.b_pk.as_ref());
    let ka = Mac1Key::derive(&p.a_pk);
    for f in &run_frames {
        match classify_kem::<S>(f) {
            Some(KemInbound::InitFrag { preimage, mac1, .. }) => {
                assert!(kb.verify(preimage, mac1), "keyed on the responder's static");
                assert!(!ka.verify(preimage, mac1));
            }
            _ => panic!("an INIT_FRAG"),
        }
    }
    // (ii) A RESP_FRAG keyed on B's static is dropped before the table.
    let bi = resp_index::<S>(&msg2[0]);
    let remac = frame_resp_frags::<S>(bi, ai, &msg2_of::<S>(&msg2), &kb).expect("framed");
    let (disp, n) = feed_a(&mut p.a, &mut aconn, t, &remac[0]);
    assert_eq!((disp, n), (Disposition::Done, 0));
    assert_eq!(p.a.kem_dial_partials(conn), Some(0));
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &msg2[0]).1, 0);
    assert_eq!(p.a.kem_dial_partials(conn), Some(1));
}

#[test]
fn resp_frag_mac1_is_keyed_on_the_initiators_static() {
    t22::<k768::Suite>();
    t22::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T23 a_cancelled_kem_dial_transmits_nothing
// ═══════════════════════════════════════════════════════════════════════

fn t23<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let (_install, idx, ping, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    let now = t0 + ms(100);
    p.a.handle_connection_event(now, conn, ToEndpoint::Retired { our_index: 0 });
    let d = drain(&mut p.a);
    assert!(
        d.tx.is_empty() && d.failed.is_empty(),
        "the cancel is silent"
    );
    assert_eq!(
        p.a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: idx
        })
    );
    aconn.abandon_kem_attempt(idx);
    assert!(drain_conn(&mut aconn).is_silent());
    let (_bid, mut born) = ping_to_b(&mut p.b, t0 + ms(120), &ping);
    for r in drain_conn(&mut born).tx {
        assert_eq!(
            p.a.handle_datagram(t0 + ms(160), addr(1), &r),
            Disposition::Done
        );
    }
    assert!(
        p.a.mint_kem_pending(t0 + ms(200), addr(1), p.b_pk.clone(), S::psk())
            .is_ok()
    );
}

#[test]
fn a_cancelled_kem_dial_transmits_nothing() {
    t23::<k768::Suite>();
    t23::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T24 kem_dial_completes_with_an_empty_bucket
// ═══════════════════════════════════════════════════════════════════════

fn t24<S: Fx>() {
    let t0 = Instant::now();
    let a_cfg = Config::new().with_intro_rate(0).with_intro_burst(1);
    let mut p = pair_with::<S>(t0, a_cfg, A_RNG);
    // Empty A's bucket with two complete, mac1-valid message 1s.
    let junk = vec![0x11u8; <S as Channel>::MSG1_LEN];
    let key = Mac1Key::derive(&p.a_pk);
    for (n, src) in [(1u32, 21u8), (2, 22)] {
        for f in frame_init_frags::<S>(n, &junk, &key).expect("framed") {
            assert_eq!(p.a.handle_datagram(t0, addr(src), &f), Disposition::Done);
        }
    }
    let _ = drain(&mut p.a);
    assert_eq!(p.a.intro_rate_drops(), 1, "A's bucket is empty");
    let e = e2e(p, false);
    assert_eq!(e.p.a.intro_rate_drops(), 1, "message 2 is never charged");
}

#[test]
fn kem_dial_completes_with_an_empty_bucket() {
    t24::<k768::Suite>();
    t24::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T25 a_loud_death_of_an_unacknowledged_attempt_keeps_the_dial_pending
// ═══════════════════════════════════════════════════════════════════════

fn t25<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, _d) = dial(&mut p, t0);
    let (at2, burst2) = retry(&mut p);
    let (install, idx, _lost, _) = answer_install(&mut p, &mut aconn, at2, &burst2);
    let next_retry = p.a.next_deadline().expect("armed");
    aconn.fail_next_seal();
    // The first resend, 250 ms after install (docs/spec/05-handshake-kem.md
    // HK-4).
    assert_eq!(aconn.next_deadline(), Some(install + ms(250)));
    assert!(install + ms(250) < next_retry);
    aconn.handle_timeout(install + ms(250));
    let cd = drain_conn(&mut aconn);
    assert!(cd.is_silent(), "no transmit, no Closed, no Retired");
    assert_eq!(cd.deadline, None);
    assert!(aconn.session().is_none());
    let d = drain(&mut p.a);
    assert!(d.is_empty());
    assert_eq!(d.deadline, Some(next_retry));
    let (_at3, _burst3) = retry(&mut p);
    assert_eq!(
        p.a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: idx
        })
    );
    aconn.abandon_kem_attempt(idx);
    assert!(drain_conn(&mut aconn).is_silent());
}

#[test]
fn a_loud_death_of_an_unacknowledged_attempt_keeps_the_dial_pending() {
    t25::<k768::Suite>();
    t25::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// T26 a_latch_forwarded_at_once_beats_the_retry
// ═══════════════════════════════════════════════════════════════════════

fn t26<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let first_retry = d.deadline.expect("armed");
    let (_install, idx, ping, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    let (_bid, mut born) = ping_to_b(&mut p.b, t0 + ms(120), &ping);
    let reply = drain_conn(&mut born).tx;
    let now = first_retry - ms(1);
    let mut acked = false;
    let mut first = None;
    for r in &reply {
        to_a(&mut p.a, &mut aconn, conn, now, r);
        if let Some(i) = aconn.take_kem_acknowledged() {
            assert_eq!(i, idx);
            assert!(p.a.kem_acknowledged(now, conn, i));
            acked = true;
        }
        if first.is_none() {
            first = Some(drain_conn(&mut aconn).first_is_established);
        }
    }
    assert!(acked, "the latch is set by the opening datagram");
    assert_eq!(first, Some(true), "Established first");
    let d = drain(&mut p.a);
    assert!(d.is_empty());
    assert_eq!(d.deadline, None);
    p.a.handle_timeout(first_retry);
    let d = drain(&mut p.a);
    assert!(d.is_empty(), "no burst at the old retry instant");
    assert_eq!(d.deadline, None);
    assert_eq!(p.a.take_kem_dial_signal(), None);
}

#[test]
fn a_latch_forwarded_at_once_beats_the_retry() {
    t26::<k768::Suite>();
    t26::<k1024p::Suite>();
}

// ═══════════════════════════════════════════════════════════════════════
// Further pins: each names the rule it holds the code to.
// ═══════════════════════════════════════════════════════════════════════

/// Ruling 297 item 1: only a record that opens under the attempt's session
/// keys acknowledges it. B's genuine reply with its last byte flipped
/// reaches the connection and acknowledges nothing; the genuine reply then
/// does.
fn forged_record_acknowledges_nothing<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let (_install, idx, ping, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    let (_bid, mut born) = ping_to_b(&mut p.b, t0 + ms(120), &ping);
    let reply = drain_conn(&mut born).tx;
    let mut bad = reply[0].clone();
    *bad.last_mut().expect("bytes") ^= 1;
    let now = t0 + ms(160);
    assert_eq!(
        to_a(&mut p.a, &mut aconn, conn, now, &bad),
        Disposition::ForConnection(conn)
    );
    assert_eq!(
        aconn.take_kem_acknowledged(),
        None,
        "a record that does not open acknowledges nothing"
    );
    assert!(
        !drain_conn(&mut aconn)
            .events
            .contains(&ConnEvent::Established)
    );
    to_a(&mut p.a, &mut aconn, conn, now, &reply[0]);
    assert_eq!(aconn.take_kem_acknowledged(), Some(idx));
}

#[test]
fn a_record_that_does_not_open_acknowledges_nothing() {
    forged_record_acknowledges_nothing::<k768::Suite>();
    forged_record_acknowledges_nothing::<k1024p::Suite>();
}

/// Ruling 297 RD3, with the abandon signal delivered late: attempt 1
/// installs, the retry abandons it, attempt 2 installs, and only then does
/// attempt 1's `Abandon` reach the connection. It names attempt 1, so it
/// drops nothing of attempt 2.
fn late_abandon_keeps_the_next_attempt<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    let (_i1, old, _ping1, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    let (at2, burst2) = retry(&mut p);
    let (_i2, new, _ping2, _) = answer_install(&mut p, &mut aconn, at2, &burst2);
    assert_ne!(old, new);
    assert_eq!(
        p.a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: old
        })
    );
    aconn.abandon_kem_attempt(old);
    assert!(drain_conn(&mut aconn).is_silent());
    assert_eq!(
        aconn.session().map(|s| s.our_index),
        Some(new),
        "a late abandon of attempt 1 leaves attempt 2 installed"
    );
}

#[test]
fn a_late_abandon_drops_nothing_of_the_next_attempt() {
    late_abandon_keeps_the_next_attempt::<k768::Suite>();
    late_abandon_keeps_the_next_attempt::<k1024p::Suite>();
}

/// The message-2 table counts a fragment once and keeps its first copy, as
/// the responder's table does under ruling 289's responder item 4: a
/// `RESP_FRAG` the network duplicated counts once, so the genuine message
/// 2 still completes and installs.
fn duplicated_resp_frag<S: Fx>() {
    let (mut p, _conn, mut aconn, _ai, msg2) = answered::<S>();
    let t = p.t0 + ms(80);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &msg2[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &msg2[0]).1, 0);
    let n: usize = msg2[1..]
        .iter()
        .map(|f| feed_a(&mut p.a, &mut aconn, t, f).1)
        .sum();
    assert_eq!(n, 1, "the genuine message 2 installs despite a duplicate");
}

#[test]
fn a_duplicated_resp_frag_spends_nothing() {
    duplicated_resp_frag::<k768::Suite>();
    duplicated_resp_frag::<k1024p::Suite>();
}

/// The first copy of a fragment wins in the message-2 table: a forged
/// fragment 0 under the same pair of indices, after the genuine one, does
/// not overwrite it.
fn first_copy_wins<S: Fx>() {
    let (mut p, _conn, mut aconn, ai, msg2) = answered::<S>();
    let t = p.t0 + ms(80);
    let bi = resp_index::<S>(&msg2[0]);
    let a_pk = p.a_pk.clone();
    let x = forged::<S>(bi, ai, &a_pk);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &msg2[0]).1, 0);
    assert_eq!(feed_a(&mut p.a, &mut aconn, t, &x[0]).1, 0);
    let n: usize = msg2[1..]
        .iter()
        .map(|f| feed_a(&mut p.a, &mut aconn, t, f).1)
        .sum();
    assert_eq!(n, 1, "the first copy of fragment 0 is kept");
}

#[test]
fn the_first_copy_of_a_resp_frag_wins() {
    first_copy_wins::<k768::Suite>();
    first_copy_wins::<k1024p::Suite>();
}

/// Ruling 297 item 6: after acknowledgement the connection is an ordinary
/// connection under §7.4. With B silent from then on, A's connection dies
/// loudly at its death clock: `Closed`, and one `Retired` for the endpoint.
fn acknowledged_session_dies_loudly<S: Fx>() {
    let mut e = e2e(pair::<S>(A_RNG), true);
    let mut closed = false;
    let mut to_ep = 0;
    for _ in 0..10_000 {
        let Some(next) = e.aconn.next_deadline() else {
            break;
        };
        e.aconn.handle_timeout(next);
        let cd = drain_conn(&mut e.aconn);
        closed |= cd.closed();
        to_ep += cd.to_ep;
        if closed {
            break;
        }
    }
    assert!(closed, "an acknowledged session's death emits Closed");
    assert_eq!(to_ep, 1, "and Retired");
}

#[test]
fn an_acknowledged_kem_session_dies_loudly() {
    acknowledged_session_dies_loudly::<k768::Suite>();
    acknowledged_session_dies_loudly::<k1024p::Suite>();
}

/// Ruling 299 item 2 with ruling 293: a forged complete message 2 spends
/// the attempt and installs nothing, so the endpoint routes nothing to the
/// connection on its index, and the retry has no session to abandon.
fn forged_msg2_installs_nothing<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (_conn, mut aconn, d) = dial(&mut p, t0);
    let burst = d.frames();
    let ai = init_index::<S>(&burst[0]);
    let a_pk = p.a_pk.clone();
    for f in &forged::<S>(0x5a5a_0001, ai, &a_pk) {
        assert_eq!(
            feed_a(&mut p.a, &mut aconn, t0 + ms(50), f),
            (Disposition::Done, 0)
        );
    }
    let (at, _burst2) = retry(&mut p);
    assert_eq!(
        p.a.take_kem_dial_signal(),
        None,
        "nothing was installed, nothing to abandon"
    );
    // A DATA datagram for attempt 1's index: the shape of B's last DATA
    // in a completed exchange, readdressed (receiver_index at bytes 2..6).
    let e = e2e(pair::<S>(A_RNG), false);
    let mut data = e
        .log
        .iter()
        .rev()
        .find(|(_, s, d)| *s == Side::B && d[0] == 0x03)
        .expect("a DATA")
        .2
        .clone();
    data[2..6].copy_from_slice(&ai.to_le_bytes());
    assert_eq!(
        p.a.handle_datagram(at, addr(1), &data),
        Disposition::Done,
        "the spent attempt's index routes nothing"
    );
}

#[test]
fn a_forged_msg2_leaves_no_route_and_nothing_to_abandon() {
    forged_msg2_installs_nothing::<k768::Suite>();
    forged_msg2_installs_nothing::<k1024p::Suite>();
}

/// Ruling 297 item 1 (a): the acknowledgement ends the dial. Its PENDING
/// row, which hints the dialled address, is promoted to LIVE and hints
/// nothing (the classical completion's `promote`), and the dial's state
/// is released.
fn acknowledgement_ends_the_dial<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, mut aconn, d) = dial(&mut p, t0);
    assert_eq!(
        p.a.hints(),
        vec![addr(1)],
        "a PENDING row hints its dialled address"
    );
    let (install, idx, ping, _) = answer_install(&mut p, &mut aconn, t0, &d.frames());
    assert_eq!(p.a.hints(), vec![addr(1)], "still PENDING at install");
    let (_bid, mut born) = ping_to_b(&mut p.b, install + ms(40), &ping);
    let now = install + ms(80);
    for r in drain_conn(&mut born).tx {
        to_a(&mut p.a, &mut aconn, conn, now, &r);
    }
    assert_eq!(aconn.take_kem_acknowledged(), Some(idx));
    assert!(p.a.kem_acknowledged(now, conn, idx));
    assert!(p.a.hints().is_empty(), "a LIVE row hints nothing");
    assert_eq!(p.a.kem_dial_attempts(conn), None, "dial state released");
    assert_eq!(p.a.kem_dial_partials(conn), None);
}

#[test]
fn the_acknowledgement_promotes_the_row_and_releases_the_dial() {
    acknowledgement_ends_the_dial::<k768::Suite>();
    acknowledgement_ends_the_dial::<k1024p::Suite>();
}

/// Ruling 297 item 3's schedule to the nanosecond, on T1's seed: each
/// attempt is its nominal instant plus the jitter drawn for every interval
/// before it, and the give-up falls exactly where an eighth attempt would.
/// T1 pins the same instants to the millisecond; this pins that no instant
/// is off by a nanosecond either way, and the draw's span: §5.5's
/// `U[0, RETRANSMIT_JITTER_MAX]` includes its maximum, so a draw is taken
/// modulo `RETRANSMIT_JITTER_MAX + 1 ns`.
fn schedule_instants<S: Fx>() -> Vec<String> {
    let mut p = pair::<S>(A_RNG_T1);
    let t0 = p.t0;
    let run = unanswered(&mut p);
    let mut v: Vec<String> = run
        .bursts
        .iter()
        .map(|(at, ..)| format!("{:?}", *at - t0))
        .collect();
    v.push(format!("{:?}", run.gave_up.0 - t0));
    v
}

#[test]
fn the_schedule_to_the_nanosecond() {
    let a = schedule_instants::<k768::Suite>();
    let b = schedule_instants::<k1024p::Suite>();
    assert_eq!(a, b, "the schedule does not depend on the parameter set");
    assert_eq!(
        a,
        [
            "0ns",
            "1.28952651s",
            "3.495054496s",
            "7.540642664s",
            "15.587055902s",
            "31.76425848s",
            "64.015034653s",
            "128.101414606s",
        ]
    );
}

/// Ruling 72's `ConnectError::Local` (the failure is ours, not the peer's)
/// on the KEM dial: a dial none of whose seven attempts reached the wire,
/// because our provider's every encapsulation fails, ends `Local`, not
/// `TimedOut`.
fn never_on_the_wire_ends_local<S: Fx>() {
    let t0 = Instant::now();
    let ia = Id::<S>::seeded(A_SEED);
    let counter = ia.counter();
    let mut a = Endpoint::new(t0, Config::default(), ia, A_RNG);
    let _ = drain(&mut a);
    let b_pk = Id::<S>::seeded(B_SEED).public_static().clone();
    counter.fail_next_encaps(1_000);
    let (conn, _c) = a
        .mint_kem_pending(t0, addr(1), b_pk, S::psk())
        .expect("mint");
    a.start_attempt(t0, conn);
    let mut d = drain(&mut a);
    for _ in 0..100 {
        assert!(d.tx.is_empty(), "no attempt reaches the wire");
        if !d.failed.is_empty() {
            assert_eq!(d.failed, vec![(conn, ConnectError::Local)]);
            return;
        }
        let at = d.deadline.expect("armed until the give-up");
        a.handle_timeout(at);
        d = drain(&mut a);
    }
    panic!("the dial never gave up");
}

#[test]
fn a_kem_dial_that_never_reached_the_wire_ends_local() {
    never_on_the_wire_ends_local::<k768::Suite>();
    never_on_the_wire_ends_local::<k1024p::Suite>();
}

/// The dialled attempt's session is installed in the initiator's role, so
/// its stream ids take the initiator's parity.
fn dialled_session_role<S: Fx>() {
    let e = e2e(pair::<S>(A_RNG), true);
    assert_eq!(e.aconn.role(), Some(crate::core::Role::Initiator));
}

#[test]
fn the_dialled_kem_session_is_the_initiators() {
    dialled_session_role::<k768::Suite>();
    dialled_session_role::<k1024p::Suite>();
}
