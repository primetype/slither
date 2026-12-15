//! KEM simultaneous open and replacement at the endpoint core: the
//! tie-break and every replacement act at the inbound session's
//! **confirmation**, never on its claim. Also covered: the guard check on
//! the internal route, the discards that depend on answer order, the
//! fault of an eager read, and how each ending is handled.
//!
//! Three rules recur under short labels (also in the test names and in
//! `kem_rd5_discard` and `kem_rd6_clear_row`): RD4 is the winner's refusal
//! to answer a message 1 that claims a static it is dialling, RD5 discards
//! the sessions answered for a peer when our current attempt reads a
//! message 2 from that peer, and RD6 acts at confirmation (the discards by
//! answer order, the replacement or cancel). The sections carry labels
//! (T3, N2 ...) that refer to each other within this file.
//!
//! # How they drive
//!
//! Two or three real core endpoints, back to back, driven by hand on
//! explicit instants (`t0` plus a literal `Duration`, or a deadline a core
//! announced through `next_deadline()`); nothing sleeps and no clock is
//! read after `t0`. The KEM dial is not reachable from the shell yet, so
//! these are core-level flows: the test is the wire, and loss, duplication,
//! reordering and holding of single datagrams are its own delivery choices.
//!
//! Every body runs on ML-KEM-768 (ChaCha20-Poly1305, BLAKE2b, no PSK) and
//! on ML-KEM-1024 (AES-256-GCM, SHA-512, PSK `[7; 32]`), except the one
//! test whose question only exists with a PSK.
//!
//! Which of the two statics is the smaller is never assumed: the winner of
//! the tie-break ("W") is the node whose public static sorts first by
//! bytes, the loser ("L") the other.
//!
//! The binding drain order is kept by construction: after **every**
//! endpoint call the endpoint is drained to its terminal `Timeout` and its
//! dial signals are taken, and an `Abandon` is delivered to the dial's
//! connection core (held by the node) before anything else touches it.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use crate::config::{Config, WallClock};
use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::endpoint::unconfirmed::NeverConfirmed;
use crate::core::{
    ConnEvent, ConnOutput, Connection, ConnectionId, Disposition, Endpoint, EndpointOutput,
    Install, IntroId, Role, Timestamp, ToEndpoint,
};
use crate::error::{AcceptError, AuthError, ConnectError, IntroError};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::fragment::frame_resp_frags;
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{Channel, Handshake, Mac1Key};
use crate::testutil::kem::{CountingKemIdentity, KemCounter};
use crate::testutil::{Capture, CapturedEvent};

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

/// The per-suite literals. Each value is a measured literal, written here
/// rather than read back from the crate.
trait Fx: KemHandshake {
    /// `RESP_FRAG`s per message 2.
    const RESP_N: usize;
    /// A connection born at a confirmation, before it is drained:
    /// `(sent, received)` of its anti-amplification budget. Received is
    /// message 1's canonical wire bytes plus the 31 B confirming PING;
    /// sent is message 2's wire bytes plus the 44 B reply.
    const BORN_BUDGET: (u64, u64);
    /// The parameter set's PSK.
    fn psk() -> <Self as Handshake>::Psk;
}
impl Fx for k768::Suite {
    const RESP_N: usize = 2;
    const BORN_BUDGET: (u64, u64) = (2306, 3600);
    fn psk() -> <Self as Handshake>::Psk {}
}
impl Fx for k1024p::Suite {
    const RESP_N: usize = 3;
    const BORN_BUDGET: (u64, u64) = (3293, 4894);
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

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

const NS: Duration = Duration::from_nanos(1);

/// `10.7.0.a:(7000 + a)`.
fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, a)), 7000 + u16::from(a))
}

/// A wall clock that never moves.
struct FrozenClock(Timestamp);
impl WallClock for FrozenClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

fn frozen(secs: u64) -> Config {
    Config::default().with_clock(Rc::new(FrozenClock(Timestamp::new(secs, 0))))
}

// ═══════════════════════════════════════════════════════════════════════
// Drains
// ═══════════════════════════════════════════════════════════════════════

/// Everything one or more endpoint calls produced, drained to `Timeout`,
/// plus the dial signals taken after them.
struct Out<S: Fx> {
    tx: Vec<(SocketAddr, Vec<u8>)>,
    installs: Vec<(ConnectionId, Install<S>)>,
    failed: Vec<(ConnectionId, ConnectError)>,
    intros: Vec<(IntroId, SocketAddr)>,
    replaced: Vec<ConnectionId>,
    contested: usize,
    signals: Vec<KemDialSignal>,
}

impl<S: Fx> Out<S> {
    fn new() -> Self {
        Self {
            tx: Vec::new(),
            installs: Vec::new(),
            failed: Vec::new(),
            intros: Vec::new(),
            replaced: Vec::new(),
            contested: 0,
            signals: Vec::new(),
        }
    }

    fn absorb(&mut self, other: Out<S>) {
        self.tx.extend(other.tx);
        self.installs.extend(other.installs);
        self.failed.extend(other.failed);
        self.intros.extend(other.intros);
        self.replaced.extend(other.replaced);
        self.contested += other.contested;
        self.signals.extend(other.signals);
    }

    fn data(&self) -> Vec<Vec<u8>> {
        self.tx.iter().map(|(_, d)| d.clone()).collect()
    }

    fn resp_count(&self) -> usize {
        resp_count::<S>(&self.data())
    }

    fn one_intro(&self) -> IntroId {
        assert_eq!(self.intros.len(), 1, "exactly one IntroReady");
        self.intros[0].0
    }
}

/// How many of `datagrams` are `RESP_FRAG`s.
fn resp_count<S: Fx>(datagrams: &[Vec<u8>]) -> usize {
    datagrams
        .iter()
        .filter(|d| matches!(classify_kem::<S>(d), Some(KemInbound::RespFrag { .. })))
        .count()
}

/// A connection core drained to its terminal `Timeout`.
struct ConnDrained {
    tx: Vec<Vec<u8>>,
    events: Vec<ConnEvent>,
    timeout: Option<Instant>,
}

fn drain_conn<S: Fx>(c: &mut Connection<S>) -> ConnDrained {
    let mut d = ConnDrained {
        tx: Vec::new(),
        events: Vec::new(),
        timeout: None,
    };
    for _ in 0..100_000 {
        match c.poll_output() {
            ConnOutput::Timeout(t) => {
                d.timeout = t;
                return d;
            }
            ConnOutput::Transmit(t) => d.tx.push(t.data),
            ConnOutput::Event(e) => d.events.push(e),
            ConnOutput::ToEndpoint(_) => {}
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

/// What a KEM endpoint queued outside `poll_output`.
enum Oc<S: Fx> {
    Confirmed(ConnectionId, Box<Connection<S>>),
    Never(ConnectionId, NeverConfirmed),
}

// ═══════════════════════════════════════════════════════════════════════
// Nodes
// ═══════════════════════════════════════════════════════════════════════

/// One endpoint, its address, its static, and the dial connection cores
/// the application holds.
struct Node<S: Fx> {
    ep: Ep<S>,
    at: SocketAddr,
    pk: Pk<S>,
    counter: KemCounter,
    conns: HashMap<ConnectionId, Connection<S>>,
    /// Every `Contested` this endpoint ever emitted.
    contested_total: usize,
}

impl<S: Fx> Node<S> {
    fn new(t0: Instant, seed: [u8; 32], rng: [u8; 32], at: SocketAddr, config: Config) -> Self {
        let identity = CountingKemIdentity::<S>::seeded(seed);
        let counter = identity.counter();
        let pk = identity.public_static().clone();
        let ep = Endpoint::new(t0, config, identity, rng);
        let mut n = Self {
            ep,
            at,
            pk,
            counter,
            conns: HashMap::new(),
            contested_total: 0,
        };
        let _ = n.after();
        n
    }

    fn key(&self) -> Vec<u8> {
        self.pk.as_ref().to_vec()
    }

    /// Drain to `Timeout`, take every dial signal, and deliver each
    /// `Abandon` to the dial's held core before anything else touches it.
    fn after(&mut self) -> Out<S> {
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
                EndpointOutput::ToConnection(conn, install) => out.installs.push((conn, install)),
                EndpointOutput::HandshakeFailed(conn, err) => out.failed.push((conn, err)),
                EndpointOutput::Replaced(conn) => out.replaced.push(conn),
                EndpointOutput::Contested(_) => out.contested += 1,
            }
        }
        assert!(terminal, "poll_output() did not reach the terminal Timeout");
        self.contested_total += out.contested;
        while let Some(signal) = self.ep.take_kem_dial_signal() {
            let KemDialSignal::Abandon { conn, our_index } = signal;
            if let Some(core) = self.conns.get_mut(&conn) {
                core.abandon_kem_attempt(our_index);
            }
            out.signals.push(signal);
        }
        out
    }

    /// Each frame, from `from`, at `now`; `after` once per datagram.
    fn feed(
        &mut self,
        now: Instant,
        from: SocketAddr,
        frames: &[Vec<u8>],
    ) -> (Vec<Disposition>, Out<S>) {
        let mut dispositions = Vec::new();
        let mut out = Out::new();
        for f in frames {
            dispositions.push(self.ep.handle_datagram(now, from, f));
            out.absorb(self.after());
        }
        (dispositions, out)
    }

    /// One datagram; its disposition and what it produced.
    fn feed1(&mut self, now: Instant, from: SocketAddr, frame: &[u8]) -> (Disposition, Out<S>) {
        let d = self.ep.handle_datagram(now, from, frame);
        (d, self.after())
    }

    /// A KEM dial (never `connect()`): mint, start the first attempt, and
    /// answer the burst. The dial's core is held by the node.
    fn dial_to(
        &mut self,
        now: Instant,
        to: SocketAddr,
        to_pk: Pk<S>,
        psk: <S as Handshake>::Psk,
    ) -> (ConnectionId, Vec<Vec<u8>>) {
        let (conn, core) = self
            .ep
            .mint_kem_pending(now, to, to_pk, psk)
            .expect("mint_kem_pending");
        let _ = self.after();
        self.conns.insert(conn, core);
        self.ep.start_attempt(now, conn);
        let out = self.after();
        assert!(!out.tx.is_empty(), "the first attempt is sent");
        assert!(
            out.tx.iter().all(|(t, _)| *t == to),
            "the burst goes to the dialled address"
        );
        (conn, out.data())
    }

    fn dial(&mut self, now: Instant, to: &Node<S>) -> (ConnectionId, Vec<Vec<u8>>) {
        self.dial_to(now, to.at, to.pk.clone(), S::psk())
    }

    /// The staged verbs on a parked chain: `read_identity` (Ok),
    /// `authenticate` (Ok) and the KEM final verb.
    fn stage(&mut self, now: Instant, id: IntroId) -> (Result<ConnectionId, AcceptError>, Out<S>) {
        let mut out = Out::new();
        self.ep.read_identity(now, id).expect("read_identity");
        out.absorb(self.after());
        self.ep
            .authenticate(now, id, S::psk())
            .expect("authenticate");
        out.absorb(self.after());
        let answered = self.ep.answer_kem(now, id);
        out.absorb(self.after());
        (answered, out)
    }

    /// The one `Install` (role Initiator) of `installs`, handed to the held
    /// core of `conn`; answers the one bare PING it sends.
    fn install_ping(
        &mut self,
        now: Instant,
        conn: ConnectionId,
        installs: Vec<(ConnectionId, Install<S>)>,
    ) -> Vec<u8> {
        assert_eq!(installs.len(), 1, "exactly one Install");
        let (to, install) = installs.into_iter().next().expect("one");
        assert_eq!(to, conn, "the Install names the dial");
        assert!(
            install.role == Role::Initiator,
            "an attempt installs as Initiator"
        );
        let core = self.conns.get_mut(&conn).expect("the dial's core is held");
        core.handle_endpoint_event(now, install);
        let d = drain_conn(core);
        assert_eq!(
            d.tx.len(),
            1,
            "exactly one transmit at install: the bare PING"
        );
        d.tx.into_iter().next().expect("the PING")
    }

    fn core(&mut self, conn: ConnectionId) -> &mut Connection<S> {
        self.conns.get_mut(&conn).expect("the dial's core is held")
    }

    fn installed_index(&self, conn: ConnectionId) -> u32 {
        self.conns
            .get(&conn)
            .and_then(|c| c.session())
            .expect("an attempt is installed")
            .our_index
    }

    fn outcome(&mut self) -> Option<Oc<S>> {
        match self.ep.take_kem_outcome()? {
            KemOutcome::Confirmed(conn, born) => Some(Oc::Confirmed(conn, born)),
            KemOutcome::NeverConfirmed(conn, cause) => Some(Oc::Never(conn, cause)),
        }
    }

    fn confirmed(&mut self) -> (ConnectionId, Connection<S>) {
        match self.outcome() {
            Some(Oc::Confirmed(conn, born)) => (conn, *born),
            Some(Oc::Never(conn, cause)) => {
                panic!("expected Confirmed, got NeverConfirmed({conn:?}, {cause:?})")
            }
            None => panic!("expected Confirmed, got no outcome"),
        }
    }

    fn never(&mut self) -> (ConnectionId, NeverConfirmed) {
        match self.outcome() {
            Some(Oc::Never(conn, cause)) => (conn, cause),
            Some(Oc::Confirmed(conn, _)) => {
                panic!("expected NeverConfirmed, got Confirmed({conn:?})")
            }
            None => panic!("expected NeverConfirmed, got no outcome"),
        }
    }

    fn no_outcome(&mut self, why: &str) {
        match self.outcome() {
            None => {}
            Some(Oc::Confirmed(conn, _)) => panic!("{why}: unexpected Confirmed({conn:?})"),
            Some(Oc::Never(conn, cause)) => {
                panic!("{why}: unexpected NeverConfirmed({conn:?}, {cause:?})")
            }
        }
    }

    /// The application drops a dial's connection (`Retired`), and the core
    /// with it.
    fn retire(&mut self, now: Instant, conn: ConnectionId, our_index: u32) -> Out<S> {
        self.ep
            .handle_connection_event(now, conn, ToEndpoint::Retired { our_index });
        let out = self.after();
        self.conns.remove(&conn);
        out
    }

    fn timeout(&mut self, now: Instant) -> Out<S> {
        self.ep.handle_timeout(now);
        self.after()
    }
}

/// The [3; 32] node at addr(2) (rng [4; 32]) and the [1; 32] node at
/// addr(1) (rng [2; 32]), as (winner, loser): the winner is the node whose
/// static is the smaller by bytes.
fn wl<S: Fx>(t0: Instant) -> (Node<S>, Node<S>) {
    let one = Node::<S>::new(t0, [1; 32], [2; 32], addr(1), Config::default());
    let three = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    if one.key() < three.key() {
        (one, three)
    } else {
        (three, one)
    }
}

/// The seed of a node built by `wl`, read from its address.
fn seed_of<S: Fx>(n: &Node<S>) -> [u8; 32] {
    if n.at == addr(1) { [1; 32] } else { [3; 32] }
}

/// `born`'s transmits, each to `dialler` from `from` at `now`: each routes
/// to `dial` and is fed to its held core, which latches the
/// acknowledgement and reports `Established` exactly once; the endpoint
/// then resolves the dial. Answers the transmits.
fn acknowledge<S: Fx>(
    born: &mut Connection<S>,
    from: SocketAddr,
    now: Instant,
    dialler: &mut Node<S>,
    dial: ConnectionId,
) -> Vec<Vec<u8>> {
    let born_tx = drain_conn(born).tx;
    assert!(!born_tx.is_empty(), "the born connection answers the PING");
    let mut events = Vec::new();
    for d in &born_tx {
        let (disp, _) = dialler.feed1(now, from, d);
        assert_eq!(disp, Disposition::ForConnection(dial), "routes to the dial");
        let core = dialler.core(dial);
        core.handle_datagram(now, from, d);
        events.extend(drain_conn(core).events);
    }
    let established = events
        .iter()
        .filter(|e| matches!(e, ConnEvent::Established))
        .count();
    assert_eq!(established, 1, "exactly one Established");
    let idx = dialler
        .core(dial)
        .take_kem_acknowledged()
        .expect("the dial's core latched an acknowledgement");
    assert!(
        dialler.ep.kem_acknowledged(now, dial, idx),
        "the acknowledgement resolves the dial"
    );
    let _ = dialler.after();
    born_tx
}

/// `(our, peer)` of `a` equals `(peer, our)` of `b`.
fn mirrored<S: Fx>(a: &Connection<S>, b: &Connection<S>) {
    let a = a.session().expect("a session");
    let b = b.session().expect("a session");
    assert_eq!(
        (a.our_index, a.peer_index),
        (b.peer_index, b.our_index),
        "the two ends hold one session"
    );
}

/// The `slither::policy` events named `name`.
fn policy(capture: &Capture, name: &str) -> Vec<CapturedEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.target == "slither::policy" && e.field("event") == Some(name))
        .collect()
}

/// The causes of every internal-route ending traced so far.
fn internal_endings(capture: &Capture) -> Vec<String> {
    policy(capture, "kem_internal_unconfirmed_ended")
        .iter()
        .map(|e| {
            assert_eq!(e.level, "DEBUG", "an internal ending is traced at DEBUG");
            e.field("cause").expect("a cause field").to_owned()
        })
        .collect()
}

/// The sender index of a burst's first `INIT_FRAG`.
fn sender_index<S: Fx>(burst: &[Vec<u8>]) -> u32 {
    match classify_kem::<S>(&burst[0]) {
        Some(KemInbound::InitFrag { header, .. }) => header.sender_index,
        _ => panic!("a burst starts with an INIT_FRAG"),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The crossing: W and L dial each other at t0
// ═══════════════════════════════════════════════════════════════════════

struct X<S: Fx> {
    t0: Instant,
    w: Node<S>,
    l: Node<S>,
    wc: ConnectionId,
    lc: ConnectionId,
    wburst: Vec<Vec<u8>>,
    lburst: Vec<Vec<u8>>,
}

fn crossing<S: Fx>() -> X<S> {
    crossing_with::<S>(|_| {})
}

/// `crossing`, with `before` applied to L before either dial.
fn crossing_with<S: Fx>(before: impl FnOnce(&mut Node<S>)) -> X<S> {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    before(&mut l);
    let (wc, wburst) = w.dial(t0, &l);
    let (lc, lburst) = l.dial(t0, &w);
    X {
        t0,
        w,
        l,
        wc,
        lc,
        wburst,
        lburst,
    }
}

impl<S: Fx> X<S> {
    /// Step 1: L's message 1 reaches W (hinted, W pending, W the winner):
    /// one eager decapsulation, then nothing at all.
    fn step1(&mut self) {
        let before = self.w.counter.decaps();
        let (_, out) = self.w.feed(self.t0 + ms(10), self.l.at, &self.lburst);
        assert_eq!(out.resp_count(), 0, "the winner sends no message 2");
        assert!(out.tx.is_empty(), "the winner transmits nothing");
        assert!(
            out.intros.is_empty(),
            "no IntroReady: the claim was read eagerly"
        );
        assert!(out.failed.is_empty(), "no HandshakeFailed");
        assert_eq!(
            self.w.counter.decaps(),
            before + 1,
            "one eager decapsulation"
        );
        assert_eq!(self.w.ep.unconfirmed().len(), 0);
        assert_eq!(
            self.w.ep.greatest(&self.l.key()),
            None,
            "no winner-side record"
        );
        self.w.no_outcome("the winner queues nothing");
    }

    /// Step 2: W's message 1 reaches L (hinted, L pending, L the loser): L
    /// answers on the internal route and keeps its dial. Answers message 2.
    fn step2(&mut self) -> Vec<Vec<u8>> {
        let (_, out) = self.l.feed(self.t0 + ms(10), self.w.at, &self.wburst);
        assert_eq!(out.resp_count(), S::RESP_N, "the loser answers once");
        assert!(
            out.tx.iter().all(|(to, _)| *to == self.w.at),
            "message 2 goes to message 1's source"
        );
        assert!(out.intros.is_empty(), "no IntroReady");
        assert!(
            out.failed.is_empty(),
            "no HandshakeFailed: the dial is kept"
        );
        assert!(out.installs.is_empty(), "no ToConnection");
        assert_eq!(self.l.ep.unconfirmed().len(), 1);
        out.data()
    }

    /// Step 3: message 2 reaches W at t0+20 ms: W's attempt installs and
    /// sends its PING, which is answered.
    fn step3(&mut self, msg2: &[Vec<u8>]) -> Vec<u8> {
        let now = self.t0 + ms(20);
        let (_, out) = self.w.feed(now, self.l.at, msg2);
        self.w.install_ping(now, self.wc, out.installs)
    }

    /// Step 4: the PING reaches L at t0+30 ms: the internal-route session
    /// confirms into L's dial, under the dial's id.
    fn step4(&mut self, ping: &[u8]) -> Connection<S> {
        let (disp, out) = self.l.feed1(self.t0 + ms(30), self.w.at, ping);
        assert_eq!(disp, Disposition::Done);
        assert!(out.failed.is_empty(), "no HandshakeFailed");
        assert!(out.replaced.is_empty(), "no Replaced");
        assert_eq!(out.contested, 0, "no Contested");
        let (conn, born) = self.l.confirmed();
        assert_eq!(conn, self.lc, "confirmed under the DIAL's id");
        self.l.no_outcome("one outcome per confirmation");
        assert_eq!(
            self.l.ep.kem_dial_attempts(self.lc),
            None,
            "the dial has ended"
        );
        assert!(
            matches!(self.l.ep.replacement_basis(&self.w.key()), Some(Some(_))),
            "a LIVE row written at a KEM confirmation"
        );
        assert!(
            out.signals.is_empty(),
            "no KemDialSignal: no attempt was installed"
        );
        assert_eq!(self.l.ep.guard_pins(&self.w.key()), 1);
        assert!(self.l.ep.hints().is_empty(), "no hint left");
        born
    }

    /// Step 5: the born connection's reply reaches W at t0+40 ms and
    /// resolves W's dial.
    fn step5(&mut self, born: &mut Connection<S>) {
        let _ = acknowledge(born, self.l.at, self.t0 + ms(40), &mut self.w, self.wc);
        assert_eq!(
            self.w.ep.replacement_basis(&self.l.key()),
            Some(None),
            "a dialled LIVE row"
        );
    }

    /// Steps 1 to 4; answers the born connection.
    fn through4(&mut self) -> Connection<S> {
        self.step1();
        let msg2 = self.step2();
        let ping = self.step3(&msg2);
        self.step4(&ping)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T1
// ═══════════════════════════════════════════════════════════════════════

fn winner_never_answers<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let mut born = x.step4(&ping);
    x.step5(&mut born);
    let wconn = x.w.conns.get(&x.wc).expect("held");
    mirrored(wconn, &born);
}

#[test]
fn winner_never_answers_the_losers_msg1() {
    both!(winner_never_answers);
}

// ═══════════════════════════════════════════════════════════════════════
// T2
// ═══════════════════════════════════════════════════════════════════════

fn loser_keeps_dial<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let wk = x.w.key();
    let a = x.l.ep.kem_dial_attempts(x.lc);
    assert_eq!(a, Some(1));
    let d = x.l.ep.next_deadline().expect("the first retry is armed");
    let p = x.l.ep.guard_pins(&wk);
    let h = x.l.ep.hints();
    assert!(h.contains(&x.w.at), "the dialled address is a hint");

    // The loser's answer.
    let (_, out) = x.l.feed(x.t0 + ms(10), x.w.at, &x.wburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    assert_eq!(x.l.ep.kem_dial_attempts(x.lc), a, "the attempt is kept");
    assert_eq!(x.l.ep.next_deadline(), Some(d), "the schedule is kept");
    assert_eq!(x.l.ep.replacement_basis(&wk), Some(None), "still PENDING");
    assert_eq!(x.l.ep.guard_pins(&wk), p, "no pin taken or released");
    assert_eq!(x.l.ep.greatest(&wk), None, "no record on a claim");
    assert_eq!(x.l.ep.hints(), h, "the hint is kept");
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert!(out.installs.is_empty(), "no ToConnection");
    assert!(out.signals.is_empty(), "no KemDialSignal");

    // W installs; its PING is held across L's retry.
    let ping = x.step3(&out.data());
    let out = x.l.timeout(d);
    assert_eq!(
        x.l.ep.kem_dial_attempts(x.lc),
        Some(2),
        "the retry is built"
    );
    assert!(!out.tx.is_empty(), "the retry is sent");
    assert!(
        out.tx.iter().all(|(to, _)| *to == x.w.at),
        "the retry goes to the dialled address"
    );
    assert_eq!(x.l.ep.unconfirmed().len(), 1, "the retry keeps the session");
    assert!(out.signals.is_empty(), "no attempt was installed at L");

    let (_, _) = x.l.feed1(d + ms(1), x.w.at, &ping);
    let (conn, _born) = x.l.confirmed();
    assert_eq!(conn, x.lc);
}

#[test]
fn loser_answers_and_keeps_its_dial() {
    both!(loser_keeps_dial);
}

// ═══════════════════════════════════════════════════════════════════════
// T3 (and the staged half of N2 and T5 (a))
// ═══════════════════════════════════════════════════════════════════════

struct T3<S: Fx> {
    t0: Instant,
    w: Node<S>,
    l: Node<S>,
    wc: ConnectionId,
    lsess: ConnectionId,
    ping: Vec<u8>,
    born: Connection<S>,
    born_tx: Vec<Vec<u8>>,
}

/// W dials L; L stages W's message 1 and answers; W's PING is held; L
/// dials W; L's message 1 reaches W between W's message 2 and its
/// acknowledgement; the held PING confirms L's staged session; W is
/// acknowledged.
fn t3_through3<S: Fx>() -> T3<S> {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let (wc, wburst) = w.dial(t0, &l);
    let (_, out) = l.feed(t0 + ms(10), w.at, &wburst);
    let id = out.one_intro();
    let (answered, out) = l.stage(t0 + ms(10), id);
    let lsess = answered.expect("L has no dial: answered");
    let (_, out) = w.feed(t0 + ms(20), l.at, &out.data());
    let ping = w.install_ping(t0 + ms(20), wc, out.installs);
    let (lc, lburst) = l.dial(t0 + ms(25), &w);

    // 1. RD4 lasts to the acknowledgement.
    let (_, out) = w.feed(t0 + ms(30), l.at, &lburst);
    assert_eq!(out.resp_count(), 0, "the winner does not answer");
    assert!(out.intros.is_empty(), "no IntroReady");
    assert!(out.tx.is_empty(), "no Transmit");

    // 2. The staged session confirms; L's dial is cancelled.
    let (_, out) = l.feed1(t0 + ms(40), w.at, &ping);
    assert_eq!(
        out.failed,
        vec![(lc, ConnectError::AlreadyConnected)],
        "the staged route cancels the dial"
    );
    let (conn, mut born) = l.confirmed();
    assert_eq!(conn, lsess, "confirmed under the accept handle's id");
    assert_eq!(l.ep.kem_dial_attempts(lc), None, "the dial has ended");

    // 3. W is acknowledged.
    let born_tx = acknowledge(&mut born, l.at, t0 + ms(50), &mut w, wc);
    assert_eq!(w.ep.replacement_basis(&l.key()), Some(None));

    T3 {
        t0,
        w,
        l,
        wc,
        lsess,
        ping,
        born,
        born_tx,
    }
}

fn rd4_to_ack<S: Fx>() {
    let mut s = t3_through3::<S>();
    // 4. RD4 ends at the acknowledgement: a second endpoint with L's seed,
    //    at an address that is no hint, is staged and answered.
    let mut l2 = Node::<S>::new(s.t0, seed_of(&s.l), [8; 32], addr(5), Config::default());
    let (_, burst) = l2.dial(s.t0 + ms(60), &s.w);
    let (_, out) = s.w.feed(s.t0 + ms(70), l2.at, &burst);
    let id = out.one_intro();
    let (answered, out) = s.w.stage(s.t0 + ms(70), id);
    assert!(answered.is_ok(), "RD4 does not refuse while LIVE");
    assert_eq!(out.resp_count(), S::RESP_N);
    assert!(out.replaced.is_empty(), "no Replaced on a claim");
    assert_eq!(out.contested, 0, "no Contested");
}

#[test]
fn rd4_covers_msg1_between_our_msg2_and_ack() {
    both!(rd4_to_ack);
}

// ═══════════════════════════════════════════════════════════════════════
// T4 (a), and the setups of N3, N7 and T7 (a)
// ═══════════════════════════════════════════════════════════════════════

/// D (the smaller static) and P. P dials D; D stages and answers (ua);
/// then D dials P.
struct Dp<S: Fx> {
    t0: Instant,
    d: Node<S>,
    p: Node<S>,
    pc: ConnectionId,
    ua: ConnectionId,
    m_a: Vec<Vec<u8>>,
}

/// Steps 1 and 2.
fn dp_1_2<S: Fx>() -> Dp<S> {
    let t0 = Instant::now();
    let (mut d, mut p) = wl::<S>(t0);
    // 1.
    let (pc, pburst) = p.dial(t0, &d);
    // 2. Unhinted at D: parked.
    let (_, out) = d.feed(t0 + ms(10), p.at, &pburst);
    let id = out.one_intro();
    let (answered, out) = d.stage(t0 + ms(10), id);
    let ua = answered.expect("D has no dial: answered");
    assert_eq!(out.resp_count(), S::RESP_N);
    Dp {
        t0,
        d,
        p,
        pc,
        ua,
        m_a: out.data(),
    }
}

/// The 8-step crossing to its step 6; answers (dc, ping_p, ping_d,
/// pconn's installed index).
fn dp_to6<S: Fx>(s: &mut Dp<S>) -> (ConnectionId, Vec<u8>, Vec<u8>, u32) {
    let t0 = s.t0;
    // 3. D dials P: an unconfirmed session writes no row.
    let (dc, dburst) = s.d.dial(t0 + ms(15), &s.p);
    // 4. m_a installs P's attempt; its PING is the stale first packet.
    let (_, out) = s.p.feed(t0 + ms(20), s.d.at, &s.m_a);
    let ping_p = s.p.install_ping(t0 + ms(20), s.pc, out.installs);
    let i = s.p.installed_index(s.pc);
    // 5. D's message 1 at P: hinted, P pending and the loser.
    let (_, out) = s.p.feed(t0 + ms(25), s.d.at, &dburst);
    assert_eq!(out.resp_count(), S::RESP_N, "the loser answers");
    let m_p = out.data();
    // 6. P's message 2 completes D's attempt: RD5 discards ua.
    let (_, out) = s.d.feed(t0 + ms(30), s.p.at, &m_p);
    assert_eq!(
        s.d.never(),
        (s.ua, NeverConfirmed::DiscardedAtOurMessage2),
        "RD5 at our message 2"
    );
    s.d.no_outcome("one ending");
    assert_eq!(s.d.ep.unconfirmed().len(), 0);
    let ping_d = s.d.install_ping(t0 + ms(30), dc, out.installs);
    (dc, ping_p, ping_d, i)
}

fn rd5_winner<S: Fx>() {
    let mut s = dp_1_2::<S>();
    let t0 = s.t0;
    let (dc, ping_p, ping_d, i) = dp_to6(&mut s);
    // 7. The stale PING reaches D: its session is gone.
    let (disp, out) = s.d.feed1(t0 + ms(35), s.p.at, &ping_p);
    assert_eq!(disp, Disposition::Done);
    assert!(out.tx.is_empty(), "no Transmit");
    assert!(out.replaced.is_empty(), "no Replaced");
    s.d.no_outcome("the zombie does not confirm");
    // 8. D's PING confirms P's internal session into P's dial.
    let (_, out) = s.p.feed1(t0 + ms(40), s.d.at, &ping_d);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    let (conn, mut born) = s.p.confirmed();
    assert_eq!(conn, s.pc);
    assert_eq!(
        out.signals,
        vec![KemDialSignal::Abandon {
            conn: s.pc,
            our_index: i
        }],
        "the installed stale attempt is abandoned"
    );
    // 9. D is acknowledged by the born connection.
    let _ = acknowledge(&mut born, s.p.at, t0 + ms(50), &mut s.d, dc);
    mirrored(s.d.conns.get(&dc).expect("held"), &born);
}

// ── T4 (b) ──────────────────────────────────────────────────────────

fn rd5_loser<S: Fx>() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    // 1.
    let (lc, lburst) = l.dial(t0, &w);
    // 2. W has no dial: parked, staged, answered.
    let (_, out) = w.feed(t0 + ms(10), l.at, &lburst);
    let id = out.one_intro();
    let (answered, out) = w.stage(t0 + ms(10), id);
    let uw = answered.expect("answered");
    let m_w = out.data();
    // 3.
    let (wc, wburst) = w.dial(t0 + ms(15), &l);
    // 4. L answers on the internal route.
    let (_, out) = l.feed(t0 + ms(20), w.at, &wburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    assert_eq!(l.ep.unconfirmed().len(), 1);
    // (That message 2 is lost.)
    // 5. m_w completes L's attempt: RD5 on the loser, traced.
    let (_, out) = l.feed(t0 + ms(30), w.at, &m_w);
    assert_eq!(l.ep.unconfirmed().len(), 0, "RD5 on the loser");
    l.no_outcome("an internal ending queues nothing");
    assert!(out.tx.is_empty(), "no Transmit from the endpoint call");
    assert_eq!(
        internal_endings(&capture),
        vec!["DiscardedAtOurMessage2".to_owned()],
        "exactly one internal ending, traced"
    );
    let ping_l = l.install_ping(t0 + ms(30), lc, out.installs);
    // 6. L's PING confirms W's staged session; W's dial is cancelled.
    let (_, out) = w.feed1(t0 + ms(40), l.at, &ping_l);
    assert_eq!(out.failed, vec![(wc, ConnectError::AlreadyConnected)]);
    let (conn, mut born) = w.confirmed();
    assert_eq!(conn, uw);
    // 7. L is acknowledged.
    let _ = acknowledge(&mut born, w.at, t0 + ms(50), &mut l, lc);
}

// ── T4 (c) ──────────────────────────────────────────────────────────

fn rd5_nine_steps<S: Fx>() {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    // 1.
    let (wc, wburst) = w.dial(t0, &l);
    // 2. L has no dial.
    let (_, out) = l.feed(t0 + ms(10), w.at, &wburst);
    let id = out.one_intro();
    let (answered, out) = l.stage(t0 + ms(10), id);
    let ul = answered.expect("answered");
    // 3. W installs; its PING is held.
    let (_, out) = w.feed(t0 + ms(20), l.at, &out.data());
    let held = w.install_ping(t0 + ms(20), wc, out.installs);
    let wi = w.installed_index(wc);
    // 4. W's application drops its dial.
    let out = w.retire(t0 + ms(25), wc, wi);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert_eq!(
        out.signals,
        vec![KemDialSignal::Abandon {
            conn: wc,
            our_index: wi
        }]
    );
    assert_eq!(w.ep.kem_dial_attempts(wc), None);
    assert_eq!(w.ep.replacement_basis(&l.key()), None);
    // 5. L dials W.
    let (lc, lburst) = l.dial(t0 + ms(30), &w);
    assert_eq!(l.ep.unconfirmed().len(), 1);
    // 6. W has no dial: parked, staged, answered.
    let (_, out) = w.feed(t0 + ms(35), l.at, &lburst);
    let id = out.one_intro();
    let (answered, out) = w.stage(t0 + ms(35), id);
    let uw = answered.expect("answered");
    // 7. m_w completes L's attempt: RD5 discards ul.
    let (_, out) = l.feed(t0 + ms(40), w.at, &out.data());
    assert_eq!(l.never(), (ul, NeverConfirmed::DiscardedAtOurMessage2));
    l.no_outcome("one ending");
    assert_eq!(l.ep.unconfirmed().len(), 0);
    let ping_l = l.install_ping(t0 + ms(40), lc, out.installs);
    // 8. The stale first packet confirms nothing.
    let (disp, out) = l.feed1(t0 + ms(45), w.at, &held);
    assert_eq!(disp, Disposition::Done);
    assert!(out.tx.is_empty(), "no Transmit");
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert!(out.replaced.is_empty(), "no Replaced");
    l.no_outcome("the stale first packet confirms nothing");
    assert_eq!(l.ep.kem_dial_attempts(lc), Some(1), "L's dial is untouched");
    // 9. L's PING confirms W's staged session.
    let (_, out) = w.feed1(t0 + ms(50), l.at, &ping_l);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert!(out.replaced.is_empty(), "no Replaced");
    let (conn, mut born) = w.confirmed();
    assert_eq!(conn, uw);
    // 10. L is acknowledged.
    let _ = acknowledge(&mut born, w.at, t0 + ms(60), &mut l, lc);
    mirrored(l.conns.get(&lc).expect("held"), &born);
}

// ── T4 (d) ──────────────────────────────────────────────────────────

fn rd5_duplicates<S: Fx>() {
    let t0 = Instant::now();
    let (mut d, mut p) = wl::<S>(t0);
    let (_, pburst) = p.dial(t0, &d);
    let (_, out) = d.feed(t0 + ms(10), p.at, &pburst);
    let (ua, _) = d.stage(t0 + ms(10), out.one_intro());
    let ua = ua.expect("answered");
    let (_, out) = d.feed(t0 + ms(11), p.at, &pburst);
    let (ub, _) = d.stage(t0 + ms(11), out.one_intro());
    let ub = ub.expect("answered twice");
    assert_eq!(d.ep.unconfirmed().len(), 2);
    let (_, dburst) = d.dial(t0 + ms(15), &p);
    let (_, out) = p.feed(t0 + ms(25), d.at, &dburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    let _ = d.feed(t0 + ms(30), p.at, &out.data());
    let mut endings = Vec::new();
    while let Some(oc) = d.outcome() {
        match oc {
            Oc::Never(conn, cause) => endings.push((conn, cause)),
            Oc::Confirmed(conn, _) => panic!("unexpected Confirmed({conn:?})"),
        }
    }
    // As a set: both, each once, nothing else.
    assert_eq!(endings.len(), 2, "exactly two endings: {endings:?}");
    for want in [ua, ub] {
        assert!(
            endings.contains(&(want, NeverConfirmed::DiscardedAtOurMessage2)),
            "every match, the duplicate included: {endings:?}"
        );
    }
    assert_eq!(d.ep.unconfirmed().len(), 0);
}

#[test]
fn rd5_discards_unconfirmed_inbound_at_our_msg2() {
    both!(rd5_winner);
    both!(rd5_loser);
    both!(rd5_nine_steps);
    both!(rd5_duplicates);
}

// ═══════════════════════════════════════════════════════════════════════
// T5
// ═══════════════════════════════════════════════════════════════════════

/// T5 (a): the dialled LIVE row is replaced only when L2's session
/// confirms. Answers the T3 state (for T8).
fn t5a<S: Fx>() -> T3<S> {
    let mut s = t3_through3::<S>();
    let t0 = s.t0;
    let lk = s.l.key();
    assert_eq!(s.w.ep.replacement_basis(&lk), Some(None));
    let mut l2 = Node::<S>::new(t0, seed_of(&s.l), [8; 32], addr(5), Config::default());
    let (l2c, burst) = l2.dial(t0 + ms(60), &s.w);
    let (_, out) = s.w.feed(t0 + ms(70), l2.at, &burst);
    let id = out.one_intro();
    let (answered, out) = s.w.stage(t0 + ms(70), id);
    let wsess = answered.expect("answered, never refused on a claim");
    assert!(out.replaced.is_empty(), "no Replaced at message 2");
    assert_eq!(out.contested, 0, "no Contested");
    assert_eq!(s.w.ep.replacement_basis(&lk), Some(None), "row untouched");
    let (_, out2) = l2.feed(t0 + ms(80), s.w.at, &out.data());
    let ping2 = l2.install_ping(t0 + ms(80), l2c, out2.installs);
    for n in 1..=3 {
        let out = s.w.timeout(t0 + secs(n));
        assert!(
            out.replaced.is_empty(),
            "no Replaced while the PING is held"
        );
        assert_eq!(s.w.ep.replacement_basis(&lk), Some(None), "row untouched");
    }
    let (disp, _) = s.w.feed1(t0 + secs(3), s.l.at, &s.born_tx[0]);
    assert_eq!(
        disp,
        Disposition::ForConnection(s.wc),
        "the old route stands"
    );
    let (_, out) = s.w.feed1(t0 + ms(3050), l2.at, &ping2);
    assert_eq!(out.replaced, vec![s.wc], "replaced at confirmation");
    let (conn, _) = s.w.confirmed();
    assert_eq!(conn, wsess);
    assert!(matches!(s.w.ep.replacement_basis(&lk), Some(Some(_))));
    assert_eq!(s.w.ep.guard_pins(&lk), 1, "one key-holder pin");
    s
}

fn t5a_body<S: Fx>() {
    let _ = t5a::<S>();
}

/// N with A1 confirmed (A1's clock frozen at `a1_secs`): answers (t0, N,
/// A1, u1).
fn accepted_live<S: Fx>(a1_secs: u64) -> (Instant, Node<S>, Node<S>, ConnectionId) {
    let t0 = Instant::now();
    let mut n = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    let mut a1 = Node::<S>::new(t0, [1; 32], [2; 32], addr(1), frozen(a1_secs));
    let (a1c, burst) = a1.dial(t0, &n);
    let (_, out) = n.feed(t0 + ms(10), a1.at, &burst);
    let (u1, out) = n.stage(t0 + ms(10), out.one_intro());
    let u1 = u1.expect("answered");
    let (_, out) = a1.feed(t0 + ms(20), n.at, &out.data());
    let ping = a1.install_ping(t0 + ms(20), a1c, out.installs);
    let _ = n.feed1(t0 + ms(30), a1.at, &ping);
    let (conn, _) = n.confirmed();
    assert_eq!(conn, u1);
    assert_eq!(n.ep.guard_pins(&a1.key()), 1);
    (t0, n, a1, u1)
}

fn t5b<S: Fx>() {
    let (t0, mut n, a1, u1) = accepted_live::<S>(100);
    let ak = a1.key();
    let mut a2 = Node::<S>::new(t0, [1; 32], [6; 32], addr(5), frozen(200));
    let (a2c, burst) = a2.dial(t0 + ms(40), &n);
    let (_, out) = n.feed(t0 + ms(50), a2.at, &burst);
    let (u2, out) = n.stage(t0 + ms(50), out.one_intro());
    let u2 = u2.expect("answered over an accepted LIVE row");
    assert!(out.replaced.is_empty(), "no Replaced at message 2");
    let (_, out) = a2.feed(t0 + ms(60), n.at, &out.data());
    let ping = a2.install_ping(t0 + ms(60), a2c, out.installs);
    let (_, out) = n.feed1(t0 + secs(3), a2.at, &ping);
    assert_eq!(out.replaced, vec![u1]);
    let (conn, _) = n.confirmed();
    assert_eq!(conn, u2);
    assert_eq!(n.ep.guard_pins(&ak), 1, "the old pin released, one new");
}

#[test]
fn rd6_replaces_only_at_confirmation() {
    both!(t5a_body);
    both!(t5b);
}

// ═══════════════════════════════════════════════════════════════════════
// T6
// ═══════════════════════════════════════════════════════════════════════

/// N, and A1 (ts 200 s) and A2 (ts 100 s) both answered: u1 then u2.
/// Answers (t0, N, A key, u1, u2, p1, p2, A1's address, A2's address).
#[allow(clippy::type_complexity)]
fn two_answered<S: Fx>() -> (
    Instant,
    Node<S>,
    Vec<u8>,
    ConnectionId,
    ConnectionId,
    Vec<u8>,
    Vec<u8>,
    SocketAddr,
    SocketAddr,
) {
    let t0 = Instant::now();
    let mut n = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    let mut a1 = Node::<S>::new(t0, [1; 32], [2; 32], addr(1), frozen(200));
    let mut a2 = Node::<S>::new(t0, [1; 32], [6; 32], addr(5), frozen(100));
    let (a1c, b1) = a1.dial(t0, &n);
    let (a2c, b2) = a2.dial(t0, &n);
    let (_, out) = n.feed(t0 + ms(10), a1.at, &b1);
    let (u1, m1) = n.stage(t0 + ms(10), out.one_intro());
    let u1 = u1.expect("answered");
    let (_, out) = n.feed(t0 + ms(11), a2.at, &b2);
    let (u2, m2) = n.stage(t0 + ms(11), out.one_intro());
    let u2 = u2.expect("answered: no guard entry yet");
    let (_, out) = a1.feed(t0 + ms(20), n.at, &m1.data());
    let p1 = a1.install_ping(t0 + ms(20), a1c, out.installs);
    let (_, out) = a2.feed(t0 + ms(20), n.at, &m2.data());
    let p2 = a2.install_ping(t0 + ms(20), a2c, out.installs);
    (t0, n, a1.key(), u1, u2, p1, p2, a1.at, a2.at)
}

fn t6<S: Fx>() {
    // (a) The later-answered session confirms first: the earlier is
    //     discarded at that instant, after the confirmation is queued.
    let (t0, mut n, ak, u1, u2, _p1, p2, _a1at, a2at) = two_answered::<S>();
    let _ = n.feed1(t0 + ms(30), a2at, &p2);
    let (conn, _) = n.confirmed();
    assert_eq!(conn, u2, "the confirmation first");
    assert_eq!(
        n.never(),
        (u1, NeverConfirmed::DiscardedByLaterConfirmation)
    );
    n.no_outcome("nothing else");
    assert_eq!(n.ep.unconfirmed().len(), 0);
    assert_eq!(n.ep.greatest(&ak), Some(Timestamp::new(100, 0)));

    // (b) The earlier-answered session confirms first: the later survives
    //     and replaces it at its own confirmation.
    let (t0, mut n, ak, u1, u2, p1, p2, a1at, a2at) = two_answered::<S>();
    let _ = n.feed1(t0 + ms(30), a1at, &p1);
    let (conn, _) = n.confirmed();
    assert_eq!(conn, u1);
    n.no_outcome("the later-answered session survives");
    assert_eq!(n.ep.unconfirmed().len(), 1);
    assert_eq!(n.ep.greatest(&ak), Some(Timestamp::new(200, 0)));
    let (_, out) = n.feed1(t0 + ms(40), a2at, &p2);
    assert_eq!(out.replaced, vec![u1]);
    let (conn, _) = n.confirmed();
    assert_eq!(conn, u2);
    assert_eq!(
        n.ep.greatest(&ak),
        Some(Timestamp::new(200, 0)),
        "the guard keeps the maximum"
    );
}

#[test]
fn answer_order_discard_both_directions() {
    both!(t6);
}

// ═══════════════════════════════════════════════════════════════════════
// T7
// ═══════════════════════════════════════════════════════════════════════

fn t7<S: Fx>() {
    // (a) Staged.
    let mut s = dp_1_2::<S>();
    assert_eq!(
        s.d.ep.replacement_basis(&s.p.key()),
        None,
        "no row on a claim"
    );
    let minted =
        s.d.ep
            .mint_kem_pending(s.t0 + ms(15), s.p.at, s.p.pk.clone(), S::psk());
    assert!(
        minted.is_ok(),
        "an unconfirmed session does not refuse a dial"
    );

    // (b) Internal.
    let mut x = crossing::<S>();
    x.step1();
    let _ = x.step2();
    let out = x.l.retire(x.t0 + ms(25), x.lc, 0);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert_eq!(x.l.ep.unconfirmed().len(), 1, "the session is kept");
    assert_eq!(x.l.ep.replacement_basis(&x.w.key()), None);
    let minted =
        x.l.ep
            .mint_kem_pending(x.t0 + ms(26), x.w.at, x.w.pk.clone(), S::psk());
    assert!(
        minted.is_ok(),
        "an unconfirmed session does not refuse a dial"
    );
}

#[test]
fn unconfirmed_inbound_does_not_trigger_already_connected() {
    both!(t7);
}

// ═══════════════════════════════════════════════════════════════════════
// T8
// ═══════════════════════════════════════════════════════════════════════

fn t8<S: Fx>() {
    let mut s = t5a::<S>();
    let _ = s.w.timeout(s.t0 + secs(60));
    assert_eq!(s.w.contested_total, 0, "no Contested on KEM, ever");
}

#[test]
fn no_contested_on_kem() {
    both!(t8);
}

// ═══════════════════════════════════════════════════════════════════════
// T9
// ═══════════════════════════════════════════════════════════════════════

fn t9<S: Fx>() {
    // (a) Internal.
    let mut x = crossing::<S>();
    x.step1();
    let lk = x.l.key();
    assert_eq!(x.w.ep.greatest(&lk), None);
    assert_eq!(x.w.ep.guard_outstanding(&lk), 0);
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let mut born = x.step4(&ping);
    x.step5(&mut born);
    assert_eq!(x.w.ep.greatest(&lk), None, "never a winner-side record");

    // (b) Staged.
    let (t0, mut w, l, id, _wc) = n1_setup::<S>();
    let lk = l.key();
    let g = w.ep.greatest(&lk);
    assert_eq!(g, None);
    assert_eq!(w.ep.answer_kem(t0 + ms(14), id), Err(AcceptError::Stale));
    let _ = w.after();
    assert_eq!(w.ep.greatest(&lk), g);
    assert_eq!(w.ep.guard_outstanding(&lk), 0);
}

#[test]
fn no_winner_side_record() {
    both!(t9);
}

// ═══════════════════════════════════════════════════════════════════════
// T10
// ═══════════════════════════════════════════════════════════════════════

fn t10<S: Fx>() {
    let mut x = crossing::<S>();
    let born = x.through4();
    let wk = x.w.key();
    let rel = x.t0 + secs(1);
    let idx = born.session().expect("a session").our_index;
    let _ = x.l.retire(rel, x.lc, idx);
    assert!(x.l.ep.greatest(&wk).is_some(), "the entry outlives its pin");
    let _ = x.l.timeout(rel + secs(15) - NS);
    assert!(
        x.l.ep.greatest(&wk).is_some(),
        "present at release + 15 s - 1 ns"
    );
    let _ = x.l.timeout(rel + secs(15));
    assert_eq!(
        x.l.ep.greatest(&wk),
        None,
        "gone at release + 15 s: no exemption"
    );
}

#[test]
fn no_exemption_on_a_kem_tiebreak_entry() {
    both!(t10);
}

// ═══════════════════════════════════════════════════════════════════════
// T11
// ═══════════════════════════════════════════════════════════════════════

/// (a) A message 1 claiming L's static, at L's address, while W dials L:
/// W wins, drops it, and nothing of W's dial or rows moves.
fn t11a<S: Fx>() {
    let _capture = Capture::install();
    let t0 = Instant::now();
    let (mut w, l) = wl::<S>(t0);
    let lk = l.key();
    let (wc, _) = w.dial(t0, &l);
    let attempts = w.ep.kem_dial_attempts(wc);
    let deadline = w.ep.next_deadline();
    let basis = w.ep.replacement_basis(&lk);
    assert_eq!(basis, Some(None));
    let pins = w.ep.guard_pins(&lk);
    let greatest = w.ep.greatest(&lk);
    assert_eq!(greatest, None);
    let mut f = Node::<S>::new(t0, seed_of(&l), [12; 32], l.at, Config::default());
    let (_, fburst) = f.dial(t0 + ms(5), &w);
    drop(f);
    let (_, out) = w.feed(t0 + ms(6), l.at, &fburst);
    assert_eq!(out.resp_count(), 0);
    assert!(out.intros.is_empty());
    assert_eq!(w.ep.kem_dial_attempts(wc), attempts);
    assert_eq!(w.ep.next_deadline(), deadline);
    assert_eq!(w.ep.replacement_basis(&lk), basis);
    assert_eq!(w.ep.guard_pins(&lk), pins);
    assert_eq!(w.ep.greatest(&lk), greatest);
}

/// (b) A forged message 1 claiming W's static reaches L, which dials W: L
/// answers it and changes nothing else; the real crossing then confirms
/// and discards the forged session, answered first.
fn t11b<S: Fx>() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let wk = w.key();
    let (lc, _) = l.dial(t0, &w);
    let attempts = l.ep.kem_dial_attempts(lc);
    let deadline = l.ep.next_deadline();
    let pins = l.ep.guard_pins(&wk);
    assert_eq!(pins, 0);
    let basis = l.ep.replacement_basis(&wk);
    let mut f = Node::<S>::new(t0, seed_of(&w), [12; 32], w.at, Config::default());
    let (_, fburst) = f.dial(t0 + ms(5), &l);
    drop(f);
    let (_, out) = l.feed(t0 + ms(6), w.at, &fburst);
    assert_eq!(out.resp_count(), S::RESP_N, "the loser answers a forgery");
    assert!(out.failed.is_empty());
    assert!(out.installs.is_empty());
    assert!(out.replaced.is_empty());
    assert_eq!(out.contested, 0);
    assert_eq!(l.ep.kem_dial_attempts(lc), attempts);
    assert_eq!(l.ep.next_deadline(), deadline);
    assert_eq!(l.ep.guard_pins(&wk), pins);
    assert_eq!(l.ep.replacement_basis(&wk), basis);
    assert_eq!(l.ep.greatest(&wk), None);
    assert_eq!(l.ep.unconfirmed().len(), 1);

    let (wc, wburst) = w.dial(t0 + ms(7), &l);
    let (_, out) = l.feed(t0 + ms(10), w.at, &wburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    assert_eq!(l.ep.unconfirmed().len(), 2);
    let (_, out) = w.feed(t0 + ms(20), l.at, &out.data());
    let ping = w.install_ping(t0 + ms(20), wc, out.installs);
    let _ = l.feed1(t0 + ms(30), w.at, &ping);
    let (conn, _) = l.confirmed();
    assert_eq!(conn, lc);
    l.no_outcome("the forged session's ending is traced, not queued");
    assert_eq!(l.ep.unconfirmed().len(), 0);
    assert_eq!(
        internal_endings(&capture),
        vec!["DiscardedByLaterConfirmation".to_owned()]
    );
}

/// (c) A third session claiming A's static over N's accepted LIVE row:
/// answered, and reaped, without touching the row.
fn t11c<S: Fx>() {
    let _capture = Capture::install();
    let (t0, mut n, a1, _u1) = accepted_live::<S>(200);
    let ak = a1.key();
    let basis = n.ep.replacement_basis(&ak);
    assert_eq!(n.ep.guard_pins(&ak), 1);
    assert_eq!(n.ep.greatest(&ak), Some(Timestamp::new(200, 0)));
    let mut f = Node::<S>::new(t0, [1; 32], [12; 32], addr(9), frozen(300));
    let (_, fburst) = f.dial(t0 + ms(40), &n);
    drop(f);
    let (_, out) = n.feed(t0 + ms(50), addr(9), &fburst);
    let (fconn, out2) = n.stage(t0 + ms(50), out.one_intro());
    let fconn = fconn.expect("answered");
    assert_eq!(out2.resp_count(), S::RESP_N);
    assert!(out2.replaced.is_empty());
    assert!(out2.failed.is_empty());
    assert_eq!(out2.contested, 0);
    assert_eq!(n.ep.replacement_basis(&ak), basis);
    assert_eq!(n.ep.guard_pins(&ak), 1);
    assert_eq!(n.ep.greatest(&ak), Some(Timestamp::new(200, 0)));
    let out = n.timeout(t0 + ms(50) + secs(4));
    assert!(out.replaced.is_empty());
    assert_eq!(n.never(), (fconn, NeverConfirmed::Reaped));
    assert_eq!(n.ep.replacement_basis(&ak), basis);
}

/// (d) W's message 1 again after L confirmed it: the guard refuses it on
/// the staged route.
fn t11d<S: Fx>() {
    let _capture = Capture::install();
    let mut x = crossing::<S>();
    let _born = x.through4();
    let wk = x.w.key();
    assert!(x.l.ep.hints().is_empty());
    let g = x.l.ep.greatest(&wk);
    let (_, out) = x.l.feed(x.t0 + ms(40), x.w.at, &x.wburst);
    let id = out.one_intro();
    assert!(x.l.ep.read_identity(x.t0 + ms(40), id).is_ok());
    let _ = x.l.after();
    assert_eq!(
        x.l.ep.authenticate(x.t0 + ms(40), id, S::psk()).err(),
        Some(AuthError::Replay)
    );
    let out = x.l.after();
    assert!(out.tx.is_empty(), "nothing transmitted");
    assert_eq!(x.l.ep.greatest(&wk), g);
}

/// (e) W's message 1 again on the internal route, after L confirmed it,
/// retired the connection and dialled again: the guard check refuses it
/// before the tie-break acts.
fn t11e<S: Fx>() {
    let capture = Capture::install();
    let mut x = crossing::<S>();
    let born = x.through4();
    let wk = x.w.key();
    let idx = born.session().expect("a session").our_index;
    let _ = x.l.retire(x.t0 + secs(1), x.lc, idx);
    let (lc2, _) = x.l.dial(x.t0 + secs(2), &x.w);
    assert_eq!(x.l.ep.guard_pins(&wk), 1, "the new pending pins the entry");
    let (_, out) = x.l.feed(x.t0 + ms(2010), x.w.at, &x.wburst);
    assert_eq!(out.resp_count(), 0, "a replay is not answered");
    assert!(out.intros.is_empty());
    assert_eq!(x.l.ep.unconfirmed().len(), 0);
    assert_eq!(policy(&capture, "kem_tiebreak_replay").len(), 1);
    assert_eq!(x.l.ep.kem_dial_attempts(lc2), Some(1));
}

#[test]
fn forgery_and_replay_cannot_cancel_install_tear_down_or_pin() {
    both!(t11a);
    both!(t11b);
    both!(t11c);
    both!(t11d);
    both!(t11e);
}

// ═══════════════════════════════════════════════════════════════════════
// T12
// ═══════════════════════════════════════════════════════════════════════

fn t12<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let out = x.l.retire(x.t0 + ms(25), x.lc, 0);
    assert!(out.failed.is_empty());
    assert_eq!(
        x.l.ep.unconfirmed().len(),
        1,
        "the session outlives its dial"
    );
    let (lc2, _) = x.l.dial(x.t0 + ms(26), &x.w);
    let _ = x.l.timeout(x.t0 + secs(3));
    x.l.no_outcome("no delivery before the first packet");
    let (_, out) = x.l.feed1(x.t0 + ms(3100), x.w.at, &ping);
    assert!(out.failed.is_empty());
    let (conn, _) = x.l.confirmed();
    assert_eq!(conn, lc2, "confirmed into the later dial");
    assert_eq!(x.l.ep.kem_dial_attempts(lc2), None);
    assert!(out.signals.is_empty(), "lc2 had no installed attempt");
}

#[test]
fn kept_session_confirms_into_a_later_dial() {
    both!(t12);
}

// ═══════════════════════════════════════════════════════════════════════
// T13
// ═══════════════════════════════════════════════════════════════════════

fn t13a<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let out = x.l.retire(x.t0 + ms(25), x.lc, 0);
    assert!(out.failed.is_empty());
    let s = x.l.ep.unconfirmed().iter().next().expect("held").conn();
    let _ = x.l.timeout(x.t0 + secs(3));
    x.l.no_outcome("no delivery before confirmation");
    let _ = x.l.feed1(x.t0 + ms(3100), x.w.at, &ping);
    let (conn, _) = x.l.confirmed();
    assert_eq!(conn, s);
    assert_ne!(s, x.lc);
    x.l.no_outcome("delivered once");
    let wk = x.w.key();
    assert!(matches!(x.l.ep.replacement_basis(&wk), Some(Some(_))));
    assert_eq!(x.l.ep.guard_pins(&wk), 1);
}

fn t13b<S: Fx>() {
    let mut x = crossing_with::<S>(|l| l.ep.set_unconfirmed_limits(216, secs(300)));
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let s = x.l.ep.unconfirmed().iter().next().expect("held").conn();
    let mut g = None;
    for _ in 0..10_000 {
        let d = x.l.ep.next_deadline().expect("the dial is armed");
        let out = x.l.timeout(d);
        if out.failed.contains(&(x.lc, ConnectError::TimedOut)) {
            g = Some(d);
            break;
        }
        assert!(out.failed.is_empty(), "nothing else fails");
        // L's retries are lost.
    }
    let g = g.expect("the dial gives up");
    assert!(
        g >= x.t0 + secs(127),
        "the give-up is at or after t0 + 127 s"
    );
    assert_eq!(x.l.ep.unconfirmed().len(), 1, "the give-up ends no session");
    x.l.no_outcome("no delivery at the give-up");
    let (_, out) = x.l.feed1(g + ms(1), x.w.at, &ping);
    assert!(out.failed.is_empty());
    assert!(out.replaced.is_empty());
    let (conn, _) = x.l.confirmed();
    assert_eq!(conn, s, "the session's own id");
    assert_ne!(s, x.lc);
    x.l.no_outcome("delivered once");
    let wk = x.w.key();
    assert!(matches!(x.l.ep.replacement_basis(&wk), Some(Some(_))));
    assert_eq!(x.l.ep.guard_pins(&wk), 1);
}

fn t13c<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let _ping = x.step3(&msg2);
    let _ = x.l.retire(x.t0 + ms(25), x.lc, 0);
    x.l.no_outcome("before");
    let _ = x.l.timeout(x.t0 + ms(10) + secs(4) - NS);
    assert_eq!(x.l.ep.unconfirmed().len(), 1, "held at its lifetime - 1 ns");
    let _ = x.l.timeout(x.t0 + ms(10) + secs(4));
    assert_eq!(x.l.ep.unconfirmed().len(), 0, "reaped at its lifetime");
    x.l.no_outcome("after: an internal ending queues nothing");
}

#[test]
fn dial_ending_does_not_end_the_unconfirmed_session() {
    both!(t13a);
    both!(t13b);
    both!(t13c);
}

// ═══════════════════════════════════════════════════════════════════════
// T14
// ═══════════════════════════════════════════════════════════════════════

fn t14<S: Fx>() {
    let t0 = Instant::now();
    let mut a = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    let mut b = Node::<S>::new(t0, [1; 32], [2; 32], addr(1), Config::default());
    let _ = a.dial(t0, &b);
    let (_, bburst) = b.dial(t0, &a);
    let base = a.counter.decaps();
    a.counter.fail_next_decaps(10);
    let (_, out) = a.feed(t0 + ms(10), b.at, &bburst);
    assert!(out.tx.is_empty(), "no Transmit");
    assert_eq!(out.intros.len(), 1, "the fault parks");
    let (id, src) = out.intros[0];
    assert_eq!(src, b.at);
    assert_eq!(
        a.ep.kem_decap_faults(id),
        1,
        "the eager fault is the first attempt"
    );
    assert_eq!(
        a.ep.read_identity(t0 + ms(11), id).err(),
        Some(IntroError::Local)
    );
    let _ = a.after();
    assert_eq!(
        a.ep.read_identity(t0 + ms(12), id).err(),
        Some(IntroError::Local)
    );
    let _ = a.after();
    assert_eq!(
        a.counter.decaps() - base,
        3,
        "three decapsulations in total"
    );
    assert_eq!(
        a.ep.read_identity(t0 + ms(13), id).err(),
        Some(IntroError::Local)
    );
    let _ = a.after();
    assert_eq!(
        a.counter.decaps() - base,
        3,
        "the attempt past the bound makes none"
    );
    assert_eq!(
        a.ep.read_identity(t0 + ms(14), id).err(),
        Some(IntroError::Expired)
    );
}

#[test]
fn eager_decap_fault_parks_and_counts_as_first_attempt() {
    both!(t14);
}

// ═══════════════════════════════════════════════════════════════════════
// N1
// ═══════════════════════════════════════════════════════════════════════

/// L dials W; W reads L's claim (no dial yet), then dials L, then
/// authenticates. Answers (t0, W, L, the chain, W's dial).
fn n1_setup<S: Fx>() -> (Instant, Node<S>, Node<S>, IntroId, ConnectionId) {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let (_, lburst) = l.dial(t0, &w);
    let (_, out) = w.feed(t0 + ms(10), l.at, &lburst);
    let id = out.one_intro();
    assert!(w.ep.read_identity(t0 + ms(10), id).is_ok());
    let _ = w.after();
    let (wc, _) = w.dial(t0 + ms(12), &l);
    assert!(w.ep.authenticate(t0 + ms(13), id, S::psk()).is_ok());
    let _ = w.after();
    (t0, w, l, id, wc)
}

fn n1<S: Fx>() {
    let (t0, mut w, l, id, wc) = n1_setup::<S>();
    let lk = l.key();
    let g = w.ep.greatest(&lk);
    assert_eq!(
        w.ep.answer_kem(t0 + ms(14), id),
        Err(AcceptError::Stale),
        "RD4 at the final verb"
    );
    let out = w.after();
    assert!(out.tx.is_empty(), "no Transmit");
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert_eq!(w.ep.greatest(&lk), g);
    assert_eq!(
        w.ep.kem_dial_attempts(wc),
        Some(1),
        "the winner's dial is kept"
    );
    assert_eq!(w.ep.unconfirmed().len(), 0);
}

#[test]
fn rd4_staged_final_verb_answers_stale_when_we_win() {
    both!(n1);
}

// ═══════════════════════════════════════════════════════════════════════
// N2
// ═══════════════════════════════════════════════════════════════════════

fn n2<S: Fx>() {
    // (a) Internal.
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let mut born = x.step4(&ping);
    x.step5(&mut born);
    let d0 = drain_conn(&mut born).timeout;
    let m = x.l.ep.unconfirmed().minted();
    let (disp, _) = x.l.feed1(x.t0 + ms(50), x.w.at, &ping);
    assert_eq!(disp, Disposition::ForConnection(x.lc));
    born.handle_datagram(x.t0 + ms(50), x.w.at, &ping);
    let d = drain_conn(&mut born);
    assert!(
        d.tx.is_empty(),
        "a replay of the confirming record is refused"
    );
    assert!(d.events.is_empty(), "no ConnEvent");
    assert_eq!(d.timeout, d0, "the deadline does not move");
    x.l.no_outcome("no second confirmation");
    assert_eq!(
        x.l.ep.unconfirmed().minted(),
        m,
        "no confirmation minted twice"
    );

    // (b) Staged.
    let mut s = t3_through3::<S>();
    let d0 = drain_conn(&mut s.born).timeout;
    let (disp, _) = s.l.feed1(s.t0 + ms(60), s.w.at, &s.ping);
    assert_eq!(disp, Disposition::ForConnection(s.lsess));
    s.born.handle_datagram(s.t0 + ms(60), s.w.at, &s.ping);
    let d = drain_conn(&mut s.born);
    assert!(
        d.tx.is_empty(),
        "a replay of the confirming record is refused"
    );
    assert!(d.events.is_empty(), "no ConnEvent");
    assert_eq!(d.timeout, d0, "the deadline does not move");
    s.l.no_outcome("no second confirmation");
}

#[test]
fn a_born_connection_refuses_a_replay_of_its_confirming_record() {
    both!(n2);
}

// ═══════════════════════════════════════════════════════════════════════
// N3
// ═══════════════════════════════════════════════════════════════════════

fn n3<S: Fx>() {
    let mut s = dp_1_2::<S>();
    let t0 = s.t0;
    let (_dc, _ping_p, ping_d, i) = dp_to6(&mut s);
    let (_, out) = s.p.feed1(t0 + ms(40), s.d.at, &ping_d);
    assert!(
        out.installs.is_empty(),
        "no ToConnection: no Install at confirmation"
    );
    let (conn, born) = s.p.confirmed();
    assert_eq!(conn, s.pc, "completed under the dial's id");
    assert_eq!(
        born.amplification_budget(),
        Some(S::BORN_BUDGET),
        "message 1's credit on an internal-born connection"
    );
    assert_eq!(
        out.signals,
        vec![KemDialSignal::Abandon {
            conn: s.pc,
            our_index: i
        }]
    );
    // The abandon was delivered by `after`; the abandoned session is silent.
    let d = drain_conn(s.p.core(s.pc));
    assert!(
        d.tx.is_empty(),
        "nothing more is sent on an abandoned session"
    );
    let (disp, _) = s.p.feed1(t0 + ms(45), s.d.at, &ping_d);
    assert_eq!(disp, Disposition::ForConnection(s.pc));
    assert_ne!(born.session().expect("a session").our_index, i);
}

#[test]
fn an_internal_confirmation_completes_the_dial_under_its_id_without_an_install() {
    both!(n3);
}

// ═══════════════════════════════════════════════════════════════════════
// N4
// ═══════════════════════════════════════════════════════════════════════

fn n4<S: Fx>() {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    // Winner.
    let _ = w.dial(t0, &l);
    let mut l3 = Node::<S>::new(t0, seed_of(&l), [10; 32], addr(9), Config::default());
    let (_, b3) = l3.dial(t0 + ms(20), &w);
    let (_, out) = w.feed(t0 + ms(21), addr(9), &b3);
    let id = out.one_intro();
    assert_eq!(
        w.ep.read_identity(t0 + ms(22), id).err(),
        Some(IntroError::Internal)
    );
    let out = w.after();
    assert_eq!(out.resp_count(), 0, "the winner does not answer");
    // Loser.
    let _ = l.dial(t0 + ms(30), &w);
    let mut w2 = Node::<S>::new(t0, seed_of(&w), [12; 32], addr(11), Config::default());
    let (_, b2) = w2.dial(t0 + ms(30), &l);
    let (_, out) = l.feed(t0 + ms(31), addr(11), &b2);
    let id2 = out.one_intro();
    assert_eq!(
        l.ep.read_identity(t0 + ms(32), id2).err(),
        Some(IntroError::Internal)
    );
    let out = l.after();
    assert_eq!(out.resp_count(), S::RESP_N, "the loser answers");
    assert!(
        out.tx.iter().all(|(to, _)| *to == addr(11)),
        "to message 1's source"
    );
    assert_eq!(l.ep.unconfirmed().len(), 1);
}

#[test]
fn read_identity_interception_follows_rd4() {
    both!(n4);
}

// ═══════════════════════════════════════════════════════════════════════
// N5
// ═══════════════════════════════════════════════════════════════════════

fn n5<S: Fx>() {
    let t0 = Instant::now();
    let mut w = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    let l_pk = CountingKemIdentity::<S>::seeded([1; 32])
        .public_static()
        .clone();
    let _ = w.dial_to(t0, addr(1), l_pk, S::psk());
    let mut m = Node::<S>::new(t0, [5; 32], [6; 32], addr(1), Config::default());
    let (_, mburst) = m.dial(t0, &w);
    let before = w.counter.decaps();
    let (_, out) = w.feed(t0 + ms(10), addr(1), &mburst);
    assert_eq!(
        w.counter.decaps(),
        before + 1,
        "the hinted claim is read eagerly"
    );
    let id = out.one_intro();
    assert!(out.tx.is_empty(), "no Transmit");
    let claimed =
        w.ep.read_identity(t0 + ms(11), id)
            .expect("the demoted claim");
    assert_eq!(claimed.as_ref(), m.pk.as_ref(), "M's static");
    assert_eq!(w.counter.decaps(), before + 1, "0 further decapsulations");
    let _ = w.after();
    assert!(w.ep.authenticate(t0 + ms(11), id, S::psk()).is_ok());
    let _ = w.after();
    assert!(w.ep.answer_kem(t0 + ms(11), id).is_ok());
    let out = w.after();
    assert_eq!(out.resp_count(), S::RESP_N);
}

#[test]
fn a_hinted_claim_naming_no_pending_dial_is_demoted() {
    both!(n5);
}

// ═══════════════════════════════════════════════════════════════════════
// N6
// ═══════════════════════════════════════════════════════════════════════

fn n6<S: Fx>() {
    let capture = Capture::install();
    let mut x = crossing::<S>();
    x.step1();
    let _ = x.step2();
    assert_eq!(policy(&capture, "kem_tiebreak_answered").len(), 1);
    let c = x.t0 + ms(10);
    let _ = x.l.timeout(c + secs(4) - NS);
    assert_eq!(x.l.ep.unconfirmed().len(), 1);
    let _ = x.l.timeout(c + secs(4));
    assert_eq!(x.l.ep.unconfirmed().len(), 0);
    x.l.no_outcome("an internal ending queues nothing");
    assert_eq!(internal_endings(&capture), vec!["Reaped".to_owned()]);
    assert!(
        x.l.ep.kem_dial_attempts(x.lc).is_some(),
        "the dial untouched"
    );
}

#[test]
fn internal_route_endings_are_traced_and_queue_nothing() {
    both!(n6);
}

// ═══════════════════════════════════════════════════════════════════════
// N7
// ═══════════════════════════════════════════════════════════════════════

fn n7<S: Fx>() {
    let mut s = dp_1_2::<S>();
    let t0 = s.t0;
    let (dc, dburst) = s.d.dial(t0 + ms(15), &s.p);
    let forged = frame_resp_frags::<S>(
        0x5a5a_0001,
        sender_index::<S>(&dburst),
        &vec![0x5a; <S as Channel>::MSG2_LEN],
        &Mac1Key::derive(&s.d.key()),
    )
    .expect("a forged message 2 frames");
    let (_, out) = s.d.feed(t0 + ms(20), s.p.at, &forged);
    assert!(out.installs.is_empty(), "no ToConnection");
    assert!(out.tx.is_empty(), "no Transmit");
    assert_eq!(
        s.d.ep.unconfirmed().len(),
        1,
        "a message 2 that does not read discards nothing"
    );
    s.d.no_outcome("no ending");
    assert_eq!(s.d.ep.kem_dial_attempts(dc), Some(1));
}

#[test]
fn rd5_ignores_a_message2_that_does_not_read() {
    both!(n7);
}

// ═══════════════════════════════════════════════════════════════════════
// N8 (pqIKpsk1 only)
// ═══════════════════════════════════════════════════════════════════════

/// Pins current behaviour that is not specified: the session L answered
/// under the first dial's PSK confirms into a later dial whatever that
/// dial's PSK.
#[test]
fn a_later_dial_receives_the_kept_session_whatever_its_psk() {
    type S = k1024p::Suite;
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let _ = x.l.retire(x.t0 + ms(25), x.lc, 0);
    let (lc2, _) = x.l.dial_to(
        x.t0 + ms(26),
        x.w.at,
        x.w.pk.clone(),
        Psk::from_bytes([8; 32]),
    );
    let (_, out) = x.l.feed1(x.t0 + ms(30), x.w.at, &ping);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    let (conn, _) = x.l.confirmed();
    assert_eq!(conn, lc2);
    assert_eq!(x.l.ep.kem_dial_attempts(lc2), None);
}

// ═══════════════════════════════════════════════════════════════════════
// N9
// ═══════════════════════════════════════════════════════════════════════

fn n9<S: Fx>() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    l.ep.set_unconfirmed_limits(1, secs(4));
    let (lc, _) = l.dial(t0, &w);
    let mut f = Node::<S>::new(t0, seed_of(&w), [12; 32], w.at, Config::default());
    let (_, fburst) = f.dial(t0 + ms(5), &l);
    drop(f);
    let (_, out) = l.feed(t0 + ms(6), w.at, &fburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    let (wc, wburst) = w.dial(t0 + ms(7), &l);
    let (_, out) = l.feed(t0 + ms(10), w.at, &wburst);
    assert_eq!(out.resp_count(), S::RESP_N);
    assert_eq!(l.ep.unconfirmed().len(), 1);
    l.no_outcome("an internal eviction queues nothing");
    assert_eq!(internal_endings(&capture), vec!["Evicted".to_owned()]);
    let (_, out) = w.feed(t0 + ms(20), l.at, &out.data());
    let ping = w.install_ping(t0 + ms(20), wc, out.installs);
    let _ = l.feed1(t0 + ms(30), w.at, &ping);
    let (conn, _) = l.confirmed();
    assert_eq!(conn, lc, "the newer session survived the eviction");
}

#[test]
fn an_internal_eviction_is_traced_and_queues_nothing() {
    both!(n9);
}

// ═══════════════════════════════════════════════════════════════════════
// N10
// ═══════════════════════════════════════════════════════════════════════

fn n10<S: Fx>() {
    let t0 = Instant::now();
    let (small, large) = {
        let (w, l) = wl::<S>(t0);
        (seed_of(&w), seed_of(&l))
    };
    let mut n = Node::<S>::new(t0, large, [4; 32], addr(2), Config::default());
    let mut a1 = Node::<S>::new(t0, small, [2; 32], addr(1), Config::default());
    let mut a2 = Node::<S>::new(t0, small, [6; 32], addr(5), Config::default());
    let (_, b2) = a2.dial(t0, &n);
    let (a1c, b1) = a1.dial(t0, &n);
    let (_, out) = n.feed(t0 + ms(10), a2.at, &b2);
    let id = out.one_intro();
    assert!(n.ep.read_identity(t0 + ms(10), id).is_ok());
    let _ = n.after();
    let (nc, _) = n.dial(t0 + ms(11), &a1);
    assert!(n.ep.authenticate(t0 + ms(11), id, S::psk()).is_ok());
    let _ = n.after();
    let u_s = n.ep.answer_kem(t0 + ms(11), id).expect("N loses: answered");
    let _ = n.after();
    let (_, out) = n.feed(t0 + ms(12), a1.at, &b1);
    assert_eq!(
        out.resp_count(),
        S::RESP_N,
        "answered on the internal route"
    );
    assert_eq!(n.ep.unconfirmed().len(), 2);
    let (_, out) = a1.feed(t0 + ms(20), n.at, &out.data());
    let ping = a1.install_ping(t0 + ms(20), a1c, out.installs);
    let (_, out) = n.feed1(t0 + ms(30), a1.at, &ping);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    let (conn, _) = n.confirmed();
    assert_eq!(conn, nc, "the internal session confirms first");
    assert_eq!(
        n.never(),
        (u_s, NeverConfirmed::DiscardedByLaterConfirmation)
    );
    n.no_outcome("nothing else");
    assert_eq!(n.ep.unconfirmed().len(), 0);
}

#[test]
fn the_answer_order_is_one_sequence_across_both_routes() {
    both!(n10);
}

// ═══════════════════════════════════════════════════════════════════════
// N11
// ═══════════════════════════════════════════════════════════════════════

fn n11<S: Fx>() {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let wk = w.key();
    // 1.
    let (lc, lburst) = l.dial(t0, &w);
    // 2.
    let (_, out) = w.feed(t0 + ms(10), l.at, &lburst);
    let (uw, out) = w.stage(t0 + ms(10), out.one_intro());
    let uw = uw.expect("answered");
    // 3.
    let (_, out) = l.feed(t0 + ms(20), w.at, &out.data());
    let ping_l = l.install_ping(t0 + ms(20), lc, out.installs);
    // 4. A second endpoint of W's static, at W's (hinted) address.
    let mut w2 = Node::<S>::new(t0, seed_of(&w), [12; 32], w.at, Config::default());
    let (w2c, b2) = w2.dial(t0 + ms(25), &l);
    let (_, out) = l.feed(t0 + ms(30), w.at, &b2);
    assert_eq!(
        out.resp_count(),
        S::RESP_N,
        "answered between message 2 and ack"
    );
    assert_eq!(l.ep.unconfirmed().len(), 1);
    let m2 = out.data();
    // 5. W confirms; L is acknowledged and holds a dialled LIVE row.
    let _ = w.feed1(t0 + ms(40), l.at, &ping_l);
    let (conn, mut bw) = w.confirmed();
    assert_eq!(conn, uw);
    let _ = acknowledge(&mut bw, w.at, t0 + ms(50), &mut l, lc);
    assert_eq!(l.ep.replacement_basis(&wk), Some(None));
    assert_eq!(
        l.ep.unconfirmed().len(),
        1,
        "the acknowledgement keeps the session"
    );
    // 6.
    let (_, out) = w2.feed(t0 + ms(60), l.at, &m2);
    let ping2 = w2.install_ping(t0 + ms(60), w2c, out.installs);
    // 7.
    let (_, out) = l.feed1(t0 + ms(70), w.at, &ping2);
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert_eq!(out.replaced, vec![lc], "our connection is replaced");
    let (s, _) = l.confirmed();
    assert_ne!(s, lc, "not delivered into the ended dial");
    l.no_outcome("one outcome");
    assert!(matches!(l.ep.replacement_basis(&wk), Some(Some(_))));
    assert_eq!(l.ep.guard_pins(&wk), 1);
}

#[test]
fn an_internal_session_confirming_after_our_ack_replaces_our_connection() {
    both!(n11);
}

// ═══════════════════════════════════════════════════════════════════════
// A claim that fails message 1's tail tag on the internal route
// ═══════════════════════════════════════════════════════════════════════

/// pqIKpsk1 only (the tag needs a PSK to differ): a message 1 claiming the
/// static our dial is pending to, keyed under a PSK the dial does not
/// hold, fails message 1's tail tag under the dial's PSK. It is not
/// answered, and the dial, its attempt, its retry schedule and its
/// PENDING row stay exactly as they were: a claim writes nothing and
/// cancels nothing.
#[test]
fn a_claim_failing_its_tail_tag_leaves_the_dial_pending() {
    type S = k1024p::Suite;
    let capture = Capture::install();
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let wk = w.key();
    let (lc, _) = l.dial(t0, &w);
    let deadline = l.ep.next_deadline();
    let (_, wburst) = w.dial_to(t0, l.at, l.pk.clone(), Psk::from_bytes([9; 32]));
    let (_, out) = l.feed(t0 + ms(10), w.at, &wburst);
    assert_eq!(
        out.resp_count(),
        0,
        "a claim failing its tail tag is not answered"
    );
    assert!(out.tx.is_empty(), "nothing transmitted");
    assert!(out.intros.is_empty(), "not parked");
    assert!(out.failed.is_empty(), "no HandshakeFailed");
    assert!(out.signals.is_empty(), "no KemDialSignal");
    assert_eq!(policy(&capture, "kem_tiebreak_tag_death").len(), 1);
    assert_eq!(
        l.ep.kem_dial_attempts(lc),
        Some(1),
        "the dial is still pending"
    );
    assert_eq!(
        l.ep.next_deadline(),
        deadline,
        "its retry schedule is unmoved"
    );
    assert_eq!(
        l.ep.replacement_basis(&wk),
        Some(None),
        "the PENDING row stays"
    );
    assert_eq!(l.ep.unconfirmed().len(), 0);
}

// ═══════════════════════════════════════════════════════════════════════
// Key-holder pins across an in-place completion
// ═══════════════════════════════════════════════════════════════════════

/// A dial whose pending pinned an existing guard entry, while another chain
/// holds a pin on the same entry: the claim the loser answers pins nothing,
/// and the in-place completion turns the dial's pin into the connection's,
/// so the count is the same before the claim and after the confirmation
/// (neither leaked nor released twice). Saturating releases hide a double
/// release unless another holder exists, hence the second chain.
fn pins_at_an_in_place_completion<S: Fx>() {
    let mut x = crossing::<S>();
    let mut born = x.through4();
    x.step5(&mut born);
    let wk = x.w.key();
    let t0 = x.t0;
    let idx = born.session().expect("a session").our_index;
    let _ = x.l.retire(t0 + secs(1), x.lc, idx);
    // A second chain claiming W's static, parked (L has no dial and no
    // hint), read and authenticated: it holds a pin on W's entry.
    let mut w2 = Node::<S>::new(t0, seed_of(&x.w), [13; 32], addr(9), frozen(4_000_000_000));
    let (_, b2) = w2.dial(t0 + ms(1100), &x.l);
    let (_, out) = x.l.feed(t0 + ms(1110), addr(9), &b2);
    let id = out.one_intro();
    x.l.ep
        .read_identity(t0 + ms(1111), id)
        .expect("read_identity");
    let _ = x.l.after();
    x.l.ep
        .authenticate(t0 + ms(1112), id, S::psk())
        .expect("authenticate");
    let _ = x.l.after();
    // L dials W again: the new pending pins the existing entry.
    let (lc2, _) = x.l.dial(t0 + secs(2), &x.w);
    let pins = x.l.ep.guard_pins(&wk);
    assert!(pins >= 2, "the dial and the second chain both pin: {pins}");
    // A W-seed node with a newer clock at W's (hinted) address dials L: L
    // loses the tie-break and answers on the internal route.
    let mut w3 = Node::<S>::new(t0, seed_of(&x.w), [14; 32], x.w.at, frozen(4_000_000_010));
    let (w3c, b3) = w3.dial(t0 + secs(3), &x.l);
    let (_, out) = x.l.feed(t0 + secs(3) + ms(10), x.w.at, &b3);
    assert_eq!(out.resp_count(), S::RESP_N, "the loser answers");
    assert_eq!(
        x.l.ep.guard_pins(&wk),
        pins,
        "nothing is pinned on the claim"
    );
    let (_, out) = w3.feed(t0 + secs(3) + ms(20), x.l.at, &out.data());
    let ping = w3.install_ping(t0 + secs(3) + ms(20), w3c, out.installs);
    let _ = x.l.feed1(t0 + secs(3) + ms(30), x.w.at, &ping);
    let (conn, _) = x.l.confirmed();
    assert_eq!(conn, lc2, "completed in place, under the dial's id");
    assert_eq!(
        x.l.ep.guard_pins(&wk),
        pins,
        "the dial's pin became the connection's: neither leaked nor released twice"
    );
}

#[test]
fn an_in_place_completion_neither_leaks_nor_double_releases_a_pin() {
    both!(pins_at_an_in_place_completion);
}

// ═══════════════════════════════════════════════════════════════════════
// An internal-route session that ends unconfirmed leaves no route
// ═══════════════════════════════════════════════════════════════════════

/// The loser's internal-route session is reaped unconfirmed; the PING that
/// would have confirmed it then arrives and routes nowhere: the session's
/// index route went with it.
fn no_route_after_an_internal_ending<S: Fx>() {
    let mut x = crossing::<S>();
    x.step1();
    let msg2 = x.step2();
    let ping = x.step3(&msg2);
    let _ = x.l.timeout(x.t0 + ms(10) + secs(4));
    assert_eq!(x.l.ep.unconfirmed().len(), 0, "reaped");
    let (disp, _) = x.l.feed1(x.t0 + ms(10) + secs(4) + ms(1), x.w.at, &ping);
    assert_eq!(disp, Disposition::Done, "no route to an ended session");
}

#[test]
fn an_internal_session_ending_unconfirmed_leaves_no_route() {
    both!(no_route_after_an_internal_ending);
}

// ═══════════════════════════════════════════════════════════════════════
// RD6's answer-order discard reaches one static only
// ═══════════════════════════════════════════════════════════════════════

/// T's session is answered first, W's second, both on the staged route; W's
/// confirmation discards W's earlier sessions only, so T's survives.
fn rd6_keeps_another_statics_session<S: Fx>() {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let mut t = Node::<S>::new(t0, [5; 32], [6; 32], addr(5), Config::default());
    let (_, tb) = t.dial(t0, &l);
    let (_, out) = l.feed(t0 + ms(1), t.at, &tb);
    let (r, _) = l.stage(t0 + ms(2), out.one_intro());
    r.expect("T answered");
    let (wc, wb) = w.dial(t0 + ms(3), &l);
    let (_, out) = l.feed(t0 + ms(4), w.at, &wb);
    let (r, out) = l.stage(t0 + ms(5), out.one_intro());
    let cw = r.expect("W answered");
    assert_eq!(l.ep.unconfirmed().len(), 2);
    let (_, out) = w.feed(t0 + ms(6), l.at, &out.data());
    let ping = w.install_ping(t0 + ms(6), wc, out.installs);
    let _ = l.feed1(t0 + ms(7), w.at, &ping);
    let (conn, _) = l.confirmed();
    assert_eq!(conn, cw);
    l.no_outcome("T's earlier session is not W's to discard");
    assert_eq!(l.ep.unconfirmed().len(), 1, "T's session survives");
}

#[test]
fn the_answer_order_discard_spares_other_statics() {
    both!(rd6_keeps_another_statics_session);
}

// ═══════════════════════════════════════════════════════════════════════
// RD5 reaches one static only
// ═══════════════════════════════════════════════════════════════════════

/// T's session is answered at L; then L's dial to W reads W's message 2.
/// RD5 discards W's unconfirmed sessions only, so T's survives.
fn rd5_keeps_another_statics_session<S: Fx>() {
    let t0 = Instant::now();
    let (mut w, mut l) = wl::<S>(t0);
    let mut t = Node::<S>::new(t0, [5; 32], [6; 32], addr(5), Config::default());
    let (_, tb) = t.dial(t0, &l);
    let (_, out) = l.feed(t0 + ms(1), t.at, &tb);
    let (r, _) = l.stage(t0 + ms(2), out.one_intro());
    r.expect("T answered");
    let (_lc, lb) = l.dial(t0 + ms(3), &w);
    let (_, out) = w.feed(t0 + ms(4), l.at, &lb);
    let (r, out) = w.stage(t0 + ms(5), out.one_intro());
    r.expect("W answers L");
    let (_, out) = l.feed(t0 + ms(6), w.at, &out.data());
    assert_eq!(out.installs.len(), 1, "L's attempt installs");
    l.no_outcome("T's session is not ended by W's message 2");
    assert_eq!(l.ep.unconfirmed().len(), 1, "T's session survives");
}

#[test]
fn rd5_spares_other_statics() {
    both!(rd5_keeps_another_statics_session);
}

// ═══════════════════════════════════════════════════════════════════════
// RD4's refusal at the staged final verb ends the chain
// ═══════════════════════════════════════════════════════════════════════

/// The winner's `Stale` at the KEM final verb is the chain's end: the
/// chain, and the stage-0 slot it held, are gone.
fn rd4_refusal_ends_the_chain<S: Fx>() {
    let (t0, mut w, _l, id, _wc) = n1_setup::<S>();
    assert!(
        w.ep.intro_source(id).is_some(),
        "the chain is held before the verb"
    );
    assert_eq!(w.ep.answer_kem(t0 + ms(14), id), Err(AcceptError::Stale));
    let _ = w.after();
    assert_eq!(w.ep.intro_source(id), None, "the refused chain is gone");
}

#[test]
fn rd4_stale_at_the_final_verb_ends_the_chain() {
    both!(rd4_refusal_ends_the_chain);
}

// ═══════════════════════════════════════════════════════════════════════
// The eager path's fault count: same bytes, newer bytes
// ═══════════════════════════════════════════════════════════════════════

/// A hinted message 1 whose eager decapsulation faults parks with count 1;
/// the same bytes again (a network duplicate) refresh the entry without a
/// second surfacing and add one; the dialler's retry, fresh bytes from the
/// same source, replaces the entry's bytes and the count starts again at
/// 1: a newer same-source initiation replaces the entry's bytes, so the
/// count resets, as for a new entry.
fn eager_fault_count_same_and_newer_bytes<S: Fx>() {
    let t0 = Instant::now();
    let mut a = Node::<S>::new(t0, [3; 32], [4; 32], addr(2), Config::default());
    let mut b = Node::<S>::new(t0, [1; 32], [2; 32], addr(1), Config::default());
    let _ = a.dial(t0, &b);
    let (bc, bburst) = b.dial(t0, &a);
    a.counter.fail_next_decaps(100);
    let (_, out) = a.feed(t0 + ms(10), b.at, &bburst);
    let id = out.one_intro();
    assert_eq!(a.ep.kem_decap_faults(id), 1, "the first eager fault");
    let (_, out) = a.feed(t0 + ms(11), b.at, &bburst);
    assert!(out.intros.is_empty(), "refreshed, not surfaced again");
    assert_eq!(a.ep.kem_decap_faults(id), 2, "the same bytes add one");
    let d = b.ep.next_deadline().expect("the retry is scheduled");
    let out = b.timeout(d);
    assert_eq!(
        b.ep.kem_dial_attempts(bc),
        Some(2),
        "the retry is a new attempt"
    );
    let (_, out) = a.feed(d + ms(1), b.at, &out.data());
    assert!(out.intros.is_empty(), "the newer bytes refresh the entry");
    assert_eq!(a.ep.kem_decap_faults(id), 1, "newer bytes reset the count");
}

#[test]
fn an_eager_fault_on_the_same_bytes_adds_one_and_newer_bytes_reset() {
    both!(eager_fault_count_same_and_newer_bytes);
}

// ═══════════════════════════════════════════════════════════════════════
// The hint is the exact address
// ═══════════════════════════════════════════════════════════════════════

/// W's message 1 from W's host but another port is not from the hinted
/// address: it is parked as an `Intro`, not read eagerly, not answered.
fn hint_is_the_exact_address<S: Fx>() {
    let mut x = crossing::<S>();
    let other = SocketAddr::new(x.w.at.ip(), x.w.at.port() + 1);
    let (_, out) = x.l.feed(x.t0 + ms(10), other, &x.wburst);
    assert_eq!(out.intros.len(), 1, "parked: the source is not hinted");
    assert_eq!(out.resp_count(), 0, "not answered");
    assert_eq!(x.l.ep.unconfirmed().len(), 0);
}

#[test]
fn a_message1_from_another_port_of_the_hinted_host_is_parked() {
    both!(hint_is_the_exact_address);
}

// ═══════════════════════════════════════════════════════════════════════
// A malformed message 1 on the eager path is dropped
// ═══════════════════════════════════════════════════════════════════════

/// A charged, mac1-valid message 1 from the hinted address whose bytes
/// hiss refuses is the peer's fault: dropped silently, not parked, nothing
/// sent.
fn malformed_eager_read_is_dropped<S: Fx>() {
    let t0 = Instant::now();
    let (w, mut l) = wl::<S>(t0);
    let (lc, _) = l.dial(t0, &w);
    let garbage = vec![0x5a_u8; <S as Channel>::MSG1_LEN];
    let frags =
        crate::packet::fragment::frame_init_frags::<S>(77, &garbage, &Mac1Key::derive(&l.key()))
            .expect("framed");
    let (_, out) = l.feed(t0 + ms(10), w.at, &frags);
    assert!(out.intros.is_empty(), "a malformed claim is not parked");
    assert!(out.tx.is_empty(), "nothing sent");
    assert_eq!(l.ep.unconfirmed().len(), 0);
    assert_eq!(l.ep.kem_dial_attempts(lc), Some(1), "the dial is untouched");
}

#[test]
fn a_malformed_message1_on_the_eager_path_is_dropped() {
    both!(malformed_eager_read_is_dropped);
}
