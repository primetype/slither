//! Acceptance tests of the kept KEM session's delivery through `accept()`:
//! a session L answered on the internal route of a simultaneous open that
//! confirms when L no longer dials its peer and no handle waits on it is
//! offered once through `accept()` as an ordinary `Intro`, whose rungs
//! resolve at once, send nothing and spend no KEM operation; dropping any
//! object of that chain closes the connection; untaken, it is closed
//! `INTRO_TTL` after its confirmation; a connection that ends first is
//! withdrawn; it queues behind an earlier parked chain.
//!
//! Each test carries one fixed name and names, in its doc, the broken build
//! it exists to turn red. Each scenario runs on both parameter sets
//! (ML-KEM-768 pqIK and ML-KEM-1024 pqIKpsk1) unless it says otherwise,
//! each on a fresh network and fresh endpoints. The scenarios are labelled
//! A1, A2, ... in the doc of each test; the label is also the prefix of the
//! test function's name (`a1`, `a2`, ...).
//!
//! Real shell drivers over `testutil::Network` on tokio's paused clock:
//! nothing sleeps on a real clock, and every instant is `t0` plus a literal.
//! The one-way delay is 50 ms both ways with no jitter.
//!
//! The rig ("RIG" below): W, the winner of the tie-break comparison (AD-6),
//! at 10.0.0.1, its PING dropped and so are that PING's two resends before
//! 900 ms; L, the loser, at 10.0.0.2. Both dial each other at `t0`. L
//! answers W's message 1 on the internal route at 50 ms and drops its own
//! `Connecting` at 51 ms. W's PING is injected at 900 ms: the session
//! confirms with no dial pending and no handle waiting. A "take" is
//! `accept()` raced (biased) against `settle()`. A "CLOSE" is a Data
//! datagram (first byte 3) of 33 B from L.

use std::cell::RefCell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

use hiss::psk::Psk;
use tokio::time::{Instant, sleep_until, timeout};

use crate::error::{AcceptError, AuthError, ConnectError, ConnectionLost, IntroError};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::Handshake;
use crate::packet::kem_handshake::KemHandshake;
use crate::shell::wire::Wire;
use crate::shell::{CheckedClaim, Claimed, Connecting, Connection, Endpoint, Intro};
use crate::testutil::kem::{CountingKemIdentity, KemCounter};
use crate::testutil::{CountingIdentity, FlakyPolicy, FlakyWire, Network, local, settle};

// ═══════════════════════════════════════════════════════════════════════
// Literals (specification sections 1 and 4)
// ═══════════════════════════════════════════════════════════════════════

/// One-way delay, both ways, no jitter.
const D: Duration = Duration::from_millis(50);

/// Packet type byte of a Data packet (byte 0 of the datagram).
const TYPE_DATA: u8 = 3;

/// The bare PING an initiator owes at install: a Data packet of 31 B.
const PING_LEN: usize = 31;

/// L's CLOSE (code 0, empty reason): a Data packet of 33 B.
const CLOSE_LEN: usize = 33;

/// The third peer of A13.
const X_SEED: [u8; 32] = [9; 32];

/// The plain inbound of A16: initiator and responder identity seeds.
const I_SEED: [u8; 32] = [3; 32];
const R_SEED: [u8; 32] = [1; 32];

fn rng_of(n: u8) -> [u8; 32] {
    match n {
        1 => [4; 32],
        2 => [2; 32],
        3 => [6; 32],
        _ => panic!("no endpoint is placed at 10.0.0.{n}"),
    }
}

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 4000)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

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
type KemPk<S> = PublicKeyOf<Id<S>>;
type Checked<S> = Pin<Box<dyn Future<Output = Result<CheckedClaim<Id<S>>, AuthError>>>>;

/// One ML-KEM parameter set.
trait Set: KemHandshake + Sized + 'static {
    /// Parameter set, for messages.
    const NAME: &'static str;
    /// `INIT_FRAG`s per message 1, which is also the initiator's send
    /// index of its bare PING.
    const INIT: usize;
    /// The identity seed that loses the tie-break comparison, and the one
    /// that wins.
    const LOSER: [u8; 32];
    const WINNER: [u8; 32];
    /// The PSK the initiator dials under and the responder checks with.
    fn psk() -> <Self as Handshake>::Psk;
    /// The check rung the application calls on this set: `check_claim()`
    /// on pqIK, `check_claim_with(psk)` on pqIKpsk1.
    fn check(claimed: Claimed<Id<Self>>) -> Checked<Self>;
}

impl Set for k768::Suite {
    const NAME: &'static str = "ML-KEM-768";
    const INIT: usize = 3;
    const LOSER: [u8; 32] = [3; 32];
    const WINNER: [u8; 32] = [1; 32];
    fn psk() -> <Self as Handshake>::Psk {}
    fn check(claimed: Claimed<Id<Self>>) -> Checked<Self> {
        Box::pin(claimed.check_claim())
    }
}

impl Set for k1024p::Suite {
    const NAME: &'static str = "ML-KEM-1024";
    const INIT: usize = 5;
    const LOSER: [u8; 32] = [1; 32];
    const WINNER: [u8; 32] = [3; 32];
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
    }
    fn check(claimed: Claimed<Id<Self>>) -> Checked<Self> {
        Box::pin(claimed.check_claim_with(Self::psk()))
    }
}

/// Run `body` on both parameter sets, each in its own `LocalSet`.
macro_rules! both {
    ($body:ident) => {
        local($body::<k768::Suite>()).await;
        local($body::<k1024p::Suite>()).await;
    };
}

// ═══════════════════════════════════════════════════════════════════════
// The rig
// ═══════════════════════════════════════════════════════════════════════

/// One datagram as it left a wire, with the instant it left.
#[derive(Clone, Debug)]
struct Sent {
    at: Instant,
    bytes: Vec<u8>,
}

type Log = Rc<RefCell<Vec<Sent>>>;

/// A `FlakyWire` whose every `send_to` is logged with its instant before
/// the wire's policy sees it. It changes no send index.
struct StampedWire {
    inner: FlakyWire,
    log: Log,
}

impl Wire for StampedWire {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.log.borrow_mut().push(Sent {
            at: Instant::now(),
            bytes: buf.to_vec(),
        });
        Wire::send_to(&self.inner, buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        Wire::recv_from(&self.inner, buf).await
    }
}

/// One endpoint, its static, its send log and its KEM operation counter.
struct Node<S: Set> {
    ep: Rc<Endpoint<Id<S>>>,
    key: KemPk<S>,
    log: Log,
    kem: KemCounter,
    at: SocketAddr,
}

/// An endpoint at 10.0.0.`n`, identity seeded `seed`, its wire dropping
/// exactly its sends `drop` (0-based), 50 ms one-way delay.
fn node<S: Set>(net: &Network, n: u8, seed: [u8; 32], drop: &[usize]) -> Node<S> {
    let id = Id::<S>::seeded(seed);
    let key = id.public_static().clone();
    let kem = id.counter();
    let log = Log::default();
    let policy = FlakyPolicy::drop_at(drop.iter().copied()).with_delay(D, Duration::ZERO);
    let wire = StampedWire {
        inner: net.wire_with(addr(n), policy),
        log: Rc::clone(&log),
    };
    let ep = Endpoint::<Id<S>>::builder()
        .identity(id)
        .wire(wire)
        .rng_seed(rng_of(n))
        .build();
    Node {
        ep: Rc::new(ep),
        key,
        log,
        kem,
        at: addr(n),
    }
}

impl<S: Set> Node<S> {
    fn sent(&self) -> Vec<Sent> {
        self.log.borrow().clone()
    }

    /// The datagram this node sent at index `k`, checked to be a bare PING.
    fn ping_at(&self, k: usize) -> Vec<u8> {
        let sent = self.sent();
        let ping = sent
            .get(k)
            .unwrap_or_else(|| panic!("{}: no send at index {k}", S::NAME));
        assert_eq!(
            ping.bytes.len(),
            PING_LEN,
            "{}: send {k} is the PING",
            S::NAME
        );
        assert_eq!(ping.bytes[0], TYPE_DATA, "{}: send {k} is Data", S::NAME);
        ping.bytes.clone()
    }

    /// The CLOSEs (Data, 33 B) this node sent, as offsets from `t0`.
    fn closes(&self, t0: Instant) -> Vec<Duration> {
        self.sent()
            .into_iter()
            .filter(|s| s.bytes.len() == CLOSE_LEN && s.bytes[0] == TYPE_DATA)
            .map(|s| s.at - t0)
            .collect()
    }
}

fn key_bytes<K: AsRef<[u8]>>(key: &K) -> Vec<u8> {
    key.as_ref().to_vec()
}

/// The node's driver is still running: a stopped driver sends nothing and
/// offers nothing, which would satisfy every "nothing" assertion vacuously.
fn assert_alive<S: Set>(n: &Node<S>, what: &str) {
    assert!(
        !n.ep.shell.driver_stopped(),
        "{}: {what}: the driver is still running",
        S::NAME
    );
}

/// `from` dials `to` under the suite's PSK; the dial must be admitted.
fn dial<S: Set>(from: &Node<S>, to: &Node<S>) -> Connecting<Id<S>> {
    from.ep
        .connect_with(to.at, to.key.clone(), S::psk())
        .expect("the dial is admitted")
}

/// `from` dials `to` again: the dial must be refused `AlreadyConnected`.
fn assert_redial_refused<S: Set>(from: &Node<S>, to: &Node<S>, what: &str) {
    let again = from.ep.connect_with(to.at, to.key.clone(), S::psk());
    assert!(
        matches!(again, Err(ConnectError::AlreadyConnected)),
        "{}: {what}: the dial is AlreadyConnected",
        S::NAME
    );
}

/// A future's output and the instant it resolved.
type Seen<T> = Rc<RefCell<Option<(Instant, T)>>>;

/// Spawn `fut` and record when it resolves, and with what.
fn watch<T: 'static>(fut: impl Future<Output = T> + 'static) -> Seen<T> {
    let seen: Seen<T> = Rc::new(RefCell::new(None));
    let slot = Rc::clone(&seen);
    tokio::task::spawn_local(async move {
        let out = fut.await;
        *slot.borrow_mut() = Some((Instant::now(), out));
    });
    seen
}

fn resolved<T>(seen: &Seen<T>) -> bool {
    seen.borrow().is_some()
}

/// Take a resolved future's instant and output.
fn taken<T>(seen: &Seen<T>, what: &str) -> (Instant, T) {
    seen.borrow_mut()
        .take()
        .unwrap_or_else(|| panic!("{what}: not resolved"))
}

/// Sleep to `t0 + n` ms, then let every driver finish that instant.
async fn at(t0: Instant, n: u64) {
    sleep_until(t0 + ms(n)).await;
    settle().await;
}

fn connection<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(c) => c,
        Err(e) => panic!("{what}: expected Ok, got Err({e:?})"),
    }
}

/// A message `from` sends is read on `to`.
async fn flows<S: crate::packet::SessionKeys>(
    from: &Connection<S>,
    to: &Connection<S>,
    msg: &[u8],
) {
    from.send_message(msg).await.expect("send_message");
    let got = timeout(Duration::from_secs(2), to.recv_message())
        .await
        .expect("the payload arrives within 2 s")
        .expect("recv_message");
    assert_eq!(got, msg, "the payload is read whole");
}

/// Watch a `Connection` end, handing it back with its loss.
fn watch_closed<S: crate::packet::SessionKeys + 'static>(
    conn: Connection<S>,
) -> Seen<(ConnectionLost, Connection<S>)> {
    watch(async move {
        let lost = conn.closed().await;
        (lost, conn)
    })
}

/// A take: `accept()` raced (biased) against `settle()`. `None` when no
/// item is ready once every driver has settled.
async fn take<I: Identity>(ep: &Endpoint<I>) -> Option<Intro<I>> {
    tokio::select! {
        biased;
        intro = ep.accept() => intro,
        () = settle() => None,
    }
}

/// A take that drops (silently rejects) parked chains and returns the
/// first item that is not one.
async fn take_unparked<I: Identity>(ep: &Endpoint<I>) -> Option<Intro<I>> {
    loop {
        let intro = take(ep).await?;
        if !intro.is_parked_chain() {
            return Some(intro);
        }
    }
}

/// W and L as the RIG leaves them; W's `Connecting` watched.
struct Rig<S: Set> {
    net: Network,
    w: Node<S>,
    l: Node<S>,
    wc: Seen<Result<Connection<S>, ConnectError>>,
}

/// The RIG through confirmation, the clock left at 900 ms (the inject's
/// instant, settled).
async fn rig<S: Set>(t0: Instant) -> Rig<S> {
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    at(t0, 51).await;
    drop(lc);
    at(t0, 900).await;
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    settle().await;
    Rig { net, w, l, wc }
}

/// W's `Connecting`, which resolves at 950 ms (L's 900 ms reply + 50 ms).
async fn w_connection<S: Set>(
    t0: Instant,
    wc: &Seen<Result<Connection<S>, ConnectError>>,
) -> Connection<S> {
    at(t0, 950).await;
    let (when, out) = taken(wc, "W's Connecting");
    assert_eq!(when - t0, ms(950), "{}: W's Connecting at 950 ms", S::NAME);
    connection(out, "W's Connecting")
}

/// The kept session's Intro, taken at 901 ms and checked not parked.
async fn take_kept<S: Set>(t0: Instant, l: &Node<S>) -> Intro<Id<S>> {
    at(t0, 901).await;
    let intro = take(&l.ep)
        .await
        .unwrap_or_else(|| panic!("{}: the kept session is offered at 901 ms", S::NAME));
    assert!(
        !intro.is_parked_chain(),
        "{}: the item is the kept session",
        S::NAME
    );
    intro
}

// ═══════════════════════════════════════════════════════════════════════
// A1
// ═══════════════════════════════════════════════════════════════════════

/// A1. The kept session is offered through `accept()`, once. An `accept()`
/// probe spawned at `t0` is unresolved at 899 ms; by 901 ms it has resolved
/// with an `Intro` from 10.0.0.1:4000 that is not a parked chain; a second
/// take at 901 ms is `None`.
///
/// Broken: no delivery (the probe never resolves); delivery at message 2
/// (the probe resolves at 50 ms); delivered twice.
#[tokio::test(start_paused = true)]
async fn kept_session_is_offered_through_accept_once() {
    both!(a1);
}

async fn a1<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let ep = Rc::clone(&l.ep);
    let probe = watch(async move { ep.accept().await });
    let _wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    at(t0, 51).await;
    drop(lc);

    at(t0, 899).await;
    assert!(!resolved(&probe), "{}: probe unresolved at 899 ms", S::NAME);
    at(t0, 900).await;
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    at(t0, 901).await;
    let (when, out) = taken(&probe, "the accept() probe");
    assert!(when - t0 >= ms(900), "{}: not before the PING", S::NAME);
    let intro = out.unwrap_or_else(|| panic!("{}: the probe yields an Intro", S::NAME));
    assert_eq!(intro.source(), addr(1), "{}: source 10.0.0.1:4000", S::NAME);
    assert!(!intro.is_parked_chain(), "{}: not a parked chain", S::NAME);
    assert!(take(&l.ep).await.is_none(), "{}: offered once", S::NAME);
    assert_alive(&l, "A1 L at 901 ms");
}

// ═══════════════════════════════════════════════════════════════════════
// A2
// ═══════════════════════════════════════════════════════════════════════

/// A2. The kept ladder resolves at once and sends nothing. At 901 ms:
/// take, `read_identity`, the check rung, `answer`, await the handle.
/// Every rung is `Ok`; `claimed_static()` is W's at both rungs; the handle
/// resolves at 901 ms; L sent no datagram and ran no KEM operation over the
/// ladder; the `Connection` names W; W's `Connecting` resolves at 950 ms;
/// payloads flow both ways.
///
/// Broken: the rung reaches the core (read -> `Expired`); the handle waits
/// for a confirmation that already happened (never resolves); message 2
/// re-sent.
#[tokio::test(start_paused = true)]
async fn kept_ladder_resolves_at_once_and_sends_nothing() {
    both!(a2);
}

async fn a2<S: Set>() {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w,
        l,
        wc,
    } = rig::<S>(t0).await;
    at(t0, 901).await;
    let sent_before = l.sent().len();
    let kem_before = l.kem.calls();

    let intro = take(&l.ep)
        .await
        .unwrap_or_else(|| panic!("{}: the kept session is offered", S::NAME));
    let claimed = connection(
        intro.read_identity().await.map_err(|e| e.into_error()),
        "read_identity",
    );
    assert_eq!(
        key_bytes(claimed.claimed_static()),
        key_bytes(&w.key),
        "{}: read names W",
        S::NAME
    );
    let checked = connection(S::check(claimed).await, "the check rung");
    assert_eq!(
        key_bytes(checked.claimed_static()),
        key_bytes(&w.key),
        "{}: check names W",
        S::NAME
    );
    let answering = connection(checked.answer().await, "answer");
    let handle = watch(answering);
    settle().await;
    let (when, out) = taken(&handle, "the Answering");
    assert_eq!(
        when - t0,
        ms(901),
        "{}: the handle resolves at 901 ms",
        S::NAME
    );
    let kept = connection(out, "the Answering");
    assert_eq!(
        key_bytes(&kept.remote_static()),
        key_bytes(&w.key),
        "{}: the Connection names W",
        S::NAME
    );
    assert_eq!(
        l.sent().len(),
        sent_before,
        "{}: L sent nothing over the ladder",
        S::NAME
    );
    assert_eq!(
        l.kem.calls(),
        kem_before,
        "{}: no KEM operation over the ladder",
        S::NAME
    );

    let w_conn = w_connection(t0, &wc).await;
    flows(&w_conn, &kept, b"a2 W to L").await;
    flows(&kept, &w_conn, b"a2 L to W").await;
}

// ═══════════════════════════════════════════════════════════════════════
// A3
// ═══════════════════════════════════════════════════════════════════════

/// A3 (pqIKpsk1 only). The check rung on a kept session does not check
/// the PSK: `check_claim_with` under a PSK W never used ([0x55; 32]) is
/// `Ok`, the handle resolves `Ok` at 901 ms, a payload flows.
///
/// Broken: the rung compares the PSK or re-runs the handshake.
#[tokio::test(start_paused = true)]
async fn kept_check_does_not_check_the_psk() {
    local(a3()).await;
}

async fn a3() {
    type S = k1024p::Suite;
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w: _w,
        l,
        wc,
    } = rig::<S>(t0).await;
    let intro = take_kept(t0, &l).await;
    let claimed = connection(
        intro.read_identity().await.map_err(|e| e.into_error()),
        "read_identity",
    );
    let checked = connection(
        claimed.check_claim_with(Psk::from_bytes([0x55; 32])).await,
        "check_claim_with(another PSK)",
    );
    let handle = watch(connection(checked.answer().await, "answer"));
    settle().await;
    let (when, out) = taken(&handle, "the Answering");
    assert_eq!(when - t0, ms(901), "A3: the handle resolves at 901 ms");
    let kept = connection(out, "the Answering");
    let w_conn = w_connection(t0, &wc).await;
    flows(&w_conn, &kept, b"a3").await;
}

// ═══════════════════════════════════════════════════════════════════════
// A4
// ═══════════════════════════════════════════════════════════════════════

/// A4. L's dial to W is `AlreadyConnected` while the session is kept (at
/// 901 ms, before the take) and after the take.
///
/// Broken: the already-connected check bypassed for a kept session.
#[tokio::test(start_paused = true)]
async fn connect_to_kept_peer_is_already_connected() {
    both!(a4);
}

async fn a4<S: Set>() {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w,
        l,
        wc: _wc,
    } = rig::<S>(t0).await;
    at(t0, 901).await;
    assert_redial_refused(&l, &w, "before the take");
    let intro = take_kept(t0, &l).await;
    let claimed = connection(
        intro.read_identity().await.map_err(|e| e.into_error()),
        "read_identity",
    );
    let checked = connection(S::check(claimed).await, "the check rung");
    let handle = watch(connection(checked.answer().await, "answer"));
    settle().await;
    let (_, out) = taken(&handle, "the Answering");
    let _kept = connection(out, "the Answering");
    assert_redial_refused(&l, &w, "after the take");
}

// ═══════════════════════════════════════════════════════════════════════
// A5 to A9: dropping any object of the chain closes the kept session
// ═══════════════════════════════════════════════════════════════════════

/// Which object of the kept chain the application drops at 901 ms.
#[derive(Clone, Copy, Debug)]
enum Dropped {
    Intro,
    Claimed,
    CheckedClaim,
    AnswerFuture,
    Answering,
}

/// RIG; take at 901 ms and drop `what`. L sends a CLOSE at 901 ms (and no
/// other); W's `Connection` (from its `Connecting` at 950 ms) ends at
/// 951 ms (901 + 50) with `PeerClosed { code: 0, reason: [] }`; no take at
/// 1100 ms; L's dial to W is refused at 5900 ms and admitted at 5901 ms.
async fn dropped<S: Set>(what: Dropped) {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w,
        l,
        wc,
    } = rig::<S>(t0).await;
    let intro = take_kept(t0, &l).await;
    assert!(
        l.closes(t0).is_empty(),
        "{}: {what:?}: no CLOSE before the drop",
        S::NAME
    );
    match what {
        Dropped::Intro => drop(intro),
        _ => {
            let claimed = connection(
                intro.read_identity().await.map_err(|e| e.into_error()),
                "read_identity",
            );
            match what {
                Dropped::Claimed => drop(claimed),
                _ => {
                    let checked = connection(S::check(claimed).await, "the check rung");
                    match what {
                        Dropped::CheckedClaim => drop(checked),
                        Dropped::AnswerFuture => {
                            let polled = tokio::select! {
                                biased;
                                _ = checked.answer() => true,
                                () = std::future::ready(()) => false,
                            };
                            assert!(!polled, "{}: the ready arm wins", S::NAME);
                        }
                        _ => {
                            let answering = connection(checked.answer().await, "answer");
                            drop(answering);
                        }
                    }
                }
            }
        }
    }
    settle().await;
    assert_eq!(
        Instant::now() - t0,
        ms(901),
        "{}: {what:?}: still 901 ms",
        S::NAME
    );
    assert_eq!(
        l.closes(t0),
        vec![ms(901)],
        "{}: {what:?}: one CLOSE from L at 901 ms",
        S::NAME
    );

    let w_conn = w_connection(t0, &wc).await;
    let w_ends = watch_closed(w_conn);
    settle().await;
    assert!(
        !resolved(&w_ends),
        "{}: {what:?}: W live at 950 ms",
        S::NAME
    );
    at(t0, 951).await;
    let (when, (lost, _w_conn)) = taken(&w_ends, "W's Connection");
    assert_eq!(
        when - t0,
        ms(951),
        "{}: {what:?}: W's ends at 951 ms",
        S::NAME
    );
    assert_eq!(
        lost,
        ConnectionLost::PeerClosed {
            code: 0,
            reason: vec![]
        },
        "{}: {what:?}: W sees L's CLOSE",
        S::NAME
    );

    at(t0, 1100).await;
    assert!(
        take(&l.ep).await.is_none(),
        "{}: {what:?}: no take at 1100 ms",
        S::NAME
    );
    at(t0, 5900).await;
    assert_redial_refused(&l, &w, "at 5900 ms");
    at(t0, 5901).await;
    assert!(
        l.ep.connect_with(w.at, w.key.clone(), S::psk()).is_ok(),
        "{}: {what:?}: L's dial to W admitted at 5901 ms",
        S::NAME
    );
}

/// A5. Dropping the `Intro` closes the kept session (literals on
/// [`dropped`]).
///
/// Broken: the drop is a silent reject (W live at 1100 ms, L's dial
/// refused for ever).
#[tokio::test(start_paused = true)]
async fn dropping_the_intro_closes_the_kept_session() {
    local(dropped::<k768::Suite>(Dropped::Intro)).await;
    local(dropped::<k1024p::Suite>(Dropped::Intro)).await;
}

/// A6. Dropping the `Claimed` closes the kept session (A5's literals).
///
/// Broken: the drop is a silent reject.
#[tokio::test(start_paused = true)]
async fn dropping_the_claimed_closes_the_kept_session() {
    local(dropped::<k768::Suite>(Dropped::Claimed)).await;
    local(dropped::<k1024p::Suite>(Dropped::Claimed)).await;
}

/// A7. Dropping the `CheckedClaim` closes the kept session (A5's literals).
///
/// Broken: the drop is a silent reject.
#[tokio::test(start_paused = true)]
async fn dropping_the_checked_claim_closes_the_kept_session() {
    local(dropped::<k768::Suite>(Dropped::CheckedClaim)).await;
    local(dropped::<k1024p::Suite>(Dropped::CheckedClaim)).await;
}

/// A8. Dropping the `answer()` future after one poll, before the driver
/// runs it, closes the kept session (A5's literals).
///
/// Broken: the closed-reply branch missing (the session is taken by no
/// one, W live).
#[tokio::test(start_paused = true)]
async fn dropping_the_answer_future_closes_the_kept_session() {
    local(dropped::<k768::Suite>(Dropped::AnswerFuture)).await;
    local(dropped::<k1024p::Suite>(Dropped::AnswerFuture)).await;
}

/// A9. Dropping the `Answering` unpolled closes the kept session (A5's
/// literals).
///
/// Broken: the dropped handle leaves the session open.
#[tokio::test(start_paused = true)]
async fn dropping_the_handle_closes_the_kept_session() {
    local(dropped::<k768::Suite>(Dropped::Answering)).await;
    local(dropped::<k1024p::Suite>(Dropped::Answering)).await;
}

// ═══════════════════════════════════════════════════════════════════════
// A10, A11: the lifetime
// ═══════════════════════════════════════════════════════════════════════

/// A10. Untaken, the kept session is closed `INTRO_TTL` (15 s) after its
/// confirmation: W's `Connection` live at 15 899 ms; a CLOSE from L at
/// 15 900 ms (900 + 15 000), none before; W's ends at 15 950 ms
/// (15 900 + 50) with `PeerClosed { code: 0, reason: [] }`; no take at
/// 16 000 ms.
///
/// Broken: no lifetime (W live at 16 s); a lifetime from the take, or of
/// 4 s.
#[tokio::test(start_paused = true)]
async fn kept_session_expires_after_intro_ttl() {
    both!(a10);
}

async fn a10<S: Set>() {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w: _w,
        l,
        wc,
    } = rig::<S>(t0).await;
    let w_ends = watch_closed(w_connection(t0, &wc).await);
    at(t0, 15_899).await;
    assert!(!resolved(&w_ends), "{}: W live at 15 899 ms", S::NAME);
    assert!(
        l.closes(t0).is_empty(),
        "{}: no CLOSE before 15 900 ms",
        S::NAME
    );
    at(t0, 15_900).await;
    assert_eq!(
        l.closes(t0),
        vec![ms(15_900)],
        "{}: L's CLOSE at 15 900 ms",
        S::NAME
    );
    at(t0, 15_949).await;
    assert!(!resolved(&w_ends), "{}: W live at 15 949 ms", S::NAME);
    at(t0, 15_950).await;
    let (when, (lost, _w_conn)) = taken(&w_ends, "W's Connection");
    assert_eq!(when - t0, ms(15_950), "{}: W's ends at 15 950 ms", S::NAME);
    assert_eq!(
        lost,
        ConnectionLost::PeerClosed {
            code: 0,
            reason: vec![]
        },
        "{}: W sees L's CLOSE",
        S::NAME
    );
    at(t0, 16_000).await;
    assert!(
        take(&l.ep).await.is_none(),
        "{}: no take at 16 000 ms",
        S::NAME
    );
    assert_alive(&l, "A10 L at 16 s");
}

/// Which object of the kept chain the application holds past expiry.
#[derive(Clone, Copy, Debug)]
enum Held {
    Intro,
    Claimed,
    CheckedClaim,
}

/// A11. A rung held from 901 ms to 16 000 ms (past the 15 900 ms expiry)
/// answers as for an expired chain: `read_identity()` ->
/// `IntroError::Expired`; the check rung -> `AuthError::Expired`;
/// `answer()` -> `AcceptError::Stale`.
///
/// Broken: the rung still answers `Ok` on a closed session.
#[tokio::test(start_paused = true)]
async fn held_rungs_answer_as_expired_after_intro_ttl() {
    for held in [Held::Intro, Held::Claimed, Held::CheckedClaim] {
        local(a11::<k768::Suite>(held)).await;
        local(a11::<k1024p::Suite>(held)).await;
    }
}

async fn a11<S: Set>(held: Held) {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w: _w,
        l,
        wc: _wc,
    } = rig::<S>(t0).await;
    let intro = take_kept(t0, &l).await;
    match held {
        Held::Intro => {
            at(t0, 16_000).await;
            match intro.read_identity().await {
                Ok(_) => panic!("{}: a held Intro's read answers Expired", S::NAME),
                Err(e) => assert_eq!(e.into_error(), IntroError::Expired, "{}: read", S::NAME),
            }
        }
        Held::Claimed | Held::CheckedClaim => {
            let claimed = connection(
                intro.read_identity().await.map_err(|e| e.into_error()),
                "read_identity",
            );
            if let Held::Claimed = held {
                at(t0, 16_000).await;
                let checked = S::check(claimed).await;
                assert!(
                    matches!(checked, Err(AuthError::Expired)),
                    "{}: a held Claimed's check answers Expired",
                    S::NAME
                );
            } else {
                let checked = connection(S::check(claimed).await, "the check rung");
                at(t0, 16_000).await;
                let answered = checked.answer().await;
                assert!(
                    matches!(answered, Err(AcceptError::Stale)),
                    "{}: a held CheckedClaim's answer is Stale",
                    S::NAME
                );
            }
        }
    }
    assert_alive(&l, "A11 L at 16 s");
}

// ═══════════════════════════════════════════════════════════════════════
// A12
// ═══════════════════════════════════════════════════════════════════════

/// A12. A kept session whose connection ends on its own is withdrawn: W
/// closes its `Connection` at 950 ms (`close(0, b"bye")`, dropped); no take
/// at 1100 ms. In a second run an `Intro` taken at 901 ms and read at
/// 1100 ms answers `IntroError::Expired`.
///
/// Broken: no prune (an item offered for a dead connection).
#[tokio::test(start_paused = true)]
async fn peer_close_withdraws_the_kept_session() {
    both!(a12_untaken);
    both!(a12_held);
}

/// W closes its `Connection` at 950 ms and drops it.
async fn w_closes_at_950<S: Set>(t0: Instant, wc: &Seen<Result<Connection<S>, ConnectError>>) {
    let w_conn = w_connection(t0, wc).await;
    tokio::task::spawn_local(async move {
        w_conn.close(0, b"bye").await;
        drop(w_conn);
    });
    settle().await;
}

async fn a12_untaken<S: Set>() {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w: _w,
        l,
        wc,
    } = rig::<S>(t0).await;
    w_closes_at_950(t0, &wc).await;
    at(t0, 1100).await;
    assert!(
        take(&l.ep).await.is_none(),
        "{}: no take at 1100 ms",
        S::NAME
    );
    assert_alive(&l, "A12 L at 1100 ms");
}

async fn a12_held<S: Set>() {
    let t0 = Instant::now();
    let Rig {
        net: _net,
        w: _w,
        l,
        wc,
    } = rig::<S>(t0).await;
    let intro = take_kept(t0, &l).await;
    w_closes_at_950(t0, &wc).await;
    at(t0, 1100).await;
    match intro.read_identity().await {
        Ok(_) => panic!("{}: the held Intro's read answers Expired", S::NAME),
        Err(e) => assert_eq!(
            e.into_error(),
            IntroError::Expired,
            "{}: read at 1100 ms",
            S::NAME
        ),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// A13
// ═══════════════════════════════════════════════════════════════════════

/// A13. The kept session queues behind an Intro that became ready before
/// it: X at 10.0.0.3 (identity seed [9; 32]) dials L at 800 ms (its message
/// 1 parks at 850 ms); two takes at 901 ms yield 10.0.0.3:4000, then
/// 10.0.0.1:4000.
///
/// Broken: the kept session pushed to the front of the ready queue.
#[tokio::test(start_paused = true)]
async fn kept_session_queues_behind_an_earlier_intro() {
    both!(a13);
}

async fn a13<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let x = node::<S>(&net, 3, X_SEED, &[]);
    let _wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    at(t0, 51).await;
    drop(lc);
    at(t0, 800).await;
    let _xc = watch(dial(&x, &l));
    at(t0, 900).await;
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    at(t0, 901).await;
    let first = take(&l.ep)
        .await
        .unwrap_or_else(|| panic!("{}: a first item at 901 ms", S::NAME));
    let second = take(&l.ep)
        .await
        .unwrap_or_else(|| panic!("{}: a second item at 901 ms", S::NAME));
    assert_eq!(
        first.source(),
        addr(3),
        "{}: X's parked chain first",
        S::NAME
    );
    assert!(first.is_parked_chain(), "{}: the first is parked", S::NAME);
    assert_eq!(
        second.source(),
        addr(1),
        "{}: the kept session second",
        S::NAME
    );
    assert!(!second.is_parked_chain(), "{}: the second is kept", S::NAME);
}

// ═══════════════════════════════════════════════════════════════════════
// A14
// ═══════════════════════════════════════════════════════════════════════

/// A14. Nothing is offered without confirmation: RIG without the PING. At
/// 899 ms, 4049 ms, 4051 ms (the unconfirmed lifetime ends at 50 + 4000 =
/// 4050 ms) and 10 000 ms, no accept item that is not a parked chain (W's
/// retried message 1 arrives parked from about 1.069 s; those are dropped).
///
/// Broken: an offer at message 2, or at the unconfirmed lifetime's end.
#[tokio::test(start_paused = true)]
async fn nothing_offered_without_confirmation() {
    both!(a14);
}

async fn a14<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let _wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    at(t0, 51).await;
    drop(lc);
    for n in [899, 4049, 4051, 10_000] {
        at(t0, n).await;
        assert!(
            take_unparked(&l.ep).await.is_none(),
            "{}: no kept item at {n} ms",
            S::NAME
        );
    }
    assert_alive(&l, "A14 L at 10 s");
}

// ═══════════════════════════════════════════════════════════════════════
// A15
// ═══════════════════════════════════════════════════════════════════════

/// A15. A dial pending at confirmation receives the session and `accept()`
/// does not: L drops at 51 ms and redials W at 52 ms; the PING at 900 ms
/// resolves the redial's `Connecting` `Ok` AT 900 ms with W's static; no
/// accept item that is not a parked chain at 901 ms.
///
/// Broken: delivered on both paths.
#[tokio::test(start_paused = true)]
async fn redial_receives_it_and_accept_does_not() {
    both!(a15);
}

async fn a15<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let _wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    at(t0, 51).await;
    drop(lc);
    at(t0, 52).await;
    let lc2 = watch(dial(&l, &w));
    at(t0, 900).await;
    assert!(
        !resolved(&lc2),
        "{}: the redial pending before the PING",
        S::NAME
    );
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    settle().await;
    let (when, out) = taken(&lc2, "L's redial");
    assert_eq!(when - t0, ms(900), "{}: the redial Ok AT 900 ms", S::NAME);
    let l_conn = connection(out, "L's redial");
    assert_eq!(
        key_bytes(&l_conn.remote_static()),
        key_bytes(&w.key),
        "{}: names W",
        S::NAME
    );
    at(t0, 901).await;
    assert!(
        take_unparked(&l.ep).await.is_none(),
        "{}: nothing offered at 901 ms",
        S::NAME
    );
}

// ═══════════════════════════════════════════════════════════════════════
// A16
// ═══════════════════════════════════════════════════════════════════════

/// A16. Unchanged paths. (i) KEM, no crossing: I dials R; R's `Intro` at
/// 50 ms is a parked chain, and its handle does not resolve at 50 ms but
/// later, at the first PING's arrival (by hand: message 2 at 50 ms reaches
/// I at 100 ms, I's PING reaches R at 150 ms; asserted as after 50 ms and
/// by 151 ms). (ii) The classical ladder
/// (`CountingIdentity` over the reference suite): one dial, R's `Intro` is a
/// parked chain, and `read_identity`, `authenticate`, `accept` return a
/// `Connection`.
///
/// Broken: the kept path entered for a parked chain or on a DH endpoint.
#[tokio::test(start_paused = true)]
async fn plain_kem_inbound_and_classical_ladder_unchanged() {
    both!(a16_kem);
    local(a16_classical()).await;
}

async fn a16_kem<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let intro = r.ep.accept().await.expect("R's Intro");
    assert_eq!(
        Instant::now() - t0,
        ms(50),
        "{}: R's Intro at 50 ms",
        S::NAME
    );
    assert!(
        intro.is_parked_chain(),
        "{}: a plain inbound is parked",
        S::NAME
    );
    let claimed = connection(
        intro.read_identity().await.map_err(|e| e.into_error()),
        "read_identity",
    );
    let checked = connection(S::check(claimed).await, "the check rung");
    let handle = watch(connection(checked.answer().await, "answer"));
    settle().await;
    assert_eq!(Instant::now() - t0, ms(50), "{}: still 50 ms", S::NAME);
    assert!(
        !resolved(&handle),
        "{}: the handle unresolved at 50 ms",
        S::NAME
    );
    at(t0, 151).await;
    let (when, out) = taken(&handle, "R's Answering");
    assert!(
        when - t0 > ms(50),
        "{}: the handle resolves after 50 ms",
        S::NAME
    );
    let r_conn = connection(out, "R's Answering");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));
    // I's `Connecting` resolves at acknowledgement: R's reply to the PING
    // leaves at 150 ms and reaches I at 200 ms.
    at(t0, 200).await;
    let (_, out) = taken(&ic, "I's Connecting");
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn, b"a16 kem").await;
}

async fn a16_classical() {
    type Dh = CountingIdentity;
    let t0 = Instant::now();
    let net = Network::new();
    let endpoint = |n: u8, seed: [u8; 32]| {
        let id = Dh::seeded(seed);
        let key = *id.public_static();
        let policy = FlakyPolicy::perfect().with_delay(D, Duration::ZERO);
        let ep = Endpoint::<Dh>::builder()
            .identity(id)
            .wire(net.wire_with(addr(n), policy))
            .rng_seed(rng_of(n))
            .build();
        (ep, key)
    };
    let (i, _i_key) = endpoint(1, I_SEED);
    let (r, r_key) = endpoint(2, R_SEED);
    let ic = watch(i.connect(addr(2), r_key).expect("the dial is admitted"));
    let intro = r.accept().await.expect("R's Intro");
    assert_eq!(Instant::now() - t0, ms(50), "DH: R's Intro at 50 ms");
    assert!(intro.is_parked_chain(), "DH: the Intro is a parked chain");
    let claimed = intro.read_identity().await.map_err(|e| e.into_error());
    let claimed = connection(claimed, "DH read_identity");
    let proven = connection(claimed.authenticate().await, "DH authenticate");
    let r_conn = connection(proven.accept().await, "DH accept");
    assert!(r_conn.is_established(), "DH: R's Connection established");
    at(t0, 200).await;
    let (_, out) = taken(&ic, "DH I's Connecting");
    let i_conn = connection(out, "DH I's Connecting");
    flows(&i_conn, &r_conn, b"a16 dh").await;
}
