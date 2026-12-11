//! Acceptance tests of the KEM shell surface, the responder's side (slice
//! S10, rulings 292 and 297): the KEM final staged verb returns a handle
//! that resolves `Ok(Connection)` at the inbound session's confirmation,
//! the first record from the initiator that opens under the responder's
//! receive half and is fresh, or with the never-confirmed error; dropping
//! it while it waits cancels silently; no `Connection` exists before
//! confirmation; nothing reached before confirmation is named "proven".
//!
//! Written from the slice's contract, blind to the implementation. Each
//! test carries one fixed name and names, in its doc, the broken build it
//! exists to turn red. Each scenario runs on both parameter sets (ML-KEM-768
//! pqIK and ML-KEM-1024 pqIKpsk1), each on a fresh network and fresh
//! endpoints.
//!
//! Real shell drivers over `testutil::Network` on tokio's paused clock:
//! nothing sleeps on a real clock, and every instant is `t0` plus a literal.
//! The one-way delay is 50 ms both ways with no jitter, so the measured
//! timeline is: I dials at `t0`, R answers at 50 ms, R's message 2 reaches
//! I at 100 ms, I's bare PING reaches R at 150 ms, R's 44 B reply reaches I
//! at 200 ms. A retransmit carries `§5.5`'s jitter, drawn in nanoseconds,
//! so an instant that follows a retry is pinned to its millisecond (the
//! floor of `t - t0` in ms), and one that does not is pinned exactly.
//!
//! Every send instant is read from a test-local wire wrapper that stamps
//! each `send_to` before handing it to the `FlakyWire`: the network's tap
//! records bytes, not instants. The wrapper changes no send index, so
//! `FlakyPolicy::drop_at` indices are the same as on the bare wire.

use std::cell::RefCell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use hiss::psk::Psk;
use tokio::task::LocalSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::error::{AcceptError, ConnectError, ConnectionLost};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::Handshake;
use crate::packet::kem_handshake::KemHandshake;
use crate::shell::kem_accept::{Answering, UnconfirmedError};
use crate::shell::wire::Wire;
use crate::shell::{Claimed, Connecting, Connection, Endpoint};
use crate::testutil::kem::{CountingKemIdentity, KemCounter};
use crate::testutil::{FlakyPolicy, FlakyWire, Network, local, settle};

// ═══════════════════════════════════════════════════════════════════════
// Literals (contract 5.0 and 5.1, measured)
// ═══════════════════════════════════════════════════════════════════════

/// One-way delay, both ways, no jitter.
const D: Duration = Duration::from_millis(50);

/// Packet type bytes (byte 0 of every datagram).
const TYPE_DATA: u8 = 3;
const TYPE_INIT_FRAG: u8 = 6;
const TYPE_RESP_FRAG: u8 = 7;

/// The bare PING an initiator owes at install: a Data packet with one
/// PING frame.
const PING_LEN: usize = 31;
/// R's first reply to the confirming PING.
const FIRST_REPLY_LEN: usize = 44;
/// R's deferred ACK (T2 leg (iii)).
const DEFERRED_ACK_LEN: usize = 38;
/// R's second send on a connection whose anchor is not message 1's
/// source (T13).
const SECOND_REPLY_LEN: usize = 39;

/// Identity seeds and endpoint RNG seeds (contract 5.0). The RNG seed goes
/// with the address, the identity seed with the role.
const I_SEED: [u8; 32] = [3; 32];
const R_SEED: [u8; 32] = [1; 32];
const I2_SEED: [u8; 32] = [5; 32];

fn rng_of(n: u8) -> [u8; 32] {
    match n {
        1 => [4; 32],
        2 => [2; 32],
        3 => [6; 32],
        4 => [8; 32],
        5 => [10; 32],
        6 => [12; 32],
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

/// One ML-KEM parameter set: its PSK and its measured sizes.
trait Set: KemHandshake + Sized + 'static {
    /// Parameter set, for messages.
    const NAME: &'static str;
    /// `INIT_FRAG`s per message 1, which is also the initiator's send
    /// index of its bare PING.
    const INIT: usize;
    /// `RESP_FRAG`s per message 2, which is also the responder's send
    /// index of its reply to the PING.
    const RESP: usize;
    /// Every `RESP_FRAG` of message 2 has this length.
    const RESP_FRAG_LEN: usize;
    /// The identity seed that loses §6.7's comparison to [`Self::WINNER`]
    /// (measured: [3; 32] loses to [1; 32] on ML-KEM-768, the reverse on
    /// ML-KEM-1024).
    const LOSER: [u8; 32];
    const WINNER: [u8; 32];
    /// The PSK the initiator dials under and the responder checks with.
    fn psk() -> <Self as Handshake>::Psk;
    /// The check rung then the final verb, on the rung this parameter set
    /// is written with: `check_claim()` on pqIK, `check_claim_with(psk)`
    /// on pqIKpsk1. `at_check` runs between the two.
    async fn check_then_answer(
        claimed: Claimed<Id<Self>>,
        at_check: impl FnOnce(),
    ) -> Answering<Id<Self>>;
}

impl Set for k768::Suite {
    const NAME: &'static str = "ML-KEM-768";
    const INIT: usize = 3;
    const RESP: usize = 2;
    const RESP_FRAG_LEN: usize = 1131;
    const LOSER: [u8; 32] = [3; 32];
    const WINNER: [u8; 32] = [1; 32];
    fn psk() -> <Self as Handshake>::Psk {}
    async fn check_then_answer(
        claimed: Claimed<Id<Self>>,
        at_check: impl FnOnce(),
    ) -> Answering<Id<Self>> {
        let checked = claimed.check_claim().await.expect("check_claim()");
        at_check();
        checked.answer().await.expect("answer()")
    }
}

impl Set for k1024p::Suite {
    const NAME: &'static str = "ML-KEM-1024";
    const INIT: usize = 5;
    const RESP: usize = 3;
    const RESP_FRAG_LEN: usize = 1083;
    const LOSER: [u8; 32] = [1; 32];
    const WINNER: [u8; 32] = [3; 32];
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
    }
    async fn check_then_answer(
        claimed: Claimed<Id<Self>>,
        at_check: impl FnOnce(),
    ) -> Answering<Id<Self>> {
        let checked = claimed
            .check_claim_with(Self::psk())
            .await
            .expect("check_claim_with(psk)");
        at_check();
        checked.answer().await.expect("answer()")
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
    dst: SocketAddr,
    bytes: Vec<u8>,
}

type Log = Rc<RefCell<Vec<Sent>>>;

/// A `FlakyWire` whose every `send_to` is logged with its instant before
/// the wire's policy sees it.
struct StampedWire {
    inner: FlakyWire,
    log: Log,
}

impl Wire for StampedWire {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.log.borrow_mut().push(Sent {
            at: Instant::now(),
            dst: to,
            bytes: buf.to_vec(),
        });
        Wire::send_to(&self.inner, buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        Wire::recv_from(&self.inner, buf).await
    }
}

/// One endpoint, its static, its provider counter and its send log.
struct Node<S: Set> {
    ep: Rc<Endpoint<Id<S>>>,
    key: KemPk<S>,
    counter: KemCounter,
    log: Log,
    at: SocketAddr,
}

/// An endpoint at 10.0.0.`n`, identity seeded `seed`, its wire dropping
/// exactly its sends `drop` (0-based), 50 ms one-way delay.
fn node<S: Set>(net: &Network, n: u8, seed: [u8; 32], drop: &[usize]) -> Node<S> {
    let id = Id::<S>::seeded(seed);
    let counter = id.counter();
    let key = id.public_static().clone();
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
        counter,
        log,
        at: addr(n),
    }
}

impl<S: Set> Node<S> {
    fn sent(&self) -> Vec<Sent> {
        self.log.borrow().clone()
    }

    /// Sends whose instant is in `[from, to]` ms after `t0`.
    fn sent_within(&self, t0: Instant, from: u64, to: u64) -> Vec<Sent> {
        self.sent()
            .into_iter()
            .filter(|s| s.at >= t0 + ms(from) && s.at <= t0 + ms(to))
            .collect()
    }

    /// The core's held unconfirmed sessions.
    fn unconfirmed(&self) -> usize {
        self.ep.shell.state.borrow().endpoint.unconfirmed().len()
    }

    /// Ruling 296's bound and lifetime (test hook).
    fn set_unconfirmed_limits(&self, cap: usize, lifetime: Duration) {
        self.ep
            .shell
            .state
            .borrow_mut()
            .endpoint
            .set_unconfirmed_limits(cap, lifetime);
    }

    /// (decapsulations, encapsulations, provider calls) on this identity.
    fn counts(&self) -> (u32, u32, u32) {
        (
            self.counter.decaps(),
            self.counter.encaps(),
            self.counter.calls(),
        )
    }

    /// The datagram this node sent at index `k`, checked to be a bare
    /// PING: 31 B, a Data packet.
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

    /// The instant of this node's first `INIT_FRAG` after `after_ms`.
    fn first_init_frag_after(&self, t0: Instant, after_ms: u64) -> Instant {
        self.sent()
            .into_iter()
            .find(|s| s.at > t0 + ms(after_ms) && s.bytes[0] == TYPE_INIT_FRAG)
            .unwrap_or_else(|| panic!("{}: no INIT_FRAG after {after_ms} ms", S::NAME))
            .at
    }
}

fn key_bytes<K: AsRef<[u8]>>(key: &K) -> Vec<u8> {
    key.as_ref().to_vec()
}

/// The node's driver is still running: a driver task that panicked stops
/// (its `Drop` runs the stop path), and a stopped driver sends nothing,
/// which would satisfy every "sent nothing" assertion vacuously.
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

/// R's application: accept, read, check, answer. Returns the handle.
async fn ladder<S: Set>(r: &Node<S>) -> Answering<Id<S>> {
    let intro = r.ep.accept().await.expect("accept() yields an Intro");
    let claimed = intro.read_identity().await.expect("read_identity()");
    let checked = claimed
        .check_claim_with(S::psk())
        .await
        .expect("check_claim_with()");
    checked.answer().await.expect("answer()")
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

/// Poll a held future once; true if it is still pending. Used only where
/// the answer must be "pending" (a ready output would be lost).
fn still_pending<F: Future + Unpin>(fut: &mut F) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    matches!(Pin::new(fut).poll(&mut cx), Poll::Pending)
}

/// Sleep to `t0 + n` ms, then let every driver finish that instant.
async fn at(t0: Instant, n: u64) {
    sleep_until(t0 + ms(n)).await;
    settle().await;
}

/// Whole milliseconds from `t0` to `t` (the floor).
fn ms_of(t0: Instant, t: Instant) -> u128 {
    (t - t0).as_millis()
}

fn connection<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(c) => c,
        Err(e) => panic!("{what}: expected a Connection, got Err({e:?})"),
    }
}

fn is_never_confirmed<S: crate::packet::SessionKeys>(
    r: &Result<Connection<S>, UnconfirmedError>,
) -> bool {
    matches!(r, Err(UnconfirmedError::NeverConfirmed))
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

/// The RESP_FRAGs R sent to `to`, each checked for type, length, address
/// and instant (`at_ms` after `t0`).
fn assert_resp_frags<S: Set>(sent: &[Sent], t0: Instant, to: SocketAddr, at_ms: u64, what: &str) {
    assert_eq!(sent.len(), S::RESP, "{}: {what}: RESP_FRAG count", S::NAME);
    for s in sent {
        assert_eq!(s.bytes[0], TYPE_RESP_FRAG, "{}: {what}: type", S::NAME);
        assert_eq!(
            s.bytes.len(),
            S::RESP_FRAG_LEN,
            "{}: {what}: length",
            S::NAME
        );
        assert_eq!(s.dst, to, "{}: {what}: destination", S::NAME);
        assert_eq!(s.at - t0, ms(at_ms), "{}: {what}: instant", S::NAME);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T1
// ═══════════════════════════════════════════════════════════════════════

/// T1. The handle waits for the first record, not for message 2. I's PING
/// is dropped; at 299 ms the handle and I's `Connecting` are pending, R
/// holds one unconfirmed session and has sent only its RESP_FRAGs; the
/// PING injected at 300 ms resolves the handle AT 300 ms with I's static,
/// R's 44 B leaves at 300 ms, I's `Connecting` resolves at 350 ms with R's
/// static, and a payload I writes is read on R's `Connection`.
///
/// Broken: a handle resolving at message 2 (Ok at 50 ms); a `Connection`
/// built at the final verb (sealed sends before 300 ms).
#[tokio::test(start_paused = true)]
async fn handle_pending_until_first_record_no_connection_at_msg2() {
    both!(t1);
}

async fn t1<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    assert_eq!(
        Instant::now() - t0,
        ms(50),
        "{}: R answers at 50 ms",
        S::NAME
    );
    let hs = watch(h);

    at(t0, 299).await;
    assert!(!resolved(&hs), "{}: the handle at 299 ms", S::NAME);
    assert!(!resolved(&ic), "{}: I's Connecting at 299 ms", S::NAME);
    assert_eq!(r.unconfirmed(), 1, "{}: R holds the session", S::NAME);
    assert_resp_frags::<S>(&r.sent(), t0, i.at, 50, "R's sends by 299 ms");

    let ping = i.ping_at(S::INIT);
    at(t0, 300).await;
    net.inject(i.at, r.at, &ping);
    settle().await;

    let (when, out) = taken(&hs, "the handle");
    assert_eq!(
        when - t0,
        ms(300),
        "{}: the handle resolves AT 300 ms",
        S::NAME
    );
    let r_conn = connection(out, "the handle");
    assert_eq!(
        key_bytes(&r_conn.remote_static()),
        key_bytes(&i.key),
        "{}: the handle's Connection names I",
        S::NAME
    );
    let reply = r
        .sent()
        .get(S::RESP)
        .cloned()
        .expect("R replies to the PING");
    assert_eq!(reply.bytes.len(), FIRST_REPLY_LEN, "{}: R's reply", S::NAME);
    assert_eq!(reply.dst, i.at, "{}: R's reply goes to I", S::NAME);
    assert_eq!(reply.at - t0, ms(300), "{}: R's reply at 300 ms", S::NAME);

    at(t0, 350).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(when - t0, ms(350), "{}: I's Connecting at 350 ms", S::NAME);
    let i_conn = connection(out, "I's Connecting");
    assert_eq!(
        key_bytes(&i_conn.remote_static()),
        key_bytes(&r.key),
        "{}: I's Connection names R",
        S::NAME
    );
    flows(&i_conn, &r_conn, b"t1: I to R").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T2
// ═══════════════════════════════════════════════════════════════════════

/// T2. Only a fresh record that opens resolves the handle. As T1 to 299 ms;
/// (i) a tampered copy of the PING at 300 ms changes nothing (pending at
/// 301 ms, R sent nothing, one session held); (ii) the genuine PING at
/// 400 ms (I's resend of it, counter 1, which is dropped on the wire like
/// the PING itself) resolves the handle AT 400 ms and R's 44 B leaves at
/// 400 ms;
/// (iii) the same PING replayed at 500 ms: R's sends to I in [500, 600] ms
/// are exactly one 38 B Data datagram at 525 ms (its deferred ACK of I's
/// 44 B, which reaches R at 500 ms) and none at 500 ms, and `accept()`
/// yields nothing within 1 ms.
///
/// Broken: confirmation on any record carrying the index (Ok at 300 ms); a
/// replay accepted as fresh (it is then the second ack-eliciting packet,
/// so R sends a 35 B AT 500 ms and no 38 B at 525 ms).
#[tokio::test(start_paused = true)]
async fn only_a_fresh_opened_record_resolves() {
    both!(t2);
}

async fn t2<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT, S::INIT + 1]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let _ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let hs = watch(h);
    at(t0, 299).await;
    assert!(!resolved(&hs), "{}: the handle at 299 ms", S::NAME);
    let ping = i.ping_at(S::INIT);

    // (i) A tampered copy: one byte of the sealed part flipped.
    let mut tampered = ping.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    at(t0, 300).await;
    net.inject(i.at, r.at, &tampered);
    at(t0, 301).await;
    assert!(!resolved(&hs), "{}: (i) the handle at 301 ms", S::NAME);
    assert_eq!(r.sent().len(), S::RESP, "{}: (i) R sent nothing", S::NAME);
    assert_eq!(r.unconfirmed(), 1, "{}: (i) R still holds it", S::NAME);

    // (ii) The genuine PING: its resend, counter 1, sent at 350 ms and
    // dropped (docs/spec/05-handshake-kem.md HK-4).
    at(t0, 400).await;
    let ping = i.ping_at(S::INIT + 1);
    net.inject(i.at, r.at, &ping);
    settle().await;
    let (when, out) = taken(&hs, "the handle");
    assert_eq!(when - t0, ms(400), "{}: (ii) the handle AT 400 ms", S::NAME);
    let r_conn = connection(out, "the handle");
    let reply = r.sent().get(S::RESP).cloned().expect("R replies");
    assert_eq!(
        reply.bytes.len(),
        FIRST_REPLY_LEN,
        "{}: (ii) R's reply",
        S::NAME
    );
    assert_eq!(
        reply.at - t0,
        ms(400),
        "{}: (ii) R's reply at 400 ms",
        S::NAME
    );

    // (iii) The same PING again.
    at(t0, 500).await;
    net.inject(i.at, r.at, &ping);
    let surfaced = timeout(ms(1), r.ep.accept()).await;
    assert!(
        surfaced.is_err(),
        "{}: (iii) the replay surfaces no Intro",
        S::NAME
    );
    at(t0, 600).await;
    let window: Vec<Sent> = r
        .sent_within(t0, 500, 600)
        .into_iter()
        .filter(|s| s.dst == i.at)
        .collect();
    assert_eq!(
        window.len(),
        1,
        "{}: (iii) R's sends to I in [500, 600] ms: {window:?}",
        S::NAME
    );
    assert_eq!(
        window[0].bytes.len(),
        DEFERRED_ACK_LEN,
        "{}: (iii) 38 B",
        S::NAME
    );
    assert_eq!(window[0].bytes[0], TYPE_DATA, "{}: (iii) Data", S::NAME);
    assert_eq!(window[0].at - t0, ms(525), "{}: (iii) at 525 ms", S::NAME);
    assert_alive(&r, "(iii)");
    drop(r_conn);
}

// ═══════════════════════════════════════════════════════════════════════
// T3
// ═══════════════════════════════════════════════════════════════════════

/// T3. A never-confirmed session resolves its handle with
/// `UnconfirmedError::NeverConfirmed` at its own trigger, and the handle is
/// pending 1 ms before: (c) the reaper at answer + 4 s (the provisional
/// lifetime), 4.050 s; (b) an eviction at the bound, at the next answer,
/// 150 ms, the newer handle left pending; (e) RD5, our own message 2 from
/// that peer at 160 ms; (f) RD6, a later session of the same peer
/// confirming at 1.169 s, in the same instant as that session's handle;
/// (g) the driver stopping (the inner `LocalSet` dropped), within 1 ms,
/// with I's `Connecting` failing `ConnectError::Local`.
///
/// Broken: a NeverConfirmed outcome not forwarded to the waiting handle
/// (a leg hangs); oldest-last eviction (h2 fails at 150 ms); a driver state
/// without its `Drop` (leg (g) hangs).
#[tokio::test(start_paused = true)]
async fn never_confirmed_resolves_err_at_its_own_trigger() {
    both!(t3_reap);
    both!(t3_evict);
    both!(t3_rd5);
    both!(t3_rd6);
    both!(t3_stop);
}

/// Leg (c): the PING dropped for good.
async fn t3_reap<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let _ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let hs = watch(h);
    at(t0, 60).await;
    net.block_path(i.at, r.at);

    at(t0, 4049).await;
    assert!(!resolved(&hs), "{}: (c) pending at 4.049 s", S::NAME);
    at(t0, 4050).await;
    let (when, out) = taken(&hs, "(c) the handle");
    assert_eq!(when - t0, ms(4050), "{}: (c) Err AT 4.050 s", S::NAME);
    assert!(is_never_confirmed(&out), "{}: (c) {out:?}", S::NAME);
    at(t0, 5000).await;
    assert_resp_frags::<S>(&r.sent(), t0, i.at, 50, "(c) R's sends");
    assert_alive(&r, "(c)");
}

/// Leg (b): R's bound is one session.
async fn t3_evict<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let i2 = node::<S>(&net, 3, I2_SEED, &[]);
    r.set_unconfirmed_limits(1, Duration::from_secs(4));
    let _ic = watch(dial(&i, &r));
    let h1 = ladder(&r).await;
    let hs1 = watch(h1);

    at(t0, 100).await;
    assert!(!resolved(&hs1), "{}: (b) h1 pending at 100 ms", S::NAME);
    let _ic2 = watch(dial(&i2, &r));
    let h2 = ladder(&r).await;
    assert_eq!(
        Instant::now() - t0,
        ms(150),
        "{}: (b) h2 at 150 ms",
        S::NAME
    );
    let hs2 = watch(h2);
    settle().await;
    let (when, out) = taken(&hs1, "(b) h1");
    assert_eq!(when - t0, ms(150), "{}: (b) h1 Err AT 150 ms", S::NAME);
    assert!(is_never_confirmed(&out), "{}: (b) {out:?}", S::NAME);
    at(t0, 151).await;
    assert!(!resolved(&hs2), "{}: (b) h2 pending", S::NAME);
}

/// Leg (e): R is the tie-break winner, I the loser.
async fn t3_rd5<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, S::LOSER, &[S::INIT]);
    let r = node::<S>(&net, 2, S::WINNER, &[]);
    let ic = watch(dial(&i, &r));
    let h1 = ladder(&r).await;
    let hs1 = watch(h1);
    at(t0, 60).await;
    let rc = watch(dial(&r, &i));

    at(t0, 159).await;
    assert!(!resolved(&hs1), "{}: (e) h1 pending at 159 ms", S::NAME);
    at(t0, 160).await;
    let (when, out) = taken(&hs1, "(e) h1");
    assert_eq!(when - t0, ms(160), "{}: (e) h1 Err AT 160 ms", S::NAME);
    assert!(is_never_confirmed(&out), "{}: (e) {out:?}", S::NAME);

    at(t0, 210).await;
    let (when, out) = taken(&ic, "(e) I's Connecting");
    assert_eq!(
        when - t0,
        ms(210),
        "{}: (e) I's Connecting at 210 ms",
        S::NAME
    );
    let i_conn = connection(out, "(e) I's Connecting");
    assert_eq!(key_bytes(&i_conn.remote_static()), key_bytes(&r.key));
    at(t0, 260).await;
    let (when, out) = taken(&rc, "(e) R's Connecting");
    assert_eq!(
        when - t0,
        ms(260),
        "{}: (e) R's Connecting at 260 ms",
        S::NAME
    );
    let r_conn = connection(out, "(e) R's Connecting");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));
}

/// Leg (f): I's first PING and its two resends dropped; its retry's session
/// confirms.
async fn t3_rd6<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h1 = ladder(&r).await;
    let hs1 = watch(h1);

    let h2 = ladder(&r).await;
    let answered = Instant::now();
    let retry = i.first_init_frag_after(t0, 500);
    assert_eq!(
        ms_of(t0, retry),
        1019,
        "{}: (f) I's retry at 1.019 s",
        S::NAME
    );
    assert_eq!(ms_of(t0, answered), 1069, "{}: (f) h2 at 1.069 s", S::NAME);
    let hs2 = watch(h2);
    assert!(
        !resolved(&hs1),
        "{}: (f) h1 pending at h2's answer",
        S::NAME
    );

    at(t0, 1168).await;
    assert!(!resolved(&hs1), "{}: (f) h1 pending at 1.168 s", S::NAME);
    assert!(!resolved(&hs2), "{}: (f) h2 pending at 1.168 s", S::NAME);
    at(t0, 1170).await;
    let (when1, out1) = taken(&hs1, "(f) h1");
    let (when2, out2) = taken(&hs2, "(f) h2");
    assert_eq!(ms_of(t0, when1), 1169, "{}: (f) h1 Err AT 1.169 s", S::NAME);
    assert_eq!(when1, when2, "{}: (f) h1 and h2 in one instant", S::NAME);
    assert!(is_never_confirmed(&out1), "{}: (f) h1 {out1:?}", S::NAME);
    let r_conn = connection(out2, "(f) h2");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));

    at(t0, 1220).await;
    let (when, out) = taken(&ic, "(f) I's Connecting");
    assert_eq!(
        ms_of(t0, when),
        1219,
        "{}: (f) I's Connecting at 1.219 s",
        S::NAME
    );
    assert_eq!(when - when2, D, "{}: (f) one delay after R's", S::NAME);
    let i_conn = connection(out, "(f) I's Connecting");
    flows(&i_conn, &r_conn, b"t3 (f)").await;
}

/// Leg (g): both drivers in an inner `LocalSet`, which is dropped.
async fn t3_stop<S: Set>() {
    let net = Network::new();
    let inner = LocalSet::new();
    let (i, r, ic, h) = inner
        .run_until(async {
            let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
            let r = node::<S>(&net, 2, R_SEED, &[]);
            let ic = dial(&i, &r);
            let h = ladder(&r).await;
            (i, r, ic, h)
        })
        .await;
    net.block_path(i.at, r.at);
    drop(inner);

    let out = timeout(ms(1), h)
        .await
        .unwrap_or_else(|_| panic!("{}: (g) the handle resolves within 1 ms", S::NAME));
    assert!(is_never_confirmed(&out), "{}: (g) {out:?}", S::NAME);
    let dialled = timeout(ms(1), ic)
        .await
        .unwrap_or_else(|_| panic!("{}: (g) I's Connecting resolves", S::NAME));
    assert!(
        matches!(dialled, Err(ConnectError::Local)),
        "{}: (g) I's Connecting: {dialled:?}",
        S::NAME
    );
    drop((i, r));
}

// ═══════════════════════════════════════════════════════════════════════
// T4
// ═══════════════════════════════════════════════════════════════════════

/// T4. The handle alone keeps R's driver alive: as T1, but R's application
/// drops its `Endpoint` right after `answer()` (the Intro chain is spent).
/// The PING injected at 300 ms resolves the handle AT 300 ms with I's
/// static; I's `Connecting` resolves at 350 ms; I's payload is read on R's
/// `Connection`.
///
/// Broken: a handle that does not hold the driver: R's driver stops with
/// its `Endpoint` and the handle is never `Ok`.
#[tokio::test(start_paused = true)]
async fn handle_alone_keeps_the_driver_alive() {
    both!(t4);
}

async fn t4<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let Node {
        ep: r_ep,
        key: _,
        counter: _,
        log: r_log,
        at: r_at,
    } = r;
    assert_eq!(
        Rc::strong_count(&r_ep),
        1,
        "R's application holds the one Endpoint"
    );
    drop(r_ep);
    let hs = watch(h);

    at(t0, 299).await;
    assert!(!resolved(&hs), "{}: the handle at 299 ms", S::NAME);
    let ping = i.ping_at(S::INIT);
    at(t0, 300).await;
    net.inject(i.at, r_at, &ping);
    settle().await;
    let (when, out) = taken(&hs, "the handle");
    assert_eq!(when - t0, ms(300), "{}: the handle AT 300 ms", S::NAME);
    let r_conn = connection(out, "the handle");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));

    at(t0, 350).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(when - t0, ms(350), "{}: I's Connecting at 350 ms", S::NAME);
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn, b"t4: I to R").await;
    assert!(
        r_log.borrow().len() > S::RESP,
        "{}: R's driver kept sending",
        S::NAME
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T5
// ═══════════════════════════════════════════════════════════════════════

/// T5. Dropping the waiting handle frees its slot in the same call and
/// sends nothing. R's bound is (1, 4 s). I1 answered at 50 ms (h1, its PING
/// dropped); h1 dropped at 60 ms: R holds 0 sessions AT 60 ms, before any
/// turn of the driver. I2 dials at 100 ms, its PING and the PING's resends
/// to 950 ms also dropped, answered
/// at 150 ms (h2). I1's PING injected at 300 ms. At 950 ms: R's sends in
/// [60, 950] ms are exactly I2's RESP_FRAGs to I2, all at 150 ms; h2 is
/// pending; I1's `Connecting` is unresolved.
///
/// Broken: a drop that only sends a command (one session still held after
/// the drop, and I2's answer then evicts at the cap).
#[tokio::test(start_paused = true)]
async fn dropping_the_handle_frees_its_slot_and_sends_nothing() {
    both!(t5);
}

async fn t5<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i1 = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let i2 = node::<S>(&net, 3, I2_SEED, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    r.set_unconfirmed_limits(1, Duration::from_secs(4));
    let ic1 = watch(dial(&i1, &r));
    let mut h1 = ladder(&r).await;
    assert_eq!(r.unconfirmed(), 1, "{}: h1's session held", S::NAME);

    at(t0, 60).await;
    assert!(still_pending(&mut h1), "{}: h1 waits at 60 ms", S::NAME);
    drop(h1);
    assert_eq!(
        r.unconfirmed(),
        0,
        "{}: the drop frees the slot in the same call",
        S::NAME
    );

    at(t0, 100).await;
    let ic2 = watch(dial(&i2, &r));
    let h2 = ladder(&r).await;
    assert_eq!(Instant::now() - t0, ms(150), "{}: h2 at 150 ms", S::NAME);
    let hs2 = watch(h2);

    let ping = i1.ping_at(S::INIT);
    at(t0, 300).await;
    net.inject(i1.at, r.at, &ping);

    at(t0, 950).await;
    assert_resp_frags::<S>(
        &r.sent_within(t0, 60, 950),
        t0,
        i2.at,
        150,
        "R's sends in [60, 950] ms",
    );
    assert!(!resolved(&hs2), "{}: h2 pending at 950 ms", S::NAME);
    assert!(!resolved(&ic1), "{}: I1's Connecting unresolved", S::NAME);
    assert_alive(&r, "R at 950 ms");
    assert_alive(&i1, "I1 at 950 ms");
    drop(ic2);
}

// ═══════════════════════════════════════════════════════════════════════
// T6
// ═══════════════════════════════════════════════════════════════════════

/// The four new files, read at compile time (relative to this file's
/// directory, src/shell/endpoint/).
const NEW_FILES: [(&str, &str); 4] = [
    ("src/shell/driver/kem.rs", include_str!("../driver/kem.rs")),
    ("src/shell/kem_accept.rs", include_str!("../kem_accept.rs")),
    ("src/shell/staged/kem.rs", include_str!("../staged/kem.rs")),
    (
        "src/core/endpoint/kem_shell_reads.rs",
        include_str!("../../core/endpoint/kem_shell_reads.rs"),
    ),
];

/// Each line with its `//` comment (doc comments included) removed.
fn code_lines(source: &str) -> impl Iterator<Item = &str> {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
}

/// The name of every `fn` declared in the code (comments stripped).
fn fn_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in code_lines(source) {
        let mut rest = line;
        while let Some(pos) = rest.find("fn ") {
            let before = rest[..pos].chars().last();
            let after = &rest[pos + 3..];
            if before.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) {
                let name: String = after
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    names.push(name);
                }
            }
            rest = after;
        }
    }
    names
}

/// T6. No name reachable on the KEM ladder asserts that the initiator is
/// proven (ruling 292 item 3): no code line of the four new files contains
/// "proven" in any case; the check rung's readers are named `claimed_*`;
/// and `src/shell/kem_accept.rs`, where the handle lives, declares no
/// function whose name starts with `peer_` or contains `static` (the
/// handle reads nothing of the peer).
///
/// An in-crate source test (the compile-fail pin on these names waits for
/// them to be public). No scenario, so no runtime and no parameter set.
///
/// Broken: an item or method named *proven* (`ProvenClaim`); a handle
/// reader such as `Answering::peer_static()`.
#[test]
fn no_proven_name_reachable_on_kem() {
    for (path, source) in NEW_FILES {
        for (n, line) in code_lines(source).enumerate() {
            assert!(
                !line.to_lowercase().contains("proven"),
                "{path}:{}: a code line names `proven`: {line:?}",
                n + 1
            );
        }
    }

    let staged = NEW_FILES[2].1;
    let names = fn_names(staged);
    for reader in ["claimed_static", "claimed_timestamp"] {
        assert!(
            names.iter().any(|n| n == reader),
            "src/shell/staged/kem.rs declares `{reader}`: {names:?}"
        );
    }
    for name in &names {
        if name.contains("static") || name.contains("timestamp") || name.starts_with("peer") {
            assert!(
                name.starts_with("claimed_"),
                "src/shell/staged/kem.rs: a reader of the peer not named claimed_*: `{name}`"
            );
        }
    }

    let accept = NEW_FILES[1].1;
    for name in fn_names(accept) {
        assert!(
            !name.starts_with("peer_") && !name.contains("static"),
            "src/shell/kem_accept.rs: the handle exposes a reader of the peer: `{name}`"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T7
// ═══════════════════════════════════════════════════════════════════════

/// T7. The staged route with our own dial pending: both resolve at
/// confirmation. R is the tie-break loser, I the winner. I dials R at
/// `t0`; at 50 ms R's application reads the Intro, then dials I (admitted),
/// then checks and answers (h). I's PING reaches R at 150 ms: AT 150 ms h
/// resolves `Ok` with I's static AND R's `Connecting` resolves
/// `Err(AlreadyConnected)`; I's `Connecting` resolves at 200 ms.
///
/// Broken: R's dial resolved at message 2; two connections at R.
#[tokio::test(start_paused = true)]
async fn staged_pending_branch_resolves_both_at_confirmation() {
    both!(t7);
}

async fn t7<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, S::WINNER, &[]);
    let r = node::<S>(&net, 2, S::LOSER, &[]);
    let ic = watch(dial(&i, &r));

    let intro = r.ep.accept().await.expect("accept()");
    let claimed = intro.read_identity().await.expect("read_identity()");
    assert_eq!(Instant::now() - t0, ms(50), "{}: read at 50 ms", S::NAME);
    let rc = watch(dial(&r, &i));
    let checked = claimed
        .check_claim_with(S::psk())
        .await
        .expect("check_claim_with()");
    let h = checked.answer().await.expect("answer()");
    let hs = watch(h);

    at(t0, 149).await;
    assert!(!resolved(&hs), "{}: h pending at 149 ms", S::NAME);
    assert!(
        !resolved(&rc),
        "{}: R's Connecting pending at 149 ms",
        S::NAME
    );
    at(t0, 150).await;
    let (when, out) = taken(&hs, "h");
    assert_eq!(when - t0, ms(150), "{}: h AT 150 ms", S::NAME);
    let r_conn = connection(out, "h");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));
    let (when, out) = taken(&rc, "R's Connecting");
    assert_eq!(when - t0, ms(150), "{}: R's Connecting AT 150 ms", S::NAME);
    assert!(
        matches!(out, Err(ConnectError::AlreadyConnected)),
        "{}: R's Connecting: {out:?}",
        S::NAME
    );

    at(t0, 200).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(when - t0, ms(200), "{}: I's Connecting at 200 ms", S::NAME);
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn, b"t7").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T12
// ═══════════════════════════════════════════════════════════════════════

/// T12. The re-homed handle (slice S9's walk) resolves with the
/// candidate's connection. Perfect wire. R checks I's claim at 50 ms and
/// holds the checked claim; I's retry leaves at 1.019 s and is parked at
/// R; R answers at retry + 60 ms: exactly 1 decapsulation and 2
/// encapsulations during `answer()` (the walk's candidate, then message
/// 2); the handle resolves `Ok` at retry + 160 ms (1.179 s) with I's
/// static; I's `Connecting` at retry + 210 ms (1.229 s); a payload flows.
///
/// Broken: a handle keyed on anything other than the id the final verb
/// returned never resolves.
#[tokio::test(start_paused = true)]
async fn rehomed_handle_resolves_with_the_candidates_connection() {
    both!(t12);
}

async fn t12<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let intro = r.ep.accept().await.expect("accept()");
    let claimed = intro.read_identity().await.expect("read_identity()");
    let checked = claimed
        .check_claim_with(S::psk())
        .await
        .expect("check_claim_with()");
    assert_eq!(Instant::now() - t0, ms(50), "{}: checked at 50 ms", S::NAME);

    at(t0, 1030).await;
    let retry = i.first_init_frag_after(t0, 500);
    assert_eq!(ms_of(t0, retry), 1019, "{}: I's retry at 1.019 s", S::NAME);
    sleep_until(retry + D + ms(10)).await;
    settle().await;

    let (decaps, encaps, _) = r.counts();
    let h = checked.answer().await.expect("answer() re-homes");
    let answered = Instant::now();
    assert_eq!(
        answered,
        retry + ms(60),
        "{}: answered at retry + 60 ms",
        S::NAME
    );
    let (decaps2, encaps2, _) = r.counts();
    assert_eq!(
        decaps2 - decaps,
        1,
        "{}: one decapsulation (the walk)",
        S::NAME
    );
    assert_eq!(
        encaps2 - encaps,
        2,
        "{}: message 2's two encapsulations",
        S::NAME
    );
    let hs = watch(h);

    sleep_until(retry + ms(159)).await;
    settle().await;
    assert!(!resolved(&hs), "{}: pending 1 ms before", S::NAME);
    sleep_until(retry + ms(160)).await;
    settle().await;
    let (when, out) = taken(&hs, "the re-homed handle");
    assert_eq!(
        when,
        retry + ms(160),
        "{}: the handle at retry + 160 ms",
        S::NAME
    );
    assert_eq!(ms_of(t0, when), 1179, "{}: the handle at 1.179 s", S::NAME);
    let r_conn = connection(out, "the re-homed handle");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));

    sleep_until(retry + ms(211)).await;
    settle().await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(
        when,
        retry + ms(210),
        "{}: I's Connecting at retry + 210 ms",
        S::NAME
    );
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn, b"t12").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T13
// ═══════════════════════════════════════════════════════════════════════

/// T13. Ruling 301's budget end to end. I's PING and its two resends
/// dropped; R answers at
/// 50 ms; that PING injected at 300 ms FROM 10.0.0.9:4000: the handle
/// resolves AT 300 ms with I's static; over 30 s R sends to 10.0.0.9
/// exactly 44 B then 39 B (83 B, within 3 x 31 B) and nothing to I after
/// its RESP_FRAGs; before 300 ms R sent nothing sealed.
///
/// Broken: a budget credited with message 1's size (R's PTO probes at
/// +3.072 s and +7.168 s would leave to 10.0.0.9).
#[tokio::test(start_paused = true)]
async fn kem_budget_end_to_end() {
    both!(t13);
}

async fn t13<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let _ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let hs = watch(h);
    let elsewhere = addr(9);

    at(t0, 300).await;
    assert_resp_frags::<S>(&r.sent(), t0, i.at, 50, "R's sends before 300 ms");
    net.inject(elsewhere, r.at, &i.ping_at(S::INIT));
    settle().await;
    let (when, out) = taken(&hs, "the handle");
    assert_eq!(when - t0, ms(300), "{}: the handle AT 300 ms", S::NAME);
    let r_conn = connection(out, "the handle");
    assert_eq!(key_bytes(&r_conn.remote_static()), key_bytes(&i.key));

    at(t0, 30_300).await;
    let sent = r.sent();
    let to_i: Vec<Sent> = sent.iter().filter(|s| s.dst == i.at).cloned().collect();
    assert_resp_frags::<S>(&to_i, t0, i.at, 50, "R's sends to I over 30 s");
    let to_elsewhere: Vec<usize> = sent
        .iter()
        .filter(|s| s.dst == elsewhere)
        .map(|s| s.bytes.len())
        .collect();
    assert_eq!(
        to_elsewhere,
        vec![FIRST_REPLY_LEN, SECOND_REPLY_LEN],
        "{}: R's sends to 10.0.0.9 over 30 s",
        S::NAME
    );
    assert!(
        to_elsewhere.iter().sum::<usize>() <= 3 * PING_LEN,
        "{}: within 3 x the 31 B received",
        S::NAME
    );
    assert_eq!(sent.len(), S::RESP + 2, "{}: R sent nowhere else", S::NAME);
    assert_alive(&r, "R at 30.3 s");
    drop(r_conn);
}

// ═══════════════════════════════════════════════════════════════════════
// T17
// ═══════════════════════════════════════════════════════════════════════

/// T17. Our own provider failing at message 2's encapsulation: `answer()`
/// is `Err(AcceptError::Stale)` at 50 ms, R sent nothing and holds no
/// session. I's retry is answered at 1.069 s; that handle resolves at
/// 1.169 s; I's `Connecting` at 1.219 s.
///
/// Broken: a session held, or a datagram sent, after a message 2 that did
/// not write; a fault that ends the endpoint's ability to answer the retry.
#[tokio::test(start_paused = true)]
async fn kem_final_verb_on_an_encapsulation_fault() {
    both!(t17);
}

async fn t17<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let intro = r.ep.accept().await.expect("accept()");
    let claimed = intro.read_identity().await.expect("read_identity()");
    let checked = claimed
        .check_claim_with(S::psk())
        .await
        .expect("check_claim_with()");
    r.counter.fail_next_encaps(1);
    let refused = checked.answer().await;
    assert_eq!(Instant::now() - t0, ms(50), "{}: at 50 ms", S::NAME);
    assert!(
        matches!(refused, Err(AcceptError::Stale)),
        "{}: answer(): {refused:?}",
        S::NAME
    );
    settle().await;
    assert!(r.sent().is_empty(), "{}: R sent nothing", S::NAME);
    assert_eq!(r.unconfirmed(), 0, "{}: R holds nothing", S::NAME);

    at(t0, 1000).await;
    assert!(r.sent().is_empty(), "{}: R sent nothing by 1 s", S::NAME);
    assert_alive(&r, "R at 1 s");
    let h = ladder(&r).await;
    assert_eq!(
        ms_of(t0, Instant::now()),
        1069,
        "{}: the retry answered at 1.069 s",
        S::NAME
    );
    let hs = watch(h);

    at(t0, 1170).await;
    let (when, out) = taken(&hs, "the retry's handle");
    assert_eq!(ms_of(t0, when), 1169, "{}: the handle at 1.169 s", S::NAME);
    let r_conn = connection(out, "the retry's handle");
    at(t0, 1220).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(
        ms_of(t0, when),
        1219,
        "{}: I's Connecting at 1.219 s",
        S::NAME
    );
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn, b"t17").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T18
// ═══════════════════════════════════════════════════════════════════════

/// T18. The check rung costs nothing on the KEM ladder. R's provider
/// counts (decapsulations, encapsulations, calls): at `accept()` (0, 0, 0);
/// after `read_identity()` (1, 0, 2); after the check rung (1, 0, 2); after
/// `answer()` (1, 2, 4). The check rung is `check_claim()` on pqIK and
/// `check_claim_with(psk)` on pqIKpsk1; it exists only on `Claimed`, which
/// exists only after a successful read.
///
/// Broken: a check rung that reads or encapsulates (counts move at the
/// check).
#[tokio::test(start_paused = true)]
async fn no_kem_rung_drives_a_never_read_read() {
    both!(t18);
}

async fn t18<S: Set>() {
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let _ic = watch(dial(&i, &r));
    let intro = r.ep.accept().await.expect("accept()");
    assert_eq!(r.counts(), (0, 0, 0), "{}: at accept()", S::NAME);
    let claimed = intro.read_identity().await.expect("read_identity()");
    assert_eq!(r.counts(), (1, 0, 2), "{}: after read_identity()", S::NAME);
    let at_check = Rc::new(RefCell::new(None));
    let seen = Rc::clone(&at_check);
    let counter = r.counter.clone();
    let h = S::check_then_answer(claimed, move || {
        *seen.borrow_mut() = Some((counter.decaps(), counter.encaps(), counter.calls()));
    })
    .await;
    assert_eq!(
        *at_check.borrow(),
        Some((1, 0, 2)),
        "{}: after the check rung",
        S::NAME
    );
    assert_eq!(r.counts(), (1, 2, 4), "{}: after answer()", S::NAME);
    drop(h);
}

// ═══════════════════════════════════════════════════════════════════════
// The final verb's future, cancelled in flight
// ═══════════════════════════════════════════════════════════════════════

/// The final verb's future dropped while its command is in flight (a
/// timeout or a `select!` around `answer()`): the chain is rejected and
/// message 2 is neither written nor sent. R's application polls `answer()`
/// once, then drops it. At 60 ms R holds no unconfirmed session; through
/// 400 ms (before I retransmits message 1) R has sent nothing, its provider
/// counts are still those of the check rung, and its driver runs.
///
/// Broken: the driver builds the handle, the reply fails, and the handle's
/// `Drop` runs the handle side's drain on the driver task. In a debug
/// build that drain asserts on message 2's queued output and stops the
/// driver; in a release build it pops message 2 after both encapsulations
/// were spent.
#[tokio::test(start_paused = true)]
async fn a_cancelled_final_verb_rejects_the_chain_and_sends_nothing() {
    both!(cancelled_final_verb);
}

async fn cancelled_final_verb<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let intro = r.ep.accept().await.expect("accept()");
    let claimed = intro.read_identity().await.expect("read_identity()");
    let checked = claimed
        .check_claim_with(S::psk())
        .await
        .expect("check_claim_with()");
    let before = r.counts();
    let mut answer = Box::pin(checked.answer());
    assert!(
        still_pending(&mut answer),
        "{}: the final verb is in flight",
        S::NAME
    );
    drop(answer);

    at(t0, 60).await;
    assert_alive(&r, "R at 60 ms");
    assert_eq!(r.unconfirmed(), 0, "{}: no session held at 60 ms", S::NAME);

    at(t0, 400).await;
    assert_alive(&r, "R at 400 ms");
    assert_eq!(
        r.counts(),
        before,
        "{}: the cancelled verb spent no encapsulation",
        S::NAME
    );
    assert!(
        r.sent().is_empty(),
        "{}: R sent nothing: {:?}",
        S::NAME,
        r.sent()
            .iter()
            .map(|s| (ms_of(t0, s.at), s.bytes.len(), s.bytes[0]))
            .collect::<Vec<_>>()
    );
    assert!(!resolved(&ic), "{}: I's Connecting unresolved", S::NAME);
}

// ═══════════════════════════════════════════════════════════════════════
// Each Connection names its own peer
// ═══════════════════════════════════════════════════════════════════════

/// Each confirmed `Connection` names the static of its own initiator, with
/// several LIVE rows at the responder. Five initiators at 10.0.0.1, .3,
/// .4, .5 and .6, each with its own identity, dial R in turn; R answers
/// each, and keeps every `Connection`. Each handle's `remote_static()` is
/// its own initiator's key.
///
/// Broken: the static read from a row other than the confirmed
/// connection's, such as the first row of the map. The map's order is
/// drawn per process, so the kill is by odds, not by construction: such a
/// build was measured red in 60 runs of 60.
#[tokio::test(start_paused = true)]
async fn each_connection_names_its_own_initiator() {
    both!(each_names_its_own);
}

async fn each_names_its_own<S: Set>() {
    let net = Network::new();
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let peers = [
        (1u8, [3u8; 32]),
        (3, [5; 32]),
        (4, [7; 32]),
        (5, [9; 32]),
        (6, [11; 32]),
    ];
    let mut kept = Vec::new();
    for (n, seed) in peers {
        let i = node::<S>(&net, n, seed, &[]);
        let ic = watch(dial(&i, &r));
        let h = ladder(&r).await;
        let r_conn = connection(h.await, "the handle");
        assert_eq!(
            key_bytes(&r_conn.remote_static()),
            key_bytes(&i.key),
            "{}: the Connection for 10.0.0.{n} names that initiator ({} rows held)",
            S::NAME,
            kept.len() + 1
        );
        kept.push((i, ic, r_conn));
    }
    assert_alive(&r, "R after five confirmations");
}

// ═══════════════════════════════════════════════════════════════════════
// The handle dropped after confirmation, never polled
// ═══════════════════════════════════════════════════════════════════════

/// A handle whose session confirmed, dropped without being polled, closes
/// the connection it holds, as dropping the last `Connection` handle does
/// (the cancel-silently rule covers the handle only while its session
/// waits). R's session confirms at 150 ms; I's `Connecting` resolves at
/// 200 ms; R drops the handle at 300 ms, unpolled. I's `closed()` resolves
/// at 350 ms, one delay later.
///
/// Broken: the confirmed `Connection` kept alive with no handle, by the
/// slot leaking it on the handle's drop or by the driver keeping the
/// confirmed waiter in its map: the connection then lives on.
#[tokio::test(start_paused = true)]
async fn an_unpolled_handle_dropped_after_confirmation_closes() {
    both!(unpolled_drop_closes);
}

async fn unpolled_drop_closes<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    at(t0, 300).await;
    let (_, out) = taken(&ic, "I's Connecting");
    let i_conn = connection(out, "I's Connecting");
    let closed = watch(async move { i_conn.closed().await });
    drop(h);

    at(t0, 1000).await;
    assert_alive(&r, "R after the drop");
    let (when, lost) = taken(&closed, "I's closed()");
    assert_eq!(
        when - t0,
        ms(350),
        "{}: I's connection closed one delay after the drop",
        S::NAME
    );
    assert!(
        matches!(lost, ConnectionLost::PeerClosed { code: 0, .. }),
        "{}: closed by the peer, code 0: {lost:?}",
        S::NAME
    );
}

// ═══════════════════════════════════════════════════════════════════════
// No KEM shell item is public
// ═══════════════════════════════════════════════════════════════════════

/// The code lines of `source` (comments stripped) that use a bare `pub`:
/// the keyword not followed by a `(` restriction.
fn bare_pub_lines(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (n, line) in code_lines(source).enumerate() {
        let mut rest = line;
        while let Some(pos) = rest.find("pub") {
            let before = rest[..pos].chars().last();
            let after = &rest[pos + 3..];
            let starts_word = before.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            let ends_word = after
                .chars()
                .next()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            if starts_word && ends_word && !after.trim_start().starts_with('(') {
                found.push((n + 1, line.to_string()));
                break;
            }
            rest = after;
        }
    }
    found
}

/// The KEM shell surface is exactly the published set (inverted at the
/// publication slice): the items of the four new files declared with a
/// bare `pub` are exactly the listed ones (a `pub(crate)` item cannot be
/// re-exported publicly, and an inherent method on a public type is
/// reachable wherever the type is); `src/shell/mod.rs` declares
/// `mod kem_accept;` privately and names it in exactly one re-export;
/// `src/shell/staged.rs` declares `mod kem;` privately and names it in
/// exactly one re-export. The existing export fence scans the packet,
/// identity and test-support modules only.
///
/// Broken: any further KEM shell item made `pub` (every other test, clippy
/// and rustdoc stay green), or a second re-export of either module.
#[test]
fn no_kem_shell_item_is_public() {
    let expected: [(&str, &[&str]); 4] = [
        ("src/shell/driver/kem.rs", &[]),
        (
            "src/shell/kem_accept.rs",
            &[
                "pub enum UnconfirmedError {",
                "pub struct Answering<I: Identity> {",
            ],
        ),
        (
            "src/shell/staged/kem.rs",
            &[
                "pub async fn check_claim(self) -> Result<CheckedClaim<I>, AuthError>",
                "pub async fn check_claim_with(mut self, psk: PskOf<I>) -> Result<CheckedClaim<I>, AuthError> {",
                "pub struct CheckedClaim<I: Identity> {",
                "pub fn claimed_static(&self) -> &PublicKeyOf<I> {",
                "pub fn claimed_timestamp(&self) -> Timestamp {",
                "pub async fn answer(mut self) -> Result<Answering<I>, AcceptError> {",
            ],
        ),
        ("src/core/endpoint/kem_shell_reads.rs", &[]),
    ];
    for ((path, source), (expected_path, expected_items)) in NEW_FILES.into_iter().zip(expected) {
        assert_eq!(path, expected_path);
        let public: Vec<String> = bare_pub_lines(source)
            .into_iter()
            .map(|(_, l)| l.trim().to_string())
            .collect();
        assert_eq!(
            public, expected_items,
            "{path}: items declared with a bare `pub` changed"
        );
    }

    for (path, source, module, reexport) in [
        (
            "src/shell/mod.rs",
            include_str!("../mod.rs"),
            "kem_accept",
            "pub use self::kem_accept::{Answering, UnconfirmedError};",
        ),
        (
            "src/shell/staged.rs",
            include_str!("../staged.rs"),
            "kem",
            "pub use self::kem::CheckedClaim;",
        ),
    ] {
        let declaration = format!("mod {module};");
        let naming: Vec<&str> = code_lines(source)
            .map(str::trim)
            .filter(|line| {
                line.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|word| word == module)
            })
            .collect();
        assert_eq!(
            naming,
            [declaration.as_str(), reexport],
            "{path}: `{module}` is named only by its private declaration and its one re-export"
        );
    }
}
