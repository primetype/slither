//! Acceptance tests of the KEM shell surface, the dial's side (slice S10,
//! rulings 292, 294 and 297): a KEM dial's `Connecting` resolves when its
//! current attempt is acknowledged, not at message 2; the loser of §6.7's
//! comparison resolves its `Connecting` at the confirmation of the session
//! it answered on the internal route (the born core swapped into the dial,
//! no `Retired` from the old one); an abandoned attempt sends nothing more;
//! a confirmed session with no dial and no handle is kept and handed out
//! once through the crate-private take; a dial never acknowledged ends
//! `TimedOut`.
//!
//! Written from the slice's contract, blind to the implementation. Each
//! test carries one fixed name and names, in its doc, the broken build it
//! exists to turn red. Each scenario runs on both parameter sets (ML-KEM-768
//! pqIK and ML-KEM-1024 pqIKpsk1), each on a fresh network and fresh
//! endpoints.
//!
//! Real shell drivers over `testutil::Network` on tokio's paused clock:
//! nothing sleeps on a real clock, and every instant is `t0` plus a literal.
//! The one-way delay is 50 ms both ways with no jitter. A retransmit carries
//! §5.5's jitter, drawn in nanoseconds, so an instant that follows a retry is
//! pinned to its millisecond (the floor of `t - t0` in ms) or to the retry's
//! own instant plus a literal, and one that does not is pinned exactly.
//!
//! Every send instant is read from a test-local wire wrapper that stamps
//! each `send_to` before handing it to the `FlakyWire`: the network's tap
//! records bytes, not instants. The wrapper changes no send index, so
//! `FlakyPolicy::drop_at` indices are the same as on the bare wire.
//!
//! The tie-break roles: W, the winner, at 10.0.0.1; L, the loser, at
//! 10.0.0.2 (the identity seeds by parameter set, the RNG seeds by address).

use std::cell::RefCell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use hiss::psk::Psk;
use tokio::time::{Instant, sleep_until, timeout};

use crate::error::{ConnectError, ConnectionLost, IntroError};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::Handshake;
use crate::packet::kem_handshake::KemHandshake;
use crate::shell::kem_accept::Answering;
use crate::shell::wire::Wire;
use crate::shell::{Connecting, Connection, Endpoint};
use crate::testutil::kem::CountingKemIdentity;
use crate::testutil::{FlakyPolicy, FlakyWire, Network, local, settle};

// ═══════════════════════════════════════════════════════════════════════
// Literals (contract 5.0 and 5.1, measured)
// ═══════════════════════════════════════════════════════════════════════

/// One-way delay, both ways, no jitter.
const D: Duration = Duration::from_millis(50);

/// Packet type bytes (byte 0 of every datagram).
const TYPE_DATA: u8 = 3;
const TYPE_INIT_FRAG: u8 = 6;

/// The bare PING an initiator owes at install: a Data packet with one
/// PING frame.
const PING_LEN: usize = 31;
/// R's first reply to the confirming PING.
const FIRST_REPLY_LEN: usize = 44;

/// Identity seeds and endpoint RNG seeds (contract 5.0). The RNG seed goes
/// with the address, the identity seed with the role.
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
    /// The identity seed that loses §6.7's comparison to [`Self::WINNER`]
    /// (measured: [3; 32] loses to [1; 32] on ML-KEM-768, the reverse on
    /// ML-KEM-1024).
    const LOSER: [u8; 32];
    const WINNER: [u8; 32];
    /// The PSK the initiator dials under and the responder checks with.
    fn psk() -> <Self as Handshake>::Psk;
}

impl Set for k768::Suite {
    const NAME: &'static str = "ML-KEM-768";
    const INIT: usize = 3;
    const RESP: usize = 2;
    const LOSER: [u8; 32] = [3; 32];
    const WINNER: [u8; 32] = [1; 32];
    fn psk() -> <Self as Handshake>::Psk {}
}

impl Set for k1024p::Suite {
    const NAME: &'static str = "ML-KEM-1024";
    const INIT: usize = 5;
    const RESP: usize = 3;
    const LOSER: [u8; 32] = [1; 32];
    const WINNER: [u8; 32] = [3; 32];
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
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

/// One endpoint, its static and its send log.
struct Node<S: Set> {
    ep: Rc<Endpoint<Id<S>>>,
    key: KemPk<S>,
    log: Log,
    at: SocketAddr,
}

/// An endpoint at 10.0.0.`n`, identity seeded `seed`, its wire dropping
/// exactly its sends `drop` (0-based), 50 ms one-way delay.
fn node<S: Set>(net: &Network, n: u8, seed: [u8; 32], drop: &[usize]) -> Node<S> {
    let id = Id::<S>::seeded(seed);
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

/// Held sessions the core answered on §6.6's internal route (test reader).
fn internal<S: Set>(n: &Node<S>) -> usize {
    n.ep.shell
        .state
        .borrow()
        .endpoint
        .kem_internal_unconfirmed()
        .count()
}

/// A confirmed session nobody holds (RD7), taken through `accept()`: the
/// ladder walked to its handle, which resolves at once. Parked chains met
/// on the way (the peer's retried message 1) are dropped, a silent reject.
/// `None` when no kept session surfaces within one settle.
async fn take<S: Set>(n: &Node<S>) -> Option<Connection<S>> {
    let intro = loop {
        let intro = tokio::select! {
            biased;
            intro = n.ep.accept() => intro?,
            () = settle() => return None,
        };
        if !intro.is_parked_chain() {
            break intro;
        }
    };
    let Ok(claimed) = intro.read_identity().await else {
        panic!("{}: the kept session's read_identity()", S::NAME)
    };
    let Ok(checked) = claimed.check_claim_with(S::psk()).await else {
        panic!("{}: the kept session's check_claim_with()", S::NAME)
    };
    let Ok(handle) = checked.answer().await else {
        panic!("{}: the kept session's answer()", S::NAME)
    };
    Some(connection(handle.await, "the kept session's handle"))
}

/// An `accept()` left waiting for the whole scenario: resolves only if an
/// item surfaces (or the endpoint goes).
fn accept_probe<S: Set>(n: &Node<S>) -> Seen<Option<SocketAddr>> {
    let ep = Rc::clone(&n.ep);
    watch(async move { ep.accept().await.map(|intro| intro.source()) })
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

fn already_connected<S: Set>(r: Result<Connecting<Id<S>>, ConnectError>) -> bool {
    matches!(r, Err(ConnectError::AlreadyConnected))
}

/// `from` dials `to` again: the dial must be refused `AlreadyConnected`.
fn assert_redial_refused<S: Set>(from: &Node<S>, to: &Node<S>, what: &str) {
    let again = from.ep.connect_with(to.at, to.key.clone(), S::psk());
    assert!(
        already_connected::<S>(again),
        "{}: {what}: a second dial is AlreadyConnected",
        S::NAME
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T8
// ═══════════════════════════════════════════════════════════════════════

/// T8. The tie-break loser's `Connecting` resolves at the confirmation of
/// the session it answered on the internal route. W and L dial each other
/// at `t0`. At 51 ms (1 ms after message 1 lands) L holds 1 internal
/// session and W none, and no `accept()` item surfaces on either side.
/// L's `Connecting` resolves AT 150 ms (W's PING confirms the session),
/// W's AT 200 ms (L's reply acknowledges W's attempt); one session; payloads
/// both ways.
///
/// Broken: the loser's `Connecting` resolved at 50 ms (installed into the
/// dial in the call that writes message 2).
#[tokio::test(start_paused = true)]
async fn internal_loser_connecting_resolves_at_confirmation() {
    both!(t8);
}

/// W and L dialled at `t0`; both `Connection`s, checked to T8's instants.
async fn crossed_dials<S: Set>(
    t0: Instant,
    w: &Node<S>,
    l: &Node<S>,
) -> (Connection<S>, Connection<S>) {
    let w_accepts = accept_probe(w);
    let l_accepts = accept_probe(l);
    let wc = watch(dial(w, l));
    let lc = watch(dial(l, w));

    at(t0, 50).await;
    assert!(
        !resolved(&lc),
        "{}: L's Connecting pending at 50 ms",
        S::NAME
    );
    at(t0, 51).await;
    assert_eq!(internal(l), 1, "{}: L holds 1 internal session", S::NAME);
    assert_eq!(internal(w), 0, "{}: W holds no internal session", S::NAME);

    at(t0, 149).await;
    assert!(
        !resolved(&lc),
        "{}: L's Connecting pending at 149 ms",
        S::NAME
    );
    assert!(
        !resolved(&wc),
        "{}: W's Connecting pending at 149 ms",
        S::NAME
    );
    at(t0, 150).await;
    let (when, out) = taken(&lc, "L's Connecting");
    assert_eq!(when - t0, ms(150), "{}: L's Connecting AT 150 ms", S::NAME);
    let l_conn = connection(out, "L's Connecting");
    assert_eq!(key_bytes(&l_conn.remote_static()), key_bytes(&w.key));

    at(t0, 199).await;
    assert!(
        !resolved(&wc),
        "{}: W's Connecting pending at 199 ms",
        S::NAME
    );
    at(t0, 200).await;
    let (when, out) = taken(&wc, "W's Connecting");
    assert_eq!(when - t0, ms(200), "{}: W's Connecting AT 200 ms", S::NAME);
    let w_conn = connection(out, "W's Connecting");
    assert_eq!(key_bytes(&w_conn.remote_static()), key_bytes(&l.key));
    assert!(
        w_conn.session_id() == l_conn.session_id(),
        "{}: one session",
        S::NAME
    );
    assert!(!resolved(&w_accepts), "{}: no accept() item at W", S::NAME);
    assert!(!resolved(&l_accepts), "{}: no accept() item at L", S::NAME);
    (w_conn, l_conn)
}

async fn t8<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let (w_conn, l_conn) = crossed_dials(t0, &w, &l).await;
    flows(&w_conn, &l_conn, b"t8: W to L").await;
    flows(&l_conn, &w_conn, b"t8: L to W").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T9
// ═══════════════════════════════════════════════════════════════════════

/// T9. A KEM dial's `Connecting` resolves at acknowledgement, not at
/// message 2. (i) Perfect wire: at 101 ms (message 2 installed) I's
/// `Connecting` is pending and a second dial is `AlreadyConnected`; R's
/// handle resolves at 150 ms; I's `Connecting` is pending at 151 ms and
/// resolves AT 200 ms. (ii) The late latch: R's reply to the PING dropped
/// (and I's two resends of the PING with it) and injected to I at 1.018 s:
/// the `Connecting` resolves AT 1.018 s, and
/// I's only send in [1.018 s, 3.5 s] is one 44 B (no `INIT_FRAG` at the
/// 1.019 s retry).
///
/// Broken: resolving at install (100 ms); an acknowledgement not forwarded
/// to the endpoint (I's retry leaves at 1.019 s and again at 3.2 s).
#[tokio::test(start_paused = true)]
async fn connecting_resolves_at_acknowledgement_not_msg2() {
    both!(t9_perfect);
    both!(t9_late_latch);
}

async fn t9_perfect<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let hs = watch(h);

    at(t0, 101).await;
    assert!(!resolved(&ic), "{}: (i) pending at 101 ms", S::NAME);
    assert_redial_refused(&i, &r, "(i) at 101 ms");
    at(t0, 150).await;
    let (when, out) = taken(&hs, "(i) R's handle");
    assert_eq!(when - t0, ms(150), "{}: (i) R's handle at 150 ms", S::NAME);
    let r_conn = connection(out, "(i) R's handle");
    at(t0, 151).await;
    assert!(!resolved(&ic), "{}: (i) pending at 151 ms", S::NAME);
    at(t0, 200).await;
    let (when, out) = taken(&ic, "(i) I's Connecting");
    assert_eq!(when - t0, ms(200), "{}: (i) Ok AT 200 ms", S::NAME);
    let i_conn = connection(out, "(i) I's Connecting");
    flows(&i_conn, &r_conn, b"t9 (i)").await;
}

async fn t9_late_latch<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT + 1, S::INIT + 2]);
    let r = node::<S>(&net, 2, R_SEED, &[S::RESP]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    let hs = watch(h);

    at(t0, 150).await;
    let (when, out) = taken(&hs, "(ii) R's handle");
    assert_eq!(when - t0, ms(150), "{}: (ii) R's handle at 150 ms", S::NAME);
    let r_conn = connection(out, "(ii) R's handle");
    let reply = r.sent().get(S::RESP).cloned().expect("R's reply");
    assert_eq!(
        reply.bytes.len(),
        FIRST_REPLY_LEN,
        "{}: (ii) R's reply",
        S::NAME
    );
    assert_eq!(reply.at - t0, ms(150), "{}: (ii) at 150 ms", S::NAME);

    at(t0, 1017).await;
    assert!(!resolved(&ic), "{}: (ii) pending at 1.017 s", S::NAME);
    at(t0, 1018).await;
    net.inject(r.at, i.at, &reply.bytes);
    settle().await;
    let (when, out) = taken(&ic, "(ii) I's Connecting");
    assert_eq!(when - t0, ms(1018), "{}: (ii) Ok AT 1.018 s", S::NAME);
    let i_conn = connection(out, "(ii) I's Connecting");

    at(t0, 3500).await;
    let later: Vec<(u64, usize, u8)> = i
        .sent_within(t0, 1018, 3500)
        .iter()
        .map(|s| {
            assert_eq!(s.dst, r.at, "{}: (ii) I's later sends go to R", S::NAME);
            ((s.at - t0).as_millis() as u64, s.bytes.len(), s.bytes[0])
        })
        .collect();
    assert_eq!(
        later.iter().map(|s| s.1).collect::<Vec<_>>(),
        vec![FIRST_REPLY_LEN],
        "{}: (ii) I's sends in [1.018, 3.5] s: {later:?}",
        S::NAME
    );
    assert!(
        later.iter().all(|s| s.2 != TYPE_INIT_FRAG),
        "{}: (ii) no INIT_FRAG",
        S::NAME
    );
    // The silence above is I's, not a stopped driver's: the connection
    // still carries a payload.
    assert_alive(&i, "(ii) I at 3.5 s");
    flows(&i_conn, &r_conn, b"t9 (ii)").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T10
// ═══════════════════════════════════════════════════════════════════════

/// T10. A dial never acknowledged ends `TimedOut`, never `ConnectionLost`.
/// R answers I's message 1 at 50 ms and drops the handle at 51 ms (the
/// session is discarded, so I's PING is never answered); R's application
/// accepts no later Intro. I sends exactly 7 attempts and one PING with its
/// two resends before the first retry (docs/spec/05-handshake-kem.md HK-4)
/// (7 x INIT + 3 datagrams: 24 on ML-KEM-768, 38 on ML-KEM-1024); its
/// `Connecting` is pending at 101 ms and at 127.931 s and resolves
/// `Err(TimedOut)` at 127.932 s (with I's RNG seed [4; 32]), inside
/// (127 s, 127 s + 7 x 333 ms].
///
/// Broken: a `Connecting` resolved at install (100 ms).
#[tokio::test(start_paused = true)]
async fn never_acknowledged_dial_is_timed_out_never_connection_lost() {
    both!(t10);
}

async fn t10<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let ic = watch(dial(&i, &r));
    let h = ladder(&r).await;
    at(t0, 51).await;
    drop(h);

    at(t0, 101).await;
    assert!(!resolved(&ic), "{}: pending at 101 ms", S::NAME);
    at(t0, 127_931).await;
    assert!(!resolved(&ic), "{}: pending at 127.931 s", S::NAME);
    at(t0, 127_933).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert!(
        when > t0 + Duration::from_secs(127) && when <= t0 + ms(127_000 + 7 * 333),
        "{}: inside (127 s, 127 s + 7 x 333 ms]",
        S::NAME
    );
    assert_eq!(ms_of(t0, when), 127_932, "{}: at 127.932 s", S::NAME);
    assert!(
        matches!(out, Err(ConnectError::TimedOut)),
        "{}: {out:?}",
        S::NAME
    );

    let sent = i.sent();
    let frags = sent.iter().filter(|s| s.bytes[0] == TYPE_INIT_FRAG).count();
    let pings = sent
        .iter()
        .filter(|s| s.bytes.len() == PING_LEN && s.bytes[0] == TYPE_DATA)
        .count();
    assert_eq!(frags, 7 * S::INIT, "{}: 7 attempts", S::NAME);
    assert_eq!(pings, 3, "{}: one PING and its two resends", S::NAME);
    assert_eq!(sent.len(), 7 * S::INIT + 3, "{}: nothing else", S::NAME);
    assert_alive(&i, "I at 127.933 s");
}

// ═══════════════════════════════════════════════════════════════════════
// T11
// ═══════════════════════════════════════════════════════════════════════

/// T11. RD7: a confirmed session with no dial pending and no handle is kept
/// and reaches the application once, through `accept()`. W
/// (winner) and L (loser) dial each other at `t0`, W's first PING and its
/// two resends dropped.
/// (2) L drops its `Connecting` at 51 ms (1 internal session held); a take
/// at 900 ms is `None`; W's PING injected at 900 ms; a take at 901 ms is
/// `Some` with W's static and a second is `None`; L's redial is
/// `AlreadyConnected`; W's `Connecting` resolves at 950 ms; W's payload is
/// read on the taken `Connection`. (3) L redials at 52 ms instead: the
/// PING at 900 ms resolves that `Connecting` AT 900 ms with W's static and
/// the take is `None`. (4) The PING never comes: a take at 4.049 s is
/// `None`, L's internal count goes 1 to 0 between 4.049 s and 4.051 s, a
/// take at 10 s is `None`. (5) L keeps its `Connecting`: W's retry
/// (1.019 s) is answered on the internal route too (2 sessions); W's first
/// PING injected at retry + 60 ms confirms the older one into L's dial (Ok
/// AT the inject); the newer confirms at retry + 150 ms (1.169 s), replaces
/// it (L's first `Connection` ends `Replaced` AT that instant) and is
/// offered through `accept()`: one take is `Some` with W's static, a second `None`;
/// a payload flows on it; W's `Connecting` resolves at 1.219 s; L's redial
/// is `AlreadyConnected`. (6) The read interception: W's Intro surfaces at
/// L (50 ms) before L dials; L dials W, then `read_identity` is
/// `Err(IntroError::Internal)`; L drops its dial; W's PING injected at
/// 900 ms: one take with W's static, then `None`.
///
/// Broken: building the `Connection` and dropping it (a CLOSE to the
/// peer); no delivery (W's later sends fail); no static for the
/// confirmed session (every take or `Connecting` fails).
#[tokio::test(start_paused = true)]
async fn rd7_kept_session_reaches_the_application_once() {
    both!(t11_take);
    both!(t11_redial);
    both!(t11_never);
    both!(t11_ordinary_peer);
    both!(t11_read_interception);
}

/// T11's crossed dials: W (its first PING and its two resends dropped) and
/// L, both dialled at `t0`; W's `Connecting` watched, L's held.
struct Crossed<S: Set> {
    w: Node<S>,
    l: Node<S>,
    wc: Seen<ConnResult<S>>,
    lc: Connecting<Id<S>>,
}

fn t11_rig<S: Set>(net: &Network) -> Crossed<S> {
    let w = node::<S>(net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(net, 2, S::LOSER, &[]);
    let wc = watch(dial(&w, &l));
    let lc = dial(&l, &w);
    Crossed { w, l, wc, lc }
}

type ConnResult<S> = Result<Connection<S>, ConnectError>;

async fn t11_take<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let Crossed { w, l, wc, lc } = t11_rig::<S>(&net);
    at(t0, 51).await;
    drop(lc);
    assert_eq!(
        internal(&l),
        1,
        "{}: (2) L holds 1 internal session",
        S::NAME
    );

    at(t0, 900).await;
    assert!(
        take(&l).await.is_none(),
        "{}: (2) nothing to take at 900 ms",
        S::NAME
    );
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    at(t0, 901).await;
    let kept = take(&l).await.expect("(2) the kept session is taken");
    assert_eq!(
        key_bytes(&kept.remote_static()),
        key_bytes(&w.key),
        "{}: (2) the taken Connection names W",
        S::NAME
    );
    assert!(take(&l).await.is_none(), "{}: (2) taken once", S::NAME);
    assert_redial_refused(&l, &w, "(2) L to W");

    at(t0, 950).await;
    let (when, out) = taken(&wc, "(2) W's Connecting");
    assert_eq!(
        when - t0,
        ms(950),
        "{}: (2) W's Connecting at 950 ms",
        S::NAME
    );
    let w_conn = connection(out, "(2) W's Connecting");
    flows(&w_conn, &kept, b"t11 (2)").await;
}

async fn t11_redial<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let Crossed { w, l, wc: _wc, lc } = t11_rig::<S>(&net);
    at(t0, 51).await;
    drop(lc);
    at(t0, 52).await;
    let lc2 = watch(dial(&l, &w));

    at(t0, 900).await;
    assert!(!resolved(&lc2), "{}: (3) pending before the PING", S::NAME);
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    settle().await;
    let (when, out) = taken(&lc2, "(3) L's second Connecting");
    assert_eq!(when - t0, ms(900), "{}: (3) Ok AT 900 ms", S::NAME);
    let l_conn = connection(out, "(3) L's second Connecting");
    assert_eq!(key_bytes(&l_conn.remote_static()), key_bytes(&w.key));
    assert!(take(&l).await.is_none(), "{}: (3) nothing kept", S::NAME);
}

async fn t11_never<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let Crossed {
        w: _w,
        l,
        wc: _wc,
        lc,
    } = t11_rig::<S>(&net);
    at(t0, 51).await;
    drop(lc);
    assert_eq!(internal(&l), 1, "{}: (4) held at 51 ms", S::NAME);

    at(t0, 4049).await;
    assert!(take(&l).await.is_none(), "{}: (4) take at 4.049 s", S::NAME);
    assert_eq!(internal(&l), 1, "{}: (4) held at 4.049 s", S::NAME);
    at(t0, 4051).await;
    assert_eq!(internal(&l), 0, "{}: (4) gone at 4.051 s", S::NAME);
    at(t0, 10_000).await;
    assert!(take(&l).await.is_none(), "{}: (4) take at 10 s", S::NAME);
    assert_alive(&l, "(4) L at 10 s");
}

async fn t11_ordinary_peer<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let Crossed { w, l, wc, lc } = t11_rig::<S>(&net);
    let lc = watch(lc);
    at(t0, 51).await;
    assert_eq!(internal(&l), 1, "{}: (5) 1 internal session", S::NAME);

    at(t0, 1030).await;
    let retry = w.first_init_frag_after(t0, 500);
    assert_eq!(
        ms_of(t0, retry),
        1019,
        "{}: (5) W's retry at 1.019 s",
        S::NAME
    );
    sleep_until(retry + D + ms(1)).await;
    settle().await;
    assert_eq!(internal(&l), 2, "{}: (5) 2 internal sessions", S::NAME);
    assert!(!resolved(&lc), "{}: (5) L's dial pending", S::NAME);

    sleep_until(retry + D + ms(10)).await;
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    let injected = Instant::now();
    settle().await;
    let (when, out) = taken(&lc, "(5) L's Connecting");
    assert_eq!(
        when,
        injected,
        "{}: (5) L's Connecting AT the inject",
        S::NAME
    );
    let first = connection(out, "(5) L's Connecting");
    assert_eq!(key_bytes(&first.remote_static()), key_bytes(&w.key));
    let first_ends = watch_closed(first);

    sleep_until(retry + ms(149)).await;
    settle().await;
    assert!(!resolved(&first_ends), "{}: (5) live 1 ms before", S::NAME);
    sleep_until(retry + ms(151)).await;
    settle().await;
    let (when, (lost, _first)) = taken(&first_ends, "(5) L's first Connection");
    assert_eq!(
        when,
        retry + ms(150),
        "{}: (5) Replaced at retry + 150 ms",
        S::NAME
    );
    assert_eq!(ms_of(t0, when), 1169, "{}: (5) at 1.169 s", S::NAME);
    assert_eq!(lost, ConnectionLost::Replaced, "{}: (5) the end", S::NAME);

    let kept = take(&l).await.expect("(5) the newer session is kept");
    assert_eq!(key_bytes(&kept.remote_static()), key_bytes(&w.key));
    assert!(take(&l).await.is_none(), "{}: (5) taken once", S::NAME);
    assert_redial_refused(&l, &w, "(5) L to W");

    sleep_until(retry + ms(201)).await;
    settle().await;
    let (when, out) = taken(&wc, "(5) W's Connecting");
    assert_eq!(
        ms_of(t0, when),
        1219,
        "{}: (5) W's Connecting at 1.219 s",
        S::NAME
    );
    let w_conn = connection(out, "(5) W's Connecting");
    flows(&w_conn, &kept, b"t11 (5)").await;
}

async fn t11_read_interception<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[S::INIT, S::INIT + 1, S::INIT + 2]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let wc = watch(dial(&w, &l));
    let intro = l.ep.accept().await.expect("(6) W's Intro surfaces at L");
    assert_eq!(Instant::now() - t0, ms(50), "{}: (6) at 50 ms", S::NAME);
    let lc = dial(&l, &w);
    let read = intro.read_identity().await;
    let error = match read {
        Ok(_) => panic!("{}: (6) the read is intercepted", S::NAME),
        Err(e) => e.into_error(),
    };
    assert_eq!(error, IntroError::Internal, "{}: (6) the read", S::NAME);
    drop(lc);

    at(t0, 900).await;
    net.inject(w.at, l.at, &w.ping_at(S::INIT));
    at(t0, 901).await;
    let kept = take(&l).await.expect("(6) one connection is taken");
    assert_eq!(key_bytes(&kept.remote_static()), key_bytes(&w.key));
    assert!(take(&l).await.is_none(), "{}: (6) taken once", S::NAME);
    at(t0, 950).await;
    let (_, out) = taken(&wc, "(6) W's Connecting");
    let w_conn = connection(out, "(6) W's Connecting");
    flows(&w_conn, &kept, b"t11 (6)").await;
}

// ═══════════════════════════════════════════════════════════════════════
// T14
// ═══════════════════════════════════════════════════════════════════════

/// T14. The abandon signal reaches the dial's connection before that
/// connection's own timer runs. I's PING dropped; R answers at 50 ms; at
/// 101 ms the clock jumps 1300 ms, so the retry (1.019 s) and the
/// attempt's PTO (100 ms + 1.024 s) are both overdue at 1.401 s. At 1.402 s
/// I has sent exactly one 31 B datagram (the install's PING at 100 ms) and
/// 2 x INIT + 1 datagrams in all.
///
/// Broken: the abandon never delivered, or the pulls drained only after
/// the connection is served: a second 31 B PING leaves on the abandoned
/// attempt.
#[tokio::test(start_paused = true)]
async fn abandon_reaches_the_connection_before_its_timer() {
    both!(t14);
}

async fn t14<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let i = node::<S>(&net, 1, I_SEED, &[S::INIT]);
    let r = node::<S>(&net, 2, R_SEED, &[]);
    let _ic = watch(dial(&i, &r));
    let _h = ladder(&r).await;

    at(t0, 101).await;
    tokio::time::advance(ms(1300)).await;
    settle().await;
    at(t0, 1402).await;
    let sent = i.sent();
    let pings: Vec<u128> = sent
        .iter()
        .filter(|s| s.bytes.len() == PING_LEN)
        .map(|s| ms_of(t0, s.at))
        .collect();
    assert_eq!(pings, vec![100], "{}: one 31 B send, at 100 ms", S::NAME);
    assert_eq!(sent.len(), 2 * S::INIT + 1, "{}: I's sends", S::NAME);
    assert_alive(&i, "I at 1.402 s");
}

// ═══════════════════════════════════════════════════════════════════════
// T15
// ═══════════════════════════════════════════════════════════════════════

/// T15. The born core swapped into the loser's dial sends no `Retired` from
/// the old core. As T8; once both `Connecting`s resolved, a dial to the
/// peer from each side is `AlreadyConnected`, and the loser's `Connection`
/// is not closed (still established, and a payload reaches it at 400 ms).
///
/// Broken: a `Retired` from the old core frees the LIVE row, and the
/// loser's redial is admitted.
#[tokio::test(start_paused = true)]
async fn born_core_swap_sends_no_retired_from_the_old_core() {
    both!(t15);
}

async fn t15<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let w = node::<S>(&net, 1, S::WINNER, &[]);
    let l = node::<S>(&net, 2, S::LOSER, &[]);
    let (w_conn, l_conn) = crossed_dials(t0, &w, &l).await;
    assert_redial_refused(&l, &w, "the loser");
    assert_redial_refused(&w, &l, "the winner");

    at(t0, 400).await;
    assert!(
        l_conn.is_established(),
        "{}: the loser's Connection",
        S::NAME
    );
    flows(&w_conn, &l_conn, b"t15").await;
    assert_redial_refused(&l, &w, "the loser, later");
}

// ═══════════════════════════════════════════════════════════════════════
// T16
// ═══════════════════════════════════════════════════════════════════════

/// T16. The reply to the confirming PING is lost. R's reply dropped, and
/// I's two resends of the PING with it; R
/// accepts no later Intro: R's handle resolves at 150 ms; R's `Connection`
/// ends `TimedOut` at 25.15 s; I's `Connecting` ends `Err(TimedOut)` at
/// 127.932 s. Variant, R accepting later Intros: I's retry is answered at
/// 1.069 s and that handle resolves at 1.169 s, in the same instant as the
/// first `Connection` ends `Replaced`; I's `Connecting` resolves at
/// 1.219 s.
///
/// Broken: a confirmed session that outlives its silence, or a dial
/// resolved by a session it never acknowledged.
#[tokio::test(start_paused = true)]
async fn lost_reply_to_the_confirming_ping() {
    both!(t16_silent);
    both!(t16_accepting);
}

/// T16's rig: I dropping its two resends of the PING, R its reply to the
/// PING; I's
/// `Connecting` watched; R's first `Connection`, resolved at 150 ms.
struct LostReply<S: Set> {
    i: Node<S>,
    r: Node<S>,
    ic: Seen<ConnResult<S>>,
    r_conn: Connection<S>,
}

async fn t16_rig<S: Set>(t0: Instant, net: &Network) -> LostReply<S> {
    let i = node::<S>(net, 1, I_SEED, &[S::INIT + 1, S::INIT + 2]);
    let r = node::<S>(net, 2, R_SEED, &[S::RESP]);
    let ic = watch(dial(&i, &r));
    let h: Answering<Id<S>> = ladder(&r).await;
    let hs = watch(h);
    at(t0, 150).await;
    let (when, out) = taken(&hs, "R's handle");
    assert_eq!(when - t0, ms(150), "{}: R's handle at 150 ms", S::NAME);
    let r_conn = connection(out, "R's handle");
    LostReply { i, r, ic, r_conn }
}

async fn t16_silent<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let LostReply {
        i: _i,
        r: _r,
        ic,
        r_conn,
    } = t16_rig::<S>(t0, &net).await;
    let ends = watch_closed(r_conn);

    at(t0, 25_149).await;
    assert!(!resolved(&ends), "{}: live at 25.149 s", S::NAME);
    at(t0, 25_151).await;
    let (when, (lost, _conn)) = taken(&ends, "R's Connection");
    assert_eq!(ms_of(t0, when), 25_150, "{}: ends at 25.15 s", S::NAME);
    assert_eq!(lost, ConnectionLost::TimedOut, "{}: the end", S::NAME);

    at(t0, 127_931).await;
    assert!(!resolved(&ic), "{}: I's dial pending at 127.931 s", S::NAME);
    at(t0, 127_933).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(ms_of(t0, when), 127_932, "{}: at 127.932 s", S::NAME);
    assert!(
        matches!(out, Err(ConnectError::TimedOut)),
        "{}: {out:?}",
        S::NAME
    );
}

async fn t16_accepting<S: Set>() {
    let t0 = Instant::now();
    let net = Network::new();
    let LostReply {
        i: _i,
        r,
        ic,
        r_conn,
    } = t16_rig::<S>(t0, &net).await;
    let first_ends = watch_closed(r_conn);

    let h2 = ladder(&r).await;
    assert_eq!(
        ms_of(t0, Instant::now()),
        1069,
        "{}: the retry answered at 1.069 s",
        S::NAME
    );
    let hs2 = watch(h2);
    at(t0, 1170).await;
    let (when2, out) = taken(&hs2, "the second handle");
    assert_eq!(
        ms_of(t0, when2),
        1169,
        "{}: the second handle at 1.169 s",
        S::NAME
    );
    let r_conn2 = connection(out, "the second handle");
    let (when, (lost, _first)) = taken(&first_ends, "R's first Connection");
    assert_eq!(when, when2, "{}: Replaced in the same instant", S::NAME);
    assert_eq!(lost, ConnectionLost::Replaced, "{}: the end", S::NAME);

    at(t0, 1220).await;
    let (when, out) = taken(&ic, "I's Connecting");
    assert_eq!(
        ms_of(t0, when),
        1219,
        "{}: I's Connecting at 1.219 s",
        S::NAME
    );
    let i_conn = connection(out, "I's Connecting");
    flows(&i_conn, &r_conn2, b"t16").await;
}
