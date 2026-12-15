//! **Mobility and contest: refused and replacing handshakes, simultaneous
//! open, roaming, and the notification stream.**
//!
//! Each test name starts with the prefix of its row, lower-cased (`s3a_...`).
//!
//! | Test prefix | What it checks |
//! |---|---|
//! | **S3a** | our own second dial is refused `ConnectError::AlreadyConnected`; the first connection is **untouched** |
//! | **S3b** | the peer's fresh handshake replaces ours **only** where we were the responder (basis `Some(t)`) **and** the candidate timestamp is strictly newer |
//! | **S3c** | where **we** dialled (basis `None`) the accept is refused `AcceptError::Stale` and the connection is marked **contested** |
//! | **S4** | simultaneous open converges: the lexicographically smaller static is the connection initiator, which fixes stream-id parity |
//! | **S18** | the peer changes network; streams continue with no re-handshake and no data loss |
//! | **S19** | *our* address changes; the move is **entirely peer-side** |
//! | **S27** | the notification stream: `AddressMoved`, `Contested`, retention, and survival of the death |
//!
//! # Every test names the build it separates
//!
//! *A bound is only a test if the degenerate case violates it.* Each test
//! carries a `BROKEN BUILD:` block naming a concrete implementation that
//! passes a weaker version of the same test. A test that only checks "the
//! connection still works after the peer moves" passes an implementation
//! that never roamed at all if the old path still delivers, so every roam
//! test **vacates the old address** and pins **the source the peer now sends
//! from** and **the destination we now send to**, not merely that bytes
//! still move.
//!
//! # The paused-clock trap, and why no test here trips it
//!
//! `Congestion::reset(now)` sets `recovery_start = now` and the fence tests
//! `sent_time <= start`, so a packet sent in the **same virtual instant** as
//! a roam **is** fenced. Nothing in this file asserts on a post-roam
//! congestion event; where a test needs a post-roam send to be *unfenced* it
//! advances the clock first and says so.
//!
//! # Paused clock, never a sleep
//!
//! Every test is `#[tokio::test(start_paused = true)]` inside
//! [`local`]. `tokio::time::timeout` is the observation instrument in both
//! directions — [`within`] asserts *it resolved*, [`is_pending`] asserts *it
//! had not resolved by then*. On the paused clock `timeout` auto-advances to
//! the next armed timer whenever every task is idle, so a keepalive, a PTO
//! and a `DEAD_TIMEOUT` all resolve inside one `within`.

#![allow(clippy::items_after_statements)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use slither::config::{Config, WallClock};
use slither::constants::{
    DEAD_TIMEOUT, INIT_PACKET_LEN, KEEPALIVE_TIMEOUT, PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP,
    RESP_PACKET_LEN, SHELL_LATENESS_BOUND,
};
use slither::error::{
    AcceptError, AuthError, ConnectError, ConnectionLost, IntroError, ReadError, WriteError,
};
use slither::identity::Identity;
use slither::shell::Notification;
use slither::testutil::{
    CountingIdentity, Network, Pair, Spied, TestConnection, TestEndpoint, TestPublicKey,
    TestRecvStream, TestSendStream, addr_c, local, settle,
};
use slither::{StreamId, Timestamp};
// ══════════════════════════════════════════════════════════════════════
// FIXTURE
//
// `Pair` / `Peer` / `local` / `settle` / `Tap` / `Network::inject`,
// `Peer::rebind`, `Peer::addr()` and `SharedWire::rebind` are the shared
// test harness, used as shipped; this file does not edit them.
//
// Items of the public surface used here:
//   * `shell::Notification` (carried by the prelude) and its three variants
//   * `Connection::notified()`
//   * `Connection::set_persistent_keepalive()`
//   * `Connection::remote_address()`, which is not constant: it follows a
//     roam
//   * `ConnectionLost::Replaced`
// ══════════════════════════════════════════════════════════════════════

/// Virtual-time budget for something that **must** resolve. Generous, and
/// free: on the paused clock an idle runtime jumps straight to the next
/// armed timer.
const PATIENCE: Duration = Duration::from_secs(5);

/// Budget for something that must resolve only after a **retransmission**
/// train. Comfortably inside `DEAD_TIMEOUT`, so a test that waits this long
/// is never really observing a liveness death.
const PATIENCE_PTO: Duration = Duration::from_secs(15);

/// Virtual-time budget for the **"not before"** half. Short enough that a
/// handful of them stay far inside `DEAD_TIMEOUT` — a test that spends 25 s
/// proving a negative kills the connection and passes for the wrong reason.
const NOT_BEFORE: Duration = Duration::from_millis(200);

/// Await `fut`, failing loudly instead of hanging the suite.
async fn within<F: Future>(fut: F, what: &str) -> F::Output {
    match tokio::time::timeout(PATIENCE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still pending after {PATIENCE:?} of virtual time"),
    }
}

/// [`within`] with the retransmission budget.
async fn within_pto<F: Future>(fut: F, what: &str) -> F::Output {
    match tokio::time::timeout(PATIENCE_PTO, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still pending after {PATIENCE_PTO:?} of virtual time"),
    }
}

/// `true` if `fut` had **not** resolved within [`NOT_BEFORE`]. Consumes the
/// future, which is exactly the cancel-safe drop the contract promises.
async fn is_pending<F: Future>(fut: F) -> bool {
    tokio::time::timeout(NOT_BEFORE, fut).await.is_err()
}

/// Poll `fut` exactly once — the instrument for "**at this instant**",
/// with no virtual time spent and so no timer given a chance to fire.
async fn poll_once<F: Future>(mut fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

/// A payload whose every byte is a function of its offset, so a shift of
/// any length moves *every* subsequent byte. A repeated-byte payload hides
/// a dropped overlap, a re-delivered duplicate and a trusted second offset
/// alike.
fn payload(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i % 251) as u8) ^ tag).collect()
}

/// Write the whole buffer, looping over partial writes.
async fn write_all(s: &mut TestSendStream, buf: &[u8], what: &str) {
    let mut done = 0usize;
    while done < buf.len() {
        let n = within(s.write(&buf[done..]), what)
            .await
            .unwrap_or_else(|e| panic!("{what}: write failed with {e:?}"));
        assert!(
            n >= 1,
            "{what}: a blocked write is `Pending`, never `Ok(0)`"
        );
        assert!(n <= buf.len() - done, "{what}: write over-claimed");
        done += n;
    }
}

/// Read exactly `want.len()` bytes and assert they are `want`.
///
/// The stall is the assertion: streams are ordered and gapless, so if a
/// byte were lost across a roam this read never completes and `within_pto`
/// panics with the stream's name.
async fn read_expect(r: &mut TestRecvStream, want: &[u8], what: &str) {
    let mut got = Vec::with_capacity(want.len());
    while got.len() < want.len() {
        let mut buf = vec![0u8; want.len() - got.len()];
        match within_pto(r.read(&mut buf), what).await {
            Ok(Some(n)) => {
                assert!(n >= 1 && n <= buf.len(), "{what}: read returned {n}");
                got.extend_from_slice(&buf[..n]);
            }
            other => panic!(
                "{what}: wanted {} bytes, got {other:?} after {}",
                want.len(),
                got.len()
            ),
        }
    }
    if let Some(i) = got.iter().zip(want.iter()).position(|(a, b)| a != b) {
        panic!(
            "{what}: first differing byte at offset {i}: got {:#04x}, want {:#04x}",
            got[i], want[i]
        );
    }
}

/// A bidirectional stream, opened at one end and accepted at the other.
struct Bi {
    /// The opener's send half.
    o_send: TestSendStream,
    /// The opener's receive half.
    o_recv: TestRecvStream,
    /// The accepting end's send half.
    p_send: TestSendStream,
    /// The accepting end's receive half.
    p_recv: TestRecvStream,
    /// The stream id, which both ends read the same.
    id: StreamId,
}

/// Open a bidirectional stream at `opener` and accept it at `peer`.
///
/// A stream becomes visible to the peer only when its **first STREAM
/// frame** arrives, so `open_bi()` alone leaves `accept_bi()` parked for
/// ever. The one-byte probe is what makes it visible, and it is consumed
/// here so every payload comparison in a test starts at a clean offset.
async fn bi_pair(opener: &TestConnection, peer: &TestConnection, what: &str) -> Bi {
    let bi = within(opener.open_bi(), what).await.expect("open_bi");
    let id = bi.id().expect("an opened stream has an id");
    let (mut o_send, o_recv) = bi.split();
    write_all(&mut o_send, b"\x00", what).await;

    let peer_bi = within(peer.accept_bi(), what).await.expect("accept_bi");
    assert_eq!(
        peer_bi.id(),
        Some(id),
        "{what}: the two ends read different ids for one stream"
    );
    let (p_send, mut p_recv) = peer_bi.split();
    read_expect(&mut p_recv, b"\x00", what).await;

    Bi {
        o_send,
        o_recv,
        p_send,
        p_recv,
        id,
    }
}

/// Count the handshake datagrams in a tap window.
///
/// The length gate is **exact** for both handshake types, so a Data
/// packet that happens to open with `0x01` cannot be miscounted.
fn handshakes(spied: &[Spied]) -> usize {
    spied
        .iter()
        .filter(|s| {
            (s.bytes.len() == INIT_PACKET_LEN && s.bytes.first() == Some(&PKT_HANDSHAKE_INIT))
                || (s.bytes.len() == RESP_PACKET_LEN
                    && s.bytes.first() == Some(&PKT_HANDSHAKE_RESP))
        })
        .count()
}

/// Datagrams that left `from` addressed to `to` in a tap window.
fn sends_from_to(spied: &[Spied], from: SocketAddr, to: SocketAddr) -> usize {
    spied
        .iter()
        .filter(|s| s.src == from && s.dst == to)
        .count()
}

/// The last datagram in the window that went `from` → `to`, verbatim.
fn last_datagram(spied: &[Spied], from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    spied
        .iter()
        .rev()
        .find(|s| s.src == from && s.dst == to)
        .unwrap_or_else(|| panic!("no datagram {from} → {to} in the tap window"))
        .bytes
        .clone()
}

/// A fourth address, for the two-roam retention test. `addr_c()` is the
/// third and lives in `testutil`.
fn addr_d() -> SocketAddr {
    "10.0.0.4:4004".parse().expect("literal addr")
}

// ── the identity-controlled harness ────────────────────────────────────
//
// `Pair` cannot serve the replacing-handshake, refused-accept and
// tie-break tests: those need two endpoints that share one
// **static** (a restart) or a chosen static **ordering** (a tie-break), and
// `Peer` exposes a public key but never an `Identity`. This is `Pair`'s
// shape with the identity seed and the wall clock in the caller's hands.
// It deliberately has no `rebind` — `EndpointBuilder::wire` takes the wire
// by value and only `SharedWire` (whose constructor is private) survives
// the move, so every rebind test in this file runs on `Pair`.

/// A [`WallClock`] frozen at one reading, so the initiation timestamp is
/// chosen by the test rather than by the host.
struct FrozenClock(Timestamp);

impl WallClock for FrozenClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

/// One endpoint with a caller-chosen identity seed and wall clock.
struct Node {
    ep: TestEndpoint,
    pk: TestPublicKey,
    addr: SocketAddr,
}

impl Node {
    /// Must be called inside a `LocalSet` (the driver is spawned with
    /// `spawn_local`).
    fn spawn(net: &Network, key_seed: u8, addr: SocketAddr, wall: Option<Timestamp>) -> Node {
        let id: slither::testutil::TestIdentity = CountingIdentity::seeded([key_seed; 32]);
        let pk = *Identity::public_static(&id);
        let mut config = Config::new();
        if let Some(t) = wall {
            config = config.with_clock(Rc::new(FrozenClock(t)));
        }
        let ep = TestEndpoint::builder()
            .identity(id)
            .wire(net.wire(addr))
            .config(config)
            .rng_seed([key_seed ^ 0x5A; 32])
            .build();
        Node { ep, pk, addr }
    }
}

/// The static a given key seed produces, without spawning anything.
///
/// Used to *choose* seeds so the tie-break tests run under **both**
/// orderings: "holds under both orderings" is a claim a single seed cannot
/// pin.
fn static_for(key_seed: u8) -> TestPublicKey {
    let id: slither::testutil::TestIdentity = CountingIdentity::seeded([key_seed; 32]);
    *Identity::public_static(&id)
}

/// A pair of key seeds whose statics have the requested ordering.
///
/// The tie-break compares the statics' canonical octets as unsigned
/// lexicographic strings, which is `[u8]`'s own `Ord`.
fn seeds_with(a_is_smaller: bool) -> (u8, u8) {
    let a = 1u8;
    let a_pk = static_for(a);
    for b in 2..=255u8 {
        let b_pk = static_for(b);
        if (a_pk.as_ref() < b_pk.as_ref()) == a_is_smaller {
            return (a, b);
        }
    }
    panic!("no key seed in 2..=255 gives the requested static ordering");
}

/// Where the staged ladder stopped, so a test can say *which* stage
/// refused rather than only that something did.
#[derive(Debug)]
enum LadderStop {
    Intro(IntroError),
    Auth(AuthError),
    Accept(AcceptError),
}

/// Climb the staged ladder to the end: `accept()` → `read_identity()` →
/// `authenticate()` → `accept()`.
async fn climb(ep: &TestEndpoint) -> Result<TestConnection, LadderStop> {
    let intro = within(ep.accept(), "endpoint.accept")
        .await
        .expect("the endpoint driver is alive and an Intro is parked");
    let claimed = within(intro.read_identity(), "read_identity")
        .await
        .map_err(|e| LadderStop::Intro(e.into_error()))?;
    let proven = within(claimed.authenticate(), "authenticate")
        .await
        .map_err(LadderStop::Auth)?;
    within(proven.accept(), "proven.accept")
        .await
        .map_err(LadderStop::Accept)
}

// ══════════════════════════════════════════════════════════════════════
// Our own second dial is refused, and the first connection lives
// ══════════════════════════════════════════════════════════════════════

/// **`connect()` to a live static is `AlreadyConnected`, and the first
/// connection is untouched.**
///
/// > `connect()` to a static that already has a live `Connection` returns
/// > `Err(ConnectError::AlreadyConnected)`. The first connection is
/// > untouched. One connection per static is an invariant, so "the second
/// > closes the first" is *not* what happens locally.
///
/// # BROKEN BUILD this separates
///
/// * **"the second dial closes the first"** — the obvious wrong guess, and
///   the one the invariant forbids. It returns `Ok` (or refuses
///   *after* tearing down), and dies on the post-refusal round trip: the
///   assertion is not "the call returned an error" but "the stream that was
///   already open still carries bytes **after** it".
/// * **a refusal that spends DH** — one that runs the ladder and only then
///   notices the conflict. `mint_pending` is synchronous and
///   0 DH; a refusal that moves the counter fails the `dhs` assertion while
///   passing every other line here.
/// * **a refusal that resolves `closed()`** — the `poll_once` pins the old
///   connection as still live *at that instant*, with no virtual time in
///   which a teardown could be blamed on something else.
#[tokio::test(start_paused = true)]
async fn s3a_a_second_dial_is_refused_and_the_first_connection_is_untouched() {
    local(async {
        let pair = Pair::seeded(0x3A_0001);
        let (ca, cb) = pair.establish().await;

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut rb) = (bi.o_send, bi.p_recv);

        let before = payload(0x11, 4096);
        write_all(&mut sa, &before, "S3a first write").await;
        read_expect(&mut rb, &before, "S3a first read").await;

        let dhs_before = pair.a.dhs.get();
        let session_before = ca.session_id();

        // ── the second dial ──────────────────────────────────────────
        let refused = pair.a.endpoint.connect(pair.b.addr(), pair.b.public_static);
        assert!(
            matches!(refused, Err(ConnectError::AlreadyConnected)),
            "a second `connect()` to a LIVE static must be \
             `Err(ConnectError::AlreadyConnected)`; got a different outcome"
        );

        assert_eq!(
            pair.a.dhs.get(),
            dhs_before,
            "`mint_pending` is synchronous and spends 0 DH, so a \
             refused dial must not move the endpoint's DH counter"
        );

        // ── the first connection is untouched, at this instant ───────
        assert!(
            poll_once(pin!(ca.closed())).await.is_pending(),
            "the refused dial resolved the FIRST connection's `closed()`"
        );
        assert_eq!(
            ca.session_id(),
            session_before,
            "the refused dial replaced the session under the live handle"
        );
        assert_eq!(
            ca.remote_address(),
            pair.b.addr(),
            "the refused dial moved the live connection's anchor"
        );

        // ── … and still carries bytes ────────────────────────────────
        let after = payload(0x22, 4096);
        write_all(&mut sa, &after, "S3a write after the refusal").await;
        read_expect(&mut rb, &after, "S3a read after the refusal").await;

        assert!(
            is_pending(ca.notified()).await,
            "a refused *local* dial is not one of the three \
             `Notification` kinds and must produce none"
        );
    })
    .await;
}

/// **The guard is on the static, not on liveness: a second dial while the
/// first is still PENDING is refused too.**
///
/// `mint_pending` refuses when `statics.get(&key).is_some()`, live or
/// pending alike. The rule is often stated as "live"; this is the half
/// that statement omits.
///
/// # BROKEN BUILD this separates
///
/// One that keys the refusal on `StaticState::Live` only. It passes the
/// test above and produces **two concurrent dials to one static** here —
/// two pendings, two indices, and the one-session-per-static invariant
/// broken before either completes.
#[tokio::test(start_paused = true)]
async fn s3a_a_second_dial_while_the_first_is_pending_is_refused_too() {
    local(async {
        let net = Network::new();
        let a = Node::spawn(&net, 1, "10.0.1.1:5001".parse().expect("addr"), None);
        // Bound, but its application never calls `accept()`: msg1 parks in
        // its queue of parked first messages and nothing comes back, so
        // `a`'s static for `b` stays PENDING for the whole `HANDSHAKE_GIVEUP` window.
        let b = Node::spawn(&net, 2, "10.0.1.2:5002".parse().expect("addr"), None);

        let first = a.ep.connect(b.addr, b.pk).expect("the first dial is Ok");
        settle().await;

        let second = a.ep.connect(b.addr, b.pk);
        assert!(
            matches!(second, Err(ConnectError::AlreadyConnected)),
            "`mint_pending` refuses a static that is already \
             in the map — **live or pending alike**"
        );

        // The first dial is genuinely still running, so the refusal above was
        // not an artefact of a dial that had already given up.
        assert!(
            poll_once(pin!(first)).await.is_pending(),
            "the first dial had already resolved; the PENDING case was not tested"
        );
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// The peer's fresh handshake replaces ours, where it may
// ══════════════════════════════════════════════════════════════════════

/// **A strictly newer initiation from a static we ACCEPTED replaces the
/// connection, at the `accept()` call and not before.**
///
/// A new handshake from an already-live static drops the old connection
/// and installs the new one, but replacement requires a
/// `replacement_basis` of `Some(t)` **and** a strictly newer candidate
/// timestamp. We hold `Some(t)` only where we were the **responder**. The
/// old connection's handle surfaces `ConnectionLost::Replaced`; in-flight
/// stream data on it is lost; the new connection is independent, with fresh
/// stream state.
///
/// The decision row: admitted candidate, `basis = Some(t)`, `t_cand > t`
/// gives `Ok`, and the old connection's `Replaced` fires **at this call**.
///
/// # BROKEN BUILD this separates
///
/// * **a build that refuses every candidate for a live static** —
///   `Some((StaticState::Live, _)) => Err(AcceptError::Stale)`
///   unconditionally. Caught by the `Ok` on
///   `climb`.
/// * **a replacement that fires at the *park*** — one that tears the zombie
///   down when the msg1 arrives rather than when the application accepts.
///   The `Replaced` teardown fires exactly at the replacing `accept()`,
///   never earlier. Caught **only** by the `poll_once` before
///   the accept, with no virtual time spent; a test that accepts first can
///   never see the difference.
/// * **a replacement that reports the wrong reason** — `TimedOut`,
///   `LocallyClosed` or `PeerClosed` instead of `Replaced`; the variant is
///   the pin.
/// * **a replacement that migrates transport state** — no stream,
///   flow-control, recovery, or congestion state ever crosses a handshake.
///   Caught by the fresh connection having no inbound stream
///   and by the old stream handle failing rather than re-homing.
#[tokio::test(start_paused = true)]
async fn s3b_a_newer_initiation_from_a_static_we_accepted_replaces_at_the_accept() {
    local(async {
        let net = Network::new();
        // `a` accepts; `b` dials. That is what puts `Some(t0)` in a's basis.
        let a = Node::spawn(&net, 1, "10.0.2.1:5001".parse().expect("addr"), None);
        let b = Node::spawn(
            &net,
            2,
            "10.0.2.2:5002".parse().expect("addr"),
            Some(Timestamp::new(1_000_000, 0)),
        );

        let dial = b.ep.connect(a.addr, a.pk).expect("b dials a");
        let (dialled, accepted) = tokio::join!(within(dial, "b dial"), climb(&a.ep));
        let cb_old = dialled.expect("b's dial completed");
        let ca_old = accepted.expect("a accepted b's initiation");

        // Traffic, so the old connection is a real one and not a husk.
        let bi = bi_pair(&cb_old, &ca_old, "b opens, a accepts").await;
        let (mut sb, mut sa_old, mut ra_old) = (bi.o_send, bi.p_send, bi.p_recv);
        let msg = payload(0x33, 2048);
        write_all(&mut sb, &msg, "S3b pre-restart write").await;
        read_expect(&mut ra_old, &msg, "S3b pre-restart read").await;

        let old_session = ca_old.session_id();

        // ── b restarts: same static, nothing else, a strictly newer wall
        //    clock (b read a fresh one) ─────────────────────────────────
        let b2 = Node::spawn(
            &net,
            2,
            "10.0.2.3:5003".parse().expect("addr"),
            Some(Timestamp::new(1_000_001, 0)),
        );
        let dial2 = b2.ep.connect(a.addr, a.pk).expect("b' dials a");
        settle().await;

        // The zombie keeps running, untouched. The parked Intro has
        // cost the old connection nothing **at this instant**.
        assert!(
            poll_once(pin!(ca_old.closed())).await.is_pending(),
            "the `Replaced` teardown fired at the PARK, not at the \
             replacing `accept()`"
        );

        // ── the replacing accept ─────────────────────────────────────
        let (replaced, ca_new) = tokio::join!(within(dial2, "b' dial"), climb(&a.ep));
        let cb_new = replaced.expect("b's fresh dial completed");
        let ca_new = ca_new.expect(
            "an admitted candidate against `basis = Some(t)` with a \
             strictly newer timestamp must return `Ok`, not `Stale`",
        );

        // ── the old handle's verdict ─────────────────────────────────
        assert_eq!(
            within(ca_old.closed(), "old connection closed()").await,
            ConnectionLost::Replaced,
            "the old connection's handle must surface \
             `ConnectionLost::Replaced`, and no other reason"
        );

        // ── the new connection is independent ────────────────────────
        assert_ne!(
            ca_new.session_id(),
            old_session,
            "the replacement installs a **fresh** connection"
        );
        assert_eq!(
            ca_new.remote_address(),
            b2.addr,
            "the new connection anchors on the msg1 source"
        );

        // ── in-flight stream data on the old connection is lost ──────
        let orphan = payload(0x44, 1024);
        assert!(
            matches!(
                within(sa_old.write(&orphan), "write on the replaced stream").await,
                Err(WriteError::ConnectionLost(ConnectionLost::Replaced))
            ),
            "a write on the replaced connection's stream must fail with \
             `Replaced`; a build that carried the stream across the handshake \
             succeeds here"
        );
        assert!(
            matches!(
                within(ra_old.read(&mut [0u8; 64]), "read on the replaced stream").await,
                Err(ReadError::ConnectionLost(ConnectionLost::Replaced))
            ),
            "the read half dies with the connection, and with the reason \
             the connection died of"
        );
        assert!(
            is_pending(ca_new.accept_bi()).await,
            "no stream state crosses a handshake — the fresh connection \
             must have no inbound stream at all"
        );

        // ── and the new connection works end to end ──────────────────
        let bi2 = bi_pair(&cb_new, &ca_new, "b' opens on the fresh connection").await;
        let (mut sb2, mut ra2) = (bi2.o_send, bi2.p_recv);
        let fresh = payload(0x55, 2048);
        write_all(&mut sb2, &fresh, "S3b post-restart write").await;
        read_expect(&mut ra2, &fresh, "S3b post-restart read").await;
    })
    .await;
}

/// **The other side of the bound: a candidate that is NOT strictly newer
/// never replaces.**
///
/// The test above passes a build that replaces on *any*
/// admitted candidate from a live static, because the only candidate it
/// ever offers is a newer one. This is the assertion that separates them.
///
/// # Where the refusal lands, and why this test does not pin the stage
///
/// The decision table puts `t_cand <= t` at `accept()`. Through the
/// public ladder the timestamp guard is reached **first** (it is what
/// `authenticate()` checks), so a stale candidate is refused at stage 2
/// with `AuthError::Replay` and `accept()` is never called. Both are "no
/// replacement", and the claim is about the outcome, so the outcome is what
/// is asserted and the stage is merely reported. The decision table's row
/// is not wrong; it is unreachable from the shell.
///
/// # BROKEN BUILD this separates
///
/// One that treats "the static is LIVE and a candidate is admitted" as
/// sufficient, dropping the `t_cand > t` half of the conjunction. It
/// replaces here, and the surviving connection's round trip fails.
#[tokio::test(start_paused = true)]
async fn s3b_a_candidate_that_is_not_strictly_newer_never_replaces() {
    local(async {
        let net = Network::new();
        let a = Node::spawn(&net, 1, "10.0.3.1:5001".parse().expect("addr"), None);
        let b = Node::spawn(
            &net,
            2,
            "10.0.3.2:5002".parse().expect("addr"),
            Some(Timestamp::new(2_000_000, 0)),
        );

        let dial = b.ep.connect(a.addr, a.pk).expect("b dials a");
        let (dialled, accepted) = tokio::join!(within(dial, "b dial"), climb(&a.ep));
        let cb_old = dialled.expect("b's dial completed");
        let ca_old = accepted.expect("a accepted b's initiation");

        let bi = bi_pair(&cb_old, &ca_old, "b opens, a accepts").await;
        let (mut sb, mut ra) = (bi.o_send, bi.p_recv);
        let first = payload(0x66, 2048);
        write_all(&mut sb, &first, "S3b(neg) pre write").await;
        read_expect(&mut ra, &first, "S3b(neg) pre read").await;

        let old_session = ca_old.session_id();

        // A "restart" whose clock went **backwards** — the same static, an
        // older timestamp.
        let b_stale = Node::spawn(
            &net,
            2,
            "10.0.3.3:5003".parse().expect("addr"),
            Some(Timestamp::new(1_999_999, 0)),
        );
        let stale_dial = b_stale.ep.connect(a.addr, a.pk).expect("the stale dial");
        settle().await;

        match climb(&a.ep).await {
            // the timestamp guard is what the public ladder reaches first …
            Err(LadderStop::Auth(AuthError::Replay)) => {}
            // … and the decision table's own row is the other admissible
            // refusal. Which of the two fires is not pinned; that both of them are refusals is.
            Err(LadderStop::Accept(AcceptError::Stale)) => {}
            Err(LadderStop::Intro(e)) => panic!(
                "a stale candidate is a *replay*, refused at the guard or \
                 at the accept — a stage-1 refusal ({e:?}) means the msg1 was \
                 unreadable and the test proved nothing"
            ),
            Err(LadderStop::Auth(e)) => {
                panic!("unexpected stage-2 refusal {e:?} for a stale candidate")
            }
            Err(LadderStop::Accept(e)) => {
                panic!("unexpected accept refusal {e:?} for a stale candidate")
            }
            Ok(_) => panic!(
                "a candidate that is not strictly newer must NOT install — \
                 this build replaces on any admitted candidate from a live \
                 static, dropping the `t_cand > t` half of the conjunction"
            ),
        }

        drop(stale_dial);

        // ── the original connection is untouched ─────────────────────
        assert!(
            poll_once(pin!(ca_old.closed())).await.is_pending(),
            "a stale candidate resolved the live connection's `closed()`"
        );
        assert_eq!(
            ca_old.session_id(),
            old_session,
            "a stale candidate replaced the session"
        );
        let second = payload(0x77, 2048);
        write_all(&mut sb, &second, "S3b(neg) post write").await;
        read_expect(&mut ra, &second, "S3b(neg) post read").await;
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// Where we dialled, the accept is refused and the connection is marked
// contested
// ══════════════════════════════════════════════════════════════════════

/// **Basis `None` gives `AcceptError::Stale`, the connection untouched and
/// marked contested.**
///
/// Where we dialled (basis `None`, because msg2 carries no payload and a
/// dialler never learns a peer timestamp), the accept is refused
/// `AcceptError::Stale` and the connection is marked **contested**.
///
/// **This connection was dialled, so its address is validated and the
/// budget never binds**: the mark and the transmission fall in the same
/// instant, and `Notification::Contested` is observable immediately. The
/// *pending gap*, where they separate, is reachable only on a connection
/// that has roamed, and is not tested here.
///
/// # BROKEN BUILD this separates
///
/// * **the replacing rule applied to a `None` basis** — a build that replaces
///   whenever a newer candidate is admitted, without consulting the basis.
///   It returns `Ok` and kills the dialled connection; caught by the
///   `Stale` assertion *and* by the surviving round trip.
/// * **a refusal that does not mark** — a bare `Stale` return, which is a
///   correct refusal and a silent one. Caught **only** by the `Contested`
///   notification; a test that asserted the refusal alone passes it.
/// * **a mark that tears the connection down** — caught by the round trip
///   after the refusal.
/// * **a second mark on a second refusal** — a second refusal while already
///   contested creates no second mark, sends no second PING, and does not
///   re-arm the deadline: `Armed { .. }` is a total no-op. Caught by the
///   second `notified()` staying pending.
#[tokio::test(start_paused = true)]
async fn s3c_a_refusal_against_a_none_basis_is_stale_and_marks_contested() {
    local(async {
        let net = Network::new();
        // `a` DIALS, so a's basis for b's static is `None`.
        let a = Node::spawn(&net, 1, "10.0.4.1:5001".parse().expect("addr"), None);
        let b = Node::spawn(
            &net,
            2,
            "10.0.4.2:5002".parse().expect("addr"),
            Some(Timestamp::new(3_000_000, 0)),
        );

        let dial = a.ep.connect(b.addr, b.pk).expect("a dials b");
        let (dialled, accepted) = tokio::join!(within(dial, "a dial"), climb(&b.ep));
        let ca = dialled.expect("a's dial completed");
        let cb = accepted.expect("b accepted a's initiation");

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut rb) = (bi.o_send, bi.p_recv);
        let first = payload(0x88, 2048);
        write_all(&mut sa, &first, "S3c pre write").await;
        read_expect(&mut rb, &first, "S3c pre read").await;

        let session_before = ca.session_id();
        assert!(
            is_pending(ca.notified()).await,
            "a healthy dialled connection has produced no notification"
        );

        // ── a peer holding b's static reconnects ─────────────────────
        let b2 = Node::spawn(
            &net,
            2,
            "10.0.4.3:5003".parse().expect("addr"),
            Some(Timestamp::new(3_000_001, 0)),
        );
        let contender = b2.ep.connect(a.addr, a.pk).expect("b' dials a");
        settle().await;

        match climb(&a.ep).await {
            Err(LadderStop::Accept(AcceptError::Stale)) => {}
            other => panic!(
                "an admitted candidate against a `None` basis must be \
                 refused `AcceptError::Stale`; got {other:?}"
            ),
        }

        // ── the connection is untouched … ────────────────────────────
        assert!(
            poll_once(pin!(ca.closed())).await.is_pending(),
            "the refusal tore the dialled connection down"
        );
        assert_eq!(
            ca.session_id(),
            session_before,
            "the refusal replaced the session it was supposed to defend"
        );

        // ── … and marked contested, application-visibly ──────────────
        assert_eq!(
            within(ca.notified(), "a.notified after the refusal")
                .await
                .expect("the connection is alive, so this is not a death"),
            Notification::Contested,
            "the refusal must mark the connection \
             contested and the marking must reach the application through \
             the notification stream"
        );

        // ── a second refusal is a TOTAL no-op ────────────────────────
        //
        // The first contender's dial is cancelled first, so the second
        // refusal is unambiguously a second *mark* attempt and not this
        // one's retransmit being re-accepted. (Either would be `Stale` and
        // neither may mark again, so the assertion is the same; the drop is
        // for the reader.)
        //
        // Block the *original* peer's return path before the second
        // refusal. Without this the live peer ACKs the first probe within a
        // round trip, the mark **clears**, and the second refusal is a full
        // second mark, which is correct behaviour but not what this
        // assertion pins. The no-op guarantee is scoped to a refusal *while
        // the connection is still contested*, and this is what keeps it so.
        net.block_path(b.addr, a.addr);

        drop(contender);
        let b3 = Node::spawn(
            &net,
            2,
            "10.0.4.4:5004".parse().expect("addr"),
            Some(Timestamp::new(3_000_002, 0)),
        );
        let contender2 = b3.ep.connect(a.addr, a.pk).expect("b'' dials a");
        settle().await;
        match climb(&a.ep).await {
            Err(LadderStop::Accept(AcceptError::Stale)) => {}
            other => panic!("the second refusal must also be `Stale`; got {other:?}"),
        }
        assert!(
            is_pending(ca.notified()).await,
            "a refusal while already `Armed` is a TOTAL no-op — no second \
             mark, no second PING, no second `Contested`"
        );

        // ── the refusal stands, and the connection still carries data ─
        let second = payload(0x99, 2048);
        write_all(&mut sa, &second, "S3c post write").await;
        read_expect(&mut rb, &second, "S3c post read").await;

        drop(contender2);
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// Simultaneous open
// ══════════════════════════════════════════════════════════════════════

/// The simultaneous-open invariants, asserted the same way whichever route
/// each side took to them.
///
/// `smaller` is the side whose static is lexicographically smaller, which is
/// the **connection initiator for the life of the connection**.
async fn assert_s4_convergence(smaller: &TestConnection, larger: &TestConnection, what: &str) {
    assert_eq!(
        smaller.session_id(),
        larger.session_id(),
        "{what}: the two sides must hold the SAME connection — a differing \
         `SessionId` is two half-connections, which is the outcome the \
         tie-break exists to forbid"
    );

    // The opener bit is a property of the id and the same on both ends, so
    // it is the observable that "which also fixes stream-ID parity" names.
    // `bi_pair` already asserts that both ends read the SAME id, and it moves
    // bytes across the stream — only agreed keys can do that, so it is also
    // the proof that the two halves really are one session.
    let s_bi = bi_pair(smaller, larger, "S4 smaller opens").await;
    assert!(
        s_bi.id.initiated_by_connection_initiator(),
        "{what}: the lexicographically SMALLER static is the connection \
         initiator, so a stream it opens must carry the initiator parity"
    );

    let l_bi = bi_pair(larger, smaller, "S4 larger opens").await;
    assert!(
        !l_bi.id.initiated_by_connection_initiator(),
        "{what}: the LARGER static is the acceptor, so a stream it opens \
         must carry the responder parity — a build that reads parity off \
         'I called connect()' inverts exactly here"
    );
    assert_ne!(
        s_bi.id, l_bi.id,
        "{what}: the two sides allocated the same stream id, so the \
         parity bit is not being applied at all"
    );

    let mut ss = s_bi.o_send;
    let mut lp_r = s_bi.p_recv;
    let bytes = payload(0xA5, 4096);
    write_all(&mut ss, &bytes, "S4 write").await;
    read_expect(&mut lp_r, &bytes, "S4 read").await;
}

/// **Two peers dialling each other at once converge on one connection,
/// under both static orderings.**
///
/// Both sides compare the same ordered pair of statics; the
/// lexicographically smaller static is the connection initiator for the
/// life of the connection, which also fixes stream-ID parity. Exactly one
/// connection exists on each side, and it is the *same* connection.
///
/// Both `connect()` calls are made with **no `.await` between them**, so
/// both pendings are minted before either datagram can leave
/// (`mint_pending` is synchronous). Each side therefore meets the other's
/// msg1 with a pending of its own and takes the **internal** route.
///
/// # Both orderings, and why one seed cannot pin it
///
/// A build that hard-codes "the side that called
/// `connect()` first wins", or that compares the statics the wrong way
/// round, satisfies every assertion below under **one** ordering. The seeds
/// are chosen so the test runs both.
///
/// # BROKEN BUILD this separates
///
/// * **a comparison run the wrong way round** — fails under exactly one of
///   the two orderings, which is why both are run.
/// * **"two half-connections"** — both sides install as initiator, or both
///   as responder. Caught by the parity pair (one `true`, one `false`) and
///   by the differing stream ids.
/// * **"mutually dark"** — each drops the other's msg1 and waits for a msg2
///   that never comes. Caught by `within` on the two dials.
/// * **the crossing initiation leaking to the application** — the
///   application never sees it. Caught by the
///   `endpoint.accept()` assertions, which no other test here makes.
#[tokio::test(start_paused = true)]
async fn s4_simultaneous_open_converges_via_the_internal_tiebreak() {
    local(async {
        for a_is_smaller in [true, false] {
            let (ka, kb) = seeds_with(a_is_smaller);
            let net = Network::new();
            let a = Node::spawn(&net, ka, "10.0.5.1:5001".parse().expect("addr"), None);
            let b = Node::spawn(&net, kb, "10.0.5.2:5002".parse().expect("addr"), None);
            let what = if a_is_smaller { "a<b" } else { "b<a" };

            // No await between the two: both pendings exist before either
            // msg1 is on the wire.
            let da = a.ep.connect(b.addr, b.pk).expect("a dials b");
            let db = b.ep.connect(a.addr, a.pk).expect("b dials a");

            let (ra, rb) = tokio::join!(within(da, "a's dial"), within(db, "b's dial"));
            let ca = ra.expect(
                "both `Connecting`s resolve `Ok` — the winner \
                 on msg2, the loser on its own cancelled pending's `Install`",
            );
            let cb = rb.expect("both `Connecting`s resolve `Ok`");

            // The crossing initiation is one "the application never sees".
            assert!(
                is_pending(a.ep.accept()).await,
                "{what}: the crossing initiation must be consumed \
                 internally, never parked as an `Intro` for the application"
            );
            assert!(
                is_pending(b.ep.accept()).await,
                "{what}: the crossing initiation must be consumed internally"
            );

            if a_is_smaller {
                assert_s4_convergence(&ca, &cb, what).await;
            } else {
                assert_s4_convergence(&cb, &ca, what).await;
            }
        }
    })
    .await;
}

/// **Convergence holds when one side decides via the STAGED path and the
/// other via the internal tie-break.**
///
/// It holds under both orderings, **including when one side reaches the
/// decision via the staged path and the other via the internal tie-break**.
///
/// The mixed case is produced by letting one msg1 land **before** its
/// recipient has a pending of its own: it parks as an ordinary `Intro`
/// (`b`'s static is NONE at that moment), and only then does `b` dial. `a`
/// meets `b`'s msg1 with a pending and takes the internal route; `b` meets
/// `a`'s parked `Intro` through the staged ladder and reaches the PENDING
/// branch of the accept decision, or, if `a` has already lost and answered,
/// its LIVE branch. Both refuse `b`'s accept with `Stale` on that side;
/// which of the two it is depends on scheduling, so **only the convergence
/// invariants are asserted.**
///
/// # BROKEN BUILD this separates
///
/// * **a tie-break that only exists on the internal path** — the staged
///   `accept()` falls through to "install a second connection", and the two
///   sides end with different `SessionId`s. The tie-break is a two-sided
///   agreement; one side cannot opt out.
/// * **a staged loser that installs as INITIATOR** — the parity pair
///   inverts. The loser wrote msg2, so it is the responder, however it got
///   there.
#[tokio::test(start_paused = true)]
async fn s4_convergence_holds_across_the_staged_and_internal_routes() {
    local(async {
        for a_is_smaller in [true, false] {
            let (ka, kb) = seeds_with(a_is_smaller);
            let net = Network::new();
            let a = Node::spawn(&net, ka, "10.0.6.1:5001".parse().expect("addr"), None);
            let b = Node::spawn(&net, kb, "10.0.6.2:5002".parse().expect("addr"), None);
            let what = if a_is_smaller {
                "mixed a<b"
            } else {
                "mixed b<a"
            };

            // a's msg1 lands while b has NO pending: it parks as an Intro.
            let da = a.ep.connect(b.addr, b.pk).expect("a dials b");
            settle().await;

            // b climbs that Intro to `Proven` **before** it has a pending of
            // its own. This ordering is load-bearing and was found the hard
            // way: the eager path reclaims a parked initiation whose claim
            // is in the pending outbound remotes, so a `read_identity()`
            // issued *after* the local `connect()` returns
            // `IntroError::Internal` and the staged branch is never reached
            // at all. Past `authenticate()` the chain is `Proven` and the
            // decision must be taken by the staged PENDING branch.
            let intro = within(b.ep.accept(), "b.endpoint.accept")
                .await
                .expect("a's initiation is parked at b");
            let claimed = within(intro.read_identity(), "b read_identity")
                .await
                .expect("read_identity");
            let proven = within(claimed.authenticate(), "b authenticate")
                .await
                .expect("authenticate");

            // …and only now does b dial, so a meets b's msg1 with a pending
            // and takes the INTERNAL route while b takes the staged one.
            let db = b.ep.connect(a.addr, a.pk).expect("b dials a");

            let (ra, rb, staged) = tokio::join!(
                tokio::time::timeout(PATIENCE, da),
                tokio::time::timeout(PATIENCE, db),
                tokio::time::timeout(PATIENCE, proven.accept()),
            );

            // Exactly one connection on each side. `a`'s comes from its own
            // dial either way; `b`'s comes from whichever of its two routes
            // was the admitting one.
            let ca = ra
                .expect("a's dial was still pending")
                .expect("a's `Connecting` resolves `Ok` on either branch");
            let cb = match (rb, staged) {
                (Ok(Ok(c)), Ok(Err(AcceptError::Stale))) => {
                    // b won the tie-break: its own dial completed and the
                    // crossing Intro was refused. (Whether the refusal came
                    // from the PENDING branch or the LIVE branch depends on
                    // whether a's msg2 landed first; both are `Stale`.)
                    c
                }
                (Ok(Err(ConnectError::AlreadyConnected)), Ok(Ok(c))) => {
                    // b lost the tie-break through the STAGED path: the
                    // PENDING branch cancelled b's pending, so its
                    // `Connecting` resolves `Err(ConnectError::
                    // AlreadyConnected)`, and the accept installed.
                    c
                }
                (dial, ladder) => panic!(
                    "{what}: exactly one of b's two routes must produce a \
                     connection and the other must refuse; got dial={dial:?}, \
                     staged={ladder:?}"
                ),
            };

            if a_is_smaller {
                assert_s4_convergence(&ca, &cb, what).await;
            } else {
                assert_s4_convergence(&cb, &ca, what).await;
            }
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// The peer changes network
// ══════════════════════════════════════════════════════════════════════

/// **An authenticated packet from a new source re-homes the connection;
/// streams continue with no re-handshake.**
///
/// An authenticated, window-fresh packet from a new address re-homes the
/// connection; streams continue with no re-handshake and no data loss. The
/// application observes `Notification::AddressMoved` and `remote_address()`
/// reflects the new address.
///
/// The move is driven by an ordinary application write from the mover, so
/// this test fails on a **roaming** bug and not on a keepalive one; the
/// keepalive obligation gets its own test below.
///
/// # Why the old path is made unusable, and why that is the whole test
///
/// `Peer::rebind` abandons the vacated address's inbox, so afterwards
/// **nothing sent to the old address arrives**. A build that never roams
/// keeps aiming at the old anchor and the post-move round trip stalls. The
/// test must pin the source address the peer now sends from and make the
/// old path unusable, which is why the tap assertions below are stated as
/// `0` sends to the old address rather than as "some sends to the new
/// one".
///
/// # BROKEN BUILD this separates
///
/// * **no roam at all** — `remote_address()` unchanged, the tap shows A
///   still aiming at the vacated address, and the post-move read stalls.
/// * **an event without a move** — a build that emits `AddressMoved` and
///   leaves the anchor. Caught by `remote_address()` and by
///   `sends_from_to(.., a, b_old) == 0`.
/// * **a move without an event** — caught by `notified()`.
/// * **`from`/`to` transposed** in the notification — caught by the
///   `assert_eq!` on the whole variant, which is why it is not asserted as
///   `matches!(.., AddressMoved { .. })`.
/// * **a re-handshake on the new path** — roaming forbids it ("no
///   re-handshake"). Caught by the handshake count over the
///   post-rebind tap window, which no other assertion here reaches.
/// * **an eager roam** — one that moves the anchor when *we* notice the
///   peer is unreachable rather than on authenticated receipt. Caught by
///   the assertion taken **immediately after** the rebind, before the peer
///   has sent anything.
#[tokio::test(start_paused = true)]
async fn s18_an_authenticated_packet_from_a_new_source_re_homes_the_connection() {
    local(async {
        let pair = Pair::seeded(0x18_0001);
        let tap = pair.net.tap();
        let (ca, cb) = pair.establish().await;

        let a_addr = pair.a.addr();
        let b_old = pair.b.addr();
        assert_eq!(ca.remote_address(), b_old, "the anchor starts at b");

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);

        let p1 = payload(0x01, 4096);
        write_all(&mut sa, &p1, "S18 pre-move a→b").await;
        read_expect(&mut rb, &p1, "S18 pre-move b reads").await;
        let q1 = payload(0x02, 4096);
        write_all(&mut sb, &q1, "S18 pre-move b→a").await;
        read_expect(&mut ra, &q1, "S18 pre-move a reads").await;
        settle().await;

        assert!(
            is_pending(ca.notified()).await,
            "a connection that has not moved has produced no notification"
        );

        // Everything from here on is the post-rebind window.
        let _ = tap.drain();

        // ── the peer's network changes ───────────────────────────────
        pair.b.rebind(addr_c());
        assert_eq!(
            pair.b.addr(),
            addr_c(),
            "`Peer::addr()` must follow the rebind — a field could \
             not, and would assert the pre-move address and pass"
        );
        assert_eq!(
            ca.remote_address(),
            b_old,
            "roaming is RECEIVE-driven — the anchor may not move until \
             an authenticated, window-fresh packet arrives from the new source"
        );
        assert!(
            is_pending(ca.notified()).await,
            "no `AddressMoved` before the peer has actually sent"
        );

        // ── the mover sends ──────────────────────────────────────────
        let q2 = payload(0x03, 4096);
        write_all(&mut sb, &q2, "S18 post-move b→a").await;
        read_expect(&mut ra, &q2, "S18 post-move a reads").await;
        settle().await;

        // Window 1: the move itself.
        let moved = tap.drain();
        assert!(
            sends_from_to(&moved, addr_c(), a_addr) > 0,
            "the roam must have been triggered by a packet whose SOURCE \
             was the new address"
        );

        // ── the observables ──────────────────────────────────────────
        assert_eq!(
            ca.remote_address(),
            addr_c(),
            "`remote_address()` must reflect the new address"
        );
        assert_eq!(
            within(ca.notified(), "a.notified after the roam")
                .await
                .expect("the connection is alive"),
            Notification::AddressMoved {
                from: b_old,
                to: addr_c(),
            },
            "the application observes the move as \
             `AddressMoved {{ from: <old anchor>, to: <new source> }}`"
        );

        // ── the stream continues, in the other direction too ─────────
        let p2 = payload(0x04, 4096);
        write_all(&mut sa, &p2, "S18 post-move a→b").await;
        read_expect(&mut rb, &p2, "S18 post-move b reads").await;
        settle().await;

        // ── window 2: strictly after the roam committed ──────────────
        //
        // The window is cut here rather than at the rebind so the `== 0` is
        // an assertion about the post-roam anchor and not a race with
        // whatever we had queued for the old one.
        let after = tap.drain();
        assert_eq!(
            sends_from_to(&after, a_addr, b_old),
            0,
            "after the roam, NOTHING may still be aimed at the vacated \
             address — a build that fires the event and keeps the anchor \
             lands here"
        );
        assert!(
            sends_from_to(&after, a_addr, addr_c()) > 0,
            "we must be sending to the new address"
        );
        assert_eq!(
            handshakes(&moved) + handshakes(&after),
            0,
            "'streams continue with **no re-handshake**' — not one \
             `HandshakeInit` or `HandshakeResp` may cross the new path"
        );

        // The move did not restart the session.
        assert_eq!(
            ca.session_id(),
            cb.session_id(),
            "the roam must not have re-keyed anything"
        );
    })
    .await;
}

/// **Stream data undelivered at the moment of the move is retransmitted to
/// the new address. "No data loss" is the claim.**
///
/// The write and the rebind fall in the same instant, so the bytes are
/// aimed at the address that is about to be vacated and **cannot** arrive:
/// `Peer::rebind` abandons that inbox precisely so this case is
/// expressible. Recovery is what closes the gap.
///
/// # BROKEN BUILD this separates
///
/// * **a roam that clears the sent map** — a roam must not clear it. Those
///   bytes are then owed by nobody, the reader stalls, and `within_pto`
///   names the stream. Every other roaming assertion in this file passes
///   such a build, because every other write is settled before the move.
/// * **a roam that resets `bytes_in_flight`, `pto_count` or `loss_time`** —
///   a roam keeps all three; a build that resets them still recovers here,
///   so this test does *not* claim to separate those, and none of the four
///   congestion fences is asserted on (on the paused clock a same-instant
///   post-roam packet is fenced by design).
#[tokio::test(start_paused = true)]
async fn s18_data_in_flight_at_the_move_survives_it() {
    local(async {
        let pair = Pair::seeded(0x18_0002);
        let (ca, cb) = pair.establish().await;
        let b_old = pair.b.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);

        // Get the dance running so both sides have R > S.
        let warm = payload(0x10, 1024);
        write_all(&mut sa, &warm, "S18(loss) warm a→b").await;
        read_expect(&mut rb, &warm, "S18(loss) warm b reads").await;
        let warm_b = payload(0x11, 1024);
        write_all(&mut sb, &warm_b, "S18(loss) warm b→a").await;
        read_expect(&mut ra, &warm_b, "S18(loss) warm a reads").await;
        settle().await;

        // ── the write and the move, in one virtual instant ───────────
        let doomed = payload(0x12, 8192);
        write_all(&mut sa, &doomed, "S18(loss) doomed write").await;
        pair.b.rebind(addr_c());
        assert_eq!(ca.remote_address(), b_old, "no roam has happened yet");

        // The mover sends, which is the only thing that can re-home us.
        let nudge = payload(0x13, 64);
        write_all(&mut sb, &nudge, "S18(loss) nudge b→a").await;
        read_expect(&mut ra, &nudge, "S18(loss) a reads the nudge").await;
        assert_eq!(
            ca.remote_address(),
            addr_c(),
            "the nudge should have re-homed the connection"
        );

        // ── and the bytes that never made it are still owed ──────────
        //
        // `read_expect` runs on `PATIENCE_PTO`; the paused clock advances to
        // the next armed timer while the read is parked, so the loss/PTO
        // train resolves inside it with no explicit `advance`.
        read_expect(
            &mut rb,
            &doomed,
            "S18(loss) b reads the retransmitted bytes",
        )
        .await;
    })
    .await;
}

/// **A peer whose keepalive dance is running carries its own move, within
/// `KEEPALIVE_TIMEOUT`, with no application traffic at all.**
///
/// Roaming is driven by *authenticated receipt*, so **the mover must send,
/// and the keepalive is what does it.** A peer whose dance is running
/// carries its own move within `KEEPALIVE_TIMEOUT`.
///
/// This is the clause `s18_an_authenticated_packet_from_a_new_source_…`
/// deliberately does not test: there the move is carried by an application
/// write, so a build with no keepalive at all passes it. Here **nothing is
/// written after the rebind**, and the connection's own keepalive machinery
/// is the only thing that can re-home it.
///
/// # Why the bound is one-sided, and why that is sound here
///
/// The peer's passive keepalive is armed at `S + KEEPALIVE_TIMEOUT` where
/// `S` is its last marking send — which is *before* the rebind — so a
/// "not before" assertion would be asserting against an interval the test
/// does not control. The separating side is the upper bound: a build with
/// no keepalive emits nothing, never re-homes inside the window, and then
/// dies at `DEAD_TIMEOUT`. Both halves of the self-feeding keepalive
/// loop are exercised, because A's own answering keepalive is what keeps B
/// alive while this runs.
///
/// # BROKEN BUILD this separates
///
/// * **no passive keepalive** — the dance missing entirely. Nothing leaves
///   B, A never re-homes, and the `remote_address()` assertion fires.
/// * **a keepalive that is sent but suppressed by `R > S` read backwards** —
///   the keepalive arms *iff* `R > S`; a build that arms iff `S > R` emits
///   nothing on exactly the connection that has been receiving, which is this one.
/// * **a keepalive that is not a marking, authenticated Data packet** —
///   fails the roam predicate at the peer and moves nothing.
#[tokio::test(start_paused = true)]
async fn s18_a_running_keepalive_dance_carries_the_move_by_itself() {
    local(async {
        let pair = Pair::seeded(0x18_0005);
        let (ca, cb) = pair.establish().await;
        let b_old = pair.b.addr();

        // One exchange in each direction, so both sides have `R > S` and
        // the keepalive loop is feeding itself before the move.
        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);
        let p = payload(0x70, 2048);
        write_all(&mut sa, &p, "S18(dance) a→b").await;
        read_expect(&mut rb, &p, "S18(dance) b reads").await;
        let q = payload(0x71, 2048);
        write_all(&mut sb, &q, "S18(dance) b→a").await;
        read_expect(&mut ra, &q, "S18(dance) a reads").await;
        settle().await;

        // ── the peer moves, and the application says nothing more ────
        pair.b.rebind(addr_c());
        assert_eq!(ca.remote_address(), b_old, "no roam yet");

        tokio::time::advance(KEEPALIVE_TIMEOUT + SHELL_LATENESS_BOUND + Duration::from_millis(1))
            .await;
        settle().await;

        assert_eq!(
            ca.remote_address(),
            addr_c(),
            "'a peer whose dance is running carries its own move within \
             KEEPALIVE_TIMEOUT' — with no application traffic, the \
             keepalive is the only thing that can have done it"
        );
        assert_eq!(
            within(
                ca.notified(),
                "a.notified after the keepalive carried the move"
            )
            .await
            .expect("the connection is alive"),
            Notification::AddressMoved {
                from: b_old,
                to: addr_c(),
            },
            "and the application observes it"
        );

        // The link is genuinely still usable afterwards, both ways.
        let p2 = payload(0x72, 2048);
        write_all(&mut sa, &p2, "S18(dance) post a→b").await;
        read_expect(&mut rb, &p2, "S18(dance) post b reads").await;
    })
    .await;
}

/// **The mover's positive obligation: a peer that moves and stays silent
/// dies at `DEAD_TIMEOUT`.**
///
/// A peer that moves and stays silent is indistinguishable from one that
/// vanished and dies at `DEAD_TIMEOUT`. This is a **positive obligation on
/// the mover**, not a transport probe.
///
/// This is the assertion that makes the abandoned inbox load-bearing rather
/// than a shortcut: under a carry-across rebind the peer could move, stay
/// silent, **and still receive**, so the central claim would pass for the
/// wrong reason.
///
/// # Two-sided, deliberately
///
/// * **not before** — still alive 20 s after the move. A build that treats
///   an unreachable address as a death sentence dies here: `ENETUNREACH`
///   is the signal that **precedes** a successful roam, not one that
///   follows a dead connection.
/// * **not never** — dead by `DEAD_TIMEOUT` after the move, with
///   `TimedOut`. A build that keeps a silent, unreachable peer alive
///   for ever fails here. The one-sided version of this test passes both.
#[tokio::test(start_paused = true)]
async fn s18_a_peer_that_moves_and_stays_silent_dies_at_dead_timeout() {
    local(async {
        let pair = Pair::seeded(0x18_0003);
        let (ca, cb) = pair.establish().await;
        let a_addr = pair.a.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut rb) = (bi.o_send, bi.p_recv);
        let warm = payload(0x20, 2048);
        write_all(&mut sa, &warm, "S18(silent) warm").await;
        read_expect(&mut rb, &warm, "S18(silent) warm read").await;
        settle().await;

        // The peer moves, and everything it would send is blackholed — the
        // exact shape of "moved and stayed silent". A rebind clears any
        // policy attached to the old address, so the block is applied
        // to the NEW one, after the move.
        pair.b.rebind(addr_c());
        pair.net.block_path(addr_c(), a_addr);

        // ── not before ───────────────────────────────────────────────
        tokio::time::advance(DEAD_TIMEOUT - Duration::from_secs(5)).await;
        settle().await;
        assert!(
            poll_once(pin!(ca.closed())).await.is_pending(),
            "a peer we cannot reach is not a dead connection — the \
             death is `DEAD_TIMEOUT` since the last authenticated RECEIVE, not \
             a verdict on a failed send"
        );

        // ── not never ────────────────────────────────────────────────
        let lost = tokio::time::timeout(
            Duration::from_secs(5) + SHELL_LATENESS_BOUND + Duration::from_secs(1),
            ca.closed(),
        )
        .await
        .expect("a peer that moved and stayed silent must die at DEAD_TIMEOUT");
        assert_eq!(
            lost,
            ConnectionLost::TimedOut,
            "the silent mover is indistinguishable from one that \
             vanished, and dies of `TimedOut`"
        );
    })
    .await;
}

/// **A packet from a new source that is not *window-fresh* does not roam,
/// and neither does one that does not authenticate.**
///
/// The roam predicate is a conjunction of four conditions, and this pins the two
/// that a naive implementation drops: authentication and window freshness.
/// `Network::inject` is the forgery fixture: it delivers **raw bytes with
/// no policy**, from a source no wire owns.
///
/// # BROKEN BUILD this separates
///
/// * **`src != anchor` ⇒ roam** — the predicate reduced to its fourth
///   condition. It re-homes onto the injected source, and every subsequent
///   packet is aimed at an address the peer does not hold: an off-path
///   attacker who can copy one datagram steers the connection into a
///   blackhole. Caught by `remote_address()` and by the surviving round
///   trip.
/// * **"authenticated" read as "it decrypted"** — the replayed datagram
///   *does* open, and only the replay window rejects it. A build that checks
///   the AEAD tag and not the window roams here.
#[tokio::test(start_paused = true)]
async fn s18_a_replayed_or_forged_packet_from_a_new_source_does_not_roam() {
    local(async {
        let pair = Pair::seeded(0x18_0004);
        let tap = pair.net.tap();
        let (ca, cb) = pair.establish().await;
        let a_addr = pair.a.addr();
        let b_addr = pair.b.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);
        let warm = payload(0x30, 2048);
        write_all(&mut sa, &warm, "S18(forge) warm a→b").await;
        read_expect(&mut rb, &warm, "S18(forge) warm b reads").await;
        let warm_b = payload(0x31, 2048);
        write_all(&mut sb, &warm_b, "S18(forge) warm b→a").await;
        read_expect(&mut ra, &warm_b, "S18(forge) warm a reads").await;
        settle().await;

        // A genuine, already-delivered b→a datagram: it authenticates
        // perfectly and is exactly what the replay window is for.
        let genuine = last_datagram(&tap.snapshot(), b_addr, a_addr);
        assert!(!genuine.is_empty(), "the tap saw no b→a datagram");

        pair.net.inject(addr_c(), a_addr, &genuine);
        // …and something that will not open at all, from the same source.
        let mut garbage = genuine.clone();
        if let Some(last) = garbage.last_mut() {
            *last ^= 0xFF;
        }
        pair.net.inject(addr_c(), a_addr, &garbage);
        settle().await;

        assert_eq!(
            ca.remote_address(),
            b_addr,
            "a roam requires an AEAD-verified packet that the replay \
             window MARKED FRESH. A replay authenticates and must not roam; \
             a forgery does neither"
        );
        assert!(
            is_pending(ca.notified()).await,
            "no `AddressMoved` may be emitted for a packet that did not \
             commit a roam"
        );

        // The connection is unharmed — so the assertion above observed a
        // live connection declining to move, not a dead one.
        let after = payload(0x32, 2048);
        write_all(&mut sa, &after, "S18(forge) post write").await;
        read_expect(&mut rb, &after, "S18(forge) post read").await;
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// Our address changes / NAT rebind
// ══════════════════════════════════════════════════════════════════════

/// **Our own rebind is observed by the PEER and by nobody here.**
///
/// We change interface or the NAT rebinds our mapping; the peer re-homes to
/// our new address on our next authenticated packet.
///
/// The asymmetry is the trap: a test that asserts a local `AddressMoved`
/// after our own rebind asserts something that can never happen. This test
/// asserts the **absence** on our side and the presence on theirs, in one
/// run, so the two cannot be confused.
///
/// It also exercises the mover being the **dialler**, whose connection
/// starts with its address validated; the earlier roaming test has the
/// mover as the acceptor, whose budget was armed from msg1.
///
/// # BROKEN BUILD this separates
///
/// * **an `AddressMoved` wired to the local wire's address** — a build that
///   notices *our* interface change and reports it as a move. It fires on
///   our side and fails the `is_pending` assertions, which are the only
///   ones that can catch it.
/// * **`remote_address()` reporting the local address** — caught by the
///   post-move assertion that ours is unchanged.
/// * **no peer-side roam** — caught by the post-move round trip, since our
///   old address is vacated and the peer's replies to it are dropped.
#[tokio::test(start_paused = true)]
async fn s19_our_own_rebind_moves_the_peers_anchor_and_not_ours() {
    local(async {
        let pair = Pair::seeded(0x19_0001);
        let tap = pair.net.tap();
        let (ca, cb) = pair.establish().await;
        let a_old = pair.a.addr();
        let b_addr = pair.b.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);

        let p1 = payload(0x40, 4096);
        write_all(&mut sa, &p1, "S19 pre a→b").await;
        read_expect(&mut rb, &p1, "S19 pre b reads").await;
        let q1 = payload(0x41, 4096);
        write_all(&mut sb, &q1, "S19 pre b→a").await;
        read_expect(&mut ra, &q1, "S19 pre a reads").await;
        settle().await;
        let _ = tap.drain();

        assert_eq!(cb.remote_address(), a_old, "b's anchor starts at a");

        // ── WE move ──────────────────────────────────────────────────
        pair.a.rebind(addr_c());
        assert_eq!(pair.a.addr(), addr_c(), "`addr()` follows the rebind");
        assert_eq!(
            ca.remote_address(),
            b_addr,
            "OUR `remote_address()` is the address we send TO. Our own \
             rebind cannot change it"
        );
        assert_eq!(
            cb.remote_address(),
            a_old,
            "the peer re-homes on RECEIPT, not on our intention"
        );

        // ── we send, which is the only thing that moves the peer ─────
        let p2 = payload(0x42, 4096);
        write_all(&mut sa, &p2, "S19 post a→b").await;
        read_expect(&mut rb, &p2, "S19 post b reads").await;
        settle().await;
        let moved = tap.drain();

        assert_eq!(
            cb.remote_address(),
            addr_c(),
            "the peer re-homes to our new address on our next \
             authenticated packet"
        );
        assert_eq!(
            within(cb.notified(), "b.notified after our move")
                .await
                .expect("b's connection is alive"),
            Notification::AddressMoved {
                from: a_old,
                to: addr_c(),
            },
            "the move is observable on the PEER's side"
        );

        // ── and on our side: nothing, twice over ─────────────────────
        assert_eq!(
            ca.remote_address(),
            b_addr,
            "our `remote_address()` is unchanged by our own move"
        );
        assert!(
            is_pending(ca.notified()).await,
            "we fire NO local `AddressMoved` for our own rebind. This is \
             the row that can never happen, asserted from the side that can \
             observe it"
        );

        // ── the connection survived it, both ways ────────────────────
        let q2 = payload(0x43, 4096);
        write_all(&mut sb, &q2, "S19 post b→a").await;
        read_expect(&mut ra, &q2, "S19 post a reads").await;
        settle().await;

        // The window is cut after the peer's roam committed, so the `== 0` is
        // an assertion about its post-roam anchor, not a race with what it
        // had already queued for the old one.
        let after = tap.drain();
        assert_eq!(
            sends_from_to(&after, b_addr, a_old),
            0,
            "after the peer re-homes, nothing may still be aimed at our \
             vacated address"
        );
        assert!(
            sends_from_to(&after, b_addr, addr_c()) > 0,
            "the peer must be sending to our new address"
        );
        assert_eq!(
            handshakes(&moved) + handshakes(&after),
            0,
            "a NAT rebind must not cost a handshake"
        );
    })
    .await;
}

/// **With the beacon enabled, an otherwise-silent link carries the move by
/// itself.**
///
/// With the beacon enabled the binding is refreshed before the NAT drops
/// it. The obligation on the mover bites hardest on a quiet mobile peer,
/// because the keepalive dance only runs on a connection that has already
/// carried traffic. Such a peer should enable the beacon. This is that
/// peer. There is **no application traffic at all**: the beacon is the only
/// thing that can re-home the peer, and the peer's own passive rule cannot
/// help because `R > S` is false on both sides at install.
///
/// # BROKEN BUILD this separates
///
/// * **`set_persistent_keepalive` accepted and ignored** — nothing leaves,
///   the peer never re-homes, and (given a vacated address) the connection
///   dies. The `remote_address()` assertion is what catches it; a test that
///   merely checked the call returned `Ok(())` catches nothing at all.
/// * **a beacon that is not a real authenticated packet** — an empty
///   plaintext through `seal`. Anything that does not open at the peer
///   fails the roam predicate and the peer stays put.
/// * **a beacon that re-arms from receives** — it re-arms from every
///   marking send and is **not** reset by receives, and it fires
///   **unconditionally**. Not separated here; the keepalive tests cover it.
#[tokio::test(start_paused = true)]
async fn s19_the_beacon_carries_our_move_on_a_silent_link() {
    local(async {
        let pair = Pair::seeded(0x19_0002);
        let (ca, cb) = pair.establish().await;
        let a_old = pair.a.addr();

        // A short beacon, well inside the admissible `[1 s, DEAD_TIMEOUT)` band.
        const BEACON: Duration = Duration::from_secs(2);
        ca.set_persistent_keepalive(Some(BEACON))
            .expect("2 s is inside the admissible band");

        settle().await;
        assert_eq!(cb.remote_address(), a_old, "b's anchor starts at a");

        // We move, and say nothing.
        pair.a.rebind(addr_c());
        assert_eq!(
            cb.remote_address(),
            a_old,
            "the peer cannot know yet — nothing has been sent"
        );

        // One beacon interval, plus the shell's permitted lateness.
        tokio::time::advance(BEACON + SHELL_LATENESS_BOUND + Duration::from_millis(1)).await;
        settle().await;

        assert_eq!(
            cb.remote_address(),
            addr_c(),
            "the beacon is what refreshes the binding on an \
             otherwise-silent link, so it is what carries the move"
        );
        assert_eq!(
            within(
                cb.notified(),
                "b.notified after the beacon carried the move"
            )
            .await
            .expect("b's connection is alive"),
            Notification::AddressMoved {
                from: a_old,
                to: addr_c(),
            },
            "the move is observed by the peer"
        );
        assert!(is_pending(ca.notified()).await, "and never by the mover");
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// The notification stream
// ══════════════════════════════════════════════════════════════════════

/// **Two unclaimed roams merge to the NET move: oldest `from`, newest
/// `to`.**
///
/// An unclaimed `AddressMoved` superseded by a further roam keeps the
/// **oldest unclaimed `from`** and the **newest `to`**, so the pair always
/// describes the net move since the application last looked. Retention is
/// **one slot per kind, never a queue**.
///
/// # BROKEN BUILD this separates — and it is two-sided
///
/// | build | `from` | `to` |
/// |---|---|---|
/// | **correct** | `addr_b` | `addr_d` |
/// | **keep the latest event** | `addr_c` ✗ | `addr_d` |
/// | **keep the earliest event** | `addr_b` | `addr_c` ✗ |
/// | **queue both** | first claim is the `b→c` pair ✗ | |
///
/// A test asserting only `to == addr_d` passes the keep-latest build; one
/// asserting only `from == addr_b` passes the keep-earliest build. The
/// whole-variant `assert_eq!` separates all three, and the trailing
/// `is_pending` separates the queue.
#[tokio::test(start_paused = true)]
async fn s27_two_unclaimed_roams_merge_to_the_net_move() {
    local(async {
        let pair = Pair::seeded(0x27_0001);
        let (ca, cb) = pair.establish().await;
        let b_first = pair.b.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);
        let warm = payload(0x50, 1024);
        write_all(&mut sa, &warm, "S27 warm a→b").await;
        read_expect(&mut rb, &warm, "S27 warm b reads").await;
        settle().await;

        // ── roam one: b → addr_c. Nothing is claimed. ────────────────
        pair.b.rebind(addr_c());
        let n1 = payload(0x51, 256);
        write_all(&mut sb, &n1, "S27 nudge from addr_c").await;
        read_expect(&mut ra, &n1, "S27 a reads the first nudge").await;
        assert_eq!(ca.remote_address(), addr_c(), "the first roam committed");

        // ── roam two: addr_c → addr_d. Still nothing claimed. ────────
        pair.b.rebind(addr_d());
        let n2 = payload(0x52, 256);
        write_all(&mut sb, &n2, "S27 nudge from addr_d").await;
        read_expect(&mut ra, &n2, "S27 a reads the second nudge").await;
        assert_eq!(ca.remote_address(), addr_d(), "the second roam committed");
        settle().await;

        // ── one claim, and it describes the NET move ─────────────────
        assert_eq!(
            within(ca.notified(), "a.notified after two unclaimed roams")
                .await
                .expect("the connection is alive"),
            Notification::AddressMoved {
                from: b_first,
                to: addr_d(),
            },
            "the merge keeps the OLDEST unclaimed `from` and the NEWEST \
             `to`, so the pair describes the net move since the application \
             last looked"
        );
        assert!(
            is_pending(ca.notified()).await,
            "retention is ONE SLOT PER KIND, never a queue — a second \
             `AddressMoved` must not be waiting behind the first"
        );
    })
    .await;
}

/// **A notification generated before the death is still claimable after
/// it, and the death arrives once the slots are drained.**
///
/// `notified()` returns `Err(ConnectionLost)` **only once every slot is
/// drained**. A `Notification` is a fact about the connection, complete in
/// itself, and it survives the event it describes.
///
/// # BROKEN BUILD this separates — two-sided again
///
/// * **slots cleared at teardown** — the first `notified()` returns
///   `Err(PeerClosed)` and the move is lost. Caught by the first assertion.
/// * **a drain that never ends** — `notified()` keeps handing back the same
///   notification, or parks for ever, on a dead connection. Caught by the
///   second; parking on a dead connection is forbidden outright.
#[tokio::test(start_paused = true)]
async fn s27_a_notification_generated_before_the_death_survives_it() {
    local(async {
        let pair = Pair::seeded(0x27_0002);
        let (ca, cb) = pair.establish().await;
        let b_old = pair.b.addr();

        let bi = bi_pair(&ca, &cb, "a opens, b accepts").await;
        let (mut sa, mut ra, mut sb, mut rb) = (bi.o_send, bi.o_recv, bi.p_send, bi.p_recv);
        let warm = payload(0x60, 1024);
        write_all(&mut sa, &warm, "S27(death) warm a→b").await;
        read_expect(&mut rb, &warm, "S27(death) warm b reads").await;
        settle().await;

        pair.b.rebind(addr_c());
        let nudge = payload(0x61, 256);
        write_all(&mut sb, &nudge, "S27(death) nudge").await;
        read_expect(&mut ra, &nudge, "S27(death) a reads the nudge").await;
        assert_eq!(ca.remote_address(), addr_c(), "the roam committed");

        // The application has NOT looked. The connection now ends.
        cb.close(7, b"gone").await;
        settle().await;
        assert!(
            !is_pending(ca.closed()).await,
            "the peer's CLOSE should have reached us"
        );

        // ── the notification survives the death ──────────────────────
        assert_eq!(
            within(ca.notified(), "a.notified after the death")
                .await
                .expect(
                    "`notified()` returns `Err(ConnectionLost)` only once \
                     every slot is drained — the roam was generated first"
                ),
            Notification::AddressMoved {
                from: b_old,
                to: addr_c(),
            },
            "a notification generated before the death is still claimable \
             after it"
        );

        // ── and then the death, exactly once the slots are empty ─────
        match within(ca.notified(), "a.notified once drained").await {
            Err(ConnectionLost::PeerClosed { code, .. }) => assert_eq!(
                code, 7,
                "the drained stream ends with the reason the connection \
                 actually died of"
            ),
            other => panic!(
                "once every slot is drained `notified()` must \
                 resolve `Err(ConnectionLost)` — parking on a dead connection is \
                 never permitted. Got {other:?}"
            ),
        }
    })
    .await;
}
