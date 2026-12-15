//! **Shell-surface behaviour of the public `Endpoint` and `Connection`
//! handles.**
//!
//! The tests here pin the contract of the async shell that sits over the
//! sans-io cores, driven over a `FlakyWire` on tokio's paused clock:
//!
//! * `connect()` is synchronous, and `AlreadyConnected` comes from the
//!   core's one static map;
//! * `session_id()` is the same on both peers of a session and differs
//!   across sessions;
//! * dropping an `Intro` or a `Proven` is a silent reject, and
//!   the staged ladder charges its DH cost and transmits only at its own
//!   verb;
//! * a staged object's verb is a round-trip to the driver, so a stopped
//!   driver surfaces as an error rather than a hang;
//! * a send failure is traced, never acted on: the connection stays up and
//!   dies, if at all, by the ordinary receive-driven `TimedOut`;
//! * a `close()` whose CLOSE cannot leave still reports `LocallyClosed`;
//! * a cancelled dial leaves the peer a silent half-open session, reaped at
//!   `DEAD_TIMEOUT`;
//! * a CLOSE sealed while the wire is suspended still reaches its peer;
//! * the accept-vs-connect race reaches the PENDING branch;
//! * a panicking driver resolves every waiter instead of parking it.
//!
//! Other shell obligations live elsewhere: `closed()` resolving on every
//! death, being latched, and a dropped `Connecting` freeing its static are
//! in `tests/story_lifecycle.rs`.
//!
//! # What these tests cannot reach
//!
//! The CLOSE linger reply rule (at most one reply per second, replies to the
//! session's address only, none to a packet that fails the AEAD) is not
//! reachable from an integration test. It needs an authenticated, or
//! deliberately unauthenticated but index-correct, packet minted at a chosen
//! moment, and a peer that has received a CLOSE is draining and sends
//! nothing, so no second slither endpoint can generate the traffic either.
//! The session keys live inside the crate, so only an in-crate test module
//! can discharge it. That the opening CLOSE is not itself a reply, so the
//! 1 Hz clock starts at the first *reply*, is unreachable for the same
//! reason and no test here depends on it.
//!
//! "Traffic resumes when the seam heals" needs data frames, so it is not
//! tested in this file.
//!
//! `endpoint.accept()` resolves `None` once the endpoint is closed, but the
//! surface has no `Endpoint::close()`, dropping every handle stops the
//! driver, and `accept(&self)` borrows the `Endpoint`, so the `Endpoint`
//! outlives every `accept()` future. The one constructible cause of `None`
//! is a **failed driver**: its stop path runs on an unwind as well as on the
//! ordinary exit, so a panicking driver drops the parked `accept()` senders
//! while an `Endpoint` handle still lives.
//! `a_panicking_driver_resolves_every_waiter_instead_of_parking_it` is the
//! constructive proof. The tests that otherwise `.expect()` the `Some` arm
//! say why.
//!
//! # Paused clock, never a sleep
//!
//! Every test here is `#[tokio::test(start_paused = true)]` on a
//! `LocalSet`. `tokio::time::timeout` is the observation instrument, not a
//! deadline: `timeout(d, &mut fut).await.is_err()` asserts `fut` was still
//! `Pending` at `now + d`.
//!
//! # Driver regressions
//!
//! The last three tests in this file pin driver-level findings, and each
//! needed a fixture the shared one lacks:
//!
//! | Test | Pins |
//! |---|---|
//! | `a_close_sealed_while_the_wire_is_suspended_still_reaches_its_peer` | the drain contract across a wire that returns `Pending` |
//! | `accept_vs_connect_race_reaches_6_4s_pending_branch` | the PENDING branch of `accept`, reached through the shell |
//! | `a_panicking_driver_resolves_every_waiter_instead_of_parking_it` | a driver fault resolves every waiter rather than freezing the endpoint |
//!
//! `testutil::FlakyWire` models everything a *network* does — loss, delay,
//! reordering, duplication, `ENETUNREACH` — and nothing a *socket* does:
//! its `send_to` never returns `Pending` and never panics. Two of the three
//! findings lived precisely in that gap. `GatedWire` and `PanicWire`
//! below are the two wires that reach it; they are deliberately local to
//! this file rather than added to `testutil`.

#![allow(clippy::items_after_statements)]

use std::cell::Cell;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use slither::config::Config;
use slither::constants::{DEAD_TIMEOUT, RESP_PACKET_LEN, SHELL_LATENESS_BOUND};
use slither::error::{AcceptError, ConnectError, ConnectionLost, IntroError};
use slither::identity::{Identity, PublicKeyOf};
use slither::shell::wire::Wire;
use slither::testutil::{
    CountingIdentity, DhCounter, FlakyPolicy, FlakyWire, Network, Tap, settle,
};

// ══════════════════════════════════════════════════════════════════════
// FIXTURE. Identical in intent to the blocks at the top of
// `tests/story_lifecycle.rs` and `tests/story_dial.rs`; duplicated because
// each file in `tests/` is its own crate.
//
// The send-failure injector is a toggle on the policy:
//
//     let policy = FlakyPolicy::perfect();
//     let wire = net.wire_with(addr, policy.clone());
//     policy.fail_sends(true);   // every send_to returns ENETUNREACH
//
// `FlakyPolicy` carries loss, reordering, duplication and **send failure**.
// A toggle expresses "a bounded interval, then heals" without assuming
// anything about scheduling. Every assertion that uses it is written on the
// connection's behaviour, not on the injector.
// ══════════════════════════════════════════════════════════════════════

type Suite = slither::packet::ReferenceSuite;
type Id = CountingIdentity<Suite>;
type Pk = PublicKeyOf<Id>;
type Endpoint = slither::shell::Endpoint<Id>;
// `core::Connection<C: Handshake>` is suite-parameterised, so the alias
// fixes the suite in one place; no test names the type.
type Connection = slither::shell::Connection<Suite>;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
}

struct Node {
    ep: Option<Endpoint>,
    dhs: DhCounter,
    pk: Pk,
    addr: SocketAddr,
}

impl Node {
    fn spawn(net: &Network, key_seed: u8, port: u16) -> Node {
        Node::spawn_with(net, key_seed, port, None)
    }

    /// Must be called inside a `LocalSet` (the driver is spawned with `spawn_local`).
    fn spawn_with(net: &Network, key_seed: u8, port: u16, policy: Option<FlakyPolicy>) -> Node {
        let a = addr(port);
        let wire = match policy {
            Some(p) => net.wire_with(a, p),
            None => net.wire(a),
        };
        Node::spawn_over(key_seed, port, wire)
    }

    /// Spawn over a caller-supplied [`Wire`] instead of a bare `FlakyWire`.
    ///
    /// `Endpoint<I>` is **not** parameterised by its wire — the driver takes
    /// the wire and erases it — so a `Node` holds an
    /// endpoint over any `Wire` without a second type parameter. The two
    /// tests at the bottom of this file need wires the shared fixture
    /// cannot express: one that can be *suspended* mid-send, and one that
    /// *panics*.
    fn spawn_over<W: Wire + 'static>(key_seed: u8, port: u16, wire: W) -> Node {
        let a = addr(port);
        let id: Id = CountingIdentity::seeded([key_seed; 32]);
        let dhs = id.counter();
        let pk = *id.public_static();
        let ep = Endpoint::builder()
            .identity(id)
            .wire(wire)
            .config(Config::new())
            .build();
        Node {
            ep: Some(ep),
            dhs,
            pk,
            addr: a,
        }
    }

    fn ep(&self) -> &Endpoint {
        self.ep.as_ref().expect("the Endpoint handle was dropped")
    }
}

fn absent_static(key_seed: u8) -> Pk {
    let id: Id = CountingIdentity::seeded([key_seed; 32]);
    *id.public_static()
}

async fn establish(dialler: &Node, listener: &Node) -> (Connection, Connection) {
    let dial = dialler
        .ep()
        .connect(listener.addr, listener.pk)
        .expect("connect() on a NONE static must be Ok");
    let accept = async {
        // The `None` arm has no constructible cause in this flow, so it is
        // an `expect` and not a branch.
        let intro = listener
            .ep()
            .accept()
            .await
            .expect("accept() returned None");
        let claimed = intro.read_identity().await.expect("read_identity");
        let proven = claimed.authenticate().await.expect("authenticate");
        proven.accept().await.expect("accept")
    };
    let (initiator, responder) = tokio::join!(dial, accept);
    (
        initiator.expect("Connecting resolved with an error"),
        responder,
    )
}

fn sent_count(tap: &Tap, from: SocketAddr) -> usize {
    tap.datagrams()
        .iter()
        .filter(|(src, _dst, _bytes)| *src == from)
        .count()
}

/// A `HandshakeResp` is recognised by its type byte and its **exact** length
/// (107 bytes).
fn msg2_count(tap: &Tap, from: SocketAddr) -> usize {
    tap.datagrams()
        .iter()
        .filter(|(src, _dst, bytes)| {
            *src == from
                && bytes.len() == RESP_PACKET_LEN
                && bytes[0] == slither::constants::PKT_HANDSHAKE_RESP
        })
        .count()
}

async fn poll_once<F: Future>(mut fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

// ══════════════════════════════════════════════════════════════════════
// Two wires the shared fixture cannot express.
//
// `FlakyWire` models everything a *network* does — loss, delay, reorder,
// duplication, `ENETUNREACH` — and nothing a *socket* does. Its `send_to`
// never returns `Pending` and never panics, so two whole classes of driver
// behaviour are unreachable from the 451-test suite by construction. Both
// classes turned out to hold a defect (see the module-doc note above).
// ══════════════════════════════════════════════════════════════════════

/// A latch a test opens and closes to suspend [`GatedWire`] mid-send.
struct Gate {
    open: Cell<bool>,
    notify: tokio::sync::Notify,
}

impl Gate {
    fn opened() -> Rc<Gate> {
        Rc::new(Gate {
            open: Cell::new(true),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn close(&self) {
        self.open.set(false);
    }

    fn open(&self) {
        self.open.set(true);
        self.notify.notify_one();
    }
}

/// A [`Wire`] whose `send_to` can be held `Pending`, the way a real socket
/// holds one when its send buffer is full.
///
/// This is not an exotic condition: `tokio::net::UdpSocket::send_to`
/// returns `Pending` whenever the kernel's send buffer is full, which is
/// every congested endpoint. `FlakyWire::send_to` never does — it queues
/// into an in-memory inbox and returns — so **no test in this repository
/// could reach a driver-side yield between the drain and the next
/// `poll_output()`** until this type existed.
struct GatedWire {
    inner: FlakyWire,
    gate: Rc<Gate>,
}

impl Wire for GatedWire {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        while !self.gate.open.get() {
            self.gate.notify.notified().await;
        }
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

/// A [`Wire`] whose `send_to` panics once armed — the smallest way to make
/// the driver task unwind using only the public surface.
///
/// The panic message is deliberately self-describing: the test that arms
/// this **expects** a driver panic, and the harness prints it under
/// `--nocapture` while still reporting `ok`. That is the point of the test,
/// not a failure of it.
struct PanicWire {
    inner: FlakyWire,
    armed: Rc<Cell<bool>>,
}

impl Wire for PanicWire {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        assert!(
            !self.armed.get(),
            "PanicWire: deliberate driver panic, armed by \
             a_panicking_driver_resolves_every_waiter_instead_of_parking_it",
        );
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

// ────────────────────────────── tests ──────────────────────────────────

/// **`connect()` is synchronous, and `AlreadyConnected` comes back before
/// any await.**
///
/// `pub fn connect(…) -> Result<Connecting, ConnectError>` is **not
/// `async`**, so `ConnectError::AlreadyConnected` is returned before any
/// await; a oneshot reply could not be read from it without blocking. The
/// NONE/PENDING/LIVE test at the instant of the call is a synchronous read
/// of the same shared cell the accessors use.
///
/// # The mutation this catches — and why there is no `await` in the gap
///
/// The broken version treats `connect` like the genuinely-`async` endpoint
/// verbs: a command sent to the driver, with the PENDING bookkeeping done
/// **on the driver task**. Such a build is indistinguishable from the
/// correct one as soon as the test yields — the driver runs, the pending is
/// minted, and the second `connect()` sees PENDING.
///
/// So the second call is made with **no `.await` and no clock advance**
/// after the first. On a paused, current-thread runtime the driver is not
/// scheduled in that gap at all. A driver-side build therefore reads NONE
/// and hands back a second `Connecting` — two concurrent outbound attempts
/// to one static, which the routing rules, keyed on the static, assume
/// never happens. The synchronous-cell build returns `AlreadyConnected`.
///
/// This is the exact mirror of `s29_cancel_then_immediate_redial`: that one
/// pins the cell being *cleared* synchronously, this one pins it being
/// *written* synchronously. Neither implies the other.
///
/// (The LIVE case — `connect()` to a static that already has a live
/// `Connection` — is not pinned here, only the in-flight-outbound clause.)
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connect_is_synchronous_so_a_pending_static_refuses_before_any_await() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6001);
            let ghost = (addr(6002), absent_static(2));

            let first = a.ep().connect(ghost.0, ghost.1);
            assert!(first.is_ok(), "the first dial to a NONE static must be Ok");

            // ── NO await, NO clock advance, between the two ─────────
            let second = a.ep().connect(ghost.0, ghost.1);

            assert!(
                matches!(second, Err(ConnectError::AlreadyConnected)),
                "an outbound connect is in flight while its \
                 Connecting lives, and the NONE/PENDING/LIVE test is a SYNCHRONOUS \
                 read at the instant of the call. Got {:?}",
                second.err()
            );

            // The first attempt is untouched by the refusal.
            let mut first = pin!(first.expect("checked above"));
            assert!(
                poll_once(first.as_mut()).await.is_pending(),
                "the refused second call must not disturb the first attempt"
            );
        })
        .await;
}

/// **`session_id()` is hiss's, derived from the handshake hash, and both
/// peers of a session produce the same value.**
///
/// It is a *public* channel-binding value meant for out-of-band comparison —
/// which is precisely what an application logs it for, and what a
/// short-authentication-string check needs.
///
/// # The mutation this catches
///
/// The obvious test is `assert_eq!(ca.session_id(), cb.session_id())`. It
/// passes against **every** degenerate accessor: one that returns
/// `Default::default()`, a zero id, a constant, or the endpoint's own index
/// if both endpoints happen to mint the same one. A constant is exactly
/// what a not-yet-wired accessor looks like.
///
/// The separating assertion is the second one: a **different** session must
/// produce a **different** id. Agreement across peers and difference across
/// sessions together are the only pair that pins a value derived from the
/// handshake hash. A short-authentication-string check is worthless without
/// both.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn session_id_agrees_across_peers_and_differs_across_sessions() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6011);
            let b = Node::spawn(&net, 2, 6012);
            let c = Node::spawn(&net, 3, 6013);
            let d = Node::spawn(&net, 4, 6014);

            let (ca, cb) = establish(&a, &b).await;
            let (cc, cd) = establish(&c, &d).await;

            assert_eq!(
                ca.session_id(),
                cb.session_id(),
                "both peers of a session produce the same SessionId"
            );
            assert_eq!(
                cc.session_id(),
                cd.session_id(),
                "likewise for the second pair"
            );
            assert_ne!(
                ca.session_id(),
                cc.session_id(),
                "the SessionId is derived from the handshake hash, so two \
                 independent sessions must differ — an accessor returning a constant \
                 or a default passes the equality assertions above and fails here"
            );
        })
        .await;
}

/// **Dropping an `Intro` is a silent reject, and the ladder charges 0 DH
/// for it.**
///
/// Dropping a staged object at any stage is the application's rejection —
/// the only rejection there is, and slither keeps no record of it.
///
/// # The mutations this catch, and why "nothing transmitted" is not enough
///
/// * **Not silent** — a build that answers the initiation, or emits any
///   packet, on a rejected `Intro`. Caught by the `sent_count` assertion.
/// * **Not free** — a build whose driver eagerly runs `es` when the
///   initiation is queued, so that "0 DH so far" is a
///   fiction. Caught by the `DhCounter` assertion; the whole DoS
///   accounting rests on it.
/// * **Not recoverable** — a build that poisons the peer's static or the
///   stage-0 slot on rejection, so the *next* initiation from the same peer
///   can never be accepted. This is the one a "nothing was transmitted"
///   test cannot see, and it is the difference between a silent reject and
///   a silent blackhole. Caught by driving the very next `accept()` chain to
///   a live connection.
///
/// The initiator's retransmission supplies the next initiation for free:
/// every retransmit is a completely fresh initiation, one per
/// `RETRANSMIT_BASE`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_an_intro_is_a_silent_reject_and_costs_nothing() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6021);
            let b = Node::spawn(&net, 2, 6022);

            let dial = a.ep().connect(b.addr, b.pk).expect("dial");
            let mut dial = pin!(dial);

            let reject_then_accept = async {
                let intro = b.ep().accept().await.expect("accept() returned None");
                assert_eq!(
                    b.dhs.get(),
                    0,
                    "an Intro is 0 DH — the arrival itself is free"
                );
                let before = sent_count(&tap, b.addr);
                drop(intro);
                assert_eq!(
                    sent_count(&tap, b.addr),
                    before,
                    "dropping an Intro is a SILENT reject"
                );
                assert_eq!(b.dhs.get(), 0, "the rejection itself costs nothing");

                // The next fresh initiation must be
                // acceptable: a silent reject is not a blackhole.
                let intro = b.ep().accept().await.expect("accept() returned None");
                let claimed = intro.read_identity().await.expect("read_identity");
                let proven = claimed.authenticate().await.expect("authenticate");
                proven.accept().await.expect("accept")
            };

            let (connected, accepted) = tokio::join!(dial.as_mut(), reject_then_accept);

            assert!(
                connected.is_ok(),
                "the dialler's Connecting must resolve once the peer accepts a later \
                 initiation: {:?}",
                connected.err()
            );
            assert_eq!(accepted.remote_static().as_ref(), a.pk.as_ref());
        })
        .await;
}

/// **The responder's ladder is 0 / 1 / 2 / 4, and no stage runs ahead of its
/// verb.**
///
/// The staged accept is priced `Intro` 0 DH, `read_identity()` +1 (`es`),
/// `authenticate()` +1 (`ss`), `accept()` +2 (`ee`, `se`). The core tests
/// pin this on the core; what is pinned **here** is that the *shell*'s
/// staged handles do not move the work: the endpoint verbs stay
/// round-trips because the DH costs must land on the driver task.
///
/// # The mutation this catches
///
/// The sharp one is at `Proven`: a driver that computes msg2 during
/// `authenticate()` — a natural optimisation, since `authenticate()` has
/// already done the expensive part and the answer is usually wanted. It
/// costs the responder 4 DH for an initiation the application then rejects,
/// which inverts the DoS accounting, and it **transmits msg2 on a
/// `Proven` the application drops**, which is meant to be a silent reject.
/// Both consequences are asserted: the count at `Proven` is `2`, exactly,
/// and no `HandshakeResp` has left the responder at that point.
///
/// `assert_eq!` and not `<=` at every step: an upper bound is satisfied by
/// a collapsed ladder that skips `ss`, and `ss` is the DH that proves
/// possession.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn the_staged_ladder_charges_and_transmits_only_at_its_own_verb() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6031);
            let b = Node::spawn(&net, 2, 6032);

            let dial = a.ep().connect(b.addr, b.pk).expect("dial");

            let ladder = async {
                let intro = b.ep().accept().await.expect("accept() returned None");
                assert_eq!(b.dhs.get(), 0, "Intro is 0 DH");
                assert_eq!(msg2_count(&tap, b.addr), 0, "no msg2 before accept()");
                // The stage-0 accessors.
                assert_eq!(
                    intro.source(),
                    a.addr,
                    "Intro::source() is the initiation's source address"
                );
                assert_ne!(
                    intro.sender_index(),
                    0,
                    "the initiator's sender_index is nonzero"
                );

                let claimed = intro.read_identity().await.expect("read_identity");
                assert_eq!(b.dhs.get(), 1, "read_identity is exactly one DH (es)");
                assert_eq!(msg2_count(&tap, b.addr), 0, "no msg2 after read_identity");
                assert_eq!(
                    claimed.claimed_static().as_ref(),
                    a.pk.as_ref(),
                    "claimed_static() recovers the CLAIMED static — and is \
                     never named remote_static()"
                );

                let proven = claimed.authenticate().await.expect("authenticate");
                assert_eq!(
                    b.dhs.get(),
                    2,
                    "cumulative cost at Proven is exactly 2 (es + ss) — a 4 here \
                     means ee/se ran before accept() asked for them"
                );
                assert_eq!(
                    msg2_count(&tap, b.addr),
                    0,
                    "nothing is transmitted until accept(); a Proven the \
                     application drops is a SILENT reject"
                );
                assert_eq!(
                    proven.peer_static().as_ref(),
                    a.pk.as_ref(),
                    "at Proven the static is proven, not claimed"
                );

                let conn = proven.accept().await.expect("accept");
                assert_eq!(b.dhs.get(), 4, "the accept fast path is exactly 4 DH");
                assert_eq!(
                    msg2_count(&tap, b.addr),
                    1,
                    "accept() emits exactly one msg2"
                );
                conn
            };

            let (connected, _accepted) = tokio::join!(dial, ladder);
            assert!(connected.is_ok(), "{:?}", connected.err());
        })
        .await;
}

/// **Dropping a `Proven` transmits nothing.**
///
/// The stage-specific companion to the ladder test above: there, the
/// `Proven` is accepted; here it is dropped, which is the application's
/// rejection.
///
/// # The mutation this catches
///
/// A build that emits msg2 at `Proven` construction rather than at
/// `accept()`. `the_staged_ladder_charges_and_transmits_only_at_its_own_verb`
/// catches it too — but only *while* the chain is walked to `accept()`.
/// This one catches the variant that defers the transmit to the `Proven`'s
/// **drop**, which is the shape a `Drop` impl written for symmetry with
/// "close on drop" would produce, and which no assertion taken before
/// `accept()` can see.
///
/// The dialler's `Connecting` must also still be in flight afterwards: a
/// rejected chain leaves the initiator retransmitting, not resolved.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_a_proven_transmits_nothing() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6041);
            let b = Node::spawn(&net, 2, 6042);

            // The dial is pinned and never polled to completion: the
            // retransmit train and every core are on the **driver task**, so
            // the handshake progresses whether or not the handle is polled.
            // Keeping the `Connecting` alive is what matters — dropping it
            // would cancel the attempt and make this test a test
            // of something else.
            let dial = a.ep().connect(b.addr, b.pk).expect("dial");
            let mut dial = pin!(dial);

            let intro = b.ep().accept().await.expect("accept() returned None");
            let claimed = intro.read_identity().await.expect("read_identity");
            let proven = claimed.authenticate().await.expect("authenticate");

            let before = sent_count(&tap, b.addr);
            drop(proven);
            assert_eq!(
                sent_count(&tap, b.addr),
                before,
                "dropping a Proven is a SILENT reject — not even on Drop"
            );
            assert_eq!(
                b.dhs.get(),
                2,
                "the rejection does not run ee/se on the way out"
            );

            // Give the drop a full driver turn to misbehave in, then check
            // again: "nothing in the same instant" is the degenerate form.
            let before = sent_count(&tap, b.addr);
            tokio::time::sleep(SHELL_LATENESS_BOUND).await;
            assert_eq!(
                sent_count(&tap, b.addr),
                before,
                "nothing is transmitted on a driver turn after the rejection either"
            );

            assert!(
                poll_once(dial.as_mut()).await.is_pending(),
                "a rejected chain leaves the initiator retransmitting, not resolved"
            );
        })
        .await;
}

/// **A staged object's verb is a round-trip to a driver it does not keep
/// alive.**
///
/// `ConnectError` needs no `EndpointDropped`, while `IntroError`,
/// `AuthError` and `AcceptError` all carry it: a staged object's verb is a
/// **round-trip to a driver it does not keep alive**, so the driver can
/// stop underneath it; an outbound attempt keeps its own driver running.
///
/// # The mutation this catches
///
/// A shell that counts staged objects as handles — the symmetric-looking
/// choice, and the one this crate declines. Under it, the driver
/// survives on the strength of an `Intro` the application has forgotten
/// about, and `read_identity()` succeeds here instead of reporting
/// `EndpointDropped`. Nothing else in this file or in
/// `tests/story_lifecycle.rs` distinguishes the two, because the difference
/// is invisible while any real handle lives.
///
/// It is also the constructive proof that `IntroError::EndpointDropped` is
/// reachable at all: a variant no test can reach is a variant nothing pins.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_staged_object_does_not_keep_the_driver_alive() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6051);
            let mut b = Node::spawn(&net, 2, 6052);

            // Kept alive so A's driver is not the thing that stops.
            let _dial = a.ep().connect(b.addr, b.pk).expect("dial");

            let intro = b.ep().accept().await.expect("accept() returned None");

            // Every handle B holds, gone. The `Intro` is not one.
            b.ep = None;

            let outcome = tokio::time::timeout(SHELL_LATENESS_BOUND, intro.read_identity())
                .await
                .expect(
                    "the staged verb is a round-trip to a driver that has stopped — \
                 it must resolve, not hang",
                )
                .map_err(|e| e.into_error());

            assert!(
                matches!(outcome, Err(IntroError::EndpointDropped)),
                "with the driver stopped underneath it, read_identity() \
                 reports EndpointDropped. A build in which this succeeds is one that \
                 treats a staged object as a handle, which this crate declines"
            );
        })
        .await;
}

/// **A send failure is traced, never acted on: the connection survives and
/// the death, when it comes, is the ordinary receive-driven `TimedOut`.**
///
/// The connection must **survive** — no teardown, no verb resolving with an
/// error, no notification. Holding the failure past `DEAD_TIMEOUT`, the
/// death is still the ordinary receive-driven `TimedOut`.
///
/// The reasoning being pinned: a failed send is not authoritative. Liveness
/// in this protocol is **receive-driven** — a connection dies because
/// nothing authenticated arrived, never because something failed to leave.
///
/// # The mutation this catches, and both sides of it
///
/// * **Acting on the failure** — killing the connection, or resolving a
///   verb with an error, when `send_to` returns `Err`. That would convert
///   the exact scenario the migration guarantee exists for into a
///   teardown. Caught by the first assertion: nothing may happen in the
///   first `DEAD_TIMEOUT − 1 s`, which is far longer than any I/O reaction
///   would take.
/// * **Not dying at all** — a build that suppresses the liveness deadline
///   while sends are failing, e.g. by treating a failed send as "we are
///   still trying". Caught by the second.
///
/// The variant assertion is the third side: `TimedOut`, not some new I/O
/// death — the error taxonomy stays closed and gains no I/O variant.
///
/// The peer is retired by a silent drop so the silence is genuine; see
/// `s26_coincident_last_handle_drop_transmits_nothing` in `tests/story_lifecycle.rs`.
///
/// The *traced* half of the obligation — a `slither::io` event per failed
/// send, carrying the destination address — is asserted in
/// `tests/story_traced.rs`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_failing_send_does_not_kill_the_connection_and_the_death_stays_timed_out() {
    let net = Network::new();
    let policy = FlakyPolicy::perfect();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn_with(&net, 1, 6061, Some(policy.clone()));
            let mut b = Node::spawn(&net, 2, 6062);
            let (ca, cb) = establish(&a, &b).await;

            let mut watch = pin!(ca.closed());

            // The seam breaks, and the peer goes away silently.
            policy.fail_sends(true);
            b.ep = None;
            drop(cb);

            let early =
                tokio::time::timeout(DEAD_TIMEOUT - Duration::from_secs(1), watch.as_mut()).await;
            assert!(
                early.is_err(),
                "a failing send_to is traced, NOT acted on — the connection \
                 must survive it. It died with {early:?}"
            );
            assert!(
                ca.is_established(),
                "no teardown, and no accessor may report otherwise"
            );

            let lost = tokio::time::timeout(
                Duration::from_secs(1) + SHELL_LATENESS_BOUND,
                watch.as_mut(),
            )
            .await
            .expect("the receive-driven liveness deadline must still fire");

            assert_eq!(
                lost,
                ConnectionLost::TimedOut,
                "the death is the ordinary receive-driven TimedOut; the \
                 taxonomy gains no I/O variant"
            );
        })
        .await;
}

/// **A `close()` whose CLOSE cannot leave still reports `LocallyClosed`.**
///
/// `close()` is infallible (`pub async fn close(&self, code: u64, reason:
/// &[u8])` — no `Result`), the local surface is `LocallyClosed`, and a send
/// failure is never acted on. Composed: a `close()` over a broken seam
/// resolves, surfaces `LocallyClosed`, and the peer learns nothing — it
/// waits out `DEAD_TIMEOUT`, the accepted cost of a lost signal.
///
/// # The mutation this catches
///
/// A driver that treats the CLOSE as the one send worth retrying or
/// reporting — plausible, because it is the one packet whose loss has a
/// visible 25 s cost, and the linger reply rule is CLOSE's only
/// reliability mechanism. The temptation is to make `close()` wait for the
/// send, or to surface the I/O error somewhere. Both are forbidden:
/// `close()` resolves once the CLOSE frame is **sealed**, not sent, and the
/// error taxonomy gains no I/O variant.
///
/// The peer-side assertion is the half that makes it non-vacuous: the peer
/// must **not** report `PeerClosed`, which proves the packet genuinely did
/// not leave and that the local `LocallyClosed` was not merely the happy
/// path in disguise.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_over_a_broken_seam_still_surfaces_locally_closed() {
    let net = Network::new();
    let policy = FlakyPolicy::perfect();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn_with(&net, 1, 6071, Some(policy.clone()));
            let b = Node::spawn(&net, 2, 6072);
            let (ca, cb) = establish(&a, &b).await;

            policy.fail_sends(true);

            let mut peer = pin!(cb.closed());
            let watch = pin!(ca.closed());
            let (lost_a, ()) = tokio::join!(watch, ca.close(0x21, b"into the void"));

            assert_eq!(
                lost_a,
                ConnectionLost::LocallyClosed,
                "our own side sees LocallyClosed whether or not the CLOSE left"
            );

            let peer_view = tokio::time::timeout(Duration::from_secs(1), peer.as_mut()).await;
            assert!(
                peer_view.is_err(),
                "the CLOSE could not leave, so the peer must learn nothing here — it \
                 observed {peer_view:?}, which means the seam was not actually broken \
                 and this test asserts nothing"
            );
        })
        .await;
}

/// **A cancelled dial leaves the peer a silent half-open session that is
/// reaped at `DEAD_TIMEOUT`.**
///
/// The peer answers, the `Connecting` is dropped, and the peer's half-open
/// session **transmits nothing** and dies at `DEAD_TIMEOUT` (25 s) — the
/// accepted cost of cancelling.
///
/// The mechanism: installing a session arms the death deadline and sets
/// `last_send` equal to `last_authenticated_recv`, so a session that
/// receives nothing after install **emits nothing at all** and is reaped in
/// silence.
///
/// # The mutations this catches
///
/// * **A session that chatters** — the natural bug is a keepalive beacon
///   armed at install, which turns every abandoned dial into 25 s of
///   traffic toward a peer that is not there. The install rule exists to
///   forbid exactly that, and only the `sent_count` assertion sees it.
/// * **A session never reaped** — the half-open state leaks for the life
///   of the process. Caught by the `TimedOut` assertion.
/// * **A session reaped on the wrong clock** — `KEEPALIVE_TIMEOUT` (10 s)
///   is the other candidate; caught by the "still alive at
///   `DEAD_TIMEOUT − 1 s`" half.
///
/// # The literal ordering is not separable here
///
/// The natural scenario is "drop the `Connecting` **after** its msg2 is on
/// the wire". On the in-memory fabric there is no latency between msg2 leaving
/// the responder and the initiator's driver completing the pending, so by
/// the time a test can observe msg2 in the tap the attempt has already
/// completed — and dropping the `Connecting` then drops a **completed**
/// `Connection`, which turns into `close(NO_ERROR, "")` and which
/// would make this test assert the opposite of what it is for. Separating
/// them needs directional loss injection ("lose the next inbound datagram
/// at A"), which `FlakyPolicy` does not offer.
///
/// What is written instead reaches the **identical peer-side state**: a
/// msg2 racing the drop arrives after the pending index is gone, routes by
/// index to nothing and is inert, so no session is installed on our side
/// and no state is resurrected. The dial is cancelled first, the responder
/// accepts afterwards, and the responder is left holding exactly the
/// half-open session that is reaped. The tap assertion below pins that msg2 really
/// was emitted, so the case is not the trivially-empty one.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_dial_leaves_the_peer_a_silent_half_open_session() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6081);
            let b = Node::spawn(&net, 2, 6082);

            let dial = a.ep().connect(b.addr, b.pk).expect("dial");

            // The initiation is parked at B. Abandon the attempt
            // before B answers: A's pending and its index are gone.
            let cancelled = tokio::time::timeout(Duration::from_secs(1), dial).await;
            assert!(cancelled.is_err(), "the responder has not answered yet");

            // B now walks the chain on the parked initiation and installs a
            // session, answering into the void.
            let accepted = {
                let intro = b.ep().accept().await.expect("accept() returned None");
                let claimed = intro.read_identity().await.expect("read_identity");
                let proven = claimed.authenticate().await.expect("authenticate");
                proven.accept().await.expect("accept")
            };

            assert_eq!(
                msg2_count(&tap, b.addr),
                1,
                "the peer must have answered, or this test asserts nothing"
            );

            let mut watch = pin!(accepted.closed());
            let at_drop = sent_count(&tap, b.addr);

            let early =
                tokio::time::timeout(DEAD_TIMEOUT - Duration::from_secs(1), watch.as_mut()).await;
            assert!(
                early.is_err(),
                "the half-open session is reaped at DEAD_TIMEOUT, not sooner — \
                 it died with {early:?}"
            );
            assert_eq!(
                sent_count(&tap, b.addr),
                at_drop,
                "a session that receives nothing after install \
                 emits NOTHING AT ALL — no keepalive, no probe"
            );

            let lost = tokio::time::timeout(
                Duration::from_secs(1) + SHELL_LATENESS_BOUND,
                watch.as_mut(),
            )
            .await
            .expect("the half-open session's reap must actually fire");

            assert_eq!(lost, ConnectionLost::TimedOut, "the reap surfaces TimedOut");
        })
        .await;
}

// ══════════════════════════════════════════════════════════════════════
// Driver regressions.
//
// Three regressions in the shell's driver. Each is written from the side
// that separates the correct build from the broken one, with the broken
// build's behaviour named in the doc comment.
// ══════════════════════════════════════════════════════════════════════

/// **The drain contract holds across the wire's yield: a CLOSE sealed while
/// `send_to` is suspended still reaches the peer.**
///
/// `poll_output()`'s terminal `Timeout` is simultaneously the drain
/// sentinel and the next-deadline announcement, and the core's
/// `poll_output` **pops** — for `core::Connection` it is
/// `self.outputs.pop_front().unwrap_or_else(…)`. A driver that collected
/// deadlines with `poll_output` would read without side effect only while
/// the queue was provably empty, and the only thing that establishes that
/// is a drain with **no intervening yield**.
///
/// The driver collects with `next_deadline`, which reads without popping,
/// so that destruction cannot happen. The obligation this test pins is the
/// one that matters to a peer: **a CLOSE sealed while `send_to` is
/// suspended still reaches the wire.** That is a statement about the drain
/// contract, not about where the deadline is read, and it would still fail
/// on a driver that dropped the handle-side mutation on the floor for any
/// other reason.
///
/// # The mutation this catches
///
/// A driver whose loop is
///
/// ```text
/// serve()  →  transmit(outgoing).await  →  handles check  →  deadline()  →  select!
/// ```
///
/// where `deadline()` reads with `poll_output` and `transmit()` is the one
/// yield point between the drain and `deadline()`. `close()` is on the
/// **handle** side of the seam: it mutates the core on the *caller's* stack.
/// So a `close()` that lands while the driver is suspended inside `send_to`
/// queues `Transmit(CLOSE)` on a core the driver is about to call
/// `poll_output()` on outside a drain — and a destructive `deadline()` would
/// pop it and throw it away. In release that is a silently lost CLOSE and
/// 25 s of `DEAD_TIMEOUT` for the peer, which is precisely the cost CLOSE
/// exists to avoid; in debug the `debug_assert!` beside it would panic the
/// driver instead.
///
/// Reading the deadline **before** the yield is not sufficient on its own:
/// `serve()`'s own post-drain tail calls into consumer code, so "no yield
/// since the drain" does not imply "no mutation since the drain". The
/// non-destructive read removes the hazard at its root.
///
/// # Why the assertion separates them
///
/// The broken build loses `c_to_a`'s CLOSE: peer C learns nothing and is
/// reaped at `DEAD_TIMEOUT` with `TimedOut`, so the `PeerClosed { code: 2 }`
/// assertion fails in **release**; in **debug** the driver panics before
/// the CLOSE can leave and — since the panic now runs the stop path — C's
/// peer handle still never sees `PeerClosed`. Red in both profiles.
///
/// The B assertion is the control: B's CLOSE was already in `outgoing` when
/// the yield happened, so it survives *either* build. A test that asserted
/// only on B would pass against the broken driver. Two connections are also
/// what makes the case reachable at all — with one, there is no second core
/// to hold an undrained output.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_close_sealed_while_the_wire_is_suspended_still_reaches_its_peer() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let gate = Gate::opened();
            let a = Node::spawn_over(
                1,
                6091,
                GatedWire {
                    inner: net.wire(addr(6091)),
                    gate: Rc::clone(&gate),
                },
            );
            let b = Node::spawn(&net, 2, 6092);
            let c = Node::spawn(&net, 3, 6093);

            let (a_to_b, b_to_a) = establish(&a, &b).await;
            let (a_to_c, c_to_a) = establish(&a, &c).await;

            // The socket's send buffer fills up.
            gate.close();

            // Sealed and drained into `outgoing`; the driver then suspends
            // inside `send_to` with the CLOSE in hand.
            a_to_b.close(1, b"bee").await;
            settle().await;

            // THE INTERLEAVING: a second connection's CLOSE is sealed —
            // synchronously, on this task — while the driver
            // is parked mid-send. Its core now holds an undrained
            // `Transmit`, which is the state `deadline()` must not consume.
            a_to_c.close(2, b"cee").await;

            // The buffer drains.
            gate.open();
            settle().await;

            let peer_b = tokio::time::timeout(SHELL_LATENESS_BOUND, b_to_a.closed())
                .await
                .expect("the control: B's CLOSE was already in flight when the wire stalled");
            assert_eq!(
                peer_b,
                ConnectionLost::PeerClosed {
                    code: 1,
                    reason: b"bee".to_vec(),
                },
                "the control connection must be unaffected, or this test asserts nothing"
            );

            let peer_c = tokio::time::timeout(SHELL_LATENESS_BOUND, c_to_a.closed())
                .await
                .expect(
                    "a CLOSE sealed while the wire was suspended must still be \
                     drained and sent. A driver that loses this datagram — by reading \
                     its deadline out of poll_output() after a yield, which pops and \
                     discards it, or by any other route — \
                     leaves the peer waiting out DEAD_TIMEOUT for nothing",
                );
            assert_eq!(
                peer_c,
                ConnectionLost::PeerClosed {
                    code: 2,
                    reason: b"cee".to_vec(),
                },
                "the CLOSE exists to spare the peer its 25 s liveness deadline"
            );
        })
        .await;
}

/// **The accept-vs-connect race reaches the PENDING branch.**
///
/// A shell that kept a **mirror** of the endpoint core's static map could
/// see the two disagree for the width of one command. There is one map
/// here, and `Driver::command_connect` has no `Err` arm at all, so that
/// divergence is impossible rather than handled. What this test pins is the
/// interleaving, with the arbitration in the core.
///
/// `Endpoint::connect` is synchronous and its first half —
/// `core::Endpoint::mint_pending`, 0 DH — writes the PENDING row **at the
/// instant of the call**, while `Command::AcceptChain` is still queued. So
/// the accept does not find the static NONE: it finds it **PENDING**, which
/// routes it to the pending branch of `accept` (a simultaneous open, see
/// AD-5(5) in `docs/spec/06-admission.md`). Under a shell-side mirror that
/// branch was unreachable.
///
/// # The tie-break direction is checked, not assumed
///
/// The pending branch is not one answer but two, chosen by the tie-break of
/// AD-6 over the **canonical static encoding**: the peer's static smaller
/// means we are the loser and the accept cancels our pending and installs;
/// ours smaller means we are the winner, the accept returns
/// `AcceptError::Stale` and our pending stands. The seeds here put A below
/// B, so **A is the winner and `Stale` is the correct answer** — and the
/// assertion below is guarded by an explicit key-order check, so a future
/// change of seeds turns this red instead of leaving it green for the wrong
/// reason.
///
/// After the winner's refusal, A's msg1 reaches B from the address B
/// dialled; B is the larger static, loses the tie-break, cancels its
/// pending and installs as responder, so both dials complete without the
/// application dropping anything.
///
/// # The mutation this catches
///
/// **Putting the mirror back**, in any form that leaves the core's map free
/// of the pending until the driver runs: the accept then finds NONE,
/// installs, and `accepted` is `Ok`. That is the one assertion that
/// separates the two architectures, and it is the second one below.
///
/// Expressed inside the core, as
/// `if self.statics.get(&peer_key).is_some_and(|e| matches!(e.state,
/// StaticState::Live))` in `core::Endpoint::accept`, the mutation does not
/// merely fail this assertion: it trips `StaticMap::insert`'s own
/// `debug_assert!` that there is one session per peer static, because the
/// accept installs a LIVE row over the PENDING one the dial holds.
///
/// # Two things this test does NOT catch, stated so nobody assumes it does
///
/// * **`Connecting::drop` deferring the retirement to the driver.** The
///   recovery block below drops the dial and re-accepts — but the fresh
///   `Intro` it needs only exists after B retransmits, so there is a clock
///   advance and a driver turn in the gap, and a deferred `Retired` lands in
///   time. Verified by running that mutation: this test stays **green**.
///   The no-clock-advance ordering is pinned by
///   `s29_cancel_then_immediate_redial` and
///   `s29_retry_loop_replaces_rather_than_accumulates` in
///   `tests/story_lifecycle.rs`, and by
///   `a_cancelled_dial_frees_the_static_with_no_clock_advance` in
///   `src/shell/mod.rs` — all three go red under it.
/// * **A driver frozen after establishment.** The last phase is
///   wire-observable work — A closes and B's *independent* handle must see
///   `PeerClosed`, which no stale cell can fake — but the mutation that
///   isolates it, a driver that stops transmitting only after the session
///   exists, is not expressible with `FlakyWire`: cutting transmits wholesale
///   hangs the test at the *first* `accept()` instead of failing the last
///   phase. Driver death itself is pinned by
///   `a_panicking_driver_resolves_every_waiter_instead_of_parking_it` below.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn accept_vs_connect_race_reaches_6_4s_pending_branch() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 6101);
            let b = Node::spawn(&net, 2, 6102);

            // The tie-break compares the canonical static encodings. Which
            // branch of `accept` this test exercises depends on it, so it
            // is read rather than assumed.
            assert!(
                a.pk.as_ref() < b.pk.as_ref(),
                "the smaller static is the winning initiator. These seeds put A \
                 below B, which is why `Stale` is the correct answer below. If this \
                 fires, the seeds changed and the assertions after it are inverted — \
                 swap them for the loser branch, do not delete this check"
            );

            // B dials A, so A has a chain from B to walk.
            let b_dial = b.ep().connect(a.addr, a.pk).expect("B dials A");
            let intro = a.ep().accept().await.expect("accept() returned None");
            let claimed = intro.read_identity().await.expect("read_identity");
            let proven = claimed.authenticate().await.expect("authenticate");

            // THE RACE. `Proven::accept()` queues `Command::AcceptChain(K_b)`
            // on its first poll and yields; `connect()` is synchronous
            // and runs before the driver's next turn, so
            // the command queue is `[AcceptChain(K_b), Connect(K_b)]` — but
            // `mint_pending` has *already* written K_b PENDING into the
            // endpoint core's own map, which is the only map there is.
            let (accepted, dialled) =
                tokio::join!(proven.accept(), async { a.ep().connect(b.addr, b.pk) });

            let dialled = dialled.expect(
                "`mint_pending` answers the NONE/PENDING/LIVE test from the core's own \
                 map, and at the instant of the call nothing had landed for this \
                 static — so the verb is admitted, with 0 DH spent",
            );
            assert!(
                matches!(accepted, Err(AcceptError::Stale)),
                "PENDING branch, winner side: the static this endpoint just \
                 dialled is PENDING when the chain reaches `accept()`, and A's static \
                 sorts below B's. An `Ok` here means the accept found the static NONE \
                 — which is a shell-side mirror, reintroduced. Got {:?}",
                accepted.map(|_| "Ok(Connection)"),
            );

            // ── the loser completes ──────────────────────────────────
            // The winner's pending being **left in place** is not
            // separately observable *here*: the `join!` above drives the
            // driver, so by the time this line runs the kept pending has
            // already been answered. What the shell can still see is the
            // consequence — the refusal resolves the dial with **nothing**,
            // and the dial then completes on its own. The instantaneous
            // form ("refused, not failed, still running") is pinned in the
            // core, where no driver turn intervenes:
            // `core::endpoint::routing::tests::
            // the_pending_branch_winner_refuses_and_keeps_its_record`.
            let dialled = Box::pin(dialled);
            // A's msg1 reaches B from the address B dialled, so the hint
            // check fires, the eager read finds A's static among B's pending
            // outbound remotes, and B, the larger static, loses the
            // tie-break, cancels its pending and installs as responder. B's
            // own `Connecting` is resolved by that admission, and A's by the
            // msg2 it writes.
            //
            // **No clock is advanced.** The ordering must complete, not
            // recover through a later retransmit.
            let b_dial = Box::pin(b_dial);
            settle().await;
            let a_to_b = dialled
                .await
                .expect("A's dial completes: B lost the tie-break and answered it");
            let b_to_a = b_dial
                .await
                .expect("B's dial is completed by its own tie-break admission");

            // At the shell seam: the static is LIVE now, and a dial to
            // it is refused synchronously — from the same one map.
            assert!(
                matches!(
                    a.ep().connect(b.addr, b.pk),
                    Err(ConnectError::AlreadyConnected)
                ),
                "connect() to a static that already has a live Connection returns \
                 AlreadyConnected, before any await",
            );

            // ── liveness, the only way that cannot be faked ──────────
            // A stopped driver keeps serving the last values it wrote into
            // the shared cell, so every accessor answers on a frozen
            // endpoint. Wire-observable work does not.
            let mut peer = pin!(b_to_a.closed());
            a_to_b.close(7, b"still here").await;
            settle().await;

            let seen = poll_once(peer.as_mut()).await;
            assert_eq!(
                seen,
                Poll::Ready(ConnectionLost::PeerClosed {
                    code: 7,
                    reason: b"still here".to_vec(),
                }),
                "the CLOSE only reaches B if A's driver drained the seal and put the \
                 datagram on the wire after the race"
            );
        })
        .await;
}

/// **A driver that panics resolves every waiter instead of parking it.**
///
/// The driver is a single task, and `tokio::task::spawn_local`
/// stores its panic in a `JoinHandle` the shell drops — so a driver panic
/// is **invisible**: nothing propagates, and the test harness prints `ok`.
/// Before the `Drop` guard this test pins, that silence was permanent as
/// well as invisible. `Driver::stop` — which sets `driver_stopped`, latches
/// `ConnectionLost::EndpointDropped` over every connection and drops the
/// parked `accept()` senders — ran only on the loop's ordinary exit.
///
/// # What the broken build does, waiter by waiter
///
/// With no unwind guard, an unwind skips `stop()` and leaves
/// `driver_stopped == false`. Then:
///
/// * `Connection::closed()` parks in `closed_wakers` with nobody left to
///   wake it — **for ever**;
/// * a `Connecting` whose `Command::Connect` the driver *did* process parks
///   in its `PendingSlot` — the slot's `Rc` is dropped with the record and
///   never resolved;
/// * a `Connecting` whose `Command::Connect` is *still in the channel* parks
///   the same way, and is worse: no record ever named it, so even a
///   record-sweeping `stop()` misses it unless the channel is drained;
/// * `is_established()` keeps answering `true` from a cell nobody will
///   write again, and `Endpoint::connect` keeps handing out fresh
///   `Connecting`s that can never resolve.
///
/// Only the `oneshot`-backed verbs degrade on their own, because their
/// senders die with the `Driver` — which is why the failure looks like
/// "some things still work" rather than "the endpoint is dead", and why it
/// went unnoticed.
///
/// # Why the assertions separate the builds
///
/// Every one is a `poll_once` with **no clock advance and no timeout**. The
/// fixed build resolves each waiter synchronously during the unwind, so
/// `Ready` is available on the next poll; the broken build answers
/// `Pending` to all four, for ever. A `timeout()`-shaped assertion would
/// also pass, but slowly and only by exhausting virtual time — this states
/// the property directly.
///
/// Two dials are issued back-to-back on purpose. The driver handles exactly
/// one command per loop iteration, so the first becomes a `ConnRecord` and
/// the second is still sitting in the command channel when the panic lands.
/// They are the two different parking places above, and a `stop()` that
/// only swept its own records would leave the second hung.
///
/// **`cargo test -- --nocapture` prints this driver's panic and still
/// reports `ok`.** That is the behaviour under test, not a failure of it —
/// and the reason the finding survived a green suite for a whole slice.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_panicking_driver_resolves_every_waiter_instead_of_parking_it() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let armed = Rc::new(Cell::new(false));
            let a = Node::spawn_over(
                1,
                6111,
                PanicWire {
                    inner: net.wire(addr(6111)),
                    armed: Rc::clone(&armed),
                },
            );
            let b = Node::spawn(&net, 2, 6112);

            let (a_to_b, _b_to_a) = establish(&a, &b).await;

            // A dial with nobody at the other end: still in the retransmit train.
            let early = a
                .ep()
                .connect(addr(6119), absent_static(9))
                .expect("dial to a NONE static");
            settle().await;

            // Parked waiters of every kind the shell has.
            let mut watch = pin!(a_to_b.closed());
            let mut early = pin!(early);
            let mut listening = pin!(a.ep().accept());
            assert!(
                poll_once(watch.as_mut()).await.is_pending(),
                "the connection is healthy, so closed() must be parked"
            );
            assert!(
                poll_once(early.as_mut()).await.is_pending(),
                "nobody is answering 6119, so the attempt must be parked"
            );
            assert!(
                poll_once(listening.as_mut()).await.is_pending(),
                "nobody is dialling A, so accept() must be parked"
            );

            // The next send kills the driver.
            armed.set(true);

            // Two more dials. The driver handles one command per loop
            // iteration, so `first` gets a ConnRecord and its msg1 reaches
            // the wire — which panics — while `second` is still queued.
            let mut first = pin!(
                a.ep()
                    .connect(addr(6117), absent_static(7))
                    .expect("dial while the driver still lives")
            );
            let mut second = pin!(
                a.ep()
                    .connect(addr(6118), absent_static(8))
                    .expect("dial while the driver still lives")
            );
            settle().await;

            assert_eq!(
                poll_once(watch.as_mut()).await,
                Poll::Ready(ConnectionLost::EndpointDropped),
                "a driver that died under a live \
                 connection must resolve closed(), not park it for ever"
            );

            for (name, mut attempt) in [
                ("the attempt in flight before the panic", early.as_mut()),
                ("the attempt whose Connect was processed", first.as_mut()),
                ("the attempt still queued in the channel", second.as_mut()),
            ] {
                let outcome = poll_once(attempt.as_mut()).await;
                let Poll::Ready(outcome) = outcome else {
                    panic!("{name} parked for ever: the stop path never reached its slot");
                };
                assert!(
                    matches!(outcome, Err(ConnectError::Local)),
                    "ConnectError has no EndpointDropped, and a failure with \
                     no DH spent on the caller's behalf is what Local names — the same \
                     answer connect() gives once driver_stopped is set. {name} got {:?}",
                    outcome.err(),
                );
            }

            assert!(
                matches!(poll_once(listening.as_mut()).await, Poll::Ready(None)),
                "`None` = endpoint closed. A failed driver is the one reachable \
                 cause of that"
            );

            // And the endpoint refuses new work rather than pretending.
            assert!(
                matches!(
                    a.ep().connect(addr(6116), absent_static(6)),
                    Err(ConnectError::Local)
                ),
                "driver_stopped is what stops connect() handing out Connectings that \
                 can never resolve, and only the stop path sets it"
            );
        })
        .await;
}
