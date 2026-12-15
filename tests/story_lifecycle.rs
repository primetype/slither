//! **Connection lifecycle: dial, close, teardown, `closed()` and redial.**
//!
//! * Dial by static key and address; get a live connection; close it
//!   cleanly; **both sides observe the close**. Cost: 4 DH on the
//!   initiator.
//! * Teardown fires when **every handle** is dropped, *not* when the
//!   `Endpoint` is dropped. Drop-order sensitive, and the opposite of the
//!   obvious guess.
//! * `closed().await` resolves with the `ConnectionLost` reason **with no
//!   verb in flight**, and the signal is **latched**.
//! * Give up on a dial and immediately redial: the cancellation is ordered
//!   ahead of the next endpoint verb, and a retry loop **replaces rather
//!   than accumulates**.
//!
//! # Limits of what this file can test
//!
//! These limits are recorded here rather than worked around, and each was
//! **checked against every test in this file**.
//!
//! * **G1: holding a `closed()` future while dropping every `Connection`
//!   is not constructible.** The shell's contract distinguishes a
//!   `closed()` future from a handle: holding one while dropping every
//!   `Connection` still stops the driver and still kills the session
//!   silently. But `pub async fn closed(&self) -> ConnectionLost` returns a
//!   future that **captures `&self`**, so the future cannot outlive the
//!   `Connection` it was created from, and the state described cannot be
//!   reached from safe Rust. Either the rule is a statement about the
//!   *borrow* (the compiler already enforces it and there is nothing to
//!   test), or `closed()` is meant to return an owned `'static` future and
//!   the signature is incomplete. **This file does not write that negative
//!   test**, rather than invent a signature. The *positive* half, that a
//!   `Connecting` alone keeps the driver alive, **is** constructible and is
//!   tested, which is itself evidence the two objects differ.
//! * **G2: `Connecting`'s lifetime is not written down.** The driver lives
//!   while a `Connecting` lives, and dropping the last `Connecting`, with
//!   no `Endpoint` and no `Connection` outstanding, stops it. That is
//!   reachable only if `Connecting` does **not** borrow the `Endpoint` it
//!   came from. `connect(&self, …) -> Result<Connecting, ConnectError>`
//!   carries no lifetime, which is consistent with that but does not state
//!   it. `s26_a_connecting_alone_keeps_the_driver_alive` fails to *compile*
//!   if `Connecting` borrows: a compile error there is this gap surfacing,
//!   not a bug in the test. The same reasoning applies to the staged
//!   objects: a staged object's verb is a round-trip to a driver it does
//!   not keep alive, which requires `Intro`, `Claimed` and `Proven` to be
//!   owned too.
//! * **G3: the local-close case and the coincident drop are two cases that
//!   one test cannot separate.** When the last handles of a connection are
//!   dropped at the same moment, nothing is transmitted; what makes that a
//!   rule rather than a tautology is that the non-coincident case behaves
//!   the opposite way. Both are written here, as a pair, because either one
//!   alone is satisfied by a build that never seals a CLOSE on drop at all.
//! * **G4: the `closed()` reasons this file cannot reach.** Every teardown
//!   reason should be driven somewhere. Reached here: `PeerClosed`,
//!   `LocallyClosed`, `TimedOut` (the silence case). **Not reached here:**
//!   - `TimedOut` via the contested verdict, and `Replaced`: neither is
//!     driven from this file.
//!   - `ProtocolViolation` needs an **authenticated** malformed frame, which
//!     cannot be minted from an integration test: the session keys are
//!     inside the crate. It is reachable only from an in-crate test module.
//!   - `NonceExhausted` needs 2⁶⁴ seals or a core-side epoch override;
//!     in-crate only.
//!
//! # Paused clock, never a sleep
//!
//! `tokio::time::sleep` appears only as a **clock advance** on the paused
//! clock, never as a wait for work to happen. `tokio::time::timeout` is the
//! observation instrument: `timeout(d, &mut fut).await.is_err()` asserts
//! `fut` was still `Pending` at `now + d`, which is the "not before" half
//! that one-sided tests omit.

#![allow(clippy::items_after_statements)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use slither::config::Config;
use slither::constants::{
    CLOSE_REASON_MAX, DEAD_TIMEOUT, INIT_PACKET_LEN, PKT_HANDSHAKE_INIT, RETRANSMIT_BASE,
    SHELL_LATENESS_BOUND,
};
use slither::error::{AcceptError, ConnectionLost};
use slither::identity::{Identity, PublicKeyOf};
use slither::testutil::{CountingIdentity, DhCounter, Network, Tap};

// ══════════════════════════════════════════════════════════════════════
// FIXTURE
//
// A local fixture over `Network`, `FlakyWire` and `FlakyPolicy` plus the
// public `Endpoint::builder()`. Everything below the `── tests ──` line
// reaches the shell only through `Node`, `establish` and `msg1_count`.
// Every assertion is on protocol behaviour.
// ══════════════════════════════════════════════════════════════════════

type Suite = slither::packet::ReferenceSuite;
type Id = CountingIdentity<Suite>;
type Pk = PublicKeyOf<Id>;
type Endpoint = slither::shell::Endpoint<Id>;
// The shell's `Connection` is suite-parameterised; no test below names the
// type except through this alias.
type Connection = slither::shell::Connection<Suite>;

/// The graceful-close code (CL-3): a local copy of
/// `slither::constants::NO_ERROR`.
const NO_ERROR: u64 = 0x00;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
}

struct Node {
    /// `Option` so a test can drop the `Endpoint` handle **without**
    /// dropping the bookkeeping beside it — the drop-order tests turn on exactly that.
    ep: Option<Endpoint>,
    dhs: DhCounter,
    pk: Pk,
    addr: SocketAddr,
}

impl Node {
    /// Must be called inside a `LocalSet` (the driver is spawned with `spawn_local`).
    fn spawn(net: &Network, key_seed: u8, port: u16) -> Node {
        let a = addr(port);
        let id: Id = CountingIdentity::seeded([key_seed; 32]);
        let dhs = id.counter();
        let pk = *id.public_static();
        let ep = Endpoint::builder()
            .identity(id)
            .wire(net.wire(a))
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

/// `dialler` connects to `listener`, which walks the staged admission chain to
/// completion. Returns `(initiator side, responder side)`.
///
/// The two halves are `join!`ed rather than sequenced because the responder
/// cannot produce msg2 until the application drives the chain, and the
/// initiator's `Connecting` cannot resolve until msg2 arrives — sequencing
/// them deadlocks, which is itself the point of staging.
async fn establish(dialler: &Node, listener: &Node) -> (Connection, Connection) {
    let dial = dialler
        .ep()
        .connect(listener.addr, listener.pk)
        .expect("connect() on a NONE static must be Ok");

    let accept = async {
        let intro = listener
            .ep()
            .accept()
            .await
            .expect("accept() yields None only when the endpoint is closed");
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

/// Byte 0 is the packet type and the length gate is **exact** for the
/// handshake types — both are checked so nothing else can be miscounted.
fn msg1_count(tap: &Tap, to: SocketAddr) -> usize {
    tap.datagrams()
        .iter()
        .filter(|(_from, dst, bytes)| {
            *dst == to && bytes.len() == INIT_PACKET_LEN && bytes[0] == PKT_HANDSHAKE_INIT
        })
        .count()
}

/// Total datagrams the fabric carried *from* `from`, of any type. Used by
/// the "transmitted nothing" cases, where the claim is about **all**
/// output and not only handshakes.
fn sent_count(tap: &Tap, from: SocketAddr) -> usize {
    tap.datagrams()
        .iter()
        .filter(|(src, _dst, _bytes)| *src == from)
        .count()
}

/// Poll `fut` exactly once and report whether it was ready on that poll.
///
/// This is the instrument for Appendix B's "**resolves immediately**" —
/// a `timeout(ZERO, …)` cannot express it, because on the paused clock a
/// zero timeout races the future rather than observing it. One poll is the
/// exact statement, and it is what separates a latch from a `Notify`.
async fn poll_once<F: Future>(mut fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

// ───────────────────────────── dial and close ──────────────────────────

/// **Dial and close, end to end.**
///
/// > Dial a peer by static public key and address; get a live connection;
/// > close it cleanly; both sides observe the close.
///
/// # The mutations this catches
///
/// * **A `close()` that transmits nothing.** The peer's `PeerClosed`
///   assertion is the only thing that separates a real CLOSE frame from a
///   local teardown that merely resolves the caller's future. CLOSE exists
///   precisely because the alternative costs the peer 25 s.
/// * **A `close()` that reports the wrong side's reason.** Both variants
///   are asserted, on both sides, in the same test: `LocallyClosed` here
///   and `PeerClosed { code, reason }` there. A build that surfaces
///   `LocallyClosed` on both sides passes a one-sided test.
/// * **A DH ladder of the wrong length.** `assert_eq!` on 4, not `<= 4` —
///   an upper bound is satisfied by a collapsed ladder that skips `ss`,
///   which is the one DH that proves possession. The cost is an acceptance
///   criterion here, not a performance note.
/// * **An accessor reading a stale or default cell.** `remote_address()`
///   is asserted on **both** sides and they differ (the responder
///   anchors at the msg1 source, the initiator at the dialled address), so
///   a cell that returns one endpoint's own address, or a zero address,
///   fails.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s1_dial_then_close_both_sides_observe() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5001);
            let b = Node::spawn(&net, 2, 5002);

            let (ca, cb) = establish(&a, &b).await;

            // ── a live connection ───────────────────────────────────
            assert!(ca.is_established(), "the initiator side is live");
            assert!(cb.is_established(), "the responder side is live");
            assert_eq!(
                ca.remote_static().as_ref(),
                b.pk.as_ref(),
                "remote_static() is the peer we dialled"
            );
            assert_eq!(
                cb.remote_static().as_ref(),
                a.pk.as_ref(),
                "the responder's remote_static() is the proven initiator"
            );
            assert_eq!(
                ca.remote_address(),
                b.addr,
                "the initiator anchors the session at the dialled address"
            );
            assert_eq!(
                cb.remote_address(),
                a.addr,
                "the responder anchors at the initiation's msg1 source"
            );

            // ── 4 DH on the initiator side ──────
            //
            // `es` + `ss` building msg1, then `ee` + `se` reading
            // msg2. Exact, not a ceiling.
            assert_eq!(a.dhs.get(), 4, "the initiator pays exactly es, ss, ee, se");

            // ── close it cleanly ────────────────────────────────────
            let code = 0x2a_u64;
            let reason: &[u8] = b"story one";

            let watch_b = pin!(cb.closed());
            let watch_a = pin!(ca.closed());
            let (lost_b, lost_a, ()) = tokio::join!(watch_b, watch_a, ca.close(code, reason));

            assert_eq!(
                lost_b,
                ConnectionLost::PeerClosed {
                    code,
                    reason: reason.to_vec(),
                },
                "the peer surfaces PeerClosed with the same code and reason"
            );
            assert_eq!(
                lost_a,
                ConnectionLost::LocallyClosed,
                "our own side sees LocallyClosed, never PeerClosed"
            );
        })
        .await;
}

/// **`close()` resolves once the CLOSE is sealed, not at linger expiry.**
///
/// `close()` resolves once the CLOSE frame is sealed and the closing state
/// is entered; the closing state is then held for `CLOSE_LINGER` (5 s).
///
/// # The mutation this catches
///
/// A shell that resolves the caller's `close()` future when the connection
/// state is finally dropped — i.e. `CLOSE_LINGER` later. It is a natural
/// implementation (one completion signal, fired at the end) and it is
/// wrong by a factor of twenty against `SHELL_LATENESS_BOUND`. Every other
/// test in this file passes against it, because on the paused clock a 5 s
/// wait is free.
///
/// Asserted from the separating side: **strictly inside**
/// `SHELL_LATENESS_BOUND`, which is far below `CLOSE_LINGER`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s1_close_resolves_promptly_not_at_linger_expiry() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5011);
            let b = Node::spawn(&net, 2, 5012);
            let (ca, _cb) = establish(&a, &b).await;

            let closed_in_time =
                tokio::time::timeout(SHELL_LATENESS_BOUND, ca.close(NO_ERROR, b"")).await;

            assert!(
                closed_in_time.is_ok(),
                "close() resolves once the CLOSE is sealed \
                 (within SHELL_LATENESS_BOUND), not after CLOSE_LINGER"
            );
        })
        .await;
}

/// **The reason is truncated at `CLOSE_REASON_MAX`, and only there.**
///
/// `close()` truncates `reason` at `CLOSE_REASON_MAX`.
///
/// # The mutations this catches
///
/// A cap tested on **one** side only (`LEN` and `LEN − 1` pinned, `LEN + 1`
/// not) lets a mutation that relaxes an exact check to a minimum survive.
/// All three sides are pinned here.
///
/// * `CLOSE_REASON_MAX − 1` and `CLOSE_REASON_MAX` must arrive **whole** —
///   catches an off-by-one that truncates at the boundary.
/// * `CLOSE_REASON_MAX + 1` must arrive as exactly the first
///   `CLOSE_REASON_MAX` bytes — catches "no truncation at all" (which would
///   also break the frame layout) *and* "truncate to something else".
///
/// The reason is a **non-constant** byte pattern rather than a repeated
/// byte, because a build that truncates by writing `CLOSE_REASON_MAX`
/// zeroes, or that reverses the buffer, passes a length-only assertion and
/// a `[0x41; N]` payload alike. The content is asserted, not just the size.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s1_close_reason_is_truncated_at_close_reason_max() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // A byte pattern with period 251 (prime, and coprime with every
            // power of two): no rotation, reversal or zero-fill of it is
            // equal to its own prefix.
            let pattern: Vec<u8> = (0..CLOSE_REASON_MAX + 8).map(|i| (i % 251) as u8).collect();

            for (i, (case, len)) in [
                ("below the cap", CLOSE_REASON_MAX - 1),
                ("exactly at the cap", CLOSE_REASON_MAX),
                ("one over the cap", CLOSE_REASON_MAX + 1),
                ("well over the cap", CLOSE_REASON_MAX + 8),
            ]
            .into_iter()
            .enumerate()
            {
                // Distinct ports per case: two cases sharing an address
                // would put two endpoints on one `Network` slot, and the
                // second establishment would silently talk to the first.
                let port = 5200 + (i as u16) * 10;
                let a = Node::spawn(&net, 1, port);
                let b = Node::spawn(&net, 2, port + 1);
                let (ca, cb) = establish(&a, &b).await;

                let sent = &pattern[..len];
                let expected = &pattern[..len.min(CLOSE_REASON_MAX)];

                let watch = pin!(cb.closed());
                let (lost, ()) = tokio::join!(watch, ca.close(9, sent));

                match lost {
                    ConnectionLost::PeerClosed { code, reason } => {
                        assert_eq!(code, 9, "{case}: the code is not truncated");
                        assert_eq!(
                            reason.len(),
                            expected.len(),
                            "{case}: the reason is truncated at CLOSE_REASON_MAX \
                             ({CLOSE_REASON_MAX}) and nowhere else"
                        );
                        assert_eq!(
                            reason, expected,
                            "{case}: the delivered reason must be the *prefix* of what \
                             was passed, byte for byte"
                        );
                    }
                    other => panic!("{case}: expected PeerClosed, got {other:?}"),
                }
            }
        })
        .await;
}

// ───────────────────────────── teardown ─────────────────────────────────

/// **Dropping the `Endpoint` does not stop the driver.**
///
/// > A live `Connection` handle alone keeps the driver running after the
/// > `Endpoint` is gone.
///
/// This is drop-order sensitive and the opposite of the obvious guess.
///
/// # The mutation this catches, and why the obvious assertion misses it
///
/// The obvious test is `drop(endpoint); assert!(conn.is_established());`.
/// It passes against a **stopped** driver, because the
/// accessors are synchronous reads of a shared cell — a dead driver leaves a
/// stale `true` in that cell and the assertion cannot tell the difference.
/// A *name is not a pin*.
///
/// The separating assertion has to be **wire-observable work performed
/// after the `Endpoint` is gone**: `close()` is sealed, transmitted and
/// arrives, and the peer surfaces `PeerClosed`. A stopped driver seals
/// nothing, and the local side would surface `EndpointDropped`
/// rather than `LocallyClosed`. Both are asserted.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s26_endpoint_drop_alone_does_not_stop_the_driver() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut a = Node::spawn(&net, 1, 5021);
            let b = Node::spawn(&net, 2, 5022);
            let (ca, cb) = establish(&a, &b).await;

            // The whole point of the test.
            a.ep = None;

            assert!(
                ca.is_established(),
                "the driver lives while any handle lives"
            );

            let watch_b = pin!(cb.closed());
            let watch_a = pin!(ca.closed());
            let (lost_b, lost_a, ()) =
                tokio::join!(watch_b, watch_a, ca.close(0x11, b"after the endpoint"));

            assert_eq!(
                lost_b,
                ConnectionLost::PeerClosed {
                    code: 0x11,
                    reason: b"after the endpoint".to_vec(),
                },
                "a CLOSE sealed after the Endpoint was dropped must still reach \
                 the peer — the driver is alive because a Connection handle is"
            );
            assert_eq!(
                lost_a,
                ConnectionLost::LocallyClosed,
                "EndpointDropped here would mean the driver had stopped on the \
                 Endpoint drop, which is exactly what must not happen"
            );
        })
        .await;
}

/// **The driver stops when, and only when, the last handle goes.**
///
/// # The mutation this catches
///
/// Two, and they are opposites — which is why both halves are here:
///
/// * **Teardown on `Endpoint` drop** (the obvious guess):
///   the `LocalSet` completes at the first assertion, which expects it not
///   to.
/// * **A driver that never stops** — a leaked `Rc` cycle between the
///   driver task and the connection state, or a command channel the driver
///   holds a sender for. The second assertion is the only thing in this
///   file that catches it, and "nothing leaks and no task outlives the
///   `LocalSet`" is the property under test.
///
/// `LocalSet` is used as the leak detector because it resolves when every task
/// spawned on it has finished, so
/// "the driver stopped" and "the `LocalSet` completed" are the same fact.
/// Endpoint B is retired **first and completely**, so the surviving task
/// can only be A's driver — otherwise the first assertion would be
/// satisfied by B's driver and would assert nothing about A at all.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s26_last_handle_drop_stops_the_driver() {
    let net = Network::new();
    let mut local = pin!(tokio::task::LocalSet::new());

    let held: Connection = local
        .as_ref()
        .get_ref()
        .run_until(async {
            let mut a = Node::spawn(&net, 1, 5031);
            let mut b = Node::spawn(&net, 2, 5032);
            let (ca, cb) = establish(&a, &b).await;

            // Retire B entirely: its driver must stop, so it cannot
            // confound the assertions below.
            b.ep = None;
            drop(cb);

            // Retire A's Endpoint only. A's Connection is returned and
            // stays alive.
            a.ep = None;
            ca
        })
        .await;

    let still_running = tokio::time::timeout(Duration::from_secs(1), local.as_mut()).await;
    assert!(
        still_running.is_err(),
        "a live Connection alone keeps the driver running after the \
         Endpoint is gone — the LocalSet completed, so the driver stopped early"
    );

    drop(held);

    let stopped = tokio::time::timeout(SHELL_LATENESS_BOUND, local.as_mut()).await;
    assert!(
        stopped.is_ok(),
        "dropping every handle stops the driver — no task may outlive \
         the LocalSet"
    );
}

/// **A `Connecting` *is* a handle.**
///
/// The driver lives while a `Connecting` lives, and dropping the last
/// `Connecting`, with no `Endpoint` and no `Connection` outstanding, stops
/// it. A future that changes protocol state when dropped is a handle; one
/// that does not, is not.
///
/// # The mutation this catches
///
/// A shell that counts only `Endpoint` and `Connection` as handles. The
/// dial is then silently abandoned the instant the application drops the
/// `Endpoint` — the retransmit train stops, the `Connecting` hangs for
/// ever, and nothing anywhere reports it. The first assertion is the only
/// one that sees it.
///
/// The second assertion is its opposite (a driver kept alive for ever by a
/// `Connecting` nobody holds), and both are needed: a build that treats a
/// `Connecting` as an *immortal* handle passes the first alone.
///
/// **If this test fails to compile because `Connecting` borrows the
/// `Endpoint`, that is gap G2 surfacing** — the state described above
/// would then be unreachable from safe Rust, which is a design decision, not
/// something to patch in this test.
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[allow(clippy::async_yields_async)] // yielding a `Connecting`
// without awaiting it IS the state under test.
async fn s26_a_connecting_alone_keeps_the_driver_alive() {
    let net = Network::new();
    let mut local = pin!(tokio::task::LocalSet::new());

    let held = local
        .as_ref()
        .get_ref()
        .run_until(async {
            let mut a = Node::spawn(&net, 1, 5041);
            let dialling = a
                .ep()
                .connect(addr(5042), absent_static(2))
                .expect("connect");
            a.ep = None;
            dialling
        })
        .await;

    let still_running = tokio::time::timeout(Duration::from_secs(1), local.as_mut()).await;
    assert!(
        still_running.is_err(),
        "a Connecting is a handle — the driver must live while it does"
    );

    drop(held);

    let stopped = tokio::time::timeout(SHELL_LATENESS_BOUND, local.as_mut()).await;
    assert!(
        stopped.is_ok(),
        "dropping the last Connecting, with no Endpoint and no Connection \
         outstanding, stops the driver"
    );
}

/// **The last handle to *one* connection,
/// with the `Endpoint` still alive, seals `close(NO_ERROR, "")`.**
///
/// Dropping the last handle to a `Connection` performs
/// `close(NO_ERROR, "")`, the graceful teardown.
///
/// This is one half of gap **G3**. Its partner is
/// `s26_coincident_last_handle_drop_transmits_nothing`, and **neither is
/// meaningful without the other**: a build that never seals a CLOSE on drop
/// passes the partner, and a build that always does passes this one.
/// The two cases differ, so the pair is the test of the rule.
///
/// # The mutation this catches
///
/// A shell that treats every `Connection` drop as the silent coincident case.
/// The peer then waits `DEAD_TIMEOUT` (25 s) after every ordinary drop —
/// exactly the cost CLOSE exists to save.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s26_last_connection_drop_with_endpoint_alive_closes_gracefully() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5051);
            let b = Node::spawn(&net, 2, 5052);
            let (ca, cb) = establish(&a, &b).await;

            // A's Endpoint stays alive, so this is *not* the coincident
            // case with its silent rule.
            drop(ca);

            let lost = tokio::time::timeout(SHELL_LATENESS_BOUND, cb.closed())
                .await
                .expect(
                    "dropping the last Connection handle performs \
                     close(NO_ERROR, \"\"), so the peer learns at once rather than \
                     at DEAD_TIMEOUT",
                );

            assert_eq!(
                lost,
                ConnectionLost::PeerClosed {
                    code: NO_ERROR,
                    reason: Vec::new(),
                },
                "the drop is close(NO_ERROR, \"\")"
            );
        })
        .await;
}

/// **The coincident last-handle drop transmits nothing.**
///
/// Dropping the last `Connection` **when it is also the last handle in the
/// process** is both a connection drop and an endpoint drop, and the
/// endpoint-dropped rule governs: **no CLOSE is sealed.**
///
/// # The mutation this catches
///
/// The reading that looks correct: `Connection::drop` always performs
/// `close(NO_ERROR, "")`. A synchronous `Drop` cannot await the driver, so
/// a build that tries anyway either blocks, panics, or — most likely —
/// posts a command the stopping driver never processes. This test says the
/// peer must observe **`TimedOut`**, not `PeerClosed`, and the two are
/// distinguishable in one assertion.
///
/// The assertion is two-sided in time as well as in variant:
///
/// * nothing arrives at the peer well before `DEAD_TIMEOUT` — a sealed
///   CLOSE would arrive within `SHELL_LATENESS_BOUND`, so the 1 s window is
///   four times over-generous and still decisive;
/// * the death does arrive, as `TimedOut`, by `DEAD_TIMEOUT` — without
///   which the test would pass on a build where the peer never learns
///   anything at all.
///
/// A byte-level cross-check accompanies it: `sent_count` must not grow
/// after the drop. That is "transmitted: nothing" read literally,
/// and it catches a CLOSE that is emitted but lost or misrouted, which the
/// variant assertion alone would score as a pass.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s26_coincident_last_handle_drop_transmits_nothing() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut a = Node::spawn(&net, 1, 5061);
            let b = Node::spawn(&net, 2, 5062);
            let (ca, cb) = establish(&a, &b).await;

            let mut watch = pin!(cb.closed());

            let before = sent_count(&tap, a.addr);

            // Every handle in the process that belongs to A, at once.
            a.ep = None;
            drop(ca);

            let early = tokio::time::timeout(Duration::from_secs(1), watch.as_mut()).await;
            assert!(
                early.is_err(),
                "the coincident drop seals no CLOSE, so the peer must learn \
                 nothing here — it observed {early:?}"
            );
            assert_eq!(sent_count(&tap, a.addr), before, "Transmitted = nothing");

            let lost = tokio::time::timeout(DEAD_TIMEOUT, watch.as_mut())
                .await
                .expect(
                    "the peer's cost is bounded at DEAD_TIMEOUT, which that \
                         row accepts — it must actually fire",
                );
            assert_eq!(
                lost,
                ConnectionLost::TimedOut,
                "the peer's view is liveness, ≤ 25 s"
            );
        })
        .await;
}

// ──────────────────────────── closed() ─────────────────────────────────

/// **`closed()` resolves with no verb in flight: `PeerClosed`.**
///
/// Park a task on `closed()` and nothing else — **no `read`, no
/// `recv_message`, no send** — and drive each teardown case in turn,
/// **without the application ever calling a verb**. A surface that reports
/// death only through verbs would hang for ever here.
///
/// # The mutation this catches
///
/// A shell that latches the death only while some other verb is being
/// polled — i.e. one that folds `ConnEvent::Closed` handling into the
/// data-path wakeup instead of into a standalone latch. Such a surface could
/// tell an application nothing except as the return value of a verb it
/// happened to be inside at the time, and the mobile idle case is the one
/// that matters. The parked task here
/// **owns the `Connection` and awaits nothing else**, which is the only
/// shape that distinguishes them.
///
/// It is a *spawned* task rather than a `join!` arm so that "parked, with
/// nothing else in flight" is literal: the task's whole body is the await.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s27_closed_resolves_with_no_verb_in_flight_peer_closed() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5071);
            let b = Node::spawn(&net, 2, 5072);
            let (ca, cb) = establish(&a, &b).await;

            let parked = tokio::task::spawn_local(async move { cb.closed().await });

            ca.close(0x77, b"row: PeerClosed").await;

            let lost = tokio::time::timeout(SHELL_LATENESS_BOUND, parked)
                .await
                .expect("the parked closed() never resolved")
                .expect("the parked task panicked");

            assert_eq!(
                lost,
                ConnectionLost::PeerClosed {
                    code: 0x77,
                    reason: b"row: PeerClosed".to_vec(),
                }
            );
        })
        .await;
}

/// **`closed()` resolves with no verb in flight: `LocallyClosed`.**
///
/// The case most easily got wrong: a
/// shell can plausibly treat `close()` as "the caller already knows" and
/// never latch anything, so a *different* task watching the same connection
/// learns nothing. `LocallyClosed` is the local surface of that case, and
/// `closed()` is awaitable for whatever reason, **every** teardown case
/// included.
///
/// # The mutation this catches
///
/// `closed()` latched only on the *inbound* paths (peer CLOSE, liveness,
/// replacement). The watcher hangs for ever, and every other test in this
/// file still passes.
///
/// The watcher is a separate spawned task holding an `Rc<Connection>`, so
/// the closer and the watcher are demonstrably different call sites.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s27_closed_resolves_with_no_verb_in_flight_locally_closed() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5081);
            let b = Node::spawn(&net, 2, 5082);
            let (ca, _cb) = establish(&a, &b).await;
            let ca = Rc::new(ca);

            let parked = tokio::task::spawn_local({
                let watched = Rc::clone(&ca);
                async move { watched.closed().await }
            });

            ca.close(0x33, b"row: LocallyClosed").await;

            let lost = tokio::time::timeout(SHELL_LATENESS_BOUND, parked)
                .await
                .expect("a watcher that is not the closer never learned of the close")
                .expect("the parked task panicked");

            assert_eq!(lost, ConnectionLost::LocallyClosed);
        })
        .await;
}

/// **`closed()` resolves with no verb in flight: `TimedOut`.**
///
/// The liveness case (SE-5): 25 s without an authenticated fresh receive.
///
/// # The mutation this catches
///
/// Two, and the assertion is two-sided for that reason:
///
/// * **A liveness deadline that is not `DEAD_TIMEOUT`** — most plausibly
///   `KEEPALIVE_TIMEOUT` (10 s), which is the other timer and the
///   easy one to reach for. Caught only by the "still pending at
///   `DEAD_TIMEOUT − 1 s`" half.
/// * **A liveness timer the shell never arms** — the connection simply
///   never dies. Caught only by the other half.
///
/// The peer is retired by dropping **every** A handle, which (see the coincident-drop
/// test) transmits nothing. That makes the silence genuine rather than a peer
/// that closed politely: if the implementation *did* seal a CLOSE here,
/// this test fails with `PeerClosed`, which is a useful cross-check on
/// `s26_coincident_last_handle_drop_transmits_nothing`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s27_closed_resolves_with_no_verb_in_flight_timed_out() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut a = Node::spawn(&net, 1, 5091);
            let b = Node::spawn(&net, 2, 5092);
            let (ca, cb) = establish(&a, &b).await;

            let mut watch = pin!(cb.closed());

            a.ep = None;
            drop(ca);

            let early =
                tokio::time::timeout(DEAD_TIMEOUT - Duration::from_secs(1), watch.as_mut()).await;
            assert!(
                early.is_err(),
                "liveness fires at DEAD_TIMEOUT (25 s), not at \
                 KEEPALIVE_TIMEOUT (10 s) — it resolved early with {early:?}"
            );

            let lost = tokio::time::timeout(
                Duration::from_secs(1) + SHELL_LATENESS_BOUND,
                watch.as_mut(),
            )
            .await
            .expect("the liveness timer must fire at DEAD_TIMEOUT");

            assert_eq!(
                lost,
                ConnectionLost::TimedOut,
                "the liveness case surfaces TimedOut"
            );
        })
        .await;
}

/// **`closed()` is a latch, not a queue.**
///
/// It is a **latched** signal, not a queue: cancel-safe, awaitable
/// concurrently from any number of tasks, and after death it resolves
/// immediately and for ever.
///
/// # The mutations this catches, and which assertion catches which
///
/// Three broken versions are plausible. The obvious test — "`closed()` resolves
/// with `PeerClosed`" — passes against **all three**.
///
/// | Broken version | Caught by |
/// |---|---|
/// | `oneshot` (resolves once; a second `closed()` hangs) | (1) three concurrent futures, and (3) |
/// | `Notify` (a `closed()` created *after* the death never fires) | (2) |
/// | bounded broadcast (a late subscriber misses it) | (2) |
/// | a latch consumed by its first poller | (3) |
///
/// Assertion (2) is a **single poll**, not a timeout: "resolves
/// immediately" is a statement about the first poll, and a timeout would
/// pass against an implementation that resolves on the next driver tick —
/// which is precisely what a `Notify` woken by an unrelated event does.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s27_closed_is_latched_and_concurrent() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5101);
            let b = Node::spawn(&net, 2, 5102);
            let (ca, cb) = establish(&a, &b).await;

            let expected = ConnectionLost::PeerClosed {
                code: 0x55,
                reason: b"latched".to_vec(),
            };

            // (3), first half — a closed() future created before the death,
            // polled, and then dropped. It must claim nothing.
            {
                let mut abandoned = pin!(cb.closed());
                assert!(
                    poll_once(abandoned.as_mut()).await.is_pending(),
                    "closed() must not resolve on a live connection: \
                     \"on a healthy connection it never resolves\""
                );
            }

            // (1) — three concurrent futures, all resolving with the same
            // value. A oneshot satisfies at most one of them.
            let w1 = pin!(cb.closed());
            let w2 = pin!(cb.closed());
            let w3 = pin!(cb.closed());
            let (r1, r2, r3, ()) = tokio::join!(w1, w2, w3, ca.close(0x55, b"latched"));

            assert_eq!(r1, expected, "concurrent closed() #1");
            assert_eq!(r2, expected, "concurrent closed() #2");
            assert_eq!(r3, expected, "concurrent closed() #3");

            // (2) + (3), second half — a closed() created *after* the death
            // resolves on its FIRST poll, and the abandoned future above
            // consumed nothing.
            let mut late = pin!(cb.closed());
            match poll_once(late.as_mut()).await {
                Poll::Ready(v) => assert_eq!(
                    v, expected,
                    "a closed() created after the death must resolve with the same value"
                ),
                Poll::Pending => panic!(
                    "\"after death it resolves immediately and for ever\" — this \
                     one was Pending on its first poll, which is what a Notify or a \
                     bounded broadcast does"
                ),
            }

            // And once more, to pin "for ever" rather than "twice".
            let mut again = pin!(cb.closed());
            assert!(
                matches!(poll_once(again.as_mut()).await, Poll::Ready(_)),
                "the latch must not be consumed by a reader"
            );
        })
        .await;
}

// ──────────────────────────── redial ───────────────────────────────────

/// **Give up on a dial and immediately redial.**
///
/// Dial a peer that never answers, drop the `Connecting` at *t* = 5 s
/// (**through `tokio::time::timeout`, so the test is the idiom**); an
/// **immediate** `connect()` to the same static returns `Ok` rather than
/// `ConnectError::AlreadyConnected`, **with no advance of the clock between
/// the drop and the redial**, which is what pins the cancellation ahead of
/// the next endpoint verb.
///
/// This is a **MUST**: an implementation MUST order the cancellation ahead
/// of any endpoint verb the application issues after the drop returns, so
/// an immediate redial cannot observe the corpse.
///
/// # The mutation this catches — and why the clock must not advance
///
/// The broken version is the natural one: `Connecting::drop` sets a flag,
/// or posts a command, that the driver notices **when next scheduled**. On
/// a paused clock with no `.await` between the drop and the redial, the
/// driver is never scheduled in that gap — so the flag build reads the
/// static as still PENDING and returns `AlreadyConnected`, while a
/// build that writes a synchronous shared cell reads what `Drop` just wrote
/// and returns `Ok`.
///
/// Insert a single `yield_now().await` between the two lines and this test
/// stops distinguishing them. That is why the gap is specified, and
/// why there is no `await` between the `assert!` and the `connect()` below.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s29_cancel_then_immediate_redial() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5111);
            let ghost = (addr(5112), absent_static(2));

            let dial = a.ep().connect(ghost.0, ghost.1).expect("first dial");

            // The idiom every consumer writes. The `Connecting` is owned by
            // the `Timeout`, so it is dropped as this statement completes.
            let cancelled = tokio::time::timeout(Duration::from_secs(5), dial).await;
            assert!(
                cancelled.is_err(),
                "the peer never answers, so the 5 s timeout must elapse"
            );

            // ── NO await, NO clock advance, between the two ─────────
            let redial = a.ep().connect(ghost.0, ghost.1);

            assert!(
                redial.is_ok(),
                "the cancellation (a MUST) is ordered ahead of the next \
                 endpoint verb, so an immediate redial cannot observe the corpse. \
                 Got {:?}",
                redial.err()
            );
        })
        .await;
}

/// **The cancelled retransmit train actually stops.**
///
/// Dropping a `Connecting` **cancels the outbound attempt immediately**: the
/// retransmit train stops, the pending entry and its pending-index entry
/// are dropped, and **nothing is transmitted**.
///
/// # The mutation this catches, and the degenerate version to avoid
///
/// "No msg1 was observed in the next instant" is the degenerate version and
/// passes on a train that is merely between retransmits. The
/// window here is **six** `RETRANSMIT_BASE` intervals, so a live train
/// would emit five or six further initiations into it.
///
/// This test deliberately does **not** redial: a redial transmits, and
/// folding the two assertions into one test would let the redial's own
/// msg1 mask a train that never stopped.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s29_cancelled_train_transmits_nothing_further() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5121);
            // A bound peer that never calls accept(): the initiations are
            // carried and parked, so the tap counts a real train.
            let b = Node::spawn(&net, 2, 5122);

            let dial = a.ep().connect(b.addr, b.pk).expect("dial");
            let cancelled = tokio::time::timeout(Duration::from_secs(5), dial).await;
            assert!(cancelled.is_err());

            let at_cancel = msg1_count(&tap, b.addr);
            assert!(
                at_cancel >= 1,
                "the train must have run before the cancel, or this test asserts \
                 nothing about stopping it"
            );

            tokio::time::sleep(RETRANSMIT_BASE * 6).await;

            assert_eq!(
                msg1_count(&tap, b.addr),
                at_cancel,
                "the retransmit train is stopped, not merely unobserved"
            );
            assert_eq!(
                sent_count(&tap, a.addr),
                at_cancel,
                "\"Nothing is transmitted\" — not a CLOSE, not anything"
            );
        })
        .await;
}

/// **After a cancel the static routes as unknown.**
///
/// An initiation arriving from that peer after a cancelled dial takes the
/// ordinary staged-accept path. A cancelled attempt leaves **no** pending
/// entry anywhere the tie-break can consult: all three readers of "is this
/// static pending?" read the same pending tables the cancellation empties.
///
/// # The mutation this catches
///
/// A `Connecting::drop` that stops the retransmit train (so
/// `s29_cancelled_train_transmits_nothing_further` passes) but leaves the
/// pending entry in the pending table — a plausible split, since the timer
/// and the table are separate structures.
///
/// The assertion is written on the outcome (`Ok`, never `Stale`): a leaked
/// pending sends the accept down the pending branch, where the tie-break
/// may fail it with `Stale`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s29_after_cancel_the_static_routes_as_none() {
    let net = Network::new();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5131);
            let b = Node::spawn(&net, 2, 5132);

            // A dials B; B never accepts; A gives up through the idiom.
            let dial = a.ep().connect(b.addr, b.pk).expect("dial");
            let cancelled = tokio::time::timeout(Duration::from_secs(5), dial).await;
            assert!(cancelled.is_err());

            // Now B dials A. A's static for B must be NONE.
            let dial_back = b.ep().connect(a.addr, a.pk).expect("B dials A");
            let accept_side = async {
                let intro = a.ep().accept().await.expect("accept queue closed");
                let claimed = intro.read_identity().await.expect("read_identity");
                let proven = claimed.authenticate().await.expect("authenticate");
                proven.accept().await
            };

            let (connected, accepted) = tokio::join!(dial_back, accept_side);

            match accepted {
                Ok(conn) => assert_eq!(
                    conn.remote_static().as_ref(),
                    b.pk.as_ref(),
                    "the accepted connection is the peer that dialled us"
                ),
                Err(AcceptError::Stale) => panic!(
                    "a cancelled attempt leaves no PENDING entry — Stale here \
                     means the pending survived the drop and the accept took the pending branch"
                ),
                Err(other) => panic!("unexpected accept failure: {other:?}"),
            }

            assert!(
                connected.is_ok(),
                "the peer's own Connecting must resolve: {:?}",
                connected.err()
            );
        })
        .await;
}

/// **A retry loop replaces rather than accumulates (initiator half).**
///
/// Dial → cancel → redial, repeated, leaves the responder with exactly
/// **one** connection per cycle, not a growing set of half-open sessions.
///
/// # What this test covers, and what it does not (gap G4)
///
/// The **responder** half of that criterion — one connection per cycle, one
/// `ConnectionLost::Replaced`, 4 DH per cycle — is **not asserted here**; it
/// is the replacement path.
///
/// The **initiator** half is fully reachable and is what is asserted here,
/// and it is the half that carries the word *accumulates*: after N cancelled
/// dials, exactly **one** retransmit train may be running.
///
/// # The mutation this catches
///
/// A `Connecting::drop` that releases the *static* (so
/// `s29_cancel_then_immediate_redial` passes) but leaves the retransmit
/// timer armed. Each cycle then adds a train, and the endpoint quietly
/// becomes an N-fold initiation source against one peer, the amplification
/// concern arrived at from the application's side.
///
/// The bound separates the two decisively: over six `RETRANSMIT_BASE`
/// intervals one train emits 5–6 initiations, while five accumulated trains
/// emit roughly 28.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn s29_retry_loop_replaces_rather_than_accumulates() {
    let net = Network::new();
    let tap = net.tap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let a = Node::spawn(&net, 1, 5141);
            let b = Node::spawn(&net, 2, 5142);

            const CYCLES: usize = 4;
            for cycle in 0..CYCLES {
                let dial = a
                    .ep()
                    .connect(b.addr, b.pk)
                    .unwrap_or_else(|e| panic!("cycle {cycle}: redial refused with {e:?}"));
                let cancelled = tokio::time::timeout(Duration::from_secs(5), dial).await;
                assert!(cancelled.is_err(), "cycle {cycle}: the peer never answers");
            }

            // One final attempt, left running: exactly one train may exist.
            let survivor = a.ep().connect(b.addr, b.pk).expect("final dial");
            let mut survivor = pin!(survivor);

            let before = msg1_count(&tap, b.addr);
            tokio::time::sleep(RETRANSMIT_BASE * 6).await;
            let delta = msg1_count(&tap, b.addr) - before;

            assert!(
                (3..=9).contains(&delta),
                "a retry loop replaces rather than accumulates. Over six \
                 RETRANSMIT_BASE intervals ONE train emits 5–6 initiations; \
                 {CYCLES} accumulated trains would emit roughly {}. Observed {delta}",
                (CYCLES + 1) * 6
            );

            // The survivor is still a live attempt, not a corpse.
            assert!(
                poll_once(survivor.as_mut()).await.is_pending(),
                "the surviving dial must still be in flight"
            );
        })
        .await;
}
