//! **The §6.4 re-home walk at the shell seam — story level, slice 1.**
//!
//! Written blind, by the test author, from `CONTRACT-rehome-walk-v2.txt`
//! (Part 1, W0–W15; Part 8.2, R1–R13; Part 9, slice 1) and `SPEC.md` §6.4,
//! against the public shell API at `abeb28d`. The implementation was not
//! read (working rule 6).
//!
//! | Story | What it pins |
//! |---|---|
//! | **R1** | a decision spanning one retransmit converges (M2 removed) |
//! | **R2** | spanning two retransmits: the RESP answers the newest (one in-place-refreshed entry) |
//! | **R4** | a NAT rebind twice during the decision: the newest port wins (DECIDED 7.2) |
//! | **R5** | a *fast* decision that straddles a retransmit converges (M4 removed) |
//! | **R6** | the sequential human-per-prompt application converges in one prompt |
//! | **R7** | the queued application: Stale on the older handle, Ok on the newest (DECIDED 7.3) |
//! | **R8** | the fast path is unchanged (the control: green at `abeb28d`) |
//! | **R9** | a NAT neighbour behind the same IP changes nothing but one DH (DECIDED 7.1/7.2, PROVISIONAL Q4(b), Q9(b)) |
//! | **R10** | one spoofed rubbish datagram cannot deny the accept (DECIDED 7.1) |
//! | **R11** | a reordering wire converges under ruling 252's loop; the same-address overwrite is the accepted residual |
//! | **R13** | a READ keyless claim of the peer cannot deny the accept (PROVISIONAL Q13(a)) |
//!
//! **Not here, deliberately:** R2's three-retransmit case, R3, R6 at
//! `T = 16 s` and R12 need the husk (contract Part 2), which is slice 2.
//!
//! # Labels
//!
//! Every assertion message starts with the label of the clause it pins:
//! `RATIFIED` (SPEC.md or a ratified ruling), `DECIDED 7.x` (one of the
//! maintainer's four answers of 2026-12-07), `PROVISIONAL Qn` (a default the
//! maintainer has not ruled on — a different answer edits those lines and
//! nothing else), `TODAY` (`abeb28d` behaviour no ratified text states), or
//! `RESIDUAL` (a documented Ok-but-dead outcome, pinned so that changing it
//! needs a ruling). `fixture:` marks a precondition of the scenario, not a
//! property of the code. A test whose **central** assertion is PROVISIONAL
//! ends its name in `_provisional_qn`.
//!
//! # Paused clock, never a sleep (§16.10)
//!
//! Every test runs on `start_paused`. `sleep_until` appears only as a clock
//! advance to an instant the test names (a human's decision time); every
//! await that waits on a packet is under [`within`], so a lost packet fails
//! with a named message after a bounded amount of *virtual* time instead of
//! hanging.
//!
//! # Observation
//!
//! `Network::tap` stamps nothing with a time and does **not** record a send
//! blackholed by `block_path` (testutil `send_to` returns before its tap
//! step). Each endpoint here therefore rides a [`StampedWire`] that records
//! every *attempted* send with its virtual [`Instant`]: retransmit instants
//! vary with the seed (5.0–5.333 s apart) and are read from this log, never
//! hard-coded.
//!
//! # Red at `abeb28d`, by design
//!
//! The stories that pin the walk fail at `abeb28d` (the RESP answers the
//! retired msg1 #0, the dial never resolves, or the accept call spends 2 DH
//! where the walk spends more). The stories that pin what the walk must
//! *not* change (R8, the outcome halves of R9, R10, R13, and the fixture
//! test) are green there. Each test's doc names the broken build(s) it
//! separates (working rule 9).

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use cryptoxide::hashing::blake2b::Blake2b;
use slither::config::Config;
use slither::error::{AcceptError, AuthError, ConnectError, ConnectionLost, IntroError};
use slither::identity::Identity;
use slither::shell::wire::Wire;
use slither::shell::{Claimed, Proven};
use slither::testutil::{
    CountingIdentity, DhCounter, FlakyPolicy, FlakyWire, Network, TestConnection, TestEndpoint,
    TestIdentity, TestIntro, TestPublicKey, local, settle,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

// ══════════════════════════════════════════════════════════════════════
// Timing literals (ruling 271's lesson: a pin written in terms of the
// constant drifts with it, so these are the ratified values as literals)
// ══════════════════════════════════════════════════════════════════════

/// Virtual-time budget for anything that must resolve. Costs nothing when
/// the future resolves; costs exactly this much virtual time when it does
/// not, and then the test fails with a named message.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest gap between two of A's msg1s: §5.5's 5 s base plus at most
/// 333 ms of jitter, with a margin. Used only to bound a wait.
const RETRANSMIT_WAIT: Duration = Duration::from_secs(6);

/// §5.5's retransmit base: no retransmit lands earlier than this after the
/// previous msg1. Used only for preconditions.
const RETRANSMIT_MIN: Duration = Duration::from_secs(5);

/// `INTRO_TTL` (§6.3), as a literal. Slice 1 has no husk, so every accept
/// here must land inside it; asserted as a precondition.
const INTRO_TTL: Duration = Duration::from_secs(15);

/// `HANDSHAKE_GIVEUP` (§5.5), as a literal.
const GIVEUP: Duration = Duration::from_secs(90);

/// "20 ms after r_n" — the contract's offset for an accept just after a
/// retransmit.
const JUST_AFTER: Duration = Duration::from_millis(20);

/// Seeds for the single-flow stories: retransmit jitter is drawn from the
/// dialler's seeded RNG, so each seed is a different retransmit schedule.
const SEEDS: [u64; 3] = [0x5EED_0001, 0x5EED_0002, 0x5EED_0003];

// ══════════════════════════════════════════════════════════════════════
// Wire layout (§3.2, §3.3; reference suite = P-256, ruling 64: LE)
// ══════════════════════════════════════════════════════════════════════

const PKT_INIT: u8 = 0x01;
const PKT_RESP: u8 = 0x02;
const INIT_LEN: usize = 196;
const RESP_LEN: usize = 107;
const INIT_HEADER: usize = 6;
/// SEC1-uncompressed P-256 ephemeral.
const EPHEMERAL_LEN: usize = 65;
/// The encrypted static: 65 + a 16-byte tag.
const ENC_STATIC_LEN: usize = 81;
const MAC1_LEN: usize = 16;
const MAC1_LABEL: &[u8] = b"slither mac1";

fn init_sender_index(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[2..6].try_into().expect("init header"))
}

fn resp_receiver_index(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[6..10].try_into().expect("resp header"))
}

/// §4.1's mac1, recomputed in the test: `BLAKE2b-256(label ‖ static)` as
/// the key, keyed `BLAKE2b-128` over every byte before the tag. The one raw
/// primitive slither itself uses (CLAUDE.md), from the same crate.
fn mac1(recipient: &TestPublicKey, preimage: &[u8]) -> [u8; MAC1_LEN] {
    let key: [u8; 32] = Blake2b::<256>::new()
        .update(MAC1_LABEL)
        .update(recipient.as_ref())
        .finalize();
    let mut tag = [0u8; MAC1_LEN];
    Blake2b::<128>::new_keyed(&key)
        .update(preimage)
        .finalize_at(&mut tag);
    tag
}

/// Rewrite `sender_index` and re-seal mac1 for `recipient`.
fn reseal(mut bytes: Vec<u8>, recipient: &TestPublicKey, sender_index: u32) -> Vec<u8> {
    bytes[2..6].copy_from_slice(&sender_index.to_le_bytes());
    let tag = mac1(recipient, &bytes[..INIT_LEN - MAC1_LEN]);
    bytes[INIT_LEN - MAC1_LEN..].copy_from_slice(&tag);
    bytes
}

/// A mac1-valid initiation that **fails at `es`**: a genuine msg1 with one
/// byte of its *encrypted static* flipped. Its ephemeral is a valid point,
/// so `es` is a real DH (1 DH), and the static's AEAD then fails — no
/// claim. (A filler-byte forgery is not used: on P-256 its "ephemeral" is
/// not a valid SEC1 point and may be refused before any DH, which would
/// make W13's "1 es on the garbage" figure construction-dependent.)
fn fails_at_es(genuine: &[u8], recipient: &TestPublicKey, sender_index: u32) -> Vec<u8> {
    let mut bytes = genuine.to_vec();
    bytes[INIT_HEADER + EPHEMERAL_LEN + 10] ^= 0x01;
    reseal(bytes, recipient, sender_index)
}

/// A mac1-valid initiation that **claims the genuine sender's static** and
/// fails its tail: a genuine msg1 with one byte of the encrypted *payload*
/// flipped (contract C-S2's construction). `read_identity()` on it returns
/// the genuine static; `authenticate()` fails `HandshakeFailed`.
fn claims_with_broken_tail(
    genuine: &[u8],
    recipient: &TestPublicKey,
    sender_index: u32,
) -> Vec<u8> {
    let mut bytes = genuine.to_vec();
    bytes[INIT_HEADER + EPHEMERAL_LEN + ENC_STATIC_LEN + 3] ^= 0x01;
    reseal(bytes, recipient, sender_index)
}

// ══════════════════════════════════════════════════════════════════════
// The stamped send log
// ══════════════════════════════════════════════════════════════════════

/// One attempted send, stamped with its virtual instant.
#[derive(Clone, Debug)]
struct Sent {
    at: Instant,
    src: SocketAddr,
    dst: SocketAddr,
    bytes: Vec<u8>,
}

impl Sent {
    fn is_init(&self) -> bool {
        self.bytes.len() == INIT_LEN && self.bytes[0] == PKT_INIT
    }

    fn is_resp(&self) -> bool {
        self.bytes.len() == RESP_LEN && self.bytes[0] == PKT_RESP
    }
}

/// Every attempted send on every [`StampedWire`] of one world.
#[derive(Clone)]
struct Log {
    sent: Rc<RefCell<Vec<Sent>>>,
    tick: Rc<watch::Sender<u64>>,
}

impl Log {
    fn new() -> Log {
        let (tick, _) = watch::channel(0);
        Log {
            sent: Rc::new(RefCell::new(Vec::new())),
            tick: Rc::new(tick),
        }
    }

    fn record(&self, sent: Sent) {
        self.sent.borrow_mut().push(sent);
        self.tick.send_modify(|n| *n += 1);
    }

    /// Every HandshakeInit sent to `to`, in send order.
    fn inits_to(&self, to: SocketAddr) -> Vec<Sent> {
        self.sent
            .borrow()
            .iter()
            .filter(|s| s.dst == to && s.is_init())
            .cloned()
            .collect()
    }

    /// Every HandshakeInit sent from exactly `from`, in send order.
    fn inits_from(&self, from: SocketAddr) -> Vec<Sent> {
        self.sent
            .borrow()
            .iter()
            .filter(|s| s.src == from && s.is_init())
            .cloned()
            .collect()
    }

    /// Every HandshakeResp sent from `from`, in send order.
    fn resps_from(&self, from: SocketAddr) -> Vec<Sent> {
        self.sent
            .borrow()
            .iter()
            .filter(|s| s.src == from && s.is_resp())
            .cloned()
            .collect()
    }

    /// Wait (in virtual time, at most `budget`) until the `n`-th (0-based)
    /// HandshakeInit addressed to `to` has been sent, and return it.
    async fn nth_init_to(&self, to: SocketAddr, n: usize, budget: Duration) -> Sent {
        let mut rx = self.tick.subscribe();
        let what = format!("fixture: msg1 #{n} to {to}");
        within(budget, &what, async {
            rx.wait_for(|_| self.inits_to(to).len() > n)
                .await
                .map(|_| ())
                .expect("the log outlives the wait");
        })
        .await;
        self.inits_to(to)[n].clone()
    }

    /// Which msg1 (by send order) carried `sender_index`, for diagnostics.
    fn which_init(&self, sender_index: u32) -> String {
        let all: Vec<Sent> = self
            .sent
            .borrow()
            .iter()
            .filter(|s| s.is_init())
            .cloned()
            .collect();
        match all
            .iter()
            .position(|s| init_sender_index(&s.bytes) == sender_index)
        {
            Some(i) => format!(
                "the logged msg1 #{i} overall (sent from {} at {:?})",
                all[i].src, all[i].at
            ),
            None => "no logged msg1 (an injected one?)".to_owned(),
        }
    }
}

/// A [`FlakyWire`] that stamps every attempted send into a [`Log`] before
/// handing it to the fabric — so a blackholed or dropped send is still
/// observed, with its virtual instant.
struct StampedWire {
    inner: Rc<FlakyWire>,
    log: Log,
}

impl Wire for StampedWire {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.log.record(Sent {
            at: Instant::now(),
            src: self.inner.local_addr(),
            dst: addr,
            bytes: buf.to_vec(),
        });
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

// ══════════════════════════════════════════════════════════════════════
// Nodes and worlds
// ══════════════════════════════════════════════════════════════════════

/// `10.0.host.1:port`. The same `host` with two ports is the same IPv4
/// address, i.e. the same §6.3 source key (DECIDED 7.2's "the chain's
/// source").
fn at(host: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, host, 1)), port)
}

struct Node {
    ep: TestEndpoint,
    pk: TestPublicKey,
    wire: Rc<FlakyWire>,
    dhs: DhCounter,
}

impl Node {
    /// Must be called inside a `LocalSet` (§16.3: `spawn_local`).
    fn spawn(net: &Network, log: &Log, key: u8, seed: u64, addr: SocketAddr) -> Node {
        let wire = Rc::new(net.wire(addr));
        let id: TestIdentity = CountingIdentity::seeded([key; 32]);
        let pk = *Identity::public_static(&id);
        let dhs = id.counter();
        let mut rng_seed = [key ^ 0xFF; 32];
        rng_seed[..8].copy_from_slice(&seed.to_le_bytes());
        let ep = TestEndpoint::builder()
            .identity(id)
            .wire(StampedWire {
                inner: Rc::clone(&wire),
                log: log.clone(),
            })
            .config(Config::new())
            .rng_seed(rng_seed)
            .build();
        Node { ep, pk, wire, dhs }
    }

    /// Where this node is **now** (follows a rebind).
    fn addr(&self) -> SocketAddr {
        self.wire.local_addr()
    }
}

/// A dials, B answers; C (when spawned) shares A's IP on another port.
struct World {
    net: Network,
    log: Log,
    a: Node,
    b: Node,
}

impl World {
    fn new(seed: u64) -> World {
        let net = Network::seeded(seed);
        let log = Log::new();
        let a = Node::spawn(&net, &log, 0xA1, seed, at(1, 4001));
        let b = Node::spawn(&net, &log, 0xB2, seed, at(2, 4002));
        World { net, log, a, b }
    }

    /// A second dialler **behind A's IP** (same source key), another port.
    fn spawn_c(&self, seed: u64) -> Node {
        Node::spawn(&self.net, &self.log, 0xC3, seed, at(1, 4003))
    }
}

// ══════════════════════════════════════════════════════════════════════
// Verbs, each under a virtual-time budget
// ══════════════════════════════════════════════════════════════════════

/// `f`, or a named panic after `budget` of virtual time.
async fn within<F: Future>(budget: Duration, what: &str, f: F) -> F::Output {
    match tokio::time::timeout(budget, f).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still pending after {budget:?} of virtual time"),
    }
}

/// Poll `f` exactly once; `None` if it is pending.
fn poll_once<F: Future>(f: F) -> Option<F::Output> {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

type DialOutcome = (Instant, Result<TestConnection, ConnectError>);

/// Start a dial; the task records the virtual instant it resolves at.
fn dial(from: &Node, to: &Node) -> JoinHandle<DialOutcome> {
    let connecting = from.ep.connect(to.addr(), to.pk).expect("connect");
    tokio::task::spawn_local(async move {
        let outcome = connecting.await;
        (Instant::now(), outcome)
    })
}

async fn dial_resolves(
    dial: &mut JoinHandle<DialOutcome>,
    budget: Duration,
    what: &str,
) -> (Instant, TestConnection) {
    let (t, outcome) = within(budget, what, &mut *dial)
        .await
        .expect("the dial task does not panic");
    match outcome {
        Ok(conn) => (t, conn),
        Err(e) => panic!("{what}: the dial failed with {e:?} at {t:?}"),
    }
}

async fn next_intro(b: &Node, what: &str) -> TestIntro {
    within(PATIENCE, what, b.ep.accept())
        .await
        .unwrap_or_else(|| panic!("{what}: the endpoint stopped"))
}

async fn read(intro: TestIntro, what: &str) -> Claimed<TestIdentity> {
    within(PATIENCE, what, intro.read_identity())
        .await
        .unwrap_or_else(|e| panic!("{what}: read_identity failed: {e:?}"))
}

async fn authenticate(claimed: Claimed<TestIdentity>, what: &str) -> Proven<TestIdentity> {
    within(PATIENCE, what, claimed.authenticate())
        .await
        .unwrap_or_else(|e| panic!("{what}: authenticate failed: {e:?}"))
}

/// Pull the next Intro, check it came from `from`, and ladder it to Proven
/// (2 DH: `es`, then `ss`).
async fn ladder(b: &Node, from: SocketAddr, what: &str) -> Proven<TestIdentity> {
    let intro = next_intro(b, what).await;
    assert_eq!(intro.source(), from, "fixture: {what}: the Intro's source");
    let claimed = read(intro, what).await;
    authenticate(claimed, what).await
}

/// Both directions of one reliable message, and §16.2's shared SessionId:
/// "A installed the session B accepted", observed.
async fn exchange(ca: &TestConnection, cb: &TestConnection, what: &str) {
    assert_eq!(
        ca.session_id(),
        cb.session_id(),
        "RATIFIED (ruling 89): {what}: both ends hold the same session"
    );
    within(PATIENCE, what, ca.send_message(b"from the dialler"))
        .await
        .expect("A sends");
    let got = within(PATIENCE, what, cb.recv_message())
        .await
        .expect("B receives");
    assert_eq!(got, b"from the dialler", "{what}: A -> B");
    within(PATIENCE, what, cb.send_message(b"from the responder"))
        .await
        .expect("B sends");
    let got = within(PATIENCE, what, ca.recv_message())
        .await
        .expect("A receives");
    assert_eq!(got, b"from the responder", "{what}: B -> A");
}

struct Converged {
    conn_a: TestConnection,
    conn_b: TestConnection,
    /// B's DH spent inside the `accept()` call.
    accept_dh: u32,
}

/// The check every converging story shares. `accept()` returns Ok; exactly
/// one new RESP leaves B, answering `answers` (the msg1 the walk must
/// admit) at that msg1's source; the dialler's `connect()` resolves at the
/// **same virtual instant**; the connection is the dialler's; one message
/// crosses each way.
async fn assert_converges(
    w: &World,
    dialler: &Node,
    dial: &mut JoinHandle<DialOutcome>,
    proven: Proven<TestIdentity>,
    answers: &Sent,
    what: &str,
) -> Converged {
    let resps_before = w.log.resps_from(w.b.addr()).len();
    let dh_before = w.b.dhs.get();
    let accepted = within(PATIENCE, what, proven.accept()).await;
    let t_accept = Instant::now();
    let accept_dh = w.b.dhs.get() - dh_before;
    let conn_b = accepted.unwrap_or_else(|e| {
        panic!(
            "RATIFIED §6.4 / DECIDED 7.1: {what}: accept() must return Ok, got {e:?} \
             (a trigger-only build, or 'Stale, as ratified', returns Stale here)"
        )
    });
    settle().await;

    let resps = w.log.resps_from(w.b.addr());
    assert_eq!(
        resps.len(),
        resps_before + 1,
        "RATIFIED (W14): {what}: the accept writes exactly one RESP"
    );
    let resp = &resps[resps_before];
    let want = init_sender_index(&answers.bytes);
    let got = resp_receiver_index(&resp.bytes);
    assert_eq!(
        got,
        want,
        "RATIFIED §6.4 ('msg2 is written for the admitted candidate'; ruling 71: its CURRENT \
         index): {what}: the RESP must answer {want:#010x}; it answers {got:#010x}, which is {}",
        w.log.which_init(got)
    );
    assert_eq!(
        resp.dst, answers.src,
        "RATIFIED §5.6: {what}: the RESP goes to the admitted initiation's source"
    );

    let (t_dial, conn_a) = dial_resolves(
        dial,
        PATIENCE,
        &format!(
            "RATIFIED: {what}: the dialler's connect() resolves (it drops a RESP answering a \
             retired index — the Ok-but-dead connection M2/M4)"
        ),
    )
    .await;
    assert_eq!(
        t_dial, t_accept,
        "RATIFIED: {what}: the dialler resolves at the same virtual instant as accept()"
    );
    assert!(
        conn_b.remote_static().as_ref() == dialler.pk.as_ref(),
        "RATIFIED §6.4 (same static only): {what}: B's connection is to the dialler"
    );
    exchange(&conn_a, &conn_b, what).await;
    Converged {
        conn_a,
        conn_b,
        accept_dh,
    }
}

/// Precondition: an accept at `now` for a chain fed at `fed` is inside
/// `INTRO_TTL` (slice 1 has no husk).
fn assert_inside_ttl(fed: Instant, what: &str) {
    assert!(
        Instant::now() < fed + INTRO_TTL,
        "fixture: {what}: slice 1 accepts only inside INTRO_TTL of the chain's msg1"
    );
}

// ══════════════════════════════════════════════════════════════════════
// Fixture check (green at abeb28d: it pins the constructions, not the walk)
// ══════════════════════════════════════════════════════════════════════

/// **The forged initiations behave as the stories assume.** R10's DH figure
/// ("1 es on the garbage") and R13's ("2 for the verification") are only
/// meaningful if [`fails_at_es`] really costs one DH and reads `Malformed`,
/// and [`claims_with_broken_tail`] really reads as A's static and then
/// fails authentication. Also pins the test's own mac1 and byte order
/// against the endpoint's.
///
/// Broken builds it separates: a mis-built forgery (wrong mac1 → never
/// parks → no Intro; wrong byte flipped → a claim, or no `es`).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fixture_the_forged_initiations_behave_as_the_stories_assume() {
    local(async {
        let w = World::new(SEEDS[0]);
        let _dial = dial(&w.a, &w.b);
        let intro0 = next_intro(&w.b, "A's msg1 #0").await;
        let genuine = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
        assert_eq!(
            intro0.sender_index(),
            init_sender_index(&genuine.bytes),
            "fixture: the test's reading of sender_index (LE at 2..6) is the endpoint's"
        );
        assert_eq!(
            reseal(
                genuine.bytes.clone(),
                &w.b.pk,
                init_sender_index(&genuine.bytes)
            ),
            genuine.bytes,
            "fixture: the test's mac1 is the endpoint's"
        );

        let es_garbage = fails_at_es(&genuine.bytes, &w.b.pk, 0x0BAD_0001);
        w.net.inject(at(1, 4999), w.b.addr(), &es_garbage);
        let intro_g = next_intro(&w.b, "the es-failing forgery parks").await;
        assert_eq!(intro_g.source(), at(1, 4999));
        let before = w.b.dhs.get();
        let r = within(PATIENCE, "read the forgery", intro_g.read_identity())
            .await
            .map_err(|e| e.into_error());
        assert!(
            matches!(r, Err(IntroError::Malformed)),
            "fixture: the es-failing forgery reads Malformed, got {:?}",
            r.map(|c| *c.claimed_static())
        );
        assert_eq!(
            w.b.dhs.get() - before,
            1,
            "fixture: the es-failing forgery costs exactly one DH (es)"
        );

        let tail_rubbish = claims_with_broken_tail(&genuine.bytes, &w.b.pk, 0x0BAD_0002);
        w.net.inject(at(9, 7777), w.b.addr(), &tail_rubbish);
        let intro_r = next_intro(&w.b, "the broken-tail claim parks").await;
        let before = w.b.dhs.get();
        let claimed = read(intro_r, "read the broken-tail claim").await;
        assert!(
            claimed.claimed_static().as_ref() == w.a.pk.as_ref(),
            "fixture: the broken-tail forgery claims A's static"
        );
        assert_eq!(w.b.dhs.get() - before, 1, "fixture: its read costs es");
        let r = within(PATIENCE, "authenticate it", claimed.authenticate()).await;
        assert!(
            matches!(r, Err(AuthError::HandshakeFailed)),
            "fixture: its authenticate fails HandshakeFailed, got {:?}",
            r.map(|p| p.timestamp())
        );
        assert_eq!(
            w.b.dhs.get() - before,
            2,
            "fixture: es + ss, then the tail fails"
        );
        drop(intro0);
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R8 — the control
// ══════════════════════════════════════════════════════════════════════

/// **R8 [slice 1]. The fast path is unchanged.** A decision that ends
/// before A's first retransmit: B's DH is 4 cumulative (§6.1's table), one
/// RESP answers msg1 #0, A resolves at the same instant, and nothing else
/// surfaces afterwards.
///
/// Green at `abeb28d` (it is the control every walk figure is measured
/// against). Broken build it separates: "always walk" (a walk that runs —
/// and spends — even when the chain is the freshest parked for its source:
/// DH above 4).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r8_the_fast_path_is_unchanged() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let mut dial = dial(&w.a, &w.b);
            let proven = ladder(&w.b, w.a.addr(), "R8: A's msg1 #0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
            assert_eq!(w.b.dhs.get(), 2, "RATIFIED §6.1: read + authenticate = 2");
            assert_eq!(
                w.log.inits_to(w.b.addr()).len(),
                1,
                "fixture: R8 decides before A's first retransmit"
            );

            let c = assert_converges(&w, &w.a, &mut dial, proven, &init0, "R8").await;
            assert_eq!(
                c.accept_dh, 2,
                "RATIFIED §6.1: the fast path's accept() costs ee + se = 2"
            );
            assert_eq!(
                w.b.dhs.get(),
                4,
                "RATIFIED §6.1: the fast path is 4 DH cumulative"
            );
            assert!(
                tokio::time::timeout(PATIENCE, w.b.ep.accept())
                    .await
                    .is_err(),
                "RATIFIED: R8: nothing else surfaces once A is connected"
            );
            assert!(
                poll_once(c.conn_b.closed()).is_none(),
                "R8: B's connection is live"
            );
            drop(c.conn_a);
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R1, R2 — decisions spanning retransmits
// ══════════════════════════════════════════════════════════════════════

/// **R1 [slice 1]. A decision spanning ONE retransmit converges (M2).** B
/// reads and authenticates msg1 #0, waits until 20 ms after A's first
/// retransmit r1 (#1 parked as a new entry, unread), accepts. The walk
/// admits #1: one RESP answering #1's `sender_index`, A resolves at the
/// same instant, B's DH is 6 cumulative (read 1 + authenticate 1 +
/// candidate es + ss 2 + ee + se 2), no Replaced.
///
/// Broken builds it separates: `abeb28d` (the RESP answers #0, whose index
/// A retired at r1, so A never resolves; B DH 4); a trigger-only build
/// (Stale — the "Stale, as ratified" option DECIDED 7.1 rejected).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r1_a_decision_spanning_one_retransmit_converges() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let mut dial = dial(&w.a, &w.b);
            let proven = ladder(&w.b, w.a.addr(), "R1: A's msg1 #0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
            let init1 = w.log.nth_init_to(w.b.addr(), 1, RETRANSMIT_WAIT).await;
            tokio::time::sleep_until(init1.at + JUST_AFTER).await;
            assert_eq!(
                w.log.inits_to(w.b.addr()).len(),
                2,
                "fixture: R1 accepts after r1 and before r2"
            );
            assert_ne!(
                init_sender_index(&init0.bytes),
                init_sender_index(&init1.bytes),
                "fixture: §5.5 re-mints the index on a retransmit"
            );
            assert_inside_ttl(init0.at, "R1");

            let c = assert_converges(&w, &w.a, &mut dial, proven, &init1, "R1").await;
            assert_eq!(
                w.b.dhs.get(),
                6,
                "RATIFIED §6.1/§6.9 (a re-homed accept adds the admitted candidate's es + ss): \
                 R1: B's DH is 6 cumulative"
            );
            assert_eq!(
                w.log.resps_from(w.b.addr()).len(),
                1,
                "RATIFIED: R1: exactly one RESP in the whole run"
            );
            assert!(
                poll_once(c.conn_b.closed()).is_none(),
                "RATIFIED: R1: no Replaced (B's connection is live)"
            );
        }
    })
    .await;
}

/// **R2 [slice 1: two retransmits]. Accept at r2 + 20 ms: the RESP answers
/// the newest msg1.** A sends from one SocketAddr, so after `read_identity`
/// consumed #0, #1 parks as a new entry and #2 refreshes that entry in
/// place (M6, Part 0.9): exactly one candidate is walked, holding #2's
/// bytes. B DH 6.
///
/// Broken builds it separates: `abeb28d` (answers #0: dead); a build that
/// cached `sender_index` at park (answers #1, which A retired at r2: dead);
/// a walk that runs more than one candidate (DH above 6). The
/// three-retransmit case (r3 ≥ 15 s) needs the husk: slice 2.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r2_a_decision_spanning_two_retransmits_answers_the_newest() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let mut dial = dial(&w.a, &w.b);
            let proven = ladder(&w.b, w.a.addr(), "R2: A's msg1 #0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
            let _ = w.log.nth_init_to(w.b.addr(), 1, RETRANSMIT_WAIT).await;
            let init2 = w.log.nth_init_to(w.b.addr(), 2, RETRANSMIT_WAIT).await;
            tokio::time::sleep_until(init2.at + JUST_AFTER).await;
            assert_eq!(
                w.log.inits_to(w.b.addr()).len(),
                3,
                "fixture: R2 accepts after r2 and before r3"
            );
            assert_inside_ttl(init0.at, "R2");

            let _c = assert_converges(&w, &w.a, &mut dial, proven, &init2, "R2").await;
            assert_eq!(
                w.b.dhs.get(),
                6,
                "RATIFIED §6.4 (until admission; one in-place-refreshed entry is one \
                 candidate): R2: B's DH is 6 cumulative"
            );
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R4 — NAT rebind during the decision
// ══════════════════════════════════════════════════════════════════════

/// **R4 [slice 1]. NAT rebind twice during the decision.** #0 is read from
/// port p0, A's wire then rebinds to p1 (#1 parks from p1) and to p2 (#2
/// parks from p2), all on one IP. DECIDED 7.2 (the chain's source is the
/// per-source cap key, the IP) + RATIFIED newest-first: the RESP answers
/// #2 and goes to p2; A resolves; B DH 6 (the first admitted candidate ends
/// the walk, so #1's entry is never examined).
///
/// Broken builds it separates: `abeb28d` (answers #0 at p0: nobody there);
/// an oldest-first walk (answers #1 at p1: A has moved, and retired #1);
/// a walk keyed on the exact SocketAddr — 7.2's rejected option — (no
/// candidate at p0, fast path answers #0).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r4_nat_rebind_twice_during_the_decision_answers_the_newest_port() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let p0 = w.a.addr();
            let p1 = at(1, 5001);
            let p2 = at(1, 6001);
            let mut dial = dial(&w.a, &w.b);
            let proven = ladder(&w.b, p0, "R4: A's msg1 #0 from p0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;

            w.a.wire.rebind(p1);
            let init1 = w.log.nth_init_to(w.b.addr(), 1, RETRANSMIT_WAIT).await;
            assert_eq!(init1.src, p1, "fixture: #1 leaves from p1");
            w.a.wire.rebind(p2);
            let init2 = w.log.nth_init_to(w.b.addr(), 2, RETRANSMIT_WAIT).await;
            assert_eq!(init2.src, p2, "fixture: #2 leaves from p2");
            tokio::time::sleep_until(init2.at + JUST_AFTER).await;
            assert_eq!(w.log.inits_to(w.b.addr()).len(), 3, "fixture: before r3");
            assert_inside_ttl(init0.at, "R4");

            let _c = assert_converges(
                &w,
                &w.a,
                &mut dial,
                proven,
                &init2,
                "DECIDED 7.2: R4 (the newest port wins)",
            )
            .await;
            assert_eq!(
                w.b.dhs.get(),
                6,
                "RATIFIED §6.4 ('until admission'): R4: only #2 is walked; B DH 6"
            );
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R5 — the fast decision that straddles a retransmit
// ══════════════════════════════════════════════════════════════════════

/// A's msg1 send instants for `seed`, relative to msg1 #0, from a world in
/// which B never answers. A's schedule is a function of its seeded RNG
/// alone (it receives nothing), so the real run with the same seed repeats
/// it; the real run asserts the property it needs (the retransmit fell
/// inside the decision) rather than trusting this.
async fn init_schedule(seed: u64, count: usize) -> Vec<Duration> {
    let w = World::new(seed);
    let dial = dial(&w.a, &w.b);
    let first = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await.at;
    let mut out = vec![Duration::ZERO];
    for n in 1..count {
        let s = w.log.nth_init_to(w.b.addr(), n, RETRANSMIT_WAIT).await;
        out.push(s.at - first);
    }
    dial.abort();
    out
}

/// **R5 [slice 1]. The fast decision that straddles a retransmit (M4).**
/// B reads msg1 #k at r_{k+1} − 20 ms (k = 0 and k = 1; at k = 1 the unread
/// Intro was refreshed in place to #1's bytes), authenticates at once, and
/// accepts 50 ms later — a 50 ms decision, during which A retransmits.
/// RATIFIED: converges as R1 (the RESP answers #(k+1)); B DH 6.
///
/// Broken builds it separates: `abeb28d` (answers #k: dead, M4 — the
/// window is anchored on the msg1 read, not on the decision's length); a
/// timer-triggered walk ("walk only if the decision took > 5 s": a 50 ms
/// decision takes the fast path and is dead).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r5_a_fast_decision_straddling_a_retransmit_converges() {
    local(async {
        for seed in SEEDS {
            for k in [0usize, 1] {
                let schedule = init_schedule(seed, k + 2).await;
                let what = format!("R5 (seed {seed:#x}, k = {k})");

                let w = World::new(seed);
                let mut dial = dial(&w.a, &w.b);
                let intro = next_intro(&w.b, &what).await;
                let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
                tokio::time::sleep_until(init0.at + schedule[k + 1] - JUST_AFTER).await;
                assert_eq!(
                    w.log.inits_to(w.b.addr()).len(),
                    k + 1,
                    "fixture: {what}: read before r_(k+1)"
                );
                let t_read = Instant::now();
                let claimed = read(intro, &what).await;
                let proven = authenticate(claimed, &what).await;
                tokio::time::sleep_until(t_read + Duration::from_millis(50)).await;
                let inits = w.log.inits_to(w.b.addr());
                assert_eq!(
                    inits.len(),
                    k + 2,
                    "fixture: {what}: r_(k+1) landed inside the 50 ms decision"
                );
                assert!(
                    inits[k + 1].at > t_read,
                    "fixture: {what}: the retransmit is after the read"
                );
                assert_inside_ttl(init0.at, &what);

                let newest = inits[k + 1].clone();
                let _c = assert_converges(&w, &w.a, &mut dial, proven, &newest, &what).await;
                assert_eq!(w.b.dhs.get(), 6, "RATIFIED §6.4: {what}: B DH 6");
            }
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R6 — the sequential human-per-prompt application
// ══════════════════════════════════════════════════════════════════════

/// **R6 [slice 1: T = 6 s and 11 s]. The sequential application converges
/// in ONE prompt.** The application pulls an Intro, reads and
/// authenticates it, takes `T` to decide, accepts, and only then pulls the
/// next Intro. Its first accept is Ok and A resolves (RATIFIED §6.4 walk);
/// B DH 6; and no second Intro for A is ever pulled — the walk removed the
/// admitted candidate (W8) and the shell pruned its queued Intro (W15,
/// TODAY's `prune_ready`).
///
/// Broken build it separates: `abeb28d` (never converges: every accept
/// answers a retired index, `connect()` ends TimedOut at 90 s, M5); a walk
/// that leaves the admitted entry parked (a second Intro surfaces).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r6_the_sequential_application_converges_in_one_prompt() {
    local(async {
        for seed in SEEDS {
            for decision in [Duration::from_secs(6), Duration::from_secs(11)] {
                let what = format!("R6 (seed {seed:#x}, T = {decision:?})");
                let w = World::new(seed);
                let mut dial = dial(&w.a, &w.b);
                let proven = ladder(&w.b, w.a.addr(), &what).await;
                let t_read = Instant::now();
                let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
                tokio::time::sleep_until(t_read + decision).await;
                let inits = w.log.inits_to(w.b.addr());
                assert!(
                    inits.len() >= 2,
                    "fixture: {what}: the decision spans a retransmit"
                );
                assert_inside_ttl(init0.at, &what);
                let newest = inits.last().expect("non-empty").clone();

                let _c = assert_converges(&w, &w.a, &mut dial, proven, &newest, &what).await;
                assert_eq!(w.b.dhs.get(), 6, "RATIFIED §6.4: {what}: B DH 6");
                assert!(
                    tokio::time::timeout(PATIENCE, w.b.ep.accept())
                        .await
                        .is_err(),
                    "RATIFIED (W8 removes the admitted entry) + TODAY (prune_ready): {what}: \
                     no second Intro for A surfaces once the connection exists"
                );
            }
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R7 — the queued application (DECIDED 7.3)
// ══════════════════════════════════════════════════════════════════════

/// **R7 [slice 1]. The queued application.** It reads every Intro as it
/// arrives and decides slowly on the oldest first: #0 is read and
/// authenticated at once; at r1 #1 surfaces and is read (a READ Claimed
/// handle); at 6 s the decision on #0 ends.
///
/// DECIDED 7.3: `accept()` on the older handle returns Stale, and writes
/// nothing. Its DH in that call is 2 — #1 is only Claimed, so W2 verifies
/// it (fresh es + ss) before letting it deny (PROVISIONAL Q13(a)), and that
/// verification leaves #1's own mid-state intact: authenticating #1 then
/// costs exactly 1 DH. The application, remembering approval per peer,
/// accepts the newest handle without a new slow decision: Ok, fast path
/// (2 DH), A resolves. RATIFIED: no accept() returns Ok for a connection A
/// never installs (the only RESP of the run answers #1, and A installs it).
///
/// Broken builds it separates: `abeb28d` (Ok-but-dead on the older
/// handle); a build counting READ Proven entries only (Ok on #0: dead); an
/// unverified count (DH 0); a verification that consumes #1's mid-state
/// (authenticate(#1) fails or costs 2). Version 1 gives the same Stale and
/// wipes the guard — invisible at story level (core test C-G2).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r7_the_queued_application_is_stale_on_its_older_handle_and_converges_on_its_newest() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let mut dial = dial(&w.a, &w.b);
            let proven0 = ladder(&w.b, w.a.addr(), "R7: #0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
            let init1 = w.log.nth_init_to(w.b.addr(), 1, RETRANSMIT_WAIT).await;
            let intro1 = next_intro(&w.b, "R7: #1 surfaces as a new Intro (M6)").await;
            let claimed1 = read(intro1, "R7: the queued app reads #1").await;
            assert!(
                claimed1.claimed_static().as_ref() == w.a.pk.as_ref(),
                "fixture: R7: #1 claims A"
            );

            tokio::time::sleep_until(init0.at + Duration::from_secs(6)).await;
            assert_eq!(
                w.log.inits_to(w.b.addr()).len(),
                2,
                "fixture: R7: the decision on #0 ends between r1 and r2"
            );
            assert_inside_ttl(init0.at, "R7");

            let before = w.b.dhs.get();
            let older = within(PATIENCE, "R7: accept the older handle", proven0.accept()).await;
            assert!(
                matches!(older, Err(AcceptError::Stale)),
                "DECIDED 7.3: R7: accept() on the older handle returns Stale when the \
                 application has read a newer Intro from the same peer; got {:?}",
                older.map(|c| c.remote_address())
            );
            assert_eq!(
                w.b.dhs.get() - before,
                2,
                "PROVISIONAL Q13(a): R7: the newer READ handle is only Claimed, so W2 verifies it \
                 (es + ss) before it may deny"
            );
            settle().await;
            assert!(
                w.log.resps_from(w.b.addr()).is_empty(),
                "DECIDED 7.3 ('no silent dead connection'): R7: the Stale writes no RESP"
            );

            let before = w.b.dhs.get();
            let proven1 = authenticate(claimed1, "R7: authenticate the newest handle").await;
            assert_eq!(
                w.b.dhs.get() - before,
                1,
                "PROVISIONAL Q13(a): R7: W2's verification left #1's own mid-state intact \
                 (authenticate costs ss only)"
            );
            let c =
                assert_converges(&w, &w.a, &mut dial, proven1, &init1, "R7: newest handle").await;
            assert_eq!(
                c.accept_dh, 2,
                "RATIFIED §6.1: R7: the newest handle takes the fast path"
            );
            assert_eq!(
                w.log.resps_from(w.b.addr()).len(),
                1,
                "RATIFIED: R7: every Ok is matched by A's install — one RESP in the run"
            );
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R9 — a NAT neighbour behind the same IP
// ══════════════════════════════════════════════════════════════════════

struct R9 {
    w: World,
    c: Node,
    dial_c: JoinHandle<DialOutcome>,
    /// B's DH in A's accept() call.
    a_accept_dh: u32,
    /// C's Intro, read after A's accept.
    c_read: Result<Claimed<TestIdentity>, IntroError>,
    /// B's DH for that read.
    c_read_dh: u32,
}

/// A dials B, then C — another static, **behind A's IP** on another port —
/// dials B 100 ms later. B ladders A's #0 to Proven, pulls C's Intro and
/// does NOT read it, accepts A before A's first retransmit, then reads C's
/// Intro. The A-side outcome is asserted here (every R9 test rests on it).
async fn r9_scenario(seed: u64) -> R9 {
    let w = World::new(seed);
    let c = w.spawn_c(seed);
    let mut dial_a = dial(&w.a, &w.b);
    let proven_a = ladder(&w.b, w.a.addr(), "R9: A's msg1 #0").await;
    let init_a0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
    assert_eq!(init_a0.src, w.a.addr(), "fixture: R9: A dialled first");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let dial_c = dial(&c, &w.b);
    let intro_c = next_intro(&w.b, "R9: C's Intro").await;
    assert_eq!(intro_c.source(), c.addr(), "fixture: R9: C's Intro");
    assert_eq!(
        intro_c.source().ip(),
        w.a.addr().ip(),
        "fixture: R9: C is behind A's IP — the same source key (DECIDED 7.2)"
    );
    assert_eq!(
        w.log.inits_from(w.a.addr()).len(),
        1,
        "fixture: R9: B accepts before A's first retransmit"
    );

    let conv = assert_converges(
        &w,
        &w.a,
        &mut dial_a,
        proven_a,
        &init_a0,
        "DECIDED 7.1/7.2: R9 (A's accept is unchanged by the neighbour)",
    )
    .await;
    drop(conv.conn_a);

    let before = w.b.dhs.get();
    let c_read = within(PATIENCE, "R9: read C's Intro", intro_c.read_identity())
        .await
        .map_err(|e| e.into_error());
    let c_read_dh = w.b.dhs.get() - before;
    R9 {
        w,
        c,
        dial_c,
        a_accept_dh: conv.accept_dh,
        c_read,
        c_read_dh,
    }
}

/// **R9 [slice 1], outcome. A NAT neighbour does not change a fast
/// accept.** RATIFIED + DECIDED 7.1/7.2: A's accept() is Ok, its RESP
/// answers A's #0 at A's port, A resolves, and B's connection for A has
/// A's static (asserted in [`r9_scenario`]).
///
/// Green at `abeb28d`. Broken builds it separates: version 1 (A's accept
/// Stale); a build that drops "same static" (A's accept answers C's
/// initiation: A never resolves, and C resolves with a connection B
/// labels A — the remote_static assertion).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r9_a_nat_neighbour_does_not_change_a_fast_accept() {
    local(async {
        for seed in SEEDS {
            let r = r9_scenario(seed).await;
            settle().await;
            assert!(
                !r.dial_c.is_finished(),
                "RATIFIED §6.4 (same static only): R9: C's dial was not answered by A's accept"
            );
        }
    })
    .await;
}

/// **R9 [slice 1], the neighbour's Intro survives the walk.** DECIDED
/// 7.1/7.2 + PROVISIONAL Q4(b): the walk examined C's entry (same source
/// key, newer), found another static and left it exactly as found: C's
/// Intro, read afterwards, returns C's static (not Expired) for exactly 1
/// DH (the walk neither removed, consumed nor cached its `es`), and C can
/// be authenticated and accepted, and C's connect() resolves.
///
/// Green at `abeb28d` (no walk). Broken builds it separates: version 1
/// (C's Intro Expired: the walk removed it); a build that caches the
/// walk's `es` on C (the read costs 0).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r9_the_neighbours_intro_survives_the_walk_provisional_q4b() {
    local(async {
        for seed in SEEDS {
            let mut r = r9_scenario(seed).await;
            let claimed_c = match r.c_read {
                Ok(claimed) => claimed,
                Err(e) => panic!(
                    "PROVISIONAL Q4(b): R9: C's Intro must still read after A's accept \
                     (other-static candidates are left parked), got {e:?}"
                ),
            };
            assert!(
                claimed_c.claimed_static().as_ref() == r.c.pk.as_ref(),
                "PROVISIONAL Q4(b): R9: C's Intro reads C's static"
            );
            assert_eq!(
                r.c_read_dh, 1,
                "PROVISIONAL Q4(b): R9: C's read costs its own es — the walk did not cache it"
            );
            let proven_c = authenticate(claimed_c, "R9: authenticate C").await;
            let init_c0 = r.w.log.inits_from(r.c.addr())[0].clone();
            let _cc = assert_converges(
                &r.w,
                &r.c,
                &mut r.dial_c,
                proven_c,
                &init_c0,
                "PROVISIONAL Q4(b): R9: C",
            )
            .await;
        }
    })
    .await;
}

/// **R9 [slice 1], the neighbour costs one DH.** PROVISIONAL Q9(b): the
/// walk runs `es` on C's newer entry from A's source key, sees another
/// static, and skips it without `ss`: B's DH in A's accept() call is
/// 1 + 2 = 3 (W13's "NAT neighbour" figure).
///
/// Broken builds it separates: `abeb28d` (2: no walk — **red there by
/// design**); Q9(a) (4: ss run on another static).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r9_the_neighbour_costs_one_dh_in_the_accept_provisional_q9b() {
    local(async {
        for seed in SEEDS {
            let r = r9_scenario(seed).await;
            assert_eq!(
                r.a_accept_dh, 3,
                "PROVISIONAL Q9(b): R9: A's accept() spends es on C's entry (1) + ee + se (2)"
            );
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R10 — one spoofed rubbish datagram (DECIDED 7.1)
// ══════════════════════════════════════════════════════════════════════

struct R10 {
    w: World,
    /// The rubbish's Intro, pulled but never read.
    intro_g: TestIntro,
    accept_dh: u32,
}

/// B ladders A's #0; ONE mac1-valid initiation that fails at `es` is
/// injected from A's IP on another port; with `refresh`, it is re-injected
/// from the same port every 100 ms through a 3 s decision (in-place
/// refresh: still one entry). B accepts before A's first retransmit. The
/// DECIDED 7.1 outcome is asserted here.
async fn r10_scenario(seed: u64, refresh: bool) -> R10 {
    let what = if refresh {
        "DECIDED 7.1: R10 (refreshed rubbish, 3 s decision)"
    } else {
        "DECIDED 7.1: R10 (one rubbish datagram)"
    };
    let w = World::new(seed);
    let mut dial = dial(&w.a, &w.b);
    let proven = ladder(&w.b, w.a.addr(), "R10: A's msg1 #0").await;
    let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
    let spoofed_from = at(1, 4999);
    w.net.inject(
        spoofed_from,
        w.b.addr(),
        &fails_at_es(&init0.bytes, &w.b.pk, 0x0BAD_0000),
    );
    let intro_g = next_intro(&w.b, "R10: the rubbish parks").await;
    assert_eq!(intro_g.source(), spoofed_from, "fixture: R10");
    if refresh {
        let start = Instant::now();
        let mut i = 1u32;
        while Instant::now() < start + Duration::from_secs(3) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            w.net.inject(
                spoofed_from,
                w.b.addr(),
                &fails_at_es(&init0.bytes, &w.b.pk, 0x0BAD_0000 + i),
            );
            i += 1;
        }
        settle().await;
    }
    assert!(
        Instant::now() < init0.at + RETRANSMIT_MIN,
        "fixture: R10 accepts before A's first retransmit"
    );
    let c = assert_converges(&w, &w.a, &mut dial, proven, &init0, what).await;
    drop(c.conn_a);
    R10 {
        w,
        intro_g,
        accept_dh: c.accept_dh,
    }
}

/// **R10 [slice 1], outcome. One spoofed rubbish datagram newer than the
/// approved chain does not deny the accept.** DECIDED 7.1 ("One rubbish
/// packet can no longer deny an accept"): Ok, A resolves, the RESP answers
/// #0. Also the variant whose rubbish is refreshed every 100 ms through a
/// 3 s decision.
///
/// Green at `abeb28d`. Broken builds it separates: version 1 (Stale, A's
/// chain destroyed); "fall-back not built".
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r10_one_spoofed_rubbish_datagram_does_not_deny_the_accept() {
    local(async {
        for seed in SEEDS {
            for refresh in [false, true] {
                let _ = r10_scenario(seed, refresh).await;
            }
        }
    })
    .await;
}

/// **R10 [slice 1], the rubbish's cost and fate.** The walk runs `es` on
/// the newer entry from A's source key, which fails there (no claim): B's
/// DH in the accept call is 1 + 2 = 3 (W13: "fails at es under every Q9
/// option"), with or without the refreshes (one entry). PROVISIONAL Q4
/// (no-claim sub-case) removes the entry, so the Intro handle B pulled
/// for it answers `IntroError::Expired` (PROVISIONAL Q3(a)).
///
/// Broken builds it separates: `abeb28d` (DH 2 and the Intro still reads
/// `Malformed`: no walk — **red there by design**); a walk that leaves a
/// malformed candidate parked (Malformed, not Expired).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r10_the_rubbish_costs_one_es_and_is_removed_provisional_q4() {
    local(async {
        for seed in SEEDS {
            for refresh in [false, true] {
                let r = r10_scenario(seed, refresh).await;
                assert_eq!(
                    r.accept_dh, 3,
                    "RATIFIED §6.4 (es on every newer candidate; W13 figure): R10 \
                     (refresh {refresh}): 1 es on the rubbish + ee + se"
                );
                let read = within(PATIENCE, "R10: read the rubbish", r.intro_g.read_identity())
                    .await
                    .map_err(|e| e.into_error());
                assert!(
                    matches!(read, Err(IntroError::Expired)),
                    "PROVISIONAL Q4 + Q3(a): R10 (refresh {refresh}): the walk removed the \
                     malformed candidate; its Intro answers Expired, got {:?}",
                    read.map(|c| *c.claimed_static())
                );
                drop(r.w);
            }
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R11 — the delaying / reordering wire
// ══════════════════════════════════════════════════════════════════════

#[derive(Default, Debug)]
struct LoopStats {
    ok: u32,
    stale: u32,
    read_err: u32,
    auth_err: u32,
}

/// **R11(a) [slice 1]. A reordering wire converges under ruling 252's
/// loop.** A→B carries base delay 0 and jitter 6 s (A's msg1s reorder);
/// B is the sequential slow application (T = 7 s) running ruling 252's
/// accept loop until A's connect() resolves. Sixteen seeds.
///
/// RATIFIED (ruling 252 + the walk): A's connect() resolves Ok before
/// HANDSHAKE_GIVEUP in every seed, and at the end B holds exactly one live
/// connection to A, which A installed (same SessionId; one message each
/// way). Reported, not asserted (printed with `--nocapture`): per seed,
/// the count of Ok accepts whose connection later died TimedOut — the A2
/// residual.
///
/// Broken build it separates: `abeb28d` (does not converge: every accept
/// answers a chain read ≥ 7 s earlier, whose index A has retired, M5).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r11a_a_reordering_wire_converges_under_the_accept_loop() {
    local(async {
        for seed in 0u64..16 {
            let w = Rc::new(World::new(seed));
            w.a.wire.set_policy(
                FlakyPolicy::perfect().with_delay(Duration::ZERO, Duration::from_secs(6)),
            );
            let start = Instant::now();
            let mut dial = dial(&w.a, &w.b);

            let accepted: Rc<RefCell<Vec<TestConnection>>> = Rc::default();
            let stats: Rc<RefCell<LoopStats>> = Rc::default();
            let stop = Rc::new(Cell::new(false));
            let b_loop = {
                let (w, accepted, stats, stop) = (
                    Rc::clone(&w),
                    Rc::clone(&accepted),
                    Rc::clone(&stats),
                    Rc::clone(&stop),
                );
                tokio::task::spawn_local(async move {
                    while !stop.get() {
                        let Some(intro) = w.b.ep.accept().await else {
                            break;
                        };
                        if stop.get() {
                            break;
                        }
                        let Ok(claimed) = intro.read_identity().await else {
                            stats.borrow_mut().read_err += 1;
                            continue;
                        };
                        let Ok(proven) = claimed.authenticate().await else {
                            stats.borrow_mut().auth_err += 1;
                            continue;
                        };
                        tokio::time::sleep(Duration::from_secs(7)).await;
                        if stop.get() {
                            break;
                        }
                        match proven.accept().await {
                            Ok(conn) => {
                                stats.borrow_mut().ok += 1;
                                accepted.borrow_mut().push(conn);
                            }
                            Err(_) => stats.borrow_mut().stale += 1,
                        }
                    }
                })
            };

            let (t_done, conn_a) = dial_resolves(
                &mut dial,
                GIVEUP + Duration::from_secs(10),
                &format!("RATIFIED (ruling 252 + the walk): R11(a) seed {seed}: A's connect()"),
            )
            .await;
            assert!(
                t_done < start + GIVEUP,
                "RATIFIED: R11(a) seed {seed}: A resolves before HANDSHAKE_GIVEUP"
            );
            stop.set(true);
            w.a.wire.set_policy(FlakyPolicy::perfect());
            settle().await;
            // The loop stops here: anything still in its hands is a chain
            // B never accepted (dropping it is §6.2's silent reject).
            b_loop.abort();
            settle().await;

            let accepted = std::mem::take(&mut *accepted.borrow_mut());
            let mut live = Vec::new();
            let (mut timed_out, mut replaced, mut other) = (0u32, 0u32, 0u32);
            for conn in &accepted {
                match poll_once(conn.closed()) {
                    None => live.push(conn),
                    Some(ConnectionLost::TimedOut) => timed_out += 1,
                    Some(ConnectionLost::Replaced) => replaced += 1,
                    Some(_) => other += 1,
                }
            }
            println!(
                "R11(a) seed {seed:2}: converged at {:?}; {:?}; Ok-then-TimedOut {timed_out}, \
                 Ok-then-Replaced {replaced}, other closes {other}",
                t_done - start,
                stats.borrow()
            );
            assert_eq!(
                live.len(),
                1,
                "RATIFIED: R11(a) seed {seed}: B holds exactly one live connection to A"
            );
            exchange(
                &conn_a,
                live[0],
                &format!(
                    "RATIFIED: R11(a) seed {seed}: the live connection is the one A installed"
                ),
            )
            .await;
        }
    })
    .await;
}

/// **R11(b) [slice 1]. The same-address overwrite — the residual DECIDED
/// 7.1 accepted, pinned.** A's retransmit #1 is held (blackholed; the
/// stamped log still captures its bytes), #2 parks as a new entry from A's
/// address, then #1's captured bytes are delivered from the SAME address
/// and overwrite that unread entry in place (Part 0.9). B's accept() is Ok
/// and its RESP answers #1 — the entry's CURRENT bytes (ruling 71) — which
/// A ignores (it retired #1 at r2). Ruling 252's loop then converges: A's
/// #3 surfaces as a new Intro, its accept replaces the dead connection
/// (Replaced, RATIFIED §5.4), and A resolves on it.
///
/// Labelled RESIDUAL (Part 7, A2): the dedup overwrite discarded #2. A
/// change to this outcome needs a ruling (PROVISIONAL Q15 territory).
///
/// Broken builds it separates: `abeb28d` (the first RESP answers #0); a
/// build that cached `sender_index` at park (answers #2 — better, but not
/// the documented behaviour); a hang (the loop does not converge).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r11b_a_same_address_overwrite_is_the_accepted_residual_and_the_loop_converges() {
    local(async {
        for seed in SEEDS {
            let w = World::new(seed);
            let mut dial = dial(&w.a, &w.b);
            let proven0 = ladder(&w.b, w.a.addr(), "R11(b): #0").await;
            let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;

            w.net.block_path(w.a.addr(), w.b.addr());
            let init1 = w.log.nth_init_to(w.b.addr(), 1, RETRANSMIT_WAIT).await;
            w.net.heal_path(w.a.addr(), w.b.addr());
            let init2 = w.log.nth_init_to(w.b.addr(), 2, RETRANSMIT_WAIT).await;
            settle().await;
            w.net.inject(w.a.addr(), w.b.addr(), &init1.bytes);
            settle().await;
            assert_eq!(w.log.inits_to(w.b.addr()).len(), 3, "fixture: before r3");
            assert_inside_ttl(init0.at, "R11(b)");

            let first = within(PATIENCE, "R11(b): accept #0", proven0.accept()).await;
            let conn_b1 = first.unwrap_or_else(|e| {
                panic!("DECIDED 7.1: R11(b): the overwrite residual is Ok-but-dead, not {e:?}")
            });
            settle().await;
            let resps = w.log.resps_from(w.b.addr());
            assert_eq!(resps.len(), 1, "fixture: R11(b): one RESP so far");
            let got = resp_receiver_index(&resps[0].bytes);
            assert_eq!(
                got,
                init_sender_index(&init1.bytes),
                "RESIDUAL (Part 7, A2): the dedup overwrite discarded #2 — R11(b): the RESP \
                 answers the entry's CURRENT bytes, #1 (ruling 71); it answers {}",
                w.log.which_init(got)
            );
            assert_ne!(
                got,
                init_sender_index(&init2.bytes),
                "RESIDUAL (Part 7, A2): R11(b): #2's bytes are gone from the endpoint"
            );
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut dial)
                    .await
                    .is_err(),
                "RESIDUAL (Part 7, A2): R11(b): A ignores a RESP for its retired #1"
            );

            // Ruling 252's loop: the next Intro is A's #3.
            let init3 = w.log.nth_init_to(w.b.addr(), 3, RETRANSMIT_WAIT).await;
            let proven3 = ladder(&w.b, w.a.addr(), "R11(b): the loop's next Intro (#3)").await;
            let c = assert_converges(
                &w,
                &w.a,
                &mut dial,
                proven3,
                &init3,
                "RATIFIED (ruling 252): R11(b)",
            )
            .await;
            assert_eq!(
                poll_once(conn_b1.closed()),
                Some(ConnectionLost::Replaced),
                "RATIFIED §5.4: R11(b): the dead connection is replaced by the converging accept"
            );
            drop(c);
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// R13 — a READ keyless claim of the peer (attack 2, B1)
// ══════════════════════════════════════════════════════════════════════

struct R13 {
    w: World,
    rubbish: Claimed<TestIdentity>,
    accept_dh: u32,
}

/// B ladders A's #0; ONE mac1-valid msg1 claiming A's static with a broken
/// tail is injected from ANOTHER IP (any source counts under PROVISIONAL
/// Q13(c)); the application pulls and `read_identity()`s it (a READ Claimed
/// A); B accepts #0 before A's first retransmit. The outcome is asserted
/// here.
async fn r13_scenario(seed: u64) -> R13 {
    let w = World::new(seed);
    let mut dial = dial(&w.a, &w.b);
    let proven = ladder(&w.b, w.a.addr(), "R13: A's msg1 #0").await;
    let init0 = w.log.nth_init_to(w.b.addr(), 0, PATIENCE).await;
    let elsewhere = at(9, 7777);
    w.net.inject(
        elsewhere,
        w.b.addr(),
        &claims_with_broken_tail(&init0.bytes, &w.b.pk, 0x0BAD_1300),
    );
    let intro_r = next_intro(&w.b, "R13: the rubbish parks").await;
    assert_eq!(intro_r.source(), elsewhere, "fixture: R13");
    let rubbish = read(intro_r, "R13: a second application task reads it").await;
    assert!(
        rubbish.claimed_static().as_ref() == w.a.pk.as_ref(),
        "fixture: R13: the rubbish claims A (a READ Claimed handle)"
    );
    assert!(
        Instant::now() < init0.at + RETRANSMIT_MIN,
        "fixture: R13 accepts before A's first retransmit"
    );
    let c = assert_converges(
        &w,
        &w.a,
        &mut dial,
        proven,
        &init0,
        "DECIDED 7.1 + PROVISIONAL Q13(a): R13",
    )
    .await;
    drop(c.conn_a);
    R13 {
        w,
        rubbish,
        accept_dh: c.accept_dh,
    }
}

/// **R13 [slice 1], outcome. A READ keyless claim of the peer does not deny
/// the accept.** DECIDED 7.1's chosen text ("One rubbish packet can no
/// longer deny an accept") + PROVISIONAL Q13(a) (verify before deny):
/// accept() is Ok, A resolves, the RESP answers #0; the rubbish handle's
/// authenticate() afterwards returns HandshakeFailed (W2 left it untouched).
///
/// Green at `abeb28d` (no W2 there). Broken builds it separates: version 2
/// before its V12 edit and the brief's "Claimed or Proven" (Stale with
/// 0 DH, A's chain destroyed — a regression from `abeb28d`).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r13_a_read_keyless_claim_of_the_peer_does_not_deny_the_accept_provisional_q13a() {
    local(async {
        for seed in SEEDS {
            let r = r13_scenario(seed).await;
            let auth = within(
                PATIENCE,
                "R13: authenticate the rubbish",
                r.rubbish.authenticate(),
            )
            .await;
            assert!(
                matches!(auth, Err(AuthError::HandshakeFailed)),
                "TODAY (W2 never touches a READ entry): R13: the rubbish's authenticate() \
                 fails HandshakeFailed, got {:?}",
                auth.map(|p| p.timestamp())
            );
            drop(r.w);
        }
    })
    .await;
}

/// **R13 [slice 1], the verification's price.** PROVISIONAL Q13(a): W2
/// verifies the READ Claimed entry (a fresh es + ss; its tail fails, so it
/// does not count) before the fall-back installs on #0: B's DH in the
/// accept call is 2 + 2 = 4.
///
/// Broken builds it separates: `abeb28d` (DH 2 — **red there by design**,
/// the verification's price); an unverified count (Stale, DH 0 — also
/// caught by the outcome test).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn r13_the_verification_costs_two_dh_provisional_q13a() {
    local(async {
        for seed in SEEDS {
            let r = r13_scenario(seed).await;
            assert_eq!(
                r.accept_dh, 4,
                "PROVISIONAL Q13(a): R13: verification (es + ss = 2) + ee + se (2)"
            );
            drop(r.rubbish);
            drop(r.w);
        }
    })
    .await;
}
