//! The first-contact endpoint end to end, from outside the crate with public
//! items only (`docs/spec/16-first-contact.md` FX-1, FX-2, FX-7 to FX-13).
//!
//! One side listens for a bounded window holding a fresh secret, the other
//! dials with it; each gets an ordinary `Connection` and the other's static
//! key, or a distinct outcome saying why not.
//!
//! # The rig
//!
//! Every test runs on tokio's paused clock inside a `LocalSet` (the driver is
//! `!Send`), on the in-memory `Network`. `t0` is read before anything is
//! built and every instant is `t0.elapsed()` compared with `==` to a literal:
//! the paused clock makes them exact. The fabric is perfect and has no delay
//! unless a test says otherwise, so a handshake that nothing disturbs runs at
//! `t0` and every timer of the chapter is counted from `t0`.
//!
//! Each endpoint's wire is a `Logged` wrapper around its `FlakyWire` that
//! records `(t0.elapsed(), destination, length, type byte)` of every
//! datagram the endpoint attempts to send, and can swallow every datagram of
//! chosen type bytes (the datagram is recorded, then not sent). It holds a
//! token whose count shows whether the wire is still held by anything.
//!
//! The responder listens at `10.0.0.2:4002` on identity seed `[2; 32]` and
//! RNG seed `[4; 32]`; the initiator dials from `10.0.0.1:4001` on identity
//! seed `[1; 32]` and RNG seed `[3; 32]`. Other addresses are used once each,
//! since the fabric never unregisters one.
//!
//! Each test's comment names the specification item it checks and the broken
//! implementation it separates. Timers, caps and sizes are literals from the
//! chapter.

#![cfg(all(feature = "first-contact", feature = "test-util"))]

use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use hiss::curve::mlkem::MlKem768PublicKey;
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::config::{Config, TimingProfile};
use slither::first_contact::{DialError, FirstContact, ListenError, SetupError};
use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareKemIdentity};
use slither::packet::SessionKeys;
use slither::prelude::Wire;
use slither::shell::Connection;
use slither::testutil::{Capture, FlakyPolicy, FlakyWire, Network, settle};
use tokio::task::LocalSet;
use tokio::time::{Instant, sleep_until, timeout_at};

// ═══════════════════════════════════════════════════════════════════════
// The suites, declared the way an application declares them
// ═══════════════════════════════════════════════════════════════════════

mod fx768 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
mod fx1024 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, AesGcm, Sha512>; }
}
/// The ordinary suites whose software identities hold the static keys.
mod pq768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod pq1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem1024, ChaChaPoly, Blake2s>; }
}

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const FX1: u8 = 0x08;
const FX2: u8 = 0x09;
const FX3: u8 = 0x0a;
const FX4: u8 = 0x0b;
const DATA: u8 = 0x03;

const SEED_I: [u8; 32] = [1; 32];
const SEED_R: [u8; 32] = [2; 32];
const RNG_I: [u8; 32] = [3; 32];
const RNG_R: [u8; 32] = [4; 32];
const NET_SEED: u64 = 0xF1C5;

/// The window's secret: 32 bytes with no visible pattern.
const SECRET: [u8; 32] = [
    0x9e, 0x31, 0xc4, 0x07, 0x5b, 0xe2, 0x88, 0x1f, 0x46, 0xd9, 0x73, 0xaa, 0x0c, 0xb5, 0x60, 0x2d,
    0xf8, 0x13, 0x97, 0x4e, 0xc1, 0x6a, 0x35, 0xdc, 0x82, 0x0b, 0xe7, 0x54, 0x19, 0xbf, 0x7c, 0xa3,
];
/// Another secret, for the dial that does not hold the window's.
const OTHER_SECRET: [u8; 32] = [
    0x27, 0xd0, 0x6b, 0x94, 0x3e, 0xf5, 0x81, 0x4a, 0xbc, 0x12, 0x6f, 0xe8, 0x55, 0x0d, 0xa9, 0x36,
    0xc3, 0x78, 0x1e, 0x9b, 0x64, 0xf0, 0x2a, 0x87, 0x4d, 0xb1, 0x0e, 0xd5, 0x72, 0x39, 0xe6, 0x5f,
];
const CONTEXT: &[u8] = b"first-contact flow test";

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4000 + u16::from(n)))
}
fn resp() -> SocketAddr {
    addr(2)
}
fn init() -> SocketAddr {
    addr(1)
}
/// Registered by no wire: a datagram sent there is lost.
fn nowhere() -> SocketAddr {
    addr(99)
}

/// Far past every instant this file pins: a bound that never decides a pass,
/// only turns a wait that would hang the paused clock into a failure.
const PATIENCE: Duration = Duration::from_secs(900);

// ═══════════════════════════════════════════════════════════════════════
// The wire
// ═══════════════════════════════════════════════════════════════════════

#[derive(Clone, Debug)]
struct Sent {
    at: Duration,
    to: SocketAddr,
    len: usize,
    ty: u8,
}

/// Every datagram one endpoint attempted to send, in order.
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<Sent>>>);

impl Log {
    fn all(&self) -> Vec<Sent> {
        self.0.borrow().clone()
    }
    fn len(&self) -> usize {
        self.0.borrow().len()
    }
    fn count(&self, ty: u8) -> usize {
        self.0.borrow().iter().filter(|s| s.ty == ty).count()
    }
    fn first(&self, ty: u8) -> Option<Duration> {
        self.0.borrow().iter().find(|s| s.ty == ty).map(|s| s.at)
    }
    /// The sends at or after `at`.
    fn from(&self, at: Duration) -> Vec<Sent> {
        self.0
            .borrow()
            .iter()
            .filter(|s| s.at >= at)
            .cloned()
            .collect()
    }
    /// The distinct instants at which a datagram of type `ty` was sent.
    fn instants(&self, ty: u8) -> Vec<Duration> {
        let mut out: Vec<Duration> = Vec::new();
        for s in self.0.borrow().iter().filter(|s| s.ty == ty) {
            if out.last() != Some(&s.at) {
                out.push(s.at);
            }
        }
        out
    }
    /// `(type, length)` of every first-contact datagram, sorted.
    fn fx_sizes(&self) -> Vec<(u8, usize)> {
        let mut out: Vec<(u8, usize)> = self
            .0
            .borrow()
            .iter()
            .filter(|s| (FX1..=FX4).contains(&s.ty))
            .map(|s| (s.ty, s.len))
            .collect();
        out.sort_unstable();
        out
    }
}

struct Logged {
    inner: FlakyWire,
    t0: Instant,
    log: Log,
    swallow: Rc<RefCell<Vec<u8>>>,
    _held: Rc<()>,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        let ty = buf.first().copied().unwrap_or(0xff);
        self.log.0.borrow_mut().push(Sent {
            at: self.t0.elapsed(),
            to,
            len: buf.len(),
            ty,
        });
        if self.swallow.borrow().contains(&ty) {
            return Ok(buf.len());
        }
        self.inner.send_to(buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

/// The test's handle on one endpoint's wire.
#[derive(Clone)]
struct Side {
    log: Log,
    swallow: Rc<RefCell<Vec<u8>>>,
    held: Rc<()>,
}

impl Side {
    /// From now on, every datagram of type `ty` is recorded and not sent.
    fn swallow(&self, ty: u8) {
        self.swallow.borrow_mut().push(ty);
    }
    /// Whether nothing but this handle holds the wire any more.
    fn wire_released(&self) -> bool {
        Rc::strong_count(&self.held) == 1
    }
}

fn side(net: &Network, t0: Instant, at: SocketAddr, policy: FlakyPolicy) -> (Logged, Side) {
    let log = Log::default();
    let swallow = Rc::new(RefCell::new(Vec::new()));
    let held = Rc::new(());
    let wire = Logged {
        inner: net.wire_with(at, policy),
        t0,
        log: log.clone(),
        swallow: Rc::clone(&swallow),
        _held: Rc::clone(&held),
    };
    (wire, Side { log, swallow, held })
}

// ═══════════════════════════════════════════════════════════════════════
// One parameter set
// ═══════════════════════════════════════════════════════════════════════

macro_rules! param_set {
    ($m:ident, $fx:ty, $pq:ty) => {
        mod $m {
            use super::*;
            pub type Fx = $fx;
            pub type Id = SoftwareKemIdentity<$pq>;
            pub type Fc = FirstContact<Fx, Rc<Id>, Logged>;

            pub fn identity(seed: [u8; 32]) -> Rc<Id> {
                Rc::new(Id::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation"))
            }

            pub fn fc(
                id: &Rc<Id>,
                wire: Logged,
                secret: [u8; 32],
                context: &[u8],
                seed: [u8; 32],
            ) -> Fc {
                Fc::builder()
                    .identity(Rc::clone(id))
                    .wire(wire)
                    .config(Config::new())
                    .secret(Psk::from_bytes(secret))
                    .context(context)
                    .rng_seed(seed)
            }
        }
    };
}

param_set!(s768, fx768::Fx, pq768::S);
param_set!(s1024, fx1024::Fx, pq1024::S);

fn key_bytes<I: Identity>(id: &I) -> Vec<u8>
where
    PublicKeyOf<I>: AsRef<[u8]>,
{
    id.public_static().as_ref().to_vec()
}

// ═══════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════

async fn on_local<F: Future<Output = ()>>(body: F) {
    LocalSet::new().run_until(body).await;
}

async fn bounded<F: Future>(t0: Instant, what: &str, fut: F) -> F::Output {
    timeout_at(t0 + PATIENCE, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: still waiting at t0 + 900 s"))
}

/// Poll once: whether the future has not resolved yet.
async fn is_pending<F: Future>(fut: &mut Pin<Box<F>>) -> bool {
    poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await
}

/// Let virtual time reach `t0 + at`, then let every task run at that instant.
async fn reach(t0: Instant, at: Duration) {
    sleep_until(t0 + at).await;
    settle().await;
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(salt))
        .collect()
}

/// One message of `len` bytes from `a` to `b`, then one back.
async fn message_each_way<S: SessionKeys + 'static>(
    name: &str,
    a: &Connection<S>,
    b: &Connection<S>,
    len: usize,
) {
    let there = pattern(len, 1);
    a.send_message(&there)
        .await
        .expect("initiator sends a message");
    let got = b.recv_message().await.expect("responder reads the message");
    assert!(
        got == there,
        "{name}: the responder read the message intact"
    );
    let back = pattern(len, 2);
    b.send_message(&back)
        .await
        .expect("responder sends a message");
    let got = a.recv_message().await.expect("initiator reads the message");
    assert!(got == back, "{name}: the initiator read the message intact");
}

/// `payload` on a bidirectional stream that `from` opens and finishes; `to`
/// accepts it and reads to the end.
async fn stream_one_way<S: SessionKeys + 'static>(
    name: &str,
    from: &Connection<S>,
    to: &Connection<S>,
    payload: &[u8],
) {
    let send = async {
        let stream = from.open_bi().await.expect("open a stream");
        let (mut tx, _rx) = stream.split();
        let mut off = 0;
        while off < payload.len() {
            off += tx.write(&payload[off..]).await.expect("write the stream");
        }
        tx.finish().await.expect("finish the stream");
        tx
    };
    let recv = async {
        let stream = to.accept_bi().await.expect("accept the stream");
        let (_tx, mut rx) = stream.split();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4096];
        while let Some(n) = rx.read(&mut buf).await.expect("read the stream") {
            got.extend_from_slice(&buf[..n]);
        }
        got
    };
    let (_held, got) = tokio::join!(send, recv);
    assert!(
        got.as_slice() == payload,
        "{name}: {} stream bytes arrived intact (got {})",
        payload.len(),
        got.len()
    );
}

/// A 4 160-byte message and a 64 KiB stream each way.
async fn exchange<S: SessionKeys + 'static>(name: &str, a: &Connection<S>, b: &Connection<S>) {
    message_each_way(name, a, b, 4160).await;
    stream_one_way(name, a, b, &pattern(65_536, 3)).await;
    stream_one_way(name, b, a, &pattern(65_536, 4)).await;
}

fn is_no_answer(e: &DialError, want_local: bool) -> bool {
    matches!(e, DialError::NoAnswer { local } if *local == want_local)
}

// ═══════════════════════════════════════════════════════════════════════
// Happy path, both parameter sets
// ═══════════════════════════════════════════════════════════════════════

macro_rules! happy_path {
    ($test:ident, $m:ident, $ctx:expr, $init_sizes:expr, $resp_sizes:expr) => {
        // FX-7(8), FX-8(13), FX-9(3)-(5), FX-5: listen and dial reach one
        // connection with equal session identifiers, each side holding the
        // other's proven static key, on the sizes of FX-5. Broken: a session
        // identifier taken before message 4, a remote key from the wrong
        // message or side, roles swapped, the wrong fragment lengths.
        #[tokio::test(start_paused = true)]
        async fn $test() {
            on_local(async {
                let name = stringify!($m);
                let t0 = Instant::now();
                let net = Network::seeded(NET_SEED);
                let id_r = $m::identity(SEED_R);
                let id_i = $m::identity(SEED_I);
                let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
                let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
                let context: Vec<u8> = $ctx;

                let listening = $m::fc(&id_r, w_r, SECRET, &context, RNG_R)
                    .listen(ms(60_000))
                    .expect("listen starts");
                let dialling = $m::fc(&id_i, w_i, SECRET, &context, RNG_I)
                    .dial(resp(), ms(30_000))
                    .expect("dial starts");
                let (got_r, got_i) =
                    bounded(t0, name, async { tokio::join!(listening, dialling) }).await;
                let conn_r = got_r.expect("the window ends connected");
                let conn_i = got_i.expect("the dial ends established");

                assert!(
                    conn_r.session_id() == conn_i.session_id(),
                    "{name}: one session identifier on both sides"
                );
                assert_eq!(
                    conn_i.remote_static().as_ref().to_vec(),
                    key_bytes(&*id_r),
                    "{name}: the initiator holds the responder's static key"
                );
                assert_eq!(
                    conn_r.remote_static().as_ref().to_vec(),
                    key_bytes(&*id_i),
                    "{name}: the responder holds the initiator's static key"
                );
                assert_eq!(
                    conn_i.remote_address(),
                    resp(),
                    "{name}: the initiator's peer is A"
                );
                assert_eq!(
                    conn_r.remote_address(),
                    init(),
                    "{name}: the responder's peer is the confirming packet's source"
                );
                let want_i: Vec<(u8, usize)> = $init_sizes;
                let want_r: Vec<(u8, usize)> = $resp_sizes;
                assert_eq!(
                    i.log.fx_sizes(),
                    want_i,
                    "{name}: initiator's datagrams (FX-5)"
                );
                assert_eq!(
                    r.log.fx_sizes(),
                    want_r,
                    "{name}: responder's datagrams (FX-5)"
                );
                for s in i.log.all().iter().chain(r.log.all().iter()) {
                    assert!(
                        (FX1..=FX4).contains(&s.ty) || s.ty == DATA,
                        "{name}: a first-contact endpoint sent type {:#04x} (FX-1(4))",
                        s.ty
                    );
                }

                bounded(t0, name, exchange(name, &conn_i, &conn_r)).await;
            })
            .await;
        }
    };
}

happy_path!(
    first_contact_connects_on_ml_kem_768,
    s768,
    b"x".to_vec(),
    vec![(FX1, 623), (FX1, 623), (FX3, 1187), (FX3, 1187)],
    vec![(FX2, 1179), (FX2, 1179), (FX4, 1147)]
);

happy_path!(
    first_contact_connects_on_ml_kem_1024,
    s1024,
    vec![0x5c; 255],
    vec![
        (FX1, 815),
        (FX1, 815),
        (FX3, 1088),
        (FX3, 1088),
        (FX3, 1089)
    ],
    vec![
        (FX2, 1083),
        (FX2, 1083),
        (FX2, 1083),
        (FX4, 827),
        (FX4, 827)
    ]
);

// ═══════════════════════════════════════════════════════════════════════
// The key check
// ═══════════════════════════════════════════════════════════════════════

// FX-8(6), FX-8(7): dial_checked hands the application the responder's
// claimed key once, before message 3 is written, and a true verdict goes on
// to a connection. Broken: the check run after message 3 (an FX3 already on
// the wire when it runs), run twice, given another key, or its verdict
// ignored.
#[tokio::test(start_paused = true)]
async fn dial_checked_accepting_the_key_connects() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());

        let calls = Rc::new(Cell::new(0u32));
        let fx3_before_check = Rc::new(Cell::new(usize::MAX));
        let want = key_bytes(&*id_r);
        let check = {
            let (calls, fx3_before_check, log) =
                (calls.clone(), fx3_before_check.clone(), i.log.clone());
            move |key: &MlKem768PublicKey| {
                calls.set(calls.get() + 1);
                fx3_before_check.set(log.count(FX3));
                key.as_ref() == want.as_slice()
            }
        };

        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let (got_r, got_i) =
            bounded(t0, "checked", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the checked dial ends established");
        assert_eq!(calls.get(), 1, "the check runs exactly once");
        assert_eq!(fx3_before_check.get(), 0, "no message 3 before the check");
        assert!(i.log.count(FX3) >= 1, "message 3 follows the true verdict");
        assert!(conn_r.session_id() == conn_i.session_id());
        message_each_way("checked", &conn_i, &conn_r, 100).await;
    })
    .await;
}

// FX-8(6), FX-8(12), FX-8(14): a refused key ends the dial "refused" with
// nothing more sent, the secret not spent; the responder never sees a
// message 3 and its window later expires at its deadline. Broken: message 3
// sent anyway, message 1 still resent after the refusal, the outcome reported
// as "no answer" or with the secret marked spent, the responder spent.
#[tokio::test(start_paused = true)]
async fn dial_checked_refusing_the_key_ends_refused_and_sends_nothing_more() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let seen = Rc::new(RefCell::new(Vec::new()));
        let check = {
            let seen = seen.clone();
            move |key: &MlKem768PublicKey| {
                seen.borrow_mut().push(key.as_ref().to_vec());
                false
            }
        };

        let listening = Box::pin(
            s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(30_000))
                .expect("listen starts"),
        );
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial_checked(resp(), ms(20_000), check)
            .expect("dial_checked starts");
        let err = match bounded(t0, "refused", dialling).await {
            Ok(_) => panic!("a refused key must not connect"),
            Err(e) => e,
        };
        assert!(matches!(err, DialError::Refused), "outcome {err:?}");
        assert!(
            !err.secret_spent(),
            "no message 3 was sent: the secret is not spent"
        );
        assert_eq!(
            *seen.borrow(),
            vec![key_bytes(&*id_r)],
            "the check saw the claimed key once"
        );
        let sent_by_refusal = i.log.len();
        let refused_at = t0.elapsed();

        let mut listening = listening;
        reach(t0, ms(29_999)).await;
        assert!(
            is_pending(&mut listening).await,
            "the window is still open at 29 999 ms"
        );
        let got = bounded(t0, "expiry", listening).await;
        assert!(
            matches!(got, Err(ListenError::Expired)),
            "the window expires, nothing spent"
        );
        assert_eq!(t0.elapsed(), ms(30_000), "at its deadline exactly");

        assert_eq!(
            i.log.len(),
            sent_by_refusal,
            "nothing sent after the refusal at {refused_at:?}: {:?}",
            i.log.from(refused_at)
        );
        assert_eq!(i.log.count(FX3), 0, "no message 3 was ever sent");
        assert!(
            net.tap().datagrams().iter().all(|(_, _, b)| b[0] != FX3),
            "no FX3_FRAG on the fabric"
        );
        assert_eq!(r.log.count(FX4), 0, "the responder wrote no message 4");
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// Wrong secret, expiry, the window's deadline
// ═══════════════════════════════════════════════════════════════════════

// FX-6(4), FX-8(2), FX-8(3), FX-8(11), FX-8(12): a dial without the window's
// secret gets no datagram at all from the responder, resends message 1 on
// the 250 ms doubling schedule with at most 4 message 1s, and ends "no
// answer" at its deadline exactly, secret not spent; the window stays open
// and a second dial, with the secret, then connects. Broken: an answer to a
// fragment whose mac1 fails, a jittered or shortened resend wait, a fifth
// message 1, the dial ending before or after D, the window spent or closed by
// the wrong dial.
#[tokio::test(start_paused = true)]
async fn wrong_secret_gets_no_answer_and_the_window_then_serves_a_genuine_dial() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());

        let mut listening = Box::pin(
            s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts"),
        );
        let mut wrong = Box::pin(
            s768::fc(&id_i, w_i, OTHER_SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(20_000))
                .expect("dial starts"),
        );
        reach(t0, ms(19_999)).await;
        assert!(
            is_pending(&mut wrong).await,
            "the dial is still on at 19 999 ms"
        );
        let err = match bounded(t0, "wrong secret", wrong).await {
            Ok(_) => panic!("a wrong secret must not connect"),
            Err(e) => e,
        };
        assert!(is_no_answer(&err, false), "outcome {err:?}");
        assert!(!err.secret_spent(), "no message 3: the secret is not spent");
        assert_eq!(t0.elapsed(), ms(20_000), "the dial ends at D exactly");

        assert_eq!(
            r.log.len(),
            0,
            "the responder sent nothing: {:?}",
            r.log.all()
        );
        let fx1_at = i.log.instants(FX1);
        assert_eq!(
            fx1_at[..5],
            [ms(0), ms(250), ms(750), ms(1_750), ms(3_750)],
            "message 1 resends at 250, 750, 1 750, 3 750 ms (FX-8(2))"
        );
        assert!(
            i.log.from(ms(20_000)).is_empty(),
            "nothing sent at or after D"
        );
        let mut indices: Vec<[u8; 4]> = net
            .tap()
            .datagrams()
            .iter()
            .filter(|(src, _, b)| *src == init() && b[0] == FX1)
            .map(|(_, _, b)| [b[2], b[3], b[4], b[5]])
            .collect();
        indices.sort_unstable();
        indices.dedup();
        assert!(
            (1..=4).contains(&indices.len()),
            "at most 4 message 1s per dial, saw {} indices",
            indices.len()
        );
        assert!(is_pending(&mut listening).await, "the window is still open");

        let (w_i2, _i2) = side(&net, t0, addr(3), FlakyPolicy::perfect());
        let genuine = s768::fc(&id_i, w_i2, SECRET, CONTEXT, [5; 32])
            .dial(resp(), ms(30_000))
            .expect("second dial starts");
        let (got_r, got_i) =
            bounded(t0, "genuine", async { tokio::join!(listening, genuine) }).await;
        let conn_r = got_r.expect("the window connects the genuine dial");
        let conn_i = got_i.expect("the genuine dial connects");
        assert!(conn_r.session_id() == conn_i.session_id());
        assert_eq!(
            conn_r.remote_address(),
            addr(3),
            "connected to the second dialler"
        );
    })
    .await;
}

// FX-7(10), FX-11(5): a window nobody dials ends "expired" at its deadline,
// not 1 ms before, having sent nothing. Broken: a deadline off by one in
// either direction, an expiry reported as "unconfirmed" or as a close.
#[tokio::test(start_paused = true)]
async fn an_undialled_window_expires_at_its_deadline() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let mut listening = Box::pin(
            s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(30_000))
                .expect("listen starts"),
        );
        reach(t0, ms(29_999)).await;
        assert!(is_pending(&mut listening).await, "open at 29 999 ms");
        let got = bounded(t0, "expiry", listening).await;
        assert!(
            matches!(got, Err(ListenError::Expired)),
            "the window expires"
        );
        assert_eq!(t0.elapsed(), ms(30_000), "at 30 000 ms exactly");
        assert_eq!(r.log.len(), 0, "an undialled window sends nothing");
    })
    .await;
}

// FX-7(2)(2), FX-11 (deadline D): a message 1 that arrives exactly 4 000 ms
// before D is answered and connects. Broken: the "less than FX_HALF_OPEN_MS
// away" test written as "at most", which refuses this dial.
#[tokio::test(start_paused = true)]
async fn a_message_1_4000_ms_before_the_deadline_is_answered() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(10_000))
            .expect("listen starts");
        reach(t0, ms(6_000)).await;
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) = bounded(t0, "late", async { tokio::join!(listening, dialling) }).await;
        assert_eq!(r.log.first(FX2), Some(ms(6_000)), "answered at 6 000 ms");
        got_r.expect("the window connects");
        got_i.expect("the dial connects");
    })
    .await;
}

// FX-7(2)(2), FX-11 (deadline D): a message 1 that arrives 3 999 ms before D
// is not answered, nor is any later one; the window expires at D and the dial
// ends "no answer" at its own deadline. Broken: the deadline check missing
// or written as "at most 3 999 ms", which answers it.
#[tokio::test(start_paused = true)]
async fn a_message_1_3999_ms_before_the_deadline_is_not_answered() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = Box::pin(
            s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(10_000))
                .expect("listen starts"),
        );
        reach(t0, ms(6_001)).await;
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(5_000))
            .expect("dial starts");
        let got = bounded(t0, "window", listening).await;
        assert!(
            matches!(got, Err(ListenError::Expired)),
            "the window expires"
        );
        assert_eq!(t0.elapsed(), ms(10_000), "at its deadline");
        let got = bounded(t0, "dial", dialling).await;
        match got {
            Ok(_) => panic!("an unanswered dial must not connect"),
            Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
        }
        assert_eq!(
            t0.elapsed(),
            ms(11_001),
            "the dial ends at its own deadline"
        );
        assert_eq!(r.log.len(), 0, "nothing answered: {:?}", r.log.all());
    })
    .await;
}

// FX-1(5), FX-7(12): once the window has ended connected, a further dial
// with its secret finds nothing: the responder sends it no datagram and the
// dial ends "no answer". Broken: a responder that reopens its window or
// answers a message 1 after the connection was made.
#[tokio::test(start_paused = true)]
async fn a_dial_after_the_window_was_spent_finds_nothing() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "first", async { tokio::join!(listening, dialling) }).await;
        let _conn_r = got_r.expect("connected");
        let _conn_i = got_i.expect("established");

        let late = addr(3);
        let (w_late, _late) = side(&net, t0, late, FlakyPolicy::perfect());
        let start = t0.elapsed();
        let again = s768::fc(&id_i, w_late, SECRET, CONTEXT, [6; 32])
            .dial(resp(), ms(10_000))
            .expect("the second dial starts");
        match bounded(t0, "second", again).await {
            Ok(_) => panic!("a spent window must not connect a second dial"),
            Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
        }
        assert_eq!(
            t0.elapsed(),
            start + ms(10_000),
            "the second dial ends at its deadline"
        );
        let to_late: Vec<Sent> = r.log.all().into_iter().filter(|s| s.to == late).collect();
        assert!(
            to_late.is_empty(),
            "the responder answered the late dial: {to_late:?}"
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// Lost message 4, lost confirmation
// ═══════════════════════════════════════════════════════════════════════

// FX-7(9), FX-7(14), FX-8(10), FX-8(12), FX-12(2): with every message 4 lost
// the dial ends "no proof" 2 000 ms after its first message 3 and the
// window "unconfirmed" 4 000 ms after its first message 4, each not 1 ms
// before; the secret is spent and the initiator sends nothing afterwards.
// Broken: the message-4 wait restarted by a resend, the confirmation lifetime
// counted from elsewhere, "no proof" reported as "no answer", the secret
// reported reusable, message 3 still resent after the end.
#[tokio::test(start_paused = true)]
async fn lost_message_4_ends_no_proof_and_unconfirmed() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        r.swallow(FX4);

        let mut listening = Box::pin(
            s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts"),
        );
        let mut dialling = Box::pin(
            s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(30_000))
                .expect("dial starts"),
        );
        reach(t0, ms(1)).await;
        let t3 = i.log.first(FX3).expect("message 3 was sent");
        let spend = r.log.first(FX4).expect("message 4 was written");

        reach(t0, t3 + ms(1_999)).await;
        assert!(
            is_pending(&mut dialling).await,
            "still waiting at t3 + 1 999 ms"
        );
        let err = match bounded(t0, "no proof", dialling).await {
            Ok(_) => panic!("no message 4 arrived: the dial must not connect"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DialError::NoProof { local: false }),
            "outcome {err:?}"
        );
        assert!(
            err.secret_spent(),
            "message 3 was sent: the secret is spent"
        );
        assert_eq!(
            t0.elapsed(),
            t3 + ms(2_000),
            "no proof at t3 + 2 000 ms exactly"
        );
        let ended = t0.elapsed();

        reach(t0, spend + ms(3_999)).await;
        assert!(
            is_pending(&mut listening).await,
            "unconfirmed only at spend + 4 000 ms"
        );
        let got = bounded(t0, "unconfirmed", listening).await;
        assert!(
            matches!(got, Err(ListenError::Unconfirmed)),
            "the window ends unconfirmed"
        );
        assert_eq!(
            t0.elapsed(),
            spend + ms(4_000),
            "at spend + 4 000 ms exactly"
        );

        reach(t0, ms(20_000)).await;
        assert!(
            i.log.from(ended).is_empty(),
            "the initiator sent after no proof: {:?}",
            i.log.from(ended)
        );
        assert_eq!(
            i.log.count(FX1),
            2,
            "one message 1, never resent after message 2"
        );
        assert_eq!(i.log.count(DATA), 0, "nothing under the session's keys");
        assert_eq!(
            i.log.instants(FX3),
            [t3, t3 + ms(250), t3 + ms(750), t3 + ms(1_750)],
            "message 3 resends at 250, 750, 1 750 ms after t3 (FX-8(7))"
        );
    })
    .await;
}

// FX-7(14), FX-8(13), FX-12(2): with every Data packet of the responder lost,
// the window ends connected while the dial ends "unconfirmed" 6 000 ms after
// message 4 was read, not 1 ms before; the secret is spent and the installed
// session's keys are dropped: the initiator sends nothing afterwards. Broken:
// the dead timeout or the confirmation lifetime used instead of 6 000 ms, the
// wait restarted, the installed connection kept alive after the end.
#[tokio::test(start_paused = true)]
async fn lost_confirmation_answer_ends_unconfirmed_and_connected() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        r.swallow(DATA);

        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let mut dialling = Box::pin(
            s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(30_000))
                .expect("dial starts"),
        );
        let conn_r = bounded(t0, "listen", listening)
            .await
            .expect("the window ends connected");
        assert_eq!(conn_r.remote_static().as_ref().to_vec(), key_bytes(&*id_i));
        let read4 = i
            .log
            .first(DATA)
            .expect("the confirmation was sent at the read of message 4");

        reach(t0, read4 + ms(5_999)).await;
        assert!(
            is_pending(&mut dialling).await,
            "still confirming at read4 + 5 999 ms"
        );
        let err = match bounded(t0, "unconfirmed", dialling).await {
            Ok(_) => panic!("nothing of the responder arrived: the dial must not establish"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DialError::Unconfirmed { local: false }),
            "outcome {err:?}"
        );
        assert!(err.secret_spent(), "after message 4 the secret is spent");
        assert_eq!(
            t0.elapsed(),
            read4 + ms(6_000),
            "at read4 + 6 000 ms exactly"
        );
        let ended = t0.elapsed();
        assert!(
            i.log.count(DATA) >= 2,
            "the confirmation was resent while confirming"
        );

        reach(t0, ms(40_000)).await;
        assert!(
            i.log.from(ended).is_empty(),
            "the initiator sent after its dial ended: {:?}",
            i.log.from(ended)
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// Setup refusals
// ═══════════════════════════════════════════════════════════════════════

/// Whether a refusal is the one expected.
type Want = fn(&SetupError) -> bool;

/// Give up a handle: its drop is the operation under test.
fn discard<T>(handle: T) {
    let _gone = handle;
}

fn refused<T>(what: &str, got: Result<T, SetupError>) -> SetupError {
    match got {
        Ok(_) => panic!("{what}: accepted, should be refused"),
        Err(e) => e,
    }
}

/// After a refusal: nothing on the fabric, and the wire no longer held.
async fn nothing_started(what: &str, net: &Network, s: &Side) {
    settle().await;
    assert!(
        net.tap().is_empty(),
        "{what}: a datagram was sent: {:?}",
        net.tap().snapshot()
    );
    assert_eq!(net.sends(), 0, "{what}: a send was attempted");
    assert!(
        s.wire_released(),
        "{what}: the wire is still held (a task was spawned)"
    );
}

// FX-2(3): an empty context, a 256-byte context and a context holding the
// 32 secret bytes as a contiguous run are refused before anything is sent or
// spawned, on both roles; 1 byte, 255 bytes and a context holding only 31 of
// the secret's bytes are accepted. Broken: a bound off by one either way, a
// containment test that misses the run or refuses a partial overlap, a check
// made after the driver started.
#[tokio::test(start_paused = true)]
async fn the_context_is_checked_before_anything_starts() {
    on_local(async {
        let t0 = Instant::now();
        let id = s768::identity(SEED_R);
        let mut holds_secret = b"before ".to_vec();
        holds_secret.extend_from_slice(&SECRET);
        holds_secret.extend_from_slice(b" after");
        let mut holds_31 = b"before ".to_vec();
        holds_31.extend_from_slice(&SECRET[..31]);
        holds_31.extend_from_slice(b" after");

        let bad: [(&str, Vec<u8>, Want); 3] = [
            ("empty", Vec::new(), |e| {
                matches!(e, SetupError::EmptyContext)
            }),
            ("256 bytes", vec![0x41; 256], |e| {
                matches!(e, SetupError::ContextTooLong)
            }),
            ("holds the secret", holds_secret, |e| {
                matches!(e, SetupError::ContextContainsSecret)
            }),
        ];
        for (n, (what, ctx, want)) in bad.iter().enumerate() {
            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(10 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                what,
                s768::fc(&id, w, SECRET, ctx, RNG_R).listen(ms(60_000)),
            );
            assert!(want(&e), "listen, {what}: got {e:?}");
            nothing_started(what, &net, &s).await;

            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(20 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                what,
                s768::fc(&id, w, SECRET, ctx, RNG_I).dial(resp(), ms(30_000)),
            );
            assert!(want(&e), "dial, {what}: got {e:?}");
            nothing_started(what, &net, &s).await;

            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(30 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                what,
                s768::fc(&id, w, SECRET, ctx, RNG_I).dial_checked(resp(), ms(30_000), |_| true),
            );
            assert!(want(&e), "dial_checked, {what}: got {e:?}");
            nothing_started(what, &net, &s).await;

            let text = format!("{e} {e:?}");
            for b in [
                format!("{:02x}{:02x}{:02x}", SECRET[0], SECRET[1], SECRET[2]),
                format!("{}, {}, {}", SECRET[0], SECRET[1], SECRET[2]),
            ] {
                assert!(
                    !text.contains(&b),
                    "{what}: the error shows the secret: {text}"
                );
            }
        }

        let good: [(&str, Vec<u8>); 3] = [
            ("1 byte", b"x".to_vec()),
            ("255 bytes", vec![0x41; 255]),
            ("31 of the secret's bytes", holds_31),
        ];
        for (n, (what, ctx)) in good.iter().enumerate() {
            let net = Network::seeded(NET_SEED);
            let (w, _s) = side(&net, t0, addr(40 + n as u8), FlakyPolicy::perfect());
            let listening = s768::fc(&id, w, SECRET, ctx, RNG_R)
                .listen(ms(60_000))
                .unwrap_or_else(|e| panic!("listen, {what}: refused with {e:?}"));
            listening.close();
            let (w, _s) = side(&net, t0, addr(50 + n as u8), FlakyPolicy::perfect());
            let dialling = s768::fc(&id, w, SECRET, ctx, RNG_I)
                .dial(nowhere(), ms(30_000))
                .unwrap_or_else(|e| panic!("dial, {what}: refused with {e:?}"));
            let _ = dialling.cancel();
        }
    })
    .await;
}

// FX-11(3): the window and the dial are each at most 120 s: 120 s is
// accepted and ends at 120 s exactly, 120 s + 1 ms and 121 s are refused
// before anything starts. Broken: a bound off by one in either direction, a
// window clamped instead of refused, a refusal after the driver started.
#[tokio::test(start_paused = true)]
async fn the_window_is_at_most_120_s_on_both_roles() {
    on_local(async {
        let t0 = Instant::now();
        let id = s768::identity(SEED_R);
        for (n, too_long) in [ms(120_001), ms(121_000)].into_iter().enumerate() {
            let what = format!("{too_long:?}");
            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(10 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                &what,
                s768::fc(&id, w, SECRET, CONTEXT, RNG_R).listen(too_long),
            );
            assert!(
                matches!(e, SetupError::WindowTooLong),
                "listen {what}: got {e:?}"
            );
            nothing_started(&what, &net, &s).await;

            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(20 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                &what,
                s768::fc(&id, w, SECRET, CONTEXT, RNG_I).dial(resp(), too_long),
            );
            assert!(
                matches!(e, SetupError::WindowTooLong),
                "dial {what}: got {e:?}"
            );
            nothing_started(&what, &net, &s).await;

            let net = Network::seeded(NET_SEED);
            let (w, s) = side(&net, t0, addr(30 + n as u8), FlakyPolicy::perfect());
            let e = refused(
                &what,
                s768::fc(&id, w, SECRET, CONTEXT, RNG_I).dial_checked(resp(), too_long, |_| true),
            );
            assert!(
                matches!(e, SetupError::WindowTooLong),
                "dial_checked {what}: got {e:?}"
            );
            nothing_started(&what, &net, &s).await;
        }

        let net = Network::seeded(NET_SEED);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let mut listening = Box::pin(
            s768::fc(&id, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(120_000))
                .expect("a 120 s window is accepted"),
        );
        let mut dialling = Box::pin(
            s768::fc(&s768::identity(SEED_I), w_i, SECRET, CONTEXT, RNG_I)
                .dial(nowhere(), ms(120_000))
                .expect("a 120 s dial is accepted"),
        );
        reach(t0, ms(119_999)).await;
        assert!(
            is_pending(&mut listening).await,
            "the window is open at 119 999 ms"
        );
        assert!(
            is_pending(&mut dialling).await,
            "the dial is on at 119 999 ms"
        );
        let (got_r, got_i) =
            bounded(t0, "120 s", async { tokio::join!(listening, dialling) }).await;
        assert!(
            matches!(got_r, Err(ListenError::Expired)),
            "the window expires"
        );
        match got_i {
            Ok(_) => panic!("nobody answers"),
            Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
        }
        assert_eq!(t0.elapsed(), ms(120_000), "both end at 120 s exactly");
        assert_eq!(r.log.len(), 0);
    })
    .await;
}

// FX-11(3), FX-11(5): a zero window or a zero dial is accepted and ends at
// once: the window "expired", the dial "no answer", with no datagram sent.
// Broken: a zero duration refused, or a dial that sends message 1 although
// its deadline has already passed.
#[tokio::test(start_paused = true)]
async fn a_zero_window_and_a_zero_dial_end_at_once() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = s768::fc(&s768::identity(SEED_R), w_r, SECRET, CONTEXT, RNG_R)
            .listen(Duration::ZERO)
            .expect("a zero window is accepted");
        let dialling = s768::fc(&s768::identity(SEED_I), w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), Duration::ZERO)
            .expect("a zero dial is accepted");
        let (got_r, got_i) = bounded(t0, "zero", async { tokio::join!(listening, dialling) }).await;
        assert!(
            matches!(got_r, Err(ListenError::Expired)),
            "the zero window expires"
        );
        match got_i {
            Ok(_) => panic!("a zero dial must not connect"),
            Err(e) => {
                assert!(is_no_answer(&e, false), "outcome {e:?}");
                assert!(!e.secret_spent());
            }
        }
        assert_eq!(t0.elapsed(), Duration::ZERO, "both at once");
        settle().await;
        assert_eq!(
            net.sends(),
            0,
            "no datagram from either: {:?}",
            net.tap().snapshot()
        );
    })
    .await;
}

// FX-8(13), FX-11(4): a dial refuses a configuration whose dead timeout is
// below 6 000 ms (5 999 ms), on dial and dial_checked, before anything
// starts; 6 000 ms is accepted, and a window accepts 5 999 ms. Broken: the
// bound off by one, the refusal applied to listen, or no refusal (the
// installed session would die before the confirmation wait ends).
#[tokio::test(start_paused = true)]
async fn a_dial_needs_a_dead_timeout_of_at_least_6000_ms() {
    on_local(async {
        let t0 = Instant::now();
        let short = Config::new().with_timing_profile(
            TimingProfile::try_new(Duration::from_secs(2), ms(5_999)).expect("a valid profile"),
        );
        let enough = Config::new().with_timing_profile(
            TimingProfile::try_new(Duration::from_secs(2), ms(6_000)).expect("a valid profile"),
        );
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);

        let net = Network::seeded(NET_SEED);
        let (w, s) = side(&net, t0, addr(10), FlakyPolicy::perfect());
        let e = refused(
            "dial 5 999 ms",
            s768::fc(&id_i, w, SECRET, CONTEXT, RNG_I)
                .config(short.clone())
                .dial(resp(), ms(30_000)),
        );
        assert!(
            matches!(e, SetupError::DeadTimeoutTooShort),
            "dial: got {e:?}"
        );
        nothing_started("dial 5 999 ms", &net, &s).await;

        let net = Network::seeded(NET_SEED);
        let (w, s) = side(&net, t0, addr(11), FlakyPolicy::perfect());
        let e = refused(
            "dial_checked 5 999 ms",
            s768::fc(&id_i, w, SECRET, CONTEXT, RNG_I)
                .config(short.clone())
                .dial_checked(resp(), ms(30_000), |_| true),
        );
        assert!(
            matches!(e, SetupError::DeadTimeoutTooShort),
            "dial_checked: got {e:?}"
        );
        nothing_started("dial_checked 5 999 ms", &net, &s).await;

        let net = Network::seeded(NET_SEED);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .config(short)
            .listen(ms(60_000))
            .expect("a window accepts a 5 999 ms dead timeout");
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .config(enough)
            .dial(resp(), ms(30_000))
            .expect("a dial accepts a 6 000 ms dead timeout");
        let (got_r, got_i) =
            bounded(t0, "profiles", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("connected");
        let conn_i = got_i.expect("established");
        message_each_way("profiles", &conn_i, &conn_r, 100).await;
    })
    .await;
}

// FX-2(3), FX-7, FX-8: an identity, a wire and a secret are each required,
// on both roles, and their absence is a setup error, not a panic, before
// anything starts.
// Broken: a missing part that panics, or that is reported as another error.
#[tokio::test(start_paused = true)]
async fn a_missing_identity_wire_or_secret_is_a_setup_error() {
    on_local(async {
        let t0 = Instant::now();
        let id = s768::identity(SEED_R);
        type Fc = s768::Fc;

        let net = Network::seeded(NET_SEED);
        let (w, s) = side(&net, t0, addr(10), FlakyPolicy::perfect());
        let e = refused(
            "no identity",
            Fc::builder()
                .wire(w)
                .secret(Psk::from_bytes(SECRET))
                .context(CONTEXT)
                .rng_seed(RNG_R)
                .listen(ms(60_000)),
        );
        assert!(
            matches!(e, SetupError::MissingIdentity),
            "listen: got {e:?}"
        );
        nothing_started("no identity", &net, &s).await;
        let (w, s) = side(&net, t0, addr(11), FlakyPolicy::perfect());
        let e = refused(
            "no identity",
            Fc::builder()
                .wire(w)
                .secret(Psk::from_bytes(SECRET))
                .context(CONTEXT)
                .rng_seed(RNG_I)
                .dial(resp(), ms(30_000)),
        );
        assert!(matches!(e, SetupError::MissingIdentity), "dial: got {e:?}");
        nothing_started("no identity", &net, &s).await;

        let e = refused(
            "no wire",
            Fc::builder()
                .identity(Rc::clone(&id))
                .secret(Psk::from_bytes(SECRET))
                .context(CONTEXT)
                .listen(ms(60_000)),
        );
        assert!(matches!(e, SetupError::MissingWire), "listen: got {e:?}");
        let e = refused(
            "no wire",
            Fc::builder()
                .identity(Rc::clone(&id))
                .secret(Psk::from_bytes(SECRET))
                .context(CONTEXT)
                .dial(resp(), ms(30_000)),
        );
        assert!(matches!(e, SetupError::MissingWire), "dial: got {e:?}");

        let (w, s) = side(&net, t0, addr(12), FlakyPolicy::perfect());
        let e = refused(
            "no secret",
            Fc::builder()
                .identity(Rc::clone(&id))
                .wire(w)
                .context(CONTEXT)
                .listen(ms(60_000)),
        );
        assert!(matches!(e, SetupError::MissingSecret), "listen: got {e:?}");
        nothing_started("no secret", &net, &s).await;
        let (w, s) = side(&net, t0, addr(13), FlakyPolicy::perfect());
        let e = refused(
            "no secret",
            Fc::builder()
                .identity(Rc::clone(&id))
                .wire(w)
                .context(CONTEXT)
                .dial_checked(resp(), ms(30_000), |_| true),
        );
        assert!(
            matches!(e, SetupError::MissingSecret),
            "dial_checked: got {e:?}"
        );
        nothing_started("no secret", &net, &s).await;
    })
    .await;
}

// FX-1(1), as the ordinary endpoint's builder: listen outside a LocalSet
// panics, naming the LocalSet. Broken: a driver spawned some other way, or a
// silent endpoint that never runs.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "LocalSet")]
async fn listen_outside_a_local_set_panics() {
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let (w, _s) = side(&net, t0, resp(), FlakyPolicy::perfect());
    let _ = s768::fc(&s768::identity(SEED_R), w, SECRET, CONTEXT, RNG_R).listen(ms(60_000));
}

// FX-8(12): the secret may be used again after "no answer" and "refused" and
// never after "no proof" or "unconfirmed", whatever `local` says. Broken: a
// table that marks "no answer" spent, or reads `local` as reusability.
#[test]
fn secret_spent_follows_the_outcome() {
    for local in [false, true] {
        assert!(
            !DialError::NoAnswer { local }.secret_spent(),
            "no answer, local {local}"
        );
        assert!(
            DialError::NoProof { local }.secret_spent(),
            "no proof, local {local}"
        );
        assert!(
            DialError::Unconfirmed { local }.secret_spent(),
            "unconfirmed, local {local}"
        );
    }
    assert!(!DialError::Refused.secret_spent(), "refused");
}

// FX-7(14), FX-8(12): the three error types are errors with a message of their own.
// Broken: a missing Display or Error impl, or an empty message.
#[test]
fn the_error_types_display_and_are_errors() {
    fn error<E: std::error::Error>(e: E) -> String {
        e.to_string()
    }
    for text in [
        error(SetupError::WindowTooLong),
        error(SetupError::DeadTimeoutTooShort),
        error(DialError::Refused),
        error(DialError::NoProof { local: false }),
    ] {
        assert!(!text.is_empty());
    }
    let expired = format!("{:?}", ListenError::Expired);
    let unconfirmed = format!("{:?}", ListenError::Unconfirmed);
    assert_ne!(
        expired, unconfirmed,
        "the two window outcomes are distinct (FX-7(14))"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Close, cancel, drop
// ═══════════════════════════════════════════════════════════════════════

// FX-7(11), FX-12(1): closing the window ends it at once and silently: a
// half-open attempt whose message 2 was lost gets no duplicate answer to the
// initiator's resends. Dropping the window does the same. Broken: a close
// that only stops the future and leaves the driver answering, or a drop that
// leaves the window open.
#[tokio::test(start_paused = true)]
async fn closing_or_dropping_the_window_is_silent() {
    for drop_it in [false, true] {
        on_local(async move {
            let t0 = Instant::now();
            let net = Network::seeded(NET_SEED);
            let id_r = s768::identity(SEED_R);
            let id_i = s768::identity(SEED_I);
            let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
            let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
            r.swallow(FX2);
            let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts");
            let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(10_000))
                .expect("dial starts");
            reach(t0, ms(100)).await;
            assert_eq!(r.log.count(FX2), 2, "message 2 written once, at 0 ms");
            if drop_it {
                discard(listening);
            } else {
                listening.close();
            }
            match bounded(t0, "dial", dialling).await {
                Ok(_) => panic!("a closed window must not connect"),
                Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
            }
            assert!(
                r.log.from(ms(100)).is_empty(),
                "drop {drop_it}: the responder sent after the close: {:?}",
                r.log.from(ms(100))
            );
        })
        .await;
    }
}

// FX-8(15), FX-12(2): cancel ends the dial at once and silently, and reports
// "no answer" before message 3, "no proof" after it, "unconfirmed" after
// message 4, each with the secret's state of FX-8(12). Broken: a cancel
// that reports one outcome for every state, that lets the driver resend
// message 1, message 3 or the confirmation afterwards, or that waits for a
// deadline.
#[tokio::test(start_paused = true)]
async fn cancel_reports_the_state_it_ended_and_is_silent() {
    // (what the responder loses, what the initiator has sent at 100 ms)
    for (lost, stage) in [(FX2, FX1), (FX4, FX3), (DATA, DATA)] {
        on_local(async move {
            let t0 = Instant::now();
            let net = Network::seeded(NET_SEED);
            let id_r = s768::identity(SEED_R);
            let id_i = s768::identity(SEED_I);
            let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
            let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
            r.swallow(lost);
            let _listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts");
            let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(30_000))
                .expect("dial starts");
            reach(t0, ms(100)).await;
            assert!(
                i.log.count(stage) >= 1,
                "stage {stage:#04x} reached by 100 ms"
            );
            let err = dialling.cancel();
            let (want, spent) = match stage {
                FX1 => (matches!(err, DialError::NoAnswer { local: false }), false),
                FX3 => (matches!(err, DialError::NoProof { local: false }), true),
                _ => (matches!(err, DialError::Unconfirmed { local: false }), true),
            };
            assert!(want, "stage {stage:#04x}: outcome {err:?}");
            assert_eq!(
                err.secret_spent(),
                spent,
                "stage {stage:#04x}: secret spent"
            );
            reach(t0, ms(20_000)).await;
            assert!(
                i.log.from(ms(100)).is_empty(),
                "stage {stage:#04x}: the initiator sent after the cancel: {:?}",
                i.log.from(ms(100))
            );
        })
        .await;
    }
}

// FX-8(15): dropping the dial cancels it silently: after message 3, no
// resend of message 3 follows. Broken: a drop that leaves the driver
// running.
#[tokio::test(start_paused = true)]
async fn dropping_the_dial_is_a_silent_cancel() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        r.swallow(FX4);
        let _listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        reach(t0, ms(100)).await;
        assert_eq!(i.log.count(FX3), 2, "message 3 sent once by 100 ms");
        discard(dialling);
        reach(t0, ms(20_000)).await;
        assert!(
            i.log.from(ms(100)).is_empty(),
            "sent after the drop: {:?}",
            i.log.from(ms(100))
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// A lossy fabric
// ═══════════════════════════════════════════════════════════════════════

macro_rules! lossy_seeds {
    ($test:ident, $m:ident, $seeds:expr) => {
        // FX-7(1)-(4), FX-8(2)-(4), FX-8(7): loss, duplication and
        // reordering (a delay with jitter) still reach a connection on every
        // seed, with equal session identifiers and a working connection.
        // Broken: a reassembly that loses an out-of-order fragment, a
        // duplicate that is answered as a new attempt, a resend schedule
        // that gives up early.
        #[tokio::test(start_paused = true)]
        async fn $test() {
            for seed in $seeds {
                on_local(async move {
                    let name = format!("{} seed {seed}", stringify!($m));
                    let t0 = Instant::now();
                    let net = Network::seeded(seed);
                    let policy = || {
                        FlakyPolicy::lossy(0.05)
                            .with_duplication(0.1)
                            .with_delay(ms(5), ms(30))
                    };
                    let id_r = $m::identity(SEED_R);
                    let id_i = $m::identity(SEED_I);
                    let (w_r, _r) = side(&net, t0, resp(), policy());
                    let (w_i, _i) = side(&net, t0, init(), policy());
                    let mut rng_r = RNG_R;
                    rng_r[0] = seed as u8;
                    let mut rng_i = RNG_I;
                    rng_i[0] = seed as u8;
                    let listening = $m::fc(&id_r, w_r, SECRET, CONTEXT, rng_r)
                        .listen(ms(120_000))
                        .expect("listen starts");
                    let dialling = $m::fc(&id_i, w_i, SECRET, CONTEXT, rng_i)
                        .dial(resp(), ms(60_000))
                        .expect("dial starts");
                    let (got_r, got_i) =
                        bounded(t0, &name, async { tokio::join!(listening, dialling) }).await;
                    let conn_r = got_r.unwrap_or_else(|e| panic!("{name}: window {e:?}"));
                    let conn_i = got_i.unwrap_or_else(|e| panic!("{name}: dial {e:?}"));
                    assert!(
                        conn_r.session_id() == conn_i.session_id(),
                        "{name}: session id"
                    );
                    bounded(t0, &name, message_each_way(&name, &conn_i, &conn_r, 4160)).await;
                })
                .await;
            }
        }
    };
}

lossy_seeds!(
    loss_duplication_and_reordering_still_connect_768,
    s768,
    1u64..=10
);
lossy_seeds!(
    loss_duplication_and_reordering_still_connect_1024,
    s1024,
    11u64..=20
);

// ═══════════════════════════════════════════════════════════════════════
// An identity of the application's own: not Send, and able to fail
// ═══════════════════════════════════════════════════════════════════════

#[derive(Debug)]
struct OpenFault;

impl fmt::Display for OpenFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the key store refused to open the static key")
    }
}

impl std::error::Error for OpenFault {}

/// A static key behind an `Rc`, so neither this identity nor anything that
/// holds it is `Send`. It counts its opens and fails the next `fail` of them.
#[derive(Clone)]
struct LocalId {
    inner: Rc<s768::Id>,
    opens: Rc<Cell<u32>>,
    fail: Rc<Cell<u32>>,
}

impl LocalId {
    fn new(seed: [u8; 32]) -> Self {
        LocalId {
            inner: s768::identity(seed),
            opens: Rc::new(Cell::new(0)),
            fail: Rc::new(Cell::new(0)),
        }
    }
}

impl Identity for LocalId {
    type Suite = pq768::S;
    type Provider = <s768::Id as Identity>::Provider;
    type Error = OpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        <s768::Id as Identity>::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        self.opens.set(self.opens.get() + 1);
        if self.fail.get() > 0 {
            self.fail.set(self.fail.get() - 1);
            return Err(OpenFault);
        }
        match <s768::Id as Identity>::open(&self.inner) {
            Ok(opened) => Ok(opened),
            Err(never) => match never {},
        }
    }
}

type LocalFc = FirstContact<fx768::Fx, LocalId, Logged>;

fn local_fc(id: &LocalId, wire: Logged, seed: [u8; 32]) -> LocalFc {
    LocalFc::builder()
        .identity(id.clone())
        .wire(wire)
        .config(Config::new())
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
}

// FX-1(1), FX-10(1): the whole endpoint runs on an identity that is not Send, on
// spawn_local, to a connection that carries data. Broken: a Send bound
// anywhere on the first-contact path (this file would not compile).
#[tokio::test(start_paused = true)]
async fn an_identity_that_is_not_send_serves_both_roles() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = LocalId::new(SEED_R);
        let id_i = LocalId::new(SEED_I);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = local_fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = local_fc(&id_i, w_i, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "local id", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("connected");
        let conn_i = got_i.expect("established");
        assert!(conn_r.session_id() == conn_i.session_id());
        assert!(
            id_r.opens.get() >= 1 && id_i.opens.get() >= 1,
            "each side opened its key"
        );
        message_each_way("local id", &conn_i, &conn_r, 4160).await;
    })
    .await;
}

fn local_failures(capture: &Capture) -> Vec<String> {
    capture
        .events()
        .iter()
        .filter(|e| e.field("event") == Some("first_contact_local_failure"))
        .map(|e| format!("{} {} step={:?}", e.target, e.level, e.field("step")))
        .collect()
}

// FX-7(15), FX-13(8): the endpoint logs each of its own local
// failures: a responder whose key store refuses twice drops those message 1s
// unremembered, so the initiator's next resend (750 ms) is answered; each
// refusal is logged exactly once on slither::io. Broken: a message 1
// remembered after a local failure (no answer before the fresh attempt at
// 4 000 ms), a failure logged twice (core and driver) or not at all.
#[tokio::test(start_paused = true)]
async fn a_responder_key_store_failure_is_local_logged_once_and_retried() {
    on_local(async {
        let capture = Capture::install();
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = LocalId::new(SEED_R);
        id_r.fail.set(2);
        let id_i = LocalId::new(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = local_fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = local_fc(&id_i, w_i, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "retry", async { tokio::join!(listening, dialling) }).await;
        got_r.expect("connected");
        got_i.expect("established");
        assert_eq!(
            r.log.first(FX2),
            Some(ms(750)),
            "the third copy, at 750 ms, is answered"
        );
        let logged = local_failures(&capture);
        assert_eq!(
            logged.len(),
            2,
            "two local failures, each logged once: {logged:?}"
        );
        for line in &logged {
            assert!(
                line.starts_with("slither::io ") && line.ends_with("step=Some(\"open\")"),
                "a local failure on slither::io at the open step: {line}"
            );
        }
    })
    .await;
}

// FX-8(16), FX-8(3): an initiator whose key store refuses every open makes
// at most 4 attempts, sends nothing, and ends "no answer" with `local` set;
// each refusal is logged once on slither::io. Broken: `local` not reported,
// a fifth attempt, a failure logged twice, a datagram sent without a key.
#[tokio::test(start_paused = true)]
async fn an_initiator_whose_key_store_always_fails_ends_no_answer_local() {
    on_local(async {
        let capture = Capture::install();
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_i = LocalId::new(SEED_I);
        id_i.fail.set(u32::MAX);
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let dialling = local_fc(&id_i, w_i, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let err = match bounded(t0, "local", dialling).await {
            Ok(_) => panic!("no key, no connection"),
            Err(e) => e,
        };
        assert!(is_no_answer(&err, true), "outcome {err:?}");
        assert!(!err.secret_spent());
        assert_eq!(
            id_i.opens.get(),
            4,
            "four attempts: one and three fresh ones (FX-8(3))"
        );
        assert_eq!(i.log.len(), 0, "nothing sent: {:?}", i.log.all());
        assert_eq!(
            local_failures(&capture).len(),
            4,
            "each logged once: {:?}",
            local_failures(&capture)
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// The trace surface
// ═══════════════════════════════════════════════════════════════════════

fn rejected(capture: &Capture) -> Vec<(String, String)> {
    capture
        .events()
        .iter()
        .filter(|e| e.field("event") == Some("first_contact_msg1_rejected"))
        .map(|e| (e.target.clone(), e.level.clone()))
        .collect()
}

fn mentions_secret(capture: &Capture) -> Vec<String> {
    let hex: String = SECRET[..8].iter().map(|b| format!("{b:02x}")).collect();
    let dec = format!("{}, {}, {}, {}", SECRET[0], SECRET[1], SECRET[2], SECRET[3]);
    capture
        .events()
        .iter()
        .map(|e| format!("{} {:?}", e.message, e.fields))
        .filter(|t| t.contains(&hex) || t.contains(&dec))
        .collect()
}

// FX-7(13), FX-13(8): a dial with the right secret and another context
// passes mac1 and fails to open: the responder logs exactly one warning for
// the window on slither::policy, whatever the number of message 1s, and
// answers none. Broken: a warning per message 1, none at all, another
// target or level, the secret in a log field.
#[tokio::test(start_paused = true)]
async fn a_wrong_context_gives_one_warning_per_window() {
    on_local(async {
        let capture = Capture::install();
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let _listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = s768::fc(&id_i, w_i, SECRET, b"another context", RNG_I)
            .dial(resp(), ms(20_000))
            .expect("dial starts");
        match bounded(t0, "context", dialling).await {
            Ok(_) => panic!("another context must not connect"),
            Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
        }
        assert!(
            i.log.count(FX1) > 2,
            "several message 1s reached the responder"
        );
        assert_eq!(r.log.len(), 0, "none answered");
        assert_eq!(
            rejected(&capture),
            vec![("slither::policy".to_string(), "WARN".to_string())],
            "exactly one warning for the window"
        );
        assert!(
            mentions_secret(&capture).is_empty(),
            "{:?}",
            mentions_secret(&capture)
        );
    })
    .await;
}

// FX-7(13), FX-13(8): a flood of message 1s whose mac1 fails (a dial with
// another secret) logs nothing on slither::policy. Broken: a mac1 failure
// logged, or counted toward the one warning.
#[tokio::test(start_paused = true)]
async fn a_wrong_secret_flood_logs_no_warning() {
    on_local(async {
        let capture = Capture::install();
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = s768::identity(SEED_R);
        let id_i = s768::identity(SEED_I);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let _listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = s768::fc(&id_i, w_i, OTHER_SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(20_000))
            .expect("dial starts");
        let _ = bounded(t0, "flood", dialling).await;
        assert!(i.log.count(FX1) > 2, "a flood of message 1s");
        assert!(rejected(&capture).is_empty(), "{:?}", rejected(&capture));
        let loud: Vec<String> = capture
            .with_target("slither::policy")
            .iter()
            .filter(|e| e.level == "WARN" || e.level == "ERROR")
            .map(|e| e.message.clone())
            .collect();
        assert!(loud.is_empty(), "a mac1 failure was logged: {loud:?}");
        assert!(mentions_secret(&capture).is_empty());
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// A provider of the application's own that can fail an encapsulation
// ═══════════════════════════════════════════════════════════════════════

/// The fault `Faulty` injects, or the wrapped provider's own error.
#[derive(Debug)]
enum ProviderFault<E> {
    Injected,
    Inner(E),
}

impl<E: fmt::Display> fmt::Display for ProviderFault<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderFault::Injected => f.write_str("the key store refused to encapsulate"),
            ProviderFault::Inner(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error> std::error::Error for ProviderFault<E> {}

/// A provider that forwards to the software one and fails the next `fail`
/// encapsulations, counting every encapsulation asked of it.
struct Faulty<P> {
    inner: P,
    fail: Rc<Cell<u32>>,
    encaps: Rc<Cell<u32>>,
}

impl<C: hiss::curve::Curve, P: hiss::provider::CryptoKeyProvider<C>>
    hiss::provider::CryptoKeyProvider<C> for Faulty<P>
{
    type Error = ProviderFault<P::Error>;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner.public_key(key).map_err(ProviderFault::Inner)
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_static_key()
            .map_err(ProviderFault::Inner)
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_ephemeral_key()
            .map_err(ProviderFault::Inner)
    }
}

impl<C: hiss::curve::KemCurve, P: hiss::provider::KemProvider<C>> hiss::provider::KemProvider<C>
    for Faulty<P>
{
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        self.encaps.set(self.encaps.get() + 1);
        if self.fail.get() > 0 {
            self.fail.set(self.fail.get() - 1);
            return Err(ProviderFault::Injected);
        }
        self.inner.encapsulate(peer).map_err(ProviderFault::Inner)
    }

    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.inner
            .decapsulate(key, ciphertext)
            .map_err(ProviderFault::Inner)
    }
}

/// A software identity whose providers share one fault counter.
#[derive(Clone)]
struct FaultyId {
    inner: Rc<s768::Id>,
    fail_encaps: Rc<Cell<u32>>,
    encaps: Rc<Cell<u32>>,
}

impl FaultyId {
    fn new(seed: [u8; 32]) -> Self {
        FaultyId {
            inner: s768::identity(seed),
            fail_encaps: Rc::new(Cell::new(0)),
            encaps: Rc::new(Cell::new(0)),
        }
    }
}

impl Identity for FaultyId {
    type Suite = pq768::S;
    type Provider = Faulty<<s768::Id as Identity>::Provider>;
    type Error = <s768::Id as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        <s768::Id as Identity>::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let (inner, key) = <s768::Id as Identity>::open(&self.inner)?;
        let provider = Faulty {
            inner,
            fail: Rc::clone(&self.fail_encaps),
            encaps: Rc::clone(&self.encaps),
        };
        Ok((provider, key))
    }
}

type FaultyFc = FirstContact<fx768::Fx, FaultyId, Logged>;

// FX-8(6), FX-8(16): a local failure while writing message 3 (our own
// provider refuses the encapsulation) starts a fresh attempt, and that
// attempt's claimed key goes to the key check again before its message 3.
// A check that refuses the second claim ends the dial "refused" with no
// message 3 ever sent and the secret not spent; one that accepts it
// connects. Broken: a check run once per dial, with every later claim
// accepted unchecked (the refusing case connects, and the check sees one
// claim), or a failed write that still sends message 3.
#[tokio::test(start_paused = true)]
async fn a_fresh_attempt_after_a_local_failure_at_message_3_is_checked_again() {
    for second_verdict in [false, true] {
        on_local(async move {
            let name = format!("second verdict {second_verdict}");
            let t0 = Instant::now();
            let net = Network::seeded(NET_SEED);
            let id_r = s768::identity(SEED_R);
            let id_i = FaultyId::new(SEED_I);
            // The initiator's first encapsulation is message 3's.
            id_i.fail_encaps.set(1);
            let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
            let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
            let seen = Rc::new(RefCell::new(Vec::new()));
            let check = {
                let seen = Rc::clone(&seen);
                move |key: &MlKem768PublicKey| {
                    seen.borrow_mut().push(key.as_ref().to_vec());
                    seen.borrow().len() == 1 || second_verdict
                }
            };

            let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts");
            let dialling = FaultyFc::builder()
                .identity(id_i.clone())
                .wire(w_i)
                .config(Config::new())
                .secret(Psk::from_bytes(SECRET))
                .context(CONTEXT)
                .rng_seed(RNG_I)
                .dial_checked(resp(), ms(30_000), check)
                .expect("dial_checked starts");
            let got_i = bounded(t0, &name, dialling).await;

            assert_eq!(id_i.fail_encaps.get(), 0, "{name}: the fault was used");
            assert_eq!(
                *seen.borrow(),
                vec![key_bytes(&*id_r), key_bytes(&*id_r)],
                "{name}: the check saw the claimed key of each message 2"
            );
            if second_verdict {
                let conn_i = got_i.unwrap_or_else(|e| panic!("{name}: dial {e:?}"));
                let conn_r = bounded(t0, &name, listening)
                    .await
                    .unwrap_or_else(|e| panic!("{name}: window {e:?}"));
                assert!(
                    conn_r.session_id() == conn_i.session_id(),
                    "{name}: one session"
                );
                assert_eq!(
                    id_i.encaps.get(),
                    2,
                    "{name}: the failed message 3 and the second attempt's"
                );
                message_each_way(&name, &conn_i, &conn_r, 100).await;
            } else {
                let err = match got_i {
                    Ok(_) => panic!("{name}: a refused second claim must not connect"),
                    Err(e) => e,
                };
                assert!(matches!(err, DialError::Refused), "{name}: outcome {err:?}");
                assert!(!err.secret_spent(), "{name}: no message 3 was sent");
                assert_eq!(id_i.encaps.get(), 1, "{name}: only the failed write");
                assert_eq!(i.log.count(FX3), 0, "{name}: no message 3 was ever sent");
                assert!(
                    net.tap().datagrams().iter().all(|(_, _, b)| b[0] != FX3),
                    "{name}: no FX3_FRAG on the fabric"
                );
                discard(listening);
            }
        })
        .await;
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Outcomes after the fact: a collected result, an abnormal stop
// ═══════════════════════════════════════════════════════════════════════

// FX-8(15), FX-8(12): a cancel after the dial's future has already resolved
// reports what the dial came to: "no answer" stays "no answer", secret not
// spent; after an established dial whose connection was collected, the
// cancel reports "unconfirmed" (the secret is spent) and leaves the
// connection working. Broken: a cancel that, once the result was collected,
// answers "no proof" whatever the dial ended with, or one that closes a
// connection the application holds.
#[tokio::test(start_paused = true)]
async fn a_cancel_after_the_outcome_was_collected_reports_that_outcome() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_i = s768::identity(SEED_I);
        let (w_i, _i) = side(&net, t0, addr(20), FlakyPolicy::perfect());
        let mut dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(nowhere(), ms(1_000))
            .expect("dial starts");
        match bounded(t0, "collected", &mut dialling).await {
            Ok(_) => panic!("nobody answers"),
            Err(e) => assert!(is_no_answer(&e, false), "outcome {e:?}"),
        }
        let again = dialling.cancel();
        assert!(is_no_answer(&again, false), "the cancel reported {again:?}");
        assert!(!again.secret_spent());

        let id_r = s768::identity(SEED_R);
        let (w_r, _r) = side(&net, t0, resp(), FlakyPolicy::perfect());
        let (w_i, _i) = side(&net, t0, init(), FlakyPolicy::perfect());
        let listening = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let mut dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) = bounded(t0, "established", async {
            tokio::join!(listening, &mut dialling)
        })
        .await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the dial ends established");
        let after = dialling.cancel();
        assert!(
            matches!(after, DialError::Unconfirmed { local: false }),
            "the cancel reported {after:?}"
        );
        assert!(after.secret_spent());
        message_each_way("kept", &conn_i, &conn_r, 100).await;
    })
    .await;
}

// FX-7(14), FX-8(15): when the endpoints' tasks stop abnormally (their
// LocalSet dropped), a window that had sent message 4 reports
// "unconfirmed", never "expired"; a window that had spent nothing reports
// "expired"; the dial, confirming then, ends "unconfirmed" with `local` set
// and its secret spent. Broken: an abnormal stop mapped to "expired"
// whatever the window's state, or to "unconfirmed" whatever it.
#[tokio::test(start_paused = true)]
async fn an_abnormal_stop_reports_whether_the_window_was_spent() {
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let id_r = s768::identity(SEED_R);
    let id_i = s768::identity(SEED_I);
    let id_q = s768::identity([5; 32]);
    let set = LocalSet::new();
    let (spent, quiet, dialling) = set
        .run_until(async {
            let (w_r, r) = side(&net, t0, resp(), FlakyPolicy::perfect());
            let (w_i, i) = side(&net, t0, init(), FlakyPolicy::perfect());
            let (w_q, q) = side(&net, t0, addr(21), FlakyPolicy::perfect());
            // The confirmation never leaves the initiator.
            i.swallow(DATA);
            let spent = s768::fc(&id_r, w_r, SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts");
            let quiet = s768::fc(&id_q, w_q, OTHER_SECRET, CONTEXT, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts");
            let dialling = s768::fc(&id_i, w_i, SECRET, CONTEXT, RNG_I)
                .dial(resp(), ms(30_000))
                .expect("dial starts");
            reach(t0, ms(1_000)).await;
            assert!(
                r.log.count(FX4) >= 1,
                "message 4 was sent: the window is spent"
            );
            assert!(i.log.count(DATA) >= 1, "the initiator is confirming");
            assert_eq!(q.log.len(), 0, "the other window sent nothing");
            (spent, quiet, dialling)
        })
        .await;
    drop(set);
    let got = spent.await;
    assert!(
        matches!(got, Err(ListenError::Unconfirmed)),
        "a spent window stopped abnormally: {got:?}"
    );
    let got = quiet.await;
    assert!(
        matches!(got, Err(ListenError::Expired)),
        "a window with nothing spent stopped abnormally: {got:?}"
    );
    match dialling.await {
        Ok(_) => panic!("the dial cannot establish once its task is gone"),
        Err(e) => {
            assert!(
                matches!(e, DialError::Unconfirmed { local: true }),
                "a confirming dial stopped abnormally: {e:?}"
            );
            assert!(e.secret_spent());
        }
    }
}

// FX-2(3): a builder that was never given a context is refused as an empty
// one, on both roles, before anything starts. Broken: a missing context
// read as some default context.
#[tokio::test(start_paused = true)]
async fn a_missing_context_is_refused_as_empty() {
    on_local(async {
        let t0 = Instant::now();
        let id = s768::identity(SEED_R);
        type Fc = s768::Fc;
        let net = Network::seeded(NET_SEED);

        let (w, s) = side(&net, t0, addr(30), FlakyPolicy::perfect());
        let e = refused(
            "no context",
            Fc::builder()
                .identity(Rc::clone(&id))
                .wire(w)
                .secret(Psk::from_bytes(SECRET))
                .rng_seed(RNG_R)
                .listen(ms(60_000)),
        );
        assert!(matches!(e, SetupError::EmptyContext), "listen: got {e:?}");
        nothing_started("no context", &net, &s).await;

        let (w, s) = side(&net, t0, addr(31), FlakyPolicy::perfect());
        let e = refused(
            "no context",
            Fc::builder()
                .identity(Rc::clone(&id))
                .wire(w)
                .secret(Psk::from_bytes(SECRET))
                .rng_seed(RNG_I)
                .dial(resp(), ms(30_000)),
        );
        assert!(matches!(e, SetupError::EmptyContext), "dial: got {e:?}");
        nothing_started("no context", &net, &s).await;
    })
    .await;
}
