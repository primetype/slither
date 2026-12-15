//! The first-contact endpoint's public surface for code generic over the
//! identity, the life of the key check, the window's outcome, the boxed
//! secret, and a key check followed by "no answer"
//! (`docs/spec/16-first-contact.md` FX-7, FX-8, FX-9; `docs/first-contact.md`
//! FXG-5 to FXG-7).
//!
//! # The rig
//!
//! As in `first_contact_flow.rs`: every test runs on tokio's paused clock
//! inside a `LocalSet`, on the in-memory `Network`, with a perfect fabric and
//! no delay. Each endpoint's wire is a `Logged` wrapper that records the type
//! byte of every datagram the endpoint attempts to send and can swallow every
//! datagram of chosen type bytes.
//!
//! The responder listens at `10.0.0.2:4002` on identity seed `[2; 32]`; the
//! initiator dials from `10.0.0.1:4001` on identity seed `[1; 32]`. Other
//! addresses are used once each.
//!
//! Each test's comment names what it checks and the broken implementation
//! it separates.

#![cfg(all(feature = "first-contact", feature = "test-util"))]

use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hiss::curve::mlkem::MlKem768PublicKey;
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::config::Config;
use slither::first_contact::{DialError, FirstContact};
use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareKemIdentity};
use slither::prelude::Wire;
use slither::shell::Connection;
use slither::testutil::{FlakyPolicy, FlakyWire, Network};
use tokio::task::LocalSet;
use tokio::time::{Instant, timeout_at};

// ═══════════════════════════════════════════════════════════════════════
// The suites, declared the way an application declares them
// ═══════════════════════════════════════════════════════════════════════

mod fx768 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
/// The ordinary suite whose software identities hold the static keys.
mod pq768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}

type Fx = fx768::Fx;
type Id = SoftwareKemIdentity<pq768::S>;

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const FX3: u8 = 0x0a;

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
const CONTEXT: &[u8] = b"first-contact generic and outcomes test";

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

/// Far past every instant this file reaches: a bound that never decides a
/// pass, only turns a wait that would hang the paused clock into a failure.
const PATIENCE: Duration = Duration::from_secs(900);

// ═══════════════════════════════════════════════════════════════════════
// The wire
// ═══════════════════════════════════════════════════════════════════════

/// The type byte of every datagram one endpoint attempted to send, and the
/// type bytes its wire swallows.
#[derive(Clone, Default)]
struct Log {
    sent: Rc<RefCell<Vec<u8>>>,
    swallow: Rc<RefCell<Vec<u8>>>,
}

impl Log {
    fn count(&self, ty: u8) -> usize {
        self.sent.borrow().iter().filter(|&&t| t == ty).count()
    }
}

struct Logged {
    inner: FlakyWire,
    log: Log,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        let ty = buf.first().copied().unwrap_or(0xff);
        self.log.sent.borrow_mut().push(ty);
        if self.log.swallow.borrow().contains(&ty) {
            return Ok(buf.len());
        }
        self.inner.send_to(buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

/// A wire at `at` on a perfect fabric, and the test's handle on its log.
fn side(net: &Network, at: SocketAddr) -> (Logged, Log) {
    let log = Log::default();
    let wire = Logged {
        inner: net.wire_with(at, FlakyPolicy::perfect()),
        log: log.clone(),
    };
    (wire, log)
}

// ═══════════════════════════════════════════════════════════════════════
// Identities
// ═══════════════════════════════════════════════════════════════════════

fn software(seed: [u8; 32]) -> Id {
    Id::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation")
}

fn identity(seed: [u8; 32]) -> Rc<Id> {
    Rc::new(software(seed))
}

fn key_bytes<I: Identity>(id: &I) -> Vec<u8>
where
    PublicKeyOf<I>: AsRef<[u8]>,
{
    id.public_static().as_ref().to_vec()
}

/// The builder the healthy endpoints of this file use, the secret given by
/// value.
fn fc(id: &Rc<Id>, wire: Logged, seed: [u8; 32]) -> FirstContact<Fx, Rc<Id>, Logged> {
    FirstContact::<Fx, Rc<Id>, Logged>::builder()
        .identity(Rc::clone(id))
        .wire(wire)
        .config(Config::new())
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
}

// ── A provider of the application's own that can fail an encapsulation ──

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

/// A software identity whose providers share one fault counter. On the
/// initiator, the first encapsulation of an attempt is its message 3's.
#[derive(Clone)]
struct FaultyId {
    inner: Rc<Id>,
    fail_encaps: Rc<Cell<u32>>,
    encaps: Rc<Cell<u32>>,
}

impl FaultyId {
    fn new(seed: [u8; 32]) -> Self {
        FaultyId {
            inner: identity(seed),
            fail_encaps: Rc::new(Cell::new(0)),
            encaps: Rc::new(Cell::new(0)),
        }
    }
}

impl Identity for FaultyId {
    type Suite = pq768::S;
    type Provider = Faulty<<Id as Identity>::Provider>;
    type Error = <Id as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        <Id as Identity>::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let (inner, key) = <Id as Identity>::open(&self.inner)?;
        let provider = Faulty {
            inner,
            fail: Rc::clone(&self.fail_encaps),
            encaps: Rc::clone(&self.encaps),
        };
        Ok((provider, key))
    }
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

/// One short message from `a` to `b`, then one back.
async fn message_each_way(name: &str, a: &Connection<Fx>, b: &Connection<Fx>) {
    let there = b"there".to_vec();
    a.send_message(&there).await.expect("send a message");
    let got = b.recv_message().await.expect("read the message");
    assert!(got == there, "{name}: the message arrived intact");
    let back = b"and back".to_vec();
    b.send_message(&back).await.expect("send a message back");
    let got = a.recv_message().await.expect("read the message back");
    assert!(got == back, "{name}: the answer arrived intact");
}

// ═══════════════════════════════════════════════════════════════════════
// The key check is dropped once it can no longer be called
// ═══════════════════════════════════════════════════════════════════════

// FX-8(6), FX-8(7): the key check cannot be called once message 3 has been
// sent, so what it captured must not live as long as the connection. Right
// after the dial's future resolved to a connection, with that connection
// still alive and carrying data, nothing but the test holds the value the
// check captured. Broken: the endpoint keeping the check for the life of the
// connection (the count is 2). A check dropped at any point before the
// handle polls again, later than message 3 included, is not told apart
// here: the drop at message 3 itself is pinned in
// `first_contact_check_after_message_3.rs`.
#[tokio::test(start_paused = true)]
async fn the_key_check_is_dropped_when_the_dial_establishes() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let want = key_bytes(&*id_r);
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |key: &MlKem768PublicKey| {
                let _held = &captured;
                calls.set(calls.get() + 1);
                key.as_ref() == want.as_slice()
            }
        };

        let listening = tokio::task::spawn_local(
            fc(&id_r, w_r, RNG_R)
                .listen(ms(60_000))
                .expect("listen starts"),
        );
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let conn_i = bounded(t0, "dial", dialling)
            .await
            .expect("the checked dial ends established");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the dial established"
        );
        assert_eq!(calls.get(), 1, "the check ran, once");

        let conn_r = bounded(t0, "window", listening)
            .await
            .expect("the window's task")
            .expect("the window ends connected");
        assert!(conn_r.session_id() == conn_i.session_id());
        message_each_way("established", &conn_i, &conn_r).await;
        assert_eq!(Rc::strong_count(&captured), 1);
    })
    .await;
}

// FX-8(6), FX-8(12): a refused key ends the dial "refused"; when its future
// has resolved, the check and what it captured are gone. Broken: the check
// kept by anything that outlives the endpoint's task, the handle included.
// The task ends in the turn that publishes this outcome, and its fields drop
// with it, so a check the endpoint never drops itself is not told apart: this
// pins the state the documents promise when the future resolves, not the
// order inside that turn.
#[tokio::test(start_paused = true)]
async fn the_key_check_is_dropped_when_the_dial_is_refused() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |_key: &MlKem768PublicKey| {
                let _held = &captured;
                calls.set(calls.get() + 1);
                false
            }
        };

        let _listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let err = match bounded(t0, "refused", dialling).await {
            Ok(_) => panic!("a refused key must not connect"),
            Err(e) => e,
        };
        assert!(matches!(err, DialError::Refused), "outcome {err:?}");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the dial was refused"
        );
        assert_eq!(calls.get(), 1, "the check ran, once");
        assert_eq!(i.count(FX3), 0, "no message 3 was sent");
    })
    .await;
}

// FX-8(11), FX-8(12): a dial that no responder answers ends "no answer" at
// its deadline, the check never called; when its future has resolved, the
// check and what it captured are gone. Broken: the check kept by a handle
// that outlives the dial, or by anything else that outlives the endpoint's
// task. As for a refused key, the task ends in the turn that publishes this
// outcome, so a check the endpoint never drops itself is not told apart.
#[tokio::test(start_paused = true)]
async fn the_key_check_is_dropped_when_the_dial_gets_no_answer() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_i = identity(SEED_I);
        let (w_i, _i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |_key: &MlKem768PublicKey| {
                let _held = &captured;
                calls.set(calls.get() + 1);
                true
            }
        };

        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(nowhere(), ms(5_000), check)
            .expect("dial_checked starts");
        assert_eq!(
            Rc::strong_count(&captured),
            2,
            "the dial holds its check while it runs"
        );
        let err = match bounded(t0, "no answer", dialling).await {
            Ok(_) => panic!("nobody answers: the dial must not connect"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DialError::NoAnswer { local: false, .. }),
            "outcome {err:?}"
        );
        assert_eq!(t0.elapsed(), ms(5_000), "the dial ends at its deadline");
        assert_eq!(calls.get(), 0, "no message 2: the check never ran");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the dial got no answer"
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// The other endings of a checked dial
// ═══════════════════════════════════════════════════════════════════════

// FX-8(16): the first three attempts' message 3 fails in the initiator's own
// key store, after a check that accepted; each failure starts a fresh
// attempt whose message 2 is checked again, and the fourth attempt connects.
// The check is kept across the three failures and gone once the dial has
// established. Broken: the check dropped at its first `true` (the second
// pass would find no check, and the claimed key would be refused), a fresh
// attempt's key accepted unchecked (fewer than four calls), or the check
// kept for the life of the connection.
#[tokio::test(start_paused = true)]
async fn three_failed_message_3_writes_then_the_fourth_attempt_connects() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let faulty = FaultyId::new(SEED_I);
        faulty.fail_encaps.set(3);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let want = key_bytes(&*id_r);
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |key: &MlKem768PublicKey| {
                let _held = &captured;
                calls.set(calls.get() + 1);
                key.as_ref() == want.as_slice()
            }
        };

        let listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = FirstContact::<Fx, FaultyId, Logged>::builder()
            .identity(faulty.clone())
            .wire(w_i)
            .config(Config::new())
            .secret(Psk::from_bytes(SECRET))
            .context(CONTEXT)
            .rng_seed(RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let (got_r, got_i) = bounded(t0, "three failures", async {
            tokio::join!(listening, dialling)
        })
        .await;
        let conn_i = got_i.expect("the fourth attempt establishes");
        let conn_r = got_r.expect("the window ends connected");

        assert_eq!(faulty.fail_encaps.get(), 0, "the three faults were used");
        assert_eq!(calls.get(), 4, "one check per attempt's message 2");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the dial established"
        );
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
        message_each_way("fourth attempt", &conn_i, &conn_r).await;
    })
    .await;
}

// FX-8(15): a key check that panics stops the endpoint's task; the dial
// ends as a cancel would end it before message 3, "no answer" with `local`
// set, the secret not spent and no message 3 sent; when the future has
// resolved, the check and what it captured are gone. Broken: a handle that
// waits for ever once its task has died, an outcome that reports the secret
// spent, or the check kept past the task's end.
#[tokio::test(start_paused = true)]
async fn a_key_check_that_panics_ends_the_dial_with_no_answer() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |_key: &MlKem768PublicKey| -> bool {
                let _held = &captured;
                calls.set(calls.get() + 1);
                panic!("the application's key check panicked, as this test asks");
            }
        };

        let _listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let err = match bounded(t0, "panic", dialling).await {
            Ok(_) => panic!("the check panicked: the dial must not connect"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DialError::NoAnswer { local: true, .. }),
            "outcome {err:?}"
        );
        assert!(!err.secret_spent(), "no message 3: the secret is not spent");
        assert_eq!(calls.get(), 1, "the check ran, once");
        assert_eq!(i.count(FX3), 0, "no message 3 was sent");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after its panic ended the dial"
        );
    })
    .await;
}

// FX-8(15): a dial cancelled before message 2 ends "no answer", the secret
// not spent; once the endpoint's task has run again, the check and what it
// captured are gone, as `dial_checked` documents. Broken: a cancel that
// reports the secret spent, or the check kept after the task has stopped
// (by the handle's shared state, for one).
#[tokio::test(start_paused = true)]
async fn a_cancelled_dial_drops_its_key_check_when_the_task_stops() {
    on_local(async {
        let net = Network::seeded(NET_SEED);
        let id_i = identity(SEED_I);
        let (w_i, i) = side(&net, init());

        let captured = Rc::new(());
        let calls = Rc::new(Cell::new(0u32));
        let check = {
            let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
            move |_key: &MlKem768PublicKey| {
                let _held = &captured;
                calls.set(calls.get() + 1);
                true
            }
        };

        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(nowhere(), ms(30_000), check)
            .expect("dial_checked starts");
        tokio::time::sleep(ms(1_000)).await;
        let err = dialling.cancel();
        assert!(
            matches!(err, DialError::NoAnswer { local: false, .. }),
            "outcome {err:?}"
        );
        assert!(!err.secret_spent(), "no message 3: the secret is not spent");
        tokio::time::sleep(ms(1_000)).await;
        assert_eq!(calls.get(), 0, "no message 2: the check never ran");
        assert_eq!(i.count(FX3), 0, "no message 3 was sent");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the cancelled dial's task stopped"
        );
    })
    .await;
}

// FX-8(6), FX-8(15): a check that cancels the dial from inside itself, and
// then accepts the key, sends no message 3: the cancel ends the dial "no
// answer" and the answer that follows is ignored. Once the endpoint's task
// has run again, the check is gone. Broken: the acceptance acted on after
// the cancel (a message 3 written), a cancel that cannot be made from the
// check (a borrow held across the call panics), or the check kept.
#[tokio::test(start_paused = true)]
async fn a_cancel_from_inside_the_key_check_sends_no_message_3() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, i) = side(&net, init());

        let captured = Rc::new(());
        let handle: Rc<RefCell<Option<Dialling<Fx>>>> = Rc::new(RefCell::new(None));
        let outcome: Rc<RefCell<Option<DialError>>> = Rc::new(RefCell::new(None));
        let check = {
            let (captured, handle, outcome) = (
                Rc::clone(&captured),
                Rc::clone(&handle),
                Rc::clone(&outcome),
            );
            move |_key: &MlKem768PublicKey| {
                let _held = &captured;
                let dialling = handle.borrow_mut().take();
                if let Some(dialling) = dialling {
                    *outcome.borrow_mut() = Some(dialling.cancel());
                }
                true
            }
        };

        let _listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        *handle.borrow_mut() = Some(dialling);
        while outcome.borrow().is_none() {
            assert!(
                t0.elapsed() < PATIENCE,
                "the check never ran: still waiting at t0 + 900 s"
            );
            tokio::time::sleep(ms(10)).await;
        }
        tokio::time::sleep(ms(1_000)).await;

        let err = outcome.borrow_mut().take().expect("the cancel's outcome");
        assert!(
            matches!(err, DialError::NoAnswer { local: false, .. }),
            "outcome {err:?}"
        );
        assert!(!err.secret_spent(), "no message 3: the secret is not spent");
        assert_eq!(i.count(FX3), 0, "no message 3 was sent");
        assert!(handle.borrow().is_none(), "the handle was cancelled");
        assert_eq!(
            Rc::strong_count(&captured),
            1,
            "the key check is still held after the cancelled dial's task stopped"
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// An accepted key check, then "no answer"
// ═══════════════════════════════════════════════════════════════════════

// FX-8(3), FX-8(11), FX-8(12), FX-8(16), FX-9(8): the check accepts the
// responder's key on every attempt, and every attempt's message 3 fails in
// the initiator's own key store, so no message 3 is ever sent: the dial ends
// "no answer" with `local` set and the secret not spent, whatever the check
// said. The same secret and context then serve a second dial, from a new
// endpoint with a healthy identity, into the same window, which establishes.
// Broken: an outcome that reports the secret spent once the check accepted
// ("no proof"), a message 3 sent from a failed write, or a responder whose
// window the first dial spent or closed.
#[tokio::test(start_paused = true)]
async fn an_accepted_key_check_then_no_answer_leaves_the_secret_usable() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let faulty = FaultyId::new(SEED_I);
        faulty.fail_encaps.set(u32::MAX);
        let (w_r, _r) = side(&net, resp());
        let (w_i, i) = side(&net, init());

        let verdicts = Rc::new(RefCell::new(Vec::new()));
        let want = key_bytes(&*id_r);
        let check = {
            let verdicts = Rc::clone(&verdicts);
            move |key: &MlKem768PublicKey| {
                let verdict = key.as_ref() == want.as_slice();
                verdicts.borrow_mut().push(verdict);
                verdict
            }
        };

        let listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = FirstContact::<Fx, FaultyId, Logged>::builder()
            .identity(faulty.clone())
            .wire(w_i)
            .config(Config::new())
            .secret(Psk::from_bytes(SECRET))
            .context(CONTEXT)
            .rng_seed(RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let err = match bounded(t0, "failing dial", dialling).await {
            Ok(_) => panic!("every message 3 failed: the dial must not connect"),
            Err(e) => e,
        };

        let verdicts = verdicts.borrow().clone();
        assert!(!verdicts.is_empty(), "the check ran");
        assert!(
            verdicts.len() <= 4,
            "at most 4 message 1s, so at most 4 checks: {verdicts:?}"
        );
        assert!(
            verdicts.iter().all(|&v| v),
            "the check accepted every claimed key: {verdicts:?}"
        );
        assert!(
            faulty.encaps.get() >= 1,
            "a message 3 was attempted and failed"
        );
        assert!(
            matches!(err, DialError::NoAnswer { local: true, .. }),
            "outcome {err:?}"
        );
        assert!(
            !err.secret_spent(),
            "no message 3 was sent: the secret is not spent"
        );
        assert_eq!(i.count(FX3), 0, "no message 3 was ever sent");

        // The same static key, its key store working again. The software
        // provider's generator is the identity's own: a second identity
        // generated from the same test seed would replay the first dial's
        // ephemeral keys, and the responder would take its message 1 for a
        // copy of one it already answered.
        let id_i = Rc::clone(&faulty.inner);
        let (w_i2, _i2) = side(&net, addr(3));
        let again = fc(&id_i, w_i2, [5; 32])
            .dial(resp(), ms(30_000))
            .expect("the second dial starts");
        let (got_r, got_i) =
            bounded(t0, "second dial", async { tokio::join!(listening, again) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the second dial ends established");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
        assert_eq!(
            conn_r.remote_address(),
            addr(3),
            "connected to the second dial"
        );
    })
    .await;
}

// FX-8(16), FX-9(8): an application that marks the secret used inside the
// check, and never reads that mark to decide, is called again for the fresh
// attempt that follows a local failure at message 3, and the dial still
// establishes: the mark it made on its first pass does not harm the second.
// Broken: a check run once per dial, the fresh attempt's claim accepted
// unchecked (one call), or called more than once per message 2.
#[tokio::test(start_paused = true)]
async fn a_check_that_runs_twice_sees_its_own_mark_and_still_connects() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let faulty = FaultyId::new(SEED_I);
        faulty.fail_encaps.set(1);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let marked = Rc::new(Cell::new(false));
        let marked_before_call = Rc::new(RefCell::new(Vec::new()));
        let want = key_bytes(&*id_r);
        let check = {
            let (marked, seen) = (Rc::clone(&marked), Rc::clone(&marked_before_call));
            move |key: &MlKem768PublicKey| {
                // What the mark was when this pass began, for the test only:
                // the verdict below never reads it.
                seen.borrow_mut().push(marked.get());
                let accept = key.as_ref() == want.as_slice();
                if accept {
                    marked.set(true);
                }
                accept
            }
        };

        let listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = FirstContact::<Fx, FaultyId, Logged>::builder()
            .identity(faulty.clone())
            .wire(w_i)
            .config(Config::new())
            .secret(Psk::from_bytes(SECRET))
            .context(CONTEXT)
            .rng_seed(RNG_I)
            .dial_checked(resp(), ms(30_000), check)
            .expect("dial_checked starts");
        let (got_r, got_i) =
            bounded(t0, "marked", async { tokio::join!(listening, dialling) }).await;
        let conn_i = got_i.expect("the dial ends established");
        let conn_r = got_r.expect("the window ends connected");

        assert_eq!(faulty.fail_encaps.get(), 0, "the fault was used");
        assert_eq!(
            *marked_before_call.borrow(),
            vec![false, true],
            "two passes: the second found the mark the first made"
        );
        assert!(marked.get(), "the secret is marked");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
        message_each_way("marked", &conn_i, &conn_r).await;
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// The public bound, the window's outcome, the boxed secret
// ═══════════════════════════════════════════════════════════════════════

use slither::first_contact::{Dialling, FirstContactIdentity, ListenError, Listening};

const FX4: u8 = 0x0b;

impl Log {
    /// From now on, every datagram of type `ty` is recorded and not sent.
    fn swallow(&self, ty: u8) {
        self.swallow.borrow_mut().push(ty);
    }
}

/// A static key behind an `Rc`, with no fault: an application's own identity
/// type, so that the generic helpers are instantiated with more than the
/// crate's software identity.
#[derive(Clone)]
struct AppId {
    inner: Rc<Id>,
}

impl Identity for AppId {
    type Suite = pq768::S;
    type Provider = <Id as Identity>::Provider;
    type Error = <Id as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        <Id as Identity>::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        <Id as Identity>::open(&self.inner)
    }
}

/// Open a window on any identity that serves first contact on `Fx`.
fn open_window<J, W>(identity: J, wire: W, seed: [u8; 32]) -> Listening<Fx>
where
    J: FirstContactIdentity<Fx> + 'static,
    W: Wire + 'static,
{
    FirstContact::<Fx, J, W>::builder()
        .identity(identity)
        .wire(wire)
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
        .listen(ms(60_000))
        .expect("listen starts")
}

/// Dial with a key check on any identity that serves first contact on `Fx`.
fn dial_with_check<J, W>(
    identity: J,
    wire: W,
    seed: [u8; 32],
    expected: Vec<u8>,
    calls: Rc<Cell<u32>>,
) -> Dialling<Fx>
where
    J: FirstContactIdentity<Fx> + 'static,
    W: Wire + 'static,
{
    FirstContact::<Fx, J, W>::builder()
        .identity(identity)
        .wire(wire)
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
        .dial_checked(resp(), ms(30_000), move |key: &MlKem768PublicKey| {
            calls.set(calls.get() + 1);
            key.as_ref() == expected.as_slice()
        })
        .expect("dial_checked starts")
}

/// Share the identity through an `Rc`, give one clone to a first-contact
/// window, and return the other.
fn listen_on_shared<J, W>(identity: J, wire: W, seed: [u8; 32]) -> (Rc<J>, Listening<Fx>)
where
    J: FirstContactIdentity<Fx> + 'static,
    W: Wire + 'static,
{
    let shared = Rc::new(identity);
    let listening = FirstContact::<Fx, Rc<J>, W>::builder()
        .identity(Rc::clone(&shared))
        .wire(wire)
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
        .listen(ms(60_000))
        .expect("listen starts");
    (shared, listening)
}

// FX-9(3), FX-10(1): code generic over the identity, with the one public
// bound and the wire's, opens a window and dials with a key check; the two
// helpers are instantiated with the crate's software identity in an `Rc` and
// with an identity type of the application's own, and reach one session.
// Broken: a bound that still needs a hidden name (this file names none, so
// it would not compile), or a trait implemented for the crate's own identity
// types only.
#[tokio::test(start_paused = true)]
async fn generic_code_with_one_public_bound_reaches_one_session() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = AppId {
            inner: identity(SEED_I),
        };
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let calls = Rc::new(Cell::new(0u32));
        let listening = open_window(Rc::clone(&id_r), w_r, RNG_R);
        let dialling = dial_with_check(id_i.clone(), w_i, RNG_I, key_bytes(&*id_r), calls.clone());
        let (got_r, got_i) =
            bounded(t0, "generic", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the checked dial ends established");
        assert_eq!(calls.get(), 1, "the generic dial's check ran");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
        assert_eq!(
            conn_r.remote_static().as_ref().to_vec(),
            key_bytes(&id_i),
            "the responder holds the application identity's key"
        );
        message_each_way("generic", &conn_i, &conn_r).await;
    })
    .await;
}

// FX-10(1): generic code that shares the identity through an `Rc` gives a
// clone to the first-contact window and keeps the other; the window serves
// a dial and the returned `Rc` still reads the key the dialler proved.
// Broken: an `Rc` of an identity that is no first-contact identity in
// generic code, or one that is only with a further bound naming the `Rc`
// (`listen_on_shared` names none, so this file would not compile).
#[tokio::test(start_paused = true)]
async fn generic_code_can_share_the_identity_through_an_rc() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let (kept, listening) = listen_on_shared(software(SEED_R), w_r, RNG_R);
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "shared", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the dial ends established");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
        assert_eq!(
            conn_i.remote_static().as_ref().to_vec(),
            key_bytes(&*kept),
            "the dialler proved the key the kept clone reads"
        );
    })
    .await;
}

// FX-7(10), FX-7(14): a window nobody dials ends "expired" at its deadline,
// and it is not spent. Broken: `window_spent` true for every error, or the
// expiry reported as "unconfirmed".
#[tokio::test(start_paused = true)]
async fn an_expired_window_is_not_spent() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let (w_r, _r) = side(&net, resp());
        let listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(30_000))
            .expect("listen starts");
        let err = match bounded(t0, "expiry", listening).await {
            Ok(_) => panic!("nobody dialled: the window must not connect"),
            Err(e) => e,
        };
        assert!(matches!(err, ListenError::Expired), "outcome {err:?}");
        assert_eq!(t0.elapsed(), ms(30_000), "at its deadline");
        assert!(!err.window_spent(), "an expired window is not spent");
    })
    .await;
}

// FX-7(6), FX-7(9), FX-7(14): with every message 4 lost the window ends
// "unconfirmed", and it is spent: the responder's key reached a holder of the
// secret. Broken: `window_spent` false for every error, or the lapse
// reported as "expired".
#[tokio::test(start_paused = true)]
async fn an_unconfirmed_window_is_spent() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());
        r.swallow(FX4);

        let listening = fc(&id_r, w_r, RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = fc(&id_i, w_i, RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) = bounded(t0, "unconfirmed", async {
            tokio::join!(listening, dialling)
        })
        .await;
        let err = match got_r {
            Ok(_) => panic!("no message 4 arrived: the window must not connect"),
            Err(e) => e,
        };
        assert!(matches!(err, ListenError::Unconfirmed), "outcome {err:?}");
        assert!(err.window_spent(), "an unconfirmed window is spent");
        assert!(r.count(FX4) >= 1, "message 4 was written");
        match got_i {
            Ok(_) => panic!("no message 4 arrived: the dial must not establish"),
            Err(e) => assert!(
                matches!(e, DialError::NoProof { local: false, .. }),
                "dial outcome {e:?}"
            ),
        }
    })
    .await;
}

// FX-2(1): the secret given boxed, on both sides, reaches one session.
// Broken: a setter that takes the secret by value only (this file would not
// compile), or a box whose secret is not the one the endpoint uses (the
// handshake fails at message 1).
#[tokio::test(start_paused = true)]
async fn a_boxed_secret_on_both_sides_connects() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let listening = FirstContact::<Fx, _, _>::builder()
            .identity(Rc::clone(&id_r))
            .wire(w_r)
            .secret(Box::new(Psk::from_bytes(SECRET)))
            .context(CONTEXT)
            .rng_seed(RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = FirstContact::<Fx, _, _>::builder()
            .identity(Rc::clone(&id_i))
            .wire(w_i)
            .secret(Box::new(Psk::from_bytes(SECRET)))
            .context(CONTEXT)
            .rng_seed(RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "boxed", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the dial ends established");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
    })
    .await;
}

// FX-2(1): the secret given by value on one side and boxed on the other is
// the same secret: the two reach one session. Broken: a boxed path that
// handles the bytes differently from the by-value one.
#[tokio::test(start_paused = true)]
async fn a_secret_by_value_and_a_boxed_secret_connect() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);
        let (w_r, _r) = side(&net, resp());
        let (w_i, _i) = side(&net, init());

        let listening = FirstContact::<Fx, _, _>::builder()
            .identity(Rc::clone(&id_r))
            .wire(w_r)
            .secret(Psk::from_bytes(SECRET))
            .context(CONTEXT)
            .rng_seed(RNG_R)
            .listen(ms(60_000))
            .expect("listen starts");
        let dialling = FirstContact::<Fx, _, _>::builder()
            .identity(Rc::clone(&id_i))
            .wire(w_i)
            .secret(Box::new(Psk::from_bytes(SECRET)))
            .context(CONTEXT)
            .rng_seed(RNG_I)
            .dial(resp(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) =
            bounded(t0, "mixed", async { tokio::join!(listening, dialling) }).await;
        let conn_r = got_r.expect("the window ends connected");
        let conn_i = got_i.expect("the dial ends established");
        assert!(
            conn_r.session_id() == conn_i.session_id(),
            "one session identifier on both sides"
        );
    })
    .await;
}
