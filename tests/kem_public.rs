//! The published KEM surface, driven from outside the crate with public
//! items only: a crate that is not slither declares `pqIK` and `pqIKpsk1`
//! suites on ML-KEM-768 and ML-KEM-1024 with an offered cipher and hash,
//! builds endpoints with the software KEM identity (or an identity of its
//! own over a provider that is not `Send`), dials with the existing verbs
//! and accepts through the KEM ladder to a `Connection`.
//!
//! Written from the slice's acceptance contract, apart from the code it
//! tests. Every expected value and instant is a literal; each test's doc
//! names the broken build it exists to turn red.
//!
//! # The rig
//!
//! Every fabric test runs on tokio's paused clock inside a `LocalSet` (the
//! driver is `!Send`). `t0` is read before the endpoints are built, and
//! every instant is `t0.elapsed()` compared with `==` to a literal: the
//! paused clock makes them exact. Seeds: the network is
//! `Network::seeded(0x5111)`; the dialler A's identity is generated from
//! `[1; 32]`, the answerer B's from `[2; 32]`; A's endpoint RNG seed is
//! `[3; 32]` at `addr_a()`, B's `[4; 32]` at `addr_b()`; the PSK is
//! `[7; 32]` on both sides unless a test says otherwise. The instants that
//! follow a retransmission (1.051 s, 128.048 s) are measured at these
//! seeds: they pin this draw order, so a red there is first checked for an
//! added RNG draw before it is read as a behaviour change.
//!
//! Each endpoint's wire is a `Logged` wrapper around its `FlakyWire` that
//! records `(t0.elapsed(), length, type byte)` for every datagram the
//! endpoint attempts to send, before the fabric's loss, duplication or
//! delay. The wrapper changes no send index, so `FlakyPolicy::drop_at`
//! indices are the endpoint's own send order.
//!
//! B's side, except where a test says it takes intros inline, is one
//! accept loop that numbers intros 1, 2, … and runs each in its own task:
//! `read_identity`, the check rung, the claimed static compared with A's
//! public key, `answer`, then the handle awaited, recording `intro#n`,
//! `answered#n` and `handle_ok#n` or `handle_err#n` with their instants.
//! A delivered `Connection` goes out on a channel and echoes A's probe.
//!
//! Per parameter set (rulings 288 and 289): ML-KEM-1024 message 1 is five
//! `INIT_FRAG`s and message 2 three `RESP_FRAG`s; ML-KEM-768 three and
//! two. So A's first record (its confirming PING) is its send `n`, and B's
//! first record (its acknowledgement) is its send `r`.

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hiss::curve::KemCurve;
use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem768PublicKey};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider, SharedKem, SharedKemStatic};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::constants::{
    INIT_FRAG_HEADER_LEN, MAX_DATAGRAM, NO_ERROR, PKT_DATA, PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP,
    PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN,
};
use slither::error::{AuthError, ConnectError, ConnectionLost};
use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareKemIdentity};
use slither::packet::Channel;
use slither::prelude::*;
use slither::shell::{Answering, CheckedClaim, UnconfirmedError};
use slither::testutil::{FlakyPolicy, FlakyWire, Network, addr_a, addr_b};
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};
use tokio::time::{Instant, sleep_until, timeout_at};

// ═══════════════════════════════════════════════════════════════════════
// The suites, declared the way a consumer declares them
// ═══════════════════════════════════════════════════════════════════════

mod ik1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem1024, AesGcm, Sha512>; }
}
mod psk768 {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<hiss::noise::MlKem768, AesGcm, Sha512>; }
}
mod ik768cc {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem768, ChaChaPoly, Blake2b>; }
}
mod psk1024cc {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<hiss::noise::MlKem1024, ChaChaPoly, Blake2b>; }
}
/// The outside identity's suite (T16).
mod ns {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem768, AesGcm, Sha512>; }
}

type Ik1024 = SoftwareKemIdentity<ik1024::S>;
type Psk768 = SoftwareKemIdentity<psk768::S>;
type Ik768cc = SoftwareKemIdentity<ik768cc::S>;
type Psk1024cc = SoftwareKemIdentity<psk1024cc::S>;

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Identity seeds: A dials, B answers.
const SEED_A: [u8; 32] = [1; 32];
const SEED_B: [u8; 32] = [2; 32];
/// Endpoint RNG seeds.
const RNG_A: [u8; 32] = [3; 32];
const RNG_B: [u8; 32] = [4; 32];
/// The PSK both sides use unless a test says otherwise.
const PSK: [u8; 32] = [7; 32];
const NET_SEED: u64 = 0x5111;

/// The first resend of an unanswered confirming PING, 250 ms after the
/// keys are installed (docs/spec/05-handshake-kem.md HK-4). [DERIVED]
const FIRST_RESEND: Duration = Duration::from_millis(250);
/// The answerer acknowledges an in-order ack-eliciting packet within
/// MAX_ACK_DELAY, 25 ms (docs/spec/12-recovery.md RC-3). [DERIVED]
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// The first message-1 retransmission at these seeds: 1 s (ruling 297
/// item 3) + a 51 ms jitter draw. [MEASURED]
const RETRY: Duration = Duration::from_millis(1051);
/// The dial's give-up at these seeds: 127 s (ruling 297 item 3) + seven
/// jitter draws summing 1.048 s. [MEASURED]
const GIVE_UP: Duration = Duration::from_millis(128_048);
/// The accept handle's lifetime without confirmation. [PROV]
const UNCONFIRMED: Duration = Duration::from_secs(4);

// ═══════════════════════════════════════════════════════════════════════
// One parameter set and pattern
// ═══════════════════════════════════════════════════════════════════════

/// What the per-suite bodies need to know about one suite, written per
/// suite with literals: its name for failure messages, its fragment counts
/// and lengths, and which verbs its pattern takes.
trait Case: Identity + Sized + 'static {
    const NAME: &'static str;
    /// `INIT_FRAG`s per message 1 (`n`).
    const N: usize;
    /// `RESP_FRAG`s per message 2 (`r`).
    const R: usize;
    /// Every `INIT_FRAG`'s datagram length, in send order.
    const FRAG1: &'static [usize];
    /// Every `RESP_FRAG`'s datagram length, in send order.
    const FRAG2: &'static [usize];
    /// The sums of the two lists.
    const SUM1: usize;
    const SUM2: usize;

    fn make(seed: [u8; 32]) -> Self;
    fn key(&self) -> PublicKeyOf<Self>;
    fn bytes(key: &PublicKeyOf<Self>) -> Vec<u8>;
    fn remote(conn: &Connection<Self::Suite>) -> Vec<u8>;
    /// `connect` on pqIK, `connect_with(.., psk)` on pqIKpsk1.
    fn dial(
        ep: &Endpoint<Self>,
        to: SocketAddr,
        key: PublicKeyOf<Self>,
        psk: [u8; 32],
    ) -> Result<Connecting<Self>, ConnectError>;
    /// `check_claim()` on pqIK, `check_claim_with(psk)` on pqIKpsk1.
    async fn check(claimed: Claimed<Self>, psk: [u8; 32]) -> Result<CheckedClaim<Self>, AuthError>;
}

macro_rules! sizes {
    (1024) => {
        const N: usize = 5;
        const R: usize = 3;
        const FRAG1: &'static [usize] = &[973, 973, 973, 972, 972];
        const FRAG2: &'static [usize] = &[1083, 1083, 1083];
        const SUM1: usize = 4863;
        const SUM2: usize = 3249;
    };
    (768) => {
        const N: usize = 3;
        const R: usize = 2;
        const FRAG1: &'static [usize] = &[1190, 1190, 1189];
        const FRAG2: &'static [usize] = &[1131, 1131];
        const SUM1: usize = 3569;
        const SUM2: usize = 2262;
    };
}

macro_rules! verbs {
    (pqik) => {
        fn dial(
            ep: &Endpoint<Self>,
            to: SocketAddr,
            key: PublicKeyOf<Self>,
            _psk: [u8; 32],
        ) -> Result<Connecting<Self>, ConnectError> {
            ep.connect(to, key)
        }
        async fn check(
            claimed: Claimed<Self>,
            _psk: [u8; 32],
        ) -> Result<CheckedClaim<Self>, AuthError> {
            claimed.check_claim().await
        }
    };
    (psk) => {
        fn dial(
            ep: &Endpoint<Self>,
            to: SocketAddr,
            key: PublicKeyOf<Self>,
            psk: [u8; 32],
        ) -> Result<Connecting<Self>, ConnectError> {
            ep.connect_with(to, key, Psk::from_bytes(psk))
        }
        async fn check(
            claimed: Claimed<Self>,
            psk: [u8; 32],
        ) -> Result<CheckedClaim<Self>, AuthError> {
            claimed.check_claim_with(Psk::from_bytes(psk)).await
        }
    };
}

macro_rules! software_case {
    ($id:ty, $name:literal, $set:tt, $pattern:tt) => {
        impl Case for $id {
            const NAME: &'static str = $name;
            sizes!($set);

            fn make(seed: [u8; 32]) -> Self {
                <$id>::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation")
            }
            fn key(&self) -> PublicKeyOf<Self> {
                self.public_static().clone()
            }
            fn bytes(key: &PublicKeyOf<Self>) -> Vec<u8> {
                key.as_ref().to_vec()
            }
            fn remote(conn: &Connection<Self::Suite>) -> Vec<u8> {
                conn.remote_static().as_ref().to_vec()
            }
            verbs!($pattern);
        }
    };
}

software_case!(
    Ik1024,
    "ik1024 (pqIK ML-KEM-1024 AESGCM SHA512)",
    1024,
    pqik
);
software_case!(
    Psk768,
    "psk768 (pqIKpsk1 ML-KEM-768 AESGCM SHA512)",
    768,
    psk
);
software_case!(
    Ik768cc,
    "ik768cc (pqIK ML-KEM-768 ChaChaPoly BLAKE2b)",
    768,
    pqik
);
software_case!(
    Psk1024cc,
    "psk1024cc (pqIKpsk1 ML-KEM-1024 ChaChaPoly BLAKE2b)",
    1024,
    psk
);

// ═══════════════════════════════════════════════════════════════════════
// The rig
// ═══════════════════════════════════════════════════════════════════════

/// `(t0.elapsed(), length, type byte)` of every attempted send.
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<(Duration, usize, u8)>>>);

impl Log {
    fn all(&self) -> Vec<(Duration, usize, u8)> {
        self.0.borrow().clone()
    }
    fn count_of(&self, ty: u8) -> usize {
        self.0.borrow().iter().filter(|e| e.2 == ty).count()
    }
}

struct Logged {
    inner: FlakyWire,
    t0: Instant,
    log: Log,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        self.log
            .0
            .borrow_mut()
            .push((self.t0.elapsed(), buf.len(), buf[0]));
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

/// Named instants, in the order they happened.
#[derive(Clone, Default)]
struct Events(Rc<RefCell<Vec<(String, Duration)>>>);

impl Events {
    fn push(&self, name: String, at: Duration) {
        self.0.borrow_mut().push((name, at));
    }
    fn at(&self, name: &str) -> Option<Duration> {
        self.0
            .borrow()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, at)| *at)
    }
    fn count(&self, prefix: &str) -> usize {
        self.0
            .borrow()
            .iter()
            .filter(|(n, _)| n.starts_with(prefix))
            .count()
    }
    fn dump(&self) -> Vec<(String, Duration)> {
        self.0.borrow().clone()
    }
}

struct Rig<I: Case> {
    t0: Instant,
    net: Network,
    a: Endpoint<I>,
    b: Rc<Endpoint<I>>,
    pk_a: Vec<u8>,
    pk_b: Vec<u8>,
    key_b: PublicKeyOf<I>,
    a_log: Log,
    b_log: Log,
}

fn endpoint<I: Case>(id: I, wire: Logged, seed: Option<[u8; 32]>) -> Endpoint<I> {
    let builder = Endpoint::<I>::builder()
        .identity(id)
        .wire(wire)
        .config(Config::new());
    match seed {
        Some(seed) => builder.rng_seed(seed).build(),
        None => builder.build(),
    }
}

/// Both endpoints on a fresh network (R1, R2, R3). Call inside a
/// `LocalSet` on the paused clock.
fn rig<I: Case>(policy_a: FlakyPolicy, policy_b: FlakyPolicy) -> Rig<I> {
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let id_a = I::make(SEED_A);
    let id_b = I::make(SEED_B);
    let pk_a = I::bytes(&id_a.key());
    let key_b = id_b.key();
    let pk_b = I::bytes(&key_b);
    let a_log = Log::default();
    let b_log = Log::default();
    let wire_a = Logged {
        inner: net.wire_with(addr_a(), policy_a),
        t0,
        log: a_log.clone(),
    };
    let wire_b = Logged {
        inner: net.wire_with(addr_b(), policy_b),
        t0,
        log: b_log.clone(),
    };
    let a = endpoint(id_a, wire_a, Some(RNG_A));
    let b = Rc::new(endpoint(id_b, wire_b, Some(RNG_B)));
    Rig {
        t0,
        net,
        a,
        b,
        pk_a,
        pk_b,
        key_b,
        a_log,
        b_log,
    }
}

/// The R4 accept loop. Every intro gets its own task; a delivered
/// `Connection` goes out on the returned channel. Anything unexpected on
/// the ladder is recorded as a `fault:` event, which `no_faults` refuses.
fn accept_loop<I: Case>(
    rig: &Rig<I>,
    psk: [u8; 32],
    events: &Events,
    errors: &Rc<RefCell<Vec<(usize, UnconfirmedError)>>>,
) -> mpsc::UnboundedReceiver<Connection<I::Suite>> {
    let (tx, rx) = mpsc::unbounded_channel();
    let b = rig.b.clone();
    let t0 = rig.t0;
    let pk_a = rig.pk_a.clone();
    let events = events.clone();
    let errors = errors.clone();
    spawn_local(async move {
        let mut n = 0usize;
        while let Some(intro) = b.accept().await {
            n += 1;
            events.push(format!("intro#{n}"), t0.elapsed());
            let (events, errors, tx, pk_a) =
                (events.clone(), errors.clone(), tx.clone(), pk_a.clone());
            spawn_local(async move {
                let claimed = match intro.read_identity().await {
                    Ok(claimed) => claimed,
                    Err(e) => {
                        events.push(format!("fault: read_identity#{n}: {e:?}"), t0.elapsed());
                        return;
                    }
                };
                let checked = match I::check(claimed, psk).await {
                    Ok(checked) => checked,
                    Err(e) => {
                        events.push(format!("fault: check#{n}: {e:?}"), t0.elapsed());
                        return;
                    }
                };
                if I::bytes(checked.claimed_static()) != pk_a {
                    events.push(format!("fault: claimed_static#{n}"), t0.elapsed());
                }
                let handle: Answering<I> = match checked.answer().await {
                    Ok(handle) => handle,
                    Err(e) => {
                        events.push(format!("fault: answer#{n}: {e:?}"), t0.elapsed());
                        return;
                    }
                };
                events.push(format!("answered#{n}"), t0.elapsed());
                match handle.await {
                    Ok(conn) => {
                        events.push(format!("handle_ok#{n}"), t0.elapsed());
                        let _ = tx.send(conn);
                    }
                    Err(e) => {
                        events.push(format!("handle_err#{n}"), t0.elapsed());
                        errors.borrow_mut().push((n, e));
                    }
                }
            });
        }
    });
    rx
}

fn no_faults(name: &str, events: &Events) {
    assert_eq!(
        events.count("fault"),
        0,
        "{name}: the accept ladder faulted: {:?}",
        events.dump()
    );
}

/// R5: A sends b"probe", B's connection echoes it, A reads it back.
async fn echo<S: slither::packet::SessionKeys + 'static>(
    name: &str,
    a: &Connection<S>,
    b: &Connection<S>,
) {
    a.send_message(b"probe").await.expect("A sends the probe");
    let got = b.recv_message().await.expect("B reads the probe");
    assert_eq!(got, b"probe".to_vec(), "{name}: B read the probe");
    b.send_message(&got).await.expect("B echoes the probe");
    let back = a.recv_message().await.expect("A reads the echo");
    assert_eq!(back, b"probe".to_vec(), "{name}: A read the echo");
}

/// Far past every instant this file pins: a bound that never decides a
/// pass, only turns a wait that would hang the paused clock (nothing left
/// to advance to) into a failure.
const PATIENCE: Duration = Duration::from_secs(300);

async fn bounded<F: std::future::Future>(t0: Instant, what: &str, fut: F) -> F::Output {
    timeout_at(t0 + PATIENCE, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: still waiting at t0 + 300 s"))
}

/// Run one suite's body on a fresh `LocalSet`, so that nothing of the
/// previous suite's endpoints outlives it.
async fn on_local<F: std::future::Future<Output = ()>>(body: F) {
    LocalSet::new().run_until(body).await;
}

// ═══════════════════════════════════════════════════════════════════════
// G1 Declaration and constants
// ═══════════════════════════════════════════════════════════════════════

/// Each suite's Noise protocol name and message lengths, declared outside
/// the crate.
///
/// Broken: the psk macro stamping pqIK (the name), the cipher or hash
/// ignored (ik768cc and psk768 would share a suffix), the sizes taken from
/// the wrong parameter set.
#[test]
fn kem_suites_declare_outside_the_crate_with_their_names_and_sizes() {
    fn of<S: Channel>() -> (&'static str, usize, usize) {
        (S::PROTOCOL_NAME, S::MSG1_LEN, S::MSG2_LEN)
    }
    assert_eq!(
        of::<ik1024::S>(),
        ("Noise_pqIK_MLKEM1024_AESGCM_SHA512", 4748, 3168),
        "ik1024"
    );
    assert_eq!(
        of::<psk768::S>(),
        ("Noise_pqIKpsk1_MLKEM768_AESGCM_SHA512", 3500, 2208),
        "psk768"
    );
    assert_eq!(
        of::<ik768cc::S>(),
        ("Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b", 3500, 2208),
        "ik768cc"
    );
    assert_eq!(
        of::<psk1024cc::S>(),
        ("Noise_pqIKpsk1_MLKEM1024_ChaChaPoly_BLAKE2b", 4748, 3168),
        "psk1024cc"
    );
}

/// The KEM packet types and fragment header lengths at their ratified
/// values, and the DH packet types unmoved.
///
/// Broken: a renumbering that keeps the KEM codes distinct but moves a DH
/// one.
#[test]
fn kem_wire_constants_have_their_ratified_values() {
    assert_eq!(PKT_INIT_FRAG, 0x06);
    assert_eq!(PKT_RESP_FRAG, 0x07);
    assert_eq!(INIT_FRAG_HEADER_LEN, 7);
    assert_eq!(RESP_FRAG_HEADER_LEN, 11);
    assert_eq!(PKT_HANDSHAKE_INIT, 0x01);
    assert_eq!(PKT_HANDSHAKE_RESP, 0x02);
    assert_eq!(PKT_DATA, 0x03);
}

/// The software KEM identity's keys are a function of the RNG it is given,
/// and their length is the parameter set's.
///
/// Broken: key generation drawing from the OS instead of `rng` (the two
/// `[1; 32]` keys differ); a constant key (the `[1; 32]` and `[2; 32]`
/// keys are equal).
#[test]
fn software_kem_identity_keys_follow_the_seed_and_the_parameter_set() {
    let one = Ik1024::generate(ChaCha20Rng::from_seed([1; 32])).expect("keygen");
    let again = Ik1024::generate(ChaCha20Rng::from_seed([1; 32])).expect("keygen");
    let two = Ik1024::generate(ChaCha20Rng::from_seed([2; 32])).expect("keygen");
    assert_eq!(
        one.public_static().as_ref(),
        again.public_static().as_ref(),
        "the same seed gives the same ML-KEM-1024 public key"
    );
    assert_ne!(
        one.public_static().as_ref(),
        two.public_static().as_ref(),
        "different seeds give different ML-KEM-1024 public keys"
    );
    assert_eq!(one.public_static().as_ref().len(), 1568, "ML-KEM-1024 key");
    let small = Psk768::generate(ChaCha20Rng::from_seed([1; 32])).expect("keygen");
    assert_eq!(small.public_static().as_ref().len(), 1184, "ML-KEM-768 key");
}

// ═══════════════════════════════════════════════════════════════════════
// G2 Rounds on the fabric
// ═══════════════════════════════════════════════════════════════════════

async fn round_and_close<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);

    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: dial Ok at 0 ns");
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: echo at 0 ns");
    for step in ["intro#1", "answered#1", "handle_ok#1"] {
        assert_eq!(
            events.at(step),
            Some(Duration::ZERO),
            "{name}: {step} at 0 ns: {:?}",
            events.dump()
        );
    }
    assert_eq!(I::remote(&conn_a), rig.pk_b, "{name}: A's peer is B");
    assert_eq!(I::remote(&conn_b), rig.pk_a, "{name}: B's peer is A");

    sleep_until(t0 + Duration::from_secs(11)).await;
    conn_a.close(NO_ERROR, b"bye").await;
    let lost = conn_b.closed().await;
    assert_eq!(
        lost,
        ConnectionLost::PeerClosed {
            code: 0,
            reason: b"bye".to_vec()
        },
        "{name}: B sees A's close"
    );
    assert_eq!(
        t0.elapsed(),
        Duration::from_secs(11),
        "{name}: B's closed() at 11 s"
    );
    assert_eq!(events.count("intro#"), 1, "{name}: one intro by 11 s");
    assert!(conns.try_recv().is_err(), "{name}: one Connection by 11 s");
    assert!(errors.borrow().is_empty(), "{name}: no handle failed");
    no_faults(name, &events);
}

/// Every suite completes dial, accept ladder, handle and echo at 0 ns on a
/// perfect fabric, each side sees the other's static, and a close at 11 s
/// reaches the peer as `PeerClosed`.
///
/// Broken: pins the end-to-end path and the single delivery; the handle
/// resolving before the dialler's confirmation is separated by T06, not
/// here.
#[tokio::test(start_paused = true)]
async fn each_suite_completes_a_round_and_a_close() {
    on_local(round_and_close::<Ik1024>()).await;
    on_local(round_and_close::<Psk768>()).await;
    on_local(round_and_close::<Ik768cc>()).await;
    on_local(round_and_close::<Psk1024cc>()).await;
}

async fn fragments<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;

    let a = rig.a_log.all();
    let b = rig.b_log.all();
    assert!(a.len() > I::N, "{name}: A sent past message 1: {a:?}");
    assert!(b.len() > I::R, "{name}: B sent past message 2: {b:?}");
    let a_frags: Vec<_> = a[..I::N].to_vec();
    let b_frags: Vec<_> = b[..I::R].to_vec();
    for (at, _, ty) in &a_frags {
        assert_eq!(*ty, 0x06, "{name}: A's message 1 is INIT_FRAGs: {a:?}");
        assert_eq!(*at, Duration::ZERO, "{name}: A's fragments at 0 ns");
    }
    for (at, _, ty) in &b_frags {
        assert_eq!(*ty, 0x07, "{name}: B's message 2 is RESP_FRAGs: {b:?}");
        assert_eq!(*at, Duration::ZERO, "{name}: B's fragments at 0 ns");
    }
    let a_lens: Vec<usize> = a_frags.iter().map(|e| e.1).collect();
    let b_lens: Vec<usize> = b_frags.iter().map(|e| e.1).collect();
    assert_eq!(a_lens, I::FRAG1, "{name}: INIT_FRAG lengths");
    assert_eq!(b_lens, I::FRAG2, "{name}: RESP_FRAG lengths");
    assert_eq!(a[I::N].2, 0x03, "{name}: A's next send is Data");
    assert_eq!(b[I::R].2, 0x03, "{name}: B's next send is Data");
    for (_, len, ty) in a.iter().chain(b.iter()) {
        assert!(
            *ty != 0x01 && *ty != 0x02,
            "{name}: a DH handshake type on a KEM suite: {a:?} {b:?}"
        );
        assert!(*len <= 1200, "{name}: a datagram over 1200 B: {len}");
    }
    assert_eq!(MAX_DATAGRAM, 1200);
    // The cross-check: message length plus a header and a mac1 per fragment
    // (23 = 7 + 16, 27 = 11 + 16).
    let sum_a: usize = a_lens.iter().sum();
    let sum_b: usize = b_lens.iter().sum();
    assert_eq!(sum_a, I::SUM1, "{name}: INIT_FRAG total");
    assert_eq!(sum_b, I::SUM2, "{name}: RESP_FRAG total");
    assert_eq!(
        sum_a,
        <I::Suite as Channel>::MSG1_LEN + I::N * 23,
        "{name}: INIT_FRAGs carry message 1 exactly once"
    );
    assert_eq!(
        sum_b,
        <I::Suite as Channel>::MSG2_LEN + I::R * 27,
        "{name}: RESP_FRAGs carry message 2 exactly once"
    );
    no_faults(name, &events);
}

/// The handshake travels as `INIT_FRAG`s and `RESP_FRAG`s of the
/// near-equal split's lengths, never as a DH handshake packet, every
/// datagram within 1200 B.
///
/// Broken: message 1 sent whole (one oversized datagram, or a 0x01 type
/// byte); uneven chunking (e.g. `[1177, 1177, 1192]`), which a 1200 B
/// bound alone would pass.
#[tokio::test(start_paused = true)]
async fn handshake_datagrams_are_fragments_of_the_measured_lengths() {
    on_local(fragments::<Ik1024>()).await;
    on_local(fragments::<Psk768>()).await;
    on_local(fragments::<Ik768cc>()).await;
    on_local(fragments::<Psk1024cc>()).await;
}

// ═══════════════════════════════════════════════════════════════════════
// G3 Loss, duplication, reordering
// ═══════════════════════════════════════════════════════════════════════

/// A dial's outcome and the instant it resolved.
type Dialled<I> = (
    Result<Connection<<I as Identity>::Suite>, ConnectError>,
    Duration,
);

/// Start A's dial in its own task, recording its outcome and instant.
fn spawn_dial<I: Case>(rig: &Rig<I>, psk: [u8; 32]) -> tokio::task::JoinHandle<Dialled<I>> {
    let connecting = I::dial(&rig.a, addr_b(), rig.key_b.clone(), psk).expect("dial starts");
    let t0 = rig.t0;
    spawn_local(async move {
        let result = connecting.await;
        (result, t0.elapsed())
    })
}

async fn lost_ping<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::drop_at([I::N]), FlakyPolicy::perfect());
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let mut dial =
        Box::pin(I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK).expect("dial starts"));

    assert!(
        timeout_at(t0 + ms(249), &mut dial).await.is_err(),
        "{name}: the dial is pending at 249 ms"
    );
    assert_eq!(
        events.at("handle_ok#1"),
        None,
        "{name}: the handle is pending at 249 ms: {:?}",
        events.dump()
    );
    assert_eq!(
        events.at("intro#1"),
        Some(Duration::ZERO),
        "{name}: intro#1"
    );
    assert_eq!(
        events.at("answered#1"),
        Some(Duration::ZERO),
        "{name}: answered#1"
    );

    let conn_a = dial
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), FIRST_RESEND, "{name}: dial Ok at 250 ms");
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    assert_eq!(
        events.at("handle_ok#1"),
        Some(FIRST_RESEND),
        "{name}: handle_ok#1 at 250 ms: {:?}",
        events.dump()
    );
    echo(name, &conn_a, &conn_b).await;
    sleep_until(t0 + ms(12_051)).await;
    assert!(conns.try_recv().is_err(), "{name}: one Connection");
    assert_eq!(events.count("intro#"), 1, "{name}: one intro");
    no_faults(name, &events);
}

/// The dialler's confirming PING is lost: neither the dial nor the accept
/// handle resolves until the PING's resend at 250 ms.
///
/// Broken: a dial resolving at message 2 (Ok at 0 ns), or a handle
/// resolving at `answer()` (Ok at 0 ns); the 249 ms pending check
/// separates both.
#[tokio::test(start_paused = true)]
async fn a_lost_confirming_ping_delays_both_ends_to_250ms() {
    on_local(lost_ping::<Ik1024>()).await;
    on_local(lost_ping::<Psk768>()).await;
    on_local(lost_ping::<Ik768cc>()).await;
    on_local(lost_ping::<Psk1024cc>()).await;
}

async fn lost_ack<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::drop_at([I::R]));
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let mut dial =
        Box::pin(I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK).expect("dial starts"));

    assert!(
        timeout_at(t0 + ms(274), &mut dial).await.is_err(),
        "{name}: the dial is pending at 274 ms"
    );
    for step in ["intro#1", "answered#1", "handle_ok#1"] {
        assert_eq!(
            events.at(step),
            Some(Duration::ZERO),
            "{name}: {step} at 0 ns: {:?}",
            events.dump()
        );
    }
    let conn_a = dial
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(
        t0.elapsed(),
        FIRST_RESEND + MAX_ACK_DELAY,
        "{name}: dial Ok at 275 ms"
    );
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;
    no_faults(name, &events);
}

/// The answerer's acknowledgement of the PING is lost: B's handle resolves
/// at once (the PING confirmed the session), A's dial only when the PING's
/// resend at 250 ms is acknowledged, at 275 ms (B's acknowledgement delay).
///
/// Broken: a dial resolving on message 2 (Ok at 0 ns); a handle waiting for
/// something after the PING (resolving at 250 ms).
#[tokio::test(start_paused = true)]
async fn a_lost_acknowledgement_resolves_the_answerer_first() {
    on_local(lost_ack::<Ik1024>()).await;
    on_local(lost_ack::<Psk768>()).await;
    on_local(lost_ack::<Ik768cc>()).await;
    on_local(lost_ack::<Psk1024cc>()).await;
}

async fn lost_init_frag<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::drop_at([1]), FlakyPolicy::perfect());
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), RETRY, "{name}: dial Ok at 1.051 s");
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;
    for step in ["intro#1", "answered#1", "handle_ok#1"] {
        assert_eq!(
            events.at(step),
            Some(RETRY),
            "{name}: {step} at 1.051 s: {:?}",
            events.dump()
        );
    }

    let a = rig.a_log.all();
    assert!(a.len() >= 2 * I::N, "{name}: A's log: {a:?}");
    for (i, (at, len, ty)) in a[..2 * I::N].iter().enumerate() {
        let (want_at, k) = if i < I::N {
            (Duration::ZERO, i)
        } else {
            (RETRY, i - I::N)
        };
        assert_eq!(*ty, 0x06, "{name}: A's send {i} is an INIT_FRAG: {a:?}");
        assert_eq!(*at, want_at, "{name}: A's send {i}'s instant: {a:?}");
        assert_eq!(*len, I::FRAG1[k], "{name}: A's send {i}'s length: {a:?}");
    }

    sleep_until(t0 + ms(12_051)).await;
    assert_eq!(
        events.at("intro#2"),
        None,
        "{name}: no intro#2 by 12.051 s: {:?}",
        events.dump()
    );
    assert_eq!(
        rig.a_log.count_of(0x06),
        2 * I::N,
        "{name}: message 1 sent exactly twice"
    );
    assert!(conns.try_recv().is_err(), "{name}: one Connection");
    no_faults(name, &events);
}

/// One `INIT_FRAG` of message 1 is lost: no intro surfaces from the partial
/// message, and the dialler retries the whole message at 1.051 s.
///
/// Broken: resending only the lost fragment (one datagram at the retry);
/// an intro surfaced from a partial message (intro#1 at 0 ns).
#[tokio::test(start_paused = true)]
async fn a_lost_initiation_fragment_retries_the_whole_message_at_1051ms() {
    on_local(lost_init_frag::<Ik1024>()).await;
    on_local(lost_init_frag::<Psk768>()).await;
    on_local(lost_init_frag::<Ik768cc>()).await;
    on_local(lost_init_frag::<Psk1024cc>()).await;
}

async fn lost_resp_frag<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::drop_at([0]));
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), RETRY, "{name}: dial Ok at 1.051 s");
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;

    let want = [
        ("intro#1", Duration::ZERO),
        ("answered#1", Duration::ZERO),
        ("intro#2", RETRY),
        ("answered#2", RETRY),
        ("handle_ok#2", RETRY),
        ("handle_err#1", RETRY),
    ];
    for (step, at) in want {
        assert_eq!(
            events.at(step),
            Some(at),
            "{name}: {step} at {at:?}: {:?}",
            events.dump()
        );
    }
    assert_eq!(
        errors.borrow().as_slice(),
        &[(1usize, UnconfirmedError::NeverConfirmed)],
        "{name}: handle #1 failed never-confirmed"
    );

    let b = rig.b_log.all();
    assert!(b.len() >= 2 * I::R, "{name}: B's log: {b:?}");
    for (i, (at, _, ty)) in b[..2 * I::R].iter().enumerate() {
        let want_at = if i < I::R { Duration::ZERO } else { RETRY };
        assert_eq!(*ty, 0x07, "{name}: B's send {i} is a RESP_FRAG: {b:?}");
        assert_eq!(*at, want_at, "{name}: B's send {i}'s instant: {b:?}");
    }

    sleep_until(t0 + ms(12_051)).await;
    assert!(
        conns.try_recv().is_err(),
        "{name}: exactly one Connection by 12.051 s"
    );
    assert_eq!(events.count("handle_ok#"), 1, "{name}: one handle Ok");
    no_faults(name, &events);
}

/// One `RESP_FRAG` of message 2 is lost: the dialler's retry is a new
/// initiation, answered as intro #2, and the first answer's handle fails
/// never-confirmed at that instant, not at its lifetime.
///
/// Broken: handle #1 left to its 4 s lifetime (`handle_err#1` at 4 s), two
/// Connections delivered, or the retry refused as a replay (no intro #2:
/// the dial times out).
#[tokio::test(start_paused = true)]
async fn a_lost_response_fragment_fails_the_first_handle_and_answers_the_retry() {
    on_local(lost_resp_frag::<Ik1024>()).await;
    on_local(lost_resp_frag::<Psk768>()).await;
    on_local(lost_resp_frag::<Ik768cc>()).await;
    on_local(lost_resp_frag::<Psk1024cc>()).await;
}

async fn duplicated<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(
        FlakyPolicy::perfect().with_duplication(1.0),
        FlakyPolicy::perfect().with_duplication(1.0),
    );
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: dial Ok at 0 ns");
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: echo at 0 ns");
    for step in ["intro#1", "answered#1", "handle_ok#1"] {
        assert_eq!(
            events.at(step),
            Some(Duration::ZERO),
            "{name}: {step} at 0 ns: {:?}",
            events.dump()
        );
    }
    sleep_until(t0 + Duration::from_secs(11)).await;
    assert_eq!(
        events.count("intro#"),
        1,
        "{name}: one intro by 11 s: {:?}",
        events.dump()
    );
    assert!(conns.try_recv().is_err(), "{name}: one Connection by 11 s");
    no_faults(name, &events);
}

/// Every datagram delivered twice: still one intro and one Connection.
///
/// Broken: duplicate fragments counted twice (reassembly fails, or a second
/// intro surfaces).
#[tokio::test(start_paused = true)]
async fn duplicated_datagrams_give_one_intro_and_one_connection() {
    on_local(duplicated::<Ik1024>()).await;
    on_local(duplicated::<Psk768>()).await;
}

async fn reordered<I: Case>() {
    let name = I::NAME;
    let policy = || FlakyPolicy::perfect().with_delay(ms(10), ms(40));
    let rig = rig::<I>(policy(), policy());
    let t0 = rig.t0;
    let events = Events::default();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let mut conns = accept_loop(&rig, PSK, &events, &errors);
    let conn_a = I::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    let dialled = t0.elapsed();
    assert!(
        dialled < RETRY,
        "{name}: dial Ok before 1.051 s: {dialled:?}"
    );
    let conn_b = bounded(rig.t0, name, conns.recv())
        .await
        .expect("B's connection");
    echo(name, &conn_a, &conn_b).await;
    sleep_until(t0 + ms(12_051)).await;
    assert_eq!(
        events.count("intro#"),
        1,
        "{name}: one intro: {:?}",
        events.dump()
    );
    assert!(conns.try_recv().is_err(), "{name}: one Connection");
    assert_eq!(
        rig.a_log.count_of(0x06),
        I::N,
        "{name}: message 1 sent once, no retry"
    );
    no_faults(name, &events);
}

/// Each datagram delayed 10 ms plus a seeded draw in [0, 40 ms): the
/// fragments of one message, all sent at one instant, arrive out of order,
/// and the handshake completes without a retry.
///
/// Broken: a reassembler that needs in-order fragments (a retry at
/// 1.051 s: 2n `INIT_FRAG`s).
///
/// LIMIT (stated): the fragment index is not public, so this test cannot
/// observe that the fragments did arrive out of order; the jitter over n
/// sends at one instant makes it near certain at this seed, and the
/// no-retry assertion is what separates.
#[tokio::test(start_paused = true)]
async fn reordered_datagrams_connect_without_a_retry() {
    on_local(reordered::<Ik1024>()).await;
    on_local(reordered::<Psk768>()).await;
    on_local(reordered::<Ik768cc>()).await;
    on_local(reordered::<Psk1024cc>()).await;
}

// ═══════════════════════════════════════════════════════════════════════
// G4 Failure paths (B takes intros inline)
// ═══════════════════════════════════════════════════════════════════════

async fn never_confirmed<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
    let t0 = rig.t0;
    rig.net.block_path(addr_b(), addr_a());
    let dial = spawn_dial(&rig, PSK);

    let intro = bounded(rig.t0, name, rig.b.accept())
        .await
        .expect("an intro");
    let claimed = intro.read_identity().await.expect("read_identity");
    let checked = I::check(claimed, PSK).await.expect("the claim checks");
    let handle = checked.answer().await.expect("answer");
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: answered at 0 ns");
    let mut handle = Box::pin(handle);
    assert!(
        timeout_at(t0 + ms(3999), &mut handle).await.is_err(),
        "{name}: the handle is pending at 3999 ms"
    );
    let outcome = bounded(t0, name, handle).await;
    assert_eq!(
        t0.elapsed(),
        UNCONFIRMED,
        "{name}: the handle resolves at 4 s"
    );
    match outcome {
        Ok(_) => panic!("{name}: a never-confirmed answer resolved Ok"),
        // Exhaustive, with no `_` arm: the error type is matched from
        // outside the crate.
        Err(e) => match e {
            UnconfirmedError::NeverConfirmed => {}
        },
    }

    let (result, at) = dial.await.expect("the dial task");
    assert!(
        matches!(result, Err(ConnectError::TimedOut)),
        "{name}: the dial times out: {:?}",
        result.err()
    );
    assert_eq!(at, GIVE_UP, "{name}: the dial gives up at 128.048 s");
    let a = rig.a_log.all();
    assert_eq!(
        a.len(),
        7 * I::N,
        "{name}: seven attempts of n fragments: {a:?}"
    );
    let b = rig.b_log.all();
    assert_eq!(
        b.len(),
        I::R,
        "{name}: B sent message 2 once and nothing else: {b:?}"
    );
    for (at, _, ty) in &b {
        assert_eq!(*ty, 0x07, "{name}: B's sends are RESP_FRAGs: {b:?}");
        assert_eq!(*at, Duration::ZERO, "{name}: B's sends at 0 ns: {b:?}");
    }
}

/// B's message 2 never reaches A (the path B to A is blocked), so nothing
/// confirms B's answer: its handle fails never-confirmed at its 4 s
/// lifetime, B never retransmits message 2, and A gives up after its seven
/// attempts.
///
/// Broken: a handle with no lifetime (pending forever: the 4 s resolution
/// fails); a message-2 retransmission (B sends more than r);
/// `#[non_exhaustive]` added (the match does not compile).
#[tokio::test(start_paused = true)]
async fn an_answer_never_confirmed_fails_its_handle_at_exactly_4s() {
    on_local(never_confirmed::<Ik1024>()).await;
    on_local(never_confirmed::<Psk768>()).await;
}

async fn dropped_claim<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
    let intros = Rc::new(Cell::new(0usize));
    let b = rig.b.clone();
    let counted = intros.clone();
    spawn_local(async move {
        while let Some(intro) = b.accept().await {
            counted.set(counted.get() + 1);
            let claimed = intro.read_identity().await.expect("read_identity");
            let checked = I::check(claimed, PSK).await.expect("the claim checks");
            drop(checked);
        }
    });
    let (result, at) = spawn_dial(&rig, PSK).await.expect("the dial task");
    assert!(
        matches!(result, Err(ConnectError::TimedOut)),
        "{name}: the dial times out: {:?}",
        result.err()
    );
    assert_eq!(at, GIVE_UP, "{name}: the dial gives up at 128.048 s");
    assert_eq!(
        rig.a_log.all().len(),
        7 * I::N,
        "{name}: seven attempts of n fragments"
    );
    assert_eq!(intros.get(), 7, "{name}: B's loop took seven intros");
    assert!(
        rig.b_log.all().is_empty(),
        "{name}: a dropped CheckedClaim sends nothing: {:?}",
        rig.b_log.all()
    );
}

/// Dropping a checked claim refuses the initiation and sends nothing; each
/// of the dialler's seven attempts surfaces as an intro and is refused the
/// same way.
///
/// Broken: a refusal that answers anyway, or sends an error datagram (B's
/// log not empty).
#[tokio::test(start_paused = true)]
async fn dropping_the_checked_claim_refuses_without_a_datagram() {
    on_local(dropped_claim::<Ik1024>()).await;
    on_local(dropped_claim::<Psk768>()).await;
}

/// A claim check's outcome and the instant it returned.
type Checked = (Result<(), AuthError>, Duration);

/// A dials with one PSK, B checks every claim with another: the first
/// check fails `HandshakeFailed` at once, B sends nothing, and A gives up
/// after its seven attempts.
///
/// Broken: a check that ignores its PSK (Ok); a check that fails late,
/// after a message 2 is sent.
#[tokio::test(start_paused = true)]
async fn a_wrong_psk_fails_the_claim_check_and_sends_nothing() {
    on_local(async {
        let name = Psk768::NAME;
        let rig = rig::<Psk768>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
        let t0 = rig.t0;
        let first: Rc<RefCell<Option<Checked>>> = Rc::new(RefCell::new(None));
        let b = rig.b.clone();
        let record = first.clone();
        spawn_local(async move {
            while let Some(intro) = b.accept().await {
                let claimed = intro.read_identity().await.expect("read_identity");
                let checked = claimed.check_claim_with(Psk::from_bytes([8; 32])).await;
                let mut slot = record.borrow_mut();
                if slot.is_none() {
                    *slot = Some((checked.map(drop), t0.elapsed()));
                }
            }
        });
        let (result, at) = spawn_dial(&rig, [7; 32]).await.expect("the dial task");
        assert_eq!(
            first.borrow().clone(),
            Some((Err(AuthError::HandshakeFailed), Duration::ZERO)),
            "{name}: the first check fails HandshakeFailed at 0 ns"
        );
        assert!(
            rig.b_log.all().is_empty(),
            "{name}: B sends nothing: {:?}",
            rig.b_log.all()
        );
        assert!(
            matches!(result, Err(ConnectError::TimedOut)),
            "{name}: the dial times out: {:?}",
            result.err()
        );
        assert_eq!(at, GIVE_UP, "{name}: the dial gives up at 128.048 s");
        assert_eq!(rig.a_log.all().len(), 21, "{name}: seven attempts of 3");
    })
    .await;
}

/// B answers and never polls the accept handle; the connection is
/// confirmed and A's dial resolves at 0 ns. B drops the handle at 1 ms, and
/// A sees the connection closed with no error code and no reason at that
/// instant.
///
/// Pins the built behaviour of a drop after confirmation (a close), which
/// is a working call, not a ruling: the ruling's literal text ("dropping it
/// cancels silently") is the alternative still open.
///
/// Broken: a drop after confirmation that leaves the connection open (A's
/// `closed()` not resolved at 1 ms: the 5 s bound fires).
#[tokio::test(start_paused = true)]
async fn the_accept_handle_dropped_after_confirmation_closes_the_connection() {
    on_local(async {
        let name = Ik1024::NAME;
        let rig = rig::<Ik1024>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
        let t0 = rig.t0;
        let dial = spawn_dial(&rig, PSK);
        let intro = bounded(rig.t0, name, rig.b.accept())
            .await
            .expect("an intro");
        let claimed = intro.read_identity().await.expect("read_identity");
        let checked = claimed.check_claim().await.expect("the claim checks");
        let handle = checked.answer().await.expect("answer");
        let (result, at) = dial.await.expect("the dial task");
        let conn_a = result.unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
        assert_eq!(at, Duration::ZERO, "{name}: dial Ok at 0 ns");

        sleep_until(t0 + ms(1)).await;
        drop(handle);
        let lost = timeout_at(t0 + Duration::from_secs(5), conn_a.closed())
            .await
            .unwrap_or_else(|_| panic!("{name}: A's connection still open at 5 s"));
        assert_eq!(
            lost,
            ConnectionLost::PeerClosed {
                code: 0,
                reason: vec![]
            },
            "{name}: A sees a plain close"
        );
        assert_eq!(t0.elapsed(), ms(1), "{name}: closed at 1 ms");
        assert!(
            timeout_at(t0 + Duration::from_secs(5), rig.b.accept())
                .await
                .is_err(),
            "{name}: no further intro by 5 s"
        );
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// G5 Outside identity, UDP, error type, timestamp
// ═══════════════════════════════════════════════════════════════════════

/// A provider wrapper that is not `Send`: it delegates every operation and
/// holds an `Rc`.
struct NotSend<P> {
    inner: P,
    _rc: Rc<()>,
}

impl<C: KemCurve, P: CryptoKeyProvider<C>> CryptoKeyProvider<C> for NotSend<P> {
    type Error = P::Error;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner.public_key(key)
    }
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner.generate_static_key()
    }
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner.generate_ephemeral_key()
    }
}

impl<C: KemCurve, P: KemProvider<C>> KemProvider<C> for NotSend<P> {
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        self.inner.encapsulate(peer)
    }
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.inner.decapsulate(key, ciphertext)
    }
}

type ExtProvider = NotSend<SharedKem<EphemeralOnly<ChaCha20Rng>>>;

/// Compiles only when `T` is not `Send`: for a `Send` type both impls
/// apply and the item is ambiguous.
trait AmbiguousIfSend<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfSend<()> for T {}
#[allow(dead_code)]
struct IsSend;
impl<T: ?Sized + Send> AmbiguousIfSend<IsSend> for T {}
const _: fn() = || {
    let _ = <ExtProvider as AmbiguousIfSend<_>>::some_item;
};

/// An identity written outside the crate: a shared ML-KEM-768 static and a
/// fresh, non-`Send` provider per handshake.
struct Ext {
    key: SharedKemStatic<MlKem768PrivateKey>,
    public: MlKem768PublicKey,
    seed: [u8; 32],
    opened: Cell<u8>,
}

impl Ext {
    fn provider(seed: [u8; 32]) -> ExtProvider {
        NotSend {
            inner: SharedKem::new(EphemeralOnly::new(ChaCha20Rng::from_seed(seed))),
            _rc: Rc::new(()),
        }
    }
}

impl Identity for Ext {
    type Suite = ns::S;
    type Provider = ExtProvider;
    type Error = Infallible;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        &self.public
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        // A fresh provider per handshake, on a seed that differs per open.
        let n = self.opened.get().wrapping_add(1);
        self.opened.set(n);
        let mut seed = self.seed;
        seed[0] ^= n;
        seed[31] ^= 0xA5;
        Ok((Ext::provider(seed), self.key.handle()))
    }
}

impl Case for Ext {
    const NAME: &'static str = "ext (pqIK ML-KEM-768 AESGCM SHA512, outside identity)";
    sizes!(768);

    fn make(seed: [u8; 32]) -> Self {
        let mut provider = Ext::provider(seed);
        let key = <ExtProvider as CryptoKeyProvider<hiss::noise::MlKem768>>::generate_static_key(
            &mut provider,
        )
        .expect("ML-KEM-768 static");
        let public =
            <ExtProvider as CryptoKeyProvider<hiss::noise::MlKem768>>::public_key(&provider, &key)
                .expect("its public key");
        Ext {
            key: key.into_shared(),
            public,
            seed,
            opened: Cell::new(0),
        }
    }
    fn key(&self) -> PublicKeyOf<Self> {
        self.public.clone()
    }
    fn bytes(key: &PublicKeyOf<Self>) -> Vec<u8> {
        key.as_ref().to_vec()
    }
    fn remote(conn: &Connection<Self::Suite>) -> Vec<u8> {
        conn.remote_static().as_ref().to_vec()
    }
    verbs!(pqik);
}

/// An identity and provider written outside the crate, the provider not
/// `Send`, complete dial, answer, handle and echo on the paused fabric.
///
/// Broken: a `Send` bound anywhere on the identity, provider or actor path
/// (this file does not compile).
#[tokio::test(start_paused = true)]
async fn an_outside_identity_over_a_not_send_provider_completes_a_round() {
    on_local(async {
        let name = Ext::NAME;
        // The public key really is the static's.
        let ext = Ext::make(SEED_A);
        assert_eq!(ext.public.as_ref().len(), 1184, "{name}: an ML-KEM-768 key");

        let rig = rig::<Ext>(FlakyPolicy::perfect(), FlakyPolicy::perfect());
        let events = Events::default();
        let errors = Rc::new(RefCell::new(Vec::new()));
        let mut conns = accept_loop(&rig, PSK, &events, &errors);
        let conn_a = Ext::dial(&rig.a, addr_b(), rig.key_b.clone(), PSK)
            .expect("dial starts")
            .await
            .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
        let conn_b = bounded(rig.t0, name, conns.recv())
            .await
            .expect("B's connection");
        echo(name, &conn_a, &conn_b).await;
        assert_eq!(
            events.count("handle_ok#"),
            1,
            "{name}: the handle resolved Ok"
        );
        assert_eq!(Ext::remote(&conn_a), rig.pk_b, "{name}: A's peer is B");
        assert_eq!(Ext::remote(&conn_b), rig.pk_a, "{name}: B's peer is A");
        assert!(errors.borrow().is_empty(), "{name}: no handle failed");
        no_faults(name, &events);
    })
    .await;
}

/// The public verbs over tokio's `UdpSocket` on loopback, real clock.
async fn udp_round<I: Case>(psk: [u8; 32]) {
    let name = I::NAME;
    let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind A");
    let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind B");
    let addr_of_b = sock_b.local_addr().expect("B's address");
    let id_a = I::make(SEED_A);
    let id_b = I::make(SEED_B);
    let key_b = id_b.key();
    let a = Endpoint::<I>::builder()
        .identity(id_a)
        .wire(sock_a)
        .config(Config::new())
        .build();
    let b = Endpoint::<I>::builder()
        .identity(id_b)
        .wire(sock_b)
        .config(Config::new())
        .build();

    let ladder = spawn_local(async move {
        let intro = b.accept().await.expect("an intro");
        let claimed = intro.read_identity().await.expect("read_identity");
        let checked = I::check(claimed, psk).await.expect("the claim checks");
        let handle = checked.answer().await.expect("answer");
        let conn = handle.await.expect("the handle resolves Ok");
        (b, conn)
    });
    let conn_a = I::dial(&a, addr_of_b, key_b, psk)
        .expect("dial starts")
        .await
        .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    let (_b, conn_b) = ladder.await.expect("B's ladder");

    conn_a.send_message(b"udp").await.expect("A sends");
    let got = conn_b.recv_message().await.expect("B reads");
    assert_eq!(got, b"udp".to_vec(), "{name}: B read A's message");
    conn_b.send_message(&got).await.expect("B echoes");
    let back = conn_a.recv_message().await.expect("A reads the echo");
    assert_eq!(back, b"udp".to_vec(), "{name}: A read the echo");

    conn_a.close(NO_ERROR, b"bye").await;
    assert_eq!(
        conn_b.closed().await,
        ConnectionLost::PeerClosed {
            code: 0,
            reason: b"bye".to_vec()
        },
        "{name}: B sees A's close"
    );
}

/// pqIK ML-KEM-1024 AES-GCM SHA-512 over loopback UDP.
///
/// Broken: anything the fabric hides from a real socket; this pins that the
/// public verbs work on tokio's `UdpSocket`.
#[tokio::test]
async fn udp_round_trip_pqik_mlkem1024_aesgcm_sha512() {
    tokio::time::timeout(
        Duration::from_secs(10),
        LocalSet::new().run_until(udp_round::<Ik1024>(PSK)),
    )
    .await
    .expect("the UDP round finishes within 10 s");
}

/// pqIKpsk1 ML-KEM-768 AES-GCM SHA-512 over loopback UDP, PSK `[9; 32]` on
/// both sides.
///
/// Broken: as the pqIK UDP round.
#[tokio::test]
async fn udp_round_trip_pqikpsk1_mlkem768_aesgcm_sha512() {
    tokio::time::timeout(
        Duration::from_secs(10),
        LocalSet::new().run_until(udp_round::<Psk768>([9; 32])),
    )
    .await
    .expect("the UDP round finishes within 10 s");
}

/// The never-confirmed error is a plain, comparable, copyable error with
/// its message.
///
/// Broken: a variant carrying data (not `Copy`) or a changed Display.
#[test]
fn unconfirmed_error_is_a_plain_comparable_error() {
    fn is<E: std::error::Error + Copy + Eq + std::fmt::Debug + 'static>() {}
    is::<UnconfirmedError>();
    assert_eq!(
        UnconfirmedError::NeverConfirmed.to_string(),
        "the inbound session was never confirmed by its initiator"
    );
}

async fn retried_timestamp<I: Case>() {
    let name = I::NAME;
    let rig = rig::<I>(FlakyPolicy::perfect(), FlakyPolicy::drop_at([0]));
    let t0 = rig.t0;
    let _dial = spawn_dial(&rig, PSK);

    let intro1 = bounded(t0, name, rig.b.accept()).await.expect("intro 1");
    let at1 = t0.elapsed();
    let claimed1 = intro1.read_identity().await.expect("read_identity 1");
    let checked1 = I::check(claimed1, PSK).await.expect("check 1");
    let ts1 = checked1.claimed_timestamp();
    let handle1 = checked1.answer().await.expect("answer 1");

    let intro2 = bounded(t0, name, rig.b.accept()).await.expect("intro 2");
    let at2 = t0.elapsed();
    let claimed2 = intro2.read_identity().await.expect("read_identity 2");
    let checked2 = I::check(claimed2, PSK).await.expect("check 2");
    let ts2 = checked2.claimed_timestamp();
    let handle2 = checked2.answer().await.expect("answer 2");

    assert_eq!(at1, Duration::ZERO, "{name}: intro 1 taken at 0 ns");
    assert_eq!(at2, RETRY, "{name}: intro 2 taken at 1.051 s");
    assert!(
        ts2 > ts1,
        "{name}: the retry's claimed timestamp {ts2:?} is newer than {ts1:?}"
    );
    drop((handle1, handle2));
}

/// The dialler's retry carries a newer claimed timestamp, readable on the
/// checked claim.
///
/// Pins a working call (the timestamp reader is public); under its
/// alternative, the reader's removal, this test stops compiling.
///
/// Broken: a claim rung returning a stored or zero timestamp (equal
/// values).
#[tokio::test(start_paused = true)]
async fn a_retried_initiation_carries_a_newer_claimed_timestamp() {
    on_local(retried_timestamp::<Ik1024>()).await;
    on_local(retried_timestamp::<Psk768>()).await;
    on_local(retried_timestamp::<Ik768cc>()).await;
    on_local(retried_timestamp::<Psk1024cc>()).await;
}

// ═══════════════════════════════════════════════════════════════════════
// G6 What the rendered docs show
// ═══════════════════════════════════════════════════════════════════════
//
// Added after the slice's review. `#[doc(hidden)]` changes nothing a
// compiler or a running test can observe; it shows only in the rendered
// docs and in the source text, so this test reads the source text. It
// names no crate item.

/// The source text of a file under `src/`, read at compile time.
macro_rules! src_text {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/", $path))
    };
}

/// The index of the one line of `text` whose trimmed form starts with
/// `start`, with the file's lines.
fn the_line<'a>(file: &str, text: &'a str, start: &str) -> (Vec<&'a str>, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let at: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim().starts_with(start))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "{file}: exactly one line starts `{start}`");
    (lines, at[0])
}

/// The attributes directly above line `at`, doc comment lines skipped.
fn attributes_above<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    lines[..at]
        .iter()
        .rev()
        .map(|l| l.trim())
        .take_while(|l| l.starts_with("#[") || l.starts_with("///"))
        .filter(|l| l.starts_with("#["))
        .collect()
}

/// The plumbing the two exported macros reach is public only so that
/// their expansion can name it, and stays out of the rendered docs: the
/// `KemChannel`, `chunk_len`/`frag_count` and fragment-overhead
/// re-exports, the four `__kem_*` helper macros, and `SoftwareKem`'s key
/// type and five functions are each `#[doc(hidden)]`; the two macros a
/// consumer writes are exported and not hidden.
///
/// Broken: any one of those `#[doc(hidden)]` removed (the item renders as
/// public API), or one added to `kem_channel!` or `kem_channel_psk!` (the
/// published macro disappears from the docs).
#[test]
fn the_kem_plumbing_stays_hidden_and_the_two_macros_render() {
    const HIDDEN: &str = "#[doc(hidden)]";
    const EXPORT: &str = "#[macro_export]";

    let reexports = [
        (
            "src/packet/mod.rs",
            src_text!("packet/mod.rs"),
            "pub use self::fragment::{chunk_len, frag_count};",
        ),
        (
            "src/packet/mod.rs",
            src_text!("packet/mod.rs"),
            "pub use self::kem_suite::KemChannel;",
        ),
        (
            "src/constants.rs",
            src_text!("constants.rs"),
            "pub use self::kem::{INIT_FRAG_OVERHEAD, RESP_FRAG_OVERHEAD};",
        ),
    ];
    for (file, text, statement) in reexports {
        let (lines, at) = the_line(file, text, statement);
        assert!(
            attributes_above(&lines, at).contains(&HIDDEN),
            "{file}: `{statement}` is not {HIDDEN}"
        );
    }

    let stamps = src_text!("packet/kem_suite.rs");
    for helper in [
        "__kem_channel_impl",
        "__kem_handshake_impl",
        "__kem_write_msg1",
        "__kem_complete",
    ] {
        let start = format!("macro_rules! {helper} {{");
        let (lines, at) = the_line("src/packet/kem_suite.rs", stamps, &start);
        let attributes = attributes_above(&lines, at);
        assert!(
            attributes.contains(&HIDDEN) && attributes.contains(&EXPORT),
            "{helper}!: {attributes:?}, expected {HIDDEN} and {EXPORT}"
        );
    }
    for published in ["kem_channel", "kem_channel_psk"] {
        let start = format!("macro_rules! {published} {{");
        let (lines, at) = the_line("src/packet/kem_suite.rs", stamps, &start);
        let attributes = attributes_above(&lines, at);
        assert!(
            attributes.contains(&EXPORT) && !attributes.contains(&HIDDEN),
            "{published}!: {attributes:?}, expected {EXPORT} and not {HIDDEN}"
        );
    }

    let identity = src_text!("identity/kem.rs");
    let (lines, at) = the_line("src/identity/kem.rs", identity, "pub trait SoftwareKem:");
    let close = at
        + lines[at..]
            .iter()
            .position(|l| *l == "}")
            .expect("src/identity/kem.rs: the end of `pub trait SoftwareKem`");
    let items: Vec<usize> = (at + 1..close)
        .filter(|&i| {
            let l = lines[i].trim();
            l.starts_with("type ") || l.starts_with("fn ")
        })
        .collect();
    assert_eq!(items.len(), 6, "SoftwareKem: a key type and five functions");
    for i in items {
        assert!(
            attributes_above(&lines, i).contains(&HIDDEN),
            "SoftwareKem: `{}` is not {HIDDEN}",
            lines[i].trim()
        );
    }
}
