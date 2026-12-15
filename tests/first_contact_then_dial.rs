//! What first contact is for: two peers that knew nothing of each other
//! learn each other's static key, then dial each other as ordinary KEM
//! endpoints (`docs/spec/16-first-contact.md` FX-1(4), FX-9, FX-10(1)).
//!
//! Each side holds ONE software ML-KEM-768 identity in an `Rc` and gives one
//! clone to an ordinary `pqIKpsk1` endpoint and one to a first-contact
//! endpoint, both running at the same time; nothing exports or copies the
//! private key. The first-contact suite uses another cipher and hash than the
//! ordinary one: the two are tied by the parameter set alone.
//!
//! The rig is that of `tests/first_contact_flow.rs`: tokio's paused clock, a
//! `LocalSet`, the in-memory `Network` with no loss and no delay, instants
//! compared with `==` to literals. Each test's comment names the
//! specification item it checks and the broken implementation it separates.

#![cfg(all(feature = "first-contact", feature = "test-util"))]

use std::cell::RefCell;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::config::Config;
use slither::first_contact::{DialError, FirstContact};
use slither::identity::{Identity, SoftwareKemIdentity};
use slither::packet::SessionKeys;
use slither::prelude::Wire;
use slither::shell::{Connection, Endpoint};
use slither::testutil::{FlakyPolicy, FlakyWire, Network, settle};
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};
use tokio::time::{Instant, sleep_until, timeout_at};

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

/// The ordinary suite: pqIKpsk1 on ML-KEM-768, ChaChaPoly, BLAKE2s.
mod pq {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
/// The first-contact suite: the same parameter set, another cipher and hash.
mod fx {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, AesGcm, Sha512>; }
}

type Id = SoftwareKemIdentity<pq::S>;
type Shared = Rc<Id>;

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const FX1: u8 = 0x08;
const FX4: u8 = 0x0b;
const DATA: u8 = 0x03;
const INIT_FRAG: u8 = 0x06;
const RESP_FRAG: u8 = 0x07;

const SEED_I: [u8; 32] = [1; 32];
const SEED_R: [u8; 32] = [2; 32];
const NET_SEED: u64 = 0xF1C6;

const SECRET: [u8; 32] = [
    0x4f, 0xa2, 0x17, 0xd8, 0x63, 0x0c, 0xb9, 0x95, 0x2e, 0xf1, 0x48, 0x7a, 0xc6, 0x13, 0x8d, 0x59,
    0xe4, 0x31, 0x0a, 0xbd, 0x76, 0x92, 0x5c, 0xef, 0x08, 0xa7, 0x3b, 0xd4, 0x61, 0x1e, 0xc9, 0x85,
];
/// The ordinary endpoints' pre-shared key.
const PSK: [u8; 32] = [0x33; 32];
const CONTEXT: &[u8] = b"first contact, then an ordinary dial";

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4000 + u16::from(n)))
}
/// The responder's ordinary endpoint.
fn r_ord() -> SocketAddr {
    addr(2)
}
/// The responder's first-contact endpoint.
fn r_fx() -> SocketAddr {
    addr(12)
}
/// The initiator's ordinary endpoint.
fn i_ord() -> SocketAddr {
    addr(1)
}
/// The initiator's first-contact endpoint.
fn i_fx() -> SocketAddr {
    addr(11)
}
/// Registered by no wire.
fn nowhere() -> SocketAddr {
    addr(99)
}

const PATIENCE: Duration = Duration::from_secs(900);

// ═══════════════════════════════════════════════════════════════════════
// The rig
// ═══════════════════════════════════════════════════════════════════════

/// `(destination, type byte)` of every attempted send.
type SendLog = Rc<RefCell<Vec<(SocketAddr, u8)>>>;

/// What the accept loop hands over: the claimed static key and the
/// connection, or the name of the rung that failed.
type Accepted = Result<(Vec<u8>, Connection<pq::S>), &'static str>;

/// A wire that records the type byte and destination of every send.
struct Logged {
    inner: FlakyWire,
    log: SendLog,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.log
            .borrow_mut()
            .push((to, buf.first().copied().unwrap_or(0xff)));
        self.inner.send_to(buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

fn wire(net: &Network, at: SocketAddr) -> (Logged, SendLog) {
    let log = Rc::new(RefCell::new(Vec::new()));
    (
        Logged {
            inner: net.wire_with(at, FlakyPolicy::perfect()),
            log: Rc::clone(&log),
        },
        log,
    )
}

fn identity(seed: [u8; 32]) -> Shared {
    Rc::new(Id::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation"))
}

fn ordinary(id: &Shared, w: Logged, seed: [u8; 32]) -> Endpoint<Shared> {
    Endpoint::<Shared>::builder()
        .identity(Rc::clone(id))
        .wire(w)
        .config(Config::new())
        .rng_seed(seed)
        .build()
}

fn first_contact(id: &Shared, w: Logged, seed: [u8; 32]) -> FirstContact<fx::Fx, Shared, Logged> {
    FirstContact::<fx::Fx, Shared, Logged>::builder()
        .identity(Rc::clone(id))
        .wire(w)
        .config(Config::new())
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
}

fn bytes<K: AsRef<[u8]>>(key: &K) -> Vec<u8> {
    key.as_ref().to_vec()
}

fn public(id: &Shared) -> Vec<u8> {
    bytes(<Id as Identity>::public_static(id))
}

async fn bounded<F: Future>(t0: Instant, what: &str, fut: F) -> F::Output {
    timeout_at(t0 + PATIENCE, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: still waiting at t0 + 900 s"))
}

async fn on_local<F: Future<Output = ()>>(body: F) {
    LocalSet::new().run_until(body).await;
}

/// The responder's ordinary accept loop: every intro is checked with the
/// pre-shared key and answered; the claimed static key and the connection go
/// out on the channel. A failed rung sends the rung's name instead.
fn accept_loop(ep: &Rc<Endpoint<Shared>>) -> mpsc::UnboundedReceiver<Accepted> {
    let (tx, rx) = mpsc::unbounded_channel();
    let ep = Rc::clone(ep);
    spawn_local(async move {
        while let Some(intro) = ep.accept().await {
            let Ok(claimed) = intro.read_identity().await else {
                let _ = tx.send(Err("read_identity"));
                continue;
            };
            let Ok(checked) = claimed.check_claim_with(Psk::from_bytes(PSK)).await else {
                let _ = tx.send(Err("check_claim_with"));
                continue;
            };
            let claimed_static = bytes(checked.claimed_static());
            let Ok(answering) = checked.answer().await else {
                let _ = tx.send(Err("answer"));
                continue;
            };
            match answering.await {
                Ok(conn) => {
                    let _ = tx.send(Ok((claimed_static, conn)));
                }
                Err(_) => {
                    let _ = tx.send(Err("confirmation"));
                }
            }
        }
    });
    rx
}

async fn echo<S: SessionKeys + 'static>(what: &str, a: &Connection<S>, b: &Connection<S>) {
    a.send_message(b"probe").await.expect("send the probe");
    let got = b.recv_message().await.expect("read the probe");
    assert_eq!(got, b"probe".to_vec(), "{what}: the probe arrived");
    b.send_message(&got).await.expect("echo the probe");
    let back = a.recv_message().await.expect("read the echo");
    assert_eq!(back, b"probe".to_vec(), "{what}: the echo arrived");
}

// ═══════════════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════════════

// FX-10(1), FX-9(2), FX-9(3): one static key per side, shared through an Rc
// by an ordinary pqIKpsk1 endpoint (bound and accepting) and a first-contact
// endpoint at the same time. First contact completes; the initiator then
// dials the responder's ordinary endpoint with the key it learned, and the
// responder's check of the claim sees the very key it learned at first
// contact; the ordinary connection carries data, and so does the
// first-contact one. Broken: an identity that cannot be shared (no
// Identity for Rc<I>), a learned key that is not the peer's static key, a
// first-contact suite tied to the ordinary suite rather than its parameter
// set, one endpoint's use of the key disturbing the other's.
#[tokio::test(start_paused = true)]
async fn the_key_learned_at_first_contact_dials_the_ordinary_endpoint() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);

        let (w, _) = wire(&net, r_ord());
        let ep_r = Rc::new(ordinary(&id_r, w, [21; 32]));
        let mut accepted = accept_loop(&ep_r);
        let (w, _) = wire(&net, i_ord());
        let ep_i = ordinary(&id_i, w, [22; 32]);

        let (w, _) = wire(&net, r_fx());
        let listening = first_contact(&id_r, w, [23; 32])
            .listen(ms(60_000))
            .expect("listen starts");
        let (w, _) = wire(&net, i_fx());
        let dialling = first_contact(&id_i, w, [24; 32])
            .dial(r_fx(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) = bounded(t0, "first contact", async {
            tokio::join!(listening, dialling)
        })
        .await;
        let fx_r = got_r.expect("the window ends connected");
        let fx_i = got_i.expect("the dial ends established");
        assert!(
            fx_r.session_id() == fx_i.session_id(),
            "one first-contact session"
        );

        let learned_by_i = fx_i.remote_static();
        let learned_by_r = bytes(&fx_r.remote_static());
        assert_eq!(
            bytes(&learned_by_i),
            public(&id_r),
            "the initiator learned the responder's key"
        );
        assert_eq!(
            learned_by_r,
            public(&id_i),
            "the responder learned the initiator's key"
        );

        let ord_i = ep_i
            .connect_with(r_ord(), learned_by_i, Psk::from_bytes(PSK))
            .expect("the ordinary dial starts")
            .await
            .unwrap_or_else(|e| panic!("the ordinary dial failed: {e:?}"));
        let (claimed, ord_r) = bounded(t0, "accept", accepted.recv())
            .await
            .expect("the accept loop runs")
            .unwrap_or_else(|rung| panic!("the ordinary accept failed at {rung}"));
        assert_eq!(
            claimed, learned_by_r,
            "the claim the responder checks is the key it learned at first contact"
        );
        assert_eq!(bytes(&ord_r.remote_static()), learned_by_r);
        assert!(
            ord_i.session_id() == ord_r.session_id(),
            "one ordinary session"
        );
        assert!(
            ord_i.session_id() != fx_i.session_id(),
            "the ordinary handshake is a new session"
        );

        echo("ordinary", &ord_i, &ord_r).await;
        echo("first contact", &fx_i, &fx_r).await;
        assert!(
            Rc::strong_count(&id_r) >= 2 && Rc::strong_count(&id_i) >= 2,
            "each identity is still shared by the test and its endpoints"
        );
    })
    .await;
}

// FX-1(4), FX-10(1): on one shared identity, the ordinary endpoint drops
// every FX1..FX4 datagram and the first-contact endpoint drops INIT_FRAG and
// RESP_FRAG, each without a reply; neither ever sends the other family's
// types, and the window an ordinary dial reached still serves a genuine
// first contact. Broken: a receive gate that admits the other family's
// types, an answer to them, a window disturbed by them.
#[tokio::test(start_paused = true)]
async fn each_endpoint_drops_the_other_familys_handshake() {
    on_local(async {
        let t0 = Instant::now();
        let net = Network::seeded(NET_SEED);
        let tap = net.tap();
        let id_r = identity(SEED_R);
        let id_i = identity(SEED_I);

        let (w, _) = wire(&net, r_ord());
        let ep_r = Rc::new(ordinary(&id_r, w, [31; 32]));
        let mut accepted = accept_loop(&ep_r);
        let (w, _) = wire(&net, i_ord());
        let ep_i = ordinary(&id_i, w, [32; 32]);
        let probe = addr(5);
        let (w, _) = wire(&net, probe);
        let ep_probe = ordinary(&id_i, w, [33; 32]);

        let (w, log_r_fx) = wire(&net, r_fx());
        let listening = first_contact(&id_r, w, [34; 32])
            .listen(ms(60_000))
            .expect("listen starts");

        // An ordinary dial reaches the first-contact window: INIT_FRAGs, no reply.
        let connecting = ep_probe
            .connect_with(r_fx(), id_r.public_static().clone(), Psk::from_bytes(PSK))
            .expect("the ordinary dial starts");
        sleep_until(t0 + ms(1_000)).await;
        settle().await;
        assert!(
            tap.datagrams()
                .iter()
                .any(|(src, dst, b)| *src == probe && *dst == r_fx() && b[0] == INIT_FRAG),
            "the ordinary dial reached the window"
        );
        assert!(
            log_r_fx.borrow().is_empty(),
            "the window answered an INIT_FRAG: {:?}",
            log_r_fx.borrow()
        );
        drop(connecting);

        // The window still serves a genuine first contact.
        let (w, _) = wire(&net, i_fx());
        let dialling = first_contact(&id_i, w, [35; 32])
            .dial(r_fx(), ms(30_000))
            .expect("dial starts");
        let (got_r, got_i) = bounded(t0, "first contact", async {
            tokio::join!(listening, dialling)
        })
        .await;
        let _fx_r = got_r.expect("connected");
        let _fx_i = got_i.expect("established");

        // Every first-contact datagram so far, replayed into both ordinary endpoints.
        let fx_datagrams: Vec<(SocketAddr, Vec<u8>)> = tap
            .datagrams()
            .into_iter()
            .filter(|(_, _, b)| (FX1..=FX4).contains(&b[0]))
            .map(|(src, _, b)| (src, b))
            .collect();
        for ty in FX1..=FX4 {
            assert!(
                fx_datagrams.iter().any(|(_, b)| b[0] == ty),
                "a datagram of type {ty:#04x} to replay"
            );
        }
        let mark = tap.len();
        for (src, b) in &fx_datagrams {
            net.inject(*src, r_ord(), b);
            net.inject(*src, i_ord(), b);
        }
        sleep_until(t0 + ms(6_000)).await;
        settle().await;
        let answers: Vec<(SocketAddr, SocketAddr, u8)> = tap.datagrams()[mark..]
            .iter()
            .filter(|(src, _, _)| *src == r_ord() || *src == i_ord())
            .map(|(s, d, b)| (*s, *d, b[0]))
            .collect();
        assert!(
            answers.is_empty(),
            "an ordinary endpoint answered: {answers:?}"
        );

        // A first-contact dial to the ordinary endpoint gets nothing back.
        let (w, _) = wire(&net, addr(13));
        let start = t0.elapsed();
        let fx_to_ord = first_contact(&id_i, w, [36; 32])
            .dial(r_ord(), ms(5_000))
            .expect("dial starts");
        match bounded(t0, "fx to ordinary", fx_to_ord).await {
            Ok(_) => panic!("an ordinary endpoint must not complete first contact"),
            Err(e) => assert!(
                matches!(e, DialError::NoAnswer { local: false, .. }),
                "outcome {e:?}"
            ),
        }
        assert_eq!(t0.elapsed(), start + ms(5_000));
        assert!(
            tap.datagrams().iter().all(|(src, _, _)| *src != r_ord()),
            "the ordinary responder sent something"
        );

        // An ordinary handshake, for RESP_FRAGs to replay into a first-contact dial.
        let ord_i = ep_i
            .connect_with(r_ord(), id_r.public_static().clone(), Psk::from_bytes(PSK))
            .expect("the ordinary dial starts")
            .await
            .unwrap_or_else(|e| panic!("the ordinary dial failed: {e:?}"));
        let (_, ord_r) = bounded(t0, "accept", accepted.recv())
            .await
            .expect("the accept loop runs")
            .unwrap_or_else(|rung| panic!("the ordinary accept failed at {rung}"));
        echo("ordinary", &ord_i, &ord_r).await;
        let resp_frags: Vec<Vec<u8>> = tap
            .datagrams()
            .into_iter()
            .filter(|(_, _, b)| b[0] == RESP_FRAG)
            .map(|(_, _, b)| b)
            .collect();
        assert!(!resp_frags.is_empty(), "RESP_FRAGs to replay");

        let dialler = addr(14);
        let (w, log_dialler) = wire(&net, dialler);
        let start = t0.elapsed();
        let fx_dial = first_contact(&id_i, w, [37; 32])
            .dial(nowhere(), ms(5_000))
            .expect("dial starts");
        settle().await;
        for b in &resp_frags {
            net.inject(r_ord(), dialler, b);
        }
        match bounded(t0, "fx with RESP_FRAGs", fx_dial).await {
            Ok(_) => panic!("nobody answers"),
            Err(e) => assert!(
                matches!(e, DialError::NoAnswer { local: false, .. }),
                "outcome {e:?}"
            ),
        }
        assert_eq!(t0.elapsed(), start + ms(5_000));
        assert!(
            log_dialler
                .borrow()
                .iter()
                .all(|(to, ty)| *to == nowhere() && *ty == FX1),
            "the dial answered a RESP_FRAG: {:?}",
            log_dialler.borrow()
        );

        // Neither family ever sends the other's types.
        let fx_addrs = [r_fx(), i_fx(), addr(13), dialler];
        let ord_addrs = [r_ord(), i_ord(), probe];
        for (src, _, b) in tap.datagrams() {
            if fx_addrs.contains(&src) {
                assert!(
                    (FX1..=FX4).contains(&b[0]) || b[0] == DATA,
                    "a first-contact endpoint sent type {:#04x}",
                    b[0]
                );
            }
            if ord_addrs.contains(&src) {
                assert!(
                    [INIT_FRAG, RESP_FRAG, DATA].contains(&b[0]),
                    "an ordinary endpoint sent type {:#04x}",
                    b[0]
                );
            }
        }
    })
    .await;
}
