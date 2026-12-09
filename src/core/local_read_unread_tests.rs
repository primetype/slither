//! A read that fails on our own provider (`IntroError::Local` from
//! `read_identity`, `AuthError::Local` from `authenticate`) leaves its
//! entry UNREAD: the core marks an entry read only when the read
//! succeeds.
//!
//! Acceptance tests written apart from the code they test.
//!
//! # The observable
//!
//! An entry's read state is private to the endpoint module; what depends
//! on it is the re-home walk at the final verb, which takes as candidates
//! only the UNREAD entries newer than the chain from the chain's source
//! key. So each test checks a chain C, parks a newer message 1 X' from
//! the same initiator on the same source key, fails one read of X' on our
//! own provider, restores the provider, and answers C: an X' left unread
//! is walked, admitted, and gets message 2; an X' marked read is skipped
//! and message 2 goes to C's own initiation.
//!
//! On a KEM suite our fault is a decapsulation fault (the KEM test
//! identity's `open()` cannot fail); on the classical reference suite it
//! is an `Identity::open` fault, injected by a local identity.
//!
//! # How they drive
//!
//! Real core endpoints, by hand, on explicit instants (`t0` plus a literal
//! `Duration`, or a deadline a core announced); nothing sleeps. After
//! every endpoint call the endpoint is drained to its terminal `Timeout`.
//! The KEM bodies run on ML-KEM-768 (ChaCha20-Poly1305, BLAKE2b, no PSK)
//! and on ML-KEM-1024 (AES-256-GCM, SHA-512, PSK `K = [7; 32]`).

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use crate::config::Config;
use crate::constants;
use crate::core::{Endpoint, EndpointOutput, IntroId, Timestamp, Transmit};
use crate::error::{AuthError, IntroError};
use crate::identity::kem::SoftwareKemProvider;
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use crate::packet::fragment::frame_init_frags;
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{Handshake, HandshakeSteps, Mac1Key, ReferenceSuite};
use crate::testutil::CountingIdentity;
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider, KemCounter};

// ═══════════════════════════════════════════════════════════════════════
// Shared
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

/// Which verb meets our provider's fault on X'.
#[derive(Clone, Copy, Debug)]
enum Verb {
    ReadIdentity,
    Authenticate,
}

/// Every transmit and every `IntroReady` up to the terminal `Timeout`.
fn drain<I: Identity>(ep: &mut Endpoint<I>) -> (Vec<Transmit>, Vec<(IntroId, SocketAddr)>) {
    let mut tx = Vec::new();
    let mut intros = Vec::new();
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(_) => return (tx, intros),
            EndpointOutput::Transmit(t) => tx.push(t),
            EndpointOutput::IntroReady(id, src) => intros.push((id, src)),
            EndpointOutput::ToConnection(..)
            | EndpointOutput::HandshakeFailed(..)
            | EndpointOutput::Replaced(_)
            | EndpointOutput::Contested(_) => {}
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

/// The one `IntroReady` of a drain; it names `src`.
fn one_intro(intros: &[(IntroId, SocketAddr)], src: SocketAddr) -> IntroId {
    assert_eq!(intros.len(), 1, "exactly one IntroReady");
    assert_eq!(intros[0].1, src, "IntroReady names the source");
    intros[0].0
}

// ═══════════════════════════════════════════════════════════════════════
// KEM: the suites and their literals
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

type Prov = CountingKemProvider<SoftwareKemProvider>;
type Id<S> = CountingKemIdentity<S>;
type Pk<S> = PublicKeyOf<Id<S>>;
type PskOfS<S> = <S as Handshake>::Psk;

/// One parameter set: its literals and its PSK. Every value is a literal
/// written here, not read back from the crate.
trait Fx: KemHandshake {
    /// RESP_FRAGs per message 2: 2 / 3.
    const L_RESP_FRAGS: usize;
    /// `K`: the PSK every message 1 is written with (none on pqIK).
    fn k() -> PskOfS<Self>;
}

impl Fx for k768::Suite {
    const L_RESP_FRAGS: usize = 2;
    fn k() -> PskOfS<Self> {}
}

impl Fx for k1024p::Suite {
    const L_RESP_FRAGS: usize = 3;
    fn k() -> PskOfS<Self> {
        Psk::from_bytes([7; 32])
    }
}

/// Run `$body::<S>()` on both parameter sets.
macro_rules! both {
    ($body:ident) => {
        $body::<k768::Suite>();
        $body::<k1024p::Suite>();
    };
}

/// `10.5.0.1:p`: one per-source cap key for every port.
fn at(p: u16) -> SocketAddr {
    v4(10, 5, 0, 1, p)
}

/// Message 1 from `ini` to `to`, carrying `stamp`, under `psk`.
fn write1<S: Fx>(ini: &Id<S>, to: &Pk<S>, stamp: Timestamp, psk: &PskOfS<S>) -> Vec<u8> {
    let (provider, key) = match ini.open() {
        Ok(p) => p,
        Err(e) => match e {},
    };
    let state = <S as HandshakeSteps<Prov>>::initiator(provider, constants::PROLOGUE, to.clone());
    let (msg1, _sent) = <S as HandshakeSteps<Prov>>::write_msg1(state, key, psk, &stamp.encode())
        .expect("message 1 writes");
    msg1
}

/// Message 1's INIT_FRAGs, mac1 keyed on the responder's static.
fn frames<S: Fx>(sender_index: u32, msg1: &[u8], to: &Pk<S>) -> Vec<Vec<u8>> {
    frame_init_frags::<S>(sender_index, msg1, &Mac1Key::derive(to.as_ref()))
        .expect("message 1 frames")
}

/// The `(to, receiver_index)` of every RESP_FRAG among `tx`.
fn resp_frags<S: Fx>(tx: &[Transmit]) -> Vec<(SocketAddr, u32)> {
    tx.iter()
        .filter_map(|t| match classify_kem::<S>(&t.data) {
            Some(KemInbound::RespFrag { header, .. }) => Some((t.to, header.receiver_index)),
            _ => None,
        })
        .collect()
}

/// The KEM responder: identity seeded [1; 32], endpoint rng [2; 32], the
/// intro rate and burst raised to 64 so the token bucket stays out of
/// every count.
struct KemRig<S: Fx> {
    t0: Instant,
    ep: Endpoint<Id<S>>,
    counter: KemCounter,
    pk: Pk<S>,
}

impl<S: Fx> KemRig<S> {
    fn new() -> Self {
        let t0 = Instant::now();
        let config = Config::default().with_intro_burst(64).with_intro_rate(64);
        let id = Id::<S>::seeded([1; 32]);
        let counter = id.counter();
        let pk = id.public_static().clone();
        let mut ep = Endpoint::new(t0, config, id, [2; 32]);
        let _ = drain(&mut ep);
        Self {
            t0,
            ep,
            counter,
            pk,
        }
    }

    /// Park `msg1` from `src` with `sender_index`; answers its id.
    fn park(&mut self, now: Instant, src: SocketAddr, sender_index: u32, msg1: &[u8]) -> IntroId {
        for f in frames::<S>(sender_index, msg1, &self.pk) {
            let _ = self.ep.handle_datagram(now, src, &f);
        }
        let (_, intros) = drain(&mut self.ep);
        one_intro(&intros, src)
    }
}

fn kem_leg<S: Fx>(verb: Verb) {
    let mut r = KemRig::<S>::new();
    let t0 = r.t0;
    let x = Id::<S>::seeded([3; 32]);

    // C: X's message 1 at 100 s, index 1, from :5001, read and
    // authenticated.
    let m = write1::<S>(&x, &r.pk, Timestamp::new(100, 0), &S::k());
    let c = r.park(t0, at(5001), 1, &m);
    r.ep.read_identity(t0, c).expect("C's read_identity");
    let _ = drain(&mut r.ep);
    r.ep.authenticate(t0, c, S::k()).expect("C's authenticate");
    let _ = drain(&mut r.ep);

    // X': X's newer message 1 at 101 s, index 2, from :5002.
    let m = write1::<S>(&x, &r.pk, Timestamp::new(101, 0), &S::k());
    let xp = r.park(t0 + ms(1), at(5002), 2, &m);

    // One read of X' meets our provider's decapsulation fault.
    r.counter.fail_next_decaps(1);
    let before = r.counter.decaps();
    match verb {
        Verb::ReadIdentity => assert_eq!(
            r.ep.read_identity(t0 + ms(2), xp).err(),
            Some(IntroError::Local),
            "read_identity on X' is our fault"
        ),
        Verb::Authenticate => assert_eq!(
            r.ep.authenticate(t0 + ms(2), xp, S::k()).err(),
            Some(AuthError::Local),
            "authenticate on X' is our fault"
        ),
    }
    let _ = drain(&mut r.ep);
    assert_eq!(
        r.counter.decaps() - before,
        1,
        "{verb:?}: one decapsulation"
    );
    assert_eq!(r.counter.faults_armed(), 0, "the provider works again");
    assert_eq!(
        r.ep.intro_source(xp),
        Some(at(5002)),
        "{verb:?}: X' is kept parked"
    );

    // The final verb on C walks X'.
    let before = r.counter.decaps();
    let answered = r.ep.answer_kem(t0 + ms(3), c);
    let (tx, _) = drain(&mut r.ep);
    assert!(answered.is_ok(), "{verb:?}: C answered, got {answered:?}");
    assert_eq!(
        r.counter.decaps() - before,
        1,
        "{verb:?}: the walk decapsulated the Local-read entry"
    );
    let frags = resp_frags::<S>(&tx);
    assert_eq!(frags.len(), S::L_RESP_FRAGS, "{verb:?}: one message 2");
    for (to, receiver) in frags {
        assert_eq!(to, at(5002), "{verb:?}: message 2 goes to X'");
        assert_eq!(receiver, 2, "{verb:?}: message 2 answers X''s index");
    }
    assert_eq!(r.ep.intro_source(xp), None, "{verb:?}: X' was consumed");
}

fn l1<S: Fx>() {
    kem_leg::<S>(Verb::ReadIdentity);
}

/// A `read_identity` that answers `Local` on a decapsulation fault leaves
/// the KEM entry unread: the re-home walk at the final verb still takes it
/// as a candidate.
///
/// Broken build it separates: `read_identity` marking the entry read on
/// `Local` (the walk skips X': 0 decapsulations, message 2 to :5001 with
/// receiver index 1, X' still parked).
#[test]
fn a_local_read_identity_leaves_a_kem_entry_unread() {
    both!(l1);
}

fn l2<S: Fx>() {
    kem_leg::<S>(Verb::Authenticate);
}

/// An `authenticate` that drives the read and answers `Local` on a
/// decapsulation fault leaves the KEM entry unread.
///
/// Broken build it separates: the KEM `authenticate` marking the entry
/// read when its driven read answers `Local` (0 decapsulations in the
/// walk, message 2 to :5001 with receiver index 1).
#[test]
fn a_local_authenticate_leaves_a_kem_entry_unread() {
    both!(l2);
}

// ═══════════════════════════════════════════════════════════════════════
// Classical: an identity whose open() fails on demand
// ═══════════════════════════════════════════════════════════════════════

#[derive(Debug)]
struct OpenFault;

impl fmt::Display for OpenFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected identity-open fault")
    }
}

impl std::error::Error for OpenFault {}

/// The responder's identity: `open()` fails while `fail` is above zero,
/// one failure per call.
struct Faulty {
    inner: CountingIdentity<ReferenceSuite>,
    fail: Rc<Cell<u32>>,
}

impl Identity for Faulty {
    type Suite = ReferenceSuite;
    type Provider = <CountingIdentity<ReferenceSuite> as Identity>::Provider;
    type Error = OpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let n = self.fail.get();
        if n > 0 {
            self.fail.set(n - 1);
            return Err(OpenFault);
        }
        Ok(self
            .inner
            .open()
            .expect("the seeded software identity opens"))
    }
}

/// `10.0.0.9:p`: one per-source cap key for every port.
fn src(p: u16) -> SocketAddr {
    v4(10, 0, 0, 9, p)
}

/// The address A dials B at. B never reads it: the test is the wire.
fn b_at() -> SocketAddr {
    v4(10, 0, 0, 1, 4000)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().expect("four bytes"))
}

/// The one `Transmit` of a drain.
fn one_tx(tx: Vec<Transmit>) -> Transmit {
    assert_eq!(tx.len(), 1, "exactly one Transmit");
    tx.into_iter().next().expect("one")
}

fn classical_leg(verb: Verb) {
    let t0 = Instant::now();

    // B, the responder, on the faulting identity.
    let inner = CountingIdentity::<ReferenceSuite>::seeded([9; 32]);
    let dh = inner.counter();
    let fail = Rc::new(Cell::new(0u32));
    let b_id = Faulty {
        inner,
        fail: Rc::clone(&fail),
    };
    let b_pk = *b_id.public_static();
    let mut b = Endpoint::new(t0, Config::default(), b_id, [0x22; 32]);
    let _ = drain(&mut b);

    // A, the initiator: m0 is its first attempt, m1 its retransmit (a new
    // index, a greater timestamp).
    let a_id = CountingIdentity::<ReferenceSuite>::seeded([7; 32]);
    let mut a = Endpoint::new(t0, Config::default(), a_id, [0x11; 32]);
    let _ = drain(&mut a);
    let (conn, _core) = a.mint_pending(t0, b_at(), b_pk, ()).expect("mint_pending");
    let _ = drain(&mut a);
    a.start_attempt(t0, conn);
    let m0 = one_tx(drain(&mut a).0).data;
    let d = a.next_deadline().expect("A's retransmit is scheduled");
    a.handle_timeout(d);
    let m1 = one_tx(drain(&mut a).0).data;
    let m1_index = le32(&m1[2..6]);
    assert_ne!(le32(&m0[2..6]), m1_index, "the retransmit's index is new");

    // C: m0 from 10.0.0.9:1, read and authenticated.
    let _ = b.handle_datagram(t0, src(1), &m0);
    let c = one_intro(&drain(&mut b).1, src(1));
    b.read_identity(t0, c).expect("C's read_identity");
    let _ = drain(&mut b);
    b.authenticate(t0, c, ()).expect("C's authenticate");
    let _ = drain(&mut b);

    // X': m1 from 10.0.0.9:2.
    let _ = b.handle_datagram(t0, src(2), &m1);
    let xp = one_intro(&drain(&mut b).1, src(2));

    // One read of X' meets our provider's open() fault.
    fail.set(1);
    let before = dh.get();
    match verb {
        Verb::ReadIdentity => assert_eq!(
            b.read_identity(t0, xp).err(),
            Some(IntroError::Local),
            "read_identity on X' is our fault"
        ),
        Verb::Authenticate => assert_eq!(
            b.authenticate(t0, xp, ()).err(),
            Some(AuthError::Local),
            "authenticate on X' is our fault"
        ),
    }
    let _ = drain(&mut b);
    assert_eq!(dh.get() - before, 0, "{verb:?}: no DH on a failed open");
    assert_eq!(fail.get(), 0, "the provider opens again");
    assert_eq!(b.intro_source(xp), Some(src(2)), "{verb:?}: X' is kept");

    // accept on C walks X'.
    let before = dh.get();
    let accepted = b.accept(t0, c);
    let (tx, _) = drain(&mut b);
    assert!(accepted.is_ok(), "{verb:?}: C accepted");
    let resp = one_tx(tx);
    assert_eq!(
        resp.to,
        src(2),
        "{verb:?}: the RESP answers the Local-read candidate"
    );
    assert_eq!(
        le32(&resp.data[6..10]),
        m1_index,
        "{verb:?}: the RESP's receiver_index is m1's sender index"
    );
    assert_eq!(
        dh.get() - before,
        4,
        "{verb:?}: es + ss on the candidate, then message 2"
    );
}

/// A `read_identity` that answers `Local` on an `Identity::open` fault
/// leaves the classical entry unread: `accept` on the older chain still
/// walks it.
///
/// Broken build it separates: `read_identity` marking the entry read on
/// `Local` (the RESP goes to 10.0.0.9:1 with m0's index, 2 DH).
#[test]
fn a_local_read_identity_leaves_a_classical_entry_unread() {
    classical_leg(Verb::ReadIdentity);
}

/// An `authenticate` that drives the read and answers `Local` on an
/// `Identity::open` fault leaves the classical entry unread.
///
/// Broken build it separates: the classical `authenticate` marking the
/// entry read when its driven read answers `Local` (the RESP goes to
/// 10.0.0.9:1 with m0's index, 2 DH).
#[test]
fn a_local_authenticate_leaves_a_classical_entry_unread() {
    classical_leg(Verb::Authenticate);
}
