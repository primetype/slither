//! Acceptance tests of ruling 293's surviving handle at the shell, on
//! every suite (slice S8): after our own provider fails at
//! `read_identity`, the application gets the staged [`Intro`] back while
//! the entry is still parked; a retry through it reaches the same entry on
//! the driver task; dropping it is §6.2's silent reject; past the KEM
//! retry bound the entry is discarded and `IntroError::Local` comes back
//! with no handle.
//!
//! Written from the slice's contract, blind to the implementation. Each
//! test carries one fixed name and names, in its doc, the broken build it
//! exists to turn red; each KEM test runs its body on both parameter sets
//! (ML-KEM-768 pqIK and ML-KEM-1024 pqIKpsk1), each on a fresh rig.
//!
//! Every read goes through the crate-private `read_identity_with_handle`,
//! which exists on both layers of the slice, except
//! `the_public_read_identity_rejects_the_entry_after_local`, which calls
//! the public verb and uses its result only through `is_err()`, its
//! error's `Display` and `drop`, so it compiles whichever error type the
//! public verb returns.
//!
//! Real shell drivers over `testutil::Network` on tokio's paused clock:
//! nothing sleeps, every instant is virtual and is `t0` plus a literal.
//! A KEM rig has no initiator endpoint: message 1 is written by hand
//! through the handshake seam and injected from 10.0.0.1:4000.
//!
//! Presence is read two ways. The direct oracle is the core's
//! `intro_source`; the independent one is §6.3's "no second surfacing": a
//! same-source message 1 that arrives while the entry is parked is
//! replaced in place and does not surface through `accept()`, while once
//! the entry is gone it surfaces as a new `Intro` with a different id.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use hiss::psk::Psk;
use tokio::time::{Instant, timeout};

use super::*;
use crate::constants;
use crate::core::Timestamp;
use crate::identity::PrivateKeyOf;
use crate::identity::kem::SoftwareKemProvider;
use crate::packet::fragment::frame_init_frags;
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{Handshake, HandshakeSteps, Mac1Key, ReferenceSuite};
use crate::shell::Endpoint;
use crate::shell::endpoint::Connecting;
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider, KemCounter};
use crate::testutil::{CountingIdentity, Network, Spied, local, settle};

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

/// IntroError::Local's Display, unchanged by the slice.
const LOCAL_TEXT: &str = "our own identity provider failed to open";

/// How long a message 1 injected now may take to surface: it surfaces at
/// the instant it is injected, so this only bounds the wait.
const SURFACE: Duration = Duration::from_millis(10);

/// The classical initiator's first retransmit, measured from `t0`:
/// RETRANSMIT_BASE (5 s) plus a jitter of at most 333 ms.
const RETX_EARLIEST: Duration = Duration::from_millis(5_000);
const RETX_LATEST: Duration = Duration::from_millis(5_333);

/// A classical message 1, the reference suite's HandshakeInit.
const INIT_LEN: usize = 196;

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 4000)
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

/// One ML-KEM parameter set, with the PSK its initiator writes under.
trait Set: KemHandshake + 'static {
    fn psk() -> <Self as Handshake>::Psk;
}

impl Set for k768::Suite {
    fn psk() -> <Self as Handshake>::Psk {}
}

impl Set for k1024p::Suite {
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
    }
}

type Prov = CountingKemProvider<SoftwareKemProvider>;
type KemPk<S> = PublicKeyOf<CountingKemIdentity<S>>;

/// A KEM static's canonical encoding (§2.4), for comparison.
fn key_bytes<K: AsRef<[u8]>>(key: &K) -> Vec<u8> {
    key.as_ref().to_vec()
}

// ═══════════════════════════════════════════════════════════════════════
// Inspection
// ═══════════════════════════════════════════════════════════════════════

/// The direct presence oracle: the core still holds the entry.
fn present<I: Identity>(shell: &Shell<I>, id: IntroId) -> bool {
    shell.state.borrow().endpoint.intro_source(id).is_some()
}

/// Every datagram that left the wire at `from`.
fn sent_by(net: &Network, from: SocketAddr) -> Vec<Spied> {
    net.tap()
        .snapshot()
        .into_iter()
        .filter(|s| s.src == from)
        .collect()
}

/// The error of a read that must fail.
fn failed<I: Identity>(
    r: Result<Claimed<I>, ReadIdentityError<I>>,
    what: &str,
) -> ReadIdentityError<I> {
    match r {
        Ok(_) => panic!("{what}: the read succeeded; it must fail"),
        Err(e) => e,
    }
}

/// A read that must answer `Local` with the `Intro` handed back.
async fn local_with_handle<I: Identity>(intro: Intro<I>, what: &str) -> Intro<I> {
    let e = failed(intro.read_identity_with_handle().await, what);
    assert_eq!(e.error(), &IntroError::Local, "{what}: the error");
    assert!(e.can_retry(), "{what}: a Local read on a parked entry");
    e.into_retry()
        .unwrap_or_else(|| panic!("{what}: can_retry() but no Intro came back"))
}

/// An error of a test-local provider.
#[derive(Debug)]
struct OpenFault;

impl fmt::Display for OpenFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected identity-open fault")
    }
}

impl std::error::Error for OpenFault {}

/// Take one armed fault, if any is armed.
fn take_fault(fail: &Cell<u32>) -> bool {
    let n = fail.get();
    if n > 0 {
        fail.set(n - 1);
        true
    } else {
        false
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The KEM rig
// ═══════════════════════════════════════════════════════════════════════

/// B's identity on a KEM suite whose `Identity::open` fails while `fail`
/// is above zero, over the public trait (no fixture change).
struct KFaulty<S: Set> {
    inner: CountingKemIdentity<S>,
    fail: Rc<Cell<u32>>,
}

impl<S: Set> Identity for KFaulty<S> {
    type Suite = S;
    type Provider = <CountingKemIdentity<S> as Identity>::Provider;
    type Error = OpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        if take_fault(&self.fail) {
            return Err(OpenFault);
        }
        self.inner.open().map_err(|e| match e {})
    }
}

/// Responder B at addr(2) over a fresh network; the initiator's identity,
/// seeded [3; 32], writes message 1 by hand from addr(1).
struct KemRig<S: Set, I: Identity<Suite = S>> {
    net: Network,
    b: Endpoint<I>,
    counter: KemCounter,
    b_static: KemPk<S>,
    ini: CountingKemIdentity<S>,
}

/// B over its CountingKemIdentity seeded [1; 32], endpoint rng [2; 32].
fn kem_rig<S: Set>() -> KemRig<S, CountingKemIdentity<S>> {
    let id = CountingKemIdentity::<S>::seeded([1; 32]);
    let counter = id.counter();
    let b_static = id.public_static().clone();
    kem_rig_over(id, counter, b_static)
}

/// B over [`KFaulty`] around the same identity; `fail` arms open faults.
fn kem_faulty_rig<S: Set>() -> (KemRig<S, KFaulty<S>>, Rc<Cell<u32>>) {
    let inner = CountingKemIdentity::<S>::seeded([1; 32]);
    let counter = inner.counter();
    let b_static = inner.public_static().clone();
    let fail = Rc::new(Cell::new(0));
    let id = KFaulty {
        inner,
        fail: Rc::clone(&fail),
    };
    (kem_rig_over(id, counter, b_static), fail)
}

fn kem_rig_over<S: Set, I: Identity<Suite = S> + 'static>(
    id: I,
    counter: KemCounter,
    b_static: KemPk<S>,
) -> KemRig<S, I> {
    let net = Network::new();
    let b = Endpoint::<I>::builder()
        .identity(id)
        .wire(net.endpoint(addr(2)))
        .rng_seed([2; 32])
        .build();
    KemRig {
        net,
        b,
        counter,
        b_static,
        ini: CountingKemIdentity::<S>::seeded([3; 32]),
    }
}

impl<S: Set, I: Identity<Suite = S>> KemRig<S, I> {
    /// Message 1's INIT_FRAGs, written by the initiator to B with
    /// `sender_index` and a timestamp of `stamp` seconds; `flip` flips one
    /// bit of the byte 48 from message 1's end before framing (mac1 is
    /// computed over the flipped bytes, so it passes the gate).
    fn frames(&self, sender_index: u32, stamp: u64, flip: bool) -> Vec<Vec<u8>> {
        let (provider, key) = match self.ini.open() {
            Ok(p) => p,
            Err(e) => match e {},
        };
        let state = <S as HandshakeSteps<Prov>>::initiator(
            provider,
            constants::PROLOGUE,
            self.b_static.clone(),
        );
        let (mut msg1, _sent) = <S as HandshakeSteps<Prov>>::write_msg1(
            state,
            key,
            &S::psk(),
            &Timestamp::new(stamp, 0).encode(),
        )
        .expect("write_msg1");
        if flip {
            let at = msg1.len() - 48;
            msg1[at] ^= 0x01;
        }
        frame_init_frags::<S>(
            sender_index,
            &msg1,
            &Mac1Key::derive(self.b_static.as_ref()),
        )
        .expect("message 1 frames")
    }

    fn inject_frames(&self, frames: &[Vec<u8>]) {
        for f in frames {
            self.net.inject(addr(1), addr(2), f);
        }
    }

    /// Inject a message 1 (a replacement, or a re-arrival) and let B
    /// process it.
    async fn inject(&self, sender_index: u32, stamp: u64) {
        self.inject_frames(&self.frames(sender_index, stamp, false));
        settle().await;
    }

    /// Inject a message 1 and take the `Intro` it surfaces as.
    async fn park(&self, sender_index: u32, stamp: u64) -> Intro<I> {
        self.inject_frames(&self.frames(sender_index, stamp, false));
        self.surfaces("message 1").await
    }

    /// The next `Intro` B surfaces, within 10 ms.
    async fn surfaces(&self, what: &str) -> Intro<I> {
        timeout(SURFACE, self.b.accept())
            .await
            .unwrap_or_else(|_| panic!("{what} did not surface within 10 ms"))
            .expect("accept() yields None only on a closed endpoint")
    }

    /// Nothing surfaces within 10 ms.
    async fn nothing_surfaces(&self, what: &str) {
        if let Ok(intro) = timeout(SURFACE, self.b.accept()).await {
            panic!("{what}: nothing may surface, but {intro:?} did");
        }
    }

    fn decaps(&self) -> u32 {
        self.counter.decaps()
    }

    fn b_sent(&self) -> usize {
        sent_by(&self.net, addr(2)).len()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The classical rig
// ═══════════════════════════════════════════════════════════════════════

/// B's classical identity, whose `Identity::open` fails while `fail` is
/// above zero.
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
        if take_fault(&self.fail) {
            return Err(OpenFault);
        }
        Ok(self
            .inner
            .open()
            .expect("the seeded software identity opens"))
    }
}

type ClassicPk = PublicKeyOf<CountingIdentity<ReferenceSuite>>;

/// A at addr(1) (seeded [7; 32], rng [8; 32]) dialling B at addr(2)
/// (Faulty over [5; 32], rng [6; 32]); B's first `Intro` in hand.
struct ClassicRig {
    net: Network,
    a: Endpoint<CountingIdentity<ReferenceSuite>>,
    b: Endpoint<Faulty>,
    fail: Rc<Cell<u32>>,
    a_static: ClassicPk,
    dialling: Connecting<CountingIdentity<ReferenceSuite>>,
    t0: Instant,
}

/// The rig and B's first `Intro`, surfaced at `t0`.
async fn classic_rig() -> (ClassicRig, Intro<Faulty>) {
    let t0 = Instant::now();
    let net = Network::new();
    let fail = Rc::new(Cell::new(0));
    let inner = CountingIdentity::<ReferenceSuite>::seeded([5; 32]);
    let b_static: ClassicPk = *inner.public_static();
    let b = Endpoint::<Faulty>::builder()
        .identity(Faulty {
            inner,
            fail: Rc::clone(&fail),
        })
        .wire(net.endpoint(addr(2)))
        .rng_seed([6; 32])
        .build();
    let a_id = CountingIdentity::<ReferenceSuite>::seeded([7; 32]);
    let a_static: ClassicPk = *a_id.public_static();
    let a = Endpoint::<CountingIdentity<ReferenceSuite>>::builder()
        .identity(a_id)
        .wire(net.endpoint(addr(1)))
        .rng_seed([8; 32])
        .build();
    let dialling = a.connect(addr(2), b_static).expect("A dials B");
    let intro = timeout(SURFACE, b.accept())
        .await
        .expect("A's message 1 surfaces at once")
        .expect("accept() yields None only on a closed endpoint");
    assert_eq!(t0.elapsed(), Duration::ZERO, "the Intro surfaces at t0");
    assert_eq!(intro.source(), addr(1), "the Intro's source");
    let a_sent = sent_by(&net, addr(1));
    assert_eq!(a_sent.len(), 1, "A's first message 1 is one datagram");
    assert_eq!(a_sent[0].bytes.len(), INIT_LEN, "A's message 1's length");
    let rig = ClassicRig {
        net,
        a,
        b,
        fail,
        a_static,
        dialling,
        t0,
    };
    (rig, intro)
}

impl ClassicRig {
    fn b_sent(&self) -> usize {
        sent_by(&self.net, addr(2)).len()
    }

    /// A's retransmit surfaces at B as a new `Intro`, inside
    /// [t0 + 5.000 s, t0 + 5.333 s]; returns it.
    async fn retransmit_surfaces(&self, old: IntroId, what: &str) -> Intro<Faulty> {
        let intro = timeout(Duration::from_secs(10), self.b.accept())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}: A's retransmit never surfaced within 10 s: the slot was \
                     not freed, so the retransmit replaced the entry in place"
                )
            })
            .expect("accept() yields None only on a closed endpoint");
        let at = self.t0.elapsed();
        assert!(
            (RETX_EARLIEST..=RETX_LATEST).contains(&at),
            "{what}: A's retransmit surfaced at t0 + {at:?}, outside \
             [t0 + 5.000 s, t0 + 5.333 s]"
        );
        assert_ne!(intro.id, old, "{what}: a new Intro, not the old entry");
        intro
    }

    /// The rest of the ladder on a successful read; the dial resolves.
    async fn finish(self, claimed: Claimed<Faulty>, what: &str) {
        assert_eq!(
            claimed.claimed_static(),
            &self.a_static,
            "{what}: the claim is A's static"
        );
        let proven = claimed.authenticate().await.expect("authenticate");
        let conn_b = proven.accept().await.expect("accept");
        let conn_a = self.dialling.await.expect("the dial resolves");
        assert!(conn_a.is_established(), "{what}: A's connection");
        assert!(conn_b.is_established(), "{what}: B's connection");
        drop(self.a);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Group A
// ═══════════════════════════════════════════════════════════════════════

/// T1. A classical `Identity::open` fault hands the `Intro` back, and a
/// retry through it completes the ladder.
///
/// Broken: today's shell (Reject and no `Intro`: `can_retry()` false); an
/// `Intro` handed back while the Reject is also sent (the retry answers
/// `Expired`).
#[tokio::test(start_paused = true)]
async fn classical_open_fault_retries_through_the_returned_handle() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        let (source, sender_index) = (intro.source(), intro.sender_index());
        rig.fail.set(1);
        let r: Result<Claimed<Faulty>, ReadIdentityError<Faulty>> =
            intro.read_identity_with_handle().await;
        let e = failed(r, "T1's faulting read");
        assert_eq!(e.error(), &IntroError::Local, "T1: the error");
        assert!(e.can_retry(), "T1: the entry is still parked");
        let h = e.into_retry().expect("T1: the Intro comes back");
        assert_eq!(h.id, id, "T1: the same entry");
        assert_eq!(h.source(), source, "T1: source at hand-over");
        assert_eq!(h.sender_index(), sender_index, "T1: sender_index");
        settle().await;
        assert!(present(&shell, id), "T1: the entry is kept");
        assert_eq!(rig.b_sent(), 0, "T1: nothing transmitted on Local");
        let claimed = match h.read_identity_with_handle().await {
            Ok(c) => c,
            Err(e) => panic!("T1: the retry must succeed; it answered {e:?}"),
        };
        rig.finish(claimed, "T1").await;
    })
    .await;
}

/// T2. A KEM decapsulation fault hands the `Intro` back, and the retry
/// decapsulates exactly once more and succeeds.
///
/// Broken: today's shell (no `Intro`); the Reject sent beside the handle
/// (the retry answers `Expired`, decapsulations stay 1); a driver that
/// retries the decapsulation by itself (the first read answers `Ok`, or
/// two decapsulations); a retry served from a cached claim (no second
/// decapsulation).
#[tokio::test(start_paused = true)]
async fn kem_decap_fault_retries_through_the_returned_handle() {
    local(async {
        t2::<k768::Suite>().await;
        t2::<k1024p::Suite>().await;
    })
    .await;
}

async fn t2<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    rig.counter.fail_next_decaps(1);
    let h = local_with_handle(intro, "T2's faulting read").await;
    assert_eq!(rig.decaps() - d0, 1, "T2: one decapsulation");
    assert_eq!(h.id, id, "T2: the same entry");
    settle().await;
    assert!(present(&shell, id), "T2: the entry is kept");
    let claimed = match h.read_identity_with_handle().await {
        Ok(c) => c,
        Err(e) => panic!("T2: the retry must succeed; it answered {e:?}"),
    };
    assert_eq!(
        key_bytes(claimed.claimed_static()),
        key_bytes(rig.ini.public_static()),
        "T2: the claim is the initiator's static"
    );
    assert_eq!(rig.decaps() - d0, 2, "T2: exactly one more decapsulation");
    assert_eq!(rig.b_sent(), 0, "T2: B transmits nothing");
    drop(claimed);
}

/// T3. Three decapsulation faults each hand the `Intro` back; the attempt
/// past the bound makes no decapsulation, discards the entry and answers
/// `Local` with no `Intro`.
///
/// Broken: an `Intro` on every `Local` (a fourth comes back); the presence
/// guard inverted; a core without the bound (the guard trips); a build
/// that rejects at the third fault (two `Intro`s); a bound that discards
/// without answering (the fourth read answers `Expired`). The literal 3 is
/// the working call on where the bound is exceeded.
#[tokio::test(start_paused = true)]
async fn decap_bound_exhausted_discards_the_entry_and_reports_local() {
    local(async {
        t3::<k768::Suite>().await;
        t3::<k1024p::Suite>().await;
    })
    .await;
}

async fn t3<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    rig.counter.fail_next_decaps(5);
    let mut seen: Vec<(IntroError, bool, bool, u32)> = Vec::new();
    let mut next = Some(intro);
    let mut reads = 0;
    while let Some(intro) = next.take() {
        reads += 1;
        assert!(reads <= 10, "T3: the Intros never stop: no bound");
        let e = failed(intro.read_identity_with_handle().await, "T3's read");
        let error = e.error().clone();
        next = e.into_retry();
        settle().await;
        seen.push((
            error,
            next.is_some(),
            present(&shell, id),
            rig.decaps() - d0,
        ));
    }
    assert_eq!(
        seen,
        vec![
            (IntroError::Local, true, true, 1),
            (IntroError::Local, true, true, 2),
            (IntroError::Local, true, true, 3),
            (IntroError::Local, false, false, 3),
        ],
        "T3: per read (error, Intro back, entry present, decapsulations)"
    );
    assert_eq!(rig.counter.faults_fired(), 3, "T3: three faults fired");
    assert_eq!(
        rig.counter.faults_armed(),
        2,
        "T3: the fourth read made no decapsulation"
    );
    rig.counter.fail_next_decaps(0);
    rig.inject_frames(&rig.frames(8, 8, false));
    let fresh = rig
        .surfaces("T3: a same-source message 1 once the entry is gone")
        .await;
    assert_ne!(fresh.id, id, "T3: a new Intro");
    assert_eq!(rig.b_sent(), 0, "T3: B transmits nothing");
    drop(fresh);
}

/// T4. Dropping the returned handle is §6.2's silent reject, on a KEM
/// suite (the whole error dropped) and on the classical one (the `Intro`
/// taken out and dropped).
///
/// Broken: the returned `Intro` still marked consumed, so its drop sends
/// nothing (the entry stays, the re-arrival is replaced in place and never
/// surfaces); a drop of the error that forgets the `Intro`.
#[tokio::test(start_paused = true)]
async fn dropping_the_returned_handle_is_a_silent_reject() {
    local(async {
        t4_kem::<k768::Suite>().await;
        t4_kem::<k1024p::Suite>().await;
        t4_classical().await;
    })
    .await;
}

async fn t4_kem<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    rig.counter.fail_next_decaps(1);
    let e = failed(intro.read_identity_with_handle().await, "T4 (i)");
    assert_eq!(e.error(), &IntroError::Local, "T4 (i): the error");
    assert!(e.can_retry(), "T4 (i): an Intro came back");
    drop(e);
    settle().await;
    assert!(!present(&shell, id), "T4 (i): dropped is rejected");
    rig.inject_frames(&rig.frames(9, 9, false));
    let fresh = rig.surfaces("T4 (i): a same-source re-arrival").await;
    assert_ne!(fresh.id, id, "T4 (i): a new Intro");
    assert_eq!(rig.b_sent(), 0, "T4 (i): B transmits nothing");
    drop(fresh);
}

async fn t4_classical() {
    let (rig, intro) = classic_rig().await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    rig.fail.set(1);
    let e = failed(intro.read_identity_with_handle().await, "T4 (ii)");
    let h = e.into_retry().expect("T4 (ii): the Intro comes back");
    drop(h);
    settle().await;
    assert!(!present(&shell, id), "T4 (ii): dropped is rejected");
    let fresh = rig.retransmit_surfaces(id, "T4 (ii)").await;
    assert_eq!(rig.b_sent(), 0, "T4 (ii): B transmits nothing");
    drop(fresh);
}

/// T5. `into_error()` drops the handle, and that drop is the silent
/// reject.
///
/// Broken: `into_error` forgets the `Intro` (the entry stays parked and
/// A's retransmit never surfaces); the returned `Intro` still marked
/// consumed.
#[tokio::test(start_paused = true)]
async fn into_error_drops_the_handle_as_a_silent_reject() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        rig.fail.set(1);
        let e = failed(intro.read_identity_with_handle().await, "T5");
        assert_eq!(e.into_error(), IntroError::Local, "T5: into_error");
        settle().await;
        assert!(!present(&shell, id), "T5: into_error rejected the entry");
        let fresh = rig.retransmit_surfaces(id, "T5").await;
        assert_eq!(
            sent_by(&rig.net, addr(1)).len(),
            2,
            "T5: A has sent its message 1 and one retransmit"
        );
        drop(fresh);
    })
    .await;
}

/// T6. A held handle keeps the slot: the peer's retransmit replaces the
/// entry's bytes in place, and the retry reads them and completes.
///
/// Broken: the Reject sent beside the handle (A's retransmit surfaces as a
/// new `Intro`, the retry answers `Expired`); the presence guard inverted;
/// a handle that caches the hand-over sender_index. A did retransmit (two
/// datagrams), so "nothing surfaced" is not vacuous.
#[tokio::test(start_paused = true)]
async fn a_held_handle_keeps_the_slot_and_reads_the_peers_retransmit() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        let first_index = intro.sender_index();
        rig.fail.set(1);
        let h = local_with_handle(intro, "T6's faulting read").await;
        if let Ok(other) = timeout(Duration::from_secs(6), rig.b.accept()).await {
            panic!("T6: nothing may surface while the Intro is held; {other:?} did");
        }
        assert_eq!(rig.t0.elapsed(), Duration::from_secs(6), "T6: at t0 + 6 s");
        let a_sent = sent_by(&rig.net, addr(1));
        assert_eq!(a_sent.len(), 2, "T6: A retransmitted exactly once");
        assert!(
            a_sent.iter().all(|s| s.bytes.len() == INIT_LEN),
            "T6: both are 196-byte message 1s"
        );
        assert!(present(&shell, id), "T6: the entry is kept");
        assert_ne!(
            h.sender_index(),
            first_index,
            "T6: the retransmit's bytes replaced the entry's"
        );
        let claimed = match h.read_identity_with_handle().await {
            Ok(c) => c,
            Err(e) => panic!("T6: the retry must succeed; it answered {e:?}"),
        };
        let t0 = rig.t0;
        rig.finish(claimed, "T6").await;
        assert_eq!(
            t0.elapsed(),
            Duration::from_secs(6),
            "T6: resolved at t0 + 6 s"
        );
    })
    .await;
}

/// T7. A retry reads the entry's newest bytes: a replacement by a distinct
/// same-source message 1 after three faults resets the count, and the
/// retry through the held `Intro` succeeds.
///
/// Broken: a count that does not reset on distinct bytes (the fourth read
/// is the exceeding one); an `Intro` whose accessors read the hand-over
/// values (sender_index stays 7); the Reject sent beside the handle
/// (`Expired`).
#[tokio::test(start_paused = true)]
async fn a_retry_reads_the_newest_bytes_after_a_replacement() {
    local(async {
        t7::<k768::Suite>().await;
        t7::<k1024p::Suite>().await;
    })
    .await;
}

async fn t7<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    assert_eq!(intro.sender_index(), 7, "T7: hand-over sender_index");
    let d0 = rig.decaps();
    rig.counter.fail_next_decaps(3);
    let mut h = intro;
    for n in 1..=3 {
        h = local_with_handle(h, &format!("T7's faulting read {n}")).await;
    }
    assert_eq!(rig.decaps() - d0, 3, "T7: three decapsulations");
    rig.inject(10, 10).await;
    assert_eq!(h.sender_index(), 10, "T7: the replacement's sender_index");
    assert_eq!(h.source(), addr(1), "T7: the source");
    assert_eq!(h.id, id, "T7: the same entry");
    assert!(present(&shell, id), "T7: the entry is kept");
    rig.nothing_surfaces("T7: a replacement in place").await;
    assert_eq!(rig.counter.faults_armed(), 0, "T7: no fault left armed");
    assert_eq!(rig.counter.faults_fired(), 3, "T7: three faults fired");
    let claimed = match h.read_identity_with_handle().await {
        Ok(c) => c,
        Err(e) => panic!("T7: the retry on the newest bytes must succeed; it answered {e:?}"),
    };
    assert_eq!(
        key_bytes(claimed.claimed_static()),
        key_bytes(rig.ini.public_static()),
        "T7: the claim is the initiator's static"
    );
    assert_eq!(rig.decaps() - d0, 4, "T7: four decapsulations in all");
    assert_eq!(rig.b_sent(), 0, "T7: B transmits nothing");
    drop(claimed);
}

/// T8. A held handle does not keep the entry alive: it expires at
/// INTRO_TTL (15 s) from the park, and the retry answers `Expired` with
/// no handle.
///
/// Broken: an `Intro` on every error (`can_retry()` true on `Expired`); a
/// held entry kept alive past INTRO_TTL; an expiry clock restarted by the
/// `Local` read (it would expire at t0 + 16 s, so the entry would still be
/// present at t0 + 15.001 s; the 1 s between park and read separates it).
#[tokio::test(start_paused = true)]
async fn a_held_handle_still_expires_at_intro_ttl() {
    local(async {
        t8::<k768::Suite>().await;
        t8::<k1024p::Suite>().await;
    })
    .await;
}

async fn t8<S: Set>() {
    let rig = kem_rig::<S>();
    let t0 = Instant::now();
    let intro = rig.park(7, 7).await;
    assert_eq!(t0.elapsed(), Duration::ZERO, "T8: parked at t0");
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    tokio::time::advance(Duration::from_millis(1_000)).await;
    rig.counter.fail_next_decaps(1);
    let h = local_with_handle(intro, "T8's faulting read at t0 + 1 s").await;
    assert_eq!(
        t0.elapsed(),
        Duration::from_millis(1_000),
        "T8: read at t0 + 1 s"
    );
    // t0 + 1 s + 13.999 s = t0 + 14.999 s = t0 + INTRO_TTL - 1 ms.
    tokio::time::advance(Duration::from_millis(13_999)).await;
    settle().await;
    assert_eq!(
        t0.elapsed(),
        Duration::from_millis(14_999),
        "T8: t0 + 14.999 s"
    );
    assert!(present(&shell, id), "T8: present 1 ms before INTRO_TTL");
    // t0 + 15.001 s = t0 + INTRO_TTL + 1 ms.
    tokio::time::advance(Duration::from_millis(2)).await;
    settle().await;
    assert_eq!(
        t0.elapsed(),
        Duration::from_millis(15_001),
        "T8: t0 + 15.001 s"
    );
    assert!(!present(&shell, id), "T8: absent 1 ms after INTRO_TTL");
    let e = failed(h.read_identity_with_handle().await, "T8's retry");
    assert_eq!(e.error(), &IntroError::Expired, "T8: the retry's error");
    assert!(!e.can_retry(), "T8: no Intro on Expired");
    assert!(e.into_retry().is_none(), "T8: into_retry() on Expired");
    assert_eq!(rig.decaps() - d0, 1, "T8: one decapsulation in all");
    assert_eq!(rig.b_sent(), 0, "T8: B transmits nothing");
}

/// T9. A malformed message 1 answers `Malformed` with no handle, and the
/// entry is gone.
///
/// Broken: an `Intro` on every error; a ciphertext or tag failure mapped
/// to `Local` (the entry would survive and an `Intro` come back).
#[tokio::test(start_paused = true)]
async fn a_malformed_read_returns_no_handle() {
    local(async {
        t9::<k768::Suite>().await;
        t9::<k1024p::Suite>().await;
    })
    .await;
}

async fn t9<S: Set>() {
    let rig = kem_rig::<S>();
    rig.inject_frames(&rig.frames(7, 7, true));
    let intro = rig.surfaces("a malformed message 1").await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    let e = failed(intro.read_identity_with_handle().await, "T9's read");
    assert_eq!(e.error(), &IntroError::Malformed, "T9: the error");
    assert!(!e.can_retry(), "T9: no Intro on Malformed");
    assert!(e.into_retry().is_none(), "T9: into_retry() on Malformed");
    assert_eq!(rig.decaps() - d0, 1, "T9: one decapsulation");
    settle().await;
    assert!(!present(&shell, id), "T9: the entry is gone");
    assert_eq!(rig.b_sent(), 0, "T9: B transmits nothing");
}

/// T10. Classical `Identity::open` faults are not counted: each of four
/// hands the `Intro` back, and the fifth read succeeds. Pins the working
/// call that the bound is the decapsulation's only.
///
/// Broken: the KEM bound applied to classical open faults (the fourth
/// read answers `Local` with no `Intro`); the presence guard inverted; the
/// Reject sent beside the handle.
#[tokio::test(start_paused = true)]
async fn classical_open_faults_each_hand_the_handle_back() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        rig.fail.set(4);
        let mut h = intro;
        for n in 1..=4 {
            h = local_with_handle(h, &format!("T10's faulting read {n}")).await;
            settle().await;
            assert!(present(&shell, id), "T10: kept after fault {n}");
        }
        assert_eq!(rig.b_sent(), 0, "T10: nothing transmitted on Local");
        let claimed = match h.read_identity_with_handle().await {
            Ok(c) => c,
            Err(e) => panic!("T10: the fifth read must succeed; it answered {e:?}"),
        };
        rig.finish(claimed, "T10").await;
    })
    .await;
}

/// T11. The error displays as its `IntroError`, has no source, and
/// converts with `?` into `Box<dyn std::error::Error>`; dropping it is
/// the silent reject.
///
/// Broken: a Display that does not delegate; a type that is not
/// `std::error::Error` or not `'static` (does not compile).
#[tokio::test(start_paused = true)]
async fn the_error_displays_as_its_intro_error() {
    async fn q(i: Intro<Faulty>) -> Result<(), Box<dyn std::error::Error>> {
        let _c = i.read_identity_with_handle().await?;
        Ok(())
    }

    local(async {
        let (rig, intro) = classic_rig().await;
        let id = intro.id;
        rig.fail.set(1);
        let e = failed(intro.read_identity_with_handle().await, "T11");
        assert_eq!(
            format!("{e}"),
            IntroError::Local.to_string(),
            "T11: Display"
        );
        assert_eq!(format!("{e}"), LOCAL_TEXT, "T11: Display's text");
        let debug = format!("{e:?}");
        assert!(
            debug.contains("ReadIdentityError"),
            "T11: Debug names the type: {debug}"
        );
        assert!(std::error::Error::source(&e).is_none(), "T11: no source");
        drop(e);
        let second = rig.retransmit_surfaces(id, "T11").await;
        rig.fail.set(1);
        let b = match q(second).await {
            Ok(()) => panic!("T11: the read through `?` must fail"),
            Err(b) => b,
        };
        assert_eq!(b.to_string(), LOCAL_TEXT, "T11: the boxed error's text");
        drop(b);
    })
    .await;
}

/// T12. The public `read_identity()` still rejects the entry after
/// `Local`: on either layer the `Intro` is dropped with the error, and
/// that drop is the reject.
///
/// Broken: a public wrapper that forgets the handle instead of dropping
/// it (the entry stays parked and the retransmit is replaced into it,
/// never surfacing); the returned `Intro` still marked consumed; a public
/// wrapper that reports another error (`Malformed`) for the `Local`.
#[tokio::test(start_paused = true)]
async fn the_public_read_identity_rejects_the_entry_after_local() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        rig.fail.set(1);
        let r = intro.read_identity().await;
        assert!(r.is_err(), "T12: the public read fails on Local");
        assert_eq!(
            r.as_ref().err().map(ToString::to_string),
            Some(IntroError::Local.to_string()),
            "T12: the public read reports Local"
        );
        drop(r);
        settle().await;
        assert!(!present(&shell, id), "T12: the entry is rejected");
        assert_eq!(rig.b_sent(), 0, "T12: nothing transmitted");
        let fresh = rig.retransmit_surfaces(id, "T12").await;
        drop(fresh);
    })
    .await;
}

/// T13. A KEM `Identity::open` fault hands the `Intro` back and is not
/// counted toward the decapsulation bound: open faults before and after
/// three decapsulation faults each answer `Local` with the `Intro`; only
/// the read after them whose open succeeds is the attempt past the bound.
///
/// Broken: a bound that counts open faults (an `Intro` stops one read
/// early); a bound checked before `Identity::open` (the open-fault read
/// after the third decapsulation fault answers with no `Intro`); the
/// presence guard inverted; an `Intro` on every `Local` (one comes back on
/// the last read).
#[tokio::test(start_paused = true)]
async fn kem_open_fault_hands_the_handle_back_and_does_not_count() {
    local(async {
        t13::<k768::Suite>().await;
        t13::<k1024p::Suite>().await;
    })
    .await;
}

async fn t13<S: Set>() {
    let (rig, fail) = kem_faulty_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    // (i) an open fault: no decapsulation.
    fail.set(1);
    let mut h = local_with_handle(intro, "T13 (i)").await;
    assert_eq!(rig.decaps() - d0, 0, "T13 (i): no decapsulation");
    // (ii) three decapsulation faults.
    rig.counter.fail_next_decaps(3);
    for n in 1..=3 {
        h = local_with_handle(h, &format!("T13 (ii) read {n}")).await;
    }
    assert_eq!(rig.decaps() - d0, 3, "T13 (ii): three decapsulations");
    // (iii) an open fault after the third decapsulation fault.
    fail.set(1);
    let e = failed(h.read_identity_with_handle().await, "T13 (iii)");
    assert_eq!(e.error(), &IntroError::Local, "T13 (iii): the error");
    assert!(
        e.can_retry(),
        "T13 (iii): the open fault precedes the bound"
    );
    let h = e.into_retry().expect("T13 (iii): the Intro comes back");
    settle().await;
    assert!(present(&shell, id), "T13 (iii): the entry is kept");
    // (iv) the open succeeds: the attempt past the bound.
    let e = failed(h.read_identity_with_handle().await, "T13 (iv)");
    assert_eq!(e.error(), &IntroError::Local, "T13 (iv): the error");
    assert!(!e.can_retry(), "T13 (iv): past the bound, no Intro");
    drop(e);
    settle().await;
    assert!(!present(&shell, id), "T13 (iv): the entry is discarded");
    assert_eq!(rig.decaps() - d0, 3, "T13 (iv): no decapsulation");
    assert_eq!(rig.b_sent(), 0, "T13: B transmits nothing");
}

// ═══════════════════════════════════════════════════════════════════════
// Group A, continued: no handle on the outcomes that end the entry
// ═══════════════════════════════════════════════════════════════════════

/// A handle held after a `Local` whose entry §6.3 then evicts: the retry
/// answers `Evicted` with no handle, and the stale handle's discard
/// touches none of the entries that evicted it (ruling 293: "A `Local`
/// entry stays in §6.3's queue and can still be evicted or expire,
/// reported as today").
///
/// Broken: a handle handed back on `Evicted` (an application that retries
/// while `into_retry()` is `Some` would loop for as long as the eviction
/// is remembered).
#[tokio::test(start_paused = true)]
async fn an_evicted_entry_returns_no_handle() {
    local(async {
        evicted::<k768::Suite>().await;
        evicted::<k1024p::Suite>().await;
    })
    .await;
}

async fn evicted<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    let (shell, id) = (intro.shell.clone(), intro.id);
    let d0 = rig.decaps();
    rig.counter.fail_next_decaps(1);
    let h = local_with_handle(intro, "evicted: the faulting read").await;
    // Four more message 1s from the same IP on other ports, 1 ms apart:
    // with §6.3's per-source cap of 4, the fourth evicts the oldest entry,
    // the held one.
    let mut fresh = Vec::new();
    for k in 1..=4u16 {
        tokio::time::advance(Duration::from_millis(1)).await;
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4000 + k);
        for f in rig.frames(20 + u32::from(k), 20 + u64::from(k), false) {
            rig.net.inject(from, addr(2), &f);
        }
        fresh.push(rig.surfaces("evicted: a same-IP message 1").await);
    }
    settle().await;
    assert!(!present(&shell, id), "evicted: the held entry was evicted");
    let e = failed(h.read_identity_with_handle().await, "evicted: the retry");
    assert_eq!(e.error(), &IntroError::Evicted, "evicted: the error");
    assert!(!e.can_retry(), "evicted: no handle on Evicted");
    assert!(e.into_retry().is_none(), "evicted: into_retry() on Evicted");
    settle().await;
    for f in &fresh {
        assert_ne!(f.id, id, "evicted: a new entry, not the evicted one");
        assert!(
            present(&shell, f.id),
            "evicted: the stale handle's discard leaves the newer entries parked"
        );
    }
    assert_eq!(rig.decaps() - d0, 1, "evicted: one decapsulation in all");
    assert_eq!(rig.b_sent(), 0, "evicted: B transmits nothing");
}

/// A handle held after a `Local` while the endpoint is dropped: the retry
/// answers `EndpointDropped` with no handle.
///
/// Broken: a handle handed back on `EndpointDropped` (each retry would
/// answer `EndpointDropped` with a handle again, a retry loop that never
/// ends).
#[tokio::test(start_paused = true)]
async fn a_dropped_endpoint_returns_no_handle() {
    local(async {
        endpoint_dropped::<k768::Suite>().await;
        endpoint_dropped::<k1024p::Suite>().await;
    })
    .await;
}

async fn endpoint_dropped<S: Set>() {
    let rig = kem_rig::<S>();
    let intro = rig.park(7, 7).await;
    rig.counter.fail_next_decaps(1);
    let h = local_with_handle(intro, "endpoint dropped: the faulting read").await;
    let KemRig { net, b, .. } = rig;
    drop(b);
    settle().await;
    let e = failed(
        h.read_identity_with_handle().await,
        "endpoint dropped: the retry",
    );
    assert_eq!(
        e.error(),
        &IntroError::EndpointDropped,
        "endpoint dropped: the error"
    );
    assert!(!e.can_retry(), "endpoint dropped: no handle");
    assert!(
        e.into_retry().is_none(),
        "endpoint dropped: into_retry() on EndpointDropped"
    );
    assert_eq!(
        sent_by(&net, addr(2)).len(),
        0,
        "endpoint dropped: B transmits nothing"
    );
}

/// A read that §6.5 intercepts (B is dialling the claimed static itself)
/// answers `Internal` with no handle, and the entry is gone.
///
/// Broken: a handle handed back on `Internal`.
#[tokio::test(start_paused = true)]
async fn an_intercepted_read_returns_no_handle() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        let b_dial = rig.b.connect(addr(1), rig.a_static).expect("B dials A");
        let e = failed(
            intro.read_identity_with_handle().await,
            "intercepted: the read",
        );
        assert_eq!(e.error(), &IntroError::Internal, "intercepted: the error");
        assert!(!e.can_retry(), "intercepted: no handle on Internal");
        assert!(
            e.into_retry().is_none(),
            "intercepted: into_retry() on Internal"
        );
        settle().await;
        assert!(!present(&shell, id), "intercepted: the entry is gone");
        drop(b_dial);
        drop(rig);
    })
    .await;
}

// ═══════════════════════════════════════════════════════════════════════
// Group A, continued: cancel safety and diagnostics
// ═══════════════════════════════════════════════════════════════════════

/// Dropping the read future after its first poll (the request is on its
/// way to the driver) rejects the entry, as the read's docs promise:
/// the entry is gone, and A's retransmit surfaces as a new `Intro`.
///
/// Broken: the handle marked consumed before the reply is in hand (the
/// dropped future sends no reject; the driver reads the chain, which then
/// stays parked with no handle until INTRO_TTL, and the retransmit is
/// replaced into it without surfacing).
#[tokio::test(start_paused = true)]
async fn a_dropped_read_future_rejects_the_entry() {
    local(async {
        let (rig, intro) = classic_rig().await;
        let (shell, id) = (intro.shell.clone(), intro.id);
        let fut = intro.read_identity_with_handle();
        assert!(
            timeout(Duration::ZERO, fut).await.is_err(),
            "dropped future: still pending after its first poll"
        );
        settle().await;
        assert!(
            !present(&shell, id),
            "dropped future: the entry is rejected"
        );
        assert_eq!(rig.b_sent(), 0, "dropped future: nothing transmitted");
        let fresh = rig.retransmit_surfaces(id, "dropped future").await;
        drop(fresh);
    })
    .await;
}

/// The error's `Debug` shows the handle it carries.
///
/// Broken: a `Debug` that leaves the handle out.
#[tokio::test(start_paused = true)]
async fn the_errors_debug_shows_the_handle() {
    local(async {
        let (rig, intro) = classic_rig().await;
        rig.fail.set(1);
        let e = failed(intro.read_identity_with_handle().await, "debug");
        assert!(e.can_retry(), "debug: a Local read on a parked entry");
        let debug = format!("{e:?}");
        assert!(
            debug.contains("Some(Intro"),
            "debug: the handle is shown: {debug}"
        );
        drop(e);
        drop(rig);
    })
    .await;
}
