//! The responder's log line for a message 1 that fails its tail tag under
//! the PSK the responder supplied: acceptance tests written apart from the
//! code they test, from the build design alone.
//!
//! What is the maintainer's, as ruling 314 records his instruction: a PSK
//! rotated on the initiator's side and not yet on the responder's makes the
//! connection fail, and the **responder** logs it at `tracing` error or
//! warning level. Everything else pinned here is a working call of the
//! build, provisional, not his decision: the level
//! (`WARN`), the target (`slither::policy`), the event name
//! (`psk_tag_failure`), the fields (`route`, `src`, `claimed`), the four
//! sites, the gate (PSK patterns only, a tag mismatch only), and the walk
//! staying silent.
//!
//! # The line, as these tests read it
//!
//! One event, `target: "slither::policy"`, `event = "psk_tag_failure"`, at
//! `WARN`, with exactly these fields besides `message` and `event`:
//!
//! * `route`: `"staged"` (the application's `authenticate`) or
//!   `"internal"` (§6.6's tie-break, reached eagerly from the hint set or
//!   by `read_identity`'s interception);
//! * `src`: the message 1's source address;
//! * `claimed`: the first 8 bytes of the **claimed** static in lowercase
//!   hex, then `..(N bytes)`, `N` the static's length.
//!
//! Nothing derived from a PSK appears in any captured event.
//!
//! # The broken builds these tests separate
//!
//! Each test names the builds it fails. Across the file: the line missing
//! at one site (each site has its own test per suite); the line at the
//! wrong level or target; the line on a no-PSK pattern; the line on our own
//! provider's fault; the line on a malformed message 1 or a replay; two
//! lines for one message 1; a field carrying PSK bytes or the whole static;
//! a line not bounded by the message-1 bucket; a line on the re-home walk;
//! and an existing event (`tiebreak_tag_death`, `kem_tiebreak_tag_death`,
//! `guard_replay`) renamed, removed or raised. Every count is exact, and
//! every absence is a real capture of a scenario whose failing arm is shown
//! to have run.
//!
//! # How they drive
//!
//! Real core endpoints on explicit instants; nothing sleeps. A message 1
//! "claiming A" is written by a fresh endpoint holding A's static, dialling
//! the responder under a chosen PSK (`mint_pending` reaches the KEM dial on
//! the KEM suites); the test is the wire and chooses each datagram's
//! source. Suites: IKpsk1 on the reference triple; pqIKpsk1 on ML-KEM-768
//! and ML-KEM-1024; and, for the no-PSK cases, IK and pqIK on both sets.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::curve::{Curve, DhCurve};
use hiss::provider::{CryptoKeyProvider, DhProvider};
use hiss::psk::Psk;

use super::{ConnectionId, Endpoint, EndpointOutput, IntroId};
use crate::config::Config;
use crate::constants::{INIT_HEADER_LEN, MAC1_LEN, STATIC_PUBLIC_LEN};
use crate::error::{AcceptError, AuthError, IntroError};
use crate::identity::{Identity, PrivateKeyOf, PskOf, PublicKeyOf};
use crate::packet::{Mac1Key, ReferenceSuite};
use crate::testutil::kem::CountingKemIdentity;
use crate::testutil::{Capture, CapturedEvent, CountingIdentity};

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

mod ikpsk1 {
    crate::channel_psk! {
        pub(crate) Suite<hiss::noise::P256, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k768p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod k768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

type DhPsk = CountingIdentity<ikpsk1::Suite>;
type DhIk = CountingIdentity<ReferenceSuite>;
type Kem768Psk = CountingKemIdentity<k768p::Suite>;
type Kem1024Psk = CountingKemIdentity<k1024p::Suite>;
type Kem768 = CountingKemIdentity<k768::Suite>;
type Kem1024 = CountingKemIdentity<k1024::Suite>;

/// One identity type per suite, and what a test needs to know about it.
trait Fx: Identity + Sized {
    /// The pattern, for assertion messages.
    const NAME: &'static str;
    /// The family: the final verb is `answer_kem` there, `accept` here.
    const KEM: bool;
    /// The internal route's existing tag-death event on this family.
    const TAG_DEATH: &'static str;
    fn seeded(seed: u8) -> Self;
    /// The PSK `bytes` on a PSK pattern; `()` on a no-PSK one.
    fn psk(bytes: [u8; 32]) -> PskOf<Self>;
}

impl Fx for DhPsk {
    const NAME: &'static str = "IKpsk1";
    const KEM: bool = false;
    const TAG_DEATH: &'static str = "tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingIdentity::seeded([seed; 32])
    }
    fn psk(bytes: [u8; 32]) -> Psk {
        Psk::from_bytes(bytes)
    }
}

impl Fx for DhIk {
    const NAME: &'static str = "IK";
    const KEM: bool = false;
    const TAG_DEATH: &'static str = "tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingIdentity::seeded([seed; 32])
    }
    fn psk(_: [u8; 32]) {}
}

impl Fx for Kem768Psk {
    const NAME: &'static str = "pqIKpsk1 ML-KEM-768";
    const KEM: bool = true;
    const TAG_DEATH: &'static str = "kem_tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingKemIdentity::seeded([seed; 32])
    }
    fn psk(bytes: [u8; 32]) -> Psk {
        Psk::from_bytes(bytes)
    }
}

impl Fx for Kem1024Psk {
    const NAME: &'static str = "pqIKpsk1 ML-KEM-1024";
    const KEM: bool = true;
    const TAG_DEATH: &'static str = "kem_tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingKemIdentity::seeded([seed; 32])
    }
    fn psk(bytes: [u8; 32]) -> Psk {
        Psk::from_bytes(bytes)
    }
}

impl Fx for Kem768 {
    const NAME: &'static str = "pqIK ML-KEM-768";
    const KEM: bool = true;
    const TAG_DEATH: &'static str = "kem_tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingKemIdentity::seeded([seed; 32])
    }
    fn psk(_: [u8; 32]) {}
}

impl Fx for Kem1024 {
    const NAME: &'static str = "pqIK ML-KEM-1024";
    const KEM: bool = true;
    const TAG_DEATH: &'static str = "kem_tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        CountingKemIdentity::seeded([seed; 32])
    }
    fn psk(_: [u8; 32]) {}
}

/// Runs one generic body on the three PSK suites.
macro_rules! psk_suites {
    ($body:ident) => {
        $body::<DhPsk>();
        $body::<Kem768Psk>();
        $body::<Kem1024Psk>();
    };
}

/// Runs one generic body on the three no-PSK suites.
macro_rules! no_psk_suites {
    ($body:ident) => {
        $body::<DhIk>();
        $body::<Kem768>();
        $body::<Kem1024>();
    };
}

// ═══════════════════════════════════════════════════════════════════════
// Our own provider failing the `ss` (IKpsk1): a DH budget
// ═══════════════════════════════════════════════════════════════════════

/// The DH budget shared by a [`FaultId`] and every provider it mints:
/// `Some(n)` lets the next `n` DH calls through and fails every one after;
/// `fired` counts the injected failures, so a test can show the fault was
/// actually met.
#[derive(Default)]
struct Budget {
    left: Cell<Option<u32>>,
    fired: Cell<u32>,
}

/// [`CountingIdentity`] over IKpsk1, whose provider fails on demand.
struct FaultId {
    inner: DhPsk,
    budget: Rc<Budget>,
}

#[derive(Debug)]
enum FaultError {
    Inner(String),
    Injected,
}

impl fmt::Display for FaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(e) => write!(f, "provider: {e}"),
            Self::Injected => f.write_str("injected: our DH provider failed"),
        }
    }
}

impl std::error::Error for FaultError {}

struct FaultProvider<P> {
    inner: P,
    budget: Rc<Budget>,
}

impl<C: Curve, P: CryptoKeyProvider<C>> CryptoKeyProvider<C> for FaultProvider<P> {
    type Error = FaultError;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner
            .public_key(key)
            .map_err(|e| FaultError::Inner(e.to_string()))
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_static_key()
            .map_err(|e| FaultError::Inner(e.to_string()))
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_ephemeral_key()
            .map_err(|e| FaultError::Inner(e.to_string()))
    }
}

impl<C: DhCurve, P: DhProvider<C>> DhProvider<C> for FaultProvider<P> {
    fn dh(
        &self,
        key: &Self::PrivateKey,
        peer: &C::PublicKey,
    ) -> Result<C::SharedSecret, Self::Error> {
        match self.budget.left.get() {
            Some(0) => {
                self.budget.fired.set(self.budget.fired.get() + 1);
                return Err(FaultError::Injected);
            }
            Some(n) => self.budget.left.set(Some(n - 1)),
            None => {}
        }
        self.inner
            .dh(key, peer)
            .map_err(|e| FaultError::Inner(e.to_string()))
    }
}

impl Identity for FaultId {
    type Suite = ikpsk1::Suite;
    type Provider = FaultProvider<<DhPsk as Identity>::Provider>;
    type Error = <DhPsk as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        Identity::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let (inner, key) = Identity::open(&self.inner)?;
        Ok((
            FaultProvider {
                inner,
                budget: Rc::clone(&self.budget),
            },
            key,
        ))
    }
}

impl Fx for FaultId {
    const NAME: &'static str = "IKpsk1 (faulting provider)";
    const KEM: bool = false;
    const TAG_DEATH: &'static str = "tiebreak_tag_death";
    fn seeded(seed: u8) -> Self {
        FaultId {
            inner: CountingIdentity::seeded([seed; 32]),
            budget: Rc::new(Budget::default()),
        }
    }
    fn psk(bytes: [u8; 32]) -> Psk {
        Psk::from_bytes(bytes)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Harness
// ═══════════════════════════════════════════════════════════════════════

/// What one or more endpoint calls produced, drained to `Timeout`.
#[derive(Default)]
struct Out {
    tx: Vec<(SocketAddr, Vec<u8>)>,
    intros: Vec<(IntroId, SocketAddr)>,
}

impl Out {
    fn one_intro(&self) -> IntroId {
        assert_eq!(self.intros.len(), 1, "exactly one IntroReady");
        self.intros[0].0
    }
}

/// One core endpoint, its address and its static.
struct Node<I: Fx> {
    ep: Endpoint<I>,
    at: SocketAddr,
    pk: PublicKeyOf<I>,
}

impl<I: Fx> Node<I> {
    fn new(t: Instant, seed: u8, at: SocketAddr, config: Config) -> Self {
        Self::from_identity(t, I::seeded(seed), seed, at, config)
    }

    fn from_identity(t: Instant, identity: I, rng: u8, at: SocketAddr, config: Config) -> Self {
        let pk = identity.public_static().clone();
        let mut node = Node {
            ep: Endpoint::new(t, config, identity, [rng; 32]),
            at,
            pk,
        };
        let _ = node.drain();
        node
    }

    fn key(&self) -> Vec<u8> {
        self.pk.as_ref().to_vec()
    }

    /// §16.4: drain to the terminal `Timeout`.
    fn drain(&mut self) -> Out {
        let mut out = Out::default();
        for _ in 0..100_000 {
            match self.ep.poll_output() {
                EndpointOutput::Timeout(_) => return out,
                EndpointOutput::Transmit(t) => out.tx.push((t.to, t.data)),
                EndpointOutput::IntroReady(id, src) => out.intros.push((id, src)),
                _ => {}
            }
        }
        panic!("poll_output() did not reach the terminal Timeout");
    }

    /// Every frame of one message 1, from `from` at `now`, then a drain.
    fn feed(&mut self, now: Instant, from: SocketAddr, frames: &[Vec<u8>]) -> Out {
        let mut out = Out::default();
        for f in frames {
            let _ = self.ep.handle_datagram(now, from, f);
            let d = self.drain();
            out.tx.extend(d.tx);
            out.intros.extend(d.intros);
        }
        out
    }

    /// Mint and start a dial to `to` under `psk`: its first attempt's
    /// datagrams (one `INIT` on DH, an `INIT_FRAG` burst on KEM).
    fn dial(
        &mut self,
        now: Instant,
        to: SocketAddr,
        to_pk: PublicKeyOf<I>,
        psk: PskOf<I>,
    ) -> (ConnectionId, Vec<Vec<u8>>) {
        let (conn, _core) = self
            .ep
            .mint_pending(now, to, to_pk, psk)
            .expect("the dial is minted");
        let _ = self.drain();
        self.ep.start_attempt(now, conn);
        let out = self.drain();
        assert!(!out.tx.is_empty(), "the first attempt is sent");
        assert!(
            out.tx.iter().all(|(dest, _)| *dest == to),
            "the attempt goes to the dialled address"
        );
        (conn, out.tx.into_iter().map(|(_, d)| d).collect())
    }

    /// The final verb: `answer_kem` on KEM, `accept` on DH.
    fn finish(&mut self, now: Instant, id: IntroId) -> Result<ConnectionId, AcceptError> {
        let r = if I::KEM {
            self.ep.answer_kem(now, id)
        } else {
            self.ep.accept(now, id).map(|(conn, _core)| conn)
        };
        let _ = self.drain();
        r
    }
}

/// The claimant A's seed: every message 1 here claims A's static.
const A_SEED: u8 = 7;
/// The responder B's seed.
const B_SEED: u8 = 9;

/// The PSK the claimant seals under in the mismatch cases.
const K_INITIATOR: [u8; 32] = [7; 32];
/// The PSK the responder supplies in the mismatch cases.
const K_RESPONDER: [u8; 32] = [9; 32];

fn addr(a: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, a)), port)
}

/// A's address: the one B dials, so B's hint set holds it.
fn a_at() -> SocketAddr {
    addr(1, 1001)
}

/// B's address.
fn b_at() -> SocketAddr {
    addr(2, 2002)
}

/// An address B never dialled, on another IP.
fn other() -> SocketAddr {
    addr(3, 3003)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pk_of<I: Fx>(seed: u8) -> PublicKeyOf<I> {
    I::seeded(seed).public_static().clone()
}

fn key_of<I: Fx>(seed: u8) -> Vec<u8> {
    pk_of::<I>(seed).as_ref().to_vec()
}

/// A message 1 claiming the static of `claimed_seed`, sealed under `psk`,
/// addressed to `to`: a fresh endpoint holding that static dials `to`. Its
/// identity is opened `burn` times first, and every open draws the next
/// per-handshake sub-seed, so two calls with different `burn` write
/// different ephemerals (distinct message 1s), and different sender
/// indices from different endpoint seeds.
fn msg1<I: Fx>(
    t: Instant,
    claimed_seed: u8,
    burn: u8,
    to: &Node<I>,
    psk: PskOf<I>,
) -> Vec<Vec<u8>> {
    let identity = I::seeded(claimed_seed);
    for _ in 0..burn {
        let _ = identity.open();
    }
    let mut claimant =
        Node::from_identity(t, identity, 0x40 + burn, addr(250, 250), Config::default());
    claimant.dial(t, to.at, to.pk.clone(), psk).1
}

/// Recompute a frame's mac1 for `recipient` (every handshake frame here is
/// `header ‖ body ‖ mac1`, mac1 over the rest).
fn remac(frame: &mut [u8], recipient: &[u8]) {
    let n = frame.len();
    let tag = Mac1Key::derive(recipient).tag(&frame[..n - MAC1_LEN]);
    frame[n - MAC1_LEN..].copy_from_slice(&tag);
}

/// `frames` with message 1's LAST byte (the payload's AEAD tag) flipped and
/// mac1 recomputed: it claims the genuine sender's static and fails the
/// tail tag.
fn tamper_tail(frames: &[Vec<u8>], recipient: &[u8]) -> Vec<Vec<u8>> {
    let mut out = frames.to_vec();
    let last = out.last_mut().expect("a message 1 has a frame");
    let n = last.len();
    last[n - MAC1_LEN - 1] ^= 0xFF;
    remac(last, recipient);
    out
}

/// A DH `INIT` with a byte of its encrypted static flipped and mac1
/// recomputed: the intro read refuses it, before any PSK.
fn corrupt_static(frame: &[u8], recipient: &[u8]) -> Vec<u8> {
    let mut d = frame.to_vec();
    d[INIT_HEADER_LEN + STATIC_PUBLIC_LEN + 1] ^= 0xFF;
    remac(&mut d, recipient);
    d
}

// ── the capture ─────────────────────────────────────────────────────────

/// Every event named `psk_tag_failure`, on **any** target and level: an
/// absence test then also fails a line moved to another target.
fn named(capture: &Capture, name: &str) -> Vec<CapturedEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.field("event") == Some(name))
        .collect()
}

fn psk_lines(capture: &Capture) -> Vec<CapturedEvent> {
    named(capture, "psk_tag_failure")
}

/// The `slither::policy` events named `name`.
fn policy(capture: &Capture, name: &str) -> Vec<CapturedEvent> {
    named(capture, name)
        .into_iter()
        .filter(|e| e.target == "slither::policy")
        .collect()
}

/// The expected `claimed` rendering of `key`.
fn prefix(key: &[u8]) -> String {
    let mut s: String = key.iter().take(8).map(|b| format!("{b:02x}")).collect();
    s.push_str(&format!("..({} bytes)", key.len()));
    s
}

/// The one line, its target, level and fields.
fn the_line(capture: &Capture, what: &str) -> CapturedEvent {
    let lines = psk_lines(capture);
    assert_eq!(
        lines.len(),
        1,
        "{what}: exactly one psk_tag_failure line, got {lines:#?}"
    );
    let e = lines.into_iter().next().expect("one");
    assert_eq!(e.target, "slither::policy", "{what}: the target");
    assert_eq!(e.level, "WARN", "{what}: the level");
    let mut names: Vec<&str> = e.fields.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["claimed", "event", "message", "route", "src"],
        "{what}: exactly these fields"
    );
    e
}

fn assert_line(e: &CapturedEvent, route: &str, src: SocketAddr, claimed: &[u8], what: &str) {
    assert_eq!(e.target, "slither::policy", "{what}: target");
    assert_eq!(e.field("route"), Some(route), "{what}: route");
    assert_eq!(
        e.field("src"),
        Some(src.to_string().as_str()),
        "{what}: src is the message 1's source"
    );
    assert_eq!(
        e.field("claimed"),
        Some(prefix(claimed).as_str()),
        "{what}: claimed is a prefix of the claimed static"
    );
}

/// The existing tag-death event on the internal route: exactly `n`, each
/// still at DEBUG.
fn assert_tag_deaths<I: Fx>(capture: &Capture, n: usize, what: &str) {
    let deaths = policy(capture, I::TAG_DEATH);
    assert_eq!(deaths.len(), n, "{what}: {} count", I::TAG_DEATH);
    for d in &deaths {
        assert_eq!(d.level, "DEBUG", "{what}: {} stays at DEBUG", I::TAG_DEATH);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T1: staged, a wrong PSK, exactly one line
// ═══════════════════════════════════════════════════════════════════════

/// A seals message 1 under `K_INITIATOR`; B parks it, reads the claim and
/// authenticates under `K_RESPONDER`.
///
/// Catches: no line at the staged site (S1 on DH, S3 on KEM); a line at
/// another level or target; a line emitted twice (once where the tag is
/// checked and once where the chain is refused); a line already at the
/// intro read; a wrong `src` or `claimed`.
fn staged_wrong_psk<I: Fx>() {
    let what = format!("{} staged", I::NAME);
    let capture = Capture::install();
    let t = Instant::now();
    let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
    let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(K_INITIATOR));
    let id = b.feed(t, a_at(), &m).one_intro();
    let claimed = b.ep.read_identity(t, id).expect("the claim reads");
    let _ = b.drain();
    let claimed: &[u8] = claimed.as_ref();
    assert_eq!(claimed, key_of::<I>(A_SEED).as_slice(), "{what}: the claim");
    assert!(
        psk_lines(&capture).is_empty(),
        "{what}: nothing is logged before authenticate"
    );

    let r = b.ep.authenticate(t + ms(1), id, I::psk(K_RESPONDER));
    let _ = b.drain();
    assert!(
        matches!(r, Err(AuthError::HandshakeFailed)),
        "{what}: a wrong PSK is HandshakeFailed, got {:?}",
        r.as_ref().err()
    );
    assert_eq!(b.ep.intro_source(id), None, "{what}: the chain is gone");
    let e = the_line(&capture, &what);
    assert_line(&e, "staged", a_at(), &key_of::<I>(A_SEED), &what);
}

#[test]
fn staged_wrong_psk_logs_once_ikpsk1() {
    staged_wrong_psk::<DhPsk>();
}

#[test]
fn staged_wrong_psk_logs_once_k768p() {
    staged_wrong_psk::<Kem768Psk>();
}

#[test]
fn staged_wrong_psk_logs_once_k1024p() {
    staged_wrong_psk::<Kem1024Psk>();
}

/// T1 straight from `Parked`: `authenticate` drives the intro read itself.
/// The source is still known when the tag fails. Catches: a line that
/// reads the source after the chain is discarded (no line, or no `src`).
fn staged_wrong_psk_from_parked<I: Fx>() {
    let what = format!("{} staged from Parked", I::NAME);
    let capture = Capture::install();
    let t = Instant::now();
    let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
    let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(K_INITIATOR));
    let id = b.feed(t, a_at(), &m).one_intro();
    let r = b.ep.authenticate(t, id, I::psk(K_RESPONDER));
    let _ = b.drain();
    assert!(
        matches!(r, Err(AuthError::HandshakeFailed)),
        "{what}: got {:?}",
        r.as_ref().err()
    );
    let e = the_line(&capture, &what);
    assert_line(&e, "staged", a_at(), &key_of::<I>(A_SEED), &what);
}

#[test]
fn staged_wrong_psk_from_parked_logs_once() {
    psk_suites!(staged_wrong_psk_from_parked);
}

// ═══════════════════════════════════════════════════════════════════════
// T2: the internal route, a wrong PSK, exactly one line
// ═══════════════════════════════════════════════════════════════════════

/// B dials A under `K_RESPONDER`; a message 1 claiming A, sealed under
/// `K_INITIATOR`, arrives from the dialled address: §6.5's eager read
/// takes it to §6.6, whose `complete()` runs under the dial's PSK.
///
/// Catches: a staged-only build (the reconnect-after-rotation case
/// unlogged: S2 on DH, S4 on KEM); a renamed, removed or raised tag-death
/// event; a line emitted twice.
fn internal_eager_wrong_psk<I: Fx>() {
    let what = format!("{} internal, eager", I::NAME);
    let capture = Capture::install();
    let t = Instant::now();
    let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
    let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk(K_RESPONDER));
    let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(K_INITIATOR));
    let out = b.feed(t + ms(10), a_at(), &m);
    assert!(
        out.intros.is_empty(),
        "{what}: the eager route parks nothing"
    );
    assert!(out.tx.is_empty(), "{what}: nothing is answered");
    let e = the_line(&capture, &what);
    assert_line(&e, "internal", a_at(), &key_of::<I>(A_SEED), &what);
    assert_tag_deaths::<I>(&capture, 1, &what);
}

/// The same claim from an address B never dialled: it parks, and
/// `read_identity`'s interception takes it to §6.6.
fn internal_intercept_wrong_psk<I: Fx>() {
    let what = format!("{} internal, intercepted", I::NAME);
    let capture = Capture::install();
    let t = Instant::now();
    let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
    let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk(K_RESPONDER));
    let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(K_INITIATOR));
    let id = b.feed(t + ms(10), other(), &m).one_intro();
    assert!(
        psk_lines(&capture).is_empty(),
        "{what}: nothing at the arrival"
    );
    let r = b.ep.read_identity(t + ms(20), id);
    let _ = b.drain();
    assert!(
        matches!(r, Err(IntroError::Internal)),
        "{what}: the interception answers Internal, got {:?}",
        r.as_ref().err()
    );
    let e = the_line(&capture, &what);
    assert_line(&e, "internal", other(), &key_of::<I>(A_SEED), &what);
    assert_tag_deaths::<I>(&capture, 1, &what);
}

#[test]
fn internal_wrong_psk_logs_once_ikpsk1() {
    internal_eager_wrong_psk::<DhPsk>();
    internal_intercept_wrong_psk::<DhPsk>();
}

#[test]
fn internal_wrong_psk_logs_once_k768p() {
    internal_eager_wrong_psk::<Kem768Psk>();
    internal_intercept_wrong_psk::<Kem768Psk>();
}

#[test]
fn internal_wrong_psk_logs_once_k1024p() {
    internal_eager_wrong_psk::<Kem1024Psk>();
    internal_intercept_wrong_psk::<Kem1024Psk>();
}

// ═══════════════════════════════════════════════════════════════════════
// T3: a matching PSK logs nothing
// ═══════════════════════════════════════════════════════════════════════

/// The T1 and T2 scenarios with equal PSKs: every route completes, and no
/// line is emitted. Catches: an unconditional line at any site.
fn matching_psk<I: Fx>() {
    let k = [0x5A; 32];
    // Staged, through the final verb.
    {
        let what = format!("{} staged, matching", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
        let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(k));
        let id = b.feed(t, a_at(), &m).one_intro();
        b.ep.read_identity(t, id).expect("the claim reads");
        let _ = b.drain();
        let r = b.ep.authenticate(t, id, I::psk(k));
        let _ = b.drain();
        assert!(
            r.is_ok(),
            "{what}: a matching PSK authenticates, got {:?}",
            r.as_ref().err()
        );
        assert!(b.finish(t, id).is_ok(), "{what}: the final verb answers");
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
    // Internal, eager and intercepted: the tag passes, so no tag death.
    for from in [a_at(), other()] {
        let what = format!("{} internal from {from}, matching", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
        let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk(k));
        let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(k));
        let out = b.feed(t + ms(10), from, &m);
        if from == other() {
            let id = out.one_intro();
            let r = b.ep.read_identity(t + ms(20), id);
            let _ = b.drain();
            assert!(
                matches!(r, Err(IntroError::Internal)),
                "{what}: {:?}",
                r.as_ref().err()
            );
        }
        assert_tag_deaths::<I>(&capture, 0, &what);
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
}

#[test]
fn matching_psk_logs_nothing() {
    psk_suites!(matching_psk);
}

// ═══════════════════════════════════════════════════════════════════════
// T4: a no-PSK pattern logs nothing
// ═══════════════════════════════════════════════════════════════════════

/// IK and pqIK: a tampered tail at every site. The failing arms fire
/// (`HandshakeFailed` on the staged route, the tag-death event on the
/// internal route), and no `psk_tag_failure` is emitted. Catches: a line
/// not gated on the pattern.
fn no_psk_pattern<I: Fx>() {
    let b_key = key_of::<I>(B_SEED);
    // Staged, after the intro read and straight from Parked.
    for read_first in [true, false] {
        let what = format!("{} staged (read first: {read_first})", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
        let m = tamper_tail(&msg1::<I>(t, A_SEED, 0, &b, I::psk([0; 32])), &b_key);
        let id = b.feed(t, a_at(), &m).one_intro();
        if read_first {
            b.ep.read_identity(t, id)
                .expect("the tail is not read at stage 1");
            let _ = b.drain();
        }
        let r = b.ep.authenticate(t, id, I::psk([0; 32]));
        let _ = b.drain();
        assert!(
            matches!(r, Err(AuthError::HandshakeFailed)),
            "{what}: the tampered tail fails, got {:?}",
            r.as_ref().err()
        );
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
    // Internal, eager and intercepted.
    for from in [a_at(), other()] {
        let what = format!("{} internal from {from}", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
        let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk([0; 32]));
        let m = tamper_tail(&msg1::<I>(t, A_SEED, 0, &b, I::psk([0; 32])), &b_key);
        let out = b.feed(t + ms(10), from, &m);
        if from == other() {
            let r = b.ep.read_identity(t + ms(20), out.one_intro());
            let _ = b.drain();
            assert!(
                matches!(r, Err(IntroError::Internal)),
                "{what}: {:?}",
                r.as_ref().err()
            );
        }
        assert_tag_deaths::<I>(&capture, 1, &what);
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
}

#[test]
fn no_psk_pattern_logs_nothing() {
    no_psk_suites!(no_psk_pattern);
}

// ═══════════════════════════════════════════════════════════════════════
// T5: our own provider's fault logs nothing (IKpsk1)
// ═══════════════════════════════════════════════════════════════════════

/// Our provider lets the `es` through and fails the `ss`. hiss reports our
/// side's failure, not a tag mismatch: `authenticate` still answers
/// `HandshakeFailed` (unchanged), and no line is emitted. The PSKs match,
/// so the only failure is ours. Catches: a line keyed on any `complete()`
/// error.
#[test]
fn our_provider_fault_logs_nothing() {
    let what = "IKpsk1 staged, our ss fails";
    let capture = Capture::install();
    let t = Instant::now();
    let identity = FaultId::seeded(B_SEED);
    let budget = Rc::clone(&identity.budget);
    let mut b = Node::from_identity(t, identity, B_SEED, b_at(), Config::default());
    let m = msg1::<FaultId>(t, A_SEED, 0, &b, Psk::from_bytes([0x5A; 32]));
    let id = b.feed(t, a_at(), &m).one_intro();
    b.ep.read_identity(t, id).expect("the es passes");
    let _ = b.drain();
    budget.left.set(Some(0));
    let r = b.ep.authenticate(t, id, Psk::from_bytes([0x5A; 32]));
    let _ = b.drain();
    assert_eq!(budget.fired.get(), 1, "{what}: the ss met our fault");
    assert!(
        matches!(r, Err(AuthError::HandshakeFailed)),
        "{what}: answered as before, got {:?}",
        r.as_ref().err()
    );
    assert!(psk_lines(&capture).is_empty(), "{what}: no line");
}

/// The same fault on the internal route: the eager read's `es` passes and
/// §6.6's `ss` fails. The existing tag-death event fires as before; no
/// line. Catches: a line keyed on any error at the internal site.
#[test]
fn our_provider_fault_on_the_internal_route_logs_nothing() {
    let what = "IKpsk1 internal, our ss fails";
    let capture = Capture::install();
    let t = Instant::now();
    let identity = FaultId::seeded(B_SEED);
    let budget = Rc::clone(&identity.budget);
    let mut b = Node::from_identity(t, identity, B_SEED, b_at(), Config::default());
    let k = [0x5A; 32];
    let _ = b.dial(t, a_at(), pk_of::<FaultId>(A_SEED), Psk::from_bytes(k));
    let m = msg1::<FaultId>(t, A_SEED, 0, &b, Psk::from_bytes(k));
    budget.left.set(Some(1));
    let out = b.feed(t + ms(10), a_at(), &m);
    assert_eq!(budget.fired.get(), 1, "{what}: the ss met our fault");
    assert!(out.tx.is_empty(), "{what}: nothing answered");
    assert_tag_deaths::<FaultId>(&capture, 1, what);
    assert!(psk_lines(&capture).is_empty(), "{what}: no line");
}

// ═══════════════════════════════════════════════════════════════════════
// T6: a malformed message 1 and a replay log nothing (IKpsk1)
// ═══════════════════════════════════════════════════════════════════════

/// (a) A message 1 whose encrypted static is corrupted fails the intro
/// read, before any PSK: `authenticate` from `Parked` answers
/// `HandshakeFailed` through `Malformed`, and no line. (b) One valid
/// message 1 parked twice: the first chain authenticates, the second is
/// refused by the timestamp guard (`Replay`), and no line; the existing
/// `guard_replay` event stays at DEBUG. Catches: a line placed on every
/// `HandshakeFailed` or every discarded chain.
#[test]
fn malformed_and_replay_log_nothing() {
    let t = Instant::now();
    let k = || Psk::from_bytes([0x5A; 32]);
    // (a)
    {
        let what = "IKpsk1 malformed";
        let capture = Capture::install();
        let mut b = Node::<DhPsk>::new(t, B_SEED, b_at(), Config::default());
        let m = msg1::<DhPsk>(t, A_SEED, 0, &b, k());
        assert_eq!(m.len(), 1, "a DH message 1 is one INIT");
        let bad = corrupt_static(&m[0], &b.key());
        let probe = b.feed(t, addr(4, 4004), std::slice::from_ref(&bad));
        assert!(
            matches!(
                b.ep.read_identity(t, probe.one_intro()),
                Err(IntroError::Malformed)
            ),
            "{what}: the corruption is met at the intro read"
        );
        let _ = b.drain();
        let id = b.feed(t, a_at(), &[bad]).one_intro();
        let r = b.ep.authenticate(t, id, k());
        let _ = b.drain();
        assert!(
            matches!(r, Err(AuthError::HandshakeFailed)),
            "{what}: got {:?}",
            r.as_ref().err()
        );
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
    // (b)
    {
        let what = "IKpsk1 replay";
        let capture = Capture::install();
        let mut b = Node::<DhPsk>::new(t, B_SEED, b_at(), Config::default());
        let m = msg1::<DhPsk>(t, A_SEED, 0, &b, k());
        let first = b.feed(t, a_at(), &m).one_intro();
        let second = b.feed(t, other(), &m).one_intro();
        b.ep.read_identity(t, first).expect("readable");
        let _ = b.drain();
        b.ep.authenticate(t, first, k())
            .expect("the first chain authenticates");
        let _ = b.drain();
        b.ep.read_identity(t, second).expect("readable");
        let _ = b.drain();
        let r = b.ep.authenticate(t, second, k());
        let _ = b.drain();
        assert!(
            matches!(r, Err(AuthError::Replay)),
            "{what}: the guard refuses the second, got {:?}",
            r.as_ref().err()
        );
        let replays = policy(&capture, "guard_replay");
        assert_eq!(replays.len(), 1, "{what}: guard_replay once");
        assert_eq!(replays[0].level, "DEBUG", "{what}: guard_replay at DEBUG");
        assert!(psk_lines(&capture).is_empty(), "{what}: no line");
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T7: the line carries a claim, never a PSK
// ═══════════════════════════════════════════════════════════════════════

/// A PSK whose bytes are all distinct, so a leaked window is recognisable.
fn distinctive(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(37));
    }
    k
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every place `secret` could show in a rendered field: each 4-byte window
/// in lower- and uppercase hex, and each 3-byte window as `Debug` renders a
/// byte slice (`"12, 49, 86"`).
fn renderings(secret: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for w in secret.windows(4) {
        out.push(hex(w));
        out.push(hex(w).to_uppercase());
    }
    for w in secret.windows(3) {
        out.push(format!("{}, {}, {}", w[0], w[1], w[2]));
    }
    out
}

/// No captured event, on any target, carries `secret` in any field or in
/// its message.
fn assert_nowhere(capture: &Capture, secret: &[u8], what: &str) {
    let needles = renderings(secret);
    for e in capture.events() {
        for (name, value) in &e.fields {
            for n in &needles {
                assert!(
                    !value.contains(n.as_str()),
                    "{what}: field `{name}` of {e:?} carries {n:?}"
                );
            }
        }
    }
}

fn the_line_carries_a_claim<I: Fx>() {
    let k_r = distinctive(0x3C);
    let k_i = distinctive(0xA1);
    let a_key = key_of::<I>(A_SEED);
    for internal in [false, true] {
        let what = format!("{} (internal: {internal})", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
        if internal {
            let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk(k_r));
            let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(k_i));
            let _ = b.feed(t + ms(10), a_at(), &m);
        } else {
            let m = msg1::<I>(t, A_SEED, 0, &b, I::psk(k_i));
            let id = b.feed(t, a_at(), &m).one_intro();
            let r = b.ep.authenticate(t, id, I::psk(k_r));
            let _ = b.drain();
            assert!(matches!(r, Err(AuthError::HandshakeFailed)), "{what}");
        }
        let e = the_line(&capture, &what);
        let claimed = e.field("claimed").expect("claimed");
        assert!(
            claimed.ends_with(&format!("({} bytes)", a_key.len())),
            "{what}: claimed ends with the static's length: {claimed}"
        );
        assert_eq!(claimed, prefix(&a_key), "{what}: a prefix, not the static");
        assert!(e.message_contains("claim"), "{what}: {:?}", e.message);
        assert_nowhere(&capture, &k_r, &what);
        assert_nowhere(&capture, &k_i, &what);
        // Nothing of the static past the prefix, anywhere.
        assert_nowhere(&capture, &a_key[8..], &what);
    }
}

#[test]
fn the_line_carries_a_claim_and_never_the_psk() {
    psk_suites!(the_line_carries_a_claim);
}

// ═══════════════════════════════════════════════════════════════════════
// T8: an outsider is bounded by the message-1 bucket
// ═══════════════════════════════════════════════════════════════════════

/// Burst 2, rate 1/s. Internal (eager): five distinct message 1s claiming
/// the dialled static, from the dialled address, at one instant: exactly 2
/// lines; one second later five more: exactly one more. Staged: five from
/// five addresses at one instant: two park, and authenticating them gives
/// exactly 2 lines. Catches: a line emitted before the bucket, or per
/// arrival rather than per charged message 1; "not 0" separates a build
/// that never logs.
fn bounded_by_the_bucket<I: Fx>() {
    let config = || Config::default().with_intro_burst(2).with_intro_rate(1);
    // Internal, eager.
    {
        let what = format!("{} internal", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), config());
        let _ = b.dial(t, a_at(), pk_of::<I>(A_SEED), I::psk(K_RESPONDER));
        let ms1: Vec<_> = (0..10)
            .map(|n| msg1::<I>(t, A_SEED, n, &b, I::psk(K_INITIATOR)))
            .collect();
        assert_ne!(ms1[0], ms1[1], "fixture: distinct message 1s");
        let first = t + ms(10);
        for m in &ms1[..5] {
            let _ = b.feed(first, a_at(), m);
        }
        assert_eq!(psk_lines(&capture).len(), 2, "{what}: the burst, at once");
        let later = first + Duration::from_secs(1);
        for m in &ms1[5..] {
            let _ = b.feed(later, a_at(), m);
        }
        let lines = psk_lines(&capture);
        assert_eq!(lines.len(), 3, "{what}: one more token a second later");
        for e in &lines {
            assert_eq!(e.level, "WARN");
            assert_line(e, "internal", a_at(), &key_of::<I>(A_SEED), &what);
        }
    }
    // Staged.
    {
        let what = format!("{} staged", I::NAME);
        let capture = Capture::install();
        let t = Instant::now();
        let mut b = Node::<I>::new(t, B_SEED, b_at(), config());
        let mut intros = Vec::new();
        for n in 0..5u8 {
            let m = msg1::<I>(t, A_SEED, n, &b, I::psk(K_INITIATOR));
            intros.extend(b.feed(t, addr(20 + n, 5000), &m).intros);
        }
        assert_eq!(intros.len(), 2, "{what}: the bucket parks two");
        assert!(psk_lines(&capture).is_empty(), "{what}: none at arrival");
        for (id, _) in &intros {
            let r = b.ep.authenticate(t, *id, I::psk(K_RESPONDER));
            let _ = b.drain();
            assert!(matches!(r, Err(AuthError::HandshakeFailed)), "{what}");
        }
        let lines = psk_lines(&capture);
        assert_eq!(lines.len(), 2, "{what}: one line per parked message 1");
        for (e, (_, src)) in lines.iter().zip(&intros) {
            assert_line(e, "staged", *src, &key_of::<I>(A_SEED), &what);
        }
    }
}

#[test]
fn an_outsider_is_bounded_by_the_bucket() {
    psk_suites!(bounded_by_the_bucket);
}

// ═══════════════════════════════════════════════════════════════════════
// T9: the re-home walk logs nothing
// ═══════════════════════════════════════════════════════════════════════

/// A chain authenticated under the shared PSK, and a newer UNREAD message 1
/// from the chain's source key claiming the same static under another PSK:
/// the walk runs that candidate's `complete()` under the **chain's** PSK,
/// it fails its tail, and the candidate is removed. No line: the PSK there
/// is the chain's, not one the application chose for the candidate.
/// DH falls back to the chain (Ok); KEM answers `Stale`, the walk's
/// exhaustion. Catches: a line added in either walk.
fn the_walk<I: Fx>() {
    let what = format!("{} walk", I::NAME);
    let capture = Capture::install();
    let t = Instant::now();
    let mut b = Node::<I>::new(t, B_SEED, b_at(), Config::default());
    let k = [0x5A; 32];
    let chain_msg = msg1::<I>(t, A_SEED, 0, &b, I::psk(k));
    let cand_msg = msg1::<I>(t, A_SEED, 1, &b, I::psk([0x6B; 32]));
    let chain = b.feed(t, addr(1, 6001), &chain_msg).one_intro();
    b.ep.read_identity(t, chain).expect("readable");
    let _ = b.drain();
    b.ep.authenticate(t, chain, I::psk(k))
        .expect("the chain authenticates");
    let _ = b.drain();
    let cand = b.feed(t + ms(1), addr(1, 6002), &cand_msg).one_intro();
    let r = b.finish(t + ms(2), chain);
    if I::KEM {
        assert_eq!(r, Err(AcceptError::Stale), "{what}: exhaustion");
    } else {
        assert!(r.is_ok(), "{what}: the fall-back answers, got {r:?}");
    }
    assert_eq!(
        b.ep.intro_source(cand),
        None,
        "{what}: the walk examined the candidate and removed it"
    );
    assert!(psk_lines(&capture).is_empty(), "{what}: no line");
}

#[test]
fn the_walk_logs_nothing() {
    psk_suites!(the_walk);
}
