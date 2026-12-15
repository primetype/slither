//! Core-level tests of the re-home walk for a **live** staged chain: when a
//! peer's retransmitted message 1 chain is accepted, the endpoint walks the
//! parked entries for a newer genuine candidate and answers that one.
//!
//! Every helper is defined in this file. Every test's doc comment names the
//! broken build(s) it separates.
//!
//! Test names start with a case id such as `c_f1` or `c_w2`, and the doc
//! comment repeats it in bold (**C-F1**) so the two can be matched. The
//! letters group the cases: F fast path, W walk, N neighbours, S rubbish, L
//! limits, R read entries, P and D park order and reordering, B admission
//! arms, G guard, ST the guard after each Stale path, K our own provider
//! failing, PSK a pre-shared-key suite, O ordering.
//!
//! The accept runs four steps. In comments, "c" is the chain being accepted
//! and `#0`, `#1`, ... are the messages of one peer's retransmit train,
//! oldest first.
//!
//! 1. The *newer-read check*: if the application has already read a newer
//!    introduction from the same peer, c's handle is Stale. A READ entry that
//!    only claims the peer is verified first, read-only, with a fresh `es`
//!    and `ss`.
//! 2. The *candidates*: the unread entries from c's source key, newer than c
//!    by park order, newest first. At most four are examined per call, the
//!    verifications of step 1 included. With none, the *fast path* runs.
//! 3. The *walk*: each candidate's claim is read. A candidate for another
//!    static is skipped and left parked. One for the peer's static is
//!    checked with `ss` and the guard, and removed if it fails. The first
//!    admitted candidate is answered in place of c.
//! 4. The *fall-back*: nothing was admitted, so c itself is answered.
//!
//! # Two helpers wrap the endpoint API
//!
//! * [`authenticate`] — the core `authenticate()` takes the PSK **by
//!   value**.
//! * [`outstanding`] — `Endpoint::guard_outstanding(&self, key: &[u8]) ->
//!   usize` counts the provisional guard records for a static.
//!
//! # Fixture assumptions
//!
//! The walk's trace uses `slither::io` with field `verb` = `"accept"`; a
//! `guard_replay` event on `slither::policy` carries an `event` field; a
//! walk-removed id answers `IntroError::Expired`; the `write_msg2` failure
//! is injected through a DH-failing provider whose failed call is not
//! counted.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Instant;

use hiss::curve::{Curve, DhCurve};
use hiss::noise::{Blake2b, ChaChaPoly, P256};
use hiss::provider::{CryptoKeyProvider, DhProvider};
use hiss::psk::Psk;

use super::{ConnectionId, Endpoint, EndpointOutput, IntroId, Timestamp, ToEndpoint};
use crate::config::{Config, WallClock};
use crate::constants::{
    INIT_HEADER_LEN, INIT_PACKET_LEN, MAC1_LEN, PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP,
    RESP_PACKET_LEN, STATIC_PUBLIC_LEN, VERSION,
};
use crate::error::{AcceptError, AuthError, ConnectError, IntroError};
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf, SoftwareCurve};
use crate::packet::{Handshake, Mac1Key, ReferenceSuite};
use crate::testutil::{Capture, CountingIdentity, DhCounter};

// ═══════════════════════════════════════════════════════════════════════
// The suites under test
// ═══════════════════════════════════════════════════════════════════════

crate::channel_psk! {
    /// The reference triple over `IKpsk1`, for C-PSK1:
    /// the same `<Curve, Cipher, Hash>` as `ReferenceSuite`, so the only
    /// difference the walk can observe is the pattern's.
    pub WalkPskSuite<P256, ChaChaPoly, Blake2b>;
}

/// A suite this file can drive: the software curve every fixture uses, plus
/// the PSK both ends of a walk test hold.
trait WalkSuite:
    Handshake<Curve: SoftwareCurve>
    + crate::packet::HandshakeSteps<crate::identity::SoftwareProvider>
    + crate::packet::HandshakeSteps<
        crate::testutil::CountingProvider<crate::identity::SoftwareProvider>,
    > + crate::packet::HandshakeSteps<
        WalkProvider<crate::testutil::CountingProvider<crate::identity::SoftwareProvider>>,
    > + Sized
{
    fn walk_psk() -> <Self as Handshake>::Psk;
}

impl WalkSuite for ReferenceSuite {
    fn walk_psk() {}
}

impl WalkSuite for WalkPskSuite {
    fn walk_psk() -> Psk {
        // psk_tests.rs's `shared_psk()`, the key both ends of a pairing hold.
        Psk::from_bytes([0x5A; 32])
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The identity: CountingIdentity, plus two injectable faults of OUR provider
// ═══════════════════════════════════════════════════════════════════════

/// Fault switches shared by an endpoint's identity and every provider it
/// mints. Both are off by default, so every test that never touches them
/// runs on a plain counting identity.
#[derive(Default)]
struct WalkCtl {
    /// `Identity::open()` fails — the locked-enclave fault, reported as
    /// `Local` (see C-K1).
    fail_open: Cell<bool>,
    /// `Some(n)`: the next `n` DH calls succeed and the one after fails
    /// (and keeps failing until reset). The failed call is NOT counted on
    /// the [`DhCounter`]. Used for the `write_msg2` failure row of C-ST.
    dh_budget: Cell<Option<u32>>,
}

/// [`CountingIdentity`] with [`WalkCtl`]'s faults. `!Send`, like the
/// identity it wraps: every test here is also a proof that no `Send` bound
/// sits on the walk's path.
struct WalkId<S: WalkSuite> {
    inner: CountingIdentity<S>,
    ctl: Rc<WalkCtl>,
}

#[derive(Debug)]
struct InjectedOpenFailure;

impl fmt::Display for InjectedOpenFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected: our identity provider is locked")
    }
}

impl std::error::Error for InjectedOpenFailure {}

#[derive(Debug)]
enum WalkProviderError {
    Inner(String),
    Injected,
}

impl fmt::Display for WalkProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(e) => write!(f, "provider: {e}"),
            Self::Injected => f.write_str("injected: our DH provider failed"),
        }
    }
}

impl std::error::Error for WalkProviderError {}

struct WalkProvider<P> {
    inner: P,
    ctl: Rc<WalkCtl>,
}

impl<C: Curve, P: CryptoKeyProvider<C>> CryptoKeyProvider<C> for WalkProvider<P> {
    type Error = WalkProviderError;
    type PrivateKey = P::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner
            .public_key(key)
            .map_err(|e| WalkProviderError::Inner(e.to_string()))
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_static_key()
            .map_err(|e| WalkProviderError::Inner(e.to_string()))
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        self.inner
            .generate_ephemeral_key()
            .map_err(|e| WalkProviderError::Inner(e.to_string()))
    }
}

impl<C: DhCurve, P: DhProvider<C>> DhProvider<C> for WalkProvider<P> {
    fn dh(
        &self,
        key: &Self::PrivateKey,
        peer: &C::PublicKey,
    ) -> Result<C::SharedSecret, Self::Error> {
        match self.ctl.dh_budget.get() {
            Some(0) => return Err(WalkProviderError::Injected),
            Some(n) => self.ctl.dh_budget.set(Some(n - 1)),
            None => {}
        }
        self.inner
            .dh(key, peer)
            .map_err(|e| WalkProviderError::Inner(e.to_string()))
    }
}

impl<S: WalkSuite> Identity for WalkId<S> {
    type Suite = S;
    type Provider = WalkProvider<<CountingIdentity<S> as Identity>::Provider>;
    type Error = InjectedOpenFailure;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        Identity::public_static(&self.inner)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        if self.ctl.fail_open.get() {
            return Err(InjectedOpenFailure);
        }
        let (inner, key) = Identity::open(&self.inner).map_err(|_| InjectedOpenFailure)?;
        Ok((
            WalkProvider {
                inner,
                ctl: Rc::clone(&self.ctl),
            },
            key,
        ))
    }
}

type Pk<S> = PublicKeyOf<WalkId<S>>;

// ═══════════════════════════════════════════════════════════════════════
// Harness — `src/core/tests.rs`'s `Ep`/`Drained`, generic over the suite
// ═══════════════════════════════════════════════════════════════════════

/// Everything one `poll_output()` drain produced, in generation order
/// (the order is part of the core's contract).
struct Drained<S: Handshake> {
    outs: Vec<EndpointOutput<S>>,
}

impl<S: Handshake> Drained<S> {
    fn transmits(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::Transmit(t) => Some((t.to, t.data.clone())),
                _ => None,
            })
            .collect()
    }

    fn intros(&self) -> Vec<IntroId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::IntroReady(id, _) => Some(*id),
                _ => None,
            })
            .collect()
    }

    fn one_intro(&self) -> IntroId {
        let v = self.intros();
        assert_eq!(v.len(), 1, "fixture: expected exactly one IntroReady");
        v[0]
    }

    fn one_transmit(&self) -> (SocketAddr, Vec<u8>) {
        let v = self.transmits();
        assert_eq!(v.len(), 1, "expected exactly one Transmit, got {}", v.len());
        v[0].clone()
    }

    fn installs(&self) -> Vec<ConnectionId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::ToConnection(id, _) => Some(*id),
                _ => None,
            })
            .collect()
    }

    fn failures(&self) -> Vec<(ConnectionId, ConnectError)> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::HandshakeFailed(id, e) => Some((*id, e.clone())),
                _ => None,
            })
            .collect()
    }

    fn replaced(&self) -> Vec<ConnectionId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::Replaced(id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    fn contested(&self) -> Vec<ConnectionId> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                EndpointOutput::Contested(id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// Position of the first output matching `pred`, for order assertions.
    fn position(&self, pred: impl Fn(&EndpointOutput<S>) -> bool) -> Option<usize> {
        self.outs.iter().position(pred)
    }
}

/// One endpoint core plus what a test needs to observe about it.
struct Ep<S: WalkSuite> {
    ep: Endpoint<WalkId<S>>,
    /// Endpoint-wide, cumulative DH count.
    dhs: DhCounter,
    ctl: Rc<WalkCtl>,
    public_static: Pk<S>,
    /// Kept so the timestamp oracle can stand up a second endpoint holding
    /// the SAME static (see [`ts_of`]).
    key_seed: u8,
    addr: SocketAddr,
}

impl<S: WalkSuite> Ep<S> {
    fn new(now: Instant, key_seed: u8, rng_seed: u8, addr: SocketAddr, config: Config) -> Self {
        let inner = CountingIdentity::<S>::seeded([key_seed; 32]);
        let dhs = inner.counter();
        let ctl = Rc::new(WalkCtl::default());
        let identity = WalkId {
            inner,
            ctl: Rc::clone(&ctl),
        };
        let public_static = identity.public_static().clone();
        Ep {
            ep: Endpoint::new(now, config, identity, [rng_seed; 32]),
            dhs,
            ctl,
            public_static,
            key_seed,
            addr,
        }
    }

    fn canonical(&self) -> &[u8] {
        self.public_static.as_ref()
    }

    fn mac1_key(&self) -> Mac1Key {
        Mac1Key::derive(self.canonical())
    }

    /// Drain to the terminal `Timeout`.
    fn drain(&mut self) -> Drained<S> {
        let mut d = Drained { outs: Vec::new() };
        for _ in 0..100_000 {
            match self.ep.poll_output() {
                EndpointOutput::Timeout(_) => return d,
                other => d.outs.push(other),
            }
        }
        panic!("poll_output() did not reach the terminal Timeout");
    }

    fn feed(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) -> Drained<S> {
        let _ = self.ep.handle_datagram(now, src, dgram);
        self.drain()
    }

    fn timeout(&mut self, now: Instant) -> Drained<S> {
        self.ep.handle_timeout(now);
        self.drain()
    }

    /// A split dial (`mint_pending` + `start_attempt`), carrying
    /// the suite's PSK. Returns the dial and the drain holding its msg1.
    fn connect(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        peer: &Pk<S>,
    ) -> (ConnectionId, Drained<S>) {
        let (id, _conn) = self
            .ep
            .mint_pending(now, remote, peer.clone(), S::walk_psk())
            .expect("fixture: the static is NONE, so the dial is minted");
        self.ep.start_attempt(now, id);
        (id, self.drain())
    }

    /// The live accessor used as a presence oracle.
    fn present(&self, id: IntroId) -> bool {
        self.ep.intro_source(id).is_some()
    }
}

type RefEp = Ep<ReferenceSuite>;

// ═══════════════════════════════════════════════════════════════════════
// Free helpers
// ═══════════════════════════════════════════════════════════════════════

const T_BASE_SECS: u64 = 1_700_000_000;

fn t0() -> Instant {
    Instant::now()
}

/// `10.0.0.a:port` — the same `a` with different ports is ONE source key
/// (the per-source cap key is the whole IPv4 address).
fn v4(a: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)), port)
}

/// A wall clock frozen at one reading, as in `src/core/tests.rs`, so two
/// initiators given different readings have timestamps ordered **by
/// construction**.
struct FrozenClock(Timestamp);

impl WallClock for FrozenClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

fn frozen_clock_config(secs: u64) -> Config {
    Config::default().with_clock(Rc::new(FrozenClock(Timestamp::new(secs, 0))))
}

/// A mac1-valid, cryptographically meaningless HandshakeInit
/// (as in `src/core/tests.rs`): it parks at 0 DH and fails at `es`.
fn forged_init<S: WalkSuite>(responder: &Ep<S>, sender_index: u32, filler: u8) -> Vec<u8> {
    let mut d = vec![filler; INIT_PACKET_LEN];
    d[0] = PKT_HANDSHAKE_INIT;
    d[1] = VERSION;
    d[2..6].copy_from_slice(&sender_index.to_le_bytes());
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    let t = responder.mac1_key().tag(preimage);
    tag.copy_from_slice(&t);
    d
}

/// A **keyless**, mac1-valid HandshakeInit whose ephemeral is a VALID curve
/// point — copied from `donor`, any genuine msg1 (the ephemeral travels in
/// the clear, so this needs no key) — and whose encrypted static and payload
/// are filler. hiss pays `es` on it (1 DH) and then fails to open the static:
/// the entry reads as `Malformed` at a cost of 1 DH.
///
/// Not [`forged_init`]: its all-filler ephemeral is not a point at all, and
/// hiss refuses it before any DH. `read_identity()` on a `forged_init` costs
/// **0** DH, so the "fails at es: 1 DH" figures (C-S1, C-S3) hold only for
/// this construction.
fn keyless_init<S: WalkSuite>(
    responder: &Ep<S>,
    donor: &[u8],
    sender_index: u32,
    filler: u8,
) -> Vec<u8> {
    let mut d = forged_init(responder, sender_index, filler);
    let e = INIT_HEADER_LEN..INIT_HEADER_LEN + STATIC_PUBLIC_LEN;
    d[e.clone()].copy_from_slice(&donor[e]);
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    let t = responder.mac1_key().tag(preimage);
    tag.copy_from_slice(&t);
    d
}

/// A genuine msg1 with its LAST msg1 byte (the payload tag, after the
/// encrypted static) flipped and mac1 recomputed for `recipient`
/// (as in `src/core/endpoint/tests.rs`). It claims the genuine sender's static
/// at `es` and fails the tail tag at `ss`.
fn forge_tail<S: WalkSuite>(genuine_msg1: &[u8], recipient: &Ep<S>) -> Vec<u8> {
    let mut d = genuine_msg1.to_vec();
    let last_msg1_byte = INIT_PACKET_LEN - MAC1_LEN - 1;
    d[last_msg1_byte] ^= 0xFF;
    let (preimage, tag) = d.split_at_mut(INIT_PACKET_LEN - MAC1_LEN);
    let t = recipient.mac1_key().tag(preimage);
    tag.copy_from_slice(&t);
    d
}

/// A HandshakeInit's `sender_index`, little-endian at offset 2.
fn init_sender_index(dgram: &[u8]) -> u32 {
    u32::from_le_bytes(dgram[2..6].try_into().expect("init header"))
}

/// A RESP's `(sender_index, receiver_index)`.
fn resp_indices(dgram: &[u8]) -> (u32, u32) {
    (
        u32::from_le_bytes(dgram[2..6].try_into().expect("resp header")),
        u32::from_le_bytes(dgram[6..10].try_into().expect("resp header")),
    )
}

/// One genuine msg1 from `initiator` to `responder` (the dial stays pending).
fn real_msg1<S: WalkSuite>(initiator: &mut Ep<S>, now: Instant, responder: &Ep<S>) -> Vec<u8> {
    let peer = responder.public_static.clone();
    let (_id, d) = initiator.connect(now, responder.addr, &peer);
    let (to, data) = d.one_transmit();
    assert_eq!(
        to, responder.addr,
        "fixture: the dial sends to the dialled address"
    );
    assert_eq!(
        data.len(),
        INIT_PACKET_LEN,
        "fixture: an INIT is exactly INIT_PACKET_LEN"
    );
    data
}

/// `n` genuine msg1s from one initiator to one responder, in strictly
/// increasing timestamp order — the retransmit train (every
/// retransmit has a new random index and a strictly greater timestamp).
fn msg1_train<S: WalkSuite>(a: &mut Ep<S>, t: Instant, b: &Ep<S>, n: usize) -> Vec<Vec<u8>> {
    let peer = b.public_static.clone();
    let (_conn, d) = a.connect(t, b.addr, &peer);
    let (_to, first) = d.one_transmit();
    let mut out = vec![first];
    let mut due = t;
    while out.len() < n {
        // The retransmit deadline is the only one A has armed; advance to
        // it by asking the core, never by guessing a constant.
        due =
            a.ep.next_deadline()
                .expect("fixture: a pending arms a retransmit")
                .max(due);
        let d = a.timeout(due);
        out.push(d.one_transmit().1);
    }
    out
}

/// Park `msg1` from `src` and return the one `IntroId` it surfaced.
fn park<S: WalkSuite>(b: &mut Ep<S>, now: Instant, src: SocketAddr, msg1: &[u8]) -> IntroId {
    b.feed(now, src, msg1).one_intro()
}

/// `read_identity()` and the DH it spent.
fn read<S: WalkSuite>(
    b: &mut Ep<S>,
    now: Instant,
    id: IntroId,
) -> (Result<Pk<S>, IntroError>, u32) {
    let before = b.dhs.get();
    let r = b.ep.read_identity(now, id);
    let _ = b.drain();
    (r, b.dhs.get() - before)
}

/// The one `authenticate()` call site of this file, and the DH it spent. The
/// PSK is passed **by value**.
fn authenticate<S: WalkSuite>(
    b: &mut Ep<S>,
    now: Instant,
    id: IntroId,
) -> (Result<(Pk<S>, Timestamp), AuthError>, u32) {
    let before = b.dhs.get();
    let r = b.ep.authenticate(now, id, S::walk_psk());
    let _ = b.drain();
    (r, b.dhs.get() - before)
}

/// The one `guard_outstanding()` call site of this file: the number of
/// outstanding provisional records for a static.
fn outstanding<S: WalkSuite>(b: &Ep<S>, key: &[u8]) -> usize {
    b.ep.guard_outstanding(key)
}

/// `read_identity()` then `authenticate()` on a parked id; the timestamp.
fn prove<S: WalkSuite>(b: &mut Ep<S>, now: Instant, id: IntroId) -> Timestamp {
    let (r, _) = read(b, now, id);
    r.expect("fixture: a real msg1 is readable");
    let (r, _) = authenticate(b, now, id);
    r.expect("fixture: a real, fresh msg1 authenticates").1
}

/// Park, read and authenticate — the ladder of `src/core/tests.rs`.
fn ladder<S: WalkSuite>(
    b: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    msg1: &[u8],
) -> (IntroId, Timestamp) {
    let id = park(b, now, src, msg1);
    let ts = prove(b, now, id);
    (id, ts)
}

/// The initiation timestamp a msg1 carries, read by an **oracle**: a fresh
/// endpoint holding `b`'s static, with an empty guard. The timestamp is
/// encrypted (unknown until es + ss), and two endpoints' clocks cannot be
/// assumed to agree, so it is read, not predicted.
fn ts_of<S: WalkSuite>(b: &Ep<S>, msg1: &[u8]) -> Timestamp {
    let now = t0();
    let mut oracle = Ep::<S>::new(now, b.key_seed, 0x0E, b.addr, Config::default());
    let (_id, ts) = ladder(&mut oracle, now, v4(250, 1), msg1);
    ts
}

/// What one `accept()` call did.
struct Accepted<S: Handshake> {
    result: Result<ConnectionId, AcceptError>,
    d: Drained<S>,
    /// DH spent **in the call**.
    dh: u32,
}

fn accept<S: WalkSuite>(b: &mut Ep<S>, now: Instant, id: IntroId) -> Accepted<S> {
    let before = b.dhs.get();
    let result = b.ep.accept(now, id).map(|(conn, _core)| conn);
    let d = b.drain();
    Accepted {
        result,
        d,
        dh: b.dhs.get() - before,
    }
}

fn is_stale<S: Handshake>(a: &Accepted<S>) -> bool {
    matches!(a.result, Err(AcceptError::Stale))
}

/// The one RESP of a drain: `(destination, receiver_index)`.
fn answered<S: Handshake>(d: &Drained<S>) -> (SocketAddr, u32) {
    let (to, data) = d.one_transmit();
    assert_eq!(data.len(), RESP_PACKET_LEN, "a RESP, exact");
    assert_eq!(data[0], PKT_HANDSHAKE_RESP, "a RESP");
    (to, resp_indices(&data).1)
}

/// The guard state for one static, as the three accessors report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardSnap {
    greatest: Option<Timestamp>,
    pins: u32,
    outstanding: usize,
}

fn snap<S: WalkSuite>(b: &Ep<S>, key: &[u8]) -> GuardSnap {
    GuardSnap {
        greatest: b.ep.greatest(key),
        pins: b.ep.guard_pins(key),
        outstanding: outstanding(b, key),
    }
}

fn g(greatest: Option<Timestamp>, pins: u32, outstanding: usize) -> GuardSnap {
    GuardSnap {
        greatest,
        pins,
        outstanding,
    }
}

/// The two reference endpoints, `(smaller static, larger static)` by the
/// tie-break comparison — `wins_tiebreak` is "our static < theirs".
fn ordered(now: Instant) -> (RefEp, RefEp) {
    let x = RefEp::new(now, 7, 0x11, v4(1, 1), Config::default());
    let y = RefEp::new(now, 9, 0x22, v4(2, 2), Config::default());
    if x.canonical() < y.canonical() {
        (x, y)
    } else {
        (y, x)
    }
}

/// `(a, b)`: A the initiator whose chain is inspected, B the responder.
fn pair(now: Instant) -> (RefEp, RefEp) {
    let a = RefEp::new(now, 7, 0x11, v4(1, 1), Config::default());
    let b = RefEp::new(now, 9, 0x22, v4(2, 2), Config::default());
    (a, b)
}

/// `(a, b)` with B the tie-break **winner** when `b_wins`.
fn pair_for_tiebreak(now: Instant, b_wins: bool) -> (RefEp, RefEp) {
    let (small, large) = ordered(now);
    if b_wins {
        (large, small)
    } else {
        (small, large)
    }
}

/// B dials A's static (making it PENDING on B) at A's own address.
/// Returns the dial and its msg1.
fn b_dials_a(b: &mut RefEp, now: Instant, a: &RefEp) -> (ConnectionId, Vec<u8>) {
    let pk = a.public_static;
    let (dial, d) = b.connect(now, a.addr, &pk);
    let (_to, msg1) = d.one_transmit();
    (dial, msg1)
}

/// A LIVE row for A's static on B whose basis is `None` — B **dialled** it.
/// The dial is answered by a SECOND endpoint holding A's static, so A's own pending
/// toward B plays no part.
fn live_none_row(b: &mut RefEp, now: Instant, a: &RefEp) -> ConnectionId {
    let mut a2 = RefEp::new(now, a.key_seed, 0x33, v4(3, 3), Config::default());
    let pk = a2.public_static;
    let (conn, d) = b.connect(now, a2.addr, &pk);
    let (_to, msg1) = d.one_transmit();
    let (id, _) = ladder(&mut a2, now, b.addr, &msg1);
    let acc = accept(&mut a2, now, id);
    assert!(acc.result.is_ok(), "fixture: a2 holds no row for b");
    let (_to, resp) = acc.d.one_transmit();
    assert_eq!(
        b.feed(now, a2.addr, &resp).installs(),
        vec![conn],
        "fixture: the dial completes, so the row is LIVE"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(None),
        "fixture: a completed dial writes a LIVE row with a None basis"
    );
    conn
}

// ═══════════════════════════════════════════════════════════════════════
// Fast path and fall-back
// ═══════════════════════════════════════════════════════════════════════

/// **C-F1** — the fast path with an OLDER unread entry from the same IP
/// (keyless garbage, [`keyless_init`]).
///
/// Broken builds separated: a walk that also examines older entries (it
/// walks the older entry and removes it: the later `read_identity` answers
/// `Expired`); "always walk" (DH 3, and the older garbage is removed).
#[test]
fn c_f1_fast_path_leaves_an_older_unread_entry_unwalked() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);

    let garbage = keyless_init(&b, &msg1, 0xD00D, 0x11);
    let older = park(&mut b, t, v4(9, 2), &garbage);
    let (c, _ts) = ladder(&mut b, t, v4(9, 1), &msg1);
    assert_eq!(b.dhs.get(), 2, "fixture: the ladder is 2 DH");

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 2, "the fast path's accept is 2 DH");
    assert_eq!(b.dhs.get(), 4, "4 cumulative");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg1)),
        "msg2 answers the chain's own index at its source"
    );

    // An older entry is never walked.
    assert!(b.present(older), "the older entry is untouched");
    let (r, dh) = read(&mut b, t, older);
    assert!(
        matches!(r, Err(IntroError::Malformed)),
        "the older entry was still unread, so this read reaches \
         hiss and answers Malformed (a walked-and-removed entry answers Expired): {:?}",
        r.map(|_| "Ok")
    );
    assert_eq!(dh, 1, "the read paid the es itself");
}

/// **C-F2** — the fast path with nothing else parked: the control for every
/// DH figure below. Broken: any build that walks or spends on an empty
/// candidate set.
#[test]
fn c_f2_fast_path_with_nothing_else_parked_is_unchanged() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &msg1);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 2, "fast path +2");
    assert_eq!(b.dhs.get(), 4, "4 cumulative");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg1)),
        "the RESP answers that index at that source"
    );
    assert!(acc.d.installs().is_empty(), "no Install after accept");
    assert!(acc.d.replaced().is_empty() && acc.d.contested().is_empty());
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t_c), 1, 0),
        "committed, pinned by the connection, nothing outstanding"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// The walk
// ═══════════════════════════════════════════════════════════════════════

/// **C-W1** — one newer genuine candidate is admitted.
///
/// Broken: a build with no walk (answers #0, DH 2: Ok, but the peer has
/// moved on to #1); a basis taken from the inspected chain (`Some(t0)`); an
/// absolute revert of #0 run after #1's commit (greatest falls back to
/// None).
#[test]
fn c_w1_one_newer_genuine_candidate_is_admitted() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);

    let (c, t0_) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 2), &train[1]);
    assert!(t1 > t0_, "fixture: the train is monotone");

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 4, "the candidate's es+ss plus ee+se");
    assert_eq!(b.dhs.get(), 6, "6 cumulative");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "msg2 is written for the admitted candidate, at its source, \
         answering its current index"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the basis is the candidate's timestamp, never t_c"
    );
    assert_eq!(
        b.ep.greatest(a.canonical()),
        Some(t1),
        "X's record committed"
    );
    assert_eq!(
        b.ep.guard_pins(a.canonical()),
        1,
        "the connection's pin only"
    );
    assert_eq!(
        outstanding(&b, a.canonical()),
        0,
        "c's provisional record was reverted, X's committed"
    );
    assert!(!b.present(c) && !b.present(x), "both ids are gone");
}

/// **C-W2** — a candidate parked at the chain's OWN SocketAddr:
/// `read_identity` freed the by_addr row, so #1 parks as a new entry.
/// Broken: a build that leaves entries at c's own SocketAddr out of the
/// candidates.
#[test]
fn c_w2_a_candidate_at_the_chains_own_socket_addr_is_walked() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);

    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 1), &train[1]);
    assert_ne!(
        x, c,
        "fixture: consuming parks the own bytes as a NEW entry"
    );

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 4, "es+ss on the candidate, ee+se");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[1])),
        "the RESP answers #1, not #0"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(!b.present(c) && !b.present(x), "both ids are gone");
}

/// **C-W3** — an UNREAD eager-demoted candidate.
///
/// B has a pending dial to D at v4(9,2), so v4(9,2) is hinted; A's #1 arriving from there is
/// eagerly read (1 DH at arrival) and demoted: consumed, Claimed, NOT read by the application.
/// c is laddered BEFORE #1 arrives: in the other order #1 would be older
/// than c by park order and never walked.
///
/// Broken: a candidate set of unconsumed entries only (fall-back answers #0,
/// DH 2); a build that sets the READ bit at demotion (same).
#[test]
fn c_w3_an_unread_eager_demoted_candidate_is_walked_provisional_q2r() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let d_peer = RefEp::new(t, 13, 0x44, v4(9, 2), Config::default());
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);

    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let d_pk = d_peer.public_static;
    let (_dial, _d) = b.connect(t, d_peer.addr, &d_pk);
    assert_eq!(b.ep.hints(), vec![v4(9, 2)], "fixture: v4(9,2) is hinted");

    let before = b.dhs.get();
    let arrival = b.feed(t, v4(9, 2), &train[1]);
    assert_eq!(b.dhs.get() - before, 1, "fixture: the eager es");
    let x = arrival.one_intro();

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok on the demoted candidate");
    assert_eq!(acc.dh, 3, "ss on the cached mid-state (1) + ee/se (2)");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "the RESP answers the demoted #1"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(!b.present(c) && !b.present(x), "both ids are gone");
}

// ═══════════════════════════════════════════════════════════════════════
// Neighbours, rubbish, limits
// ═══════════════════════════════════════════════════════════════════════

/// **C-N1** — two peers behind one IP, different statics. Q's genuine msg1
/// carries a LATER timestamp than t_c by construction (frozen clocks).
///
/// Broken: a build that drops "same static" (Transmit to v4(9,2) answering
/// Q's index; A's row basis `Some(t_Q)` — identity confusion); a walk that
/// gives up on a neighbour (Stale; Q removed); a walk that pays `ss` on Q
/// too (DH 4); a build that caches the walk's es on Q (`read_identity(Q)`
/// then costs 0).
#[test]
fn c_n1_a_neighbours_initiation_is_skipped_and_left_parked_provisional_q4b_q9b() {
    let t = t0();
    let mut a = RefEp::new(t, 7, 0x11, v4(1, 1), frozen_clock_config(T_BASE_SECS));
    let mut q = RefEp::new(
        t,
        11,
        0x55,
        v4(5, 5),
        frozen_clock_config(T_BASE_SECS + 1000),
    );
    let mut b = RefEp::new(t, 9, 0x22, v4(2, 2), Config::default());
    let msg_a = real_msg1(&mut a, t, &b);
    let msg_q = real_msg1(&mut q, t, &b);
    let t_q = ts_of(&b, &msg_q);

    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &msg_a);
    assert!(t_q > t_c, "fixture: Q's timestamp is later by construction");
    let qid = park(&mut b, t, v4(9, 2), &msg_q);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg_a)),
        "a candidate proving another static is never admitted"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
    assert_eq!(b.ep.replacement_basis(q.canonical()), None, "no row for Q");
    assert_eq!(acc.dh, 3, "es only on Q (1) + ee/se (2)");

    assert!(b.present(qid), "Q left parked");
    let (r, dh) = read(&mut b, t, qid);
    assert_eq!(
        r.expect("Q's Intro reads normally").as_ref(),
        q.canonical(),
        "the entry reads as the canonical static"
    );
    assert_eq!(dh, 1, "Q was neither consumed nor cached by the walk");
}

/// **C-N2** — a neighbour OLDER than c is never walked.
/// Broken: a walk that also examines older entries (walks it: DH 3, and it
/// would be consumed or cached).
#[test]
fn c_n2_a_neighbour_older_than_the_chain_is_never_walked_provisional_p_order() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let mut q = RefEp::new(t, 11, 0x55, v4(5, 5), Config::default());
    let msg_q = real_msg1(&mut q, t, &b);
    let msg_a = real_msg1(&mut a, t, &b);

    let qid = park(&mut b, t, v4(9, 2), &msg_q);
    let (c, _t_c) = ladder(&mut b, t, v4(9, 1), &msg_a);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 2, "the older entry costs nothing");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg_a)),
        "the RESP answers that index at that source"
    );
    let (r, dh) = read(&mut b, t, qid);
    assert_eq!(
        r.expect("Q untouched").as_ref(),
        q.canonical(),
        "the entry reads as the canonical static"
    );
    assert_eq!(dh, 1, "Q still unread");
}

/// **C-S1** — one spoofed garbage entry newer than c. The garbage is
/// [`keyless_init`]'s (a valid ephemeral, filler ciphertext): it fails at
/// `es` for 1 DH. A [`forged_init`] would fail before any DH.
/// Broken: a walk that goes Stale once the candidates run out; a build with
/// no fall-back; a build with no walk (DH 2, the garbage left parked).
#[test]
fn c_s1_one_spoofed_garbage_entry_does_not_deny_the_accept() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &msg1);
    let garbage = keyless_init(&b, &msg1, 0xBAD, 0x22);
    let junk = park(&mut b, t, v4(9, 2), &garbage);

    let acc = accept(&mut b, t, c);
    assert!(
        acc.result.is_ok(),
        "one rubbish packet can no longer deny an accept"
    );
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg1)),
        "the fall-back answers the approved chain's own initiation"
    );
    assert_eq!(acc.dh, 3, "the garbage fails at es (1) + ee/se (2)");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
    assert!(!b.present(junk), "the garbage is removed");
    assert!(
        matches!(b.ep.read_identity(t, junk), Err(IntroError::Expired)),
        "a walk-removed id answers Expired"
    );
}

/// **C-S2** — a mac1-valid entry CLAIMING A with a corrupted tail, newer
/// than c. Broken: a walk with no fall-back (Stale).
#[test]
fn c_s2_a_corrupted_tail_claiming_the_peer_falls_back() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let forged = forge_tail(&train[1], &b);
    let rubbish = park(&mut b, t, v4(9, 2), &forged);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok via the fall-back");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "the RESP answers #0"
    );
    assert_eq!(acc.dh, 4, "es+ss on the rubbish (2) + ee/se (2)");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
    assert!(!b.present(rubbish), "a same-static tail failure is removed");
}

/// **C-S3** — C-S1 with the garbage refreshed in place three times from the
/// same SocketAddr: still ONE entry, one candidate.
/// Broken: a build that counts refreshes as candidates (DH > 3).
#[test]
fn c_s3_garbage_refreshed_in_place_is_still_one_candidate() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let (c, _t_c) = ladder(&mut b, t, v4(9, 1), &msg1);

    let garbage = keyless_init(&b, &msg1, 0x100, 0x31);
    let junk = park(&mut b, t, v4(9, 2), &garbage);
    for k in 1..=3u8 {
        let refreshed = keyless_init(&b, &msg1, 0x100 + u32::from(k), 0x31 + k);
        let d = b.feed(t, v4(9, 2), &refreshed);
        assert!(
            d.intros().is_empty(),
            "fixture: a refresh in place surfaces no second intro"
        );
    }
    assert_eq!(
        b.ep.intro_sender_index(junk),
        Some(0x103),
        "fixture: the entry holds the newest bytes"
    );

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(acc.dh, 3, "one entry, one es (1) + ee/se (2)");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&msg1)),
        "the RESP answers that index at that source"
    );
    assert!(!b.present(junk), "removed");
}

/// **C-L1** — the walk's fixed limit of 4 examined entries at a RAISED
/// per-source cap. Four corrupted-tail entries claiming A park newest; the
/// genuine #1 is fifth newest and is never walked.
///
/// Broken: a walk bounded by the per-source cap instead: it admits #1,
/// Transmit to v4(9,2), DH 12.
#[test]
fn c_l1_the_walk_examines_four_entries_even_at_a_raised_cap_provisional_q10b() {
    let t = t0();
    let mut a = RefEp::new(t, 7, 0x11, v4(1, 1), Config::default());
    let mut b = RefEp::new(
        t,
        9,
        0x22,
        v4(2, 2),
        Config::default().with_intro_max_per_source(8),
    );
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let genuine = park(&mut b, t, v4(9, 2), &train[1]);
    let forged = forge_tail(&train[1], &b);
    let rubbish: Vec<IntroId> = (3..=6u16)
        .map(|port| park(&mut b, t, v4(9, port), &forged))
        .collect();

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok via the fall-back");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "#1 is the fifth entry and is not walked; the fall-back answers #0"
    );
    assert_eq!(acc.dh, 10, "4 × (es+ss) + ee/se — the per-call ceiling");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
    for r in &rubbish {
        assert!(!b.present(*r), "each walked rubbish entry is removed");
    }
    assert!(b.present(genuine), "the fifth is untouched");
    let (r, dh) = read(&mut b, t, genuine);
    assert!(r.is_ok() && dh == 1, "the fifth is still unread");
}

/// **C-L2** — the default-cap bound with replays and a LIVE None-basis row.
/// Three captured older msg1s park NEWER than c: each is walked (same
/// static, valid tail), fails the guard and is removed; the fall-back on c
/// then meets the LIVE None arm.
///
/// Broken: a build with no walk (Contested + Stale but DH 0, replays still
/// present); a walk with no fall-back (Stale with NO Contested, DH 6:
/// running out of candidates marks nothing).
#[test]
fn c_l2_replays_are_walked_and_removed_then_the_fallback_marks_contested() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 4);
    let live = live_none_row(&mut b, t, &a);
    let before_ladder = b.ep.greatest(a.canonical());

    let (c, _t3) = ladder(&mut b, t, v4(9, 1), &train[3]);
    let replays: Vec<IntroId> = (0..3)
        .map(|k| park(&mut b, t, v4(9, 2 + k as u16), &train[k]))
        .collect();

    let capture = Capture::install();
    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the LIVE None basis refuses");
    assert_eq!(
        acc.d.contested(),
        vec![live],
        "the fall-back's admitted c takes the mark, exactly once"
    );
    assert_eq!(
        acc.dh, 6,
        "three replays × (es+ss); the arm refuses before ee/se"
    );
    for r in &replays {
        assert!(!b.present(*r), "a replay failing the guard is removed");
    }
    assert!(!b.present(c), "c is disposed of");
    assert_eq!(
        b.ep.greatest(a.canonical()),
        before_ladder,
        "greatest(A) back to its pre-ladder value"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(None),
        "the LIVE connection is untouched"
    );
    assert!(
        acc.d.replaced().is_empty() && acc.d.transmits().is_empty(),
        "nothing replaced, nothing sent"
    );
    let replays_traced = capture
        .with_target("slither::policy")
        .iter()
        .filter(|e| e.field("event") == Some("guard_replay"))
        .count();
    assert_eq!(replays_traced, 3, "one guard_replay per walked replay");
}

// ═══════════════════════════════════════════════════════════════════════
// Read entries
// ═══════════════════════════════════════════════════════════════════════

/// **C-R1** — a newer READ Proven entry makes the older handle Stale.
///
/// Broken: a build with no walk (accept #0 is Ok and answers #0, though the
/// peer has moved on); a Stale that wipes A's guard record (greatest(A) ==
/// None).
#[test]
fn c_r1_a_newer_read_proven_entry_makes_the_older_handle_stale() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (n, t1) = ladder(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the older handle is Stale");
    assert_eq!(acc.dh, 0, "a READ Proven entry counts at 0 DH");
    assert!(acc.d.transmits().is_empty(), "nothing sent");
    assert!(acc.d.contested().is_empty(), "nothing marked");
    assert!(b.present(n) && !b.present(c), "#1 kept, c disposed of");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 1),
        "#1's provisional record stands under its own pin"
    );

    let acc = accept(&mut b, t, n);
    assert!(acc.result.is_ok(), "the newer handle accepts");
    assert_eq!(acc.dh, 2, "fast path");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "the RESP answers that index at that source"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
}

/// **C-R2** — a newer READ entry that is only Claimed and GENUINE is
/// verified (fresh es + ss), then denies.
///
/// Broken: a build counting Proven only (Ok, answering #0 — dead); a
/// verification that consumes #1's mid-state (authenticate(#1) fails or
/// costs 2); an unverified count (DH 0).
#[test]
fn c_r2_a_newer_read_claimed_genuine_entry_is_verified_then_denies_provisional_q13a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let pre = b.ep.greatest(a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let n = park(&mut b, t, v4(9, 2), &train[1]);
    let (r, _) = read(&mut b, t, n);
    r.expect("fixture: #1 reads");

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "a verified READ Claimed entry denies");
    assert_eq!(acc.dh, 2, "the verification's fresh es + ss");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert_eq!(
        snap(&b, a.canonical()),
        g(pre, 1, 0),
        "c reverted, the newer-read check recorded nothing; #1's Claimed pin remains"
    );

    let (r, dh) = authenticate(&mut b, t, n);
    let (_pk, t1) = r.expect("the newer-read check left #1's own mid-state intact");
    assert_eq!(dh, 1, "authenticate(#1) pays only its own ss");
    let acc = accept(&mut b, t, n);
    assert!(acc.result.is_ok(), "the newer handle accepts");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
}

/// **C-R2b** — a newer READ entry that is only Claimed and is RUBBISH
/// cannot deny the accept.
///
/// Broken: the unverified "Claimed or Proven" count (Stale, DH 0, #0 gone:
/// one rubbish packet denies the accept); a build with no walk gives Ok
/// with DH 2 (separated by the DH figure only: the verification's price).
#[test]
fn c_r2b_a_newer_read_claimed_rubbish_entry_cannot_deny_provisional_q13a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let forged = forge_tail(&train[1], &b);
    let y = park(&mut b, t, v4(10, 1), &forged);
    let (r, _) = read(&mut b, t, y);
    assert_eq!(
        r.expect("fixture: the rubbish claims A at es").as_ref(),
        a.canonical(),
        "fixture"
    );

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "an unverifiable claim cannot deny");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "the RESP answers that index at that source"
    );
    assert_eq!(acc.dh, 4, "verification (2) + ee/se (2)");
    assert!(
        b.present(y),
        "the newer-read check never removes a READ entry"
    );
    let (r, dh) = authenticate(&mut b, t, y);
    assert!(
        matches!(r, Err(AuthError::HandshakeFailed)),
        "the rubbish is still Claimed and fails its own ss"
    );
    assert_eq!(dh, 1, "its own mid-state was intact");
}

/// **C-R3** — a newer READ Proven entry from ANOTHER source key counts.
/// Broken: a source-restricted check (fall-back answers #0: dead).
#[test]
fn c_r3_a_newer_read_entry_from_another_source_key_counts_provisional_q13c() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (n, t1) = ladder(&mut b, t, v4(10, 1), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "any source counts");
    assert_eq!(acc.dh, 0, "a Proven entry at 0 DH");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert!(b.present(n), "the other entry is kept");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 1),
        "the guard record"
    );
}

/// **C-R4** — the read check runs BEFORE the walk.
/// Broken: running the walk before the read check (Ok on #2, DH 4).
#[test]
fn c_r4_the_read_check_runs_before_the_walk_provisional_q13b() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (_n1, t1) = ladder(&mut b, t, v4(9, 2), &train[1]);
    let n2 = park(&mut b, t, v4(9, 3), &train[2]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the newer-read check fires first");
    assert_eq!(acc.dh, 0, "no walk was run");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 1),
        "the guard record"
    );
    let (r, dh) = read(&mut b, t, n2);
    assert!(r.is_ok() && dh == 1, "#2 untouched and unread");
}

/// **C-R5** — the READ bit on the authenticate route: #1 is
/// `authenticate()`d WITHOUT a prior `read_identity()`.
/// Broken: a build that sets READ only in `read_identity()` (#1 is an
/// UNREAD Proven entry among the candidates: the walk's `debug_assert` that
/// a Proven entry is READ fires; in release the walk mishandles it).
#[test]
fn c_r5_authenticate_without_read_identity_marks_the_entry_read() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let n = park(&mut b, t, v4(9, 2), &train[1]);
    let (r, dh) = authenticate(&mut b, t, n);
    let (_pk, t1) = r.expect("fixture: authenticate drives the es itself");
    assert_eq!(dh, 2, "fixture: es + ss");

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "#1 is READ, Proven, newer");
    assert_eq!(acc.dh, 0, "0 DH");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 1),
        "the guard record"
    );
}

/// **C-P1** — no admitted candidate is older than a READ same-static entry
/// (a rebind from one address to another and back). #1 parks unread at
/// v4(9,2); #2 arrives at c's own SocketAddr (a new entry) and is READ.
///
/// #2 is only read, not yet authenticated, so it is READ Claimed. The
/// newer-read check verifies it at 2 DH and then denies: Stale.
///
/// Broken: a walk that admits #1 (Transmit answering #1's retired index).
#[test]
fn c_p1_no_candidate_older_than_a_read_same_static_entry_is_admitted() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let n1 = park(&mut b, t, v4(9, 2), &train[1]);
    let n2 = park(&mut b, t, v4(9, 1), &train[2]);
    let (r, _) = read(&mut b, t, n2);
    r.expect("fixture: #2 reads");

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "#2 verifies and denies");
    assert_eq!(acc.dh, 2, "#2 is READ Claimed, verified at 2 DH");
    assert!(acc.d.transmits().is_empty(), "never #1's retired index");
    assert!(b.present(n1), "#1 untouched");

    let (r, dh) = authenticate(&mut b, t, n2);
    let (_pk, t2) = r.expect("fixture: #2 authenticates");
    assert_eq!(dh, 1, "#2's own mid-state intact");
    let acc = accept(&mut b, t, n2);
    assert!(acc.result.is_ok(), "the newest handle accepts");
    assert_eq!(acc.dh, 2, "#1 is older than #2 and never walked");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[2])),
        "#2's own index"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t2)),
        "the replacement basis"
    );
    let (r, dh) = read(&mut b, t, n1);
    assert!(r.is_ok() && dh == 1, "#1 still unread");
}

/// **C-P2** — a READ Proven entry from A, OLDER than c by park order but
/// with a GREATER timestamp, counts.
/// Broken: a park-order-only check (Ok answering #1, superseded by #2:
/// dead).
#[test]
fn c_p2_a_read_proven_entry_with_a_greater_timestamp_counts_provisional_q13d() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let n2 = park(&mut b, t, v4(9, 2), &train[2]);
    let c = park(&mut b, t, v4(10, 1), &train[1]);
    let t1 = prove(&mut b, t, c);
    let t2 = prove(&mut b, t, n2);
    assert!(t2 > t1, "fixture: by construction");

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the greater timestamp counts");
    assert_eq!(acc.dh, 0, "free — d's timestamp is known");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t2), 1, 1),
        "the guard record"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Reordering
// ═══════════════════════════════════════════════════════════════════════

/// **C-D1** — same-SocketAddr reorder: the residual, pinned so that a
/// change to it is a deliberate decision. #2 parks a new entry E at c's SocketAddr;
/// the DELAYED #1 then overwrites E in place.
/// Broken: a build that cached sender_index at park.
#[test]
fn c_d1_a_same_socket_addr_reorder_answers_the_overwritten_bytes_residual() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let e = park(&mut b, t, v4(9, 1), &train[2]);
    let d = b.feed(t, v4(9, 1), &train[1]);
    assert!(
        d.intros().is_empty(),
        "fixture: a refresh in place surfaces no second intro"
    );
    assert_eq!(
        b.ep.intro_sender_index(e),
        Some(init_sender_index(&train[1])),
        "fixture: the entry holds the refreshed bytes"
    );

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    // Known limit: the in-place overwrite discarded #2.
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[1])),
        "E's current bytes are #1's"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
}

/// **C-D2** — cross-address reorder: the newest PARKED candidate is
/// admitted first. Admitting the greatest timestamp instead would answer #2.
#[test]
fn c_d2_a_cross_address_reorder_admits_the_newest_parked_provisional_q15() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let n2 = park(&mut b, t, v4(9, 3), &train[2]);
    let n1 = park(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "#1 parked newest"
    );
    assert_eq!(acc.dh, 4, "only #1 examined");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(!b.present(n1), "#1's entry is consumed");
    let (r, dh) = read(&mut b, t, n2);
    assert!(r.is_ok() && dh == 1, "#2 untouched and unread");
}

/// **C-D3** — the passive copier: A's genuine #1 parks at v4(9,2), then the
/// SAME bytes arrive from v4(9,7). The copier parks newest, so it is
/// admitted first and wins. This pins that limit: a change to it is a
/// deliberate decision.
#[test]
fn c_d3_a_passive_copier_parked_newest_is_admitted_provisional_q15() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let genuine = park(&mut b, t, v4(9, 2), &train[1]);
    let copy = park(&mut b, t, v4(9, 7), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    // The copier wins.
    assert_eq!(
        answered(&acc.d),
        (v4(9, 7), init_sender_index(&train[1])),
        "the copier wins (first admitted, newest park)"
    );
    assert!(!b.present(copy), "the copier's entry is consumed");
    assert!(b.present(genuine), "the genuine entry untouched");
}

// ═══════════════════════════════════════════════════════════════════════
// Admission arms and the guard
// ═══════════════════════════════════════════════════════════════════════

/// **C-B1(a)** — the fall-back against a LIVE `Some` basis NEWER than c: a
/// newer chain D was accepted after c authenticated.
/// Broken: a build whose revert of c is absolute (it leaves greatest None
/// under D's live connection).
#[test]
fn c_b1a_fallback_against_a_newer_live_some_basis_keeps_the_newer_record() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (dd, t_d) = ladder(&mut b, t, v4(9, 2), &train[1]);
    assert!(accept(&mut b, t, dd).result.is_ok(), "fixture: D accepts");

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "t_c ≤ the basis");
    assert!(acc.d.contested().is_empty(), "a Some basis marks nothing");
    assert_eq!(acc.dh, 0, "the arm refuses before ee/se");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t_d), 1, 0),
        "c's revert does not erase D's committed record"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_d)),
        "the replacement basis"
    );
}

/// **C-B1(c)** — the fall-back's PENDING arms, both sides, with one garbage
/// candidate, so the walk runs and falls back to c. Like the existing
/// PENDING tests, plus the guard.
/// Broken: a build whose fall-back skips the PENDING arms; one that leaves
/// c's record outstanding on the winner side.
#[test]
fn c_b1c_fallback_pending_arms_lose_installs_and_win_keeps_cs_record() {
    for b_wins in [false, true] {
        let t = t0();
        let (mut a, mut b) = pair_for_tiebreak(t, b_wins);
        let msg1 = real_msg1(&mut a, t, &b);
        let (c, t_c) = ladder(&mut b, t, v4(9, 1), &msg1);
        let (dial, _m) = b_dials_a(&mut b, t, &a);
        let garbage = keyless_init(&b, &msg1, 0xF00, 0x44);
        let junk = park(&mut b, t, v4(9, 2), &garbage);

        let acc = accept(&mut b, t, c);
        assert!(!b.present(junk), "garbage removed");
        if b_wins {
            assert!(is_stale(&acc), "we win");
            assert!(acc.d.failures().is_empty(), "the pending stays");
            assert_eq!(acc.dh, 1, "the garbage's es only");
            assert_eq!(
                snap(&b, a.canonical()),
                g(Some(t_c), 1, 0),
                "c's winner-side record committed"
            );
        } else {
            assert!(acc.result.is_ok(), "we lose and install");
            assert_eq!(
                acc.d.failures(),
                vec![(dial, ConnectError::AlreadyConnected)],
                "the pending is cancelled"
            );
            assert_eq!(acc.dh, 3, "garbage es (1) + ee/se (2)");
            assert_eq!(
                answered(&acc.d),
                (v4(9, 1), init_sender_index(&msg1)),
                "the RESP answers that index at that source"
            );
            assert_eq!(
                snap(&b, a.canonical()),
                g(Some(t_c), 1, 0),
                "c's record committed"
            );
        }
    }
}

/// **C-B2(a)** — a candidate's admission replaces a LIVE `Some`-basis
/// connection: `Replaced` before the Transmit, in one drain; the new basis
/// is the candidate's.
/// Broken: a build with no walk (replaces with c: basis `Some(t1)` of c,
/// RESP to #0);
/// a build that emits the Transmit before `Replaced`.
#[test]
fn c_b2a_a_candidate_replaces_a_live_some_basis_connection() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let t2 = ts_of(&b, &train[2]);
    let (id0, _ta) = ladder(&mut b, t, v4(8, 1), &train[0]);
    let old = accept(&mut b, t, id0)
        .result
        .expect("fixture: first connection");

    let (c, _t1) = ladder(&mut b, t, v4(9, 1), &train[1]);
    let _x = park(&mut b, t, v4(9, 2), &train[2]);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "replacement");
    assert_eq!(acc.d.replaced(), vec![old], "Replaced fires at the install");
    let replaced_at = acc
        .d
        .position(|o| matches!(o, EndpointOutput::Replaced(_)))
        .expect("checked");
    let sent_at = acc
        .d
        .position(|o| matches!(o, EndpointOutput::Transmit(_)))
        .expect("msg2 sent");
    assert!(replaced_at < sent_at, "Replaced before the Transmit");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[2])),
        "the RESP answers that index at that source"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t2)),
        "the replacement basis"
    );
    assert_eq!(acc.dh, 4, "the candidate's es+ss plus ee+se");
}

/// **C-B2(b)** — a candidate admitted against a LIVE `None` basis: exactly
/// one Contested; both ids gone; greatest back.
/// Broken: a build with no walk (the mark is taken on c with DH 0, candidate
/// present); a build that takes the mark twice (once for X, once for a
/// fall-back to c).
#[test]
fn c_b2b_a_candidate_refused_by_a_live_none_basis_marks_contested_once() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let live = live_none_row(&mut b, t, &a);
    let pre = b.ep.greatest(a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the handle is stale");
    assert_eq!(acc.d.contested(), vec![live], "exactly one mark");
    assert_eq!(acc.dh, 2, "X's es+ss; the arm refuses before ee/se");
    assert!(!b.present(c) && !b.present(x), "both ids gone");
    assert_eq!(
        snap(&b, a.canonical()),
        g(pre, 0, 0),
        "the guard record reverts"
    );
}

/// **C-B2(c)** — PENDING, we lose, after a re-home: the pending is
/// cancelled and the install answers the candidate.
/// Broken: a build with no walk (installs answering #0).
#[test]
fn c_b2c_pending_lose_after_a_rehome_cancels_the_dial_and_installs_the_candidate() {
    let t = t0();
    let (mut a, mut b) = pair_for_tiebreak(t, false);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (dial, _m) = b_dials_a(&mut b, t, &a);
    let _x = park(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "we lose and install");
    assert_eq!(
        acc.d.failures(),
        vec![(dial, ConnectError::AlreadyConnected)],
        "the pending is cancelled"
    );
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "the RESP answers that index at that source"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(b.ep.hints().is_empty(), "the dial is gone");
    assert_eq!(acc.dh, 4, "DH count");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 0),
        "the guard record"
    );
}

/// **C-B2(d)** — PENDING, we win, after a re-home: Stale; the pending
/// stays; the winner-side record is the CANDIDATE's.
/// Broken: a winner record taken from c (greatest t0); c's absolute revert
/// run after the candidate's commit (greatest None).
#[test]
fn c_b2d_pending_win_after_a_rehome_commits_the_candidates_record() {
    let t = t0();
    let (mut a, mut b) = pair_for_tiebreak(t, true);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let (c, t0_) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (_dial, _m) = b_dials_a(&mut b, t, &a);
    let x = park(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the handle is stale");
    assert!(acc.d.failures().is_empty(), "the pending stays");
    assert_eq!(b.ep.hints(), vec![a.addr], "still dialling A");
    assert_eq!(acc.dh, 2, "X's es+ss; no ee/se");
    assert_ne!(b.ep.greatest(a.canonical()), Some(t0_), "not c's record");
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 0),
        "X's winner-side record committed, c's reverted"
    );
    assert!(!b.present(c) && !b.present(x), "both ids are gone");
}

/// **C-G1** — the guard on its own: two chains for one static, rejected in
/// either order, with an EMPTY guard.
/// Broken: a revert that restores the saved previous value (None after the
/// FIRST reject: it wipes t2); a conditional revert (Some(t1) after the
/// second in the forward order).
#[test]
fn c_g1_reject_of_one_of_two_chains_keeps_the_others_record_provisional_q12a() {
    for forward in [true, false] {
        let t = t0();
        let (mut a, mut b) = pair(t);
        let train = msg1_train(&mut a, t, &b, 2);
        let (c1, t1) = ladder(&mut b, t, v4(9, 1), &train[0]);
        let (c2, t2) = ladder(&mut b, t, v4(9, 2), &train[1]);
        assert_eq!(
            snap(&b, a.canonical()),
            g(Some(t2), 2, 2),
            "the guard record"
        );

        let (first, second, survivor) = if forward { (c1, c2, t2) } else { (c2, c1, t1) };
        b.ep.reject(t, first);
        let _ = b.drain();
        assert_eq!(
            snap(&b, a.canonical()),
            g(Some(survivor), 1, 1),
            "forward = {forward}: the surviving chain's record stands"
        );
        b.ep.reject(t, second);
        let _ = b.drain();
        assert_eq!(
            snap(&b, a.canonical()),
            g(None, 0, 0),
            "forward = {forward}: no record, entry gone"
        );
    }
}

/// **C-G1(b)** — with a LIVE pin (the case where restoring the saved
/// previous value DOES bring back an orphan).
/// Broken: a revert that restores the saved previous value (Some(t0) after
/// the first: t2 erased; Some(t1) after the second: an orphan of a rejected
/// chain); a conditional revert (Some(t1) after the second).
#[test]
fn c_g1b_with_a_live_pin_a_rejected_chains_record_is_never_restored_provisional_q12a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let (c0, t0_) = ladder(&mut b, t, v4(8, 1), &train[0]);
    assert!(
        accept(&mut b, t, c0).result.is_ok(),
        "fixture: LIVE, committed t0"
    );
    let (c1, _t1) = ladder(&mut b, t, v4(9, 1), &train[1]);
    let (c2, t2) = ladder(&mut b, t, v4(9, 2), &train[2]);

    b.ep.reject(t, c1);
    let _ = b.drain();
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t2), 2, 1),
        "C2's record survives C1's reject"
    );
    b.ep.reject(t, c2);
    let _ = b.drain();
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t0_), 1, 0),
        "back to the committed t0, never the rejected t1"
    );
}

/// **C-G2** — the stale-then-retire flow end to end: accept on the older
/// handle is Stale (newer-read check) and must not wipe the newer record;
/// the record survives the newer connection's retirement.
/// Broken: a Stale that wipes the guard record (greatest None under the LIVE
/// connection; the replay authenticates); a build with no walk (accept C1 is
/// Ok and answers C1).
#[test]
fn c_g2_the_a7_flow_keeps_the_newer_record_through_stale_and_retire_provisional_q12a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c1, _t1) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (c2, t2) = ladder(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c1);
    assert!(is_stale(&acc), "the handle is stale");
    assert_eq!(
        b.ep.greatest(a.canonical()),
        Some(t2),
        "C1's revert keeps C2's record"
    );

    let acc = accept(&mut b, t, c2);
    let conn = acc.result.expect("the newer handle accepts");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t2)),
        "the replacement basis"
    );
    let (_to, resp) = acc.d.one_transmit();
    let (our_index, _theirs) = resp_indices(&resp);
    b.ep.handle_connection_event(t, conn, ToEndpoint::Retired { our_index });
    let _ = b.drain();
    assert_eq!(
        b.ep.greatest(a.canonical()),
        Some(t2),
        "a retired connection releases its pin, not its record"
    );
    for (k, port) in [(0usize, 1u16), (1, 2)] {
        let id = park(&mut b, t, v4(11, port), &train[k]);
        let (r, _) = read(&mut b, t, id);
        r.expect("fixture: readable");
        let (r, _) = authenticate(&mut b, t, id);
        assert!(
            matches!(r, Err(AuthError::Replay)),
            "a replay of C{} is refused",
            k + 1
        );
    }
}

/// **C-G3** — the commit sites. After a walk install on X: greatest ==
/// t_X survives c's revert, a replay of X is Replay, and nothing is
/// outstanding — the only observation that separates a build that forgets
/// to revert c on the walk-install branch. After a PENDING-winner
/// refusal on X: t_X survives the pending's completion; nothing outstanding.
#[test]
fn c_g3_commit_sites_leave_no_outstanding_record_provisional_q12a() {
    // (1) Walk install on X.
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let _x = park(&mut b, t, v4(9, 2), &train[1]);
    assert!(
        accept(&mut b, t, c).result.is_ok(),
        "fixture: C-W1's install"
    );
    assert_eq!(b.ep.greatest(a.canonical()), Some(t1), "the guard record");
    assert_eq!(
        outstanding(&b, a.canonical()),
        0,
        "c's provisional record reverted, X's committed"
    );
    let id = park(&mut b, t, v4(11, 1), &train[1]);
    let (r, _) = read(&mut b, t, id);
    r.expect("fixture: readable");
    let (r, _) = authenticate(&mut b, t, id);
    assert!(matches!(r, Err(AuthError::Replay)), "X's msg1 replayed");

    // (2) PENDING-winner refusal on X, then the pending completes.
    let t = t0();
    let (mut a, mut b) = pair_for_tiebreak(t, true);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (dial, dial_msg1) = b_dials_a(&mut b, t, &a);
    let _x = park(&mut b, t, v4(9, 2), &train[1]);
    assert!(
        is_stale(&accept(&mut b, t, c)),
        "fixture: C-B2(d)'s refusal"
    );
    assert_eq!(
        snap(&b, a.canonical()),
        g(Some(t1), 1, 0),
        "the winner-side commit leaves nothing outstanding"
    );

    // A (the tie-break loser: it dialled B at b.addr, so b.addr is hinted on A)
    // answers B's dial; B's pending completes.
    let from_a = a.feed(t, b.addr, &dial_msg1);
    let (to, resp) = from_a.one_transmit();
    assert_eq!(to, b.addr, "fixture: A answers B's dial");
    assert_eq!(
        b.feed(t, a.addr, &resp).installs(),
        vec![dial],
        "fixture: B's pending completes"
    );
    assert_eq!(
        b.ep.greatest(a.canonical()),
        Some(t1),
        "the winner-side record survives the pending's completion"
    );
    assert_eq!(outstanding(&b, a.canonical()), 0, "nothing outstanding");
}

// ═══════════════════════════════════════════════════════════════════════
// C-ST — the guard after EVERY Stale path, table-driven
// ═══════════════════════════════════════════════════════════════════════

/// One C-ST row: the guard for A before c's authenticate, after it, and
/// after the refused `accept()`, with the expected final value.
struct StRow {
    name: &'static str,
    stale: bool,
    before_auth: GuardSnap,
    after_auth: GuardSnap,
    after: GuardSnap,
    expected: GuardSnap,
}

/// An absent id: c (Proven) exists and is untouched.
fn st_w1_absent() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let before_auth = snap(&b, a.canonical());
    let (_c, t_c) = ladder(&mut b, t, v4(9, 1), &msg1);
    let after_auth = snap(&b, a.canonical());
    let acc = accept(&mut b, t, IntroId::from_raw(u64::MAX));
    StRow {
        name: "absent id",
        stale: is_stale(&acc) && acc.dh == 0,
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t_c), 1, 1),
    }
}

/// Not Proven: c is only Claimed; it is left as it is.
fn st_w1_not_proven() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let before_auth = snap(&b, a.canonical());
    let c = park(&mut b, t, v4(9, 1), &msg1);
    let (r, _) = read(&mut b, t, c);
    r.expect("fixture");
    let after_auth = snap(&b, a.canonical());
    let acc = accept(&mut b, t, c);
    let left = b.present(c);
    StRow {
        name: "chain not Proven",
        stale: is_stale(&acc) && acc.dh == 0 && left,
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(None, 0, 0),
    }
}

/// A newer READ Proven entry (C-R1).
fn st_w2_proven() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let (_n, t1) = ladder(&mut b, t, v4(9, 2), &train[1]);
    let acc = accept(&mut b, t, c);
    StRow {
        name: "newer read Proven (C-R1)",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t1), 1, 1),
    }
}

/// A newer READ Claimed genuine entry, verified (C-R2).
fn st_w2_claimed() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let n = park(&mut b, t, v4(9, 2), &train[1]);
    let (r, _) = read(&mut b, t, n);
    r.expect("fixture");
    let acc = accept(&mut b, t, c);
    StRow {
        name: "newer read Claimed genuine, verified (C-R2)",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(before_auth.greatest, 1, 0),
    }
}

/// A READ Proven entry counted by timestamp (C-P2).
fn st_w2_by_timestamp() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 3);
    let n2 = park(&mut b, t, v4(9, 2), &train[2]);
    let c = park(&mut b, t, v4(10, 1), &train[1]);
    let before_auth = snap(&b, a.canonical());
    let _t1 = prove(&mut b, t, c);
    let after_auth = snap(&b, a.canonical());
    let t2 = prove(&mut b, t, n2);
    let acc = accept(&mut b, t, c);
    StRow {
        name: "read Proven by timestamp (C-P2)",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t2), 1, 1),
    }
}

/// Our own provider fails on the first candidate (C-K1).
fn st_w5b_local() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let _x = park(&mut b, t, v4(9, 2), &train[1]);
    b.ctl.fail_open.set(true);
    let acc = accept(&mut b, t, c);
    b.ctl.fail_open.set(false);
    StRow {
        name: "own provider fails (C-K1)",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: before_auth,
    }
}

/// `write_msg2` fails on the admitted candidate (our provider's ee).
fn st_w8_write_failure() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let x = park(&mut b, t, v4(9, 2), &train[1]);
    // X's es and ss succeed; the next DH — write_msg2's ee — fails.
    b.ctl.dh_budget.set(Some(2));
    let acc = accept(&mut b, t, c);
    b.ctl.dh_budget.set(None);
    let gone = !b.present(x) && !b.present(c);
    StRow {
        name: "write_msg2 failure on the candidate",
        stale: is_stale(&acc) && acc.dh == 2 && acc.d.transmits().is_empty() && gone,
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: before_auth,
    }
}

/// Fall-back against a LIVE `Some` basis newer than c (C-B1(a)).
fn st_w9_live_some() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let (dd, t_d) = ladder(&mut b, t, v4(9, 2), &train[1]);
    assert!(accept(&mut b, t, dd).result.is_ok(), "fixture: D accepts");
    let acc = accept(&mut b, t, c);
    StRow {
        name: "fall-back, live Some basis (C-B1(a))",
        stale: is_stale(&acc) && acc.d.contested().is_empty(),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t_d), 1, 0),
    }
}

/// Fall-back against a LIVE `None` basis, no candidates.
fn st_w9_live_none() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let msg1 = real_msg1(&mut a, t, &b);
    let live = live_none_row(&mut b, t, &a);
    let before_auth = snap(&b, a.canonical());
    let (c, _t_c) = ladder(&mut b, t, v4(9, 1), &msg1);
    let after_auth = snap(&b, a.canonical());
    let acc = accept(&mut b, t, c);
    StRow {
        name: "fall-back, live None basis",
        stale: is_stale(&acc) && acc.d.contested() == vec![live],
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: before_auth,
    }
}

/// A candidate refused by a LIVE `None` basis (C-B2(b)).
fn st_w10_live_none() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let live = live_none_row(&mut b, t, &a);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let _x = park(&mut b, t, v4(9, 2), &train[1]);
    let acc = accept(&mut b, t, c);
    StRow {
        name: "candidate refused by live None basis (C-B2(b))",
        stale: is_stale(&acc) && acc.d.contested() == vec![live],
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: before_auth,
    }
}

/// PENDING win via a candidate (C-B2(d)).
fn st_w10_pending_win() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair_for_tiebreak(t, true);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let before_auth = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let after_auth = snap(&b, a.canonical());
    let (_dial, _m) = b_dials_a(&mut b, t, &a);
    let _x = park(&mut b, t, v4(9, 2), &train[1]);
    let acc = accept(&mut b, t, c);
    StRow {
        name: "pending win via a candidate (C-B2(d))",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t1), 1, 0),
    }
}

/// PENDING win on c itself (no candidate).
fn st_w9_pending_win() -> StRow {
    let t = t0();
    let (mut a, mut b) = pair_for_tiebreak(t, true);
    let msg1 = real_msg1(&mut a, t, &b);
    let before_auth = snap(&b, a.canonical());
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &msg1);
    let after_auth = snap(&b, a.canonical());
    let (_dial, _m) = b_dials_a(&mut b, t, &a);
    let acc = accept(&mut b, t, c);
    StRow {
        name: "pending win on c itself",
        stale: is_stale(&acc),
        before_auth,
        after_auth,
        after: snap(&b, a.canonical()),
        expected: g(Some(t_c), 1, 0),
    }
}

/// **C-ST** — the guard after every Stale path. Expected everywhere: the
/// maximum of A's committed records and of the provisional records of A's
/// chains that still exist; the pin and outstanding counts are the chains
/// and connections that remain.
///
/// Broken: a build with no walk (the newer-read rows are Ok, the live Some
/// row is wiped to None, the `write_msg2` failure is Ok); a Stale that
/// wipes the guard record (the newer-read rows go to None).
#[test]
fn c_st_the_guard_after_every_stale_path_provisional_q12a() {
    let rows = [
        st_w1_absent(),
        st_w1_not_proven(),
        st_w2_proven(),
        st_w2_claimed(),
        st_w2_by_timestamp(),
        st_w5b_local(),
        st_w8_write_failure(),
        st_w9_live_some(),
        st_w9_live_none(),
        st_w10_live_none(),
        st_w10_pending_win(),
        st_w9_pending_win(),
    ];
    let mut failures = Vec::new();
    for r in &rows {
        if !r.stale || r.after != r.expected {
            failures.push(format!(
                "{}: stale-as-specified={} before_auth={:?} after_auth={:?} after={:?} expected={:?}",
                r.name, r.stale, r.before_auth, r.after_auth, r.after, r.expected
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "the guard record reverts, rows failing:\n{}",
        failures.join("\n")
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Own-provider failure, PSK, park order
// ═══════════════════════════════════════════════════════════════════════

/// **C-K1** — our own provider fails on the walk's first candidate: Stale;
/// the candidate present and UNREAD; c gone; no Transmit; a Local fault
/// trace with verb = "accept".
/// Broken: a walk that falls back to c on our fault (Ok); a build that
/// discards the candidate on our fault (misattributing it to the peer).
#[test]
fn c_k1_our_provider_failing_in_the_walk_is_stale_and_keeps_the_candidate_provisional_q7a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let pre = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 2), &train[1]);
    let x_index = b.ep.intro_sender_index(x);

    let capture = Capture::install();
    b.ctl.fail_open.set(true);
    let acc = accept(&mut b, t, c);
    b.ctl.fail_open.set(false);

    assert!(is_stale(&acc), "our fault, Stale");
    assert!(acc.d.transmits().is_empty(), "no fall-back");
    assert_eq!(acc.dh, 0, "open failed before any DH");
    assert!(!b.present(c), "c is disposed of");
    assert!(b.present(x), "X left exactly as found");
    assert_eq!(b.ep.intro_sender_index(x), x_index, "X is as found");
    assert_eq!(snap(&b, a.canonical()), pre, "the guard record reverts");
    let local = capture
        .with_target("slither::io")
        .iter()
        .filter(|e| e.field("verb") == Some("accept"))
        .count();
    assert!(local >= 1, "a Local fault trace, verb = accept");

    let (r, dh) = read(&mut b, t, x);
    assert_eq!(
        r.expect("X reads once our provider recovers").as_ref(),
        a.canonical(),
        "X reads as the canonical static"
    );
    assert_eq!(dh, 1, "X was still unread");
}

/// **C-PSK1** — on an `IKpsk1` suite the walk runs the candidate's `ss`
/// under the PSK c was authenticated with; C-W1's scenario.
/// Broken: a walk that passes any other PSK (the candidate fails its tail,
/// is removed, and the fall-back answers #0); a walk that is Stale on PSK
/// suites.
#[test]
fn c_psk1_the_walk_uses_the_chains_own_psk_provisional_q8a() {
    let t = t0();
    let mut a = Ep::<WalkPskSuite>::new(t, 7, 0x11, v4(1, 1), Config::default());
    let mut b = Ep::<WalkPskSuite>::new(t, 9, 0x22, v4(2, 2), Config::default());
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok on IKpsk1");
    assert_eq!(b.dhs.get(), 6, "6 cumulative, as C-W1");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "X's tail verified under c's own PSK"
    );
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(!b.present(x), "X's entry is gone");
}

/// **C-O1** — an entry parked BEFORE c's msg1 and REFRESHED after it is
/// newer (park order is the arrival of the bytes the entry holds).
/// Broken: IntroId ordering (fast path; RESP answers c's index).
#[test]
fn c_o1_an_entry_refreshed_after_the_chain_is_newer_provisional_q11a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let garbage = forged_init(&b, 0x0123, 0x66);
    let x = park(&mut b, t, v4(9, 2), &garbage);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let d = b.feed(t, v4(9, 2), &train[1]);
    assert!(
        d.intros().is_empty(),
        "fixture: a refresh in place surfaces no second intro"
    );
    assert!(x < c, "fixture: X's IntroId is OLDER than c's");

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "the refreshed entry is newer than c and is admitted"
    );
    assert_eq!(acc.dh, 4, "the candidate's es+ss plus ee+se");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
}

/// **C-O2** — park order is never restamped at consume. #0 parks, #1 parks
/// (a NAT rebind before the read), THEN #0 is read and authenticated.
/// Broken: a build that sets parked_seq at consume (#0 becomes newer than
/// #1, there is no candidate, the fast path answers #0: dead).
#[test]
fn c_o2_park_order_is_not_restamped_at_consume_provisional_q11a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let t1 = ts_of(&b, &train[1]);
    let c = park(&mut b, t, v4(9, 1), &train[0]);
    let x = park(&mut b, t, v4(9, 2), &train[1]);
    let _t0 = prove(&mut b, t, c);

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "Ok");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 2), init_sender_index(&train[1])),
        "#1 is newer than c by the arrival of its bytes"
    );
    assert_eq!(acc.dh, 4, "the candidate's es+ss plus ee+se");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t1)),
        "the replacement basis"
    );
    assert!(!b.present(x) && !b.present(c), "both ids are gone");
}

// ═══════════════════════════════════════════════════════════════════════
// Mutation-killing tests
// ═══════════════════════════════════════════════════════════════════════
//
// Each names the broken build it separates.

/// **C-L3** — the newer-read check's verifications count against the walk's
/// fixed limit of four, and the ceiling of 10 DH includes them. Two READ
/// rubbish claims of A at two other source keys are verified first (2 × 2);
/// three UNREAD corrupted-tail entries are candidates, and only the newest
/// two are walked (2 × 2); the fall-back answers #0 (+2).
///
/// Broken: a walk that does not subtract the verifications: all three
/// candidates walked, DH 12, the oldest removed.
#[test]
fn c_l3_w2_verifications_count_against_the_walk_limit_provisional_q10b() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let forged = forge_tail(&train[1], &b);
    let unread: Vec<IntroId> = (2..=4u16)
        .map(|port| park(&mut b, t, v4(9, port), &forged))
        .collect();
    for host in [10u8, 11] {
        let y = park(&mut b, t, v4(host, 1), &forged);
        let (r, _) = read(&mut b, t, y);
        assert_eq!(
            r.expect("fixture: the rubbish claims A at es").as_ref(),
            a.canonical(),
            "fixture"
        );
    }

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "the fall-back answers #0");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "the RESP answers that index at that source"
    );
    assert_eq!(
        acc.dh, 10,
        "2 verified (4) + 2 walked (4) + ee/se (2) — the ceiling"
    );
    assert!(
        b.present(unread[0]),
        "the oldest candidate is the fifth examined and is not walked"
    );
    assert!(
        !b.present(unread[1]) && !b.present(unread[2]),
        "the two walked rubbish entries are removed"
    );
}

/// **C-R6** — a READ entry that the newer-read check does not count, in c's
/// source key and newer than c, is never walked, and the walk never modifies
/// a READ entry other than c. C-R2b with the rubbish in c's OWN source key:
/// the newer-read check verifies it (2) and refuses to count it; the walk
/// must not examine it again.
///
/// Broken: a walk that takes READ entries into the candidates: DH 5 (its
/// cached claim is free, its `ss` is not) and the READ entry removed.
#[test]
fn c_r6_a_read_rubbish_claim_in_the_chains_own_source_key_is_never_walked() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let forged = forge_tail(&train[1], &b);
    let y = park(&mut b, t, v4(9, 2), &forged);
    let (r, _) = read(&mut b, t, y);
    assert_eq!(
        r.expect("fixture: the rubbish claims A at es").as_ref(),
        a.canonical(),
        "fixture"
    );

    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "the fall-back accepts");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "the RESP answers that index at that source"
    );
    assert_eq!(
        acc.dh, 4,
        "the verification (2) + ee/se (2); the READ entry is not walked"
    );
    assert!(
        b.present(y),
        "a READ entry is never walked, so never removed"
    );
    let (r, dh) = authenticate(&mut b, t, y);
    assert!(
        matches!(r, Err(AuthError::HandshakeFailed)),
        "the rubbish is still Claimed and fails its own ss"
    );
    assert_eq!(dh, 1, "its own mid-state was intact");
}

/// **C-G4** — the newer-read check's Stale disposes of c and reverts c's
/// provisional record. This is observed once the newer handle's record no
/// longer masks c's: reject the newer handle and A's guard must be exactly
/// as it was before either chain was laddered.
///
/// Broken: a Stale that COMMITS c's record instead: a permanent committed
/// `t_c` for a refused chain, `greatest` = `Some(t_c)`.
#[test]
fn c_g4_a_w2_stale_reverts_cs_record_provisional_q12a() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let pre = snap(&b, a.canonical());
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (n, _t1) = ladder(&mut b, t, v4(9, 2), &train[1]);

    let acc = accept(&mut b, t, c);
    assert!(is_stale(&acc), "the handle is stale");
    b.ep.reject(t, n);
    let _ = b.drain();
    assert_eq!(snap(&b, a.canonical()), pre, "nothing of c or #1 remains");
}

/// **C-PSK2** — on an `IKpsk1` suite the newer-read check's read-only
/// verification runs `ss`, with tail-tag verification, under the PSK c was
/// authenticated with. C-R2's scenario on `WalkPskSuite`.
///
/// Broken: a verification under any other PSK: the genuine newer READ claim
/// fails its tail, is not counted, and the fall-back answers #0 — Ok but
/// dead (DH 4).
#[test]
fn c_psk2_w2_verifies_under_the_chains_own_psk_provisional_q13a() {
    let t = t0();
    let mut a = Ep::<WalkPskSuite>::new(t, 7, 0x11, v4(1, 1), Config::default());
    let mut b = Ep::<WalkPskSuite>::new(t, 9, 0x22, v4(2, 2), Config::default());
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, _t0) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let n = park(&mut b, t, v4(9, 2), &train[1]);
    let (r, _) = read(&mut b, t, n);
    r.expect("fixture: #1 reads");

    let acc = accept(&mut b, t, c);
    assert!(
        is_stale(&acc),
        "the genuine newer READ claim verifies under c's PSK"
    );
    assert_eq!(acc.dh, 2, "the verification's fresh es + ss");
    assert!(acc.d.transmits().is_empty(), "no transmit");
    assert!(b.present(n), "#1 untouched");
}

/// **C-L4** — the guard, not the floor, refuses a candidate above c's
/// timestamp (a candidate needs both `guard.admits(P, t_X)` and
/// `t_X > t_c`). A newer chain D is accepted and its connection retired,
/// leaving a COMMITTED record t_D > t_c; a replay of D's msg1 then parks
/// among the candidates, newer than c. The walk proves the peer, the guard
/// refuses it (a `guard_replay` trace), it is removed, and the fall-back
/// answers c.
///
/// Broken: a candidate test that keeps only the floor `t_X > t_c`: the
/// replay passes it, is admitted, and the RESP answers the replay's index
/// at its source.
///
/// The Ok on c is the fall-back's: the committed `t_D > t_c` is not
/// re-tested there.
#[test]
fn c_l4_a_replay_above_the_chains_timestamp_fails_the_guard_provisional_q20() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 2);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let (d, t_d) = ladder(&mut b, t, v4(11, 1), &train[1]);
    assert!(t_d > t_c, "fixture: retransmit timestamps increase");
    let acc = accept(&mut b, t, d);
    let conn = acc.result.expect("fixture: D accepts (c is older)");
    let (_to, resp) = acc.d.one_transmit();
    let (our_index, _theirs) = resp_indices(&resp);
    b.ep.handle_connection_event(t, conn, ToEndpoint::Retired { our_index });
    let _ = b.drain();
    assert_eq!(
        b.ep.greatest(a.canonical()),
        Some(t_d),
        "fixture: D's record outlives its connection"
    );
    let replay = park(&mut b, t, v4(9, 2), &train[1]);

    let capture = Capture::install();
    let acc = accept(&mut b, t, c);
    assert!(
        acc.d.transmits().iter().all(|(to, _)| *to != v4(9, 2)),
        "the replay is never answered"
    );
    assert!(!b.present(replay), "the replay is removed");
    let replays_traced = capture
        .with_target("slither::policy")
        .iter()
        .filter(|e| e.field("event") == Some("guard_replay"))
        .count();
    assert_eq!(
        replays_traced, 1,
        "the GUARD refused it, so guard_replay is traced"
    );
    assert!(
        acc.result.is_ok(),
        "the fall-back does not re-test the committed record"
    );
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "the fall-back answers c"
    );
    assert_eq!(acc.dh, 4, "es + ss on the replay, ee + se");
}

/// **C-L5** — the guard's strictly-greater boundary at a candidate. A
/// replay of c's OWN msg1 from another port of c's source key carries
/// `t_X == t_c`: the guard (which counts c's outstanding `t_c`) refuses it,
/// it is removed, and the fall-back answers c at 4 DH.
///
/// Broken: a non-strict candidate test (`>=`): the replay is admitted and
/// the RESP goes to its source.
#[test]
fn c_l5_a_replay_of_the_chains_own_initiation_is_refused_at_equality() {
    let t = t0();
    let (mut a, mut b) = pair(t);
    let train = msg1_train(&mut a, t, &b, 1);
    let (c, t_c) = ladder(&mut b, t, v4(9, 1), &train[0]);
    let replay = park(&mut b, t, v4(9, 2), &train[0]);

    let capture = Capture::install();
    let acc = accept(&mut b, t, c);
    assert!(acc.result.is_ok(), "the fall-back");
    assert_eq!(
        answered(&acc.d),
        (v4(9, 1), init_sender_index(&train[0])),
        "t_X == t_c is refused, so the fall-back answers c at c's source"
    );
    assert_eq!(acc.dh, 4, "es + ss on the replay, ee + se");
    assert!(!b.present(replay), "the replay is removed");
    let replays_traced = capture
        .with_target("slither::policy")
        .iter()
        .filter(|e| e.field("event") == Some("guard_replay"))
        .count();
    assert_eq!(replays_traced, 1, "one guard_replay event");
    assert_eq!(
        b.ep.replacement_basis(a.canonical()),
        Some(Some(t_c)),
        "the replacement basis"
    );
}
