//! The first-contact responder core (`docs/spec/16-first-contact.md` FX-7,
//! FX-9(5), FX-11, FX-12(1)), tested from the chapter.
//!
//! Written from the specification, not from the code under test. The peer
//! is played here directly: the suite's step functions write its messages,
//! the first-contact framer and gate split and read its fragments, and the
//! window's mac1 key tags them. The responder's static key, its open count,
//! its KEM count and its faults come from the test identity.
//!
//! Timers, caps, lengths and counts are the chapter's literals (FX-5,
//! FX-11, CN-2 to CN-4), never the constants under test. Each test's
//! comment names the item it checks and the broken implementation it exists
//! to turn red. Plain instants: no runtime, no sleep.

use std::collections::HashSet;
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::psk::Psk;
use packtool::Packet;

use super::responder::FxResponder;
use super::test_identity::{FxOpenFault, FxTestIdentity, FxTestProvider};
use super::{End, EndReport, FxOutput, ResponderEnd};
use crate::config::Config;
use crate::core::connection::frame::Frame;
use crate::core::{ConnOutput, Connection, Role, Transmit};
use crate::first_contact::{DeferredProvider, FirstContactSteps, FirstContactSuite};
use crate::identity::kem::SoftwareKem;
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use crate::packet::first_contact::{FxContext, FxInbound, FxKind, FxRole, classify_fx, frame_fx};
use crate::packet::fragment::chunk_offset;
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::mac::FxMac1Key;
use crate::packet::{DataHeader, HandshakeSteps, Inbound, KemChannel, SessionKeys};
use crate::testutil::Capture;
use crate::testutil::kem::KemCounter;

// ═══════════════════════════════════════════════════════════════════════
// The two parameter sets
// ═══════════════════════════════════════════════════════════════════════

mod pq768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod pq1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx768 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx1024 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}

/// One parameter set: the KEM suite whose static key the responder holds,
/// the first-contact suite over the same set, and FX-5's numbers for it,
/// written out.
trait Pair {
    /// The ordinary KEM suite of the identity (FX-10(1)).
    type S: KemHandshake<Kem: SoftwareKem> + HandshakeSteps<FxTestProvider>;
    /// The first-contact suite over the same parameter set.
    type F: FirstContactSuite<Kem = <Self::S as KemChannel>::Kem>
        + FirstContactSteps<FxTestProvider>
        + FirstContactSteps<DeferredProvider<FxTestProvider>>;
    /// Messages 1 to 4, in bytes (FX-3(4), FX-5(1)).
    const MSG: [usize; 4];
    /// Fragments of messages 1 to 4 (FX-5(1)).
    const COUNT: [usize; 4];
    /// FX1_FRAG datagram lengths by `frag_index` (FX-5(1)).
    const FX1_LENS: &'static [usize];
    /// FX2_FRAG datagram lengths by `frag_index`.
    const FX2_LENS: &'static [usize];
    /// FX3_FRAG datagram lengths by `frag_index`.
    const FX3_LENS: &'static [usize];
    /// FX4_FRAG datagram lengths by `frag_index`.
    const FX4_LENS: &'static [usize];
    /// FX-9(5)'s starting `recv`: messages 1 and 3 on the wire, each
    /// fragment once.
    const CREDIT_RECV: u64;
    /// FX-9(5)'s starting `sent`: messages 2 and 4 on the wire.
    const CREDIT_SENT: u64;
}

/// ML-KEM-768.
struct P768;
/// ML-KEM-1024.
struct P1024;

impl Pair for P768 {
    type S = pq768::Suite;
    type F = fx768::Fx;
    const MSG: [usize; 4] = [1200, 2304, 2320, 1120];
    const COUNT: [usize; 4] = [2, 2, 2, 1];
    const FX1_LENS: &'static [usize] = &[623, 623];
    const FX2_LENS: &'static [usize] = &[1179, 1179];
    const FX3_LENS: &'static [usize] = &[1187, 1187];
    const FX4_LENS: &'static [usize] = &[1147];
    const CREDIT_RECV: u64 = 3620;
    const CREDIT_SENT: u64 = 3505;
}

impl Pair for P1024 {
    type S = pq1024::Suite;
    type F = fx1024::Fx;
    const MSG: [usize; 4] = [1584, 3168, 3184, 1600];
    const COUNT: [usize; 4] = [2, 3, 3, 2];
    const FX1_LENS: &'static [usize] = &[815, 815];
    const FX2_LENS: &'static [usize] = &[1083, 1083, 1083];
    const FX3_LENS: &'static [usize] = &[1089, 1088, 1088];
    const FX4_LENS: &'static [usize] = &[827, 827];
    const CREDIT_RECV: u64 = 4895;
    const CREDIT_SENT: u64 = 4903;
}

type Id<P> = FxTestIdentity<<P as Pair>::S>;
type Resp<P> = FxResponder<<P as Pair>::F, Shared<<P as Pair>::S>>;
type Rs<P> = <<P as Pair>::F as SessionKeys>::RemoteStatic;
/// A connection the window handed out, with the initiator's static key.
type Born<P> = (Box<Connection<<P as Pair>::F>>, Rs<P>);
type SealOf<P> = <<P as Pair>::F as SessionKeys>::Seal;
type OpenOf<P> = <<P as Pair>::F as SessionKeys>::Open;
type IniSent<P> = <<P as Pair>::F as FirstContactSteps<FxTestProvider>>::InitiatorSent;
type IniConfirming<P> = <<P as Pair>::F as FirstContactSteps<FxTestProvider>>::InitiatorConfirming;

// ═══════════════════════════════════════════════════════════════════════
// The responder's identity, shared with the test
// ═══════════════════════════════════════════════════════════════════════

/// The responder core takes its identity by value. The test keeps a second
/// handle on the same [`FxTestIdentity`], so its open count and its faults
/// stay reachable after the core is built: every call forwards.
struct Shared<S: KemHandshake<Kem: SoftwareKem>>(Rc<FxTestIdentity<S>>);

impl<S> Identity for Shared<S>
where
    S: KemHandshake<Kem: SoftwareKem> + HandshakeSteps<FxTestProvider>,
{
    type Suite = S;
    type Provider = FxTestProvider;
    type Error = FxOpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.0.public_static()
    }

    fn open(&self) -> Result<(FxTestProvider, PrivateKeyOf<Self>), FxOpenFault> {
        self.0.open()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Fixtures
// ═══════════════════════════════════════════════════════════════════════

/// The window's secret.
const SECRET: [u8; 32] = [0x5e; 32];
/// Another secret: a peer holding it fails mac1 (FX-6).
const OTHER_SECRET: [u8; 32] = [0x5f; 32];
/// The window's context (FX-2(3)).
const CONTEXT: &[u8] = b"slither responder tests";
/// A context the responder does not use: message 1 fails its AEAD
/// (FX-2(4), FX-7(2)(3)).
const OTHER_CONTEXT: &[u8] = b"slither responder tests, elsewhere";
/// The responder's static key seed.
const RESPONDER_SEED: [u8; 32] = [0xa5; 32];
/// The responder core's generator seed.
const CORE_SEED: [u8; 32] = [0x77; 32];
/// FX_WINDOW_MAX_S, the longest window (FX-11(3)), in milliseconds.
const WINDOW_MAX_MS: u64 = 120_000;
/// The most items one call may leave in the drain: a message of at most
/// three fragments, a connection and an end report fit many times over.
const POLL_BOUND: usize = 64;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn addr(host: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)),
        4_000 + u16::from(host),
    )
}

fn src_a() -> SocketAddr {
    addr(1)
}

fn src_b() -> SocketAddr {
    addr(2)
}

fn src_c() -> SocketAddr {
    addr(3)
}

fn secret() -> Psk {
    Psk::from_bytes(SECRET)
}

fn key() -> FxMac1Key {
    FxMac1Key::derive(&secret())
}

fn context() -> FxContext {
    FxContext::new(CONTEXT, &secret()).expect("the test context is valid")
}

fn prologue_of(context: &[u8]) -> Vec<u8> {
    FxContext::new(context, &secret())
        .expect("the test context is valid")
        .prologue()
}

/// A count, whatever integer type an accessor returns it in.
fn n<T: TryInto<u64>>(v: T) -> u64
where
    T::Error: Debug,
{
    v.try_into().expect("a count fits u64")
}

/// Burst 1, rate 0: one message-1 token for the window's whole life.
fn one_token() -> Config {
    Config::default().with_intro_burst(1).with_intro_rate(0)
}

fn frame(kind: FxKind, sender: u32, receiver: u32, msg: &[u8], key: &FxMac1Key) -> Vec<Vec<u8>> {
    frame_fx(kind, sender, receiver, msg, msg.len(), key)
        .expect("the framer frames a message of its own length")
}

/// A fragment whose mac1 fails: its last byte flipped.
fn bad_mac(dgram: &[u8]) -> Vec<u8> {
    let mut d = dgram.to_vec();
    if let Some(last) = d.last_mut() {
        *last ^= 0x01;
    }
    d
}

/// A fragment with the same header and a garbage chunk, whose mac1 fails.
fn garbage_bad_mac(dgram: &[u8], header_len: usize) -> Vec<u8> {
    let mut d = dgram.to_vec();
    let end = d.len() - 16;
    for b in &mut d[header_len..end] {
        *b ^= 0xa5;
    }
    bad_mac(&d)
}

// ═══════════════════════════════════════════════════════════════════════
// The drain
// ═══════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    Transmit,
    Connected,
    Ended,
}

/// Everything one or more calls left in the drain, in order.
struct Out<P: Pair> {
    tx: Vec<Transmit>,
    connected: Vec<Born<P>>,
    ended: Vec<EndReport>,
    order: Vec<Item>,
}

impl<P: Pair> Out<P> {
    fn new() -> Self {
        Self {
            tx: Vec::new(),
            connected: Vec::new(),
            ended: Vec::new(),
            order: Vec::new(),
        }
    }

    fn silent(&self) -> bool {
        self.order.is_empty()
    }

    fn merge(&mut self, other: Out<P>) {
        self.tx.extend(other.tx);
        self.connected.extend(other.connected);
        self.ended.extend(other.ended);
        self.order.extend(other.order);
    }

    fn data(&self) -> Vec<Vec<u8>> {
        self.tx.iter().map(|t| t.data.clone()).collect()
    }

    fn all_to(&self, to: SocketAddr) -> bool {
        self.tx.iter().all(|t| t.to == to)
    }
}

/// Drain to the terminal Timeout (the drain rule of the sans-io cores):
/// within [`POLL_BOUND`] items, the Timeout carries `next_deadline()`, and a
/// second poll at the terminal returns it again.
fn drain<P: Pair>(core: &mut Resp<P>) -> Out<P> {
    let mut out = Out::new();
    for _ in 0..POLL_BOUND {
        match core.poll_output() {
            FxOutput::Transmit(t) => {
                out.tx.push(t);
                out.order.push(Item::Transmit);
            }
            FxOutput::Connected {
                core: born,
                remote_static,
            } => {
                out.connected.push((born, remote_static));
                out.order.push(Item::Connected);
            }
            FxOutput::Ended(report) => {
                out.ended.push(report);
                out.order.push(Item::Ended);
            }
            FxOutput::Timeout(deadline) => {
                assert_eq!(
                    deadline,
                    core.next_deadline(),
                    "the terminal Timeout carries next_deadline()"
                );
                match core.poll_output() {
                    FxOutput::Timeout(again) => assert_eq!(again, deadline),
                    other => panic!("the drain moved after its terminal: {other:?}"),
                }
                return out;
            }
            other => panic!("a responder emitted {other:?}"),
        }
    }
    panic!("poll_output did not reach Timeout within {POLL_BOUND} items");
}

fn assert_ended<P: Pair>(out: &Out<P>, end: ResponderEnd) {
    assert_eq!(out.ended.len(), 1, "exactly one end report");
    assert_eq!(out.ended[0].end, End::Responder(end));
}

/// Expired, Unconfirmed and Connected are neither local failures nor
/// cancellations.
fn assert_plain_end<P: Pair>(out: &Out<P>, end: ResponderEnd) {
    assert_ended(out, end);
    assert!(!out.ended[0].local, "{end:?} is not a local failure");
    assert!(!out.ended[0].cancelled, "{end:?} is not a cancellation");
}

/// Drain a born connection: the bytes of every datagram it sent.
fn drain_conn<F: SessionKeys>(conn: &mut Connection<F>) -> u64 {
    let mut total = 0u64;
    for _ in 0..1_000 {
        match conn.poll_output() {
            ConnOutput::Transmit(t) => total += n(t.data.len()),
            ConnOutput::Timeout(_) => return total,
            _ => {}
        }
    }
    panic!("the born connection's drain did not terminate");
}

// ═══════════════════════════════════════════════════════════════════════
// The window under test
// ═══════════════════════════════════════════════════════════════════════

struct Window<P: Pair> {
    core: Resp<P>,
    id: Rc<Id<P>>,
    t0: Instant,
    open_for: Duration,
    config: Config,
}

impl<P: Pair> Window<P> {
    fn new(open_for: Duration, config: Config) -> Self {
        Self::seeded(open_for, config, CORE_SEED)
    }

    fn seeded(open_for: Duration, config: Config, seed: [u8; 32]) -> Self {
        let t0 = Instant::now();
        let id = Rc::new(Id::<P>::seeded(RESPONDER_SEED));
        let mut core = Resp::<P>::new(
            t0,
            Shared(Rc::clone(&id)),
            secret(),
            context(),
            open_for,
            &config,
            seed,
        );
        let first = drain::<P>(&mut core);
        assert!(first.silent(), "a new window says nothing");
        assert!(!core.is_ended());
        Self {
            core,
            id,
            t0,
            open_for,
            config,
        }
    }

    /// A 120 s window on the default configuration.
    fn standard() -> Self {
        Self::new(ms(WINDOW_MAX_MS), Config::default())
    }

    fn at(&self, offset_ms: u64) -> Instant {
        self.t0 + ms(offset_ms)
    }

    /// The window's deadline `D`.
    fn d(&self) -> Instant {
        self.t0 + self.open_for
    }

    fn counter(&self) -> KemCounter {
        self.id.counter()
    }

    fn opens(&self) -> u64 {
        self.id.opens()
    }

    fn epoch(&self) -> std::num::NonZeroU64 {
        self.config.epoch_size()
    }

    /// Deliver each datagram from `src` at `now`, draining after each.
    fn feed(&mut self, now: Instant, src: SocketAddr, dgrams: &[Vec<u8>]) -> Out<P> {
        let mut out = Out::new();
        for d in dgrams {
            self.core.handle_datagram(now, src, d);
            out.merge(drain::<P>(&mut self.core));
        }
        out
    }

    fn tick(&mut self, now: Instant) -> Out<P> {
        self.core.handle_timeout(now);
        drain::<P>(&mut self.core)
    }

    /// The peer's message 1 from `src` at `now` is answered there, and the
    /// peer reads the answer and writes its message 3.
    fn answer(&mut self, now: Instant, src: SocketAddr, peer: &mut Peer<P>) -> Out<P> {
        let out = self.feed(now, src, &peer.fx1.clone());
        assert_eq!(out.tx.len(), P::COUNT[1], "message 2 is answered");
        assert!(out.all_to(src), "message 2 goes to message 1's source");
        peer.read2(&out.tx);
        out
    }

    /// The peer's message 3 from `src` at `now` spends the window: message 4
    /// goes back to `src`.
    fn spend(&mut self, now: Instant, src: SocketAddr, peer: &Peer<P>) -> Out<P> {
        let out = self.feed(now, src, &peer.fx3);
        assert_eq!(out.tx.len(), P::COUNT[3], "message 4 is sent");
        assert!(out.all_to(src), "message 4 goes to message 3's source");
        assert!(self.core.is_spent());
        out
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The peer, played through the step functions
// ═══════════════════════════════════════════════════════════════════════

struct Peer<P: Pair> {
    id: Id<P>,
    i: u32,
    m1: Vec<u8>,
    fx1: Vec<Vec<u8>>,
    sent: Option<IniSent<P>>,
    skey: Option<PrivateKeyOf<Id<P>>>,
    r: u32,
    m2: Vec<u8>,
    m3: Vec<u8>,
    fx3: Vec<Vec<u8>>,
    confirming: Option<IniConfirming<P>>,
}

/// A genuine peer: its own static key from `seed`, index `i`, the window's
/// context and secret.
fn peer<P: Pair>(seed: u8, i: u32) -> Peer<P> {
    peer_with::<P>(seed, i, &prologue_of(CONTEXT), &secret(), &key())
}

/// A peer on `prologue` and `secret`, whose fragments are tagged under
/// `mac_key`.
fn peer_with<P: Pair>(
    seed: u8,
    i: u32,
    prologue: &[u8],
    secret: &Psk,
    mac_key: &FxMac1Key,
) -> Peer<P> {
    let id = Id::<P>::seeded([seed; 32]);
    let (provider, skey) = id.open().expect("the peer's identity opens");
    let start = <P::F as FirstContactSteps<FxTestProvider>>::initiator(provider, prologue);
    let (m1, sent) = <P::F as FirstContactSteps<FxTestProvider>>::write_msg1(start, secret)
        .expect("message 1 is written");
    assert_eq!(m1.len(), P::MSG[0]);
    let fx1 = frame(FxKind::Fx1, i, 0, &m1, mac_key);
    Peer {
        id,
        i,
        m1,
        fx1,
        sent: Some(sent),
        skey: Some(skey),
        r: 0,
        m2: Vec::new(),
        m3: Vec::new(),
        fx3: Vec::new(),
        confirming: None,
    }
}

impl<P: Pair> Peer<P> {
    /// Read message 2 from the responder's FX2_FRAGs and write message 3.
    /// Returns the responder's claimed static key.
    fn read2(&mut self, tx: &[Transmit]) -> Rs<P> {
        let data: Vec<Vec<u8>> = tx.iter().map(|t| t.data.clone()).collect();
        let (r, to_i, m2) = join::<P>(FxKind::Fx2, &data);
        assert_eq!(to_i, self.i, "message 2's receiver_index is i");
        assert_ne!(r, 0, "r is nonzero");
        let sent = self.sent.take().expect("message 2 is read once");
        let (claimed, checking) = <P::F as FirstContactSteps<FxTestProvider>>::read_msg2(sent, &m2)
            .expect("message 2 is read");
        let skey = self.skey.take().expect("the static key is used once");
        let (m3, confirming) =
            <P::F as FirstContactSteps<FxTestProvider>>::write_msg3(checking, skey)
                .expect("message 3 is written");
        assert_eq!(m3.len(), P::MSG[2]);
        self.r = r;
        self.m2 = m2;
        self.fx3 = frame(FxKind::Fx3, self.i, r, &m3, &key());
        self.m3 = m3;
        self.confirming = Some(confirming);
        claimed
    }

    /// Message 3 with one byte flipped, under a valid mac1: it passes mac1
    /// and fails the read (FX-7(5)(1)).
    fn corrupt_fx3(&self) -> Vec<Vec<u8>> {
        let mut m3 = self.m3.clone();
        let mid = m3.len() / 2;
        m3[mid] ^= 0x01;
        frame(FxKind::Fx3, self.i, self.r, &m3, &key())
    }

    /// Read message 4 from the responder's FX4_FRAGs: the proven static key
    /// and the session's two halves.
    fn read4(
        &mut self,
        data: &[Vec<u8>],
        epoch: std::num::NonZeroU64,
    ) -> (Rs<P>, SealOf<P>, OpenOf<P>) {
        let (r, to_i, m4) = join::<P>(FxKind::Fx4, data);
        assert_eq!((r, to_i), (self.r, self.i), "message 4 carries r then i");
        let confirming = self.confirming.take().expect("message 4 is read once");
        <P::F as FirstContactSteps<FxTestProvider>>::read_msg4(confirming, &m4, epoch)
            .expect("message 4 is read")
    }
}

/// Put messages 2 or 4 back together from the responder's fragments, as an
/// initiator's gate sees them: every fragment passes the gate at FX-5's
/// length and verifies under the window's key. Returns (sender_index,
/// receiver_index, message).
fn join<P: Pair>(kind: FxKind, data: &[Vec<u8>]) -> (u32, u32, Vec<u8>) {
    let (len, count, lens) = match kind {
        FxKind::Fx2 => (P::MSG[1], P::COUNT[1], P::FX2_LENS),
        FxKind::Fx4 => (P::MSG[3], P::COUNT[3], P::FX4_LENS),
        other => panic!("the responder sends no {other:?}"),
    };
    assert_eq!(data.len(), count, "{kind:?}: one datagram per fragment");
    let key = key();
    let mut msg = vec![0u8; len];
    let mut seen = vec![false; count];
    let mut indices = None;
    for d in data {
        let (header, chunk, preimage, mac1) =
            match (kind, classify_fx::<P::F>(FxRole::Initiator, d)) {
                (
                    FxKind::Fx2,
                    Some(FxInbound::Fx2 {
                        header,
                        chunk,
                        preimage,
                        mac1,
                    }),
                )
                | (
                    FxKind::Fx4,
                    Some(FxInbound::Fx4 {
                        header,
                        chunk,
                        preimage,
                        mac1,
                    }),
                ) => (header, chunk, preimage, mac1),
                (_, other) => panic!("expected an {kind:?} fragment, got {other:?}"),
            };
        assert!(key.verify(preimage, mac1), "mac1 under the window's key");
        let k = usize::from(header.frag_index);
        assert_eq!(d.len(), lens[k], "FX-5's length for fragment {k}");
        assert!(!seen[k], "fragment {k} sent twice in one message");
        seen[k] = true;
        let off = chunk_offset(len, count, k);
        msg[off..off + chunk.len()].copy_from_slice(chunk);
        let pair = (header.sender_index, header.receiver_index);
        assert!(
            indices.is_none_or(|p| p == pair),
            "every fragment carries the same indices"
        );
        indices = Some(pair);
    }
    assert!(seen.iter().all(|s| *s), "every fragment arrived");
    let (s, r) = indices.expect("at least one fragment");
    (s, r, msg)
}

/// The confirming Data packet: one PING frame sealed under the initiator's
/// session, addressed to `r` (PKT-5).
fn record<P: Pair>(seal: &mut SealOf<P>, r: u32) -> Vec<u8> {
    let counter = <P::F as SessionKeys>::next_counter(seal);
    let header = Packet::pack(&DataHeader::new(r, counter));
    let header: &[u8] = header.as_ref();
    let mut plaintext = Vec::new();
    Frame::Ping.encode(&mut plaintext);
    let mut out = vec![0u8; plaintext.len() + 16];
    let (_, written) =
        <P::F as SessionKeys>::seal(seal, header, &plaintext, &mut out).expect("the seal");
    let mut d = header.to_vec();
    d.extend_from_slice(&out[..written]);
    d
}

/// A window spent by `peer` (message 1 from `src1` at `t1`, message 3 from
/// `src3` at `t3`); returns the message 4 datagrams.
fn spent<P: Pair>(
    w: &mut Window<P>,
    peer: &mut Peer<P>,
    (src1, t1): (SocketAddr, u64),
    (src3, t3): (SocketAddr, u64),
) -> Vec<Vec<u8>> {
    let at1 = w.at(t1);
    w.answer(at1, src1, peer);
    let at3 = w.at(t3);
    w.spend(at3, src3, peer).data()
}

// ═══════════════════════════════════════════════════════════════════════
// The harness itself, proven against the landed wire layer
// ═══════════════════════════════════════════════════════════════════════

/// The harness's premise: playing both roles through the step functions,
/// the framer and the gate, with no responder core, the four messages cross
/// at FX-5's lengths, each side reads the other's static key, the
/// confirming record opens under the responder's half, and both sides hold
/// one session identifier. Broken: a harness whose framing, reassembly or
/// record would make the core's tests fail for its own reasons.
fn harness_runs_both_roles<P: Pair>() {
    let rid = Id::<P>::seeded(RESPONDER_SEED);
    let key = key();
    let mut ini = peer::<P>(0x11, 0x0101_0101);
    for (k, d) in ini.fx1.iter().enumerate() {
        assert_eq!(d.len(), P::FX1_LENS[k], "FX-5's FX1_FRAG length");
    }

    // The responder role, by hand: gate, mac1, reassembly, the four steps.
    let mut m1 = vec![0u8; P::MSG[0]];
    let mut i = 0;
    for d in &ini.fx1 {
        match classify_fx::<P::F>(FxRole::Responder, d) {
            Some(FxInbound::Fx1 {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert!(key.verify(preimage, mac1));
                i = header.sender_index;
                let off = chunk_offset(P::MSG[0], P::COUNT[0], usize::from(header.frag_index));
                m1[off..off + chunk.len()].copy_from_slice(chunk);
            }
            other => panic!("an FX1_FRAG, got {other:?}"),
        }
    }
    assert_eq!(m1, ini.m1);
    assert_eq!(i, ini.i);

    let cell = DeferredProvider::<FxTestProvider>::empty();
    let state = <P::F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::responder(
        cell.clone(),
        &prologue_of(CONTEXT),
    );
    let state = <P::F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::read_msg1(
        state,
        &m1,
        &secret(),
    )
    .expect("message 1 is read");
    let (provider, rkey) = rid.open().expect("opens");
    cell.fill(provider);
    let (m2, state) =
        <P::F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::write_msg2(state, rkey)
            .expect("message 2 is written");
    let r = 0x0202_0202;
    let fx2 = frame(FxKind::Fx2, r, i, &m2, &key);
    let tx2: Vec<Transmit> = fx2
        .iter()
        .map(|d| Transmit {
            to: src_a(),
            data: d.clone(),
        })
        .collect();
    let claimed_r = ini.read2(&tx2);
    assert_eq!(claimed_r.as_ref(), rid.public_static().as_ref());
    for (k, d) in ini.fx3.iter().enumerate() {
        assert_eq!(d.len(), P::FX3_LENS[k], "FX-5's FX3_FRAG length");
    }

    let mut m3 = vec![0u8; P::MSG[2]];
    for d in &ini.fx3 {
        match classify_fx::<P::F>(FxRole::Responder, d) {
            Some(FxInbound::Fx3 {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert!(key.verify(preimage, mac1));
                assert_eq!((header.sender_index, header.receiver_index), (i, r));
                let off = chunk_offset(P::MSG[2], P::COUNT[2], usize::from(header.frag_index));
                m3[off..off + chunk.len()].copy_from_slice(chunk);
            }
            other => panic!("an FX3_FRAG, got {other:?}"),
        }
    }
    let (claimed_i, state) =
        <P::F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::read_msg3(state, &m3)
            .expect("message 3 is read");
    assert_eq!(claimed_i.as_ref(), ini.id.public_static().as_ref());
    let epoch = Config::default().epoch_size();
    let (m4, rseal, mut ropen) =
        <P::F as FirstContactSteps<DeferredProvider<FxTestProvider>>>::write_msg4(state, epoch)
            .expect("message 4 is written");
    let fx4 = frame(FxKind::Fx4, r, i, &m4, &key);
    let (proven, mut seal, _open) = ini.read4(&fx4, epoch);
    assert_eq!(proven.as_ref(), rid.public_static().as_ref());

    let d = record::<P>(&mut seal, r);
    assert_eq!(d.len(), 31, "header 14, PING 1, tag 16");
    match classify_fx::<P::F>(FxRole::Responder, &d) {
        Some(FxInbound::Data(Inbound::Data {
            header,
            ad,
            ciphertext,
            ..
        })) => {
            assert_eq!(header.receiver_index, r);
            let mut out = vec![0u8; ciphertext.len()];
            let written =
                <P::F as SessionKeys>::open(&mut ropen, header.counter, ad, ciphertext, &mut out)
                    .expect("the confirming record opens under the responder's half");
            assert_eq!(&out[..written], &[0x01], "one PING frame");
        }
        other => panic!("a Data packet, got {other:?}"),
    }
    assert!(
        <P::F as SessionKeys>::session_id(&seal) == <P::F as SessionKeys>::session_id(&rseal),
        "one session identifier on both sides"
    );
}

#[test]
fn harness_runs_both_roles_768() {
    harness_runs_both_roles::<P768>();
}

#[test]
fn harness_runs_both_roles_1024() {
    harness_runs_both_roles::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// mac1 before anything (FX-6(4), FX-13(1))
// ═══════════════════════════════════════════════════════════════════════

/// FX-6(4), FX-13(1): a message 1 tagged under another secret changes no
/// state and costs no open and no KEM operation, even when its bytes are a
/// genuine message 1 that would open; each fragment costs one mac1
/// verification. The genuine fragments then complete and are answered.
/// Broken: a core that buffers, reads or answers before mac1.
fn mac1_invalid_message_1_changes_nothing<P: Pair>() {
    let mut w = Window::<P>::standard();
    let wrong = FxMac1Key::derive(&Psk::from_bytes(OTHER_SECRET));

    // A whole message 1 under another secret, from another peer.
    let other = peer_with::<P>(
        0x21,
        0x2121,
        &prologue_of(CONTEXT),
        &Psk::from_bytes(OTHER_SECRET),
        &wrong,
    );
    let t = w.at(1);
    let out = w.feed(t, src_a(), &other.fx1);
    assert!(out.silent());

    // A genuine message 1's bytes, tagged under the wrong key.
    let mut genuine = peer::<P>(0x22, 0x2222);
    let retagged = frame(FxKind::Fx1, genuine.i, 0, &genuine.m1, &wrong);
    let out = w.feed(t, src_a(), &retagged);
    assert!(
        out.silent(),
        "bytes that would open are not read without mac1"
    );

    assert_eq!(w.opens(), 0);
    assert_eq!(w.counter().calls(), 0);
    assert_eq!(n(w.core.attempts()), 0);
    assert_eq!(n(w.core.msg1_partials()), 0);
    assert_eq!(
        n(w.core.mac1_verifications()),
        n(2 * P::COUNT[0]),
        "one verification per fragment"
    );

    let t = w.at(2);
    w.answer(t, src_a(), &mut genuine);
    assert_eq!(n(w.core.attempts()), 1);
}

#[test]
fn mac1_invalid_message_1_changes_nothing_768() {
    mac1_invalid_message_1_changes_nothing::<P768>();
}

#[test]
fn mac1_invalid_message_1_changes_nothing_1024() {
    mac1_invalid_message_1_changes_nothing::<P1024>();
}

/// FX-6(4): a forged copy of one fragment of message 1, with the genuine
/// source, `sender_index` and `frag_index`, arriving FIRST, takes no slot in
/// the table: neither with the genuine chunk nor with a garbage chunk. The
/// genuine fragments then complete with the genuine bytes and are answered.
/// Broken: a table that buffers before mac1 (the forgery takes the slot,
/// the first copy wins, and the message never completes or completes
/// wrong).
fn forged_first_copy_of_message_1<P: Pair>() {
    for k in 0..P::COUNT[0] {
        for garbage in [false, true] {
            let mut w = Window::<P>::standard();
            let mut genuine = peer::<P>(0x31, 0x3131);
            let forged = if garbage {
                garbage_bad_mac(&genuine.fx1[k], 7)
            } else {
                bad_mac(&genuine.fx1[k])
            };
            let t = w.at(1);
            let out = w.feed(t, src_a(), &[forged]);
            assert!(out.silent());
            assert_eq!(
                n(w.core.msg1_partials()),
                0,
                "fragment {k} (garbage chunk: {garbage}) took no slot"
            );
            assert_eq!(n(w.core.attempts()), 0);
            let t = w.at(2);
            w.answer(t, src_a(), &mut genuine);
        }
    }
}

#[test]
fn forged_first_copy_of_message_1_768() {
    forged_first_copy_of_message_1::<P768>();
}

#[test]
fn forged_first_copy_of_message_1_1024() {
    forged_first_copy_of_message_1::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// The answer (FX-7(2)(5))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(2)(5), FX-5(1), FX-4(1): a complete genuine message 1 is answered
/// at its source with message 2's FX2_FRAGs at FX-5's lengths, carrying a
/// nonzero `r` then `i`; one encapsulation, one open, one half-open
/// attempt. Broken: an answer to the wrong address, the indices swapped, a
/// zero `r`, a second encapsulation or open.
fn genuine_message_1_is_answered<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x41, 0x4141_4141);
    let t = w.at(1);
    let out = w.answer(t, src_b(), &mut p);
    // join() inside answer() checked the lengths, the mac1, r != 0 and
    // receiver_index == i; the header order is checked here once more.
    for (k, t) in out.tx.iter().enumerate() {
        assert_eq!(t.data.len(), P::FX2_LENS[k]);
        assert_eq!(t.data[0], 0x09, "FX2_FRAG's type");
        assert_eq!(&t.data[2..6], &p.r.to_le_bytes(), "sender_index is r");
        assert_eq!(&t.data[6..10], &p.i.to_le_bytes(), "receiver_index is i");
    }
    assert_eq!(w.counter().encaps(), 1, "message 2's one encapsulation");
    assert_eq!(w.counter().decaps(), 0);
    assert_eq!(w.opens(), 1);
    assert_eq!(n(w.core.attempts()), 1);
    assert_eq!(n(w.core.half_open()), 1);
    assert_eq!(n(w.core.dead()), 0);
    assert_eq!(w.core.attempt_rs().to_vec(), vec![p.r]);
    assert!(w.core.attempt_holds_noise(p.r));
    assert!(w.core.attempt_holds_msg2(p.r));
    assert_eq!(n(w.core.dup_count(p.r)), 0);
    assert!(!w.core.is_spent());
}

#[test]
fn genuine_message_1_is_answered_768() {
    genuine_message_1_is_answered::<P768>();
}

#[test]
fn genuine_message_1_is_answered_1024() {
    genuine_message_1_is_answered::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Duplicates (FX-7(2)(1), FX-7(3))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(2)(1), FX-11(1): with one token for the window's life, the genuine
/// message 1 is answered; then 8 copies from another source are each
/// answered with the stored message 2 datagrams, byte for byte, at the new
/// source, taking no token, no open and no encapsulation; the 9th copy is
/// not answered. Broken: a duplicate that takes a token (the first copy
/// would find the bucket empty), that runs open and the AEAD, a cap of 9
/// or of 7, or a message 2 written again.
#[test]
fn duplicates_resend_the_stored_message_2_eight_times_768() {
    let mut w = Window::<P768>::new(ms(WINDOW_MAX_MS), one_token());
    let mut p = peer::<P768>(0x51, 0x5151);
    let t = w.at(0);
    let first = w.answer(t, src_a(), &mut p).data();
    for copy in 1..=8u64 {
        let t = w.at(copy);
        let out = w.feed(t, src_b(), &p.fx1);
        assert_eq!(out.data(), first, "copy {copy}: the stored datagrams");
        assert!(out.all_to(src_b()), "copy {copy}: to the copy's source");
        assert_eq!(n(w.core.dup_count(p.r)), copy);
    }
    let t = w.at(9);
    let out = w.feed(t, src_b(), &p.fx1);
    assert!(out.silent(), "the 9th copy is not answered");
    assert_eq!(n(w.core.dup_count(p.r)), 8);
    assert_eq!(n(w.core.attempts()), 1);
    assert_eq!(w.counter().encaps(), 1, "message 2 is written once");
    assert_eq!(w.opens(), 1);
}

/// FX-7(3), FX-11: a duplicate answer restarts the half-open deadline.
/// Answer at t, duplicate at t + 3 000: the attempt still reads a message 3
/// at t + 6 999 and is dead at t + 7 000. Broken: no restart (dead at
/// t + 4 000), or a deadline that passes one instant late.
fn a_duplicate_answer_restarts_the_half_open_deadline<P: Pair>() {
    for (at, read) in [(6_999u64, true), (7_000, false)] {
        let mut w = Window::<P>::standard();
        let mut p = peer::<P>(0x61, 0x6161);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        let t = w.at(3_000);
        let dup = w.feed(t, src_a(), &p.fx1);
        assert_eq!(dup.tx.len(), P::COUNT[1], "the duplicate is answered");
        let t = w.at(at);
        let out = w.feed(t, src_a(), &p.fx3);
        if read {
            assert_eq!(out.tx.len(), P::COUNT[3], "half-open at t + {at}: read");
            assert!(w.core.is_spent());
        } else {
            assert!(out.silent(), "dead at t + {at}: dropped");
            assert!(!w.core.is_spent());
            assert_eq!(n(w.core.dead()), 1);
            assert_eq!(n(w.core.half_open()), 0);
        }
    }
}

#[test]
fn a_duplicate_answer_restarts_the_half_open_deadline_768() {
    a_duplicate_answer_restarts_the_half_open_deadline::<P768>();
}

#[test]
fn a_duplicate_answer_restarts_the_half_open_deadline_1024() {
    a_duplicate_answer_restarts_the_half_open_deadline::<P1024>();
}

/// FX-7(3): only a SEND of message 2 restarts the half-open deadline. After
/// the 8th duplicate answer at u, a 9th copy at u + 3 000 is not answered
/// and does not restart it: the attempt reads a message 3 at u + 3 999 and
/// is dead at u + 4 000, not at u + 7 000. Broken: a restart on every
/// copy, answered or not.
fn an_unanswered_copy_does_not_restart_the_deadline<P: Pair>() {
    for (at, read) in [(3_999u64, true), (4_000, false)] {
        let mut w = Window::<P>::standard();
        let mut p = peer::<P>(0x62, 0x6262);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        for k in 1..=8u64 {
            let t = w.at(k * 1_000);
            let out = w.feed(t, src_a(), &p.fx1);
            assert_eq!(out.tx.len(), P::COUNT[1], "duplicate {k} is answered");
        }
        let u = 8_000;
        let t = w.at(u + 3_000);
        assert!(w.feed(t, src_a(), &p.fx1).silent(), "the 9th copy");
        assert_eq!(n(w.core.dup_count(p.r)), 8);
        let t = w.at(u + at);
        let out = w.feed(t, src_a(), &p.fx3);
        if read {
            assert_eq!(out.tx.len(), P::COUNT[3], "half-open at u + {at}");
        } else {
            assert!(out.silent(), "dead at u + {at}");
            assert!(!w.core.is_spent());
        }
    }
}

#[test]
fn an_unanswered_copy_does_not_restart_the_deadline_768() {
    an_unanswered_copy_does_not_restart_the_deadline::<P768>();
}

#[test]
fn an_unanswered_copy_does_not_restart_the_deadline_1024() {
    an_unanswered_copy_does_not_restart_the_deadline::<P1024>();
}

/// FX-7(2)(1), FX-7(3): a copy dropped because `D` is less than 4 000 ms
/// away does not restart the deadline either. Window of 10 000 ms; answer
/// at 0, duplicate at 3 000 (half-open to 7 000), copy at 6 500 (dropped):
/// a message 3 at 6 999 is read, at 7 000 dropped. Broken: a dropped copy
/// that restarts the deadline (half-open to `D` = 10 000).
fn a_copy_dropped_near_d_does_not_restart_the_deadline<P: Pair>() {
    for (at, read) in [(6_999u64, true), (7_000, false)] {
        let mut w = Window::<P>::new(ms(10_000), Config::default());
        let mut p = peer::<P>(0x63, 0x6363);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        let t = w.at(3_000);
        assert_eq!(w.feed(t, src_a(), &p.fx1).tx.len(), P::COUNT[1]);
        let t = w.at(6_500);
        assert!(w.feed(t, src_a(), &p.fx1).silent(), "D is 3 500 ms away");
        assert_eq!(n(w.core.dup_count(p.r)), 1);
        let t = w.at(at);
        let out = w.feed(t, src_a(), &p.fx3);
        assert_eq!(!out.silent(), read, "message 3 at {at}");
    }
}

#[test]
fn a_copy_dropped_near_d_does_not_restart_the_deadline_768() {
    a_copy_dropped_near_d_does_not_restart_the_deadline::<P768>();
}

#[test]
fn a_copy_dropped_near_d_does_not_restart_the_deadline_1024() {
    a_copy_dropped_near_d_does_not_restart_the_deadline::<P1024>();
}

/// FX-7(2)(1): a duplicate is answered when `D` is at least 4 000 ms away:
/// at `D` - 4 000 it is, at `D` - 3 999 it is not (no output, count
/// unchanged). Window of 10 000 ms; a first duplicate at 3 000 keeps the
/// attempt half-open to 7 000. Broken: a duplicate rule that ignores `D`,
/// or compares strictly.
fn duplicate_admission_by_d<P: Pair>() {
    for (at, answered) in [(6_000u64, true), (6_001, false)] {
        let mut w = Window::<P>::new(ms(10_000), Config::default());
        let mut p = peer::<P>(0x64, 0x6464);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        let t = w.at(3_000);
        assert_eq!(w.feed(t, src_a(), &p.fx1).tx.len(), P::COUNT[1]);
        let t = w.at(at);
        let out = w.feed(t, src_a(), &p.fx1);
        if answered {
            assert_eq!(out.tx.len(), P::COUNT[1], "D - now = 4 000: answered");
            assert_eq!(n(w.core.dup_count(p.r)), 2);
        } else {
            assert!(out.silent(), "D - now = 3 999: dropped");
            assert_eq!(n(w.core.dup_count(p.r)), 1);
        }
    }
}

#[test]
fn duplicate_admission_by_d_768() {
    duplicate_admission_by_d::<P768>();
}

#[test]
fn duplicate_admission_by_d_1024() {
    duplicate_admission_by_d::<P1024>();
}

/// FX-7(2)(5): message 2 is written once and never rewritten, message 4
/// is written once (FX-7(5)(2), FX-7(7)): one encapsulation over 8
/// duplicates, one more over 5 copies of message 3, every answer the same
/// bytes. Broken: an answer written afresh per copy.
fn answers_are_written_once<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x65, 0x6565);
    let t = w.at(0);
    let m2 = w.answer(t, src_a(), &mut p).data();
    for k in 1..=8u64 {
        let t = w.at(k);
        assert_eq!(w.feed(t, src_a(), &p.fx1).data(), m2);
    }
    assert_eq!(w.counter().encaps(), 1);
    let t = w.at(100);
    let m4 = w.spend(t, src_a(), &p).data();
    assert_eq!(w.counter().encaps(), 2);
    for k in 1..=5u64 {
        let t = w.at(100 + k);
        assert_eq!(
            w.feed(t, src_a(), &p.fx3).data(),
            m4,
            "copy {k} of message 3"
        );
    }
    assert_eq!(w.counter().encaps(), 2, "message 4 is written once");
    assert_eq!(w.counter().decaps(), 1, "message 3 is read once");
}

#[test]
fn answers_are_written_once_768() {
    answers_are_written_once::<P768>();
}

#[test]
fn answers_are_written_once_1024() {
    answers_are_written_once::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// The attempt cap and the deadline (FX-7(2)(2), FX-11(1))
// ═══════════════════════════════════════════════════════════════════════

/// Run `answered` distinct peers on one 120 s window: peer 0 answered at 0
/// and dead by its half-open deadline at 4 000, the others answered at
/// 2 000, peer 1's message 3 failing (a corrupted message under a valid
/// mac1) at 2 001. Returns the window at 4 000 and the peers.
fn cap_setup(answered: usize) -> (Window<P768>, Vec<Peer<P768>>) {
    let mut w = Window::<P768>::standard();
    let mut peers: Vec<Peer<P768>> = (0..answered)
        .map(|k| peer::<P768>(0x70 + k as u8, 0x7000 + k as u32))
        .collect();
    let t = w.at(0);
    w.answer(t, addr(10), &mut peers[0]);
    for (k, p) in peers.iter_mut().enumerate().skip(1) {
        let t = w.at(2_000);
        w.answer(t, addr(10 + k as u8), p);
    }
    let t = w.at(2_001);
    let bad = peers[1].corrupt_fx3();
    assert!(w.feed(t, addr(11), &bad).silent());
    let t = w.at(4_000);
    assert!(w.tick(t).silent());
    assert_eq!(
        n(w.core.dead()),
        2,
        "one by expiry, one by a failed message 3"
    );
    assert_eq!(n(w.core.half_open()), n(answered - 2));
    (w, peers)
}

/// FX-7(2)(2), FX-7(3), FX-11(1): the attempt cap counts dead attempts and
/// never refunds them. With 8 answered, two of them dead, a 9th distinct
/// valid message 1 is dropped: no output, no open, no KEM operation. The
/// control: with 7 answered (two dead), the 8th distinct one is answered.
/// Broken: a cap that counts only half-open attempts, or refunds dead
/// ones (the 9th answered).
#[test]
fn the_attempt_cap_counts_dead_attempts_768() {
    let (mut w, _peers) = cap_setup(8);
    assert_eq!(n(w.core.attempts()), 8);
    let (opens, calls) = (w.opens(), w.counter().calls());
    let ninth = peer::<P768>(0x7f, 0x7fff);
    let t = w.at(4_001);
    assert!(
        w.feed(t, addr(30), &ninth.fx1).silent(),
        "the 9th is dropped"
    );
    assert_eq!(w.opens(), opens);
    assert_eq!(w.counter().calls(), calls);
    assert_eq!(n(w.core.attempts()), 8);

    let (mut w, _peers) = cap_setup(7);
    assert_eq!(n(w.core.attempts()), 7);
    let mut eighth = peer::<P768>(0x7f, 0x7fff);
    let t = w.at(4_001);
    w.answer(t, addr(30), &mut eighth);
    assert_eq!(n(w.core.attempts()), 8);
}

/// FX-7(2)(2): a new message 1 is answered when `D` is at least 4 000 ms
/// away: at `D` - 4 000 it is; at `D` - 3 999 it is dropped before the
/// AEAD, with no open and no KEM operation. Broken: a deadline check that
/// is missing, strict, or placed after the read.
fn deadline_admission_of_message_1<P: Pair>() {
    let mut w = Window::<P>::new(ms(10_000), Config::default());
    let mut p = peer::<P>(0x81, 0x8181);
    let t = w.at(6_000);
    w.answer(t, src_a(), &mut p);

    let mut w = Window::<P>::new(ms(10_000), Config::default());
    let p = peer::<P>(0x81, 0x8181);
    let t = w.at(6_001);
    assert!(w.feed(t, src_a(), &p.fx1).silent());
    assert_eq!(w.opens(), 0);
    assert_eq!(w.counter().calls(), 0);
    assert_eq!(n(w.core.attempts()), 0);
    assert_eq!(n(w.core.remembered_failed()), 0, "not a failed message 1");
}

#[test]
fn deadline_admission_of_message_1_768() {
    deadline_admission_of_message_1::<P768>();
}

#[test]
fn deadline_admission_of_message_1_1024() {
    deadline_admission_of_message_1::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// AEAD failures (FX-7(2)(3), FX-7(13))
// ═══════════════════════════════════════════════════════════════════════

fn policy_warnings(capture: &Capture) -> Vec<crate::testutil::CapturedEvent> {
    capture
        .with_target("slither::policy")
        .into_iter()
        .filter(|e| e.level == "WARN")
        .collect()
}

/// FX-7(2)(3), FX-7(13), FX-11(1): a message 1 that passes mac1 and fails
/// its AEAD (another context) records no attempt, spends nothing, opens
/// nothing and makes no KEM operation; it is remembered, so its exact copy
/// stops at the duplicate check; three different failures log exactly one
/// warning on slither::policy. At most 8 are remembered: after 9 distinct
/// failures the count is 8, and the copy of the 9th, processed afresh,
/// logs no second warning. The failures took nothing: a genuine message 1
/// is still answered. Broken: an open before the AEAD, a failure that is
/// recorded or spent, an unbounded memory, a warning per failure.
fn aead_failures<P: Pair>() {
    let capture = Capture::install();
    let mut w = Window::<P>::standard();
    let elsewhere = prologue_of(OTHER_CONTEXT);
    let failing: Vec<Peer<P>> = (0..9u8)
        .map(|k| {
            peer_with::<P>(
                0x90 + k,
                0x9000 + u32::from(k),
                &elsewhere,
                &secret(),
                &key(),
            )
        })
        .collect();

    let t = w.at(1);
    assert!(w.feed(t, src_a(), &failing[0].fx1).silent());
    assert_eq!(n(w.core.attempts()), 0);
    assert_eq!(n(w.core.remembered_failed()), 1);
    assert!(!w.core.is_spent() && !w.core.is_ended());
    assert_eq!(w.opens(), 0);
    assert_eq!(w.counter().calls(), 0);

    let t = w.at(2);
    assert!(
        w.feed(t, src_b(), &failing[0].fx1).silent(),
        "its exact copy"
    );
    assert_eq!(
        n(w.core.remembered_failed()),
        1,
        "stopped at the duplicate check"
    );
    assert_eq!(w.opens(), 0);

    for p in &failing[1..3] {
        let t = w.at(3);
        assert!(w.feed(t, src_a(), &p.fx1).silent());
    }
    let warned = policy_warnings(&capture);
    assert_eq!(warned.len(), 1, "one warning per window: {warned:?}");
    assert_eq!(
        warned[0].field("event"),
        Some("first_contact_msg1_rejected")
    );

    for p in &failing[3..] {
        let t = w.at(4);
        assert!(w.feed(t, src_a(), &p.fx1).silent());
    }
    assert_eq!(n(w.core.remembered_failed()), 8, "at most 8 remembered");
    let t = w.at(5);
    assert!(w.feed(t, src_c(), &failing[8].fx1).silent());
    assert_eq!(n(w.core.remembered_failed()), 8);
    assert_eq!(policy_warnings(&capture).len(), 1, "still one warning");
    assert_eq!(n(w.core.attempts()), 0);
    assert_eq!(w.opens(), 0);
    assert_eq!(w.counter().calls(), 0);

    let mut genuine = peer::<P>(0x9f, 0x9fff);
    let t = w.at(6);
    w.answer(t, src_a(), &mut genuine);
}

#[test]
fn aead_failures_768() {
    aead_failures::<P768>();
}

#[test]
fn aead_failures_1024() {
    aead_failures::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// The rate limit (FX-7(2)(4))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(2)(4), one token for the window's life: (a) the first valid
/// message 1 is answered, a second distinct valid one is dropped with no
/// attempt and not remembered, one open in all; (b) on a fresh window a
/// failing message 1 first, then the genuine one is answered: a failure
/// takes no token; (c) with a refill, the copy of a dropped message 1 is
/// processed afresh and answered. Broken: a token taken before the AEAD, a
/// dropped message remembered as failed, an open before the token.
fn the_rate_limit<P: Pair>() {
    // (a)
    let mut w = Window::<P>::new(ms(WINDOW_MAX_MS), one_token());
    let mut first = peer::<P>(0xa1, 0xa1a1);
    let second = peer::<P>(0xa2, 0xa2a2);
    let t = w.at(0);
    w.answer(t, src_a(), &mut first);
    let t = w.at(1);
    assert!(w.feed(t, src_b(), &second.fx1).silent());
    assert_eq!(n(w.core.attempts()), 1);
    assert_eq!(
        n(w.core.remembered_failed()),
        0,
        "a dropped message 1 is not failed"
    );
    assert_eq!(w.opens(), 1);
    assert_eq!(w.counter().encaps(), 1);

    // (b)
    let mut w = Window::<P>::new(ms(WINDOW_MAX_MS), one_token());
    let failing = peer_with::<P>(0xa3, 0xa3a3, &prologue_of(OTHER_CONTEXT), &secret(), &key());
    let mut genuine = peer::<P>(0xa4, 0xa4a4);
    let t = w.at(0);
    assert!(w.feed(t, src_a(), &failing.fx1).silent());
    let t = w.at(1);
    w.answer(t, src_a(), &mut genuine);

    // (c) burst 1, one token per second.
    let config = Config::default().with_intro_burst(1).with_intro_rate(1);
    let mut w = Window::<P>::new(ms(WINDOW_MAX_MS), config);
    let mut first = peer::<P>(0xa5, 0xa5a5);
    let mut second = peer::<P>(0xa6, 0xa6a6);
    let t = w.at(0);
    w.answer(t, src_a(), &mut first);
    let t = w.at(1);
    assert!(
        w.feed(t, src_b(), &second.fx1).silent(),
        "the bucket is empty"
    );
    let t = w.at(2_000);
    w.answer(t, src_b(), &mut second);
    assert_eq!(n(w.core.attempts()), 2);
}

#[test]
fn the_rate_limit_768() {
    the_rate_limit::<P768>();
}

#[test]
fn the_rate_limit_1024() {
    the_rate_limit::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Local failures at the answer (FX-7(15))
// ═══════════════════════════════════════════════════════════════════════

fn local_failures(capture: &Capture, step: &str) -> usize {
    capture
        .with_target("slither::io")
        .into_iter()
        .filter(|e| {
            e.field("event") == Some("first_contact_local_failure") && e.field("step") == Some(step)
        })
        .count()
}

#[derive(Debug, Clone, Copy)]
enum Fault {
    Encaps,
    Open,
}

/// FX-7(15), FX-7(2)(4)-(5): a local failure at the answer (an
/// encapsulation fault in message 2, or the identity failing to open)
/// drops `m` with no attempt recorded and without remembering it, logs no
/// policy warning, reports itself on slither::io, and leaves the token
/// spent: with one token the copy of `m` is dropped at the rate limit (no
/// answer, no encapsulation, no open), with two it is answered. opens()
/// counts the failed open. Broken: a refunded token (the copy answered
/// with one token), `m` remembered as failed (the copy never answered).
fn local_failure_at_the_answer<P: Pair>(fault: Fault, burst: u32) {
    let capture = Capture::install();
    let config = Config::default().with_intro_burst(burst).with_intro_rate(0);
    let mut w = Window::<P>::new(ms(WINDOW_MAX_MS), config);
    let mut p = peer::<P>(0xb1, 0xb1b1);
    match fault {
        Fault::Encaps => w.counter().fail_next_encaps(1),
        Fault::Open => w.id.fail_next_opens(1),
    }
    let t = w.at(0);
    assert!(w.feed(t, src_a(), &p.fx1).silent(), "{fault:?}: no answer");
    assert_eq!(n(w.core.attempts()), 0);
    assert_eq!(n(w.core.remembered_failed()), 0);
    assert!(
        policy_warnings(&capture).is_empty(),
        "a local failure is not warned"
    );
    let step = match fault {
        Fault::Encaps => "write_msg2",
        Fault::Open => "open",
    };
    assert_eq!(local_failures(&capture, step), 1, "reported on slither::io");
    assert_eq!(w.opens(), 1, "{fault:?}: one open, failed or not");
    let encaps = w.counter().encaps();

    let t = w.at(1);
    if burst == 1 {
        assert!(
            w.feed(t, src_a(), &p.fx1).silent(),
            "the token stayed spent"
        );
        assert_eq!(w.counter().encaps(), encaps, "no encapsulation");
        assert_eq!(w.opens(), 1, "no open");
        assert_eq!(n(w.core.attempts()), 0);
    } else {
        w.answer(t, src_a(), &mut p);
        assert_eq!(w.opens(), 2);
        assert_eq!(n(w.core.attempts()), 1);
    }
}

#[test]
fn an_encapsulation_fault_at_the_answer_keeps_the_token_spent_768() {
    local_failure_at_the_answer::<P768>(Fault::Encaps, 1);
}

#[test]
fn an_encapsulation_fault_at_the_answer_keeps_the_token_spent_1024() {
    local_failure_at_the_answer::<P1024>(Fault::Encaps, 1);
}

#[test]
fn after_an_encapsulation_fault_a_second_token_answers_the_copy_768() {
    local_failure_at_the_answer::<P768>(Fault::Encaps, 2);
}

#[test]
fn after_an_encapsulation_fault_a_second_token_answers_the_copy_1024() {
    local_failure_at_the_answer::<P1024>(Fault::Encaps, 2);
}

#[test]
fn an_open_fault_at_the_answer_keeps_the_token_spent_768() {
    local_failure_at_the_answer::<P768>(Fault::Open, 1);
}

#[test]
fn an_open_fault_at_the_answer_keeps_the_token_spent_1024() {
    local_failure_at_the_answer::<P1024>(Fault::Open, 1);
}

#[test]
fn after_an_open_fault_a_second_token_answers_the_copy_768() {
    local_failure_at_the_answer::<P768>(Fault::Open, 2);
}

#[test]
fn after_an_open_fault_a_second_token_answers_the_copy_1024() {
    local_failure_at_the_answer::<P1024>(Fault::Open, 2);
}

// ═══════════════════════════════════════════════════════════════════════
// Message 3 (FX-7(4), FX-7(5))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(4): message 3's fragments are grouped by (source address,
/// `receiver_index`): the genuine fragments from A but the last, plus a
/// copy of the last from B, complete nothing; A's last completes A's, and
/// message 4 goes to A. Broken: grouping by `receiver_index` alone (the
/// message completes at B, message 4 to B).
fn message_3_is_grouped_by_source<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xc1, 0xc1c1);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    let (last, rest) = p.fx3.split_last().expect("fragments");
    let t = w.at(10);
    assert!(w.feed(t, src_a(), rest).silent());
    assert!(
        w.feed(t, src_b(), std::slice::from_ref(last)).silent(),
        "nothing completes at B"
    );
    assert_eq!(n(w.core.msg3_partials(p.r)), 2, "one partial per source");
    assert!(!w.core.is_spent());
    let out = w.feed(t, src_a(), std::slice::from_ref(last));
    assert_eq!(out.tx.len(), P::COUNT[3]);
    assert!(out.all_to(src_a()), "the answer goes to A");
}

#[test]
fn message_3_is_grouped_by_source_768() {
    message_3_is_grouped_by_source::<P768>();
}

#[test]
fn message_3_is_grouped_by_source_1024() {
    message_3_is_grouped_by_source::<P1024>();
}

/// FX-7(4): an FX3_FRAG whose `receiver_index` is a half-open attempt's `r`
/// but whose `sender_index` is not its `i` is dropped before it is
/// buffered; so is one whose `receiver_index` names no attempt. Broken: a
/// check of `receiver_index` alone.
fn message_3_needs_both_indices<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xc2, 0xc2c2);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    let wrong_sender = frame(FxKind::Fx3, p.i ^ 0x8000_0000, p.r, &p.m3, &key());
    let wrong_receiver = frame(FxKind::Fx3, p.i, p.r ^ 0x8000_0000, &p.m3, &key());
    let t = w.at(10);
    assert!(w.feed(t, src_a(), &wrong_sender).silent());
    assert_eq!(n(w.core.msg3_partials(p.r)), 0);
    assert!(w.feed(t, src_a(), &wrong_receiver).silent());
    assert_eq!(n(w.core.msg3_partials(p.r)), 0);
    assert!(!w.core.is_spent());
    assert_eq!(n(w.core.half_open()), 1, "the attempt is untouched");
}

#[test]
fn message_3_needs_both_indices_768() {
    message_3_needs_both_indices::<P768>();
}

#[test]
fn message_3_needs_both_indices_1024() {
    message_3_needs_both_indices::<P1024>();
}

/// FX-6(4) on message 3, three fragments: a forged copy of fragment k with
/// the genuine source and indices, arriving first, takes no slot, with the
/// genuine chunk or a garbage one; the genuine fragments then complete
/// message 3, the window spends and message 4 goes out. Broken: a message-3
/// table that buffers before mac1.
#[test]
fn forged_first_copy_of_message_3_1024() {
    for k in 0..3 {
        for garbage in [false, true] {
            let mut w = Window::<P1024>::standard();
            let mut p = peer::<P1024>(0xc3, 0xc3c3);
            let t = w.at(0);
            w.answer(t, src_a(), &mut p);
            let forged = if garbage {
                garbage_bad_mac(&p.fx3[k], 11)
            } else {
                bad_mac(&p.fx3[k])
            };
            let t = w.at(10);
            assert!(w.feed(t, src_a(), &[forged]).silent());
            assert_eq!(
                n(w.core.msg3_partials(p.r)),
                0,
                "fragment {k} (garbage chunk: {garbage}) took no slot"
            );
            let t = w.at(11);
            w.spend(t, src_a(), &p);
        }
    }
}

/// FX-7(5)(1), FX-7(3), FX-12(1): a message 3 that fails (a decapsulation
/// fault on the responder's static key, or a corrupted message under a
/// valid mac1) kills its attempt: its Noise state, message 2 and message-3
/// partials go; nothing is spent and the window stays open; a copy of that
/// attempt's message 1 is dropped, since it is no longer half-open; a fresh
/// message 1 is answered. Broken: a failed message 3 that spends the
/// window, ends it, or leaves the attempt half-open.
fn a_failed_message_3_kills_only_its_attempt<P: Pair>(decaps_fault: bool) {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xd1, 0xd1d1);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    // A partial of the genuine message 3 from elsewhere, so the table holds
    // something to discard.
    let t = w.at(5);
    assert!(w.feed(t, src_c(), &p.fx3[..1]).silent());
    assert_eq!(n(w.core.msg3_partials(p.r)), 1);

    let t = w.at(10);
    let out = if decaps_fault {
        w.counter().fail_next_decaps(1);
        w.feed(t, src_a(), &p.fx3)
    } else {
        let bad = p.corrupt_fx3();
        w.feed(t, src_a(), &bad)
    };
    assert!(out.silent(), "no message 4");
    assert!(!w.core.is_spent());
    assert!(!w.core.is_ended());
    assert_eq!(n(w.core.dead()), 1);
    assert_eq!(n(w.core.half_open()), 0);
    assert!(!w.core.attempt_holds_noise(p.r));
    assert!(!w.core.attempt_holds_msg2(p.r));
    assert_eq!(n(w.core.msg3_partials(p.r)), 0);
    assert!(w.core.holds_secret());
    assert!(!w.core.holds_session_keys());

    let t = w.at(20);
    assert!(
        w.feed(t, src_a(), &p.fx1).silent(),
        "the copy of a dead attempt's message 1"
    );
    let mut fresh = peer::<P>(0xd2, 0xd2d2);
    let t = w.at(30);
    w.answer(t, src_b(), &mut fresh);
    assert_eq!(n(w.core.attempts()), 2);
}

#[test]
fn a_decapsulation_fault_kills_only_its_attempt_768() {
    a_failed_message_3_kills_only_its_attempt::<P768>(true);
}

#[test]
fn a_decapsulation_fault_kills_only_its_attempt_1024() {
    a_failed_message_3_kills_only_its_attempt::<P1024>(true);
}

#[test]
fn a_corrupted_message_3_kills_only_its_attempt_768() {
    a_failed_message_3_kills_only_its_attempt::<P768>(false);
}

#[test]
fn a_corrupted_message_3_kills_only_its_attempt_1024() {
    a_failed_message_3_kills_only_its_attempt::<P1024>(false);
}

// ═══════════════════════════════════════════════════════════════════════
// The spend (FX-7(5)(2), FX-7(6), FX-7(7))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(5)(2), FX-7(6): a genuine message 3 spends the window in one step:
/// message 4's FX4_FRAGs at FX-5's lengths, `r` then `i`, to message 3's
/// own source, with one encapsulation; every other attempt, every
/// remembered failure and every message-1 partial is discarded; the
/// session is held, unconfirmed. Then a new valid message 1 and another
/// attempt's message 3 get nothing. Broken: message 4 to message 1's
/// source, other attempts kept alive, a spent window still answering.
fn the_spend<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut x = peer::<P>(0xe1, 0xe1e1);
    let mut y = peer::<P>(0xe2, 0xe2e2);
    let t = w.at(0);
    w.answer(t, src_a(), &mut x);
    w.answer(t, src_b(), &mut y);
    let failing = peer_with::<P>(0xe3, 0xe3e3, &prologue_of(OTHER_CONTEXT), &secret(), &key());
    assert!(w.feed(t, src_c(), &failing.fx1).silent());
    let pending = peer::<P>(0xe4, 0xe4e4);
    assert!(w.feed(t, src_c(), &pending.fx1[..1]).silent());
    assert_eq!(n(w.core.remembered_failed()), 1);
    assert_eq!(n(w.core.msg1_partials()), 1);
    let (encaps, decaps) = (w.counter().encaps(), w.counter().decaps());

    let t = w.at(100);
    let out = w.spend(t, src_c(), &x);
    for (k, d) in out.tx.iter().enumerate() {
        assert_eq!(d.data.len(), P::FX4_LENS[k]);
        assert_eq!(d.data[0], 0x0b, "FX4_FRAG's type");
    }
    let _ = join::<P>(FxKind::Fx4, &out.data());
    assert_eq!(
        w.counter().encaps(),
        encaps + 1,
        "message 4's one encapsulation"
    );
    assert_eq!(
        w.counter().decaps(),
        decaps + 1,
        "message 3's one decapsulation"
    );
    assert_eq!(n(w.core.attempts()), 1, "only the accepted attempt remains");
    for r in w.core.attempt_rs().iter().copied() {
        assert!(!w.core.attempt_holds_noise(r));
        assert!(!w.core.attempt_holds_msg2(r));
    }
    assert_eq!(n(w.core.remembered_failed()), 0);
    assert_eq!(n(w.core.msg1_partials()), 0);
    assert_eq!(n(w.core.half_open()), 0);
    assert!(w.core.holds_session_keys());
    assert!(!w.core.is_ended());

    let fresh = peer::<P>(0xe5, 0xe5e5);
    let t = w.at(110);
    assert!(
        w.feed(t, src_a(), &fresh.fx1).silent(),
        "no further message 1"
    );
    assert!(w.feed(t, src_b(), &y.fx3).silent(), "no new message 3");
    assert_eq!(w.counter().encaps(), encaps + 1);
}

#[test]
fn the_spend_768() {
    the_spend::<P768>();
}

#[test]
fn the_spend_1024() {
    the_spend::<P1024>();
}

/// FX-7(7): in a spent window every complete copy of the accepted message 3
/// is answered with the stored message 4, byte for byte, at its own
/// source, with no further encapsulation; another attempt's message 3 gets
/// nothing. Broken: a message 4 written again, sent to the first source,
/// or a stored answer given to any message 3.
fn spent_copies_of_message_3<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut x = peer::<P>(0xe6, 0xe6e6);
    let mut y = peer::<P>(0xe7, 0xe7e7);
    let t = w.at(0);
    w.answer(t, src_b(), &mut y);
    let m4 = spent::<P>(&mut w, &mut x, (src_a(), 0), (src_a(), 10));
    let encaps = w.counter().encaps();
    for (k, src) in [addr(20), addr(21), addr(22)].into_iter().enumerate() {
        let t = w.at(20 + k as u64);
        let out = w.feed(t, src, &x.fx3);
        assert_eq!(out.data(), m4, "the stored message 4");
        assert!(out.all_to(src), "at the copy's own source");
    }
    assert_eq!(w.counter().encaps(), encaps);
    let t = w.at(30);
    assert!(w.feed(t, src_b(), &y.fx3).silent());
}

#[test]
fn spent_copies_of_message_3_768() {
    spent_copies_of_message_3::<P768>();
}

#[test]
fn spent_copies_of_message_3_1024() {
    spent_copies_of_message_3::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Confirmation (FX-7(8), FX-7(9), FX-9(5))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(8), FX-9(2), SE-6(4): message 1 and message 3 from A, the
/// confirming record from C: the window yields the connection, then ends
/// "connected"; the connection is established, responder role, its peer
/// address C, unvalidated; the initiator's key is reported. Before it, a
/// record that does not open changes nothing and the window stays
/// confirmable; after it, a second record at the same counter is no second
/// confirmation. Broken: the peer address taken from message 3's or
/// message 1's source, a refused or repeated confirmation.
fn confirmation<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf1, 0xf1f1);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 10));
    let epoch = w.epoch();
    let (_proven, mut seal, _open) = p.read4(&m4, epoch);
    let good = record::<P>(&mut seal, p.r);
    assert_eq!(good.len(), 31);

    let mut torn = good.clone();
    let last = torn.len() - 1;
    torn[last] ^= 0x01;
    let t = w.at(20);
    assert!(
        w.feed(t, src_c(), &[torn]).silent(),
        "a record that does not open"
    );
    assert!(w.core.is_spent() && !w.core.is_ended());
    assert!(w.core.holds_session_keys());

    let t = w.at(30);
    let mut out = w.feed(t, src_c(), std::slice::from_ref(&good));
    assert_eq!(
        out.order,
        vec![Item::Connected, Item::Ended],
        "the connection, then the end"
    );
    assert!(
        out.tx.is_empty(),
        "the window sends nothing under the session"
    );
    assert_plain_end(&out, ResponderEnd::Connected);
    let (born, remote) = out.connected.pop().expect("one connection");
    assert_eq!(remote.as_ref(), p.id.public_static().as_ref());
    assert!(born.is_established());
    assert_eq!(born.role(), Some(Role::Responder));
    assert_eq!(born.remote_address(), Some(src_c()));
    assert!(born.amplification_budget().is_some(), "unvalidated");
    assert!(w.core.is_ended());

    let t = w.at(40);
    assert!(
        w.feed(t, src_c(), &[good]).silent(),
        "no second confirmation"
    );
}

#[test]
fn confirmation_768() {
    confirmation::<P768>();
}

#[test]
fn confirmation_1024() {
    confirmation::<P1024>();
}

#[derive(Debug, Clone, Copy)]
enum Sources {
    /// Message 1, message 3 and the confirmation from A, with extra traffic.
    AllEqual,
    /// Message 1 and message 3 from A, the confirmation from C.
    ConfirmElsewhere,
    /// Message 1 from A, message 3 and the confirmation from B.
    Msg1Elsewhere,
}

/// FX-9(5), FX-5(4): the connection's starting counts. With the three
/// sources equal they are messages 1 and 3 received and messages 2 and 4
/// sent, each fragment once, whatever was resent (a duplicate answer, a
/// stored message 4, a dropped copy), plus what the connection itself then
/// received and sent; otherwise both start at 0. T is every byte the born
/// connection sent, read from its drain. Broken: counting bytes actually
/// received or sent, crediting only messages 1 and 2, comparing only two
/// of the three sources.
fn credits<P: Pair>(sources: Sources) {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf2, 0xf2f2);
    let (s1, s3, sc) = match sources {
        Sources::AllEqual => (src_a(), src_a(), src_a()),
        Sources::ConfirmElsewhere => (src_a(), src_a(), src_c()),
        Sources::Msg1Elsewhere => (src_a(), src_b(), src_b()),
    };
    let t = w.at(0);
    w.answer(t, s1, &mut p);
    if matches!(sources, Sources::AllEqual) {
        let t = w.at(10);
        assert_eq!(
            w.feed(t, s1, &p.fx1).tx.len(),
            P::COUNT[1],
            "a duplicate answer"
        );
    }
    let t = w.at(20);
    let m4 = w.spend(t, s3, &p).data();
    if matches!(sources, Sources::AllEqual) {
        let t = w.at(30);
        assert_eq!(w.feed(t, s3, &p.fx3).data(), m4, "a stored message 4");
        let t = w.at(40);
        assert!(w.feed(t, s1, &p.fx1).silent(), "a copy of message 1, spent");
    }
    let epoch = w.epoch();
    let (_proven, mut seal, _open) = p.read4(&m4, epoch);
    let d = record::<P>(&mut seal, p.r);
    let confirm_len = n(d.len());
    let t = w.at(50);
    let mut out = w.feed(t, sc, &[d]);
    let (mut born, _) = out.connected.pop().expect("the connection");
    let sent = drain_conn(&mut born);
    let expected = match sources {
        Sources::AllEqual => (P::CREDIT_SENT + sent, P::CREDIT_RECV + confirm_len),
        _ => (sent, confirm_len),
    };
    assert_eq!(born.amplification_budget(), Some(expected), "{sources:?}");
}

#[test]
fn credits_with_three_equal_sources_768() {
    credits::<P768>(Sources::AllEqual);
}

#[test]
fn credits_with_three_equal_sources_1024() {
    credits::<P1024>(Sources::AllEqual);
}

#[test]
fn no_credits_when_the_confirmation_comes_from_elsewhere_768() {
    credits::<P768>(Sources::ConfirmElsewhere);
}

#[test]
fn no_credits_when_the_confirmation_comes_from_elsewhere_1024() {
    credits::<P1024>(Sources::ConfirmElsewhere);
}

#[test]
fn no_credits_when_message_1_came_from_elsewhere_768() {
    credits::<P768>(Sources::Msg1Elsewhere);
}

#[test]
fn no_credits_when_message_1_came_from_elsewhere_1024() {
    credits::<P1024>(Sources::Msg1Elsewhere);
}

/// FX-7(6), FX-7(9), FX-11, FX-12(1): the confirmation deadline is 4 000 ms
/// after message 4's send. A record at spend + 3 999 confirms; at
/// spend + 4 000 the window has already ended "unconfirmed", nothing sent,
/// and no longer holds the session's keys, whether the lapse is seen by a
/// timeout or by the record's own arrival. Broken: a lifetime off by one
/// in either direction, a lapse that sends something or keeps the keys.
fn the_confirmation_lifetime<P: Pair>() {
    // At spend + 3 999.
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf3, 0xf3f3);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 100));
    let spend = w.at(100);
    assert_eq!(w.core.next_deadline(), Some(spend + ms(4_000)));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    assert!(w.tick(spend + ms(3_999)).silent());
    let out = w.feed(spend + ms(3_999), src_a(), &[d]);
    assert_plain_end(&out, ResponderEnd::Connected);

    // At spend + 4 000, by a timeout.
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf3, 0xf3f3);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 100));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    let out = w.tick(w.at(100) + ms(4_000));
    assert_plain_end(&out, ResponderEnd::Unconfirmed);
    assert!(out.tx.is_empty(), "nothing sent at the lapse");
    assert!(!w.core.holds_session_keys());
    let out = w.feed(w.at(100) + ms(4_000), src_a(), &[d]);
    assert!(out.silent(), "too late");

    // At spend + 4 000, seen by the record itself.
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf3, 0xf3f3);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 100));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    let out = w.feed(w.at(100) + ms(4_000), src_a(), &[d]);
    assert!(out.connected.is_empty() && out.tx.is_empty());
    assert_plain_end(&out, ResponderEnd::Unconfirmed);
    assert!(!w.core.holds_session_keys());
}

#[test]
fn the_confirmation_lifetime_768() {
    the_confirmation_lifetime::<P768>();
}

#[test]
fn the_confirmation_lifetime_1024() {
    the_confirmation_lifetime::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// The window's deadline and its close (FX-7(10), FX-7(11), FX-7(12))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(10), FX-11(5): an open window ends "expired" at `D` exactly, not at
/// `D` - 1 ms, and sends nothing; a spent window ignores `D` and is still
/// confirmable at `D` + 1 ms when its confirmation deadline is later.
/// Broken: an expiry one instant early or late, a spent window that
/// expires at `D`.
fn the_window_deadline<P: Pair>() {
    let mut w = Window::<P>::new(ms(10_000), Config::default());
    assert_eq!(w.core.next_deadline(), Some(w.d()), "D is armed");
    let d = w.d();
    assert!(w.tick(d - ms(1)).silent());
    assert!(!w.core.is_ended(), "open at D - 1 ms");
    let out = w.tick(d);
    assert_plain_end(&out, ResponderEnd::Expired);
    assert!(out.tx.is_empty());
    assert!(w.core.is_ended());

    // Spent at 3 000 in a 6 000 ms window: confirmable to 7 000.
    let mut w = Window::<P>::new(ms(6_000), Config::default());
    let mut p = peer::<P>(0xf4, 0xf4f4);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 3_000));
    let d = w.d();
    assert!(w.tick(d).silent(), "D changes nothing once spent");
    assert!(!w.core.is_ended());
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let rec = record::<P>(&mut seal, p.r);
    let out = w.feed(d + ms(1), src_a(), &[rec]);
    assert_plain_end(&out, ResponderEnd::Connected);
}

#[test]
fn the_window_deadline_768() {
    the_window_deadline::<P768>();
}

#[test]
fn the_window_deadline_1024() {
    the_window_deadline::<P1024>();
}

/// FX-7(11), FX-7(12): a close ends the window at once, silently; after it
/// FX1_FRAGs and FX3_FRAGs produce nothing and cost no mac1 verification.
/// Broken: a close that sends, or an ended window that still verifies mac1.
fn close_ends_at_once<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0xf5, 0xf5f5);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    let t = w.at(10);
    w.core.close(t);
    let out = drain::<P>(&mut w.core);
    assert_ended(&out, ResponderEnd::Closed);
    assert!(out.tx.is_empty(), "silently");
    assert!(w.core.is_ended());
    let verified = n(w.core.mac1_verifications());
    let fresh = peer::<P>(0xf6, 0xf6f6);
    let t = w.at(20);
    assert!(w.feed(t, src_a(), &fresh.fx1).silent());
    assert!(w.feed(t, src_a(), &p.fx3).silent());
    assert_eq!(
        n(w.core.mac1_verifications()),
        verified,
        "no mac1 work once ended"
    );
}

#[test]
fn close_ends_at_once_768() {
    close_ends_at_once::<P768>();
}

#[test]
fn close_ends_at_once_1024() {
    close_ends_at_once::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Erasure (FX-12(1))
// ═══════════════════════════════════════════════════════════════════════

fn assert_erased<P: Pair>(w: &Window<P>, how: &str) {
    assert!(w.core.is_ended(), "{how}: ended");
    assert!(!w.core.holds_secret(), "{how}: the secret");
    assert!(!w.core.holds_mac1_key(), "{how}: the mac1 key");
    assert!(!w.core.holds_session_keys(), "{how}: the session's keys");
    assert_eq!(n(w.core.attempts()), 0, "{how}: the attempts");
    assert!(w.core.attempt_rs().is_empty(), "{how}: no attempt left");
    assert_eq!(
        n(w.core.remembered_failed()),
        0,
        "{how}: remembered failures"
    );
    assert_eq!(n(w.core.msg1_partials()), 0, "{how}: message-1 partials");
}

/// A window with one half-open attempt, one dead attempt, one remembered
/// failure and one message-1 partial, at 5 000.
fn busy_window<P: Pair>() -> (Window<P>, Peer<P>) {
    let mut w = Window::<P>::standard();
    let mut dead = peer::<P>(0x01, 0x0101);
    let t = w.at(0);
    w.answer(t, src_a(), &mut dead);
    let mut live = peer::<P>(0x02, 0x0202);
    let t = w.at(4_500);
    w.answer(t, src_b(), &mut live);
    let failing = peer_with::<P>(0x03, 0x0303, &prologue_of(OTHER_CONTEXT), &secret(), &key());
    assert!(w.feed(t, src_c(), &failing.fx1).silent());
    let pending = peer::<P>(0x04, 0x0404);
    assert!(w.feed(t, src_c(), &pending.fx1[..1]).silent());
    let t = w.at(5_000);
    assert!(w.tick(t).silent());
    assert_eq!(n(w.core.dead()), 1);
    assert_eq!(n(w.core.half_open()), 1);
    assert!(
        !w.core.attempt_holds_noise(dead.r),
        "a dead attempt's Noise state"
    );
    assert!(
        !w.core.attempt_holds_msg2(dead.r),
        "a dead attempt's message 2"
    );
    assert!(w.core.attempt_holds_noise(live.r));
    assert!(w.core.attempt_holds_msg2(live.r));
    assert_eq!(n(w.core.remembered_failed()), 1);
    assert_eq!(n(w.core.msg1_partials()), 1);
    (w, live)
}

/// FX-12(1): before any end the window holds its secret and its mac1 key
/// and no session; at the spend the secret goes (it MAY), the mac1 key
/// and the unconfirmed session stay; after every end (expired,
/// unconfirmed, closed, connected) the secret, the mac1 key, the
/// session's keys, every attempt, remembered failure and partial are
/// gone, and a dead attempt never held its Noise state or message 2.
/// Broken: an end that keeps any of them, or accessors that always answer
/// false (the holding side is checked first).
fn erasure_on_every_end<P: Pair>() {
    // Expired, with every kind of state.
    let (mut w, _live) = busy_window::<P>();
    assert!(w.core.holds_secret());
    assert!(w.core.holds_mac1_key());
    assert!(!w.core.holds_session_keys());
    let d = w.d();
    assert_plain_end(&w.tick(d), ResponderEnd::Expired);
    assert_erased(&w, "expired");

    // Closed, with every kind of state.
    let (mut w, _live) = busy_window::<P>();
    let t = w.at(5_001);
    w.core.close(t);
    assert_ended(&drain::<P>(&mut w.core), ResponderEnd::Closed);
    assert_erased(&w, "closed");

    // Spent, then unconfirmed.
    let (mut w, mut live) = busy_window::<P>();
    let t = w.at(5_001);
    let m4 = w.spend(t, src_b(), &live).data();
    assert!(!w.core.holds_secret(), "spent: the secret is erased");
    assert!(w.core.holds_mac1_key(), "spent: the mac1 key stays");
    assert!(w.core.holds_session_keys(), "spent: the session is held");
    let t = w.at(9_001);
    assert_plain_end(&w.tick(t), ResponderEnd::Unconfirmed);
    assert_erased(&w, "unconfirmed");

    // Spent, then connected.
    let (mut w, mut live2) = busy_window::<P>();
    let t = w.at(5_001);
    let m4b = w.spend(t, src_b(), &live2).data();
    let (_proven, mut seal, _open) = live2.read4(&m4b, w.epoch());
    let d = record::<P>(&mut seal, live2.r);
    let t = w.at(5_002);
    assert_plain_end(&w.feed(t, src_b(), &[d]), ResponderEnd::Connected);
    assert_erased(&w, "connected");

    // The spent-then-unconfirmed peer's message 4 was well formed.
    let _ = live.read4(&m4, Config::default().epoch_size());
}

#[test]
fn erasure_on_every_end_768() {
    erasure_on_every_end::<P768>();
}

#[test]
fn erasure_on_every_end_1024() {
    erasure_on_every_end::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// The drain rule
// ═══════════════════════════════════════════════════════════════════════

/// The sans-io drain rule: after every call (construction, a datagram that
/// is answered, one that is dropped, a timeout, the spend, the
/// confirmation, a close), poll_output() reaches Timeout within a bound,
/// the Timeout carries next_deadline(), and it stays there. drain() asserts
/// all three; this test puts every entry point through it, and pins the
/// terminal of an ended window. Broken: a drain that never ends, or a
/// Timeout that disagrees with next_deadline().
fn the_drain_rule<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x0a, 0x0a0a);
    let junk = peer_with::<P>(
        0x0b,
        0x0b0b,
        &prologue_of(CONTEXT),
        &secret(),
        &FxMac1Key::derive(&Psk::from_bytes(OTHER_SECRET)),
    );
    let t = w.at(1);
    w.feed(t, src_a(), &junk.fx1);
    w.answer(t, src_a(), &mut p);
    let t = w.at(2);
    w.tick(t);
    let m4 = spent_after_answer(&mut w, &p, 3);
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    let t = w.at(4);
    w.feed(t, src_a(), &[d]);
    assert!(w.core.is_ended());
    assert_eq!(w.core.next_deadline(), None, "an ended window arms nothing");
    let t = w.at(5);
    w.core.close(t);
    assert!(
        drain::<P>(&mut w.core).silent(),
        "a close after the end says nothing"
    );
}

fn spent_after_answer<P: Pair>(w: &mut Window<P>, p: &Peer<P>, at: u64) -> Vec<Vec<u8>> {
    let t = w.at(at);
    w.spend(t, src_a(), p).data()
}

#[test]
fn the_drain_rule_768() {
    the_drain_rule::<P768>();
}

#[test]
fn the_drain_rule_1024() {
    the_drain_rule::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Partials (FX-7(1), FX-7(4), FX-11)
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(1), FX-11 (FRAG_PARTIAL_TTL 2 s): a message-1 partial whose last
/// fragment arrives 1 999 ms after its first completes; at 2 000 ms the old
/// partial is gone and the fragment starts a new one. Broken: no expiry, or
/// an expiry one instant early or late.
fn message_1_partials_age_out<P: Pair>() {
    for (at, completes) in [(1_999u64, true), (2_000, false)] {
        let mut w = Window::<P>::standard();
        let p = peer::<P>(0x15, 0x1515);
        let (last, rest) = p.fx1.split_last().expect("fragments");
        let t = w.at(100);
        assert!(w.feed(t, src_a(), rest).silent());
        let t = w.at(100 + at);
        let out = w.feed(t, src_a(), std::slice::from_ref(last));
        if completes {
            assert_eq!(out.tx.len(), P::COUNT[1], "completes at first + {at}");
            assert_eq!(n(w.core.msg1_partials()), 0);
        } else {
            assert!(out.silent(), "the partial aged out at first + {at}");
            assert_eq!(
                n(w.core.msg1_partials()),
                1,
                "the late fragment starts anew"
            );
        }
    }
}

#[test]
fn message_1_partials_age_out_768() {
    message_1_partials_age_out::<P768>();
}

#[test]
fn message_1_partials_age_out_1024() {
    message_1_partials_age_out::<P1024>();
}

/// FX-7(4), FX-11: the same for message 3, three fragments. Broken: a
/// message-3 table without expiry.
#[test]
fn message_3_partials_age_out_1024() {
    for (at, completes) in [(1_999u64, true), (2_000, false)] {
        let mut w = Window::<P1024>::standard();
        let mut p = peer::<P1024>(0x16, 0x1616);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        let t = w.at(100);
        assert!(w.feed(t, src_a(), &p.fx3[..2]).silent());
        let t = w.at(100 + at);
        let out = w.feed(t, src_a(), &p.fx3[2..]);
        if completes {
            assert_eq!(out.tx.len(), 2, "completes at first + {at}");
        } else {
            assert!(out.silent(), "aged out at first + {at}");
            assert_eq!(n(w.core.msg3_partials(p.r)), 1);
            assert!(!w.core.is_spent());
        }
    }
}

/// FX-7(1), HK-3(3): two fragments per message 1, every partial holding
/// one; a third partial from one source replaces that source's partial
/// whose last accepted fragment is oldest; the other two still complete.
/// Broken: a per-source bound that evicts the newest, or none at all.
#[test]
fn a_third_partial_from_one_source_evicts_its_oldest_768() {
    let mut w = Window::<P768>::standard();
    let mut ps: Vec<Peer<P768>> = (0..3u8)
        .map(|k| peer::<P768>(0x17 + k, 0x1700 + u32::from(k)))
        .collect();
    for (k, p) in ps.iter().enumerate() {
        let t = w.at(10 + k as u64);
        assert!(w.feed(t, src_a(), &p.fx1[..1]).silent());
    }
    assert_eq!(n(w.core.msg1_partials()), 2, "two partials per source");
    let t = w.at(20);
    for k in [1usize, 2] {
        let out = w.feed(t, src_a(), &ps[k].fx1[1..]);
        assert_eq!(out.tx.len(), 2, "partial {k} was kept and completes");
        ps[k].read2(&out.tx);
    }
    let out = w.feed(t, src_a(), &ps[0].fx1[1..]);
    assert!(out.silent(), "the oldest partial was evicted");
}

/// FX-7(4): one attempt's message-3 table filled to its bound, 16 partials
/// from distinct sources, the oldest fifteen holding two fragments and the
/// newest one: a new partial evicts the one-fragment partial, not the
/// oldest two-fragment one, which still completes. (16 is this
/// implementation's bound; the chapter asks only that there be one.)
/// Broken: eviction of the oldest regardless of fragments held.
#[test]
fn a_full_message_3_table_evicts_the_fewest_fragments_1024() {
    let mut w = Window::<P1024>::standard();
    let mut p = peer::<P1024>(0x18, 0x1818);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    for k in 0..15u8 {
        let t = w.at(10 + u64::from(k));
        assert!(w.feed(t, addr(100 + k), &p.fx3[..2]).silent());
    }
    let t = w.at(30);
    assert!(w.feed(t, addr(200), &p.fx3[..1]).silent());
    assert_eq!(n(w.core.msg3_partials(p.r)), 16);
    let t = w.at(31);
    assert!(w.feed(t, addr(201), &p.fx3[..1]).silent());
    assert_eq!(
        n(w.core.msg3_partials(p.r)),
        16,
        "the table stays at its bound"
    );
    let t = w.at(32);
    let out = w.feed(t, addr(100), &p.fx3[2..]);
    assert_eq!(out.tx.len(), 2, "the oldest two-fragment partial was kept");
    assert!(out.all_to(addr(100)));
}

/// FX-7(1): a flood of one-fragment partials with distinct sender indices
/// from distinct sources leaves exactly 16 partials, and a partial the
/// table kept (the newest) still completes when its last fragment arrives.
/// Broken: an unbounded table (more than the bound), a table that keeps
/// nothing, eviction of the newest.
fn a_flood_of_message_1_partials_is_bounded<P: Pair>() {
    let mut w = Window::<P>::standard();
    let junk = vec![0x42u8; P::MSG[0]];
    for k in 0..40u32 {
        let frags = frame(FxKind::Fx1, 0x4000 + k, 0, &junk, &key());
        let t = w.at(10 + u64::from(k));
        assert!(w.feed(t, addr(50 + k as u8), &frags[..1]).silent());
    }
    assert_eq!(n(w.core.msg1_partials()), 16);
    let mut p = peer::<P>(0x19, 0x1919);
    let t = w.at(60);
    assert!(w.feed(t, addr(120), &p.fx1[..1]).silent());
    assert_eq!(n(w.core.msg1_partials()), 16, "exactly the bound");
    let t = w.at(61);
    let out = w.feed(t, addr(120), &p.fx1[1..]);
    assert_eq!(out.tx.len(), P::COUNT[1], "the newest partial was kept");
    p.read2(&out.tx);
}

#[test]
fn a_flood_of_message_1_partials_is_bounded_768() {
    a_flood_of_message_1_partials_is_bounded::<P768>();
}

#[test]
fn a_flood_of_message_1_partials_is_bounded_1024() {
    a_flood_of_message_1_partials_is_bounded::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Completion against the deadlines (FX-11(6))
// ═══════════════════════════════════════════════════════════════════════

/// FX-11(6), FX-7(10): a message 3 whose last fragment arrives at `D` - 1 ms
/// is read and spends the window, even though `D` passes before the next
/// call; at `D` it is dropped and the window ends "expired". The attempt is
/// answered at `D` - 4 000, so its half-open deadline is `D`. Broken: a
/// spent window that expires at `D`, or a read at `D`.
#[test]
fn message_3_against_d_1024() {
    for (late, read) in [(1u64, true), (0, false)] {
        let mut w = Window::<P1024>::new(ms(10_000), Config::default());
        let mut p = peer::<P1024>(0x1a, 0x1a1a);
        let t = w.at(6_000);
        w.answer(t, src_a(), &mut p);
        let d = w.d();
        assert!(w.feed(d - ms(500), src_a(), &p.fx3[..2]).silent());
        let out = w.feed(d - ms(late), src_a(), &p.fx3[2..]);
        if read {
            assert_eq!(out.tx.len(), 2, "message 4 at D - 1 ms");
            assert!(w.core.is_spent());
            assert!(w.tick(d).silent(), "D passes, the window stays spent");
            assert!(!w.core.is_ended());
        } else {
            assert!(out.tx.is_empty(), "no message 4 at D");
            assert_plain_end(&out, ResponderEnd::Expired);
        }
    }
}

/// FX-11(6), FX-7(3): the same against the half-open deadline h = answer +
/// 4 000: the last fragment at h - 1 ms is read, at h dropped and the
/// attempt is dead. Broken: a half-open deadline one instant late.
#[test]
fn message_3_against_the_half_open_deadline_1024() {
    for (late, read) in [(1u64, true), (0, false)] {
        let mut w = Window::<P1024>::standard();
        let mut p = peer::<P1024>(0x1b, 0x1b1b);
        let t = w.at(0);
        w.answer(t, src_a(), &mut p);
        let h = w.at(4_000);
        assert!(w.feed(h - ms(500), src_a(), &p.fx3[..2]).silent());
        let out = w.feed(h - ms(late), src_a(), &p.fx3[2..]);
        if read {
            assert_eq!(out.tx.len(), 2);
            assert!(w.core.is_spent());
        } else {
            assert!(out.silent());
            assert_eq!(n(w.core.dead()), 1);
            assert!(!w.core.is_spent() && !w.core.is_ended());
        }
    }
}

/// FX-7(15): a local failure writing message 4 (an encapsulation fault
/// after the read of message 3) kills the attempt and spends nothing: no
/// message 4, the window open, the secret still held. Broken: a spend
/// before message 4 is written, or a window ended by its own failure.
fn a_local_failure_writing_message_4<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x1c, 0x1c1c);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    let (last, rest) = p.fx3.split_last().expect("fragments");
    let t = w.at(10);
    assert!(w.feed(t, src_a(), rest).silent());
    // Message 3's read decapsulates only; the next encapsulation is message 4's.
    w.counter().fail_next_encaps(1);
    let out = w.feed(t, src_a(), std::slice::from_ref(last));
    assert!(out.silent(), "no message 4");
    assert_eq!(w.counter().decaps(), 1, "message 3 was read");
    assert!(!w.core.is_spent());
    assert!(!w.core.is_ended());
    assert_eq!(n(w.core.dead()), 1);
    assert!(w.core.holds_secret());
    assert!(!w.core.holds_session_keys());
}

#[test]
fn a_local_failure_writing_message_4_768() {
    a_local_failure_writing_message_4::<P768>();
}

#[test]
fn a_local_failure_writing_message_4_1024() {
    a_local_failure_writing_message_4::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Index distinctness (PKT-2, FX-7(2)(5))
// ═══════════════════════════════════════════════════════════════════════

/// PKT-2, FX-7(2)(5): over 256 core seeds, the 8 `r` a window draws are
/// nonzero and distinct, both as the core records them and as its message
/// 2s carry them. Broken: a zero `r`, or an `r` drawn without regard to
/// those already recorded (a collision is rare by chance; the seeds make
/// this a sweep).
#[test]
fn every_r_is_nonzero_and_distinct_768() {
    let peers: Vec<Peer<P768>> = (0..8u8)
        .map(|k| peer::<P768>(0x20 + k, 0x2000 + u32::from(k)))
        .collect();
    for seed in 0..=255u8 {
        let mut w = Window::<P768>::seeded(ms(WINDOW_MAX_MS), Config::default(), [seed; 32]);
        let mut on_wire = HashSet::new();
        for (k, p) in peers.iter().enumerate() {
            let t = w.at(k as u64);
            let out = w.feed(t, addr(60 + k as u8), &p.fx1);
            assert_eq!(out.tx.len(), 2, "seed {seed}: message 1 #{k} answered");
            let (r, _, _) = join::<P768>(FxKind::Fx2, &out.data());
            assert_ne!(r, 0);
            on_wire.insert(r);
        }
        let recorded: Vec<u32> = w.core.attempt_rs().to_vec();
        let distinct: HashSet<u32> = recorded.iter().copied().collect();
        assert_eq!(recorded.len(), 8, "seed {seed}");
        assert_eq!(distinct.len(), 8, "seed {seed}: no repeat");
        assert!(!distinct.contains(&0), "seed {seed}: no zero");
        assert_eq!(
            distinct, on_wire,
            "seed {seed}: the recorded r are the sent r"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The arrival table (FX-7)
// ═══════════════════════════════════════════════════════════════════════

/// FX-7's arrival table, spent column: a Data packet whose `receiver_index`
/// is not `r` is dropped with no state change (the genuine confirmation
/// still works after it), and a valid FX1_FRAG is dropped without mac1
/// work. Broken: a spent window that verifies FX1_FRAGs, or a stray Data
/// packet that disturbs the confirmation.
fn the_spent_column<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x1d, 0x1d1d);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 10));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let stray = record::<P>(&mut seal, p.r ^ 0x0100_0000);
    let t = w.at(20);
    assert!(w.feed(t, src_a(), &[stray]).silent());
    assert!(w.core.is_spent() && !w.core.is_ended());
    assert!(w.core.holds_session_keys());

    let verified = n(w.core.mac1_verifications());
    let fresh = peer::<P>(0x1e, 0x1e1e);
    assert!(w.feed(t, src_a(), &fresh.fx1).silent());
    assert_eq!(
        n(w.core.mac1_verifications()),
        verified,
        "no mac1 work for FX1"
    );

    let good = record::<P>(&mut seal, p.r);
    let t = w.at(30);
    assert_plain_end(&w.feed(t, src_a(), &[good]), ResponderEnd::Connected);
}

#[test]
fn the_spent_column_768() {
    the_spent_column::<P768>();
}

#[test]
fn the_spent_column_1024() {
    the_spent_column::<P1024>();
}

// ═══════════════════════════════════════════════════════════════════════
// Further separating cases (FX-7(7), FX-7(8), FX-7(11), FX-9(5), FX-11,
// FX-12(1))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(7): in a spent window only a message 3 byte-identical to the
/// accepted one is answered. A different message 3 for the accepted
/// attempt's own (`r`, `i`), under a valid mac1, from a new source, gets
/// nothing and costs no encapsulation; a true copy from another new source
/// is still answered with the stored message 4. Broken: a spent window
/// that answers any complete message 3 reaching the accepted attempt's
/// table, without comparing its bytes.
fn a_different_message_3_for_the_accepted_attempt_is_dropped<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x21, 0x2121);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 10));
    let encaps = w.counter().encaps();
    let t = w.at(20);
    let out = w.feed(t, addr(23), &p.corrupt_fx3());
    assert!(out.silent(), "a different message 3 gets nothing");
    assert_eq!(w.counter().encaps(), encaps, "no encapsulation");
    assert!(w.core.is_spent() && !w.core.is_ended());
    let t = w.at(30);
    let out = w.feed(t, addr(24), &p.fx3);
    assert_eq!(out.data(), m4, "the true copy gets the stored message 4");
    assert!(out.all_to(addr(24)));
}

#[test]
fn a_different_message_3_for_the_accepted_attempt_is_dropped_768() {
    a_different_message_3_for_the_accepted_attempt_is_dropped::<P768>();
}

#[test]
fn a_different_message_3_for_the_accepted_attempt_is_dropped_1024() {
    a_different_message_3_for_the_accepted_attempt_is_dropped::<P1024>();
}

/// FX-9(5): the starting counts are credited only when message 1, message 3
/// and the confirming packet share one source. Message 1 and the
/// confirmation from A with message 3 from B is not that case: both counts
/// start at 0, so the budget is exactly what the born connection itself
/// sent and received. Broken: a build that compares only message 1's
/// source with the confirming source.
fn no_credits_when_message_3_came_from_elsewhere<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x22, 0x2222);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_b(), 10));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    let confirm_len = n(d.len());
    let t = w.at(20);
    let mut out = w.feed(t, src_a(), &[d]);
    assert_plain_end(&out, ResponderEnd::Connected);
    let (mut born, _) = out.connected.pop().expect("the connection");
    let sent = drain_conn(&mut born);
    assert_eq!(born.amplification_budget(), Some((sent, confirm_len)));
}

#[test]
fn no_credits_when_message_3_came_from_elsewhere_768() {
    no_credits_when_message_3_came_from_elsewhere::<P768>();
}

#[test]
fn no_credits_when_message_3_came_from_elsewhere_1024() {
    no_credits_when_message_3_came_from_elsewhere::<P1024>();
}

/// FX-7(11), FX-12(1): a spent window that is closed ends at once,
/// silently, and erases what the spend kept: the mac1 key, the unconfirmed
/// session's keys, the accepted attempt and the stored messages. Broken: a
/// close that only acts on an open window, leaving the session's keys and
/// the mac1 key held.
fn closing_a_spent_window_erases_it<P: Pair>() {
    let (mut w, live) = busy_window::<P>();
    let t = w.at(5_001);
    w.spend(t, src_b(), &live);
    assert!(w.core.holds_mac1_key() && w.core.holds_session_keys());
    let t = w.at(5_002);
    w.core.close(t);
    let out = drain::<P>(&mut w.core);
    assert_ended(&out, ResponderEnd::Closed);
    assert!(out.tx.is_empty(), "silently");
    assert_erased(&w, "spent, then closed");
}

#[test]
fn closing_a_spent_window_erases_it_768() {
    closing_a_spent_window_erases_it::<P768>();
}

#[test]
fn closing_a_spent_window_erases_it_1024() {
    closing_a_spent_window_erases_it::<P1024>();
}

/// FX-11 (`FX_CONFIRM_LIFETIME_MS`, restarted: never): neither a Data packet
/// addressed to `r` that does not open nor a copy of message 3 answered
/// with the stored message 4 moves the confirmation deadline, so the
/// window still ends "unconfirmed" 4 000 ms after the spend, not before.
/// Broken: a deadline restarted by any arrival carrying `r` (visible on the
/// wire), which lets an off-path sender keep the session's keys alive.
fn the_confirmation_deadline_is_never_restarted<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x23, 0x2323);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 100));
    let spend = w.at(100);
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let mut torn = record::<P>(&mut seal, p.r);
    let last = torn.len() - 1;
    torn[last] ^= 0x01;
    let t = spend + ms(3_000);
    assert!(w.feed(t, src_c(), &[torn]).silent(), "a record that fails");
    assert_eq!(w.feed(t, src_b(), &p.fx3).data(), m4, "a stored message 4");
    assert_eq!(w.core.next_deadline(), Some(spend + ms(4_000)));
    assert!(w.tick(spend + ms(3_999)).silent());
    assert!(!w.core.is_ended());
    let out = w.tick(spend + ms(4_000));
    assert_plain_end(&out, ResponderEnd::Unconfirmed);
    assert!(out.tx.is_empty());
    assert!(!w.core.holds_session_keys());
}

#[test]
fn the_confirmation_deadline_is_never_restarted_768() {
    the_confirmation_deadline_is_never_restarted::<P768>();
}

#[test]
fn the_confirmation_deadline_is_never_restarted_1024() {
    the_confirmation_deadline_is_never_restarted::<P1024>();
}

/// The drain rule with FX-7(3), FX-7(1), FX-7(4): `next_deadline()` is the
/// earliest armed deadline, the half-open deadline and partial expiries
/// included, so a driver wakes to erase a dead attempt or a stale partial.
/// After an answer at 0 in a 120 s window the earliest is the half-open
/// deadline at 4 000; with one message-3 fragment held from 1 000 it is
/// that partial's expiry at 3 000; in an idle window holding one message-1
/// fragment from 500 it is that partial's expiry at 2 500. Broken: a
/// `next_deadline()` that reports `D` alone, or leaves out the half-open
/// deadlines or either kind of partial.
fn next_deadline_includes_half_open_and_partials<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x24, 0x2424);
    let t = w.at(0);
    w.answer(t, src_a(), &mut p);
    assert_eq!(w.core.next_deadline(), Some(w.at(4_000)), "half-open");
    let t = w.at(1_000);
    assert!(w.feed(t, src_a(), &p.fx3[..1]).silent());
    assert_eq!(n(w.core.msg3_partials(p.r)), 1);
    assert_eq!(
        w.core.next_deadline(),
        Some(w.at(3_000)),
        "a message-3 partial"
    );

    let mut w = Window::<P>::standard();
    let lone = peer::<P>(0x25, 0x2525);
    let t = w.at(500);
    assert!(w.feed(t, src_a(), &lone.fx1[..1]).silent());
    assert_eq!(n(w.core.msg1_partials()), 1);
    assert_eq!(
        w.core.next_deadline(),
        Some(w.at(2_500)),
        "a message-1 partial"
    );
}

#[test]
fn next_deadline_includes_half_open_and_partials_768() {
    next_deadline_includes_half_open_and_partials::<P768>();
}

#[test]
fn next_deadline_includes_half_open_and_partials_1024() {
    next_deadline_includes_half_open_and_partials::<P1024>();
}

/// FX-7(8): the connection is anchored at the confirming packet's source.
/// With message 1 and message 3 from A and the confirmation from C, the
/// born connection's address is C from the start: processing the
/// confirming packet moves it nowhere (no address-moved event). Broken: an
/// anchor taken from message 3's or message 1's source, which the born
/// connection would then leave for C as a roam.
fn the_connection_is_anchored_at_the_confirming_source<P: Pair>() {
    let mut w = Window::<P>::standard();
    let mut p = peer::<P>(0x26, 0x2626);
    let m4 = spent::<P>(&mut w, &mut p, (src_a(), 0), (src_a(), 10));
    let (_proven, mut seal, _open) = p.read4(&m4, w.epoch());
    let d = record::<P>(&mut seal, p.r);
    let t = w.at(20);
    let mut out = w.feed(t, src_c(), &[d]);
    assert_plain_end(&out, ResponderEnd::Connected);
    let (mut born, _) = out.connected.pop().expect("the connection");
    assert_eq!(born.remote_address(), Some(src_c()));
    let mut events = Vec::new();
    for _ in 0..1_000 {
        match born.poll_output() {
            ConnOutput::Event(e) => events.push(e),
            ConnOutput::Timeout(_) => break,
            _ => {}
        }
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, crate::core::ConnEvent::AddressMoved { .. })),
        "no move: the anchor is already the confirming source, got {events:?}"
    );
}

#[test]
fn the_connection_is_anchored_at_the_confirming_source_768() {
    the_connection_is_anchored_at_the_confirming_source::<P768>();
}

#[test]
fn the_connection_is_anchored_at_the_confirming_source_1024() {
    the_connection_is_anchored_at_the_confirming_source::<P1024>();
}

/// FX-7(2)(1), FX-7(2)(4): a duplicate answer takes no token. With burst 2
/// and rate 0, one genuine message 1 answered and then eight duplicate
/// answers leave the second token for a distinct genuine message 1, which
/// is answered. Broken: a duplicate answer that charges the bucket.
fn duplicate_answers_leave_the_bucket_alone<P: Pair>() {
    let config = Config::default().with_intro_burst(2).with_intro_rate(0);
    let mut w = Window::<P>::new(ms(WINDOW_MAX_MS), config);
    let mut x = peer::<P>(0x27, 0x2727);
    let t = w.at(0);
    w.answer(t, src_a(), &mut x);
    for k in 0..8u64 {
        let t = w.at(10 + k);
        assert_eq!(
            w.feed(t, src_b(), &x.fx1).tx.len(),
            P::COUNT[1],
            "duplicate answer {k}"
        );
    }
    assert_eq!(n(w.core.dup_count(x.r)), 8);
    let mut y = peer::<P>(0x28, 0x2828);
    let t = w.at(100);
    w.answer(t, src_c(), &mut y);
    assert_eq!(n(w.core.attempts()), 2);
}

#[test]
fn duplicate_answers_leave_the_bucket_alone_768() {
    duplicate_answers_leave_the_bucket_alone::<P768>();
}

#[test]
fn duplicate_answers_leave_the_bucket_alone_1024() {
    duplicate_answers_leave_the_bucket_alone::<P1024>();
}
