//! The re-home walk at the KEM final verb (ruling 295): an older checked
//! chain's answer goes to the newest admitted UNREAD message 1 from the
//! chain's source key that claims the same static, and to nothing else.
//!
//! Acceptance tests written apart from the code they test, from the
//! rulings and the slice's build contract alone.
//!
//! What is pinned, from ruling 295: a candidate is admitted only if its
//! claimed static equals the static the inspected chain claimed, its
//! `complete()` succeeds (on pqIKpsk1 with the PSK selected for that
//! claim) and the timestamp guard admits its claimed timestamp; candidates
//! are walked newest first and the walk stops at the first admitted one,
//! for which message 2 is written; each candidate costs one decapsulation,
//! and a call spends at most four; a forger who parks a later message 1 claiming
//! the same static wins the message 2, and the genuine initiator recovers
//! with its next attempt; every deferred action (the guard write, the
//! guard pin, the replacement of a connection to that static and the
//! cancel of our pending dial to it) fires at the candidate's
//! confirmation.
//!
//! Not ruling text, and pinned here as working calls of the slice: that
//! the candidates are the UNREAD entries newer than the chain by park
//! order, that the bound of four is a fixed limit rather than the
//! per-source cap, that a candidate claiming another static is left
//! parked, and that no floor is taken over the chain's own timestamp.
//!
//! **Exhaustion.** Ruling 295 item 4 is built as recorded: candidates
//! examined and none admitted answers `AcceptError::Stale` and marks
//! nothing. Every leg that reaches it asserts the decided part first (what
//! was decapsulated, each candidate's fate, nothing answered to a
//! candidate) in forms that hold under either exhaustion outcome, and then
//! calls [`exhaustion_outcome_as_recorded`], the one block that a later
//! ruling adopting a fall-back on the KEM suites would change. The legs
//! that end on our own provider's fault call [`local_outcome`] instead.
//! The forger test's PSK-less leg is the exception by construction: from
//! its call on, the whole rest of the leg depends on the outcome, and it
//! says so inline.
//!
//! # How they drive
//!
//! Real core endpoints, by hand, on explicit instants (`t0` plus a literal
//! `Duration`, or a deadline a core announced): nothing sleeps and the
//! cores never read a clock. The initiator side is driven through the seam
//! (`HandshakeSteps::write_msg1`, `frame_init_frags`, `read_msg2`, the
//! seam's `seal`), except in the forger test, where a real dialling
//! endpoint retries. The test is the wire: loss, duplication, reordering
//! and forgery are its delivery choices.
//!
//! Every body runs on ML-KEM-768 (ChaCha20-Poly1305, BLAKE2b, no PSK) and
//! on ML-KEM-1024 (AES-256-GCM, SHA-512, PSK `K = [7; 32]`, the other PSK
//! `K' = [8; 32]`), except the legs whose question only exists with a PSK.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use hiss::psk::Psk;
use packtool::Packet;

use crate::config::Config;
use crate::constants;
use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::endpoint::unconfirmed::NeverConfirmed;
use crate::core::{
    ConnOutput, Connection, ConnectionId, Disposition, Endpoint, EndpointOutput, IntroId,
    Timestamp, Transmit,
};
use crate::error::{AcceptError, ConnectError, IntroError};
use crate::identity::kem::SoftwareKemProvider;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::fragment::{chunk_offset, frag_count, frame_init_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{DataHeader, Handshake, HandshakeSteps, Mac1Key, SessionKeys};
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider, KemCounter};

// ═══════════════════════════════════════════════════════════════════════
// The suites and their literals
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
type Ep<S> = Endpoint<Id<S>>;
type Pk<S> = PublicKeyOf<Id<S>>;
type Sent<S> = <S as Handshake>::InitiatorSent<Prov>;
type PskOfS<S> = <S as Handshake>::Psk;

/// One parameter set: its literals and its PSKs. Every value is a literal
/// written here, not read back from the crate.
trait Fx: KemHandshake {
    /// Message 1's length: 3500 / 4748.
    const L_MSG1: usize;
    /// INIT_FRAGs per message 1: 3 / 5.
    const L_INIT_FRAGS: usize;
    /// Message 2's length: 2208 / 3168.
    const L_MSG2: usize;
    /// RESP_FRAGs per message 2: 2 / 3.
    const L_RESP_FRAGS: usize;
    /// `K`: the PSK every message 1 is written with unless a test says
    /// otherwise (none on pqIK).
    fn k() -> PskOfS<Self>;
    /// `K'`, where the suite has a PSK.
    fn k_prime() -> Option<PskOfS<Self>>;
}

impl Fx for k768::Suite {
    const L_MSG1: usize = 3500;
    const L_INIT_FRAGS: usize = 3;
    const L_MSG2: usize = 2208;
    const L_RESP_FRAGS: usize = 2;
    fn k() -> PskOfS<Self> {}
    fn k_prime() -> Option<PskOfS<Self>> {
        None
    }
}

impl Fx for k1024p::Suite {
    const L_MSG1: usize = 4748;
    const L_INIT_FRAGS: usize = 5;
    const L_MSG2: usize = 3168;
    const L_RESP_FRAGS: usize = 3;
    fn k() -> PskOfS<Self> {
        Psk::from_bytes([7; 32])
    }
    fn k_prime() -> Option<PskOfS<Self>> {
        Some(Psk::from_bytes([8; 32]))
    }
}

/// Run `$body::<S>()` on both parameter sets.
macro_rules! both {
    ($body:ident) => {
        $body::<k768::Suite>();
        $body::<k1024p::Suite>();
    };
}

// ═══════════════════════════════════════════════════════════════════════
// Small helpers
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn ts(secs: u64) -> Timestamp {
    Timestamp::new(secs, 0)
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

/// `10.5.0.1:p`: the chain's IP, one per-source cap key; distinct ports
/// because §6.3 replaces an unconsumed entry from the same address.
fn at(p: u16) -> SocketAddr {
    v4(10, 5, 0, 1, p)
}

/// `10.5.0.2:p`: another cap key.
fn far(p: u16) -> SocketAddr {
    v4(10, 5, 0, 2, p)
}

/// `[fd00:0:0:s::l]:p`: `s = 0` is the chain's /64, `s = 1` another.
fn v6(s: u16, l: u16, p: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, s, 0, 0, 0, l)), p)
}

fn key<S: Fx>(id: &Id<S>) -> Vec<u8> {
    id.public_static().as_ref().to_vec()
}

/// The first seed `[n; 32]`, `n` from 3 upward, whose public static sorts
/// after (`greater`) or before B's, byte-wise. Ruling 294's comparison:
/// B wins the tie-break when its own static is the smaller.
fn seed_against_b<S: Fx>(b: &[u8], greater: bool) -> [u8; 32] {
    for n in 3u8..=255 {
        let k = key(&Id::<S>::seeded([n; 32]));
        if (greater && k.as_slice() > b) || (!greater && k.as_slice() < b) {
            return [n; 32];
        }
    }
    panic!("no seed sorts on the asked side of B's static");
}

/// Message 1 from `ini` to `to`, carrying `stamp`, under `psk`. A forger
/// is this with the returned state dropped: it holds public keys only and
/// cannot read message 2.
fn write1<S: Fx>(ini: &Id<S>, to: &Pk<S>, stamp: Timestamp, psk: &PskOfS<S>) -> (Vec<u8>, Sent<S>) {
    let (provider, key) = match ini.open() {
        Ok(p) => p,
        Err(e) => match e {},
    };
    let state = <S as HandshakeSteps<Prov>>::initiator(provider, constants::PROLOGUE, to.clone());
    let (msg1, sent) = <S as HandshakeSteps<Prov>>::write_msg1(state, key, psk, &stamp.encode())
        .expect("message 1 writes");
    assert_eq!(msg1.len(), S::L_MSG1, "message 1's length");
    (msg1, sent)
}

/// A message-1-length buffer of 0x5A bytes: framed with a valid mac1 it
/// passes the gate, and hiss refuses it at the read.
fn rubbish<S: Fx>() -> Vec<u8> {
    vec![0x5A; S::L_MSG1]
}

/// Message 1's INIT_FRAGs, mac1 keyed on the responder's static.
fn frames<S: Fx>(sender_index: u32, msg1: &[u8], to: &Pk<S>) -> Vec<Vec<u8>> {
    let f = frame_init_frags::<S>(sender_index, msg1, &Mac1Key::derive(to.as_ref()))
        .expect("message 1 frames");
    assert_eq!(f.len(), S::L_INIT_FRAGS, "INIT_FRAG count");
    f
}

/// Every output up to the terminal `Timeout`, and that deadline.
fn drain_t<I: Identity>(ep: &mut Endpoint<I>) -> (Vec<EndpointOutput<I::Suite>>, Option<Instant>) {
    let mut outs = Vec::new();
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(t) => return (outs, t),
            other => outs.push(other),
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

/// A non-`Transmit` endpoint output, reduced to what these tests compare.
#[derive(Debug, PartialEq)]
enum Other {
    Intro(IntroId, SocketAddr),
    Install(ConnectionId),
    Failed(ConnectionId, ConnectError),
    Replaced(ConnectionId),
    Contested,
}

/// One drain, split into transmits and everything else.
struct Drained {
    tx: Vec<Transmit>,
    other: Vec<Other>,
    timeout: Option<Instant>,
}

fn split<C: SessionKeys>(outs: Vec<EndpointOutput<C>>, timeout: Option<Instant>) -> Drained {
    let mut d = Drained {
        tx: Vec::new(),
        other: Vec::new(),
        timeout,
    };
    for o in outs {
        match o {
            EndpointOutput::Transmit(t) => d.tx.push(t),
            EndpointOutput::IntroReady(id, src) => d.other.push(Other::Intro(id, src)),
            EndpointOutput::ToConnection(conn, _) => d.other.push(Other::Install(conn)),
            EndpointOutput::HandshakeFailed(conn, e) => d.other.push(Other::Failed(conn, e)),
            EndpointOutput::Replaced(conn) => d.other.push(Other::Replaced(conn)),
            EndpointOutput::Contested(_) => d.other.push(Other::Contested),
            EndpointOutput::Timeout(_) => unreachable!("drain_t stops at Timeout"),
        }
    }
    d
}

fn drained<I: Identity>(ep: &mut Endpoint<I>) -> Drained {
    let (outs, t) = drain_t(ep);
    split(outs, t)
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

/// The initiator joins message 2 from `tx`, reads it, and splits.
fn join<S: Fx>(sent: Sent<S>, tx: &[Transmit]) -> (u32, S::Seal) {
    let count = frag_count(S::L_MSG2, constants::kem::RESP_FRAG_OVERHEAD);
    assert_eq!(count, S::L_RESP_FRAGS, "RESP_FRAG count");
    let mut msg2 = vec![0u8; S::L_MSG2];
    let mut idx = None;
    for t in tx {
        match classify_kem::<S>(&t.data) {
            Some(KemInbound::RespFrag { header, chunk, .. }) => {
                idx = Some(header.sender_index);
                let off = chunk_offset(S::L_MSG2, count, usize::from(header.frag_index));
                msg2[off..off + chunk.len()].copy_from_slice(chunk);
            }
            _ => panic!("a message 2 transmit is a RESP_FRAG"),
        }
    }
    let transport = <S as HandshakeSteps<Prov>>::read_msg2(sent, &msg2).expect("read_msg2");
    let epoch = NonZeroU64::new(constants::REKEY_EPOCH_MSGS).expect("nonzero");
    let (seal, _open) = S::into_datagram(transport, epoch);
    (idx.expect("one fragment at least"), seal)
}

/// An empty keepalive record `DataHeader(idx, counter)` ‖ seal([]).
fn keepalive<S: Fx>(seal: &mut S::Seal, idx: u32) -> Vec<u8> {
    let counter = S::next_counter(seal);
    let header = Packet::pack(&DataHeader::new(idx, counter));
    let header: &[u8] = header.as_ref();
    let mut out = vec![0u8; 16];
    let (c, n) = S::seal(seal, header, &[], &mut out).expect("seal");
    assert_eq!(c, counter, "next_counter predicts the sealed counter");
    let mut d = header.to_vec();
    d.extend_from_slice(&out[..n]);
    d
}

/// A connection core's outputs up to its terminal `Timeout`: its transmits.
fn conn_tx<S: Fx>(c: &mut Connection<S>) -> Vec<Vec<u8>> {
    let mut tx = Vec::new();
    for _ in 0..100_000 {
        match c.poll_output() {
            ConnOutput::Timeout(_) => return tx,
            ConnOutput::Transmit(t) => tx.push(t.data),
            ConnOutput::Event(_) | ConnOutput::ToEndpoint(_) => {}
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

/// Every queued KEM outcome, oldest first, reduced to `(conn, cause)`;
/// `None` as the cause is a confirmation.
fn outcomes<C: SessionKeys>(
    mut take: impl FnMut() -> Option<KemOutcome<C>>,
) -> Vec<(ConnectionId, Option<NeverConfirmed>)> {
    let mut all = Vec::new();
    while let Some(o) = take() {
        match o {
            KemOutcome::Confirmed(conn, _) => all.push((conn, None)),
            KemOutcome::NeverConfirmed(conn, why) => all.push((conn, Some(why))),
        }
    }
    all
}

// ═══════════════════════════════════════════════════════════════════════
// The responder B
// ═══════════════════════════════════════════════════════════════════════

/// B: identity seeded [1; 32], endpoint rng [2; 32], drained at `t0`.
struct Rig<S: Fx> {
    t0: Instant,
    ep: Ep<S>,
    counter: KemCounter,
    pk: Pk<S>,
}

/// One final-verb call: its answer, the decapsulations and encapsulations
/// it spent, and its drain.
struct Call {
    r: Result<ConnectionId, AcceptError>,
    decaps: u32,
    encaps: u32,
    out: Drained,
}

impl<S: Fx> Rig<S> {
    /// The intro rate and burst are raised to 64 so the token bucket
    /// stays out of every count; `cap` is the per-source cap.
    fn new(cap: usize) -> Self {
        let config = Config::default()
            .with_intro_max_per_source(cap)
            .with_intro_burst(64)
            .with_intro_rate(64);
        Self::with_config(config)
    }

    /// The default per-source cap (4), the bucket raised as in `new`.
    fn default_cap() -> Self {
        Self::with_config(Config::default().with_intro_burst(64).with_intro_rate(64))
    }

    fn with_config(config: Config) -> Self {
        let t0 = Instant::now();
        let id = Id::<S>::seeded([1; 32]);
        let counter = id.counter();
        let pk = id.public_static().clone();
        let mut ep = Endpoint::new(t0, config, id, [2; 32]);
        let _ = drained(&mut ep);
        Self {
            t0,
            ep,
            counter,
            pk,
        }
    }

    fn key(&self) -> Vec<u8> {
        self.pk.as_ref().to_vec()
    }

    /// A guard entry for `key` at `secs`, so that a pin is visible.
    fn fill(&mut self, key: &[u8], secs: u64) {
        self.ep.guard_fill_for_test(key, ts(secs), self.t0);
    }

    /// Feed `frames` from `src` (each `Done`) and drain.
    fn feed(&mut self, now: Instant, src: SocketAddr, frames: &[Vec<u8>]) -> Drained {
        for f in frames {
            assert_eq!(
                self.ep.handle_datagram(now, src, f),
                Disposition::Done,
                "an INIT_FRAG is Done"
            );
        }
        drained(&mut self.ep)
    }

    /// Feed and answer the one `IntroReady`, which names `src`.
    fn park_frames(&mut self, now: Instant, src: SocketAddr, frames: &[Vec<u8>]) -> IntroId {
        let d = self.feed(now, src, frames);
        let intros: Vec<_> = d
            .other
            .iter()
            .filter_map(|o| match o {
                Other::Intro(id, s) => Some((*id, *s)),
                _ => None,
            })
            .collect();
        assert_eq!(intros.len(), 1, "exactly one IntroReady per message 1");
        assert_eq!(intros[0].1, src, "IntroReady names message 1's source");
        intros[0].0
    }

    fn park(&mut self, now: Instant, src: SocketAddr, sender_index: u32, msg1: &[u8]) -> IntroId {
        let f = frames::<S>(sender_index, msg1, &self.pk);
        self.park_frames(now, src, &f)
    }

    /// `read_identity` then `authenticate` under `psk`, each Ok and
    /// drained; answers the claimed timestamp.
    fn check_with(&mut self, now: Instant, id: IntroId, psk: PskOfS<S>) -> Timestamp {
        self.ep.read_identity(now, id).expect("read_identity");
        let _ = drained(&mut self.ep);
        let (_, t) = self.ep.authenticate(now, id, psk).expect("authenticate");
        let _ = drained(&mut self.ep);
        t
    }

    fn check(&mut self, now: Instant, id: IntroId) -> Timestamp {
        self.check_with(now, id, S::k())
    }

    /// The final verb on `id`, counted and drained.
    fn answer(&mut self, now: Instant, id: IntroId) -> Call {
        let (d0, e0) = (self.counter.decaps(), self.counter.encaps());
        let r = self.ep.answer_kem(now, id);
        let out = drained(&mut self.ep);
        Call {
            r,
            decaps: self.counter.decaps() - d0,
            encaps: self.counter.encaps() - e0,
            out,
        }
    }

    fn present(&self, id: IntroId) -> bool {
        self.ep.intro_source(id).is_some()
    }

    /// Whether an unconfirmed session answers a message 1 from `src`.
    fn unconfirmed_from(&self, src: SocketAddr) -> bool {
        self.ep.unconfirmed().iter().any(|s| s.msg1_src() == src)
    }

    fn no_outcome(&mut self, what: &str) {
        let all = outcomes(|| self.ep.take_kem_outcome());
        assert!(all.is_empty(), "{what}: nothing queued, got {all:?}");
    }

    /// Deliver the keepalive of the session `sent` reads from `msg2`, from
    /// `src` at `now`; it must be `Done`. Answers the drain.
    fn confirm(
        &mut self,
        now: Instant,
        src: SocketAddr,
        sent: Sent<S>,
        msg2: &[Transmit],
    ) -> Drained {
        let (idx, mut seal) = join::<S>(sent, msg2);
        let ka = keepalive::<S>(&mut seal, idx);
        assert_eq!(
            self.ep.handle_datagram(now, src, &ka),
            Disposition::Done,
            "the keepalive is Done"
        );
        drained(&mut self.ep)
    }

    /// The one outcome, which must be `Confirmed`.
    fn confirmed(&mut self) -> ConnectionId {
        match self.ep.take_kem_outcome() {
            Some(KemOutcome::Confirmed(conn, _)) => conn,
            Some(KemOutcome::NeverConfirmed(conn, why)) => {
                panic!("expected Confirmed, got NeverConfirmed({conn:?}, {why:?})")
            }
            None => panic!("expected Confirmed, got no outcome"),
        }
    }
}

impl Call {
    /// RESP_FRAGs this call sent to `to`.
    fn resp_to<S: Fx>(&self, to: SocketAddr) -> usize {
        resp_frags::<S>(&self.out.tx)
            .iter()
            .filter(|(t, _)| *t == to)
            .count()
    }

    /// Exactly one message 2: every datagram a RESP_FRAG, as many as the
    /// suite's, every one to `to` and answering `receiver`.
    fn one_msg2_to<S: Fx>(&self, to: SocketAddr, receiver: u32, what: &str) {
        let frags = resp_frags::<S>(&self.out.tx);
        assert_eq!(
            self.out.tx.len(),
            frags.len(),
            "{what}: every datagram is a RESP_FRAG"
        );
        assert_eq!(
            frags.len(),
            S::L_RESP_FRAGS,
            "{what}: exactly one message 2"
        );
        for (t, r) in frags {
            assert_eq!(t, to, "{what}: message 2's destination");
            assert_eq!(r, receiver, "{what}: message 2's receiver_index");
        }
    }
}

/// **EXHAUSTION OUTCOME (as recorded; ruling 295 item 4).** Candidates were
/// examined and none was admitted: `Stale`, no encapsulation, nothing sent,
/// and no unconfirmed session added (`unconfirmed` is the set's size the
/// call must leave). This block, and only this block, is what a fall-back
/// to the chain's own initiation on the KEM suites would change.
fn exhaustion_outcome_as_recorded<S: Fx>(call: &Call, rig: &Rig<S>, unconfirmed: usize) {
    assert_eq!(call.r, Err(AcceptError::Stale), "exhaustion answers Stale");
    assert_eq!(call.encaps, 0, "exhaustion writes no message 2");
    assert!(call.out.tx.is_empty(), "exhaustion sends nothing");
    assert_eq!(
        rig.ep.unconfirmed().len(),
        unconfirmed,
        "exhaustion holds no session"
    );
}

/// **LOCAL OUTCOME.** Our own provider failed on a candidate: `Stale`, no
/// encapsulation, nothing sent, no unconfirmed session added. The same
/// shape as the exhaustion block, kept apart because a ruling adopting a
/// fall-back on a local fault would change this block alone.
fn local_outcome<S: Fx>(call: &Call, rig: &Rig<S>, unconfirmed: usize) {
    assert_eq!(
        call.r,
        Err(AcceptError::Stale),
        "a local fault answers Stale"
    );
    assert_eq!(call.encaps, 0, "a local fault writes no message 2");
    assert!(call.out.tx.is_empty(), "a local fault sends nothing");
    assert_eq!(
        rig.ep.unconfirmed().len(),
        unconfirmed,
        "a local fault holds no session"
    );
}

/// X, the chain's initiator: seeded [3; 32].
fn x<S: Fx>() -> Id<S> {
    Id::<S>::seeded([3; 32])
}

/// C: X's message 1 at `stamp` from `src` with sender index `si`, parked
/// at `now` and checked under K.
fn chain<S: Fx>(
    r: &mut Rig<S>,
    now: Instant,
    ini: &Id<S>,
    src: SocketAddr,
    si: u32,
    stamp: Timestamp,
) -> (IntroId, Sent<S>) {
    let (m, sent) = write1::<S>(ini, &r.pk, stamp, &S::k());
    let id = r.park(now, src, si, &m);
    let t = r.check(now, id);
    assert_eq!(t, stamp, "authenticate answers the claimed timestamp");
    (id, sent)
}

/// A message 1 from `ini` at `stamp`, parked unread from `src`.
fn candidate<S: Fx>(
    r: &mut Rig<S>,
    now: Instant,
    ini: &Id<S>,
    src: SocketAddr,
    si: u32,
    stamp: Timestamp,
) -> (IntroId, Sent<S>) {
    let (m, sent) = write1::<S>(ini, &r.pk, stamp, &S::k());
    (r.park(now, src, si, &m), sent)
}

// ═══════════════════════════════════════════════════════════════════════
// T1
// ═══════════════════════════════════════════════════════════════════════

fn t1<S: Fx>() {
    // (i) Y, another key-holder, under the same PSK: not a candidate.
    {
        let mut r = Rig::<S>::new(4);
        let t0 = r.t0;
        let xi = x::<S>();
        let yi = Id::<S>::seeded([6; 32]);
        let (xk, yk) = (key(&xi), key(&yi));
        r.fill(&xk, 50);
        r.fill(&yk, 50);
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (y, _) = candidate(&mut r, t0 + ms(1), &yi, at(5002), 12, ts(100));
        assert_eq!(r.ep.guard_pins(&xk), 1, "C's Claimed pin");
        assert_eq!(r.ep.guard_pins(&yk), 0, "an unread entry holds no pin");

        let call = r.answer(t0 + ms(2), c);
        assert_eq!(call.decaps, 1, "(i) Y is decapsulated once");
        assert_eq!(call.resp_to::<S>(at(5002)), 0, "(i) Y is not answered");
        assert!(!r.unconfirmed_from(at(5002)), "(i) no session for Y");
        assert!(!r.present(c), "(i) C is gone");
        assert_eq!(r.ep.intro_source(y), Some(at(5002)), "(i) Y left as found");
        assert_eq!(r.ep.intro_sender_index(y), Some(12), "(i) Y's index");
        assert_eq!(r.ep.guard_pins(&xk), 0, "(i) C's pin released");
        assert_eq!(r.ep.guard_pins(&yk), 0, "(i) no pin on Y");
        assert_eq!(r.ep.greatest(&xk), Some(ts(50)), "(i) X's guard untouched");
        assert_eq!(r.ep.greatest(&yk), Some(ts(50)), "(i) Y's guard untouched");
        r.no_outcome("(i)");
        exhaustion_outcome_as_recorded(&call, &r, 0);

        // Y was admissible under the same PSK: only the static comparison
        // kept it out.
        r.check(t0 + ms(3), y);
        let call = r.answer(t0 + ms(3), y);
        assert!(call.r.is_ok(), "(i) Y answered on its own handle");
        assert_eq!(call.encaps, 2, "(i) one message 2 costs 2 encapsulations");
    }

    // (ii) X' admitted behind a newer Y.
    {
        let mut r = Rig::<S>::new(4);
        let t0 = r.t0;
        let xi = x::<S>();
        let yi = Id::<S>::seeded([6; 32]);
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5003), 23, ts(101));
        let (y, _) = candidate(&mut r, t0 + ms(2), &yi, at(5002), 22, ts(100));
        let call = r.answer(t0 + ms(3), c);
        assert!(call.r.is_ok(), "(ii) answered");
        assert_eq!(call.decaps, 2, "(ii) Y, then X'");
        call.one_msg2_to::<S>(at(5003), 23, "(ii)");
        assert!(r.present(y), "(ii) Y present");
        assert!(!r.present(xp), "(ii) X' consumed");
        assert!(!r.present(c), "(ii) C gone");
        assert_eq!(r.ep.unconfirmed().len(), 1);
    }

    // (iii) pqIKpsk1 only: X's message 1 under K' fails complete().
    if let Some(kp) = S::k_prime() {
        let mut r = Rig::<S>::new(4);
        let t0 = r.t0;
        let xi = x::<S>();
        let yi = Id::<S>::seeded([6; 32]);
        r.fill(&key(&xi), 50);
        r.fill(&key(&yi), 50);
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (m, _) = write1::<S>(&xi, &r.pk, ts(101), &kp);
        let w = r.park(t0 + ms(1), at(5002), 2, &m);
        let call = r.answer(t0 + ms(2), c);
        assert_eq!(call.decaps, 1, "(iii) W decapsulated once");
        assert_eq!(call.resp_to::<S>(at(5002)), 0, "(iii) W not answered");
        assert!(!r.present(w), "(iii) W discarded");
        assert!(!r.present(c), "(iii) C gone");
        exhaustion_outcome_as_recorded(&call, &r, 0);
    }
}

#[test]
fn same_claim_required_even_with_the_shared_psk() {
    both!(t1);
}

// ═══════════════════════════════════════════════════════════════════════
// T2
// ═══════════════════════════════════════════════════════════════════════

fn t2<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let xk = key(&xi);
    r.fill(&xk, 50);
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let mut older = Vec::new();
    for k in 0..3u16 {
        let (id, _) = candidate(
            &mut r,
            t0 + ms(1 + u64::from(k)),
            &xi,
            at(5002 + k),
            2 + u32::from(k),
            ts(101 + u64::from(k)),
        );
        older.push(id);
    }
    // The newest, reordered: its INIT_FRAGs reversed, the first of the
    // reversed list duplicated.
    let (m, sent) = write1::<S>(&xi, &r.pk, ts(104), &S::k());
    let mut f = frames::<S>(5, &m, &r.pk);
    f.reverse();
    f.insert(1, f[0].clone());
    assert_eq!(f.len(), S::L_INIT_FRAGS + 1);
    let newest = r.park_frames(t0 + ms(4), at(5005), &f);
    assert_eq!(r.ep.guard_pins(&xk), 1, "C's Claimed pin");

    let call = r.answer(t0 + ms(10), c);
    let conn = call.r.clone().expect("answered");
    assert_eq!(call.decaps, 1, "the newest admitted: the walk stops");
    assert_eq!(call.encaps, 2, "one message 2");
    call.one_msg2_to::<S>(at(5005), 5, "the newest");
    assert_eq!(r.ep.unconfirmed().len(), 1);
    let held = r.ep.unconfirmed().iter().next().expect("one session");
    assert_eq!(held.claimed_timestamp().unverified(), &ts(104));
    assert_eq!(held.msg1_src(), at(5005));
    for id in &older {
        assert!(r.present(*id), "an older candidate is left");
    }
    assert!(!r.present(newest), "the answered entry is gone");
    assert!(!r.present(c), "C is gone");
    assert_eq!(
        r.ep.greatest(&xk),
        Some(ts(50)),
        "no write before confirmation"
    );
    assert_eq!(r.ep.guard_pins(&xk), 0, "the Claimed pin released");
    assert_eq!(
        r.ep.replacement_basis(&xk),
        None,
        "no row before confirmation"
    );

    let _ = r.confirm(t0 + ms(20), at(5005), sent, &call.out.tx);
    assert_eq!(r.confirmed(), conn, "the session answer_kem returned");
    assert_eq!(r.ep.greatest(&xk), Some(ts(104)), "the answered timestamp");
    assert_eq!(r.ep.guard_pins(&xk), 1, "the key-holder pin");
    assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(104))));
    for id in &older {
        assert!(r.present(*id), "an older candidate is still left");
    }
}

#[test]
fn newest_first_one_resp_only() {
    both!(t2);
}

// ═══════════════════════════════════════════════════════════════════════
// T3
// ═══════════════════════════════════════════════════════════════════════

fn t3<S: Fx>() {
    // (i) Five other statics newer than an admissible X': four examined.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
        let mut others = Vec::new();
        for k in 0..5u8 {
            let o = Id::<S>::seeded([20 + k; 32]);
            let p = 5003 + u16::from(k);
            let (id, _) = candidate(&mut r, t0 + ms(2), &o, at(p), 3 + u32::from(k), ts(100));
            others.push(id);
        }
        let call = r.answer(t0 + ms(3), c);
        assert_eq!(call.decaps, 4, "(i) exactly four decapsulations");
        for p in 5002..=5007 {
            assert_eq!(call.resp_to::<S>(at(p)), 0, "(i) nothing to :{p}");
            assert!(!r.unconfirmed_from(at(p)), "(i) no session for :{p}");
        }
        assert!(r.present(xp), "(i) X' never reached");
        for id in &others {
            assert!(r.present(*id), "(i) another static left as found");
        }
        assert!(!r.present(c), "(i) C gone");
        exhaustion_outcome_as_recorded(&call, &r, 0);
    }

    // (ii) The default cap: three candidates exist, three examined.
    {
        let mut r = Rig::<S>::default_cap();
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let mut others = Vec::new();
        for k in 0..3u8 {
            let o = Id::<S>::seeded([30 + k; 32]);
            let p = 5003 + u16::from(k);
            let (id, _) = candidate(&mut r, t0 + ms(1), &o, at(p), 3 + u32::from(k), ts(100));
            others.push(id);
        }
        let call = r.answer(t0 + ms(2), c);
        assert_eq!(call.decaps, 3, "(ii) exactly three decapsulations");
        for p in 5003..=5005 {
            assert_eq!(call.resp_to::<S>(at(p)), 0, "(ii) nothing to :{p}");
        }
        for id in &others {
            assert!(r.present(*id), "(ii) left as found");
        }
        assert!(!r.present(c), "(ii) C gone");
        exhaustion_outcome_as_recorded(&call, &r, 0);
    }
}

#[test]
fn at_most_four_decapsulations_per_accept() {
    both!(t3);
}

// ═══════════════════════════════════════════════════════════════════════
// T4
// ═══════════════════════════════════════════════════════════════════════

#[derive(Clone, Copy, PartialEq)]
enum Forger {
    /// The forger's message 1 completes under B's PSK.
    Wins,
    /// The forger writes under K': complete() fails.
    PskLess,
}

/// The dialling endpoint A drained, every dial signal taken and each
/// `Abandon` delivered to the held core first.
fn a_after<S: Fx>(a: &mut Ep<S>, dial: ConnectionId, core: &mut Connection<S>) -> Drained {
    let d = drained(a);
    while let Some(signal) = a.take_kem_dial_signal() {
        let KemDialSignal::Abandon { conn, our_index } = signal;
        if conn == dial {
            core.abandon_kem_attempt(our_index);
        }
    }
    d
}

fn t4_leg<S: Fx>(forger_psk: PskOfS<S>, forger: Forger) {
    let t0 = Instant::now();
    let a_at = v4(10, 6, 0, 2, 6002);
    let b_at = v4(10, 6, 0, 1, 6001);
    let f_at = v4(10, 6, 0, 2, 7000);

    let mut a = Endpoint::new(t0, Config::default(), x::<S>(), [4; 32]);
    let _ = drained(&mut a);
    let b_id = Id::<S>::seeded([1; 32]);
    let b_counter = b_id.counter();
    let b_pk = b_id.public_static().clone();
    let mut b = Endpoint::new(t0, Config::default(), b_id, [2; 32]);
    let _ = drained(&mut b);

    // A dials B: ruling 90's two halves, never connect().
    let (dial, mut core) = a
        .mint_kem_pending(t0, b_at, b_pk.clone(), S::k())
        .expect("mint_kem_pending");
    let _ = a_after(&mut a, dial, &mut core);
    a.start_attempt(t0, dial);
    let burst1 = a_after(&mut a, dial, &mut core);
    assert_eq!(burst1.tx.len(), S::L_INIT_FRAGS, "attempt 1's burst");
    assert!(burst1.tx.iter().all(|t| t.to == b_at));
    let rt = burst1.timeout.expect("A's retry deadline");

    // Attempt 1 reaches B at t0 + 40 ms and is checked: C.
    let now = t0 + ms(40);
    for t in &burst1.tx {
        assert_eq!(b.handle_datagram(now, a_at, &t.data), Disposition::Done);
    }
    let d = drained(&mut b);
    let c = match d.other.as_slice() {
        [Other::Intro(id, s)] if *s == a_at => *id,
        other => panic!("one IntroReady for attempt 1, got {other:?}"),
    };
    b.read_identity(now, c).expect("read_identity");
    let _ = drained(&mut b);
    let (_, t1) = b.authenticate(now, c, S::k()).expect("authenticate");
    let _ = drained(&mut b);
    assert!(outcomes(|| b.take_kem_outcome()).is_empty());

    // The forger claims A's static, one nanosecond newer, from A's IP.
    let (fm, fsent) = write1::<S>(&x::<S>(), &b_pk, t1.succ(), &forger_psk);
    drop(fsent);
    let now = t0 + ms(50);
    for f in frames::<S>(0xF0F0, &fm, &b_pk) {
        assert_eq!(b.handle_datagram(now, f_at, &f), Disposition::Done);
    }
    let d = drained(&mut b);
    let fid = match d.other.as_slice() {
        [Other::Intro(id, s)] if *s == f_at => *id,
        other => panic!("one IntroReady for the forger, got {other:?}"),
    };

    let decaps0 = b_counter.decaps();
    let r = b.answer_kem(t0 + ms(60), c);
    let d = drained(&mut b);
    let to_f = resp_frags::<S>(&d.tx)
        .iter()
        .filter(|(t, _)| *t == f_at)
        .count();
    let to_a = resp_frags::<S>(&d.tx)
        .iter()
        .filter(|(t, _)| *t == a_at)
        .count();
    assert_eq!(
        b_counter.decaps() - decaps0,
        1,
        "the forger decapsulated once"
    );
    let forged = match forger {
        Forger::Wins => {
            let forged = r.expect("the forger wins the answer");
            assert_eq!(to_f, S::L_RESP_FRAGS, "message 2 to the forger");
            assert_eq!(d.tx.len(), S::L_RESP_FRAGS, "every datagram to the forger");
            assert_eq!(to_a, 0, "nothing to attempt 1's address");
            Some(forged)
        }
        Forger::PskLess => {
            assert_eq!(to_f, 0, "the PSK-less forger is not answered");
            assert_eq!(b.intro_source(fid), None, "the forger's entry discarded");
            // EXHAUSTION OUTCOME (as recorded; ruling 295 item 4), and with
            // it the whole rest of this leg: under a fall-back attempt 1
            // would be answered here and A would never retry.
            assert_eq!(r, Err(AcceptError::Stale), "exhaustion answers Stale");
            assert!(d.tx.is_empty(), "exhaustion sends nothing");
            None
        }
    };
    assert!(outcomes(|| b.take_kem_outcome()).is_empty());

    // A's retry: a whole fresh burst.
    assert!(
        rt >= t0 + ms(1000) && rt <= t0 + ms(1333),
        "A's first retry at {:?} after t0",
        rt - t0
    );
    a.handle_timeout(rt);
    let burst2 = a_after(&mut a, dial, &mut core);
    assert_eq!(burst2.tx.len(), S::L_INIT_FRAGS, "attempt 2's burst");
    for t in &burst2.tx {
        assert_eq!(t.to, b_at);
        assert!(matches!(
            classify_kem::<S>(&t.data),
            Some(KemInbound::InitFrag { .. })
        ));
    }

    // Attempt 2 reaches B at rt + 40 ms: a new chain, the fast path.
    let now = rt + ms(40);
    for t in &burst2.tx {
        assert_eq!(b.handle_datagram(now, a_at, &t.data), Disposition::Done);
    }
    let d = drained(&mut b);
    let c2 = match d.other.as_slice() {
        [Other::Intro(id, s)] if *s == a_at => *id,
        other => panic!("one IntroReady for attempt 2, got {other:?}"),
    };
    assert_ne!(c2, c, "a new chain");
    b.read_identity(now, c2).expect("read_identity");
    let _ = drained(&mut b);
    b.authenticate(now, c2, S::k()).expect("authenticate");
    let _ = drained(&mut b);
    let genuine = b.answer_kem(now, c2).expect("attempt 2 answered");
    let d = drained(&mut b);
    assert_eq!(d.tx.len(), S::L_RESP_FRAGS);
    assert!(
        d.tx.iter().all(|t| t.to == a_at),
        "attempt 2 answered at :6002"
    );
    assert!(outcomes(|| b.take_kem_outcome()).is_empty());
    let msg2 = d.tx;

    // A installs at rt + 80 ms and pings.
    let now = rt + ms(80);
    let mut installs = Vec::new();
    for t in &msg2 {
        let _ = a.handle_datagram(now, b_at, &t.data);
        let (outs, _) = drain_t(&mut a);
        for o in outs {
            if let EndpointOutput::ToConnection(conn, install) = o {
                installs.push((conn, install));
            }
        }
        let _ = a_after(&mut a, dial, &mut core);
    }
    assert_eq!(installs.len(), 1, "one Install");
    let (to, install) = installs.pop().expect("one");
    assert_eq!(to, dial, "the Install names the dial");
    core.handle_endpoint_event(now, install);
    let ping = conn_tx(&mut core);
    assert_eq!(ping.len(), 1, "the bare PING at install");
    let ping = ping.into_iter().next().expect("the PING");

    // The PING reaches B at rt + 120 ms.
    let now = rt + ms(120);
    assert_eq!(b.handle_datagram(now, a_at, &ping), Disposition::Done);
    let _ = drained(&mut b);
    let mut born = None;
    let mut ended = Vec::new();
    while let Some(o) = b.take_kem_outcome() {
        match o {
            KemOutcome::Confirmed(conn, conn_core) => {
                assert!(born.is_none(), "one confirmation");
                born = Some((conn, conn_core));
            }
            KemOutcome::NeverConfirmed(conn, why) => ended.push((conn, why)),
        }
    }
    let (conn, mut born) = born.expect("attempt 2 confirmed");
    assert_eq!(conn, genuine, "the genuine session");
    match forged {
        Some(forged) => assert_eq!(
            ended,
            vec![(forged, NeverConfirmed::DiscardedByLaterConfirmation)],
            "the forged session ends at the genuine confirmation"
        ),
        None => assert!(ended.is_empty(), "nothing else: {ended:?}"),
    }

    // B's born connection answers; A is acknowledged at rt + 160 ms.
    let now = rt + ms(160);
    let reply = conn_tx(&mut born);
    assert!(!reply.is_empty(), "the born connection answers the PING");
    for d in &reply {
        assert_eq!(
            a.handle_datagram(now, b_at, d),
            Disposition::ForConnection(dial),
            "routes to the dial"
        );
        let _ = a_after(&mut a, dial, &mut core);
        core.handle_datagram(now, b_at, d);
        let _ = conn_tx(&mut core);
    }
    let i = core
        .take_kem_acknowledged()
        .expect("the dial's core latched an acknowledgement");
    assert!(a.kem_acknowledged(now, dial, i), "the dial resolves");
    let _ = a_after(&mut a, dial, &mut core);
    assert_eq!(a.kem_dial_attempts(dial), None, "the dial resolved");
    assert!(now < t0 + Duration::from_secs(127), "before the give-up");
    assert_eq!(
        b_counter.decaps(),
        3,
        "C, the forger and attempt 2, one decapsulation each"
    );
}

#[test]
fn forger_wins_the_resp_genuine_recovers_on_next_attempt() {
    // (a) ML-KEM-768 pqIK, a forger.
    t4_leg::<k768::Suite>((), Forger::Wins);
    // (b) ML-KEM-1024 pqIKpsk1, a forger holding K.
    t4_leg::<k1024p::Suite>(Psk::from_bytes([7; 32]), Forger::Wins);
    // (c) ML-KEM-1024 pqIKpsk1, a forger writing under K'.
    t4_leg::<k1024p::Suite>(Psk::from_bytes([8; 32]), Forger::PskLess);
}

// ═══════════════════════════════════════════════════════════════════════
// T5
// ═══════════════════════════════════════════════════════════════════════

/// The one test named for ruling 295 item 4. Every leg that reaches
/// exhaustion calls [`exhaustion_outcome_as_recorded`]: T1 (i), T1 (iii),
/// T3 (i), T3 (ii), T4 (c), T5, T7 (ii), T12's fourth call and T13.
fn t5<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let xk = key(&xi);
    r.fill(&xk, 50);
    let (older, _) = candidate(&mut r, t0, &xi, at(5009), 9, ts(99));
    let (c, _) = chain(&mut r, t0 + ms(1), &xi, at(5001), 1, ts(100));
    let (farx, _) = candidate(&mut r, t0 + ms(2), &xi, far(5001), 21, ts(101));
    let junk = r.park(t0 + ms(3), at(5002), 2, &rubbish::<S>());
    assert_eq!(r.ep.guard_pins(&xk), 1, "C's Claimed pin");

    let call = r.answer(t0 + ms(4), c);
    assert_eq!(call.decaps, 1, "the rubbish only");
    for to in [at(5002), at(5009), far(5001)] {
        assert_eq!(call.resp_to::<S>(to), 0, "nothing to {to}");
    }
    assert!(!r.present(junk), "the rubbish removed");
    assert!(r.present(older), "the older entry left");
    assert!(r.present(farx), "the far entry left");
    assert!(!r.present(c), "C gone");
    assert_eq!(r.ep.greatest(&xk), Some(ts(50)), "no record");
    assert_eq!(r.ep.guard_pins(&xk), 0, "C's pin released");
    assert_eq!(r.ep.guard_outstanding(&xk), 0, "nothing outstanding");
    r.no_outcome("exhaustion");
    exhaustion_outcome_as_recorded(&call, &r, 0);
}

#[test]
fn exhaustion_is_stale_and_marks_nothing_as_recorded() {
    both!(t5);
}

// ═══════════════════════════════════════════════════════════════════════
// T6
// ═══════════════════════════════════════════════════════════════════════

fn t6<S: Fx>() {
    // (i) IPv4: another IP is another cap key.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, far(5002), 2, ts(101));
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(i) answered");
        assert_eq!(call.decaps, 0, "(i) no candidate");
        call.one_msg2_to::<S>(at(5001), 1, "(i) the fast path");
        assert!(r.present(xp), "(i) X' left");
    }

    // (ii) IPv6: the /64 is the cap key.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, v6(0, 1, 5001), 1, ts(100));
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, v6(0, 2, 5002), 2, ts(101));
        let (xpp, _) = candidate(&mut r, t0 + ms(2), &xi, v6(1, 1, 5003), 3, ts(102));
        let call = r.answer(t0 + ms(3), c);
        assert!(call.r.is_ok(), "(ii) answered");
        assert_eq!(call.decaps, 1, "(ii) X' only");
        call.one_msg2_to::<S>(v6(0, 2, 5002), 2, "(ii) the same /64");
        assert!(!r.present(xp), "(ii) X' consumed");
        assert!(r.present(xpp), "(ii) X'' left");
    }
}

#[test]
fn candidates_share_the_chains_cap_key() {
    both!(t6);
}

// ═══════════════════════════════════════════════════════════════════════
// T7
// ═══════════════════════════════════════════════════════════════════════

/// B with a pending KEM dial to Z at `at(5003)` (a hint), C checked.
fn t7_setup<S: Fx>() -> (Rig<S>, Connection<S>, IntroId) {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let yi = Id::<S>::seeded([6; 32]);
    r.fill(&key(&xi), 50);
    r.fill(&key(&yi), 50);
    let zi = Id::<S>::seeded([40; 32]);
    let (dial, core) =
        r.ep.mint_kem_pending(t0, at(5003), zi.public_static().clone(), S::k())
            .expect("mint_kem_pending");
    let _ = drained(&mut r.ep);
    r.ep.start_attempt(t0, dial);
    let _ = drained(&mut r.ep);
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    (r, core, c)
}

fn t7<S: Fx>() {
    let xi = x::<S>();
    let xk = key(&xi);
    let yi = Id::<S>::seeded([6; 32]);
    let yk = key(&yi);

    // (i) X' demoted at its arrival: its cached claim is admitted.
    {
        let (mut r, _core, c) = t7_setup::<S>();
        let t0 = r.t0;
        let before = r.counter.decaps();
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5003), 7, ts(101));
        assert_eq!(r.counter.decaps() - before, 1, "(i) the eager read");
        assert_eq!(r.ep.guard_pins(&xk), 2, "(i) two Claimed pins");
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(i) answered");
        assert_eq!(call.decaps, 0, "(i) the cached claim costs nothing");
        call.one_msg2_to::<S>(at(5003), 7, "(i) the demoted candidate");
        assert!(!r.present(xp), "(i) X' consumed");
        assert!(!r.present(c), "(i) C gone");
        assert_eq!(r.ep.guard_pins(&xk), 0, "(i) both pins released");
        assert_eq!(r.ep.unconfirmed().len(), 1);
    }

    // (ii) Y demoted instead: another claim, left exactly as found.
    {
        let (mut r, _core, c) = t7_setup::<S>();
        let t0 = r.t0;
        let (y, _) = candidate(&mut r, t0 + ms(1), &yi, at(5003), 7, ts(101));
        assert_eq!(r.ep.guard_pins(&yk), 1, "(ii) Y's Claimed pin");
        let call = r.answer(t0 + ms(2), c);
        assert_eq!(call.decaps, 0, "(ii) the cached claim costs nothing");
        assert_eq!(call.resp_to::<S>(at(5003)), 0, "(ii) Y not answered");
        assert!(!r.unconfirmed_from(at(5003)), "(ii) no session for Y");
        assert!(r.present(y), "(ii) Y left");
        assert_eq!(r.ep.guard_pins(&yk), 1, "(ii) Y's pin kept");
        assert_eq!(r.ep.guard_pins(&xk), 0, "(ii) C's pin released");
        assert!(!r.present(c), "(ii) C gone");
        exhaustion_outcome_as_recorded(&call, &r, 0);
    }
}

#[test]
fn a_demoted_candidates_cached_claim_costs_no_decapsulation() {
    both!(t7);
}

// ═══════════════════════════════════════════════════════════════════════
// T8
// ═══════════════════════════════════════════════════════════════════════

/// The interim until the KEM newer-READ rule is ruled: leg (ii) is the
/// only leg of this file with a newer READ same-claim entry at a call.
fn t8<S: Fx>() {
    // (i) An older unread entry is never a candidate.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (older, _) = candidate(&mut r, t0, &xi, at(5009), 9, ts(99));
        let (c, _) = chain(&mut r, t0 + ms(1), &xi, at(5001), 1, ts(100));
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(i) answered");
        assert_eq!(call.decaps, 0, "(i) no candidate");
        call.one_msg2_to::<S>(at(5001), 1, "(i) C's own");
        assert!(r.present(older), "(i) the older entry left");
    }

    // (ii) A newer READ entry is never a candidate either.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
        let before = r.counter.decaps();
        r.ep.read_identity(t0 + ms(1), xp).expect("X' read");
        let _ = drained(&mut r.ep);
        assert_eq!(r.counter.decaps() - before, 1, "(ii) X' read");
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(ii) answered");
        assert_eq!(call.decaps, 0, "(ii) no candidate");
        call.one_msg2_to::<S>(at(5001), 1, "(ii) C's own");
        assert!(r.present(xp), "(ii) X' left");
        r.ep.authenticate(t0 + ms(3), xp, S::k())
            .expect("X' checked");
        let _ = drained(&mut r.ep);
        let call = r.answer(t0 + ms(3), xp);
        assert!(call.r.is_ok(), "(ii) X' answered on its own handle");
        call.one_msg2_to::<S>(at(5002), 2, "(ii) X' own");
        assert_eq!(r.ep.unconfirmed().len(), 2, "(ii) two sessions, one claim");
    }
}

#[test]
fn older_and_read_entries_are_never_candidates_interim() {
    both!(t8);
}

// ═══════════════════════════════════════════════════════════════════════
// T9
// ═══════════════════════════════════════════════════════════════════════

fn t9<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let junk = r.park(t0 + ms(1), at(5002), 2, &rubbish::<S>());
    let (m, _) = write1::<S>(&xi, &r.pk, ts(101), &S::k());
    let d = r.feed(t0 + ms(2), at(5002), &frames::<S>(9, &m, &r.pk));
    assert!(
        d.other.is_empty(),
        "refreshed in place: no IntroReady, got {:?}",
        d.other
    );
    assert_eq!(r.ep.intro_sender_index(junk), Some(9), "the refresh holds");
    let call = r.answer(t0 + ms(3), c);
    assert!(call.r.is_ok(), "answered");
    assert_eq!(call.decaps, 1, "the refreshed bytes, read once");
    call.one_msg2_to::<S>(at(5002), 9, "the refreshed candidate");
}

#[test]
fn a_candidate_refreshed_in_place_is_read_at_its_newest_bytes() {
    both!(t9);
}

// ═══════════════════════════════════════════════════════════════════════
// T10
// ═══════════════════════════════════════════════════════════════════════

fn t10<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let _ = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    let junk = r.park(t0 + ms(2), at(5003), 3, &rubbish::<S>());
    let call = r.answer(t0 + ms(3), c);
    assert!(call.r.is_ok(), "answered past the rubbish");
    assert_eq!(call.decaps, 2, "the rubbish, then X'");
    call.one_msg2_to::<S>(at(5002), 2, "X'");
    assert!(!r.present(junk), "the rubbish removed");
}

#[test]
fn rubbish_newer_than_an_admissible_candidate_does_not_stop_the_walk() {
    both!(t10);
}

// ═══════════════════════════════════════════════════════════════════════
// T11
// ═══════════════════════════════════════════════════════════════════════

fn t11<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    let (xpp, _) = candidate(&mut r, t0 + ms(2), &xi, at(5003), 3, ts(102));
    r.counter.fail_next_decaps(1);
    let call = r.answer(t0 + ms(3), c);
    assert_eq!(call.decaps, 1, "the faulted one only");
    assert_eq!(r.counter.faults_fired(), 1);
    assert_eq!(call.resp_to::<S>(at(5002)), 0);
    assert_eq!(call.resp_to::<S>(at(5003)), 0);
    assert!(r.present(xp), "X' kept");
    assert!(r.present(xpp), "X'' kept");
    assert_eq!(r.ep.kem_decap_faults(xpp), 1, "the fault counted on X''");
    assert!(!r.present(c), "C gone");
    local_outcome(&call, &r, 0);
}

#[test]
fn our_fault_on_a_candidate_stops_the_walk_and_keeps_it() {
    both!(t11);
}

// ═══════════════════════════════════════════════════════════════════════
// T12
// ═══════════════════════════════════════════════════════════════════════

fn t12<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let mut chains = Vec::new();
    for k in 0..4u16 {
        let (id, _) = chain(
            &mut r,
            t0,
            &xi,
            at(5001 + k),
            1 + u32::from(k),
            ts(100 + u64::from(k)),
        );
        chains.push(id);
    }
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5010), 10, ts(110));

    // Newest first: chains 3, 2, 1, each with one fault armed.
    for (n, k) in [3usize, 2, 1].into_iter().enumerate() {
        let held = r.ep.unconfirmed().len();
        r.counter.fail_next_decaps(1);
        let call = r.answer(t0 + ms(10 + n as u64), chains[k]);
        assert_eq!(call.decaps, 1, "call {}: one faulted read", n + 1);
        assert_eq!(call.resp_to::<S>(at(5010)), 0, "call {}", n + 1);
        assert_eq!(
            r.ep.kem_decap_faults(xp),
            u8::try_from(n + 1).expect("small"),
            "call {}: the walk's fault counted in ruling 293's row",
            n + 1
        );
        assert!(r.present(xp), "call {}: X' kept", n + 1);
        local_outcome(&call, &r, held);
    }

    // Chain 0: X' is at ruling 293's bound and skipped.
    let held = r.ep.unconfirmed().len();
    let call = r.answer(t0 + ms(20), chains[0]);
    assert_eq!(call.decaps, 0, "call 4: the bound holds on the walk");
    assert_eq!(call.resp_to::<S>(at(5010)), 0, "call 4");
    assert!(r.present(xp), "call 4: X' kept");
    assert_eq!(r.ep.kem_decap_faults(xp), 3, "call 4: the row unchanged");
    exhaustion_outcome_as_recorded(&call, &r, held);

    let before = r.counter.decaps();
    assert_eq!(
        r.ep.read_identity(t0 + ms(21), xp).err(),
        Some(IntroError::Local),
        "the next attempt past the bound"
    );
    assert_eq!(
        r.counter.decaps() - before,
        0,
        "and it decapsulates nothing"
    );
}

#[test]
fn walk_faults_count_in_ruling_293s_row_and_its_bound_holds() {
    both!(t12);
}

// ═══════════════════════════════════════════════════════════════════════
// T13
// ═══════════════════════════════════════════════════════════════════════

fn t13<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let xk = key(&xi);
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    // After C's own check, which needs the guard to admit 100.
    r.fill(&xk, 200);
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(150));
    let call = r.answer(t0 + ms(2), c);
    assert_eq!(call.decaps, 1, "X' read");
    assert_eq!(call.resp_to::<S>(at(5002)), 0, "X' refused by the guard");
    assert!(!r.present(xp), "X' discarded");
    assert!(!r.present(c), "C gone");
    assert_eq!(r.ep.greatest(&xk), Some(ts(200)), "a check, never a record");
    exhaustion_outcome_as_recorded(&call, &r, 0);
}

#[test]
fn a_guard_refused_candidate_is_discarded() {
    both!(t13);
}

// ═══════════════════════════════════════════════════════════════════════
// T14
// ═══════════════════════════════════════════════════════════════════════

/// Named for the working call (no floor over the chain's timestamp), so
/// that choosing a floor edits this one test.
fn t14<S: Fx>() {
    // (i) A candidate claiming an older timestamp than C's.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let _ = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(99));
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(i) admitted below C's timestamp");
        assert_eq!(call.decaps, 1);
        call.one_msg2_to::<S>(at(5002), 2, "(i)");
        let held = r.ep.unconfirmed().iter().next().expect("(i) one session");
        assert_eq!(held.claimed_timestamp().unverified(), &ts(99));
    }

    // (ii) C's exact bytes from another port.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (m, _) = write1::<S>(&xi, &r.pk, ts(100), &S::k());
        let c = r.park(t0, at(5001), 1, &m);
        r.check(t0, c);
        let _dup = r.park(t0 + ms(1), at(5002), 2, &m);
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "(ii) the duplicate admitted");
        assert_eq!(call.decaps, 1);
        call.one_msg2_to::<S>(at(5002), 2, "(ii)");
        let held = r.ep.unconfirmed().iter().next().expect("(ii) one session");
        assert_eq!(held.claimed_timestamp().unverified(), &ts(100));
    }
}

#[test]
fn no_floor_over_the_chains_claimed_timestamp_working_call() {
    both!(t14);
}

// ═══════════════════════════════════════════════════════════════════════
// T15
// ═══════════════════════════════════════════════════════════════════════

fn t15<S: Fx>() {
    // (i) Reaped at its lifetime.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let _ = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
        let ans = t0 + ms(10);
        let call = r.answer(ans, c);
        let conn = call.r.clone().expect("(i) answered");
        call.one_msg2_to::<S>(at(5002), 2, "(i)");
        let deadline = ans + constants::kem::UNCONFIRMED_LIFETIME;
        assert_eq!(
            call.out.timeout,
            Some(deadline),
            "(i) the reaper's deadline"
        );
        r.ep.handle_timeout(deadline);
        let d = drained(&mut r.ep);
        assert!(
            d.tx.is_empty() && d.other.is_empty(),
            "(i) the reap emits nothing"
        );
        assert_eq!(
            outcomes(|| r.ep.take_kem_outcome()),
            vec![(conn, Some(NeverConfirmed::Reaped))],
            "(i) reaped"
        );
        assert_eq!(r.ep.unconfirmed().len(), 0);
    }

    // (ii) Evicted by the set's bound.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        r.ep.set_unconfirmed_limits(1, constants::kem::UNCONFIRMED_LIFETIME);
        let xi = x::<S>();
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let _ = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
        let re = r.answer(t0 + ms(2), c).r.expect("(ii) answered");
        let zi = Id::<S>::seeded([9; 32]);
        let (z, _) = chain(&mut r, t0 + ms(3), &zi, far(6001), 61, ts(100));
        let st = r.answer(t0 + ms(3), z).r.expect("(ii) Z answered");
        assert_ne!(st, re);
        assert_eq!(
            outcomes(|| r.ep.take_kem_outcome()),
            vec![(re, Some(NeverConfirmed::Evicted))],
            "(ii) the re-homed session evicted"
        );
        assert_eq!(r.ep.unconfirmed().len(), 1);
    }
}

#[test]
fn a_rehomed_session_is_reaped_like_a_staged_one() {
    both!(t15);
}

// ═══════════════════════════════════════════════════════════════════════
// T16
// ═══════════════════════════════════════════════════════════════════════

fn t16<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    r.counter.fail_next_encaps(1);
    let call = r.answer(t0 + ms(2), c);
    assert!(call.out.tx.is_empty(), "nothing sent");
    assert!(!r.present(c), "C gone");
    assert!(!r.present(xp), "X' gone");
    assert_eq!(r.ep.unconfirmed().len(), 0);
    r.no_outcome("a message 2 that did not write");
    assert_eq!(call.r, Err(AcceptError::Stale));
}

#[test]
fn a_message_2_that_does_not_write_ends_both_entries() {
    both!(t16);
}

// ═══════════════════════════════════════════════════════════════════════
// T17
// ═══════════════════════════════════════════════════════════════════════

fn t17<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let xk = key(&xi);
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (_, sent) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    let call = r.answer(t0 + ms(2), c);
    let conn = call.r.clone().expect("answered");
    assert_eq!(r.ep.greatest(&xk), None, "no record at the answer");
    assert_eq!(r.ep.guard_outstanding(&xk), 0);
    assert_eq!(r.ep.replacement_basis(&xk), None, "no row at the answer");
    let _ = r.confirm(t0 + ms(20), at(5002), sent, &call.out.tx);
    assert_eq!(r.confirmed(), conn);
    assert_eq!(r.ep.greatest(&xk), Some(ts(101)), "the answered timestamp");
    assert_eq!(r.ep.guard_pins(&xk), 1, "the key-holder pin");
    assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(101))));
}

#[test]
fn rehomed_confirmation_writes_only_at_confirmation() {
    both!(t17);
}

// ═══════════════════════════════════════════════════════════════════════
// T18 (pqIKpsk1 only)
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn a_repeated_authenticate_keeps_the_first_psk() {
    type S = k1024p::Suite;
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    assert!(
        r.ep.authenticate(t0, c, Psk::from_bytes([8; 32])).is_ok(),
        "a repeated authenticate is idempotent"
    );
    let _ = drained(&mut r.ep);
    let _ = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    let call = r.answer(t0 + ms(2), c);
    assert!(call.r.is_ok(), "X' completes under the first PSK, K");
    call.one_msg2_to::<S>(at(5002), 2, "X'");
}

// ═══════════════════════════════════════════════════════════════════════
// T19
// ═══════════════════════════════════════════════════════════════════════

fn t19<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let seed = seed_against_b::<S>(&r.key(), true);
    let xi = Id::<S>::seeded(seed);
    assert!(key(&xi) > r.key(), "B wins against X");
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
    let (dial, _core) =
        r.ep.mint_kem_pending(t0 + ms(2), at(5009), xi.public_static().clone(), S::k())
            .expect("mint_kem_pending");
    let _ = drained(&mut r.ep);
    r.ep.start_attempt(t0 + ms(2), dial);
    let _ = drained(&mut r.ep);
    let call = r.answer(t0 + ms(3), c);
    assert_eq!(call.decaps, 0, "RD4 refuses before the walk");
    assert!(call.out.tx.is_empty(), "nothing sent");
    assert!(r.present(xp), "X' left");
    assert_eq!(call.r, Err(AcceptError::Stale));
}

#[test]
fn rd4_refuses_before_the_walk_spends_a_decapsulation() {
    both!(t19);
}

// ═══════════════════════════════════════════════════════════════════════
// T20
// ═══════════════════════════════════════════════════════════════════════

fn t20<S: Fx>() {
    // (i) Our dial to X is pending and B loses: cancelled at confirmation.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let seed = seed_against_b::<S>(&r.key(), false);
        let xi = Id::<S>::seeded(seed);
        let xk = key(&xi);
        assert!(xk < r.key(), "(i) B loses against X");
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        let (_, sent) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(101));
        let (dial, _core) =
            r.ep.mint_kem_pending(t0 + ms(2), far(9), xi.public_static().clone(), S::k())
                .expect("mint_kem_pending");
        let _ = drained(&mut r.ep);
        r.ep.start_attempt(t0 + ms(2), dial);
        let _ = drained(&mut r.ep);
        let call = r.answer(t0 + ms(3), c);
        let conn = call.r.clone().expect("(i) answered");
        assert_eq!(call.decaps, 1, "(i) the walk ran");
        call.one_msg2_to::<S>(at(5002), 2, "(i)");
        assert!(r.ep.kem_dial_attempts(dial).is_some(), "(i) the dial kept");
        assert_eq!(
            r.ep.replacement_basis(&xk),
            Some(None),
            "(i) the pending row"
        );
        let d = r.confirm(t0 + ms(20), at(5002), sent, &call.out.tx);
        assert_eq!(
            d.other,
            vec![Other::Failed(dial, ConnectError::AlreadyConnected)],
            "(i) the dial cancelled at confirmation"
        );
        let got = r.confirmed();
        assert_eq!(got, conn, "(i) the session answer_kem returned");
        assert_ne!(got, dial, "(i) not the dial's id");
        r.no_outcome("(i) one outcome");
        assert_eq!(r.ep.kem_dial_attempts(dial), None, "(i) the dial gone");
        assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(101))));
    }

    // (ii) A live connection to X: replaced at confirmation.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let xk = key(&xi);
        let (o, osent) = chain(&mut r, t0, &xi, far(7001), 71, ts(90));
        let ocall = r.answer(t0, o);
        let old = ocall.r.clone().expect("(ii) the first session");
        let _ = r.confirm(t0 + ms(1), far(7001), osent, &ocall.out.tx);
        assert_eq!(r.confirmed(), old);
        assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(90))));

        let (c, _) = chain(&mut r, t0 + ms(2), &xi, at(5001), 1, ts(100));
        let (_, sent) = candidate(&mut r, t0 + ms(3), &xi, at(5002), 2, ts(101));
        let call = r.answer(t0 + ms(4), c);
        let conn = call.r.clone().expect("(ii) answered");
        assert_eq!(call.decaps, 1, "(ii) the walk ran");
        call.one_msg2_to::<S>(at(5002), 2, "(ii)");
        assert!(
            call.out.other.is_empty(),
            "(ii) no replacement at message 2"
        );
        assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(90))));
        let d = r.confirm(t0 + ms(20), at(5002), sent, &call.out.tx);
        assert_eq!(d.other, vec![Other::Replaced(old)], "(ii) replaced");
        assert_eq!(r.confirmed(), conn, "(ii) the session answer_kem returned");
        assert_eq!(r.ep.replacement_basis(&xk), Some(Some(ts(101))));
        assert_eq!(r.ep.guard_pins(&xk), 1, "(ii) one key-holder pin");
    }
}

#[test]
fn rehomed_confirmation_replaces_and_cancels_as_on_the_staged_route() {
    both!(t20);
}

// ═══════════════════════════════════════════════════════════════════════
// Added after the mutation pass: properties no test above separates
// ═══════════════════════════════════════════════════════════════════════

/// An eager-demoted candidate (a `Claimed` entry holding a Claimed pin)
/// that claims X and fails `complete()` under the chain's PSK is
/// discarded through the path that releases its pin: none is left.
#[test]
fn a_demoted_candidate_failing_complete_releases_its_claimed_pin() {
    type S = k1024p::Suite;
    let xi = x::<S>();
    let xk = key(&xi);
    let (mut r, _core, c) = t7_setup::<S>();
    let t0 = r.t0;
    let (m, _) = write1::<S>(&xi, &r.pk, ts(101), &Psk::from_bytes([8; 32]));
    let xp = r.park(t0 + ms(1), at(5003), 7, &m);
    assert_eq!(r.ep.guard_pins(&xk), 2, "C's pin and the demoted X''s");
    let call = r.answer(t0 + ms(2), c);
    assert_eq!(call.decaps, 0, "the cached claim costs nothing");
    assert_eq!(call.resp_to::<S>(at(5003)), 0, "X' not answered");
    assert!(!r.present(xp), "X' discarded");
    assert!(!r.present(c), "C gone");
    assert_eq!(r.ep.guard_pins(&xk), 0, "both Claimed pins released");
}

fn demoted_guard_refused<S: Fx>() {
    let xi = x::<S>();
    let xk = key(&xi);
    let (mut r, _core, c) = t7_setup::<S>();
    let t0 = r.t0;
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5003), 7, ts(101));
    assert_eq!(r.ep.guard_pins(&xk), 2, "C's pin and the demoted X''s");
    r.fill(&xk, 200);
    let call = r.answer(t0 + ms(2), c);
    assert_eq!(call.decaps, 0, "the cached claim costs nothing");
    assert_eq!(call.resp_to::<S>(at(5003)), 0, "X' refused by the guard");
    assert!(!r.present(xp), "X' discarded");
    assert!(!r.present(c), "C gone");
    assert_eq!(r.ep.guard_pins(&xk), 0, "both Claimed pins released");
}

/// The same for a demoted candidate the guard's check refuses.
#[test]
fn a_demoted_candidate_refused_by_the_guard_releases_its_claimed_pin() {
    both!(demoted_guard_refused);
}

fn guard_at_equality<S: Fx>() {
    // A candidate claiming exactly the guard's greatest timestamp: refused.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let xk = key(&xi);
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        r.fill(&xk, 150);
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, ts(150));
        let call = r.answer(t0 + ms(2), c);
        assert_eq!(call.decaps, 1, "equal: X' read");
        assert_eq!(call.resp_to::<S>(at(5002)), 0, "equal: X' refused");
        assert!(!r.unconfirmed_from(at(5002)), "equal: no session for X'");
        assert!(!r.present(xp), "equal: X' discarded");
        assert_eq!(r.ep.greatest(&xk), Some(ts(150)), "equal: a check only");
    }
    // One nanosecond above it: admitted.
    {
        let mut r = Rig::<S>::new(8);
        let t0 = r.t0;
        let xi = x::<S>();
        let xk = key(&xi);
        let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
        r.fill(&xk, 150);
        let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5002), 2, Timestamp::new(150, 1));
        let call = r.answer(t0 + ms(2), c);
        assert!(call.r.is_ok(), "above: answered");
        assert_eq!(call.decaps, 1, "above: X' read");
        call.one_msg2_to::<S>(at(5002), 2, "above: X' admitted");
        assert!(!r.present(xp), "above: X' consumed");
    }
}

/// The walk's guard check is strict: a candidate whose claimed timestamp
/// equals the guard's greatest is refused, the next nanosecond admitted.
#[test]
fn the_walks_guard_check_refuses_an_equal_timestamp() {
    both!(guard_at_equality);
}

fn passed_stays_unread<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let zi = Id::<S>::seeded([9; 32]);
    let yi = Id::<S>::seeded([6; 32]);
    let (c1, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (c2, _) = chain(&mut r, t0, &zi, at(5002), 2, ts(100));
    let (y, _) = candidate(&mut r, t0 + ms(1), &yi, at(5003), 3, ts(100));
    let call = r.answer(t0 + ms(2), c1);
    assert_eq!(call.decaps, 1, "C1's walk reads Y");
    assert!(r.present(y), "Y left");
    let call = r.answer(t0 + ms(3), c2);
    assert_eq!(
        call.decaps, 1,
        "Y is still UNREAD: C2's walk reads it again"
    );
    assert!(r.present(y), "Y left again");
}

/// A candidate passed for claiming another static is left UNREAD, so a
/// later walk from the same source key reads it again.
#[test]
fn a_candidate_passed_for_another_claim_stays_unread() {
    both!(passed_stays_unread);
}

fn fault_count_restarts<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let (c0, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (c1, _) = chain(&mut r, t0, &xi, at(5002), 2, ts(101));
    let (xp, _) = candidate(&mut r, t0 + ms(1), &xi, at(5010), 10, ts(110));
    r.counter.fail_next_decaps(1);
    let call = r.answer(t0 + ms(2), c1);
    assert_eq!(call.decaps, 1, "the first walk's faulted read");
    assert_eq!(r.ep.kem_decap_faults(xp), 1, "counted once");
    let (m2, _) = write1::<S>(&xi, &r.pk, ts(111), &S::k());
    let d = r.feed(t0 + ms(3), at(5010), &frames::<S>(11, &m2, &r.pk));
    assert!(d.other.is_empty(), "refreshed in place");
    assert_eq!(r.ep.intro_sender_index(xp), Some(11), "the new bytes");
    r.counter.fail_next_decaps(1);
    let call = r.answer(t0 + ms(4), c0);
    assert_eq!(call.decaps, 1, "the new bytes are decapsulated");
    assert_eq!(
        r.ep.kem_decap_faults(xp),
        1,
        "a distinct message 1 starts again at 1"
    );
}

/// Ruling 293's count on the walk's reader follows the bytes: a candidate
/// refreshed in place with a distinct message 1 starts again at 1.
#[test]
fn a_walk_fault_count_starts_again_at_one_on_new_bytes() {
    both!(fault_count_restarts);
}

fn older_not_first<S: Fx>() {
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let _first = r.park(t0, far(7000), 70, &rubbish::<S>());
    let (older, _) = candidate(&mut r, t0, &xi, at(5009), 9, ts(99));
    let (c, _) = chain(&mut r, t0 + ms(1), &xi, at(5001), 1, ts(100));
    let call = r.answer(t0 + ms(2), c);
    assert!(call.r.is_ok(), "answered");
    assert_eq!(call.decaps, 0, "no candidate");
    call.one_msg2_to::<S>(at(5001), 1, "C's own");
    assert!(r.present(older), "the older entry left");
}

/// T8 (i) with the older entry NOT the endpoint's first park, so the
/// park-order floor is the chain's own and not zero by coincidence.
#[test]
fn an_older_entry_not_parked_first_is_never_a_candidate() {
    both!(older_not_first);
}

/// pqIKpsk1: a candidate claiming another static under another PSK is
/// left parked; its claim is compared before `complete()` runs.
#[test]
fn another_claim_under_another_psk_is_left_parked() {
    type S = k1024p::Suite;
    let mut r = Rig::<S>::new(8);
    let t0 = r.t0;
    let xi = x::<S>();
    let yi = Id::<S>::seeded([6; 32]);
    let (c, _) = chain(&mut r, t0, &xi, at(5001), 1, ts(100));
    let (m, _) = write1::<S>(&yi, &r.pk, ts(100), &Psk::from_bytes([8; 32]));
    let y = r.park(t0 + ms(1), at(5002), 12, &m);
    let call = r.answer(t0 + ms(2), c);
    assert_eq!(call.decaps, 1, "Y read once");
    assert_eq!(call.resp_to::<S>(at(5002)), 0, "Y not answered");
    assert_eq!(r.ep.intro_source(y), Some(at(5002)), "Y left as found");
    assert_eq!(r.ep.intro_sender_index(y), Some(12), "Y's index");
}

/// The KEM final verb on a DH endpoint's checked (`Proven`) chain: `Stale`,
/// the chain left as it is, and the classical `accept` then answers it.
#[test]
fn answer_kem_on_a_dh_chain_answers_stale_and_leaves_it() {
    use crate::identity::SoftwareIdentity;
    use crate::packet::ReferenceSuite;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    let dh = |seed: u8| -> SoftwareIdentity<ReferenceSuite> {
        SoftwareIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
    };
    let t0 = Instant::now();
    let res_addr = v4(10, 6, 0, 1, 6001);
    let ini_addr = v4(10, 6, 0, 2, 6002);
    let res_id = dh(1);
    let res_pk = *res_id.public_static();
    let mut ep = Endpoint::new(t0, Config::default(), res_id, [2; 32]);
    let _ = drained(&mut ep);
    let mut dialler = Endpoint::new(t0, Config::default(), dh(41), [42; 32]);
    let (dconn, _dc) = dialler
        .mint_pending(t0, res_addr, res_pk, ())
        .expect("a DH dial is admitted");
    dialler.start_attempt(t0, dconn);
    let init = drained(&mut dialler).tx;
    assert_eq!(init.len(), 1, "one Init");
    assert_eq!(
        ep.handle_datagram(t0, ini_addr, &init[0].data),
        Disposition::Done
    );
    let ids: Vec<IntroId> = drained(&mut ep)
        .other
        .iter()
        .filter_map(|o| match o {
            Other::Intro(id, _) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 1, "one IntroReady");
    let id = ids[0];
    ep.read_identity(t0, id).expect("a classical read");
    ep.authenticate(t0, id, ())
        .expect("a classical authenticate");
    let _ = drained(&mut ep);
    assert_eq!(ep.answer_kem(t0, id), Err(AcceptError::Stale));
    let d = drained(&mut ep);
    assert!(d.tx.is_empty(), "nothing sent");
    assert_eq!(ep.intro_source(id), Some(ini_addr), "the chain left");
    assert!(ep.accept(t0, id).is_ok(), "the classical verb answers it");
}
