//! Acceptance tests of the KEM responder in the endpoint core: from a
//! parked message 1 through the claim read, the guard check, message 2 and
//! the unconfirmed set to a confirmed, installed connection (rulings 290,
//! 291, 293, 296, 298, 299, 300, 301, 302).
//!
//! Written from the slice contract, blind to the implementation. Each
//! `#[test]` carries one fixed name and runs on both parameter sets
//! (ML-KEM-768 pqIK and ML-KEM-1024 pqIKpsk1) unless its contract entry
//! names one. Every test names the broken build it exists to turn red, and
//! asserts from the side that separates that build from the correct one.
//! Expected values are literals: the fragment counts and lengths, the
//! 30 / 31 / 44 / 39 byte datagrams, the 4 s lifetime, the bound of 216,
//! the 10 s / 25 s keepalive and death instants and the 1.024 s probe.
//!
//! No KEM dial exists yet, so the initiator is driven by hand through the
//! seam: message 1 is written with `HandshakeSteps::write_msg1` and framed
//! with `frame_init_frags`; message 2 is joined from the responder's
//! `RESP_FRAG` transmits and read with `read_msg2`; records are sealed with
//! the seam's `seal` under a `DataHeader`.
//!
//! Explicit instants only: `t0` is read once per test and every later
//! instant is `t0` plus a `Duration`. Nothing sleeps; the cores never read
//! a clock.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::provider::{CryptoKeyProvider, DhProvider};
use hiss::psk::Psk;
use packtool::Packet;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use crate::config::Config;
use crate::constants;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::endpoint::unconfirmed::NeverConfirmed;
use crate::core::{
    ConnEvent, ConnOutput, Connection, ConnectionId, Disposition, Endpoint, EndpointOutput,
    IntroId, TimerKind, Timestamp, ToEndpoint, Transmit,
};
use crate::error::{AcceptError, AuthError, ConnectionLost, IntroError};
use crate::identity::kem::SoftwareKemProvider;
use crate::identity::{
    Identity, PrivateKeyOf, PublicKeyOf, SoftwareCurve, SoftwareIdentity, SoftwareKey,
    SoftwareProvider,
};
use crate::packet::fragment::{chunk_offset, frag_count, frame_init_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{DataHeader, Handshake, HandshakeSteps, Mac1Key, ReferenceSuite, SessionKeys};
use crate::testutil::Capture;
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

/// One parameter set: its literals (contract 5.1) and its PSK.
trait Fx: KemHandshake {
    /// Message 1's length: 3500 / 4748.
    const L_MSG1: usize;
    /// INIT_FRAG count: 3 / 5.
    const L_INIT_FRAGS: usize;
    /// Message 2's length: 2208 / 3168.
    const L_MSG2: usize;
    /// RESP_FRAG count: 2 / 3.
    const L_RESP_FRAGS: usize;
    /// Every RESP_FRAG's datagram length: 1131 / 1083.
    const L_RESP_FRAG_LEN: usize;
    /// The PSK both sides use ([9; 32] on pqIKpsk1; none on pqIK).
    fn psk() -> <Self as Handshake>::Psk;
    /// A PSK other than [`psk`](Fx::psk), where the suite has one.
    fn wrong_psk() -> Option<<Self as Handshake>::Psk>;
}

impl Fx for k768::Suite {
    const L_MSG1: usize = 3500;
    const L_INIT_FRAGS: usize = 3;
    const L_MSG2: usize = 2208;
    const L_RESP_FRAGS: usize = 2;
    const L_RESP_FRAG_LEN: usize = 1131;
    fn psk() -> <Self as Handshake>::Psk {}
    fn wrong_psk() -> Option<<Self as Handshake>::Psk> {
        None
    }
}

impl Fx for k1024p::Suite {
    const L_MSG1: usize = 4748;
    const L_INIT_FRAGS: usize = 5;
    const L_MSG2: usize = 3168;
    const L_RESP_FRAGS: usize = 3;
    const L_RESP_FRAG_LEN: usize = 1083;
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
    }
    fn wrong_psk() -> Option<<Self as Handshake>::Psk> {
        Some(Psk::from_bytes([10; 32]))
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

const NS: Duration = Duration::from_nanos(1);
/// The default unconfirmed lifetime, 4 s, as a literal.
const LIFE: Duration = Duration::from_secs(4);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

fn ts(secs: u64) -> Timestamp {
    Timestamp::new(secs, 0)
}

/// Message 1's source in most tests.
fn src_a() -> SocketAddr {
    v4(10, 5, 0, 1, 5001)
}

/// Another source.
fn src_b() -> SocketAddr {
    v4(10, 5, 0, 2, 5002)
}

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

fn drain<I: Identity>(ep: &mut Endpoint<I>) -> Vec<EndpointOutput<I::Suite>> {
    drain_t(ep).0
}

/// The transmits among `outs`.
fn txs<C: SessionKeys>(outs: Vec<EndpointOutput<C>>) -> Vec<Transmit> {
    outs.into_iter()
        .filter_map(|o| match o {
            EndpointOutput::Transmit(t) => Some(t),
            _ => None,
        })
        .collect()
}

/// `outs`, every one a transmit (no Replaced, Contested, HandshakeFailed,
/// ToConnection or IntroReady among them).
fn only_txs<C: SessionKeys>(outs: Vec<EndpointOutput<C>>) -> Vec<Transmit> {
    outs.into_iter()
        .map(|o| match o {
            EndpointOutput::Transmit(t) => t,
            other => panic!("expected only Transmit outputs, got {other:?}"),
        })
        .collect()
}

/// No act-on-claim output: no Replaced, Contested, HandshakeFailed or
/// ToConnection (ruling 290 item 3, ruling 294's no contested mark).
fn assert_no_claim_act<C: SessionKeys>(outs: &[EndpointOutput<C>], when: &str) {
    for o in outs {
        assert!(
            !matches!(
                o,
                EndpointOutput::Replaced(_)
                    | EndpointOutput::Contested(_)
                    | EndpointOutput::HandshakeFailed(..)
                    | EndpointOutput::ToConnection(..)
            ),
            "{when}: no act-on-claim output, got {o:?}"
        );
    }
}

fn readies<C: SessionKeys>(outs: &[EndpointOutput<C>]) -> Vec<(IntroId, SocketAddr)> {
    outs.iter()
        .filter_map(|o| match o {
            EndpointOutput::IntroReady(id, src) => Some((*id, *src)),
            _ => None,
        })
        .collect()
}

/// A forged record for `idx`: `DataHeader(idx, counter)` ‖ 40 bytes of 0xA5.
fn forged(idx: u32, counter: u64) -> Vec<u8> {
    let header = Packet::pack(&DataHeader::new(idx, counter));
    let header: &[u8] = header.as_ref();
    let mut d = header.to_vec();
    d.extend_from_slice(&[0xA5; 40]);
    d
}

fn confirmed<C: SessionKeys>(
    o: Option<KemOutcome<C>>,
    what: &str,
) -> (ConnectionId, Box<Connection<C>>) {
    match o {
        Some(KemOutcome::Confirmed(conn, born)) => (conn, born),
        Some(KemOutcome::NeverConfirmed(conn, why)) => {
            panic!("{what}: expected Confirmed, got NeverConfirmed({conn:?}, {why:?})")
        }
        None => panic!("{what}: expected Confirmed, got no outcome"),
    }
}

fn never<C: SessionKeys>(o: Option<KemOutcome<C>>, what: &str) -> (ConnectionId, NeverConfirmed) {
    match o {
        Some(KemOutcome::NeverConfirmed(conn, why)) => (conn, why),
        Some(KemOutcome::Confirmed(conn, _)) => {
            panic!("{what}: expected NeverConfirmed, got Confirmed({conn:?})")
        }
        None => panic!("{what}: expected NeverConfirmed, got no outcome"),
    }
}

fn no_outcome<I: Identity>(ep: &mut Endpoint<I>, what: &str) {
    match ep.take_kem_outcome() {
        None => {}
        Some(KemOutcome::Confirmed(conn, _)) => {
            panic!("{what}: no outcome, got Confirmed({conn:?})")
        }
        Some(KemOutcome::NeverConfirmed(conn, why)) => {
            panic!("{what}: no outcome, got NeverConfirmed({conn:?}, {why:?})")
        }
    }
}

/// A connection's outputs up to its terminal `Timeout`.
fn cdrain<C: SessionKeys>(c: &mut Connection<C>) -> (Vec<ConnOutput>, Option<Instant>) {
    let mut outs = Vec::new();
    for _ in 0..100_000 {
        match c.poll_output() {
            ConnOutput::Timeout(t) => return (outs, t),
            other => outs.push(other),
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

fn ctxs(outs: &[ConnOutput]) -> Vec<Transmit> {
    outs.iter()
        .filter_map(|o| match o {
            ConnOutput::Transmit(t) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn closed_timed_out(outs: &[ConnOutput]) -> bool {
    outs.contains(&ConnOutput::Event(ConnEvent::Closed(
        ConnectionLost::TimedOut,
    )))
}

fn same_key<S: Fx>(a: &Pk<S>, b: &Pk<S>) -> bool {
    a.as_ref() == b.as_ref()
}

// ═══════════════════════════════════════════════════════════════════════
// Driving both sides
// ═══════════════════════════════════════════════════════════════════════

/// The responder: identity seeded [1; 32], endpoint rng [2; 32], drained.
fn responder<S: Fx>(t0: Instant, config: Config) -> (Ep<S>, KemCounter, Pk<S>) {
    let res = Id::<S>::seeded([1; 32]);
    let counter = res.counter();
    let pk = res.public_static().clone();
    let mut ep = Endpoint::new(t0, config, res, [2; 32]);
    let _ = drain(&mut ep);
    (ep, counter, pk)
}

fn initiator<S: Fx>(seed: u8) -> (Id<S>, Pk<S>) {
    let ini = Id::<S>::seeded([seed; 32]);
    let pk = ini.public_static().clone();
    (ini, pk)
}

/// Message 1 from `ini` to `to`, carrying `stamp`, under `psk`.
fn write1<S: Fx>(
    ini: &Id<S>,
    to: &Pk<S>,
    stamp: Timestamp,
    psk: &<S as Handshake>::Psk,
) -> (Vec<u8>, Sent<S>) {
    let (provider, key) = match ini.open() {
        Ok(p) => p,
        Err(e) => match e {},
    };
    let state = <S as HandshakeSteps<Prov>>::initiator(provider, constants::PROLOGUE, to.clone());
    let (msg1, sent) = <S as HandshakeSteps<Prov>>::write_msg1(state, key, psk, &stamp.encode())
        .expect("write_msg1");
    assert_eq!(msg1.len(), S::L_MSG1, "message 1's length");
    (msg1, sent)
}

/// Message 1's INIT_FRAGs, mac1 keyed on the responder's static `to`.
fn frames<S: Fx>(sender_index: u32, msg1: &[u8], to: &Pk<S>) -> Vec<Vec<u8>> {
    let f =
        frame_init_frags::<S>(sender_index, msg1, &Mac1Key::derive(to.as_ref())).expect("framed");
    assert_eq!(f.len(), S::L_INIT_FRAGS, "INIT_FRAG count");
    f
}

/// Feed every datagram from `src` at `now` (each `Done`) and drain.
fn feed<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    frames: &[Vec<u8>],
) -> Vec<EndpointOutput<S>> {
    for f in frames {
        assert_eq!(
            ep.handle_datagram(now, src, f),
            Disposition::Done,
            "an INIT_FRAG is Done"
        );
    }
    drain(ep)
}

/// Feed and return the one `IntroReady`'s id.
fn park<S: Fx>(ep: &mut Ep<S>, now: Instant, src: SocketAddr, frames: &[Vec<u8>]) -> IntroId {
    let outs = feed(ep, now, src, frames);
    let r = readies(&outs);
    assert_eq!(r.len(), 1, "one IntroReady per message 1");
    assert_eq!(r[0].1, src, "IntroReady names message 1's source");
    r[0].0
}

/// The responder's ladder on a parked entry: read, authenticate, answer.
fn ladder<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    id: IntroId,
    ini_pk: &Pk<S>,
    stamp: Timestamp,
) -> (ConnectionId, Vec<Transmit>) {
    let claimed = ep
        .read_identity(now, id)
        .expect("read_identity on a KEM message 1");
    assert!(
        same_key::<S>(&claimed, ini_pk),
        "read_identity answers the claimed static"
    );
    let _ = drain(ep);
    let (k, t) = ep
        .authenticate(now, id, S::psk())
        .expect("authenticate on a KEM chain");
    assert!(
        same_key::<S>(&k, ini_pk),
        "authenticate answers the claimed static"
    );
    assert_eq!(t, stamp, "authenticate answers the claimed timestamp");
    let _ = drain(ep);
    let conn = ep
        .answer_kem(now, id)
        .expect("answer_kem on a checked chain");
    (conn, only_txs(drain(ep)))
}

/// The responder's index, read from the RESP_FRAGs' sender_index.
fn resp_index<S: Fx>(tx: &[Transmit]) -> u32 {
    match classify_kem::<S>(&tx[0].data) {
        Some(KemInbound::RespFrag { header, .. }) => header.sender_index,
        _ => panic!("a message 2 transmit is a RESP_FRAG"),
    }
}

/// The initiator joins message 2 from `tx` and splits.
fn join<S: Fx>(sent: Sent<S>, tx: &[Transmit]) -> (u32, S::Seal) {
    let count = frag_count(S::L_MSG2, constants::kem::RESP_FRAG_OVERHEAD);
    assert_eq!(count, S::L_RESP_FRAGS, "RESP_FRAG count");
    assert_eq!(
        tx.len(),
        S::L_RESP_FRAGS,
        "message 2 is sent as RESP_FRAG-count datagrams"
    );
    let mut msg2 = vec![0u8; S::L_MSG2];
    let mut idx = None;
    for t in tx {
        match classify_kem::<S>(&t.data) {
            Some(KemInbound::RespFrag { header, chunk, .. }) => {
                idx = Some(header.sender_index);
                let off = chunk_offset(S::L_MSG2, count, usize::from(header.frag_index));
                msg2[off..off + chunk.len()].copy_from_slice(chunk);
            }
            _ => panic!("a message 2 transmit classifies as a RESP_FRAG"),
        }
    }
    let transport = <S as HandshakeSteps<Prov>>::read_msg2(sent, &msg2).expect("read_msg2");
    let epoch = NonZeroU64::new(constants::REKEY_EPOCH_MSGS).expect("nonzero");
    let (seal, _open) = S::into_datagram(transport, epoch);
    (idx.expect("one fragment at least"), seal)
}

/// A sealed record `DataHeader(idx, counter)` ‖ seal(plaintext).
fn rec<S: Fx>(seal: &mut S::Seal, idx: u32, plaintext: &[u8]) -> Vec<u8> {
    let counter = S::next_counter(seal);
    let header = Packet::pack(&DataHeader::new(idx, counter));
    let header: &[u8] = header.as_ref();
    let mut out = vec![0u8; plaintext.len() + 16];
    let (c, n) = S::seal(seal, header, plaintext, &mut out).expect("seal");
    assert_eq!(c, counter, "next_counter predicts the sealed counter");
    let mut d = header.to_vec();
    d.extend_from_slice(&out[..n]);
    d
}

/// An empty keepalive record (30 bytes on the wire).
fn keepalive<S: Fx>(seal: &mut S::Seal, idx: u32) -> Vec<u8> {
    let d = rec::<S>(seal, idx, &[]);
    assert_eq!(d.len(), 30, "the empty keepalive is 30 bytes");
    d
}

/// A PING record (31 bytes on the wire).
fn ping<S: Fx>(seal: &mut S::Seal, idx: u32) -> Vec<u8> {
    let d = rec::<S>(seal, idx, &[0x01]);
    assert_eq!(d.len(), 31, "a PING is 31 bytes");
    d
}

/// One answered session, as the initiator holds it.
struct Sess<S: Fx> {
    conn: ConnectionId,
    idx: u32,
    seal: S::Seal,
}

/// Park message 1 from `ini` at `src`, run the ladder, join message 2.
fn session<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    ini: &Id<S>,
    res_pk: &Pk<S>,
    src: SocketAddr,
    sender_index: u32,
    stamp: Timestamp,
) -> Sess<S> {
    let ini_pk = ini.public_static().clone();
    let (m1, sent) = write1::<S>(ini, res_pk, stamp, &S::psk());
    let id = park(ep, now, src, &frames::<S>(sender_index, &m1, res_pk));
    let (conn, tx) = ladder(ep, now, id, &ini_pk, stamp);
    let (idx, seal) = join::<S>(sent, &tx);
    Sess { conn, idx, seal }
}

/// Deliver `d` from `src`; it must confirm `sess`.
fn confirm_with<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    sess: &Sess<S>,
    d: &[u8],
) -> Box<Connection<S>> {
    assert_eq!(
        ep.handle_datagram(now, src, d),
        Disposition::Done,
        "a confirmation is Done"
    );
    let (conn, born) = confirmed(ep.take_kem_outcome(), "the confirming record");
    assert_eq!(
        conn, sess.conn,
        "the born connection carries answer_kem's id"
    );
    born
}

/// Confirm `sess` with an empty keepalive from `src`.
fn confirm_ka<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    sess: &mut Sess<S>,
) -> Box<Connection<S>> {
    let d = keepalive::<S>(&mut sess.seal, sess.idx);
    confirm_with(ep, now, src, sess, &d)
}

/// Retire a born connection's row and pin (the connection's Retired).
fn retire<S: Fx>(ep: &mut Ep<S>, now: Instant, sess: &Sess<S>) {
    ep.handle_connection_event(
        now,
        sess.conn,
        ToEndpoint::Retired {
            our_index: sess.idx,
        },
    );
    let _ = drain(ep);
}

/// A record from `src` that finds nothing: `Done`, no outcome.
fn finds_nothing<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    sess: &mut Sess<S>,
    what: &str,
) {
    let d = keepalive::<S>(&mut sess.seal, sess.idx);
    assert_eq!(
        ep.handle_datagram(now, src, &d),
        Disposition::Done,
        "{what}: Done"
    );
    no_outcome(ep, what);
}

// ═══════════════════════════════════════════════════════════════════════
// T1-T17
// ═══════════════════════════════════════════════════════════════════════

fn t1<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _counter, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let (m1, sent) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
    // The forger holds public keys only: it cannot run read_msg2.
    drop(sent);
    let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
    let (conn, tx) = ladder(&mut ep, t0, id, &ipk, ts(7));
    assert_eq!(
        tx.len(),
        S::L_RESP_FRAGS,
        "message 2 is answered to the forger"
    );
    no_outcome(&mut ep, "after message 2");
    assert_eq!(ep.unconfirmed().len(), 1);
    assert_eq!(
        ep.greatest(ipk.as_ref()),
        None,
        "no guard write at message 2"
    );
    assert_eq!(
        ep.replacement_basis(ipk.as_ref()),
        None,
        "no static row at message 2"
    );
    assert_eq!(ep.guard_pins(ipk.as_ref()), 0);
    let idx = resp_index::<S>(&tx);
    for i in 0..50 {
        for src in [src_a(), src_b()] {
            assert_eq!(
                ep.handle_datagram(t0 + ms(10), src, &forged(idx, i)),
                Disposition::Done
            );
        }
    }
    assert!(txs(drain(&mut ep)).is_empty(), "forgeries draw no transmit");
    no_outcome(&mut ep, "after 100 forgeries");
    assert_eq!(ep.unconfirmed().minted(), 0, "no confirmation minted");
    assert_eq!(ep.greatest(ipk.as_ref()), None);
    assert_eq!(ep.replacement_basis(ipk.as_ref()), None);
    assert_eq!(ep.guard_pins(ipk.as_ref()), 0);
    ep.handle_timeout(t0 + LIFE);
    assert!(txs(drain(&mut ep)).is_empty(), "the reap sends nothing");
    assert_eq!(
        never(ep.take_kem_outcome(), "reap"),
        (conn, NeverConfirmed::Reaped)
    );
    assert_eq!(
        ep.handle_datagram(t0 + LIFE, src_a(), &forged(idx, 50)),
        Disposition::Done
    );
    no_outcome(&mut ep, "after the reap");
}

#[test]
fn forger_with_public_keys_gets_msg2_but_never_a_connection() {
    both!(t1);
}

fn t2<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
    let born = confirm_ka(&mut ep, t0 + ms(80), src_a(), &mut s);
    assert!(born.is_established());
    assert_eq!(born.remote_address(), Some(src_a()));
    assert_eq!(ep.unconfirmed().minted(), 1);
    assert_eq!(ep.unconfirmed().len(), 0);
    assert_eq!(ep.greatest(ipk.as_ref()), Some(ts(7)));
    assert_eq!(ep.replacement_basis(ipk.as_ref()), Some(Some(ts(7))));
}

#[test]
fn an_empty_keepalive_confirms() {
    both!(t2);
}

fn t3<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
    assert_eq!(
        ep.next_deadline(),
        Some(t0 + LIFE),
        "the reap deadline before the forgeries"
    );
    for i in 0..1000 {
        assert_eq!(
            ep.handle_datagram(t0 + ms(50), src_b(), &forged(s.idx, i)),
            Disposition::Done
        );
    }
    assert_eq!(ep.unconfirmed().minted(), 0);
    assert_eq!(ep.unconfirmed().len(), 1);
    assert_eq!(
        ep.next_deadline(),
        Some(t0 + LIFE),
        "a failed open moves no deadline"
    );
    let (outs, timeout) = drain_t(&mut ep);
    assert!(txs(outs).is_empty());
    assert_eq!(timeout, Some(t0 + LIFE));
    no_outcome(&mut ep, "after 1000 forgeries");
    assert_eq!(
        S::next_counter(&s.seal),
        0,
        "the genuine PING is the initiator's first seal"
    );
    let d = ping::<S>(&mut s.seal, s.idx);
    let _born = confirm_with(&mut ep, t0 + ms(60), src_a(), &s, &d);
}

#[test]
fn a_thousand_forgeries_move_nothing_then_ping_confirms() {
    both!(t3);
}

fn t4<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    // Case (i): a fresh static, step by step.
    let (m1, sent) = write1::<S>(&ini, &rpk, ts(10), &S::psk());
    let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
    let nothing = |ep: &mut Ep<S>, when: &str| {
        assert_eq!(ep.greatest(&k), None, "{when}: greatest");
        assert_eq!(ep.guard_outstanding(&k), 0, "{when}: outstanding");
        assert_eq!(ep.guard_pins(&k), 0, "{when}: pins");
        assert_eq!(ep.replacement_basis(&k), None, "{when}: static row");
    };
    ep.read_identity(t0, id).expect("read");
    assert_no_claim_act(&drain(&mut ep), "after read_identity");
    nothing(&mut ep, "after read_identity");
    ep.authenticate(t0, id, S::psk()).expect("authenticate");
    assert_no_claim_act(&drain(&mut ep), "after authenticate");
    nothing(&mut ep, "after authenticate");
    let conn = ep.answer_kem(t0, id).expect("answer");
    let tx = only_txs(drain(&mut ep));
    nothing(&mut ep, "after answer_kem");
    let (idx, seal) = join::<S>(sent, &tx);
    let mut s = Sess { conn, idx, seal };
    // Case (ii): a prior entry at ts 10, its connection retired.
    let _born = confirm_ka(&mut ep, t0 + ms(10), src_a(), &mut s);
    assert_eq!(ep.greatest(&k), Some(ts(10)));
    retire(&mut ep, t0 + ms(20), &s);
    assert_eq!(ep.replacement_basis(&k), None, "retired: no row");
    let (m1, sent) = write1::<S>(&ini, &rpk, ts(20), &S::psk());
    let id = park(&mut ep, t0 + ms(100), src_a(), &frames::<S>(2, &m1, &rpk));
    let prior = |ep: &mut Ep<S>, when: &str| {
        assert_eq!(
            ep.greatest(&k),
            Some(ts(10)),
            "{when}: greatest stays ts 10"
        );
        assert_eq!(ep.guard_outstanding(&k), 0, "{when}: nothing provisional");
        assert_eq!(ep.replacement_basis(&k), None, "{when}: no row");
    };
    ep.read_identity(t0 + ms(100), id).expect("read");
    assert_no_claim_act(&drain(&mut ep), "(ii) after read_identity");
    prior(&mut ep, "(ii) after read_identity");
    ep.authenticate(t0 + ms(100), id, S::psk())
        .expect("authenticate");
    assert_no_claim_act(&drain(&mut ep), "(ii) after authenticate");
    prior(&mut ep, "(ii) after authenticate");
    let conn = ep.answer_kem(t0 + ms(100), id).expect("answer");
    let tx = only_txs(drain(&mut ep));
    prior(&mut ep, "(ii) after answer_kem");
    let (idx, seal) = join::<S>(sent, &tx);
    let mut s2 = Sess { conn, idx, seal };
    let _born = confirm_ka(&mut ep, t0 + ms(150), src_a(), &mut s2);
    assert_eq!(ep.greatest(&k), Some(ts(20)), "written at confirmation");
}

#[test]
fn claims_write_nothing_before_confirmation() {
    both!(t4);
}

fn t5_window<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(10));
    let _born = confirm_ka(&mut ep, t0, src_a(), &mut s);
    assert_eq!(ep.guard_pins(&k), 1, "a KeyHolder pin at confirmation");
    retire(&mut ep, t0, &s);
    assert_eq!(ep.guard_pins(&k), 0);
    assert_eq!(ep.greatest(&k), Some(ts(10)));
    ep.set_unconfirmed_limits(16, Duration::from_secs(60));
    let t1 = t0 + ms(100);
    let (m1, sent) = write1::<S>(&ini, &rpk, ts(20), &S::psk());
    let id = park(&mut ep, t1, src_a(), &frames::<S>(2, &m1, &rpk));
    ep.read_identity(t1, id).expect("read");
    assert_eq!(ep.guard_pins(&k), 1, "the Claimed pin after read_identity");
    ep.authenticate(t1, id, S::psk()).expect("authenticate");
    assert_eq!(
        ep.guard_pins(&k),
        1,
        "still the Claimed pin after authenticate"
    );
    let conn = ep.answer_kem(t1, id).expect("answer");
    let tx = only_txs(drain(&mut ep));
    assert_eq!(
        ep.guard_pins(&k),
        0,
        "the Claimed pin is released at message 2"
    );
    let (idx, seal) = join::<S>(sent, &tx);
    let mut s2 = Sess { conn, idx, seal };
    // The unpinned entry ages during the unconfirmed window.
    let mut d = t1;
    for _ in 0..16 {
        d = ep.next_deadline().expect("a deadline is announced");
        assert!(
            d <= t0 + Duration::from_secs(15) + ms(100),
            "the entry ages by t0 + 15.1 s, not later: {d:?}"
        );
        assert!(
            d < t1 + Duration::from_secs(60),
            "before the session's reap"
        );
        ep.handle_timeout(d);
        let _ = drain(&mut ep);
        if ep.greatest(&k).is_none() {
            break;
        }
    }
    assert_eq!(
        ep.greatest(&k),
        None,
        "the entry is evictable during the window"
    );
    assert_eq!(
        ep.unconfirmed().len(),
        1,
        "the session outlives its guard entry"
    );
    let _born = confirm_ka(&mut ep, d, src_a(), &mut s2);
    assert_eq!(
        ep.greatest(&k),
        Some(ts(20)),
        "the confirmation write re-creates the entry"
    );
    assert_eq!(ep.guard_pins(&k), 1, "a KeyHolder pin at confirmation");
}

fn t5_live<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(10));
    let _born = confirm_ka(&mut ep, t0, src_a(), &mut s);
    assert_eq!(ep.guard_pins(&k), 1);
    let (m1, _sent) = write1::<S>(&ini, &rpk, ts(20), &S::psk());
    let id = park(&mut ep, t0 + ms(5), src_b(), &frames::<S>(2, &m1, &rpk));
    ep.read_identity(t0 + ms(5), id).expect("read");
    assert_eq!(
        ep.guard_pins(&k),
        2,
        "the Claimed pin beside the KeyHolder pin"
    );
    ep.authenticate(t0 + ms(5), id, S::psk())
        .expect("authenticate");
    ep.answer_kem(t0 + ms(5), id).expect("answer");
    let _ = drain(&mut ep);
    assert_eq!(
        ep.guard_pins(&k),
        1,
        "the Claimed pin released at message 2"
    );
}

#[test]
fn claimed_pin_released_at_msg2_keyholder_pin_at_confirmation() {
    t5_window::<k768::Suite>();
    both!(t5_live);
}

fn t6<S: Fx>() {
    let t0 = Instant::now();
    let a = v4(10, 5, 0, 1, 5001);
    let b = v4(10, 5, 0, 2, 5002);
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, a, 1, ts(7));
    let mut born = confirm_ka(&mut ep, t0 + ms(80), b, &mut s);
    assert_eq!(
        born.amplification_budget(),
        Some((0, 30)),
        "3 x the confirming datagram only"
    );
    assert_eq!(
        born.remote_address(),
        Some(b),
        "born at the confirming source"
    );
    let (outs, _) = cdrain(&mut born);
    assert!(
        outs.contains(&ConnOutput::Event(ConnEvent::Established)),
        "Established at T_c"
    );
    assert!(
        !outs
            .iter()
            .any(|o| matches!(o, ConnOutput::Event(ConnEvent::AddressMoved { .. }))),
        "no roam on the confirming record: {outs:?}"
    );
}

#[test]
fn connection_born_at_confirming_source_without_roam() {
    both!(t6);
}

fn t7<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
    let first = keepalive::<S>(&mut s.seal, s.idx);
    let _born = confirm_with(&mut ep, t0 + ms(10), src_a(), &s, &first);
    let second = keepalive::<S>(&mut s.seal, s.idx);
    assert_eq!(
        ep.handle_datagram(t0 + ms(20), src_a(), &second),
        Disposition::ForConnection(s.conn)
    );
    no_outcome(&mut ep, "a second record");
    assert_eq!(ep.unconfirmed().minted(), 1);
    assert_eq!(
        ep.handle_datagram(t0 + ms(30), src_a(), &first),
        Disposition::ForConnection(s.conn)
    );
    no_outcome(&mut ep, "the first record replayed");
    assert_eq!(ep.unconfirmed().minted(), 1);
}

#[test]
fn exactly_one_confirmation_event() {
    both!(t7);
}

fn t8<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let (sa, sb, sc) = (
        v4(10, 5, 0, 1, 5001),
        v4(10, 5, 0, 2, 5002),
        v4(10, 5, 0, 3, 5003),
    );
    let _a = session::<S>(&mut ep, t0, &ini, &rpk, sa, 1, ts(200));
    let mut b = session::<S>(&mut ep, t0 + ms(1), &ini, &rpk, sb, 2, ts(100));
    let c = session::<S>(&mut ep, t0 + ms(2), &ini, &rpk, sc, 3, ts(300));
    let _born = confirm_ka(&mut ep, t0 + ms(10), sb, &mut b);
    assert_eq!(
        ep.greatest(&k),
        Some(ts(100)),
        "B's own timestamp is written"
    );
    assert_eq!(ep.replacement_basis(&k), Some(Some(ts(100))));
    let held: Vec<_> = ep
        .unconfirmed()
        .iter()
        .filter(|u| *u.claimed_timestamp().unverified() == ts(300))
        .map(|u| {
            (
                u.conn(),
                u.claimed_static().unverified().as_ref() == k.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        held,
        vec![(c.conn, true)],
        "C is still held with its own claims"
    );
}

#[test]
fn confirmation_releases_only_its_own_claims() {
    both!(t8);
}

fn t9<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let (m1, _sent) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
    let outs = feed(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
    let r = readies(&outs);
    assert_eq!(r.len(), 1);
    let id = r[0].0;
    assert!(txs(outs).is_empty(), "nothing sent at park");
    let (_conn, answer_tx) = ladder(&mut ep, t0, id, &ipk, ts(7));
    let idx = resp_index::<S>(&answer_tx);
    let mut later = Vec::new();
    for i in 0..1000 {
        ep.handle_datagram(t0 + ms(50), src_b(), &forged(idx, i));
    }
    later.extend(txs(drain(&mut ep)));
    for _ in 0..64 {
        match ep.next_deadline() {
            Some(d) if d <= t0 + LIFE => {
                ep.handle_timeout(d);
                later.extend(txs(drain(&mut ep)));
            }
            _ => break,
        }
    }
    assert_eq!(ep.unconfirmed().len(), 0, "reaped by t0 + 4 s");
    assert!(
        later.is_empty(),
        "nothing after message 2's drain: {later:?}"
    );
    assert_eq!(answer_tx.len(), S::L_RESP_FRAGS, "message 2, once");
    for t in &answer_tx {
        assert_eq!(t.data[0], 0x07, "PKT_RESP_FRAG, never a sealed 0x03");
        assert_eq!(t.to, src_a(), "to message 1's source");
        assert_eq!(t.data.len(), S::L_RESP_FRAG_LEN);
        match classify_kem::<S>(&t.data) {
            Some(KemInbound::RespFrag { preimage, mac1, .. }) => {
                assert!(
                    Mac1Key::derive(ipk.as_ref()).verify(preimage, mac1),
                    "mac1 keyed on the initiator"
                );
                assert!(
                    !Mac1Key::derive(rpk.as_ref()).verify(preimage, mac1),
                    "never on our own static"
                );
            }
            _ => panic!("a RESP_FRAG"),
        }
    }
}

#[test]
fn no_sealed_byte_before_confirmation() {
    both!(t9);
}

fn t10<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(50));
    let _born = confirm_ka(&mut ep, t0 + ms(10), src_a(), &mut s);
    assert_eq!(ep.greatest(&k), Some(ts(50)));
    // Equal timestamp: refused at the claim.
    let (m1, _) = write1::<S>(&ini, &rpk, ts(50), &S::psk());
    let id = park(&mut ep, t0 + ms(20), src_b(), &frames::<S>(2, &m1, &rpk));
    ep.read_identity(t0 + ms(20), id).expect("read");
    assert!(
        matches!(
            ep.authenticate(t0 + ms(20), id, S::psk()),
            Err(AuthError::Replay)
        ),
        "ts 50 == 50 is a replay"
    );
    assert!(txs(drain(&mut ep)).is_empty(), "nothing sent on a replay");
    assert!(
        matches!(ep.answer_kem(t0 + ms(20), id), Err(AcceptError::Stale)),
        "the chain is gone"
    );
    assert!(txs(drain(&mut ep)).is_empty());
    assert_eq!(ep.greatest(&k), Some(ts(50)));
    // Fresh timestamp: answered, nothing written.
    let (m1, _) = write1::<S>(&ini, &rpk, ts(51), &S::psk());
    let id = park(
        &mut ep,
        t0 + ms(30),
        v4(10, 5, 0, 3, 5003),
        &frames::<S>(3, &m1, &rpk),
    );
    ep.read_identity(t0 + ms(30), id).expect("read");
    let (got, t) = ep
        .authenticate(t0 + ms(30), id, S::psk())
        .expect("ts 51 passes");
    assert!(same_key::<S>(&got, &ipk));
    assert_eq!(t, ts(51));
    assert_eq!(ep.greatest(&k), Some(ts(50)), "the check writes nothing");
    ep.answer_kem(t0 + ms(30), id).expect("answered");
    let _ = drain(&mut ep);
    assert_eq!(ep.greatest(&k), Some(ts(50)), "message 2 writes nothing");
    // Lower timestamp: refused.
    let (m1, _) = write1::<S>(&ini, &rpk, ts(49), &S::psk());
    let id = park(
        &mut ep,
        t0 + ms(40),
        v4(10, 5, 0, 4, 5004),
        &frames::<S>(4, &m1, &rpk),
    );
    ep.read_identity(t0 + ms(40), id).expect("read");
    assert!(matches!(
        ep.authenticate(t0 + ms(40), id, S::psk()),
        Err(AuthError::Replay)
    ));
}

#[test]
fn replayed_msg1_refused_on_claim_fresh_answered() {
    both!(t10);
}

fn t11<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let far = Timestamp::new(u64::MAX, 999_999_999);
    let s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, far);
    assert_eq!(ep.greatest(&k), None);
    ep.handle_timeout(t0 + LIFE);
    let _ = drain(&mut ep);
    assert_eq!(
        never(ep.take_kem_outcome(), "reap"),
        (s.conn, NeverConfirmed::Reaped)
    );
    assert_eq!(
        ep.greatest(&k),
        None,
        "a never-confirmed far-future timestamp is never recorded"
    );
    let t1 = t0 + Duration::from_secs(5);
    let mut s2 = session::<S>(&mut ep, t1, &ini, &rpk, src_b(), 2, ts(100));
    let _born = confirm_ka(&mut ep, t1 + ms(10), src_b(), &mut s2);
    assert_eq!(ep.greatest(&k), Some(ts(100)));
}

#[test]
fn forged_max_timestamp_never_reaches_the_guard() {
    both!(t11);
}

fn t12<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let (s1, s2) = (v4(10, 5, 0, 1, 5001), v4(10, 5, 0, 2, 5002));
    let mut y = session::<S>(&mut ep, t0, &ini, &rpk, s1, 1, ts(500));
    let mut x = session::<S>(&mut ep, t0 + ms(1), &ini, &rpk, s2, 2, ts(300));
    let _by = confirm_ka(&mut ep, t0 + ms(10), s1, &mut y);
    assert_eq!(ep.greatest(&k), Some(ts(500)));
    retire(&mut ep, t0 + ms(20), &y);
    assert_eq!(ep.replacement_basis(&k), None);
    assert_eq!(ep.greatest(&k), Some(ts(500)));
    let _bx = confirm_ka(&mut ep, t0 + ms(30), s2, &mut x);
    assert_eq!(
        ep.replacement_basis(&k),
        Some(Some(ts(300))),
        "X installs with its own basis"
    );
    assert_eq!(
        ep.greatest(&k),
        Some(ts(500)),
        "the guard keeps the maximum"
    );
}

#[test]
fn guard_never_lowered_but_lower_session_installs() {
    both!(t12);
}

fn t13<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    ep.set_unconfirmed_limits(2, Duration::from_secs(60));
    let (ia, ipa) = initiator::<S>(3);
    let (ib, ipb) = initiator::<S>(4);
    let (ic, ipc) = initiator::<S>(5);
    let (sa, sb, sc) = (
        v4(10, 5, 0, 1, 5001),
        v4(10, 5, 0, 2, 5002),
        v4(10, 5, 0, 3, 5003),
    );
    let (ma, sent_a) = write1::<S>(&ia, &rpk, ts(1), &S::psk());
    let (mb, sent_b) = write1::<S>(&ib, &rpk, ts(1), &S::psk());
    let (mc, sent_c) = write1::<S>(&ic, &rpk, ts(1), &S::psk());
    // Parked C, B, A; answered A, B, C.
    let idc = park(&mut ep, t0, sc, &frames::<S>(3, &mc, &rpk));
    let idb = park(&mut ep, t0, sb, &frames::<S>(2, &mb, &rpk));
    let ida = park(&mut ep, t0, sa, &frames::<S>(1, &ma, &rpk));
    let (ca, txa) = ladder(&mut ep, t0, ida, &ipa, ts(1));
    let (cb, txb) = ladder(&mut ep, t0 + ms(1), idb, &ipb, ts(1));
    no_outcome(&mut ep, "two sessions fit the bound of 2");
    let (cc, txc) = ladder(&mut ep, t0 + ms(2), idc, &ipc, ts(1));
    assert_eq!(
        txc.len(),
        S::L_RESP_FRAGS,
        "only C's RESP_FRAGs in C's drain"
    );
    assert!(txc.iter().all(|t| t.to == sc));
    assert_eq!(ep.unconfirmed().len(), 2);
    assert_eq!(
        never(ep.take_kem_outcome(), "eviction"),
        (ca, NeverConfirmed::Evicted)
    );
    no_outcome(&mut ep, "one eviction");
    let (ia_idx, seal_a) = join::<S>(sent_a, &txa);
    let (ib_idx, seal_b) = join::<S>(sent_b, &txb);
    let (ic_idx, seal_c) = join::<S>(sent_c, &txc);
    let mut a = Sess {
        conn: ca,
        idx: ia_idx,
        seal: seal_a,
    };
    let mut b = Sess {
        conn: cb,
        idx: ib_idx,
        seal: seal_b,
    };
    let mut c = Sess {
        conn: cc,
        idx: ic_idx,
        seal: seal_c,
    };
    finds_nothing(&mut ep, t0 + ms(10), sa, &mut a, "A was evicted");
    let _bb = confirm_ka(&mut ep, t0 + ms(11), sb, &mut b);
    let _bc = confirm_ka(&mut ep, t0 + ms(12), sc, &mut c);
    // The default bound and lifetime.
    let (fresh, _c2, _) = responder::<S>(t0, Config::default());
    assert_eq!(fresh.unconfirmed().cap(), 216, "16 + 50/s x 4 s");
    assert_eq!(fresh.unconfirmed().lifetime(), LIFE);
}

#[test]
fn unconfirmed_bound_evicts_oldest_by_creation() {
    both!(t13);
}

fn t14_at<S: Fx>(limits: Option<Duration>, life: Duration) {
    let t0 = Instant::now();
    let setup = || {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        if let Some(l) = limits {
            ep.set_unconfirmed_limits(16, l);
        }
        let (ini, _ipk) = initiator::<S>(3);
        let s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
        (ep, s)
    };
    // E1: just before the lifetime.
    let (mut e1, mut s1) = setup();
    assert_eq!(
        e1.next_deadline(),
        Some(t0 + life),
        "the reap deadline is announced"
    );
    assert_eq!(drain_t(&mut e1).1, Some(t0 + life));
    e1.handle_timeout(t0 + life - NS);
    assert!(txs(drain(&mut e1)).is_empty());
    assert_eq!(e1.unconfirmed().len(), 1, "not reaped before the lifetime");
    no_outcome(&mut e1, "1 ns early");
    let _born = confirm_ka(&mut e1, t0 + life - NS, src_a(), &mut s1);
    // E2: at the lifetime.
    let (mut e2, mut s2) = setup();
    e2.handle_timeout(t0 + life);
    let (outs, next) = drain_t(&mut e2);
    assert!(txs(outs).is_empty(), "the reap sends nothing");
    assert_eq!(e2.unconfirmed().len(), 0, "reaped at the lifetime");
    assert_eq!(
        never(e2.take_kem_outcome(), "reap"),
        (s2.conn, NeverConfirmed::Reaped)
    );
    assert!(
        next.is_none_or(|n| n > t0 + life),
        "no stale reap deadline: {next:?}"
    );
    finds_nothing(&mut e2, t0 + life, src_a(), &mut s2, "after the reap");
}

fn t14<S: Fx>() {
    t14_at::<S>(None, LIFE);
    t14_at::<S>(Some(Duration::from_secs(2)), Duration::from_secs(2));
}

#[test]
fn reaped_at_lifetime_not_before() {
    both!(t14);
}

fn t15<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let mut sessions = Vec::new();
    for i in 1..=5u32 {
        let at = t0 + ms(u64::from(i));
        sessions.push(session::<S>(
            &mut ep,
            at,
            &ini,
            &rpk,
            src_a(),
            i,
            ts(u64::from(i)),
        ));
    }
    assert_eq!(ep.unconfirmed().len(), 5, "no per-static or per-source cap");
    no_outcome(&mut ep, "nothing evicted");
    let seqs: Vec<u64> = ep.unconfirmed().iter().map(|u| u.answer_seq()).collect();
    assert_eq!(seqs.len(), 5);
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "answer_seq strictly increasing: {seqs:?}"
    );
    for u in ep.unconfirmed().iter() {
        assert_eq!(u.msg1_src(), src_a());
        assert_eq!(u.claimed_static().unverified().as_ref(), ipk.as_ref());
    }
    let first = &mut sessions[0];
    let _born = confirm_ka(&mut ep, t0 + ms(10), src_a(), first);
    assert_eq!(ep.unconfirmed().len(), 4);
}

#[test]
fn no_per_claim_or_per_source_bound() {
    both!(t15);
}

fn slither_events(capture: &Capture) -> Vec<String> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.target.starts_with("slither"))
        .map(|e| e.target)
        .collect()
}

fn t16<S: Fx>() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let (ia, _ipa) = initiator::<S>(3);
    let (ib, _ipb) = initiator::<S>(4);
    // Evict: bound 1, a second answer.
    {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        ep.set_unconfirmed_limits(1, Duration::from_secs(60));
        let mut s1 = session::<S>(&mut ep, t0, &ia, &rpk, src_a(), 1, ts(1));
        let (m2, _sent) = write1::<S>(&ib, &rpk, ts(1), &S::psk());
        let id = park(&mut ep, t0 + ms(1), src_b(), &frames::<S>(2, &m2, &rpk));
        ep.read_identity(t0 + ms(1), id).expect("read");
        ep.authenticate(t0 + ms(1), id, S::psk())
            .expect("authenticate");
        let _ = drain(&mut ep);
        capture.clear();
        ep.answer_kem(t0 + ms(1), id).expect("answer");
        let tx = only_txs(drain(&mut ep));
        assert_eq!(tx.len(), S::L_RESP_FRAGS, "only the newcomer's message 2");
        assert!(
            tx.iter().all(|t| t.to == src_b()),
            "nothing to the evicted session's source"
        );
        assert_eq!(
            never(ep.take_kem_outcome(), "evict"),
            (s1.conn, NeverConfirmed::Evicted)
        );
        assert!(
            slither_events(&capture).is_empty(),
            "evict is silent: {:?}",
            slither_events(&capture)
        );
        finds_nothing(&mut ep, t0 + ms(2), src_a(), &mut s1, "evicted route");
    }
    // Reap.
    {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        let mut s1 = session::<S>(&mut ep, t0, &ia, &rpk, src_a(), 1, ts(1));
        capture.clear();
        ep.handle_timeout(t0 + LIFE);
        assert!(txs(drain(&mut ep)).is_empty(), "reap sends nothing");
        assert_eq!(
            never(ep.take_kem_outcome(), "reap"),
            (s1.conn, NeverConfirmed::Reaped)
        );
        assert!(
            slither_events(&capture).is_empty(),
            "reap is silent: {:?}",
            slither_events(&capture)
        );
        finds_nothing(&mut ep, t0 + LIFE, src_a(), &mut s1, "reaped route");
    }
    // Discard.
    {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        ep.set_unconfirmed_limits(1, Duration::from_secs(60));
        let mut s1 = session::<S>(&mut ep, t0, &ia, &rpk, src_a(), 1, ts(1));
        capture.clear();
        assert!(
            ep.discard_unconfirmed(s1.conn),
            "a held session is discarded"
        );
        assert!(txs(drain(&mut ep)).is_empty(), "discard sends nothing");
        assert_eq!(
            never(ep.take_kem_outcome(), "discard"),
            (s1.conn, NeverConfirmed::Discarded)
        );
        assert!(
            slither_events(&capture).is_empty(),
            "discard is silent: {:?}",
            slither_events(&capture)
        );
        assert_eq!(ep.unconfirmed().len(), 0);
        assert!(
            !ep.discard_unconfirmed(s1.conn),
            "a second discard finds nothing"
        );
        finds_nothing(&mut ep, t0 + ms(1), src_a(), &mut s1, "discarded route");
        let _s2 = session::<S>(&mut ep, t0 + ms(2), &ib, &rpk, src_b(), 2, ts(1));
        no_outcome(&mut ep, "the discarded place was freed: nothing evicted");
        assert_eq!(ep.unconfirmed().len(), 1);
    }
}

#[test]
fn every_ending_sends_nothing() {
    both!(t16);
}

fn t17<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
    let tc = t0 + ms(80);
    let mut born = confirm_ka(&mut ep, tc, src_b(), &mut s);
    assert_eq!(
        born.timer(TimerKind::Liveness),
        None,
        "the death clock is disarmed at install"
    );
    assert_eq!(
        born.timer(TimerKind::Keepalive),
        Some(tc + Duration::from_secs(10)),
        "keepalive at T_c + K_eff"
    );
    let (outs, _) = cdrain(&mut born);
    assert!(outs.contains(&ConnOutput::Event(ConnEvent::Established)));
    assert!(
        ctxs(&outs).is_empty(),
        "a keepalive confirmation draws no reply"
    );
    born.handle_timeout(tc + Duration::from_secs(10) - NS);
    assert!(
        ctxs(&cdrain(&mut born).0).is_empty(),
        "no keepalive before T_c + 10 s"
    );
    born.handle_timeout(tc + Duration::from_secs(10));
    let t = ctxs(&cdrain(&mut born).0);
    assert_eq!(t.len(), 1, "one keepalive at T_c + 10 s");
    assert_eq!(t[0].data.len(), 30);
    assert_eq!(t[0].to, src_b());
    born.handle_timeout(tc + Duration::from_secs(25) - NS);
    assert!(
        !closed_timed_out(&cdrain(&mut born).0),
        "alive 1 ns before T_c + 25 s"
    );
    born.handle_timeout(tc + Duration::from_secs(25));
    let outs = cdrain(&mut born).0;
    assert!(
        closed_timed_out(&outs),
        "Closed(TimedOut) at T_c + 25 s: {outs:?}"
    );
    assert!(ctxs(&outs).is_empty(), "death transmits nothing");
}

#[test]
fn install_at_confirmation_death_at_tc_plus_d_eff() {
    both!(t17);
}

// ═══════════════════════════════════════════════════════════════════════
// T19-T30, T32
// ═══════════════════════════════════════════════════════════════════════

fn t19<S: Fx>() {
    let t0 = Instant::now();
    let (ini, _ipk) = initiator::<S>(3);
    {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
        let born = confirm_ka(&mut ep, t0 + ms(80), src_b(), &mut s);
        assert_eq!(
            born.amplification_budget(),
            Some((0, 30)),
            "keepalive from another source"
        );
    }
    {
        let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
        let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
        let d = ping::<S>(&mut s.seal, s.idx);
        let born = confirm_with(&mut ep, t0 + ms(80), src_b(), &s, &d);
        assert_eq!(
            born.amplification_budget(),
            Some((44, 31)),
            "PING from another source"
        );
    }
}

#[test]
fn other_source_confirmation_credits_only_the_confirming_datagram() {
    both!(t19);
}

fn t20<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
    let tc = t0 + ms(80);
    let d = ping::<S>(&mut s.seal, s.idx);
    let mut born = confirm_with(&mut ep, tc, src_b(), &s, &d);
    assert!(
        born.outstanding_challenge().is_some(),
        "a challenge is armed at confirmation"
    );
    let (outs, mut next) = cdrain(&mut born);
    let first = ctxs(&outs);
    assert_eq!(first.len(), 1, "the reply leaves at T_c");
    assert_eq!(first[0].data.len(), 44, "ACK + PATH_CHALLENGE");
    assert_eq!(first[0].to, src_b());
    let mut sent: Vec<(Duration, usize)> = Vec::new();
    let mut closed_at = None;
    for _ in 0..1000 {
        let Some(at) = next else { break };
        if at > tc + Duration::from_secs(25) {
            break;
        }
        born.handle_timeout(at);
        let (outs, n) = cdrain(&mut born);
        for t in ctxs(&outs) {
            assert_eq!(t.to, src_b());
            sent.push((at - tc, t.data.len()));
        }
        if closed_timed_out(&outs) {
            closed_at = Some(at);
            break;
        }
        next = n;
    }
    assert_eq!(
        sent,
        vec![(ms(1024), 39)],
        "one probe at T_c + 1.024 s, then nothing (budget)"
    );
    let total: usize = 44 + sent.iter().map(|(_, n)| n).sum::<usize>();
    assert!(total <= 93, "3 x 31");
    assert_eq!(
        closed_at,
        Some(tc + Duration::from_secs(25)),
        "Closed(TimedOut) at T_c + 25 s"
    );
}

#[test]
fn confirmation_is_not_validation() {
    both!(t20);
}

fn t21<S: Fx>() {
    let t0 = Instant::now();
    let (ini, _ipk) = initiator::<S>(3);
    // (i) three faults kept, the fourth attempt discards without decapsulating.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        let drops = ep.intro_rate_drops();
        let d0 = counter.decaps();
        counter.fail_next_decaps(3);
        assert!(
            matches!(ep.read_identity(t0, id), Err(IntroError::Local)),
            "fault 1: Local"
        );
        assert_eq!(ep.kem_decap_faults(id), 1);
        assert!(ep.intro_stored_msg1(id).is_some(), "kept after fault 1");
        assert!(
            matches!(ep.authenticate(t0, id, S::psk()), Err(AuthError::Local)),
            "fault 2: Local"
        );
        assert_eq!(ep.kem_decap_faults(id), 2);
        assert!(
            matches!(ep.read_identity(t0, id), Err(IntroError::Local)),
            "fault 3: Local"
        );
        assert_eq!(ep.kem_decap_faults(id), 3);
        assert!(ep.intro_stored_msg1(id).is_some(), "kept after fault 3");
        assert_eq!(counter.decaps() - d0, 3);
        assert!(
            matches!(ep.read_identity(t0, id), Err(IntroError::Local)),
            "the exceeding attempt: Local"
        );
        assert_eq!(
            counter.decaps() - d0,
            3,
            "the exceeding attempt decapsulates nothing"
        );
        assert!(
            ep.intro_stored_msg1(id).is_none(),
            "discarded by the exceeding attempt"
        );
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Expired)));
        assert_eq!(ep.intro_rate_drops(), drops);
        assert!(txs(drain(&mut ep)).is_empty(), "nothing sent");
    }
    // (ii) a distinct replacement resets the count.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        counter.fail_next_decaps(2);
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        assert_eq!(ep.kem_decap_faults(id), 2);
        let (m1b, _) = write1::<S>(&ini, &rpk, ts(8), &S::psk());
        assert_ne!(m1, m1b);
        let outs = feed(&mut ep, t0 + ms(1), src_a(), &frames::<S>(1, &m1b, &rpk));
        assert!(
            readies(&outs).is_empty(),
            "a same-source replacement names no new IntroReady"
        );
        assert_eq!(ep.intro_stored_msg1(id).map(<[u8]>::len), Some(S::L_MSG1));
        assert_eq!(
            ep.intro_stored_msg1(id),
            Some(&m1b[..]),
            "the bytes were replaced"
        );
        assert_eq!(
            ep.kem_decap_faults(id),
            0,
            "a distinct message 1 resets the count"
        );
        let d1 = counter.decaps();
        counter.fail_next_decaps(2);
        assert!(matches!(
            ep.read_identity(t0 + ms(1), id),
            Err(IntroError::Local)
        ));
        assert!(matches!(
            ep.read_identity(t0 + ms(1), id),
            Err(IntroError::Local)
        ));
        ep.read_identity(t0 + ms(1), id)
            .expect("the third attempt on the new bytes succeeds");
        assert_eq!(counter.decaps() - d1, 3);
    }
    // (iii) one fault, then success.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        counter.fail_next_decaps(1);
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        ep.read_identity(t0, id)
            .expect("a retry after one fault succeeds");
    }
    // (iv) retries are not charged, through either verb.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default().with_intro_burst(2));
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        counter.fail_next_decaps(2);
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        assert!(matches!(
            ep.authenticate(t0, id, S::psk()),
            Err(AuthError::Local)
        ));
        let (m2, _) = write1::<S>(&ini, &rpk, ts(9), &S::psk());
        let outs = feed(&mut ep, t0, src_b(), &frames::<S>(2, &m2, &rpk));
        assert_eq!(
            readies(&outs).iter().map(|r| r.1).collect::<Vec<_>>(),
            vec![src_b()],
            "B is parked"
        );
        assert_eq!(ep.intro_rate_drops(), 0, "no retry spent a token");
    }
    // (v) the same bytes again do not reset the count.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let f = frames::<S>(1, &m1, &rpk);
        let id = park(&mut ep, t0, src_a(), &f);
        let d0 = counter.decaps();
        counter.fail_next_decaps(2);
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        assert_eq!(ep.kem_decap_faults(id), 2);
        let outs = feed(&mut ep, t0 + ms(1), src_a(), &f);
        assert!(
            readies(&outs).is_empty(),
            "a re-arrival names no new IntroReady"
        );
        assert_eq!(
            ep.kem_decap_faults(id),
            2,
            "the same bytes do not reset the count"
        );
        counter.fail_next_decaps(1);
        assert!(matches!(
            ep.read_identity(t0 + ms(1), id),
            Err(IntroError::Local)
        ));
        assert_eq!(ep.kem_decap_faults(id), 3);
        assert!(matches!(
            ep.read_identity(t0 + ms(1), id),
            Err(IntroError::Local)
        ));
        assert!(
            ep.intro_stored_msg1(id).is_none(),
            "the exceeding attempt discards"
        );
        assert_eq!(
            counter.decaps() - d0,
            3,
            "three decapsulations of one message 1"
        );
    }
}

#[test]
fn decap_fault_is_local_entry_kept_retry_bounded() {
    both!(t21);
}

fn t22<S: Fx>() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let (ini, _ipk) = initiator::<S>(3);
    for verb in ["read_identity", "authenticate"] {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        capture.clear();
        counter.fail_next_decaps(1);
        if verb == "read_identity" {
            assert!(matches!(ep.read_identity(t0, id), Err(IntroError::Local)));
        } else {
            assert!(matches!(
                ep.authenticate(t0, id, S::psk()),
                Err(AuthError::Local)
            ));
        }
        let io = capture.with_target("slither::io");
        assert_eq!(io.len(), 1, "{verb}: one slither::io event");
        let e = &io[0];
        assert_eq!(e.level, "WARN", "{verb}");
        assert_eq!(e.field("verb"), Some(verb));
        assert_eq!(e.field("stage"), Some("read_msg1_intro"), "{verb}");
        assert_eq!(e.field("attempt"), Some("1"), "{verb}");
        assert_eq!(
            e.field("error"),
            Some("injected decapsulation fault"),
            "{verb}"
        );
        assert!(
            txs(drain(&mut ep)).is_empty(),
            "{verb}: Local sends nothing"
        );
    }
}

#[test]
fn local_sends_nothing_and_traces_io() {
    both!(t22);
}

type DhId = SoftwareIdentity<ReferenceSuite>;

fn dh_identity(seed: u8) -> DhId {
    SoftwareIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
}

#[test]
fn classical_never_confirmed_connection_untouched() {
    let t0 = Instant::now();
    let res_addr = v4(10, 6, 0, 1, 6001);
    let ini_addr = v4(10, 6, 0, 2, 6002);
    let res_id = dh_identity(1);
    let res_pk = *res_id.public_static();
    let mut ep = Endpoint::new(t0, Config::default(), res_id, [2; 32]);
    let _ = drain(&mut ep);
    let mut dialler = Endpoint::new(t0, Config::default(), dh_identity(41), [42; 32]);
    let (dconn, _dc) = dialler
        .mint_pending(t0, res_addr, res_pk, ())
        .expect("a DH dial is admitted");
    dialler.start_attempt(t0, dconn);
    let init = txs(drain(&mut dialler));
    assert_eq!(init.len(), 1, "one Init");
    assert_eq!(
        ep.handle_datagram(t0, ini_addr, &init[0].data),
        Disposition::Done
    );
    let r = readies(&drain(&mut ep));
    assert_eq!(r.len(), 1);
    let ta = t0 + ms(5);
    ep.read_identity(ta, r[0].0).expect("a classical read");
    ep.authenticate(ta, r[0].0, ())
        .expect("a classical authenticate");
    let _ = drain(&mut ep);
    let (conn, c) = match ep.accept(ta, r[0].0) {
        Ok(pair) => pair,
        Err(e) => panic!("a classical accept: {e:?}"),
    };
    let our_index = c.session().expect("established").our_index;
    assert_eq!(ep.unconfirmed().len(), 0);
    let (_outs, timeout) = drain_t(&mut ep);
    assert_ne!(timeout, Some(ta + LIFE), "no reap member on a DH endpoint");
    ep.handle_timeout(ta + LIFE);
    let _ = drain(&mut ep);
    assert_eq!(ep.unconfirmed().len(), 0);
    ep.handle_timeout(ta + Duration::from_secs(10));
    let _ = drain(&mut ep);
    let d = {
        let header = Packet::pack(&DataHeader::new(our_index, 0));
        let header: &[u8] = header.as_ref();
        let mut d = header.to_vec();
        d.extend_from_slice(&[0xA5; 40]);
        d
    };
    assert_eq!(
        ep.handle_datagram(ta + Duration::from_secs(10), ini_addr, &d),
        Disposition::ForConnection(conn),
        "the classical index route survives"
    );
    no_outcome(&mut ep, "a classical endpoint queues no KEM outcome");
}

fn t24<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
    let (ini, _ipk) = initiator::<S>(3);
    let (mut m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
    let at = m1.len() - 48;
    m1[at] ^= 0x01;
    let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
    let d0 = counter.decaps();
    assert!(matches!(
        ep.read_identity(t0, id),
        Err(IntroError::Malformed)
    ));
    assert_eq!(counter.decaps() - d0, 1, "one decapsulation, no retry");
    assert!(ep.intro_stored_msg1(id).is_none(), "the entry is gone");
    assert!(matches!(
        ep.authenticate(t0, id, S::psk()),
        Err(AuthError::Expired)
    ));
}

#[test]
fn a_message1_whose_static_fails_to_open_is_malformed_after_one_decapsulation() {
    both!(t24);
}

fn t25<S: Fx>() {
    let t0 = Instant::now();
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    // (i) a tampered tail.
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (mut m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let last = m1.len() - 1;
        m1[last] ^= 0x01;
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        let d0 = counter.decaps();
        ep.read_identity(t0, id).expect("the static opens");
        assert_eq!(counter.decaps() - d0, 1);
        assert!(matches!(
            ep.authenticate(t0, id, S::psk()),
            Err(AuthError::HandshakeFailed)
        ));
        assert!(matches!(
            ep.authenticate(t0, id, S::psk()),
            Err(AuthError::Expired)
        ));
        assert!(matches!(ep.answer_kem(t0, id), Err(AcceptError::Stale)));
        assert!(txs(drain(&mut ep)).is_empty());
        assert_eq!(ep.greatest(&k), None);
    }
    // (ii) a wrong PSK (pqIKpsk1 only).
    if let Some(wrong) = S::wrong_psk() {
        let (mut ep, _counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        ep.read_identity(t0, id).expect("read");
        assert!(matches!(
            ep.authenticate(t0, id, wrong),
            Err(AuthError::HandshakeFailed)
        ));
        assert!(matches!(
            ep.authenticate(t0, id, S::psk()),
            Err(AuthError::Expired)
        ));
    }
    // (iii) the Claimed pin is released on HandshakeFailed.
    {
        let (mut ep, _counter, rpk) = responder::<S>(t0, Config::default());
        let mut s = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(7));
        let _born = confirm_ka(&mut ep, t0 + ms(1), src_a(), &mut s);
        assert_eq!(ep.guard_pins(&k), 1);
        let (mut m1, _) = write1::<S>(&ini, &rpk, ts(8), &S::psk());
        let last = m1.len() - 1;
        m1[last] ^= 0x01;
        let id = park(&mut ep, t0 + ms(2), src_b(), &frames::<S>(2, &m1, &rpk));
        ep.read_identity(t0 + ms(2), id).expect("read");
        assert_eq!(ep.guard_pins(&k), 2);
        assert!(matches!(
            ep.authenticate(t0 + ms(2), id, S::psk()),
            Err(AuthError::HandshakeFailed)
        ));
        assert_eq!(ep.guard_pins(&k), 1, "the Claimed pin is released");
    }
}

#[test]
fn a_tampered_tail_or_wrong_psk_is_handshake_failed_and_writes_nothing() {
    both!(t25);
}

fn t26<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let mut s0 = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(10));
    let _born = confirm_ka(&mut ep, t0 + ms(1), src_a(), &mut s0);
    let (m1, _) = write1::<S>(&ini, &rpk, ts(20), &S::psk());
    let id = park(&mut ep, t0 + ms(2), src_b(), &frames::<S>(2, &m1, &rpk));
    ep.read_identity(t0 + ms(2), id).expect("read");
    ep.authenticate(t0 + ms(2), id, S::psk())
        .expect("authenticate");
    let _ = drain(&mut ep);
    let conn1 = ep.answer_kem(t0 + ms(2), id).expect("answered");
    assert_ne!(conn1, s0.conn);
    let tx = only_txs(drain(&mut ep));
    assert_eq!(tx.len(), S::L_RESP_FRAGS);
    assert!(tx.iter().all(|t| t.to == src_b()));
    assert_eq!(
        ep.replacement_basis(&k),
        Some(Some(ts(10))),
        "the row is unchanged at message 2"
    );
    assert_eq!(ep.greatest(&k), Some(ts(10)));
    assert_eq!(ep.guard_pins(&k), 1);
    assert_eq!(ep.unconfirmed().len(), 1);
}

#[test]
fn the_kem_answer_never_reaches_the_three_valued_rule() {
    both!(t26);
}

fn t27<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let mut s0 = session::<S>(&mut ep, t0, &ini, &rpk, src_a(), 1, ts(10));
    let _born = confirm_ka(&mut ep, t0 + ms(1), src_a(), &mut s0);
    let (m1, _) = write1::<S>(&ini, &rpk, ts(20), &S::psk());
    let id = park(&mut ep, t0 + ms(2), src_b(), &frames::<S>(2, &m1, &rpk));
    ep.read_identity(t0 + ms(2), id).expect("read");
    assert_eq!(ep.guard_pins(&k), 2);
    ep.authenticate(t0 + ms(2), id, S::psk())
        .expect("authenticate");
    let _ = drain(&mut ep);
    let e0 = counter.encaps();
    counter.fail_next_encaps(1);
    assert!(matches!(
        ep.answer_kem(t0 + ms(2), id),
        Err(AcceptError::Stale)
    ));
    assert_eq!(counter.encaps() - e0, 1);
    assert_eq!(ep.guard_pins(&k), 1, "the Claimed pin is released");
    assert_eq!(ep.unconfirmed().len(), 0);
    assert!(drain(&mut ep).is_empty(), "nothing sent, nothing output");
    assert!(
        matches!(ep.read_identity(t0 + ms(3), id), Err(IntroError::Expired)),
        "the stage-0 slot is freed"
    );
    assert_eq!(ep.greatest(&k), Some(ts(10)));
    no_outcome(&mut ep, "a failed answer");
}

#[test]
fn a_failed_answer_releases_the_chain_and_sends_nothing() {
    both!(t27);
}

fn t28<S: Fx>() {
    let t0 = Instant::now();
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    {
        let (mut ep, counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        let d0 = counter.decaps();
        assert!(
            matches!(ep.accept(t0, id), Err(AcceptError::Stale)),
            "accept on a Parked KEM chain"
        );
        assert_eq!(counter.decaps() - d0, 0);
        let (k1, t1) = ep.authenticate(t0, id, S::psk()).expect("authenticate");
        assert_eq!(counter.decaps() - d0, 1);
        assert!(
            matches!(ep.accept(t0, id), Err(AcceptError::Stale)),
            "accept on a checked KEM chain"
        );
        assert!(drain(&mut ep).is_empty());
        let (k2, t2) = ep
            .authenticate(t0, id, S::psk())
            .expect("a repeat authenticate");
        assert!(same_key::<S>(&k1, &k2));
        assert_eq!(t1, t2);
        assert_eq!(counter.decaps() - d0, 1, "a repeat calls no provider");
        ep.answer_kem(t0, id).expect("answered");
        assert!(matches!(ep.answer_kem(t0, id), Err(AcceptError::Stale)));
    }
    {
        let (mut ep, _counter, rpk) = responder::<S>(t0, Config::default());
        let (m1, _) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
        let id = park(&mut ep, t0, src_a(), &frames::<S>(1, &m1, &rpk));
        assert!(
            matches!(ep.answer_kem(t0, id), Err(AcceptError::Stale)),
            "answer_kem on a Parked chain"
        );
        let got = ep.read_identity(t0, id).expect("left as found");
        assert!(same_key::<S>(&got, &ipk));
        ep.authenticate(t0, id, S::psk()).expect("authenticate");
        ep.reject(t0, id);
        assert!(matches!(ep.answer_kem(t0, id), Err(AcceptError::Stale)));
        assert_eq!(ep.guard_pins(&k), 0);
    }
}

#[test]
fn accept_on_a_kem_chain_answers_stale_and_leaves_it() {
    both!(t28);
}

fn t29<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let (m1, sent) = write1::<S>(&ini, &rpk, ts(7), &S::psk());
    let f = frames::<S>(1, &m1, &rpk);
    let ida = park(&mut ep, t0, src_a(), &f);
    let idb = park(&mut ep, t0, src_b(), &f);
    assert_ne!(ida, idb);
    let (ca, txa) = ladder(&mut ep, t0, ida, &ipk, ts(7));
    let (cb, _txb) = ladder(&mut ep, t0 + ms(1), idb, &ipk, ts(7));
    assert_eq!(ep.unconfirmed().len(), 2, "no duplicate suppression");
    let seq = |ep: &Ep<S>, c: ConnectionId| {
        ep.unconfirmed()
            .iter()
            .find(|u| u.conn() == c)
            .map(|u| u.answer_seq())
            .expect("held")
    };
    assert!(
        seq(&ep, ca) < seq(&ep, cb),
        "answer_seq strictly increasing in answer order"
    );
    let (idx, seal) = join::<S>(sent, &txa);
    let mut a = Sess {
        conn: ca,
        idx,
        seal,
    };
    let _born = confirm_ka(&mut ep, t0 + ms(10), src_a(), &mut a);
    assert_eq!(ep.unconfirmed().len(), 1);
    assert_eq!(ep.unconfirmed().iter().next().map(|u| u.conn()), Some(cb));
    ep.handle_timeout(t0 + ms(1) + LIFE);
    let _ = drain(&mut ep);
    assert_eq!(
        never(ep.take_kem_outcome(), "reap"),
        (cb, NeverConfirmed::Reaped)
    );
}

#[test]
fn a_duplicate_message1_answered_twice_is_two_sessions() {
    both!(t29);
}

fn t30<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, counter, rpk) = responder::<S>(t0, Config::default().with_intro_burst(4));
    let (ini, ipk) = initiator::<S>(3);
    let mut ready = Vec::new();
    for i in 0..20u8 {
        let (m1, _) = write1::<S>(&ini, &rpk, ts(100 + u64::from(i)), &S::psk());
        let outs = feed(
            &mut ep,
            t0,
            v4(10, 7, 0, i + 1, 7000),
            &frames::<S>(u32::from(i) + 1, &m1, &rpk),
        );
        ready.extend(
            readies(&outs)
                .into_iter()
                .map(|(id, _)| (id, ts(100 + u64::from(i)))),
        );
    }
    assert_eq!(ready.len(), 4, "the bucket admits its burst");
    for (id, stamp) in ready {
        let _ = ladder(&mut ep, t0, id, &ipk, stamp);
    }
    assert_eq!(
        counter.decaps(),
        4,
        "only charged message 1s are decapsulated"
    );
    assert_eq!(ep.intro_rate_drops(), 16);
    assert_eq!(ep.unconfirmed().len(), 4);
}

#[test]
fn a_flood_decapsulates_only_charged_message1s() {
    both!(t30);
}

fn filler(i: u32) -> Vec<u8> {
    let mut f = vec![0xEE; 32];
    f[..4].copy_from_slice(&i.to_le_bytes());
    f
}

#[test]
fn recency_refreshed_at_every_confirmation_write() {
    type S = k768::Suite;
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ini, ipk) = initiator::<S>(3);
    let k = ipk.as_ref().to_vec();
    let (s1, s2) = (v4(10, 5, 0, 1, 5001), v4(10, 5, 0, 2, 5002));
    let mut y = session::<S>(&mut ep, t0, &ini, &rpk, s1, 1, ts(500));
    let mut x = session::<S>(&mut ep, t0 + ms(1), &ini, &rpk, s2, 2, ts(300));
    let _by = confirm_ka(&mut ep, t0 + ms(10), s1, &mut y);
    assert_eq!(ep.greatest(&k), Some(ts(500)));
    retire(&mut ep, t0 + ms(20), &y);
    assert_eq!(ep.guard_pins(&k), 0);
    assert_eq!(ep.replacement_basis(&k), None);
    for i in 0..1023u32 {
        ep.guard_fill_for_test(
            &filler(i),
            ts(1),
            t0 + ms(30) + Duration::from_micros(u64::from(i)),
        );
    }
    let _bx = confirm_ka(&mut ep, t0 + Duration::from_secs(2), s2, &mut x);
    assert_eq!(ep.greatest(&k), Some(ts(500)), "the maximum is kept");
    assert_eq!(ep.replacement_basis(&k), Some(Some(ts(300))));
    retire(&mut ep, t0 + Duration::from_secs(2) + ms(1), &x);
    assert!(
        ep.greatest(&filler(0)).is_some(),
        "exactly at the cap nothing goes"
    );
    ep.guard_fill_for_test(&filler(1023), ts(1), t0 + Duration::from_secs(2) + ms(2));
    assert_eq!(ep.greatest(&filler(0)), None, "the LRU-oldest filler went");
    assert!(ep.greatest(&filler(1)).is_some(), "one victim only");
    assert_eq!(
        ep.greatest(&k),
        Some(ts(500)),
        "X's confirmation write refreshed S's recency"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Added after the mutation pass
// ═══════════════════════════════════════════════════════════════════════

/// Broken build: eviction by last activity (a failed open counts as
/// activity and moves a session behind the others). A record that fails
/// to open changes nothing (ruling 290), so the oldest by creation is
/// still the one evicted.
fn evict_after_failed_open<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    ep.set_unconfirmed_limits(2, Duration::from_secs(60));
    let (ia, _ipa) = initiator::<S>(3);
    let (ib, _ipb) = initiator::<S>(4);
    let (ic, _ipc) = initiator::<S>(5);
    let (sa, sb, sc) = (
        v4(10, 5, 0, 1, 5001),
        v4(10, 5, 0, 2, 5002),
        v4(10, 5, 0, 3, 5003),
    );
    let mut a = session::<S>(&mut ep, t0, &ia, &rpk, sa, 1, ts(1));
    let mut b = session::<S>(&mut ep, t0 + ms(1), &ib, &rpk, sb, 2, ts(1));
    no_outcome(&mut ep, "two sessions fit the bound of 2");
    // A forged record to A's index: it fails to open.
    assert_eq!(
        ep.handle_datagram(t0 + ms(2), sa, &forged(a.idx, 0)),
        Disposition::Done,
        "a forged record is Done"
    );
    assert!(drain(&mut ep).is_empty(), "a forged record outputs nothing");
    no_outcome(&mut ep, "a forged record");
    assert_eq!(ep.unconfirmed().len(), 2);
    let _c_sess = session::<S>(&mut ep, t0 + ms(3), &ic, &rpk, sc, 3, ts(1));
    assert_eq!(
        never(ep.take_kem_outcome(), "eviction"),
        (a.conn, NeverConfirmed::Evicted),
        "the oldest by creation goes, whatever arrived for it since"
    );
    no_outcome(&mut ep, "one eviction");
    assert_eq!(ep.unconfirmed().len(), 2);
    finds_nothing(&mut ep, t0 + ms(10), sa, &mut a, "A was evicted");
    let _bb = confirm_ka(&mut ep, t0 + ms(11), sb, &mut b);
}

#[test]
fn a_failed_open_does_not_make_an_unconfirmed_session_younger() {
    both!(evict_after_failed_open);
}

/// Broken builds: the endpoint's `Timeout` taken from the newest session's
/// reap instant, and a reap that stops after the first due session. With
/// two sessions answered 1 s apart, the announced instant is the older
/// one's, and at the younger one's instant both are reaped in one tick.
fn reap_every_due<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, _c, rpk) = responder::<S>(t0, Config::default());
    let (ia, _ipa) = initiator::<S>(3);
    let (ib, _ipb) = initiator::<S>(4);
    let a = session::<S>(&mut ep, t0, &ia, &rpk, src_a(), 1, ts(1));
    let b = session::<S>(
        &mut ep,
        t0 + Duration::from_secs(1),
        &ib,
        &rpk,
        src_b(),
        2,
        ts(1),
    );
    assert_eq!(ep.unconfirmed().len(), 2);
    let (_outs, timeout) = drain_t(&mut ep);
    assert_eq!(timeout, Some(t0 + LIFE), "the older session's reap instant");
    ep.handle_timeout(t0 + Duration::from_secs(1) + LIFE);
    assert!(drain(&mut ep).is_empty(), "a reap outputs nothing");
    assert_eq!(ep.unconfirmed().len(), 0, "both are reaped in one tick");
    assert_eq!(
        never(ep.take_kem_outcome(), "first reap"),
        (a.conn, NeverConfirmed::Reaped)
    );
    assert_eq!(
        never(ep.take_kem_outcome(), "second reap"),
        (b.conn, NeverConfirmed::Reaped)
    );
    no_outcome(&mut ep, "two reaps");
}

#[test]
fn every_due_unconfirmed_session_is_reaped_and_the_oldest_is_announced() {
    both!(reap_every_due);
}

/// The DH fault [`FaultDhProvider`] injects.
#[derive(Debug)]
struct DhFault;

impl fmt::Display for DhFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected DH fault")
    }
}

impl std::error::Error for DhFault {}

/// `SoftwareProvider` that counts its `dh` calls and fails the next
/// `armed` of them.
struct FaultDhProvider {
    inner: SoftwareProvider,
    dhs: Rc<Cell<u32>>,
    armed: Rc<Cell<u32>>,
}

impl<C: SoftwareCurve> CryptoKeyProvider<C> for FaultDhProvider {
    type Error = DhFault;
    type PrivateKey = SoftwareKey<C>;

    fn public_key(&self, key: &SoftwareKey<C>) -> Result<C::PublicKey, DhFault> {
        CryptoKeyProvider::<C>::public_key(&self.inner, key).map_err(|_| DhFault)
    }

    fn generate_static_key(&mut self) -> Result<SoftwareKey<C>, DhFault> {
        CryptoKeyProvider::<C>::generate_static_key(&mut self.inner).map_err(|_| DhFault)
    }

    fn generate_ephemeral_key(&mut self) -> Result<SoftwareKey<C>, DhFault> {
        CryptoKeyProvider::<C>::generate_ephemeral_key(&mut self.inner).map_err(|_| DhFault)
    }
}

impl<C: SoftwareCurve> DhProvider<C> for FaultDhProvider {
    fn dh(&self, key: &SoftwareKey<C>, peer: &C::PublicKey) -> Result<C::SharedSecret, DhFault> {
        self.dhs.set(self.dhs.get() + 1);
        if self.armed.get() > 0 {
            self.armed.set(self.armed.get() - 1);
            return Err(DhFault);
        }
        DhProvider::<C>::dh(&self.inner, key, peer).map_err(|_| DhFault)
    }
}

/// A classical identity whose providers share one DH count and one armed
/// fault count.
struct FaultDhIdentity {
    inner: DhId,
    dhs: Rc<Cell<u32>>,
    armed: Rc<Cell<u32>>,
}

impl Identity for FaultDhIdentity {
    type Suite = ReferenceSuite;
    type Provider = FaultDhProvider;
    type Error = <DhId as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(FaultDhProvider, PrivateKeyOf<Self>), Self::Error> {
        let (inner, key) = self.inner.open()?;
        Ok((
            FaultDhProvider {
                inner,
                dhs: Rc::clone(&self.dhs),
                armed: Rc::clone(&self.armed),
            },
            key,
        ))
    }
}

/// Broken build: a classical read sent through the KEM claim read, whose
/// provider fault is ruling 293's retried `Local`. On a DH suite the read's
/// error arm is ruling 72's: the entry is destroyed after one DH and the
/// verb answers `Malformed`, with no `slither::io` event and no retry.
#[test]
fn a_classical_read_fault_is_not_the_kem_retry() {
    let capture = Capture::install();
    let t0 = Instant::now();
    let res_addr = v4(10, 6, 0, 1, 6001);
    let ini_addr = v4(10, 6, 0, 2, 6002);
    let dhs = Rc::new(Cell::new(0u32));
    let armed = Rc::new(Cell::new(0u32));
    let res_id = FaultDhIdentity {
        inner: dh_identity(1),
        dhs: Rc::clone(&dhs),
        armed: Rc::clone(&armed),
    };
    let res_pk = *res_id.public_static();
    let mut ep = Endpoint::new(t0, Config::default(), res_id, [2; 32]);
    let _ = drain(&mut ep);
    let mut dialler = Endpoint::new(t0, Config::default(), dh_identity(41), [42; 32]);
    let (dconn, _dc) = dialler
        .mint_pending(t0, res_addr, res_pk, ())
        .expect("a DH dial is admitted");
    dialler.start_attempt(t0, dconn);
    let init = txs(drain(&mut dialler));
    assert_eq!(init.len(), 1, "one Init");
    assert_eq!(
        ep.handle_datagram(t0, ini_addr, &init[0].data),
        Disposition::Done
    );
    let r = readies(&drain(&mut ep));
    assert_eq!(r.len(), 1);
    let id = r[0].0;
    capture.clear();
    let d0 = dhs.get();
    armed.set(1);
    assert!(
        matches!(ep.read_identity(t0, id), Err(IntroError::Malformed)),
        "a DH fault at the read is Malformed"
    );
    assert_eq!(dhs.get() - d0, 1, "one DH spent");
    assert!(ep.intro_stored_msg1(id).is_none(), "the entry is gone");
    assert!(
        capture.with_target("slither::io").is_empty(),
        "no slither::io event"
    );
    assert!(
        matches!(ep.read_identity(t0, id), Err(IntroError::Expired)),
        "a second read finds no chain"
    );
    assert_eq!(dhs.get() - d0, 1, "no retry spends a DH");
    assert!(txs(drain(&mut ep)).is_empty(), "nothing sent");
}
