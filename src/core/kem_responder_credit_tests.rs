//! Acceptance tests of ruling 301 item 2's credit on a KEM responder's
//! born connection: message 1's canonical first copies plus the confirming
//! datagram received, message 2 sent, and only when confirmation arrives
//! from message 1's source; a confirmed session is credited with its own
//! message 1 only (ruling 301, items 2 and 6).
//!
//! These two tests are held with the credit they pin: this module is
//! declared only together with it.
//!
//! Written from the slice contract, blind to the implementation. Both run
//! on both parameter sets. Expected values are literals: message 1's
//! canonical wire bytes 4863 / 3569, message 2's 3249 / 2262, the 30 B
//! keepalive, the 31 B PING and its 44 B reply, the 39 B probe and the
//! probe instants 1.024 s, 3.072 s and 7.168 s after confirmation.
//!
//! Explicit instants only: `t0` is read once per test and every later
//! instant is `t0` plus a `Duration`. Nothing sleeps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use hiss::psk::Psk;
use packtool::Packet;

use crate::config::Config;
use crate::constants;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::{
    ConnOutput, Connection, ConnectionId, Disposition, Endpoint, EndpointOutput, IntroId,
    Timestamp, Transmit,
};
use crate::identity::kem::SoftwareKemProvider;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::fragment::{chunk_offset, frag_count, frame_init_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{DataHeader, Handshake, HandshakeSteps, Mac1Key, SessionKeys};
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider};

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

/// One parameter set's literals (contract 5.1) and its PSK.
trait Fx: KemHandshake {
    const L_MSG2: usize;
    const L_RESP_FRAGS: usize;
    /// (sent, recv) after a keepalive confirmation from message 1's source.
    const KA: (u64, u64);
    /// (sent, recv) after a PING confirmation from message 1's source.
    const PING: (u64, u64);
    fn psk() -> <Self as Handshake>::Psk;
}

impl Fx for k768::Suite {
    const L_MSG2: usize = 2208;
    const L_RESP_FRAGS: usize = 2;
    const KA: (u64, u64) = (2262, 3599);
    const PING: (u64, u64) = (2306, 3600);
    fn psk() -> <Self as Handshake>::Psk {}
}

impl Fx for k1024p::Suite {
    const L_MSG2: usize = 3168;
    const L_RESP_FRAGS: usize = 3;
    const KA: (u64, u64) = (3249, 4893);
    const PING: (u64, u64) = (3293, 4894);
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([9; 32])
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn src_a() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 1)), 5001)
}

fn drain<I: Identity>(ep: &mut Endpoint<I>) -> Vec<EndpointOutput<I::Suite>> {
    let mut outs = Vec::new();
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(_) => return outs,
            other => outs.push(other),
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

fn cdrain<C: SessionKeys>(c: &mut Connection<C>) -> (Vec<Transmit>, Option<Instant>) {
    let mut tx = Vec::new();
    for _ in 0..100_000 {
        match c.poll_output() {
            ConnOutput::Timeout(t) => return (tx, t),
            ConnOutput::Transmit(t) => tx.push(t),
            _ => {}
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

fn responder<S: Fx>(t0: Instant) -> (Ep<S>, Pk<S>) {
    let res = Id::<S>::seeded([1; 32]);
    let pk = res.public_static().clone();
    let mut ep = Endpoint::new(t0, Config::default(), res, [2; 32]);
    let _ = drain(&mut ep);
    (ep, pk)
}

/// Message 1 from `ini` to `to` carrying `secs`, framed under `sender_index`.
fn msg1<S: Fx>(ini: &Id<S>, to: &Pk<S>, secs: u64, sender_index: u32) -> (Vec<Vec<u8>>, Sent<S>) {
    let (provider, key) = match ini.open() {
        Ok(p) => p,
        Err(e) => match e {},
    };
    let state = <S as HandshakeSteps<Prov>>::initiator(provider, constants::PROLOGUE, to.clone());
    let stamp = Timestamp::new(secs, 0);
    let (m1, sent) =
        <S as HandshakeSteps<Prov>>::write_msg1(state, key, &S::psk(), &stamp.encode())
            .expect("write_msg1");
    let frames =
        frame_init_frags::<S>(sender_index, &m1, &Mac1Key::derive(to.as_ref())).expect("framed");
    (frames, sent)
}

/// Feed `frames` in order from `src`; the one IntroReady's id.
fn park<S: Fx>(ep: &mut Ep<S>, now: Instant, src: SocketAddr, frames: &[&[u8]]) -> IntroId {
    for f in frames {
        assert_eq!(ep.handle_datagram(now, src, f), Disposition::Done);
    }
    let ids: Vec<IntroId> = drain(ep)
        .into_iter()
        .filter_map(|o| match o {
            EndpointOutput::IntroReady(id, _) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 1, "one IntroReady");
    ids[0]
}

/// Read, authenticate, answer; message 2's transmits.
fn answer<S: Fx>(ep: &mut Ep<S>, now: Instant, id: IntroId) -> (ConnectionId, Vec<Transmit>) {
    ep.read_identity(now, id).expect("read_identity");
    ep.authenticate(now, id, S::psk()).expect("authenticate");
    let _ = drain(ep);
    let conn = ep.answer_kem(now, id).expect("answer_kem");
    let tx = drain(ep)
        .into_iter()
        .map(|o| match o {
            EndpointOutput::Transmit(t) => t,
            other => panic!("only Transmit at message 2, got {other:?}"),
        })
        .collect();
    (conn, tx)
}

/// The initiator joins message 2 and splits: (responder's index, seal).
fn join<S: Fx>(sent: Sent<S>, tx: &[Transmit]) -> (u32, S::Seal) {
    let count = frag_count(S::L_MSG2, constants::kem::RESP_FRAG_OVERHEAD);
    assert_eq!(tx.len(), S::L_RESP_FRAGS);
    let mut msg2 = vec![0u8; S::L_MSG2];
    let mut idx = 0;
    for t in tx {
        match classify_kem::<S>(&t.data) {
            Some(KemInbound::RespFrag { header, chunk, .. }) => {
                idx = header.sender_index;
                let off = chunk_offset(S::L_MSG2, count, usize::from(header.frag_index));
                msg2[off..off + chunk.len()].copy_from_slice(chunk);
            }
            _ => panic!("a RESP_FRAG"),
        }
    }
    let transport = <S as HandshakeSteps<Prov>>::read_msg2(sent, &msg2).expect("read_msg2");
    let epoch = NonZeroU64::new(constants::REKEY_EPOCH_MSGS).expect("nonzero");
    (idx, S::into_datagram(transport, epoch).0)
}

fn rec<S: Fx>(seal: &mut S::Seal, idx: u32, plaintext: &[u8]) -> Vec<u8> {
    let counter = S::next_counter(seal);
    let header = Packet::pack(&DataHeader::new(idx, counter));
    let header: &[u8] = header.as_ref();
    let mut out = vec![0u8; plaintext.len() + 16];
    let (_, n) = S::seal(seal, header, plaintext, &mut out).expect("seal");
    let mut d = header.to_vec();
    d.extend_from_slice(&out[..n]);
    d
}

/// Deliver `d` from `src`: it confirms `conn`; the born connection.
fn confirm<S: Fx>(
    ep: &mut Ep<S>,
    now: Instant,
    src: SocketAddr,
    conn: ConnectionId,
    d: &[u8],
) -> Box<Connection<S>> {
    assert_eq!(ep.handle_datagram(now, src, d), Disposition::Done);
    match ep.take_kem_outcome() {
        Some(KemOutcome::Confirmed(c, born)) => {
            assert_eq!(c, conn);
            born
        }
        Some(KemOutcome::NeverConfirmed(c, why)) => {
            panic!("expected Confirmed, got NeverConfirmed({c:?}, {why:?})")
        }
        None => panic!("expected Confirmed, got no outcome"),
    }
}

fn t18_keepalive<S: Fx>(duplicates: bool) {
    let t0 = Instant::now();
    let (mut ep, rpk) = responder::<S>(t0);
    let ini = Id::<S>::seeded([3; 32]);
    let (frames, sent) = msg1::<S>(&ini, &rpk, 7, 1);
    let mut order: Vec<&[u8]> = Vec::new();
    if duplicates {
        // INIT_FRAG 0 twice and INIT_FRAG 1 twice before message 1 completes.
        order.extend([
            &frames[0][..],
            &frames[0][..],
            &frames[1][..],
            &frames[1][..],
        ]);
        order.extend(frames[2..].iter().map(Vec::as_slice));
    } else {
        order.extend(frames.iter().map(Vec::as_slice));
    }
    let id = park(&mut ep, t0, src_a(), &order);
    let (conn, tx) = answer(&mut ep, t0, id);
    let (idx, mut seal) = join::<S>(sent, &tx);
    let d = rec::<S>(&mut seal, idx, &[]);
    assert_eq!(d.len(), 30);
    let born = confirm(&mut ep, t0 + ms(80), src_a(), conn, &d);
    assert_eq!(
        born.amplification_budget(),
        Some(S::KA),
        "message 1's canonical first copies + 30 received, message 2 sent (duplicates: {duplicates})"
    );
}

fn t18_ping<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, rpk) = responder::<S>(t0);
    let ini = Id::<S>::seeded([3; 32]);
    let (frames, sent) = msg1::<S>(&ini, &rpk, 7, 1);
    let order: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let id = park(&mut ep, t0, src_a(), &order);
    let (conn, tx) = answer(&mut ep, t0, id);
    let (idx, mut seal) = join::<S>(sent, &tx);
    let d = rec::<S>(&mut seal, idx, &[0x01]);
    assert_eq!(d.len(), 31);
    let tc = t0 + ms(80);
    let mut born = confirm(&mut ep, tc, src_a(), conn, &d);
    assert_eq!(
        born.amplification_budget(),
        Some(S::PING),
        "after the 44 B reply"
    );
    let (first, mut next) = cdrain(&mut born);
    assert_eq!(
        first.iter().map(|t| t.data.len()).collect::<Vec<_>>(),
        vec![44]
    );
    let mut sent_at: Vec<(Duration, usize)> = Vec::new();
    for _ in 0..1000 {
        let Some(at) = next else { break };
        if at > tc + Duration::from_secs(10) {
            break;
        }
        born.handle_timeout(at);
        let (tx, n) = cdrain(&mut born);
        sent_at.extend(tx.iter().map(|t| (at - tc, t.data.len())));
        next = n;
    }
    assert_eq!(
        sent_at,
        vec![
            (ms(1024), 39),
            (ms(3072), 39),
            (ms(7168), 39),
            (Duration::from_secs(10), 30)
        ],
        "probes at +1.024, +3.072, +7.168 s and the keepalive at +10 s"
    );
}

fn t18<S: Fx>() {
    t18_keepalive::<S>(false);
    t18_ping::<S>();
    t18_keepalive::<S>(true);
}

#[test]
fn budget_credits_canonical_first_copies_plus_confirming_minus_msg2() {
    t18::<k768::Suite>();
    t18::<k1024p::Suite>();
}

fn t31<S: Fx>() {
    let t0 = Instant::now();
    let (mut ep, rpk) = responder::<S>(t0);
    let ini = Id::<S>::seeded([3; 32]);
    let (f1, _sent1) = msg1::<S>(&ini, &rpk, 1, 1);
    let o1: Vec<&[u8]> = f1.iter().map(Vec::as_slice).collect();
    let id1 = park(&mut ep, t0, src_a(), &o1);
    let (_c1, _tx1) = answer(&mut ep, t0, id1);
    let t1 = t0 + Duration::from_secs(1);
    let (f2, sent2) = msg1::<S>(&ini, &rpk, 2, 2);
    let o2: Vec<&[u8]> = f2.iter().map(Vec::as_slice).collect();
    let id2 = park(&mut ep, t1, src_a(), &o2);
    let (c2, tx2) = answer(&mut ep, t1, id2);
    assert_eq!(ep.unconfirmed().len(), 2, "both attempts held");
    let (idx, mut seal) = join::<S>(sent2, &tx2);
    let d = rec::<S>(&mut seal, idx, &[]);
    let born = confirm(&mut ep, t1 + ms(80), src_a(), c2, &d);
    assert_eq!(
        born.amplification_budget(),
        Some(S::KA),
        "one message 1 and one message 2, its own"
    );
}

#[test]
fn a_confirmed_session_is_credited_with_its_own_message1_only() {
    t31::<k768::Suite>();
    t31::<k1024p::Suite>();
}
