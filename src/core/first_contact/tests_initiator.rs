//! The first-contact initiator core (`docs/spec/16-first-contact.md` FX-8,
//! FX-9(5), FX-11, FX-12(2)): its attempts, resends, reassembly, key check,
//! message 3, message 4, confirmation, outcomes and erasure.
//!
//! Written from the specification, not from the code under test. The
//! responder is played inside each test by the suite's own step functions,
//! the first-contact framer and gate, and the window's mac1 key, so every
//! datagram the core receives is one a correct responder could send (or a
//! deliberate variation of one). Every timer, cap, length and count is a
//! literal from the chapter (FX-5, FX-11, CN-2 to CN-4), never a constant of
//! the code under test. Each test's comment names the specification item it
//! checks and the broken implementation it exists to turn red.
//!
//! Time is a plain `Instant` the test advances by hand: no runtime, no
//! sleep.

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use super::initiator::FxInitiator;
use super::test_identity::{FxOpenFault, FxTestIdentity, FxTestProvider};
use super::{End, EndReport, FxOutput, InitiatorEnd};
use crate::config::{Config, TimingProfile};
use crate::constants::REKEY_EPOCH_MSGS;
use crate::core::{ConnOutput, Connection, Transmit};
use crate::first_contact::{DeferredProvider, FirstContactSteps, FirstContactSuite};
use crate::identity::kem::SoftwareKem;
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use crate::packet::first_contact::{FxContext, FxInbound, FxKind, FxRole, classify_fx, frame_fx};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::mac::FxMac1Key;
use crate::packet::{Channel, HandshakeSteps, SessionKeys};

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

// ═══════════════════════════════════════════════════════════════════════
// Parameter sets, with the chapter's lengths and counts written out
// ═══════════════════════════════════════════════════════════════════════

/// One parameter set: the static-key suite of the identities, the
/// first-contact suite, and FX-5's table for it.
trait Set: 'static {
    type K: SoftwareKem<PublicKey: AsRef<[u8]> + Clone>;
    type S: KemHandshake<Kem = Self::K> + HandshakeSteps<FxTestProvider> + Channel<Curve = Self::K>;
    type F: FirstContactSuite<Kem = Self::K>
        + FirstContactSteps<FxTestProvider>
        + FirstContactSteps<DeferredProvider<FxTestProvider>>;
    /// Message 1 to 4 lengths (FX-5(1)).
    const LENS: [usize; 4];
    /// Message 1 to 4 fragment counts (FX-5(1)).
    const FRAGS: [usize; 4];
    /// Message 1 to 4 datagram lengths, fragment by fragment (FX-5(1)).
    const DGRAMS: [&'static [usize]; 4];
}

struct Ml768;
struct Ml1024;

impl Set for Ml768 {
    type K = hiss::noise::MlKem768;
    type S = pq768::Suite;
    type F = fx768::Fx;
    const LENS: [usize; 4] = [1200, 2304, 2320, 1120];
    const FRAGS: [usize; 4] = [2, 2, 2, 1];
    const DGRAMS: [&'static [usize]; 4] = [&[623, 623], &[1179, 1179], &[1187, 1187], &[1147]];
}

impl Set for Ml1024 {
    type K = hiss::noise::MlKem1024;
    type S = pq1024::Suite;
    type F = fx1024::Fx;
    const LENS: [usize; 4] = [1584, 3168, 3184, 1600];
    const FRAGS: [usize; 4] = [2, 3, 3, 2];
    const DGRAMS: [&'static [usize]; 4] = [
        &[815, 815],
        &[1083, 1083, 1083],
        &[1089, 1088, 1088],
        &[827, 827],
    ];
}

/// Packet type bytes (FX-4, CN-2) and the Data type (PKT-1).
const TYPE_FX1: u8 = 0x08;
const TYPE_FX2: u8 = 0x09;
const TYPE_FX3: u8 = 0x0a;
const TYPE_FX4: u8 = 0x0b;
const TYPE_DATA: u8 = 0x03;

/// The one-time secret both sides hold (FX-2(1)).
const SECRET: [u8; 32] = [0x5e; 32];

/// The context both sides were given (FX-2(3)).
const CONTEXT: &[u8] = b"first contact initiator tests";

fn secret() -> Psk {
    Psk::from_bytes(SECRET)
}

fn mac1_key() -> FxMac1Key {
    FxMac1Key::derive(&secret())
}

fn context() -> FxContext {
    FxContext::new(CONTEXT, &secret()).expect("the test context is valid")
}

fn prologue() -> Vec<u8> {
    context().prologue()
}

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(REKEY_EPOCH_MSGS).expect("the epoch length is not zero")
}

/// The responder's address `A`.
fn addr_a() -> SocketAddr {
    "192.0.2.10:7000".parse().expect("a literal address")
}

/// Some other address, for fragments the source of which must not matter.
fn addr_n(n: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, n], 7100))
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn key_bytes<K: AsRef<[u8]>>(k: &K) -> Vec<u8> {
    k.as_ref().to_vec()
}

// ═══════════════════════════════════════════════════════════════════════
// A shareable identity: the core owns its identity, the test keeps a handle
// ═══════════════════════════════════════════════════════════════════════

/// The core takes its identity by value; the test needs to arm faults and
/// read the open count afterwards, so both hold one `Rc`.
struct SharedId<S: KemHandshake>(Rc<FxTestIdentity<S>>);

impl<S> Identity for SharedId<S>
where
    S: KemHandshake + HandshakeSteps<FxTestProvider>,
{
    type Suite = S;
    type Provider = FxTestProvider;
    type Error = FxOpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.0.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        self.0.open()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The responder, played by the test
// ═══════════════════════════════════════════════════════════════════════

/// One message reassembled from its fragments by the test, with the
/// indices every fragment carried.
#[derive(Debug, Clone)]
struct Reassembled {
    /// `sender_index` of every fragment.
    sender: u32,
    /// `receiver_index` of every fragment (0 for message 1, which has none).
    receiver: u32,
    /// The message bytes.
    bytes: Vec<u8>,
    /// The datagrams, as received.
    dgrams: Vec<Vec<u8>>,
}

/// Reassemble one complete message 1 or message 3 the core sent, checking
/// the gate, the type, mac1, the exact lengths of FX-5, index order and
/// that every fragment carries the same indices (FX-4(1)).
fn reassemble<P: Set>(kind: FxKind, dgrams: &[Vec<u8>]) -> Reassembled {
    let (want_type, slot) = match kind {
        FxKind::Fx1 => (TYPE_FX1, 0),
        FxKind::Fx3 => (TYPE_FX3, 2),
        other => panic!("the core sends message 1 and message 3 only, not {other:?}"),
    };
    assert_eq!(
        dgrams.len(),
        P::FRAGS[slot],
        "one message is {} fragments (FX-5)",
        P::FRAGS[slot]
    );
    let key = mac1_key();
    let mut bytes = Vec::new();
    let mut ids: Option<(u32, u32)> = None;
    for (k, d) in dgrams.iter().enumerate() {
        assert_eq!(d[0], want_type, "fragment {k} has the expected type byte");
        assert_eq!(d.len(), P::DGRAMS[slot][k], "fragment {k}'s length (FX-5)");
        let (sender, receiver, frag, chunk, pre, mac) =
            match classify_fx::<P::F>(FxRole::Responder, d) {
                Some(FxInbound::Fx1 {
                    header,
                    chunk,
                    preimage,
                    mac1,
                }) => (
                    header.sender_index,
                    0,
                    header.frag_index,
                    chunk,
                    preimage,
                    mac1,
                ),
                Some(FxInbound::Fx3 {
                    header,
                    chunk,
                    preimage,
                    mac1,
                }) => (
                    header.sender_index,
                    header.receiver_index,
                    header.frag_index,
                    chunk,
                    preimage,
                    mac1,
                ),
                other => panic!("fragment {k} does not pass a responder's gate: {other:?}"),
            };
        assert!(key.verify(pre, mac), "fragment {k}'s mac1 verifies (FX-6)");
        assert_eq!(usize::from(frag), k, "fragments are sent in index order");
        match ids {
            None => ids = Some((sender, receiver)),
            Some(prev) => assert_eq!(prev, (sender, receiver), "one message, one set of indices"),
        }
        bytes.extend_from_slice(chunk);
    }
    let (sender, receiver) = ids.expect("at least one fragment");
    assert_ne!(sender, 0, "an index is never 0 (PKT-2)");
    assert_eq!(bytes.len(), P::LENS[slot], "the message's length (FX-5)");
    Reassembled {
        sender,
        receiver,
        bytes,
        dgrams: dgrams.to_vec(),
    }
}

/// Frame `msg` as the responder does, under the window's mac1 key.
fn frame<P: Set>(kind: FxKind, sender: u32, receiver: u32, msg: &[u8]) -> Vec<Vec<u8>> {
    let slot = match kind {
        FxKind::Fx1 => 0,
        FxKind::Fx2 => 1,
        FxKind::Fx3 => 2,
        FxKind::Fx4 => 3,
    };
    frame_fx(kind, sender, receiver, msg, P::LENS[slot], &mac1_key())
        .expect("the message has its suite's length")
}

/// A fragment with `genuine`'s header and length but a chunk of zeros and a
/// mac1 under another key: what a party without the secret can make.
fn forge(genuine: &[u8], header_len: usize) -> Vec<u8> {
    let wrong = FxMac1Key::derive(&Psk::from_bytes([0xee; 32]));
    let mut out = genuine[..header_len].to_vec();
    out.resize(genuine.len() - 16, 0);
    let tag = wrong.tag(&out);
    out.extend_from_slice(&tag);
    assert_eq!(out.len(), genuine.len());
    assert_ne!(out, genuine);
    out
}

/// The responder's half after message 2: what it sent and what it holds.
struct Answered<P: Set> {
    /// The initiator's index the answer is addressed to.
    i: u32,
    /// The responder's index.
    r: u32,
    /// Message 2's datagrams.
    fx2: Vec<Vec<u8>>,
    /// The responder's state, awaiting message 3 (`None` for a corrupted
    /// answer, which has no future).
    state: Option<<P::F as FirstContactSteps<FxTestProvider>>::ResponderAnswered>,
}

/// The responder's half after message 4.
struct Proven<P: Set> {
    /// The initiator's static key, as message 3 claimed it.
    claimed_i: Vec<u8>,
    /// Message 4's datagrams.
    fx4: Vec<Vec<u8>>,
    /// The responder's opening half, to read the confirmation.
    open: <P::F as SessionKeys>::Open,
}

/// A responder of the window: its own identity (a static key distinct from
/// every other responder's), played through the suite's step functions.
struct Responder<P: Set> {
    id: FxTestIdentity<P::S>,
}

impl<P: Set> Responder<P> {
    fn new(seed: u8) -> Self {
        Self {
            id: FxTestIdentity::seeded([seed; 32]),
        }
    }

    /// The static key message 2 carries.
    fn public(&self) -> Vec<u8> {
        key_bytes(self.id.public_static())
    }

    /// Read message 1 and write message 2 under index `r`.
    fn answer(&self, msg1: &Reassembled, r: u32) -> Answered<P> {
        let (m2, state) = self.write_msg2(msg1);
        Answered {
            i: msg1.sender,
            r,
            fx2: frame::<P>(FxKind::Fx2, r, msg1.sender, &m2),
            state: Some(state),
        }
    }

    /// As [`answer`](Self::answer), with the last byte of message 2 flipped
    /// before framing: mac1 is valid, the AEAD is not (FX-8(5)).
    fn answer_corrupt(&self, msg1: &Reassembled, r: u32) -> Answered<P> {
        let (mut m2, _state) = self.write_msg2(msg1);
        let last = m2.len() - 1;
        m2[last] ^= 0x01;
        Answered {
            i: msg1.sender,
            r,
            fx2: frame::<P>(FxKind::Fx2, r, msg1.sender, &m2),
            state: None,
        }
    }

    fn write_msg2(
        &self,
        msg1: &Reassembled,
    ) -> (
        Vec<u8>,
        <P::F as FirstContactSteps<FxTestProvider>>::ResponderAnswered,
    ) {
        let (provider, key) = self.id.open().expect("the responder opens");
        let st = <P::F as FirstContactSteps<FxTestProvider>>::responder(provider, &prologue());
        let st = <P::F as FirstContactSteps<FxTestProvider>>::read_msg1(st, &msg1.bytes, &secret())
            .expect("the core's message 1 opens under the secret");
        let (m2, st) = <P::F as FirstContactSteps<FxTestProvider>>::write_msg2(st, key)
            .expect("message 2 is written");
        assert_eq!(m2.len(), P::LENS[1]);
        (m2, st)
    }
}

impl<P: Set> Answered<P> {
    /// Read the core's message 3 and write message 4.
    fn prove(self, fx3: &[Vec<u8>]) -> Proven<P> {
        let m3 = reassemble::<P>(FxKind::Fx3, fx3);
        assert_eq!(
            m3.sender, self.i,
            "message 3 carries sender_index i (FX-8(7))"
        );
        assert_eq!(
            m3.receiver, self.r,
            "message 3 carries receiver_index r (FX-8(7))"
        );
        let st = self.state.expect("a genuine answer");
        let (claimed, st) = <P::F as FirstContactSteps<FxTestProvider>>::read_msg3(st, &m3.bytes)
            .expect("the core's message 3 is read");
        let (m4, _seal, open) =
            <P::F as FirstContactSteps<FxTestProvider>>::write_msg4(st, epoch())
                .expect("message 4 is written");
        Proven {
            claimed_i: key_bytes(&claimed),
            fx4: frame::<P>(FxKind::Fx4, self.r, self.i, &m4),
            open,
        }
    }

    /// Message 3 read, and message 4 written with its last byte flipped:
    /// mac1 valid, AEAD not (FX-8(9)).
    fn prove_corrupt(self, fx3: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let m3 = reassemble::<P>(FxKind::Fx3, fx3);
        let st = self.state.expect("a genuine answer");
        let (_claimed, st) = <P::F as FirstContactSteps<FxTestProvider>>::read_msg3(st, &m3.bytes)
            .expect("the core's message 3 is read");
        let (mut m4, _seal, _open) =
            <P::F as FirstContactSteps<FxTestProvider>>::write_msg4(st, epoch())
                .expect("message 4 is written");
        let last = m4.len() - 1;
        m4[last] ^= 0x01;
        frame::<P>(FxKind::Fx4, self.r, self.i, &m4)
    }
}

/// Open a Data packet the initiator sealed, as the responder, and check it
/// is addressed to `r` and carries one PING frame and nothing else but
/// padding (FX-8(13)).
fn open_bare_ping<P: Set>(open: &mut <P::F as SessionKeys>::Open, r: u32, dgram: &[u8]) {
    assert_eq!(dgram[0], TYPE_DATA, "a Data packet");
    assert!((30..=1200).contains(&dgram.len()), "a Data packet's length");
    let mut idx = [0u8; 4];
    idx.copy_from_slice(&dgram[2..6]);
    assert_eq!(
        u32::from_le_bytes(idx),
        r,
        "addressed to the responder's index"
    );
    let mut ctr = [0u8; 8];
    ctr.copy_from_slice(&dgram[6..14]);
    let counter = u64::from_le_bytes(ctr);
    let ct = &dgram[14..];
    let mut out = vec![0u8; ct.len()];
    let n = <P::F as SessionKeys>::open(open, counter, &dgram[..14], ct, &mut out)
        .expect("the packet opens under the session's keys");
    let frames: Vec<u8> = out[..n].iter().copied().filter(|b| *b != 0x00).collect();
    assert_eq!(
        frames,
        vec![0x01],
        "one PING frame (0x01), padding (0x00) only"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Harness self-test: both roles through the steps, the framer and the gate
// ═══════════════════════════════════════════════════════════════════════

/// The harness's own premise: an initiator played through the same steps,
/// framer and gate reaches a session with the harness's responder; the
/// fragments have FX-5's lengths; both sides derive one session identifier
/// and one side's record opens at the other. Broken: a harness whose
/// responder could not answer a correct initiator, which would make every
/// test below red for the wrong reason.
fn harness_plays_both_roles<P: Set>() {
    let ini = FxTestIdentity::<P::S>::seeded([0x11; 32]);
    let rsp = Responder::<P>::new(0x22);
    let (ip, ikey) = ini.open().expect("opens");
    type St<P> = <P as Set>::F;
    let st = <St<P> as FirstContactSteps<FxTestProvider>>::initiator(ip, &prologue());
    let (m1, st) =
        <St<P> as FirstContactSteps<FxTestProvider>>::write_msg1(st, &secret()).expect("msg1");
    let i = 0x0102_0304;
    let fx1 = frame::<P>(FxKind::Fx1, i, 0, &m1);
    let msg1 = reassemble::<P>(FxKind::Fx1, &fx1);
    assert_eq!(msg1.sender, i);
    assert_eq!(msg1.bytes, m1);

    let r = 0x0a0b_0c0d;
    let answered = rsp.answer(&msg1, r);
    // The initiator side reassembles message 2 through the initiator's gate.
    let key = mac1_key();
    let mut m2 = Vec::new();
    for (k, d) in answered.fx2.iter().enumerate() {
        assert_eq!(d.len(), P::DGRAMS[1][k]);
        match classify_fx::<P::F>(FxRole::Initiator, d) {
            Some(FxInbound::Fx2 {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert_eq!((header.sender_index, header.receiver_index), (r, i));
                assert!(key.verify(preimage, mac1));
                m2.extend_from_slice(chunk);
            }
            other => panic!("not an FX2_FRAG at the initiator's gate: {other:?}"),
        }
    }
    let (claimed_r, st) =
        <St<P> as FirstContactSteps<FxTestProvider>>::read_msg2(st, &m2).expect("msg2");
    assert_eq!(key_bytes(&claimed_r), rsp.public());
    let (m3, st) =
        <St<P> as FirstContactSteps<FxTestProvider>>::write_msg3(st, ikey).expect("msg3");
    let fx3 = frame::<P>(FxKind::Fx3, i, r, &m3);
    let mut proven = answered.prove(&fx3);
    assert_eq!(proven.claimed_i, key_bytes(ini.public_static()));
    let mut m4 = Vec::new();
    for (k, d) in proven.fx4.iter().enumerate() {
        assert_eq!(d.len(), P::DGRAMS[3][k]);
        match classify_fx::<P::F>(FxRole::Initiator, d) {
            Some(FxInbound::Fx4 {
                header,
                chunk,
                preimage,
                mac1,
            }) => {
                assert_eq!((header.sender_index, header.receiver_index), (r, i));
                assert!(key.verify(preimage, mac1));
                m4.extend_from_slice(chunk);
            }
            other => panic!("not an FX4_FRAG at the initiator's gate: {other:?}"),
        }
    }
    let (proven_r, mut seal, _open) =
        <St<P> as FirstContactSteps<FxTestProvider>>::read_msg4(st, &m4, epoch()).expect("msg4");
    assert_eq!(key_bytes(&proven_r), rsp.public());

    // A record the initiator seals opens at the responder, under one
    // session identifier on both sides.
    let mut dgram = vec![TYPE_DATA, 0x01];
    dgram.extend_from_slice(&r.to_le_bytes());
    let counter = <St<P> as SessionKeys>::next_counter(&seal);
    dgram.extend_from_slice(&counter.to_le_bytes());
    let plaintext = [0x01u8, 0, 0, 0, 0, 0, 0, 0];
    let mut out = vec![0u8; plaintext.len() + 16];
    let ad = dgram.clone();
    let (used, n) = <St<P> as SessionKeys>::seal(&mut seal, &ad, &plaintext, &mut out)
        .expect("the initiator seals");
    assert_eq!(used, counter);
    dgram.extend_from_slice(&out[..n]);
    open_bare_ping::<P>(&mut proven.open, r, &dgram);
}

#[test]
fn the_harness_plays_both_roles_768() {
    harness_plays_both_roles::<Ml768>();
}

#[test]
fn the_harness_plays_both_roles_1024() {
    harness_plays_both_roles::<Ml1024>();
}

/// The forged fragment has the genuine header and length and fails mac1
/// under the window's key, so it passes the gate and nothing else.
#[test]
fn a_forged_fragment_passes_the_gate_and_fails_mac1() {
    let i = 7;
    let fx2 = frame::<Ml1024>(FxKind::Fx2, 9, i, &vec![0x42; 3168]);
    for d in &fx2 {
        let f = forge(d, 11);
        match classify_fx::<fx1024::Fx>(FxRole::Initiator, &f) {
            Some(FxInbound::Fx2 {
                header,
                preimage,
                mac1,
                ..
            }) => {
                assert_eq!((header.sender_index, header.receiver_index), (9, i));
                assert!(!mac1_key().verify(preimage, mac1));
            }
            other => panic!("a forged fragment must pass the gate: {other:?}"),
        }
    }
}

/// Rewrite an FX2_FRAG's or FX4_FRAG's two indices and tag it again under
/// the window's key: a datagram a holder of the secret could send.
fn readdress(dgram: &[u8], sender: u32, receiver: u32) -> Vec<u8> {
    let mut out = dgram[..dgram.len() - 16].to_vec();
    out[2..6].copy_from_slice(&sender.to_le_bytes());
    out[6..10].copy_from_slice(&receiver.to_le_bytes());
    let tag = mac1_key().tag(&out);
    out.extend_from_slice(&tag);
    out
}

// ═══════════════════════════════════════════════════════════════════════
// The core under test, its drain, and a dial driven by hand
// ═══════════════════════════════════════════════════════════════════════

type Core<P> = FxInitiator<<P as Set>::F, SharedId<<P as Set>::S>>;

/// `current_i()`'s value, whether the core answers a bare index or an
/// optional one.
trait AsIndex {
    fn index(self) -> Option<u32>;
}

impl AsIndex for u32 {
    fn index(self) -> Option<u32> {
        Some(self)
    }
}

impl AsIndex for Option<u32> {
    fn index(self) -> Option<u32> {
        self
    }
}

/// An `Installed` output's two fields.
type InstalledOut<F> = (Box<Connection<F>>, <F as SessionKeys>::RemoteStatic);

/// Everything one drain produced, sorted by kind.
struct Out<F: SessionKeys> {
    sends: Vec<Transmit>,
    checks: Vec<F::RemoteStatic>,
    installed: Vec<InstalledOut<F>>,
    ended: Vec<EndReport>,
    timeout: Option<Instant>,
}

impl<F: SessionKeys> Out<F> {
    fn new() -> Self {
        Self {
            sends: Vec::new(),
            checks: Vec::new(),
            installed: Vec::new(),
            ended: Vec::new(),
            timeout: None,
        }
    }

    fn data(&self) -> Vec<Vec<u8>> {
        self.sends.iter().map(|t| t.data.clone()).collect()
    }

    /// Nothing but the terminal Timeout.
    fn is_quiet(&self) -> bool {
        self.sends.is_empty()
            && self.checks.is_empty()
            && self.installed.is_empty()
            && self.ended.is_empty()
    }

    fn end(&self) -> Option<EndReport> {
        self.ended.first().copied()
    }

    fn merge(&mut self, other: Self) {
        self.sends.extend(other.sends);
        self.checks.extend(other.checks);
        self.installed.extend(other.installed);
        self.ended.extend(other.ended);
        self.timeout = other.timeout;
    }
}

fn report(end: InitiatorEnd, local: bool, cancelled: bool) -> EndReport {
    EndReport {
        end: End::Initiator(end),
        local,
        cancelled,
    }
}

/// Drain the core to its terminal Timeout. Checked on every call: the drain
/// ends within 64 items, Timeout carries `next_deadline()`, every datagram
/// goes to `A`, and nothing follows an `Ended`.
fn drain<P: Set>(core: &mut Core<P>) -> Out<P::F> {
    let mut out = Out::new();
    for _ in 0..64 {
        match core.poll_output() {
            FxOutput::Transmit(t) => {
                assert!(out.ended.is_empty(), "nothing is sent after the end");
                assert_eq!(t.to, addr_a(), "every datagram goes to A");
                out.sends.push(t);
            }
            FxOutput::CheckKey { claimed } => {
                assert!(out.ended.is_empty(), "no CheckKey after the end");
                out.checks.push(claimed);
            }
            FxOutput::Installed {
                core: conn,
                remote_static,
            } => {
                assert!(out.ended.is_empty(), "no Installed after the end");
                out.installed.push((conn, remote_static));
            }
            FxOutput::Connected { .. } => panic!("Connected is a responder's output"),
            FxOutput::Ended(r) => {
                assert!(out.ended.is_empty(), "a dial ends once");
                out.ended.push(r);
            }
            FxOutput::Timeout(t) => {
                assert_eq!(t, core.next_deadline(), "Timeout carries next_deadline()");
                out.timeout = t;
                return out;
            }
        }
    }
    panic!("poll_output() did not reach Timeout within 64 items");
}

/// One dial of the core under test, on a test-owned clock.
struct Dial<P: Set> {
    core: Core<P>,
    id: Rc<FxTestIdentity<P::S>>,
    t0: Instant,
    end: Option<EndReport>,
}

impl<P: Set> Dial<P> {
    /// A dial to `A` with `D` = `within_ms` after its start.
    fn start(within_ms: u64) -> (Self, Out<P::F>) {
        Self::start_with(within_ms, &Config::default(), |_| {})
    }

    /// As [`start`](Self::start), with a configuration and faults armed on
    /// the identity before the core exists.
    fn start_with(
        within_ms: u64,
        config: &Config,
        arm: impl FnOnce(&FxTestIdentity<P::S>),
    ) -> (Self, Out<P::F>) {
        let id = Rc::new(FxTestIdentity::<P::S>::seeded([0x11; 32]));
        arm(&id);
        let t0 = Instant::now();
        let core = Core::<P>::new(
            t0,
            SharedId(Rc::clone(&id)),
            secret(),
            context(),
            addr_a(),
            ms(within_ms),
            config,
            [0x33; 32],
        );
        let mut dial = Self {
            core,
            id,
            t0,
            end: None,
        };
        let out = dial.settle();
        (dial, out)
    }

    fn at(&self, t: u64) -> Instant {
        self.t0 + ms(t)
    }

    fn offset(&self, when: Instant) -> u64 {
        u64::try_from((when - self.t0).as_millis()).expect("a short test")
    }

    /// Drain, and keep the end bookkeeping: an ended dial does nothing
    /// more, and `is_ended()` agrees with the `Ended` output.
    fn settle(&mut self) -> Out<P::F> {
        let out = drain::<P>(&mut self.core);
        if self.end.is_some() {
            assert!(out.is_quiet(), "an ended dial does nothing more");
        }
        if let Some(e) = out.end() {
            self.end = Some(e);
        }
        assert_eq!(
            self.core.is_ended(),
            self.end.is_some(),
            "is_ended() agrees with the Ended output"
        );
        out
    }

    fn tick(&mut self, t: u64) -> Out<P::F> {
        let now = self.at(t);
        self.core.handle_timeout(now);
        self.settle()
    }

    fn recv(&mut self, t: u64, dgram: &[u8]) -> Out<P::F> {
        self.recv_from(t, addr_a(), dgram)
    }

    fn recv_from(&mut self, t: u64, src: SocketAddr, dgram: &[u8]) -> Out<P::F> {
        let now = self.at(t);
        self.core.handle_datagram(now, src, dgram);
        self.settle()
    }

    fn recv_all(&mut self, t: u64, dgrams: &[Vec<u8>]) -> Out<P::F> {
        let mut out = Out::new();
        for d in dgrams {
            let o = self.recv(t, d);
            out.merge(o);
        }
        out
    }

    fn key_checked(&mut self, t: u64, accept: bool) -> Out<P::F> {
        let now = self.at(t);
        self.core.key_checked(now, accept);
        self.settle()
    }

    fn established(&mut self, t: u64) -> Out<P::F> {
        let now = self.at(t);
        self.core.connection_established(now);
        self.settle()
    }

    fn cancel(&mut self, t: u64) -> Out<P::F> {
        let now = self.at(t);
        self.core.cancel(now);
        self.settle()
    }

    /// Fire every deadline the core arms, in order, up to `t` ms included.
    /// Returns each firing's offset and drain. A deadline that does not
    /// move forward after it fired is a failure.
    fn run_until(&mut self, t: u64) -> Vec<(u64, Out<P::F>)> {
        let mut log = Vec::new();
        let mut last: Option<Instant> = None;
        for _ in 0..1_000 {
            let Some(next) = self.core.next_deadline() else {
                return log;
            };
            if next > self.at(t) {
                return log;
            }
            if let Some(prev) = last {
                assert!(next > prev, "a deadline that does not advance once fired");
            }
            last = Some(next);
            self.core.handle_timeout(next);
            let out = self.settle();
            log.push((self.offset(next), out));
        }
        panic!("more than 1 000 deadlines");
    }

    /// `[holds_secret, holds_mac1_key, holds_ephemeral, holds_noise]`.
    fn holds(&self) -> [bool; 4] {
        [
            self.core.holds_secret(),
            self.core.holds_mac1_key(),
            self.core.holds_ephemeral(),
            self.core.holds_noise(),
        ]
    }

    /// FX-12(2): on every end, nothing is held: no secret, no mac1 key, no
    /// ephemeral key, no Noise state, no partial, and nothing armed.
    fn assert_erased(&self) {
        assert!(self.end.is_some(), "the dial has ended");
        assert_eq!(
            self.holds(),
            [false; 4],
            "secret, mac1 key, ephemeral key, Noise state"
        );
        assert_eq!(self.core.msg2_partials(), 0, "no message-2 partial");
        assert_eq!(self.core.msg4_partials(), 0, "no message-4 partial");
        assert_eq!(
            self.core.next_deadline(),
            None,
            "an ended dial arms nothing"
        );
    }
}

/// The new message 1s in a log: each instant at which the core sent a
/// message 1 other than the one before it, with that message.
fn fresh_msg1s<P: Set>(prev: &Reassembled, log: &[(u64, Out<P::F>)]) -> Vec<(u64, Reassembled)> {
    let mut current = prev.clone();
    let mut fresh = Vec::new();
    for (t, o) in log {
        if o.sends.is_empty() {
            continue;
        }
        let m = reassemble::<P>(FxKind::Fx1, &o.data());
        if m.dgrams != current.dgrams {
            fresh.push((*t, m.clone()));
            current = m;
        }
    }
    fresh
}

/// Drain an installed connection core: its datagrams and events.
fn drain_conn<F: SessionKeys>(
    conn: &mut Connection<F>,
) -> (Vec<Transmit>, Vec<crate::core::ConnEvent>) {
    let mut sends = Vec::new();
    let mut events = Vec::new();
    for _ in 0..256 {
        match conn.poll_output() {
            ConnOutput::Transmit(t) => sends.push(t),
            ConnOutput::Event(e) => events.push(e),
            ConnOutput::ToEndpoint(_) => {}
            ConnOutput::Timeout(_) => return (sends, events),
        }
    }
    panic!("the connection's drain did not reach Timeout");
}

/// Drive an installed connection on its own deadlines from `from` (its
/// first drain) to `until` included; every datagram it sends, with its
/// offset from `from` in ms.
fn follow_conn<F: SessionKeys>(
    conn: &mut Connection<F>,
    from: Instant,
    until: Instant,
) -> Vec<(u64, Transmit)> {
    let off = |t: Instant| u64::try_from((t - from).as_millis()).expect("a short test");
    let mut sent = Vec::new();
    let (s, ev) = drain_conn(conn);
    assert!(!ev.contains(&crate::core::ConnEvent::Established));
    sent.extend(s.into_iter().map(|t| (0, t)));
    for _ in 0..1_000 {
        let Some(next) = conn.next_deadline() else {
            return sent;
        };
        if next > until {
            return sent;
        }
        conn.handle_timeout(next);
        let (s, ev) = drain_conn(conn);
        assert!(
            !ev.contains(&crate::core::ConnEvent::Established),
            "no establishment without the responder's record"
        );
        sent.extend(s.into_iter().map(|t| (off(next), t)));
    }
    panic!("more than 1 000 connection deadlines");
}

/// The responder's index in the scenarios below.
const R: u32 = 0x0a0b_0c0d;
/// When message 2 arrives, when the key check answers (`t3`), and when
/// message 4 arrives, in ms after the dial's start.
const T2: u64 = 100;
const T3: u64 = 100;
const T4: u64 = 150;

/// A dial in "checking": message 2 read, CheckKey emitted.
struct AtChecking<P: Set> {
    d: Dial<P>,
    rsp: Responder<P>,
    ans: Answered<P>,
}

fn to_checking<P: Set>(within_ms: u64, config: &Config) -> AtChecking<P> {
    let (mut d, first) = Dial::<P>::start_with(within_ms, config, |_| {});
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    let out = d.recv_all(T2, &ans.fx2);
    assert!(
        out.sends.is_empty(),
        "nothing is sent while the key is checked"
    );
    assert!(out.ended.is_empty());
    assert_eq!(out.checks.len(), 1, "one CheckKey for one message 2");
    assert_eq!(key_bytes(&out.checks[0]), rsp.public());
    AtChecking { d, rsp, ans }
}

/// A dial awaiting message 4: the key accepted at `T3`, message 3 sent.
struct AtMsg4<P: Set> {
    d: Dial<P>,
    rsp: Responder<P>,
    ans: Answered<P>,
    fx3: Vec<Vec<u8>>,
}

fn to_awaiting_msg4<P: Set>(within_ms: u64, config: &Config) -> AtMsg4<P> {
    let AtChecking { mut d, rsp, ans } = to_checking::<P>(within_ms, config);
    let out = d.key_checked(T3, true);
    assert!(out.checks.is_empty() && out.installed.is_empty() && out.ended.is_empty());
    let fx3 = out.data();
    let m3 = reassemble::<P>(FxKind::Fx3, &fx3);
    assert_eq!(
        (m3.sender, m3.receiver),
        (ans.i, ans.r),
        "FX3_FRAG carries (i, r)"
    );
    assert!(d.core.message_3_sent());
    AtMsg4 { d, rsp, ans, fx3 }
}

/// A dial confirming: message 4 read at `T4`, the session installed.
struct AtConfirming<P: Set> {
    d: Dial<P>,
    rsp: Responder<P>,
    proven: Proven<P>,
    conn: Box<Connection<P::F>>,
    remote: Vec<u8>,
    fx2: Vec<Vec<u8>>,
}

fn to_confirming<P: Set>(config: &Config) -> AtConfirming<P> {
    let AtMsg4 {
        mut d,
        rsp,
        ans,
        fx3,
    } = to_awaiting_msg4::<P>(120_000, config);
    let fx2 = ans.fx2.clone();
    let proven = ans.prove(&fx3);
    let mut out = d.recv_all(T4, &proven.fx4);
    assert!(out.sends.is_empty() && out.checks.is_empty() && out.ended.is_empty());
    assert_eq!(out.installed.len(), 1, "one Installed for one message 4");
    let (conn, remote) = out.installed.pop().expect("installed");
    AtConfirming {
        d,
        rsp,
        proven,
        conn,
        remote: key_bytes(&remote),
        fx2,
    }
}

/// Instantiate a generic test on both parameter sets.
macro_rules! both {
    ($name:ident) => {
        mod $name {
            #[test]
            fn ml_kem_768() {
                super::$name::<super::Ml768>();
            }
            #[test]
            fn ml_kem_1024() {
                super::$name::<super::Ml1024>();
            }
        }
    };
}

// ═══════════════════════════════════════════════════════════════════════
// Message 1: resends and fresh attempts (FX-8(1)-(3), FX-11)
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(2), FX-11: an attempt resends message 1 byte for byte at 250, 750,
/// 1 750 and 3 750 ms after its first send, not a millisecond earlier, its
/// next deadline is always the next send, and the fresh attempt follows at
/// 4 000 ms with its own schedule from n = 0. Broken: a constant 250 ms or
/// 2 s wait, jitter, a resend that rewrites message 1.
fn message_1_resend_schedule<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    assert_eq!(d.core.attempts_started(), 1);
    assert_eq!(d.core.current_i().index(), Some(m1.sender));
    assert_eq!(first.timeout, Some(d.at(250)));
    for (early, due, next) in [
        (249, 250, 750),
        (749, 750, 1_750),
        (1_749, 1_750, 3_750),
        (3_749, 3_750, 4_000),
    ] {
        let o = d.tick(early);
        assert!(o.is_quiet(), "nothing is sent at {early} ms");
        assert_eq!(o.timeout, Some(d.at(due)), "the next send is at {due} ms");
        let o = d.tick(due);
        assert_eq!(o.data(), m1.dgrams, "message 1, byte for byte, at {due} ms");
        assert!(o.checks.is_empty() && o.ended.is_empty());
        assert_eq!(o.timeout, Some(d.at(next)));
    }
    let o = d.tick(3_999);
    assert!(o.is_quiet(), "no fresh attempt at 3 999 ms");
    let o = d.tick(4_000);
    let fresh = reassemble::<P>(FxKind::Fx1, &o.data());
    assert_ne!(fresh.sender, m1.sender, "a fresh attempt draws a new index");
    assert_ne!(fresh.bytes, m1.bytes, "and writes a new message 1");
    assert_eq!(o.timeout, Some(d.at(4_250)), "its resends restart at n = 0");
    assert_eq!(d.core.attempts_started(), 2);
    assert_eq!(d.core.current_i().index(), Some(fresh.sender));
}
both!(message_1_resend_schedule);

/// FX-8(2), FX-8(3), FX-11: with no fresh attempt left, the fourth attempt
/// keeps resending on its own schedule from its first send s4: s4 + 250,
/// 750, 1 750, 3 750, 5 750, 7 750 ms; the waits are not all equal and none
/// is shorter than 250 ms × min(2^n, 8). Broken: a constant wait, a fresh
/// attempt that continues the previous attempt's n, a fifth attempt.
fn fourth_attempt_resend_schedule<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let log = d.run_until(12_000);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    let times: Vec<u64> = fresh.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [4_000, 8_000, 12_000]);
    let (s4, m4) = fresh[2].clone();

    let log = d.run_until(s4 + 7_750);
    let sends: Vec<(u64, Vec<Vec<u8>>)> = log
        .iter()
        .filter(|(_, o)| !o.sends.is_empty())
        .map(|(t, o)| (*t - s4, o.data()))
        .collect();
    let offsets: Vec<u64> = sends.iter().map(|(t, _)| *t).collect();
    assert_eq!(offsets, [250, 750, 1_750, 3_750, 5_750, 7_750]);
    for (t, data) in &sends {
        assert_eq!(
            data, &m4.dgrams,
            "s4 + {t} ms: the fourth message 1, byte for byte"
        );
    }
    let mut all = vec![0];
    all.extend(offsets);
    let gaps: Vec<u64> = all.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        gaps.iter().any(|g| *g != gaps[0]),
        "not all waits are equal"
    );
    for (n, g) in gaps.iter().enumerate() {
        let floor = 250 * (1u64 << n.min(3));
        assert!(*g >= floor, "wait {n} is {g} ms, below {floor} ms");
    }
    assert!(d.end.is_none());
    assert_eq!(d.core.attempts_started(), 4);
}
both!(fourth_attempt_resend_schedule);

/// FX-8(3), FX-8(11), FX-11(2): with no message 2, fresh attempts start at
/// 4 000, 8 000 and 12 000 ms, each under an index distinct from every
/// earlier one and with a new message 1; there is never a fifth message 1;
/// the fourth attempt resends until D, and D ends the dial "no answer" at D
/// exactly, not a millisecond before. Broken: four fresh attempts, an index
/// reused, a dial that ends at D − 1 ms or runs past D.
fn fresh_attempts_then_no_answer_at_d<P: Set>() {
    let (mut d, first) = Dial::<P>::start(30_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let log = d.run_until(29_999);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    let times: Vec<u64> = fresh.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        times,
        [4_000, 8_000, 12_000],
        "three fresh attempts, no more"
    );
    let mut indices = vec![m1.sender];
    indices.extend(fresh.iter().map(|(_, m)| m.sender));
    let distinct: std::collections::HashSet<u32> = indices.iter().copied().collect();
    assert_eq!(distinct.len(), 4, "four distinct indices: {indices:?}");
    assert!(!distinct.contains(&0));
    let last = &fresh[2].1;
    for (t, o) in &log {
        if *t >= 12_000 && !o.sends.is_empty() {
            assert_eq!(o.data(), last.dgrams, "at {t} ms only the fourth message 1");
        }
    }
    assert!(d.end.is_none(), "not ended before D");
    assert_eq!(d.core.attempts_started(), 4);
    assert_eq!(d.id.opens(), 4, "one open per attempt");

    let o = d.tick(29_999);
    assert!(o.is_quiet());
    assert_eq!(o.timeout, Some(d.at(30_000)));
    let o = d.tick(30_000);
    assert!(o.sends.is_empty(), "nothing is sent at D");
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    d.assert_erased();
}
both!(fresh_attempts_then_no_answer_at_d);

/// FX-8(11), FX-11(5): D has passed at D itself, so when D falls on the
/// instant a fresh attempt is due the dial ends "no answer" and sends no
/// message 1. Broken: the fresh attempt handled before the deadline, or the
/// deadline compared with `>`.
fn d_on_the_fresh_attempt_instant_ends_the_dial<P: Set>() {
    let (mut d, first) = Dial::<P>::start(4_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let log = d.run_until(3_999);
    for (t, o) in &log {
        if !o.sends.is_empty() {
            assert_eq!(o.data(), m1.dgrams, "at {t} ms only the first message 1");
        }
    }
    assert!(d.end.is_none());
    let o = d.tick(4_000);
    assert!(o.sends.is_empty(), "no message 1 at D");
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    assert_eq!(d.id.opens(), 1, "no attempt was started at D");
    d.assert_erased();
}
both!(d_on_the_fresh_attempt_instant_ends_the_dial);

// ═══════════════════════════════════════════════════════════════════════
// Message 2 reception (FX-8(4), (5))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(4): two answers to one message 1, interleaved, are two partials
/// grouped by (receiver_index, sender_index); the first to complete is read
/// and its CheckKey carries that responder's key; the other partial is
/// discarded and its last fragment dropped. Broken: one partial per
/// attempt, a second CheckKey, partials kept after the read.
fn two_answers_the_first_complete_wins<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let a = Responder::<P>::new(0xa1);
    let b = Responder::<P>::new(0xb2);
    assert_ne!(a.public(), b.public());
    let ans_a = a.answer(&m1, 0xa1a1_0001);
    let ans_b = b.answer(&m1, 0xb2b2_0002);
    let n = P::FRAGS[1];
    for f in &ans_a.fx2[..n - 1] {
        assert!(d.recv(T2, f).is_quiet());
    }
    for f in &ans_b.fx2[..n - 1] {
        assert!(d.recv(T2 + 1, f).is_quiet());
    }
    assert_eq!(d.core.msg2_partials(), 2, "two answers, two partials");
    let o = d.recv(T2 + 2, &ans_b.fx2[n - 1]);
    assert!(o.sends.is_empty());
    assert_eq!(o.checks.len(), 1);
    assert_eq!(
        key_bytes(&o.checks[0]),
        b.public(),
        "the answer that completed"
    );
    assert_eq!(d.core.msg2_partials(), 0, "message 2 consumed the attempt");
    let o = d.recv(T2 + 3, &ans_a.fx2[n - 1]);
    assert!(o.is_quiet(), "the other answer's fragment is dropped");
    assert_eq!(d.core.msg2_partials(), 0);
}
both!(two_answers_the_first_complete_wins);

/// FX-8(4): a message-2 fragment's source address is ignored: fragments
/// from different addresses combine. Broken: grouping by source, as the
/// responder groups message 1.
fn message_2_fragments_from_different_sources_combine<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    let mut out = Out::new();
    for (k, f) in ans.fx2.iter().enumerate() {
        let src = addr_n(u8::try_from(k + 1).expect("few fragments"));
        out.merge(d.recv_from(T2, src, f));
    }
    assert_eq!(out.checks.len(), 1, "the fragments combine");
    assert_eq!(key_bytes(&out.checks[0]), rsp.public());
}
both!(message_2_fragments_from_different_sources_combine);

/// FX-8(4) and the arrivals table: an FX2_FRAG whose receiver_index is not
/// the current attempt's `i` is dropped before it holds a partial, though
/// its mac1 verifies; the genuine answer is still read. Broken: grouping
/// that ignores receiver_index, or an index check after buffering.
fn message_2_for_another_index_is_dropped<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    for wrong in [m1.sender ^ 0x0000_0001, m1.sender ^ 0x8000_0000] {
        assert_ne!(wrong, 0);
        for f in &ans.fx2 {
            let o = d.recv(T2, &readdress(f, R, wrong));
            assert!(o.is_quiet(), "an FX2_FRAG for index {wrong:#x} is dropped");
            assert_eq!(d.core.msg2_partials(), 0, "and holds no partial");
        }
    }
    let o = d.recv_all(T2 + 1, &ans.fx2);
    assert_eq!(o.checks.len(), 1, "the genuine answer is still read");
}
both!(message_2_for_another_index_is_dropped);

/// Three responders answer one message 1 under three indices.
fn three_answers<P: Set>() -> (Dial<P>, [Responder<P>; 3], [Answered<P>; 3]) {
    let (d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rs = [
        Responder::<P>::new(0x31),
        Responder::<P>::new(0x32),
        Responder::<P>::new(0x33),
    ];
    let ans = [
        rs[0].answer(&m1, 0x3000_0001),
        rs[1].answer(&m1, 0x3000_0002),
        rs[2].answer(&m1, 0x3000_0003),
    ];
    (d, rs, ans)
}

/// Offer fragments as (answer, fragment index), one per millisecond from
/// `from` ms, checking that nothing but the last can produce output and
/// that the partials never exceed 2; returns the last offer's drain.
fn offer<P: Set>(
    d: &mut Dial<P>,
    ans: &[Answered<P>; 3],
    from: u64,
    seq: &[(usize, usize)],
) -> Out<P::F> {
    let mut last = Out::new();
    for (step, (a, k)) in seq.iter().enumerate() {
        let t = from + u64::try_from(step).expect("short");
        last = d.recv(t, &ans[*a].fx2[*k]);
        assert!(d.core.msg2_partials() <= 2, "at most 2 partials (FX-8(4))");
        if step + 1 < seq.len() {
            assert!(last.is_quiet());
        }
    }
    last
}

/// FX-8(4), ML-KEM-1024 (message 2 is three fragments): with two partials
/// held, P1 of two fragments and P2 of one, a third partial replaces P2,
/// the one with the fewest fragments, not P1, the oldest; P1 then
/// completes, P3 can complete, and P2 is gone. Broken: evict the oldest,
/// refuse the newcomer, no cap.
#[test]
fn a_new_partial_replaces_the_one_with_the_fewest_fragments_1024() {
    let setup = [(0, 0), (0, 1), (1, 0), (2, 0)];

    let (mut d, rs, ans) = three_answers::<Ml1024>();
    assert!(offer(&mut d, &ans, T2, &setup).is_quiet());
    assert_eq!(d.core.msg2_partials(), 2, "three offered, two held");
    let o = offer(&mut d, &ans, T2 + 50, &[(0, 2)]);
    assert_eq!(o.checks.len(), 1, "P1 survived and completes");
    assert_eq!(key_bytes(&o.checks[0]), rs[0].public());

    let (mut d, rs, ans) = three_answers::<Ml1024>();
    offer(&mut d, &ans, T2, &setup);
    let o = offer(&mut d, &ans, T2 + 50, &[(2, 1), (2, 2)]);
    assert_eq!(o.checks.len(), 1, "P3 was admitted and completes");
    assert_eq!(key_bytes(&o.checks[0]), rs[2].public());

    let (mut d, _rs, ans) = three_answers::<Ml1024>();
    offer(&mut d, &ans, T2, &setup);
    let o = offer(&mut d, &ans, T2 + 50, &[(1, 1), (1, 2)]);
    assert!(
        o.checks.is_empty(),
        "P2 was replaced: its first fragment is gone"
    );
}

/// FX-8(4), ML-KEM-768 (each partial holds one fragment): on a tie, the
/// partial whose last accepted fragment is oldest is replaced: P1 goes, P2
/// and P3 stay. Broken: evict the newest, refuse the newcomer, no cap.
#[test]
fn on_a_tie_the_partial_with_the_oldest_last_fragment_is_replaced_768() {
    let setup = [(0, 0), (1, 0), (2, 0)];

    let (mut d, _rs, ans) = three_answers::<Ml768>();
    assert!(offer(&mut d, &ans, T2, &setup).is_quiet());
    assert_eq!(d.core.msg2_partials(), 2, "three offered, two held");
    let o = offer(&mut d, &ans, T2 + 50, &[(0, 1)]);
    assert!(o.checks.is_empty(), "P1 was replaced");

    let (mut d, rs, ans) = three_answers::<Ml768>();
    offer(&mut d, &ans, T2, &setup);
    let o = offer(&mut d, &ans, T2 + 50, &[(1, 1)]);
    assert_eq!(o.checks.len(), 1, "P2 stayed");
    assert_eq!(key_bytes(&o.checks[0]), rs[1].public());

    let (mut d, rs, ans) = three_answers::<Ml768>();
    offer(&mut d, &ans, T2, &setup);
    let o = offer(&mut d, &ans, T2 + 50, &[(2, 1)]);
    assert_eq!(o.checks.len(), 1, "P3 was admitted");
    assert_eq!(key_bytes(&o.checks[0]), rs[2].public());
}

/// FX-8(4), ML-KEM-1024: the tie is broken on the LAST accepted fragment:
/// P1 is older by its first fragment but was refreshed after P2's last, so
/// with both at two fragments a third partial replaces P2. Broken: age
/// taken from a partial's first fragment.
#[test]
fn the_tie_is_broken_on_the_last_accepted_fragment_1024() {
    let setup = [(0, 0), (1, 0), (1, 1), (0, 1), (2, 0)];

    let (mut d, rs, ans) = three_answers::<Ml1024>();
    assert!(offer(&mut d, &ans, T2, &setup).is_quiet());
    assert_eq!(d.core.msg2_partials(), 2);
    let o = offer(&mut d, &ans, T2 + 50, &[(0, 2)]);
    assert_eq!(o.checks.len(), 1, "P1 survived");
    assert_eq!(key_bytes(&o.checks[0]), rs[0].public());

    let (mut d, _rs, ans) = three_answers::<Ml1024>();
    offer(&mut d, &ans, T2, &setup);
    let o = offer(&mut d, &ans, T2 + 50, &[(1, 2)]);
    assert!(o.checks.is_empty(), "P2 was replaced");
}

/// FX-6(4), FX-8(4): a fragment with message 2's genuine indices and a bad
/// mac1 is verified and dropped before it is buffered, so it can never win
/// the first-copy rule against the genuine fragment that follows; the
/// genuine message 2 then completes with the genuine key. Broken: buffer
/// first and verify at completion.
fn forged_first_copies_of_message_2_hold_nothing<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    for f in &ans.fx2 {
        let before = d.core.mac1_verifications();
        let o = d.recv(T2, &forge(f, 11));
        assert!(o.is_quiet(), "a forged fragment is dropped");
        assert_eq!(d.core.msg2_partials(), 0, "and holds no partial");
        assert_eq!(
            d.core.mac1_verifications(),
            before + 1,
            "its mac1 was verified, once"
        );
    }
    let o = d.recv_all(T2 + 1, &ans.fx2);
    assert_eq!(o.checks.len(), 1);
    assert_eq!(key_bytes(&o.checks[0]), rsp.public());
}
both!(forged_first_copies_of_message_2_hold_nothing);

/// FX-8(5), FX-8(3): a message 2 whose mac1 verifies but which does not
/// open consumes the attempt, and a fresh attempt starts at once, not at
/// 4 000 ms, with a new index; its own clocks run from its own first send
/// (resend at +250 ms, next fresh attempt at +4 000 ms); the consumed
/// answer sent again is dropped. Broken: waiting out the half-open time,
/// clocks kept from the first attempt, the consumed attempt still open.
fn a_message_2_that_fails_starts_a_fresh_attempt_at_once<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let bad = rsp.answer_corrupt(&m1, R);
    let o = d.recv_all(T2, &bad.fx2);
    assert!(
        o.checks.is_empty(),
        "no CheckKey for a message 2 that fails"
    );
    assert!(o.ended.is_empty());
    let fresh = reassemble::<P>(FxKind::Fx1, &o.data());
    assert_ne!(fresh.sender, m1.sender);
    assert_ne!(fresh.bytes, m1.bytes);
    assert_eq!(d.core.attempts_started(), 2);
    assert_eq!(d.core.current_i().index(), Some(fresh.sender));
    assert_eq!(o.timeout, Some(d.at(T2 + 250)));

    let log = d.run_until(T2 + 3_999);
    let times: Vec<u64> = log
        .iter()
        .filter(|(_, o)| !o.sends.is_empty())
        .map(|(t, o)| {
            assert_eq!(o.data(), fresh.dgrams);
            *t - T2
        })
        .collect();
    assert_eq!(times, [250, 750, 1_750, 3_750]);
    let o = d.tick(T2 + 4_000);
    let third = reassemble::<P>(FxKind::Fx1, &o.data());
    assert_ne!(third.sender, fresh.sender);
    assert_ne!(third.sender, m1.sender);
    assert_eq!(d.core.attempts_started(), 3);

    let o = d.recv_all(T2 + 4_001, &bad.fx2);
    assert!(o.is_quiet(), "the consumed attempt's message 2 is dropped");
    assert_eq!(d.core.msg2_partials(), 0);
}
both!(a_message_2_that_fails_starts_a_fresh_attempt_at_once);

/// FX-8(5), FX-8(12): with no fresh attempt left, a message 2 that fails
/// ends the dial "no answer", not as a local failure, and no fifth
/// message 1 is sent. Broken: a fifth attempt, a dial that hangs until D,
/// the peer's bytes reported as a local failure.
fn a_failed_message_2_with_no_attempt_left_is_no_answer<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let log = d.run_until(12_000);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    assert_eq!(fresh.len(), 3);
    let m4 = &fresh[2].1;
    let rsp = Responder::<P>::new(0x22);
    let bad = rsp.answer_corrupt(m4, R);
    let o = d.recv_all(12_100, &bad.fx2);
    assert!(o.sends.is_empty(), "no fifth message 1");
    assert!(o.checks.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    assert_eq!(d.id.opens(), 4);
    d.assert_erased();
}
both!(a_failed_message_2_with_no_attempt_left_is_no_answer);

/// FX-8(14) and the arrivals table: an FX4_FRAG is dropped while awaiting
/// message 2 and while checking, with no partial (ML-KEM-1024's message 4
/// is two fragments, so a buffered fragment would show). Broken: one
/// reassembly table for every response type.
fn message_4_before_message_3_is_dropped<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let fake = frame::<P>(FxKind::Fx4, R, m1.sender, &vec![0x42; P::LENS[3]]);
    for f in &fake {
        let o = d.recv(T2, f);
        assert!(
            o.is_quiet(),
            "an FX4_FRAG while awaiting message 2 is dropped"
        );
        assert_eq!(d.core.msg4_partials(), 0);
        assert_eq!(d.core.msg2_partials(), 0);
    }

    let AtChecking { mut d, ans, .. } = to_checking::<P>(120_000, &Config::default());
    let fake = frame::<P>(FxKind::Fx4, ans.r, ans.i, &vec![0x42; P::LENS[3]]);
    for f in &fake {
        let o = d.recv(T2 + 1, f);
        assert!(o.is_quiet(), "an FX4_FRAG while checking is dropped");
        assert_eq!(d.core.msg4_partials(), 0);
    }
    assert!(!d.core.message_3_sent());
}
both!(message_4_before_message_3_is_dropped);

/// FX-8(3), FX-8(4): a complete, valid message 2 addressed to an abandoned
/// attempt's index is dropped: no CheckKey, no partial, no change of
/// attempt; the current attempt's answer is then read. Broken: accepting
/// any attempt's message 2 of this dial.
fn a_late_message_2_for_an_abandoned_attempt_is_dropped<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let log = d.run_until(4_000);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    assert_eq!(fresh.len(), 1);
    let m1b = &fresh[0].1;
    let rsp = Responder::<P>::new(0x22);
    let old = rsp.answer(&m1, R);
    for f in &old.fx2 {
        let o = d.recv(4_100, f);
        assert!(o.is_quiet(), "the old attempt's message 2 is dropped");
        assert_eq!(d.core.msg2_partials(), 0);
    }
    assert_eq!(d.core.attempts_started(), 2);
    assert_eq!(d.core.current_i().index(), Some(m1b.sender));
    let new = rsp.answer(m1b, R);
    let o = d.recv_all(4_200, &new.fx2);
    assert_eq!(o.checks.len(), 1, "the current attempt's answer is read");
}
both!(a_late_message_2_for_an_abandoned_attempt_is_dropped);

/// FX-8(4), FX-8 arrivals table: while checking, a further message 2 for
/// the current index (another responder's answer, or a copy of the one
/// read) is dropped: no second CheckKey, no partial. Broken: a second key
/// check, or a later answer replacing the first.
fn message_2_while_checking_is_dropped<P: Set>() {
    let AtChecking { mut d, ans, .. } = to_checking::<P>(120_000, &Config::default());
    let o = d.recv_all(T2 + 1, &ans.fx2);
    assert!(
        o.is_quiet(),
        "a copy of message 2 while checking is dropped"
    );
    assert_eq!(d.core.msg2_partials(), 0);
    let forged_other: Vec<Vec<u8>> = ans
        .fx2
        .iter()
        .map(|f| readdress(f, 0x4444_0004, ans.i))
        .collect();
    let o = d.recv_all(T2 + 2, &forged_other);
    assert!(
        o.is_quiet(),
        "another sender's message 2 while checking is dropped"
    );
    assert_eq!(d.core.msg2_partials(), 0);
}
both!(message_2_while_checking_is_dropped);

/// FX-8(4), FX-11: a message-2 partial expires RESP_PARTIAL_TTL (2 s)
/// after its FIRST fragment: completed at first + 1 999 ms it is read;
/// with its last fragment at first + 2 000 ms the old partial is gone, the
/// late fragment starts a new one, and the message completes when the
/// missing fragments come again. Broken: no expiry, expiry with `>`, TTL
/// counted from the latest fragment.
fn message_2_partials_expire_two_seconds_after_their_first_fragment<P: Set>() {
    let n = P::FRAGS[1];

    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    let o = d.recv(T2, &ans.fx2[0]);
    assert!(o.checks.is_empty());
    for f in &ans.fx2[1..n - 1] {
        assert!(d.recv(T2 + 1_000, f).checks.is_empty());
    }
    let o = d.recv(T2 + 1_999, &ans.fx2[n - 1]);
    assert_eq!(
        o.checks.len(),
        1,
        "completed 1 999 ms after the first fragment"
    );

    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let ans = rsp.answer(&m1, R);
    assert!(d.recv(T2, &ans.fx2[0]).checks.is_empty());
    for f in &ans.fx2[1..n - 1] {
        assert!(d.recv(T2 + 1_500, f).checks.is_empty());
    }
    let o = d.recv(T2 + 2_000, &ans.fx2[n - 1]);
    assert!(o.checks.is_empty(), "the partial expired at 2 000 ms");
    assert_eq!(
        d.core.msg2_partials(),
        1,
        "the late fragment started a new one"
    );
    let mut out = Out::new();
    for f in &ans.fx2[..n - 1] {
        out.merge(d.recv(T2 + 2_001, f));
    }
    assert_eq!(out.checks.len(), 1, "the new partial completes");
}
both!(message_2_partials_expire_two_seconds_after_their_first_fragment);

// ═══════════════════════════════════════════════════════════════════════
// Key check and message 3 (FX-8(6), (7), (11))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(6), FX-8(12): CheckKey carries the responder's static key; a
/// refused key ends the dial "refused" with nothing sent and no
/// encapsulation after message 2. Broken: message 3 written before the
/// check, a refusal reported as "no answer".
fn a_refused_key_ends_the_dial_and_sends_nothing<P: Set>() {
    let AtChecking { mut d, .. } = to_checking::<P>(120_000, &Config::default());
    assert_eq!(
        d.id.counter().encaps(),
        0,
        "message 2 costs no encapsulation"
    );
    assert!(!d.core.message_3_sent());
    let o = d.key_checked(T2 + 50, false);
    assert!(o.sends.is_empty(), "nothing more is sent");
    assert_eq!(o.end(), Some(report(InitiatorEnd::Refused, false, false)));
    assert_eq!(d.id.counter().encaps(), 0, "no message 3 was written");
    assert!(!d.core.message_3_sent());
    assert!(d.tick(10_000).is_quiet());
    d.assert_erased();
}
both!(a_refused_key_ends_the_dial_and_sends_nothing);

/// FX-8(11), FX-11(6): while checking the only deadline is D; a key
/// accepted at D − 1 ms sends message 3, one accepted at D sends nothing
/// and ends the dial "no answer", though message 2 completed before D.
/// Broken: D not checked at the key check, checked with `>`, a fresh
/// attempt still armed while checking.
fn the_key_check_is_bounded_by_d<P: Set>() {
    let AtChecking { mut d, .. } = to_checking::<P>(2_000, &Config::default());
    assert_eq!(
        d.core.next_deadline(),
        Some(d.at(2_000)),
        "checking waits on D alone"
    );
    let o = d.key_checked(1_999, true);
    let m3 = reassemble::<P>(FxKind::Fx3, &o.data());
    assert_eq!(m3.receiver, R);
    assert!(d.core.message_3_sent());
    assert!(d.end.is_none());

    let AtChecking { mut d, .. } = to_checking::<P>(2_000, &Config::default());
    let o = d.key_checked(2_000, true);
    assert!(o.sends.is_empty(), "no message 3 once D has passed");
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    assert!(!d.core.message_3_sent());
    assert_eq!(d.id.counter().encaps(), 0);
    d.assert_erased();
}
both!(the_key_check_is_bounded_by_d);

/// FX-8(11): D passing while the key is checked ends the dial "no answer"
/// at D, and not at D − 1 ms. Broken: no timer while checking (a check
/// that never answers would hang the dial).
fn d_passing_while_checking_is_no_answer<P: Set>() {
    let AtChecking { mut d, .. } = to_checking::<P>(2_000, &Config::default());
    let o = d.tick(1_999);
    assert!(o.is_quiet());
    let o = d.tick(2_000);
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    d.assert_erased();
}
both!(d_passing_while_checking_is_no_answer);

/// FX-8(7), FX-11: message 3 is written once (one encapsulation) and resent
/// byte for byte at t3 + 250, 750 and 1 750 ms, not a millisecond earlier;
/// nothing is sent at t3 + 2 000 ms or later and no message 1 follows
/// message 3. Broken: message 3 rewritten per resend, message 1 resends
/// still running, a resend at t3 + 3 750 ms.
fn message_3_resends<P: Set>() {
    let AtMsg4 { mut d, fx3, .. } = to_awaiting_msg4::<P>(120_000, &Config::default());
    assert_eq!(d.id.counter().encaps(), 1);
    assert_eq!(d.core.next_deadline(), Some(d.at(T3 + 250)));
    for (early, due, next) in [(249, 250, 750), (749, 750, 1_750), (1_749, 1_750, 2_000)] {
        let o = d.tick(T3 + early);
        assert!(o.is_quiet(), "nothing at t3 + {early} ms");
        let o = d.tick(T3 + due);
        assert_eq!(o.data(), fx3, "message 3, byte for byte, at t3 + {due} ms");
        assert!(o.ended.is_empty());
        assert_eq!(o.timeout, Some(d.at(T3 + next)));
    }
    assert!(d.tick(T3 + 1_999).is_quiet());
    let o = d.tick(T3 + 2_000);
    assert!(o.sends.is_empty(), "no resend at t3 + 2 000 ms");
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoProof, false, false)));
    assert!(d.tick(T3 + 3_750).is_quiet());
    assert_eq!(d.id.counter().encaps(), 1, "one encapsulation in all");
    d.assert_erased();
}
both!(message_3_resends);

/// FX-8(14), FX-8 arrivals table: once message 3 is sent, an FX2_FRAG is
/// dropped, whether a copy of the message 2 read or a fresh answer to the
/// same index. Broken: a second key check after message 3.
fn message_2_after_message_3_is_dropped<P: Set>() {
    let AtMsg4 { mut d, ans, .. } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let o = d.recv_all(T3 + 10, &ans.fx2);
    assert!(o.is_quiet(), "message 2 after message 3 is dropped");
    assert_eq!(d.core.msg2_partials(), 0);
}
both!(message_2_after_message_3_is_dropped);

// ═══════════════════════════════════════════════════════════════════════
// Message 4 (FX-8(8)-(10), FX-11(2), (6))
// ═══════════════════════════════════════════════════════════════════════

/// FX-5(2): message 4 on ML-KEM-768 is one fragment, complete on arrival.
/// Broken: a reassembly that needs two fragments, or keeps a count-1
/// message as a partial.
#[test]
fn message_4_of_one_fragment_completes_on_arrival_768() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<Ml768>(120_000, &Config::default());
    let proven = ans.prove(&fx3);
    assert_eq!(proven.fx4.len(), 1);
    let o = d.recv(T4, &proven.fx4[0]);
    assert_eq!(o.installed.len(), 1, "read on arrival");
    assert_eq!(d.core.msg4_partials(), 0);
}

/// Fire message 3's resends due at the given offsets from t3, as a driver
/// would, each byte for byte.
fn resend_message_3<P: Set>(d: &mut Dial<P>, fx3: &[Vec<u8>], at: &[u64]) {
    for due in at {
        let o = d.tick(T3 + due);
        assert_eq!(o.data(), fx3, "message 3 again at t3 + {due} ms");
    }
}

/// FX-8(8), FX-11(6): a message 4 whose last fragment arrives at
/// t3 + 1 999 ms is read (earlier fragments at t3 + 1 500 ms): the wait runs
/// from the first send of message 3 and is checked at completion. Broken:
/// the check made at the first fragment's arrival against a shorter bound.
fn message_4_completing_before_the_wait_end_is_read<P: Set>() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    resend_message_3(&mut d, &fx3, &[250, 750]);
    let proven = ans.prove(&fx3);
    let n = proven.fx4.len();
    for f in &proven.fx4[..n - 1] {
        assert!(d.recv(T3 + 1_500, f).is_quiet());
    }
    resend_message_3(&mut d, &fx3, &[1_750]);
    if n > 1 {
        assert_eq!(d.core.msg4_partials(), 1, "the earlier fragment is held");
    }
    let o = d.recv(T3 + 1_999, &proven.fx4[n - 1]);
    assert_eq!(o.installed.len(), 1, "completed at t3 + 1 999 ms: read");
}
both!(message_4_completing_before_the_wait_end_is_read);

/// FX-8(8), FX-8(10), FX-11(2): a message 4 that completes at
/// t3 + 2 000 ms is not read, and the dial ends "no proof"; the wait is not
/// restarted by the resend at t3 + 1 750 ms. Broken: `>` for `>=`, a wait
/// restarted at each resend (which would read it until t3 + 3 750 ms).
fn message_4_completing_at_the_wait_end_is_not_read<P: Set>() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    resend_message_3(&mut d, &fx3, &[250, 750]);
    let proven = ans.prove(&fx3);
    let n = proven.fx4.len();
    for f in &proven.fx4[..n - 1] {
        assert!(d.recv(T3 + 1_500, f).is_quiet());
    }
    resend_message_3(&mut d, &fx3, &[1_750]);
    let mut o = d.recv(T3 + 2_000, &proven.fx4[n - 1]);
    o.merge(d.tick(T3 + 2_000));
    assert!(
        o.installed.is_empty(),
        "completed at t3 + 2 000 ms: not read"
    );
    assert!(o.sends.is_empty());
    assert_eq!(d.end, Some(report(InitiatorEnd::NoProof, false, false)));
    d.assert_erased();
}
both!(message_4_completing_at_the_wait_end_is_not_read);

/// FX-8(11): after message 3, D is not checked: with D at 2 000 ms and
/// message 3 sent at 1 900 ms, the dial lives past D and a message 4
/// arriving at 2 400 ms is read. Broken: D applied in every state.
fn d_is_not_checked_after_message_3<P: Set>() {
    let AtChecking { mut d, ans, .. } = to_checking::<P>(2_000, &Config::default());
    let o = d.key_checked(1_900, true);
    let fx3 = o.data();
    reassemble::<P>(FxKind::Fx3, &fx3);
    let o = d.tick(2_000);
    assert!(
        o.ended.is_empty(),
        "D does not end a dial that sent message 3"
    );
    let proven = ans.prove(&fx3);
    let o = d.recv_all(2_400, &proven.fx4);
    assert_eq!(o.installed.len(), 1);
}
both!(d_is_not_checked_after_message_3);

/// FX-8(9), FX-8(16): a message 4 whose mac1 verifies but which does not
/// open ends the dial "no proof", not local. Broken: a retry, or the
/// peer's bytes reported as a local failure.
fn a_message_4_that_fails_is_no_proof<P: Set>() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let bad = ans.prove_corrupt(&fx3);
    let o = d.recv_all(T4, &bad);
    assert!(o.installed.is_empty());
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoProof, false, false)));
    d.assert_erased();
}
both!(a_message_4_that_fails_is_no_proof);

/// FX-8(16): our own decapsulation failing on message 4 ends the dial "no
/// proof", local. Broken: the local failure reported as the peer's, or the
/// dial left waiting.
fn a_local_decapsulation_failure_on_message_4_is_no_proof_local<P: Set>() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let proven = ans.prove(&fx3);
    d.id.counter().fail_next_decaps(1);
    let o = d.recv_all(T4, &proven.fx4);
    assert!(o.installed.is_empty());
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoProof, true, false)));
    assert_eq!(
        d.id.counter().faults_fired(),
        1,
        "the decapsulation was ours"
    );
    d.assert_erased();
}
both!(a_local_decapsulation_failure_on_message_4_is_no_proof_local);

/// FX-8(8), FX-8 arrivals table: an FX4_FRAG whose indices are not
/// (sender r, receiver i) is dropped with no partial, though its mac1
/// verifies: swapped, another sender, another receiver; the genuine
/// message 4 is then read. Broken: grouping without the index check, or
/// accepting the swap.
fn message_4_with_other_indices_is_dropped<P: Set>() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let (i, r) = (ans.i, ans.r);
    let proven = ans.prove(&fx3);
    for (s, rc) in [(i, r), (r ^ 0x0000_0100, i), (r, i ^ 0x0000_0100)] {
        for f in &proven.fx4 {
            let o = d.recv(T4, &readdress(f, s, rc));
            assert!(o.is_quiet(), "FX4_FRAG ({s:#x}, {rc:#x}) is dropped");
            assert_eq!(d.core.msg4_partials(), 0, "and holds no partial");
        }
    }
    let o = d.recv_all(T4 + 1, &proven.fx4);
    assert_eq!(o.installed.len(), 1);
}
both!(message_4_with_other_indices_is_dropped);

/// FX-6(4), FX-8(8): a fragment with message 4's genuine indices and a bad
/// mac1 is dropped before it is buffered, so the genuine fragment that
/// follows is not a duplicate; message 4 is then read. Broken: buffer
/// first, verify at completion.
fn forged_first_copies_of_message_4_hold_nothing<P: Set>() {
    let AtMsg4 {
        mut d,
        ans,
        fx3,
        rsp,
    } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let proven = ans.prove(&fx3);
    for f in &proven.fx4 {
        let before = d.core.mac1_verifications();
        let o = d.recv(T4, &forge(f, 11));
        assert!(o.is_quiet());
        assert_eq!(d.core.msg4_partials(), 0);
        assert_eq!(d.core.mac1_verifications(), before + 1);
    }
    let mut o = d.recv_all(T4 + 1, &proven.fx4);
    assert_eq!(o.installed.len(), 1);
    let (_conn, remote) = o.installed.pop().expect("installed");
    assert_eq!(key_bytes(&remote), rsp.public());
}
both!(forged_first_copies_of_message_4_hold_nothing);

// ═══════════════════════════════════════════════════════════════════════
// Confirming (FX-8(13), FX-9(5))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(9), FX-8(13), FX-9(5), FX-12(2): a good message 4 installs the
/// session in a connection whose first drain sends one Data packet to A,
/// a bare PING under the session's keys; the connection is not yet
/// established, its peer address is A and validated (no amplification
/// budget); Installed carries the responder's proven key; the mac1 key is
/// erased. Broken: keys not installed, an unvalidated address, the mac1
/// key kept.
fn message_4_installs_the_session<P: Set>() {
    let mut c = to_confirming::<P>(&Config::default());
    assert_eq!(c.remote, c.rsp.public(), "the responder's proven key");
    assert_eq!(c.proven.claimed_i, key_bytes(c.d.id.public_static()));
    // `is_established()` reads "a session is installed"; establishment in
    // FX-8(13)'s sense is the Established event, which must not come yet.
    assert!(c.conn.is_established(), "the session's keys are installed");
    assert_eq!(c.conn.remote_address(), Some(addr_a()));
    assert_eq!(c.conn.amplification_budget(), None, "A is validated");
    let (sends, events) = drain_conn(&mut c.conn);
    assert!(
        !events.contains(&crate::core::ConnEvent::Established),
        "not established before the responder's first record"
    );
    assert_eq!(sends.len(), 1, "one confirmation");
    assert_eq!(sends[0].to, addr_a());
    open_bare_ping::<P>(&mut c.proven.open, R, &sends[0].data);
    assert!(!c.d.core.holds_mac1_key());
    assert!(c.d.core.message_3_sent());
    assert!(c.d.end.is_none());
}
both!(message_4_installs_the_session);

/// FX-8(14), FX-12(2): a copy of message 4 after it was read produces
/// nothing and costs no mac1 verification (the key is erased). Broken: a
/// second Installed, or mac1 still checked with a key that should be gone.
fn message_4_after_message_4_is_dropped<P: Set>() {
    let mut c = to_confirming::<P>(&Config::default());
    let before = c.d.core.mac1_verifications();
    let o = c.d.recv_all(T4 + 10, &c.proven.fx4.clone());
    assert!(o.is_quiet(), "no second Installed");
    assert_eq!(c.d.core.mac1_verifications(), before);
    let o = c.d.recv_all(T4 + 11, &c.fx2.clone());
    assert!(o.is_quiet(), "and no message 2 either");
}
both!(message_4_after_message_4_is_dropped);

/// FX-8(13), FX-11: establishment reported 5 999 ms after message 4 was
/// read ends the dial "established"; reported at 6 000 ms it is
/// "unconfirmed". Broken: no confirmation wait, `>` for `>=`.
fn the_confirmation_wait_bounds_establishment<P: Set>() {
    let mut c = to_confirming::<P>(&Config::default());
    let o = c.d.established(T4 + 5_999);
    assert!(o.sends.is_empty());
    assert_eq!(
        o.end(),
        Some(report(InitiatorEnd::Established, false, false))
    );
    c.d.assert_erased();

    let mut c = to_confirming::<P>(&Config::default());
    let o = c.d.established(T4 + 6_000);
    assert_eq!(
        o.end(),
        Some(report(InitiatorEnd::Unconfirmed, false, false))
    );
    c.d.assert_erased();
}
both!(the_confirmation_wait_bounds_establishment);

/// FX-8(13), FX-11: the confirmation wait is the core's own timer: 5 999 ms
/// after message 4 is read the dial is still confirming, its deadline at
/// 6 000 ms after the read, where it ends "unconfirmed". Broken: no timer
/// of its own, the connection's death clock left to end it silently.
fn the_confirmation_wait_is_the_cores_own_timer<P: Set>() {
    let mut c = to_confirming::<P>(&Config::default());
    assert_eq!(c.d.core.next_deadline(), Some(c.d.at(T4 + 6_000)));
    let o = c.d.tick(T4 + 5_999);
    assert!(o.is_quiet());
    assert_eq!(o.timeout, Some(c.d.at(T4 + 6_000)));
    let o = c.d.tick(T4 + 6_000);
    assert!(o.sends.is_empty());
    assert_eq!(
        o.end(),
        Some(report(InitiatorEnd::Unconfirmed, false, false))
    );
    c.d.assert_erased();
}
both!(the_confirmation_wait_is_the_cores_own_timer);

/// FX-8(13), HK-4(5), FX-11: the installed connection sends its bare PING
/// when message 4 is read and resends it at +250, +750, +1 750 and
/// +3 750 ms, not a millisecond earlier, and sends nothing else before
/// establishment. Broken: no resend, another schedule, anything sent under
/// the keys before establishment.
fn confirmation_resends<P: Set>() {
    let mut c = to_confirming::<P>(&Config::default());
    let read = c.d.at(T4);
    let (s, _) = drain_conn(&mut c.conn);
    assert_eq!(s.len(), 1);
    open_bare_ping::<P>(&mut c.proven.open, R, &s[0].data);
    for (early, due) in [(249, 250), (749, 750), (1_749, 1_750), (3_749, 3_750)] {
        c.conn.handle_timeout(read + ms(early));
        let (s, _) = drain_conn(&mut c.conn);
        assert!(s.is_empty(), "nothing at +{early} ms");
        c.conn.handle_timeout(read + ms(due));
        let (s, _) = drain_conn(&mut c.conn);
        assert_eq!(s.len(), 1, "one confirmation at +{due} ms");
        assert_eq!(s[0].to, addr_a());
        open_bare_ping::<P>(&mut c.proven.open, R, &s[0].data);
    }
    let rest = follow_conn(&mut c.conn, read + ms(3_750), read + ms(5_000));
    assert!(
        rest.is_empty(),
        "nothing else before establishment: {rest:?}"
    );
}
both!(confirmation_resends);

/// FX-8(13), FX-11(4): with a dead timeout of exactly 6 000 ms the
/// installed connection is still confirming at read + 5 750 ms, where it
/// resends: the sends are at +0, 250, 750, 1 750, 3 750 and 5 750 ms, each a
/// bare PING. Broken: a death clock shorter than the confirmation wait.
fn a_six_second_dead_timeout_keeps_the_confirmation_alive<P: Set>() {
    let profile = TimingProfile::try_new(Duration::from_secs(2), Duration::from_secs(6))
        .expect("2 s and 6 s is a valid profile");
    let config = Config::default().with_timing_profile(profile);
    let mut c = to_confirming::<P>(&config);
    let read = c.d.at(T4);
    let sent = follow_conn(&mut c.conn, read, read + ms(5_999));
    let offsets: Vec<u64> = sent.iter().map(|(t, _)| *t).collect();
    assert_eq!(offsets, [0, 250, 750, 1_750, 3_750, 5_750]);
    for (_, t) in &sent {
        open_bare_ping::<P>(&mut c.proven.open, R, &t.data);
    }
    let o = c.d.tick(T4 + 5_999);
    assert!(o.ended.is_empty());
}
both!(a_six_second_dead_timeout_keeps_the_confirmation_alive);

// ═══════════════════════════════════════════════════════════════════════
// Cancel (FX-8(15))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(15): a cancel ends the dial at once and silently: before message 3
/// "no answer" (awaiting message 2, and checking), after message 3 "no
/// proof", after message 4 "unconfirmed", each marked cancelled. Broken:
/// one outcome for every state, a datagram on cancel, a dial still armed.
fn cancel_in_each_state<P: Set>() {
    let (mut d, _) = Dial::<P>::start(120_000);
    let o = d.cancel(T2);
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, true)));
    d.assert_erased();

    let AtChecking { mut d, .. } = to_checking::<P>(120_000, &Config::default());
    let o = d.cancel(T2 + 10);
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, true)));
    assert_eq!(d.id.counter().encaps(), 0);
    d.assert_erased();

    let AtMsg4 { mut d, .. } = to_awaiting_msg4::<P>(120_000, &Config::default());
    let o = d.cancel(T3 + 10);
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoProof, false, true)));
    d.assert_erased();

    let mut c = to_confirming::<P>(&Config::default());
    let o = c.d.cancel(T4 + 10);
    assert!(o.sends.is_empty());
    assert_eq!(
        o.end(),
        Some(report(InitiatorEnd::Unconfirmed, false, true))
    );
    c.d.assert_erased();
}
both!(cancel_in_each_state);

// ═══════════════════════════════════════════════════════════════════════
// Erasure (FX-12(2))
// ═══════════════════════════════════════════════════════════════════════

/// FX-12(2): the secret is held until message 3 is sent and not after; the
/// ephemeral key until message 2 is read; a Noise state until message 4 is
/// read; the mac1 key until message 4 is read; on the end nothing is held.
/// Broken: the secret kept after message 3, the ephemeral key kept in the
/// checking state, the mac1 key kept while confirming.
fn what_is_held_in_each_state<P: Set>() {
    let (d, _) = Dial::<P>::start(120_000);
    assert_eq!(d.holds(), [true; 4], "awaiting message 2: everything");
    drop(d);

    let AtChecking { mut d, ans, .. } = to_checking::<P>(120_000, &Config::default());
    assert_eq!(
        d.holds(),
        [true, true, false, true],
        "checking: the ephemeral key is erased"
    );
    assert_eq!(d.core.msg2_partials(), 0);
    let o = d.key_checked(T3, true);
    let fx3 = o.data();
    assert_eq!(
        d.holds(),
        [false, true, false, true],
        "awaiting message 4: the secret is erased"
    );
    let proven = ans.prove(&fx3);
    let o = d.recv_all(T4, &proven.fx4);
    assert_eq!(o.installed.len(), 1);
    assert_eq!(
        d.holds(),
        [false; 4],
        "confirming: nothing of the handshake"
    );
    assert_eq!(d.core.msg4_partials(), 0);
    let o = d.established(T4 + 100);
    assert_eq!(
        o.end(),
        Some(report(InitiatorEnd::Established, false, false))
    );
    d.assert_erased();
}
both!(what_is_held_in_each_state);

/// FX-8(4), FX-12(2): a message-2 partial held when D passes is discarded
/// with everything else. Broken: partials that outlive the dial.
fn a_message_2_partial_is_discarded_at_the_end<P: Set>() {
    let (mut d, first) = Dial::<P>::start(3_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let ans = Responder::<P>::new(0x22).answer(&m1, R);
    d.run_until(2_900);
    assert!(d.recv(2_900, &ans.fx2[0]).checks.is_empty());
    assert_eq!(d.core.msg2_partials(), 1);
    let o = d.tick(3_000);
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    d.assert_erased();
}
both!(a_message_2_partial_is_discarded_at_the_end);

/// FX-8(4), FX-12(2), ML-KEM-1024 (message 4 is two fragments): a
/// message-4 partial held when the wait ends is discarded with everything
/// else. Broken: partials that outlive the dial.
#[test]
fn a_message_4_partial_is_discarded_at_the_end_1024() {
    let AtMsg4 {
        mut d, ans, fx3, ..
    } = to_awaiting_msg4::<Ml1024>(120_000, &Config::default());
    resend_message_3(&mut d, &fx3, &[250, 750, 1_750]);
    let proven = ans.prove(&fx3);
    assert!(d.recv(T3 + 1_900, &proven.fx4[0]).is_quiet());
    assert_eq!(d.core.msg4_partials(), 1);
    let o = d.tick(T3 + 2_000);
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoProof, false, false)));
    d.assert_erased();
}

// ═══════════════════════════════════════════════════════════════════════
// Local failures (FX-8(16))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(16), FX-8(3): an open that fails at a fresh attempt's start
/// abandons it and starts the next attempt at once, and the failed one
/// counts toward the three fresh attempts: message 1s are new at 4 000 and
/// 8 000 ms only. Broken: a failed attempt not counted (a third fresh
/// message 1 at 12 000 ms), or no replacement until the next half-open
/// time.
fn a_failed_open_counts_as_an_attempt<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let mut log = d.run_until(3_999);
    d.id.fail_next_opens(1);
    log.extend(d.run_until(4_000));
    assert_eq!(d.id.opens(), 3, "the failed open, then the next one");
    assert_eq!(d.core.attempts_started(), 3);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].0, 4_000, "the replacement starts at once");
    assert_eq!(d.core.current_i().index(), Some(fresh[0].1.sender));
    log.extend(d.run_until(16_000));
    let fresh = fresh_msg1s::<P>(&m1, &log);
    let times: Vec<u64> = fresh.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [4_000, 8_000], "the failed attempt counted");
    assert_eq!(d.core.attempts_started(), 4);
    assert_eq!(d.id.opens(), 4);
    assert!(d.end.is_none());
}
both!(a_failed_open_counts_as_an_attempt);

/// FX-8(16): a failure of the ephemeral key generation writing message 1
/// abandons the attempt and starts the next at once under a new index; the
/// failed attempt counts. Broken: a dial that stops, or a failed attempt
/// that does not count.
fn a_failed_key_generation_counts_as_an_attempt<P: Set>() {
    let (mut d, first) = Dial::<P>::start_with(120_000, &Config::default(), |id| {
        id.fail_next_keygens(1);
    });
    assert!(first.ended.is_empty());
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    assert_eq!(d.id.opens(), 2);
    assert_eq!(d.core.attempts_started(), 2);
    assert_eq!(d.core.current_i().index(), Some(m1.sender));
    let log = d.run_until(16_000);
    let fresh = fresh_msg1s::<P>(&m1, &log);
    let times: Vec<u64> = fresh.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [4_000, 8_000], "the failed attempt counted");
    assert_eq!(d.id.opens(), 4);
}
both!(a_failed_key_generation_counts_as_an_attempt);

/// FX-8(16): our encapsulation failing while writing message 3 is a local
/// failure before message 3: the attempt is abandoned and the next starts
/// at once with a new index and a new message 1; no message 3 is sent and
/// the secret is kept. Broken: the dial ended "no proof", the secret
/// erased though no message 3 left.
fn a_failed_encapsulation_at_message_3_starts_a_fresh_attempt<P: Set>() {
    let AtChecking { mut d, ans, .. } = to_checking::<P>(120_000, &Config::default());
    d.id.counter().fail_next_encaps(1);
    let o = d.key_checked(T3, true);
    assert!(o.ended.is_empty());
    let fresh = reassemble::<P>(FxKind::Fx1, &o.data());
    assert_ne!(fresh.sender, ans.i);
    assert_eq!(d.core.attempts_started(), 2);
    assert_eq!(d.core.current_i().index(), Some(fresh.sender));
    assert!(!d.core.message_3_sent());
    assert!(d.core.holds_secret(), "no message 3 was sent");
    assert_eq!(d.id.counter().encaps(), 1);
}
both!(a_failed_encapsulation_at_message_3_starts_a_fresh_attempt);

/// FX-8(16), FX-8(12): four local failures in a row, one per attempt, end
/// the dial "no answer", local, after the fourth, with no fifth open and no
/// message 1 at all; the same with the failure in the key generation.
/// Broken: a fifth attempt, an endless loop, the end not marked local.
fn four_local_failures_end_the_dial<P: Set>() {
    let (d, first) = Dial::<P>::start_with(120_000, &Config::default(), |id| {
        id.fail_next_opens(4);
    });
    assert!(first.sends.is_empty());
    assert_eq!(
        first.end(),
        Some(report(InitiatorEnd::NoAnswer, true, false))
    );
    assert_eq!(d.id.opens(), 4, "no fifth open");
    d.assert_erased();

    let (d, first) = Dial::<P>::start_with(120_000, &Config::default(), |id| {
        id.fail_next_keygens(4);
    });
    assert!(first.sends.is_empty(), "no message 1 was written");
    assert_eq!(
        first.end(),
        Some(report(InitiatorEnd::NoAnswer, true, false))
    );
    assert_eq!(d.id.opens(), 4);
    d.assert_erased();
}
both!(four_local_failures_end_the_dial);

/// FX-8(16): with the three fresh attempts spent on silence, a local
/// failure at the fourth attempt's start ends the dial "no answer", local,
/// at once. Broken: a fifth attempt, or the dial left waiting for D.
fn a_local_failure_with_no_attempt_left_ends_the_dial<P: Set>() {
    let (mut d, _) = Dial::<P>::start(120_000);
    d.run_until(11_999);
    d.id.fail_next_opens(1);
    let log = d.run_until(12_000);
    assert!(
        log.iter().all(|(_, o)| o.sends.is_empty()),
        "no message 1 at 12 000 ms"
    );
    assert_eq!(d.end, Some(report(InitiatorEnd::NoAnswer, true, false)));
    assert_eq!(d.id.opens(), 4);
    d.assert_erased();
}
both!(a_local_failure_with_no_attempt_left_ends_the_dial);

// ═══════════════════════════════════════════════════════════════════════
// The drain
// ═══════════════════════════════════════════════════════════════════════

/// The drain, across a whole dial: after every call it
/// reaches Timeout within a bound and Timeout carries `next_deadline()`
/// (checked by every drain in this file), and polling again at Timeout
/// yields the same Timeout. Broken: output queued behind Timeout, a
/// Timeout that disagrees with `next_deadline()`.
fn every_drain_ends_at_timeout<P: Set>() {
    fn again<P: Set>(d: &mut Dial<P>) {
        match d.core.poll_output() {
            FxOutput::Timeout(t) => assert_eq!(t, d.core.next_deadline()),
            other => panic!("polled again at Timeout: {other:?}"),
        }
    }
    let (mut d, first) = Dial::<P>::start(120_000);
    again(&mut d);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    d.tick(250);
    again(&mut d);
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    d.recv_all(T2 + 200, &ans.fx2);
    again(&mut d);
    let o = d.key_checked(T3 + 200, true);
    again(&mut d);
    let proven = ans.prove(&o.data());
    let o = d.recv_all(T4 + 200, &proven.fx4);
    assert_eq!(o.installed.len(), 1);
    again(&mut d);
    d.established(T4 + 300);
    again(&mut d);
    assert_eq!(d.core.next_deadline(), None);
}
both!(every_drain_ends_at_timeout);

// ═══════════════════════════════════════════════════════════════════════
// Deadlines applied first on every arrival (FX-8(11), FX-11(5), FX-11(6))
// ═══════════════════════════════════════════════════════════════════════

/// FX-8(11), FX-11(5), FX-11(6): a message 2 whose last fragment arrives at
/// `D`, with no timeout handled between, completes after `D` has passed:
/// the arrival applies `D` first, so the dial ends "no answer" and the
/// message is neither read nor reported. Broken: an arrival handled before
/// the due deadlines, which reads a message 2 that completed at `D` and
/// asks for a key check after the dial's deadline.
fn message_2_completing_at_d_is_not_read<P: Set>() {
    let (mut d, first) = Dial::<P>::start(2_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    let n = P::FRAGS[1];
    for f in &ans.fx2[..n - 1] {
        let o = d.recv(1_999, f);
        assert!(o.checks.is_empty() && o.ended.is_empty());
    }
    assert_eq!(d.core.msg2_partials(), 1, "held before D");
    let decaps = d.id.counter().decaps();
    let o = d.recv(2_000, &ans.fx2[n - 1]);
    assert!(o.checks.is_empty(), "no CheckKey at D");
    assert!(o.sends.is_empty());
    assert_eq!(o.end(), Some(report(InitiatorEnd::NoAnswer, false, false)));
    assert_eq!(d.id.counter().decaps(), decaps, "message 2 was not read");
    d.assert_erased();
}
both!(message_2_completing_at_d_is_not_read);

/// FX-8(3), FX-11(5), FX-11(6): a message 2 whose last fragment arrives at
/// the fresh-attempt instant (4 000 ms), with no timeout handled between,
/// completes after the attempt was abandoned: the arrival starts the fresh
/// attempt first, so the old attempt's message 2 is dropped and no key
/// check is asked. Broken: an arrival handled before the due deadlines,
/// which reads a message 2 for an attempt the chapter has already
/// abandoned.
fn message_2_completing_at_the_fresh_attempt_instant_is_not_read<P: Set>() {
    let (mut d, first) = Dial::<P>::start(120_000);
    let m1 = reassemble::<P>(FxKind::Fx1, &first.data());
    let rsp = Responder::<P>::new(0x22);
    let ans = rsp.answer(&m1, R);
    let n = P::FRAGS[1];
    for f in &ans.fx2[..n - 1] {
        let o = d.recv(3_999, f);
        assert!(o.checks.is_empty() && o.ended.is_empty());
    }
    assert_eq!(d.core.attempts_started(), 1);
    assert_eq!(d.core.msg2_partials(), 1, "held before the fresh attempt");
    let o = d.recv(4_000, &ans.fx2[n - 1]);
    assert!(o.checks.is_empty(), "no CheckKey for an abandoned attempt");
    assert!(o.ended.is_empty());
    assert_eq!(d.core.attempts_started(), 2, "the fresh attempt started");
    let fresh = reassemble::<P>(FxKind::Fx1, &o.data());
    assert_ne!(fresh.sender, m1.sender);
    assert_eq!(d.core.current_i().index(), Some(fresh.sender));
    assert_eq!(d.core.msg2_partials(), 0);
}
both!(message_2_completing_at_the_fresh_attempt_instant_is_not_read);
