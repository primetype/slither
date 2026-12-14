//! The two first-contact cores driven against each other
//! (`docs/spec/16-first-contact.md` FX-5(4), FX-7, FX-8, FX-9, FX-11(4),
//! FX-13(1)-(3)).
//!
//! Written from the specification, not from the code under test. A
//! deterministic datagram shuttle on plain instants carries every datagram
//! between one responder core, one or more initiator cores and the
//! connection cores they hand out, through a network each test describes: a
//! delay per datagram, and loss, duplication and reordering, the random ones
//! from a seeded generator whose seeds are literals in this file. The shuttle
//! always advances to the earliest pending event (a datagram in flight or a
//! deadline of any core) and drains every core to its terminal Timeout after
//! every call. It plays the driver's part: it answers a key check at once
//! and accepts the key, tells the initiator core when its connection emits
//! `Established`, drops the installed connection on any other end, and routes
//! Data to the connection cores once they exist.
//!
//! Every figure (datagram counts, byte totals, instants, caps) is a literal
//! from the chapter, or an instant the test's own network delays fix, never
//! a constant of the code under test. Each test's comment names the item it
//! checks and the broken implementation it exists to turn red. No runtime,
//! no sleep.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use super::initiator::FxInitiator;
use super::responder::FxResponder;
use super::test_identity::{FxOpenFault, FxTestIdentity, FxTestProvider};
use super::{End, EndReport, FxOutput, InitiatorEnd, ResponderEnd};
use crate::config::Config;
use crate::core::connection::SendMessage;
use crate::core::{ConnEvent, ConnOutput, Connection, Role};
use crate::first_contact::{DeferredProvider, FirstContactSteps, FirstContactSuite};
use crate::identity::kem::SoftwareKem;
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use crate::packet::first_contact::{FxContext, FxInbound, FxRole, classify_fx};
use crate::packet::kem_handshake::KemHandshake;
use crate::packet::{Channel, HandshakeSteps, SessionKeys};
use crate::testutil::Capture;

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
// Parameter sets, with the chapter's figures written out
// ═══════════════════════════════════════════════════════════════════════

/// One parameter set: the static-key suite of both identities, the
/// first-contact suite, and the chapter's figures for it.
trait Set: 'static {
    type K: SoftwareKem<PublicKey: AsRef<[u8]> + Clone>;
    type S: KemHandshake<Kem = Self::K> + HandshakeSteps<FxTestProvider> + Channel<Curve = Self::K>;
    type F: FirstContactSuite<Kem = Self::K> + FirstContactSteps<DeferredProvider<FxTestProvider>>;
    /// Fragments of messages 1 to 4 (FX-5(1)).
    const FRAGS: [usize; 4];
    /// What the initiator sends in one handshake without resends: message
    /// 1 and message 3 on the wire (FX-5(4)).
    const INI_BYTES: u64;
    /// What the responder sends: message 2 and message 4 (FX-5(4)).
    const RSP_BYTES: u64;
    /// Handshake datagrams of one handshake, both directions (FX-5(4)).
    const HANDSHAKE_DGRAMS: usize;
    /// Message 2 on the wire (FX-5(1), FX-13(2)).
    const MSG2_WIRE: u64;
    /// 36 message 2s on the wire: the answers to replays of one dial's
    /// four message 1s (FX-13(2)).
    const FLOOD_ONE_DIAL: u64;
    /// 72 message 2s on the wire: the caps' bound for one window
    /// (FX-13(2)).
    const FLOOD_CAPS: u64;
}

struct Ml768;
struct Ml1024;

impl Set for Ml768 {
    type K = hiss::noise::MlKem768;
    type S = pq768::Suite;
    type F = fx768::Fx;
    const FRAGS: [usize; 4] = [2, 2, 2, 1];
    const INI_BYTES: u64 = 3620;
    const RSP_BYTES: u64 = 3505;
    const HANDSHAKE_DGRAMS: usize = 7;
    const MSG2_WIRE: u64 = 2358;
    const FLOOD_ONE_DIAL: u64 = 84_888;
    const FLOOD_CAPS: u64 = 169_776;
}

impl Set for Ml1024 {
    type K = hiss::noise::MlKem1024;
    type S = pq1024::Suite;
    type F = fx1024::Fx;
    const FRAGS: [usize; 4] = [2, 3, 3, 2];
    const INI_BYTES: u64 = 4895;
    const RSP_BYTES: u64 = 4903;
    const HANDSHAKE_DGRAMS: usize = 10;
    const MSG2_WIRE: u64 = 3249;
    const FLOOD_ONE_DIAL: u64 = 116_964;
    const FLOOD_CAPS: u64 = 233_928;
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
// Fixtures
// ═══════════════════════════════════════════════════════════════════════

/// The one-time secret (FX-2(1)).
const SECRET: [u8; 32] = [0x5e; 32];
/// Another secret: its holder's fragments fail mac1 (FX-6).
const OTHER_SECRET: [u8; 32] = [0x5f; 32];
/// The context both sides were given (FX-2(3)).
const CONTEXT: &[u8] = b"first contact pair tests";
/// The responder's static key seed.
const RSP_ID_SEED: [u8; 32] = [0xa5; 32];
/// The responder core's generator seed.
const RSP_CORE_SEED: [u8; 32] = [0x77; 32];
/// Identity seeds of the dialling parties.
const GENUINE: u8 = 0x11;
const SECOND: u8 = 0x22;
const HOLDER: u8 = 0x44;
const WRONG: u8 = 0x55;
/// The one-way delay of the ordinary network, in ms: a round trip of 20 ms,
/// well inside every resend (FX-8(2): 250 ms).
const L: u64 = 10;
/// The most items one drain may hold.
const POLL_BOUND: usize = 256;
/// The most events one run may process.
const STEP_BOUND: usize = 200_000;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The responder's address `A`.
fn addr_a() -> SocketAddr {
    "192.0.2.10:7000".parse().expect("a literal address")
}

fn host(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)), 7100)
}

/// The genuine initiator's socket.
fn addr_i() -> SocketAddr {
    host(1)
}

/// A second initiator's socket.
fn addr_i2() -> SocketAddr {
    host(2)
}

/// The address a replayed message 3 comes from (FX-13(1)).
fn addr_c() -> SocketAddr {
    host(3)
}

/// The address replayed message 1s come from (FX-13(1)).
fn addr_x() -> SocketAddr {
    host(9)
}

/// A holder of the secret other than the genuine initiator (FX-13(3)).
fn addr_m() -> SocketAddr {
    host(13)
}

/// A spoofed source: copy `k` of message 1 number `j` (FX-13(2)).
fn spoofed(k: u8, j: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, k)),
        9000 + u16::from(j),
    )
}

fn n<T: TryInto<u64>>(v: T) -> u64
where
    T::Error: std::fmt::Debug,
{
    v.try_into().expect("a count fits u64")
}

/// A small deterministic generator (SplitMix64) for the seeded networks.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// True with probability `percent` / 100.
    fn percent(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    /// Uniform in `0..=max`.
    fn upto(&mut self, max: u64) -> u64 {
        self.next() % (max + 1)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// A shareable identity: a core owns its identity, the test keeps a handle
// ═══════════════════════════════════════════════════════════════════════

type Id<P> = FxTestIdentity<<P as Set>::S>;

/// The cores take their identity by value; the test reads the identity's
/// counters afterwards, so both hold one `Rc`.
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

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        self.0.open()
    }
}

/// An identity's public static key, as bytes.
fn public<P: Set>(id: &Id<P>) -> Vec<u8> {
    Identity::public_static(id).as_ref().to_vec()
}

/// A connection's session identifier, as bytes (FX-9(3)).
fn session_id<F: SessionKeys>(conn: &Connection<F>) -> Vec<u8> {
    let session = conn.session().expect("an installed session");
    F::session_id(&session.seal).as_ref().to_vec()
}

// ═══════════════════════════════════════════════════════════════════════
// Datagrams and the network
// ═══════════════════════════════════════════════════════════════════════

/// A datagram's type, read from its first byte (FX-4, CN-2, PKT-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Fx1,
    Fx2,
    Fx3,
    Fx4,
    Data,
    Other,
}

impl Kind {
    fn of(data: &[u8]) -> Self {
        match data.first() {
            Some(0x08) => Kind::Fx1,
            Some(0x09) => Kind::Fx2,
            Some(0x0a) => Kind::Fx3,
            Some(0x0b) => Kind::Fx4,
            Some(0x03) => Kind::Data,
            _ => Kind::Other,
        }
    }

    fn handshake(self) -> bool {
        matches!(self, Kind::Fx1 | Kind::Fx2 | Kind::Fx3 | Kind::Fx4)
    }
}

/// One datagram on the wire.
#[derive(Debug, Clone)]
struct Pkt {
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

impl Pkt {
    fn kind(&self) -> Kind {
        Kind::of(&self.data)
    }
}

/// A fragment's (`sender_index`, `receiver_index`, `frag_index`), read
/// through the first-contact gate (FX-4); `receiver_index` is 0 on an
/// FX1_FRAG, which has none.
fn indices<P: Set>(data: &[u8]) -> Option<(u32, u32, u8)> {
    let role = match Kind::of(data) {
        Kind::Fx1 | Kind::Fx3 => FxRole::Responder,
        Kind::Fx2 | Kind::Fx4 => FxRole::Initiator,
        _ => return None,
    };
    match classify_fx::<P::F>(role, data)? {
        FxInbound::Fx1 { header, .. } => Some((header.sender_index, 0, header.frag_index)),
        FxInbound::Fx2 { header, .. }
        | FxInbound::Fx3 { header, .. }
        | FxInbound::Fx4 { header, .. } => Some((
            header.sender_index,
            header.receiver_index,
            header.frag_index,
        )),
        FxInbound::Data(_) => None,
    }
}

/// The network: given the instant (ms after the start) and one batch (the
/// datagrams one call of one node sent, in order), every delivery it makes,
/// as (delay in ms, datagram), in delivery order for equal instants. A
/// datagram it leaves out is lost; one it returns twice is duplicated.
type Net = Box<dyn FnMut(u64, Vec<Pkt>) -> Vec<(u64, Pkt)>>;

/// Every datagram delivered once, after `delay` ms, in order.
fn perfect(delay: u64) -> Net {
    Box::new(move |_, batch| batch.into_iter().map(|p| (delay, p)).collect())
}

/// One datagram a node sent, or one delivered to an address no node holds,
/// with its instant in ms after the start.
#[derive(Debug, Clone)]
struct Sent {
    at: u64,
    pkt: Pkt,
}

// ═══════════════════════════════════════════════════════════════════════
// The nodes
// ═══════════════════════════════════════════════════════════════════════

type Ini<P> = FxInitiator<<P as Set>::F, Shared<<P as Set>::S>>;
type Rsp<P> = FxResponder<<P as Set>::F, Shared<<P as Set>::S>>;
type Conn<P> = Box<Connection<<P as Set>::F>>;

/// What the responder's connection looked like when it was handed out
/// (FX-9(5)): its amplification counters after its first drain, the bytes
/// that drain sent, and the confirming packet's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Birth {
    budget: Option<(u64, u64)>,
    sent: u64,
    confirm_len: u64,
}

struct IniNode<P: Set> {
    addr: SocketAddr,
    core: Ini<P>,
    id: Rc<Id<P>>,
    conn: Option<Conn<P>>,
    end: Option<(u64, EndReport)>,
    /// Every claimed key a CheckKey carried.
    checks: Vec<Vec<u8>>,
    /// When `Installed` came, and the proven key it carried.
    installed_at: Option<u64>,
    remote: Option<Vec<u8>>,
    /// Messages the connection delivered.
    got: Vec<Vec<u8>>,
}

struct RspNode<P: Set> {
    core: Rsp<P>,
    id: Rc<Id<P>>,
    conn: Option<Conn<P>>,
    end: Option<(u64, EndReport)>,
    remote: Option<Vec<u8>>,
    birth: Option<Birth>,
    /// The length of the last datagram handed to the window core.
    last_len: u64,
    got: Vec<Vec<u8>>,
}

/// Drain a connection core to its terminal Timeout: its datagrams join
/// `batch`, and every complete message it announces is claimed into `got`.
/// Returns the bytes it sent and whether it emitted `Established`.
fn drain_conn<F: SessionKeys>(
    conn: &mut Connection<F>,
    now: Instant,
    from: SocketAddr,
    batch: &mut Vec<Pkt>,
    got: &mut Vec<Vec<u8>>,
) -> (u64, bool) {
    let mut bytes = 0u64;
    let mut established = false;
    for _ in 0..POLL_BOUND {
        let mut readable = false;
        let mut terminal = false;
        for _ in 0..POLL_BOUND {
            match conn.poll_output() {
                ConnOutput::Transmit(t) => {
                    bytes += n(t.data.len());
                    batch.push(Pkt {
                        from,
                        to: t.to,
                        data: t.data,
                    });
                }
                ConnOutput::Event(ConnEvent::Established) => established = true,
                ConnOutput::Event(ConnEvent::MessageReadable) => readable = true,
                ConnOutput::Event(_) | ConnOutput::ToEndpoint(_) => {}
                ConnOutput::Timeout(_) => {
                    terminal = true;
                    break;
                }
            }
        }
        assert!(terminal, "a connection's drain did not reach Timeout");
        if !readable {
            return (bytes, established);
        }
        while let Some(message) = conn.recv_message(now) {
            got.push(message);
        }
    }
    panic!("a connection kept announcing messages");
}

fn due(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|d| d <= now)
}

// ═══════════════════════════════════════════════════════════════════════
// The shuttle
// ═══════════════════════════════════════════════════════════════════════

/// One responder window at `A`, any number of dials, the connection cores
/// they hand out, and the datagrams in flight between them.
struct Shuttle<P: Set> {
    t0: Instant,
    now: Instant,
    config: Config,
    rsp: Option<RspNode<P>>,
    inis: Vec<IniNode<P>>,
    queue: BTreeMap<(Instant, u64), Pkt>,
    seq: u64,
    net: Net,
    /// Every datagram a node sent, in order, before the network.
    log: Vec<Sent>,
    /// Every datagram delivered to an address no node holds.
    stray: Vec<Sent>,
}

impl<P: Set> Shuttle<P> {
    fn new(net: Net) -> Self {
        let t0 = Instant::now();
        Self {
            t0,
            now: t0,
            config: Config::default(),
            rsp: None,
            inis: Vec::new(),
            queue: BTreeMap::new(),
            seq: 0,
            net,
            log: Vec::new(),
            stray: Vec::new(),
        }
    }

    fn at(&self, t: u64) -> Instant {
        self.t0 + ms(t)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from((self.now - self.t0).as_millis()).expect("a short run")
    }

    /// Open the window at `A` now, with `D` = now + `open_for` ms, holding
    /// [`SECRET`] and `context`.
    fn open(&mut self, open_for: u64, context: &[u8]) {
        let id = Rc::new(Id::<P>::seeded(RSP_ID_SEED));
        let secret = Psk::from_bytes(SECRET);
        let context = FxContext::new(context, &secret).expect("a valid context");
        let core = Rsp::<P>::new(
            self.now,
            Shared(Rc::clone(&id)),
            secret,
            context,
            ms(open_for),
            &self.config,
            RSP_CORE_SEED,
        );
        self.rsp = Some(RspNode {
            core,
            id,
            conn: None,
            end: None,
            remote: None,
            birth: None,
            last_len: 0,
            got: Vec::new(),
        });
        self.settle_rsp();
    }

    /// Start a dial to `A` now from `addr`, with `D` = now + `within` ms,
    /// holding `secret` and `context`, its identity seeded by `seed`.
    /// Returns the dial's number.
    fn dial(
        &mut self,
        addr: SocketAddr,
        secret: [u8; 32],
        context: &[u8],
        within: u64,
        seed: u8,
    ) -> usize {
        let id = Rc::new(Id::<P>::seeded([seed; 32]));
        let secret = Psk::from_bytes(secret);
        let context = FxContext::new(context, &secret).expect("a valid context");
        let core = Ini::<P>::new(
            self.now,
            Shared(Rc::clone(&id)),
            secret,
            context,
            addr_a(),
            ms(within),
            &self.config,
            [seed ^ 0x33; 32],
        );
        self.inis.push(IniNode {
            addr,
            core,
            id,
            conn: None,
            end: None,
            checks: Vec::new(),
            installed_at: None,
            remote: None,
            got: Vec::new(),
        });
        let k = self.inis.len() - 1;
        self.settle_ini(k);
        k
    }

    /// Put a datagram on the wire for delivery at `at` ms, bypassing the
    /// network: a third party's copy.
    fn inject(&mut self, at: u64, pkt: Pkt) {
        let when = self.at(at);
        self.queue.insert((when, self.seq), pkt);
        self.seq += 1;
    }

    /// Hand a batch to the network and queue what it delivers.
    fn emit(&mut self, batch: Vec<Pkt>) {
        if batch.is_empty() {
            return;
        }
        let at = self.now_ms();
        for p in &batch {
            self.log.push(Sent { at, pkt: p.clone() });
        }
        for (delay, p) in (self.net)(at, batch) {
            self.queue.insert((self.now + ms(delay), self.seq), p);
            self.seq += 1;
        }
    }

    /// Drain the window core, then its connection, and send what they sent.
    fn settle_rsp(&mut self) {
        let now = self.now;
        let at = self.now_ms();
        let Some(r) = self.rsp.as_mut() else {
            return;
        };
        let mut batch = Vec::new();
        let mut terminal = false;
        for _ in 0..POLL_BOUND {
            match r.core.poll_output() {
                FxOutput::Transmit(t) => {
                    assert!(r.end.is_none(), "a window sends nothing after its end");
                    batch.push(Pkt {
                        from: addr_a(),
                        to: t.to,
                        data: t.data,
                    });
                }
                FxOutput::Connected {
                    core: mut born,
                    remote_static,
                } => {
                    assert!(r.end.is_none(), "no connection after the end");
                    assert!(r.conn.is_none(), "one connection per window");
                    let (sent, _) = drain_conn(&mut born, now, addr_a(), &mut batch, &mut r.got);
                    r.birth = Some(Birth {
                        budget: born.amplification_budget(),
                        sent,
                        confirm_len: r.last_len,
                    });
                    r.remote = Some(remote_static.as_ref().to_vec());
                    r.conn = Some(born);
                }
                FxOutput::Ended(report) => {
                    assert!(r.end.is_none(), "a window ends once");
                    r.end = Some((at, report));
                }
                FxOutput::Timeout(deadline) => {
                    assert_eq!(
                        deadline,
                        r.core.next_deadline(),
                        "the terminal Timeout carries next_deadline()"
                    );
                    terminal = true;
                    break;
                }
                other => panic!("a responder emitted {other:?}"),
            }
        }
        assert!(terminal, "the window's drain did not reach Timeout");
        if let Some(conn) = r.conn.as_mut() {
            drain_conn(conn, now, addr_a(), &mut batch, &mut r.got);
        }
        self.emit(batch);
    }

    /// Drain dial `k`'s core and its connection, answering a key check at
    /// once (accepting the key) and reporting establishment, and send what
    /// they sent.
    fn settle_ini(&mut self, k: usize) {
        let now = self.now;
        let at = self.now_ms();
        let mut batch = Vec::new();
        let node = &mut self.inis[k];
        let from = node.addr;
        let mut settled = false;
        for _ in 0..POLL_BOUND {
            let mut check = false;
            let mut terminal = false;
            for _ in 0..POLL_BOUND {
                match node.core.poll_output() {
                    FxOutput::Transmit(t) => {
                        assert!(node.end.is_none(), "a dial sends nothing after its end");
                        assert_eq!(t.to, addr_a(), "a dial sends only to A");
                        batch.push(Pkt {
                            from,
                            to: t.to,
                            data: t.data,
                        });
                    }
                    FxOutput::CheckKey { claimed } => {
                        node.checks.push(claimed.as_ref().to_vec());
                        check = true;
                    }
                    FxOutput::Installed {
                        core: conn,
                        remote_static,
                    } => {
                        assert!(node.conn.is_none(), "one installed connection per dial");
                        node.conn = Some(conn);
                        node.installed_at = Some(at);
                        node.remote = Some(remote_static.as_ref().to_vec());
                    }
                    FxOutput::Ended(report) => {
                        assert!(node.end.is_none(), "a dial ends once");
                        node.end = Some((at, report));
                        // The driver keeps the connection only on
                        // "established" (FX-8(13), FX-12(2)).
                        if report.end != End::Initiator(InitiatorEnd::Established) {
                            node.conn = None;
                        }
                    }
                    FxOutput::Timeout(deadline) => {
                        assert_eq!(
                            deadline,
                            node.core.next_deadline(),
                            "the terminal Timeout carries next_deadline()"
                        );
                        terminal = true;
                        break;
                    }
                    other => panic!("an initiator emitted {other:?}"),
                }
            }
            assert!(terminal, "the dial's drain did not reach Timeout");
            if check {
                node.core.key_checked(now, true);
                continue;
            }
            let mut established = false;
            if let Some(conn) = node.conn.as_mut() {
                established = drain_conn(conn, now, from, &mut batch, &mut node.got).1;
            }
            if established && !node.core.is_ended() {
                node.core.connection_established(now);
                continue;
            }
            settled = true;
            break;
        }
        assert!(settled, "the dial did not settle");
        self.emit(batch);
    }

    /// Deliver one datagram: Data to a connection once one exists, every
    /// other datagram to the first-contact core at its address.
    fn deliver(&mut self, pkt: Pkt) {
        let now = self.now;
        if pkt.to == addr_a()
            && let Some(r) = self.rsp.as_mut()
        {
            match (pkt.kind(), r.conn.as_mut()) {
                (Kind::Data, Some(conn)) => conn.handle_datagram(now, pkt.from, &pkt.data),
                _ => {
                    r.last_len = n(pkt.data.len());
                    r.core.handle_datagram(now, pkt.from, &pkt.data);
                }
            }
            self.settle_rsp();
            return;
        }
        if let Some(k) = self.inis.iter().position(|node| node.addr == pkt.to) {
            let node = &mut self.inis[k];
            match (pkt.kind(), node.conn.as_mut()) {
                (Kind::Data, Some(conn)) => conn.handle_datagram(now, pkt.from, &pkt.data),
                _ => node.core.handle_datagram(now, pkt.from, &pkt.data),
            }
            self.settle_ini(k);
            return;
        }
        let at = self.now_ms();
        self.stray.push(Sent { at, pkt });
    }

    /// The earliest pending event: a delivery or any core's deadline.
    fn next_event(&self) -> Option<Instant> {
        let mut all = vec![self.queue.keys().next().map(|key| key.0)];
        if let Some(r) = &self.rsp {
            all.push(r.core.next_deadline());
            all.push(r.conn.as_ref().and_then(|c| c.next_deadline()));
        }
        for node in &self.inis {
            all.push(node.core.next_deadline());
            all.push(node.conn.as_ref().and_then(|c| c.next_deadline()));
        }
        all.into_iter().flatten().min()
    }

    /// Process everything due at `now`: deliveries first, in order, then
    /// every due deadline.
    fn step(&mut self) {
        let now = self.now;
        while let Some(entry) = self.queue.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let pkt = entry.remove();
            self.deliver(pkt);
        }
        let mut touched = false;
        if let Some(r) = self.rsp.as_mut() {
            if due(r.core.next_deadline(), now) {
                r.core.handle_timeout(now);
                touched = true;
            }
            if let Some(conn) = r.conn.as_mut()
                && due(conn.next_deadline(), now)
            {
                conn.handle_timeout(now);
                touched = true;
            }
        }
        if touched {
            self.settle_rsp();
        }
        for k in 0..self.inis.len() {
            let node = &mut self.inis[k];
            let mut touched = false;
            if due(node.core.next_deadline(), now) {
                node.core.handle_timeout(now);
                touched = true;
            }
            if let Some(conn) = node.conn.as_mut()
                && due(conn.next_deadline(), now)
            {
                conn.handle_timeout(now);
                touched = true;
            }
            if touched {
                self.settle_ini(k);
            }
        }
    }

    /// Process every event up to `t` ms included, then stand at `t`.
    fn run_until(&mut self, t: u64) {
        let until = self.at(t);
        for _ in 0..STEP_BOUND {
            match self.next_event() {
                Some(next) if next <= until => {
                    self.now = self.now.max(next);
                    self.step();
                }
                _ => {
                    self.now = self.now.max(until);
                    return;
                }
            }
        }
        panic!("the shuttle did not reach {t} ms within {STEP_BOUND} events");
    }

    /// Process events until every first-contact core has ended; failing if
    /// that has not happened by `limit` ms.
    fn run_until_ended(&mut self, limit: u64) {
        let until = self.at(limit);
        for _ in 0..STEP_BOUND {
            if self.all_ended() {
                return;
            }
            match self.next_event() {
                Some(next) if next <= until => {
                    self.now = self.now.max(next);
                    self.step();
                }
                _ => panic!("the first-contact cores had not all ended by {limit} ms"),
            }
        }
        panic!("more than {STEP_BOUND} events");
    }

    fn all_ended(&self) -> bool {
        self.rsp.as_ref().is_none_or(|r| r.end.is_some())
            && self.inis.iter().all(|node| node.end.is_some())
    }

    fn rsp(&self) -> &RspNode<P> {
        self.rsp.as_ref().expect("a window was opened")
    }

    /// The window's end: its instant and kind; never local, never a close.
    fn rsp_end(&self) -> (u64, ResponderEnd) {
        let (at, report) = self.rsp().end.expect("the window ended");
        let End::Responder(end) = report.end else {
            panic!("a responder reported {report:?}");
        };
        assert!(!report.local && !report.cancelled, "{report:?}");
        (at, end)
    }

    /// Dial `k`'s end: its instant and kind; never local, never a cancel.
    fn ini_end(&self, k: usize) -> (u64, InitiatorEnd) {
        let (at, report) = self.inis[k].end.expect("the dial ended");
        let End::Initiator(end) = report.end else {
            panic!("an initiator reported {report:?}");
        };
        assert!(!report.local && !report.cancelled, "{report:?}");
        (at, end)
    }

    /// Every datagram `from` sent of `kind`.
    fn sent(&self, from: SocketAddr, kind: Kind) -> Vec<&Sent> {
        self.log
            .iter()
            .filter(|s| s.pkt.from == from && s.pkt.kind() == kind)
            .collect()
    }

    /// The instants at which `from` first sent each distinct message 1 (one
    /// per `sender_index`), in order.
    fn msg1_first_sends(&self, from: SocketAddr) -> Vec<u64> {
        let mut seen = HashSet::new();
        let mut firsts = Vec::new();
        for s in self.sent(from, Kind::Fx1) {
            let (i, _, _) = indices::<P>(&s.pkt.data).expect("an FX1_FRAG");
            if seen.insert(i) {
                firsts.push(s.at);
            }
        }
        firsts
    }

    /// The instants of `from`'s sends of `kind`, one per batch.
    fn send_instants(&self, from: SocketAddr, kind: Kind) -> Vec<u64> {
        let mut instants: Vec<u64> = self.sent(from, kind).iter().map(|s| s.at).collect();
        instants.dedup();
        instants
    }

    /// Send one message on dial `k`'s connection.
    fn message_from_ini(&mut self, k: usize, msg: &[u8]) {
        let now = self.now;
        let conn = self.inis[k].conn.as_mut().expect("an established dial");
        assert!(matches!(conn.send_message(now, msg), Ok(SendMessage::Sent)));
        self.settle_ini(k);
    }

    /// Send one message on the window's connection.
    fn message_from_rsp(&mut self, msg: &[u8]) {
        let now = self.now;
        let conn = self
            .rsp
            .as_mut()
            .and_then(|r| r.conn.as_mut())
            .expect("a connected window");
        assert!(matches!(conn.send_message(now, msg), Ok(SendMessage::Sent)));
        self.settle_rsp();
    }
}

/// FX-9(1)-(4): dial `k` and the window both ended with a connection, on
/// the same session, each holding the other's static key.
fn assert_completed<P: Set>(s: &Shuttle<P>, k: usize) {
    assert_eq!(s.ini_end(k).1, InitiatorEnd::Established);
    assert_eq!(s.rsp_end().1, ResponderEnd::Connected);
    let ini = &s.inis[k];
    let rsp = s.rsp();
    let ini_conn = ini.conn.as_ref().expect("the dial keeps its connection");
    let rsp_conn = rsp
        .conn
        .as_ref()
        .expect("the window handed out its connection");
    assert_eq!(
        session_id(ini_conn),
        session_id(rsp_conn),
        "one session identifier on both sides (FX-9(3))"
    );
    assert_eq!(
        ini.remote.as_deref(),
        Some(public::<P>(&rsp.id).as_slice()),
        "the initiator holds the responder's key"
    );
    assert_eq!(
        rsp.remote.as_deref(),
        Some(public::<P>(&ini.id).as_slice()),
        "the responder holds the initiator's key"
    );
    assert_eq!(ini_conn.role(), Some(Role::Initiator), "FX-9(4)");
    assert_eq!(rsp_conn.role(), Some(Role::Responder), "FX-9(4)");
}

/// The total bytes of `sends`.
fn bytes(sends: &[&Sent]) -> u64 {
    sends.iter().map(|s| n(s.pkt.data.len())).sum()
}

// ═══════════════════════════════════════════════════════════════════════
// A clean run (FX-5(4), FX-9)
// ═══════════════════════════════════════════════════════════════════════

/// FX-5(4), FX-9(1)-(6): on a clean network the dial ends "established" and
/// the window "connected", on one session identifier, each side holding the
/// other's static key, with the handshake's roles; the initiator sends
/// 3620 B and the responder 3505 B on ML-KEM-768 (4895 B and 4903 B on
/// ML-KEM-1024), 7 (10) handshake datagrams; the responder's connection
/// starts with those counts (FX-9(5)), the initiator's is validated; a
/// message crosses each way through the two connection cores. Broken: cores
/// that do not compose, a session id taken before message 4, a responder
/// that confirms before the initiator's record (it would end before 50 ms),
/// a message written twice, wrong starting counts.
fn clean_run<P: Set>() {
    let mut s = Shuttle::<P>::new(perfect(L));
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);

    // Message 1 at 0, message 2 read at 20, message 3 at 20, message 4 read
    // at 40, the confirmation opened at 50.
    assert_eq!(s.inis[k].installed_at, Some(40));
    assert_eq!(s.rsp_end().0, 50);
    assert_eq!(s.inis[k].checks, vec![public::<P>(&s.rsp().id)]);

    let handshake: Vec<&Sent> = s.log.iter().filter(|x| x.pkt.kind().handshake()).collect();
    assert_eq!(handshake.len(), P::HANDSHAKE_DGRAMS, "FX-5(4)");
    let from_i: Vec<&Sent> = handshake
        .iter()
        .copied()
        .filter(|x| x.pkt.from == addr_i())
        .collect();
    let from_a: Vec<&Sent> = handshake
        .iter()
        .copied()
        .filter(|x| x.pkt.from == addr_a())
        .collect();
    assert_eq!(bytes(&from_i), P::INI_BYTES, "FX-5(4): initiator");
    assert_eq!(bytes(&from_a), P::RSP_BYTES, "FX-5(4): responder");

    let birth = s.rsp().birth.expect("born");
    assert_eq!(
        birth.budget,
        Some((P::RSP_BYTES + birth.sent, P::INI_BYTES + birth.confirm_len)),
        "FX-9(5): the responder's starting counts"
    );
    assert_eq!(
        s.inis[k]
            .conn
            .as_ref()
            .expect("established")
            .amplification_budget(),
        None,
        "FX-9(5): the initiator's peer address is validated"
    );

    s.message_from_ini(k, b"from the initiator");
    s.message_from_rsp(b"from the responder");
    let t = s.now_ms() + 1_000;
    s.run_until(t);
    assert_eq!(s.rsp().got, vec![b"from the initiator".to_vec()]);
    assert_eq!(s.inis[k].got, vec![b"from the responder".to_vec()]);
}
both!(clean_run);

// ═══════════════════════════════════════════════════════════════════════
// Loss, duplication, reordering (FX-7, FX-8)
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(2)(1), FX-7(7), FX-8(2), FX-8(7): each handshake datagram of a clean
/// run dropped in turn, once: the handshake still completes, through a
/// resend (the run sends more handshake datagrams than a clean one).
/// Broken: a responder that ignores a copy of an answered message 1 or of
/// the accepted message 3, an initiator that does not resend, a fragment
/// table that a lost fragment wedges.
fn each_handshake_datagram_lost_once<P: Set>() {
    for k in 0..P::HANDSHAKE_DGRAMS {
        let mut index = 0usize;
        let net: Net = Box::new(move |_, batch| {
            let mut out = Vec::new();
            for p in batch {
                if p.kind().handshake() {
                    let this = index;
                    index += 1;
                    if this == k {
                        continue;
                    }
                }
                out.push((L, p));
            }
            out
        });
        let mut s = Shuttle::<P>::new(net);
        s.open(60_000, CONTEXT);
        let d = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
        s.run_until_ended(60_000);
        assert_completed(&s, d);
        let handshake = s.log.iter().filter(|x| x.pkt.kind().handshake()).count();
        assert!(
            handshake > P::HANDSHAKE_DGRAMS,
            "datagram {k}: the loss was repaired by a resend"
        );
    }
}
both!(each_handshake_datagram_lost_once);

/// FX-7(2)(1), FX-7(5)(2), FX-7(7), FX-8(4): every datagram delivered three
/// times: the handshake completes, the responder makes exactly 2
/// encapsulations (message 2 and message 4, each written once) and 1
/// decapsulation, sends one message 2 and one message 4 (every copy it sends
/// byte-identical), and the initiator checks one key. Broken: a responder
/// that answers a copy of message 1 or message 3 by writing afresh (more
/// encapsulations, more distinct datagrams), an initiator that reads a
/// second message 2.
fn every_datagram_three_times<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .flat_map(|p| [(L, p.clone()), (L, p.clone()), (L, p)])
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    let counter = s.rsp().id.counter();
    assert_eq!(counter.encaps(), 2, "responder encapsulations");
    assert_eq!(counter.decaps(), 1, "responder decapsulations");
    assert_eq!(s.inis[k].checks.len(), 1, "one key check");
    let distinct = |kind| {
        s.sent(addr_a(), kind)
            .iter()
            .map(|x| x.pkt.data.clone())
            .collect::<HashSet<_>>()
            .len()
    };
    assert_eq!(distinct(Kind::Fx2), P::FRAGS[1], "one message 2");
    assert_eq!(distinct(Kind::Fx4), P::FRAGS[3], "one message 4");
}
both!(every_datagram_three_times);

/// FX-7(1), FX-7(4), FX-8(4): the fragments of every message delivered in
/// reverse order: the handshake completes with no resend at all (exactly
/// the clean run's 7 or 10 handshake datagrams). Broken: a reassembly that
/// needs fragment 0 first and waits for a resend, or never completes.
fn fragments_in_reverse<P: Set>() {
    let net: Net = Box::new(|_, mut batch: Vec<Pkt>| {
        batch.reverse();
        batch.into_iter().map(|p| (L, p)).collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    let handshake = s.log.iter().filter(|x| x.pkt.kind().handshake()).count();
    assert_eq!(handshake, P::HANDSHAKE_DGRAMS, "no resend was needed");
    assert_eq!(s.rsp_end().0, 50, "as fast as the clean run");
}
both!(fragments_in_reverse);

// ═══════════════════════════════════════════════════════════════════════
// Replay races (FX-13(1))
// ═══════════════════════════════════════════════════════════════════════

/// A third party with a faster path: it delivers 9 copies of a message 1
/// from `X`, 1 ms after the initiator sends it, before the genuine copy
/// arrives 10 ms after. Only the first message 1 of the dial, or every one.
fn front_run(every: bool) -> Net {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut raced = 0u32;
    Box::new(move |_, batch| {
        let mut out = Vec::new();
        let fresh = batch
            .iter()
            .any(|p| p.kind() == Kind::Fx1 && !seen.contains(&p.data));
        if fresh && (every || raced == 0) {
            raced += 1;
            for _ in 0..9 {
                for p in batch.iter().filter(|p| p.kind() == Kind::Fx1) {
                    out.push((
                        1,
                        Pkt {
                            from: addr_x(),
                            ..p.clone()
                        },
                    ));
                }
            }
        }
        for p in &batch {
            if p.kind() == Kind::Fx1 {
                seen.insert(p.data.clone());
            }
        }
        out.extend(batch.into_iter().map(|p| (L, p)));
        out
    })
}

/// FX-7(2), FX-8(3), FX-13(1): 1 + 8 copies of the first message 1, raced
/// ahead from another address, use up that attempt's answers: all 9 message
/// 2s go to the replayer, the genuine copies and resends get none; the
/// initiator's fresh attempt, sent at 4 000 ms, is answered and the
/// handshake completes. Broken: a responder that answers a 10th copy (the
/// genuine one would then complete at once, before 4 000 ms), one that
/// answers fewer than 9, an initiator that never starts a fresh attempt.
fn replayed_message_1_then_fresh_attempt<P: Set>() {
    let mut s = Shuttle::<P>::new(front_run(false));
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    let to_x = s
        .stray
        .iter()
        .filter(|x| x.pkt.to == addr_x() && x.pkt.kind() == Kind::Fx2)
        .count();
    assert_eq!(to_x, 9 * P::FRAGS[1], "9 message 2s answered the replayer");
    let to_i: Vec<u64> = s
        .sent(addr_a(), Kind::Fx2)
        .iter()
        .filter(|x| x.pkt.to == addr_i())
        .map(|x| x.at)
        .collect();
    assert!(!to_i.is_empty(), "the fresh attempt was answered");
    assert!(
        to_i.iter().all(|&at| at >= 4_000),
        "no genuine copy of the first message 1 was answered: {to_i:?}"
    );
    assert_eq!(s.msg1_first_sends(addr_i()), vec![0, 4_000], "FX-8(3)");
}
both!(replayed_message_1_then_fresh_attempt);

/// FX-8(3), FX-8(11), FX-7(10), FX-13(1): every message 1 of the dial raced
/// ahead 9 times: the dial's 4 attempts (at 0, 4 000, 8 000 and 12 000 ms)
/// are all used up, it ends "no answer" at its `D` (20 000 ms) with nothing
/// ever answered to it; the window is still open then, holding 4 attempts,
/// and ends "expired" at its own `D` (30 000 ms). Broken: a responder that
/// answers a genuine copy after 9 answers, one whose window replays spend,
/// an initiator with more than 3 fresh attempts or an end other than "no
/// answer".
fn every_message_1_replayed<P: Set>() {
    let mut s = Shuttle::<P>::new(front_run(true));
    s.open(30_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 20_000, GENUINE);
    s.run_until(20_000);
    assert_eq!(s.ini_end(k), (20_000, InitiatorEnd::NoAnswer));
    assert_eq!(
        s.msg1_first_sends(addr_i()),
        vec![0, 4_000, 8_000, 12_000],
        "4 message 1s per dial"
    );
    assert!(
        s.sent(addr_a(), Kind::Fx2)
            .iter()
            .all(|x| x.pkt.to != addr_i()),
        "nothing was answered to the initiator"
    );
    let to_x = s
        .stray
        .iter()
        .filter(|x| x.pkt.to == addr_x() && x.pkt.kind() == Kind::Fx2)
        .count();
    assert_eq!(to_x, 4 * 9 * P::FRAGS[1]);
    let rsp = &s.rsp().core;
    assert!(
        !rsp.is_spent() && !rsp.is_ended(),
        "the window is still open"
    );
    assert_eq!(rsp.attempts(), 4);
    s.run_until(29_999);
    assert!(s.rsp().end.is_none(), "not before D");
    s.run_until(40_000);
    assert_eq!(s.rsp_end(), (30_000, ResponderEnd::Expired));
}
both!(every_message_1_replayed);

/// The first message 3 from the initiator raced: a copy of all of it from
/// `C` arrives 1 ms after the send, the genuine send loses fragment 0.
/// Everything else on the ordinary delay.
fn msg3_race<P: Set>() -> Net {
    let mut fx3_sends = 0u32;
    Box::new(move |_, batch| {
        let has3 = batch
            .iter()
            .any(|p| p.kind() == Kind::Fx3 && p.from == addr_i());
        if has3 {
            fx3_sends += 1;
        }
        if !(has3 && fx3_sends == 1) {
            return batch.into_iter().map(|p| (L, p)).collect();
        }
        let mut out = Vec::new();
        for p in batch.iter().filter(|p| p.kind() == Kind::Fx3) {
            out.push((
                1,
                Pkt {
                    from: addr_c(),
                    ..p.clone()
                },
            ));
        }
        for p in batch {
            let lost =
                p.kind() == Kind::Fx3 && indices::<P>(&p.data).is_some_and(|(_, _, f)| f == 0);
            if !lost {
                out.push((L, p));
            }
        }
        out
    })
}

/// FX-7(4), FX-7(6), FX-7(7), FX-9(5), FX-13(1): a copy of the whole
/// message 3 from `C` completes before the initiator's own (which lost a
/// fragment): the window spends at 21 ms with message 4 sent to `C`; the
/// initiator's resend at 270 ms, arriving at 280 ms, is answered with the
/// stored message 4, byte for byte, at the initiator's address; the
/// handshake completes; the responder's starting counts are 0, since the
/// accepted message 3 came from another address than message 1. Broken: a
/// responder that ignores copies after the spend, rewrites message 4,
/// sends the answer to the stored source instead of the copy's, credits
/// the counts whatever the sources; a reassembly that lets a fragment from
/// `C` complete the initiator's message 3.
fn replayed_message_3<P: Set>() {
    let mut s = Shuttle::<P>::new(msg3_race::<P>());
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    let fx4 = s.sent(addr_a(), Kind::Fx4);
    let first = fx4.first().expect("message 4 was sent");
    assert_eq!(
        (first.at, first.pkt.to),
        (21, addr_c()),
        "spent by the copy"
    );
    let to_c: Vec<Vec<u8>> = fx4
        .iter()
        .filter(|x| x.pkt.to == addr_c())
        .map(|x| x.pkt.data.clone())
        .collect();
    let to_i: Vec<&Sent> = fx4
        .iter()
        .copied()
        .filter(|x| x.pkt.to == addr_i())
        .collect();
    assert_eq!(to_c.len(), P::FRAGS[3]);
    assert_eq!(
        to_i.len(),
        P::FRAGS[3],
        "one answer to the initiator's resend"
    );
    assert!(to_i.iter().all(|x| x.at == 280));
    let to_i: Vec<Vec<u8>> = to_i.iter().map(|x| x.pkt.data.clone()).collect();
    assert_eq!(to_i, to_c, "the stored message 4, byte for byte");
    let birth = s.rsp().birth.expect("born");
    assert_eq!(
        birth.budget,
        Some((birth.sent, birth.confirm_len)),
        "FX-9(5): the starting counts are 0"
    );
}
both!(replayed_message_3);

// ═══════════════════════════════════════════════════════════════════════
// Without the secret, with another context, with the secret (FX-13)
// ═══════════════════════════════════════════════════════════════════════

/// FX-6(4), FX-13(1), FX-8(11): a dial with another secret: every fragment
/// fails mac1, so the responder sends nothing, opens nothing and makes no
/// KEM operation; the dial ends "no answer" at its `D` (20 000 ms); a
/// genuine dial then completes in the same window. Broken: a responder that
/// works on a fragment before mac1, or whose window a mac1 failure ends or
/// charges.
fn another_secret_then_genuine<P: Set>() {
    let mut s = Shuttle::<P>::new(perfect(L));
    s.open(60_000, CONTEXT);
    let wrong = s.dial(addr_i(), OTHER_SECRET, CONTEXT, 20_000, WRONG);
    s.run_until(20_000);
    assert_eq!(s.ini_end(wrong), (20_000, InitiatorEnd::NoAnswer));
    assert!(!s.sent(addr_i(), Kind::Fx1).is_empty());
    assert!(s.log.iter().all(|x| x.pkt.from != addr_a()), "nothing sent");
    assert_eq!(s.rsp().id.opens(), 0, "no open");
    assert_eq!(s.rsp().id.counter().calls(), 0, "no KEM operation");
    assert_eq!(s.rsp().core.attempts(), 0);
    assert_eq!(s.rsp().core.remembered_failed(), 0);
    assert!(s.rsp().end.is_none());

    let genuine = s.dial(addr_i2(), SECRET, CONTEXT, 30_000, SECOND);
    s.run_until_ended(60_000);
    assert_completed(&s, genuine);
    assert_eq!(s.rsp_end().0, 20_050, "the genuine dial completes at once");
}
both!(another_secret_then_genuine);

/// FX-2(4), FX-7(2)(3), FX-7(13), FX-8(11): a dial with context `abd`
/// against a window with `abc`: every message 1 passes mac1 and fails its
/// AEAD; the window logs exactly one warning on slither::policy for all of
/// them, records no attempt, sends nothing, opens nothing and makes no KEM
/// operation; the dial ends "no answer" at its `D`. Broken: a warning per
/// message 1, an attempt or an answer for a message 1 that did not open.
fn another_context<P: Set>() {
    let capture = Capture::install();
    let mut s = Shuttle::<P>::new(perfect(L));
    s.open(60_000, b"abc");
    let k = s.dial(addr_i(), SECRET, b"abd", 20_000, GENUINE);
    s.run_until(20_000);
    assert_eq!(s.ini_end(k), (20_000, InitiatorEnd::NoAnswer));
    let distinct = s.msg1_first_sends(addr_i()).len();
    assert!(
        (2..=4).contains(&distinct),
        "several distinct message 1s failed: {distinct}"
    );
    let warnings: Vec<_> = capture
        .with_target("slither::policy")
        .into_iter()
        .filter(|e| e.level == "WARN")
        .collect();
    assert_eq!(warnings.len(), 1, "one warning per window: {warnings:?}");
    assert_eq!(
        warnings[0].field("event"),
        Some("first_contact_msg1_rejected")
    );
    assert!(s.log.iter().all(|x| x.pkt.from != addr_a()), "nothing sent");
    assert_eq!(s.rsp().core.attempts(), 0);
    assert_eq!(s.rsp().id.opens(), 0);
    assert_eq!(s.rsp().id.counter().calls(), 0);
}
both!(another_context);

/// FX-13(3), FX-9(9): a holder of the secret completes before the genuine
/// initiator starts (at 1 000 ms): the window is connected to the holder,
/// its connection carries the holder's key, not the genuine one, on the
/// holder's session; the genuine dial gets no answer at all and ends "no
/// answer" at its `D`. Broken: a window that answers after it spent, a
/// connection carrying a key other than the confirming party's.
fn holder_of_the_secret_first<P: Set>() {
    let mut s = Shuttle::<P>::new(perfect(L));
    s.open(60_000, CONTEXT);
    let m = s.dial(addr_m(), SECRET, CONTEXT, 20_000, HOLDER);
    s.run_until(1_000);
    let g = s.dial(addr_i(), SECRET, CONTEXT, 20_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, m);
    assert_eq!(s.ini_end(g), (21_000, InitiatorEnd::NoAnswer));
    assert!(s.inis[g].checks.is_empty());
    assert!(s.inis[g].conn.is_none());
    assert_ne!(
        s.rsp().remote,
        Some(public::<P>(&s.inis[g].id)),
        "the window holds the holder's key"
    );
}
both!(holder_of_the_secret_first);

/// FX-13(3), FX-7(5), FX-7(12), FX-8(10): the genuine initiator (50 ms each
/// way) is answered first, and reads message 2 at 100 ms; a holder of the
/// secret (5 ms each way) dials at 60 ms and its message 3 spends the window
/// at 75 ms; the genuine message 3 is dropped, and the dial ends "no proof"
/// at `t3` + 2 000 = 2 100 ms, holding no session; the window's connection
/// carries the holder's key and the holder's session identifier. Broken: a
/// window that reads a second message 3 or answers it, a dial that reads
/// someone else's message 4.
fn holder_of_the_secret_overtakes<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .map(|p| {
                let slow = p.from == addr_i() || p.to == addr_i();
                (if slow { 50 } else { 5 }, p)
            })
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let g = s.dial(addr_i(), SECRET, CONTEXT, 20_000, GENUINE);
    s.run_until(60);
    let m = s.dial(addr_m(), SECRET, CONTEXT, 20_000, HOLDER);
    s.run_until_ended(60_000);
    assert_completed(&s, m);
    assert_eq!(s.ini_end(g), (2_100, InitiatorEnd::NoProof));
    assert_eq!(s.inis[g].checks.len(), 1, "the genuine dial read message 2");
    assert_eq!(s.send_instants(addr_i(), Kind::Fx3)[0], 100, "t3");
    assert!(s.inis[g].conn.is_none() && s.inis[g].installed_at.is_none());
    assert_eq!(s.rsp_end().0, 85, "connected to the holder");
    assert_ne!(s.rsp().remote, Some(public::<P>(&s.inis[g].id)));
}
both!(holder_of_the_secret_overtakes);

// ═══════════════════════════════════════════════════════════════════════
// Deadlines and waits (FX-7(9), (10), FX-8(10), (13), FX-11(4))
// ═══════════════════════════════════════════════════════════════════════

/// FX-7(10), FX-11(5): no initiator: the window is open at `D` - 1 ms and
/// ends "expired" at `D` (60 000 ms), having sent nothing. Broken: a window
/// that ends a millisecond early or late, or never.
fn expiry_without_initiator<P: Set>() {
    let mut s = Shuttle::<P>::new(perfect(0));
    s.open(60_000, CONTEXT);
    s.run_until(59_999);
    assert!(s.rsp().end.is_none());
    s.run_until(70_000);
    assert_eq!(s.rsp_end(), (60_000, ResponderEnd::Expired));
    assert!(s.log.is_empty());
}
both!(expiry_without_initiator);

/// FX-7(2)(2), FX-7(10), FX-8(11), FX-11(5): with no delay on the wire, a
/// dial starting 3 999 ms before the window's `D` is never answered (`D` is
/// less than 4 000 ms away): it ends "no answer" at its own `D`, the window
/// "expired" at 60 000 ms, having sent nothing. Starting 4 000 ms before
/// `D`, it is answered and completes. Broken: a deadline check off by one
/// either way, or none.
fn message_1_near_the_window_deadline<P: Set>() {
    let mut s = Shuttle::<P>::new(perfect(0));
    s.open(60_000, CONTEXT);
    s.run_until(56_001);
    let late = s.dial(addr_i(), SECRET, CONTEXT, 10_000, GENUINE);
    s.run_until(70_000);
    assert_eq!(s.ini_end(late), (66_001, InitiatorEnd::NoAnswer));
    assert_eq!(s.rsp_end(), (60_000, ResponderEnd::Expired));
    assert!(s.log.iter().all(|x| x.pkt.from != addr_a()), "nothing sent");

    let mut s = Shuttle::<P>::new(perfect(0));
    s.open(60_000, CONTEXT);
    s.run_until(56_000);
    let in_time = s.dial(addr_i(), SECRET, CONTEXT, 10_000, GENUINE);
    s.run_until_ended(70_000);
    assert_completed(&s, in_time);
    assert_eq!(s.rsp_end().0, 56_000);
}
both!(message_1_near_the_window_deadline);

/// FX-8(10), FX-7(9), FX-7(7), FX-8(7): every message 4 lost: the initiator
/// sends message 3 at `t3` = 20 ms and resends it at 270, 770 and 1 770 ms,
/// each copy answered with the same stored message 4; the dial ends "no
/// proof" at `t3` + 2 000 = 2 020 ms; the window, spent at 30 ms, ends
/// "unconfirmed" at 4 030 ms and sends nothing from then on. Broken: a
/// wait restarted by a resend, a confirmation lifetime other than 4 000 ms,
/// a window that reports "expired" for a spent window.
fn message_4_always_lost<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .filter(|p| p.kind() != Kind::Fx4)
            .map(|p| (L, p))
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_eq!(s.ini_end(k), (2_020, InitiatorEnd::NoProof));
    assert_eq!(s.rsp_end(), (4_030, ResponderEnd::Unconfirmed));
    assert_eq!(
        s.send_instants(addr_i(), Kind::Fx3),
        vec![20, 270, 770, 1_770]
    );
    assert_eq!(
        s.send_instants(addr_a(), Kind::Fx4),
        vec![30, 280, 780, 1_780]
    );
    let distinct: HashSet<Vec<u8>> = s
        .sent(addr_a(), Kind::Fx4)
        .iter()
        .map(|x| x.pkt.data.clone())
        .collect();
    assert_eq!(distinct.len(), P::FRAGS[3], "message 4 written once");
    assert!(s.inis[k].installed_at.is_none() && s.inis[k].conn.is_none());
    assert!(s.rsp().conn.is_none());
    s.run_until(10_000);
    assert!(s.log.iter().all(|x| x.at < 4_030), "nothing after the end");
}
both!(message_4_always_lost);

/// FX-7(14), FX-8(13), FX-9(2): message 4 arrives (read at 40 ms), the
/// initiator's confirmation opens at the responder at 50 ms, and every Data
/// packet from the responder is lost: the window ends "connected", the dial
/// "unconfirmed" at 40 + 6 000 = 6 040 ms and drops its connection. Broken:
/// an initiator that reports "established" without a record from the
/// responder, a wait other than 6 000 ms, a responder that waits for an
/// answer to its own records.
fn responder_records_lost<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .filter(|p| !(p.kind() == Kind::Data && p.from == addr_a()))
            .map(|p| (L, p))
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_eq!(s.inis[k].installed_at, Some(40));
    assert_eq!(s.ini_end(k), (6_040, InitiatorEnd::Unconfirmed));
    assert!(s.inis[k].conn.is_none(), "the dial dropped its connection");
    assert_eq!(s.rsp_end(), (50, ResponderEnd::Connected));
    assert_eq!(s.rsp().remote, Some(public::<P>(&s.inis[k].id)));
}
both!(responder_records_lost);

/// FX-11(4), FX-7(3), FX-8(6): message 2 takes 1 900 ms (read at `t3` =
/// 1 910 ms), the initiator's message 1 resends are lost (so the half-open
/// deadline runs from the one answer, sent at 10 ms: 4 010 ms), and only the
/// last resend of message 3, sent at `t3` + 1 750 = 3 660 ms, arrives: the
/// attempt is still half-open at 3 670 ms, the window spends then, and the
/// handshake completes. Broken: a responder half-open time no longer than
/// `FX_MSG4_WAIT_MS` plus one round trip, a resend schedule other than
/// 250, 750 and 1 750 ms after `t3`.
fn half_open_covers_message_3_resends<P: Set>() {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut fx3_sends = 0u32;
    let net: Net = Box::new(move |_, batch| {
        if batch.iter().any(|p| p.kind() == Kind::Fx3) {
            fx3_sends += 1;
        }
        let mut out = Vec::new();
        for p in batch {
            match p.kind() {
                Kind::Fx1 => {
                    if seen.insert(p.data.clone()) {
                        out.push((L, p));
                    }
                }
                Kind::Fx2 => out.push((1_900, p)),
                Kind::Fx3 => {
                    if fx3_sends == 4 {
                        out.push((L, p));
                    }
                }
                _ => out.push((L, p)),
            }
        }
        out
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    assert_eq!(s.send_instants(addr_a(), Kind::Fx2), vec![10]);
    assert_eq!(
        s.send_instants(addr_i(), Kind::Fx3),
        vec![1_910, 2_160, 2_660, 3_660]
    );
    assert_eq!(s.send_instants(addr_a(), Kind::Fx4), vec![3_670]);
    assert_eq!(s.inis[k].installed_at, Some(3_680));
}
both!(half_open_covers_message_3_resends);

/// FX-11(4), FX-7(9), FX-8(8): message 3 arrives at once (spent at 30 ms),
/// message 4 is read at `t3` + 1 999 = 2 019 ms, the last instant it may be,
/// and the confirmation takes 1 900 ms: it opens at 3 919 ms, before the
/// window's confirmation deadline (30 + 4 000 = 4 030 ms), and the dial is
/// established. Broken: a confirmation lifetime no longer than
/// `FX_MSG4_WAIT_MS` (the confirmation would come too late), an initiator
/// that refuses message 4 before the wait ends.
fn confirmation_after_the_latest_message_4<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .map(|p| match (p.kind(), p.from == addr_i()) {
                (Kind::Fx4, _) => (1_989, p),
                (Kind::Data, true) => (1_900, p),
                _ => (L, p),
            })
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_completed(&s, k);
    assert_eq!(s.send_instants(addr_i(), Kind::Fx3)[0], 20, "t3");
    assert_eq!(s.inis[k].installed_at, Some(2_019));
    assert_eq!(s.rsp_end().0, 3_919);
}
both!(confirmation_after_the_latest_message_4);

/// FX-8(8), FX-8(10), FX-11(2), FX-11(5): the other side of the bound:
/// message 4 completing at `t3` + 2 000 = 2 020 ms is not read; the dial
/// ends "no proof" then and the window "unconfirmed" at 4 030 ms. Broken: an
/// initiator that reads a message 4 at the end of its wait.
fn message_4_at_the_end_of_the_wait<P: Set>() {
    let net: Net = Box::new(|_, batch| {
        batch
            .into_iter()
            .map(|p| match p.kind() {
                Kind::Fx4 => (1_990, p),
                _ => (L, p),
            })
            .collect()
    });
    let mut s = Shuttle::<P>::new(net);
    s.open(60_000, CONTEXT);
    let k = s.dial(addr_i(), SECRET, CONTEXT, 60_000, GENUINE);
    s.run_until_ended(60_000);
    assert_eq!(s.ini_end(k), (2_020, InitiatorEnd::NoProof));
    assert!(s.inis[k].installed_at.is_none());
    assert_eq!(s.rsp_end(), (4_030, ResponderEnd::Unconfirmed));
}
both!(message_4_at_the_end_of_the_wait);

// ═══════════════════════════════════════════════════════════════════════
// Amplification (FX-13(2))
// ═══════════════════════════════════════════════════════════════════════

/// The message 1s one dial sends when nobody answers, each as its fragments
/// in `frag_index` order, in the order they were first sent.
fn dial_message_1s<P: Set>(seed: u8) -> Vec<Vec<Vec<u8>>> {
    let mut s = Shuttle::<P>::new(perfect(L));
    s.dial(addr_i(), SECRET, CONTEXT, 20_000, seed);
    s.run_until_ended(30_000);
    let mut order: Vec<u32> = Vec::new();
    let mut frags: HashMap<u32, BTreeMap<u8, Vec<u8>>> = HashMap::new();
    for x in s.sent(addr_i(), Kind::Fx1) {
        let (i, _, f) = indices::<P>(&x.pkt.data).expect("an FX1_FRAG");
        if !frags.contains_key(&i) {
            order.push(i);
        }
        frags
            .entry(i)
            .or_default()
            .entry(f)
            .or_insert_with(|| x.pkt.data.clone());
    }
    let msgs: Vec<Vec<Vec<u8>>> = order
        .iter()
        .map(|i| frags[i].values().cloned().collect())
        .collect();
    assert_eq!(msgs.len(), 4, "4 message 1s per dial (FX-8(3))");
    assert!(msgs.iter().all(|m| m.len() == P::FRAGS[0]));
    msgs
}

/// A window far from its `D` (120 000 ms, the flood ends at 2 100 ms), and
/// 12 copies of each message 1 from spoofed sources, one copy of each every
/// 100 ms from 1 000 ms: every attempt stays half-open throughout. Returns
/// the window's message 2 datagrams.
fn flood<P: Set>(msg1s: &[Vec<Vec<u8>>]) -> Vec<Sent> {
    let mut s = Shuttle::<P>::new(perfect(L));
    s.open(120_000, CONTEXT);
    for copy in 0..12u8 {
        let at = 1_000 + 100 * u64::from(copy);
        for (j, m) in msg1s.iter().enumerate() {
            let j = u8::try_from(j).expect("a few message 1s");
            for frag in m {
                s.inject(
                    at,
                    Pkt {
                        from: spoofed(copy + 1, j),
                        to: addr_a(),
                        data: frag.clone(),
                    },
                );
            }
        }
    }
    s.run_until(10_000);
    assert!(!s.rsp().core.is_ended() && !s.rsp().core.is_spent());
    s.sent(addr_a(), Kind::Fx2).into_iter().cloned().collect()
}

/// Message 2s answered to each `receiver_index`.
fn answers_per_attempt<P: Set>(fx2: &[Sent]) -> HashMap<u32, usize> {
    let mut per: HashMap<u32, usize> = HashMap::new();
    for x in fx2 {
        let (_, i, _) = indices::<P>(&x.pkt.data).expect("an FX2_FRAG");
        *per.entry(i).or_default() += 1;
    }
    per.into_iter()
        .map(|(i, frags)| (i, frags / P::FRAGS[1]))
        .collect()
}

/// FX-13(2), FX-7(2)(1), FX-7(3), FX-11(1): a spoofed-source flood of 12
/// copies of each of one dial's 4 message 1s gets exactly 9 message 2s per
/// message 1, 36 in all, 116 964 B on ML-KEM-1024 (84 888 B on ML-KEM-768);
/// the 10th to 12th copies (from 1 900 ms) get nothing. Broken: a responder
/// that answers nothing (below the count), one that answers a copy a 9th
/// time or more (above it), one that stops before 9.
fn flood_of_one_dial<P: Set>() {
    let msg1s = dial_message_1s::<P>(GENUINE);
    let fx2 = flood::<P>(&msg1s);
    let per = answers_per_attempt::<P>(&fx2);
    assert_eq!(per.len(), 4);
    assert!(per.values().all(|&c| c == 9), "{per:?}");
    let all: Vec<&Sent> = fx2.iter().collect();
    assert_eq!(all.len(), 36 * P::FRAGS[1], "36 message 2s");
    assert_eq!(bytes(&all), 36 * P::MSG2_WIRE);
    assert_eq!(bytes(&all), P::FLOOD_ONE_DIAL);
    assert!(
        fx2.iter().all(|x| x.at < 1_900),
        "copies 10 to 12 get nothing"
    );
}
both!(flood_of_one_dial);

/// FX-13(2), FX-11(1): 12 copies of each of 8 distinct message 1s (two
/// dials) get exactly 72 message 2s, 233 928 B on ML-KEM-1024 (169 776 B on
/// ML-KEM-768): the caps' bound, `FX_ATTEMPTS` x (1 +
/// `FX_DUPLICATE_ANSWERS`), and never more. Broken: an attempt cap above 8
/// or below it, a duplicate cap other than 8.
fn flood_at_the_caps<P: Set>() {
    let mut msg1s = dial_message_1s::<P>(GENUINE);
    msg1s.extend(dial_message_1s::<P>(SECOND));
    let fx2 = flood::<P>(&msg1s);
    let per = answers_per_attempt::<P>(&fx2);
    assert_eq!(per.len(), 8);
    assert!(per.values().all(|&c| c == 9), "{per:?}");
    let all: Vec<&Sent> = fx2.iter().collect();
    assert_eq!(all.len(), 72 * P::FRAGS[1], "72 message 2s");
    assert_eq!(bytes(&all), P::FLOOD_CAPS);

    // A ninth distinct message 1 gets nothing: the cap holds.
    let mut more = msg1s.clone();
    more.extend(dial_message_1s::<P>(HOLDER).into_iter().take(1));
    let fx2 = flood::<P>(&more);
    assert_eq!(fx2.len(), 72 * P::FRAGS[1], "never more than 72");
}
both!(flood_at_the_caps);

// ═══════════════════════════════════════════════════════════════════════
// Seeded property run (FX-7(14), FX-8(12))
// ═══════════════════════════════════════════════════════════════════════

/// The first of the 200 property seeds.
const PROPERTY_SEED: u64 = 0x5eed_f1c0_0000_0000;
/// How many seeds per parameter set.
const PROPERTY_RUNS: u64 = 200;

/// Loss 20 %, duplication 20 %, and a delay of 10 to 50 ms per copy, which
/// reorders.
fn lossy(seed: u64) -> Net {
    let mut rng = SplitMix64(seed);
    Box::new(move |_, batch| {
        let mut out = Vec::new();
        for p in batch {
            if rng.percent(20) {
                continue;
            }
            if rng.percent(20) {
                out.push((L + rng.upto(40), p.clone()));
            }
            out.push((L + rng.upto(40), p));
        }
        out
    })
}

/// FX-7(14), FX-8(12), FX-9(3), FX-7(5)(2), FX-8(1)-(3), FX-8(7): 200 seeded
/// runs per parameter set on a network with loss, duplication and
/// reordering. Every run ends with an (initiator, responder) pair in
/// {(established, connected), (no answer, expired), (no proof, expired),
/// (no proof, unconfirmed), (unconfirmed, connected), (unconfirmed,
/// unconfirmed)}: never "no proof" with "connected" (the confirmation needs
/// message 4's keys), never "established" with anything but "connected";
/// on (established, connected) the session identifiers are equal. No run
/// sends more than 4 distinct message 1s, 1 distinct message 3 or 1
/// distinct message 4. At least one seed connects. Broken: cores that can
/// reach an ending outside the set, write a message twice, or never
/// connect.
fn seeded_property_run<P: Set>() {
    use InitiatorEnd as I;
    use ResponderEnd as R;
    let allowed = [
        (I::Established, R::Connected),
        (I::NoAnswer, R::Expired),
        (I::NoProof, R::Expired),
        (I::NoProof, R::Unconfirmed),
        (I::Unconfirmed, R::Connected),
        (I::Unconfirmed, R::Unconfirmed),
    ];
    let mut tally: Vec<((I, R), u32)> = allowed.iter().map(|&pair| (pair, 0)).collect();
    for seed in PROPERTY_SEED..PROPERTY_SEED + PROPERTY_RUNS {
        let mut s = Shuttle::<P>::new(lossy(seed));
        s.open(30_000, CONTEXT);
        let k = s.dial(addr_i(), SECRET, CONTEXT, 20_000, GENUINE);
        s.run_until_ended(60_000);
        let pair = (s.ini_end(k).1, s.rsp_end().1);
        assert!(allowed.contains(&pair), "seed {seed:#x}: {pair:?}");
        if pair == (I::Established, R::Connected) {
            assert_completed(&s, k);
        }
        let distinct = |from, kind| {
            s.sent(from, kind)
                .iter()
                .map(|x| x.pkt.data.clone())
                .collect::<HashSet<_>>()
                .len()
        };
        assert!(
            s.msg1_first_sends(addr_i()).len() <= 4
                && distinct(addr_i(), Kind::Fx1) <= 4 * P::FRAGS[0],
            "seed {seed:#x}: at most 4 message 1s"
        );
        assert!(
            distinct(addr_i(), Kind::Fx3) <= P::FRAGS[2],
            "seed {seed:#x}: at most 1 message 3"
        );
        assert!(
            distinct(addr_a(), Kind::Fx4) <= P::FRAGS[3],
            "seed {seed:#x}: at most 1 message 4"
        );
        if let Some(entry) = tally.iter_mut().find(|(p, _)| *p == pair) {
            entry.1 += 1;
        }
    }
    assert!(
        tally[0].1 >= 1,
        "no seed reached (established, connected): {tally:?}"
    );
}
both!(seeded_property_run);
