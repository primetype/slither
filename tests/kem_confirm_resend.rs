//! An ML-KEM dial resends a lost confirmation within the attempt
//! (docs/spec/05-handshake-kem.md HK-4).
//!
//! After message 2 the initiator installs the attempt's keys and sends one
//! Data packet holding a single PING frame: the confirmation. Until the
//! first Data packet from the responder opens under those keys, it resends
//! the confirmation, measured from the instant the keys were installed
//! (`t0` of the attempt), at t0 + 250 ms, t0 + 750 ms, t0 + 1 750 ms,
//! t0 + 3 750 ms and then every 2 000 ms: the n-th wait is 250 ms times
//! min(2^n, 8), with no jitter. The resends stop at establishment, when a
//! new attempt starts, when the dial ends, and when the attempt's keys end
//! at the dead timeout. A dial whose first confirmation (or the first reply
//! to it) is lost is therefore established within its first attempt,
//! having sent one message 1.
//!
//! Everything else is unchanged and pinned here as well: the classical
//! (X25519) dial, the ML-KEM attempt schedule, the probe timeout after
//! establishment.
//!
//! # The rig
//!
//! Every test runs on tokio's paused clock inside a `LocalSet`, so every
//! instant is exact. `t0` is read before the endpoints are built; with no
//! delay on the fabric the whole handshake happens at `t0`, so the first
//! attempt's keys are installed at `t0` itself. Seeds: the network is
//! `Network::seeded(0x5111)`; the dialler A's identity is generated from
//! `[1; 32]`, the answerer B's from `[2; 32]`; A's endpoint seed is
//! `[3; 32]` at `addr_a()`, B's `[4; 32]` at `addr_b()`. The attempt
//! instants after the first (1.051 s, 3.127 s, ...) are measured at these
//! seeds: they pin the dial's jitter draws.
//!
//! Each endpoint's wire is a `Logged` wrapper around its `FlakyWire`. It
//! records every datagram the endpoint sends (instant, length, type byte,
//! and for a Data packet its cleartext `receiver_index` and `counter`) and
//! drops the ones its rule selects before they reach the fabric. The tests
//! do not open Data packets: a PING-only packet is recognised by its length,
//! `DATA_HEADER_LEN` + 1 (the PING frame) + `AEAD_TAG_LEN` = 31 bytes, and
//! its counter is read from the header.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::constants::{AEAD_TAG_LEN, DATA_HEADER_LEN, PKT_DATA, PKT_INIT_FRAG};
use slither::error::ConnectError;
use slither::identity::{Identity, PublicKeyOf, SoftwareKemIdentity};
use slither::packet::{Handshake, SessionKeys};
use slither::prelude::*;
use slither::testutil::{FlakyWire, Network, addr_a, addr_b};
use tokio::task::{LocalSet, spawn_local};
use tokio::time::{Instant, sleep_until};

mod kem {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod dh {
    use slither::prelude::*;
    slither::channel! { pub S<X25519, ChaChaPoly, Blake2s>; }
}

type KemId = SoftwareKemIdentity<kem::S>;
type DhId = SoftwareIdentity<dh::S>;

// ═══════════════════════════════════════════════════════════════════════
// Literals
// ═══════════════════════════════════════════════════════════════════════

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The first confirmation resend: 250 ms after the keys were installed
/// (docs/spec/05-handshake-kem.md HK-4).
const FIRST_RESEND: Duration = Duration::from_millis(250);

/// A Data packet whose plaintext is one PING frame (a single byte).
const PING_ONLY_LEN: usize = DATA_HEADER_LEN + 1 + AEAD_TAG_LEN;

/// ML-KEM-768 message 1 travels as three `INIT_FRAG`s.
const FRAGS_PER_MESSAGE_1: usize = 3;

/// The probe timeout with no RTT sample (docs/spec/12-recovery.md RC-6):
/// what recovered a lost confirmation before the resend existed.
const NO_SAMPLE_PTO: Duration = Duration::from_millis(1024);

/// The longest a receiver holds an acknowledgement back
/// (docs/spec/12-recovery.md RC-3(2)).
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// The probe timeout of these sessions two seconds after establishment, on
/// a fabric with no delay (docs/spec/12-recovery.md RC-6: the RTT samples
/// are all zero once the peer's ACK delay is taken off, so 1 ms + the
/// 25 ms MAX_ACK_DELAY). [MEASURED]
const ORDINARY_PROBE: Duration = Duration::from_millis(26);

/// The seven attempts of an ML-KEM dial at these seeds: nominally 0, 1, 3,
/// 7, 15, 31 and 63 s, plus the jitter drawn so far. [MEASURED]
const ATTEMPTS_MS: [u64; 7] = [0, 1_051, 3_127, 7_397, 15_576, 31_588, 63_888];

/// The dial gives up where an eighth attempt would be due. [MEASURED]
const GIVE_UP: Duration = Duration::from_millis(128_048);

/// The confirmation instants, as offsets from the instant an attempt's
/// keys were installed, for each of the seven attempts when no Data packet
/// from the dialler arrives: the waits are 250, 500, 1 000, 2 000, 2 000,
/// ... ms (docs/spec/05-handshake-kem.md HK-4), cut where the next attempt
/// starts (1 051, 2 076, 4 270, 8 179 and 16 012 ms after this one, at
/// these seeds), and for the last two attempts where the keys end at the
/// dead timeout, 25 s after installation.
const SCHEDULES_MS: [&[u64]; 7] = [
    &[0, 250, 750],
    &[0, 250, 750, 1_750],
    &[0, 250, 750, 1_750, 3_750],
    &[0, 250, 750, 1_750, 3_750, 5_750, 7_750],
    &[
        0, 250, 750, 1_750, 3_750, 5_750, 7_750, 9_750, 11_750, 13_750, 15_750,
    ],
    &[
        0, 250, 750, 1_750, 3_750, 5_750, 7_750, 9_750, 11_750, 13_750, 15_750, 17_750, 19_750,
        21_750, 23_750,
    ],
    &[
        0, 250, 750, 1_750, 3_750, 5_750, 7_750, 9_750, 11_750, 13_750, 15_750, 17_750, 19_750,
        21_750, 23_750,
    ],
];

// ═══════════════════════════════════════════════════════════════════════
// The rig
// ═══════════════════════════════════════════════════════════════════════

/// One datagram an endpoint sent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rec {
    at: Duration,
    len: usize,
    ty: u8,
    /// A Data packet's `receiver_index`; 0 for any other type.
    rx: u32,
    /// A Data packet's `counter`; 0 for any other type.
    counter: u64,
    dropped: bool,
}

/// Which sends to drop: called with the type byte and how many datagrams
/// of that type this endpoint sent before this one.
type DropRule = Rc<dyn Fn(u8, usize) -> bool>;

fn keep_all() -> DropRule {
    Rc::new(|_, _| false)
}

fn drop_nth(ty: u8, nth: usize) -> DropRule {
    Rc::new(move |t, n| t == ty && n == nth)
}

fn drop_every(ty: u8) -> DropRule {
    Rc::new(move |t, _| t == ty)
}

#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<Rec>>>);

impl Log {
    fn all(&self) -> Vec<Rec> {
        self.0.borrow().clone()
    }
    fn of(&self, ty: u8) -> Vec<Rec> {
        self.0
            .borrow()
            .iter()
            .filter(|r| r.ty == ty)
            .cloned()
            .collect()
    }
}

struct Logged {
    inner: FlakyWire,
    t0: Instant,
    log: Log,
    rule: DropRule,
    /// Drop this many further Data packets, whatever the rule says.
    drop_data: Rc<Cell<usize>>,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        let ty = buf[0];
        let nth = self.log.0.borrow().iter().filter(|r| r.ty == ty).count();
        let mut dropped = (self.rule)(ty, nth);
        let (rx, counter) = if ty == PKT_DATA && buf.len() >= DATA_HEADER_LEN {
            let armed = self.drop_data.get();
            if armed > 0 {
                self.drop_data.set(armed - 1);
                dropped = true;
            }
            (
                u32::from_le_bytes(buf[2..6].try_into().expect("four bytes")),
                u64::from_le_bytes(buf[6..14].try_into().expect("eight bytes")),
            )
        } else {
            (0, 0)
        };
        self.log.0.borrow_mut().push(Rec {
            at: self.t0.elapsed(),
            len: buf.len(),
            ty,
            rx,
            counter,
            dropped,
        });
        if dropped {
            return Ok(buf.len());
        }
        self.inner.send_to(buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

/// Named instants, in the order they happened.
#[derive(Clone, Default)]
struct Events(Rc<RefCell<Vec<(String, Duration)>>>);

impl Events {
    fn push(&self, name: String, at: Duration) {
        self.0.borrow_mut().push((name, at));
    }
    fn at(&self, name: &str) -> Option<Duration> {
        self.0
            .borrow()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, at)| *at)
    }
    fn count(&self, prefix: &str) -> usize {
        self.0
            .borrow()
            .iter()
            .filter(|(n, _)| n.starts_with(prefix))
            .count()
    }
    fn dump(&self) -> Vec<(String, Duration)> {
        self.0.borrow().clone()
    }
}

struct Rig<I: Identity> {
    t0: Instant,
    a: Endpoint<I>,
    b: Rc<Endpoint<I>>,
    key_b: PublicKeyOf<I>,
    a_log: Log,
    b_log: Log,
    a_drop_data: Rc<Cell<usize>>,
    events: Events,
}

fn rig<I: Identity + 'static>(
    id_a: I,
    id_b: I,
    key_b: PublicKeyOf<I>,
    rule_a: DropRule,
    rule_b: DropRule,
) -> Rig<I> {
    let t0 = Instant::now();
    let net = Network::seeded(0x5111);
    let a_log = Log::default();
    let b_log = Log::default();
    let a_drop_data = Rc::new(Cell::new(0));
    let wire_a = Logged {
        inner: net.wire(addr_a()),
        t0,
        log: a_log.clone(),
        rule: rule_a,
        drop_data: a_drop_data.clone(),
    };
    let wire_b = Logged {
        inner: net.wire(addr_b()),
        t0,
        log: b_log.clone(),
        rule: rule_b,
        drop_data: Rc::new(Cell::new(0)),
    };
    let a = Endpoint::<I>::builder()
        .identity(id_a)
        .wire(wire_a)
        .config(Config::new())
        .rng_seed([3; 32])
        .build();
    let b = Rc::new(
        Endpoint::<I>::builder()
            .identity(id_b)
            .wire(wire_b)
            .config(Config::new())
            .rng_seed([4; 32])
            .build(),
    );
    Rig {
        t0,
        a,
        b,
        key_b,
        a_log,
        b_log,
        a_drop_data,
        events: Events::default(),
    }
}

type Conns<S> = Rc<RefCell<Vec<Rc<Connection<S>>>>>;

/// Both ML-KEM-768 endpoints, and B answering every intro in its own task:
/// `intro#n`, then `handle_ok#n` or `handle_err#n`. B's connections are
/// kept alive in the returned list.
fn kem_rig(rule_a: DropRule, rule_b: DropRule) -> (Rig<KemId>, Conns<kem::S>) {
    let id_a = KemId::generate(ChaCha20Rng::from_seed([1; 32])).expect("A's ML-KEM key");
    let id_b = KemId::generate(ChaCha20Rng::from_seed([2; 32])).expect("B's ML-KEM key");
    let key_b = id_b.public_static().clone();
    let rig = rig(id_a, id_b, key_b, rule_a, rule_b);
    let conns: Conns<kem::S> = Rc::default();
    let (b, t0, events, kept) = (rig.b.clone(), rig.t0, rig.events.clone(), conns.clone());
    spawn_local(async move {
        let mut n = 0usize;
        while let Some(intro) = b.accept().await {
            n += 1;
            events.push(format!("intro#{n}"), t0.elapsed());
            let (events, kept) = (events.clone(), kept.clone());
            spawn_local(async move {
                let claimed = intro.read_identity().await.expect("read_identity");
                let checked = claimed.check_claim().await.expect("check_claim");
                let handle = checked.answer().await.expect("answer");
                match handle.await {
                    Ok(conn) => {
                        events.push(format!("handle_ok#{n}"), t0.elapsed());
                        kept.borrow_mut().push(Rc::new(conn));
                    }
                    Err(_) => events.push(format!("handle_err#{n}"), t0.elapsed()),
                }
            });
        }
    });
    (rig, conns)
}

/// Both X25519 endpoints, and B accepting every intro.
fn dh_rig(rule_a: DropRule, rule_b: DropRule) -> (Rig<DhId>, Conns<dh::S>) {
    let id_a = DhId::generate(ChaCha20Rng::from_seed([1; 32])).expect("A's key");
    let id_b = DhId::generate(ChaCha20Rng::from_seed([2; 32])).expect("B's key");
    let key_b = *id_b.public_static();
    let rig = rig(id_a, id_b, key_b, rule_a, rule_b);
    let conns: Conns<dh::S> = Rc::default();
    let (b, t0, events, kept) = (rig.b.clone(), rig.t0, rig.events.clone(), conns.clone());
    spawn_local(async move {
        let mut n = 0usize;
        while let Some(intro) = b.accept().await {
            n += 1;
            events.push(format!("intro#{n}"), t0.elapsed());
            let claimed = intro.read_identity().await.expect("read_identity");
            let proven = claimed.authenticate().await.expect("authenticate");
            let conn = proven.accept().await.expect("accept");
            events.push(format!("accepted#{n}"), t0.elapsed());
            kept.borrow_mut().push(Rc::new(conn));
        }
    });
    (rig, conns)
}

type Dialled<S> = Rc<RefCell<Option<(Result<Rc<Connection<S>>, ConnectError>, Duration)>>>;

/// Start A's dial to B in its own task; its outcome and instant land in
/// the returned cell.
fn dial<I>(rig: &Rig<I>) -> Dialled<I::Suite>
where
    I: Identity + 'static,
    I::Suite: Handshake<Psk = ()>,
{
    let connecting = rig
        .a
        .connect(addr_b(), rig.key_b.clone())
        .expect("the dial starts");
    let out: Dialled<I::Suite> = Rc::default();
    let (slot, t0) = (out.clone(), rig.t0);
    spawn_local(async move {
        let result = connecting.await.map(Rc::new);
        *slot.borrow_mut() = Some((result, t0.elapsed()));
    });
    out
}

/// The instant the dial resolved Ok, or a panic naming what happened.
fn established_at<S: SessionKeys>(what: &str, dialled: &Dialled<S>) -> Duration {
    match &*dialled.borrow() {
        Some((Ok(_), at)) => *at,
        Some((Err(e), at)) => panic!("{what}: the dial failed at {at:?}: {e:?}"),
        None => panic!("{what}: the dial is still pending"),
    }
}

/// A's connection from an established dial.
fn connection<S: SessionKeys>(dialled: &Dialled<S>) -> Rc<Connection<S>> {
    match &*dialled.borrow() {
        Some((Ok(conn), _)) => conn.clone(),
        _ => panic!("the dial is not established"),
    }
}

async fn on_local<F: std::future::Future<Output = ()>>(body: F) {
    LocalSet::new().run_until(body).await;
}

/// A's Data packets, as `(instant, length, counter)`.
fn data(log: &Log) -> Vec<(Duration, usize, u64)> {
    log.of(PKT_DATA)
        .iter()
        .map(|r| (r.at, r.len, r.counter))
        .collect()
}

/// The instants at which A sent a message 1: its `INIT_FRAG`s grouped by
/// instant, each group asserted to be one whole message.
fn message_1_instants(what: &str, log: &Log) -> Vec<Duration> {
    let frags = log.of(PKT_INIT_FRAG);
    let mut out: Vec<Duration> = Vec::new();
    for r in &frags {
        if out.last() != Some(&r.at) {
            out.push(r.at);
        }
    }
    for at in &out {
        let n = frags.iter().filter(|r| r.at == *at).count();
        assert_eq!(
            n, FRAGS_PER_MESSAGE_1,
            "{what}: message 1 at {at:?} is {n} INIT_FRAGs, not one whole message"
        );
    }
    out
}

/// The run every "nothing arrives" test reads: B answers every attempt,
/// and every Data packet A sends is lost. Runs to t0 + 135 s, past the
/// dial's give-up.
async fn all_confirmations_lost() -> (Rig<KemId>, Dialled<kem::S>) {
    let (rig, _conns) = kem_rig(drop_every(PKT_DATA), keep_all());
    let dialled = dial(&rig);
    sleep_until(rig.t0 + ms(135_000)).await;
    (rig, dialled)
}

// ═══════════════════════════════════════════════════════════════════════
// What it must achieve: one lost packet, one attempt
// ═══════════════════════════════════════════════════════════════════════

async fn lost_confirmation_body() {
    let what = "first confirmation lost";
    let (rig, conns) = kem_rig(drop_nth(PKT_DATA, 0), keep_all());
    let t0 = rig.t0;
    let dialled = dial(&rig);
    sleep_until(t0 + ms(12_000)).await;

    let at = established_at(what, &dialled);
    assert!(
        at < ms(1_000),
        "{what}: the dial must be established within the first attempt, \
         long before a second would start (>= 1 000 ms); it was at {at:?}"
    );
    assert_eq!(
        at, FIRST_RESEND,
        "{what}: established by the resend at t0 + 250 ms"
    );
    assert_eq!(
        rig.events.at("handle_ok#1"),
        Some(FIRST_RESEND),
        "{what}: B's handle resolves on the resent confirmation: {:?}",
        rig.events.dump()
    );

    let a = data(&rig.a_log);
    assert!(a.len() >= 2, "{what}: A's Data packets: {a:?}");
    assert_eq!(
        a[0],
        (Duration::ZERO, PING_ONLY_LEN, 0),
        "{what}: the first confirmation, PING-only, counter 0: {a:?}"
    );
    assert_eq!(
        a[1],
        (FIRST_RESEND, PING_ONLY_LEN, 1),
        "{what}: the resend, PING-only, counter 1, at t0 + 250 ms: {a:?}"
    );
    let rxs: Vec<u32> = rig.a_log.of(PKT_DATA).iter().map(|r| r.rx).collect();
    assert_eq!(rxs[0], rxs[1], "{what}: the resend uses the attempt's keys");

    assert_eq!(
        message_1_instants(what, &rig.a_log),
        vec![Duration::ZERO],
        "{what}: exactly one message 1"
    );
    assert_eq!(
        rig.events.count("intro#"),
        1,
        "{what}: one intro: {:?}",
        rig.events.dump()
    );
    assert_eq!(conns.borrow().len(), 1, "{what}: one Connection at B");

    // The session works.
    let conn_a = connection(&dialled);
    conn_a.send_message(b"probe").await.expect("A sends");
    let conn_b = conns.borrow()[0].clone();
    assert_eq!(conn_b.recv_message().await.expect("B reads"), b"probe");
}

/// The first confirmation is lost: the resend at t0 + 250 ms establishes
/// the dial, inside the first attempt, with one message 1 sent.
///
/// Before the resend existed: the dial waited for the no-sample probe
/// timeout and was established at 1.024 s, past where a second attempt can
/// already start (1 000 ms).
#[tokio::test(start_paused = true)]
async fn a_lost_confirmation_is_resent_at_250ms_within_the_first_attempt() {
    on_local(lost_confirmation_body()).await;
}

async fn lost_reply_body() {
    let what = "first reply lost";
    let (rig, conns) = kem_rig(keep_all(), drop_nth(PKT_DATA, 0));
    let t0 = rig.t0;
    let dialled = dial(&rig);
    sleep_until(t0 + ms(12_000)).await;

    assert_eq!(
        rig.events.at("handle_ok#1"),
        Some(Duration::ZERO),
        "{what}: the first confirmation arrived, so B's handle resolves at once: {:?}",
        rig.events.dump()
    );
    let b = data(&rig.b_log);
    assert!(
        !b.is_empty() && b[0].0 == Duration::ZERO,
        "{what}: B replied at t0 and that reply was the one lost: {b:?}"
    );

    let at = established_at(what, &dialled);
    assert!(
        at < ms(1_000),
        "{what}: the dial must be established within the first attempt, \
         long before a second would start (>= 1 000 ms); it was at {at:?}"
    );
    // B already holds the first confirmation, so the resend is its next
    // packet in order and B acknowledges it after its acknowledgement
    // delay, not at once (docs/spec/12-recovery.md RC-3(2), (3)).
    assert_eq!(
        at,
        FIRST_RESEND + MAX_ACK_DELAY,
        "{what}: the resend at t0 + 250 ms draws a reply, held back by B's \
         acknowledgement delay, that establishes the dial"
    );
    let a = data(&rig.a_log);
    assert_eq!(
        &a[..2],
        &[
            (Duration::ZERO, PING_ONLY_LEN, 0),
            (FIRST_RESEND, PING_ONLY_LEN, 1)
        ],
        "{what}: the confirmation, then its resend: {a:?}"
    );
    assert_eq!(
        message_1_instants(what, &rig.a_log),
        vec![Duration::ZERO],
        "{what}: exactly one message 1"
    );
    assert_eq!(rig.events.count("intro#"), 1, "{what}: one intro");
    assert_eq!(conns.borrow().len(), 1, "{what}: one Connection at B");
}

/// The confirmation arrives but B's first reply is lost: B's handle
/// resolves at once, and A's resend at t0 + 250 ms draws the reply that
/// establishes the dial, one acknowledgement delay later (t0 + 275 ms).
///
/// Before the resend existed: established at 1.024 s.
#[tokio::test(start_paused = true)]
async fn a_lost_reply_is_recovered_by_the_resend_at_250ms() {
    on_local(lost_reply_body()).await;
}

// ═══════════════════════════════════════════════════════════════════════
// The schedule
// ═══════════════════════════════════════════════════════════════════════

/// Split A's Data packets by attempt: those sent (in send order) after
/// attempt k's message 1 and before attempt k + 1's.
fn data_by_attempt(log: &Log) -> Vec<Vec<Rec>> {
    let mut out: Vec<Vec<Rec>> = Vec::new();
    let mut prev = None;
    for r in log.all() {
        if r.ty == PKT_INIT_FRAG {
            if prev != Some(PKT_INIT_FRAG) {
                out.push(Vec::new());
            }
        } else if r.ty == PKT_DATA {
            out.last_mut()
                .expect("no Data packet before the first message 1")
                .push(r.clone());
        }
        prev = Some(r.ty);
    }
    out
}

async fn schedule_body() {
    let what = "every confirmation lost";
    let (rig, dialled) = all_confirmations_lost().await;
    let attempts = message_1_instants(what, &rig.a_log);
    let want: Vec<Duration> = ATTEMPTS_MS.iter().map(|&m| ms(m)).collect();
    assert_eq!(attempts, want, "{what}: the attempts themselves");

    let groups = data_by_attempt(&rig.a_log);
    assert_eq!(groups.len(), 7, "{what}: seven attempts");
    for (k, (group, sched)) in groups.iter().zip(SCHEDULES_MS).enumerate() {
        let start = attempts[k];
        let offsets: Vec<Duration> = group.iter().map(|r| r.at - start).collect();
        let want: Vec<Duration> = sched.iter().map(|&m| ms(m)).collect();
        assert_eq!(
            offsets,
            want,
            "{what}: attempt {} (keys installed at {start:?}): confirmation instants \
             after installation",
            k + 1
        );
        for (i, r) in group.iter().enumerate() {
            assert_eq!(
                (r.len, r.counter),
                (PING_ONLY_LEN, i as u64),
                "{what}: attempt {}: confirmation {i} is one PING-only packet \
                 sealed with the next counter: {r:?}",
                k + 1
            );
        }
    }
    match &*dialled.borrow() {
        Some((Err(ConnectError::TimedOut), at)) => {
            assert_eq!(*at, GIVE_UP, "{what}: the dial gives up at 128.048 s")
        }
        other => panic!(
            "{what}: the dial gives up: {:?}",
            other.as_ref().map(|(r, at)| (r.as_ref().err(), at))
        ),
    }
}

/// With every Data packet from A lost, each attempt sends its confirmation
/// at installation and resends it after 250, 500, 1 000 and then 2 000 ms
/// steps: t0, t0 + 250 ms, t0 + 750 ms, t0 + 1 750 ms, t0 + 3 750 ms, then
/// every 2 000 ms, exactly and without jitter, until the next attempt
/// starts or the keys end at the dead timeout. Each is one PING-only packet
/// (31 bytes: the tests do not open it) with the next counter.
///
/// Before the resend existed: the attempts' confirmations followed the
/// no-sample probe timeout, t0, t0 + 1.024 s, t0 + 3.072 s, ...
#[tokio::test(start_paused = true)]
async fn confirmations_are_resent_at_250_750_1750_3750_then_every_2000ms() {
    on_local(schedule_body()).await;
}

// ═══════════════════════════════════════════════════════════════════════
// Where the resends stop
// ═══════════════════════════════════════════════════════════════════════

async fn abandoned_body() {
    let what = "every confirmation lost";
    let (rig, _dialled) = all_confirmations_lost().await;
    let groups = data_by_attempt(&rig.a_log);
    let mut seen: Vec<u32> = Vec::new();
    for (k, group) in groups.iter().enumerate() {
        let rx = group.first().map(|r| r.rx);
        let rx = rx.unwrap_or_else(|| panic!("{what}: attempt {} sent nothing", k + 1));
        assert!(
            group.iter().all(|r| r.rx == rx),
            "{what}: between attempt {} and the next, only that attempt's keys \
             are used: {group:?}",
            k + 1
        );
        assert!(
            !seen.contains(&rx),
            "{what}: attempt {} sends under keys an earlier attempt used",
            k + 1
        );
        seen.push(rx);
    }
    let after: Vec<Rec> = rig
        .a_log
        .all()
        .into_iter()
        .filter(|r| r.at >= GIVE_UP)
        .collect();
    assert!(
        after.is_empty(),
        "{what}: nothing is sent once the dial has ended: {after:?}"
    );
}

/// Once a new attempt starts, nothing more is sent under the old attempt's
/// keys; once the dial ends, nothing at all. (The first attempt's pending
/// resend at t0 + 1 750 ms falls after the second attempt at 1.051 s.)
#[tokio::test(start_paused = true)]
async fn an_abandoned_attempt_sends_nothing_more_under_its_keys() {
    on_local(abandoned_body()).await;
}

async fn after_establishment_body() {
    let what = "first confirmation lost";
    let (rig, _conns) = kem_rig(drop_nth(PKT_DATA, 0), keep_all());
    let t0 = rig.t0;
    let dialled = dial(&rig);
    sleep_until(t0 + ms(9_000)).await;
    assert_eq!(
        established_at(what, &dialled),
        FIRST_RESEND,
        "{what}: established by the resend"
    );
    let a = rig.a_log.all();
    let later: Vec<&Rec> = a.iter().filter(|r| r.at > FIRST_RESEND).collect();
    assert!(
        later.is_empty(),
        "{what}: after establishment at t0 + 250 ms, an idle connection sends \
         nothing more before t0 + 9 s, no resend at 750 ms, 1 750 ms, ...: {later:?}"
    );
    let pings_at_250 = a
        .iter()
        .filter(|r| r.at == FIRST_RESEND && r.len == PING_ONLY_LEN)
        .count();
    assert_eq!(pings_at_250, 1, "{what}: one resend at 250 ms: {a:?}");
}

/// The resends stop at establishment: the dial established by the resend at
/// t0 + 250 ms sends no further confirmation, and its idle connection is
/// silent until the keepalive.
///
/// Before the resend existed: red on the establishment instant (1.024 s).
#[tokio::test(start_paused = true)]
async fn the_resends_stop_at_establishment() {
    on_local(after_establishment_body()).await;
}

async fn answered_body() {
    let what = "no loss";
    let (rig, _conns) = kem_rig(keep_all(), keep_all());
    let t0 = rig.t0;
    let dialled = dial(&rig);
    sleep_until(t0 + ms(9_000)).await;
    assert_eq!(
        established_at(what, &dialled),
        Duration::ZERO,
        "{what}: established at once"
    );
    let a = rig.a_log.all();
    let later: Vec<&Rec> = a.iter().filter(|r| r.at > Duration::ZERO).collect();
    assert!(
        later.is_empty(),
        "{what}: a confirmation answered at once is never resent: {later:?}"
    );
    let pings = a
        .iter()
        .filter(|r| r.ty == PKT_DATA && r.len == PING_ONLY_LEN)
        .count();
    assert_eq!(pings, 1, "{what}: one confirmation: {a:?}");
}

/// A dial whose confirmation is answered at once never resends it.
#[tokio::test(start_paused = true)]
async fn an_answered_confirmation_is_not_resent() {
    on_local(answered_body()).await;
}

/// Establish a dial (the first confirmation lost or not), wait 2 s, send a
/// message whose first transmission is lost, and return the delay from
/// that send to the next Data packet A sends: the probe.
async fn probe_delay_after(lose_first_confirmation: bool) -> Duration {
    let rule = if lose_first_confirmation {
        drop_nth(PKT_DATA, 0)
    } else {
        keep_all()
    };
    let what = if lose_first_confirmation {
        "first confirmation lost"
    } else {
        "no loss"
    };
    let (rig, _conns) = kem_rig(rule, keep_all());
    let t0 = rig.t0;
    let dialled = dial(&rig);
    sleep_until(t0 + ms(1_500)).await;
    let at = established_at(what, &dialled);
    let send_at = at + ms(2_000);
    sleep_until(t0 + send_at).await;
    let before = rig.a_log.of(PKT_DATA).len();
    rig.a_drop_data.set(1);
    connection(&dialled)
        .send_message(b"after establishment")
        .await
        .expect("A sends");
    sleep_until(t0 + send_at + ms(5_000)).await;
    let sent = rig.a_log.of(PKT_DATA);
    let sent = &sent[before..];
    assert!(
        sent.len() >= 2 && sent[0].dropped && sent[0].at == send_at,
        "{what}: the message's first transmission, lost at {send_at:?}, then more: {sent:?}"
    );
    sent[1].at - sent[0].at
}

/// After establishment the probe timeout is the ordinary one: a message
/// lost two seconds after a dial established by the resend is probed after
/// exactly the delay that follows a dial established at once.
#[tokio::test(start_paused = true)]
async fn after_establishment_the_probe_timeout_is_the_ordinary_one() {
    let mut plain = Duration::ZERO;
    let mut resent = Duration::ZERO;
    on_local(async { plain = probe_delay_after(false).await }).await;
    on_local(async { resent = probe_delay_after(true).await }).await;
    assert!(
        plain < NO_SAMPLE_PTO,
        "with an RTT sample the probe comes before the no-sample timeout: {plain:?}"
    );
    assert_eq!(
        plain, ORDINARY_PROBE,
        "the probe after a confirmation answered at once"
    );
    assert_eq!(
        resent, plain,
        "the probe delay after a resent confirmation equals the one after a \
         confirmation answered at once"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Unchanged
// ═══════════════════════════════════════════════════════════════════════

async fn unanswered_body() -> (Vec<Duration>, Option<(Option<ConnectError>, Duration)>) {
    let (rig, _conns) = kem_rig(keep_all(), Rc::new(|_, _| true));
    let dialled = dial(&rig);
    sleep_until(rig.t0 + ms(135_000)).await;
    let attempts = message_1_instants("nothing answered", &rig.a_log);
    assert!(
        rig.b_log.all().iter().all(|r| r.dropped),
        "nothing from B arrives"
    );
    let outcome = dialled
        .borrow()
        .as_ref()
        .map(|(r, at)| (r.as_ref().err().cloned(), *at));
    (attempts, outcome)
}

/// The ML-KEM attempt schedule is untouched: with nothing answered, the
/// second message 1 leaves between 1 000 and 1 333 ms (1.051 s at these
/// seeds), the seven attempts fall at their measured instants and the dial
/// gives up at 128.048 s; and when every attempt is answered but every
/// confirmation is lost, the attempts fall at exactly the same instants.
#[tokio::test(start_paused = true)]
async fn the_ml_kem_attempt_schedule_is_untouched() {
    let want: Vec<Duration> = ATTEMPTS_MS.iter().map(|&m| ms(m)).collect();
    let mut unanswered = (Vec::new(), None);
    on_local(async { unanswered = unanswered_body().await }).await;
    let (attempts, outcome) = unanswered;
    assert!(
        attempts.len() >= 2 && attempts[1] >= ms(1_000) && attempts[1] <= ms(1_333),
        "nothing answered: the second message 1 at 1 000 to 1 333 ms: {attempts:?}"
    );
    assert_eq!(attempts, want, "nothing answered: the attempts");
    assert!(
        matches!(outcome, Some((Some(ConnectError::TimedOut), at)) if at == GIVE_UP),
        "nothing answered: the dial gives up at 128.048 s: {outcome:?}"
    );

    let mut lost = Vec::new();
    on_local(async {
        let (rig, _dialled) = all_confirmations_lost().await;
        lost = message_1_instants("every confirmation lost", &rig.a_log);
    })
    .await;
    assert_eq!(
        lost, want,
        "every confirmation lost: the resends do not move the attempts"
    );
}

/// A classical (X25519) dial is untouched: on a clean network A sends its
/// message 1 and nothing else for nine seconds, and when B's message 2 is
/// lost, message 1 is retried at 5.051 s (these seeds), with no Data packet
/// in between.
#[tokio::test(start_paused = true)]
async fn a_classical_dial_is_untouched() {
    on_local(async {
        let what = "X25519, no loss";
        let (rig, conns) = dh_rig(keep_all(), keep_all());
        let dialled = dial(&rig);
        sleep_until(rig.t0 + ms(9_000)).await;
        assert_eq!(established_at(what, &dialled), Duration::ZERO, "{what}");
        let a: Vec<(Duration, usize, u8)> = rig
            .a_log
            .all()
            .iter()
            .map(|r| (r.at, r.len, r.ty))
            .collect();
        assert_eq!(
            a,
            vec![(Duration::ZERO, 130, 0x01)],
            "{what}: A's only datagram is message 1"
        );
        assert_eq!(conns.borrow().len(), 1, "{what}: B accepted");
    })
    .await;

    on_local(async {
        let what = "X25519, message 2 lost";
        let (rig, _conns) = dh_rig(keep_all(), drop_nth(0x02, 0));
        let dialled = dial(&rig);
        sleep_until(rig.t0 + ms(9_000)).await;
        assert_eq!(
            established_at(what, &dialled),
            ms(5_051),
            "{what}: established by the retried message 1"
        );
        let a: Vec<(Duration, usize, u8)> = rig
            .a_log
            .all()
            .iter()
            .map(|r| (r.at, r.len, r.ty))
            .collect();
        assert_eq!(
            a,
            vec![(Duration::ZERO, 130, 0x01), (ms(5_051), 130, 0x01)],
            "{what}: message 1, then its retry, and nothing in between"
        );
    })
    .await;
}
