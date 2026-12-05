//! **S22 over the new curves — X448, P-384 and P-521 beside the reference
//! P-256 — driven end to end on the paused clock.**
//!
//! `STORIES.md` §E, S22:
//!
//! > ### S22 — a user can pick a crypto suite, and mismatches fail closed
//! >
//! > - **Accepts:** the suite is declared once via the macro; a peer on a
//! >   different suite, or a wrong static, fails the handshake and installs
//! >   nothing. An unknown version byte is dropped silently — there is no
//! >   negotiation, ever.
//! > - **Anchor:** §1.1, §2, §3.1; §4, §6.1. **Paused clock:** yes.
//!
//! Per curve, every suite `<Curve, ChaChaPoly, Blake2b>` declared with
//! `slither::channel!` in a module of its own, exactly as a consumer
//! declares it:
//!
//! 1. **It establishes, and the responder's staged ladder costs what §6.1
//!    says** — 0 DH at `Intro`, 1 after `read_identity()` (`es`), 2 after
//!    `authenticate()` (`+ ss`), 4 after `accept()` (`+ ee, se`); the
//!    initiator pays exactly 4. The ladder is the reference suite's
//!    published price list; asserting it per curve is what says a new curve
//!    rides the same staged accept rather than a shortcut.
//! 2. **The tap shows exactly one HandshakeInit and one HandshakeResp of the
//!    contract's literal lengths** (§2.3: `INIT = 2·PK + 66`,
//!    `RESP = PK + 42`) — measured on the wire, not read off the consts.
//! 3. **Traffic**: 8 KiB each way over a bidirectional stream (seven times
//!    §9.1's 1169-byte datagram payload, so packetisation, ACKs, credit and
//!    reassembly all run many times under the new curve's session keys),
//!    plus one datagram each way.
//! 4. **Fail closed** — §2.2: *"A mismatched-suite packet dies silently: at
//!    the length gate or at mac1 when the suites differ in curve — the same
//!    fate as garbage … Either way nothing installs."* Across the full 90 s
//!    `HANDSHAKE_GIVEUP` the responder mints no `Intro`, transmits nothing
//!    and spends **0 DH**, and the initiator gives up with `TimedOut`.
//! 5. **IKpsk1** on a non-P-256 curve (`slither::channel_psk!`, ruling 280):
//!    the shared key establishes; a wrong key is refused at §6.1's 2 DH and
//!    no HandshakeResp is ever sent.
//!
//! # Paused clock, never a sleep (§16.10)
//!
//! Every test is `#[tokio::test(start_paused = true)]` inside a `LocalSet`
//! (§16.3's `!Send` actor). `tokio::time::timeout` is the observation
//! instrument: a resolving future costs no virtual time, a stuck one costs
//! exactly its budget. There is no `sleep` in this file.
//!
//! # Ratified values are written as literals (working rule 9, ruling 271)
//!
//! Lengths, packet-type bytes and timer values are spelled as values at
//! each instantiation; a drift turns this file red, which per `CLAUDE.md`
//! is a ruling request and not an expectation to update.
//!
//! # Authorship (working rule 6)
//!
//! Written by the test author from `STORIES.md` S22, SPEC §2.2–§2.4,
//! §6.1–§6.2, the binding contract for the curve-generic software identity,
//! and the public API at base `8f0b5a5` — blind to the implementation. At
//! that base `testutil::CountingIdentity` is P-256-only, so the non-P-256
//! instantiations compile only once the implementation lands; every story
//! body here also has a P-256 instantiation, which ran green at the base.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use hiss::psk::Psk;
use slither::config::Config;
use slither::error::{AuthError, ConnectError};
use slither::identity::{Identity, PublicKeyOf};
use slither::packet::{Channel, Handshake, ReferenceSuite};
use slither::shell::{Connection, Endpoint, RecvStream, SendStream};
use slither::testutil::{CountingIdentity, DhCounter, Network, Spied, Tap, local, settle};

// ══════════════════════════════════════════════════════════════════════
// The suites — one macro invocation per module
// ══════════════════════════════════════════════════════════════════════

mod x448 {
    slither::channel! {
        /// `X448 / ChaChaPoly / Blake2b`.
        pub X448Suite<hiss::noise::X448, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p384 {
    slither::channel! {
        /// `P384 / ChaChaPoly / Blake2b`.
        pub P384Suite<hiss::noise::P384, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p521 {
    slither::channel! {
        /// `P521 / ChaChaPoly / Blake2b`.
        pub P521Suite<hiss::noise::P521, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod x448_pairing {
    slither::channel_psk! {
        /// `IKpsk1` over `X448 / ChaChaPoly / Blake2b`.
        pub X448Pairing<hiss::noise::X448, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p256_pairing {
    slither::channel_psk! {
        /// `IKpsk1` over the reference triple — the control instantiation
        /// of the same story body.
        pub P256Pairing<hiss::noise::P256, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

use p256_pairing::P256Pairing;
use p384::P384Suite;
use p521::P521Suite;
use x448::X448Suite;
use x448_pairing::X448Pairing;

// ── ratified values, as literals ──────────────────────────────────────

/// §3.1: `PKT_HANDSHAKE_INIT` = `0x01`.
const PKT_HANDSHAKE_INIT: u8 = 0x01;

/// §3.1: `PKT_HANDSHAKE_RESP` = `0x02`.
const PKT_HANDSHAKE_RESP: u8 = 0x02;

/// §3.2: the InitHeader is 6 bytes; msg1 (and its ephemeral) follows.
const INIT_HEADER: usize = 6;

/// §3.3: the RespHeader is 10 bytes; msg2 (and its ephemeral) follows.
const RESP_HEADER: usize = 10;

/// §5.5 step 6: `HANDSHAKE_GIVEUP` = 90 s.
const GIVEUP: Duration = Duration::from_secs(90);

/// §16.5: `SHELL_LATENESS_BOUND` = 250 ms.
const SHELL_LATENESS_BOUND: Duration = Duration::from_millis(250);

/// Virtual-time budget for something that must resolve.
const PATIENCE: Duration = Duration::from_secs(5);

/// Seven times §9.1's 1169-byte `MAX_DATAGRAM_PAYLOAD`.
const PAYLOAD_LEN: usize = 8 << 10;

// ══════════════════════════════════════════════════════════════════════
// A suite-generic fixture
// ══════════════════════════════════════════════════════════════════════
//
// Generic over the **identity**, never over the suite: the bodies below
// need only `I: Identity`, which names no curve trait and so compiles on
// both sides of the curve-generic change. Construction, which must name a
// concrete suite, is the `node!` macro.

struct Node<I: Identity> {
    ep: Endpoint<I>,
    /// §6.1's cumulative DH ladder, endpoint-wide.
    dhs: DhCounter,
    pk: PublicKeyOf<I>,
    addr: SocketAddr,
}

/// One `CountingIdentity<$S>` endpoint on `$net`. Must run inside a
/// `LocalSet` (§16.3: `spawn_local`).
macro_rules! node {
    ($S:ty, $net:expr, $seed:expr, $addr:expr) => {{
        let id = CountingIdentity::<$S>::seeded([$seed; 32]);
        let dhs = id.counter();
        let pk = Identity::public_static(&id).clone();
        let addr: SocketAddr = $addr;
        let ep = Endpoint::builder()
            .identity(id)
            .wire($net.wire(addr))
            .config(Config::new())
            .rng_seed([$seed ^ 0xFF; 32])
            .build();
        Node { ep, dhs, pk, addr }
    }};
}

fn addr(host: u8, port: u16) -> SocketAddr {
    format!("10.0.{host}.1:{port}")
        .parse()
        .expect("literal addr")
}

/// Every datagram of packet type `ty` the fabric carried, in order. §3.1
/// makes byte 0 the type for every packet, so the filter is exact.
fn packets_of(tap: &Tap, ty: u8) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.bytes.first().copied() == Some(ty))
        .collect()
}

/// Everything the fabric carried **from** `from`, of any type.
fn sent_by(tap: &Tap, from: SocketAddr) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.src == from)
        .collect()
}

/// Write the whole buffer, looping over partial writes as §16.2 requires.
async fn write_all<S: Handshake>(tx: &mut SendStream<S>, buf: &[u8], what: &str) {
    let mut done = 0usize;
    while done < buf.len() {
        let n = tokio::time::timeout(PATIENCE, tx.write(&buf[done..]))
            .await
            .unwrap_or_else(|_| {
                panic!("{what}: write still pending after {PATIENCE:?} at byte {done}")
            })
            .unwrap_or_else(|e| panic!("{what}: write failed with {e:?}"));
        assert!(
            n >= 1,
            "{what}: a blocked write is `Pending`, never `Ok(0)`"
        );
        done += n;
    }
}

/// Read exactly `want.len()` bytes and assert they are `want`.
async fn read_exact_eq<S: Handshake>(rx: &mut RecvStream<S>, want: &[u8], what: &str) {
    let mut got: Vec<u8> = Vec::with_capacity(want.len());
    let mut buf = [0u8; 1024];
    while got.len() < want.len() {
        let n = tokio::time::timeout(PATIENCE, rx.read(&mut buf))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}: read still pending after {PATIENCE:?} with {}/{} bytes",
                    got.len(),
                    want.len()
                )
            })
            .unwrap_or_else(|e| panic!("{what}: read failed with {e:?}"))
            .unwrap_or_else(|| {
                panic!(
                    "{what}: the stream finished after {}/{} bytes",
                    got.len(),
                    want.len()
                )
            });
        assert!(
            n >= 1,
            "{what}: a blocked read is `Pending`, never `Ok(Some(0))`"
        );
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got.len(), want.len(), "{what}: over-read");
    assert!(
        got == want,
        "{what}: the bytes did not survive the round trip"
    );
}

/// A deterministic, non-constant payload — a run of equal bytes would
/// survive a reassembly that reordered its packets.
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// What one curve must put on the wire, as literals from the contract.
#[derive(Clone, Copy)]
struct WireShape {
    /// §2.3/§2.4: `PK`, the canonical public-key length.
    pk: usize,
    /// §2.3: `INIT_PACKET_LEN`.
    init: usize,
    /// §2.3: `RESP_PACKET_LEN`.
    resp: usize,
    /// §2.4: SEC1 uncompressed (`0x04 ‖ X ‖ Y`) — the NIST curves.
    sec1: bool,
}

// ══════════════════════════════════════════════════════════════════════
// B. 1–3 — establish, price the ladder, measure the wire, carry traffic
// ══════════════════════════════════════════════════════════════════════

/// The body of B.1–B.3 for one suite. Every broken build it separates:
///
/// * **The curve wired but non-functional** — the handshake never
///   completes; the `PATIENCE`-bounded helpers name it rather than hang.
/// * **An eager read or a shortcut ladder on the new curve** — the
///   0 → 1 → 2 → 4 equalities (equalities, not bounds: `≤` is passed by a
///   build that spent nothing because nothing arrived).
/// * **A packet builder that framed the new curve with P-256's sizes, a
///   compressed point, or padding** — the measured literal lengths and the
///   SEC1 tag on both ephemerals.
/// * **An identity whose `open()` hands the handshake a key that does not
///   match its `public_static()`** — the peers' `remote_static` /
///   `claimed_static` equalities, and the handshake itself (`ss`/`se` would
///   not agree).
/// * **Session keys that survive one packet** — the 8 KiB transfers.
async fn establish_and_carry<I>(tap: &Tap, a: Node<I>, b: Node<I>, w: WireShape, label: &str)
where
    I: Identity + 'static,
    I::Suite: Handshake<Psk = ()>,
{
    assert_eq!(a.pk.as_ref().len(), w.pk, "{label}: §2.4 canonical length");
    if w.sec1 {
        assert_eq!(a.pk.as_ref()[0], 0x04, "{label}: §2.4 SEC1 uncompressed");
    }

    let dial =
        a.ep.connect(b.addr, b.pk.clone())
            .expect("connect() on a NONE static is Ok");
    let a_pk = a.pk.clone();
    let ladder = async {
        let intro =
            b.ep.accept()
                .await
                .expect("§16.2: accept() yields None only when the endpoint is closed");
        assert_eq!(
            intro.source(),
            a.addr,
            "{label}: not the introduction this dial minted"
        );
        assert_eq!(
            b.dhs.get(),
            0,
            "{label}: §6.1 stage 0 is 0 DH — an Intro that already cost a curve \
             operation is an eager read"
        );

        let claimed = intro
            .read_identity()
            .await
            .expect("§6.1: a genuine same-suite msg1 must be readable");
        assert_eq!(
            b.dhs.get(),
            1,
            "{label}: §6.1 read_identity() is one DH (`es`)"
        );
        assert!(
            claimed.claimed_static().as_ref() == a_pk.as_ref(),
            "{label}: §6.1 the claimed static must be the dialler's"
        );

        let proven = claimed
            .authenticate()
            .await
            .expect("§6.1: authenticate() on a genuine msg1");
        assert_eq!(
            b.dhs.get(),
            2,
            "{label}: §6.1 authenticate() adds `ss` — 2 DH"
        );

        let conn = proven.accept().await.expect("§6.2: accept()");
        assert_eq!(
            b.dhs.get(),
            4,
            "{label}: §6.1 accept() adds `ee` + `se` — 4 DH"
        );
        conn
    };

    let (dialled, cb): (_, Connection<I::Suite>) = tokio::join!(dial, ladder);
    let ca = dialled.expect("the dial completed");

    assert_eq!(
        a.dhs.get(),
        4,
        "{label}: §6.1 the initiator pays exactly es, ss, ee, se"
    );
    assert!(
        ca.remote_static().as_ref() == b.pk.as_ref(),
        "{label}: the initiator's peer is the responder it dialled"
    );
    assert!(
        cb.remote_static().as_ref() == a.pk.as_ref(),
        "{label}: the responder's peer is the dialler"
    );
    assert!(
        ca.is_established() && cb.is_established(),
        "{label}: S22 establishes"
    );

    // ── the observed wire ────────────────────────────────────────────
    let inits = packets_of(tap, PKT_HANDSHAKE_INIT);
    let resps = packets_of(tap, PKT_HANDSHAKE_RESP);
    assert_eq!(
        inits.len(),
        1,
        "{label}: fixture: a loss-free fabric completes in one initiation"
    );
    assert_eq!(
        resps.len(),
        1,
        "{label}: fixture: exactly one HandshakeResp"
    );
    assert_eq!(
        inits[0].bytes.len(),
        w.init,
        "{label}: §2.3 INIT_PACKET_LEN on the wire"
    );
    assert_eq!(
        resps[0].bytes.len(),
        w.resp,
        "{label}: §2.3 RESP_PACKET_LEN on the wire"
    );
    if w.sec1 {
        assert_eq!(
            inits[0].bytes[INIT_HEADER], 0x04,
            "{label}: msg1's ephemeral is SEC1 uncompressed"
        );
        assert_eq!(
            resps[0].bytes[RESP_HEADER], 0x04,
            "{label}: msg2's ephemeral is SEC1 uncompressed"
        );
    }
    let e_i = &inits[0].bytes[INIT_HEADER..INIT_HEADER + w.pk];
    let e_r = &resps[0].bytes[RESP_HEADER..RESP_HEADER + w.pk];
    assert_ne!(
        e_i,
        a.pk.as_ref(),
        "{label}: the ephemeral is not the static"
    );
    assert_ne!(e_i, e_r, "{label}: the two ephemerals differ");

    // ── 8 KiB each way over a bidirectional stream ───────────────────
    let bi_a = tokio::time::timeout(PATIENCE, ca.open_bi())
        .await
        .expect("open_bi resolved")
        .expect("open_bi");
    let (mut tx_a, mut rx_a) = bi_a.split();
    let up = payload(PAYLOAD_LEN);
    // A stream is announced by its first frame, so the opener writes first.
    write_all(&mut tx_a, &up, "a->b").await;

    let bi_b = tokio::time::timeout(PATIENCE, cb.accept_bi())
        .await
        .expect("accept_bi resolved")
        .expect("accept_bi");
    let (mut tx_b, mut rx_b) = bi_b.split();
    read_exact_eq(&mut rx_b, &up, "a->b").await;

    let down: Vec<u8> = up.iter().rev().copied().collect();
    write_all(&mut tx_b, &down, "b->a").await;
    read_exact_eq(&mut rx_a, &down, "b->a").await;

    // ── one datagram each way ────────────────────────────────────────
    ca.send_datagram(b"curve datagram a->b")
        .expect("§11: send_datagram");
    assert_eq!(
        tokio::time::timeout(PATIENCE, cb.recv_datagram())
            .await
            .expect("recv_datagram resolved")
            .expect("§11: recv_datagram"),
        b"curve datagram a->b".to_vec(),
        "{label}: datagram a->b"
    );
    cb.send_datagram(b"curve datagram b->a")
        .expect("§11: send_datagram");
    assert_eq!(
        tokio::time::timeout(PATIENCE, ca.recv_datagram())
            .await
            .expect("recv_datagram resolved")
            .expect("§11: recv_datagram"),
        b"curve datagram b->a".to_vec(),
        "{label}: datagram b->a"
    );

    assert!(
        ca.is_established() && cb.is_established(),
        "{label}: the connection died carrying its own traffic"
    );
}

macro_rules! establishes {
    ($name:ident, $S:ty, pk = $pk:literal, init = $init:literal, resp = $resp:literal, sec1 = $sec1:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            local(async {
                let net = Network::seeded(0x22C0_0001);
                let tap = net.tap();
                let a: Node<CountingIdentity<$S>> = node!($S, net, 0xA1, addr(1, 4001));
                let b: Node<CountingIdentity<$S>> = node!($S, net, 0xB2, addr(2, 4002));
                let w = WireShape {
                    pk: $pk,
                    init: $init,
                    resp: $resp,
                    sec1: $sec1,
                };
                establish_and_carry(&tap, a, b, w, stringify!($S)).await;
            })
            .await;
        }
    };
}

establishes!(
    x448_establishes_prices_the_ladder_and_carries_traffic,
    X448Suite,
    pk = 56,
    init = 178,
    resp = 98,
    sec1 = false
);
establishes!(
    p384_establishes_prices_the_ladder_and_carries_traffic,
    P384Suite,
    pk = 97,
    init = 260,
    resp = 139,
    sec1 = true
);
establishes!(
    p521_establishes_prices_the_ladder_and_carries_traffic,
    P521Suite,
    pk = 133,
    init = 332,
    resp = 175,
    sec1 = true
);
establishes!(
    p256_establishes_prices_the_ladder_and_carries_traffic,
    ReferenceSuite,
    pk = 65,
    init = 196,
    resp = 107,
    sec1 = true
);

// ══════════════════════════════════════════════════════════════════════
// B. 4 — a cross-curve dial fails closed at 0 DH
// ══════════════════════════════════════════════════════════════════════

/// The body of B.4 for one ordered pair of suites over different curves.
///
/// The initiator dials the responder's **real address** with a **decoy**
/// static of its own curve: there is no suite on the wire and no
/// negotiation, so a mis-configured initiator holds *some* key of its own
/// curve for the peer — the responder's real key is not even expressible
/// in the initiator's key type.
///
/// | Broken build | Caught by |
/// |---|---|
/// | A length gate that is not exact, or not per-suite, letting the packet reach the queue | `accept()` resolving at any point in the 90 s (the `select!` arm) |
/// | A responder that answers what it cannot read — a reflector | the zero-datagram count from the responder |
/// | Any DH spent on a cross-curve packet | `dhs == 0`, an equality over the whole run |
/// | A dial that "succeeds" or errors with something other than giving up | `ConnectError::TimedOut` at `HANDSHAKE_GIVEUP` |
/// | **The vacuous run** — nothing arrived, which satisfies every negative assertion for free | the 15..=20 initiations measured on the tap, every one addressed to the responder at the initiator's literal length |
/// | An identity whose `open()` replays one ephemeral (a cloned RNG) — §5.5 requires a fresh ephemeral per retransmit | every initiation's ephemeral is distinct |
async fn fails_closed<IA, IB>(
    tap: &Tap,
    a: Node<IA>,
    decoy: PublicKeyOf<IA>,
    b: Node<IB>,
    a_shape: WireShape,
    b_init: usize,
    label: &str,
) where
    IA: Identity + 'static,
    IA::Suite: Handshake<Psk = ()>,
    IB: Identity + 'static,
{
    assert_ne!(
        a_shape.init, b_init,
        "{label}: fixture: the curves' lengths must differ"
    );

    let dialling = a.ep.connect(b.addr, decoy).expect("connect() is Ok");

    let outcome = tokio::select! {
        biased;
        intro = b.ep.accept() => panic!(
            "{label}: S22/§2.2: the responder queued a cross-curve initiation \
             (from {:?}) — it must die at the length gate, before the queue",
            intro.map(|i| i.source())
        ),
        r = tokio::time::timeout(GIVEUP + SHELL_LATENESS_BOUND, dialling) => r.unwrap_or_else(|_| {
            panic!("{label}: §5.5 step 6: the dial had not resolved by HANDSHAKE_GIVEUP + lateness")
        }),
    };
    assert!(
        matches!(outcome, Err(ConnectError::TimedOut)),
        "{label}: §5.5 step 6 / §2.2: a cross-curve dial installs nothing — it gives \
         up with TimedOut. Got {outcome:?}"
    );

    let inits: Vec<Spied> = packets_of(tap, PKT_HANDSHAKE_INIT)
        .into_iter()
        .filter(|s| s.src == a.addr)
        .collect();
    assert!(
        (15..=20).contains(&inits.len()),
        "{label}: fixture: §5.5's 5 s + jitter train puts 15-20 initiations on the wire \
         across HANDSHAKE_GIVEUP; observed {}",
        inits.len()
    );
    let mut ephemerals = HashSet::new();
    for (n, init) in inits.iter().enumerate() {
        assert_eq!(
            init.dst, b.addr,
            "{label}: initiation {n} was not aimed at the responder"
        );
        assert_eq!(
            init.bytes.len(),
            a_shape.init,
            "{label}: initiation {n}: §2.3 the initiator's INIT_PACKET_LEN"
        );
        assert!(
            ephemerals.insert(init.bytes[INIT_HEADER..INIT_HEADER + a_shape.pk].to_vec()),
            "{label}: initiation {n} reused an ephemeral — §5.5 requires a fresh one per \
             retransmit"
        );
    }

    let responder_sent = sent_by(tap, b.addr);
    assert!(
        responder_sent.is_empty(),
        "{label}: §2.2: a mismatched-suite packet dies silently; the responder sent {} \
         datagram(s)",
        responder_sent.len()
    );
    assert_eq!(
        b.dhs.get(),
        0,
        "{label}: §2.2/§6.1: a cross-curve initiation dies before any DH — {} arrivals, \
         0 DH",
        inits.len()
    );
}

macro_rules! fails_closed {
    ($name:ident, $A:ty, pk = $pk:literal, init = $init:literal, sec1 = $sec1:literal, $B:ty, b_init = $b_init:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            local(async {
                let net = Network::seeded(0x22C0_0004);
                let tap = net.tap();
                let a: Node<CountingIdentity<$A>> = node!($A, net, 0xA4, addr(1, 4001));
                let decoy = CountingIdentity::<$A>::seeded([0xDE; 32]);
                let decoy_pk = Identity::public_static(&decoy).clone();
                let b: Node<CountingIdentity<$B>> = node!($B, net, 0xB4, addr(2, 4002));
                let shape = WireShape {
                    pk: $pk,
                    init: $init,
                    resp: 0,
                    sec1: $sec1,
                };
                let label = concat!(stringify!($A), " -> ", stringify!($B));
                fails_closed(&tap, a, decoy_pk, b, shape, $b_init, label).await;
            })
            .await;
        }
    };
}

fails_closed!(
    x448_dialling_p384_fails_closed,
    X448Suite,
    pk = 56,
    init = 178,
    sec1 = false,
    P384Suite,
    b_init = 260
);
fails_closed!(
    p384_dialling_p521_fails_closed,
    P384Suite,
    pk = 97,
    init = 260,
    sec1 = true,
    P521Suite,
    b_init = 332
);
fails_closed!(
    p521_dialling_x448_fails_closed,
    P521Suite,
    pk = 133,
    init = 332,
    sec1 = true,
    X448Suite,
    b_init = 178
);
fails_closed!(
    x448_dialling_p256_fails_closed,
    X448Suite,
    pk = 56,
    init = 178,
    sec1 = false,
    ReferenceSuite,
    b_init = 196
);
fails_closed!(
    p384_dialling_p256_fails_closed,
    P384Suite,
    pk = 97,
    init = 260,
    sec1 = true,
    ReferenceSuite,
    b_init = 196
);
fails_closed!(
    p521_dialling_p256_fails_closed,
    P521Suite,
    pk = 133,
    init = 332,
    sec1 = true,
    ReferenceSuite,
    b_init = 196
);
fails_closed!(
    p256_dialling_x448_fails_closed,
    ReferenceSuite,
    pk = 65,
    init = 196,
    sec1 = true,
    X448Suite,
    b_init = 178
);

// ══════════════════════════════════════════════════════════════════════
// B. 5 — IKpsk1 on a non-P-256 curve
// ══════════════════════════════════════════════════════════════════════

fn paired_key() -> Psk {
    Psk::from_bytes([0x5A; 32])
}

fn wrong_key() -> Psk {
    Psk::from_bytes([0xA5; 32])
}

/// §2.2: the psk token puts no bytes on the wire, so every §2.3 size equals
/// the IK suite's over the same curve; only the protocol name differs.
#[test]
fn x448_pairing_suite_renames_the_protocol_and_moves_no_wire_byte() {
    assert_eq!(
        <X448Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_448_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(<X448Pairing as Channel>::STATIC_PUBLIC_LEN, 56);
    assert_eq!(<X448Pairing as Channel>::MSG1_LEN, 156);
    assert_eq!(<X448Pairing as Channel>::MSG2_LEN, 72);
    assert_eq!(<X448Pairing as Channel>::INIT_PACKET_LEN, 178);
    assert_eq!(<X448Pairing as Channel>::RESP_PACKET_LEN, 98);
    assert_ne!(
        <X448Pairing as Channel>::PROTOCOL_NAME,
        <X448Suite as Channel>::PROTOCOL_NAME
    );
}

/// The shared key establishes: §6.1's ladder at 1 DH after
/// `read_identity()`, 4 after admission (a `psk` token mixes a key and
/// performs no DH), the measured INIT/RESP lengths are the curve's IK
/// lengths, and the session carries a round trip both ways.
async fn psk_pairs<I>(tap: &Tap, device: Node<I>, window: Node<I>, w: WireShape, label: &str)
where
    I: Identity + 'static,
    I::Suite: Handshake<Psk = Psk>,
{
    let dial = device
        .ep
        .connect_with(window.addr, window.pk.clone(), paired_key())
        .expect("the dial is minted");
    let device_pk = device.pk.clone();
    let ceremony = async {
        let intro = window.ep.accept().await.expect("the accept queue is open");
        assert_eq!(intro.source(), device.addr);
        assert_eq!(window.dhs.get(), 0, "{label}: §6.1 stage 0 is 0 DH");
        let claimed = intro.read_identity().await.expect("read_identity");
        assert!(
            claimed.claimed_static().as_ref() == device_pk.as_ref(),
            "{label}: the claimed static is the dialling device's"
        );
        assert_eq!(
            window.dhs.get(),
            1,
            "{label}: §6.1 the intro read is one `es`"
        );
        claimed
            .authenticate_with(paired_key())
            .await
            .expect("the paired key proves possession")
            .accept()
            .await
            .expect("accept")
    };
    let (dialled, admitted): (_, Connection<I::Suite>) = tokio::join!(dial, ceremony);
    let dialled = dialled.expect("the paired dial completed");
    assert_eq!(
        window.dhs.get(),
        4,
        "{label}: §6.1 admission is the ordinary four DH"
    );

    let inits = packets_of(tap, PKT_HANDSHAKE_INIT);
    let resps = packets_of(tap, PKT_HANDSHAKE_RESP);
    assert_eq!(inits.len(), 1, "{label}: fixture: one initiation");
    assert_eq!(resps.len(), 1, "{label}: fixture: one response");
    assert_eq!(
        inits[0].bytes.len(),
        w.init,
        "{label}: §2.2 the psk token adds no bytes"
    );
    assert_eq!(
        resps[0].bytes.len(),
        w.resp,
        "{label}: §2.2 the psk token adds no bytes"
    );

    let want = payload(PAYLOAD_LEN);
    let (mut tx, mut rx) = tokio::time::timeout(PATIENCE, dialled.open_bi())
        .await
        .expect("open_bi resolved")
        .expect("open_bi")
        .split();
    write_all(&mut tx, &want, "device->window").await;
    let (mut etx, mut erx) = tokio::time::timeout(PATIENCE, admitted.accept_bi())
        .await
        .expect("accept_bi resolved")
        .expect("accept_bi")
        .split();
    read_exact_eq(&mut erx, &want, "device->window").await;
    write_all(&mut etx, &want, "window->device").await;
    read_exact_eq(&mut rx, &want, "window->device").await;
    assert!(dialled.is_established() && admitted.is_established());
}

/// A dialler holding the wrong key is refused with
/// [`AuthError::HandshakeFailed`] at §6.1's ordinary 2 DH, and the window
/// never sends a HandshakeResp. A build that accepted the PSK argument and
/// ignored it is plain IK under another name: it establishes here.
async fn psk_refuses_wrong_key<I>(tap: &Tap, uninvited: Node<I>, window: Node<I>, label: &str)
where
    I: Identity + 'static,
    I::Suite: Handshake<Psk = Psk>,
{
    let _dial = uninvited
        .ep
        .connect_with(window.addr, window.pk.clone(), wrong_key())
        .expect("the dial is minted");
    let intro = tokio::time::timeout(PATIENCE, window.ep.accept())
        .await
        .expect("an initiation arrived")
        .expect("the accept queue is open");
    let claimed = intro.read_identity().await.expect("read_identity");
    assert!(
        claimed.claimed_static().as_ref() == uninvited.pk.as_ref(),
        "{label}: the uninvited dialler still names itself at one `es`"
    );
    assert_eq!(window.dhs.get(), 1, "{label}: one `es`");

    let outcome = claimed.authenticate_with(paired_key()).await;
    assert!(
        matches!(outcome, Err(AuthError::HandshakeFailed)),
        "{label}: a wrong PSK must fail the handshake, got {outcome:?}"
    );
    assert_eq!(
        window.dhs.get(),
        2,
        "{label}: the refusal costs §6.1's ordinary 2 DH — no more, and no less"
    );
    settle().await;
    assert!(
        packets_of(tap, PKT_HANDSHAKE_RESP).is_empty(),
        "{label}: the window answered a dialler holding the wrong key"
    );
}

macro_rules! psk_story {
    ($pairs:ident, $refuses:ident, $S:ty, pk = $pk:literal, init = $init:literal, resp = $resp:literal, sec1 = $sec1:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $pairs() {
            local(async {
                let net = Network::seeded(0x22C0_0005);
                let tap = net.tap();
                let device: Node<CountingIdentity<$S>> = node!($S, net, 0x11, addr(1, 7001));
                let window: Node<CountingIdentity<$S>> = node!($S, net, 0x22, addr(2, 7002));
                let w = WireShape {
                    pk: $pk,
                    init: $init,
                    resp: $resp,
                    sec1: $sec1,
                };
                psk_pairs(&tap, device, window, w, stringify!($S)).await;
            })
            .await;
        }

        #[tokio::test(start_paused = true)]
        async fn $refuses() {
            local(async {
                let net = Network::seeded(0x22C0_0006);
                let tap = net.tap();
                let uninvited: Node<CountingIdentity<$S>> = node!($S, net, 0x33, addr(3, 7003));
                let window: Node<CountingIdentity<$S>> = node!($S, net, 0x22, addr(2, 7002));
                psk_refuses_wrong_key(&tap, uninvited, window, stringify!($S)).await;
            })
            .await;
        }
    };
}

psk_story!(
    x448_pairing_with_the_shared_key_establishes,
    x448_pairing_with_a_wrong_key_is_refused_at_two_dh,
    X448Pairing,
    pk = 56,
    init = 178,
    resp = 98,
    sec1 = false
);
psk_story!(
    p256_pairing_with_the_shared_key_establishes,
    p256_pairing_with_a_wrong_key_is_refused_at_two_dh,
    P256Pairing,
    pk = 65,
    init = 196,
    resp = 107,
    sec1 = true
);
