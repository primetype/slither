//! **S22 over the new curves — X25519, X448, P-384 and P-521 beside the
//! reference P-256 — driven end to end on the paused clock.**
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
//! and the public API at base `b8e17e5` (built with the temporary
//! local-hiss patch, which changes no slither source) — blind to the
//! implementation. At
//! that base `testutil::CountingIdentity` is P-256-only, so the non-P-256
//! instantiations compile only once the implementation lands; every story
//! body here also has a P-256 instantiation, which ran green at the base.
//!
//! The X25519 instantiations were added later by a second blind test
//! author, from the X25519 slice's contract (C2/C7) at base `0b23af1`, where
//! `SoftwareCurve` is not implemented for X25519: they compile only once the
//! implementation lands. They reuse the story bodies above unchanged.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use hiss::psk::Psk;
use slither::config::Config;
use slither::error::{AuthError, ConnectError, IntroError};
use slither::identity::{Identity, PublicKeyOf};
use slither::packet::{Channel, Handshake, ReferenceSuite};
use slither::shell::{Connection, Endpoint, RecvStream, SendStream};
use slither::testutil::{CountingIdentity, DhCounter, Network, Spied, Tap, local, settle};

// ══════════════════════════════════════════════════════════════════════
// The suites — one macro invocation per module
// ══════════════════════════════════════════════════════════════════════

mod x25519 {
    slither::channel! {
        /// `X25519 / ChaChaPoly / Blake2b`.
        pub X25519Suite<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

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

mod x25519_pairing {
    slither::channel_psk! {
        /// `IKpsk1` over `X25519 / ChaChaPoly / Blake2b`.
        pub X25519Pairing<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p256_pairing {
    slither::channel_psk! {
        /// `IKpsk1` over the reference triple — the control instantiation
        /// of the same story body.
        pub P256Pairing<hiss::noise::P256, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p521_pairing {
    slither::channel_psk! {
        /// `IKpsk1` over `P521 / ChaChaPoly / Blake2b` — the pairing story on
        /// a NIST curve other than the reference.
        pub P521Pairing<hiss::noise::P521, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

mod p384_aes {
    slither::channel! {
        /// `P384 / AesGcm / Sha512` — the other cipher and the other hash on
        /// a new curve.
        pub P384AesSha512<hiss::noise::P384, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

use p256_pairing::P256Pairing;
use p384::P384Suite;
use p384_aes::P384AesSha512;
use p521::P521Suite;
use p521_pairing::P521Pairing;
use x448::X448Suite;
use x448_pairing::X448Pairing;
use x25519::X25519Suite;
use x25519_pairing::X25519Pairing;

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
    slither::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    assert_eq!(a.pk.as_ref().len(), w.pk, "{label}: §2.4 canonical length");
    if w.sec1 {
        assert_eq!(a.pk.as_ref()[0], 0x04, "{label}: §2.4 SEC1 uncompressed");
    }
    assert_ne!(
        a.pk.as_ref(),
        b.pk.as_ref(),
        "{label}: fixture: the two nodes were seeded apart and must hold different \
         statics — one key on both sides is a self-dial, not a handshake"
    );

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
    x25519_establishes_prices_the_ladder_and_carries_traffic,
    X25519Suite,
    pk = 32,
    init = 130,
    resp = 74,
    sec1 = false
);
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
/// | A packet that reaches the queue past **both** pre-DH gates — the length gate **or** mac1 must drop it | `accept()` resolving at any point in the 90 s (the `select!` arm) |
/// | A responder that answers what it cannot read — a reflector | the zero-datagram count from the responder |
/// | Any DH spent on a cross-curve packet | `dhs == 0`, an equality over the whole run |
/// | A dial that "succeeds" or errors with something other than giving up | `ConnectError::TimedOut` at `HANDSHAKE_GIVEUP` |
/// | **The vacuous run** — nothing arrived, which satisfies every negative assertion for free | the 15..=20 initiations measured on the tap, every one addressed to the responder at the initiator's literal length |
/// | An identity whose `open()` replays one ephemeral (a cloned RNG) — §5.5 requires a fresh ephemeral per retransmit | every initiation's ephemeral is distinct |
/// | **A responder that never reads its socket** — the tap records *sends*, not arrivals, so the count above cannot see it | the positive control: a same-suite third node dials the same responder afterwards and its `Intro` surfaces, at 0 DH |
///
/// **What this story does not isolate: the length gate.** The decoy is a
/// key of the *initiator's* curve, so the initiation's mac1 is keyed for the
/// decoy, not for the responder: a responder with no length gate at all
/// still drops every one of these packets at mac1 (a mutation run confirmed
/// it — the `select!` arm stays silent). That is §2.2's *"at the length gate
/// or at mac1"*, and it is what this story asserts. The tests that isolate
/// the exact gate are `tests/spec_curves.rs`' `cross_curve_length_gate!`
/// instantiations, which re-key mac1 for the responder's real static so
/// that only the length is left to drop the packet.
async fn fails_closed<IA, IB>(
    tap: &Tap,
    a: Node<IA>,
    decoy: PublicKeyOf<IA>,
    // The responder, and the positive control's dialler over its suite.
    (b, control): (Node<IB>, Node<IB>),
    a_shape: WireShape,
    b_init: usize,
    label: &str,
) where
    IA: Identity + 'static,
    IA::Suite: Handshake<Psk = ()>,
    IB: Identity + 'static,
    IB::Suite: Handshake<Psk = ()>,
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

    // ── positive control: the responder was reading its socket ─────────
    // A node over the RESPONDER's suite dials the same responder. Its
    // initiation passes both pre-DH gates, so the `Intro` must surface —
    // at 0 DH, which also says the 0 above was not a counter that never
    // moves. A responder that never read its socket fails here.
    let _control_dial = control
        .ep
        .connect(b.addr, b.pk.clone())
        .expect("connect() on a NONE static is Ok");
    let intro = tokio::time::timeout(PATIENCE, b.ep.accept())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{label}: positive control: a same-suite initiation never reached the \
                 responder's queue within {PATIENCE:?} — the negative assertions above \
                 measured a responder that was not listening"
            )
        })
        .expect("§16.2: accept() yields None only when the endpoint is closed");
    assert_eq!(
        intro.source(),
        control.addr,
        "{label}: positive control: not the control node's introduction"
    );
    assert_eq!(
        b.dhs.get(),
        0,
        "{label}: positive control: §6.1 stage 0 — the Intro itself is 0 DH"
    );
    let claimed = intro
        .read_identity()
        .await
        .expect("positive control: a same-suite msg1 is readable");
    assert!(
        claimed.claimed_static().as_ref() == control.pk.as_ref(),
        "{label}: positive control: the claimed static is the control node's"
    );
    assert_eq!(
        b.dhs.get(),
        1,
        "{label}: positive control: the counter is live — one `es`"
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
                let control: Node<CountingIdentity<$B>> = node!($B, net, 0xC4, addr(3, 4003));
                let shape = WireShape {
                    pk: $pk,
                    init: $init,
                    resp: 0,
                    sec1: $sec1,
                };
                let label = concat!(stringify!($A), " -> ", stringify!($B));
                fails_closed(&tap, a, decoy_pk, (b, control), shape, $b_init, label).await;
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
fails_closed!(
    x25519_dialling_x448_fails_closed,
    X25519Suite,
    pk = 32,
    init = 130,
    sec1 = false,
    X448Suite,
    b_init = 178
);
fails_closed!(
    x448_dialling_x25519_fails_closed,
    X448Suite,
    pk = 56,
    init = 178,
    sec1 = false,
    X25519Suite,
    b_init = 130
);
fails_closed!(
    x25519_dialling_p256_fails_closed,
    X25519Suite,
    pk = 32,
    init = 130,
    sec1 = false,
    ReferenceSuite,
    b_init = 196
);
fails_closed!(
    p256_dialling_x25519_fails_closed,
    ReferenceSuite,
    pk = 65,
    init = 196,
    sec1 = true,
    X25519Suite,
    b_init = 130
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
    slither::identity::CurveOf<I>: hiss::curve::DhCurve,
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
    slither::identity::CurveOf<I>: hiss::curve::DhCurve,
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
/// §2.2, over X25519: the psk token moves no wire byte, so the sizes are
/// the X25519 IK suite's (32 / 108 / 48 / 130 / 74) and only the name
/// changes.
#[test]
fn x25519_pairing_suite_renames_the_protocol_and_moves_no_wire_byte() {
    assert_eq!(
        <X25519Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(<X25519Pairing as Channel>::STATIC_PUBLIC_LEN, 32);
    assert_eq!(<X25519Pairing as Channel>::MSG1_LEN, 108);
    assert_eq!(<X25519Pairing as Channel>::MSG2_LEN, 48);
    assert_eq!(<X25519Pairing as Channel>::INIT_PACKET_LEN, 130);
    assert_eq!(<X25519Pairing as Channel>::RESP_PACKET_LEN, 74);
    assert_ne!(
        <X25519Pairing as Channel>::PROTOCOL_NAME,
        <X25519Suite as Channel>::PROTOCOL_NAME
    );
}

psk_story!(
    x25519_pairing_with_the_shared_key_establishes,
    x25519_pairing_with_a_wrong_key_is_refused_at_two_dh,
    X25519Pairing,
    pk = 32,
    init = 130,
    resp = 74,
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

/// §2.2 on P-521: the psk token puts no bytes on the wire, so the sizes are
/// P-521's IK sizes; only the protocol name differs.
#[test]
fn p521_pairing_suite_renames_the_protocol_and_moves_no_wire_byte() {
    assert_eq!(
        <P521Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_P521_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(<P521Pairing as Channel>::STATIC_PUBLIC_LEN, 133);
    assert_eq!(<P521Pairing as Channel>::MSG1_LEN, 310);
    assert_eq!(<P521Pairing as Channel>::MSG2_LEN, 149);
    assert_eq!(<P521Pairing as Channel>::INIT_PACKET_LEN, 332);
    assert_eq!(<P521Pairing as Channel>::RESP_PACKET_LEN, 175);
}

psk_story!(
    p521_pairing_with_the_shared_key_establishes,
    p521_pairing_with_a_wrong_key_is_refused_at_two_dh,
    P521Pairing,
    pk = 133,
    init = 332,
    resp = 175,
    sec1 = true
);

// ══════════════════════════════════════════════════════════════════════
// B. 6 — the other cipher and the other hash on a new curve
// ══════════════════════════════════════════════════════════════════════

/// `P384 / AesGcm / Sha512`: the protocol name the build produces, and the
/// six §2.3 sizes — which depend on the curve alone (`TAG` = 16 for both
/// AEADs, ruling 68; the hash moves no wire byte).
#[test]
fn p384_aes_sha512_suite_name_and_sizes_are_pinned() {
    assert_eq!(
        <P384AesSha512 as Channel>::PROTOCOL_NAME,
        "Noise_IK_P384_AESGCM_SHA512"
    );
    assert_eq!(<P384AesSha512 as Channel>::STATIC_PUBLIC_LEN, 97);
    assert_eq!(<P384AesSha512 as Channel>::AEAD_TAG_LEN, 16);
    assert_eq!(<P384AesSha512 as Channel>::MSG1_LEN, 238);
    assert_eq!(<P384AesSha512 as Channel>::MSG2_LEN, 113);
    assert_eq!(<P384AesSha512 as Channel>::INIT_PACKET_LEN, 260);
    assert_eq!(<P384AesSha512 as Channel>::RESP_PACKET_LEN, 139);
}

establishes!(
    p384_aes_sha512_establishes_prices_the_ladder_and_carries_traffic,
    P384AesSha512,
    pk = 97,
    init = 260,
    resp = 139,
    sec1 = true
);

/// **A same-curve mismatch on P-384: `AesGcm / Sha512` dialling
/// `ChaChaPoly / Blake2b`.** Modelled on `tests/story_suite.rs`' P-256 AES
/// sibling test. Same curve, so the initiation has the responder's length
/// (260) and §4.1's mac1 key carries no suite: both pre-DH gates pass, the
/// `Intro` surfaces at 0 DH, and the mismatch dies at msg1's first AEAD
/// open, which `read_identity()` reports as `Malformed` at exactly 1 DH
/// (the `es` paid before the open). Across the whole 90 s give-up window
/// the dial resolves `TimedOut`, the responder sends nothing, and its spend
/// stays at 1: one probe, one `es`.
///
/// Broken builds: an AEAD/hash binding loose enough to open a sibling's
/// msg1 (`read_identity()` answers `Ok`); a suite-aware length gate or mac1
/// (no `Intro`); an eager read (0 DH at `Intro` fails); a per-arrival spend
/// (the final equality climbs with the 15–20 arrivals); a responder that
/// answers (the zero-datagram count).
#[tokio::test(start_paused = true)]
async fn p384_aes_sha512_initiation_dies_at_a_chacha_blake2b_responders_probe() {
    local(async {
        let net = Network::seeded(0x22C0_0007);
        let tap = net.tap();
        let aes: Node<CountingIdentity<P384AesSha512>> =
            node!(P384AesSha512, net, 0xA6, addr(1, 4101));
        let chacha: Node<CountingIdentity<P384Suite>> = node!(P384Suite, net, 0xC6, addr(2, 4102));

        let dialling = aes
            .ep
            .connect(chacha.addr, chacha.pk)
            .expect("connect() on a NONE static is Ok");
        settle().await;

        let intro = tokio::time::timeout(PATIENCE, chacha.ep.accept())
            .await
            .expect(
                "§2.2: a same-curve sibling's initiation passes the length gate and mac1 \
                 and must reach the staged queue",
            )
            .expect("§16.2: accept() yields None only when the endpoint is closed");
        assert_eq!(intro.source(), aes.addr);
        let inits = packets_of(&tap, PKT_HANDSHAKE_INIT);
        assert!(!inits.is_empty(), "fixture: no HandshakeInit on the fabric");
        for init in &inits {
            assert_eq!(init.bytes.len(), 260, "§2.3: P-384's INIT_PACKET_LEN");
        }
        assert_eq!(chacha.dhs.get(), 0, "§6.9: an unprobed Intro is 0 DH");

        let verdict = tokio::time::timeout(PATIENCE, intro.read_identity())
            .await
            .expect("read_identity resolved")
            .map_err(|e| e.into_error());
        assert!(
            matches!(verdict, Err(IntroError::Malformed)),
            "§2.2: a same-curve sibling's msg1 dies at the first AEAD open, reported \
             `Malformed`; got {:?}",
            verdict.as_ref().map(|_| "Ok(claimed)")
        );
        assert_eq!(
            chacha.dhs.get(),
            1,
            "§6.9: the probe costs exactly its `es`"
        );

        let outcome = tokio::time::timeout(GIVEUP + SHELL_LATENESS_BOUND, dialling)
            .await
            .expect("§5.5 step 6: the dial had not resolved by HANDSHAKE_GIVEUP + lateness");
        assert!(
            matches!(outcome, Err(ConnectError::TimedOut)),
            "§5.5 step 6 / §2.2: a mismatched-suite dial gives up with TimedOut. \
             Got {outcome:?}"
        );
        let ladder = packets_of(&tap, PKT_HANDSHAKE_INIT).len();
        assert!(
            (15..=20).contains(&ladder),
            "fixture: 15-20 initiations across HANDSHAKE_GIVEUP; observed {ladder}"
        );
        assert!(
            sent_by(&tap, chacha.addr).is_empty(),
            "§2.2: a mismatched-suite packet dies silently"
        );
        assert_eq!(
            chacha.dhs.get(),
            1,
            "§6.9: one probe, one `es` — {ladder} arrivals, one probe"
        );
        let probe = chacha.ep.connect(aes.addr, aes.pk);
        assert!(
            probe.is_ok(),
            "§2.2: nothing installs — got {:?}",
            probe.err()
        );
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// B. 7 — simultaneous open on a new curve (§6.6–§6.7, S4)
// ══════════════════════════════════════════════════════════════════════

/// Two nodes `connect()` to each other with no `.await` between the calls,
/// so both pendings exist before either initiation is on the wire (ruling
/// 90: the pending is minted synchronously), and each meets the other's
/// msg1 with a pending of its own. Modelled on `tests/story_mobility.rs`'
/// S4 story.
///
/// §6.7: *"the peer with the lexicographically smaller static public key is
/// the winning initiator"*, compared over §2.4's canonical encoding as
/// unsigned octet strings. The loser writes msg2 and installs as responder
/// (§6.6), so the direction is asserted twice: **the only HandshakeResp on
/// the wire comes from the larger static's address**, and a stream the
/// smaller side opens carries the connection initiator's parity (§9.1)
/// while one the larger side opens does not.
///
/// Run with both call orders (`first_is_a`), because a build that lets
/// "whoever called `connect()` first" win passes under one of them.
///
/// Broken builds: a comparison run the wrong way round (the RESP source and
/// both parity assertions invert); two half-connections (differing
/// `SessionId`s, equal parities); mutually dark (the dials never resolve);
/// the crossing initiation leaking to the application (`accept()`
/// resolves); session keys that disagree (the stream and datagram round
/// trips).
async fn simultaneous_open<I>(tap: &Tap, a: Node<I>, b: Node<I>, first_is_a: bool, label: &str)
where
    I: Identity + 'static,
    I::Suite: Handshake<Psk = ()>,
{
    assert_ne!(
        a.pk.as_ref(),
        b.pk.as_ref(),
        "{label}: fixture: distinct statics"
    );
    let (da, db) = if first_is_a {
        let da = a.ep.connect(b.addr, b.pk.clone()).expect("a dials b");
        let db = b.ep.connect(a.addr, a.pk.clone()).expect("b dials a");
        (da, db)
    } else {
        let db = b.ep.connect(a.addr, a.pk.clone()).expect("b dials a");
        let da = a.ep.connect(b.addr, b.pk.clone()).expect("a dials b");
        (da, db)
    };
    let (ra, rb) = tokio::join!(
        tokio::time::timeout(PATIENCE, da),
        tokio::time::timeout(PATIENCE, db)
    );
    let ca = ra
        .expect("§6.6: a's dial resolved")
        .expect("§6.6/§6.7: both dials resolve Ok");
    let cb = rb
        .expect("§6.6: b's dial resolved")
        .expect("§6.6/§6.7: both dials resolve Ok");

    // §6.7's ordering, computed here from the canonical octets.
    let a_smaller = a.pk.as_ref() < b.pk.as_ref();
    let (small, large, small_addr, large_addr) = if a_smaller {
        (&ca, &cb, a.addr, b.addr)
    } else {
        (&cb, &ca, b.addr, a.addr)
    };

    // Exactly one connection: one session, one msg2, written by the loser.
    assert_eq!(
        ca.session_id(),
        cb.session_id(),
        "{label}: two half-connections — the sides hold different sessions"
    );
    let resps = packets_of(tap, PKT_HANDSHAKE_RESP);
    assert_eq!(
        resps.len(),
        1,
        "{label}: §6.6: exactly one msg2 — the tie-break loser's"
    );
    assert_eq!(
        resps[0].src, large_addr,
        "{label}: §6.7: the LARGER static loses and writes msg2; the smaller \
         ({small_addr}) is the winning initiator"
    );
    for (side, ep) in [("a", &a.ep), ("b", &b.ep)] {
        assert!(
            tokio::time::timeout(PATIENCE, ep.accept()).await.is_err(),
            "{label}: §6.6: the crossing initiation reached {side}'s application"
        );
    }
    assert!(ca.remote_static().as_ref() == b.pk.as_ref());
    assert!(cb.remote_static().as_ref() == a.pk.as_ref());

    // Stream parity: the smaller static is the connection initiator (§9.1).
    for (opener, peer, opener_is_small) in [(small, large, true), (large, small, false)] {
        let bi = tokio::time::timeout(PATIENCE, opener.open_bi())
            .await
            .expect("open_bi resolved")
            .expect("open_bi");
        let id = bi.id().expect("an opened stream has an id");
        assert_eq!(
            id.initiated_by_connection_initiator(),
            opener_is_small,
            "{label}: §6.7/§9.1: stream parity says the {} static is the initiator",
            if opener_is_small { "smaller" } else { "larger" }
        );
        let (mut tx, _rx) = bi.split();
        write_all(&mut tx, b"\x5a", label).await;
        let pbi = tokio::time::timeout(PATIENCE, peer.accept_bi())
            .await
            .expect("accept_bi resolved")
            .expect("accept_bi");
        assert_eq!(
            pbi.id(),
            Some(id),
            "{label}: one stream, one id on both ends"
        );
        let (_ptx, mut prx) = pbi.split();
        read_exact_eq(&mut prx, b"\x5a", label).await;
    }

    // A datagram round trip.
    ca.send_datagram(b"ping").expect("send_datagram a->b");
    let got = tokio::time::timeout(PATIENCE, cb.recv_datagram())
        .await
        .expect("recv_datagram resolved")
        .expect("b's connection is live");
    assert_eq!(got, b"ping");
    cb.send_datagram(b"pong").expect("send_datagram b->a");
    let got = tokio::time::timeout(PATIENCE, ca.recv_datagram())
        .await
        .expect("recv_datagram resolved")
        .expect("a's connection is live");
    assert_eq!(got, b"pong");
}

macro_rules! simultaneous_open {
    ($name:ident, $S:ty) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            local(async {
                for first_is_a in [true, false] {
                    let net = Network::seeded(0x22C0_0008);
                    let tap = net.tap();
                    let a: Node<CountingIdentity<$S>> = node!($S, net, 0xA8, addr(1, 4201));
                    let b: Node<CountingIdentity<$S>> = node!($S, net, 0xB8, addr(2, 4202));
                    let label = format!("{} first_is_a={first_is_a}", stringify!($S));
                    simultaneous_open(&tap, a, b, first_is_a, &label).await;
                }
            })
            .await;
        }
    };
}

simultaneous_open!(
    x448_simultaneous_open_converges_on_one_connection,
    X448Suite
);
simultaneous_open!(
    p521_simultaneous_open_converges_on_one_connection,
    P521Suite
);
simultaneous_open!(
    x25519_simultaneous_open_converges_on_one_connection,
    X25519Suite
);

// ══════════════════════════════════════════════════════════════════════
// Ruling 306 — the prelude carries all five hashes, and no suite
// ══════════════════════════════════════════════════════════════════════
//
// Ruling 306: `slither::prelude` exports `Blake2s`, `Sha256`, `Sha384` and
// `Sha512` beside `Blake2b`, so the one `use slither::prelude::*;` line
// names every parameter a `channel!` / `channel_psk!` invocation can take
// at hiss 0.5.4 (five curves, two ciphers, five hashes). Nothing else is
// added; no suite or handshake type is pre-declared or exported, and
// `slither::packet::ReferenceSuite` stays out of the prelude. Written from
// the ruling's text, before the export exists (working rule 6).
//
// **A missing hash is a COMPILE failure of this whole file, and that is
// the pin.** Each `prelude_<hash>` module below imports its suite
// parameters through `use slither::prelude::*;` and nothing else, and
// `prelude_hashes_are_hiss_own_types` names each hash by its full
// `slither::prelude::` path: if any of the five is not exported, the name
// does not resolve and no test in `story_curves` builds. Before ruling 306
// is implemented this file is red for exactly that reason.
//
// What the broken preludes do (working rule 9), and which assertion
// separates each from the ruled one:
//
// - **A hash missing** → unresolved name, compile error (above).
// - **A hash aliased to another** (`pub use hiss::noise::Sha512 as Sha384;`)
//   → compiles, but the suite's protocol name follows the hash's *type*
//   (`Hash::NAME`), so `..._SHA384` reads `..._SHA512` and the literal
//   assertion turns red; the `TypeId` equality with hiss's own item and
//   the pairwise-distinct check turn red too; and the two-glob module
//   (`use hiss::noise::*;` beside the prelude) stops compiling, since two
//   globs supplying *different* items under one name is an ambiguity at
//   the point of use.
// - **A suite or handshake type added** under the names slither already
//   has (`ReferenceSuite`, the `IK` its `channel!` stamps in
//   `slither::packet::suite`, or an `IKpsk1`) → `prelude_exports_no_suite_
//   or_handshake_name` stops compiling: a local glob supplying its own
//   type under each of those names becomes ambiguous against the
//   prelude's. This is the strongest positive pin available without
//   `compile_fail`, and it is **name-bounded**: a suite exported under a
//   name not listed here (say `P384AesSha512`) passes it. The general
//   "no suite in the prelude" claim has no positive form in Rust — a
//   module's exports cannot be enumerated — so it is the doctest's, not
//   this file's.
// - Note what does **not** separate anything: a local declaration
//   shadowing a glob compiles whether or not the glob has the name, and
//   so does an explicit `use` beside a glob. The compatibility module
//   (`prelude_beside_explicit_hiss_import`) therefore pins the *ruling's
//   compatibility claim* (it compiles, and names the same type), not the
//   export — the export is pinned by the modules above it.

/// `BLAKE2s` over X25519 and ChaChaPoly.
mod prelude_blake2s {
    use slither::prelude::*;
    slither::channel! {
        pub Blake2sSuite<X25519, ChaChaPoly, Blake2s>;
    }
}

/// `SHA256` over P-256 and AES-GCM.
mod prelude_sha256 {
    use slither::prelude::*;
    slither::channel! {
        pub Sha256Suite<P256, AesGcm, Sha256>;
    }
}

/// `SHA384` over P-384 and AES-GCM — the CNSA-shaped pair.
mod prelude_sha384 {
    use slither::prelude::*;
    slither::channel! {
        pub Sha384Suite<P384, AesGcm, Sha384>;
    }
}

/// `SHA512` over X448 and ChaChaPoly.
mod prelude_sha512 {
    use slither::prelude::*;
    slither::channel! {
        pub Sha512Suite<X448, ChaChaPoly, Sha512>;
    }
}

/// `BLAKE2b` (exported before ruling 306) over P-521 and AES-GCM — the
/// fifth hash, so all five go through the one import line.
mod prelude_blake2b {
    use slither::prelude::*;
    slither::channel! {
        pub Blake2bSuite<P521, AesGcm, Blake2b>;
    }
}

/// `channel_psk!` over `SHA384`, X25519 and AES-GCM.
mod prelude_sha384_psk {
    use slither::prelude::*;
    slither::channel_psk! {
        pub Sha384Pairing<X25519, AesGcm, Sha384>;
    }
}

/// `channel_psk!` over `BLAKE2s`, P-256 and ChaChaPoly.
mod prelude_blake2s_psk {
    use slither::prelude::*;
    slither::channel_psk! {
        pub Blake2sPairing<P256, ChaChaPoly, Blake2s>;
    }
}

/// `channel_psk!` over `SHA256`, P-521 and ChaChaPoly.
mod prelude_sha256_psk {
    use slither::prelude::*;
    slither::channel_psk! {
        pub Sha256Pairing<P521, ChaChaPoly, Sha256>;
    }
}

/// `channel_psk!` over `SHA512`, P-384 and AES-GCM — the pair bubble uses,
/// on the pairing pattern.
mod prelude_sha512_psk {
    use slither::prelude::*;
    slither::channel_psk! {
        pub Sha512Pairing<P384, AesGcm, Sha512>;
    }
}

/// What consumers wrote before ruling 306: the prelude glob beside an
/// explicit `hiss::noise` import of a hash the prelude now also carries.
/// The ruling says this keeps compiling (the same item by two paths is not
/// a conflict) and names the same type.
mod prelude_beside_explicit_hiss_import {
    use hiss::noise::Sha512;
    use slither::prelude::*;
    slither::channel! {
        pub CompatSuite<P256, ChaChaPoly, Sha512>;
    }

    pub fn sha512() -> std::any::TypeId {
        std::any::TypeId::of::<Sha512>()
    }
}

/// Both globs at once. Every hash name below is supplied by *both* globs
/// after ruling 306; that compiles only because each is the same item. A
/// prelude exporting a different type under any of these names makes the
/// name ambiguous here, a compile error.
mod prelude_and_hiss_globs {
    use hiss::noise::*;
    use slither::prelude::*;
    slither::channel! {
        pub TwoGlobSuite<P256, ChaChaPoly, Sha256>;
    }

    pub fn hashes() -> [std::any::TypeId; 5] {
        [
            std::any::TypeId::of::<Blake2b>(),
            std::any::TypeId::of::<Blake2s>(),
            std::any::TypeId::of::<Sha256>(),
            std::any::TypeId::of::<Sha384>(),
            std::any::TypeId::of::<Sha512>(),
        ]
    }

    /// One name only each glob has, so neither glob is an unused import
    /// whichever one rustc credits with the names they share (before
    /// ruling 306, `hiss::noise::*` alone supplied every suite parameter
    /// here and the prelude glob was flagged unused).
    pub fn each_glob_in_use() -> [std::any::TypeId; 2] {
        [
            std::any::TypeId::of::<Config>(),
            std::any::TypeId::of::<HandshakeError>(),
        ]
    }
}

/// Types of this test's own under the suite and handshake names slither
/// already has, glob-imported beside the prelude below.
mod own_suite_names {
    pub enum ReferenceSuite {}
    pub enum IK {}
    pub enum IKpsk1 {}
}

/// Ruling 306: no suite or handshake type is exported from the prelude.
/// Naming each of these three resolves to `own_suite_names`' type only if
/// the prelude glob has no item of that name in the type namespace; if it
/// had one, two globs would supply different items and the use would be
/// ambiguous (a compile error).
mod prelude_exports_no_suite_or_handshake_name {
    use super::own_suite_names::*;
    use slither::prelude::*;

    pub fn names() -> [std::any::TypeId; 3] {
        [
            std::any::TypeId::of::<ReferenceSuite>(),
            std::any::TypeId::of::<IK>(),
            std::any::TypeId::of::<IKpsk1>(),
        ]
    }

    /// The prelude glob is in use here, so it is not an unused import:
    /// `Config` is a prelude item.
    pub fn prelude_in_scope() -> std::any::TypeId {
        std::any::TypeId::of::<Config>()
    }
}

/// Ruling 306, through the one import line: each hash names its suite's
/// protocol, and the name follows the hash's *type* (`Hash::NAME`), so a
/// prelude exporting the wrong type under a right name reads wrong here.
/// Five hashes, five curves, both ciphers, both patterns.
#[test]
fn prelude_suites_over_every_hash_name_their_protocol() {
    assert_eq!(
        <prelude_blake2s::Blake2sSuite as Channel>::PROTOCOL_NAME,
        "Noise_IK_25519_ChaChaPoly_BLAKE2s"
    );
    assert_eq!(
        <prelude_sha256::Sha256Suite as Channel>::PROTOCOL_NAME,
        "Noise_IK_P256_AESGCM_SHA256"
    );
    assert_eq!(
        <prelude_sha384::Sha384Suite as Channel>::PROTOCOL_NAME,
        "Noise_IK_P384_AESGCM_SHA384"
    );
    assert_eq!(
        <prelude_sha512::Sha512Suite as Channel>::PROTOCOL_NAME,
        "Noise_IK_448_ChaChaPoly_SHA512"
    );
    assert_eq!(
        <prelude_blake2b::Blake2bSuite as Channel>::PROTOCOL_NAME,
        "Noise_IK_P521_AESGCM_BLAKE2b"
    );
    assert_eq!(
        <prelude_sha384_psk::Sha384Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_25519_AESGCM_SHA384"
    );
    assert_eq!(
        <prelude_blake2s_psk::Blake2sPairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_P256_ChaChaPoly_BLAKE2s"
    );
    assert_eq!(
        <prelude_sha256_psk::Sha256Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_P521_ChaChaPoly_SHA256"
    );
    assert_eq!(
        <prelude_sha512_psk::Sha512Pairing as Channel>::PROTOCOL_NAME,
        "Noise_IKpsk1_P384_AESGCM_SHA512"
    );
}

/// Ruling 306: each of the five is hiss's own item re-exported, not a
/// slither type and not a sibling under a borrowed name; and the five are
/// five distinct types. A hash missing from the prelude fails to resolve
/// here (compile error); one aliased to another fails both assertions.
#[test]
fn prelude_hashes_are_hiss_own_types() {
    use std::any::TypeId;
    let prelude = [
        TypeId::of::<slither::prelude::Blake2b>(),
        TypeId::of::<slither::prelude::Blake2s>(),
        TypeId::of::<slither::prelude::Sha256>(),
        TypeId::of::<slither::prelude::Sha384>(),
        TypeId::of::<slither::prelude::Sha512>(),
    ];
    let hiss = [
        TypeId::of::<hiss::noise::Blake2b>(),
        TypeId::of::<hiss::noise::Blake2s>(),
        TypeId::of::<hiss::noise::Sha256>(),
        TypeId::of::<hiss::noise::Sha384>(),
        TypeId::of::<hiss::noise::Sha512>(),
    ];
    assert_eq!(prelude, hiss, "Blake2b, Blake2s, Sha256, Sha384, Sha512");
    let distinct: HashSet<TypeId> = prelude.into_iter().collect();
    assert_eq!(distinct.len(), 5, "the five hashes are five types");
}

/// Ruling 306's compatibility claim: pre-ruling consumer code — the
/// prelude glob plus an explicit `use hiss::noise::Sha512;` — still
/// compiles (the module above), names the prelude's own `Sha512`, and its
/// suite is the SHA-512 suite.
#[test]
fn prelude_beside_explicit_hiss_import_names_the_same_type() {
    assert_eq!(
        prelude_beside_explicit_hiss_import::sha512(),
        std::any::TypeId::of::<slither::prelude::Sha512>()
    );
    assert_eq!(
        <prelude_beside_explicit_hiss_import::CompatSuite as Channel>::PROTOCOL_NAME,
        "Noise_IK_P256_ChaChaPoly_SHA512"
    );
}

/// Ruling 306: `use slither::prelude::*;` beside `use hiss::noise::*;`
/// compiles while naming every hash (the module above), and what each
/// name resolves to is hiss's item.
#[test]
fn prelude_and_hiss_globs_agree_on_every_hash() {
    use std::any::TypeId;
    assert_eq!(
        prelude_and_hiss_globs::hashes(),
        [
            TypeId::of::<hiss::noise::Blake2b>(),
            TypeId::of::<hiss::noise::Blake2s>(),
            TypeId::of::<hiss::noise::Sha256>(),
            TypeId::of::<hiss::noise::Sha384>(),
            TypeId::of::<hiss::noise::Sha512>(),
        ]
    );
    assert_eq!(
        <prelude_and_hiss_globs::TwoGlobSuite as Channel>::PROTOCOL_NAME,
        "Noise_IK_P256_ChaChaPoly_SHA256"
    );
    assert_eq!(
        prelude_and_hiss_globs::each_glob_in_use(),
        [
            TypeId::of::<slither::config::Config>(),
            TypeId::of::<hiss::noise::HandshakeError>(),
        ]
    );
}

/// Ruling 306: the prelude exports no `ReferenceSuite`, `IK` or `IKpsk1`
/// (the module above compiles only then); each name resolved to this
/// test's own type, and the prelude glob was in scope while it did.
#[test]
fn prelude_exports_no_suite_or_handshake_name() {
    use std::any::TypeId;
    assert_eq!(
        prelude_exports_no_suite_or_handshake_name::names(),
        [
            TypeId::of::<own_suite_names::ReferenceSuite>(),
            TypeId::of::<own_suite_names::IK>(),
            TypeId::of::<own_suite_names::IKpsk1>(),
        ]
    );
    assert_eq!(
        prelude_exports_no_suite_or_handshake_name::prelude_in_scope(),
        TypeId::of::<slither::config::Config>()
    );
}
