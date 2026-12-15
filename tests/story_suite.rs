//! **A user can pick a crypto suite — driven for the *offered* suite, and the
//! same-curve mismatch.**
//!
//! A suite is declared once via the macro; **a peer on a different suite**,
//! or a wrong static, **fails the handshake and installs nothing**. An
//! unknown version byte is dropped silently: there is no negotiation, ever.
//! Test names that begin `s22_` belong to this story.
//!
//! # Two suites on one curve
//!
//! slither **offers** the suite `P256 / AesGcm / Blake2b` alongside the
//! reference suite `P256 / ChaChaPoly / Blake2b`. `AesGcm` is exported from
//! [`slither::prelude`]. That makes the first clause (a user can pick a suite)
//! a claim with two witnesses rather than one, and it makes the different-suite
//! clause mean something particular: the two offered suites **share the same
//! curve**.
//!
//! The rule these tests follow (docs/spec/00-overview.md OV-5(5)): a packet
//! of a mismatched suite dies silently. Across curves it dies at the length
//! gate or at mac1, the same fate as garbage. For a same-curve sibling suite
//! (`P256 / AesGcm / Blake2b` against the reference suite) it dies at
//! message 1's first AEAD open on the staged ladder: the packet lengths
//! coincide (`PK` is the only per-suite quantity) and the mac1 key carries
//! no suite, so both gates pass, and the cost is the 1 DH of reading the
//! claimed static key (docs/spec/06-admission.md AD-1). Either way nothing
//! installs.
//!
//! The opposite claim, that a mismatched-suite packet dies at one keyed hash
//! and never reaches the DH provider for every suite pair, is what the
//! second test below is written to falsify. A build implementing it has an
//! initiation that never reaches the queue; this file's first ordered
//! assertion is that it **does**.
//!
//! # The mechanism, so the assertions are readable
//!
//! Two suites, one curve. Every per-suite size derives from `PK` and `TAG`, and
//! `PK` = 65 (P-256, uncompressed SEC1) and `TAG` = 16 are shared, so
//! `MSG1_LEN` 174 / `MSG2_LEN` 81 / `INIT_PACKET_LEN` 196 / `RESP_PACKET_LEN`
//! 107 are **identical**. The length gate cannot tell them apart because there
//! is nothing to tell apart.
//!
//! mac1 is keyed as `BLAKE2b-256(b"slither mac1" ‖ recipient_static_canonical)`
//! (docs/spec/02-mac1.md MAC-1). No suite, no protocol name, no cipher: public
//! data only. A responder's mac1 key is the same byte string whichever suite
//! the *sender* built its packet with, so an AES-suite initiation addressed to
//! a ChaChaPoly responder's real static verifies.
//!
//! What differs is the Noise protocol name, `Noise_IK_P256_AESGCM_BLAKE2b`
//! against `Noise_IK_P256_ChaChaPoly_BLAKE2b`, which seeds the handshake
//! hash, and the AEAD itself. So the divergence surfaces at the **first
//! AEAD open**, which on the staged ladder is inside `read_identity()`,
//! after its `es`. That places the cost at 1 DH, spent only because the
//! application probes the identity, and not at the 0 DH of a packet that
//! dies at the gate.
//!
//! # Paused clock, never a sleep
//!
//! Both tests are `#[tokio::test(start_paused = true)]` inside a
//! `LocalSet` (the shell is a `!Send` actor). `tokio::time::timeout` is the
//! *observation* instrument, not a wait: on the paused clock an idle
//! runtime jumps straight to the next armed timer, so a resolving future
//! costs no virtual time and a stuck one costs exactly the budget. The 90 s
//! give-up in the second test resolves in virtual time like every other
//! timer. There is no `sleep` in this file.
//!
//! # Wire values are written as literals
//!
//! `INIT_PACKET_LEN` 196, `RESP_PACKET_LEN` 107, `PKT_HANDSHAKE_INIT`
//! `0x01`, `PKT_HANDSHAKE_RESP` `0x02` and `HANDSHAKE_GIVEUP` 90 s are
//! spelled as values rather than imported from `slither::constants`. A test
//! written in terms of the constant drifts with the constant and stops
//! pinning it; written as a literal, a drift turns this file red, which
//! means the wire changed and not that the expectation should be updated.
//!
//! The two-endpoint fixture is the shape `benches/throughput.rs`'s
//! `BenchPair<S>` uses for a *suite-generic* pair built from public API
//! only; `testutil::Pair` cannot be used here at all, because every field
//! on its path pins the reference suite.

// ══════════════════════════════════════════════════════════════════════
// The offered suite
// ══════════════════════════════════════════════════════════════════════

/// `P256 / AesGcm / Blake2b`, declared exactly as a consumer declares it.
///
/// A module of its own because `slither::channel!` stamps a `hiss::noise!`
/// state machine named `IK` into the invoking module and takes the
/// identifier as the pattern's `NAME` — one invocation per module, and this
/// file's other suite is `slither::packet::ReferenceSuite`, declared by the
/// same macro inside the library.
///
/// Spelled through [`slither::prelude`], which is where `AesGcm` lives.
/// This is the one spelling.
mod offered_aes {
    use slither::prelude::{AesGcm, Blake2b, P256};

    slither::channel! {
        /// The offered same-curve sibling of the reference suite: AES-GCM in
        /// place of ChaCha20-Poly1305, every other parameter held still.
        pub OfferedAes<P256, AesGcm, Blake2b>;
    }
}

use std::net::SocketAddr;
use std::time::Duration;

use slither::config::Config;
use slither::error::{ConnectError, IntroError};
use slither::identity::{Identity, PublicKeyOf};
use slither::packet::{Handshake, ReferenceSuite};
use slither::prelude::P256;
use slither::shell::{Connection, Endpoint, RecvStream, SendStream};
use slither::testutil::{CountingIdentity, DhCounter, Network, Spied, Tap, local, settle};

use offered_aes::OfferedAes;

// ── wire values, as literals ──────────────────────────────────────

/// `INIT_PACKET_LEN` = 196, **for both suites**. That equality is the reason
/// the length gate cannot separate them.
const INIT_PACKET_LEN: usize = 196;

/// `RESP_PACKET_LEN` = 107, for both suites.
const RESP_PACKET_LEN: usize = 107;

/// `PKT_HANDSHAKE_INIT` = `0x01`.
const PKT_HANDSHAKE_INIT: u8 = 0x01;

/// `PKT_HANDSHAKE_RESP` = `0x02`.
const PKT_HANDSHAKE_RESP: u8 = 0x02;

/// `HANDSHAKE_GIVEUP` = 90 s.
const GIVEUP: Duration = Duration::from_secs(90);

/// `SHELL_LATENESS_BOUND` = 250 ms — the shell's permitted lateness
/// against a core deadline.
const SHELL_LATENESS_BOUND: Duration = Duration::from_millis(250);

/// Virtual-time budget for something that must resolve. On the paused clock
/// this costs nothing when the future resolves and exactly this much
/// virtual time when it does not.
const PATIENCE: Duration = Duration::from_secs(5);

/// Application payload moved in the end-to-end test. Seven times the
/// 1169-byte `MAX_DATAGRAM_PAYLOAD`, so the stream is packetised, sealed,
/// ACKed and reassembled many times over rather than fitting in one sealed
/// packet — an AEAD swap that worked for a single packet and not for a
/// sequence would pass a one-packet test.
const PAYLOAD_LEN: usize = 8 << 10;

// ══════════════════════════════════════════════════════════════════════
// A suite-generic two-endpoint fixture
// ══════════════════════════════════════════════════════════════════════

/// A suite this file can build a fixture over.
///
/// `Curve = P256` is a choice, not a constraint: `testutil::CountingIdentity`
/// carries any curve `SoftwareIdentity` does. Holding the curve at P-256 is
/// what makes the mismatch below a *same-curve* one — both suites share
/// every wire length and the mac1 key, so the mismatch can only die at the
/// first AEAD open, never at the length gate or mac1. `'static` is
/// `spawn_local`'s bound on the driver task, not a `Send` bound.
trait FixtureSuite:
    Handshake<Curve = P256>
    + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>
    + slither::packet::HandshakeSteps<
        slither::testutil::CountingProvider<slither::identity::SoftwareProvider>,
    > + 'static
{
}

impl<
    S: Handshake<Curve = P256>
        + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>
        + slither::packet::HandshakeSteps<
            slither::testutil::CountingProvider<slither::identity::SoftwareProvider>,
        > + 'static,
> FixtureSuite for S
{
}

/// One endpoint on a shared [`Network`], with the bookkeeping the
/// assertions need.
///
/// Generic over the suite, which is the whole point: the two nodes in the
/// mismatch test are **different types** over one fabric.
struct Node<S: FixtureSuite> {
    ep: Endpoint<CountingIdentity<S>>,
    /// The cumulative DH ladder, endpoint-wide.
    dhs: DhCounter,
    pk: PublicKeyOf<CountingIdentity<S>>,
    addr: SocketAddr,
}

impl<S: FixtureSuite> Node<S> {
    /// Must be called inside a `LocalSet` (`spawn_local`).
    fn spawn(net: &Network, seed: u8, addr: SocketAddr) -> Node<S> {
        let id: CountingIdentity<S> = CountingIdentity::seeded([seed; 32]);
        let dhs = id.counter();
        let pk = *Identity::public_static(&id);
        let ep = Endpoint::builder()
            .identity(id)
            .wire(net.wire(addr))
            .config(Config::new())
            .rng_seed([seed ^ 0xFF; 32])
            .build();
        Node { ep, dhs, pk, addr }
    }
}

fn addr(host: u8, port: u16) -> SocketAddr {
    format!("10.0.{host}.1:{port}")
        .parse()
        .expect("literal addr")
}

/// Every datagram of packet type `ty` the fabric carried, in order.
///
/// Byte 0 is the packet type for every packet, and the five types are
/// disjoint, so this filter is exact — a Data packet cannot be
/// miscounted as a handshake.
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

/// Write the whole buffer, looping over partial writes.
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
                    "{what}: read still pending after {PATIENCE:?} with {}/{} bytes in hand",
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

// ══════════════════════════════════════════════════════════════════════
// The offered suite, driven end to end
// ══════════════════════════════════════════════════════════════════════

/// **The offered suite is a suite you can actually pick.**
///
/// Two endpoints on `P256 / AesGcm / Blake2b` — declared by
/// `slither::channel!` in this test file exactly as a consumer declares it,
/// which is the only way *"the suite is declared once via the macro"* is a
/// claim about the consumer path rather than about slither's own internals
/// — establish on the paused clock and carry 8 KiB in each direction over a
/// bidirectional stream, plus one unreliable datagram each way.
///
/// Three families of assertion, and each one is here because a different
/// broken build passes without it.
///
/// 1. **The DH ladder, rung by rung: 0 → 1 → 2 → 4.** The ladder's costs
///    are the *reference* suite's prices; asserting them for the
///    offered suite is what says the second suite rides the same staged
///    accept rather than a shortcut. A build that eagerly read the AES
///    initiation shows 1 at the `Intro`.
/// 2. **The observed wire: one 196-byte `HandshakeInit`, one 107-byte
///    `HandshakeResp`.** Read off the tap, not derived from
///    `<OfferedAes as Channel>::INIT_PACKET_LEN` — `tests/spec_packet.rs`
///    already pins the associated consts, and a const equality cannot see a
///    packet builder that framed the offered suite differently. This is the
///    *driven* half of "identical wire sizes", and it is the
///    factual premise the mismatch test below depends on: if the lengths
///    ever diverged, that test's length gate would fire and its mechanism
///    would be a different one.
/// 3. **8 KiB both ways, byte-exact.** Seven times `MAX_DATAGRAM_PAYLOAD`,
///    so every layer above the seal — packetisation, the replay window,
///    ACKs, flow-control credit, reassembly — runs many times under the new
///    AEAD. A single-packet echo would pass against an AES-GCM binding
///    whose nonce handling broke on the second packet.
///
/// # The broken builds this separates
///
/// * **`AesGcm` wired but non-functional** — the handshake never completes
///   and `join!` never resolves; the `PATIENCE` timeouts inside the helpers
///   turn that into a named failure rather than a hang.
/// * **A suite-dependent mac1, header or frame layer** (mac1 is keyed
///   BLAKE2b for every suite, and the suite is confined to four sizes) — the observed 196/107
///   assertions fail.
/// * **A nonce or counter binding that survives one packet** — the 8 KiB
///   transfers fail where a `b"hello"` echo would not.
/// * **The degenerate "it compiled" test** — a file that only declared the
///   suite and asserted its associated consts. That test exists already
///   (`tests/spec_packet.rs`); this one is the driven claim it cannot make.
#[tokio::test(start_paused = true)]
async fn s22_the_offered_aes_suite_carries_a_connection_end_to_end() {
    local(async {
        let net = Network::seeded(0x5322_0AE5);
        let tap = net.tap();
        let a: Node<OfferedAes> = Node::spawn(&net, 0xA1, addr(1, 4001));
        let b: Node<OfferedAes> = Node::spawn(&net, 0xB2, addr(2, 4002));

        // ── the staged accept, with the ladder priced rung by rung ──
        let dial =
            a.ep.connect(b.addr, b.pk)
                .expect("connect() on a NONE static is Ok");
        let ladder = async {
            let intro =
                b.ep.accept()
                    .await
                    .expect("accept() yields None only when the endpoint is closed");
            assert_eq!(
                intro.source(),
                a.addr,
                "fixture: the introduction is not the one this dial minted"
            );
            assert_eq!(
                b.dhs.get(),
                0,
                "stage 0 is **0 DH** on the offered suite exactly as on the \
                 reference suite — an `Intro` that already cost a curve operation is \
                 an eager read, and the flood accounting rests on this row being zero"
            );

            let claimed = intro
                .read_identity()
                .await
                .expect("a genuine same-suite msg1 must be readable");
            assert_eq!(
                b.dhs.get(),
                1,
                "read_identity() is **one** DH (`es`). Any other figure means the \
                 offered suite is not riding the same staged ladder"
            );
            assert!(
                claimed.claimed_static().as_ref() == a.pk.as_ref(),
                "the claimed static must be the dialler's — the AEAD open that \
                 produced it is the one the mismatch test below watches fail"
            );

            let proven = claimed
                .authenticate()
                .await
                .expect("authenticate() on a genuine msg1");
            assert_eq!(b.dhs.get(), 2, "authenticate() adds `ss` for two DH total");

            let conn = proven.accept().await.expect("accept()");
            assert_eq!(
                b.dhs.get(),
                4,
                "accept() adds `ee` + `se` for four DH — the full IK ladder, \
                 unchanged by the AEAD"
            );
            conn
        };

        let (dialled, cb): (_, Connection<OfferedAes>) = tokio::join!(dial, ladder);
        let ca = dialled.expect("the dial completed");

        assert!(
            ca.remote_static().as_ref() == b.pk.as_ref(),
            "the initiator's peer is the responder it dialled"
        );
        assert!(
            cb.remote_static().as_ref() == a.pk.as_ref(),
            "the responder's peer is the dialler"
        );
        assert!(
            ca.is_established() && cb.is_established(),
            "`P256 / AesGcm / Blake2b` is an **offered** suite — two \
             endpoints on it must establish"
        );

        // ── the observed wire: identical to the reference suite's ────────
        let inits = packets_of(&tap, PKT_HANDSHAKE_INIT);
        let resps = packets_of(&tap, PKT_HANDSHAKE_RESP);
        assert_eq!(
            inits.len(),
            1,
            "fixture: a loss-free fabric completes in one initiation; {} were sent, so \
             the length assertion below is not measuring the packet it names",
            inits.len()
        );
        assert_eq!(
            resps.len(),
            1,
            "fixture: exactly one HandshakeResp on a loss-free fabric; saw {}",
            resps.len()
        );
        assert_eq!(
            inits[0].bytes.len(),
            INIT_PACKET_LEN,
            "the offered suite shares P-256's `PK` = 65 and every \
             suite's `TAG` = 16, so its HandshakeInit is 196 bytes — the reference \
             suite's, to the byte. A different length here reopens the length gate \
             and falsifies the premise this file is written against"
        );
        assert_eq!(
            resps[0].bytes.len(),
            RESP_PACKET_LEN,
            "the offered suite's HandshakeResp is 107 bytes"
        );

        // ── 8 KiB each way over a bidirectional stream ───────────────────
        let bi_a = tokio::time::timeout(PATIENCE, ca.open_bi())
            .await
            .expect("open_bi resolved")
            .expect("open_bi");
        let (mut tx_a, mut rx_a) = bi_a.split();

        let up = payload(PAYLOAD_LEN);
        // A stream is announced by its first frame, so the opener writes
        // before the peer can accept it.
        write_all(&mut tx_a, &up, "a->b under AesGcm").await;

        let bi_b = tokio::time::timeout(PATIENCE, cb.accept_bi())
            .await
            .expect("accept_bi resolved")
            .expect("accept_bi");
        let (mut tx_b, mut rx_b) = bi_b.split();
        read_exact_eq(&mut rx_b, &up, "a->b under AesGcm").await;

        let down: Vec<u8> = up.iter().rev().copied().collect();
        write_all(&mut tx_b, &down, "b->a under AesGcm").await;
        read_exact_eq(&mut rx_a, &down, "b->a under AesGcm").await;

        // ── and the unreliable path, which seals its own packets ─────────
        ca.send_datagram(b"aes datagram a->b")
            .expect("send_datagram");
        assert_eq!(
            tokio::time::timeout(PATIENCE, cb.recv_datagram())
                .await
                .expect("recv_datagram resolved")
                .expect("recv_datagram"),
            b"aes datagram a->b".to_vec(),
            "the offered suite must carry unreliable datagrams too"
        );
        cb.send_datagram(b"aes datagram b->a")
            .expect("send_datagram");
        assert_eq!(
            tokio::time::timeout(PATIENCE, ca.recv_datagram())
                .await
                .expect("recv_datagram resolved")
                .expect("recv_datagram"),
            b"aes datagram b->a".to_vec()
        );

        assert!(
            ca.is_established() && cb.is_established(),
            "the connection died carrying its own traffic"
        );
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// A same-curve sibling mismatch
// ══════════════════════════════════════════════════════════════════════

/// **The first same-curve suite mismatch: it passes both pre-DH gates, dies
/// at the first AEAD open, and installs nothing.**
///
/// An `OfferedAes` initiator dials a `ReferenceSuite` responder's real
/// address with the responder's real static, over one shared in-memory
/// fabric. The four assertions below are taken **in order**, because the
/// ordering is the point:
///
/// 1. **It passes the length gate and mac1.** Observable as: the responder
///    mints an `Intro` — it reaches the staged queue. The initiation on
///    the wire is measured to be exactly 196 bytes, which is why there is no
///    length to reject it by, and the mac1 key preimage carries no suite,
///    which is why the keyed hash verifies.
/// 2. **The probe fails.** `read_identity()` answers
///    [`IntroError::Malformed`]: msg1's first AEAD open runs under a
///    handshake hash seeded with `Noise_IK_P256_AESGCM_BLAKE2b` on one side
///    and `Noise_IK_P256_ChaChaPoly_BLAKE2b` on the other, under a different
///    AEAD, and the tag does not verify. `Malformed` is exactly this
///    verdict: the peer's bytes are at fault and the verdict is
///    definitive.
/// 3. **Nothing installs.** Across the full `HANDSHAKE_GIVEUP` window the
///    responder transmits **not one datagram** — no msg2, no reject, no
///    anything — its established set stays empty, and the initiator gives up
///    with [`ConnectError::TimedOut`].
/// 4. **The cost is priced**, as an equality:
///    **0 DH** before the probe, and **exactly 1** after it — and still
///    exactly 1 at the end of the run, after the initiator's whole
///    retransmit ladder has arrived and been left unprobed. One probe, one
///    `es`; sixteen further mac1-valid arrivals, zero.
///
/// # The broken builds this separates, and which assertion catches each
///
/// | Broken build | Caught by |
/// |---|---|
/// | **"A mismatched-suite packet dies at mac1, before any DH"**, implemented literally for every suite pair (mac1 keyed on the protocol name, or a suite tag consulted at the gate) | assertion 1: no `Intro` is ever minted, and `accept()` stays pending for the whole 90 s |
/// | **A length gate that is suite-aware**, or an offered suite whose sizes drifted | assertion 1, plus the 196-byte measurement that says *why* it passed |
/// | **A mismatch that is not fail-closed** — an AEAD binding loose enough to open a sibling suite's msg1 | assertion 2: `read_identity()` would answer `Ok` |
/// | **A responder that answers** an initiation it could not open — an amplification vector, and the thing "dies silently" forbids | assertion 3's zero-datagram count |
/// | **Something installed anyway** — a half-open entry, a session recorded against the claimed static | assertion 3's `AlreadyConnected` probe, which is a synchronous read of the established set |
/// | **`Malformed` retaining the chain** rather than discarding it (the slot is freed; retaining it hands an attacker a per-source slot for unreadable bytes) | assertion 4's final equality would climb, because a retained chain is re-probed |
/// | **An eager read on this path** — 1 DH per *arriving* packet rather than per *probe* | assertion 4's final equality: 17 arrivals would price at 17, not 1 |
/// | **The vacuous run** — a fixture where nothing arrived at all, which satisfies every negative assertion here for free | the 15..=20 initiation count, taken from the tap |
///
/// # Why the assertions are equalities and not bounds
///
/// `b.dhs <= 1` is satisfied by a build that spends nothing because nothing
/// arrived, and `b.dhs >= 1` by one that spends a DH per packet. Reading
/// the claimed static key costs exactly one DH, so exactly one is what
/// separates the correct build from both neighbours.
#[tokio::test(start_paused = true)]
async fn s22_an_aes_initiation_reaches_a_chacha_responders_queue_and_dies_at_the_probe() {
    local(async {
        let net = Network::seeded(0x5322_C0DE);
        let tap = net.tap();
        // Two endpoints, two suites, one fabric. Both statics are P-256
        // public keys — the same concrete type — which is the type-level
        // shadow of the same-curve property the whole test is about.
        let aes: Node<OfferedAes> = Node::spawn(&net, 0xA5, addr(1, 4001));
        let chacha: Node<ReferenceSuite> = Node::spawn(&net, 0xCC, addr(2, 4002));

        // The dial is genuine in every respect except the suite: the real
        // address, the real static, no fault injected anywhere.
        let dialling = aes
            .ep
            .connect(chacha.addr, chacha.pk)
            .expect("connect() on a NONE static is Ok");
        settle().await;

        // ── 1. it passed the length gate and mac1 ────────────────────────
        let intro = tokio::time::timeout(PATIENCE, chacha.ep.accept())
            .await
            .expect(
                "a same-curve sibling suite's initiation MUST reach the staged \
                 queue — the lengths coincide and the mac1 key preimage carries no \
                 suite, so both pre-DH gates pass. No `Intro` surfaced, which is the \
                 behaviour of a build where a mismatch `dies at mac1` for every suite \
                 pair; that holds only when the curves differ",
            )
            .expect("accept() yields None only when the endpoint is closed");
        assert_eq!(
            intro.source(),
            aes.addr,
            "the introduction handed over is not the one the AES initiator sent"
        );

        // …and *why* it passed the length gate, measured rather than argued.
        let inits = packets_of(&tap, PKT_HANDSHAKE_INIT);
        assert!(
            !inits.is_empty(),
            "fixture: no HandshakeInit on the fabric at all"
        );
        for (n, init) in inits.iter().enumerate() {
            assert_eq!(
                init.bytes.len(),
                INIT_PACKET_LEN,
                "AES-suite initiation {n} measured {} bytes against the \
                 reference suite's 196. The mechanism under test rests on the lengths \
                 coinciding — if they do not, this packet dies at the length gate and \
                 the whole mechanism under test is a different one",
                init.bytes.len()
            );
        }

        // ── 4a. an `Intro` left unprobed is 0 DH ──────────────────────
        assert_eq!(
            chacha.dhs.get(),
            0,
            "an `Intro` left or dropped unprobed is \
             **0 DH**. A curve operation spent before the application asked anything is \
             an eager read on the staged path"
        );

        // ── 2. the probe dies at msg1's first AEAD open ──────────────────
        let verdict = tokio::time::timeout(PATIENCE, intro.read_identity())
            .await
            .expect("read_identity resolved")
            .map_err(|e| e.into_error());
        match verdict {
            Err(IntroError::Malformed) => {}
            Err(IntroError::Local) => panic!(
                "`Local` means **our own** provider failed — 0 DH spent, \
                 the chain left parked for a retry. This failure is the *peer's* bytes: a \
                 sibling suite's msg1 whose AEAD tag cannot verify under our handshake \
                 hash. Reporting it as `Local` would leave the chain occupying a stage-0 \
                 slot and invite a retry that can never succeed"
            ),
            Err(other) => panic!(
                "a same-curve sibling's msg1 dies at the FIRST AEAD OPEN, \
                 which is reported as `Malformed` — the peer's bytes are at fault and the \
                 verdict is definitive. It answered {other:?}"
            ),
            Ok(_) => panic!(
                "mismatched suites must fail CLOSED. A ChaChaPoly responder read \
                 an identity out of an AES-GCM initiation, which means the AEAD open is \
                 not bound to the suite's protocol name (the handshake hash is seeded with \
                 `Noise_IK_P256_AESGCM_BLAKE2b` on one side and \
                 `Noise_IK_P256_ChaChaPoly_BLAKE2b` on the other) — there is no suite byte \
                 on the wire and no negotiation, so this binding is the only thing keeping \
                 two suites apart"
            ),
        }

        // ── 4b. the probe costs exactly its `es` ───────────────────
        assert_eq!(
            chacha.dhs.get(),
            1,
            "an application that probes the identity then drops it spends \
             **1 DH**, by its own choice. The `es` is paid before the AEAD \
             open that then fails, so the correct figure is exactly one: zero would mean \
             the open happened without the key it needs, and more would mean the staged \
             ladder ran past its first rung on bytes it could not read"
        );

        // ── 3. nothing installs, across the whole give-up window ─────────
        //
        // Letting the dial run to `HANDSHAKE_GIVEUP` is not padding: it puts
        // the initiator's entire retransmit ladder — a fresh mac1-valid,
        // 196-byte, unopenable initiation every ~5 s — through the
        // responder, so every assertion below is about a sustained mismatch
        // rather than about one packet.
        let outcome = tokio::time::timeout(GIVEUP + SHELL_LATENESS_BOUND, dialling)
            .await
            .expect(
                "the initiator's dial had not resolved by HANDSHAKE_GIVEUP \
                 (90 s) + SHELL_LATENESS_BOUND",
            );
        assert!(
            matches!(outcome, Err(ConnectError::TimedOut)),
            "a mismatched-suite dial installs nothing on the \
             initiator either — it gives up with `TimedOut`, because a responder that \
             cannot open msg1 never answers and there is no error to carry back. \
             Got {outcome:?}"
        );

        let ladder = packets_of(&tap, PKT_HANDSHAKE_INIT).len();
        assert!(
            (15..=20).contains(&ladder),
            "fixture: the 5 s + jitter retransmit train puts 15-20 initiations on the wire \
             across HANDSHAKE_GIVEUP. Observed {ladder}. Every negative assertion around \
             this one is satisfied for free by a run in which nothing arrived, \
             so this is the assertion that makes them mean something"
        );

        let responder_sent = sent_by(&tap, chacha.addr);
        assert!(
            responder_sent.is_empty(),
            "a mismatched-suite packet dies **silently**. The responder emitted \
             {} datagram(s) in reply to {ladder} initiations it could not open — \
             the amplification accounting requires that to be zero, and a mismatched \
             deployment that answers is a reflector: {:?}",
            responder_sent.len(),
            responder_sent
                .iter()
                .map(|s| (s.dst, s.bytes.first().copied(), s.bytes.len()))
                .collect::<Vec<_>>()
        );

        // ── 4c. the equality holds over the whole run, not just the probe ─
        assert_eq!(
            chacha.dhs.get(),
            1,
            "**one probe, one `es`**. {ladder} mac1-valid initiations arrived and \
             exactly one was probed, so the responder's cumulative spend must still be 1. \
             A larger figure prices the spend per *arriving packet* rather than per \
             *application probe*, which is the eager path applied where no \
             address is hinted — and it turns a mismatched peer into a CPU attack"
        );

        // ── 3b. and the established set is empty ─────────────────────────
        //
        // `AlreadyConnected` is answered synchronously, before any
        // await, so this reads the responder's established set directly.
        // `Ok` means it holds no connection for the AES initiator's static.
        // Taken last, because it mints a dial of the responder's own and
        // every measurement above is about a responder that has sent nothing.
        let probe = chacha.ep.connect(aes.addr, aes.pk);
        assert!(
            probe.is_ok(),
            "nothing may install, yet the responder holds a connection for \
             a peer whose msg1 it could not open — got {:?}",
            probe.err()
        );
        drop(probe);
    })
    .await;
}
