//! KEM golden-wire vectors: one seeded handshake per pattern and parameter
//! set on AES-256-GCM with SHA-512 (the suite the KEM test vectors use),
//! from the first `INIT_FRAG` to the first application record each way,
//! driven from public items on the paused clock.
//!
//! # Two kinds of expected value, kept apart
//!
//! **Derived from the specification's text, in this file** (the provenance
//! rule of `src/packet/golden_vectors.rs`: never read back from the code):
//! every fragment's header (type, version, `sender_index`, `receiver_index`,
//! `frag_index`), every chunk length (the near-equal split), every
//! fragment's mac1 recomputed here with BLAKE2b keyed on the recipient's
//! encapsulation key (the responder's on an `INIT_FRAG`, the initiator's on
//! a `RESP_FRAG`), and the reassembled message lengths. These bytes are
//! checked, not snapshot.
//!
//! **Snapshot: a regression lock, not a vector.** The Noise message bytes
//! inside the chunks, the indices' values and the Data packets are a
//! function of the seeds through code this file cannot replicate (the
//! software KEM identity's sub-seeds feed hiss's ML-KEM coins). They are
//! pinned below as BLAKE2b-256 digests of each whole datagram, taken from
//! slither's own output at these seeds. In hiss's words for its own
//! self-generated vectors, such a pin *"pins today's bytes against change
//! and proves nothing about their correctness"*. Correctness of the Noise
//! layer is hiss's, checked against outside vectors in hiss's repository.
//! A red on a digest whose framing checks stay green is a change of the
//! Noise bytes, the coin derivation or the draw order: a wire event to
//! report, never an expectation to update.
//!
//! # What is deterministic, and from what
//!
//! - Each static key and every handshake's coins (ephemeral keys and
//!   encapsulations): the identity's generator, `ChaCha20Rng` from a fixed
//!   seed, in `open()` order.
//! - `sender_index` and `receiver_index`: each endpoint's `rng_seed`.
//! - Message 1's 12-byte timestamp payload: a frozen `WallClock`.
//! - mac1: the bytes before it and the recipient's key.
//! - Data packets: the session keys and the packet counters; the paused
//!   clock puts every event at 0 ns.
//!
//! # What an outside implementation could cross-check
//!
//! The framing and mac1, from the specification alone, as this file does.
//! The Noise bytes only by replaying the same coins, prologue (`b"slither\x01"`) and
//! payload, which needs slither's sub-seed derivation: no outside vector
//! carries slither's prologue today.
//!
//! Seeds: A's identity `[0x11; 32]`,
//! B's `[0x22; 32]`; endpoint seeds `[0x33; 32]` (A) and `[0x44; 32]` (B);
//! PSK `[0x55; 32]`; wall clock 1 700 000 000 s + 123 456 789 ns.

use std::net::SocketAddr;
use std::rc::Rc;

use cryptoxide::hashing::blake2b::Blake2b;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::Timestamp;
use slither::config::WallClock;
use slither::identity::{PublicKeyOf, SoftwareKemIdentity};
use slither::packet::Channel;
use slither::prelude::*;
use slither::shell::CheckedClaim;
use slither::testutil::{Network, addr_a, addr_b};
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};

mod pqik768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem768, AesGcm, Sha512>; }
}
mod psk768 {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<hiss::noise::MlKem768, AesGcm, Sha512>; }
}
mod pqik1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem1024, AesGcm, Sha512>; }
}
mod psk1024 {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<hiss::noise::MlKem1024, AesGcm, Sha512>; }
}

// ═══════════════════════════════════════════════════════════════════════
// The specification's constants, written out
// ═══════════════════════════════════════════════════════════════════════

/// The version byte.
const VERSION: u8 = 0x01;
const PKT_DATA: u8 = 0x03;
const PKT_INIT_FRAG: u8 = 0x06;
const PKT_RESP_FRAG: u8 = 0x07;
/// Fragment header lengths, and the mac1 length.
const INIT_FRAG_HEADER: usize = 7;
const RESP_FRAG_HEADER: usize = 11;
const MAC1: usize = 16;
/// The largest datagram.
const MAX_DATAGRAM: usize = 1200;

/// The fragment split: `len mod n` chunks of `⌈len / n⌉` first, then
/// `⌊len / n⌋`, `n` the fewest that fit `MAX_DATAGRAM` with `overhead`.
/// Chunk lengths.
fn split(len: usize, overhead: usize) -> Vec<usize> {
    let n = len.div_ceil(MAX_DATAGRAM - overhead);
    let (base, extra) = (len / n, len % n);
    (0..n).map(|i| base + usize::from(i < extra)).collect()
}

/// `key = BLAKE2b-256(b"slither mac1" ‖ recipient_static)`,
/// `mac1 = keyed-BLAKE2b-128(key, preimage)`, both plain.
fn mac1(recipient_static: &[u8], preimage: &[u8]) -> [u8; MAC1] {
    let key: [u8; 32] = Blake2b::<256>::new()
        .update(b"slither mac1")
        .update(recipient_static)
        .finalize();
    let mut tag = [0u8; MAC1];
    Blake2b::<128>::new_keyed(&key)
        .update(preimage)
        .finalize_at(&mut tag);
    tag
}

fn digest(bytes: &[u8]) -> String {
    let d: [u8; 32] = Blake2b::<256>::new().update(bytes).finalize();
    d.iter().map(|b| format!("{b:02x}")).collect()
}

// ═══════════════════════════════════════════════════════════════════════
// The seeded exchange
// ═══════════════════════════════════════════════════════════════════════

const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const RNG_A: [u8; 32] = [0x33; 32];
const RNG_B: [u8; 32] = [0x44; 32];
const PSK: [u8; 32] = [0x55; 32];
const NET_SEED: u64 = 0x601d;
const WALL: Timestamp = Timestamp::new(1_700_000_000, 123_456_789);
const A_TO_B: &[u8] = b"golden a->b";
const B_TO_A: &[u8] = b"golden b->a";

struct Frozen;
impl WallClock for Frozen {
    fn now(&self) -> Timestamp {
        WALL
    }
}

/// One datagram the fabric carried: `true` when A sent it, and its bytes.
type Trace = Vec<(bool, Vec<u8>)>;

trait Golden: Identity + Sized + 'static {
    fn make(seed: [u8; 32]) -> Self;
    fn dial(ep: &Endpoint<Self>, to: SocketAddr, key: PublicKeyOf<Self>) -> Connecting<Self>;
    async fn check(claimed: Claimed<Self>) -> CheckedClaim<Self>;
}

macro_rules! golden {
    ($id:ty, pqik) => {
        impl Golden for $id {
            fn make(seed: [u8; 32]) -> Self {
                <$id>::generate(ChaCha20Rng::from_seed(seed)).expect("keygen")
            }
            fn dial(
                ep: &Endpoint<Self>,
                to: SocketAddr,
                key: PublicKeyOf<Self>,
            ) -> Connecting<Self> {
                ep.connect(to, key).expect("dial")
            }
            async fn check(claimed: Claimed<Self>) -> CheckedClaim<Self> {
                claimed.check_claim().await.expect("check_claim")
            }
        }
    };
    ($id:ty, psk) => {
        impl Golden for $id {
            fn make(seed: [u8; 32]) -> Self {
                <$id>::generate(ChaCha20Rng::from_seed(seed)).expect("keygen")
            }
            fn dial(
                ep: &Endpoint<Self>,
                to: SocketAddr,
                key: PublicKeyOf<Self>,
            ) -> Connecting<Self> {
                ep.connect_with(to, key, Psk::from_bytes(PSK))
                    .expect("dial")
            }
            async fn check(claimed: Claimed<Self>) -> CheckedClaim<Self> {
                claimed
                    .check_claim_with(Psk::from_bytes(PSK))
                    .await
                    .expect("check_claim_with")
            }
        }
    };
}

type Pqik768 = SoftwareKemIdentity<pqik768::S>;
type Psk768 = SoftwareKemIdentity<psk768::S>;
type Pqik1024 = SoftwareKemIdentity<pqik1024::S>;
type Psk1024 = SoftwareKemIdentity<psk1024::S>;
golden!(Pqik768, pqik);
golden!(Psk768, psk);
golden!(Pqik1024, pqik);
golden!(Psk1024, psk);

fn endpoint<I: Golden>(id: I, net: &Network, at: SocketAddr, seed: [u8; 32]) -> Endpoint<I> {
    Endpoint::<I>::builder()
        .identity(id)
        .wire(net.wire(at))
        .config(Config::new().with_clock(Rc::new(Frozen)))
        .rng_seed(seed)
        .build()
}

/// The exchange at `seed_a`, and both static public keys. Every datagram
/// the fabric carried up to A reading B's record, in order.
async fn exchange<I: Golden>(seed_a: [u8; 32]) -> (Trace, Vec<u8>, Vec<u8>)
where
    PublicKeyOf<I>: AsRef<[u8]> + Clone,
{
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let id_a = I::make(seed_a);
    let id_b = I::make(SEED_B);
    let pk_a = id_a.public_static().as_ref().to_vec();
    let pk_b = id_b.public_static().as_ref().to_vec();
    let key_b = id_b.public_static().clone();
    let a = endpoint(id_a, &net, addr_a(), RNG_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), RNG_B));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let answerer = b.clone();
    spawn_local(async move {
        let intro = answerer.accept().await.expect("intro");
        let claimed = intro.read_identity().await.expect("read_identity");
        let handle = I::check(claimed).await.answer().await.expect("answer");
        let _ = tx.send(handle.await.expect("confirmed"));
    });
    let conn_a = I::dial(&a, addr_b(), key_b).await.expect("dial");
    let conn_b = rx.recv().await.expect("B's connection");
    conn_a.send_message(A_TO_B).await.expect("A sends");
    assert_eq!(conn_b.recv_message().await.expect("B reads"), A_TO_B);
    conn_b.send_message(B_TO_A).await.expect("B sends");
    assert_eq!(conn_a.recv_message().await.expect("A reads"), B_TO_A);
    let trace = tap
        .snapshot()
        .into_iter()
        .map(|s| (s.src == addr_a(), s.bytes))
        .collect();
    drop(b);
    (trace, pk_a, pk_b)
}

fn run<I: Golden>(seed_a: [u8; 32]) -> (Trace, Vec<u8>, Vec<u8>)
where
    PublicKeyOf<I>: AsRef<[u8]> + Clone,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(LocalSet::new().run_until(exchange::<I>(seed_a)))
}

/// The framing of `trace` against the specification, independently of the
/// code: headers, chunk lengths, mac1 per fragment, reassembled lengths.
fn check_framing<I: Golden>(name: &str, trace: &Trace, pk_a: &[u8], pk_b: &[u8]) {
    let msg1 = <I::Suite as Channel>::MSG1_LEN;
    let msg2 = <I::Suite as Channel>::MSG2_LEN;
    let chunks1 = split(msg1, INIT_FRAG_HEADER + MAC1);
    let chunks2 = split(msg2, RESP_FRAG_HEADER + MAC1);
    let (n, r) = (chunks1.len(), chunks2.len());
    let from_a: Vec<&Vec<u8>> = trace.iter().filter(|t| t.0).map(|t| &t.1).collect();
    let from_b: Vec<&Vec<u8>> = trace.iter().filter(|t| !t.0).map(|t| &t.1).collect();

    let sender_a = &from_a[0][2..6];
    assert_ne!(sender_a, [0; 4], "{name}: a nonzero sender_index");
    let mut m1 = 0;
    for (i, f) in from_a[..n].iter().enumerate() {
        assert_eq!(
            f.len(),
            INIT_FRAG_HEADER + chunks1[i] + MAC1,
            "{name}: INIT_FRAG {i} length"
        );
        assert_eq!(f[0], PKT_INIT_FRAG, "{name}: INIT_FRAG {i} type");
        assert_eq!(f[1], VERSION, "{name}: INIT_FRAG {i} version");
        assert_eq!(&f[2..6], sender_a, "{name}: INIT_FRAG {i} sender_index");
        assert_eq!(usize::from(f[6]), i, "{name}: INIT_FRAG {i} frag_index");
        let end = f.len() - MAC1;
        assert_eq!(
            f[end..],
            mac1(pk_b, &f[..end]),
            "{name}: INIT_FRAG {i} mac1, keyed on B"
        );
        m1 += end - INIT_FRAG_HEADER;
    }
    assert_eq!(m1, msg1, "{name}: the chunks reassemble message 1");

    let sender_b = &from_b[0][2..6];
    assert_ne!(sender_b, [0; 4], "{name}: a nonzero sender_index");
    let mut m2 = 0;
    for (i, f) in from_b[..r].iter().enumerate() {
        assert_eq!(
            f.len(),
            RESP_FRAG_HEADER + chunks2[i] + MAC1,
            "{name}: RESP_FRAG {i} length"
        );
        assert_eq!(f[0], PKT_RESP_FRAG, "{name}: RESP_FRAG {i} type");
        assert_eq!(f[1], VERSION, "{name}: RESP_FRAG {i} version");
        assert_eq!(&f[2..6], sender_b, "{name}: RESP_FRAG {i} sender_index");
        assert_eq!(
            &f[6..10],
            sender_a,
            "{name}: RESP_FRAG {i} receiver_index is A's"
        );
        assert_eq!(usize::from(f[10]), i, "{name}: RESP_FRAG {i} frag_index");
        let end = f.len() - MAC1;
        assert_eq!(
            f[end..],
            mac1(pk_a, &f[..end]),
            "{name}: RESP_FRAG {i} mac1, keyed on A"
        );
        m2 += end - RESP_FRAG_HEADER;
    }
    assert_eq!(m2, msg2, "{name}: the chunks reassemble message 2");

    for (who, rest) in [("A", &from_a[n..]), ("B", &from_b[r..])] {
        assert!(!rest.is_empty(), "{name}: {who} sent a record");
        for d in rest.iter() {
            assert_eq!(
                d[0], PKT_DATA,
                "{name}: {who}'s post-handshake datagrams are Data"
            );
        }
    }
}

/// `(sender, type, length, BLAKE2b-256 of the datagram)` for every datagram.
fn shape(trace: &Trace) -> Vec<(&'static str, u8, usize, String)> {
    trace
        .iter()
        .map(|(a, b)| (if *a { "A" } else { "B" }, b[0], b.len(), digest(b)))
        .collect()
}

fn vectors<I: Golden>(name: &str, want: &[(&str, u8, usize, &str)])
where
    PublicKeyOf<I>: AsRef<[u8]> + Clone,
{
    let (trace, pk_a, pk_b) = run::<I>(SEED_A);
    check_framing::<I>(name, &trace, &pk_a, &pk_b);
    let got = shape(&trace);
    let want: Vec<(&str, u8, usize, String)> = want
        .iter()
        .map(|&(s, t, l, d)| (s, t, l, d.to_string()))
        .collect();
    assert_eq!(got, want, "{name}: the pinned datagrams");
}

// ═══════════════════════════════════════════════════════════════════════
// Determinism: the property the snapshot rests on
// ═══════════════════════════════════════════════════════════════════════

/// Two runs at the same seeds give the same bytes; another identity seed
/// for A gives other Noise bytes and the same framing.
///
/// Broken: anything drawing from the OS on the handshake path (the two
/// runs differ); a generator that ignores its seed (the third run equals
/// the first, which a same-twice check alone would pass).
#[test]
fn the_trace_is_a_function_of_the_seeds() {
    let (one, pk_a, pk_b) = run::<Pqik768>(SEED_A);
    let (two, ..) = run::<Pqik768>(SEED_A);
    assert_eq!(shape(&one), shape(&two), "same seeds, same datagrams");
    let (other, pk_a2, _) = run::<Pqik768>([0x12; 32]);
    assert_ne!(pk_a, pk_a2, "another seed, another static");
    assert_ne!(
        one[0].1[7..],
        other[0].1[7..],
        "another seed, another first chunk"
    );
    check_framing::<Pqik768>("other seed", &other, &pk_a2, &pk_b);
}

// ═══════════════════════════════════════════════════════════════════════
// The vectors
// ═══════════════════════════════════════════════════════════════════════

/// pqIK, ML-KEM-768, AES-256-GCM, SHA-512.
#[test]
fn kem_vectors_pqik_mlkem768_aesgcm_sha512() {
    vectors::<Pqik768>("pqIK ML-KEM-768", PQIK_768);
}

/// pqIKpsk1, ML-KEM-768, AES-256-GCM, SHA-512.
#[test]
fn kem_vectors_pqikpsk1_mlkem768_aesgcm_sha512() {
    vectors::<Psk768>("pqIKpsk1 ML-KEM-768", PSK_768);
}

/// pqIK, ML-KEM-1024, AES-256-GCM, SHA-512.
#[test]
fn kem_vectors_pqik_mlkem1024_aesgcm_sha512() {
    vectors::<Pqik1024>("pqIK ML-KEM-1024", PQIK_1024);
}

/// pqIKpsk1, ML-KEM-1024, AES-256-GCM, SHA-512.
#[test]
fn kem_vectors_pqikpsk1_mlkem1024_aesgcm_sha512() {
    vectors::<Psk1024>("pqIKpsk1 ML-KEM-1024", PSK_1024);
}

// Snapshot at base 6d6b144 plus this file: slither's own output at the
// seeds above. Regression lock only (see the module docs).
type Vector = [(&'static str, u8, usize, &'static str)];

const PQIK_768: &Vector = &[
    (
        "A",
        0x06,
        1190,
        "01b30a3a03592e1e94c8e8522a60500425ded1e8db6c2b5439c56f7180a1fabb",
    ),
    (
        "A",
        0x06,
        1190,
        "b06101ebcf2c41aa293b5ca09010d228f9756d21225cc09ca2929a9a9d5e5e3e",
    ),
    (
        "A",
        0x06,
        1189,
        "12dfb715eb87ccd2cf4dcbca8de4f71a054962829d83048339e0bc88b945816f",
    ),
    (
        "B",
        0x07,
        1131,
        "0cd816a8dd0e23c81720efd6c5cfc79c5cbf29ae67179731a15ae5021a5a06a9",
    ),
    (
        "B",
        0x07,
        1131,
        "155b86accd6922430743fa0d020f1047e324bad29f419becbe2507baa9127309",
    ),
    (
        "A",
        0x03,
        31,
        "12e7c7dd43106a87187a318e03d5d76b1f049b5daa8ae7378a07fb8bfd04d833",
    ),
    (
        "B",
        0x03,
        44,
        "a918f50c8c2b351c0713763629aa7995ebdb845920d4e68e7f872d7d06cf17cd",
    ),
    (
        "A",
        0x03,
        44,
        "cb7554f8d7f86cf0c033d49096a444b9d064e44d622d296c382d0c0fd5cad347",
    ),
    (
        "A",
        0x03,
        44,
        "f11c1cef16cc8e170073d211dc2d4060839c29c56d7771c857342a5993f322a5",
    ),
    (
        "B",
        0x03,
        35,
        "2b97cc05f0a6397e170b6305c9b01d38724a878a29829f503b96ec3d557a6a9d",
    ),
    (
        "B",
        0x03,
        44,
        "05291c8473a0cf3f38478bf44c7fcc2853d48e0f6d89364a5731fc247e19629d",
    ),
];
const PSK_768: &Vector = &[
    (
        "A",
        0x06,
        1190,
        "01b30a3a03592e1e94c8e8522a60500425ded1e8db6c2b5439c56f7180a1fabb",
    ),
    (
        "A",
        0x06,
        1190,
        "52316f6d0bbc097c54b6381d725b7d4e1c8f4abc3c8b6555a15a2d08e46a71e6",
    ),
    (
        "A",
        0x06,
        1189,
        "ade4a098a42ef5c1c4fd3a917582b34ea5f4418d468fbb115118d3ec0c28e009",
    ),
    (
        "B",
        0x07,
        1131,
        "486363f9feacbdf71e8016112a3443b2eac6f58b5faa06b118cc19ddc2d3e0db",
    ),
    (
        "B",
        0x07,
        1131,
        "d21e2985a9e0cefc459aa0638e05aba3f0ee527ba3aa07509e14b5e41b1d5842",
    ),
    (
        "A",
        0x03,
        31,
        "c7f1ed3f0b38ec2aa568ac9c40c0c06725eeff671cb052de7cbbd67d0aeeb1d2",
    ),
    (
        "B",
        0x03,
        44,
        "87962e2ace04520a3e5b9a5197fbd0bec8bf2bc2e1b079aacb907a7846fecf69",
    ),
    (
        "A",
        0x03,
        44,
        "1dc5b51b87481376c6fb191a0cac0a1f170e4d7604689144fc89b1bb811b25a6",
    ),
    (
        "A",
        0x03,
        44,
        "26bfea0c9eeee26dfd0c2e3a9f19d4969483475b4e8780a01406920d252c5b51",
    ),
    (
        "B",
        0x03,
        35,
        "8c867f1c0e625457a8f5722ac7871562e85786d2aa5df099ac57978d7dda74d1",
    ),
    (
        "B",
        0x03,
        44,
        "adec733b5e3cb76807648a622a7265eac9730a010e07e1210de540850bceff79",
    ),
];
const PQIK_1024: &Vector = &[
    (
        "A",
        0x06,
        973,
        "8a3155f900450d780ebc5fd2d03dcfc32ac21da2e275175bc69b6b1074f49a08",
    ),
    (
        "A",
        0x06,
        973,
        "d852b1259714c606ac917459fde2bfb36a5f5c491da85a6ae31941578ff74f17",
    ),
    (
        "A",
        0x06,
        973,
        "60a3d67128f0a7841923ec50236b1254876463f2500da685919930d32897484c",
    ),
    (
        "A",
        0x06,
        972,
        "f4a6106d83f270501acc73ee5cc7b999d31701a2155c4cabbc08e351d2bdd74f",
    ),
    (
        "A",
        0x06,
        972,
        "cba9e78bc65d746cf90ef0234b6ed99ac55484f61bd5f05e9b2d4a7e561cc14b",
    ),
    (
        "B",
        0x07,
        1083,
        "ddc056b1fdb3efbf98eafe8a28f90ddf077163c6d36b4120e3a66c51f5a7c781",
    ),
    (
        "B",
        0x07,
        1083,
        "db85382606d0c27f8902cdde19b7aba26a87edc27049e9d1e2e1af04c90a174a",
    ),
    (
        "B",
        0x07,
        1083,
        "45006c500625e1969e8ff762897af51cafacbe93fbeaf30cd44796fc75163595",
    ),
    (
        "A",
        0x03,
        31,
        "cba72b11ab912142bf39657f3cc5b2df3d62d977b83bd52c2c48c5081671855a",
    ),
    (
        "B",
        0x03,
        44,
        "71681ce71eeb432ecc5880dfe1fa32d901f7cd4d6d963b7ecadb93f563d892f1",
    ),
    (
        "A",
        0x03,
        44,
        "63aec19f0aea4bebcc45e119302cc302b32ccc0c3c9e7e10ad10d4ed02a74349",
    ),
    (
        "A",
        0x03,
        44,
        "9f68362a96ca147d4cac28a5fc996086fe008275bb30c38beced965908ba6ee1",
    ),
    (
        "B",
        0x03,
        35,
        "ea7e8a403416cdff1fe8d0644c870534f4076cbe3ae75d3a2a707a3ce440b476",
    ),
    (
        "B",
        0x03,
        44,
        "ddbef665f10325429763be27ad2e05a425437399af5bb59c45bed0c9bcb698e6",
    ),
];
const PSK_1024: &Vector = &[
    (
        "A",
        0x06,
        973,
        "8a3155f900450d780ebc5fd2d03dcfc32ac21da2e275175bc69b6b1074f49a08",
    ),
    (
        "A",
        0x06,
        973,
        "d852b1259714c606ac917459fde2bfb36a5f5c491da85a6ae31941578ff74f17",
    ),
    (
        "A",
        0x06,
        973,
        "60a3d67128f0a7841923ec50236b1254876463f2500da685919930d32897484c",
    ),
    (
        "A",
        0x06,
        972,
        "eca8d548abf80581ed2558f5fa5260518e4a8c0e8281b8f3bb731b31028c8395",
    ),
    (
        "A",
        0x06,
        972,
        "bb0d162947a66dd3a155fac46c6129d21fdf7071b879da4af6b58cd16908bae2",
    ),
    (
        "B",
        0x07,
        1083,
        "ddc056b1fdb3efbf98eafe8a28f90ddf077163c6d36b4120e3a66c51f5a7c781",
    ),
    (
        "B",
        0x07,
        1083,
        "a2e16f4135f0bcdd3ef40df494f118ed0f67faae659759deba3fadb154b11b39",
    ),
    (
        "B",
        0x07,
        1083,
        "2af6944bbaf790ae9dfffa5f8747a5a939d55e8cd8a310124ce11aa081366e20",
    ),
    (
        "A",
        0x03,
        31,
        "9d3e9f5c1b346f6ba2c19fc2d9b0d72b9b7e5054a0557bd608fde293766d3b70",
    ),
    (
        "B",
        0x03,
        44,
        "8c661ac9187e79f2b893b2f5fe340152e23c1f4395ba0b201ec66724fc875390",
    ),
    (
        "A",
        0x03,
        44,
        "561a729c34e02ea7dc8fc5a7ec66ac37010db94987087eb6856e2ae986e94a74",
    ),
    (
        "A",
        0x03,
        44,
        "7a34088a6cec800b063ad7855e75cad3c5a1419719f27e963d874cb6a32afc3e",
    ),
    (
        "B",
        0x03,
        35,
        "892b0db9393ffbb1635b36a20101a464a4f69dda816fb1589bc04c7bb94951fe",
    ),
    (
        "B",
        0x03,
        44,
        "fa2302a3e184547d44195baf8ece14018b6d38506529ca7dbdabdc25bf40aae7",
    ),
];
