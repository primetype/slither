//! The handshake transcripts published in `docs/spec/vectors/`
//! (docs/spec/15-test-vectors.md, TV-11).
//!
//! Each test drives two endpoints of the reference implementation over the
//! in-memory fabric with fixed inputs: fixed static keys (or a fixed
//! generator for the ML-KEM statics), a recording generator in place of the
//! identity's random source, a fixed endpoint seed and a frozen wall clock.
//! It writes every input and every datagram as text and asserts that the
//! text equals the published file byte for byte.
//!
//! The transcript is not trusted as output alone. From the published
//! values, this file derives the handshake a second time with its own Noise
//! state machine (hash, HMAC and AEAD primitives only, no handshake code of
//! the crate): it checks every ephemeral public key and every ML-KEM
//! ciphertext against the random values it lists, opens every encrypted
//! field, and opens every Data packet with the keys `Split` yields. The
//! plaintexts written into the transcript are the ones this derivation
//! opened.
//!
//! To regenerate the files after a deliberate change, run this test with
//! `SLITHER_BLESS_TRANSCRIPTS=1`; it then writes the files instead of
//! comparing.

use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::rc::Rc;

use hiss::noise::{Cipher, Hash};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};
use slither::Timestamp;
use slither::config::WallClock;
use slither::identity::SoftwareKemIdentity;
use slither::prelude::*;
use slither::testutil::{Network, addr_a, addr_b};
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};

mod dh {
    use slither::prelude::*;
    slither::channel! { pub S<X25519, ChaChaPoly, Blake2s>; }
}
mod kem {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}

const PROLOGUE: &[u8] = b"slither\x01";
const STATIC_A: [u8; 32] = [0x11; 32];
const STATIC_B: [u8; 32] = [0x22; 32];
const GEN_A: [u8; 32] = [0x33; 32];
const GEN_B: [u8; 32] = [0x44; 32];
const EP_A: [u8; 32] = [0x55; 32];
const EP_B: [u8; 32] = [0x66; 32];
const NET_SEED: u64 = 0x7a5c;
const WALL: Timestamp = Timestamp::new(1_700_000_000, 123_456_789);
const A_TO_B: &[u8] = b"transcript a->b";
const B_TO_A: &[u8] = b"transcript b->a";

const DH_FILE: &str = "docs/spec/vectors/ik-25519-chachapoly-blake2s.txt";
const KEM_FILE: &str = "docs/spec/vectors/pqik-mlkem768-chachapoly-blake2s.txt";
const DH_PUBLISHED: &str = include_str!("../docs/spec/vectors/ik-25519-chachapoly-blake2s.txt");
const KEM_PUBLISHED: &str =
    include_str!("../docs/spec/vectors/pqik-mlkem768-chachapoly-blake2s.txt");

// ═══════════════════════════════════════════════════════════════════════
// Inputs: a recording generator and a frozen clock
// ═══════════════════════════════════════════════════════════════════════

/// A ChaCha20 generator that logs every draw, in order.
struct Recording {
    inner: ChaCha20Rng,
    log: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl Recording {
    fn new(seed: [u8; 32]) -> (Self, Rc<RefCell<Vec<Vec<u8>>>>) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let rng = Self {
            inner: ChaCha20Rng::from_seed(seed),
            log: log.clone(),
        };
        (rng, log)
    }
}

impl TryRng for Recording {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let v = self.inner.next_u32();
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let v = self.inner.next_u64();
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.inner.fill_bytes(dst);
        self.log.borrow_mut().push(dst.to_vec());
        Ok(())
    }
}
impl TryCryptoRng for Recording {}

/// The per-handshake generator the reference implementation seeds from
/// one 32-byte draw of the identity's generator: the values it yields, in
/// the order the handshake consumes them.
fn sub_stream(sub_seed: &[u8], lens: &[usize]) -> Vec<Vec<u8>> {
    let mut rng = ChaCha20Rng::from_seed(sub_seed.try_into().expect("32-byte sub-seed"));
    lens.iter()
        .map(|&n| {
            let mut v = vec![0u8; n];
            rng.fill_bytes(&mut v);
            v
        })
        .collect()
}

struct Frozen;
impl WallClock for Frozen {
    fn now(&self) -> Timestamp {
        WALL
    }
}

/// `(sent by A, bytes)` for every datagram the fabric carried.
type Trace = Vec<(bool, Vec<u8>)>;

fn runtime<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(LocalSet::new().run_until(f))
}

fn endpoint<I: Identity + 'static>(
    id: I,
    net: &Network,
    at: SocketAddr,
    seed: [u8; 32],
) -> Endpoint<I> {
    Endpoint::<I>::builder()
        .identity(id)
        .wire(net.wire(at))
        .config(Config::new().with_clock(Rc::new(Frozen)))
        .rng_seed(seed)
        .build()
}

async fn exchange_records<S: slither::packet::SessionKeys>(a: &Connection<S>, b: &Connection<S>) {
    a.send_message(A_TO_B).await.expect("A sends");
    assert_eq!(b.recv_message().await.expect("B reads"), A_TO_B);
    b.send_message(B_TO_A).await.expect("B sends");
    assert_eq!(a.recv_message().await.expect("A reads"), B_TO_A);
}

// ═══════════════════════════════════════════════════════════════════════
// An independent Noise state machine (BLAKE2s, ChaCha20-Poly1305)
// ═══════════════════════════════════════════════════════════════════════

struct Sym {
    ck: Vec<u8>,
    h: Vec<u8>,
    k: Option<[u8; 32]>,
    n: u64,
}

fn hkdf(ck: &[u8], ikm: &[u8], outputs: usize) -> Vec<Vec<u8>> {
    let temp = Blake2s::hmac(ck, ikm);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=outputs {
        let mut data = prev.clone();
        data.push(i as u8);
        prev = Blake2s::hmac(&temp, &data);
        out.push(prev.clone());
    }
    out
}

fn key32(v: &[u8]) -> [u8; 32] {
    v[..32].try_into().expect("32 bytes")
}

fn open(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Vec<u8> {
    let key = ChaChaPoly::key(k);
    let mut out = vec![0u8; ct.len() - 16];
    ChaChaPoly::decrypt(&key, n, ad, ct, &mut out).expect("AEAD open");
    out
}

impl Sym {
    fn new(name: &str) -> Self {
        let h = if name.len() <= 32 {
            let mut h = name.as_bytes().to_vec();
            h.resize(32, 0);
            h
        } else {
            Blake2s::hash(name.as_bytes())
        };
        Self {
            ck: h.clone(),
            h,
            k: None,
            n: 0,
        }
    }
    fn mix_hash(&mut self, data: &[u8]) {
        self.h = Blake2s::hash_two(&self.h, data);
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let o = hkdf(&self.ck, ikm, 2);
        self.ck = o[0].clone();
        self.k = Some(key32(&o[1]));
        self.n = 0;
    }
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let o = hkdf(&self.ck, ikm, 3);
        self.ck = o[0].clone();
        self.mix_hash(&o[1].clone());
        self.k = Some(key32(&o[2]));
        self.n = 0;
    }
    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Vec<u8> {
        let k = self.k.expect("a key is set");
        let pt = open(&k, self.n, &self.h, ct);
        self.n += 1;
        self.mix_hash(ct);
        pt
    }
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let o = hkdf(&self.ck, &[], 2);
        (key32(&o[0]), key32(&o[1]))
    }
}

fn x25519_dh(private: &[u8], public: &[u8]) -> Vec<u8> {
    use cryptoxide::x25519;
    let sk = x25519::SecretKey::from(key32(private));
    let pk = x25519::PublicKey::from(key32(public));
    x25519::dh(&sk, &pk).as_ref().to_vec()
}

fn x25519_public(private: &[u8]) -> Vec<u8> {
    use cryptoxide::x25519;
    x25519::base(&x25519::SecretKey::from(key32(private)))
        .as_ref()
        .to_vec()
}

fn mlkem_public(d: &[u8], z: &[u8]) -> Vec<u8> {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(d);
    seed[32..].copy_from_slice(z);
    let key = hiss::curve::mlkem::MlKem768PrivateKey::from_seed(&seed).expect("seed");
    key.public_key().as_ref().to_vec()
}

fn mlkem_encaps(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use cryptoxide::mlkem;
    let ek = mlkem::EncapsulationKey768::from_bytes(ek.try_into().expect("ek length"))
        .expect("valid ek");
    let (ct, k) = mlkem::encapsulate768(&ek, &key32(m));
    (ct.as_ref().to_vec(), k.as_ref().to_vec())
}

/// Opens every Data datagram with its direction's epoch-0 key (counters
/// here stay far below 65 536). Returns the plaintexts in trace order.
fn open_data(trace: &Trace, k_ab: &[u8; 32], k_ba: &[u8; 32]) -> Vec<Option<Vec<u8>>> {
    trace
        .iter()
        .map(|(from_a, d)| {
            (d[0] == 0x03).then(|| {
                let counter = u64::from_le_bytes(d[6..14].try_into().expect("counter"));
                assert!(counter < 65_536, "epoch 0 only");
                open(
                    if *from_a { k_ab } else { k_ba },
                    counter,
                    &d[..14],
                    &d[14..],
                )
            })
        })
        .collect()
}

// ═══════════════════════════════════════════════════════════════════════
// The text
// ═══════════════════════════════════════════════════════════════════════

struct Text(String);

impl Text {
    fn line(&mut self, s: &str) {
        self.0.push_str(s);
        self.0.push('\n');
    }
    fn hex(&mut self, label: &str, bytes: &[u8]) {
        let _ = writeln!(self.0, "{label} ({} bytes)", bytes.len());
        if bytes.is_empty() {
            self.line("  (empty)");
        }
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        for chunk in hex.as_bytes().chunks(64) {
            let _ = writeln!(self.0, "  {}", std::str::from_utf8(chunk).expect("ascii"));
        }
        self.0.push('\n');
    }
}

fn datagram_name(d: &[u8]) -> &'static str {
    match d[0] {
        0x01 => "HandshakeInit",
        0x02 => "HandshakeResp",
        0x03 => "Data",
        0x06 => "INIT_FRAG",
        0x07 => "RESP_FRAG",
        _ => "unknown",
    }
}

fn write_datagrams(t: &mut Text, trace: &Trace, plain: &[Option<Vec<u8>>]) {
    t.line("== Datagrams, in the order the network carried them ==");
    t.line("");
    for (i, ((from_a, d), p)) in trace.iter().zip(plain).enumerate() {
        let dir = if *from_a { "A -> B" } else { "B -> A" };
        t.hex(
            &format!("datagram {}, {dir}, {}", i + 1, datagram_name(d)),
            d,
        );
        if let Some(p) = p {
            t.hex(&format!("datagram {} plaintext", i + 1), p);
        }
    }
}

fn header(t: &mut Text, name: &str) {
    t.line(&format!("Handshake transcript: {name}"));
    t.line("");
    t.line("OUTPUT OF THE REFERENCE IMPLEMENTATION, not an independent derivation.");
    t.line("Defined in docs/spec/15-test-vectors.md, TV-11. Hex is wrapped at 64");
    t.line("characters. A is the initiator, B the responder. Values are listed in");
    t.line("the order the handshake consumes them.");
    t.line("");
    t.hex("prologue", PROLOGUE);
}

fn compare_or_bless(path: &str, published: &str, text: &str) {
    if std::env::var_os("SLITHER_BLESS_TRANSCRIPTS").is_some() {
        let full = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(full, text).expect("write transcript");
        return;
    }
    assert!(
        published == text,
        "{path} differs from the regenerated transcript"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// IK, X25519, ChaCha20-Poly1305, BLAKE2s
// ═══════════════════════════════════════════════════════════════════════

type DhId = SoftwareIdentity<dh::S, Recording>;

async fn dh_run() -> (Trace, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let (rng_a, log_a) = Recording::new(GEN_A);
    let (rng_b, log_b) = Recording::new(GEN_B);
    let id_a = DhId::from_scalar(STATIC_A, rng_a).expect("A");
    let id_b = DhId::from_scalar(STATIC_B, rng_b).expect("B");
    let pk_a = id_a.public_static().as_ref().to_vec();
    let pk_b = id_b.public_static().as_ref().to_vec();
    let key_b = *id_b.public_static();
    let a = endpoint(id_a, &net, addr_a(), EP_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), EP_B));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let answerer = b.clone();
    spawn_local(async move {
        let intro = answerer.accept().await.expect("intro");
        let claimed = intro.read_identity().await.expect("read_identity");
        let proven = claimed.authenticate().await.expect("authenticate");
        let _ = tx.send(proven.accept().await.expect("accept"));
    });
    let conn_a = a
        .connect(addr_b(), key_b)
        .expect("dial")
        .await
        .expect("dial");
    let conn_b = rx.recv().await.expect("B's connection");
    exchange_records(&conn_a, &conn_b).await;
    let trace = tap
        .snapshot()
        .into_iter()
        .map(|s| (s.src == addr_a(), s.bytes))
        .collect();
    let (la, lb) = (log_a.borrow().clone(), log_b.borrow().clone());
    drop(b);
    (trace, la, lb, pk_a, pk_b)
}

#[test]
fn ik_x25519_chachapoly_blake2s() {
    let name = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
    let (trace, log_a, log_b, pk_a, pk_b) = runtime(dh_run());
    assert_eq!(
        log_a.len(),
        1,
        "A's generator: one draw, the handshake's sub-seed"
    );
    assert_eq!(
        log_b.len(),
        1,
        "B's generator: one draw, the handshake's sub-seed"
    );
    let e_a = sub_stream(&log_a[0], &[32]).remove(0);
    let e_b = sub_stream(&log_b[0], &[32]).remove(0);
    assert_eq!(pk_a, x25519_public(&STATIC_A));
    assert_eq!(pk_b, x25519_public(&STATIC_B));

    // Message 1, read as the responder reads it.
    let init = &trace[0].1;
    assert!(trace[0].0 && init[0] == 0x01 && init.len() == 130);
    let msg1 = &init[6..init.len() - 16];
    let mut s = Sym::new(name);
    s.mix_hash(PROLOGUE);
    s.mix_hash(&pk_b);
    assert_eq!(&msg1[..32], &x25519_public(&e_a)[..], "A's ephemeral");
    s.mix_hash(&msg1[..32]);
    s.mix_key(&x25519_dh(&STATIC_B, &msg1[..32]));
    assert_eq!(s.decrypt_and_hash(&msg1[32..80]), pk_a, "A's static");
    s.mix_key(&x25519_dh(&STATIC_B, &pk_a));
    let ts = s.decrypt_and_hash(&msg1[80..108]);

    // Message 2, read as the initiator reads it.
    let resp_at = trace
        .iter()
        .position(|(a, d)| !a && d[0] == 0x02)
        .expect("resp");
    let resp = &trace[resp_at].1;
    assert_eq!(resp.len(), 74);
    let msg2 = &resp[10..resp.len() - 16];
    assert_eq!(&msg2[..32], &x25519_public(&e_b)[..], "B's ephemeral");
    s.mix_hash(&msg2[..32]);
    s.mix_key(&x25519_dh(&e_a, &msg2[..32]));
    s.mix_key(&x25519_dh(&STATIC_A, &msg2[..32]));
    assert!(s.decrypt_and_hash(&msg2[32..48]).is_empty());
    let (k_ab, k_ba) = s.split();
    let plain = open_data(&trace, &k_ab, &k_ba);

    let mut t = Text(String::new());
    header(&mut t, name);
    t.line("== Static keys (X25519: private key as the 32-byte scalar string) ==");
    t.line("");
    t.hex("A static private key", &STATIC_A);
    t.hex("A static public key", &pk_a);
    t.hex("B static private key", &STATIC_B);
    t.hex("B static public key", &pk_b);
    t.line("== Random values drawn, in order ==");
    t.line("");
    t.hex("1. A ephemeral private key (message 1, token e)", &e_a);
    t.hex("2. B ephemeral private key (message 2, token e)", &e_b);
    t.hex(
        "A sender_index as it appears on the wire (little-endian)",
        &init[2..6],
    );
    t.hex(
        "B sender_index as it appears on the wire (little-endian)",
        &resp[2..6],
    );
    t.line("== Message 1 payload (timestamp: ts_secs u64 BE, ts_nanos u32 BE) ==");
    t.line("");
    t.hex("timestamp payload", &ts);
    t.line("== Transport keys (Split) ==");
    t.line("");
    t.hex("A -> B key", &k_ab);
    t.hex("B -> A key", &k_ba);
    write_datagrams(&mut t, &trace, &plain);
    compare_or_bless(DH_FILE, DH_PUBLISHED, &t.0);
}

// ═══════════════════════════════════════════════════════════════════════
// pqIK, ML-KEM-768, ChaCha20-Poly1305, BLAKE2s
// ═══════════════════════════════════════════════════════════════════════

type KemId = SoftwareKemIdentity<kem::S, Recording>;

async fn kem_run() -> (Trace, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let (rng_a, log_a) = Recording::new(GEN_A);
    let (rng_b, log_b) = Recording::new(GEN_B);
    let id_a = KemId::generate(rng_a).expect("A");
    let id_b = KemId::generate(rng_b).expect("B");
    let pk_a = id_a.public_static().as_ref().to_vec();
    let pk_b = id_b.public_static().as_ref().to_vec();
    let key_b = id_b.public_static().clone();
    let a = endpoint(id_a, &net, addr_a(), EP_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), EP_B));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let answerer = b.clone();
    spawn_local(async move {
        let intro = answerer.accept().await.expect("intro");
        let claimed = intro.read_identity().await.expect("read_identity");
        let checked = claimed.check_claim().await.expect("check_claim");
        let handle = checked.answer().await.expect("answer");
        let _ = tx.send(handle.await.expect("confirmed"));
    });
    let conn_a = a
        .connect(addr_b(), key_b)
        .expect("dial")
        .await
        .expect("dial");
    let conn_b = rx.recv().await.expect("B's connection");
    exchange_records(&conn_a, &conn_b).await;
    let trace = tap
        .snapshot()
        .into_iter()
        .map(|s| (s.src == addr_a(), s.bytes))
        .collect();
    let (la, lb) = (log_a.borrow().clone(), log_b.borrow().clone());
    drop(b);
    (trace, la, lb, pk_a, pk_b)
}

fn reassemble(trace: &Trace, kind: u8, header: usize) -> Vec<u8> {
    let mut parts: Vec<(u8, Vec<u8>)> = trace
        .iter()
        .filter(|(_, d)| d[0] == kind)
        .map(|(_, d)| (d[header - 1], d[header..d.len() - 16].to_vec()))
        .collect();
    parts.sort_by_key(|p| p.0);
    parts.into_iter().flat_map(|p| p.1).collect()
}

#[test]
fn pqik_mlkem768_chachapoly_blake2s() {
    let name = "Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2s";
    let (trace, log_a, log_b, pk_a, pk_b) = runtime(kem_run());
    assert_eq!(
        log_a.len(),
        2,
        "A's generator: the static's sub-seed, then the handshake's"
    );
    assert_eq!(
        log_b.len(),
        2,
        "B's generator: the static's sub-seed, then the handshake's"
    );
    let st_a = sub_stream(&log_a[0], &[32, 32]);
    let st_b = sub_stream(&log_b[0], &[32, 32]);
    assert_eq!(
        pk_a,
        mlkem_public(&st_a[0], &st_a[1]),
        "A's static from d, z"
    );
    assert_eq!(
        pk_b,
        mlkem_public(&st_b[0], &st_b[1]),
        "B's static from d, z"
    );
    // A: skem coins m, then the ephemeral's d and z. B: ekem m, skem m.
    let ra = sub_stream(&log_a[1], &[32, 32, 32]);
    let rb = sub_stream(&log_b[1], &[32, 32]);

    let msg1 = reassemble(&trace, 0x06, 7);
    assert_eq!(msg1.len(), 3500);
    let mut s = Sym::new(name);
    s.mix_hash(PROLOGUE);
    s.mix_hash(&pk_b);
    let (ct, k) = mlkem_encaps(&pk_b, &ra[0]);
    assert_eq!(&msg1[..1088], &ct[..], "skem ciphertext from A's coins");
    s.mix_hash(&ct);
    s.mix_key_and_hash(&k);
    let ek_e = mlkem_public(&ra[1], &ra[2]);
    assert_eq!(&msg1[1088..2272], &ek_e[..], "A's ephemeral from d, z");
    s.mix_hash(&ek_e);
    assert_eq!(s.decrypt_and_hash(&msg1[2272..3472]), pk_a, "A's static");
    let ts = s.decrypt_and_hash(&msg1[3472..3500]);

    let msg2 = reassemble(&trace, 0x07, 11);
    assert_eq!(msg2.len(), 2208);
    let (ct_e, k_e) = mlkem_encaps(&ek_e, &rb[0]);
    assert_eq!(&msg2[..1088], &ct_e[..], "ekem ciphertext from B's coins");
    s.mix_hash(&ct_e);
    s.mix_key(&k_e);
    let (ct_s, k_s) = mlkem_encaps(&pk_a, &rb[1]);
    assert_eq!(
        s.decrypt_and_hash(&msg2[1088..2192]),
        ct_s,
        "skem ciphertext"
    );
    s.mix_key_and_hash(&k_s);
    assert!(s.decrypt_and_hash(&msg2[2192..2208]).is_empty());
    let (k_ab, k_ba) = s.split();
    let plain = open_data(&trace, &k_ab, &k_ba);

    let mut t = Text(String::new());
    header(&mut t, name);
    t.line("== Static keys (ML-KEM-768: private key as the FIPS 203 seed d, z) ==");
    t.line("");
    t.hex("A static private key: d", &st_a[0]);
    t.hex("A static private key: z", &st_a[1]);
    t.hex("A static public key (encapsulation key)", &pk_a);
    t.hex("B static private key: d", &st_b[0]);
    t.hex("B static private key: z", &st_b[1]);
    t.hex("B static public key (encapsulation key)", &pk_b);
    t.line("== Random values drawn by the handshake, in order ==");
    t.line("");
    t.hex(
        "1. A encapsulation coins m (message 1, token skem, to B's static)",
        &ra[0],
    );
    t.hex("2. A ephemeral key pair: d (message 1, token e)", &ra[1]);
    t.hex("3. A ephemeral key pair: z (message 1, token e)", &ra[2]);
    t.hex(
        "4. B encapsulation coins m (message 2, token ekem, to A's ephemeral)",
        &rb[0],
    );
    t.hex(
        "5. B encapsulation coins m (message 2, token skem, to A's static)",
        &rb[1],
    );
    let init = &trace.iter().find(|(_, d)| d[0] == 0x06).expect("frag").1;
    let resp = &trace.iter().find(|(_, d)| d[0] == 0x07).expect("frag").1;
    t.hex(
        "A sender_index as it appears on the wire (little-endian)",
        &init[2..6],
    );
    t.hex(
        "B sender_index as it appears on the wire (little-endian)",
        &resp[2..6],
    );
    t.line("== Message 1 payload (timestamp: ts_secs u64 BE, ts_nanos u32 BE) ==");
    t.line("");
    t.hex("timestamp payload", &ts);
    t.line("== Transport keys (Split) ==");
    t.line("");
    t.hex("A -> B key", &k_ab);
    t.hex("B -> A key", &k_ba);
    write_datagrams(&mut t, &trace, &plain);
    compare_or_bless(KEM_FILE, KEM_PUBLISHED, &t.0);
}
