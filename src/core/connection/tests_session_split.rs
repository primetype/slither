//! Acceptance tests for seam part one, the session split (CONTRACT-SG1
//! section 5.1, slice SG1): the session half of a suite is its own public
//! trait, `SessionKeys`, which `Handshake` requires and which the KEM stamp
//! implements too, so the crate-private connection core is bounded on it
//! and admits a KEM suite (ruling 307 (2): "`Connection`, the streams and
//! the compat adapters are re-bounded on a session trait split out of
//! `Handshake`").
//!
//! * T1: a KEM session seals and opens through `SessionKeys` alone.
//! * T2: a KEM **initiator** session installed in the core seals a Data
//!   packet the responder's raw half opens. No responder core is built:
//!   ruling 292 item 2, "No `Connection` exists for an unconfirmed KEM
//!   responder session".
//! * T3: the DH arming credit is the suite's own two lengths.
//! * T7: the credit entry points have only the DH callers (source fence).
//! * T8: no `Send` or `Sync` bound on the session trait or on either
//!   stamp's impl of it (source fence).
//!
//! Every expected value is a literal; nothing is asserted against a
//! formula the implementation uses. Deterministic: seeded identities, no
//! clock read beyond one `Instant` passed in, no sleep, no network; the two
//! source fences read files under `CARGO_MANIFEST_DIR`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::testfix::{Wire, handshake_pair, parse_frames};
use super::{AnchorCredit, ConnOutput, Connection};
use crate::constants::{MSG1_PAYLOAD_LEN, PROLOGUE, REKEY_EPOCH_MSGS};
use crate::core::{EstablishedSession, Install, Role, Transmit};
use crate::identity::Identity;
use crate::identity::kem::{KemPrivateKeyOf, SoftwareKem};
use crate::packet::kem_handshake::{KemHandshake, KemPublicKeyFor};
use crate::packet::{Inbound, ReferenceSuite, SessionKeys, classify, classify_data};
use crate::testutil::kem::CountingKemIdentity;

// ═══════════════════════════════════════════════════════════════════════
// Suites
// ═══════════════════════════════════════════════════════════════════════

// One KEM stamp per module: each invocation stamps hiss's `PqIK` or
// `PqIKpsk1` machine under that name (kem_seam_tests.rs declares its own
// the same way; they are private to it).
mod ik768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk768 {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod ik1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk1024 {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}

type Ik768 = ik768::Suite;
type Psk768 = psk768::Suite;
type Ik1024 = ik1024::Suite;
type Psk1024 = psk1024::Suite;

// A DH suite whose lengths differ from the reference suite's, declared as
// tests_suite_amplification.rs:80-85 declares its own (private to it).
mod x448_suite {
    crate::channel! {
        pub(crate) XSuite<hiss::curve::x448::X448, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}
use x448_suite::XSuite as X448Suite;

// ═══════════════════════════════════════════════════════════════════════
// Literals and the KEM handshake driver
// ═══════════════════════════════════════════════════════════════════════

/// The 12-byte message-1 payload every KEM handshake here writes.
const PAYLOAD: [u8; MSG1_PAYLOAD_LEN] = *b"sg1-session!";

/// Associated data for the records T1 seals (any fixed bytes do).
const AD: &[u8] = b"sg1 session split ad";

/// Initiator and responder identity seeds: distinct, so the statics differ.
const INI_SEED: [u8; 32] = [0x51; 32];
const RES_SEED: [u8; 32] = [0x62; 32];

/// The pqIKpsk1 PSK both ends share. Not all-zero.
const SHARED_PSK: [u8; 32] = [0x3c; 32];

fn shared_psk() -> hiss::psk::Psk {
    hiss::psk::Psk::from_bytes(SHARED_PSK)
}

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(REKEY_EPOCH_MSGS).expect("REKEY_EPOCH_MSGS is non-zero")
}

/// An identity's `open()`, infallible for the counting identity.
fn open_id<I: Identity>(id: &I) -> (I::Provider, KemPrivateKeyOf<I>) {
    match id.open() {
        Ok(pair) => pair,
        Err(e) => panic!("KemIdentity::open failed: {e}"),
    }
}

/// The session halves of one real KEM handshake on suite `S`.
struct KemHalves<S: KemHandshake> {
    /// The initiator `Transport`'s split (responder proven at message 2).
    i_seal: <S as SessionKeys>::Seal,
    i_open: <S as SessionKeys>::Open,
    /// The responder `Pending`'s split, through `into_unverified_halves`.
    r_seal: <S as SessionKeys>::Seal,
    r_open: <S as SessionKeys>::Open,
    /// The responder's static: the parameter set's encapsulation key.
    r_static: KemPublicKeyFor<S>,
}

/// Complete one pqIK / pqIKpsk1 handshake through the crate-private KEM
/// ladder (no fragmentation or gate: those are kem_seam_tests.rs's
/// subject), and split both ends into their datagram halves.
fn kem_halves<S>(psk: &S::Psk) -> KemHalves<S>
where
    S: KemHandshake<Kem: SoftwareKem>,
{
    let ini = CountingKemIdentity::<S>::seeded(INI_SEED);
    let res = CountingKemIdentity::<S>::seeded(RES_SEED);
    let r_static = res.public_static().clone();

    let (provider, key) = open_id(&ini);
    let state = S::initiator(provider, PROLOGUE, r_static.clone());
    let (msg1, sent) = S::write_msg1(state, key, psk, &PAYLOAD).expect("write_msg1");

    let (provider, key) = open_id(&res);
    let state = S::responder(provider, PROLOGUE, key).expect("responder");
    let (_claimed, mid) = S::read_msg1_intro(state, &msg1).expect("read_msg1_intro");
    let (_payload, read) = S::complete(mid, psk).expect("complete");
    let (msg2, pending) = S::write_msg2(read).expect("write_msg2");
    let (r_seal, r_open) = S::into_unverified_halves(pending, epoch());

    let transport = S::read_msg2(sent, &msg2).expect("read_msg2");
    let (i_seal, i_open) = S::into_datagram(transport, epoch());

    KemHalves {
        i_seal,
        i_open,
        r_seal,
        r_open,
        r_static,
    }
}

/// Seal through `SessionKeys` only: returns the counter and the record.
fn seal_rec<S: KemHandshake>(seal: &mut <S as SessionKeys>::Seal, pt: &[u8]) -> (u64, Vec<u8>) {
    let mut out = vec![0u8; pt.len() + S::AEAD_TAG_LEN];
    let (counter, n) = <S as SessionKeys>::seal(seal, AD, pt, &mut out).expect("seal");
    out.truncate(n);
    (counter, out)
}

/// Open through `SessionKeys` only.
fn open_rec<S: SessionKeys>(open: &mut S::Open, counter: u64, record: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; record.len()];
    let n = <S as SessionKeys>::open(open, counter, AD, record, &mut out)
        .unwrap_or_else(|e| panic!("record at counter {counter} did not open: {e:?}"));
    out.truncate(n);
    out
}

/// The type-level pin of T1: on a KEM suite the session trait's peer-key
/// type **is** the parameter set's encapsulation key. Compiles only if the
/// KEM stamp's `SessionKeys` impl pins `RemoteStatic` to it.
fn remote_static_is_the_encapsulation_key<S: KemHandshake>(
    key: <S as SessionKeys>::RemoteStatic,
) -> <S::Kem as hiss::curve::Curve>::PublicKey {
    key
}

/// Drain one core to §16.4's terminal `Timeout`, returning its transmits.
fn drain_transmits<C: SessionKeys>(conn: &mut Connection<C>) -> Vec<Transmit> {
    let mut out = Vec::new();
    for _ in 0..10_000 {
        match conn.poll_output() {
            ConnOutput::Transmit(t) => out.push(t),
            ConnOutput::Timeout(_) => return out,
            ConnOutput::Event(_) | ConnOutput::ToEndpoint(_) => {}
        }
    }
    panic!("poll_output() did not reach the terminal Timeout (§16.4)");
}

// ═══════════════════════════════════════════════════════════════════════
// T1 — a KEM session seals and opens through the session trait
// ═══════════════════════════════════════════════════════════════════════

/// One T1 run on suite `S`. Returns the session id, so the caller can
/// check that four independent handshakes did not share one.
fn session_trait_round_trip<S>(psk: &S::Psk) -> hiss::noise::SessionId
where
    S: KemHandshake<Kem: SoftwareKem>,
{
    let KemHalves {
        mut i_seal,
        mut i_open,
        mut r_seal,
        mut r_open,
        r_static,
    } = kem_halves::<S>(psk);

    // Type-level pin, exercised: the responder's encapsulation key goes in
    // as `RemoteStatic` and comes out as the parameter set's key.
    let back = remote_static_is_the_encapsulation_key::<S>(r_static.clone());
    assert_eq!(
        AsRef::<[u8]>::as_ref(&back),
        AsRef::<[u8]>::as_ref(&r_static),
        "RemoteStatic round-trips the encapsulation key"
    );

    // Initiator to responder: two records, counters 0 then 1.
    let (c0, rec0) = seal_rec::<S>(&mut i_seal, b"sg1-i2r-0");
    let (c1, rec1) = seal_rec::<S>(&mut i_seal, b"sg1-i2r-1");
    assert_eq!(c0, 0, "the initiator's first record seals at counter 0");
    assert_eq!(c1, 1, "the initiator's second record seals at counter 1");
    assert_eq!(
        <S as SessionKeys>::next_counter(&i_seal),
        2,
        "next_counter on the initiator seal half after two seals"
    );
    assert_eq!(open_rec::<S>(&mut r_open, c0, &rec0), b"sg1-i2r-0");
    assert_eq!(open_rec::<S>(&mut r_open, c1, &rec1), b"sg1-i2r-1");

    // Responder to initiator: one record, counter 0.
    let (r0, rrec0) = seal_rec::<S>(&mut r_seal, b"sg1-r2i-0");
    assert_eq!(r0, 0, "the responder's first record seals at counter 0");
    assert_eq!(
        <S as SessionKeys>::next_counter(&r_seal),
        1,
        "next_counter on the responder seal half after one seal"
    );
    assert_eq!(open_rec::<S>(&mut i_open, r0, &rrec0), b"sg1-r2i-0");

    // One session id, read off either seal half.
    let i_sid = <S as SessionKeys>::session_id(&i_seal).clone();
    let r_sid = <S as SessionKeys>::session_id(&r_seal).clone();
    assert_eq!(i_sid, r_sid, "session_id is equal on the two seal halves");
    i_sid
}

/// T1. pqIK and pqIKpsk1 over ML-KEM-768 and ML-KEM-1024: a KEM session's
/// seal, open, next_counter and session_id all answer through
/// `<S as SessionKeys>`, the trait split out of `Handshake` (ruling 307
/// (2)), with no `KemHandshake` path named for them.
#[test]
fn kem_sessions_seal_and_open_through_the_session_trait() {
    let ids = [
        session_trait_round_trip::<Ik768>(&()),
        session_trait_round_trip::<Psk768>(&shared_psk()),
        session_trait_round_trip::<Ik1024>(&()),
        session_trait_round_trip::<Psk1024>(&shared_psk()),
    ];
    // Four handshakes under four protocol names: a session_id that is a
    // constant would pass the per-run equality above, and fails here.
    for (a, x) in ids.iter().enumerate() {
        for (b, y) in ids.iter().enumerate().skip(a + 1) {
            assert_ne!(x, y, "runs {a} and {b} report one session id");
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T2 — a KEM initiator session installed in the connection core
// ═══════════════════════════════════════════════════════════════════════

/// T2. The core, bounded on `SessionKeys` alone, holds a KEM initiator
/// session: `connecting()` then an `Install` with `anchor_from_msg1:
/// false`, so §7.3's budget is never armed and the credit is never read.
/// The `AnchorCredit` literal is a test-only sentinel, not a KEM credit
/// (no KEM credit constructor exists; ruling 301's KEM amounts are slice
/// S5's). A datagram sent through the core arrives as one Data packet that
/// classify_data admits and the responder's raw open half opens.
///
/// One direction only: ruling 292 item 2, "No `Connection` exists for an
/// unconfirmed KEM responder session".
///
/// classify_data is the whole of the core's inbound gate since the split,
/// so this test also pins it whole: §3.1's Data row at 29/30 bytes, and on
/// every length, type byte and version, agreement with the reference
/// suite's `classify` on Data and a drop for everything else.
#[test]
fn kem_initiator_session_installed_in_the_core_seals_data_the_responder_opens() {
    type S = Ik768;
    let now = Instant::now();
    let KemHalves {
        i_seal,
        i_open,
        mut r_open,
        ..
    } = kem_halves::<S>(&());
    // The address the smoke fixture's v4(2) builds.
    let anchor = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4002);

    let mut conn = Connection::<S>::connecting([0x5cu8; 32]);
    conn.handle_endpoint_event_with_credit(
        now,
        Install {
            session: EstablishedSession {
                seal: i_seal,
                open: i_open,
                our_index: 0x1111_1111,
                peer_index: 0x2222_2222,
                anchor,
            },
            role: Role::Initiator,
            anchor_from_msg1: false,
        },
        AnchorCredit {
            init: u64::MAX,
            resp: u64::MAX,
        },
    );

    // The premise: the budget was never armed, so the sentinel was never
    // read. An install that arms without `anchor_from_msg1` reads it and
    // reports Some((u64::MAX, u64::MAX)) here.
    assert_eq!(
        conn.amplification_budget(),
        None,
        "a connecting() core installed with anchor_from_msg1 false arms no budget"
    );
    assert!(conn.is_established(), "the KEM session is installed");

    let sent = conn.send_datagram(now, b"sg1-core");
    assert!(sent.is_ok(), "send_datagram refused: {sent:?}");
    let transmits = drain_transmits(&mut conn);
    assert_eq!(
        transmits.len(),
        1,
        "exactly one datagram: the install emits none, send_datagram one"
    );
    let t = &transmits[0];
    assert_eq!(t.to, anchor, "the Data packet goes to the anchor");

    let Some(Inbound::Data {
        header,
        ad,
        ciphertext,
    }) = classify_data(&t.data)
    else {
        panic!("the core's datagram did not classify as Data");
    };
    assert_eq!(header.receiver_index, 0x2222_2222, "the peer's index");
    assert_eq!(header.counter, 0, "the session's first sealed counter");

    let mut out = vec![0u8; ciphertext.len()];
    let n = <S as SessionKeys>::open(&mut r_open, header.counter, ad, ciphertext, &mut out)
        .unwrap_or_else(|e| panic!("the responder's open half refused the packet: {e:?}"));
    out.truncate(n);
    let datagrams: Vec<Vec<u8>> = parse_frames(&out)
        .into_iter()
        .filter_map(|w| match w {
            Wire::Datagram { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(
        datagrams,
        vec![b"sg1-core".to_vec()],
        "the plaintext carries the one DATAGRAM frame sent"
    );

    // §3.1's Data row through the same entry point the core now calls:
    // 14 header bytes + a 16-byte tag (the tag-only keepalive) is the
    // shortest Data packet; one byte less is a drop.
    let shortest: Vec<u8> = [&t.data[..14], &[0u8; 16][..]].concat();
    assert_eq!(shortest.len(), 30);
    assert!(
        matches!(classify_data(&shortest), Some(Inbound::Data { .. })),
        "a 30-byte Data packet is admitted"
    );
    assert_eq!(
        classify_data(&shortest[..29]),
        None,
        "a 29-byte Data packet is dropped"
    );

    // The rest of the core's gate. Since the split the core calls
    // classify_data, not classify::<C>, so the size cap, the type byte and
    // the version are pinned here or nowhere: on every input classify_data
    // returns classify::<ReferenceSuite>'s Data verbatim and drops
    // everything else, handshake types included.
    let mut buf: Vec<u8> = (0..1202u32).map(|i| (i * 37 + 11) as u8).collect();
    let (mut data, mut handshakes) = (0usize, 0usize);
    for version in [0x01u8, 0x02] {
        for ty in 0..=u8::MAX {
            buf[0] = ty;
            buf[1] = version;
            for len in 0..=buf.len() {
                let d = &buf[..len];
                match (classify::<ReferenceSuite>(d), classify_data(d)) {
                    (Some(dh @ Inbound::Data { .. }), Some(core)) => {
                        assert_eq!(core, dh, "type {ty:#04x}, version {version:#04x}, {len} B");
                        data += 1;
                    }
                    (Some(Inbound::Init { .. } | Inbound::Resp { .. }), None) => handshakes += 1,
                    (None, None) => {}
                    (dh, core) => panic!(
                        "type {ty:#04x}, version {version:#04x}, {len} B: \
                         classify {dh:?}, classify_data {core:?}"
                    ),
                }
            }
        }
    }
    assert_eq!(
        data, 1171,
        "Data is type 0x03 at version 0x01 and 30..=1200 bytes, and nothing else"
    );
    assert_eq!(
        handshakes, 2,
        "the 196-byte Init and the 107-byte Resp exist, and classify_data drops both"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T3 — the DH arming credit is the suite's own two lengths
// ═══════════════════════════════════════════════════════════════════════

/// T3. Ruling 301: "Every classical suite keeps today's arming at the
/// message 1 anchor, credited with `C::INIT_PACKET_LEN` and charged
/// `C::RESP_PACKET_LEN`". (a) the reference suite's 196/107; (b) X448's
/// 178/98, §2.3's arithmetic at PK 56 (msg1 156 + 22, msg2 72 + 26), where
/// the flat `crate::constants` lengths would read 196/107; (c) the accept
/// path, which the DH route still reaches through `established`, arms
/// with exactly those values.
#[test]
fn dh_arming_credit_is_the_suites_own_lengths() {
    // (a)
    assert_eq!(
        AnchorCredit::dh::<ReferenceSuite>(),
        AnchorCredit {
            init: 196,
            resp: 107,
        },
        "the reference suite's INIT_PACKET_LEN / RESP_PACKET_LEN"
    );

    // (b)
    assert_eq!(
        AnchorCredit::dh::<X448Suite>(),
        AnchorCredit {
            init: 178,
            resp: 98,
        },
        "X448's own INIT_PACKET_LEN / RESP_PACKET_LEN, not the flat constants"
    );

    // (c) A responder accepted on the reference suite: received 196 (the
    // msg1), sent 107 (the msg2, endpoint-side) plus every byte the core
    // itself transmits from that anchor's budget.
    let now = Instant::now();
    let (_a_session, b_session) = handshake_pair();
    let mut conn =
        Connection::<ReferenceSuite>::established(now, [0x33u8; 32], b_session, Role::Responder);
    let sent: u64 = drain_transmits(&mut conn)
        .iter()
        .map(|t| t.data.len() as u64)
        .sum();
    assert_eq!(
        conn.amplification_budget(),
        Some((107 + sent, 196)),
        "(sent, received) after the accept path's arming"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Source fences: helpers
// ═══════════════════════════════════════════════════════════════════════

/// Each line cut at its first `//` (doc comments included), so prose that
/// quotes a rule cannot trip the fence enforcing it.
fn code_of(src: &str) -> String {
    src.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whole-word occurrences of `token` in `hay`: `DatagramSend` is not a
/// `Send`.
fn count_words(hay: &str, token: &str) -> usize {
    let bytes = hay.as_bytes();
    hay.match_indices(token)
        .filter(|&(at, _)| {
            let end = at + token.len();
            (at == 0 || !is_word_byte(bytes[at - 1]))
                && (end == bytes.len() || !is_word_byte(bytes[end]))
        })
        .count()
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_src(rel: &str) -> String {
    let path = manifest_dir().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// `path` relative to the crate root, `/`-separated.
fn rel_path(path: &Path) -> String {
    path.strip_prefix(manifest_dir())
        .expect("a path under the crate root")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// The item that begins at byte `start` of comment-stripped `code`: its
/// header (supertraits, generics, where-clauses) through the brace that
/// closes its body, found by brace matching.
fn item_at(code: &str, start: usize) -> &str {
    let open = start
        + code[start..]
            .find('{')
            .expect("the item has a brace-delimited body");
    let mut depth = 0usize;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[start..=open + i];
                }
            }
            _ => {}
        }
    }
    panic!("the item at byte {start} has no closing brace");
}

// ═══════════════════════════════════════════════════════════════════════
// T7 — the credit entry points have only the DH callers
// ═══════════════════════════════════════════════════════════════════════

/// T7. With the core bounded on `SessionKeys`, a KEM responder `Install`
/// type-checks, so ruling 292 item 2 ("No `Connection` exists for an
/// unconfirmed KEM responder session") no longer rests on the type. What
/// holds it in this slice: the only non-test callers of
/// `established_with_credit` / `handle_endpoint_event_with_credit` are the
/// two DH entry points, and no `AnchorCredit { .. }` literal exists outside
/// the type's own definition (`dh()` builds with `Self { .. }`).
///
/// It also pins that no other constructor exists (contract section 4: no
/// KEM constructor of `AnchorCredit` in this slice): `impl AnchorCredit`
/// holds `dh` alone, the derive list has no `Default`, and the type is
/// named exactly at its seven DH-route uses, so neither a `Self { .. }`
/// constructor nor a trait impl for it can land without a red here.
///
/// Scope: every `.rs` under `src/` except `src/testutil/**` and any file
/// whose name contains `test`; in `src/core/connection/mod.rs`, only the
/// text before its `mod smoke {` line; `//` comments stripped line-wise.
#[test]
fn credit_entry_points_have_only_the_dh_callers() {
    let root = manifest_dir().join("src");
    let mut files: Vec<(String, String)> = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let rel = rel_path(&path);
            let name = path
                .file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned();
            if rel.starts_with("src/testutil/") || name.contains("test") {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            files.push((rel, text));
        }
    }

    // The walk found the tree, not an empty directory: the files a third
    // caller would most plausibly land in are in scope.
    for must in [
        "src/core/connection/mod.rs",
        "src/core/connection/session.rs",
        "src/core/mod.rs",
        "src/core/endpoint/mod.rs",
        "src/core/endpoint/staged.rs",
        "src/core/endpoint/routing.rs",
        "src/shell/driver.rs",
        "src/packet/kem_handshake.rs",
        "src/packet/kem_suite.rs",
    ] {
        assert!(
            files.iter().any(|(rel, _)| rel == must),
            "the fence's scope lacks {must}"
        );
    }
    assert!(
        files.len() >= 40,
        "only {} files scanned under src/",
        files.len()
    );
    assert!(
        !files
            .iter()
            .any(|(rel, _)| rel.ends_with("tests_session_split.rs")),
        "the fence scans its own file"
    );

    let mut core_seen = false;
    for (rel, text) in &files {
        if rel == "src/core/connection/mod.rs" {
            core_seen = true;
            let cut = text
                .lines()
                .position(|l| l.trim() == "mod smoke {")
                .expect("src/core/connection/mod.rs has its `mod smoke {` line");
            let production = text.lines().take(cut).collect::<Vec<_>>().join("\n");
            let code = code_of(&production);
            assert_eq!(
                code.matches("_with_credit(").count(),
                5,
                "{rel}: `_with_credit(` is the two definitions, the two DH delegations and the one KEM delegation (slice S5)"
            );
            assert_eq!(
                code.matches("AnchorCredit {").count(),
                2,
                "{rel}: `AnchorCredit {{` is `struct AnchorCredit {{` and `impl AnchorCredit {{`"
            );
            assert_eq!(
                code.matches("AnchorCredit::dh::<C>()").count(),
                2,
                "{rel}: `AnchorCredit::dh::<C>()` is the two DH delegations"
            );
            // Every use of the type, whatever its formatting: the struct,
            // its one impl, the two `dh::<C>()` delegations and the three
            // `credit: AnchorCredit` parameters (`established_with_credit`,
            // `handle_endpoint_event_with_credit`, `install`). A trait impl
            // for it, or a call such as `AnchorCredit::default()`, is an
            // eighth.
            assert_eq!(
                count_words(&code, "AnchorCredit"),
                8,
                "{rel}: `AnchorCredit` is named exactly where the DH route and the one KEM delegation need it"
            );
            // A constructor written `Self { .. }` inside `impl AnchorCredit`,
            // the form `dh()` itself uses, names the type nowhere: the impl
            // holds exactly one function, and it is `dh`.
            let at = code
                .find("impl AnchorCredit {")
                .unwrap_or_else(|| panic!("{rel}: `impl AnchorCredit {{` is absent"));
            let credit_impl = item_at(&code, at);
            assert_eq!(
                count_words(credit_impl, "fn"),
                2,
                "{rel}: `impl AnchorCredit` holds `dh` and ruling 301's one KEM constructor (slice S5)"
            );
            assert!(
                credit_impl.contains("fn kem(init: u64, resp: u64) -> Self"),
                "{rel}: the second constructor is `kem`, built from amounts the endpoint passes in"
            );
            assert!(
                credit_impl.contains("fn dh<C: crate::packet::Channel>() -> Self"),
                "{rel}: the one constructor is `dh`, over a DH suite's `Channel`"
            );
            // Nor a derived one: the derive list carries no `Default`.
            let lines: Vec<&str> = code.lines().collect();
            let def = lines
                .iter()
                .position(|l| l.trim() == "pub(crate) struct AnchorCredit {")
                .unwrap_or_else(|| panic!("{rel}: `pub(crate) struct AnchorCredit {{` is absent"));
            let attrs = lines[..def]
                .iter()
                .rev()
                .take_while(|l| l.trim().starts_with("#[") || l.trim().is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                attrs.contains("#[derive(") && count_words(&attrs, "Default") == 0,
                "{rel}: AnchorCredit's derive list carries no `Default`: {attrs:?}"
            );
        } else {
            let code = code_of(text);
            assert!(
                !code.contains("AnchorCredit"),
                "{rel} names AnchorCredit outside the connection core"
            );
            assert!(
                !code.contains("_with_credit("),
                "{rel} calls a credit entry point outside the connection core"
            );
        }
    }
    assert!(core_seen, "src/core/connection/mod.rs was not scanned");
}

// ═══════════════════════════════════════════════════════════════════════
// T8 — no Send or Sync bound on the session trait
// ═══════════════════════════════════════════════════════════════════════

/// T8. The session trait and both stamps' impls of it carry no `Send` and
/// no `Sync` bound: the identity seam's "No `Send`, deliberately" rule
/// (src/identity.rs's module documentation; ruling 291 refers to it), now
/// that the KEM session half's Seal and Open live in `SessionKeys`, which
/// kem_seam_tests.rs's `no_send_or_sync_bound_on_the_kem_seam` does not
/// scan. A bound on an associated type that no test instantiates with a
/// `!Send` type would compile; this fence is what catches it.
///
/// Scanned: the `pub trait SessionKeys` item in src/packet/handshake.rs
/// (supertraits, associated-type bounds, where-clauses and body), and every
/// `impl … SessionKeys for $name` block in src/packet/suite.rs and
/// src/packet/kem_suite.rs; comments stripped. Each scan first asserts it
/// found what it scans.
/// What a scanned block must contain, so a fence that matched the wrong
/// text (or an empty one) cannot pass for free.
const SESSION_ANCHORS: [&str; 5] = [
    "type RemoteStatic",
    "type Seal",
    "type Open",
    "fn seal",
    "fn open",
];

#[test]
fn no_send_or_sync_bound_on_the_session_trait() {
    let mut blocks: Vec<(String, String)> = Vec::new();

    let handshake = code_of(&read_src("src/packet/handshake.rs"));
    let starts: Vec<usize> = handshake
        .match_indices("pub trait SessionKeys")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "src/packet/handshake.rs declares `pub trait SessionKeys` once"
    );
    let item = item_at(&handshake, starts[0]);
    for anchor in SESSION_ANCHORS {
        assert!(
            item.contains(anchor),
            "src/packet/handshake.rs: the SessionKeys item lacks `{anchor}`"
        );
    }
    blocks.push((
        "src/packet/handshake.rs: trait SessionKeys".into(),
        item.into(),
    ));

    for rel in ["src/packet/suite.rs", "src/packet/kem_suite.rs"] {
        let code = code_of(&read_src(rel));
        let mut found = 0usize;
        for (at, _) in code.match_indices("SessionKeys for $name") {
            let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
            let item = item_at(&code, line_start);
            assert!(
                item.trim_start().starts_with("impl"),
                "{rel}: `SessionKeys for $name` is not an impl header"
            );
            for anchor in SESSION_ANCHORS {
                assert!(
                    item.contains(anchor),
                    "{rel}: the SessionKeys impl lacks `{anchor}`"
                );
            }
            blocks.push((format!("{rel}: impl SessionKeys #{found}"), item.into()));
            found += 1;
        }
        assert!(found >= 1, "{rel}: no `impl … SessionKeys for $name` block");
    }
    assert!(blocks.len() >= 3, "the trait and both stamps' impls");

    for (what, block) in &blocks {
        assert_eq!(count_words(block, "Send"), 0, "{what} names Send");
        assert_eq!(count_words(block, "Sync"), 0, "{what} names Sync");
    }
}
