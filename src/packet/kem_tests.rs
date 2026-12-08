//! Acceptance tests for the KEM wire family (rulings 288 and 289): the
//! crate-private suite declarations, their derived sizes, the
//! `INIT_FRAG`/`RESP_FRAG` fragment codec and the per-family pre-AEAD gate.
//!
//! Written from rulings 288 and 289, whose sentences the tests quote, not
//! from the implementation. Every expected size, count, per-index length,
//! offset, code and name below is a **literal** taken from the rulings;
//! nothing is asserted against the formula the implementation uses to
//! derive it. Where a value is also computed here (mac1's keyed BLAKE2b,
//! the reassembled message), it is computed from primitives, never through
//! the item under test.
//!
//! Deterministic throughout: seeded `ChaCha20Rng` only, no clock, no sleep,
//! no network, no file access beyond `include_str!`.

use packtool::Packet;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::constants::{self, kem};
use crate::packet::fragment::{self, frame_init_frags, frame_resp_frags};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::kem_suite::{KemChannel, init_frag_len, resp_frag_len};
use crate::packet::{Inbound, InitHeader, Mac1Key, ReferenceSuite, RespHeader, classify};

// ═══════════════════════════════════════════════════════════════════════
// The test suites: one module per macro invocation (each stamps `PqIK` or
// `PqIKpsk1` into its own module).
// ═══════════════════════════════════════════════════════════════════════

mod ik_768_chacha_blake2b {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk_768_chacha_blake2b {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod ik_768_aesgcm_sha512 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod psk_768_aesgcm_sha512 {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod ik_1024_chacha_blake2b {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod psk_1024_chacha_blake2b {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod ik_1024_aesgcm_sha512 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod psk_1024_aesgcm_sha512 {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
// A fifth hash, at no cost: SHA-384 (hiss 0.5.4) with ChaChaPoly, so the
// cipher and the hash vary independently of the two pairs above.
mod ik_1024_chacha_sha384 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Sha384>;
    }
}
mod psk_1024_chacha_sha384 {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Sha384>;
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Ruling literals, per parameter set
// ═══════════════════════════════════════════════════════════════════════

/// The parameter set's row of ruling 288 item 7 and ruling 289 item 4,
/// written out as the rulings print it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    MlKem768,
    MlKem1024,
}

/// One parameter set's literals.
struct Row {
    /// Canonical static (ML-KEM encapsulation key) length, 288 item 7.
    pk: usize,
    /// ML-KEM ciphertext length, 288 item 7.
    ct: usize,
    /// Noise message 1 length, 288 item 7.
    msg1: usize,
    /// Noise message 2 length, 288 item 7.
    msg2: usize,
    /// INIT_FRAG datagram length by frag_index, 289 item 4.
    init_lens: &'static [usize],
    /// RESP_FRAG datagram length by frag_index, 289 item 4.
    resp_lens: &'static [usize],
    /// INIT_FRAG chunk lengths by frag_index, 289 item 4.
    init_chunks: &'static [usize],
    /// RESP_FRAG chunk lengths by frag_index, 289 item 4.
    resp_chunks: &'static [usize],
    /// Offset of each INIT_FRAG chunk within msg1.
    init_offsets: &'static [usize],
    /// Offset of each RESP_FRAG chunk within msg2.
    resp_offsets: &'static [usize],
    /// Sum of the INIT_FRAG datagrams, 289 item 4.
    init_total: usize,
    /// Sum of the RESP_FRAG datagrams, 289 item 4.
    resp_total: usize,
    /// mac1 key preimage length, `MAC1_LABEL ‖ canonical static`, 289.
    mac1_preimage: usize,
}

const ROW_768: Row = Row {
    pk: 1184,
    ct: 1088,
    msg1: 3500,
    msg2: 2208,
    init_lens: &[1190, 1190, 1189],
    resp_lens: &[1131, 1131],
    init_chunks: &[1167, 1167, 1166],
    resp_chunks: &[1104, 1104],
    init_offsets: &[0, 1167, 2334],
    resp_offsets: &[0, 1104],
    init_total: 3569,
    resp_total: 2262,
    mac1_preimage: 1196,
};

const ROW_1024: Row = Row {
    pk: 1568,
    ct: 1568,
    msg1: 4748,
    msg2: 3168,
    init_lens: &[973, 973, 973, 972, 972],
    resp_lens: &[1083, 1083, 1083],
    init_chunks: &[950, 950, 950, 949, 949],
    resp_chunks: &[1056, 1056, 1056],
    init_offsets: &[0, 950, 1900, 2850, 3799],
    resp_offsets: &[0, 1056, 2112],
    init_total: 4863,
    resp_total: 3249,
    mac1_preimage: 1580,
};

impl Set {
    fn row(self) -> &'static Row {
        match self {
            Set::MlKem768 => &ROW_768,
            Set::MlKem1024 => &ROW_1024,
        }
    }

    /// A real canonical static of this parameter set, from hiss's
    /// software provider on a seeded RNG (no handshake runs in this slice).
    fn static_public(self, seed: u64) -> Vec<u8> {
        use hiss::provider::CryptoKeyProvider;

        let mut p = hiss::provider::EphemeralOnly::new(ChaCha20Rng::seed_from_u64(seed));
        match self {
            Set::MlKem768 => {
                let sk =
                    <_ as CryptoKeyProvider<hiss::noise::MlKem768>>::generate_static_key(&mut p)
                        .unwrap();
                let pk =
                    <_ as CryptoKeyProvider<hiss::noise::MlKem768>>::public_key(&p, &sk).unwrap();
                AsRef::<[u8]>::as_ref(&pk).to_vec()
            }
            Set::MlKem1024 => {
                let sk =
                    <_ as CryptoKeyProvider<hiss::noise::MlKem1024>>::generate_static_key(&mut p)
                        .unwrap();
                let pk =
                    <_ as CryptoKeyProvider<hiss::noise::MlKem1024>>::public_key(&p, &sk).unwrap();
                AsRef::<[u8]>::as_ref(&pk).to_vec()
            }
        }
    }
}

/// Run `$f::<Suite>(Set)` over every test suite.
macro_rules! each_suite {
    ($f:ident) => {{
        $f::<ik_768_chacha_blake2b::Suite>(Set::MlKem768);
        $f::<psk_768_chacha_blake2b::Suite>(Set::MlKem768);
        $f::<ik_768_aesgcm_sha512::Suite>(Set::MlKem768);
        $f::<psk_768_aesgcm_sha512::Suite>(Set::MlKem768);
        $f::<ik_1024_chacha_blake2b::Suite>(Set::MlKem1024);
        $f::<psk_1024_chacha_blake2b::Suite>(Set::MlKem1024);
        $f::<ik_1024_aesgcm_sha512::Suite>(Set::MlKem1024);
        $f::<psk_1024_aesgcm_sha512::Suite>(Set::MlKem1024);
        $f::<ik_1024_chacha_sha384::Suite>(Set::MlKem1024);
        $f::<psk_1024_chacha_sha384::Suite>(Set::MlKem1024);
    }};
}

// ═══════════════════════════════════════════════════════════════════════
// Helpers. None of them goes through an item under test.
// ═══════════════════════════════════════════════════════════════════════

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn random_bytes(rng: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

/// An arbitrary mac1 key. Only T15 cares whose static it is.
fn any_key(tag: u8) -> Mac1Key {
    Mac1Key::derive(&[tag; 32])
}

/// A hand-built INIT_FRAG of exactly `len` bytes: `type ‖ version ‖
/// sender_index (LE) ‖ frag_index ‖ filler ‖ any tag`. Built byte by byte
/// so a probe never depends on the header type under test. `len` must be
/// at least 7.
fn init_probe(sender_index: u32, frag_index: u8, len: usize, fill: u8) -> Vec<u8> {
    let mut d = vec![fill; len];
    d[0] = 0x06;
    d[1] = 0x01;
    d[2..6].copy_from_slice(&sender_index.to_le_bytes());
    d[6] = frag_index;
    d
}

/// A hand-built RESP_FRAG of exactly `len` bytes; `len` at least 11.
fn resp_probe(sender: u32, receiver: u32, frag_index: u8, len: usize, fill: u8) -> Vec<u8> {
    let mut d = vec![fill; len];
    d[0] = 0x07;
    d[1] = 0x01;
    d[2..6].copy_from_slice(&sender.to_le_bytes());
    d[6..10].copy_from_slice(&receiver.to_le_bytes());
    d[10] = frag_index;
    d
}

/// Genuine fragments of a seeded msg1 and msg2 for suite `K`.
fn genuine<K: KemChannel>(seed: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut r = rng(seed);
    let msg1 = random_bytes(&mut r, K::MSG1_LEN);
    let msg2 = random_bytes(&mut r, K::MSG2_LEN);
    let init = frame_init_frags::<K>(0x0403_0201, &msg1, &any_key(1)).expect("msg1 frames");
    let resp =
        frame_resp_frags::<K>(0x1122_3344, 0xA1B2_C3D4, &msg2, &any_key(2)).expect("msg2 frames");
    (init, resp)
}

/// A well-formed DH HandshakeInit (196 B) and HandshakeResp (107 B), laid
/// out exactly as the DH gate accepts them.
fn dh_packets() -> (Vec<u8>, Vec<u8>) {
    let mut r = rng(0xD4);
    let key = any_key(9);

    let mut init = Packet::pack(&InitHeader::new(0x0403_0201))
        .as_ref()
        .to_vec();
    init.extend_from_slice(&random_bytes(&mut r, 174));
    let tag = key.tag(&init);
    init.extend_from_slice(&tag);

    let mut resp = Packet::pack(&RespHeader::new(0x1122_3344, 0xA1B2_C3D4))
        .as_ref()
        .to_vec();
    resp.extend_from_slice(&random_bytes(&mut r, 81));
    let tag = key.tag(&resp);
    resp.extend_from_slice(&tag);

    assert_eq!(init.len(), 196);
    assert_eq!(resp.len(), 107);
    assert!(matches!(
        classify::<ReferenceSuite>(&init),
        Some(Inbound::Init { .. })
    ));
    assert!(matches!(
        classify::<ReferenceSuite>(&resp),
        Some(Inbound::Resp { .. })
    ));
    (init, resp)
}

/// Strip `//` line comments (doc comments included) so a fence looking for
/// an *identifier* is not tripped by prose quoting the rule it enforces.
fn code_only(src: &str) -> String {
    src.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of the first `mod kem {` block in `src`, by brace matching on
/// comment-stripped text. `None` if there is no such block.
fn mod_kem_block(src: &str) -> Option<String> {
    let code = code_only(src);
    let start = code.find("mod kem {")?;
    let open = start + "mod kem ".len();
    let mut depth = 0usize;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(code[open..=open + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// `true` iff `code` contains an identifier beginning `prefix`.
fn has_identifier_starting(code: &str, prefix: &str) -> bool {
    code.match_indices(prefix).any(|(i, _)| {
        code[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

// ═══════════════════════════════════════════════════════════════════════
// T1–T5: the type codes and the two gates
// ═══════════════════════════════════════════════════════════════════════

/// T1. Ruling 288 item 2: "The codes are 0x06 for INIT_FRAG and 0x07 for
/// RESP_FRAG ... 0x04 stays dead. 0x05 keeps its §3.1 and §19 reservation".
///
/// Broken build: any other code for either KEM packet (0x05 in particular,
/// mutation M-i), or a reserved code moved to make room.
#[test]
fn kem_type_codes_and_reservations() {
    assert_eq!(kem::PKT_INIT_FRAG, 0x06);
    assert_eq!(kem::PKT_RESP_FRAG, 0x07);
    assert_eq!(constants::PKT_RESERVED_COOKIE, 0x05);
    assert_eq!(constants::PKT_RESERVED_UNUSED, 0x04);
    // The DH family's codes do not move (288 item 2).
    assert_eq!(constants::PKT_HANDSHAKE_INIT, 0x01);
    assert_eq!(constants::PKT_HANDSHAKE_RESP, 0x02);
    assert_eq!(constants::PKT_DATA, 0x03);
}

/// T2. Ruling 288 item 2: the KEM family's handshake packets are INIT_FRAG
/// (0x06) and RESP_FRAG (0x07), 0x05 "is not assigned to any KEM-family
/// handshake layout", "every code from 0x08 upward stays reserved: never
/// emitted"; and ruling 288's decision: "`VERSION` stays `0x01` ... in
/// every packet ... of both families".
///
/// Broken build: a writer emitting 0x05, a code at or above 0x08, a
/// per-parameter-set code, or a version other than 0x01.
#[test]
fn kem_writers_emit_only_family_codes() {
    fn check<K: KemChannel>(_set: Set) {
        let (init, resp) = genuine::<K>(0x7202);
        assert!(!init.is_empty() && !resp.is_empty());
        for d in &init {
            assert_eq!(d[0], 0x06, "{}: INIT_FRAG code", K::PROTOCOL_NAME);
            assert_eq!(d[1], 0x01, "{}: INIT_FRAG version", K::PROTOCOL_NAME);
        }
        for d in &resp {
            assert_eq!(d[0], 0x07, "{}: RESP_FRAG code", K::PROTOCOL_NAME);
            assert_eq!(d[1], 0x01, "{}: RESP_FRAG version", K::PROTOCOL_NAME);
        }
        for d in init.iter().chain(&resp) {
            assert_ne!(d[0], 0x05);
            assert!(d[0] < 0x08);
        }
    }
    each_suite!(check);
}

/// T3. Ruling 288 item 3: "A KEM endpoint admits {INIT_FRAG, RESP_FRAG,
/// 0x03}. Any other type byte is a silent drop at §3.1's gate".
///
/// Negative side: every other type byte, at every KEM fragment length and
/// at the Data minimum and the datagram cap, is dropped. Positive side:
/// every genuine fragment classifies into the right variant with its
/// header fields, chunk, preimage and tag; the DH family's own well-formed
/// 0x01 (196 B) and 0x02 (107 B) are dropped.
///
/// Broken build: a KEM gate that admits the DH set {0x01, 0x02, 0x03}
/// (mutation M-b) drops every fragment, which the positive side catches;
/// a gate admitting an extra code with an arm is caught by the negative
/// side.
#[test]
fn kem_gate_admits_exactly_its_family() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let lengths = [973usize, 972, 1083, 1190, 1189, 1131, 30, 1200];

        // Negative side.
        for type_byte in 0u8..=0xFF {
            if matches!(type_byte, 0x03 | 0x06 | 0x07) {
                continue;
            }
            for &len in &lengths {
                for idx in [0u8, 1, 0x5A] {
                    let mut d = vec![0x5Au8; len];
                    d[0] = type_byte;
                    d[1] = 0x01;
                    d[6] = idx;
                    d[10] = idx;
                    assert!(
                        classify_kem::<K>(&d).is_none(),
                        "{}: type {type_byte:#04x} at {len} B was admitted",
                        K::PROTOCOL_NAME
                    );
                }
            }
        }

        // Positive side.
        let mut r = rng(0x7203);
        let msg1 = random_bytes(&mut r, row.msg1);
        let msg2 = random_bytes(&mut r, row.msg2);
        let init = frame_init_frags::<K>(0x0403_0201, &msg1, &any_key(1)).unwrap();
        let resp = frame_resp_frags::<K>(0x1122_3344, 0xA1B2_C3D4, &msg2, &any_key(2)).unwrap();
        assert_eq!(init.len(), row.init_lens.len());
        assert_eq!(resp.len(), row.resp_lens.len());

        for (i, d) in init.iter().enumerate() {
            match classify_kem::<K>(d) {
                Some(KemInbound::InitFrag {
                    header,
                    chunk,
                    preimage,
                    mac1,
                }) => {
                    assert_eq!(header.sender_index, 0x0403_0201);
                    assert_eq!(usize::from(header.frag_index), i);
                    let off = row.init_offsets[i];
                    assert_eq!(chunk, &msg1[off..off + row.init_chunks[i]]);
                    assert_eq!(preimage, &d[..d.len() - 16]);
                    assert_eq!(mac1, &d[d.len() - 16..]);
                }
                other => panic!(
                    "{}: INIT_FRAG {i} classified as {other:?}",
                    K::PROTOCOL_NAME
                ),
            }
        }
        for (i, d) in resp.iter().enumerate() {
            match classify_kem::<K>(d) {
                Some(KemInbound::RespFrag {
                    header,
                    chunk,
                    preimage,
                    mac1,
                }) => {
                    assert_eq!(header.sender_index, 0x1122_3344);
                    assert_eq!(header.receiver_index, 0xA1B2_C3D4);
                    assert_eq!(usize::from(header.frag_index), i);
                    let off = row.resp_offsets[i];
                    assert_eq!(chunk, &msg2[off..off + row.resp_chunks[i]]);
                    assert_eq!(preimage, &d[..d.len() - 16]);
                    assert_eq!(mac1, &d[d.len() - 16..]);
                }
                other => panic!(
                    "{}: RESP_FRAG {i} classified as {other:?}",
                    K::PROTOCOL_NAME
                ),
            }
        }

        // The DH family's own well-formed handshake packets.
        let (dh_init, dh_resp) = dh_packets();
        assert!(classify_kem::<K>(&dh_init).is_none());
        assert!(classify_kem::<K>(&dh_resp).is_none());
    }
    each_suite!(check);
}

/// T4. Ruling 288 item 3: "A DH endpoint admits {0x01, 0x02, 0x03}. That
/// is exactly what classify admits today ... so the DH endpoint's type
/// gate does not change." The KEM-family mirror: the DH gate drops 0x06
/// and 0x07 at every KEM fragment length and at its own exact handshake
/// lengths 196 and 107, otherwise well-formed. (packet/tests.rs's
/// `unknown_and_reserved_types_are_dropped` is not edited.)
///
/// Broken build: 0x06 or 0x07 added to the DH set with a handshake arm
/// (mutation M-a): a 196-byte 0x06 then classifies as an Init.
#[test]
fn dh_gate_drops_kem_codes_at_kem_lengths() {
    let mut r = rng(0x7204);
    for code in [0x06u8, 0x07] {
        for len in [973usize, 972, 1083, 1190, 1189, 1131, 196, 107] {
            for idx in [0u8, 1, 2] {
                let mut d = random_bytes(&mut r, len);
                d[0] = code;
                d[1] = 0x01;
                d[6] = idx;
                d[10] = idx;
                assert!(
                    classify::<ReferenceSuite>(&d).is_none(),
                    "DH gate admitted {code:#04x} at {len} B"
                );
            }
        }
    }

    // The DH family's own well-formed packets, re-typed: everything but the
    // type byte is what classify accepts.
    let (dh_init, dh_resp) = dh_packets();
    for code in [0x06u8, 0x07] {
        for base in [&dh_init, &dh_resp] {
            let mut d = base.clone();
            d[0] = code;
            assert!(classify::<ReferenceSuite>(&d).is_none());
        }
    }

    // Genuine KEM fragments of every suite.
    fn check<K: KemChannel>(_set: Set) {
        let (init, resp) = genuine::<K>(0x7214);
        for d in init.iter().chain(&resp) {
            assert!(classify::<ReferenceSuite>(d).is_none());
        }
    }
    each_suite!(check);
}

/// T5. Ruling 288 item 2: "PKT_DATA 0x03 is common to both families". The
/// KEM gate writes its Data arm again rather than factoring it out of
/// `classify`, so that the DH gate's text does not change; this pins that
/// the two copies agree at every length from 0 to one past the datagram
/// cap.
///
/// Broken build: a diverging copy of the Data rule, e.g. one accepting
/// `DATA_HEADER_LEN + 15` bytes (mutation M-j) or one splitting the AD at
/// another offset.
#[test]
fn kem_and_dh_data_arms_agree() {
    fn check<K: KemChannel>(_set: Set) {
        let mut r = rng(0x7205);
        for version in [0x01u8, 0x02] {
            let mut accepted = 0usize;
            for len in 0..=1201usize {
                let mut d = random_bytes(&mut r, len);
                if len >= 1 {
                    d[0] = 0x03;
                }
                if len >= 2 {
                    d[1] = version;
                }
                let dh = classify::<ReferenceSuite>(&d);
                let km = classify_kem::<K>(&d);
                match (dh, km) {
                    (None, None) => {}
                    (
                        Some(Inbound::Data {
                            header: h1,
                            ad: a1,
                            ciphertext: c1,
                        }),
                        Some(KemInbound::Data {
                            header: h2,
                            ad: a2,
                            ciphertext: c2,
                        }),
                    ) => {
                        accepted += 1;
                        assert_eq!(h1, h2, "len {len}");
                        assert_eq!(a1, a2, "len {len}");
                        assert_eq!(c1, c2, "len {len}");
                        assert_eq!(a2.as_ptr(), d.as_ptr(), "AD is the received bytes");
                        assert_eq!(a2.len(), 14);
                    }
                    (dh, km) => panic!(
                        "{}: Data at {len} B, version {version:#04x}: DH {dh:?} vs KEM {km:?}",
                        K::PROTOCOL_NAME
                    ),
                }
            }
            // 30 ..= 1200 on the right version, nothing on the wrong one.
            let expected = if version == 0x01 { 1200 - 30 + 1 } else { 0 };
            assert_eq!(accepted, expected, "{}", K::PROTOCOL_NAME);
        }
    }
    each_suite!(check);
}

// ═══════════════════════════════════════════════════════════════════════
// T6–T7: the declaration
// ═══════════════════════════════════════════════════════════════════════

/// T6. Ruling 288 item 7: "PK = 1184 and CT = 1088 for ML-KEM-768, PK =
/// 1568 and CT = 1568 for ML-KEM-1024"; MSG1_LEN "for ML-KEM-768 ... 3500;
/// for ML-KEM-1024 ... 4748"; MSG2_LEN "for ML-KEM-768 ... 2208; for
/// ML-KEM-1024 ... 3168"; "TAG stays 16 on every suite of both families";
/// item 5: "Within one parameter set the two patterns' wire lengths
/// coincide". Also equal, at run time, to the stamped machine's own
/// `MSG1_SIZE`/`MSG2_SIZE` ("The KEM stamp must assert its sizes against
/// hiss's MSG1_SIZE/MSG2_SIZE").
///
/// Broken build: a DH-formula build (msg2 as `PK + TAG`, with no CT term)
/// gives msg2 as 1568 + 16 = 1584 on ML-KEM-1024 and 1184 + 16 = 1200 on
/// ML-KEM-768, not 3168 and 2208.
#[test]
fn kem_sizes_per_parameter_set() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        assert_eq!(K::STATIC_PUBLIC_LEN, row.pk, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::CIPHERTEXT_LEN, row.ct, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::AEAD_TAG_LEN, 16, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::MSG1_LEN, row.msg1, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::MSG2_LEN, row.msg2, "{}", K::PROTOCOL_NAME);
    }
    each_suite!(check);

    // The rulings' own literals, unrouted through the table.
    assert_eq!(<ik_768_chacha_blake2b::Suite as KemChannel>::MSG1_LEN, 3500);
    assert_eq!(<ik_768_chacha_blake2b::Suite as KemChannel>::MSG2_LEN, 2208);
    assert_eq!(
        <psk_1024_aesgcm_sha512::Suite as KemChannel>::MSG1_LEN,
        4748
    );
    assert_eq!(
        <psk_1024_aesgcm_sha512::Suite as KemChannel>::MSG2_LEN,
        3168
    );

    // Against hiss's stamped machines, at run time.
    macro_rules! machine {
        ($m:ident :: $mach:ident) => {
            assert_eq!(
                <$m::Suite as KemChannel>::MSG1_LEN,
                $m::$mach::MSG1_SIZE,
                stringify!($m)
            );
            assert_eq!(
                <$m::Suite as KemChannel>::MSG2_LEN,
                $m::$mach::MSG2_SIZE,
                stringify!($m)
            );
        };
    }
    machine!(ik_768_chacha_blake2b::PqIK);
    machine!(psk_768_chacha_blake2b::PqIKpsk1);
    machine!(ik_768_aesgcm_sha512::PqIK);
    machine!(psk_768_aesgcm_sha512::PqIKpsk1);
    machine!(ik_1024_chacha_blake2b::PqIK);
    machine!(psk_1024_chacha_blake2b::PqIKpsk1);
    machine!(ik_1024_aesgcm_sha512::PqIK);
    machine!(psk_1024_aesgcm_sha512::PqIKpsk1);
    machine!(ik_1024_chacha_sha384::PqIK);
    machine!(psk_1024_chacha_sha384::PqIKpsk1);
}

/// T7. Ruling 288 item 5: the names are
/// "Noise_pqIK_<MLKEM768|MLKEM1024>_<cipher>_<hash> and
/// Noise_pqIKpsk1_<MLKEM768|MLKEM1024>_<cipher>_<hash>"; item 9: "The KEM
/// family's declaration takes the cipher and the hash as parameters".
///
/// Broken build: one name for both patterns, or a hard-coded cipher or
/// hash (ChaChaPoly/BLAKE2b would mis-name the AESGCM/SHA512 suites).
#[test]
fn kem_protocol_names() {
    // Four names, verbatim: ruling 288 item 10 writes the two AES-GCM /
    // SHA-512 ML-KEM-1024 ones; the other two follow item 5's name form.
    assert_eq!(
        <ik_1024_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIK_MLKEM1024_AESGCM_SHA512"
    );
    assert_eq!(
        <psk_1024_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIKpsk1_MLKEM1024_AESGCM_SHA512"
    );
    assert_eq!(
        <ik_768_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(
        <psk_768_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIKpsk1_MLKEM768_AESGCM_SHA512"
    );

    // The rest of the test suites.
    assert_eq!(
        <psk_768_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIKpsk1_MLKEM768_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(
        <ik_768_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIK_MLKEM768_AESGCM_SHA512"
    );
    assert_eq!(
        <ik_1024_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIK_MLKEM1024_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(
        <psk_1024_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIKpsk1_MLKEM1024_ChaChaPoly_BLAKE2b"
    );
    assert_eq!(
        <ik_1024_chacha_sha384::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIK_MLKEM1024_ChaChaPoly_SHA384"
    );
    assert_eq!(
        <psk_1024_chacha_sha384::Suite as KemChannel>::PROTOCOL_NAME,
        "Noise_pqIKpsk1_MLKEM1024_ChaChaPoly_SHA384"
    );

    // pqIK != pqIKpsk1 over the same triple.
    assert_ne!(
        <ik_768_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME,
        <psk_768_chacha_blake2b::Suite as KemChannel>::PROTOCOL_NAME
    );
    assert_ne!(
        <ik_1024_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME,
        <psk_1024_aesgcm_sha512::Suite as KemChannel>::PROTOCOL_NAME
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T8–T12: the split and the exact length gate
// ═══════════════════════════════════════════════════════════════════════

/// T8. Ruling 289: "Message 1 (4748 B) is carried in 5 INIT_FRAG packets,
/// and message 2 (3168 B) in 3 RESP_FRAG packets"; item 2: "3 and 2 on
/// ML-KEM-768"; item 4's table: ML-KEM-1024 msg1 datagrams "973, 973, 973,
/// 972, 972 = **4863 B**", msg2 "three datagrams of 1083 = **3249 B**",
/// ML-KEM-768 msg1 "1190, 1190, 1189 = **3569 B**", msg2 "two datagrams of
/// 1131 = **2262 B**"; item 2: "A fragment
/// whose frag_index is at or above the count is a silent drop".
///
/// Broken build: a fill-first split (1177-byte chunks, 1200-byte
/// datagrams, M-c); the last fragment absorbing the remainder (M-d); a
/// length function bounded `<=` that answers `Some(overhead)` at the count
/// (M-e).
#[test]
fn kem_fragment_table() {
    // The named constants and the overheads.
    assert_eq!(kem::MLKEM1024_INIT_FRAG_COUNT, 5);
    assert_eq!(kem::MLKEM1024_RESP_FRAG_COUNT, 3);
    assert_eq!(kem::MLKEM768_INIT_FRAG_COUNT, 3);
    assert_eq!(kem::MLKEM768_RESP_FRAG_COUNT, 2);
    assert_eq!(kem::INIT_FRAG_HEADER_LEN, 7);
    assert_eq!(kem::RESP_FRAG_HEADER_LEN, 11);
    assert_eq!(kem::INIT_FRAG_OVERHEAD, 23);
    assert_eq!(kem::RESP_FRAG_OVERHEAD, 27);

    // frag_count: 289 item 5, the fewest fragments that fit.
    assert_eq!(fragment::frag_count(4748, 23), 5);
    assert_eq!(fragment::frag_count(3168, 27), 3);
    assert_eq!(fragment::frag_count(3500, 23), 3);
    assert_eq!(fragment::frag_count(2208, 27), 2);
    // At the 1177 / 1173 capacity boundary.
    assert_eq!(fragment::frag_count(1177, 23), 1);
    assert_eq!(fragment::frag_count(1178, 23), 2);
    assert_eq!(fragment::frag_count(1173, 27), 1);
    assert_eq!(fragment::frag_count(1174, 27), 2);

    // chunk_len / chunk_offset on the rulings' rows.
    let rows: [(usize, &[usize], &[usize]); 4] = [
        (4748, ROW_1024.init_chunks, ROW_1024.init_offsets),
        (3168, ROW_1024.resp_chunks, ROW_1024.resp_offsets),
        (3500, ROW_768.init_chunks, ROW_768.init_offsets),
        (2208, ROW_768.resp_chunks, ROW_768.resp_offsets),
    ];
    for (msg_len, chunks, offsets) in rows {
        let n = chunks.len();
        for i in 0..n {
            assert_eq!(
                fragment::chunk_len(msg_len, n, i),
                chunks[i],
                "{msg_len}/{n}/{i}"
            );
            assert_eq!(
                fragment::chunk_offset(msg_len, n, i),
                offsets[i],
                "{msg_len}/{n}/{i}"
            );
        }
        // "returns 0 otherwise; never panics".
        assert_eq!(fragment::chunk_len(msg_len, n, n), 0);
        assert_eq!(fragment::chunk_len(msg_len, n, usize::MAX), 0);
    }
    assert_eq!(fragment::chunk_len(4748, 0, 0), 0);

    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let (n_init, n_resp) = match set {
            Set::MlKem768 => (3, 2),
            Set::MlKem1024 => (5, 3),
        };
        let (c_init, c_resp) = match set {
            Set::MlKem768 => (kem::MLKEM768_INIT_FRAG_COUNT, kem::MLKEM768_RESP_FRAG_COUNT),
            Set::MlKem1024 => (
                kem::MLKEM1024_INIT_FRAG_COUNT,
                kem::MLKEM1024_RESP_FRAG_COUNT,
            ),
        };
        assert_eq!(K::INIT_FRAG_COUNT, n_init, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::RESP_FRAG_COUNT, n_resp, "{}", K::PROTOCOL_NAME);
        assert_eq!(K::INIT_FRAG_COUNT, c_init);
        assert_eq!(K::RESP_FRAG_COUNT, c_resp);
        assert_eq!(row.init_lens.len(), n_init);
        assert_eq!(row.resp_lens.len(), n_resp);

        // Per-index datagram lengths and the totals.
        let init: Vec<_> = (0..n_init).map(init_frag_len::<K>).collect();
        let resp: Vec<_> = (0..n_resp).map(resp_frag_len::<K>).collect();
        let want_init: Vec<_> = row.init_lens.iter().copied().map(Some).collect();
        let want_resp: Vec<_> = row.resp_lens.iter().copied().map(Some).collect();
        assert_eq!(init, want_init, "{}", K::PROTOCOL_NAME);
        assert_eq!(resp, want_resp, "{}", K::PROTOCOL_NAME);
        let init_total: usize = init.iter().flatten().sum();
        let resp_total: usize = resp.iter().flatten().sum();
        assert_eq!(init_total, row.init_total);
        assert_eq!(resp_total, row.resp_total);

        // Chunk offsets for this suite's own message lengths.
        let init_offsets: Vec<_> = (0..n_init)
            .map(|i| fragment::chunk_offset(K::MSG1_LEN, K::INIT_FRAG_COUNT, i))
            .collect();
        let resp_offsets: Vec<_> = (0..n_resp)
            .map(|i| fragment::chunk_offset(K::MSG2_LEN, K::RESP_FRAG_COUNT, i))
            .collect();
        assert_eq!(init_offsets, row.init_offsets, "{}", K::PROTOCOL_NAME);
        assert_eq!(resp_offsets, row.resp_offsets, "{}", K::PROTOCOL_NAME);

        // The writers' own output has the same per-index lengths.
        let (fi, fr) = genuine::<K>(0x7208);
        let fi: Vec<_> = fi.iter().map(Vec::len).collect();
        let fr: Vec<_> = fr.iter().map(Vec::len).collect();
        assert_eq!(fi, row.init_lens, "{}", K::PROTOCOL_NAME);
        assert_eq!(fr, row.resp_lens, "{}", K::PROTOCOL_NAME);

        // The bound: Some at count - 1, None at and above the count.
        assert!(init_frag_len::<K>(n_init - 1).is_some());
        assert!(resp_frag_len::<K>(n_resp - 1).is_some());
        for idx in [n_init, n_init + 1, 255, usize::MAX] {
            assert_eq!(init_frag_len::<K>(idx), None, "INIT idx {idx}");
        }
        for idx in [n_resp, n_resp + 1, 255, usize::MAX] {
            assert_eq!(resp_frag_len::<K>(idx), None, "RESP idx {idx}");
        }
    }
    each_suite!(check);
}

/// T9. Ruling 289 item 4: "chunk lengths that differ by at most one byte,
/// with no padding"; and the writers' documented rule that they return
/// `None` iff the message is not exactly `MSG*_LEN`.
///
/// For 64 seeded messages per (suite, message): the chunks the writers
/// emit, concatenated, are the message; the longest and shortest chunk
/// differ by at most one; they sum to the message length.
///
/// Broken build: padding (sum exceeds the message), a fill-first split
/// (ML-KEM-1024's message 1 as 1177 × 4 + 40: spread 1137), or a last
/// fragment absorbing the remainder
/// (950 × 4 + 948: spread 2, M-d).
#[test]
fn split_is_lossless_near_equal_unpadded() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let mut r = rng(0x7209);
        for _ in 0..64 {
            let msg1 = random_bytes(&mut r, row.msg1);
            let msg2 = random_bytes(&mut r, row.msg2);
            let init = frame_init_frags::<K>(r.next_u32(), &msg1, &any_key(1)).unwrap();
            let resp =
                frame_resp_frags::<K>(r.next_u32(), r.next_u32(), &msg2, &any_key(2)).unwrap();

            for (frags, hdr, msg) in [(&init, 7usize, &msg1), (&resp, 11, &msg2)] {
                let chunks: Vec<&[u8]> = frags.iter().map(|d| &d[hdr..d.len() - 16]).collect();
                let joined: Vec<u8> = chunks.concat();
                assert_eq!(&joined, msg, "{}: split is not lossless", K::PROTOCOL_NAME);
                let sum: usize = chunks.iter().map(|c| c.len()).sum();
                assert_eq!(sum, msg.len(), "{}: padding", K::PROTOCOL_NAME);
                let max = chunks.iter().map(|c| c.len()).max().unwrap();
                let min = chunks.iter().map(|c| c.len()).min().unwrap();
                assert!(
                    max - min <= 1,
                    "{}: chunks {min}..={max} are not near-equal",
                    K::PROTOCOL_NAME
                );
                // Longer chunks first (289 item 4: "L mod n chunks of ⌈L/n⌉
                // bytes first").
                assert!(chunks.windows(2).all(|w| w[0].len() >= w[1].len()));
            }
        }

        // Wrong message lengths are refused, never truncated or padded.
        let k = any_key(3);
        for len in [row.msg1 - 1, row.msg1 + 1, 0, row.msg2] {
            assert!(frame_init_frags::<K>(1, &vec![0u8; len], &k).is_none());
        }
        for len in [row.msg2 - 1, row.msg2 + 1, 0, row.msg1] {
            assert!(frame_resp_frags::<K>(1, 2, &vec![0u8; len], &k).is_none());
        }
    }
    each_suite!(check);
}

/// T10. Ruling 289's length gate: "A KEM endpoint accepts an INIT_FRAG or
/// a RESP_FRAG only at the exact length that the endpoint's parameter set
/// and the fragment's frag_index prescribe (item 4). Any other length is a
/// silent drop at the pre-AEAD tier".
///
/// Each probe is a well-formed fragment of the probed length (correct
/// type, version, indices, frag_index; arbitrary chunk and tag).
///
/// Broken build: one length per type, or a range, where the rule is per
/// index — ML-KEM-1024 INIT_FRAG idx 3 at 973 B or idx 0 at 972 B admitted.
#[test]
fn exact_length_per_index_both_sides() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        for (idx, &len) in row.init_lens.iter().enumerate() {
            let idx8 = u8::try_from(idx).unwrap();
            let ok = init_probe(0x0403_0201, idx8, len, 0xA5);
            match classify_kem::<K>(&ok) {
                Some(KemInbound::InitFrag { header, .. }) => {
                    assert_eq!(header.frag_index, idx8);
                    assert_eq!(header.sender_index, 0x0403_0201);
                }
                other => panic!("{}: INIT idx {idx} at {len}: {other:?}", K::PROTOCOL_NAME),
            }
            for bad in [len - 1, len + 1] {
                let d = init_probe(0x0403_0201, idx8, bad, 0xA5);
                assert!(
                    classify_kem::<K>(&d).is_none(),
                    "{}: INIT idx {idx} admitted at {bad} B",
                    K::PROTOCOL_NAME
                );
            }
        }
        for (idx, &len) in row.resp_lens.iter().enumerate() {
            let idx8 = u8::try_from(idx).unwrap();
            let ok = resp_probe(0x1122_3344, 0xA1B2_C3D4, idx8, len, 0xA5);
            match classify_kem::<K>(&ok) {
                Some(KemInbound::RespFrag { header, .. }) => {
                    assert_eq!(header.frag_index, idx8);
                    assert_eq!(header.sender_index, 0x1122_3344);
                    assert_eq!(header.receiver_index, 0xA1B2_C3D4);
                }
                other => panic!("{}: RESP idx {idx} at {len}: {other:?}", K::PROTOCOL_NAME),
            }
            for bad in [len - 1, len + 1] {
                let d = resp_probe(0x1122_3344, 0xA1B2_C3D4, idx8, bad, 0xA5);
                assert!(
                    classify_kem::<K>(&d).is_none(),
                    "{}: RESP idx {idx} admitted at {bad} B",
                    K::PROTOCOL_NAME
                );
            }
        }

        // The length belongs to the index, not to the type.
        match set {
            Set::MlKem1024 => {
                assert!(classify_kem::<K>(&init_probe(7, 3, 973, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 4, 973, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 0, 972, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 2, 972, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 3, 972, 0)).is_some());
            }
            Set::MlKem768 => {
                assert!(classify_kem::<K>(&init_probe(7, 2, 1190, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 0, 1189, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 1, 1189, 0)).is_none());
                assert!(classify_kem::<K>(&init_probe(7, 2, 1189, 0)).is_some());
            }
        }
    }
    each_suite!(check);
}

/// T11. Ruling 289 item 2: "frag_index runs from 0 to count − 1 ... A
/// fragment whose frag_index is at or above the count is a silent drop at
/// §3.1's gate."
///
/// Probed at idx == count, count + 1 and 255, at each of: the length of
/// idx count − 1, the length of idx 0, and the bare overhead (23 B /
/// 27 B: header and tag around an empty chunk — exactly what an
/// off-by-one bound computes for idx == count).
///
/// Broken build: a `<=` bound in the length function admits the 23/27 B
/// probe at idx == count (M-e); a gate with no bound at all panics or
/// admits.
#[test]
fn frag_index_at_or_above_count_dropped() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();

        let n = row.init_lens.len();
        let lens = [row.init_lens[n - 1], row.init_lens[0], 23];
        for idx in [n, n + 1, 255] {
            let idx8 = u8::try_from(idx).unwrap();
            for len in lens {
                let d = init_probe(0x0403_0201, idx8, len, 0x3C);
                assert!(
                    classify_kem::<K>(&d).is_none(),
                    "{}: INIT idx {idx} admitted at {len} B",
                    K::PROTOCOL_NAME
                );
            }
        }

        let n = row.resp_lens.len();
        let lens = [row.resp_lens[n - 1], row.resp_lens[0], 27];
        for idx in [n, n + 1, 255] {
            let idx8 = u8::try_from(idx).unwrap();
            for len in lens {
                let d = resp_probe(0x1122_3344, 0xA1B2_C3D4, idx8, len, 0x3C);
                assert!(
                    classify_kem::<K>(&d).is_none(),
                    "{}: RESP idx {idx} admitted at {len} B",
                    K::PROTOCOL_NAME
                );
            }
        }
    }
    each_suite!(check);
}

/// T12. Ruling 289 item 4: "no fragment length of one parameter set
/// equals a fragment length of the other for the same type ... so
/// endpoints of different parameter sets reject each other's fragments at
/// the exact length gate".
///
/// Every genuine fragment of each ML-KEM-1024 suite is fed to every
/// ML-KEM-768 suite's gate and the reverse: all dropped. Each also
/// classifies under its own suite, so the drop is the length gate's.
///
/// Broken build: a fill-first split (1200-byte datagrams in both sets).
#[test]
fn cross_parameter_set_fragments_dropped() {
    fn own<K: KemChannel>(_set: Set) {
        let (init, resp) = genuine::<K>(0x7212);
        for d in init.iter().chain(&resp) {
            assert!(classify_kem::<K>(d).is_some(), "{}", K::PROTOCOL_NAME);
        }
    }
    each_suite!(own);

    fn against_768<F: KemChannel>(set: Set) {
        if set != Set::MlKem1024 {
            return;
        }
        let (init, resp) = genuine::<F>(0x7212);
        fn drops<K: KemChannel>(frags: &[Vec<u8>]) {
            for d in frags {
                assert!(
                    classify_kem::<K>(d).is_none(),
                    "{} admitted",
                    K::PROTOCOL_NAME
                );
            }
        }
        for frags in [&init, &resp] {
            drops::<ik_768_chacha_blake2b::Suite>(frags);
            drops::<psk_768_chacha_blake2b::Suite>(frags);
            drops::<ik_768_aesgcm_sha512::Suite>(frags);
            drops::<psk_768_aesgcm_sha512::Suite>(frags);
        }
    }
    each_suite!(against_768);

    fn against_1024<F: KemChannel>(set: Set) {
        if set != Set::MlKem768 {
            return;
        }
        let (init, resp) = genuine::<F>(0x7212);
        fn drops<K: KemChannel>(frags: &[Vec<u8>]) {
            for d in frags {
                assert!(
                    classify_kem::<K>(d).is_none(),
                    "{} admitted",
                    K::PROTOCOL_NAME
                );
            }
        }
        for frags in [&init, &resp] {
            drops::<ik_1024_chacha_blake2b::Suite>(frags);
            drops::<psk_1024_chacha_blake2b::Suite>(frags);
            drops::<ik_1024_aesgcm_sha512::Suite>(frags);
            drops::<psk_1024_aesgcm_sha512::Suite>(frags);
            drops::<ik_1024_chacha_sha384::Suite>(frags);
            drops::<psk_1024_chacha_sha384::Suite>(frags);
        }
    }
    each_suite!(against_1024);
}

// ═══════════════════════════════════════════════════════════════════════
// T13–T16: layout, mac1, size
// ═══════════════════════════════════════════════════════════════════════

/// T13. Ruling 289's grammar: "INIT_FRAG (0x06): type(1) ‖ version(1) ‖
/// sender_index(4, LE) ‖ frag_index(1) ‖ chunk ‖ mac1(16)"; item 6: "Ruling
/// 64's little-endian rule reaches the two index fields. frag_index is one
/// byte"; item 2: "frag_index runs from 0 to count − 1".
///
/// Broken build: a big-endian sender_index (M-f; 0x0403_0201 makes the two
/// orders differ), a fresh index per fragment, out-of-order frag_index, or
/// the chunk at another offset.
#[test]
fn init_frag_layout() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let mut r = rng(0x7213);
        let msg1 = random_bytes(&mut r, row.msg1);
        let key = any_key(1);
        let frags = frame_init_frags::<K>(0x0403_0201, &msg1, &key).unwrap();
        assert_eq!(frags.len(), row.init_lens.len());
        for (i, d) in frags.iter().enumerate() {
            let len = d.len();
            assert_eq!(len, row.init_lens[i]);
            assert_eq!(d[0], 0x06);
            assert_eq!(d[1], 0x01);
            assert_eq!(&d[2..6], &[0x01, 0x02, 0x03, 0x04], "sender_index is LE");
            assert_eq!(&d[2..6], &0x0403_0201u32.to_le_bytes());
            assert_eq!(usize::from(d[6]), i, "frag_index in 0..n order");
            let off = row.init_offsets[i];
            assert_eq!(&d[7..len - 16], &msg1[off..off + row.init_chunks[i]]);
            assert_eq!(&d[len - 16..], &key.tag(&d[..len - 16]));
        }
    }
    each_suite!(check);
}

/// T14. Ruling 289's grammar: "RESP_FRAG (0x07): type(1) ‖ version(1) ‖
/// sender_index(4, LE) ‖ receiver_index(4, LE) ‖ frag_index(1) ‖ chunk ‖
/// mac1(16)"; item 6: both index fields little-endian.
///
/// Sender and receiver are distinct asymmetric values, so a swap and a
/// big-endian encoding are each visible.
///
/// Broken build: swapped or big-endian indices; indices that vary per
/// fragment.
#[test]
fn resp_frag_layout() {
    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let mut r = rng(0x7214);
        let msg2 = random_bytes(&mut r, row.msg2);
        let key = any_key(2);
        let frags = frame_resp_frags::<K>(0x1122_3344, 0xA1B2_C3D4, &msg2, &key).unwrap();
        assert_eq!(frags.len(), row.resp_lens.len());
        for (i, d) in frags.iter().enumerate() {
            let len = d.len();
            assert_eq!(len, row.resp_lens[i]);
            assert_eq!(d[0], 0x07);
            assert_eq!(d[1], 0x01);
            assert_eq!(&d[2..6], &[0x44, 0x33, 0x22, 0x11], "ours, LE");
            assert_eq!(&d[6..10], &[0xD4, 0xC3, 0xB2, 0xA1], "theirs, LE");
            assert_eq!(usize::from(d[10]), i, "frag_index in 0..n order");
            let off = row.resp_offsets[i];
            assert_eq!(&d[11..len - 16], &msg2[off..off + row.resp_chunks[i]]);
            assert_eq!(&d[len - 16..], &key.tag(&d[..len - 16]));
        }
    }
    each_suite!(check);
}

/// T15. Ruling 289's mac1: "`key = BLAKE2b-256(MAC1_LABEL ‖ recipient's
/// canonical static)`. The canonical static is the ML-KEM public-key
/// encoding ... so the key preimage is 12 + 1568 = 1580 B or 12 + 1184 =
/// 1196 B." "`mac1 = keyed-BLAKE2b-128(key, that fragment's bytes
/// preceding its tag)`." "An `INIT_FRAG` is keyed on the responder's
/// static and a `RESP_FRAG` on the initiator's"; ruling 288 item 9: "mac1
/// does not follow the hash. mac1 is keyed BLAKE2b for every suite".
///
/// Computed here with cryptoxide directly over real ML-KEM statics, on
/// every suite (the SHA-512 and SHA-384 ones are the point).
///
/// What this cannot pin yet: the writers are handed one key, so *which*
/// party's static keys a fragment is chosen by the caller, and no caller
/// exists in the library yet. The change that adds the call sites must test
/// there that an `INIT_FRAG` is keyed on the responder's static and a
/// `RESP_FRAG` on the initiator's.
///
/// Broken build: mac1 keyed with the suite hash, keyed on the sender's
/// static, or computed over less than the whole preceding bytes.
#[test]
fn fragment_mac1_is_keyed_blake2b_over_the_recipient_static() {
    use cryptoxide::hashing::blake2b::Blake2b;

    fn key_of(label_and_pk: &[u8]) -> [u8; 32] {
        Blake2b::<256>::new().update(label_and_pk).finalize()
    }
    fn tag_of(key: &[u8; 32], preimage: &[u8]) -> [u8; 16] {
        let mut t = [0u8; 16];
        Blake2b::<128>::new_keyed(key)
            .update(preimage)
            .finalize_at(&mut t);
        t
    }

    fn check<K: KemChannel>(set: Set) {
        let row = set.row();
        let initiator = set.static_public(0x1111);
        let responder = set.static_public(0x2222);
        assert_eq!(initiator.len(), row.pk);
        assert_eq!(responder.len(), row.pk);
        assert_ne!(initiator, responder);

        let mut ipre = b"slither mac1".to_vec();
        ipre.extend_from_slice(&initiator);
        let mut rpre = b"slither mac1".to_vec();
        rpre.extend_from_slice(&responder);
        assert_eq!(ipre.len(), row.mac1_preimage);
        assert_eq!(rpre.len(), row.mac1_preimage);
        assert_eq!(&ipre[..12], constants::MAC1_LABEL);
        let ikey = key_of(&ipre);
        let rkey = key_of(&rpre);

        let mut r = rng(0x7215);
        let msg1 = random_bytes(&mut r, row.msg1);
        let msg2 = random_bytes(&mut r, row.msg2);
        let init = frame_init_frags::<K>(0x0403_0201, &msg1, &Mac1Key::derive(&responder)).unwrap();
        let resp = frame_resp_frags::<K>(
            0x1122_3344,
            0xA1B2_C3D4,
            &msg2,
            &Mac1Key::derive(&initiator),
        )
        .unwrap();

        for d in &init {
            let (pre, tag) = d.split_at(d.len() - 16);
            assert_eq!(tag, &tag_of(&rkey, pre), "{}", K::PROTOCOL_NAME);
            assert_ne!(tag, &tag_of(&ikey, pre));
            assert!(Mac1Key::derive(&responder).verify(pre, tag));
            assert!(!Mac1Key::derive(&initiator).verify(pre, tag));
        }
        for d in &resp {
            let (pre, tag) = d.split_at(d.len() - 16);
            assert_eq!(tag, &tag_of(&ikey, pre), "{}", K::PROTOCOL_NAME);
            assert_ne!(tag, &tag_of(&rkey, pre));
            assert!(Mac1Key::derive(&initiator).verify(pre, tag));
            assert!(!Mac1Key::derive(&responder).verify(pre, tag));
        }
    }
    each_suite!(check);
}

/// T16. Ruling 289 item 5: "At 23 B overhead a fragment carries at most
/// 1200 − 23 = 1177 B of chunk, and at 27 B at most 1200 − 27 = 1173 B" —
/// no KEM datagram exceeds MAX_DATAGRAM (1200). The const asserts of the
/// declaration are the compile-time half, and they reject an over-long
/// fragment first: a suite whose fragments do not fit fails to build, so
/// this test goes red only if those asserts are removed.
///
/// Broken build: too few fragments for the message (four 1187-byte
/// chunks give 1210-byte datagrams).
#[test]
fn every_kem_datagram_fits() {
    assert_eq!(constants::MAX_DATAGRAM, 1200);
    fn check<K: KemChannel>(_set: Set) {
        let (init, resp) = genuine::<K>(0x7216);
        let max = init.iter().chain(&resp).map(Vec::len).max().unwrap();
        assert!(max <= 1200, "{}: {max} B datagram", K::PROTOCOL_NAME);
    }
    each_suite!(check);
}

// ═══════════════════════════════════════════════════════════════════════
// T17–T20: robustness and fences
// ═══════════════════════════════════════════════════════════════════════

/// T17. The gate is a DoS surface: it has no `unwrap`, `panic!` or
/// `unreachable!`, by `classify`'s own reasoning ("a panic in the DoS gate
/// is a worse failure than a dropped packet", packet/mod.rs). 10 000
/// seeded random datagrams of length 0..=1300 per suite, most of them
/// steered past the type and version checks so they reach the length and
/// split code, plus every boundary length at every frag_index byte. Any
/// result is fine; a panic fails.
///
/// Broken build: an unchecked `dgram[6]`/`dgram[10]` read on a short
/// datagram, or an `unwrap` on the length function's `None`.
#[test]
fn classify_kem_never_panics() {
    fn check<K: KemChannel>(_set: Set) {
        let mut r = rng(0x7217);
        let mut buf = [0u8; 1300];
        for _ in 0..10_000 {
            let len = (r.next_u32() as usize) % 1301;
            r.fill_bytes(&mut buf[..len]);
            let steer = r.next_u32() % 8;
            if len >= 1 && steer < 6 {
                buf[0] = [0x06, 0x07, 0x03][(steer % 3) as usize];
            }
            if len >= 2 && steer < 7 {
                buf[1] = 0x01;
            }
            if len >= 11 && steer < 4 {
                let idx = (r.next_u32() % 7) as u8;
                buf[6] = idx;
                buf[10] = idx;
            }
            let _ = classify_kem::<K>(&buf[..len]);
        }

        let boundaries = [
            0usize, 1, 2, 3, 6, 7, 8, 10, 11, 12, 22, 23, 24, 26, 27, 28, 29, 30, 31, 971, 972,
            973, 974, 1082, 1083, 1084, 1130, 1131, 1132, 1188, 1189, 1190, 1191, 1199, 1200, 1201,
            1300,
        ];
        for len in boundaries {
            for t in [0x03u8, 0x06, 0x07] {
                for idx in [0u8, 1, 2, 3, 4, 5, 6, 0xFF] {
                    let mut d = vec![0x77u8; len];
                    if len >= 1 {
                        d[0] = t;
                    }
                    if len >= 2 {
                        d[1] = 0x01;
                    }
                    if len >= 7 {
                        d[6] = idx;
                    }
                    if len >= 11 {
                        d[10] = idx;
                    }
                    let _ = classify_kem::<K>(&d);
                }
            }
        }
    }
    each_suite!(check);
}

/// T18. Ruling 289's naming: new constants must not be named
/// `REASSEMBLY_*` — that prefix is §10.6's stream reassembly
/// (`REASSEMBLY_CHUNKS_MAX`). No identifier beginning `REASSEMBLY_` in
/// constants.rs's `mod kem`, nor in this slice's three KEM files. Comments
/// are stripped first: prose quoting the rule is not an identifier.
///
/// Broken build: a `REASSEMBLY_FRAGS`-style constant for the fragment
/// buffers.
#[test]
fn no_reassembly_prefixed_kem_constant() {
    let constants_src = include_str!("../constants.rs");
    // The DH-side constant this prefix belongs to is still there (the fence
    // searches the right file).
    assert!(has_identifier_starting(
        &code_only(constants_src),
        "REASSEMBLY_"
    ));
    let block = mod_kem_block(constants_src).expect("constants.rs declares `mod kem { .. }`");
    assert!(block.contains("PKT_INIT_FRAG"), "found the KEM block");
    assert!(
        !has_identifier_starting(&block, "REASSEMBLY_"),
        "constants::kem names a REASSEMBLY_* identifier"
    );

    let files: [(&str, &str); 3] = [
        ("kem_suite.rs", include_str!("kem_suite.rs")),
        ("fragment.rs", include_str!("fragment.rs")),
        ("kem_gate.rs", include_str!("kem_gate.rs")),
    ];
    for (name, src) in files {
        assert!(
            !has_identifier_starting(&code_only(src), "REASSEMBLY_"),
            "{name} names a REASSEMBLY_* identifier"
        );
    }
}

/// T19. Ruling 288 item 3: "the DH endpoint's type gate does not change."
/// A cheap tripwire beside the integrator's diff check: `classify`'s
/// admitted-set expression is still in packet/mod.rs verbatim. (The
/// behavioural proof is T4 and the unchanged packet/tests.rs.)
///
/// A bare substring check cannot see an *addition*: `... | constants::PKT_DATA
/// | 0x06` still contains the expression. So the expression must also be
/// the whole of its line, `classify`'s code (comments stripped) must name
/// no KEM code, and its three arms must be the three DH codes alone.
///
/// Broken build: the DH set edited, e.g. to admit 0x06 with an Init arm
/// (mutation M-a).
#[test]
fn dh_gate_unchanged_fence() {
    const SET: &str =
        "constants::PKT_HANDSHAKE_INIT | constants::PKT_HANDSHAKE_RESP | constants::PKT_DATA";
    let src = include_str!("mod.rs");
    assert!(src.contains(SET));

    let code = code_only(src);
    let start = code
        .find("fn classify<")
        .expect("packet/mod.rs defines classify");
    let end = start
        + code[start..]
            .find("fn unpack<")
            .expect("classify is followed by unpack");
    let body = &code[start..end];

    assert_eq!(
        body.lines().filter(|l| l.trim() == SET).count(),
        1,
        "the DH admitted set is not exactly its three codes"
    );
    assert_eq!(body.matches("PKT_HANDSHAKE_INIT").count(), 2);
    assert_eq!(body.matches("PKT_HANDSHAKE_RESP").count(), 2);
    for arm in [
        "constants::PKT_HANDSHAKE_INIT => {",
        "constants::PKT_HANDSHAKE_RESP => {",
        "constants::PKT_DATA => {",
    ] {
        assert!(body.contains(arm), "classify lost its `{arm}` arm");
    }
    for kem_code in ["0x06", "0x07", "PKT_INIT_FRAG", "PKT_RESP_FRAG", "kem::"] {
        assert!(!body.contains(kem_code), "classify names `{kem_code}`");
    }
}

/// T20. Ruling 289 item 6: "Ruling 64's little-endian rule reaches the
/// two index fields"; ruling 64's fence (packet/tests.rs's
/// `no_hand_rolled_byte_order_outside_the_payload_codec`) names five files
/// and cannot see this slice's three. packtool's derive is the only
/// encoder: none of the three KEM files contains a hand-rolled byte-order
/// conversion. (This test file computes both orders inline and is not
/// fenced.)
///
/// Broken build: a hand-rolled `to_le_bytes` of an index in fragment.rs,
/// even one producing the same wire bytes (M-k).
#[test]
fn no_hand_rolled_byte_order_in_the_kem_files() {
    let files: [(&str, &str); 3] = [
        ("kem_suite.rs", include_str!("kem_suite.rs")),
        ("fragment.rs", include_str!("fragment.rs")),
        ("kem_gate.rs", include_str!("kem_gate.rs")),
    ];
    for (name, src) in files {
        for conv in [
            "to_le_bytes",
            "from_le_bytes",
            "to_be_bytes",
            "from_be_bytes",
        ] {
            assert!(
                !src.contains(conv),
                "{name} contains `{conv}`; packtool's derive is the only encoder (ruling 64)"
            );
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// T21: the version byte on the fragments
// ═══════════════════════════════════════════════════════════════════════

/// T21. Ruling 288's decision: "`VERSION` stays `0x01` and `PROLOGUE`
/// stays `b"slither\x01"` in every packet and every transcript of both
/// families." The KEM mirror of packet/tests.rs's
/// `unknown_version_is_dropped_silently`: every genuine `INIT_FRAG` and
/// `RESP_FRAG` the writers produce, on every suite, classifies as written
/// (positive side, so the drops below are not vacuous), and the same
/// datagram with byte 1 set to 0x00, 0x02 or 0xFF is dropped.
///
/// Broken build: a gate that checks the version in the Data arm only, or
/// skips it for one fragment type. T5 sweeps the version on Data alone and
/// every other test sends its fragments at 0x01, so either build passes
/// T1–T20.
#[test]
fn kem_fragments_with_unknown_version_dropped() {
    fn check<K: KemChannel>(_set: Set) {
        let (init, resp) = genuine::<K>(0x7221);
        assert!(!init.is_empty() && !resp.is_empty());

        for (i, d) in init.iter().enumerate() {
            assert!(
                matches!(classify_kem::<K>(d), Some(KemInbound::InitFrag { .. })),
                "{}: genuine INIT_FRAG {i} does not classify",
                K::PROTOCOL_NAME
            );
            for version in [0x00u8, 0x02, 0xFF] {
                let mut bad = d.clone();
                bad[1] = version;
                assert!(
                    classify_kem::<K>(&bad).is_none(),
                    "{}: INIT_FRAG {i} at version {version:#04x} was not dropped",
                    K::PROTOCOL_NAME
                );
            }
        }

        for (i, d) in resp.iter().enumerate() {
            assert!(
                matches!(classify_kem::<K>(d), Some(KemInbound::RespFrag { .. })),
                "{}: genuine RESP_FRAG {i} does not classify",
                K::PROTOCOL_NAME
            );
            for version in [0x00u8, 0x02, 0xFF] {
                let mut bad = d.clone();
                bad[1] = version;
                assert!(
                    classify_kem::<K>(&bad).is_none(),
                    "{}: RESP_FRAG {i} at version {version:#04x} was not dropped",
                    K::PROTOCOL_NAME
                );
            }
        }
    }
    each_suite!(check);
}
