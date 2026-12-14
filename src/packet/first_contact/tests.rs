//! The first-contact wire layer (`docs/spec/16-first-contact.md` FX-2,
//! FX-4, FX-5 and FX-6; `docs/spec/14-constants.md` CN-2 to CN-4;
//! `docs/spec/15-test-vectors.md` TV-12): the receive gate by role with its
//! exact lengths, the framing, the secret mac1 key, the context check and
//! prologue, and the constants.
//!
//! Written from the specification, not from the code under test. Every
//! length, count, offset, code and vector below is a literal copied from
//! the chapter's tables; nothing expected is computed with the function
//! under test. Where a value must be computed (a mac1 tag, a reassembled
//! message), it is computed here from primitives: BLAKE2b from cryptoxide
//! and plain indexing.
//!
//! Each test's comment names the specification item it checks and the
//! broken implementation it exists to turn red. Deterministic: no clock,
//! no network, no randomness.

use cryptoxide::hashing::blake2b::Blake2b;
use hiss::psk::Psk;

use super::{
    ContextError, FxContext, FxInbound, FxKind, FxRole, classify_fx, frame_fx, fx_frag_len,
};
use crate::first_contact::FirstContactSuite;
use crate::packet::kem_gate::classify_kem;
use crate::packet::mac::FxMac1Key;
use crate::packet::{Mac1Key, ReferenceSuite, SessionKeys, classify, classify_data};

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

mod fx768 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx1024 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod pq768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod pq1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The chapter's tables, as literals
// ═══════════════════════════════════════════════════════════════════════

/// One message of FX-5's table.
struct Row {
    /// 1 to 4.
    msg: u8,
    /// FX-4's type byte.
    ty: u8,
    /// FX-3(4)'s message length.
    len: usize,
    /// FX-5's chunk lengths, one per fragment.
    chunks: &'static [usize],
    /// FX-5's chunk offsets.
    offsets: &'static [usize],
    /// FX-5's datagram lengths.
    dgrams: &'static [usize],
    /// FX-5's total.
    total: usize,
}

const ML768: [Row; 4] = [
    Row {
        msg: 1,
        ty: 0x08,
        len: 1200,
        chunks: &[600, 600],
        offsets: &[0, 600],
        dgrams: &[623, 623],
        total: 1246,
    },
    Row {
        msg: 2,
        ty: 0x09,
        len: 2304,
        chunks: &[1152, 1152],
        offsets: &[0, 1152],
        dgrams: &[1179, 1179],
        total: 2358,
    },
    Row {
        msg: 3,
        ty: 0x0a,
        len: 2320,
        chunks: &[1160, 1160],
        offsets: &[0, 1160],
        dgrams: &[1187, 1187],
        total: 2374,
    },
    Row {
        msg: 4,
        ty: 0x0b,
        len: 1120,
        chunks: &[1120],
        offsets: &[0],
        dgrams: &[1147],
        total: 1147,
    },
];

const ML1024: [Row; 4] = [
    Row {
        msg: 1,
        ty: 0x08,
        len: 1584,
        chunks: &[792, 792],
        offsets: &[0, 792],
        dgrams: &[815, 815],
        total: 1630,
    },
    Row {
        msg: 2,
        ty: 0x09,
        len: 3168,
        chunks: &[1056, 1056, 1056],
        offsets: &[0, 1056, 2112],
        dgrams: &[1083, 1083, 1083],
        total: 3249,
    },
    Row {
        msg: 3,
        ty: 0x0a,
        len: 3184,
        chunks: &[1062, 1061, 1061],
        offsets: &[0, 1062, 2123],
        dgrams: &[1089, 1088, 1088],
        total: 3265,
    },
    Row {
        msg: 4,
        ty: 0x0b,
        len: 1600,
        chunks: &[800, 800],
        offsets: &[0, 800],
        dgrams: &[827, 827],
        total: 1654,
    },
];

/// FX-4: the header is 7 bytes on FX1_FRAG and 11 on the other three; the
/// frag_index sits at offset 6 and 10.
fn header_len(ty: u8) -> usize {
    if ty == 0x08 { 7 } else { 11 }
}

fn frag_offset(ty: u8) -> usize {
    if ty == 0x08 { 6 } else { 10 }
}

/// FX-4(4): a responder admits 0x08 and 0x0a, an initiator 0x09 and 0x0b.
fn admits_responder(ty: u8) -> bool {
    ty == 0x08 || ty == 0x0a
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Responder,
    Initiator,
}

const SIDES: [Side; 2] = [Side::Responder, Side::Initiator];

fn role(side: Side) -> FxRole {
    match side {
        Side::Responder => FxRole::Responder,
        Side::Initiator => FxRole::Initiator,
    }
}

/// The side whose gate admits `ty`.
fn receiver_of(ty: u8) -> Side {
    if admits_responder(ty) {
        Side::Responder
    } else {
        Side::Initiator
    }
}

fn kind(msg: u8) -> FxKind {
    match msg {
        1 => FxKind::Fx1,
        2 => FxKind::Fx2,
        3 => FxKind::Fx3,
        4 => FxKind::Fx4,
        _ => unreachable!("messages are 1 to 4"),
    }
}

/// TV-12's secret, the 32 bytes 00..1f.
fn tv12_secret() -> Psk {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = u8::try_from(i).expect("i < 32");
    }
    Psk::from_bytes(s)
}

/// FX-6's key, computed here from cryptoxide: BLAKE2b-256 over the label
/// and the secret.
fn key_from_primitives(secret: &[u8; 32]) -> [u8; 32] {
    Blake2b::<256>::new()
        .update(b"slither first-contact mac1")
        .update(secret)
        .finalize()
}

/// FX-6's mac1, computed here from cryptoxide: keyed BLAKE2b-128.
fn mac1_from_primitives(key: &[u8; 32], preimage: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    Blake2b::<128>::new_keyed(key)
        .update(preimage)
        .finalize_at(&mut out);
    out
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A datagram of `len` bytes: type, version, frag_index at its offset, and
/// a position-dependent filler (`j mod 251`) everywhere else, so bytes
/// taken at the wrong offset cannot compare equal.
fn datagram(len: usize, ty: u8, version: u8, frag_index: u8) -> Vec<u8> {
    let mut d: Vec<u8> = (0..len)
        .map(|j| u8::try_from(j % 251).expect("< 251"))
        .collect();
    if len > 0 {
        d[0] = ty;
    }
    if len > 1 {
        d[1] = version;
    }
    let at = frag_offset(ty);
    if len > at {
        d[at] = frag_index;
    }
    d
}

/// A message of `len` bytes, `(7 j + 3) mod 256`.
fn message(len: usize) -> Vec<u8> {
    (0..len)
        .map(|j| u8::try_from((7 * j + 3) % 256).expect("< 256"))
        .collect()
}

/// The fields of an admitted FX fragment.
struct Parts<'a> {
    ty: u8,
    sender: u32,
    receiver: Option<u32>,
    frag: u8,
    chunk: &'a [u8],
    preimage: &'a [u8],
    mac1: &'a [u8],
}

/// `None` for Data.
fn parts(x: FxInbound<'_>) -> Option<Parts<'_>> {
    match x {
        FxInbound::Fx1 {
            header,
            chunk,
            preimage,
            mac1,
        } => Some(Parts {
            ty: 0x08,
            sender: header.sender_index,
            receiver: None,
            frag: header.frag_index,
            chunk,
            preimage,
            mac1,
        }),
        FxInbound::Fx2 {
            header,
            chunk,
            preimage,
            mac1,
        } => Some(Parts {
            ty: 0x09,
            sender: header.sender_index,
            receiver: Some(header.receiver_index),
            frag: header.frag_index,
            chunk,
            preimage,
            mac1,
        }),
        FxInbound::Fx3 {
            header,
            chunk,
            preimage,
            mac1,
        } => Some(Parts {
            ty: 0x0a,
            sender: header.sender_index,
            receiver: Some(header.receiver_index),
            frag: header.frag_index,
            chunk,
            preimage,
            mac1,
        }),
        FxInbound::Fx4 {
            header,
            chunk,
            preimage,
            mac1,
        } => Some(Parts {
            ty: 0x0b,
            sender: header.sender_index,
            receiver: Some(header.receiver_index),
            frag: header.frag_index,
            chunk,
            preimage,
            mac1,
        }),
        FxInbound::Data(_) => None,
    }
}

fn gate<F: FirstContactSuite>(side: Side, d: &[u8]) -> Option<FxInbound<'_>> {
    classify_fx::<F>(role(side), d)
}

// ═══════════════════════════════════════════════════════════════════════
// The receive gate (FX-4(4), PKT-1)
// ═══════════════════════════════════════════════════════════════════════

/// FX-4(4), FX-5: each (type, frag_index) has exactly one legal length per
/// parameter set. Swept over every length 0 to 1201: the gate admits the
/// fragment at L and nowhere else (so at neither L-1 nor L+1), and an
/// index at or above the count is admitted at no length. The admitted
/// datagram is split at FX-4's offsets. Broken: a range or maximum-length
/// check (L-1 passes), a count off by one (index == count passes, or the
/// last index fails), the other parameter set's table, or a chunk taken
/// at the wrong offset.
fn exact_lengths<F: FirstContactSuite>(table: &[Row; 4]) {
    for row in table {
        let side = receiver_of(row.ty);
        let count = row.dgrams.len();
        for k in 0..=count {
            let idx = u8::try_from(k).expect("small");
            // Every shorter datagram is a prefix of the longest.
            let full = datagram(1201, row.ty, 0x01, idx);
            for len in 0..=1201usize {
                let d = &full[..len];
                let got = gate::<F>(side, d);
                let legal = k < count && len == row.dgrams[k];
                assert_eq!(
                    got.is_some(),
                    legal,
                    "message {} index {k} at {len} B: admitted {} (legal {legal})",
                    row.msg,
                    got.is_some()
                );
                if legal {
                    let p = parts(got.expect("admitted")).expect("not Data");
                    let h = header_len(row.ty);
                    assert_eq!(p.ty, row.ty);
                    assert_eq!(p.frag, idx);
                    assert_eq!(p.chunk, &d[h..len - 16], "chunk between header and mac1");
                    assert_eq!(p.chunk.len(), row.chunks[k], "FX-5's chunk length");
                    assert_eq!(p.preimage, &d[..len - 16], "mac1 covers [0, d - 16)");
                    assert_eq!(p.mac1, &d[len - 16..], "mac1 is the last 16 bytes");
                    // Indices are little-endian at offsets 2 and 6 (FX-4).
                    assert_eq!(
                        p.sender,
                        u32::from(d[2])
                            | u32::from(d[3]) << 8
                            | u32::from(d[4]) << 16
                            | u32::from(d[5]) << 24
                    );
                    if row.ty == 0x08 {
                        assert_eq!(p.receiver, None);
                    } else {
                        assert_eq!(
                            p.receiver,
                            Some(
                                u32::from(d[6])
                                    | u32::from(d[7]) << 8
                                    | u32::from(d[8]) << 16
                                    | u32::from(d[9]) << 24
                            )
                        );
                    }
                }
            }
        }
        // A wild index is admitted at no length either.
        for len in 0..=1201usize {
            assert!(gate::<F>(side, &datagram(len, row.ty, 0x01, 0xff)).is_none());
        }
    }
}

#[test]
fn each_fragment_has_exactly_one_legal_length_768() {
    exact_lengths::<fx768::Fx>(&ML768);
}

#[test]
fn each_fragment_has_exactly_one_legal_length_1024() {
    exact_lengths::<fx1024::Fx>(&ML1024);
}

/// FX-2(5): a different parameter set fails the length check. Every
/// genuine-length fragment of one set is refused by the other set's gate
/// unless the other table has the same (type, index, length), which FX-5's
/// table never does. Broken: one table shared by both parameter sets.
#[test]
fn the_other_parameter_sets_lengths_are_refused() {
    fn check<F: FirstContactSuite>(other: &[Row; 4]) {
        for row in other {
            let side = receiver_of(row.ty);
            for (k, &len) in row.dgrams.iter().enumerate() {
                let idx = u8::try_from(k).expect("small");
                assert!(
                    gate::<F>(side, &datagram(len, row.ty, 0x01, idx)).is_none(),
                    "message {} index {k} at {len} B crossed parameter sets",
                    row.msg
                );
            }
        }
    }
    check::<fx768::Fx>(&ML1024);
    check::<fx1024::Fx>(&ML768);
}

/// FX-4(4), PKT-1(3): the type check is by role. The responder refuses
/// 0x09 and 0x0b and the initiator 0x08 and 0x0a at their exact lengths;
/// both refuse every type that is neither Data nor theirs (0x00 to 0x07
/// but 0x03, 0x0c to 0xff) at every length 2 to 1200. Broken: a gate that
/// admits all four FX types on both roles, or the KEM or DH family's codes.
fn role_gate<F: FirstContactSuite>(table: &[Row; 4]) {
    // The other role's types at their own exact lengths, every index.
    for row in table {
        let wrong = match receiver_of(row.ty) {
            Side::Responder => Side::Initiator,
            Side::Initiator => Side::Responder,
        };
        for (k, &len) in row.dgrams.iter().enumerate() {
            let idx = u8::try_from(k).expect("small");
            assert!(
                gate::<F>(wrong, &datagram(len, row.ty, 0x01, idx)).is_none(),
                "{wrong:?} admitted type {:#04x} index {k}",
                row.ty
            );
        }
    }
    // Every other type, every length.
    let mut buf: Vec<u8> = (0..1200usize)
        .map(|j| u8::try_from(j % 251).expect("< 251"))
        .collect();
    buf[1] = 0x01;
    for side in SIDES {
        for ty in 0u8..=0xff {
            let theirs = match side {
                Side::Responder => ty == 0x08 || ty == 0x0a,
                Side::Initiator => ty == 0x09 || ty == 0x0b,
            };
            if ty == 0x03 || theirs {
                continue;
            }
            buf[0] = ty;
            for idx in [0u8, 1, 2] {
                buf[6] = idx;
                buf[10] = idx;
                for len in 2..=1200usize {
                    assert!(
                        gate::<F>(side, &buf[..len]).is_none(),
                        "{side:?} admitted type {ty:#04x} at {len} B"
                    );
                }
            }
        }
    }
}

#[test]
fn the_type_check_is_by_role_768() {
    role_gate::<fx768::Fx>(&ML768);
}

#[test]
fn the_type_check_is_by_role_1024() {
    role_gate::<fx1024::Fx>(&ML1024);
}

/// PKT-1(4), FX-1(3): version 0x01 only. Versions 0x00, 0x02 and 0xff are
/// refused on every FX type and index at its exact length on its own role.
/// Broken: no version check, or a check for "non-zero".
fn version_gate<F: FirstContactSuite>(table: &[Row; 4]) {
    for row in table {
        let side = receiver_of(row.ty);
        for (k, &len) in row.dgrams.iter().enumerate() {
            let idx = u8::try_from(k).expect("small");
            assert!(gate::<F>(side, &datagram(len, row.ty, 0x01, idx)).is_some());
            for v in [0x00u8, 0x02, 0xff] {
                assert!(
                    gate::<F>(side, &datagram(len, row.ty, v, idx)).is_none(),
                    "version {v:#04x} admitted on type {:#04x} index {k}",
                    row.ty
                );
            }
        }
    }
}

#[test]
fn only_version_1_is_admitted_768() {
    version_gate::<fx768::Fx>(&ML768);
}

#[test]
fn only_version_1_is_admitted_1024() {
    version_gate::<fx1024::Fx>(&ML1024);
}

/// PKT-1(1)(2), in order: over 1200 bytes, then under 2, refused before
/// the type is read; an empty datagram does not panic. Broken: a gate that
/// reads `d[0]` before the length check, or one whose size cap is above
/// 1200.
#[test]
fn oversize_and_runt_datagrams_are_refused_first() {
    fn check<F: FirstContactSuite>() {
        for side in SIDES {
            for ty in [0x08u8, 0x09, 0x0a, 0x0b, 0x03] {
                let mut big = vec![0u8; 1201];
                big[0] = ty;
                big[1] = 0x01;
                assert!(gate::<F>(side, &big).is_none(), "1201 B of {ty:#04x}");
                assert!(gate::<F>(side, &[ty]).is_none(), "1 B of {ty:#04x}");
            }
            assert!(gate::<F>(side, &[]).is_none(), "0 B");
        }
    }
    check::<fx768::Fx>();
    check::<fx1024::Fx>();
}

/// FX-4(4): Data is admitted on both roles by the one Data rule, 30 to
/// 1200 bytes. For every length 0 to 1200 and versions 0x01 and 0x02, the
/// first-contact gate answers exactly what `classify_data` answers. Broken:
/// a third Data arm with its own minimum, or Data admitted on one role
/// only.
#[test]
fn data_is_the_existing_data_rule_on_both_roles() {
    fn check<F: FirstContactSuite>() {
        for side in SIDES {
            for version in [0x01u8, 0x02] {
                for len in 0..=1200usize {
                    let mut d = vec![0xa5u8; len];
                    if len > 0 {
                        d[0] = 0x03;
                    }
                    if len > 1 {
                        d[1] = version;
                    }
                    let expected = classify_data(&d);
                    match gate::<F>(side, &d) {
                        None => assert!(expected.is_none(), "{side:?} dropped Data at {len} B"),
                        Some(FxInbound::Data(got)) => {
                            assert_eq!(Some(got), expected, "{side:?} Data at {len} B");
                        }
                        Some(_) => panic!("{side:?}: Data at {len} B classified as a fragment"),
                    }
                }
            }
            // The range itself, from both sides (FX-4(4): 30 to 1200).
            for (len, admitted) in [(29usize, false), (30, true), (1200, true), (1201, false)] {
                let mut d = vec![0xa5u8; len];
                d[0] = 0x03;
                d[1] = 0x01;
                assert_eq!(gate::<F>(side, &d).is_some(), admitted, "Data at {len} B");
            }
        }
    }
    check::<fx768::Fx>();
    check::<fx1024::Fx>();
}

// ═══════════════════════════════════════════════════════════════════════
// Framing (FX-4, FX-5)
// ═══════════════════════════════════════════════════════════════════════

/// FX-5(1): frame_fx yields FX-5's count of datagrams at FX-5's lengths;
/// each header is FX-4's (type, version 0x01, indices little-endian, the
/// frag_index 0 to count - 1 in order); each chunk is the message's bytes
/// at FX-5's offset, so the chunks reassemble the message; each mac1 is
/// FX-6's tag under the key of the secret, computed here from cryptoxide;
/// and each datagram passes its receiver's gate. Broken: a ceiling split
/// (1062/1062/1060), headers with big-endian indices or swapped indices,
/// a mac1 over the wrong range, or the wrong key.
fn framing<F: FirstContactSuite>(table: &[Row; 4]) {
    let secret = Psk::from_bytes([0x5e; 32]);
    let key = FxMac1Key::derive(&secret);
    let raw_key = key_from_primitives(secret.as_bytes());
    // i = 0x0a0b0c0d, r = 0x11223344.
    let (i, r) = (0x0a0b_0c0d_u32, 0x1122_3344_u32);
    let (i_le, r_le) = ([0x0d, 0x0c, 0x0b, 0x0a], [0x44, 0x33, 0x22, 0x11]);

    for row in table {
        let msg = message(row.len);
        // FX-4(1): FX1 and FX3 are sent by the initiator (sender i), FX2
        // and FX4 by the responder (sender r, receiver i).
        let (sender, receiver, s_le, r_bytes) = match row.ty {
            0x08 | 0x0a => (i, r, i_le, r_le),
            _ => (r, i, r_le, i_le),
        };
        let frags = frame_fx(kind(row.msg), sender, receiver, &msg, row.len, &key)
            .expect("the message is framed");
        assert_eq!(frags.len(), row.dgrams.len(), "message {}: count", row.msg);

        let mut reassembled = Vec::new();
        let mut total = 0;
        for (k, d) in frags.iter().enumerate() {
            let len = row.dgrams[k];
            assert_eq!(d.len(), len, "message {} index {k}: length", row.msg);
            total += d.len();
            assert_eq!(d[0], row.ty);
            assert_eq!(d[1], 0x01);
            assert_eq!(&d[2..6], &s_le, "sender_index, little-endian");
            let h = header_len(row.ty);
            if row.ty == 0x08 {
                assert_eq!(usize::from(d[6]), k, "frag_index at offset 6");
            } else {
                assert_eq!(&d[6..10], &r_bytes, "receiver_index, little-endian");
                assert_eq!(usize::from(d[10]), k, "frag_index at offset 10");
            }
            let chunk = &d[h..len - 16];
            assert_eq!(chunk.len(), row.chunks[k]);
            let off = row.offsets[k];
            assert_eq!(
                chunk,
                &msg[off..off + row.chunks[k]],
                "chunk at FX-5's offset"
            );
            reassembled.extend_from_slice(chunk);
            assert_eq!(
                &d[len - 16..],
                &mac1_from_primitives(&raw_key, &d[..len - 16]),
                "mac1 over [0, d - 16) under the secret's key"
            );
            assert!(key.verify(&d[..len - 16], &d[len - 16..]));
            assert!(
                gate::<F>(receiver_of(row.ty), d).is_some(),
                "the framed datagram passes its receiver's gate"
            );
        }
        assert_eq!(reassembled, msg, "the chunks reassemble the message");
        assert_eq!(total, row.total, "FX-5's total");

        // A message one byte short or long for the declared length is
        // refused.
        let short = message(row.len - 1);
        let long = message(row.len + 1);
        assert!(frame_fx(kind(row.msg), sender, receiver, &short, row.len, &key).is_none());
        assert!(frame_fx(kind(row.msg), sender, receiver, &long, row.len, &key).is_none());
    }
}

#[test]
fn framing_follows_fx5_768() {
    framing::<fx768::Fx>(&ML768);
}

#[test]
fn framing_follows_fx5_1024() {
    framing::<fx1024::Fx>(&ML1024);
}

/// FX-4: FX1_FRAG carries no receiver_index, so frame_fx ignores that
/// argument for Fx1. Broken: an FX1 header that writes it somewhere.
#[test]
fn fx1_ignores_the_receiver_index() {
    let key = FxMac1Key::derive(&Psk::from_bytes([0x5e; 32]));
    let msg = message(1200);
    let a = frame_fx(FxKind::Fx1, 7, 0, &msg, 1200, &key).expect("framed");
    let b = frame_fx(FxKind::Fx1, 7, 0xdead_beef, &msg, 1200, &key).expect("framed");
    assert_eq!(a, b);
}

/// FX-5(2): ML-KEM-768 message 4 is ONE FX4_FRAG of 1147 B with
/// frag_index 0, complete on arrival; index 1 is admitted at no length.
/// Broken: a count rule that never yields 1, or a gate with a count of 2.
#[test]
fn ml_kem_768_message_4_is_one_fragment() {
    let key = FxMac1Key::derive(&Psk::from_bytes([0x5e; 32]));
    let msg = message(1120);
    let frags = frame_fx(FxKind::Fx4, 0x1122_3344, 0x0a0b_0c0d, &msg, 1120, &key)
        .expect("message 4 is framed");
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0].len(), 1147);
    assert_eq!(frags[0][10], 0);
    assert_eq!(&frags[0][11..1131], &msg[..]);
    assert!(gate::<fx768::Fx>(Side::Initiator, &frags[0]).is_some());
    for len in 0..=1201usize {
        assert!(gate::<fx768::Fx>(Side::Initiator, &datagram(len, 0x0b, 0x01, 1)).is_none());
    }
}

/// TV-12(1) and TV-12(2) as whole datagrams: frame_fx on ML-KEM-768
/// message 1 (whose second chunk is the 600 bytes `j mod 256`) under the
/// key of the secret 00..1f yields, at frag_index 1, exactly TV-12(1)'s
/// header, chunk and mac1, 623 bytes compared whole; and message 4 (the
/// 1120 bytes `j mod 256`) yields exactly TV-12(2)'s 1147 bytes. Broken:
/// any byte of the header, chunk placement or tag.
#[test]
fn whole_datagram_pins_tv12() {
    let key = FxMac1Key::derive(&tv12_secret());

    // TV-12(1): FX1_FRAG, sender_index 0x0a0b0c0d, frag_index 1.
    let mut msg1 = vec![0xc3u8; 600];
    msg1.extend((0..600usize).map(|j| u8::try_from(j % 256).expect("< 256")));
    let frags = frame_fx(FxKind::Fx1, 0x0a0b_0c0d, 0, &msg1, 1200, &key).expect("framed");
    let mut expected = hex("08010d0c0b0a01");
    expected.extend((0..600usize).map(|j| u8::try_from(j % 256).expect("< 256")));
    expected.extend(hex("cd5e4b2f70d11d250ed6d43bf54552d7"));
    assert_eq!(expected.len(), 623);
    assert_eq!(frags[1], expected, "TV-12(1), whole datagram");

    // TV-12(2): FX4_FRAG, sender_index 0x11223344, receiver_index
    // 0x0a0b0c0d, frag_index 0, the whole message 4.
    let msg4: Vec<u8> = (0..1120usize)
        .map(|j| u8::try_from(j % 256).expect("< 256"))
        .collect();
    let frags = frame_fx(FxKind::Fx4, 0x1122_3344, 0x0a0b_0c0d, &msg4, 1120, &key).expect("framed");
    let mut expected = hex("0b01443322110d0c0b0a00");
    expected.extend_from_slice(&msg4);
    expected.extend(hex("8f4b925deb647f302fc6d862b8cc60dc"));
    assert_eq!(expected.len(), 1147);
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0], expected, "TV-12(2), whole datagram");
}

// ═══════════════════════════════════════════════════════════════════════
// Lengths a suite could declare: no panic, counts 1 to 8 only
// ═══════════════════════════════════════════════════════════════════════

/// The fragment count is 1 to 8 (one bit per fragment in the reassembly
/// bitmaps), so fx_frag_len answers None for a count of 0 or above 8, and
/// panics on no input. With a 1177-byte chunk (overhead 23) 9416 bytes is
/// eight fragments of 1200 and 9417 is nine; with 1173 (overhead 27) 9384
/// and 9385. Broken: a length computed for a ninth fragment, an
/// arithmetic overflow, or a division by a zero count.
#[test]
fn fx_frag_len_bounds_the_count() {
    // FX-5's own rows, both sides of each.
    assert_eq!(fx_frag_len(1200, 23, 0), Some(623));
    assert_eq!(fx_frag_len(1200, 23, 1), Some(623));
    assert_eq!(fx_frag_len(1200, 23, 2), None);
    assert_eq!(fx_frag_len(3184, 27, 0), Some(1089));
    assert_eq!(fx_frag_len(3184, 27, 1), Some(1088));
    assert_eq!(fx_frag_len(3184, 27, 2), Some(1088));
    assert_eq!(fx_frag_len(3184, 27, 3), None);
    assert_eq!(fx_frag_len(1120, 27, 0), Some(1147));
    assert_eq!(fx_frag_len(1120, 27, 1), None);
    // One fragment: up to 1177 (overhead 23) or 1173 (overhead 27).
    assert_eq!(fx_frag_len(1177, 23, 0), Some(1200));
    assert_eq!(fx_frag_len(1177, 23, 1), None);
    assert_eq!(fx_frag_len(1178, 23, 0), Some(612));
    assert_eq!(fx_frag_len(1178, 23, 1), Some(612));
    assert_eq!(fx_frag_len(1173, 27, 0), Some(1200));
    assert_eq!(fx_frag_len(1174, 27, 1), Some(614));
    // Zero fragments.
    assert_eq!(fx_frag_len(0, 23, 0), None);
    assert_eq!(fx_frag_len(0, 27, 0), None);
    // Eight, then nine.
    assert_eq!(fx_frag_len(9416, 23, 7), Some(1200));
    assert_eq!(fx_frag_len(9416, 23, 8), None);
    assert_eq!(fx_frag_len(9417, 23, 0), None);
    assert_eq!(fx_frag_len(9384, 27, 7), Some(1200));
    assert_eq!(fx_frag_len(9385, 27, 0), None);
    // No overflow.
    assert_eq!(fx_frag_len(usize::MAX, 23, 0), None);
    assert_eq!(fx_frag_len(usize::MAX, 27, usize::MAX), None);
    assert_eq!(fx_frag_len(1200, 23, usize::MAX), None);
}

/// frame_fx frames 1 to 8 fragments and answers None outside that, without
/// panicking: an empty message, nine fragments' worth. Broken: a framer
/// that emits a ninth fragment or divides by a zero count.
#[test]
fn frame_fx_bounds_the_count() {
    let key = FxMac1Key::derive(&Psk::from_bytes([0x5e; 32]));
    for (k, overhead) in [(FxKind::Fx1, 23usize), (FxKind::Fx2, 27)] {
        let eight = 8 * (1200 - overhead);
        let frags = frame_fx(k, 1, 2, &message(eight), eight, &key).expect("eight fragments");
        assert_eq!(frags.len(), 8);
        assert!(frags.iter().all(|d| d.len() == 1200));
        assert_eq!(
            usize::from(frags[7][if overhead == 23 { 6 } else { 10 }]),
            7
        );
    }
    assert!(frame_fx(FxKind::Fx1, 1, 2, &message(9417), 9417, &key).is_none());
    assert!(frame_fx(FxKind::Fx3, 1, 2, &message(9385), 9385, &key).is_none());
    assert!(frame_fx(FxKind::Fx1, 1, 2, &[], 0, &key).is_none());
    assert!(frame_fx(FxKind::Fx4, 1, 2, &[], 0, &key).is_none());
}

/// A suite declaring every message as `M` bytes on ML-KEM-768's key types:
/// the gate's lengths come from the suite, so this reaches the lengths the
/// macro's compile-time checks would refuse.
struct Odd<const M: usize>;

impl<const M: usize> SessionKeys for Odd<M> {
    type RemoteStatic = <fx768::Fx as SessionKeys>::RemoteStatic;
    type Seal = <fx768::Fx as SessionKeys>::Seal;
    type Open = <fx768::Fx as SessionKeys>::Open;

    fn next_counter(seal: &Self::Seal) -> u64 {
        <fx768::Fx as SessionKeys>::next_counter(seal)
    }

    fn session_id(seal: &Self::Seal) -> &hiss::noise::SessionId {
        <fx768::Fx as SessionKeys>::session_id(seal)
    }

    fn seal(
        seal: &mut Self::Seal,
        ad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), hiss::noise::HandshakeError> {
        <fx768::Fx as SessionKeys>::seal(seal, ad, plaintext, out)
    }

    fn open(
        open: &mut Self::Open,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, hiss::noise::HandshakeError> {
        <fx768::Fx as SessionKeys>::open(open, counter, ad, ciphertext, out)
    }
}

impl<const M: usize> FirstContactSuite for Odd<M> {
    type Kem = hiss::noise::MlKem768;
    const PROTOCOL_NAME: &'static str = "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s";
    const MSG1_LEN: usize = M;
    const MSG2_LEN: usize = M;
    const MSG3_LEN: usize = M;
    const MSG4_LEN: usize = M;
}

/// classify_fx panics on no length a suite could declare, and admits no
/// fragment of a message whose count is 0 or above 8. Swept over every
/// type, length 0 to 1201 and indices 0 to 8 and 255. Broken: a gate that
/// indexes a per-index table out of bounds, overflows computing a length,
/// or admits a ninth fragment.
#[test]
fn classify_fx_survives_any_declared_length() {
    fn sweep<F: FirstContactSuite>(expect_any: bool) -> usize {
        let mut admitted = 0;
        for side in SIDES {
            for ty in 0x08u8..=0x0b {
                for idx in (0u8..=8).chain([0xff]) {
                    let full = datagram(1201, ty, 0x01, idx);
                    for len in 0..=1201usize {
                        if let Some(x) = gate::<F>(side, &full[..len]) {
                            assert!(expect_any, "a fragment of an unframeable message");
                            let p = parts(x).expect("not Data");
                            assert!(p.frag < 8, "a ninth fragment admitted");
                            admitted += 1;
                        }
                    }
                }
            }
        }
        admitted
    }
    assert_eq!(sweep::<Odd<0>>(false), 0);
    assert_eq!(sweep::<Odd<9417>>(false), 0);
    assert_eq!(sweep::<Odd<{ usize::MAX }>>(false), 0);
    assert_eq!(sweep::<Odd<{ usize::MAX - 15 }>>(false), 0);
    // 9416 B: eight 1200-byte FX1_FRAGs (indices 0 to 7), and over the
    // 27-byte overhead nine fragments, so FX2 to FX4 admit nothing.
    assert_eq!(sweep::<Odd<9416>>(true), 8);
    // 1 B: one fragment of 24 B (FX1) or 28 B (FX2 to FX4) at index 0, on
    // its own role.
    assert_eq!(sweep::<Odd<1>>(true), 4);
    let d = datagram(24, 0x08, 0x01, 0);
    assert!(gate::<Odd<1>>(Side::Responder, &d).is_some());
    let d = datagram(28, 0x0a, 0x01, 0);
    assert!(gate::<Odd<1>>(Side::Responder, &d).is_some());
}

// ═══════════════════════════════════════════════════════════════════════
// mac1 (FX-6, TV-12)
// ═══════════════════════════════════════════════════════════════════════

/// TV-12: the key of the secret 00..1f, and the two tags. The key is
/// checked by tagging under TV-12's key literal from cryptoxide and under
/// FxMac1Key, and both tags equal TV-12's literals. Broken: a key without
/// the label, with the label after the secret, a personalised BLAKE2b, or
/// a tag over the wrong range.
#[test]
fn mac1_reproduces_tv12() {
    let key = FxMac1Key::derive(&tv12_secret());
    let tv_key: [u8; 32] = hex("6cdda993f1720c1eebbba4467753048740ebcc070fcbff618c85ff3a3acc872f")
        .try_into()
        .expect("32 bytes");
    assert_eq!(key_from_primitives(tv12_secret().as_bytes()), tv_key);

    let mut pre1 = hex("08010d0c0b0a01");
    pre1.extend((0..600usize).map(|j| u8::try_from(j % 256).expect("< 256")));
    assert_eq!(pre1.len(), 607);
    let tag1 = hex("cd5e4b2f70d11d250ed6d43bf54552d7");
    assert_eq!(key.tag(&pre1).to_vec(), tag1);
    assert_eq!(mac1_from_primitives(&tv_key, &pre1).to_vec(), tag1);
    assert!(key.verify(&pre1, &tag1));

    let mut pre2 = hex("0b01443322110d0c0b0a00");
    pre2.extend((0..1120usize).map(|j| u8::try_from(j % 256).expect("< 256")));
    assert_eq!(pre2.len(), 1131);
    let tag2 = hex("8f4b925deb647f302fc6d862b8cc60dc");
    assert_eq!(key.tag(&pre2).to_vec(), tag2);
    assert!(key.verify(&pre2, &tag2));
}

/// FX-6: the key depends on every bit of the secret. Broken: a key that
/// reads part of the secret.
#[test]
fn every_secret_bit_changes_the_key() {
    let base = tv12_secret();
    let pre = b"a fixed preimage";
    let base_tag = FxMac1Key::derive(&base).tag(pre);
    for bit in 0..256usize {
        let mut s = *base.as_bytes();
        s[bit / 8] ^= 1 << (bit % 8);
        let tag = FxMac1Key::derive(&Psk::from_bytes(s)).tag(pre);
        assert_ne!(
            tag, base_tag,
            "flipping secret bit {bit} left the key unchanged"
        );
    }
}

/// FX-6(3)(4): mac1 covers every byte before it. Flipping any one byte of
/// a 623-byte FX1 datagram's 607-byte preimage, or of its tag, fails
/// verify. Broken: a tag over a shorter range, or a verify that compares a
/// prefix.
#[test]
fn mac1_covers_every_preimage_byte() {
    let key = FxMac1Key::derive(&tv12_secret());
    let msg = message(1200);
    let frags = frame_fx(FxKind::Fx1, 0x0a0b_0c0d, 0, &msg, 1200, &key).expect("framed");
    let d = &frags[0];
    assert_eq!(d.len(), 623);
    let (pre, tag) = d.split_at(607);
    assert!(key.verify(pre, tag));
    for at in 0..607 {
        let mut p = pre.to_vec();
        p[at] ^= 0x01;
        assert!(
            !key.verify(&p, tag),
            "byte {at} of the preimage is not covered"
        );
    }
    for at in 0..16 {
        let mut t = tag.to_vec();
        t[at] ^= 0x80;
        assert!(!key.verify(pre, &t), "byte {at} of the tag is not compared");
    }
}

/// FX-6(1): the first-contact key is not the static-keyed mac1 key over the
/// same 32 bytes (the label separates them). Broken: FxMac1Key reusing
/// MAC1_LABEL.
#[test]
fn the_label_separates_the_two_keys() {
    let secret = tv12_secret();
    let pre = b"one preimage for both keys";
    let fx = FxMac1Key::derive(&secret).tag(pre);
    let dh = Mac1Key::derive(secret.as_bytes()).tag(pre);
    assert_ne!(fx, dh);
}

/// FX-6(5): verify answers false for a candidate of 15 or 17 bytes, even
/// one that starts with the right tag. Broken: a zip-based compare that
/// stops at the shorter input.
#[test]
fn verify_checks_the_candidate_length() {
    let key = FxMac1Key::derive(&tv12_secret());
    let pre = b"preimage";
    let tag = key.tag(pre);
    assert!(key.verify(pre, &tag));
    assert!(!key.verify(pre, &tag[..15]));
    let mut long = tag.to_vec();
    long.push(0);
    assert!(!key.verify(pre, &long));
    assert!(!key.verify(pre, &[]));
}

/// The key is secret (FX-6(5)): its Debug output carries none of its bytes.
/// Broken: a derived Debug.
#[test]
fn the_key_does_not_print() {
    let key = FxMac1Key::derive(&tv12_secret());
    let shown = format!("{key:?}");
    assert!(!shown.contains("6cdda9"), "hex of the key printed: {shown}");
    assert!(
        !shown.contains("108, 221"),
        "decimal key bytes printed: {shown}"
    );
    assert!(!shown.contains("0x6c"), "hex key bytes printed: {shown}");
}

/// The key is secret (FX-6(5), FX-12(3)): FxMac1Key is neither Clone nor
/// Copy, so no unerased copy can be made by accident. The probe is checked
/// on a type that is Clone (Mac1Key) to show it can say yes. Broken: a
/// derive(Clone) or derive(Copy).
#[test]
fn the_key_is_neither_clone_nor_copy() {
    use std::marker::PhantomData;

    struct Probe<T>(PhantomData<T>);
    trait Fallback {
        fn is_clone(&self) -> bool {
            false
        }
    }
    impl<T> Fallback for Probe<T> {}
    impl<T: Clone> Probe<T> {
        fn is_clone(&self) -> bool {
            true
        }
    }

    assert!(
        Probe::<Mac1Key>(PhantomData).is_clone(),
        "the probe sees Clone"
    );
    assert!(
        !Probe::<FxMac1Key>(PhantomData).is_clone(),
        "FxMac1Key is Clone"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Context and prologue (FX-2)
// ═══════════════════════════════════════════════════════════════════════

/// FX-2(2)(3): a context is 1 to 255 bytes. 0 is Empty, 1, 254 and 255
/// are accepted, 256 is TooLong. Broken: an off-by-one at either end.
#[test]
fn context_length_bounds() {
    let secret = tv12_secret();
    let ctx = |n: usize| vec![0xeeu8; n];
    assert!(matches!(
        FxContext::new(&ctx(0), &secret),
        Err(ContextError::Empty)
    ));
    assert!(FxContext::new(&ctx(1), &secret).is_ok());
    assert!(FxContext::new(&ctx(2), &secret).is_ok());
    assert!(FxContext::new(&ctx(254), &secret).is_ok());
    assert!(FxContext::new(&ctx(255), &secret).is_ok());
    assert!(matches!(
        FxContext::new(&ctx(256), &secret),
        Err(ContextError::TooLong)
    ));
    assert!(matches!(
        FxContext::new(&ctx(1000), &secret),
        Err(ContextError::TooLong)
    ));
}

/// FX-2(3): a context that contains the 32 secret bytes as a contiguous
/// run is refused, wherever the run sits; one that holds only 31 of them,
/// or all 32 with one byte changed, is accepted. Broken: a check at
/// offset 0 only, a check that stops one offset short of the end, or a
/// prefix match.
#[test]
fn a_context_containing_the_secret_is_refused() {
    let secret = tv12_secret();
    let s = *secret.as_bytes();
    let with_run_at = |len: usize, at: usize, run: &[u8]| {
        let mut c = vec![0xeeu8; len];
        c[at..at + run.len()].copy_from_slice(run);
        c
    };
    for (len, at) in [
        (40usize, 0usize),
        (40, 4),
        (40, 8),
        (32, 0),
        (255, 0),
        (255, 223),
    ] {
        assert!(
            matches!(
                FxContext::new(&with_run_at(len, at, &s), &secret),
                Err(ContextError::ContainsSecret)
            ),
            "the secret at offset {at} of {len} B was accepted"
        );
    }
    // 31 of the 32 bytes, at the end and at the start.
    assert!(FxContext::new(&with_run_at(40, 9, &s[..31]), &secret).is_ok());
    assert!(FxContext::new(&with_run_at(40, 0, &s[1..]), &secret).is_ok());
    assert!(FxContext::new(&s[..31], &secret).is_ok());
    // All 32 with the last byte changed.
    let mut near = s;
    near[31] ^= 0x01;
    assert!(FxContext::new(&with_run_at(40, 4, &near), &secret).is_ok());
}

/// A context the check accepts (no `Debug` is asked of the error).
fn accepted(context: &[u8], secret: &Psk) -> FxContext {
    match FxContext::new(context, secret) {
        Ok(c) => c,
        Err(_) => panic!("a valid context was refused"),
    }
}

/// FX-2(4), TV-12(3): the prologue is PROLOGUE, the length byte, then the
/// context; `b"abc"` gives 736c69746865720103616263, and the bounds give
/// 10 and 264 bytes. Broken: a missing length byte, a two-byte length, or
/// PROLOGUE omitted.
#[test]
fn the_prologue_is_prologue_len_context() {
    let secret = tv12_secret();
    let p = accepted(b"abc", &secret).prologue();
    assert_eq!(p, hex("736c69746865720103616263"));

    let p = accepted(&[0x42], &secret).prologue();
    assert_eq!(p, hex("736c6974686572010142"));

    let long = vec![0x42u8; 255];
    let p = accepted(&long, &secret).prologue();
    assert_eq!(p.len(), 264);
    assert_eq!(&p[..9], &hex("736c697468657201ff")[..]);
    assert_eq!(&p[9..], &long[..]);
}

// ═══════════════════════════════════════════════════════════════════════
// Constants (CN-2 to CN-4, FX-3(4), FX-5)
// ═══════════════════════════════════════════════════════════════════════

/// CN-2 to CN-4: the type codes, the label, the caps and the timers; and
/// FX-3(4)/FX-5's eight lengths and counts. Broken: any constant that
/// drifts from the chapter.
#[test]
fn constants_are_the_chapters() {
    use crate::constants::first_contact as c;

    assert_eq!(c::PKT_FX1_FRAG, 0x08);
    assert_eq!(c::PKT_FX2_FRAG, 0x09);
    assert_eq!(c::PKT_FX3_FRAG, 0x0a);
    assert_eq!(c::PKT_FX4_FRAG, 0x0b);
    // Typed `&[u8]` or `&[u8; 26]`, the label compares as bytes.
    fn bytes(b: &[u8]) -> &[u8] {
        b
    }
    assert_eq!(bytes(c::FX_MAC1_LABEL), b"slither first-contact mac1");
    assert_eq!(c::FX_MAC1_LABEL.len(), 26);
    assert_eq!(c::FX_CONTEXT_MAX, 255);

    assert_eq!(c::FX_ATTEMPTS, 8);
    assert_eq!(c::FX_DUPLICATE_ANSWERS, 8);
    assert_eq!(c::FX_FRESH_ATTEMPTS, 3);

    assert_eq!(c::FX_RESEND_MS, 250);
    assert_eq!(c::FX_HALF_OPEN_MS, 4_000);
    assert_eq!(c::FX_MSG4_WAIT_MS, 2_000);
    assert_eq!(c::FX_CONFIRM_LIFETIME_MS, 4_000);
    assert_eq!(c::FX_CONFIRM_WAIT_MS, 6_000);
    assert_eq!(c::FX_WINDOW_MAX_S, 120);

    assert_eq!(c::MLKEM768_FX_MSG1_LEN, 1200);
    assert_eq!(c::MLKEM768_FX_MSG2_LEN, 2304);
    assert_eq!(c::MLKEM768_FX_MSG3_LEN, 2320);
    assert_eq!(c::MLKEM768_FX_MSG4_LEN, 1120);
    assert_eq!(c::MLKEM1024_FX_MSG1_LEN, 1584);
    assert_eq!(c::MLKEM1024_FX_MSG2_LEN, 3168);
    assert_eq!(c::MLKEM1024_FX_MSG3_LEN, 3184);
    assert_eq!(c::MLKEM1024_FX_MSG4_LEN, 1600);

    assert_eq!(c::MLKEM768_FX1_FRAG_COUNT, 2);
    assert_eq!(c::MLKEM768_FX2_FRAG_COUNT, 2);
    assert_eq!(c::MLKEM768_FX3_FRAG_COUNT, 2);
    assert_eq!(c::MLKEM768_FX4_FRAG_COUNT, 1);
    assert_eq!(c::MLKEM1024_FX1_FRAG_COUNT, 2);
    assert_eq!(c::MLKEM1024_FX2_FRAG_COUNT, 3);
    assert_eq!(c::MLKEM1024_FX3_FRAG_COUNT, 3);
    assert_eq!(c::MLKEM1024_FX4_FRAG_COUNT, 2);

    // The suites' own lengths are the same literals.
    assert_eq!(
        (
            <fx768::Fx as FirstContactSuite>::MSG1_LEN,
            <fx768::Fx as FirstContactSuite>::MSG2_LEN,
            <fx768::Fx as FirstContactSuite>::MSG3_LEN,
            <fx768::Fx as FirstContactSuite>::MSG4_LEN,
        ),
        (1200, 2304, 2320, 1120)
    );
    assert_eq!(
        (
            <fx1024::Fx as FirstContactSuite>::MSG1_LEN,
            <fx1024::Fx as FirstContactSuite>::MSG2_LEN,
            <fx1024::Fx as FirstContactSuite>::MSG3_LEN,
            <fx1024::Fx as FirstContactSuite>::MSG4_LEN,
        ),
        (1584, 3168, 3184, 1600)
    );
}

/// PKT-2: integers are encoded by the packed header types alone. The new
/// wire file's code (comments stripped) contains no hand-rolled byte-order
/// conversion. Broken: a header written with `to_le_bytes` at a call site.
#[test]
fn no_hand_rolled_byte_order_in_the_first_contact_wire_file() {
    let src = include_str!("../first_contact.rs");
    let code: String = src
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    for token in [
        "to_le_bytes",
        "from_le_bytes",
        "to_be_bytes",
        "from_be_bytes",
    ] {
        assert!(
            !code.contains(token),
            "src/packet/first_contact.rs contains {token}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The released gates drop the FX types (FX-1(4))
// ═══════════════════════════════════════════════════════════════════════

/// FX-1(4), PKT-1(3): an endpoint that is not a first-contact endpoint
/// drops 0x08 to 0x0b at the gate. Every genuine FX datagram of both
/// parameter sets (623, 815, 1179, 1083, 1187, 1089, 1088, 1147 and 827 B,
/// every index) is refused by the DH gate and by both KEM gates. Broken: a
/// released gate that admits a type by its length, or a shared type
/// table.
#[test]
fn released_gates_drop_first_contact_datagrams() {
    let key = FxMac1Key::derive(&Psk::from_bytes([0x5e; 32]));
    for table in [&ML768, &ML1024] {
        for row in table {
            let msg = message(row.len);
            let frags = frame_fx(kind(row.msg), 0x0a0b_0c0d, 0x1122_3344, &msg, row.len, &key)
                .expect("framed");
            for d in &frags {
                assert!(classify::<ReferenceSuite>(d).is_none());
                assert!(classify_kem::<pq768::Suite>(d).is_none());
                assert!(classify_kem::<pq1024::Suite>(d).is_none());
            }
        }
    }
}
