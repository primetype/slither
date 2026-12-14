//! First-contact golden values (`docs/spec/15-test-vectors.md` TV-12) and
//! the released wire pins.
//!
//! TV-12 is recomputed here from the chapter's text alone, with BLAKE2b
//! from cryptoxide and no slither call: the mac1 key of the secret 00..1f
//! (`docs/spec/16-first-contact.md` FX-6) and the two tags, over preimages
//! built byte by byte from FX-4's header layout. The results are compared
//! with TV-12's printed literals. This guards the chapter: a vector that
//! does not follow from its own construction turns this file red, whatever
//! the code does. The code is checked against the same literals inside the
//! crate.
//!
//! The released constants are pinned beside them, as literals: the first
//! contact profile adds packet types and changes no byte of the DH or KEM
//! wire.

use cryptoxide::hashing::blake2b::Blake2b;
use slither::constants::{
    IK_MSG1_LEN, IK_MSG2_LEN, INIT_PACKET_LEN, PROLOGUE, RESP_PACKET_LEN, VERSION,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `j mod 256` for `j` in `0..n`.
fn ramp(n: usize) -> Vec<u8> {
    (0..n)
        .map(|j| u8::try_from(j % 256).expect("< 256"))
        .collect()
}

/// FX-6: `key = BLAKE2b(digest 32 B, unkeyed, FX_MAC1_LABEL ‖ secret)`.
fn fx_key(secret: &[u8]) -> [u8; 32] {
    Blake2b::<256>::new()
        .update(b"slither first-contact mac1")
        .update(secret)
        .finalize()
}

/// FX-6: `mac1 = BLAKE2b(digest 16 B, key = key, every byte before mac1)`.
fn fx_mac1(key: &[u8; 32], preimage: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 16];
    Blake2b::<128>::new_keyed(key)
        .update(preimage)
        .finalize_at(&mut out);
    out.to_vec()
}

/// TV-12's label is FX-6's 26 bytes, and its secret is 00..1f.
#[test]
fn tv12_label_and_secret_are_the_chapters() {
    let label = hex("736c69746865722066697273742d636f 6e74616374206d616331");
    assert_eq!(label, b"slither first-contact mac1");
    assert_eq!(label.len(), 26);
    assert_eq!(
        hex("000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f"),
        ramp(32)
    );
}

/// TV-12: the key is BLAKE2b-256 over the label then the secret, the
/// 58-byte input of FX-6(1). Broken: a chapter whose key was derived with
/// the label after the secret, a personalised hash, or another digest size.
#[test]
fn tv12_key_follows_from_fx6() {
    let key = fx_key(&ramp(32));
    assert_eq!(
        key.to_vec(),
        hex("6cdda993f1720c1eebbba44677530487 40ebcc070fcbff618c85ff3a3acc872f")
    );
    // The two-update form is one hash over the 58-byte concatenation.
    let mut input = b"slither first-contact mac1".to_vec();
    input.extend(ramp(32));
    assert_eq!(input.len(), 58);
    assert_eq!(Blake2b::<256>::new().update(&input).finalize(), key);
}

/// TV-12(1): FX1_FRAG on ML-KEM-768, sender_index 0x0a0b0c0d, frag_index
/// 1, 623 bytes. The header is built from FX-4's layout (type 0x08,
/// version 0x01, sender_index little-endian, frag_index), the preimage is
/// 607 bytes ([0, 623 - 16)), and the tag is TV-12's. Broken: a chapter
/// header with the index big-endian, or a tag over another range.
#[test]
fn tv12_fx1_frag_tag_follows_from_fx4_and_fx6() {
    let mut header = vec![0x08, 0x01];
    header.extend_from_slice(&[0x0d, 0x0c, 0x0b, 0x0a]);
    header.push(1);
    assert_eq!(header, hex("08010d0c0b0a01"));
    assert_eq!(header.len(), 7);

    let mut preimage = header;
    preimage.extend(ramp(600));
    assert_eq!(preimage.len(), 607);
    assert_eq!(preimage.len() + 16, 623);

    let key = fx_key(&ramp(32));
    assert_eq!(
        fx_mac1(&key, &preimage),
        hex("cd5e4b2f70d11d250ed6d43bf54552d7")
    );
}

/// TV-12(2): FX4_FRAG on ML-KEM-768, sender_index 0x11223344,
/// receiver_index 0x0a0b0c0d, frag_index 0, 1147 bytes, the whole message
/// 4. The 11-byte header from FX-4's layout, the 1131-byte preimage, the
/// tag. Broken: the two indices swapped in the chapter.
#[test]
fn tv12_fx4_frag_tag_follows_from_fx4_and_fx6() {
    let mut header = vec![0x0b, 0x01];
    header.extend_from_slice(&[0x44, 0x33, 0x22, 0x11]);
    header.extend_from_slice(&[0x0d, 0x0c, 0x0b, 0x0a]);
    header.push(0);
    assert_eq!(header, hex("0b01443322110d0c0b0a00"));
    assert_eq!(header.len(), 11);

    let mut preimage = header;
    preimage.extend(ramp(1120));
    assert_eq!(preimage.len(), 1131);
    assert_eq!(preimage.len() + 16, 1147);

    let key = fx_key(&ramp(32));
    assert_eq!(
        fx_mac1(&key, &preimage),
        hex("8f4b925deb647f302fc6d862b8cc60dc")
    );
}

/// TV-12(3), FX-2(4): the prologue for the context `b"abc"` is PROLOGUE,
/// the length byte 0x03, then the context: 12 bytes.
#[test]
fn tv12_prologue_follows_from_fx2() {
    let mut p = b"slither\x01".to_vec();
    p.push(3);
    p.extend_from_slice(b"abc");
    assert_eq!(p, hex("736c69746865720103616263"));
    assert_eq!(p.len(), 12);
}

/// The released wire is unchanged: the DH reference suite's message and
/// packet lengths, the version byte and the prologue. Broken: any build
/// that moves a released wire byte.
#[test]
fn released_wire_pins_are_unchanged() {
    assert_eq!(IK_MSG1_LEN, 174);
    assert_eq!(IK_MSG2_LEN, 81);
    assert_eq!(INIT_PACKET_LEN, 196);
    assert_eq!(RESP_PACKET_LEN, 107);
    assert_eq!(VERSION, 0x01);
    assert_eq!(PROLOGUE, b"slither\x01");
    assert_eq!(&PROLOGUE[..], &hex("736c697468657201")[..]);
}
