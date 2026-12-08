//! **Spec pins for the curve-generic software identity: X25519, X448, P-384
//! and P-521 beside the reference P-256.**
//!
//! What this file pins, and from where:
//!
//! - **SPEC §2.3** — every per-suite size is derived from `PK` alone
//!   (`TAG` = 16 on every suite, ruling 68):
//!
//!   ```text
//!   MSG1_LEN        = PK + (PK + TAG) + (MSG1_PAYLOAD_LEN + TAG)
//!   MSG2_LEN        = PK + TAG
//!   INIT_PACKET_LEN = 6  + MSG1_LEN + 16
//!   RESP_PACKET_LEN = 10 + MSG2_LEN + 16
//!   ```
//!
//!   i.e. `MSG1 = 2·PK + 44`, `MSG2 = PK + 16`, `INIT = 2·PK + 66`,
//!   `RESP = PK + 42`. The binding contract's figures (MSG1 / MSG2 / INIT /
//!   RESP): X25519 `PK` 32 → 108 / 48 / 130 / 74; X448 `PK` 56 → 156 / 72 /
//!   178 / 98; P-384 `PK` 97 → 238 / 113 /
//!   260 / 139; P-521 `PK` 133 → 310 / 149 / 332 / 175; reference P-256
//!   `PK` 65 → 174 / 81 / 196 / 107.
//! - **SPEC §2.4** — the canonical static encoding is the `AsRef<[u8]>`
//!   octets of `Curve::PublicKey`: uncompressed SEC1 (`0x04 ‖ X ‖ Y`) on
//!   the NIST curves, the raw 32-byte u-coordinate on X25519 and the raw
//!   56-byte u-coordinate on X448.
//! - **SPEC §2.2** — *"A mismatched-suite packet dies silently: at the
//!   length gate or at mac1 when the suites differ in curve — the same fate
//!   as garbage"*; and §6.1's stage-0 row, *"wrong length (§3.1 — exact for
//!   handshakes) … all silent, before the queue"*, at **0 DH**.
//! - **The binding contract's B1–B4** for `SoftwareIdentity` (quoted at
//!   each test).
//!
//! # Ratified values are written as literals (working rule 9, ruling 271)
//!
//! A pin written in terms of the constant it pins adapts to the drift it
//! exists to catch. Every size, protocol name, length and key byte here is
//! a literal; the §2.3 formulas are written with the spec's own numerals
//! (6, 10, 12, 16), never with `slither::constants`.
//!
//! # Known answers are copied, never typed from memory
//!
//! Every RFC vector below is copied from the vendored copy hiss pins it in
//! (hiss commit `746bc3f`, the local checkout the author's tree was
//! patched onto before hiss 0.5.0 was published; an ancestor of that
//! release), with `file:line` cited at the constant — except the RFC 7748
//! §6.1 X25519 vectors, added later, which are copied from hiss 0.5.3 and
//! cite it at their constants. The shared secrets of section A. 3b, added
//! after the slice's review, are copied from hiss 0.5.3 too, and checked
//! against a second file named at each constant; RFC 5903 §8.1 (P-256),
//! which hiss does not carry, is copied from aws-lc-rs and checked against
//! snow.
//!
//! The shared-secret tests (A. 3b) were added by the test author of the
//! review's fix round, after the implementation had landed — not blind to
//! it; each was checked by mutating that curve's `dh` in a copy of the
//! tree (a constant result, and a wrong fixed private key), and each
//! mutant fails its own curve's test.
//!
//! # Authorship (working rule 6)
//!
//! Written by the test author from the binding contract, SPEC §2.2–§2.4,
//! §4.1, §6.1 and the public API at base `b8e17e5` — blind to the
//! implementation. (The author's tree was `b8e17e5` plus the temporary
//! `[patch.crates-io]` onto local hiss main; its `src/` is byte-identical
//! to `b8e17e5`'s, and that patch commit is not in this branch's history.)
//! The X25519 cases were added later by a second blind test author, from
//! the X25519 slice's contract (C2/C7) and hiss 0.5.3 at base `0b23af1`,
//! where `SoftwareCurve` is not implemented for X25519: those instantiations
//! compile only once the implementation lands.
//! At `b8e17e5` `SoftwareIdentity` and
//! `testutil::CountingIdentity` are P-256-only, so every non-P-256
//! instantiation of an identity test here compiles only once the
//! implementation lands; the P-256 instantiations of the same bodies ran
//! green at the base.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use cryptoxide::hashing::blake2b::Blake2b;
use hiss::curve::{Curve, DhCurve};
use hiss::provider::{CryptoKeyProvider, DhProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};
use slither::config::Config;
use slither::identity::{CurveOf, Identity, PublicKeyOf, SoftwareIdentity, SoftwareIdentityError};
use slither::packet::{Channel, ReferenceSuite};
use slither::shell::Endpoint;
use slither::shell::wire::Wire;
use slither::testutil::{CountingIdentity, Network, Spied, Tap, local, settle};

// ══════════════════════════════════════════════════════════════════════
// The four non-reference suites, declared exactly as a consumer declares them
// ══════════════════════════════════════════════════════════════════════
//
// One `slither::channel!` per module: the macro stamps a `hiss::noise!`
// machine named `IK` into the invoking module.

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

use p384::P384Suite;
use p521::P521Suite;
use x448::X448Suite;
use x25519::X25519Suite;

// ══════════════════════════════════════════════════════════════════════
// Small helpers (no dependency beyond the crate's own)
// ══════════════════════════════════════════════════════════════════════

/// Decode hex, ignoring whitespace (the RFC vectors are spaced in groups).
fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd-length hex literal");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Decode hex into a fixed-size array, failing loudly on a length slip.
fn arr<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    let len = v.len();
    v.try_into()
        .unwrap_or_else(|_| panic!("hex literal is {len} bytes, expected {N}"))
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `0x04 ‖ X ‖ Y` — SEC1 uncompressed.
fn sec1(x: &str, y: &str) -> Vec<u8> {
    [vec![0x04], hex(x), hex(y)].concat()
}

/// Big-endian `v − 1` (no underflow: callers pass a group order).
fn minus_one<const N: usize>(mut v: [u8; N]) -> [u8; N] {
    for b in v.iter_mut().rev() {
        let (r, borrow) = b.overflowing_sub(1);
        *b = r;
        if !borrow {
            break;
        }
    }
    v
}

/// A scripted CSPRNG stand-in: hands out exactly the bytes it was given,
/// in order, and **panics** if asked for more — an implementation that
/// over-draws is named rather than silently fed zeros.
struct Script {
    bytes: Vec<u8>,
    pos: usize,
}

impl Script {
    fn new(chunks: &[&[u8]]) -> Script {
        Script {
            bytes: chunks.concat(),
            pos: 0,
        }
    }
}

impl TryRng for Script {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.pos + dst.len();
        assert!(
            end <= self.bytes.len(),
            "the scripted RNG was asked for {} bytes at offset {} but holds {}: the \
             implementation drew more than B2's loop permits",
            dst.len(),
            self.pos,
            self.bytes.len()
        );
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for Script {}

// ══════════════════════════════════════════════════════════════════════
// A. 1 — §2.3 sizes and protocol names, as literals
// ══════════════════════════════════════════════════════════════════════

/// Asserts one suite's seven associated consts against literals supplied
/// at the call site, **and** against §2.3's formulas evaluated on the
/// literal `PK` with the spec's own numerals.
#[track_caller]
fn assert_suite<S: Channel>(
    name: &str,
    pk: usize,
    msg1: usize,
    msg2: usize,
    init: usize,
    resp: usize,
) {
    assert_eq!(S::PROTOCOL_NAME, name, "§2.2: the Noise protocol name");
    assert_eq!(S::STATIC_PUBLIC_LEN, pk, "§2.3: PK");
    assert_eq!(
        S::STATIC_PUBLIC_LEN,
        <S::Curve as hiss::curve::Curve>::PUBLIC_KEY_SIZE,
        "§2.3: PK = Curve::PUBLIC_KEY_SIZE"
    );
    assert_eq!(
        S::AEAD_TAG_LEN,
        16,
        "§2.3/ruling 68: TAG = 16 on every suite"
    );
    assert_eq!(S::MSG1_LEN, msg1, "§2.3: MSG1_LEN");
    assert_eq!(S::MSG2_LEN, msg2, "§2.3: MSG2_LEN");
    assert_eq!(S::INIT_PACKET_LEN, init, "§2.3: INIT_PACKET_LEN");
    assert_eq!(S::RESP_PACKET_LEN, resp, "§2.3: RESP_PACKET_LEN");

    // §2.3's formulas, independently, on the literal PK.
    assert_eq!(msg1, pk + (pk + 16) + (12 + 16), "§2.3 MSG1 formula");
    assert_eq!(msg2, pk + 16, "§2.3 MSG2 formula");
    assert_eq!(init, 6 + msg1 + 16, "§2.3 INIT formula");
    assert_eq!(resp, 10 + msg2 + 16, "§2.3 RESP formula");
    // …and the contract's closed forms of the same.
    assert_eq!(msg1, 2 * pk + 44);
    assert_eq!(init, 2 * pk + 66);
    assert_eq!(resp, pk + 42);
}

/// The X25519 slice's contract C2: `PK` 32, IK message 1 108, message 2
/// 48, INIT 130, RESP 74, and the Noise name `25519` (hiss's
/// `X25519::NAME`). A stub that reused X448's sizes (56 → 178 / 98), or a
/// suite that silently picked another curve, fails here.
#[test]
fn x25519_suite_sizes_and_name_are_pinned() {
    assert_suite::<X25519Suite>("Noise_IK_25519_ChaChaPoly_BLAKE2b", 32, 108, 48, 130, 74);
}

#[test]
fn x448_suite_sizes_and_name_are_pinned() {
    assert_suite::<X448Suite>("Noise_IK_448_ChaChaPoly_BLAKE2b", 56, 156, 72, 178, 98);
}

#[test]
fn p384_suite_sizes_and_name_are_pinned() {
    assert_suite::<P384Suite>("Noise_IK_P384_ChaChaPoly_BLAKE2b", 97, 238, 113, 260, 139);
}

#[test]
fn p521_suite_sizes_and_name_are_pinned() {
    assert_suite::<P521Suite>("Noise_IK_P521_ChaChaPoly_BLAKE2b", 133, 310, 149, 332, 175);
}

/// The reference suite through the same assertion — the control that says
/// the helper itself measures the ratified 174 / 81 / 196 / 107.
#[test]
fn reference_suite_sizes_and_name_through_the_same_helper() {
    assert_suite::<ReferenceSuite>("Noise_IK_P256_ChaChaPoly_BLAKE2b", 65, 174, 81, 196, 107);
}

/// §2.2: the length gate is what separates suites over different curves,
/// so it only works if no two curves share a handshake length. Every pair
/// of the five suites must differ in `INIT_PACKET_LEN` **and** in
/// `RESP_PACKET_LEN` — and, since §3.1's length gate is exact per type,
/// that is the precondition for every cross-curve mismatch dying pre-DH.
#[test]
fn every_curve_pair_differs_in_both_handshake_lengths() {
    let suites: [(&str, usize, usize); 5] = [
        (
            "P-256",
            <ReferenceSuite as Channel>::INIT_PACKET_LEN,
            <ReferenceSuite as Channel>::RESP_PACKET_LEN,
        ),
        (
            "X25519",
            <X25519Suite as Channel>::INIT_PACKET_LEN,
            <X25519Suite as Channel>::RESP_PACKET_LEN,
        ),
        (
            "X448",
            <X448Suite as Channel>::INIT_PACKET_LEN,
            <X448Suite as Channel>::RESP_PACKET_LEN,
        ),
        (
            "P-384",
            <P384Suite as Channel>::INIT_PACKET_LEN,
            <P384Suite as Channel>::RESP_PACKET_LEN,
        ),
        (
            "P-521",
            <P521Suite as Channel>::INIT_PACKET_LEN,
            <P521Suite as Channel>::RESP_PACKET_LEN,
        ),
    ];
    for (i, a) in suites.iter().enumerate() {
        for b in &suites[i + 1..] {
            assert_ne!(a.1, b.1, "{} and {} share INIT_PACKET_LEN", a.0, b.0);
            assert_ne!(a.2, b.2, "{} and {} share RESP_PACKET_LEN", a.0, b.0);
        }
    }
    // The literal set, so a drift that kept them distinct is still caught.
    assert_eq!(suites.map(|s| s.1), [196, 130, 178, 260, 332]);
    assert_eq!(suites.map(|s| s.2), [107, 74, 98, 139, 175]);
}

// ══════════════════════════════════════════════════════════════════════
// A. 2, 6 and B4 — the identity contract, one body per curve
// ══════════════════════════════════════════════════════════════════════

/// The body of every per-curve `SoftwareIdentity` test, instantiated once
/// per suite.
///
/// - `secret_len` — the contract's `Secret` length (P-256 32 / P-384 48 /
///   P-521 66 / X448 56 / X25519 32).
/// - `public_len` — §2.4's canonical encoding length (65 / 97 / 133 / 56 /
///   32).
/// - `sec1` — whether the encoding is SEC1 uncompressed (leading `0x04`).
/// - `top_mask` — B2's top-byte mask: `0x01` on P-521, `0xFF` (none)
///   elsewhere.
/// - `script_draws` — how many 1-chunk attempts the script
///   `[0xFF;N] ‖ [0x00;N] ‖ [0x11;N]` costs: 3 on the NIST curves (all-ones
///   is ≥ n — on P-521 even after the mask — and zero is never a scalar), 1
///   on X448 and X25519 (every 56-, resp. 32-byte string is a key).
macro_rules! software_identity_contract {
    (
        mod $m:ident;
        suite = $S:ty;
        secret_len = $N:literal;
        public_len = $PK:literal;
        sec1 = $sec1:literal;
        top_mask = $mask:literal;
        script_draws = $draws:literal;
    ) => {
        mod $m {
            use super::*;

            type Suite = $S;

            /// A valid scalar on every curve: `0x11…` with B2's mask applied
            /// (on P-521, `0x01 ‖ 0x11…`).
            fn fixed() -> [u8; $N] {
                let mut s = [0x11u8; $N];
                s[0] &= $mask;
                s
            }

            fn ident(scalar: [u8; $N]) -> SoftwareIdentity<Suite> {
                match SoftwareIdentity::<Suite>::from_scalar(
                    scalar,
                    ChaCha20Rng::from_seed([0x77; 32]),
                ) {
                    Ok(id) => id,
                    Err(e) => panic!(
                        "{} is a valid scalar, from_scalar said {e}",
                        to_hex(&scalar)
                    ),
                }
            }

            fn public_of(id: &SoftwareIdentity<Suite>) -> Vec<u8> {
                id.public_static().as_ref().to_vec()
            }

            /// B3 / §2.4: the canonical public encoding — its length and, on
            /// the NIST curves, SEC1's uncompressed tag. A compressed or raw
            /// `X ‖ Y` encoding fails here.
            #[test]
            fn public_static_is_the_canonical_encoding() {
                for scalar in [fixed(), {
                    let mut s = [0x5Cu8; $N];
                    s[0] &= $mask;
                    s
                }] {
                    let pk = public_of(&ident(scalar));
                    assert_eq!(pk.len(), $PK, "§2.4: canonical encoding length");
                    assert_eq!(pk.len(), <Suite as Channel>::STATIC_PUBLIC_LEN);
                    if $sec1 {
                        assert_eq!(
                            pk[0], 0x04,
                            "§2.4: SEC1 uncompressed `0x04 ‖ X ‖ Y`, got leading {:#04x}",
                            pk[0]
                        );
                    }
                }
            }

            /// B2: same seed → same key; different seeds → different keys.
            /// The second half is what a constant (or seed-ignoring) key
            /// fails; the first half is what an OS-entropy draw fails.
            #[test]
            fn generate_is_deterministic_per_seed() {
                let g = |seed: [u8; 32]| {
                    let id = SoftwareIdentity::<Suite>::generate(ChaCha20Rng::from_seed(seed))
                        .unwrap_or_else(|e| panic!("generate failed: {e}"));
                    public_of(&id)
                };
                assert_eq!(g([0x01; 32]), g([0x01; 32]), "same seed, same static");
                assert_ne!(g([0x01; 32]), g([0x02; 32]), "different seeds, same static");
                assert_ne!(g([0x02; 32]), g([0x03; 32]), "different seeds, same static");
            }

            /// B2: *"fill a Secret from rng with fill_bytes; [P-521: mask the
            /// top byte with 0x01]; import; return on success. No other
            /// transformation of the bytes."*
            ///
            /// So for a seed whose first draw is valid, `generate` **is**
            /// `from_scalar(first N bytes of the stream, masked)`, and the
            /// RNG is left exactly where one `fill_bytes(N)` leaves it.
            /// Broken builds this separates: a different draw width (e.g.
            /// 32 bytes on every curve, or a 64-byte wide reduction), a
            /// hash or reduction applied to the draw, an extra draw before
            /// or after, delegating to a key generator with a different
            /// draw shape — and, on P-521, a missing mask (the unmasked
            /// first draw is ≥ n with probability 127/128, so the loop
            /// moves on and lands on a different key).
            #[test]
            fn generate_is_from_scalar_of_the_first_masked_draw() {
                for seed_byte in [0x5Eu8, 0xA7, 0x13] {
                    let seed = [seed_byte; 32];

                    let mut twin = ChaCha20Rng::from_seed(seed);
                    let mut first = [0u8; $N];
                    twin.fill_bytes(&mut first);
                    first[0] &= $mask;
                    let want = public_of(&ident(first));

                    let mut used = ChaCha20Rng::from_seed(seed);
                    let got = {
                        let id = SoftwareIdentity::<Suite, &mut ChaCha20Rng>::generate(&mut used)
                            .unwrap_or_else(|e| panic!("generate failed: {e}"));
                        id.public_static().as_ref().to_vec()
                    };

                    assert_eq!(
                        to_hex(&got),
                        to_hex(&want),
                        "B2: generate() must be from_scalar(first {} bytes of the stream{})",
                        $N,
                        if $mask == 0x01 {
                            ", top byte & 0x01"
                        } else {
                            ""
                        }
                    );
                    assert_eq!(
                        used.get_word_pos(),
                        twin.get_word_pos(),
                        "B2: generate() must leave the RNG exactly where one \
                         fill_bytes({}) leaves it",
                        $N
                    );
                }
            }

            /// B2's loop, driven by a script: `[0xFF;N]`, `[0x00;N]`,
            /// `[0x11;N]`. On the NIST curves the first two are invalid
            /// (≥ n — on P-521 even after the mask, `0x01FF…FF` = 2⁵²¹ − 1 —
            /// and zero) and the third is taken, masked; on X448 and X25519
            /// the first is taken as-is. Exactly `script_draws · N` bytes are drawn.
            ///
            /// Broken builds: a generate that gives up on the first invalid
            /// draw (it errors), one that "fixes" an invalid draw by
            /// reduction or by setting bits (a different key), one that
            /// masks on a curve other than P-521 (X448's or X25519's `0xFF…`
            /// would lose bits), or one that draws in another chunking (the script
            /// misaligns or panics).
            #[test]
            fn generate_loops_over_invalid_draws_and_masks_only_as_contracted() {
                let chunks: [[u8; $N]; 3] = [[0xFF; $N], [0x00; $N], [0x11; $N]];
                let mut want = chunks[$draws - 1];
                want[0] &= $mask;

                let mut script = Script::new(&[&chunks[0], &chunks[1], &chunks[2]]);
                let got = {
                    let id = SoftwareIdentity::<Suite, &mut Script>::generate(&mut script)
                        .unwrap_or_else(|e| {
                            panic!("generate failed on a script with a valid draw: {e}")
                        });
                    id.public_static().as_ref().to_vec()
                };

                assert_eq!(
                    script.pos,
                    $draws * $N,
                    "B2: {} attempt(s) of exactly {} bytes each",
                    $draws,
                    $N
                );
                assert_eq!(
                    to_hex(&got),
                    to_hex(&public_of(&ident(want))),
                    "B2: the key must be the first valid draw, masked only on P-521"
                );
            }

            /// B2: *"from_scalar never loops"* — and, more strongly, never
            /// draws: the RNG it is handed is the sub-seed source for later
            /// handshakes, not a source for the static.
            #[test]
            fn from_scalar_draws_nothing_from_the_rng() {
                let mut r = ChaCha20Rng::from_seed([0x42; 32]);
                if let Err(e) =
                    SoftwareIdentity::<Suite, &mut ChaCha20Rng>::from_scalar(fixed(), &mut r)
                {
                    panic!("from_scalar rejected a valid scalar: {e}");
                }
                assert_eq!(r.get_word_pos(), 0, "from_scalar drew from its RNG");
            }

            /// B4: `Debug` never prints key material — not as hex (either
            /// case), not as a decimal byte list, not as any 8-byte window.
            /// A derived `Debug` over a `[u8; N]` scalar fails the decimal
            /// check; one over a hex newtype fails the window check.
            #[test]
            fn debug_prints_no_key_material() {
                let mut scalar = [0u8; $N];
                ChaCha20Rng::from_seed([0xD3; 32]).fill_bytes(&mut scalar);
                scalar[0] &= $mask;
                let id = ident(scalar);
                let dbg = format!("{id:?} {id:#?}");
                let lower = to_hex(&scalar);
                let upper = lower.to_uppercase();
                assert!(
                    !dbg.contains(&format!("{scalar:?}")),
                    "Debug printed the scalar: {dbg}"
                );
                // Inclusive: the last window starts at byte N − 8. An
                // exclusive range never looks at the scalar's final 8 bytes.
                for w in 0..=($N - 8) {
                    let win = &lower[2 * w..2 * w + 16];
                    let win_up = &upper[2 * w..2 * w + 16];
                    assert!(
                        !dbg.contains(win) && !dbg.contains(win_up),
                        "Debug printed scalar bytes {w}..{}: {dbg}",
                        w + 8
                    );
                }
            }
        }
    };
}

software_identity_contract! {
    mod p256_identity;
    suite = ReferenceSuite;
    secret_len = 32;
    public_len = 65;
    sec1 = true;
    top_mask = 0xFF;
    script_draws = 3;
}

software_identity_contract! {
    mod x448_identity;
    suite = X448Suite;
    secret_len = 56;
    public_len = 56;
    sec1 = false;
    top_mask = 0xFF;
    script_draws = 1;
}

software_identity_contract! {
    mod x25519_identity;
    suite = X25519Suite;
    secret_len = 32;
    public_len = 32;
    sec1 = false;
    top_mask = 0xFF;
    script_draws = 1;
}

software_identity_contract! {
    mod p384_identity;
    suite = P384Suite;
    secret_len = 48;
    public_len = 97;
    sec1 = true;
    top_mask = 0xFF;
    script_draws = 3;
}

software_identity_contract! {
    mod p521_identity;
    suite = P521Suite;
    secret_len = 66;
    public_len = 133;
    sec1 = true;
    top_mask = 0x01;
    script_draws = 3;
}

/// A. 6 for P-521: over 64 seeds `generate` always succeeds **on its first
/// draw** — the key is `from_scalar(first 66 bytes, top byte & 0x01)` for
/// every one of them.
///
/// This is what B2's mask is for. A 66-byte draw without it is a valid
/// scalar with probability ≈ 2⁵²¹/2⁵²⁸ = 1/128, so: a generate with no
/// loop fails ~127 seeds in 128 (here it errors); a generate that loops
/// without the mask still succeeds, eventually, on a *later* draw — which
/// is why "it succeeded" alone is no pin, and the equality with the masked
/// first draw is asserted for each seed.
#[test]
fn p521_generate_succeeds_on_the_first_masked_draw_for_64_seeds() {
    for i in 0u8..64 {
        let mut seed = [0u8; 32];
        seed[0] = i;
        seed[31] = 0x52;

        let mut first = [0u8; 66];
        ChaCha20Rng::from_seed(seed).fill_bytes(&mut first);
        first[0] &= 0x01;
        let want =
            SoftwareIdentity::<P521Suite>::from_scalar(first, ChaCha20Rng::from_seed([0; 32]))
                .unwrap_or_else(|e| panic!("seed {i}: masked first draw rejected: {e}"));

        let got = SoftwareIdentity::<P521Suite>::generate(ChaCha20Rng::from_seed(seed))
            .unwrap_or_else(|e| panic!("seed {i}: P-521 generate failed: {e}"));
        assert_eq!(
            to_hex(got.public_static().as_ref()),
            to_hex(want.public_static().as_ref()),
            "seed {i}: generate() did not take the masked first draw"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════
// A. 3 — known answers from published vectors (vendored by hiss)
// ══════════════════════════════════════════════════════════════════════

// RFC 7748 §6.2 (X448 Diffie–Hellman): Alice's and Bob's private keys and
// public keys. Copied from hiss `src/curve/x448.rs:239-246` (test
// `rfc7748_section_6_2_ecdh_known_answer`), hiss commit 746bc3f.
const RFC7748_X448_ALICE_SK: &str = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
                                     d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
const RFC7748_X448_ALICE_PK: &str = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
                                     22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
const RFC7748_X448_BOB_SK: &str = "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
                                   6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";
const RFC7748_X448_BOB_PK: &str = "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
                                   27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";

// RFC 7748 §6.1 (X25519 Diffie–Hellman): Alice's and Bob's private keys and
// public keys. Copied from hiss `src/curve/x25519.rs:307-310` (test
// `rfc7748_section_6_1_ecdh_known_answer`), hiss 0.5.3 (tag `v0.5.3`; the
// file is byte-identical to the crates.io `hiss-0.5.3` package). Alice's
// pair also matches the X25519 slice's contract C7, which quotes it.
const RFC7748_X25519_ALICE_SK: &str =
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const RFC7748_X25519_ALICE_PK: &str =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const RFC7748_X25519_BOB_SK: &str =
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const RFC7748_X25519_BOB_PK: &str =
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

// The shared secrets K of RFC 7748 §6.1 and §6.2. Copied from hiss 0.5.3,
// `src/curve/x25519.rs:311` and `src/curve/x448.rs:257-258` (the same two
// tests as above). Second place: eccoxide 0.5.1, independent of hiss,
// `src/protocol/x25519.rs:204` and `src/protocol/x448.rs:178`, which also
// carry both private keys of each section (x25519.rs:193, :196;
// x448.rs:149, :152, :161, :167, with x448's public keys).
const RFC7748_X25519_SHARED: &str =
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
const RFC7748_X448_SHARED: &str = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
                                   b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";

// RFC 5903 §8.1 (256-bit random ECP group): i, g^i, g^r and the shared
// x-coordinate. hiss carries no RFC 5903 §8.1 vector, so these are copied
// from aws-lc-rs 1.19.0 `src/agreement/agreement_tests.rs` — i at :111,
// g^i at :119, g^r at :104, K at :122, as SEC1 uncompressed strings — and
// checked against snow 0.10.3 `src/resolvers/default.rs:832-850`, which
// cites the same section and carries i (:835), g^r (:840-842) and K (:849).
// Neither carries the section's r, so the P-256 known answer runs in the
// one direction both sources state.
const RFC5903_P256_I: &str = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
const RFC5903_P256_GI: &str = "04\
                               DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180\
                               5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3";
const RFC5903_P256_GR: &str = "04\
                               D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63\
                               56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB";
const RFC5903_P256_GIRX: &str = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";

// RFC 5903 §8.2 (384-bit random ECP group): i, g^i = (gix, giy), r,
// g^r = (grx, gry). Copied from hiss `src/curve/p384/mod.rs:344-361`,
// hiss commit 746bc3f.
const RFC5903_P384_I: &str =
    "099F3C70 34D4A2C6 99884D73 A375A67F 7624EF7C 6B3C0F16 0647B674 14DCE655
                              E35B5380 41E649EE 3FAEF896 783AB194";
const RFC5903_P384_GIX: &str =
    "667842D7 D180AC2C DE6F74F3 7551F557 55C7645C 20EF73E3 1634FE72 B4C55EE6
                                DE3AC808 ACB4BDB4 C88732AE E95F41AA";
const RFC5903_P384_GIY: &str =
    "9482ED1F C0EEB9CA FC498462 5CCFC23F 65032149 E0E144AD A0241815 35A0F38E
                                EB9FCFF3 C2C947DA E69B4C63 4573A81C";
const RFC5903_P384_R: &str =
    "41CB0779 B4BDB85D 47846725 FBEC3C94 30FAB46C C8DC5060 855CC9BD A0AA2942
                              E0308312 916B8ED2 960E4BD5 5A7448FC";
const RFC5903_P384_GRX: &str =
    "E558DBEF 53EECDE3 D3FCCFC1 AEA08A89 A987475D 12FD950D 83CFA417 32BC509D
                                0D1AC43A 0336DEF9 6FDA41D0 774A3571";
const RFC5903_P384_GRY: &str =
    "DCFBEC7A ACF31964 72169E83 8430367F 66EEBE3C 6E70C416 DD5F0C68 759DD1FF
                                F83FA401 42209DFF 5EAAD96D B9E6386C";
// RFC 5903 §8.2's shared x-coordinate. Copied from hiss 0.5.3
// `src/curve/p384/mod.rs:365-367`; second place: aws-lc-rs 1.19.0
// `src/agreement/agreement_tests.rs:204` (with i at :192, g^i at :201 and
// g^r at :187, matching the constants above).
const RFC5903_P384_GIRX: &str =
    "11187331 C279962D 93D60424 3FD592CB 9D0A926F 422E4718 7521287E 7156C5C4
                                D6031355 69B9E9D0 9CF5D4A2 70F59746";

// RFC 5903 §8.3 (521-bit random ECP group). Copied from hiss
// `src/curve/p521/mod.rs:350-369`, hiss commit 746bc3f.
const RFC5903_P521_I: &str = "0037ADE9 319A89F4 DABDB3EF 411AACCC A5123C61 ACAB57B5 393DCE47 608172A0
                              95AA85A3 0FE1C295 2C6771D9 37BA9777 F5957B26 39BAB072 462F68C2 7A57382D
                              4A52";
const RFC5903_P521_GIX: &str = "0015417E 84DBF28C 0AD3C278 713349DC 7DF153C8 97A1891B D98BAB43 57C9ECBE
                                E1E3BF42 E00B8E38 0AEAE57C 2D107564 94188594 2AF5A7F4 601723C4 195D176C
                                ED3E";
const RFC5903_P521_GIY: &str = "017CAE20 B6641D2E EB695786 D8C94614 6239D099 E18E1D5A 514C739D 7CB4A10A
                                D8A78801 5AC405D7 799DC75E 7B7D5B6C F2261A6A 7F150743 8BF01BEB 6CA3926F
                                9582";
const RFC5903_P521_R: &str = "0145BA99 A847AF43 793FDD0E 872E7CDF A16BE30F DC780F97 BCCC3F07 8380201E
                              9C677D60 0B343757 A3BDBF2A 3163E4C2 F869CCA7 458AA4A4 EFFC311F 5CB15168
                              5EB9";
const RFC5903_P521_GRX: &str = "00D0B397 5AC4B799 F5BEA16D 5E13E9AF 971D5E9B 984C9F39 728B5E57 39735A21
                                9B97C356 436ADC6E 95BB0352 F6BE64A6 C2912D4E F2D0433C ED2B6171 640012D9
                                460F";
const RFC5903_P521_GRY: &str = "015C6822 6383956E 3BD066E7 97B623C2 7CE0EAC2 F551A10C 2C724D98 52077B87
                                220B6536 C5C408A1 D2AEBB8E 86D678AE 49CB5709 1F473229 6579AB44 FCD17F0F
                                C56A";
// RFC 5903 §8.3's shared x-coordinate. Copied from hiss 0.5.3
// `src/curve/p521/mod.rs:373-375`. No source independent of hiss is on
// this machine (aws-lc-rs's P-521 agreement test uses another vector); the
// second place is the crates.io `hiss-0.5.3` package, whose file is
// byte-identical — a check against a copying slip here, not an
// independent derivation.
const RFC5903_P521_GIRX: &str = "01144C7D 79AE6956 BC8EDB8E 7C787C45 21CB086F A64407F9 7894E5E6 B2D79B04
                                D1427E73 CA4BAA24 0A347868 59810C06 B3C715A3 A8CC3151 F2BEE417 996D19F3
                                DDEA";

// The group orders n, big-endian (SEC 2 §2.5.1 / §2.6.1). Copied from hiss
// `src/curve/p384/mod.rs:337-338` and `src/curve/p521/mod.rs:343-344`,
// hiss commit 746bc3f.
const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                          581a0db248b0a77aecec196accc52973";
const P521_ORDER: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                          fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// RFC 7748 §6.1: from_scalar(Alice's / Bob's private key) yields the
/// published public key, byte for byte (the raw 32-byte u-coordinate,
/// §2.4). Both RFC private keys are unclamped (Alice's first byte `0x77`
/// has its low three bits set, Bob's last byte `0xeb` its top bit), so
/// this also pins that the clamp happens at use, inside hiss, and that the
/// stored bytes are handed over unchanged: an import that ignored the
/// bytes, truncated or reversed them, or a public key computed on another
/// curve, gives a different 32 bytes.
#[test]
fn x25519_rfc7748_section_6_1_known_answer() {
    for (sk, pk) in [
        (RFC7748_X25519_ALICE_SK, RFC7748_X25519_ALICE_PK),
        (RFC7748_X25519_BOB_SK, RFC7748_X25519_BOB_PK),
    ] {
        let id = SoftwareIdentity::<X25519Suite>::from_scalar(
            arr::<32>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 7748 private key rejected: {e}"));
        assert_eq!(to_hex(id.public_static().as_ref()), to_hex(&hex(pk)));
    }
}

/// RFC 7748 §6.2: from_scalar(Alice's / Bob's private key) yields the
/// published public key, byte for byte (the raw u-coordinate, §2.4).
#[test]
fn x448_rfc7748_section_6_2_known_answer() {
    for (sk, pk) in [
        (RFC7748_X448_ALICE_SK, RFC7748_X448_ALICE_PK),
        (RFC7748_X448_BOB_SK, RFC7748_X448_BOB_PK),
    ] {
        let id = SoftwareIdentity::<X448Suite>::from_scalar(
            arr::<56>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 7748 private key rejected: {e}"));
        assert_eq!(to_hex(id.public_static().as_ref()), to_hex(&hex(pk)));
    }
}

/// RFC 5903 §8.2: from_scalar(i) = g^i and from_scalar(r) = g^r, encoded
/// SEC1 uncompressed `0x04 ‖ X ‖ Y`.
#[test]
fn p384_rfc5903_section_8_2_known_answer() {
    for (sk, x, y) in [
        (RFC5903_P384_I, RFC5903_P384_GIX, RFC5903_P384_GIY),
        (RFC5903_P384_R, RFC5903_P384_GRX, RFC5903_P384_GRY),
    ] {
        let id = SoftwareIdentity::<P384Suite>::from_scalar(
            arr::<48>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 5903 §8.2 private key rejected: {e}"));
        assert_eq!(to_hex(id.public_static().as_ref()), to_hex(&sec1(x, y)));
    }
}

/// RFC 5903 §8.3: from_scalar(i) = g^i and from_scalar(r) = g^r, encoded
/// SEC1 uncompressed `0x04 ‖ X ‖ Y` (66-byte coordinates).
#[test]
fn p521_rfc5903_section_8_3_known_answer() {
    for (sk, x, y) in [
        (RFC5903_P521_I, RFC5903_P521_GIX, RFC5903_P521_GIY),
        (RFC5903_P521_R, RFC5903_P521_GRX, RFC5903_P521_GRY),
    ] {
        let id = SoftwareIdentity::<P521Suite>::from_scalar(
            arr::<66>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 5903 §8.3 private key rejected: {e}"));
        assert_eq!(to_hex(id.public_static().as_ref()), to_hex(&sec1(x, y)));
    }
}

// ══════════════════════════════════════════════════════════════════════
// A. 3b — shared-secret known answers, through open() and DhProvider::dh
// ══════════════════════════════════════════════════════════════════════
//
// The public-key known answers above pin `from_scalar` and `public()`; they
// say nothing about `dh`. A `dh` that ignored both the key and the peer and
// returned one constant survived every test in this file and the whole
// `cargo test --all-features` run (independent review of the X25519 slice,
// measured on X25519 and X448): both ends of a handshake derive the same
// constant, so every handshake still completes. Each test below runs the
// exact path a handshake takes with the static — `Identity::open()`, then
// `DhProvider::<Curve>::dh` on the opened provider and key handle — and
// asserts the published shared secret, so a constant other than `K` and a
// wrong fixed private key both fail. Each then runs the same identity
// against a second valid peer, its own public key, and asserts the result
// is *not* `K`: a `dh` returning `K` whatever it is given passes the first
// half and fails this one (working rule 9 — the degenerate provider must
// violate the pin).

/// `open()` the identity, parse `peer` as a public key on its curve, and
/// return `DhProvider::dh(provider, key, peer)`'s bytes.
fn dh_through_open<I>(id: &I, peer: &[u8]) -> Vec<u8>
where
    I: Identity<Provider: DhProvider<CurveOf<I>>>,
    CurveOf<I>: DhCurve,
    <CurveOf<I> as DhCurve>::SharedSecret: AsRef<[u8]>,
{
    let (provider, key) = id.open().unwrap_or_else(|e| panic!("open() failed: {e}"));
    let peer = <CurveOf<I> as Curve>::public_key_from_bytes(peer)
        .unwrap_or_else(|e| panic!("published public key rejected: {e}"));
    let shared = DhProvider::<CurveOf<I>>::dh(&provider, &key, &peer)
        .unwrap_or_else(|e| panic!("dh failed: {e}"));
    shared.as_ref().to_vec()
}

/// `dh(id, peer) = k`, and `dh(id, id's own public key) ≠ k`.
fn assert_dh_known_answer<I>(what: &str, id: &I, peer: &str, k: &str)
where
    I: Identity<Provider: DhProvider<CurveOf<I>>>,
    CurveOf<I>: DhCurve,
    PublicKeyOf<I>: AsRef<[u8]>,
    <CurveOf<I> as DhCurve>::SharedSecret: AsRef<[u8]>,
{
    assert_eq!(
        to_hex(&dh_through_open(id, &hex(peer))),
        to_hex(&hex(k)),
        "{what}: dh through open() is not the published shared secret"
    );
    let own = id.public_static().as_ref().to_vec();
    assert_ne!(
        to_hex(&dh_through_open(id, &own)),
        to_hex(&hex(k)),
        "{what}: dh gave the published shared secret for a second peer too"
    );
}

/// RFC 7748 §6.1: Alice's identity with Bob's public key, and Bob's with
/// Alice's, both give `K`.
#[test]
fn x25519_rfc7748_section_6_1_shared_secret_through_open() {
    for (what, sk, peer) in [
        ("Alice", RFC7748_X25519_ALICE_SK, RFC7748_X25519_BOB_PK),
        ("Bob", RFC7748_X25519_BOB_SK, RFC7748_X25519_ALICE_PK),
    ] {
        let id = SoftwareIdentity::<X25519Suite>::from_scalar(
            arr::<32>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 7748 private key rejected: {e}"));
        assert_dh_known_answer(what, &id, peer, RFC7748_X25519_SHARED);
    }
}

/// RFC 7748 §6.2: Alice's identity with Bob's public key, and Bob's with
/// Alice's, both give `K`.
#[test]
fn x448_rfc7748_section_6_2_shared_secret_through_open() {
    for (what, sk, peer) in [
        ("Alice", RFC7748_X448_ALICE_SK, RFC7748_X448_BOB_PK),
        ("Bob", RFC7748_X448_BOB_SK, RFC7748_X448_ALICE_PK),
    ] {
        let id = SoftwareIdentity::<X448Suite>::from_scalar(
            arr::<56>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 7748 private key rejected: {e}"));
        assert_dh_known_answer(what, &id, peer, RFC7748_X448_SHARED);
    }
}

/// RFC 5903 §8.1: the identity from `i` has public key `g^i`, and with
/// `g^r` gives the published x-coordinate of `g^ir` (one direction: the
/// sources on hand do not carry `r`).
#[test]
fn p256_rfc5903_section_8_1_shared_secret_through_open() {
    let id = SoftwareIdentity::<ReferenceSuite>::from_scalar(
        arr::<32>(RFC5903_P256_I),
        ChaCha20Rng::from_seed([1; 32]),
    )
    .unwrap_or_else(|e| panic!("RFC 5903 §8.1 private key rejected: {e}"));
    assert_eq!(
        to_hex(id.public_static().as_ref()),
        to_hex(&hex(RFC5903_P256_GI))
    );
    assert_dh_known_answer("i", &id, RFC5903_P256_GR, RFC5903_P256_GIRX);
}

/// RFC 5903 §8.2: the identity from `i` with `g^r`, and the one from `r`
/// with `g^i`, both give the x-coordinate of `g^ir`.
#[test]
fn p384_rfc5903_section_8_2_shared_secret_through_open() {
    for (what, sk, x, y) in [
        ("i", RFC5903_P384_I, RFC5903_P384_GRX, RFC5903_P384_GRY),
        ("r", RFC5903_P384_R, RFC5903_P384_GIX, RFC5903_P384_GIY),
    ] {
        let id = SoftwareIdentity::<P384Suite>::from_scalar(
            arr::<48>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 5903 §8.2 private key rejected: {e}"));
        let peer = to_hex(&sec1(x, y));
        assert_dh_known_answer(what, &id, &peer, RFC5903_P384_GIRX);
    }
}

/// RFC 5903 §8.3: the identity from `i` with `g^r`, and the one from `r`
/// with `g^i`, both give the x-coordinate of `g^ir` (66 bytes).
#[test]
fn p521_rfc5903_section_8_3_shared_secret_through_open() {
    for (what, sk, x, y) in [
        ("i", RFC5903_P521_I, RFC5903_P521_GRX, RFC5903_P521_GRY),
        ("r", RFC5903_P521_R, RFC5903_P521_GIX, RFC5903_P521_GIY),
    ] {
        let id = SoftwareIdentity::<P521Suite>::from_scalar(
            arr::<66>(sk),
            ChaCha20Rng::from_seed([1; 32]),
        )
        .unwrap_or_else(|e| panic!("RFC 5903 §8.3 private key rejected: {e}"));
        let peer = to_hex(&sec1(x, y));
        assert_dh_known_answer(what, &id, &peer, RFC5903_P521_GIRX);
    }
}

// ══════════════════════════════════════════════════════════════════════
// A. 4 — from_scalar's validity rule (B2)
// ══════════════════════════════════════════════════════════════════════

/// Zero and all-`0xFF` are `InvalidScalar` on every NIST curve (all-ones is
/// ≥ n on each), the error carries its cause as `source()`, and the
/// rejection draws nothing from the RNG (*"from_scalar never loops"*).
macro_rules! nist_rejects_zero_and_all_ones {
    ($name:ident, $S:ty, $N:literal) => {
        #[test]
        fn $name() {
            for (what, scalar) in [("zero", [0x00u8; $N]), ("all-0xFF", [0xFFu8; $N])] {
                let mut r = ChaCha20Rng::from_seed([0x99; 32]);
                match SoftwareIdentity::<$S, &mut ChaCha20Rng>::from_scalar(scalar, &mut r) {
                    Err(e @ SoftwareIdentityError::InvalidScalar(_)) => {
                        assert!(
                            std::error::Error::source(&e).is_some(),
                            "InvalidScalar must carry the curve's key error as its source"
                        );
                    }
                    Ok(_) => panic!("B2: the {what} scalar was accepted"),
                }
                assert_eq!(
                    r.get_word_pos(),
                    0,
                    "B2: from_scalar drew from the RNG on reject"
                );
            }
        }
    };
}

nist_rejects_zero_and_all_ones!(
    p256_from_scalar_rejects_zero_and_all_ones,
    ReferenceSuite,
    32
);
nist_rejects_zero_and_all_ones!(p384_from_scalar_rejects_zero_and_all_ones, P384Suite, 48);
nist_rejects_zero_and_all_ones!(p521_from_scalar_rejects_zero_and_all_ones, P521Suite, 66);

/// The exact boundary on the new NIST curves: `n` is rejected and `n − 1`
/// accepted. "Rejects all-ones" alone is passed by a check against a bound
/// that is too low; the `n − 1` half is what catches it, and the `n` half
/// catches an off-by-one `>`.
macro_rules! nist_order_boundary {
    ($name:ident, $S:ty, $N:literal, $ORDER:expr) => {
        #[test]
        fn $name() {
            let n: [u8; $N] = arr($ORDER);
            assert!(
                matches!(
                    SoftwareIdentity::<$S>::from_scalar(n, ChaCha20Rng::from_seed([0; 32])),
                    Err(SoftwareIdentityError::InvalidScalar(_))
                ),
                "B2: the group order itself is not a scalar"
            );
            let id =
                SoftwareIdentity::<$S>::from_scalar(minus_one(n), ChaCha20Rng::from_seed([0; 32]))
                    .unwrap_or_else(|e| {
                        panic!("B2: n − 1 is the largest valid scalar, rejected: {e}")
                    });
            assert_eq!(id.public_static().as_ref()[0], 0x04);
        }
    };
}

nist_order_boundary!(
    p384_from_scalar_boundary_is_the_group_order,
    P384Suite,
    48,
    P384_ORDER
);
nist_order_boundary!(
    p521_from_scalar_boundary_is_the_group_order,
    P521Suite,
    66,
    P521_ORDER
);

/// B2: the P-521 top-byte mask belongs to `generate` alone — *"No other
/// transformation of the bytes"*, and from_scalar *"returns InvalidScalar
/// for an invalid encoding"*. `[0x11; 66]` is ≥ 2⁵²⁸ > n, so it is
/// invalid; a from_scalar that applied generate's mask would silently turn
/// it into the valid `0x01 ‖ 0x11…` and accept it.
#[test]
fn p521_from_scalar_does_not_apply_generates_mask() {
    assert!(
        matches!(
            SoftwareIdentity::<P521Suite>::from_scalar([0x11; 66], ChaCha20Rng::from_seed([0; 32])),
            Err(SoftwareIdentityError::InvalidScalar(_))
        ),
        "B2: from_scalar masked (or reduced) an out-of-range P-521 encoding"
    );
    let mut masked = [0x11u8; 66];
    masked[0] = 0x01;
    assert!(
        SoftwareIdentity::<P521Suite>::from_scalar(masked, ChaCha20Rng::from_seed([0; 32])).is_ok(),
        "control: the masked encoding is valid"
    );
}

/// B2: *"X448 accepts every 56-byte string"* — including zero and
/// all-ones, which RFC 7748's clamp turns into scalars — and distinct
/// strings give distinct keys (so "accepts" is not "ignores").
#[test]
fn x448_from_scalar_accepts_every_56_byte_string() {
    let mut keys = Vec::new();
    for scalar in [[0x00u8; 56], [0xFFu8; 56], arr::<56>(RFC7748_X448_ALICE_SK)] {
        let id =
            SoftwareIdentity::<X448Suite>::from_scalar(scalar, ChaCha20Rng::from_seed([0; 32]))
                .unwrap_or_else(|e| panic!("B2: X448 rejected {}: {e}", to_hex(&scalar)));
        assert_eq!(id.public_static().as_ref().len(), 56);
        keys.push(id.public_static().as_ref().to_vec());
    }
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    assert_ne!(keys[0], keys[2]);
}

/// The X25519 slice's contract C2: *"every 32-byte string accepted, the
/// all-zero string included, clamped by hiss at use, as X448"* — including
/// all-ones, which the clamp also turns into a scalar — and distinct
/// strings give distinct keys (so "accepts" is not "ignores"). Zero and
/// all-ones are the two strings a NIST-style validity check rejects, so a
/// stub that borrowed the NIST import shape fails the first half.
#[test]
fn x25519_from_scalar_accepts_every_32_byte_string() {
    let mut keys = Vec::new();
    for scalar in [
        [0x00u8; 32],
        [0xFFu8; 32],
        arr::<32>(RFC7748_X25519_ALICE_SK),
    ] {
        let id =
            SoftwareIdentity::<X25519Suite>::from_scalar(scalar, ChaCha20Rng::from_seed([0; 32]))
                .unwrap_or_else(|e| panic!("C2: X25519 rejected {}: {e}", to_hex(&scalar)));
        assert_eq!(id.public_static().as_ref().len(), 32);
        keys.push(id.public_static().as_ref().to_vec());
    }
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    assert_ne!(keys[0], keys[2]);
    assert_eq!(
        to_hex(&keys[2]),
        RFC7748_X25519_ALICE_PK,
        "C2: the accepted bytes are the key"
    );
}

// ══════════════════════════════════════════════════════════════════════
// A. 5 — the P-256 regression pins (B1), computed at base b8e17e5
// ══════════════════════════════════════════════════════════════════════
//
// The point of every literal below: the curve-generic refactor must not
// change which bytes of the RNG stream become the P-256 static key, or the
// first handshake ephemeral. These literals were produced by the P-256-only
// `SoftwareIdentity` of `b8e17e5` (the released-dependency baseline, where
// `src/identity.rs` still bounds it `Handshake<Curve = P256>`), before any
// implementation work — measured on that `src/` built against the
// temporary local-hiss patch, which changes no slither source.

/// The seed every A.5 pin is drawn from.
const PIN_SEED: [u8; 32] = [0x5A; 32];

/// B1: the static public key of
/// `SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed([0x5A; 32]))`
/// at base b8e17e5.
const P256_GENERATE_PIN: &str = "041a9fb8e17a0222a6c9b89d1cf8adca8868b3e80d5020c0c526ac891dd101cfd1c11109fc312866aef469e639f223f23200c7dceb3e7ec0f6eb88393d17f318e8";

/// B1: the public key of `from_scalar([0x01, 0x02, …, 0x20])` at base
/// b8e17e5.
const P256_FROM_SCALAR_PIN: &str = "04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354";

/// B1: the ephemeral public key (msg1's first 65 bytes, packet bytes
/// `[6, 71)`) of the first HandshakeInit an endpoint on
/// `SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed([0x5A; 32]))`
/// emits, at base b8e17e5.
const P256_FIRST_EPHEMERAL_PIN: &str = "04caf66a65752778ac744c4e0c05bd20fae5d8a719759cd6d1088730b57817714f1976370c1f1f6b480e585749d6c0742b2b9fb7211769d5add4da210edf01f53f";

fn counting_scalar() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    s
}

#[test]
fn p256_generate_static_key_is_pinned() {
    let id = SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed(PIN_SEED))
        .expect("generate");
    assert_eq!(
        to_hex(id.public_static().as_ref()),
        P256_GENERATE_PIN,
        "B1: the P-256 static drawn from a seeded RNG moved"
    );
}

#[test]
fn p256_from_scalar_public_key_is_pinned() {
    let id = SoftwareIdentity::<ReferenceSuite>::from_scalar(
        counting_scalar(),
        ChaCha20Rng::from_seed(PIN_SEED),
    )
    .expect("from_scalar");
    assert_eq!(to_hex(id.public_static().as_ref()), P256_FROM_SCALAR_PIN);
}

/// B1: *"generate(rng) … leaves rng in the same state; open() draws one
/// 32-byte sub-seed per call exactly as before."* Measured on the
/// ChaCha20 word position (32-bit words): 8 after generate (one 32-byte
/// draw), +8 per open(). A refactor that drew a wider secret, added a draw,
/// or changed the sub-seed width moves these.
#[test]
fn p256_rng_consumption_is_pinned() {
    let mut r = ChaCha20Rng::from_seed(PIN_SEED);
    {
        let id = SoftwareIdentity::<ReferenceSuite, &mut ChaCha20Rng>::generate(&mut r)
            .expect("generate");
        Identity::open(&id).expect("open #1");
        Identity::open(&id).expect("open #2");
    }
    assert_eq!(
        r.get_word_pos(),
        24,
        "B1: 8 words for the static + 8 per open()"
    );

    let mut r = ChaCha20Rng::from_seed(PIN_SEED);
    SoftwareIdentity::<ReferenceSuite, &mut ChaCha20Rng>::generate(&mut r).expect("generate");
    assert_eq!(
        r.get_word_pos(),
        8,
        "B1: generate() consumes exactly one 32-byte draw"
    );
}

fn addr(host: u8, port: u16) -> SocketAddr {
    format!("10.0.{host}.1:{port}")
        .parse()
        .expect("literal addr")
}

fn packets_from(tap: &Tap, ty: u8, src: SocketAddr) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.src == src && s.bytes.first().copied() == Some(ty))
        .collect()
}

/// B1: the first ephemeral a seeded P-256 endpoint puts on the wire is
/// pinned as a literal — and is reconstructed independently: the static is
/// the stream's first 32 bytes, the first `open()` draws the next 32 as a
/// sub-seed, and the handshake's `EphemeralOnly<ChaCha20Rng>` seeded with
/// it generates the ephemeral. A refactor that reorders the static and the
/// sub-seed draws, or seeds the provider differently, fails both.
#[tokio::test(start_paused = true)]
async fn p256_first_initiation_ephemeral_is_pinned() {
    local(async {
        let net = Network::seeded(0xB1);
        let tap = net.tap();
        let a_addr = addr(1, 6001);
        let b_addr = addr(2, 6002);

        let id = SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed(PIN_SEED))
            .expect("generate");
        let ep = Endpoint::builder()
            .identity(id)
            .wire(net.wire(a_addr))
            .config(Config::new())
            .rng_seed([0x0B; 32])
            .build();
        let target = SoftwareIdentity::<ReferenceSuite>::from_scalar(
            counting_scalar(),
            ChaCha20Rng::from_seed([0; 32]),
        )
        .expect("from_scalar");
        let dial = ep
            .connect(b_addr, *target.public_static())
            .expect("connect");
        settle().await;

        let inits = packets_from(&tap, 0x01, a_addr);
        assert!(!inits.is_empty(), "fixture: no HandshakeInit was emitted");
        assert_eq!(inits[0].bytes.len(), 196);
        let eph = &inits[0].bytes[6..6 + 65];
        assert_eq!(
            to_hex(eph),
            P256_FIRST_EPHEMERAL_PIN,
            "B1: the first P-256 ephemeral moved"
        );

        // Independent reconstruction from the stream.
        let mut twin = ChaCha20Rng::from_seed(PIN_SEED);
        let mut static_draw = [0u8; 32];
        twin.fill_bytes(&mut static_draw);
        let mut sub_seed = [0u8; 32];
        twin.fill_bytes(&mut sub_seed);
        let mut provider = EphemeralOnly::new(ChaCha20Rng::from_seed(sub_seed));
        let e = CryptoKeyProvider::<hiss::noise::P256>::generate_ephemeral_key(&mut provider)
            .expect("ephemeral");
        let e_pub =
            CryptoKeyProvider::<hiss::noise::P256>::public_key(&provider, &e).expect("public");
        assert_eq!(
            to_hex(eph),
            to_hex(e_pub.as_ref()),
            "B1: the first ephemeral is no longer EphemeralOnly(ChaCha20(second 32 bytes))"
        );
        drop(dial);
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// A. 5b — the X25519 static and first ephemeral, reconstructed from hiss
// ══════════════════════════════════════════════════════════════════════
//
// The X25519 slice's contract C2: `generate_ephemeral`, `generate_static`
// and `dh` delegate 1:1 to the provider's inner `EphemeralOnly`, exactly as
// X448's do, and nothing else about the identity changes. These literals
// are therefore *not* regression pins measured from slither (there was no
// X25519 slither to measure): each was computed twice, independently, by
// the X25519 test author before any implementation existed —
//
// 1. by a scratch program over **hiss 0.5.3's public API and rand_chacha
//    0.10 only** (no slither): the static is
//    `SoftwareX25519PrivateKey::from_bytes(first 32 bytes of
//    ChaCha20Rng::from_seed(PIN_SEED))`, and the ephemeral is
//    `EphemeralOnly::new(ChaCha20Rng::from_seed(next 32 bytes))`'s first
//    `generate_ephemeral_key`; the same program reproduces
//    `tests/spec_provider_seam.rs`'s X448 literals byte for byte;
// 2. by a from-scratch Python ChaCha20 block function (RFC 8439 layout with
//    a 64-bit counter and zero nonce, as rand_chacha) and an RFC 7748
//    Montgomery ladder (which passes §6.1's vector), sharing no code with
//    hiss or rand_chacha.
//
// Both agree byte for byte. The test also reconstructs the ephemeral live
// from hiss, so a hiss change that moves the literal is told apart from a
// slither change that moves the derivation.

/// `SoftwareIdentity::<X25519Suite>::generate(ChaCha20Rng::from_seed([0x5A; 32]))`'s
/// static public key: X25519 of the stream's first 32 bytes.
const X25519_GENERATE_PIN: &str =
    "7d82e9da1ada19b21c5644e29b424869fd951f93f0998b47afb32ba69306d422";

/// The ephemeral public key (msg1's first 32 bytes, packet bytes `[6, 38)`)
/// of the first HandshakeInit an endpoint on that identity emits.
const X25519_FIRST_EPHEMERAL_PIN: &str =
    "0cba017449d33fa353ae6233faeba449fd3904b5bac6bbbf1263903c1fa3e34a";

/// **An X25519 endpoint's first initiation carries the ephemeral the
/// sub-seed derivation predicts**, and its static is X25519 of the first
/// 32-byte draw — the X25519 analogue of B1's P-256 ephemeral pin.
///
/// Broken builds this separates: a `generate_ephemeral` that does not draw
/// from the opened provider (a fixed or OS-entropy generator, or one keyed
/// by the static); an ephemeral derived from another curve's generator
/// shape (a 56-byte draw truncated); an INIT of any length but 130 (a stub
/// that kept X448's sizes); and a `generate` that drew more or other than
/// one 32-byte string.
#[tokio::test(start_paused = true)]
async fn x25519_first_initiation_ephemeral_follows_the_sub_seed() {
    local(async {
        let net = Network::seeded(0xB1);
        let tap = net.tap();
        let a_addr = addr(1, 6101);
        let b_addr = addr(2, 6102);

        let id = SoftwareIdentity::<X25519Suite>::generate(ChaCha20Rng::from_seed(PIN_SEED))
            .expect("generate");
        assert_eq!(
            to_hex(id.public_static().as_ref()),
            X25519_GENERATE_PIN,
            "C2/B2: the X25519 static is not X25519(first 32 bytes of the stream)"
        );
        let ep = Endpoint::builder()
            .identity(id)
            .wire(net.wire(a_addr))
            .config(Config::new())
            .rng_seed([0x0B; 32])
            .build();
        let target = SoftwareIdentity::<X25519Suite>::from_scalar(
            arr::<32>(RFC7748_X25519_BOB_SK),
            ChaCha20Rng::from_seed([0; 32]),
        )
        .expect("from_scalar");
        let dial = ep
            .connect(b_addr, *target.public_static())
            .expect("connect");
        settle().await;

        let inits = packets_from(&tap, 0x01, a_addr);
        assert!(!inits.is_empty(), "fixture: no HandshakeInit was emitted");
        assert_eq!(inits[0].bytes.len(), 130, "C2: X25519's INIT_PACKET_LEN");
        let eph = &inits[0].bytes[6..6 + 32];
        assert_eq!(
            to_hex(eph),
            X25519_FIRST_EPHEMERAL_PIN,
            "C2: the first X25519 ephemeral is not the literal"
        );

        // Live reconstruction from hiss.
        let mut twin = ChaCha20Rng::from_seed(PIN_SEED);
        let mut static_draw = [0u8; 32];
        twin.fill_bytes(&mut static_draw);
        let mut sub_seed = [0u8; 32];
        twin.fill_bytes(&mut sub_seed);
        let mut provider = EphemeralOnly::new(ChaCha20Rng::from_seed(sub_seed));
        let e = CryptoKeyProvider::<hiss::noise::X25519>::generate_ephemeral_key(&mut provider)
            .expect("ephemeral");
        let e_pub =
            CryptoKeyProvider::<hiss::noise::X25519>::public_key(&provider, &e).expect("public");
        assert_eq!(
            to_hex(eph),
            to_hex(e_pub.as_ref()),
            "C2: the first ephemeral is no longer EphemeralOnly(ChaCha20(second 32 bytes))"
        );
        drop(dial);
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// A. 7 — the cross-curve length gate, at 0 DH
// ══════════════════════════════════════════════════════════════════════

/// Virtual-time budget for something that must (or must not) resolve.
const PATIENCE: Duration = Duration::from_secs(5);

/// §4.1, computed here from the spec text rather than imported:
/// `key = BLAKE2b-256(b"slither mac1" ‖ recipient_static_canonical)`,
/// `mac1 = keyed-BLAKE2b-128(key, all packet bytes preceding the tag)`.
fn mac1(recipient_static: &[u8], preimage: &[u8]) -> [u8; 16] {
    let key: [u8; 32] = Blake2b::<256>::new()
        .update(b"slither mac1")
        .update(recipient_static)
        .finalize();
    let mut tag = [0u8; 16];
    Blake2b::<128>::new_keyed(&key)
        .update(preimage)
        .finalize_at(&mut tag);
    tag
}

/// Re-key a handshake packet's trailing mac1 for `recipient_static`.
fn remac(mut packet: Vec<u8>, recipient_static: &[u8]) -> Vec<u8> {
    let n = packet.len();
    let tag = mac1(recipient_static, &packet[..n - 16]);
    packet[n - 16..].copy_from_slice(&tag);
    packet
}

/// **A suite-A initiation handed to a suite-B responder over a different
/// curve is dropped at the length gate: no `Intro`, no reply, 0 DH.**
///
/// Ordered steps, because the order is what isolates the gate:
///
/// 1. A real suite-A endpoint dials B's address and its first
///    HandshakeInit is captured off the tap (measured at A's literal
///    `INIT_PACKET_LEN`, ≠ B's). It dials with a **decoy** A-curve key: B's
///    real static is not even expressible in A's key type — the type-level
///    shadow of "no suite on the wire".
/// 2. That packet is re-sent from a raw socket **with its mac1 re-keyed
///    for B's real static**, so mac1 alone would pass it. B must still
///    mint no `Intro`, transmit nothing and spend 0 DH: only the length
///    gate (§3.1, *"exact for handshakes"*) is left to drop it. A build
///    without an exact length gate queues it here.
/// 3. **Positive control** (working rule 9): the same header, padded to
///    B's own `INIT_PACKET_LEN` and mac1-keyed the same way, **is**
///    queued — at 0 DH (§6.1 stage 0). Without this, steps 1–2 pass for
///    free on a fixture whose raw socket never reaches B.
macro_rules! cross_curve_length_gate {
    ($name:ident, $A:ty, $a_init:literal, $B:ty, $b_init:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            local(async {
                let net = Network::seeded(0x0A07);
                let tap = net.tap();
                let a_addr = addr(1, 7001);
                let b_addr = addr(2, 7002);
                let raw_addr = addr(3, 7003);

                let a_id = CountingIdentity::<$A>::seeded([0xA1; 32]);
                let decoy = CountingIdentity::<$A>::seeded([0xDE; 32]);
                let decoy_pk = Identity::public_static(&decoy).clone();
                let a_ep = Endpoint::builder()
                    .identity(a_id)
                    .wire(net.wire(a_addr))
                    .config(Config::new())
                    .rng_seed([0x1A; 32])
                    .build();

                let b_id = CountingIdentity::<$B>::seeded([0xB2; 32]);
                let b_dhs = b_id.counter();
                let b_pk = Identity::public_static(&b_id).as_ref().to_vec();
                let b_ep = Endpoint::builder()
                    .identity(b_id)
                    .wire(net.wire(b_addr))
                    .config(Config::new())
                    .rng_seed([0x2B; 32])
                    .build();
                let raw = net.wire(raw_addr);

                // ── 1. a genuine suite-A initiation, aimed at B ─────────
                let dial = a_ep.connect(b_addr, decoy_pk).expect("connect");
                settle().await;
                let inits = packets_from(&tap, 0x01, a_addr);
                assert!(!inits.is_empty(), "fixture: suite A emitted no initiation");
                assert_eq!(
                    inits[0].dst, b_addr,
                    "fixture: the initiation was not aimed at B"
                );
                assert_eq!(
                    inits[0].bytes.len(),
                    $a_init,
                    "§2.3: suite A's INIT_PACKET_LEN"
                );
                assert_ne!(
                    $a_init, $b_init,
                    "fixture: the pair must differ in curve length"
                );
                let a_init = inits[0].bytes.clone();
                drop(dial);
                settle().await;

                // ── 2. the same bytes, mac1-valid for B ─────────────────
                let forged = remac(a_init.clone(), &b_pk);
                raw.send_to(&forged, b_addr).await.expect("raw send");
                settle().await;
                let queued = tokio::time::timeout(PATIENCE, b_ep.accept()).await;
                assert!(
                    queued.is_err(),
                    "§2.2/§3.1: a {}-byte initiation reached a responder whose \
                     INIT_PACKET_LEN is {} — the length gate is exact for handshakes, \
                     and a cross-curve packet must die there, before the queue",
                    $a_init,
                    $b_init
                );
                assert_eq!(
                    b_dhs.get(),
                    0,
                    "§6.1/§2.2: a cross-curve initiation costs 0 DH"
                );
                assert!(
                    tap.snapshot().iter().all(|s| s.src != b_addr),
                    "§2.2: a mismatched-suite packet dies silently — B transmitted"
                );

                // ── 3. positive control: B's own length is queued ───────
                let mut control = vec![0u8; $b_init];
                control[..6].copy_from_slice(&a_init[..6]);
                let control = remac(control, &b_pk);
                raw.send_to(&control, b_addr).await.expect("raw send");
                let intro = tokio::time::timeout(PATIENCE, b_ep.accept())
                    .await
                    .expect(
                        "positive control: a mac1-valid initiation of B's own length from \
                         the raw socket never reached B's queue — the steps above measured \
                         nothing",
                    )
                    .expect("accept queue open");
                assert_eq!(intro.source(), raw_addr);
                assert_eq!(b_dhs.get(), 0, "§6.1: an Intro is 0 DH");
            })
            .await;
        }
    };
}

cross_curve_length_gate!(
    x448_initiation_dies_at_a_p384_length_gate,
    X448Suite,
    178,
    P384Suite,
    260
);
cross_curve_length_gate!(
    p384_initiation_dies_at_a_p521_length_gate,
    P384Suite,
    260,
    P521Suite,
    332
);
cross_curve_length_gate!(
    p521_initiation_dies_at_an_x448_length_gate,
    P521Suite,
    332,
    X448Suite,
    178
);
cross_curve_length_gate!(
    x448_initiation_dies_at_a_p256_length_gate,
    X448Suite,
    178,
    ReferenceSuite,
    196
);
cross_curve_length_gate!(
    p256_initiation_dies_at_a_p521_length_gate,
    ReferenceSuite,
    196,
    P521Suite,
    332
);
cross_curve_length_gate!(
    p384_initiation_dies_at_a_p256_length_gate,
    P384Suite,
    260,
    ReferenceSuite,
    196
);
cross_curve_length_gate!(
    x25519_initiation_dies_at_a_p256_length_gate,
    X25519Suite,
    130,
    ReferenceSuite,
    196
);
cross_curve_length_gate!(
    p256_initiation_dies_at_an_x25519_length_gate,
    ReferenceSuite,
    196,
    X25519Suite,
    130
);
cross_curve_length_gate!(
    x25519_initiation_dies_at_an_x448_length_gate,
    X25519Suite,
    130,
    X448Suite,
    178
);
cross_curve_length_gate!(
    x448_initiation_dies_at_an_x25519_length_gate,
    X448Suite,
    178,
    X25519Suite,
    130
);

// ══════════════════════════════════════════════════════════════════════
// A. 2 (testutil) — CountingIdentity's seed reaches its static
// ══════════════════════════════════════════════════════════════════════

/// `CountingIdentity::<S>::seeded(seed)` is a `SoftwareIdentity` drawn from
/// `seed`: two seeds give two statics, one seed twice gives one. Every
/// cross-curve story above builds its responder and its decoy from
/// different seeds and relies on the two keys differing.
///
/// Broken builds: a counting identity whose static is derived from a
/// constant (every seed yields one key — the `assert_ne!` fires; a decoy
/// dial would then name the responder's real key and the fail-closed
/// stories would stop measuring a mismatch), or one that draws its static
/// from OS entropy (the `assert_eq!` fires).
macro_rules! counting_identity_seed_reaches_the_static {
    ($name:ident, $S:ty) => {
        #[test]
        fn $name() {
            let static_of = |b: u8| {
                Identity::public_static(&CountingIdentity::<$S>::seeded([b; 32]))
                    .as_ref()
                    .to_vec()
            };
            assert_eq!(static_of(1), static_of(1), "one seed, one static");
            assert_ne!(
                static_of(1),
                static_of(2),
                "two seeds, one static: the seed does not reach the key"
            );
        }
    };
}

counting_identity_seed_reaches_the_static!(
    counting_identity_seed_reaches_the_static_p256,
    ReferenceSuite
);
counting_identity_seed_reaches_the_static!(
    counting_identity_seed_reaches_the_static_x448,
    X448Suite
);
counting_identity_seed_reaches_the_static!(
    counting_identity_seed_reaches_the_static_x25519,
    X25519Suite
);
counting_identity_seed_reaches_the_static!(
    counting_identity_seed_reaches_the_static_p384,
    P384Suite
);
counting_identity_seed_reaches_the_static!(
    counting_identity_seed_reaches_the_static_p521,
    P521Suite
);

// ══════════════════════════════════════════════════════════════════════
// A. 7b — a foreign-curve HandshakeResp dies at the length gate, at 0 DH
// ══════════════════════════════════════════════════════════════════════

/// A HandshakeResp-typed datagram whose receiver index names `init`'s
/// sender index, `len` bytes long, from `recipient_static`'s point of view
/// mac1-valid. Its msg2 is a deterministic non-zero filler: not a real
/// msg2, but one the length gate and mac1 cannot tell from one.
fn forged_resp(init: &[u8], len: usize, recipient_static: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x02; // §3.1: HandshakeResp
    p[1] = 0x01; // §3.1: VERSION
    p[2..6].copy_from_slice(&[0x5E, 0x4D, 0x3C, 0x2B]); // our (forged) sender index
    p[6..10].copy_from_slice(&init[2..6]); // receiver index = the dial's sender index
    ChaCha20Rng::from_seed([0x9F; 32]).fill_bytes(&mut p[10..len - 16]);
    remac(p, recipient_static)
}

/// **An X448 dial is untouched by a P-521-length HandshakeResp that is
/// otherwise as good as a forger can make it** — right type, right
/// version, the dial's own sender index as receiver index, mac1 keyed for
/// the initiator's static, sent from the address the dial targets. Only
/// the length (175, P-521's `RESP_PACKET_LEN`, against X448's 98) is
/// wrong, so §3.1's exact length gate is the only thing left to drop it:
/// the dial stays pending and the initiator spends **0 DH** on it.
///
/// **Positive control** (working rule 9): the same injection at X448's own
/// length, 98, is *processed* — it passes the length gate and mac1, the
/// index lookup finds the pending, and the initiator runs msg2's `ee` and
/// `se` before the AEAD open fails on the filler: **+2 DH**, measured.
/// That is the observable that separates "dropped at the gate" from
/// "never arrived": without it the negative half passes for free on a
/// fabric whose raw socket does not reach the initiator. The dial
/// survives the failed open too (§6.1: a forgery cannot kill a pending),
/// measured below rather than assumed.
///
/// Broken builds, measured by mutation rather than argued:
///
/// * a RESP gate at the reference suite's 107 — the control's 98 bytes are
///   dropped and the control's `+2` fails;
/// * a RESP gate that is not exact (`len < RESP_PACKET_LEN` → drop) — the
///   175-byte packet **does** reach msg2 processing, but hiss refuses the
///   over-long msg2 before any DH, so the 0-DH assertion alone stays green.
///   What fires is the control: after the leaked packet, the
///   genuine-length response that follows is no longer processed (DH
///   stays put) — observed, not traced to its mechanism in the core; the
///   likeliest reading is that the leak consumed the pending's msg2
///   attempt. The two halves are only a test
///   together, which is why they run in this order on one dial.
#[tokio::test(start_paused = true)]
async fn x448_dial_ignores_a_p521_length_handshake_resp_at_0_dh() {
    local(async {
        let net = Network::seeded(0x0A7B);
        let tap = net.tap();
        let a_addr = addr(1, 7101);
        let raw_addr = addr(3, 7103);

        let a_id = CountingIdentity::<X448Suite>::seeded([0xA9; 32]);
        let a_dhs = a_id.counter();
        let a_pk = Identity::public_static(&a_id).as_ref().to_vec();
        let a_ep = Endpoint::builder()
            .identity(a_id)
            .wire(net.wire(a_addr))
            .config(Config::new())
            .rng_seed([0x9A; 32])
            .build();
        let raw = net.wire(raw_addr);
        let target = *Identity::public_static(&CountingIdentity::<X448Suite>::seeded([0xDE; 32]));

        let dial = a_ep.connect(raw_addr, target).expect("connect");
        tokio::pin!(dial);
        settle().await;
        let inits = packets_from(&tap, 0x01, a_addr);
        assert_eq!(inits.len(), 1, "fixture: one initiation, no retransmit yet");
        assert_eq!(inits[0].bytes.len(), 178, "§2.3: X448's INIT_PACKET_LEN");
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut dial)
                .await
                .is_err(),
            "fixture: the dial is pending"
        );
        let before = a_dhs.get();

        // ── the foreign-curve response ──────────────────────────────────
        let foreign = forged_resp(&inits[0].bytes, 175, &a_pk);
        raw.send_to(&foreign, a_addr).await.expect("raw send");
        settle().await;
        assert_eq!(
            a_dhs.get(),
            before,
            "§2.2/§3.1: a 175-byte HandshakeResp at an X448 initiator (RESP 98) \
             must die at the exact length gate, before any DH"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut dial)
                .await
                .is_err(),
            "§2.2: a foreign-curve response must not resolve the dial"
        );

        // ── positive control: X448's own length is processed ────────────
        let native = forged_resp(&inits[0].bytes, 98, &a_pk);
        raw.send_to(&native, a_addr).await.expect("raw send");
        settle().await;
        assert_eq!(
            a_dhs.get(),
            before + 2,
            "positive control: a 98-byte, mac1-valid response naming the dial's \
             index reaches msg2 processing (`ee` + `se`) — if this did not move, \
             the 0 DH above measured nothing"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut dial)
                .await
                .is_err(),
            "§6.1: an unopenable msg2 is a silent drop; the dial stays pending"
        );
        assert!(
            tap.snapshot()
                .iter()
                .all(|s| s.src != a_addr || s.bytes[0] == 0x01),
            "the initiator answered a forged response"
        );
    })
    .await;
}
