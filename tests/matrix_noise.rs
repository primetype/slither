//! # The suite matrix, tier 1: every combination at Noise level
//!
//! The maintainer asked (2026-12-07) for the suite to test as many
//! combinations of the protocol as possible. A slither suite is
//! `<curve, cipher, hash, pattern>`, declared with `channel!` (Noise `IK`)
//! or `channel_psk!` (Noise `IKpsk1`) over what hiss 0.5.3 provides:
//!
//! | axis    | values                                  |
//! |---------|-----------------------------------------|
//! | curve   | P-256, P-384, P-521, X25519, X448       |
//! | cipher  | ChaChaPoly, AesGcm                      |
//! | hash    | BLAKE2b, BLAKE2s, SHA256, SHA512        |
//! | pattern | IK, IKpsk1                              |
//!
//! 5 × 2 × 4 × 2 = **80 combinations, and every one of them is in both
//! tiers.** Before this matrix 13 were declared anywhere (9 IK, 4 IKpsk1);
//! BLAKE2s had never been declared, nor AesGcm on X25519/X448/P-521, nor
//! IKpsk1 on P-384, with AesGcm or with any hash but BLAKE2b. Out of
//! scope: Ed25519 and ML-DSA (signing curves, no DH), ML-KEM (slither
//! cannot express a KEM suite).
//!
//! # Which combination gets which tier
//!
//! **Tier 1 — this file — all 80.** Per combination (600 tests; 605 with
//! the five per-curve checks below):
//! * `pins_name_sizes_and_types`: the Noise protocol name from literals,
//!   §2.3's six sizes from the literal `PK` and `TAG` = 16, and
//!   `Channel::{Curve, Cipher, Hash}` equal (by `TypeId`) to the row's types;
//! * `noise_handshake_and_transport`: msg1/msg2 through slither's public
//!   `packet::Handshake` impl, DH priced at every step, one sealed datagram
//!   each way;
//! * `noise_wrong_psk_fails_at_two_dh` (the 40 `IKpsk1` combinations);
//! * `cipher_sibling_rejected::<c>`, `hash_sibling_rejected::<h>` (all
//!   three other hashes), `pattern_sibling_rejected::<p>`: **every**
//!   same-curve neighbour differing in exactly one component writes msg1 to
//!   this suite's static, and `read_msg1_intro` rejects it at exactly 1 DH.
//!
//! Per curve, `<curve>::shell_file_stamps_this_curve`: that curve's
//! `matrix_shell_<curve>.rs` exists and stamps exactly that curve (the file
//! → curve half is a build-time assertion in `matrix_shell_for!`).
//!
//! **Tier 2 — `matrix_shell_<curve>.rs` — all 80**, 16 per file (680
//! tests): the paused-clock shell story over `FlakyWire` (ladder
//! 0 → 1 → 2 → 4 DH, INIT/RESP measured on the tap at the literal lengths,
//! 8 KiB each way on a stream, a datagram each way), the `IKpsk1` wrong-key
//! refusal at 2 DH, every one-component same-curve sibling dying at the
//! probe (`Malformed` at 1 DH, `TimedOut` at the 90 s give-up, nothing sent,
//! nothing installed), and the next curve in the cycle
//! P-256 → P-384 → P-521 → X25519 → X448 → P-256 dying before any DH —
//! twice: dialled at a decoy static (dropped by the length gate *or* mac1)
//! and as a genuine INIT re-keyed mac1-valid for the responder, which only
//! the exact length gate drops.
//!
//! **Why all 80 in tier 2 rather than the 20-row pairwise subset:** the
//! measured cost allows it. On the maintainer's 16-core Mac,
//! `CARGO_INCREMENTAL=0`, library warm, one test crate rebuilt after a
//! touch:
//!
//! | crate                   | debug build | debug run | release build | release run |
//! |-------------------------|-------------|-----------|---------------|-------------|
//! | `matrix_noise`          | 2.4 s       | 0.9 s     | 10.3 s        | 0.2 s       |
//! | each `matrix_shell_*`   | 5.7–5.8 s   | 0.8–2.8 s | 13.5–13.8 s   | 0.3 s       |
//! | all six, in parallel    | 8.0 s wall, 84 s CPU | | 32.7 s wall, 446 s CPU | |
//!
//! Whole suite after a library change (`cargo test --features test-util
//! --no-run`): 4.2 s wall / 36 s CPU before, 11.5 s / 132 s after. Release
//! gate (`cargo test --release --all-features --no-run`): 18.2 s / 240 s
//! before, 46.9 s / 647 s after. The release CPU is the real price — a
//! 4-core runner pays roughly a minute and a half more. It is the 32
//! suites each shell file monomorphises the endpoint for (its own 16 and
//! the next curve's 16), not the negatives: testing all three hash
//! siblings at shell level instead of one cost ~3 % of a shell crate's
//! release build. If that price is ever judged too high, the fallback the
//! design names is the 20-row pairwise subset for tier 2, keeping tier 1
//! on all 80.
//!
//! # What neither tier covers
//!
//! * Every **ordered curve pair** per cipher/hash/pattern. Tier 2's curve
//!   flip covers 5 of the 20 (initiator → responder: P-384 → P-256,
//!   P-521 → P-384, X25519 → P-521, X448 → X25519, P-256 → X448), for every
//!   combination, both decoy-dialled and isolated at the length gate
//!   (`curve_sibling_dies_at_length_gate`). `spec_curves.rs`'
//!   `cross_curve_length_gate!` isolates the gate for 10 ordered pairs on
//!   its `IK`/ChaChaPoly/BLAKE2b suites, two of them (P-384 → P-256, X448 → X25519) the
//!   matrix's own pairs. So on those suites 13 of the 20 ordered pairs are
//!   isolated at the gate and 7 by nothing; on every other
//!   cipher/hash/pattern, 5 of 20. Covering all 20 per combination would
//!   stamp every curve's suites in every shell file — the build cost, not
//!   the run.
//! * Simultaneous open and rekey per combination (suite-independent above
//!   the seal; `story_curves.rs` runs simultaneous open on three curves).
//! * Provider-seam type ownership per combination (`spec_provider_seam`
//!   covers one suite per curve).
//!
//! # A spec sentence the matrix reads by scope, reported not resolved
//!
//! SPEC.md §2.2 (the paragraph introducing `IKpsk1`) says the `psk` token
//! puts no bytes on the wire, "so §2.3's derivation holds for it exactly as
//! written and all four sizes equal the reference suite's". Read literally
//! that is false for `IKpsk1` over P-384, P-521, X25519 and X448; the
//! `channel_psk!` doc (`src/packet/suite.rs`) states the intended scope —
//! identical to the `IK` suite **over the same triple**. This matrix
//! asserts the per-triple reading (§2.3's formula over the curve's `PK`);
//! the sentence needs a ruling or an erratum, not a test edit.
//!
//! The table, generators and fixture are in `tests/matrix_support/mod.rs`,
//! which also states where every expectation comes from and why the
//! one-component negatives — not the name pins — are what pin hiss's
//! seeding.

#[macro_use]
mod matrix_support;

matrix_curves!(noise; p256 p384 p521 x25519 x448);
