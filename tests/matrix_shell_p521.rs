//! # The suite matrix, tier 2: the shell story for every p521 combination
//!
//! Tier 2 of the suite matrix, for the 20 `p521` combinations (2 ciphers ×
//! 5 hashes × 2 patterns). The tier table, the measured build cost that
//! put all 100 combinations in this tier, and what is left out are stated
//! at the top of `tests/matrix_noise.rs`; the table, generators and fixture
//! are in `tests/matrix_support/mod.rs`.
//!
//! Per combination, e.g. `p521::aes::blake2s::ikpsk1::…`:
//! * `establishes_prices_the_ladder_and_carries_traffic`;
//! * `wrong_psk_refused_at_two_dh` (`ikpsk1` only);
//! * `cipher_sibling_dies_at_probe::<c>`, `hash_sibling_dies_at_probe::<h>`
//!   (all four other hashes), `pattern_sibling_dies_at_probe::<p>`;
//! * `curve_sibling_decoy_dropped_pre_dh::x25519` and
//!   `curve_sibling_dies_at_length_gate::x25519` — the x25519 suite over the same
//!   cipher, hash and pattern, dialled at a decoy static (dropped by the
//!   length gate *or* mac1) and as its genuine INIT re-keyed mac1-valid for
//!   this responder (only the exact length gate drops it). This file
//!   therefore also stamps the 20 `x25519` suite types, with no tests of their
//!   own (they are tested in `matrix_shell_x25519.rs`).
//!
//! `matrix_shell_for!(p521)` asserts at build time that it is invoked from
//! `matrix_shell_p521.rs`.
//!
//! Split by curve so the five shell crates build in parallel; each is
//! ~8.6 s debug / ~18.4 s release on a 16-core Mac (measured at 100
//! combinations), 190 tests, under 4 s of paused-clock run time.

#[macro_use]
mod matrix_support;

matrix_shell_for!(p521);
