//! The KEM suite matrix on ML-KEM-768: twenty suites (pqIK and pqIKpsk1 ×
//! AES-256-GCM and ChaCha20-Poly1305 × SHA-256, SHA-384, SHA-512, BLAKE2s
//! and BLAKE2b), each declared the way a consumer declares it and driven on
//! the paused clock from public items only. The table, the generators and
//! where every expected value comes from are in `tests/matrix_kem_support`.
//!
//! Each suite gets: its protocol name, message lengths, key length and the
//! final key split (NZ-10); one handshake through the KEM accept ladder and
//! one record each way, with the handshake's datagrams checked on the fabric's tap;
//! every one-component sibling (the other cipher, the four other hashes,
//! the other parameter set, the other pattern) completing no handshake;
//! and, on pqIKpsk1, a wrong PSK failing at the claim rung. ML-KEM-1024's
//! twenty are in `tests/matrix_kem_1024.rs`, a separate crate so the two
//! compile in parallel.

#[macro_use]
mod matrix_support;
#[macro_use]
mod matrix_kem_support;

kem_matrix_for!(mlkem768);
