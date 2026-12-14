//! First contact: a one-time KEM handshake between two peers that share a
//! fresh secret and know nothing else of each other
//! (`docs/spec/16-first-contact.md`).
//!
//! A first-contact endpoint is a third kind of endpoint, beside the DH
//! endpoint and the KEM endpoint (FX-1(1)). It speaks exactly one
//! `pqXXpsk1` suite, declared with
//! [`first_contact_channel!`](crate::first_contact_channel), takes one role
//! for one window, and yields at most one connection, a KEM-family
//! connection. Afterwards each side holds the other's static key.
//!
//! The **responder** creates the secret, opens the window and listens. The
//! **initiator** is the peer that learned the secret; it dials the
//! responder's address. The application carries the secret, the
//! responder's address and a context from the responder to the initiator
//! out of band; slither does not define that channel (FX-1(2)). The secret
//! is 32 bytes from a cryptographically secure generator, never derived
//! from a password: anyone who records message 1 can test a guess of it
//! offline (FX-2(1)).
//!
//! # No published proof
//!
//! `pqXXpsk1` is not a pattern of "Post Quantum Noise" (ACM CCS 2022, IACR
//! ePrint 2022/539) and has no published security proof. It is that
//! paper's pqXX with a `psk` token after message 1's `e`, following
//! Noise's `psk` modifier; because `psk` comes before any `s`, both static
//! keys travel encrypted under keys that depend on the secret (FX-3(7)).
//!
//! This module is behind the `first-contact` feature, off by default.

mod deferred;
mod suite;

#[doc(hidden)]
pub use self::deferred::{DeferredError, DeferredProvider};
#[doc(hidden)]
pub use self::suite::{FirstContactSteps, FirstContactSuite};
