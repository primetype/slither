//! First contact: a one-time KEM handshake between two peers that share a
//! fresh secret and know nothing else of each other
//! (`docs/spec/16-first-contact.md`).
//!
//! A first-contact endpoint is a third kind of endpoint, beside the DH
//! endpoint and the KEM endpoint (FX-1(1)). It speaks exactly one
//! `pqXXpsk1` suite, declared with
//! [`first_contact_channel!`](crate::first_contact_channel), takes one role
//! for one window, and yields at most one connection, a KEM-family
//! connection. Afterwards each side holds the other's static key, and the
//! two can meet again on their ordinary KEM endpoints.
//!
//! The **responder** creates the secret, opens the window and listens. The
//! **initiator** is the peer that learned the secret; it dials the
//! responder's address. The application carries the secret, the
//! responder's address and a context from the responder to the initiator
//! out of band; slither does not define that channel (FX-1(2)).
//!
//! # The endpoint
//!
//! [`FirstContact`] is the builder. It takes the suite as a type parameter,
//! the identity, the [`Wire`](crate::shell::wire::Wire), the secret and the
//! context, and starts one of:
//!
//! * [`FirstContact::listen`]: the responder's window, a [`Listening`]
//!   future that resolves to a [`Connection`](crate::shell::Connection) or
//!   to a [`ListenError`] ("expired" or "unconfirmed", FX-7(14);
//!   [`ListenError::window_spent`] tells them apart);
//! * [`FirstContact::dial`] or [`FirstContact::dial_checked`]: the
//!   initiator's dial, a [`Dialling`] future that resolves to a
//!   `Connection` or to a [`DialError`] ("no answer", "refused", "no proof"
//!   or "unconfirmed", FX-8(12)).
//!
//! Code generic over the identity bounds it on [`FirstContactIdentity`]:
//! an identity whose static key is of the suite's parameter set, an `Rc`
//! of one included.
//!
//! A mistake in the setup is a [`SetupError`], answered before anything is
//! spawned or sent. Like an ordinary endpoint, the endpoint is one `!Send`
//! task: call `listen` or `dial` inside a `tokio::task::LocalSet`, such as
//! the one [`block_on`](crate::compat::block_on) runs. The connection is an
//! ordinary [`Connection`](crate::shell::Connection) from then on.
//!
//! **One static key, two endpoints.** The static key is your ordinary
//! ML-KEM key, of the suite's parameter set; it may serve an ordinary KEM
//! endpoint at the same time (FX-10(1)). Wrap the identity in an `Rc` and
//! give a clone to each builder: an `Rc` of an
//! [`Identity`](crate::identity::Identity) is an identity, and nothing
//! copies or exports the private key.
//!
//! # Your duties
//!
//! The profile is secure only if the application keeps these rules
//! (FX-9(8), FX-9(9), FX-13(7)).
//!
//! * **The secret is 32 random bytes**, from a cryptographically secure
//!   generator seeded by the operating system, for example `Psk::generate`
//!   (FX-2(1)). Never derive it from a password or anything guessable:
//!   anyone who records message 1 can test a guess offline (FX-13(4)).
//! * **One secret, one use.** A secret serves one responder window, never
//!   a second one, a window reopened after a restart included. Never run
//!   two dials with one secret at the same time. Never dial with a secret
//!   once a dial with it may have sent message 3, whatever outcome was or
//!   was not reported: [`DialError::secret_spent`] says so for each
//!   outcome, and a dial cut short (a dropped [`Dialling`], a crash) may
//!   have spent it (FX-9(8)).
//! * **Mark the secret used, durably, before message 3** when you keep it
//!   across a restart. With [`FirstContact::dial_checked`], the key check
//!   is the last point before message 3: mark it there, before returning
//!   `true`. With [`FirstContact::dial`], mark it when the dial starts and
//!   clear the mark only on [`DialError::NoAnswer`] (FX-9(8)). The mark is
//!   a precaution against a crash; once the dial reports an outcome, the
//!   outcome decides: clear the mark when [`DialError::secret_spent`] is
//!   `false` ("no answer" means no message 3 was sent, whatever the check
//!   answered), keep it otherwise, and keep it when no outcome was
//!   reported. Consult the mark before a dial starts, not inside the check.
//! * **Compare the session identifier out of band** before treating the
//!   peer's static key as the intended peer's:
//!   [`Connection::session_id`](crate::shell::Connection::session_id) on
//!   both sides must match (FX-9(9)). The initiator may skip it when
//!   `dial_checked` compared at least 128 bits of a cryptographic hash
//!   (such as SHA-256 or BLAKE2b) of the responder's key with a value
//!   carried with the secret (FX-8(6)). The responder may skip it only when
//!   it learns out of band that the intended initiator reached a connection
//!   after such a key check: a key check does not protect the responder.
//!   FX-13(3) gives the number of bits a shorter comparison buys.
//! * **The key check must not wait on a person.** It runs on the driver
//!   task when message 2 is read, and message 3 has to reach the responder
//!   in time (FX-8(6)). A comparison that needs a person belongs after the
//!   connection, on the session identifier.
//! * **No key that can wait on a person.** A static key whose use asks its
//!   owner to approve each operation must not be used on a first-contact
//!   endpoint: its operations fall inside the peer's timers (FX-10(2)).
//! * **Check keys exchanged inside the session** against the peer's
//!   proven static key,
//!   [`Connection::remote_static`](crate::shell::Connection::remote_static)
//!   (FX-13(7)).
//!
//! # The responder
//!
//! ```no_run
//! use std::rc::Rc;
//! use std::time::Duration;
//!
//! use rand_chacha::ChaCha20Rng;
//! use rand_chacha::rand_core::SeedableRng;
//! use slither::first_contact::FirstContact;
//! use slither::identity::SoftwareKemIdentity;
//! use slither::prelude::*;
//!
//! mod pq {
//!     slither::kem_channel! { pub Pq<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>; }
//! }
//! mod fx {
//!     slither::first_contact_channel! { pub Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>; }
//! }
//!
//! fn rng() -> ChaCha20Rng {
//!     let mut seed = [0u8; 32];
//!     getrandom::fill(&mut seed).expect("OS entropy");
//!     ChaCha20Rng::from_seed(seed)
//! }
//!
//! block_on(async {
//!     // The identity your ordinary KEM endpoint also uses.
//!     let identity = Rc::new(SoftwareKemIdentity::<pq::Pq>::generate(rng()).expect("identity"));
//!     let secret = Psk::generate(rng());
//!     // Carry `secret.as_bytes()`, this address and the context to the
//!     // initiator out of band.
//!     let socket = tokio::net::UdpSocket::bind("0.0.0.0:4433").await.expect("bind");
//!     let listening = FirstContact::<fx::Fx, _, _>::builder()
//!         .identity(Rc::clone(&identity))
//!         .wire(socket)
//!         .secret(secret)
//!         .context(b"example pairing v1")
//!         .listen(Duration::from_secs(120))
//!         .expect("a valid setup");
//!     match listening.await {
//!         // Compare the session identifier with the initiator's, out of
//!         // band, before trusting `connection.remote_static()`.
//!         Ok(connection) => println!("session {}", connection.session_id()),
//!         Err(error) => eprintln!("{error}"),
//!     }
//! });
//! ```
//!
//! # The initiator
//!
//! ```no_run
//! use std::net::SocketAddr;
//! use std::rc::Rc;
//! use std::time::Duration;
//!
//! use rand_chacha::ChaCha20Rng;
//! use rand_chacha::rand_core::SeedableRng;
//! use slither::first_contact::FirstContact;
//! use slither::identity::SoftwareKemIdentity;
//! use slither::prelude::*;
//!
//! mod pq {
//!     slither::kem_channel! { pub Pq<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>; }
//! }
//! mod fx {
//!     slither::first_contact_channel! { pub Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>; }
//! }
//!
//! # fn carried_out_of_band() -> ([u8; 32], SocketAddr) { unimplemented!() }
//! block_on(async {
//!     let mut seed = [0u8; 32];
//!     getrandom::fill(&mut seed).expect("OS entropy");
//!     let identity = Rc::new(
//!         SoftwareKemIdentity::<pq::Pq>::generate(ChaCha20Rng::from_seed(seed)).expect("identity"),
//!     );
//!     let (secret_bytes, responder): ([u8; 32], SocketAddr) = carried_out_of_band();
//!     let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.expect("bind");
//!     let dialling = FirstContact::<fx::Fx, _, _>::builder()
//!         .identity(Rc::clone(&identity))
//!         .wire(socket)
//!         .secret(Psk::from_bytes(secret_bytes))
//!         .context(b"example pairing v1")
//!         .dial(responder, Duration::from_secs(30))
//!         .expect("a valid setup");
//!     match dialling.await {
//!         // `connection.remote_static()` is the responder's proven key:
//!         // dial its ordinary KEM endpoint with it from now on, once the
//!         // session identifiers have been compared.
//!         Ok(connection) => println!("session {}", connection.session_id()),
//!         Err(error) if error.secret_spent() => eprintln!("{error}; the secret is spent"),
//!         Err(error) => eprintln!("{error}; the secret may be used again"),
//!     }
//! });
//! ```
//!
//! `examples/first_contact.rs` runs both roles on one machine, then the
//! ordinary dial that the first contact made possible.
//!
//! # Checking the responder's key
//!
//! When the responder can carry more than the secret, it carries, with the
//! secret, at least 16 bytes of a cryptographic hash (such as SHA-256 or
//! BLAKE2b) of its static key's encoding,
//! `identity.public_static().as_ref()`. The initiator then dials with
//! [`FirstContact::dial_checked`] and a check that hashes the claimed key's
//! encoding, `claimed.as_ref()`, the same way and compares at least those
//! 16 bytes (FX-8(6)). If it keeps the secret across a restart, it marks the
//! secret used inside the check before returning `true` (FX-9(8)). The
//! check is called once per message 2 read, before that attempt's message
//! 3, so a dial that starts a fresh attempt after a local failure checks
//! the key again. It is dropped, with what it captured, once message 3 has
//! been sent or the dial has ended, before the [`Dialling`] resolves.
//!
//! # What is logged
//!
//! A local failure (the identity, its key store or the random generator)
//! is logged once, at `WARN` on the `slither::io` target, with
//! `event = "first_contact_local_failure"` and a `step` field naming the
//! step that failed (FX-7(15), FX-8(16)); on the responder this log is the
//! only report of it. A responder logs at most one warning per window, at
//! `WARN` on the `slither::policy` target with
//! `event = "first_contact_msg1_rejected"`, for a message 1 that carries a
//! valid mac1 and fails to open: a context or suite mismatch between the
//! two sides, or a party holding the secret (FX-7(13)). A datagram whose
//! mac1 fails is not logged (FX-13(8)). A failure of the wire to send or
//! receive is logged at `WARN` on `slither::io`, as for an ordinary
//! endpoint.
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

pub(crate) mod bound;
mod deferred;
mod identity;
mod suite;

pub use self::bound::FirstContactIdentity;

#[doc(hidden)]
pub use self::deferred::{DeferredError, DeferredProvider};
#[doc(hidden)]
pub use self::suite::{FirstContactSteps, FirstContactSuite};

pub use crate::shell::first_contact::{
    DialError, Dialling, FirstContact, ListenError, Listening, SetupError,
};
