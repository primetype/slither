//! A KEM `connect()` reaches the KEM dial: the dispatch in `mint_pending`,
//! the public dial's entry, is taken.
//!
//! The tests that pin `mint_pending`'s KEM dispatch in
//! `endpoint/tests_family_seam.rs` hold for the classical mint too: a
//! pending minted by it is a pending, emits nothing before its first
//! attempt, and writes the PENDING row. What separates the two is the first
//! attempt: a pending minted by the classical mint has no KEM dial state,
//! so its first attempt sends nothing (and trips the "a KEM pending always
//! has its dial state" debug assertion in a debug build), while the KEM
//! dial's is a whole `INIT_FRAG` burst.
//!
//! Both parameter sets run: ML-KEM-768 with ChaCha20-Poly1305 and BLAKE2b
//! (no PSK), and ML-KEM-1024 with AES-256-GCM and SHA-512 (a PSK). The
//! `INIT_FRAG` datagram lengths are literals: 1190, 1190, 1189 B (768) and
//! 973, 973, 973, 972, 972 B (1024). The cores are driven by hand at one
//! instant; nothing sleeps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use hiss::psk::Psk;

use crate::config::Config;
use crate::core::{Endpoint, EndpointOutput};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::Handshake;
use crate::packet::kem_handshake::KemHandshake;
use crate::testutil::kem::CountingKemIdentity;

mod k768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

type Id<S> = CountingKemIdentity<S>;
type Ep<S> = Endpoint<Id<S>>;

/// One parameter set's `INIT_FRAG` lengths and its PSK.
trait Fx: KemHandshake {
    /// The `INIT_FRAG` datagram lengths, in `frag_index` order.
    const INIT: &'static [usize];
    fn psk() -> <Self as Handshake>::Psk;
}

impl Fx for k768::Suite {
    const INIT: &'static [usize] = &[1190, 1190, 1189];
    fn psk() -> <Self as Handshake>::Psk {}
}

impl Fx for k1024p::Suite {
    const INIT: &'static [usize] = &[973, 973, 973, 972, 972];
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([7; 32])
    }
}

fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 0, a)), 6000 + u16::from(a))
}

const A_SEED: [u8; 32] = [3; 32];
const B_SEED: [u8; 32] = [1; 32];
const A_RNG: [u8; 32] = [4; 32];

/// The dialler's endpoint, at `t0`, and the peer's public static.
struct Pair<S: Fx> {
    t0: Instant,
    a: Ep<S>,
    b_pk: PublicKeyOf<Id<S>>,
}

fn pair<S: Fx>(a_rng: [u8; 32]) -> Pair<S> {
    let t0 = Instant::now();
    let ia = Id::<S>::seeded(A_SEED);
    let ib = Id::<S>::seeded(B_SEED);
    let b_pk = ib.public_static().clone();
    let mut a = Endpoint::new(t0, Config::default(), ia, a_rng);
    let _ = transmits(&mut a);
    Pair { t0, a, b_pk }
}

/// One endpoint drain to the terminal `Timeout`: the transmitted
/// datagrams, in order.
fn transmits<S: Fx>(ep: &mut Ep<S>) -> Vec<Vec<u8>> {
    let mut tx = Vec::new();
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(_) => return tx,
            EndpointOutput::Transmit(t) => tx.push(t.data),
            _ => {}
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

fn lens(frames: &[Vec<u8>]) -> Vec<usize> {
    frames.iter().map(Vec::len).collect()
}

/// A KEM `connect()` through `mint_pending`, the public dial's entry,
/// reaches the KEM dial: its first attempt is a whole `INIT_FRAG` burst,
/// and the dial counts one attempt. A pending minted by the classical
/// mint has no KEM dial state, so its first attempt sends nothing.
fn connect_reaches_the_kem_dial<S: Fx>() {
    let mut p = pair::<S>(A_RNG);
    let t0 = p.t0;
    let (conn, _c) =
        p.a.mint_pending(t0, addr(1), p.b_pk.clone(), S::psk())
            .expect("a KEM connect() dials");
    p.a.start_attempt(t0, conn);
    let d = transmits(&mut p.a);
    assert_eq!(lens(&d), S::INIT, "the first attempt is INIT_FRAGs");
    assert_eq!(p.a.kem_dial_attempts(conn), Some(1));
}

#[test]
fn a_kem_connect_reaches_the_kem_dial() {
    connect_reaches_the_kem_dial::<k768::Suite>();
    connect_reaches_the_kem_dial::<k1024p::Suite>();
}
