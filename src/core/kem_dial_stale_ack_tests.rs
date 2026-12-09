//! A stale acknowledgement of a KEM dial (ruling 297 RD3): once a retry has
//! abandoned an installed attempt and the next attempt is installed, an
//! acknowledgement naming the abandoned attempt's index resolves nothing;
//! the current attempt's acknowledgement still resolves the dial. A build
//! that asks only whether *some* attempt is installed, rather than whether
//! the acknowledged index is the installed one, answers `true` here; a
//! build that refuses every acknowledgement fails the second half.
//!
//! Two KEM core endpoints back to back, driven by hand on explicit instants
//! (`t0` plus a `Duration`, or a deadline a core announced); nothing sleeps.
//! Run on ML-KEM-768 (ChaCha20-Poly1305, BLAKE2b, no PSK) and ML-KEM-1024
//! (AES-256-GCM, SHA-512, a PSK).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use hiss::psk::Psk;

use crate::config::Config;
use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::{ConnOutput, Connection, Disposition, Endpoint, EndpointOutput};
use crate::identity::Identity;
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

type Ep<S> = Endpoint<CountingKemIdentity<S>>;

/// The parameter set's PSK.
trait Fx: KemHandshake {
    fn psk() -> <Self as Handshake>::Psk;
}
impl Fx for k768::Suite {
    fn psk() -> <Self as Handshake>::Psk {}
}
impl Fx for k1024p::Suite {
    fn psk() -> <Self as Handshake>::Psk {
        Psk::from_bytes([7; 32])
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A's view of B is `addr(1)`; B's view of A is `addr(2)`.
fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, a)), 7000 + u16::from(a))
}

/// Drains an endpoint to its terminal `Timeout`: the transmitted
/// datagrams, the `IntroReady` ids, the installs (as `ToConnection`), and
/// the count of every other output.
struct Drained<S: Fx> {
    tx: Vec<Vec<u8>>,
    intros: Vec<crate::core::IntroId>,
    installs: Vec<crate::core::Install<S>>,
    other: usize,
}

fn drain<S: Fx>(ep: &mut Ep<S>) -> Drained<S> {
    let mut d = Drained {
        tx: Vec::new(),
        intros: Vec::new(),
        installs: Vec::new(),
        other: 0,
    };
    for _ in 0..100_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(_) => return d,
            EndpointOutput::Transmit(t) => d.tx.push(t.data),
            EndpointOutput::IntroReady(id, _) => d.intros.push(id),
            EndpointOutput::ToConnection(_, install) => d.installs.push(install),
            _ => d.other += 1,
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

/// A connection's transmitted datagrams, drained to its terminal `Timeout`.
fn conn_tx<S: Fx>(c: &mut Connection<S>) -> Vec<Vec<u8>> {
    let mut tx = Vec::new();
    for _ in 0..100_000 {
        match c.poll_output() {
            ConnOutput::Timeout(_) => return tx,
            ConnOutput::Transmit(t) => tx.push(t.data),
            _ => {}
        }
    }
    panic!("Connection::poll_output() did not reach the terminal Timeout");
}

/// B answers one attempt's burst at `at`; A takes message 2 at `at + 40 ms`
/// and hands the one `Install` to `aconn`. Returns the install instant, the
/// installed attempt's index and the PING `aconn` sends at install.
fn answer_and_install<S: Fx>(
    a: &mut Ep<S>,
    b: &mut Ep<S>,
    aconn: &mut Connection<S>,
    at: Instant,
    burst: &[Vec<u8>],
) -> (Instant, u32, Vec<u8>) {
    for f in burst {
        assert_eq!(b.handle_datagram(at, addr(2), f), Disposition::Done);
    }
    let d = drain(b);
    assert_eq!(d.intros.len(), 1, "one IntroReady at B");
    let id = d.intros[0];
    b.read_identity(at, id).expect("read_identity");
    b.authenticate(at, id, S::psk()).expect("authenticate");
    let _ = drain(b);
    b.answer_kem(at, id).expect("answer_kem");
    let msg2 = drain(b).tx;
    assert!(!msg2.is_empty(), "B answers with message 2");

    let install = at + ms(40);
    let mut installs = Vec::new();
    for f in &msg2 {
        assert_eq!(a.handle_datagram(install, addr(1), f), Disposition::Done);
        installs.extend(drain(a).installs);
    }
    assert_eq!(installs.len(), 1, "one Install, at message 2's completion");
    for install_event in installs {
        aconn.handle_endpoint_event(install, install_event);
    }
    let ping = conn_tx(aconn);
    assert_eq!(ping.len(), 1, "one bare PING at install");
    let index = aconn.session().expect("an attempt is installed").our_index;
    (install, index, ping.into_iter().next().expect("the PING"))
}

fn stale_ack<S: Fx>() {
    let t0 = Instant::now();
    let ia = CountingKemIdentity::<S>::seeded([3; 32]);
    let ib = CountingKemIdentity::<S>::seeded([1; 32]);
    let b_pk = ib.public_static().clone();
    let mut a: Ep<S> = Endpoint::new(t0, Config::default(), ia, [4; 32]);
    let mut b: Ep<S> = Endpoint::new(t0, Config::default(), ib, [2; 32]);
    let _ = drain(&mut a);
    let _ = drain(&mut b);

    // Attempt 1, answered and installed. Its PING is lost.
    let (conn, mut aconn) = a
        .mint_kem_pending(t0, addr(1), b_pk, S::psk())
        .expect("mint_kem_pending");
    a.start_attempt(t0, conn);
    let burst1 = drain(&mut a).tx;
    let (_, first, _) = answer_and_install(&mut a, &mut b, &mut aconn, t0, &burst1);
    assert_eq!(a.kem_dial_attempts(conn), Some(1));

    // The retry instant passes: attempt 1 is abandoned, attempt 2 is sent.
    let retry = a.next_deadline().expect("the retry is armed");
    a.handle_timeout(retry);
    let burst2 = drain(&mut a).tx;
    assert!(!burst2.is_empty(), "attempt 2 is sent");
    assert_eq!(a.kem_dial_attempts(conn), Some(2));
    assert_eq!(
        a.take_kem_dial_signal(),
        Some(KemDialSignal::Abandon {
            conn,
            our_index: first,
        })
    );
    assert_eq!(a.take_kem_dial_signal(), None);
    aconn.abandon_kem_attempt(first);
    assert!(conn_tx(&mut aconn).is_empty(), "the abandon is silent");
    assert!(aconn.session().is_none());

    // Attempt 2, answered and installed under a new index.
    let (install2, second, ping2) = answer_and_install(&mut a, &mut b, &mut aconn, retry, &burst2);
    assert_ne!(second, first);
    let pending_deadline = a.next_deadline();
    assert!(
        pending_deadline.is_some(),
        "attempt 2's dial keeps its schedule"
    );

    // The stale acknowledgement: attempt 1's index, with attempt 2
    // installed. It answers false and changes nothing.
    let now = install2 + ms(10);
    assert!(
        !a.kem_acknowledged(now, conn, first),
        "a stale acknowledgement resolves nothing"
    );
    let d = drain(&mut a);
    assert!(
        d.tx.is_empty() && d.installs.is_empty() && d.other == 0,
        "nothing emitted"
    );
    assert_eq!(
        a.kem_dial_attempts(conn),
        Some(2),
        "the dial is still pending, its attempt count unchanged"
    );
    assert_eq!(
        a.next_deadline(),
        pending_deadline,
        "the dial's schedule is untouched"
    );
    assert_eq!(aconn.session().map(|s| s.our_index), Some(second));

    // The current attempt's acknowledgement, from a record that opens
    // under attempt 2's keys: B confirms on the PING, its reply reaches
    // A's connection, which latches attempt 2's index. It resolves.
    assert_eq!(b.handle_datagram(now, addr(2), &ping2), Disposition::Done);
    let mut born = match b.take_kem_outcome() {
        Some(KemOutcome::Confirmed(_, born)) => *born,
        _ => panic!("B confirms on attempt 2's PING"),
    };
    let replies = conn_tx(&mut born);
    assert!(!replies.is_empty(), "B replies to the PING");
    for r in &replies {
        assert_eq!(
            a.handle_datagram(now, addr(1), r),
            Disposition::ForConnection(conn)
        );
        aconn.handle_datagram(now, addr(1), r);
    }
    let _ = conn_tx(&mut aconn);
    assert_eq!(aconn.take_kem_acknowledged(), Some(second));
    assert!(
        a.kem_acknowledged(now, conn, second),
        "the current attempt's acknowledgement resolves the dial"
    );
    assert_eq!(a.kem_dial_attempts(conn), None, "the dial has ended");
    let at = pending_deadline.expect("armed above");
    a.handle_timeout(at);
    assert!(drain(&mut a).tx.is_empty(), "no attempt 3 at the old retry");
}

#[test]
fn a_stale_acknowledgement_resolves_nothing_while_a_newer_attempt_is_installed() {
    stale_ack::<k768::Suite>();
    stale_ack::<k1024p::Suite>();
}
