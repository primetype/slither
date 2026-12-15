//! The key check of a dial is dropped as soon as message 3 has been sent,
//! while the dial still waits for message 4: not only when the dial ends
//! (`docs/spec/16-first-contact.md` FX-8(6), FX-8(16)).
//!
//! Paused clock, `LocalSet`, the in-memory `Network` on a perfect fabric.
//! The responder's wire swallows message 4, so the dial stays open after
//! its message 3 for as long as the test needs to look at it.

#![cfg(all(feature = "first-contact", feature = "test-util"))]

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hiss::curve::mlkem::MlKem768PublicKey;
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::config::Config;
use slither::first_contact::FirstContact;
use slither::identity::{Identity, SoftwareKemIdentity};
use slither::prelude::Wire;
use slither::testutil::{FlakyPolicy, FlakyWire, Network};
use tokio::task::LocalSet;
use tokio::time::{Instant, sleep, timeout_at};

mod fx768 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
mod pq768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}

type Fx = fx768::Fx;
type Id = SoftwareKemIdentity<pq768::S>;

const FX3: u8 = 0x0a;
const FX4: u8 = 0x0b;

const SECRET: [u8; 32] = [
    0x5d, 0x02, 0xb7, 0x9c, 0x41, 0xe8, 0x16, 0x7a, 0xc3, 0x2f, 0x90, 0x64, 0xdb, 0x0e, 0x85, 0x39,
    0xa6, 0x71, 0x1c, 0xf4, 0x4b, 0xd0, 0x27, 0x8e, 0x63, 0xba, 0x05, 0xec, 0x98, 0x12, 0x7f, 0xc5,
];
const CONTEXT: &[u8] = b"first-contact check after message 3";

/// Far past every instant this file reaches; never decides a pass.
const PATIENCE: Duration = Duration::from_secs(900);

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4000 + u16::from(n)))
}

/// A wire that records the type byte of every datagram it is asked to send
/// and swallows those of the chosen types.
struct Logged {
    inner: FlakyWire,
    sent: Rc<RefCell<Vec<u8>>>,
    swallow: Vec<u8>,
}

impl Wire for Logged {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        let ty = buf.first().copied().unwrap_or(0xff);
        self.sent.borrow_mut().push(ty);
        if self.swallow.contains(&ty) {
            return Ok(buf.len());
        }
        self.inner.send_to(buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}

fn logged(net: &Network, at: SocketAddr, swallow: Vec<u8>) -> (Logged, Rc<RefCell<Vec<u8>>>) {
    let sent = Rc::new(RefCell::new(Vec::new()));
    let wire = Logged {
        inner: net.wire_with(at, FlakyPolicy::perfect()),
        sent: Rc::clone(&sent),
        swallow,
    };
    (wire, sent)
}

fn identity(seed: [u8; 32]) -> Rc<Id> {
    Rc::new(Id::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation"))
}

fn fc(id: &Rc<Id>, wire: Logged, seed: [u8; 32]) -> FirstContact<Fx, Rc<Id>, Logged> {
    FirstContact::<Fx, Rc<Id>, Logged>::builder()
        .identity(Rc::clone(id))
        .wire(wire)
        .config(Config::new())
        .secret(Psk::from_bytes(SECRET))
        .context(CONTEXT)
        .rng_seed(seed)
}

// FX-8(6), FX-8(16): the check is called before an attempt's message 3 and
// never after it, so once message 3 is on the wire nothing can call it
// again. With the dial still waiting for message 4, nothing but the test
// holds what the check captured. Broken: a check dropped only when the dial
// ends (the count is 2 until then), which every test that looks after the
// dial's future has resolved accepts.
#[tokio::test(start_paused = true)]
async fn the_key_check_is_dropped_once_message_3_is_sent() {
    LocalSet::new()
        .run_until(async {
            let t0 = Instant::now();
            let net = Network::seeded(0x3D17);
            let id_r = identity([12; 32]);
            let id_i = identity([11; 32]);
            let (w_r, sent_r) = logged(&net, addr(2), vec![FX4]);
            let (w_i, sent_i) = logged(&net, addr(1), Vec::new());

            let captured = Rc::new(());
            let calls = Rc::new(Cell::new(0u32));
            let want = id_r.public_static().as_ref().to_vec();
            let check = {
                let (captured, calls) = (Rc::clone(&captured), Rc::clone(&calls));
                move |key: &MlKem768PublicKey| {
                    let _held = &captured;
                    calls.set(calls.get() + 1);
                    key.as_ref() == want.as_slice()
                }
            };

            let _listening = fc(&id_r, w_r, [14; 32])
                .listen(Duration::from_secs(60))
                .expect("listen starts");
            let dialling = tokio::task::spawn_local(
                fc(&id_i, w_i, [13; 32])
                    .dial_checked(addr(2), Duration::from_secs(30), check)
                    .expect("dial_checked starts"),
            );
            assert_eq!(Rc::strong_count(&captured), 2, "the dial holds its check");

            // The responder writes message 4 only on reading a message 3.
            while !sent_r.borrow().contains(&FX4) {
                assert!(t0.elapsed() < PATIENCE, "message 4 was never written");
                sleep(Duration::from_millis(1)).await;
            }
            assert!(sent_i.borrow().contains(&FX3), "message 3 was sent");
            assert!(!dialling.is_finished(), "the dial waits for message 4");
            assert_eq!(calls.get(), 1, "the check ran, once");
            assert_eq!(
                Rc::strong_count(&captured),
                1,
                "the key check is still held after message 3 was sent"
            );

            let outcome = timeout_at(t0 + PATIENCE, dialling)
                .await
                .expect("the dial ends")
                .expect("the dial's task");
            let err = match outcome {
                Ok(_) => panic!("no message 4 arrived: the dial must not connect"),
                Err(e) => e,
            };
            assert!(err.secret_spent(), "message 3 was sent: {err:?}");
            assert_eq!(Rc::strong_count(&captured), 1);
        })
        .await;
}
