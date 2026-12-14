//! First contact: two peers that know nothing of each other but a fresh
//! secret exchange static keys, then meet again on their ordinary KEM
//! endpoints.
//!
//! Run it with `cargo run --example first_contact --features first-contact`.
//!
//! Both roles run here, on localhost, in one `LocalSet`. Each side holds
//! ONE identity, in an `Rc`, shared by its ordinary KEM endpoint and its
//! first-contact endpoint: the same static key serves both.
//!
//! 1. The responder draws a secret, opens a first-contact window and
//!    listens. The secret, the window's address, the context and a hash of
//!    the responder's static key travel to the initiator out of band (here:
//!    variables).
//! 2. The initiator dials with `dial_checked`: before it sends message 3,
//!    its check compares the hash that travelled with the key the responder
//!    claims. Both sides print the session identifier: the key check does
//!    not protect the responder, so in a real application the responder's
//!    user still compares the identifier with the initiator's, out of band,
//!    before trusting the key the handshake delivered
//!    (docs/first-contact.md, FXG-5 and FXG-7).
//! 3. The initiator then dials the responder's ordinary endpoint with the
//!    key it learned, and one message is echoed.
use std::rc::Rc;
use std::time::Duration;

use hiss::noise::Hash as _;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::first_contact::FirstContact;
use slither::identity::SoftwareKemIdentity;
use slither::prelude::*;

// The ordinary KEM suite and the first-contact suite, on the same ML-KEM
// parameter set: that is what lets one static key serve both. One suite
// declaration per module.
mod pq {
    slither::kem_channel! {
        pub Pq<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx {
    slither::first_contact_channel! {
        pub Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}

type MyIdentity = SoftwareKemIdentity<pq::Pq>;

fn rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    ChaCha20Rng::from_seed(seed)
}

/// 32 bytes of BLAKE2b-512 over a static key's encoding: what the responder
/// carries with the secret, and what the initiator's key check recomputes.
fn key_hash(encoding: &[u8]) -> [u8; 32] {
    let digest = Blake2b::hash(encoding);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

async fn socket() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a localhost socket")
}

fn main() {
    block_on(async {
        // Each side: one identity, shared through an `Rc`.
        let responder_id = Rc::new(MyIdentity::generate(rng()).expect("responder identity"));
        let initiator_id = Rc::new(MyIdentity::generate(rng()).expect("initiator identity"));

        // The responder's ordinary endpoint, serving the same key.
        let responder_sock = socket().await;
        let responder_addr = responder_sock.local_addr().expect("address");
        let responder_ep = Endpoint::builder()
            .identity(Rc::clone(&responder_id))
            .wire(responder_sock)
            .build();

        // 1. The responder: a fresh secret, a context, a window.
        let secret = Psk::generate(rng());
        let secret_bytes = *secret.as_bytes(); // carried out of band
        let carried_hash = key_hash(responder_id.public_static().as_ref()); // carried too
        let context = b"slither first-contact example v1";
        let window_sock = socket().await;
        let window_addr = window_sock.local_addr().expect("address");
        let listening = FirstContact::<fx::Fx, _, _>::builder()
            .identity(Rc::clone(&responder_id))
            .wire(window_sock)
            .secret(secret)
            .context(context)
            .listen(Duration::from_secs(60))
            .expect("listen");

        // 2. The initiator, holding what travelled out of band.
        let dialling = FirstContact::<fx::Fx, _, _>::builder()
            .identity(Rc::clone(&initiator_id))
            .wire(socket().await)
            .secret(Psk::from_bytes(secret_bytes))
            .context(context)
            .dial_checked(window_addr, Duration::from_secs(30), move |claimed| {
                // Runs when message 2 is read, before message 3 is written.
                key_hash(claimed.as_ref()) == carried_hash
            })
            .expect("dial");

        let (listened, dialled) = tokio::join!(listening, dialling);
        let at_responder = listened.expect("the responder's window connected");
        let at_initiator = dialled.expect("the initiator's dial connected");
        println!("responder: session {}", at_responder.session_id());
        println!("initiator: session {}", at_initiator.session_id());
        // Each side now holds the other's proven static key.
        let initiator_key = at_responder.remote_static();
        let responder_key = at_initiator.remote_static();
        // The first-contact connections have done their work: dropping them
        // closes them.
        drop(at_responder);
        drop(at_initiator);

        // 3. From now on the two meet on their ordinary endpoints. The
        //    responder accepts, and insists on the key it learned.
        let answering = tokio::task::spawn_local(async move {
            let intro = responder_ep.accept().await.expect("an intro");
            let claimed = intro.read_identity().await.expect("read_identity");
            let checked = claimed.check_claim().await.expect("check_claim");
            assert_eq!(
                checked.claimed_static().as_ref(),
                initiator_key.as_ref(),
                "the key learned at first contact"
            );
            let conn = checked
                .answer()
                .await
                .expect("answer")
                .await
                .expect("confirmed");
            let msg = conn.recv_message().await.expect("recv_message");
            conn.send_message(&msg).await.expect("echo");
            conn.closed().await;
        });

        let initiator_ep = Endpoint::builder()
            .identity(Rc::clone(&initiator_id))
            .wire(socket().await)
            .build();
        let conn = initiator_ep
            .connect(responder_addr, responder_key)
            .expect("connect")
            .await
            .expect("the ordinary KEM handshake");
        conn.send_message(b"hello again").await.expect("send");
        let reply = conn.recv_message().await.expect("reply");
        println!("initiator: echoed {:?}", String::from_utf8_lossy(&reply));
        conn.close(slither::constants::NO_ERROR, b"done").await;
        answering.await.expect("the responder's task");
    });
}
