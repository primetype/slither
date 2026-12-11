//! The post-quantum echo: `examples/echo.rs` on an ML-KEM suite. One
//! dialler, one answerer, one message sent and echoed back.
//!
//! Run it with `cargo run --example echo_kem`.
//!
//! Every step says what differs from the classical example. In short: the
//! suite is declared with `kem_channel!`, the identity is a
//! `SoftwareKemIdentity`, and the accept ladder has no `Proven` rung: the
//! answerer checks a *claim*, answers it, and gets a handle that resolves to
//! the `Connection` once the dialler has confirmed the session.
//!
//! The KEM-family names used here (`kem_channel!`, `SoftwareKemIdentity`,
//! `check_claim`, `answer` and the handle it returns) are provisional until
//! their API review.
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
// The same one line as the classical example: the handles, the traits, and
// the ciphers and hashes a suite declaration names.
use slither::prelude::*;
// The KEM identity is not in the prelude.
use slither::identity::SoftwareKemIdentity;

// 1. Declare one suite per module, with `kem_channel!` in place of
//    `channel!`. It takes the ML-KEM parameter set, the cipher and the hash;
//    the expansion names `::hiss`, so your crate depends on `hiss` itself.
//    To choose otherwise: `hiss::noise::MlKem768` for the smaller parameter
//    set; `kem_channel_psk!` for the pattern with a pre-shared key (then
//    dial with `connect_with(addr, key, psk)` and check with
//    `check_claim_with(psk)`); `ChaChaPoly` for the cipher; `Sha256`,
//    `Sha384`, `Blake2s` or `Blake2b` for the hash.
slither::kem_channel! {
    pub MySuite<hiss::noise::MlKem1024, AesGcm, Sha512>;
}

fn rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    ChaCha20Rng::from_seed(seed)
}

fn main() {
    // 2. block_on gives you the current-thread runtime plus the LocalSet
    //    the !Send driver needs, as in the classical example.
    block_on(async {
        // 3. Two identities: an ML-KEM static keypair each. On these suites
        //    a predictable generator costs authentication, not only
        //    confidentiality: seed it from the OS at every start.
        let dialler: SoftwareKemIdentity<MySuite> =
            SoftwareKemIdentity::generate(rng()).expect("generate dialler identity");
        let answerer: SoftwareKemIdentity<MySuite> =
            SoftwareKemIdentity::generate(rng()).expect("generate answerer identity");

        // 4. The answerer's public key (an ML-KEM encapsulation key, 1568
        //    bytes here) still crosses an out-of-band channel.
        let answerer_key = answerer.public_static().clone();
        println!("answerer public key: {} bytes", answerer_key.as_ref().len());

        // 5. Sockets and endpoints: unchanged.
        let dial_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind dial socket");
        let ans_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind ans socket");
        let answerer_addr = ans_sock.local_addr().expect("answerer addr");
        let dial_ep = Endpoint::builder()
            .identity(dialler)
            .wire(dial_sock)
            .config(Config::new())
            .build();
        let answer_ep = Endpoint::builder()
            .identity(answerer)
            .wire(ans_sock)
            .config(Config::new())
            .build();

        // 6. The accept ladder. accept() and read_identity() are unchanged;
        //    then the claim rung replaces authenticate() and Proven: nothing
        //    is proven before confirmation, so you may only refuse, and only
        //    on the claimed key (drop `checked` to refuse). answer() sends
        //    message 2 and returns a handle at once; the handle resolves to
        //    the Connection when the dialler's first record opens under the
        //    new keys and is fresh (a replay does not count). A
        //    server keeps accept() looping and spawns each handle. Keep
        //    the handle until it resolves: dropped while it waits, it
        //    cancels the session silently; dropped after confirmation, it
        //    closes the connection. If it resolves to
        //    Err(UnconfirmedError::NeverConfirmed), the dialler never
        //    confirmed: there is nothing to close, so do nothing.
        let answering = tokio::task::spawn_local(async move {
            let intro = answer_ep.accept().await.expect("answerer: got an intro");
            let claimed = intro.read_identity().await.expect("read_identity");
            let checked = claimed.check_claim().await.expect("check_claim");
            println!(
                "answerer: claimed static {} bytes (a claim, not a proof)",
                checked.claimed_static().as_ref().len()
            );
            let handle = checked.answer().await.expect("answer");
            let conn = handle.await.expect("confirmed by the dialler");
            let msg = conn.recv_message().await.expect("recv_message");
            println!("answerer received: {:?}", String::from_utf8_lossy(&msg));
            conn.send_message(&msg).await.expect("send_message (echo)");
            conn.close(slither::constants::NO_ERROR, b"done").await;
        });

        // 7. connect() is unchanged, but the Connecting future resolves one
        //    round trip later than on a classical suite: after message 2
        //    slither sends one PING that confirms the session to the
        //    answerer, and the dial resolves when the answerer's
        //    acknowledgement opens under the new keys.
        let conn = dial_ep
            .connect(answerer_addr, answerer_key)
            .expect("connect")
            .await
            .expect("handshake completed");
        conn.send_message(b"hello").await.expect("send_message");
        let reply = conn.recv_message().await.expect("recv_message");
        println!("dialler received: {:?}", String::from_utf8_lossy(&reply));
        conn.close(slither::constants::NO_ERROR, b"done").await;
        answering.await.expect("answering task join");
        println!("round trip complete");
    });
}
