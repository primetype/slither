# Quickstart

Two endpoints exchanging a message, classical then ML-KEM. Code from
`examples/echo.rs`, `examples/echo_kem.rs` and the crate docs. Production
obligations: [integrating.md](integrating.md).

<a id="qs-1"></a>

## QS-1 · Install

```toml
[dependencies]
slither = "0.6.0"
hiss = "0.5.4"        # the suite macros expand to ::hiss paths: depend on it directly
tokio = { version = "1", features = ["rt", "net", "time", "sync", "macros"] }
rand_chacha = "0.10"  # identities take an RNG you own
getrandom = "0.4"     # ...and something to seed it from
```

Features: [INT-11](integrating.md#int-11). `rand_core` must be hiss's 0.10
line. MSRV 1.97. Seed the RNG from the OS:

```rust
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

fn rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    ChaCha20Rng::from_seed(seed)
}
```

<a id="qs-2"></a>

## QS-2 · The runtime

The driver is `!Send`: it needs a current-thread runtime and a `LocalSet`.
`slither::prelude::block_on(future)` builds both; an endpoint built outside
a `LocalSet` panics ([INT-1](integrating.md#int-1)).

<a id="qs-3"></a>

## QS-3 · Declare a suite

A suite fixes the pattern, curve (or ML-KEM set), cipher and hash; slither
declares none for you. One per module, as `channel! { pub Name<Curve, Cipher, Hash>; }`:
`channel!` is IK, `channel_psk!` IKpsk1, `kem_channel!` pqIK and
`kem_channel_psk!` pqIKpsk1. A fifth, `first_contact_channel!`
(pqXXpsk1, feature `first-contact`), pairs two peers that know no key of
each other yet ([first-contact.md](first-contact.md)). Both ends declare
the same suite ([INT-3](integrating.md#int-3)). The code below assumes
`use slither::prelude::*;` and
`slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }`.

<a id="qs-4"></a>

## QS-4 · Listen

A `UdpSocket` is a `Wire`. Answering is a ladder: read the claimed
identity, let the peer prove it, accept. Run with `block_on(listen())`.

```rust
async fn listen() -> Result<(), Box<dyn std::error::Error>> {
    let me: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(rng())?;
    let _key = me.public_static();                   // the dialler needs it, out of band
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:51820").await?;
    let ep = Endpoint::builder().identity(me).wire(sock).build();
    while let Some(intro) = ep.accept().await {      // a loop: see INT-2
        let claimed = intro.read_identity().await?;  // 1 DH: still a claim
        let conn = claimed.authenticate().await?.accept().await?; // proven, connected
        println!("got: {:?}", conn.recv_message().await?);
    }
    Ok(())
}
```

`accept()` must loop, and a real server spawns the per-`Intro` work
([INT-2](integrating.md#int-2)).

<a id="qs-5"></a>

## QS-5 · Dial

The listener's key reaches you out of band. `connect()` spends no DH;
awaiting the `Connecting` runs the handshake. One endpoint can dial and
accept on one socket.

```rust
async fn dial(
    peer_key: slither::identity::PublicKeyOf<SoftwareIdentity<MySuite>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let me: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(rng())?;
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let ep = Endpoint::builder().identity(me).wire(sock).build();
    let conn = ep.connect("203.0.113.7:51820".parse()?, peer_key)?.await?;
    conn.send_message(b"hello").await?;
    conn.acked().await?;
    conn.close(slither::constants::NO_ERROR, b"done").await;
    Ok(())
}
```

<a id="qs-6"></a>

## QS-6 · Send and receive

Messages: reliable, unordered, up to 262 144 B. Streams: reliable, ordered.
Datagrams: unreliable, up to 1 169 B. Messages and one-way streams
(`open_uni`, `accept_uni`) must not share a connection; the sample's
bidirectional stream is safe ([INT-6](integrating.md#int-6)).

```rust
async fn traffic(conn: &Connection<MySuite>) -> Result<(), Box<dyn std::error::Error>> {
    conn.send_message(b"hello").await?;                 // message
    let _reply: Vec<u8> = conn.recv_message().await?;
    let (mut send, mut recv) = conn.open_bi().await?.split();   // stream
    let _n = send.write(b"ping").await?;   // may accept less than all of it
    send.finish().await?;                  // FIN
    let mut buf = [0u8; 1024];
    while recv.read(&mut buf).await?.is_some() {}
    conn.send_datagram(b"tick")?;                       // datagram
    let _d: Vec<u8> = conn.recv_datagram().await?;
    Ok(())
}
```

<a id="qs-7"></a>

## QS-7 · Close and delivery

`send_message` resolves once the payload is in send state; `acked()` waits
for the peer. `close(code, reason)` seals a CLOSE; `closed()` resolves
with the reason when it ends. Dropping its last handle closes it with
`NO_ERROR` (silently if also the endpoint's last). Undelivered data is lost.

<a id="qs-8"></a>

## QS-8 · Post-quantum

Dial as in [QS-5](#qs-5); it resolves a round trip later. Else: the suite
is `kem_channel!` or `kem_channel_psk!` ([QS-3](#qs-3)); the identity is a
`SoftwareKemIdentity` (not in the prelude) whose generator also supplies
every handshake's coins, so seed it from the OS at every start; and the
ladder has no `Proven` rung. `check_claim()` gives a `CheckedClaim` to drop
(refuse) or `answer()`, which sends message 2 and returns an `Answering`
handle resolving to the `Connection` when the dialler confirms, or to
`UnconfirmedError::NeverConfirmed`. Spawn each handle; keep accepting.

```rust
use slither::{identity::SoftwareKemIdentity, prelude::*};

slither::kem_channel! { pub PqSuite<MlKem768, AesGcm, Sha512>; }
async fn listen_pq(ep: Endpoint<SoftwareKemIdentity<PqSuite>>) -> Result<(), Box<dyn std::error::Error>> {
    // Built as in QS-4, from `SoftwareKemIdentity::<PqSuite>::generate(rng())`.
    while let Some(intro) = ep.accept().await {
        let claimed = intro.read_identity().await?;   // a claim: nothing proven yet
        let checked = claimed.check_claim().await?;   // drop `checked` to refuse
        let answering = checked.answer().await?;       // message 2 is sent
        tokio::task::spawn_local(async move {
            if let Ok(conn) = answering.await {        // the dialler confirmed
                let _ = conn.recv_message().await;
            }
        });
    }
    Ok(())
}
```

Peers that know no key of each other yet, only a shared one-time secret,
meet first through [first-contact.md](first-contact.md).

<a id="qs-9"></a>

## QS-9 · Run the examples

In a checkout: `cargo run --example echo` (P-256), `cargo run --example
echo_kem` (ML-KEM-1024); two endpoints on UDP loopback.

<a id="qs-10"></a>

## QS-10 · Next steps

[integrating.md](integrating.md), [how-it-works.md](how-it-works.md),
[security.md](security.md), [docs.rs](https://docs.rs/slither).
