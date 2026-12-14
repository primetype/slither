# slither

[![crates.io](https://img.shields.io/crates/v/slither.svg)](https://crates.io/crates/slither) [![docs.rs](https://docs.rs/slither/badge.svg)](https://docs.rs/slither) [![CI](https://github.com/primetype/slither/actions/workflows/check.yml/badge.svg)](https://github.com/primetype/slither/actions)

<img src="docs/courier-banner.svg" alt="Slither — encrypted UDP transport. Sealed datagrams, ordered streams, and connections that change address mid-journey." width="900">

**v0.5.0** | MSRV **1.97** (edition 2024) | `MIT OR Apache-2.0` |
`#![forbid(unsafe_code)]` | wire version 1, specified in
[`docs/spec/`](docs/spec/00-overview.md) | **not independently audited**
(see [`SECURITY.md`](SECURITY.md)).

slither is an encrypted, authenticated peer-to-peer transport over UDP.
A peer is identified by its public key: there are no certificates, no TLS
and no PKI. Two peers exchange reliable messages, ordered streams and
unreliable datagrams, over a classical handshake (Noise IK on P-256,
P-384, P-521, X25519 or X448) or a post-quantum one (ML-KEM-768 or
ML-KEM-1024).

## Why slither

- **A peer is its public key.** No certificate authority, no trust store.
- **You decide who gets in.** Your application sees the key a peer claims
  before the handshake finishes, and can refuse it cheaply.
- **Post-quantum suites**, with the parameters, cipher and hash you pick.
- **Connections roam**; nothing unauthenticated moves them.
- **Testable without a kernel**: the real protocol runs in memory on a
  paused clock.

## Install

```toml
[dependencies]
slither = "0.5.0"
# The suite macros expand to `::hiss::...`: your crate needs hiss too,
# on the same line as slither's.
hiss = "0.5.4"
tokio = { version = "1", features = ["rt", "net", "time", "sync", "macros"] }
rand_chacha = "0.10"   # the generator a software identity takes
getrandom = "0.4"      # to seed it from the operating system
```

No feature is on by default; `first-contact` adds the first-contact
profile. The driver is `!Send` and runs under
`block_on`, not `#[tokio::main]`: see
[the runtime model](docs/integrating.md#int-1).

## Quickstart

Two endpoints on loopback; one sends a message and the other echoes it.

```rust
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::prelude::*;

// One suite per module: Noise IK over P-256, ChaCha20-Poly1305, BLAKE2b.
slither::channel! {
    pub MySuite<P256, ChaChaPoly, Blake2b>;
}

fn rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    ChaCha20Rng::from_seed(seed)
}

fn main() {
    // A current-thread runtime plus the LocalSet the !Send driver needs.
    block_on(async {
        let dialler: SoftwareIdentity<MySuite> =
            SoftwareIdentity::generate(rng()).expect("identity");
        let answerer: SoftwareIdentity<MySuite> =
            SoftwareIdentity::generate(rng()).expect("identity");
        // A peer is its public key; in a real deployment it travels out of band.
        let answerer_key = *answerer.public_static();

        // A tokio UdpSocket is a Wire as it is.
        let dial_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let ans_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let answerer_addr = ans_sock.local_addr().expect("address");
        let dial_ep = Endpoint::builder().identity(dialler).wire(dial_sock).build();
        let answer_ep = Endpoint::builder().identity(answerer).wire(ans_sock).build();

        // Answer. A real server calls accept() in a loop for the endpoint's life.
        let answering = tokio::task::spawn_local(async move {
            let intro = answer_ep.accept().await.expect("intro");
            let claimed = intro.read_identity().await.expect("read_identity");
            // claimed.claimed_static() is the key to check; dropping `claimed` rejects.
            let proven = claimed.authenticate().await.expect("authenticate");
            let conn = proven.accept().await.expect("accept");
            let msg = conn.recv_message().await.expect("recv_message");
            conn.send_message(&msg).await.expect("send_message");
            conn.close(slither::constants::NO_ERROR, b"done").await;
        });

        // Dial. connect() returns at once; awaiting it runs the handshake.
        let conn = dial_ep
            .connect(answerer_addr, answerer_key)
            .expect("connect")
            .await
            .expect("handshake");
        conn.send_message(b"hello").await.expect("send_message");
        let reply = conn.recv_message().await.expect("recv_message");
        println!("echoed: {}", String::from_utf8_lossy(&reply));
        conn.close(slither::constants::NO_ERROR, b"done").await;
        answering.await.expect("join");
    });
}
```

The same program with comments is [`examples/echo.rs`](examples/echo.rs)
(`cargo run --example echo`). The accept ladder on a classical suite:

<picture>
  <!-- Absolute on purpose: crates.io rewrites a relative <img src> to the
       repository's raw URL but leaves <source srcset> untouched. -->
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/staged-accept-dark.svg">
  <img src="docs/staged-accept.svg" alt="the staged accept ladder" width="900">
</picture>

The post-quantum version: [quickstart](docs/quickstart.md#qs-8) and
[`examples/echo_kem.rs`](examples/echo_kem.rs).

## Choosing a handshake

| Family | Patterns | Choose it when |
|---|---|---|
| Classical (P-256, P-384, P-521, X25519, X448) | IK `channel!`, IKpsk1 `channel_psk!` | by default: one datagram each way |
| Post-quantum (ML-KEM-768, ML-KEM-1024) | pqIK `kem_channel!`, pqIKpsk1 `kem_channel_psk!` | traffic recorded today must resist a future quantum computer |
| First contact (ML-KEM-768, ML-KEM-1024), feature `first-contact` | pqXXpsk1 `first_contact_channel!` | two peers do not know each other's key yet, only a one-time secret |

The psk patterns also require a secret shared out of band. Both peers
declare the same suite. Trade-offs: [how it works](docs/how-it-works.md),
[security](docs/security.md#sec-2), [choosing a suite](docs/integrating.md#int-3).

**First contact** is a one-time post-quantum handshake for two peers that
share a fresh 32-byte secret and nothing else: the responder opens a
window of at most 120 s, the initiator dials its address with the secret,
and on success each side holds an ordinary connection and the other's
proven static key, for its ordinary KEM endpoint from then on. The
application carries the secret out of band, uses it once, and checks
whose key it learned (a session-identifier comparison, or on the
initiator a hash of the responder's key) before storing it. Guide:
[docs/first-contact.md](docs/first-contact.md); example:
[`examples/first_contact.rs`](examples/first_contact.rs)
(`cargo run --example first_contact --features first-contact`).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/architecture-dark.svg">
  <img src="docs/architecture.svg" alt="slither's architecture" width="900">
</picture>

- UDP datagrams of at most 1 200 B, never IP-fragmented.
- A WireGuard-shaped handshake on [hiss](https://crates.io/crates/hiss),
  with a mac1 gate that drops junk before any public-key work.
- QUIC-shaped frames inside: streams, messages, datagrams, flow control,
  RFC 9002 loss recovery, NewReno.
- Two state machines that never read a clock, driven by one task over a
  `Wire`. Details: [how it works](docs/how-it-works.md).

**NAT traversal, with a third party** ([details](docs/how-it-works.md#how-6)). A
third party both peers reach tells each the other's public address and static
key; both dial from the socket they used to reach it. The crossing handshakes
open both NAT mappings, the tie-break leaves one connection, and persistent
keepalive holds it open. This needs NATs that map a socket to one public address
and port for every destination; there is no discovery or relay.

## Performance

| Measurement (one core, release build) | Median |
|---|---|
| One stream over loopback, reference suite (MiB/s) | 99 |
| One stream over loopback, AES-GCM suite (MiB/s) | 152 |
| 64 B round trip, p50 (us) | 39.5 |
| Dial to first echoed byte, p50 (ms) | 1.01 |
| Handshake in memory, reference suite (ms per connection) | 3.5 |

These figures are indicative, taken on one machine doing other work; the
conditions, ranges and commands to reproduce them are in
[docs/performance.md](docs/performance.md).

## Status and limits

- Wire version 1, [specified](docs/spec/00-overview.md); not independently
  audited ([SECURITY.md](SECURITY.md)).
- No discovery and no relay: you supply reachable addresses.
- A message is at most 256 KiB, a datagram payload at most 1 169 B.
- Idle connections end after 25 s by default ([liveness](docs/integrating.md#int-5)).
- One connection per peer key. Messages (`send_message`, `recv_message`) and
  one-way streams (`open_uni`, `accept_uni`) must not share a connection;
  bidirectional streams may ([integrating](docs/integrating.md#int-6)).
- No pacing, ECN or path MTU discovery; NewReno only. What a dead connection
  had not delivered is lost.

## Documentation

- [docs/README.md](docs/README.md): map and reading paths
- [Quickstart](docs/quickstart.md), [integrating](docs/integrating.md),
  [first contact](docs/first-contact.md), [how it works](docs/how-it-works.md),
  [security](docs/security.md), [performance](docs/performance.md)
- [Specification](docs/spec/00-overview.md), [API on docs.rs](https://docs.rs/slither),
  [CHANGELOG.md](CHANGELOG.md)

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in the work by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.
