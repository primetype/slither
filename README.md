# slither

[![crates.io](https://img.shields.io/crates/v/slither.svg)](https://crates.io/crates/slither) [![docs.rs](https://docs.rs/slither/badge.svg)](https://docs.rs/slither) [![CI](https://github.com/primetype/slither/actions/workflows/check.yml/badge.svg)](https://github.com/primetype/slither/actions)

<img src="docs/courier-banner.svg" alt="Slither — encrypted UDP transport. Sealed datagrams, ordered streams, and connections that change address mid-journey." width="900">

**v0.4.0** · MSRV **1.97** (edition 2024) · `MIT OR Apache-2.0` ·
`#![forbid(unsafe_code)]` · wire **ratified and frozen** ([`SPEC.md`](SPEC.md))
· 1 100+ tests · Linux and macOS in CI · **not independently audited** —
see [`SECURITY.md`](SECURITY.md).

Two peers exchange encrypted, reliable, unordered messages over UDP — plus
streams and unreliable datagrams — authenticated by raw public keys. No
certificates, no TLS, no PKI.

## Why slither

- **A peer is its public key.** No CA, no trust store, no certificate plumbing.
- **A staged accept ladder** — your application inspects a *claimed* identity
  and authorises it **before** the second Diffie-Hellman is spent (on a
  post-quantum suite, before it answers); dropping the handle is the silent
  reject.
- **Post-quantum suites, your choice of parameters** — pqIK and pqIKpsk1 over
  ML-KEM-768 or ML-KEM-1024, with the cipher and hash you pick.
- **Connections roam** — an authenticated packet from a new address moves the
  session there; nothing unauthenticated ever does.
- **Drivable without a kernel** — two pure state machines behind one `Wire`
  trait, so your tests run the real protocol in memory on a paused clock.

## When not to use it

- Need **NAT traversal or relay fallback**? Use [iroh](https://crates.io/crates/iroh).
- Have **certificates**, want mainstream QUIC? Use [quinn](https://crates.io/crates/quinn).
- Want the **Noise handshake alone**, no transport? Use [hiss](https://crates.io/crates/hiss) — it is what slither is built on.

## Install

```toml
[dependencies]
slither = "0.5"
# `slither::channel!` and `slither::kem_channel!` expand to `::hiss::…`, so
# your crate needs hiss too, on the same minor line.
hiss = "0.5.4"
# slither's driver runs on YOUR runtime; these are the features it uses.
tokio = { version = "1", features = ["rt", "net", "time", "sync", "macros"] }
rand_chacha = "0.10"   # only for `SoftwareIdentity` / `SoftwareKemIdentity` — they take an RNG you own
getrandom = "0.4"      # …and something to seed it from
```

**Nothing is on by default**; `test-util`, `sink`, `codec` and `tower` are
opt-in, and the table is on [docs.rs](https://docs.rs/slither). **`rand_core`
must be the 0.10 line hiss names** (`hiss::rand_core` re-exports it): two
majors in one graph give an unsatisfiable `CryptoRng` bound, not a version error.

## Requirements

**slither's driver is `!Send`.** It runs with `tokio::task::spawn_local` on a
**current-thread** runtime inside a **`LocalSet`**, and no handle crosses a
thread. `slither::prelude::block_on` is the one line that pays that tax.

If your application uses `#[tokio::main]` — the multi-threaded runtime —
`Endpoint::builder()…build()` **panics at runtime**; run slither on its own
current-thread runtime and bridge with channels. This is deliberate: it lets a
hardware-backed static key — an iOS Secure Enclave `SecKey`, not `Send` —
drive the handshake.

## Quickstart

```rust
use slither::prelude::*;                        // 0. the golden path, one line
slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }   // 1. one suite
block_on(async {                                // 2. current-thread + LocalSet
    let me: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(rng())?;
    let my_key = me.public_static().clone();    // 3. hand this to the peer
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?; // it's a `Wire`
    let ep = Endpoint::builder().identity(me).wire(sock).build();
    let conn = ep.connect(peer_addr, peer_key)?.await?;          // 4. dial …
    conn.send_message(b"hello").await?;
    // … or answer: accept() -> read_identity() -> authenticate() -> accept()
});
```

<picture>
  <!-- Absolute on purpose: crates.io rewrites relative <img src> to the
       repo's raw URL but leaves <source srcset> untouched, so a relative
       path here 404s on the crate page in dark mode (v0.2.0 shipped that). -->
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/staged-accept-dark.svg">
  <img src="docs/staged-accept.svg" alt="the staged accept ladder" width="900">
</picture>

**The full worked example is [`examples/echo.rs`](examples/echo.rs)** — two
endpoints on UDP loopback, one message, clean close (`cargo run --example
echo`). It is compiled by every `cargo test` run.

## Post-quantum suites (ML-KEM)

A post-quantum suite is declared the same way, with `kem_channel!` (pqIK) or
`kem_channel_psk!` (pqIKpsk1). slither declares no suite for you: the ML-KEM
parameter set, the cipher and the hash are yours.

```rust
use slither::prelude::*;
use slither::identity::SoftwareKemIdentity;     // not in the prelude
slither::kem_channel! { pub PqSuite<hiss::noise::MlKem1024, AesGcm, Sha512>; }
// hiss::noise::MlKem768 for the smaller set; kem_channel_psk! for pqIKpsk1;
// ChaChaPoly; Sha256, Sha384, Blake2s or Blake2b.
let me = SoftwareKemIdentity::<PqSuite>::generate(rng())?;  // seed from the OS
// Dial exactly as before: ep.connect(addr, peer_key)?.await?
// Answer: accept() -> read_identity() -> check_claim() -> answer()
//         -> the handle resolves to the Connection when the dialler confirms
```

What differs from a classical suite:

- **No `Proven` rung.** Nothing is proven before the dialler confirms the
  session, so the answerer may only refuse on the *claimed* key (drop the
  checked claim) or answer it. `answer()` returns a handle that resolves to
  the `Connection` once the dialler's first record opens under the new keys,
  or to a never-confirmed error; a server spawns each handle and keeps
  accepting.
- **The dial resolves one round trip later**, when the answerer acknowledges
  the confirmation.
- **The handshake travels in fragments**: message 1 in 3 (ML-KEM-768) or 5
  (ML-KEM-1024) datagrams, message 2 in 2 or 3, every one ≤ 1 200 B.
- **The identity's generator also supplies every handshake's coins**, so on
  these suites a predictable generator costs authentication, not only
  confidentiality: seed it from the operating system at every start.

**The full worked example is [`examples/echo_kem.rs`](examples/echo_kem.rs)**
(`cargo run --example echo_kem`). The KEM-family names (`kem_channel!`,
`SoftwareKemIdentity`, `check_claim`, `answer` and its handle) are provisional
until their API review.

## Limits

- **No NAT traversal, no relays.** You supply reachable addresses.
  `set_persistent_keepalive` holds a NAT binding open; it does not punch one.
- **A reliable message is at most 262 144 B** (256 KiB); an unreliable datagram
  payload at most **1 169 B**. Every wire datagram is **≤ 1 200 B**, never
  IP-fragmented; a post-quantum handshake message is carried in several
  datagrams of its own.
- **On a post-quantum suite, a session kept from a crossed simultaneous dial
  can arrive through `accept()`, not your dial.** When your dial and the
  peer's initiation cross and the session kept is the peer's, confirming after
  your dial has ended, it is offered as an ordinary `Intro` whose ladder
  resolves at once. Dropping it, or anything along its ladder, closes the
  connection; untaken, it is closed 15 s after its confirmation (a provisional
  lifetime). Meanwhile `connect()` to that peer answers
  `ConnectError::AlreadyConnected` (see [`CHANGELOG.md`](CHANGELOG.md)).
- **A connection carrying no traffic dies in 25 s by default, in silence.**
  Connecting ahead of need does not keep a path warm. Applications may choose
  a validated endpoint-wide liveness profile, but the values are not
  negotiated: peers relying on a custom profile must share it out of band.
- **One session per peer static** — reconnecting is `close()` then dial; and
  **messages and streams do not mix on one connection**.
- **Reliability lives inside a connection**; what a dead connection had not
  delivered is lost. No pacing, no ECN, no PMTUD; NewReno only.

Each is stated in full, at its call site, under **Before you integrate** on
[docs.rs](https://docs.rs/slither).

### Liveness profiles

The v1 10 s passive keepalive and 25 s dead-peer timeout remain the exact
defaults. An application that needs faster failure detection can opt in to a
coherent pair:

```rust
use std::time::Duration;
use slither::config::{Config, TimingProfile};

let timing = TimingProfile::try_new(
    Duration::from_secs(2),
    Duration::from_secs(5),
)
.expect("the pair preserves the required one-loss margin");
let config = Config::new().with_timing_profile(timing);
```

This changes local established-session liveness only. It changes no wire byte
and does not shorten handshake give-up; cancel a `Connecting` future when the
application wants a shorter dial deadline. Persistent keepalive remains a
per-connection setting whose exclusive ceiling follows the effective dead
timeout.

All timer arithmetic is checked. If a deliberately extreme duration would
place a logical deadline beyond the platform monotonic clock's representable
horizon, slither retains the state but announces no invented earlier timeout;
ordinary/default deadlines are unchanged.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/primetype/slither/raw/HEAD/docs/architecture-dark.svg">
  <img src="docs/architecture.svg" alt="slither's architecture" width="900">
</picture>

slither borrows WireGuard's homework — a keyed-BLAKE2b mac1 DoS gate,
fresh-ephemeral handshake retransmission, an RFC 6479 replay window, roaming,
keepalive/liveness timers, and a counter-driven key ratchet — over
[`hiss`](https://crates.io/crates/hiss)'s Noise **IK** (**P-256 /
ChaCha20-Poly1305 / BLAKE2b** by reference; an **AES-256-GCM** sibling suite
is offered where the hardware carries it — 1.63× measured on Apple Silicon;
other suites declare the same way, over P-384, P-521, X25519 or X448 and any
of hiss's hashes — BLAKE2s, SHA-256, SHA-512, or SHA-384, which is outside
the Noise specification and interoperates only with hiss's choices; and the
post-quantum **pqIK** / **pqIKpsk1** over **ML-KEM-768** or **ML-KEM-1024**
with either cipher and any of those hashes; no RustCrypto crates). Inside the
sealed packets
rides a QUIC-shaped frame layer: streams, messages, datagrams, RFC 9002 loss
recovery and NewReno.

## Testability

The socket sits behind a small `Wire` trait, so the suite runs two endpoints
over an in-memory `FlakyWire` (loss, reorder, duplication, delay, partition,
send failure) on tokio's **paused clock** — the 5 s / 10 s / 25 s / 90 s timers
resolve in virtual time. Enable `test-util` to do the same in your own tests.

## Status

The wire is **ratified and frozen** (2026/08/14): every constant, header
layout, frame type and timer lives in [`SPEC.md`](SPEC.md), and the code
follows the spec, never the reverse. The post-quantum family's packet types
and fragment layout (§3.6) were added later without moving an existing
byte; the rest of its spec text is still being reviewed — see
[`CHANGELOG.md`](CHANGELOG.md). An
**independent crate**: zero `bubble-*` deps, everything from crates.io.

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in the work by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.
