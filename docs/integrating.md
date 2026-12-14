# Integrating slither

What to decide and do before production. First steps:
[quickstart.md](quickstart.md). Defaults: [spec/14-constants.md](spec/14-constants.md).

<a id="int-1"></a>

## INT-1 · Runtime model

The driver is a single `!Send` task: run it on a current-thread tokio runtime
inside a `LocalSet` (`slither::prelude::block_on` does both). No handle crosses
a thread, so a non-`Send` hardware key can drive the handshake.
`Endpoint::builder()...build()` **panics outside a `LocalSet`** (so under
`#[tokio::main]`) and when `identity` or `wire` is unset. In a multi-threaded
application, give slither its own thread and runtime and bridge with channels.

<a id="int-2"></a>

## INT-2 · `accept()` is a loop for the endpoint's life

Call `accept()` in a loop for as long as the endpoint lives, **in both
roles**, and spawn the work for each `Intro` so one slow peer does not stall
it. Accepting once strands three cases the next `accept()` repairs: a **lost
message 2** (never retransmitted; the dialler retries with a fresh message 1
every 5 s until 90 s, and no error prompts it), a **restarted peer** (its
reconnection is an ordinary `Intro` that replaces your old connection only
when accepted, [INT-7](#int-7)), and a **simultaneous open**
([INT-8](#int-8)).

```rust
use slither::prelude::*;

async fn serve<I: Identity + 'static>(ep: Endpoint<I>)
where
    I::Suite: slither::packet::Handshake<Psk = ()>,
    slither::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    while let Some(intro) = ep.accept().await {
        tokio::task::spawn_local(async move {
            let Ok(claimed) = intro.read_identity().await else { return };
            let Ok(proven) = claimed.authenticate().await else { return };
            let Ok(conn) = proven.accept().await else { return };
            let _ = conn.recv_message().await;
        });
    }
}
```

On a KEM suite spawn the `Answering` handle too: awaited in the loop, a lost
or forged message 1 stalls it up to the unconfirmed lifetime (4 s). After a
lost message 2 it resolves to `UnconfirmedError::NeverConfirmed` once the
dialler's retry (from 1 s, up to 127 s) confirms.

<a id="int-3"></a>

## INT-3 · Choosing a suite

Both ends must declare the same curve, cipher, hash and pattern; a mismatch
fails closed, usually as a timed-out dial.

- **Curve.** `P256` is the reference; `P384`, `P521`, `X25519`, `X448` are
  offered. Each has its own handshake lengths, so endpoints on different
  curves drop each other's handshakes.
- **Cipher.** `ChaChaPoly` is the portable default; `AesGcm` suits hardware
  that carries it.
- **Hash.** `Blake2b`, `Blake2s`, `Sha256`, `Sha384`, `Sha512`; sizes do not
  change. `Sha384` is not a Noise hash (48-byte output) and interoperates only
  with an implementation making hiss's choices: use it only when a policy
  requires it.
- **Post-quantum.** `kem_channel!` over `MlKem768` or `MlKem1024`. The larger
  set sends more fragments: message 1 in 3 (768) or 5 (1024) datagrams,
  message 2 in 2 or 3. It needs a `SoftwareKemIdentity` or your own `Identity`.
- **Pre-shared key.** `channel_psk!` and `kem_channel_psk!` add a 32-byte
  random secret agreed out of band (`Psk::from_bytes`; never a password).
  Such a suite has no `connect`: dial with `connect_with(addr, key, psk)`,
  answer with `authenticate_with(psk)` (KEM: `check_claim_with(psk)`); it is
  a separate endpoint. A wrong PSK looks like an unreachable peer
  (`ConnectError::TimedOut`); the responder logs it ([INT-9](#int-9)).
- **First contact.** `first_contact_channel!` (pqXXpsk1, feature
  `first-contact`) over `MlKem768` or `MlKem1024`, for two peers that know
  no key of each other yet, only a one-time 32-byte secret. It runs on a
  separate endpoint, once per pair of peers, over the ML-KEM key of your
  `kem_channel!` suite: [first-contact.md](first-contact.md).

<a id="int-4"></a>

## INT-4 · Keys and identities

A peer is a public key; you decide out of band which keys to trust.
`SoftwareIdentity::<Suite>::generate(rng)` mints a key and keeps `rng` as the
source of every handshake ephemeral; `from_scalar(secret, rng)` loads a stored
one; `public_static()` is what a peer needs to dial you. **Seed the RNG from
the OS at every start**: on KEM suites a predictable generator costs
authentication.
`SoftwareKemIdentity` cannot re-import a key. For a hardware key implement
`slither::identity::Identity`: `open()` mints one synchronous provider and
private handle per handshake, with no `Send` bound.

<a id="int-5"></a>

## INT-5 · Liveness

A connection that has received no authenticated packet since it was installed
sends nothing and ends after the dead timeout (25 s) with
`ConnectionLost::TimedOut`: connecting ahead of need does not keep a path
warm. Once traffic has flowed in one direction the pair exchange keepalives
every 10 s and sustain themselves. For a **mutually idle** link that must stay
open (NAT binding, firewall timer) call `conn.set_persistent_keepalive(Some(d))`
on one side, with `d` in [1 s, dead timeout); anything outside is rejected. A
beacon does not defer death: unanswered, the connection still ends one dead
timeout after the last authenticated packet. For faster detection use
`Config::new().with_timing_profile(TimingProfile::try_new(keepalive, dead)?)`
(for example 2 s and 5 s); it is not negotiated, so peers must share it.

<a id="int-6"></a>

## INT-6 · Messages, streams, datagrams

Messages (`send_message`) are reliable, unordered, up to 262 144 B. Streams
(`open_bi`, `open_uni`, ...) are reliable, ordered, bounded by flow control
only. Datagrams (`send_datagram`) are unreliable, up to 1 169 B.

**Do not use `send_message`/`recv_message` together with `open_uni` or
`accept_uni` on one connection.** Messages are sugar over auto-managed one-way
streams and the wire has no marker between the two uses. While a
`recv_message()` call runs or waits, an incoming one-way stream not yet
taken by your code that fills its initial window without a final size is
reset with `MESSAGE_OVERFLOW` (0x06): its sender sees `WriteError::Reset(6)`
and the receiver logs a WARN on `slither::frames`. Bidirectional streams are safe beside messages.
`send_message` resolves when the payload entered send state (`acked()` for
delivery); a larger one is `MessageError::TooLarge`. `send_datagram` never
waits: both queues hold 64 and drop the oldest, so `Ok(())` promises only that
it was queued. Datagrams on the wire are at most 1 200 B.

<a id="int-7"></a>

## INT-7 · Reconnection and restart

One connection exists per peer static. **Reconnecting is `close()` then dial,
not `connect()` again**: `connect()` to a live static returns
`ConnectError::AlreadyConnected` and repairs nothing. Drop every handle: a
connection lives as long as any does.

```rust
use slither::prelude::*;

async fn reconnect<I: Identity>(
    endpoint: &Endpoint<I>,
    stale: Connection<I::Suite>,
    peer: slither::identity::PublicKeyOf<I>,
    addr: std::net::SocketAddr,
) -> Result<Connection<I::Suite>, slither::error::ConnectError>
where
    I::Suite: slither::packet::Handshake<Psk = ()>,
{
    stale.close(slither::constants::NO_ERROR, b"reconnecting").await;
    stale.closed().await;
    drop(stale); // the static is released when the state drops
    endpoint.connect(addr, peer)?.await
}
```

You see `ConnectionLost::Replaced` on a connection you **accepted**, when a
newer initiation from the same peer replaces it; `AcceptError::Stale` when the
initiation cannot replace a connection you **dialled** (the live one is
untouched); `AlreadyConnected` while a live connection or a kept session not
yet taken ([INT-8](#int-8)) holds the static.

<a id="int-8"></a>

## INT-8 · NAT and simultaneous open

slither provides no discovery and no relay. It can connect two peers behind
NATs with the help of a third party that tells each the other's public address
and static key: both dial each other from the socket they used to reach it, the
crossing handshakes open both NAT mappings, and the tie-break makes the
two dials one connection. This works through NATs that map a socket
to one address and port for every destination; symmetric NATs need another
path ([HOW-6](how-it-works.md#how-6)).

You must: use one endpoint and UDP socket for dialling and accepting; run
the accept loop on both sides ([INT-2](#int-2)); call `connect()` on both
sides at about the same time, within the dial window (90 s classical, about
127 s KEM), expecting the first message 1s to be dropped by the remote NAT;
and keep the mapping open ([INT-5](#int-5)). On a KEM suite a session kept
from a crossed dial can arrive through `accept()` as an `Intro` whose ladder
resolves at once: take it, or drop it to close the connection. Untaken
15 s after its confirmation, it is closed the same way; until then
`connect()` to that peer answers `AlreadyConnected`.

<a id="int-9"></a>

## INT-9 · Errors and trace targets

**Do not punish on evidence
a third party can manufacture.** A claimed static is unproven (anyone can
claim any key); the source address and `Intro::sender_index()` are cheaper to
abuse; `AuthError::Replay`, though delivered after the static is proven, only
says the initiation is not fresh: a captured one lets anyone produce it
against an innocent peer.

slither emits `tracing` events on exactly five targets: `slither::policy`,
`::replay`, `::frames`, `::roam` and `::io`. The pre-AEAD gate drops silently
and emits nothing. On a PSK suite, a responder given a PSK for a static that
cannot open its message 1 logs one WARN on `slither::policy` with
`event = "psk_tag_failure"` and fields `route`, `src`, `claimed`: the only
sign of a PSK mismatch. A first-contact endpoint logs its own two events
on `slither::policy` and `slither::io` ([FXG-9](first-contact.md#fxg-9)).

<a id="int-10"></a>

## INT-10 · Testing with `test-util`

With the `test-util` feature, `slither::testutil` runs the whole protocol
without a kernel: `Network` (in-memory, deterministic under
`Network::seeded(seed)`), `FlakyWire` (a `Wire` on it), `FlakyPolicy` (loss,
delay, duplication, send failure) and `Capture` (tracing events by target),
with every timer on tokio's paused clock. Never assert a `SessionId` against
a fixed value: it covers a timestamp from the real clock unless you set one
with `Config::with_clock`.

Build each endpoint with `net.wire(addr)` (or `net.wire_with(addr,
FlakyPolicy::drop_first(2))`) as its wire, inside a `LocalSet`, under
`#[tokio::test(start_paused = true)]`; everything else is as in production.

<a id="int-11"></a>

## INT-11 · Feature flags

Nothing is on by default. `test-util` adds `slither::testutil` ([INT-10](#int-10)); `sink` adds
`Stream` / `Sink` adapters; `codec` adds `tokio_util::codec` support and
implies `sink`; `tower` adds `tower::Service` shapes, one bidirectional
stream per call; `first-contact` adds `slither::first_contact`, pairing
two peers that share only a one-time secret
([first-contact.md](first-contact.md)).

`AsyncRead`/`AsyncWrite` on stream handles are always on (`slither::compat`).
`Config` carries the other knobs (queues, message-1 rate limit, windows,
epoch size, liveness, clock).
