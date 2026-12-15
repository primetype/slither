# The slither browser demo

slither's landing page, with the protocol running in it: two slither
endpoints, compiled to WebAssembly, handshaking and talking to each other
inside a browser tab, on the classical handshake or the post-quantum one.
The library compiles for `wasm32-wasip1`, `test-util`'s in-memory
`Network`/`FlakyWire` fabric included, and that is what makes this
possible.

**Nothing here is part of the published crate.** `/demo` is not in
slither's `include` list, the runner is not a workspace member, and no release gate runs
against it.

## What is real, and what is not

Real: both handshake families, the packet layer, the replay window, the
retransmission schedules, the frame layer, roaming and path validation,
the timers, both state machines, the shell driver. All of it is the crate,
unmodified. The two suites are declared the way an application declares
them:

- **classical**: `testutil`'s reference suite, Noise IK on P-256 with
  ChaCha20-Poly1305 and BLAKE2b, through its counting identity;
- **mlkem768**: `kem_channel! { pub PqSuite<MlKem768, ChaChaPoly, Blake2b>; }`
  (`runner/src/family.rs`), through a small identity that wraps
  `SoftwareKemIdentity` and counts encapsulations and decapsulations using
  hiss's public provider traits only.

Not real: the network. A browser tab has no UDP socket. The two endpoints
exchange datagrams through `slither::testutil::Network`, the same
kernel-free fabric every slither flow test rides
([docs/how-it-works.md](../docs/how-it-works.md), HOW-9), so this is less
a workaround than a demonstration of the testability claim. Loss,
duplication, delay, the partition, the crossed dial's NATs and the
roaming peer's new address are a simulator behind the crate's public
`Wire` trait (`runner/src/wire.rs`; read its module doc before changing
how fates are decided). Each datagram's fate is decided when it is sent.

Timers run on tokio's **paused clock**, so protocol time is virtual: a
25-second liveness timeout resolves in about five milliseconds of wall
time. Every `t_us` in the event stream is virtual microseconds. The page
says so; keep it saying so.

## The scenarios

Every scenario runs on either family (`--family classical|mlkem768`).

| Scenario | What it shows |
|---|---|
| `clean` | dial, handshake, one message each way, close; the responder's accept ladder rung by rung |
| `lossy` | the dialler's new attempts (about every 5 s classical; 1, 2, 4 … s on ML-KEM) and, on ML-KEM, the confirmation resent 250 ms after it is lost |
| `duplicate` | duplicated datagrams rejected by the replay window (and, on ML-KEM, repeated fragments ignored during reassembly) |
| `partition` | both paths blackholed; the connection dies on the 25 s liveness bound |
| `crossed` | both peers behind a filtering NAT dial each other at the same instant, as after an introduction by a third party; the tie-break leaves one connection on each side, the same session |
| `roaming` | the responder's address changes mid-conversation; it speaks first, the dialler re-homes and validates the new path, traffic carries on |

The crossed dial has no third party in it: it starts where an
introducer's job ends, with each side knowing the other's address and key.
The NATs only filter (a datagram from an address the receiver has not sent
to is dropped); they do not rewrite addresses.

What the timeline labels comes from the run. A handshake datagram is named
from its type byte; a fragment's index is the last byte of its header.
A Data packet sent by a side whose ML-KEM dial is in flight, before it has
received any Data packet, is labelled `confirm`: until its dial is
established a dialler sends nothing else under the new keys
([docs/spec/05-handshake-kem.md](../docs/spec/05-handshake-kem.md), HK-4).

## Layout

```
demo/
  runner/                     a wasm32-wasip1 command binary, its own crate
    src/main.rs               argv in, JSON lines out, one scenario per run
    src/family.rs             the two handshake families and their ladders
    src/sim.rs                two endpoints, the accept loop, the crossed dial
    src/scenarios.rs          the six scenarios
    src/wire.rs               ObservedWire, the fault injector that reports
    src/trace.rs              slither's five trace targets → timeline events
    src/log.rs                the event log and its JSON
  web/                        framework-free static page
    index.html  style.css  app.js
    worker.js                 the Web Worker; block_on must not run on the UI thread
    wasm-run.js               the one place that starts the wasm
    vendor/browser_wasi_shim/ vendored, pinned, with licences — see PROVENANCE.md
  verify/                     what can be checked without a browser
  assets/                     the social card's source (og.html, render-og.sh)
  build.sh                    assembles _site/
```

## Build and run locally

```sh
rustup target add wasm32-wasip1
./demo/build.sh
python3 -m http.server -d demo/_site 8000   # then open http://localhost:8000
```

A plain `file://` open will not work: ES modules and `WebAssembly` both
need an HTTP origin.

## Verify

```sh
(cd demo/runner && cargo test)        # the runner's own units
node demo/verify/check-web.mjs        # modules parse; nothing reaches a CDN; doc links exist
node demo/verify/run-vendored-shim.mjs # every scenario on both families, through the vendored shim
node demo/verify/render-smoke.mjs     # app.js driven for real against a stub DOM
node demo/verify/run-node-wasi.mjs -- --scenario lossy --family mlkem768 --loss 0.25 --seed 136
```

`.github/workflows/pages.yml` runs the first four before it deploys.
`run-vendored-shim.mjs` checks each scenario's story against its trace,
not only that it ends: for example that a crossed dial leaves exactly one
connection on each side and one session, and that after a roam slither
re-homes to the new address and traffic continues both ways.

## The runner's interface

```
slither-demo [--scenario clean|lossy|duplicate|partition|crossed|roaming]
             [--family classical|mlkem768]
             [--seed N] [--loss 0..1] [--duplicate 0..1]
             [--delay-ms N] [--jitter-ms N] [--message TEXT]
```

One JSON object per line on stdout, each with a monotonic `seq` and a
virtual `t_us`; the last is always `end`. The kinds:

| Kind | Fields |
|---|---|
| `run` | `scenario`, `family`, `seed`, `loss`, `duplicate`, `delay_us`, `jitter_us`, `message` |
| `topology` | `a`, `b` (addresses) |
| `stage` | `side`, `stage`, `ops` (`{a, b}`: DH operations, or KEM encapsulations plus decapsulations), optional `route`, `error`, `source`, `sender_index` |
| `tx` | `pkt`, `copy`, `from`, `to`, `src`, `dst`, `len`, `type` (`init`, `resp`, `init_frag`, `resp_frag`, `confirm`, `data`, `malformed`), optional `frag`, `fate` (`delivered`, `lost`, `blackholed`, `filtered`, `unrouted`), `arrive_us` when delivered |
| `trace` | `target`, `level`, `message`, `fields` |
| `app` | `side`, `op`, and `bytes`, `text` or `code`, `reason` |
| `keys` | `a`, `b` (key prefixes), `smaller` (crossed dial) |
| `roles` | `connections`, `same_session`, `initiator`, `smaller`, `route_a`, `route_b` (crossed dial) |
| `moved`, `peer_addr` | the roaming peer's old and new address, and where the other side now sends |
| `fault`, `note`, `lost` | the simulator's interventions, commentary, a connection's end |
| `end` | `ok`, `error`, `wall_us`, `sent`, `delivered`, `lost`, `duplicated`, `blackholed`, `dropped` |

Everything is a function of the arguments: the network's fault draws,
both endpoints' RNGs and both static keys derive from `--seed`, so the
same arguments produce the same run on any machine.

## If you change the runner

The page reads specific field names off specific event kinds
(`app.js`'s `describe`, `draw` and `syncPanels`). `run-vendored-shim.mjs`
asserts the ones the animation cannot do without, but it cannot know about
a field you add and forget to render. Run `render-smoke.mjs` — it executes
the real page logic over real runs, switches family and scenario, and will
tell you if a counter stops moving or a ladder stops lighting.
