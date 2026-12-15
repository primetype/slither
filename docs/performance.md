# Performance

<a id="perf-1"></a>
## PERF-1 · What the numbers mean

- Both endpoints of every benchmark run on one thread (one current-thread
  runtime, one `LocalSet`). N MiB/s means one core carried N MiB/s of payload
  and also did the peer's receive work. It is not an `iperf` number.
- `loopback/*` is real UDP on 127.0.0.1; `inmem/*` is the test fabric, no
  kernel, and is a floor for protocol cost (the fabric copies each datagram).
- Kernel TCP does its work off the benchmark thread and wins clean-loopback
  bulk cells. Its delayed cells are hidden from the delay by the relay, so
  they are not quoted.

<a id="perf-2"></a>
## PERF-2 · How to run

From a checkout:

```text
cargo bench --features test-util --bench throughput
cargo bench --features test-util --bench throughput -- loopback
cargo run --release --example bench_vs_tcp -- all
cargo run --release --example bench_vs_tcp -- bulk-rtt
cargo run --release --example audit_udp   # 64 B round trip, p50 38 to 42 us
```

`bench_vs_tcp` takes one scenario name or `all` (about 12 minutes).

<a id="perf-3"></a>
## PERF-3 · Results

**Conditions.** Apple M4 Max, arm64, 16 cores, macOS; Rust and cargo 1.100.0;
commit e64b012 (0.5.0 in development), release profile; 127.0.0.1, no network.
Suite: the reference suite Noise_IK_P256_ChaChaPoly_BLAKE2b unless stated; the other is
Noise_IK_P256_AESGCM_BLAKE2b. Three runs per command; cells are the median
with the lowest and highest run in parentheses (for `throughput`, each run's
median sample).

The figures were taken on a machine doing other work (load average 4 to 5 on
16 cores) and are indicative: run the commands above on your own hardware.

### `throughput`, one stream, 4 MiB samples, MiB/s

| Arm | MiB/s |
|---|---|
| loopback/stream, reference suite | 99 (98 to 103) |
| loopback/stream, AES-GCM suite | 152 (152 to 154) |
| inmem/stream, reference suite | 47 (40 to 48) |
| inmem/message, 16 KiB each | 161 (142 to 166) |
| inmem/datagram, 1 169 B payloads | 63 (62 to 63) |
| inmem/stream@rtt, 20 ms RTT | 6.0 (6.0 to 6.0) |

AES-GCM wins because the CPU has hardware AES. The `inmem` stream and
message rows swing up to 2x between runs. The 20 ms arm is capped by the
256 KiB stream window over the RTT.

### `bench_vs_tcp`, slither against kernel TCP

| Cell | slither | kernel TCP |
|---|---|---|
| bulk, one stream, default windows (MiB/s) | 105 (101 to 110) | 11 029 (10 975 to 11 057) |
| 64 B round trip, p50 (us) | 39.5 (39.0 to 41.8) | 16.8 (16.8 to 16.9) |
| dial to first echoed byte, p50 (ms) | 1.01 (0.86 to 1.26) | 0.17 (0.11 to 0.18) |
| same, 20 ms / 100 ms RTT (ms) | 52.1 / 212 | not comparable |

### `bulk-rtt`, slither only, MiB/s

| RTT | default windows | 8 MiB / 16 MiB windows |
|---|---|---|
| 20 ms | 5.9 (5.8 to 6.0) | 100 (100 to 101) |
| 100 ms | 1.44 (1.44 to 1.47) | 24 (20 to 25) |

The default window does not adapt, so a delayed path caps at window over RTT.
The 100 ms large-window cell is noisy.

<a id="perf-4"></a>
## PERF-4 · Handshake cost by suite

`inmem/handshake`: one full handshake (four P-256 DH operations on each
side, both sides on one thread), no kernel.

| Suite | ms per connection | conn/s |
|---|---|---|
| P-256, ChaCha20-Poly1305, BLAKE2b | 3.5 (3.4 to 3.5) | 285 (283 to 295) |
| P-256, AES-GCM, BLAKE2b | 3.4 (3.4 to 4.2) | 292 (238 to 298) |

Both suites share the P-256 cost: quote a few milliseconds, nothing finer.

<a id="perf-5"></a>
## PERF-5 · Wire overhead

Derived from the constants, not measured. A Data packet adds a 14 B header and
a 16 B tag (30 B): 2.5 % of a full 1 200 B datagram.

| Suite | Message 1 | Message 2 | Datagrams |
|---|---|---|---|
| P-256 (reference) | 196 B | 107 B | 1 + 1 |
| ML-KEM-768 | 3 569 B | 2 262 B | 3 + 2 |
| ML-KEM-1024 | 4 863 B | 3 249 B | 5 + 3 |

<a id="perf-6"></a>
## PERF-6 · What is not measured

- ML-KEM handshake time and KEM-suite throughput: no benchmark or example
  measures them; only byte counts are given (PERF-5).
- Handshakes on other curves have no benchmark here. Timed once against P-256,
  they cost about 3.3x on P-384, 2.8x on P-521 and 1.7x on X448; X25519 was not
  timed.
- Any real network path (loss, reordering, congestion, NAT), two-process or
  two-machine throughput, memory use, and many concurrent connections.
