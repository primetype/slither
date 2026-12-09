//! Acceptance tests T1-T22 of the KEM responder's message-1 reassembly
//! and its stage-0 park (rulings 288, 289, 302).
//!
//! Written from the slice contract, blind to the implementation. Every
//! test runs on both parameter sets unless it is cross-set or
//! cross-family by nature (T14, T22), and every test names the broken
//! build it exists to turn red. Every expected value is a literal: the
//! message lengths 4748 / 3500, the counts 5 / 3, the datagram and chunk
//! lengths, the table capacity 256, two partials per source, the 2 s
//! lifetime, and the table's message bytes at capacity, 1 215 488 /
//! 896 000. No constant is read back from the crate where the literal is
//! what is pinned.
//!
//! Explicit instants only: `t0` is read once per test and every later
//! instant is `t0` plus a `Duration`. Nothing sleeps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{Endpoint, IntroId};
use crate::config::Config;
use crate::core::EndpointOutput;
use crate::identity::kem::SoftwareKemIdentity;
use crate::identity::{Identity, PublicKeyOf, SoftwareIdentity};
use crate::packet::fragment::frame_init_frags;
use crate::packet::{Mac1Key, ReferenceSuite, SessionKeys};

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

mod k768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}

type Id768 = SoftwareKemIdentity<k768::Suite>;
type Id1024 = SoftwareKemIdentity<k1024::Suite>;
type DhId = SoftwareIdentity<ReferenceSuite>;

// ═══════════════════════════════════════════════════════════════════════
// Shared helpers (not generic over the suite)
// ═══════════════════════════════════════════════════════════════════════

/// The lifetime of a partial, 2 s, as a literal (ruling 308 answer 10).
const TTL: Duration = Duration::from_secs(2);

/// One nanosecond: the instant just before a boundary.
const NS: Duration = Duration::from_nanos(1);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

/// A message of `len` bytes of a fixed, non-constant pattern: byte `i`
/// is `(7 i + 3 + salt) mod 256`. The table never interprets bytes
/// (ruling 290), so a pattern pins what is built as well as a real
/// message 1 would.
fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i.wrapping_mul(7)
                .wrapping_add(3)
                .wrapping_add(usize::from(salt))
                % 256) as u8
        })
        .collect()
}

/// Every output up to the terminal `Timeout`, which is returned apart.
fn drain_t<I: Identity>(ep: &mut Endpoint<I>) -> (Vec<EndpointOutput<I::Suite>>, Option<Instant>) {
    let mut outs = Vec::new();
    for _ in 0..10_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(t) => return (outs, t),
            other => outs.push(other),
        }
    }
    panic!("poll_output() did not reach the terminal Timeout in 10_000 outputs");
}

/// Every output up to the terminal `Timeout`, which is not included.
fn drain<I: Identity>(ep: &mut Endpoint<I>) -> Vec<EndpointOutput<I::Suite>> {
    drain_t(ep).0
}

/// The `(IntroId, source)` of every `IntroReady` in `outs`.
fn intro_readies<S: SessionKeys>(outs: &[EndpointOutput<S>]) -> Vec<(IntroId, SocketAddr)> {
    outs.iter()
        .filter_map(|o| match o {
            EndpointOutput::IntroReady(id, src) => Some((*id, *src)),
            _ => None,
        })
        .collect()
}

/// Recompute an INIT_FRAG's trailing 16-byte mac1 under `key`.
fn retag(dgram: &mut [u8], key: &Mac1Key) {
    let cut = dgram.len() - 16;
    let tag = key.tag(&dgram[..cut]);
    dgram[cut..].copy_from_slice(&tag);
}

fn dh_identity(seed: u8) -> DhId {
    SoftwareIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
}

/// A real classical Init: a DH endpoint dials `to` and its one transmit
/// is returned (196 bytes, mac1 keyed on `to_static`).
fn real_dh_init(now: Instant, to: SocketAddr, to_static: PublicKeyOf<DhId>) -> Vec<u8> {
    let mut dialler = Endpoint::new(now, Config::default(), dh_identity(41), [42u8; 32]);
    let (conn, _connection) = dialler
        .mint_pending(now, to, to_static, ())
        .expect("a DH dial is admitted");
    dialler.start_attempt(now, conn);
    let transmits: Vec<Vec<u8>> = drain(&mut dialler)
        .into_iter()
        .filter_map(|o| match o {
            EndpointOutput::Transmit(t) => Some(t.data),
            _ => None,
        })
        .collect();
    assert_eq!(transmits.len(), 1, "one Init per attempt");
    let init = transmits.into_iter().next().expect("one Init");
    assert_eq!(init.len(), 196, "a classical Init is 196 bytes");
    init
}

// ═══════════════════════════════════════════════════════════════════════
// The per-set tests
// ═══════════════════════════════════════════════════════════════════════

macro_rules! frag_tests {
    (
        $set:ident,
        $suite:ty,
        msg1_len = $msg1_len:literal,
        count = $count:literal,
        dgram_lens = [$($dl:literal),+],
        chunk_lens = [$($cl:literal),+],
        table_bytes = $table_bytes:literal,
        trickle_ms = [$($tr:literal),+],
    ) => {
        mod $set {
            use super::*;

            type S = $suite;
            type Id = SoftwareKemIdentity<S>;
            type Ep = Endpoint<Id>;

            /// MSG1_LEN, a literal (4748 on ML-KEM-1024, 3500 on ML-KEM-768).
            const MSG1_LEN: usize = $msg1_len;
            /// INIT_FRAGs per message 1, a literal (5 / 3).
            const COUNT: usize = $count;
            const DGRAM_LENS: [usize; $count] = [$($dl),+];
            const CHUNK_LENS: [usize; $count] = [$($cl),+];
            /// 256 partials of MSG1_LEN bytes each, a literal.
            const TABLE_BYTES: usize = $table_bytes;
            /// T7's trickle of the first COUNT-1 fragments, in ms after t0.
            const TRICKLE_MS: [u64; $count - 1] = [$($tr),+];

            const A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 4000);
            const B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), 4000);
            const C: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 3)), 4000);

            fn identity(seed: u8) -> Id {
                SoftwareKemIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
            }

            /// A fresh responder at `t0` and the mac1 key on its static,
            /// taken before the identity moves in. The construction drain
            /// is empty.
            fn responder_with(t0: Instant, config: Config, seed: u8) -> (Ep, Mac1Key) {
                let id = identity(seed);
                let key = Mac1Key::derive(id.public_static().as_ref());
                let mut ep = Endpoint::new(t0, config, id, [seed.wrapping_add(100); 32]);
                assert!(drain(&mut ep).is_empty(), "construction emits nothing");
                (ep, key)
            }

            fn responder(t0: Instant) -> (Ep, Mac1Key) {
                responder_with(t0, Config::default(), 11)
            }

            fn msg(salt: u8) -> Vec<u8> {
                pattern(MSG1_LEN, salt)
            }

            /// The COUNT INIT_FRAGs of `m` under `key`, each checked against
            /// the literal datagram length for its index.
            fn frags(sender_index: u32, m: &[u8], key: &Mac1Key) -> Vec<Vec<u8>> {
                let out = frame_init_frags::<S>(sender_index, m, key).expect("frame");
                assert_eq!(out.len(), COUNT, "fragment count");
                for (i, d) in out.iter().enumerate() {
                    assert_eq!(d.len(), DGRAM_LENS[i], "datagram length of fragment {i}");
                    assert_eq!(d.len() - 23, CHUNK_LENS[i], "chunk length of fragment {i}");
                }
                out
            }

            fn send(ep: &mut Ep, now: Instant, src: SocketAddr, d: &[u8]) {
                let _ = ep.handle_datagram(now, src, d);
            }

            fn assert_one_intro(outs: &[EndpointOutput<S>], id: u64, src: SocketAddr, what: &str) {
                assert_eq!(
                    intro_readies(outs),
                    vec![(IntroId::from_raw(id), src)],
                    "{what}: exactly one IntroReady({id}, {src}): {outs:?}"
                );
                assert_eq!(
                    outs.len(),
                    1,
                    "{what}: nothing but the IntroReady: {outs:?}"
                );
            }

            fn stored(ep: &Ep, id: u64) -> Vec<u8> {
                ep.intro_stored_msg1(IntroId::from_raw(id))
                    .expect("a live Intro")
                    .to_vec()
            }

            // ─── T1 ─────────────────────────────────────────────────────

            /// T1. Broken: buffer-then-verify keeps a partial after the
            /// forged fragments and, first copy winning, stores the altered
            /// chunks.
            #[test]
            fn mac1_is_verified_before_buffering() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let m = msg(0);
                let genuine = frags(7, &m, &key);

                for (i, g) in genuine.iter().enumerate().take(COUNT - 1) {
                    let mut forged = g.clone();
                    let len = forged.len();
                    for b in &mut forged[7..len - 16] {
                        *b ^= 0x5A;
                    }
                    for b in &mut forged[len - 16..] {
                        *b ^= 0xFF;
                    }
                    send(&mut ep, t0, A, &forged);
                    assert_eq!(ep.frag_partials_len(), 0, "forged fragment {i} buffered");
                }
                assert_eq!(ep.frag_partials_len(), 0);
                assert_eq!(ep.frag_table_heap_bytes(), 0);
                assert_eq!(ep.kem_mac1_checks(), (COUNT - 1) as u64);
                let outs = drain(&mut ep);
                assert!(outs.is_empty(), "forged fragments elicit nothing: {outs:?}");

                for g in &genuine {
                    send(&mut ep, t0, A, g);
                }
                let outs = drain(&mut ep);
                assert_one_intro(&outs, 0, A, "the genuine message");
                assert!(stored(&ep, 0) == m, "the stored message is M byte for byte");
            }

            // ─── T2 ─────────────────────────────────────────────────────

            /// T2. Broken: per-IP keying caps the IP at 2 partials or merges
            /// ports.
            #[test]
            fn same_ip_two_ports_two_partials() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let ports = [4000u16, 4001, 4002];
                let mut all = Vec::new();
                for (p, port) in ports.iter().enumerate() {
                    let src = v4(10, 2, 0, 1, *port);
                    for idx in [1u32, 2] {
                        let m = msg((p * 2) as u8 + idx as u8);
                        let fr = frags(idx, &m, &key);
                        send(&mut ep, t0, src, &fr[0]);
                        all.push((src, idx, m, fr));
                    }
                }
                assert_eq!(
                    ep.frag_partials_len(),
                    6,
                    "two partials per port, three ports"
                );
                for (src, idx, _, _) in &all {
                    assert_eq!(ep.frag_partial_held(*src, *idx), Some(1), "{src} {idx}");
                }
                assert!(drain(&mut ep).is_empty(), "partials elicit nothing");

                // Complete one message from port 4000 and one from 4001.
                for which in [0usize, 2] {
                    let (src, _, _, fr) = &all[which];
                    for d in &fr[1..] {
                        send(&mut ep, t0, *src, d);
                    }
                }
                let outs = drain(&mut ep);
                let readies = intro_readies(&outs);
                assert_eq!(readies.len(), 2, "two IntroReady: {outs:?}");
                assert_ne!(readies[0].0, readies[1].0, "distinct ids");
                assert_eq!(readies[0].1, v4(10, 2, 0, 1, 4000));
                assert_eq!(readies[1].1, v4(10, 2, 0, 1, 4001));
                assert!(ep.intro_stored_msg1(readies[0].0) == Some(&all[0].2[..]));
                assert!(ep.intro_stored_msg1(readies[1].0) == Some(&all[2].2[..]));
            }

            // ─── T3a ────────────────────────────────────────────────────

            /// T3a. Broken: replace-newest fails (i); replace-oldest-created
            /// fails (ii); a build that drops the newcomer fails both.
            #[test]
            fn third_partial_from_a_source_evicts_the_less_complete() {
                let s = v4(10, 3, 0, 1, 5000);
                // Case (i): P 1 fragment at t0, Q 2 fragments at t0+10 ms.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let (p, q, r) = (
                        frags(1, &msg(1), &key),
                        frags(2, &msg(2), &key),
                        frags(3, &msg(3), &key),
                    );
                    send(&mut ep, t0, s, &p[0]);
                    send(&mut ep, t0 + ms(10), s, &q[0]);
                    send(&mut ep, t0 + ms(10), s, &q[1]);
                    assert_eq!(ep.frag_partial_held(s, 1), Some(1));
                    assert_eq!(ep.frag_partial_held(s, 2), Some(2));
                    send(&mut ep, t0 + ms(20), s, &r[0]);
                    assert_eq!(
                        ep.frag_partial_held(s, 1),
                        None,
                        "(i) P, less complete, is evicted"
                    );
                    assert_eq!(ep.frag_partial_held(s, 2), Some(2), "(i) Q stays");
                    assert_eq!(ep.frag_partial_held(s, 3), Some(1), "(i) R is admitted");
                    assert_eq!(ep.frag_partials_len(), 2);
                    assert!(drain(&mut ep).is_empty());
                }
                // Case (ii): P 2 fragments at t0, Q 1 fragment at t0+10 ms.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let (p, q, r) = (
                        frags(1, &msg(1), &key),
                        frags(2, &msg(2), &key),
                        frags(3, &msg(3), &key),
                    );
                    send(&mut ep, t0, s, &p[0]);
                    send(&mut ep, t0, s, &p[1]);
                    send(&mut ep, t0 + ms(10), s, &q[0]);
                    send(&mut ep, t0 + ms(20), s, &r[0]);
                    assert_eq!(
                        ep.frag_partial_held(s, 2),
                        None,
                        "(ii) Q, less complete, is evicted"
                    );
                    assert_eq!(ep.frag_partial_held(s, 1), Some(2), "(ii) P stays");
                    assert_eq!(ep.frag_partial_held(s, 3), Some(1), "(ii) R is admitted");
                    assert_eq!(ep.frag_partials_len(), 2);
                    assert!(drain(&mut ep).is_empty());
                }
            }

            // ─── T3b ────────────────────────────────────────────────────

            /// T3b. Broken: tie by creation time evicts P (created first);
            /// tie by newest refresh evicts P.
            #[test]
            fn third_partial_tie_replaces_the_one_idle_longest() {
                let s = v4(10, 3, 0, 2, 5000);
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let (p, q, r) = (
                    frags(1, &msg(1), &key),
                    frags(2, &msg(2), &key),
                    frags(3, &msg(3), &key),
                );
                send(&mut ep, t0, s, &p[0]);
                send(&mut ep, t0 + ms(10), s, &q[0]);
                send(&mut ep, t0 + ms(10), s, &q[1]);
                send(&mut ep, t0 + ms(40), s, &p[1]);
                assert_eq!(ep.frag_partial_held(s, 1), Some(2));
                assert_eq!(ep.frag_partial_held(s, 2), Some(2));
                send(&mut ep, t0 + ms(60), s, &r[0]);
                assert_eq!(
                    ep.frag_partial_held(s, 2),
                    None,
                    "Q, idle since t0+10 ms, is evicted"
                );
                assert_eq!(
                    ep.frag_partial_held(s, 1),
                    Some(2),
                    "P, refreshed at t0+40 ms, stays"
                );
                assert_eq!(ep.frag_partial_held(s, 3), Some(1), "R is admitted");
                assert!(drain(&mut ep).is_empty());
            }

            // ─── T4 ─────────────────────────────────────────────────────

            /// T4. Broken: last-copy-wins inverts both; a byte-comparing
            /// build that drops the partial on a mismatch parks nothing.
            #[test]
            fn first_copy_of_an_index_wins() {
                let m = msg(4);
                let mut m_alt = m.clone();
                for b in &mut m_alt[..CHUNK_LENS[0]] {
                    *b ^= 0xA5;
                }
                assert!(m_alt != m);

                // Order (i): X first.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fm = frags(9, &m, &key);
                    let x = frags(9, &m_alt, &key)[0].clone();
                    send(&mut ep, t0, A, &x);
                    send(&mut ep, t0, A, &fm[0]);
                    for d in &fm[1..] {
                        send(&mut ep, t0, A, d);
                    }
                    let outs = drain(&mut ep);
                    assert_one_intro(&outs, 0, A, "order (i)");
                    assert!(
                        stored(&ep, 0) == m_alt,
                        "(i) the first copy, X's chunk, is stored"
                    );
                }
                // Order (ii): M's fragment 0 first.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fm = frags(9, &m, &key);
                    let x = frags(9, &m_alt, &key)[0].clone();
                    send(&mut ep, t0, A, &fm[0]);
                    send(&mut ep, t0, A, &x);
                    for d in &fm[1..] {
                        send(&mut ep, t0, A, d);
                    }
                    let outs = drain(&mut ep);
                    assert_one_intro(&outs, 0, A, "order (ii)");
                    assert!(
                        stored(&ep, 0) == m,
                        "(ii) the first copy, M's chunk, is stored"
                    );
                }
            }

            // ─── T5 ─────────────────────────────────────────────────────

            fn port(i: usize) -> SocketAddr {
                v4(10, 9, 0, 1, 10000 + i as u16)
            }

            /// Builds T5 case (ii)'s table (and T20's): X fragment 0 at t0
            /// and fragment 1 at t0+50 ms; Y both at t0+10 ms (plus, if
            /// `dup_y`, a duplicate of Y's fragment 0 at t0+90 ms); the
            /// other 254 both at t0+60 ms; then a newcomer at t0+100 ms.
            fn tie_table(dup_y: bool) -> Ep {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let fr = frags(5, &msg(5), &key);
                let (x, y) = (port(0), port(1));
                send(&mut ep, t0, x, &fr[0]);
                send(&mut ep, t0 + ms(10), y, &fr[0]);
                send(&mut ep, t0 + ms(10), y, &fr[1]);
                send(&mut ep, t0 + ms(50), x, &fr[1]);
                for i in 2..256 {
                    send(&mut ep, t0 + ms(60), port(i), &fr[0]);
                    send(&mut ep, t0 + ms(60), port(i), &fr[1]);
                }
                assert_eq!(ep.frag_partials_len(), 256, "the table is full");
                if dup_y {
                    send(&mut ep, t0 + ms(90), y, &fr[0]);
                    assert_eq!(
                        ep.frag_partial_held(y, 5),
                        Some(2),
                        "a duplicate adds nothing"
                    );
                }
                send(&mut ep, t0 + ms(100), port(256), &fr[0]);
                assert!(drain(&mut ep).is_empty(), "partials elicit nothing");
                ep
            }

            /// T5. Broken: evict-oldest (by refresh or creation) fails (i);
            /// eviction by creation time fails (ii) (it removes X).
            #[test]
            fn full_table_evicts_least_complete_then_oldest_refresh() {
                // Case (i): least-complete beats age.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fr = frags(5, &msg(5), &key);
                    for i in 0..255 {
                        send(&mut ep, t0, port(i), &fr[0]);
                        send(&mut ep, t0, port(i), &fr[1]);
                    }
                    let z = port(255);
                    send(&mut ep, t0 + ms(50), z, &fr[0]);
                    assert_eq!(ep.frag_partials_len(), 256, "the table is full");
                    let n = port(256);
                    send(&mut ep, t0 + ms(100), n, &fr[0]);
                    assert_eq!(
                        ep.frag_partial_held(z, 5),
                        None,
                        "(i) Z, least complete, is evicted"
                    );
                    for i in 0..255 {
                        assert_eq!(
                            ep.frag_partial_held(port(i), 5),
                            Some(2),
                            "(i) partial {i} stays"
                        );
                    }
                    assert_eq!(
                        ep.frag_partial_held(n, 5),
                        Some(1),
                        "(i) the newcomer is admitted"
                    );
                    assert_eq!(ep.frag_partials_len(), 256);
                    assert!(drain(&mut ep).is_empty());
                }
                // Case (ii): every partial holds 2; tie by last refresh.
                {
                    let ep = tie_table(false);
                    assert_eq!(
                        ep.frag_partial_held(port(1), 5),
                        None,
                        "(ii) Y, idle longest, is evicted"
                    );
                    assert_eq!(
                        ep.frag_partial_held(port(0), 5),
                        Some(2),
                        "(ii) X, created first, stays"
                    );
                    assert_eq!(
                        ep.frag_partial_held(port(256), 5),
                        Some(1),
                        "(ii) newcomer admitted"
                    );
                    assert_eq!(ep.frag_partials_len(), 256);
                }
            }

            // ─── T6 ─────────────────────────────────────────────────────

            /// T6. Pins the accept-time sweep: no handle_timeout is called.
            /// Broken: no ageing, a lifetime above 2 s, or a strict
            /// comparison completes B; a lifetime below 2 s fails A.
            #[test]
            fn partial_ages_out_at_exactly_its_lifetime() {
                let m = msg(6);
                // Source A: the last fragment 1 ns before the lifetime.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fr = frags(6, &m, &key);
                    for d in &fr[..COUNT - 1] {
                        send(&mut ep, t0, A, d);
                    }
                    send(&mut ep, t0 + TTL - NS, A, &fr[COUNT - 1]);
                    let outs = drain(&mut ep);
                    assert_one_intro(&outs, 0, A, "completed at t0 + 2 s - 1 ns");
                    assert!(stored(&ep, 0) == m);
                }
                // Source B: the last fragment exactly at the lifetime.
                {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fr = frags(6, &m, &key);
                    for d in &fr[..COUNT - 1] {
                        send(&mut ep, t0, B, d);
                    }
                    assert_eq!(ep.frag_partial_held(B, 6), Some((COUNT - 1) as u8));
                    send(&mut ep, t0 + TTL, B, &fr[COUNT - 1]);
                    let outs = drain(&mut ep);
                    assert!(outs.is_empty(), "a partial is dead at t0 + 2 s: {outs:?}");
                    assert_eq!(
                        ep.frag_partial_held(B, 6),
                        Some(1),
                        "the late fragment opened a new partial"
                    );
                    assert_eq!(ep.frag_partials_len(), 1);
                }
            }

            // ─── T7 ─────────────────────────────────────────────────────

            /// T7. Broken: a lifetime counted from the last fragment
            /// completes the trickle (1.9 s since the previous fragment).
            #[test]
            fn lifetime_counts_from_creation_not_from_the_last_fragment() {
                let m = msg(7);
                for (last, completes) in [(ms(3800) - NS, false), (TTL - NS, true)] {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fr = frags(7, &m, &key);
                    for (i, at) in TRICKLE_MS.iter().enumerate() {
                        send(&mut ep, t0 + ms(*at), A, &fr[i]);
                    }
                    assert!(drain(&mut ep).is_empty());
                    send(&mut ep, t0 + last, A, &fr[COUNT - 1]);
                    let outs = drain(&mut ep);
                    if completes {
                        assert_one_intro(&outs, 0, A, "the control trickle completes");
                        assert!(stored(&ep, 0) == m);
                    } else {
                        assert!(
                            intro_readies(&outs).is_empty(),
                            "the trickle ending at t0 + 3.8 s - 1 ns must not complete: {outs:?}"
                        );
                        assert!(outs.is_empty(), "{outs:?}");
                    }
                }
            }

            // ─── T8 ─────────────────────────────────────────────────────

            /// T8. Broken: counting partials toward the per-source cap
            /// leaves at most 4 partials; not counting completed messages
            /// leaves 8 live intros.
            #[test]
            fn partials_do_not_count_toward_intro_max_per_source() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let fr = frags(8, &msg(8), &key);
                let srcs: Vec<SocketAddr> = (0..8).map(|i| v4(10, 8, 0, 1, 6000 + i)).collect();
                for src in &srcs {
                    for d in &fr[..COUNT - 1] {
                        send(&mut ep, t0, *src, d);
                    }
                }
                assert_eq!(
                    ep.frag_partials_len(),
                    8,
                    "one partial per port, eight ports"
                );
                assert!(drain(&mut ep).is_empty(), "no output for partials");
                for src in &srcs {
                    send(&mut ep, t0, *src, &fr[COUNT - 1]);
                }
                let _ = drain(&mut ep);
                let live = (0..8)
                    .filter(|i| ep.intro_source(IntroId::from_raw(*i)).is_some())
                    .count();
                assert_eq!(
                    live, 4,
                    "§6.3's per-IP cap (4) applies to completed messages"
                );
                assert_eq!(ep.frag_partials_len(), 0, "every partial completed");
            }

            // ─── T9 / T10 ───────────────────────────────────────────────

            fn one_token(t0: Instant) -> (Ep, Mac1Key) {
                responder_with(
                    t0,
                    Config::default().with_intro_burst(1).with_intro_rate(1),
                    12,
                )
            }

            /// T9. Broken: per-fragment charging spends the token on M's
            /// first fragment; charging after queueing surfaces K; no charge
            /// surfaces K.
            #[test]
            fn bucket_charged_once_at_completion() {
                let t0 = Instant::now();
                let (mut ep, key) = one_token(t0);
                let (m, k) = (msg(9), msg(10));
                let (fm, fk) = (frags(1, &m, &key), frags(2, &k, &key));
                for i in 0..COUNT - 1 {
                    send(&mut ep, t0, A, &fm[i]);
                    send(&mut ep, t0, B, &fk[i]);
                }
                assert_eq!(ep.intro_rate_drops(), 0, "no charge for a partial");
                assert!(drain(&mut ep).is_empty());

                send(&mut ep, t0, A, &fm[COUNT - 1]);
                let outs = drain(&mut ep);
                assert_one_intro(&outs, 0, A, "M takes the one token");
                assert!(stored(&ep, 0) == m);
                assert_eq!(ep.intro_rate_drops(), 0);

                send(&mut ep, t0, B, &fk[COUNT - 1]);
                let outs = drain(&mut ep);
                assert!(outs.is_empty(), "K finds the bucket empty: {outs:?}");
                assert_eq!(ep.intro_rate_drops(), 1, "one refused charge");
                assert_eq!(
                    ep.intro_source(IntroId::from_raw(1)),
                    None,
                    "K is not parked"
                );
            }

            /// T10. Broken: leaving the completed partial in the table gives
            /// Some(count) after the refusal; a refund lets a later complete
            /// message park.
            #[test]
            fn a_refused_charge_discards_the_completed_partial_and_parks_nothing() {
                let t0 = Instant::now();
                let (mut ep, key) = one_token(t0);
                let (m, k, l) = (msg(9), msg(10), msg(11));
                let (fm, fk, fl) = (frags(1, &m, &key), frags(2, &k, &key), frags(3, &l, &key));
                for d in &fm {
                    send(&mut ep, t0, A, d);
                }
                assert_one_intro(&drain(&mut ep), 0, A, "M parks");
                for d in &fk {
                    send(&mut ep, t0, B, d);
                }
                assert!(drain(&mut ep).is_empty());
                assert_eq!(ep.intro_rate_drops(), 1);
                assert_eq!(
                    ep.frag_partial_held(B, 2),
                    None,
                    "the refused partial is discarded"
                );
                assert_eq!(ep.frag_partials_len(), 0);

                send(&mut ep, t0, B, &fk[0]);
                assert_eq!(ep.frag_partial_held(B, 2), Some(1), "a fresh partial");
                assert!(drain(&mut ep).is_empty());

                for d in &fl {
                    send(&mut ep, t0, C, d);
                }
                let outs = drain(&mut ep);
                assert!(outs.is_empty(), "no refund: L is refused too: {outs:?}");
                assert_eq!(ep.intro_rate_drops(), 2);
            }

            // ─── T11 ────────────────────────────────────────────────────

            /// T11. Broken: a fragment acknowledgement, or an early
            /// IntroReady.
            #[test]
            fn partial_elicits_nothing() {
                let m = msg(12);
                for omit in 0..COUNT {
                    for reverse in [false, true] {
                        let t0 = Instant::now();
                        let (mut ep, key) = responder(t0);
                        let fr = frags(12, &m, &key);
                        let mut order: Vec<usize> = (0..COUNT).filter(|i| *i != omit).collect();
                        if reverse {
                            order.reverse();
                        }
                        for (n, i) in order.iter().enumerate() {
                            send(&mut ep, t0, A, &fr[*i]);
                            let outs = drain(&mut ep);
                            assert!(
                                outs.is_empty(),
                                "omit {omit}, reverse {reverse}, fragment {i}: {outs:?}"
                            );
                            assert_eq!(ep.frag_partial_held(A, 12), Some((n + 1) as u8));
                        }
                        assert_eq!(ep.intro_source(IntroId::from_raw(0)), None);
                    }
                }
            }

            // ─── T12 ────────────────────────────────────────────────────

            /// T12. Broken: lazy-only ageing; an expiry counted from the last
            /// refresh; a strict comparison; an output on removal.
            #[test]
            fn the_table_announces_its_expiry_and_the_timer_removes_it() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                assert_eq!(ep.next_deadline(), None, "a fresh endpoint has no deadline");
                let (p, q) = (frags(1, &msg(13), &key), frags(2, &msg(14), &key));
                send(&mut ep, t0, A, &p[0]);
                send(&mut ep, t0 + ms(5), B, &q[0]);
                send(&mut ep, t0 + ms(1000), A, &p[1]);
                let (outs, timeout) = drain_t(&mut ep);
                assert!(outs.is_empty(), "{outs:?}");
                assert_eq!(
                    timeout,
                    Some(t0 + ms(2000)),
                    "P's expiry, from its first fragment"
                );
                assert_eq!(ep.next_deadline(), Some(t0 + ms(2000)));

                ep.handle_timeout(t0 + ms(2000));
                let (outs, _) = drain_t(&mut ep);
                assert!(outs.is_empty(), "removal emits nothing: {outs:?}");
                assert_eq!(
                    ep.frag_partial_held(A, 1),
                    None,
                    "P is removed at exactly t0 + 2 s"
                );
                assert_eq!(ep.frag_partial_held(B, 2), Some(1), "Q is not yet due");
                assert_eq!(ep.frag_table_heap_bytes(), MSG1_LEN);
                assert_eq!(ep.next_deadline(), Some(t0 + ms(2005)));

                ep.handle_timeout(t0 + ms(2005));
                let (outs, timeout) = drain_t(&mut ep);
                assert!(outs.is_empty(), "{outs:?}");
                assert_eq!(ep.frag_partials_len(), 0);
                assert_eq!(ep.frag_table_heap_bytes(), 0);
                assert_eq!(timeout, None, "nothing left to time");
            }

            // ─── T13 ────────────────────────────────────────────────────

            /// T13. Broken: storing fragments or datagrams; a misplaced chunk
            /// offset; a duplicate counted twice.
            #[test]
            fn kem_stage0_stores_the_noise_msg1() {
                let m = msg(15);
                let forward: Vec<usize> = (0..COUNT).collect();
                let reverse: Vec<usize> = (0..COUNT).rev().collect();
                let twice: Vec<usize> = (0..COUNT).flat_map(|i| [i, i]).collect();
                for (name, order) in [
                    ("in order", forward),
                    ("reverse", reverse),
                    ("twice", twice),
                ] {
                    let t0 = Instant::now();
                    let (mut ep, key) = responder(t0);
                    let fr = frags(15, &m, &key);
                    assert_eq!(
                        fr.iter().map(Vec::len).sum::<usize>(),
                        DGRAM_LENS.iter().sum::<usize>()
                    );
                    for i in &order {
                        send(&mut ep, t0, A, &fr[*i]);
                    }
                    let outs = drain(&mut ep);
                    assert_one_intro(&outs, 0, A, name);
                    let s = stored(&ep, 0);
                    assert_eq!(
                        s.len(),
                        MSG1_LEN,
                        "{name}: the Noise message 1, not the datagrams"
                    );
                    assert!(s == m, "{name}: stored == M byte for byte");
                }
            }

            // ─── T15 ────────────────────────────────────────────────────

            /// T15. Broken: an index bound placed after mac1 (counter 1) or
            /// missing (a partial appears).
            #[test]
            fn frag_index_at_count_is_dropped_before_buffering() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let fr = frags(16, &msg(16), &key);
                for bad in [COUNT as u8, 255u8] {
                    let mut d = fr[COUNT - 1].clone();
                    d[6] = bad;
                    retag(&mut d, &key);
                    send(&mut ep, t0, A, &d);
                    assert_eq!(
                        ep.kem_mac1_checks(),
                        0,
                        "frag_index {bad}: dropped before mac1"
                    );
                    assert_eq!(
                        ep.frag_partials_len(),
                        0,
                        "frag_index {bad}: nothing buffered"
                    );
                }
                // The same two indices on a 23-byte datagram: header (7) and
                // mac1 (16) around an empty chunk, the length a missing or
                // off-by-one bound would compute for an index past the
                // count. Broken: `index <= count` admits it to mac1 and
                // counts it toward completion.
                for bad in [COUNT as u8, 255u8] {
                    let mut d = fr[COUNT - 1][..7].to_vec();
                    d[6] = bad;
                    d.extend_from_slice(&[0u8; 16]);
                    retag(&mut d, &key);
                    assert_eq!(d.len(), 23);
                    send(&mut ep, t0, A, &d);
                    assert_eq!(
                        ep.kem_mac1_checks(),
                        0,
                        "empty frag_index {bad}: dropped before mac1"
                    );
                    assert_eq!(
                        ep.frag_partials_len(),
                        0,
                        "empty frag_index {bad}: nothing buffered"
                    );
                }
                assert!(drain(&mut ep).is_empty());
            }

            // ─── T16 ────────────────────────────────────────────────────

            /// T16. Broken: per-fragment allocation.
            #[test]
            fn first_fragment_reserves_the_whole_message() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let fr = frags(17, &msg(17), &key);
                send(&mut ep, t0, A, &fr[0]);
                assert_eq!(
                    ep.frag_table_heap_bytes(),
                    MSG1_LEN,
                    "the whole message, not the chunk"
                );
                send(&mut ep, t0, A, &fr[1]);
                assert_eq!(ep.frag_partial_held(A, 17), Some(2));
                assert_eq!(
                    ep.frag_table_heap_bytes(),
                    MSG1_LEN,
                    "no growth on the second fragment"
                );
            }

            // ─── T17 ────────────────────────────────────────────────────

            /// T17. Broken: no capacity bound (257, 514); no per-source
            /// bound (3).
            #[test]
            fn table_never_exceeds_cap_under_cap_plus_one_sources() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let fr = frags(18, &msg(18), &key);
                let src = |batch: u8, i: usize| {
                    v4(10, 17 + batch, (i / 256) as u8, (i % 256) as u8, 7000)
                };
                for i in 0..257 {
                    send(&mut ep, t0, src(0, i), &fr[0]);
                }
                assert_eq!(ep.frag_partials_len(), 256, "the capacity is 256");
                assert_eq!(ep.frag_table_heap_bytes(), TABLE_BYTES);
                for i in 0..257 {
                    send(&mut ep, t0 + ms(1), src(1, i), &fr[0]);
                }
                assert_eq!(ep.frag_partials_len(), 256, "still 256");
                assert_eq!(ep.frag_table_heap_bytes(), TABLE_BYTES);

                let one = v4(10, 30, 0, 1, 7001);
                for idx in [101u32, 102, 103] {
                    let f = frags(idx, &msg(19), &key);
                    send(&mut ep, t0 + ms(2), one, &f[0]);
                }
                let held = [101u32, 102, 103]
                    .iter()
                    .filter(|idx| ep.frag_partial_held(one, **idx).is_some())
                    .count();
                assert_eq!(held, 2, "two partials per source");
                assert_eq!(ep.frag_partials_len(), 256);
                assert!(drain(&mut ep).is_empty());
            }

            // ─── T18 ────────────────────────────────────────────────────

            /// T18. Broken: keying on the source alone corrupts or blocks
            /// the second message.
            #[test]
            fn interleaved_messages_from_one_source_complete_independently() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let (m, n) = (msg(20), msg(21));
                let (fm, fn_) = (frags(31, &m, &key), frags(32, &n, &key));
                for i in 0..COUNT - 1 {
                    send(&mut ep, t0, A, &fm[i]);
                    send(&mut ep, t0, A, &fn_[i]);
                }
                assert!(drain(&mut ep).is_empty());
                send(&mut ep, t0, A, &fm[COUNT - 1]);
                assert_one_intro(&drain(&mut ep), 0, A, "M completes");
                assert!(stored(&ep, 0) == m);
                send(&mut ep, t0, A, &fn_[COUNT - 1]);
                let outs = drain(&mut ep);
                assert!(
                    outs.is_empty(),
                    "a refresh by SocketAddr surfaces nothing: {outs:?}"
                );
                assert!(stored(&ep, 0) == n, "the entry now holds N");
                assert_eq!(ep.frag_partials_len(), 0);
            }

            // ─── T19 ────────────────────────────────────────────────────

            /// T19. Broken: a "completed index" memory that drops
            /// stragglers; no ageing keeps it.
            #[test]
            fn straggler_after_completion_opens_a_one_fragment_partial() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let m = msg(22);
                let fr = frags(33, &m, &key);
                for d in &fr {
                    send(&mut ep, t0, A, d);
                }
                assert_one_intro(&drain(&mut ep), 0, A, "M completes");
                send(&mut ep, t0 + ms(1), A, &fr[0]);
                assert!(drain(&mut ep).is_empty(), "a straggler elicits nothing");
                assert_eq!(ep.frag_partial_held(A, 33), Some(1), "it opens a partial");
                ep.handle_timeout(t0 + ms(1) + TTL);
                assert!(drain(&mut ep).is_empty(), "ageing emits nothing");
                assert_eq!(
                    ep.frag_partial_held(A, 33),
                    None,
                    "it ages out at its lifetime"
                );
            }

            // ─── T20 ────────────────────────────────────────────────────

            /// T20. Broken: a duplicate that refreshes moves Y's last refresh
            /// to t0+90 ms and X is evicted.
            #[test]
            fn a_duplicate_does_not_refresh() {
                let ep = tie_table(true);
                assert_eq!(
                    ep.frag_partial_held(port(1), 5),
                    None,
                    "Y is still the victim"
                );
                assert_eq!(ep.frag_partial_held(port(0), 5), Some(2), "X stays");
                assert_eq!(ep.frag_partial_held(port(256), 5), Some(1));
            }

            // ─── T21 ────────────────────────────────────────────────────

            /// T21. Broken: verifying against the peer's or any key but our
            /// own static; buffering before the check.
            #[test]
            fn init_frag_mac1_is_keyed_on_the_responders_static() {
                let t0 = Instant::now();
                let (mut ep, _key) = responder(t0);
                let other = identity(99);
                let other_key = Mac1Key::derive(other.public_static().as_ref());
                let fr = frags(34, &msg(23), &other_key);
                for (i, d) in fr.iter().enumerate() {
                    send(&mut ep, t0, A, d);
                    assert_eq!(ep.frag_partials_len(), 0, "fragment {i} buffered");
                    assert_eq!(ep.frag_table_heap_bytes(), 0);
                }
                assert_eq!(
                    ep.kem_mac1_checks(),
                    COUNT as u64,
                    "every fragment was checked"
                );
                assert!(drain(&mut ep).is_empty());
                assert_eq!(ep.intro_source(IntroId::from_raw(0)), None);
            }
        }
    };
}

frag_tests!(
    on_mlkem1024,
    k1024::Suite,
    msg1_len = 4748,
    count = 5,
    dgram_lens = [973, 973, 973, 972, 972],
    chunk_lens = [950, 950, 950, 949, 949],
    table_bytes = 1_215_488,
    trickle_ms = [0, 500, 1000, 1900],
);

frag_tests!(
    on_mlkem768,
    k768::Suite,
    msg1_len = 3500,
    count = 3,
    dgram_lens = [1190, 1190, 1189],
    chunk_lens = [1167, 1167, 1166],
    table_bytes = 896_000,
    trickle_ms = [0, 1900],
);

// ═══════════════════════════════════════════════════════════════════════
// T14 and T22: across sets and across families
// ═══════════════════════════════════════════════════════════════════════

/// T14. A fragment of the other parameter set, mac1-valid for the
/// receiving endpoint, dies at the length/index gate. Broken: mac1
/// computed before the length/index gate (counter 5 or 3).
#[test]
fn cross_set_fragments_never_reach_mac1() {
    let t0 = Instant::now();
    let src = v4(10, 14, 0, 1, 4000);

    // A 768 endpoint receives all 5 INIT_FRAGs of a 1024 message.
    {
        let id = Id768::generate(ChaCha20Rng::from_seed([14; 32])).expect("generate");
        let key = Mac1Key::derive(id.public_static().as_ref());
        let mut ep = Endpoint::new(t0, Config::default(), id, [15; 32]);
        assert!(drain(&mut ep).is_empty());
        let fr = frame_init_frags::<k1024::Suite>(1, &pattern(4748, 0), &key).expect("frame");
        assert_eq!(fr.len(), 5);
        for d in &fr {
            let _ = ep.handle_datagram(t0, src, d);
        }
        assert_eq!(
            ep.kem_mac1_checks(),
            0,
            "768 endpoint: no mac1 on a 1024 fragment"
        );
        assert_eq!(ep.frag_partials_len(), 0);
        let outs = drain(&mut ep);
        assert!(outs.is_empty(), "{outs:?}");
    }
    // A 1024 endpoint receives all 3 INIT_FRAGs of a 768 message.
    {
        let id = Id1024::generate(ChaCha20Rng::from_seed([16; 32])).expect("generate");
        let key = Mac1Key::derive(id.public_static().as_ref());
        let mut ep = Endpoint::new(t0, Config::default(), id, [17; 32]);
        assert!(drain(&mut ep).is_empty());
        let fr = frame_init_frags::<k768::Suite>(1, &pattern(3500, 0), &key).expect("frame");
        assert_eq!(fr.len(), 3);
        for d in &fr {
            let _ = ep.handle_datagram(t0, src, d);
        }
        assert_eq!(
            ep.kem_mac1_checks(),
            0,
            "1024 endpoint: no mac1 on a 768 fragment"
        );
        assert_eq!(ep.frag_partials_len(), 0);
        let outs = drain(&mut ep);
        assert!(outs.is_empty(), "{outs:?}");
    }
}

/// T22. Each family keeps the other family's type byte out as today.
/// Broken: a DH endpoint dispatched to the KEM path (no IntroReady for a
/// genuine Init); a KEM endpoint that checks mac1 on 0x01.
#[test]
fn dh_and_kem_endpoints_keep_the_other_familys_type_byte_as_today() {
    let t0 = Instant::now();
    let src = v4(10, 22, 0, 1, 4000);

    // (i) A DH endpoint.
    {
        let dh = dh_identity(22);
        let dh_static = *dh.public_static();
        let dh_key = Mac1Key::derive(dh_static.as_ref());
        let mut ep = Endpoint::new(t0, Config::default(), dh, [23; 32]);
        assert!(drain(&mut ep).is_empty());

        let frag = frame_init_frags::<k1024::Suite>(1, &pattern(4748, 0), &dh_key).expect("frame")
            [0]
        .clone();
        assert_eq!(frag.len(), 973);
        assert_eq!(frag[0], 0x06);
        let _ = ep.handle_datagram(t0, src, &frag);
        let outs = drain(&mut ep);
        assert!(
            outs.is_empty(),
            "a DH endpoint drops an INIT_FRAG: {outs:?}"
        );

        let init = real_dh_init(t0, src, dh_static);
        let _ = ep.handle_datagram(t0, src, &init);
        let outs = drain(&mut ep);
        assert_eq!(
            intro_readies(&outs),
            vec![(IntroId::from_raw(0), src)],
            "a genuine DH Init still parks: {outs:?}"
        );
        assert_eq!(
            ep.intro_stored_msg1(IntroId::from_raw(0)).map(<[u8]>::len),
            Some(174),
            "IK_MSG1_LEN"
        );
    }

    // (ii) A KEM endpoint.
    {
        let kem = Id1024::generate(ChaCha20Rng::from_seed([24; 32])).expect("generate");
        let kem_key = Mac1Key::derive(kem.public_static().as_ref());
        let mut ep = Endpoint::new(t0, Config::default(), kem, [25; 32]);
        assert!(drain(&mut ep).is_empty());

        let dh_peer = dh_identity(26);
        let mut init = real_dh_init(t0, src, *dh_peer.public_static());
        retag(&mut init, &kem_key);
        assert_eq!(init.len(), 196);
        assert_eq!(init[0], 0x01);
        let _ = ep.handle_datagram(t0, src, &init);
        let outs = drain(&mut ep);
        assert!(
            outs.is_empty(),
            "a KEM endpoint drops a classical Init: {outs:?}"
        );
        assert_eq!(ep.kem_mac1_checks(), 0, "no mac1 on 0x01");
        assert_eq!(ep.frag_partials_len(), 0);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Beyond T1-T22
// ═══════════════════════════════════════════════════════════════════════
//
// Added after T1-T22 and written against the built code: each test turns
// red a broken build that T1-T22 let through, and names it.

macro_rules! frag_extra_tests {
    ($set:ident, $suite:ty, msg1_len = $msg1_len:literal $(,)?) => {
        mod $set {
            use super::*;

            type S = $suite;
            type Ep = Endpoint<SoftwareKemIdentity<S>>;

            /// MSG1_LEN, a literal (4748 on ML-KEM-1024, 3500 on ML-KEM-768).
            const MSG1_LEN: usize = $msg1_len;

            /// A fresh responder at `t0` and the mac1 key on its static.
            fn responder(t0: Instant) -> (Ep, Mac1Key) {
                let id = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed([60; 32]))
                    .expect("generate");
                let key = Mac1Key::derive(id.public_static().as_ref());
                let mut ep = Endpoint::new(t0, Config::default(), id, [61; 32]);
                assert!(drain(&mut ep).is_empty(), "construction emits nothing");
                (ep, key)
            }

            /// Fragment 0 of a message from `sender_index`, mac1 under `key`.
            fn first(sender_index: u32, salt: u8, key: &Mac1Key) -> Vec<u8> {
                frame_init_frags::<S>(sender_index, &pattern(MSG1_LEN, salt), key).expect("frame")
                    [0]
                .clone()
            }

            /// Fragment 0 with one bit of its mac1 flipped.
            fn forged_first(sender_index: u32, salt: u8, key: &Mac1Key) -> Vec<u8> {
                let mut d = first(sender_index, salt, key);
                let last = d.len() - 1;
                d[last] ^= 1;
                d
            }

            /// Broken: a new key makes room in the table (evicting a
            /// genuine partial) before mac1 is checked. The source already
            /// holds its two partials, so the forged fragment's new key
            /// would replace one of them.
            #[test]
            fn a_forged_fragment_evicts_nothing_at_the_source_bound() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let s = v4(10, 60, 0, 1, 4000);
                let _ = ep.handle_datagram(t0, s, &first(1, 1, &key));
                let _ = ep.handle_datagram(t0, s, &first(2, 2, &key));
                assert_eq!(ep.frag_partials_len(), 2);

                let _ = ep.handle_datagram(t0 + ms(1), s, &forged_first(3, 3, &key));
                assert_eq!(ep.kem_mac1_checks(), 3, "the forged fragment reached mac1");
                assert_eq!(
                    ep.frag_partial_held(s, 1),
                    Some(1),
                    "genuine partial 1 stays"
                );
                assert_eq!(
                    ep.frag_partial_held(s, 2),
                    Some(1),
                    "genuine partial 2 stays"
                );
                assert_eq!(
                    ep.frag_partial_held(s, 3),
                    None,
                    "nothing opened for the forgery"
                );
                assert_eq!(ep.frag_partials_len(), 2);
                assert!(drain(&mut ep).is_empty());
            }

            /// Broken: as above, on the table's own bound: the table holds
            /// 256 partials from 256 sources, and a forged fragment from a
            /// 257th source would evict one of them.
            #[test]
            fn a_forged_fragment_evicts_nothing_from_a_full_table() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let d = first(5, 5, &key);
                for i in 0..256u16 {
                    let _ = ep.handle_datagram(t0, v4(10, 61, 0, 1, 10000 + i), &d);
                }
                assert_eq!(ep.frag_partials_len(), 256);

                let s = v4(10, 62, 0, 1, 4000);
                let _ = ep.handle_datagram(t0 + ms(1), s, &forged_first(6, 6, &key));
                assert_eq!(
                    ep.kem_mac1_checks(),
                    257,
                    "the forged fragment reached mac1"
                );
                assert_eq!(ep.frag_partials_len(), 256, "nothing evicted by a forgery");
                assert_eq!(ep.frag_partial_held(s, 6), None);
                for i in 0..256u16 {
                    assert_eq!(
                        ep.frag_partial_held(v4(10, 61, 0, 1, 10000 + i), 5),
                        Some(1),
                        "genuine partial {i} stays"
                    );
                }
                assert!(drain(&mut ep).is_empty());
            }

            /// Broken: the parked Intro carries a `sender_index` other than
            /// the one the initiator framed its fragments with (0, or any
            /// constant), so a message 2 would go to the wrong
            /// `receiver_index`. Read through §16.4's `intro_sender_index`
            /// (ruling 71).
            #[test]
            fn the_parked_intro_carries_the_initiators_sender_index() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let s = v4(10, 63, 0, 1, 4000);
                let fr =
                    frame_init_frags::<S>(0xA1B2_C3D4, &pattern(MSG1_LEN, 9), &key).expect("frame");
                for d in &fr {
                    let _ = ep.handle_datagram(t0, s, d);
                }
                assert_eq!(
                    intro_readies(&drain(&mut ep)),
                    vec![(IntroId::from_raw(0), s)]
                );
                assert_eq!(
                    ep.intro_sender_index(IntroId::from_raw(0)),
                    Some(0xA1B2_C3D4)
                );
            }

            /// Broken: a tie on fragments held and on last refresh is broken
            /// by map order (the smallest address) or goes to the newest
            /// partial, not to the one created first. The first partial
            /// comes from the address that sorts last, then 255 more from
            /// lower addresses, all one fragment at `t0`; a newcomer at `t0`
            /// must evict the first one and spare the other 255.
            #[test]
            fn a_tie_on_held_and_refresh_evicts_the_partial_created_first() {
                let t0 = Instant::now();
                let (mut ep, key) = responder(t0);
                let d = first(5, 5, &key);
                let oldest = v4(10, 250, 0, 1, 60000);
                let _ = ep.handle_datagram(t0, oldest, &d);
                for i in 0..255u16 {
                    let _ = ep.handle_datagram(t0, v4(10, 64, 0, 1, 10000 + i), &d);
                }
                assert_eq!(ep.frag_partials_len(), 256);

                let newcomer = v4(10, 65, 0, 1, 4000);
                let _ = ep.handle_datagram(t0, newcomer, &d);
                assert_eq!(ep.frag_partials_len(), 256);
                assert_eq!(
                    ep.frag_partial_held(oldest, 5),
                    None,
                    "the partial created first is the victim"
                );
                assert_eq!(ep.frag_partial_held(newcomer, 5), Some(1));
                for i in 0..255u16 {
                    assert_eq!(
                        ep.frag_partial_held(v4(10, 64, 0, 1, 10000 + i), 5),
                        Some(1),
                        "partial {i} is spared"
                    );
                }
            }
        }
    };
}

frag_extra_tests!(extra_on_mlkem1024, k1024::Suite, msg1_len = 4748);
frag_extra_tests!(extra_on_mlkem768, k768::Suite, msg1_len = 3500);

/// The table's own check of `frag_index` and chunk length, on the table
/// alone (the endpoint's gate stops such fragments first). Broken: without
/// it a malformed fragment opens a partial that holds its slot until it
/// ages out. A well-formed fragment 0 does open one, so a table that
/// refuses everything fails too.
#[test]
fn the_table_refuses_a_malformed_fragment_without_opening_a_partial() {
    let t0 = Instant::now();
    let s = v4(10, 66, 0, 1, 4000);
    // (MSG1_LEN, count, chunk 0's length, the last chunk's length)
    for (msg1_len, count, first_len, last_len) in [(4748, 5, 950, 949), (3500, 3, 1167, 1166)] {
        let mut table = super::frag_table::FragTable::new(256, msg1_len, count);

        assert!(table.accept(t0, s, 1, 0, &[0u8; 10]).is_none());
        assert_eq!(
            table.len(),
            0,
            "{msg1_len}: a wrong-length chunk opened a partial"
        );

        let at_count = u8::try_from(count).expect("count fits u8");
        assert!(
            table
                .accept(t0, s, 2, at_count, &vec![0u8; last_len])
                .is_none()
        );
        assert_eq!(
            table.len(),
            0,
            "{msg1_len}: an index at the count opened a partial"
        );

        assert!(table.accept(t0, s, 3, 0, &vec![0u8; first_len]).is_none());
        assert_eq!(
            table.len(),
            1,
            "{msg1_len}: a well-formed fragment 0 opens a partial"
        );
        assert_eq!(table.held(s, 3), Some(1));
    }
}
