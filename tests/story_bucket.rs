//! Acceptance tests for **ruling 302's endpoint-wide token bucket** at the
//! shell, with two real endpoints on tokio's paused clock (slice S3, T15
//! and T16 of its contract).
//!
//! # Authorship (CLAUDE.md working rule 6)
//!
//! Written blind, from the slice contract's decisions, item signatures and
//! acceptance list alone, against the tree before the slice. The idiom is
//! `tests/story_intro.rs`'s; no code is shared with it.
//!
//! T15 is 302 open point 4's companion to S10, as behaviour: under a flood
//! of copies of one genuine message 1, the bucket admits its burst, drops
//! and counts the rest, spends no DH, and the established connection keeps
//! moving data. Its STORIES.md text is not written here.
//!
//! Every count is a literal (16, 48, 4, 8 ...), never derived from the
//! constants under test. Virtual time only: `tokio::time::sleep` on the
//! paused clock.

#![allow(clippy::items_after_statements)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use slither::config::Config;
use slither::constants::{INIT_PACKET_LEN, PKT_HANDSHAKE_INIT};
use slither::testutil::{Pair, Tap, TestIntro, local, settle};

type Suite = slither::packet::ReferenceSuite;

const PATIENCE: Duration = Duration::from_secs(5);

/// One distinct IPv4 source per `n` (198.51.0.0/16).
fn flood_source(n: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, (n / 256) as u8, (n % 256) as u8)),
        40_000,
    )
}

/// The genuine message 1 the tap saw going to `to` during `establish()`.
fn genuine_msg1(tap: &Tap, to: SocketAddr) -> Vec<u8> {
    tap.snapshot()
        .iter()
        .find(|s| {
            s.dst == to && s.bytes.len() == INIT_PACKET_LEN && s.bytes[0] == PKT_HANDSHAKE_INIT
        })
        .map(|s| s.bytes.clone())
        .expect("fixture: the tap saw no HandshakeInit to replay")
}

/// Accept until one call waits 1 ms with nothing ready; returns what it got.
async fn accept_ready(pair: &Pair) -> Vec<TestIntro> {
    let mut got = Vec::new();
    while let Ok(next) =
        tokio::time::timeout(Duration::from_millis(1), pair.b.endpoint.accept()).await
    {
        got.push(next.expect("the accept queue is open"));
    }
    got
}

async fn write_all(s: &mut slither::shell::SendStream<Suite>, buf: &[u8], what: &str) {
    let mut done = 0usize;
    while done < buf.len() {
        let n = tokio::time::timeout(PATIENCE, s.write(&buf[done..]))
            .await
            .unwrap_or_else(|_| panic!("{what}: write still pending after {PATIENCE:?}"))
            .unwrap_or_else(|e| panic!("{what}: write failed with {e:?}"));
        assert!(
            n >= 1,
            "{what}: a blocked write is `Pending`, never `Ok(0)`"
        );
        done += n;
    }
}

async fn read_exact_eq(r: &mut slither::shell::RecvStream<Suite>, want: &[u8], what: &str) {
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while got.len() < want.len() {
        let n = tokio::time::timeout(PATIENCE, r.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{what}: read still pending after {PATIENCE:?}"))
            .unwrap_or_else(|e| panic!("{what}: read failed with {e:?}"))
            .unwrap_or_else(|| panic!("{what}: stream finished early"));
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, want, "{what}: bytes differ");
}

/// **T15.** Established connections are undisturbed under a flood, and the
/// flood costs the responder its burst of 0-DH parks and nothing else.
///
/// Broken: no bucket surfaces 64; a per-source bucket surfaces 64; a build
/// where the bucket or its drops stall the driver fails the data
/// assertions; a bucket that never refills fails the last arrival; a shell
/// accessor that does not read the core's count fails 48.
#[tokio::test(start_paused = true)]
async fn established_connections_undisturbed_under_flood() {
    local(async {
        let pair = Pair::seeded(0x5138_0302);
        let tap = pair.net.tap();
        let (ca, cb) = pair.establish().await;
        let b_addr = pair.b.addr();

        let bi_a = tokio::time::timeout(PATIENCE, ca.open_bi())
            .await
            .expect("open_bi resolved")
            .expect("open_bi");
        let (mut sa, mut ra) = bi_a.split();
        write_all(&mut sa, b"before", "warm a->b").await;
        let bi_b = tokio::time::timeout(PATIENCE, cb.accept_bi())
            .await
            .expect("accept_bi resolved")
            .expect("accept_bi");
        let (mut sb, mut rb) = bi_b.split();
        read_exact_eq(&mut rb, b"before", "warm a->b").await;
        settle().await;

        let msg1 = genuine_msg1(&tap, b_addr);
        // The bucket refills to its burst.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let dhs_before = pair.b.dhs.get();

        for n in 0..64u32 {
            pair.net.inject(flood_source(n), b_addr, &msg1);
        }
        let held = accept_ready(&pair).await;
        assert_eq!(held.len(), 16, "the bucket admits its burst of 16 of 64");
        assert_eq!(
            pair.b.endpoint.intro_rate_drops(),
            48,
            "48 dropped, counted"
        );
        assert_eq!(
            pair.b.dhs.get(),
            dhs_before,
            "the admitted copies parked at 0 DH; the dropped ones cost nothing"
        );

        write_all(&mut sa, b"during-a", "a->b under flood").await;
        read_exact_eq(&mut rb, b"during-a", "a->b under flood").await;
        write_all(&mut sb, b"during-b", "b->a under flood").await;
        read_exact_eq(&mut ra, b"during-b", "b->a under flood").await;
        assert!(ca.is_established() && cb.is_established());
        assert_eq!(pair.a.endpoint.intro_rate_drops(), 0, "a was not flooded");

        tokio::time::sleep(Duration::from_millis(40)).await;
        pair.net.inject(flood_source(1_000), b_addr, &msg1);
        let late = tokio::time::timeout(PATIENCE, pair.b.endpoint.accept())
            .await
            .expect("a refilled token admits a later arrival")
            .expect("the accept queue is open");
        assert_eq!(
            pair.b.endpoint.intro_rate_drops(),
            48,
            "the late arrival was admitted"
        );
        drop((held, late));
    })
    .await;
}

/// **T16.** The shell builder's settings reach the core bucket: burst, then
/// one per interval.
///
/// Broken: settings not carried from the builder's `Config` to the core
/// (defaults used) yields 12 then 2; no bucket yields 12; a shell accessor
/// reading anything but the core's count fails the counts.
#[tokio::test(start_paused = true)]
async fn the_shell_bucket_admits_its_burst_then_one_per_interval() {
    local(async {
        let config = Config::new().with_intro_rate(10).with_intro_burst(4);
        let pair = Pair::seeded_with(0x5138_0303, config);
        let tap = pair.net.tap();
        let (_ca, _cb) = pair.establish().await;
        let b_addr = pair.b.addr();
        let msg1 = genuine_msg1(&tap, b_addr);
        tokio::time::sleep(Duration::from_secs(1)).await;

        for n in 0..12u32 {
            pair.net.inject(flood_source(n), b_addr, &msg1);
        }
        let first = accept_ready(&pair).await;
        assert_eq!(first.len(), 4, "burst 4");
        assert_eq!(pair.b.endpoint.intro_rate_drops(), 8);

        tokio::time::sleep(Duration::from_millis(100)).await;
        for n in 100..102u32 {
            pair.net.inject(flood_source(n), b_addr, &msg1);
        }
        let second = accept_ready(&pair).await;
        assert_eq!(second.len(), 1, "one token per 100 ms at 10/s");
        assert_eq!(pair.b.endpoint.intro_rate_drops(), 9);
        assert_eq!(pair.a.endpoint.intro_rate_drops(), 0);
        drop((first, second));
    })
    .await;
}
