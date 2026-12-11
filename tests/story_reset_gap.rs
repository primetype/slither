//! A sender that finishes a stream and then resets it while one of its
//! earlier packets is lost.
//!
//! `docs/spec/09-streams.md`, ST-4(1): a sender that abandons a send half
//! sends RESET_STREAM with the final size it actually transmitted, **stops
//! sending the stream's data**, and re-sends the reset until it is
//! acknowledged. ST-4(2): *"A receive half still missing bytes takes the
//! reset."* `SendStream::reset` is legal after `finish()`, so the receiver
//! can hold the FIN-carrying frame, be missing bytes below it, and then get
//! a RESET_STREAM whose final size agrees with that FIN. The lost bytes will
//! never be sent again: unless the reset is taken, the reader waits for
//! them until the connection dies.
//!
//! Both tests run on tokio's paused clock over the in-memory fabric, with a
//! fixed one-way delay so that the reset leaves the sender before any
//! acknowledgement of the stream data can come back.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use slither::constants::MAX_PLAINTEXT;
use slither::error::ReadError;
use slither::testutil::{
    FlakyPolicy, Pair, Tap, TestConnection, TestRecvStream, TestSendStream, local, settle,
};

/// One-way delay on both wires. Longer than nothing happening at the
/// instant the reset is issued, which is all the ordering needs.
const ONE_WAY: Duration = Duration::from_millis(50);

/// Virtual time allowed for a verb that needs one crossing or two.
const PATIENCE: Duration = Duration::from_secs(2);

/// The application's reset code.
const CODE: u64 = 0x2a;

async fn within<F: Future>(fut: F, what: &str) -> F::Output {
    match tokio::time::timeout(PATIENCE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still pending after {PATIENCE:?} of virtual time"),
    }
}

fn payload(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i % 251) as u8).wrapping_add(salt))
        .collect()
}

fn sent_from(tap: &Tap, who: SocketAddr) -> usize {
    tap.snapshot().iter().filter(|s| s.src == who).count()
}

async fn write_all(s: &mut TestSendStream, buf: &[u8], what: &str) {
    let mut done = 0;
    while done < buf.len() {
        let n = within(s.write(&buf[done..]), what)
            .await
            .unwrap_or_else(|e| panic!("{what}: write failed with {e:?}"));
        done += n;
    }
}

async fn read_exactly(r: &mut TestRecvStream, len: usize, what: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    while out.len() < len {
        match within(r.read(&mut buf), what).await {
            Ok(Some(n)) => out.extend_from_slice(&buf[..n]),
            other => panic!("{what}: expected data, got {other:?}"),
        }
    }
    out
}

/// Read until the stream ends one way or the other, keeping what arrived.
async fn read_to_outcome(r: &mut TestRecvStream, what: &str) -> (Vec<u8>, Result<(), ReadError>) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        match within(r.read(&mut buf), what).await {
            Ok(Some(n)) => out.extend_from_slice(&buf[..n]),
            Ok(None) => return (out, Ok(())),
            Err(e) => return (out, Err(e)),
        }
    }
}

/// Establish, open a uni stream, deliver and read a short prefix so the
/// stream is claimed on both sides, and let the path go quiet.
///
/// The connections are returned so the test holds them for its whole run.
async fn claimed_stream(
    pair: &Pair,
) -> (
    TestConnection,
    TestConnection,
    TestSendStream,
    TestRecvStream,
) {
    let (ca, cb) = pair.establish().await;
    let delayed = FlakyPolicy::perfect().with_delay(ONE_WAY, Duration::ZERO);
    pair.a.wire.set_policy(delayed.clone());
    pair.b.wire.set_policy(delayed);

    let prefix = payload(100, 0);
    let mut send = within(ca.open_uni(), "open_uni").await.expect("open_uni");
    write_all(&mut send, &prefix, "prefix write").await;
    let mut recv = within(cb.accept_uni(), "accept_uni")
        .await
        .expect("accept_uni");
    assert_eq!(
        read_exactly(&mut recv, prefix.len(), "prefix read").await,
        prefix
    );

    // Every acknowledgement and credit update for the prefix crosses and is
    // answered, so the next datagram the sender emits is the stream data
    // written below.
    tokio::time::sleep(ONE_WAY * 10).await;
    settle().await;
    (ca, cb, send, recv)
}

/// The first datagram of a multi-packet write is lost; the FIN-carrying
/// datagrams arrive; the sender resets the stream before it could learn of
/// the loss. The reader must observe the reset, with its code, within a
/// bounded virtual time, and must not be handed the bytes past the gap.
#[tokio::test(start_paused = true)]
async fn a_reset_after_finish_reaches_a_reader_that_lost_an_earlier_packet() {
    local(async {
        let pair = Pair::seeded(0x5157_0001);
        let (_ca, _cb, mut send, mut recv) = claimed_stream(&pair).await;
        let tap = pair.net.tap();

        // Drop the very next datagram the sender emits: the first STREAM
        // frame of the body below.
        let armed = sent_from(&tap, pair.a.addr());
        let mut policy = FlakyPolicy::perfect().with_delay(ONE_WAY, Duration::ZERO);
        policy.drop_at = [armed].into_iter().collect();
        pair.a.wire.set_policy(policy);

        let body = payload(3 * MAX_PLAINTEXT, 1);
        write_all(&mut send, &body, "body write").await;
        within(send.finish(), "finish").await.expect("finish");
        settle().await;
        assert!(
            sent_from(&tap, pair.a.addr()) > armed + 1,
            "the body went out in several datagrams, the first of them dropped"
        );

        // No virtual time has passed: nothing the receiver sends can have
        // reached the sender, so the lost range is still unacknowledged.
        send.reset(CODE);
        settle().await;

        let (got, outcome) = read_to_outcome(&mut recv, "read after the reset").await;
        assert_eq!(
            outcome,
            Err(ReadError::Reset(CODE)),
            "ST-4(2): the receive half was missing bytes below its final size, \
             so it takes the reset"
        );
        assert!(
            got.is_empty(),
            "the gap is at the start of the body, so no byte past it is \
             readable; got {} bytes",
            got.len()
        );
    })
    .await;
}

/// The same sequence with nothing lost: every byte and the FIN are in hand
/// when the reset arrives, so the reset is ignored and the reader gets the
/// whole body and a clean end of stream.
#[tokio::test(start_paused = true)]
async fn a_reset_after_finish_is_ignored_by_a_reader_that_has_every_byte() {
    local(async {
        let pair = Pair::seeded(0x5157_0002);
        let (_ca, _cb, mut send, mut recv) = claimed_stream(&pair).await;

        let body = payload(3 * MAX_PLAINTEXT, 1);
        write_all(&mut send, &body, "body write").await;
        within(send.finish(), "finish").await.expect("finish");
        settle().await;
        send.reset(CODE);
        settle().await;

        let (got, outcome) = read_to_outcome(&mut recv, "read after the reset").await;
        assert_eq!(
            outcome,
            Ok(()),
            "ST-4(2): every byte up to the final size and the FIN were in \
             hand, so the reset is ignored"
        );
        assert_eq!(got.len(), body.len());
        assert!(got == body, "the body arrives intact");
    })
    .await;
}
