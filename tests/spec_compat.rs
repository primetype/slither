//! **Pinned invariants of the `compat` adapters, asserted by direct polling.**
//!
//! These are not capability tests. Every assertion here names, in its doc
//! comment, **the broken build it catches**: a bound is only a test if the
//! degenerate case violates it, and a name is not a pin.
//! The instrument is [`std::task::Waker::noop`] plus `Poll::Pending` /
//! `Poll::Ready` matching, not a combinator and not a simulated network,
//! because the assertions are about *how many times* and *in what state* an
//! adapter touches the verb underneath it. Where a network is unavoidable it
//! is [`slither::testutil`] on tokio's **paused clock**; there is no `sleep`.
//!
//! # A point the adapters' documentation leaves open
//!
//! **`Incoming`'s documented `None` looks unreachable in safe code.**
//! `Incoming` is documented to end, because `Endpoint::accept()` yields `None`
//! when the endpoint is closed (the driver has stopped). `driver_stopped` is
//! set only by `Driver::stop`, which runs when the driver task ends — i.e. when
//! the last `Endpoint` handle is dropped (or the driver panics). But
//! `Incoming<'a, I>` **borrows** `&'a Endpoint<I>`, and `Endpoint` is not
//! `Clone`, so while an `Incoming` exists the endpoint cannot be dropped and
//! the driver cannot stop. There is no `Endpoint::close()`. So the
//! terminating condition cannot be produced while the adapter that observes
//! it is alive. It may be intended (the `None` arm is then a defensive one),
//! and no test here can reach it. What *is* pinned is the type:
//! [`adapter_item_types`] fails to compile if `Incoming`'s `Item` becomes
//! a `Result`, which is how a build that made every adapter's item a `Result`
//! would spell "never ends".
//!
//! # What is asserted about the source text rather than about behaviour
//!
//! Three obligations are **not reachable through any value**: the fallback
//! arm of the `WriteError` conversion must not be `unreachable!()`, which
//! cannot be observed without a `WriteError` variant that does not exist
//! yet; "no `VecDeque`, no spawning drainer" is a statement about the shape
//! of a struct; and "no `tokio::spawn`, only `spawn_local`" is a statement
//! about the source. All three are asserted by
//! reading `src/compat/**/*.rs` — see [`compat_source_scan`]'s module
//! section. The scan is deliberately narrow and strips `//` comments first,
//! so prohibitions quoted in rustdoc do not trip it.
//!
//! # What this suite needs from `Cargo.toml`
//!
//! ```toml
//! [[test]]
//! name = "spec_compat"
//! required-features = ["test-util", "sink"]
//! ```
//!
//! Without the stanza, cargo auto-discovers this file *without* its
//! `required-features` (there is no `autotests = false`), and the
//! feature-less `cargo test` fails on `unresolved import slither::compat`.
//!
//! Two dev-dependencies are needed, and one of them has a trap in it:
//!
//! * `tokio` needs **`io-util`** in its dev-dependency feature list —
//!   `AsyncReadExt` / `AsyncWriteExt` live there, and the library's own
//!   `tokio` does not enable it.
//! * `futures-util` needs **`features = ["sink"]`**. This is the trap:
//!   `futures-util`'s `sink` module is **not** in its default features, so a
//!   plain `futures-util = "0.3"` gives `futures_util::stream::Stream` and
//!   **not** `futures_util::sink::Sink` — the compiler says *"found an item
//!   that was configured out"*, which reads like a version problem rather
//!   than a feature one. `SinkExt::send`, which tests of the sinks rely on,
//!   is in that same gated module.

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::sink::Sink;
use futures_util::stream::Stream;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use slither::constants::INITIAL_MAX_STREAM_DATA;
use slither::error::{ConnectionLost, DatagramError, ReadError, WriteError};
use slither::identity::Identity;
use slither::shell::{Intro, Notification};
use slither::testutil::{Pair, local, settle};
// ══════════════════════════════════════════════════════════════════════
// Instruments
// ══════════════════════════════════════════════════════════════════════

/// Virtual-time budget for something that **must** resolve. On the paused
/// clock a resolvable future costs no wall time at all, so this is generous
/// on purpose: it turns a hang into a named failure instead of a dead suite.
const PATIENCE: Duration = Duration::from_secs(5);

/// Await `fut`, failing loudly instead of hanging the suite.
async fn within<F: Future>(fut: F, what: &str) -> F::Output {
    match tokio::time::timeout(PATIENCE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still pending after {PATIENCE:?} of virtual time"),
    }
}

/// A `Context` over [`Waker::noop`] — stable within the MSRV, so the
/// claim-ahead pin needs no dev-dependency.
///
/// A no-op waker is the right instrument precisely *because* it drops
/// wakeups: these tests assert what an adapter did during **one** call, and
/// a real waker would let a driver turn slip in between two assertions.
fn noop_context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

/// Poll a `Stream` **exactly once**.
fn poll_stream_once<S: Stream + Unpin>(s: &mut S) -> Poll<Option<S::Item>> {
    let mut cx = noop_context();
    Pin::new(s).poll_next(&mut cx)
}

/// Poll a `Future` **exactly once**. The instrument for "*immediately*".
fn poll_future_once<F: Future>(mut f: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = noop_context();
    f.as_mut().poll(&mut cx)
}

fn poll_read_once<R: AsyncRead + Unpin>(r: &mut R, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    let mut cx = noop_context();
    Pin::new(r).poll_read(&mut cx, buf)
}

fn poll_write_once<W: AsyncWrite + Unpin>(w: &mut W, buf: &[u8]) -> Poll<io::Result<usize>> {
    let mut cx = noop_context();
    Pin::new(w).poll_write(&mut cx, buf)
}

fn poll_flush_once<W: AsyncWrite + Unpin>(w: &mut W) -> Poll<io::Result<()>> {
    let mut cx = noop_context();
    Pin::new(w).poll_flush(&mut cx)
}

fn poll_shutdown_once<W: AsyncWrite + Unpin>(w: &mut W) -> Poll<io::Result<()>> {
    let mut cx = noop_context();
    Pin::new(w).poll_shutdown(&mut cx)
}

/// Read into a fresh 64-byte buffer and report `(ready, filled)`.
fn read_into<R: AsyncRead + Unpin>(r: &mut R, store: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut rb = ReadBuf::new(store);
    match poll_read_once(r, &mut rb) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
    }
}

// ══════════════════════════════════════════════════════════════════════
// 1. An adapter never claims ahead of its consumer
// ══════════════════════════════════════════════════════════════════════

/// **The most important test in this file.** A `Stream` adapter claims *at
/// most one item, and only from inside `poll_next`*.
///
/// # The broken build this catches
///
/// **A prefetching adapter** — one that loops to drain, keeps a `VecDeque`
/// or `Option<Item>` receive slot, or spawns a read-ahead task. This is the
/// easiest way to get the composability layer wrong, because it looks like
/// an ordinary ergonomic convenience while rebuilding the unbounded
/// intermediate queue the shell must not have (see `src/shell/shared.rs`).
///
/// # Why the obvious test does not catch it
///
/// Polling a `Stream` once and asserting *one item arrived* **passes a
/// prefetching adapter** — it also yields one item; it has merely stolen the
/// rest. So three messages are sent, `messages()` is polled **exactly
/// once**, and the assertion is made on the *verb underneath*:
/// `recv_message()` must be `Ready` with the **second** message on its very
/// first poll. A prefetching adapter has already claimed two and three, so
/// that call finds an empty queue and parks — `Poll::Pending`, and the test
/// fails on the side that separates the two builds.
///
/// The adapter is deliberately **still alive** across that assertion. If it
/// were dropped first, the test would also pass a build that prefetches and
/// then hands everything back on drop, which is not the rule.
#[tokio::test(start_paused = true)]
async fn a_stream_adapter_claims_at_most_one_message_per_poll() {
    local(async {
        let pair = Pair::seeded(0x58);
        let (a, b) = pair.establish().await;

        for m in [&b"one"[..], &b"two"[..], &b"three"[..]] {
            within(b.send_message(m), "send_message")
                .await
                .expect("send_message");
        }
        // Reliable and ordered: after the drivers have had their turns
        // all three are queued in `a`'s core, unclaimed.
        for _ in 0..4 {
            settle().await;
        }

        let mut msgs = a.messages();

        // Exactly one poll. Not `next().await`, which polls until Ready and
        // would blur "how many times" — the whole assertion.
        match poll_stream_once(&mut msgs) {
            Poll::Ready(Some(Ok(m))) => assert_eq!(
                m.as_slice(),
                b"one",
                "the adapter must yield the messages in the order the verb does"
            ),
            Poll::Ready(Some(Err(e))) => panic!("messages() failed: {e:?}"),
            Poll::Ready(None) => panic!("messages() ended on a live connection"),
            Poll::Pending => {
                panic!(
                    "messages() parked with three messages queued — a fixture problem, not an adapter claim"
                )
            }
        }

        // `msgs` is still alive and still borrowing `a`. Both verbs take
        // `&self`, so the two shared borrows coexist.
        let recv = pin!(a.recv_message());
        match poll_future_once(recv) {
            Poll::Ready(Ok(m)) => assert_eq!(
                m.as_slice(),
                b"two",
                "one `poll_next` must claim exactly one item, so the verb \
                 underneath still owns messages two and three"
            ),
            Poll::Pending => panic!(
                "CLAIMED AHEAD: one `poll_next` claimed more than one item. \
                 `recv_message()` parked, so the adapter has swallowed messages two \
                 and three into an intermediate queue — the unbounded shell queue \
                 that flow control forbids."
            ),
            Poll::Ready(Err(e)) => panic!("recv_message() failed: {e:?}"),
        }

        drop(msgs);
    })
    .await;
}

/// The same rule over the **unreliable** face, where no ordering is promised
/// at all — so the assertion is *that an item remains*, not which one.
///
/// # The broken build this catches
///
/// The same prefetching adapter as above, built only on `datagrams()`. A
/// build could plausibly get `Messages` right and `Datagrams` wrong: the
/// datagram queue is bounded and drop-oldest, which makes "drain it
/// while we're here" look *more* defensible rather than less.
///
/// The separating side is `recv_datagram()` being **`Ready` on its first
/// poll**: a prefetcher has taken all three, so it parks.
#[tokio::test(start_paused = true)]
async fn a_stream_adapter_claims_at_most_one_datagram_per_poll() {
    local(async {
        let pair = Pair::seeded(0x59);
        let (a, b) = pair.establish().await;

        for d in [&b"alpha"[..], &b"bravo"[..], &b"charlie"[..]] {
            b.send_datagram(d).expect("send_datagram");
        }
        for _ in 0..4 {
            settle().await;
        }

        let mut dgrams = a.datagrams();

        let first = match poll_stream_once(&mut dgrams) {
            Poll::Ready(Some(Ok(d))) => d,
            Poll::Ready(Some(Err(e))) => panic!("datagrams() failed: {e:?}"),
            Poll::Ready(None) => panic!("datagrams() ended on a live connection"),
            Poll::Pending => panic!("datagrams() parked with three queued — fixture problem"),
        };

        let recv = pin!(a.recv_datagram());
        match poll_future_once(recv) {
            Poll::Ready(Ok(d)) => assert_ne!(
                d, first,
                "the verb re-delivered the datagram the adapter already claimed"
            ),
            Poll::Pending => panic!(
                "CLAIMED AHEAD on `datagrams()`: `recv_datagram()` parked, so one \
                 `poll_next` claimed more than one datagram."
            ),
            Poll::Ready(Err(e)) => panic!("recv_datagram() failed: {e:?}"),
        }

        drop(dgrams);
    })
    .await;
}

/// The same rule over an **accept** face, where the item is a handle rather
/// than a buffer.
///
/// `incoming_bi` is used rather than `incoming_uni` deliberately: drawing from
/// `messages()` and `incoming_uni()` on one connection is documented as a
/// programming error, and a test suite should not model the shape its own docs
/// forbid.
///
/// # The broken build this catches
///
/// A prefetching `IncomingBi`. This one is the most costly version of the
/// defect: a claimed-but-unconsumed `BiStream` is a **live handle** whose
/// `Drop` resets the stream, so a prefetcher does not merely delay streams
/// two and three — dropping the adapter destroys them. `accept_bi()` parking
/// is the separating observation.
#[tokio::test(start_paused = true)]
async fn a_stream_adapter_claims_at_most_one_incoming_stream_per_poll() {
    local(async {
        let pair = Pair::seeded(0x5A);
        let (a, b) = pair.establish().await;

        // Three bidirectional streams, each announced by a byte of data so
        // the peer certainly sees all three before anything is claimed.
        let mut openers = Vec::new();
        for tag in [1u8, 2, 3] {
            let mut s = within(b.open_bi(), "open_bi").await.expect("open_bi");
            within(s.write_all(&[tag]), "write_all")
                .await
                .expect("write_all");
            openers.push(s);
        }
        for _ in 0..4 {
            settle().await;
        }

        let mut incoming = a.incoming_bi();

        match poll_stream_once(&mut incoming) {
            Poll::Ready(Some(Ok(_first))) => {}
            Poll::Ready(Some(Err(e))) => panic!("incoming_bi() failed: {e:?}"),
            Poll::Ready(None) => panic!("incoming_bi() ended on a live connection"),
            Poll::Pending => panic!("incoming_bi() parked with three streams pending — fixture"),
        }

        let accept = pin!(a.accept_bi());
        match poll_future_once(accept) {
            Poll::Ready(Ok(_second)) => {}
            Poll::Pending => panic!(
                "CLAIMED AHEAD on `incoming_bi()`: `accept_bi()` parked, so one \
                 `poll_next` claimed more than one stream. A claimed-but-unconsumed \
                 `BiStream` is a live handle whose `Drop` resets the stream."
            ),
            Poll::Ready(Err(e)) => panic!("accept_bi() failed: {e:?}"),
        }

        drop(incoming);
        drop(openers);
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// 2. The `io::ErrorKind` table, row by row
// ══════════════════════════════════════════════════════════════════════

/// Every `ConnectionLost` variant, once. Seven, and the table has seven
/// rows for it: the list is exhaustive.
fn all_connection_lost() -> Vec<ConnectionLost> {
    vec![
        ConnectionLost::TimedOut,
        ConnectionLost::NonceExhausted,
        ConnectionLost::LocallyClosed,
        ConnectionLost::PeerClosed {
            code: 7,
            reason: b"bye".to_vec(),
        },
        ConnectionLost::ProtocolViolation { code: 9 },
        ConnectionLost::Replaced,
        ConnectionLost::EndpointDropped,
    ]
}

/// The **read** column of the `io::ErrorKind` table, transcribed. Eight rows:
/// `Finished` is not a `ReadError`.
fn read_table() -> Vec<(ReadError, io::ErrorKind)> {
    use io::ErrorKind as K;
    vec![
        (ReadError::Reset(7), K::ConnectionReset),
        (ConnectionLost::TimedOut.into(), K::TimedOut),
        (ConnectionLost::NonceExhausted.into(), K::ConnectionAborted),
        (ConnectionLost::LocallyClosed.into(), K::NotConnected),
        (
            ConnectionLost::PeerClosed {
                code: 7,
                reason: b"bye".to_vec(),
            }
            .into(),
            K::ConnectionAborted,
        ),
        (
            ConnectionLost::ProtocolViolation { code: 9 }.into(),
            K::ConnectionAborted,
        ),
        (ConnectionLost::Replaced.into(), K::ConnectionAborted),
        (ConnectionLost::EndpointDropped.into(), K::NotConnected),
    ]
}

/// The **write** column of the `io::ErrorKind` table, transcribed. Nine rows.
fn write_table() -> Vec<(WriteError, io::ErrorKind)> {
    use io::ErrorKind as K;
    vec![
        (WriteError::Reset(7), K::ConnectionReset),
        (WriteError::Finished, K::BrokenPipe),
        (ConnectionLost::TimedOut.into(), K::TimedOut),
        (ConnectionLost::NonceExhausted.into(), K::BrokenPipe),
        (ConnectionLost::LocallyClosed.into(), K::NotConnected),
        (
            ConnectionLost::PeerClosed {
                code: 7,
                reason: b"bye".to_vec(),
            }
            .into(),
            K::BrokenPipe,
        ),
        (
            ConnectionLost::ProtocolViolation { code: 9 }.into(),
            K::BrokenPipe,
        ),
        (ConnectionLost::Replaced.into(), K::BrokenPipe),
        (ConnectionLost::EndpointDropped.into(), K::NotConnected),
    ]
}

/// The read column, **row by row**.
///
/// # The broken build this catches
///
/// Any build that collapses the column. The two natural collapses are
/// "all `ConnectionLost` → `NotConnected`" and "everything not a reset →
/// `Other`". Both fail here on the first non-matching row. `TimedOut` is the
/// row that matters most: `io::ErrorKind::TimedOut` exists and a
/// `DEAD_TIMEOUT` death is what it names; collapsing it makes every death
/// look alike to a consumer whose only view is `io::Error`.
#[test]
fn read_error_kinds_match_the_ratified_table() {
    for (err, want) in read_table() {
        let got = io::Error::from(err.clone());
        assert_eq!(
            got.kind(),
            want,
            "read row for {err:?}: expected {want:?}, got {:?}",
            got.kind()
        );
    }
}

/// The write column, **row by row**.
///
/// # The broken build this catches
///
/// The same collapses, plus **`WriteError::Finished`**, which has no
/// `ReadError` counterpart. A build that never considered it reaches
/// the `#[non_exhaustive]` fallback and answers `Other`, and write-after-
/// finish — the archetypal broken pipe — stops being recognisable to any
/// consumer whose only view is `io::Error`.
#[test]
fn write_error_kinds_match_the_ratified_table() {
    for (err, want) in write_table() {
        let got = io::Error::from(err.clone());
        assert_eq!(
            got.kind(),
            want,
            "write row for {err:?}: expected {want:?}, got {:?}",
            got.kind()
        );
    }
}

/// The **rule**, rather than the table: the split is by *variant*, not by
/// read/write *direction*.
///
/// # Why this exists next to the two row-by-row tests
///
/// The row tests would catch a direction-split build, but only as eight
/// unexplained row failures. This one states the rule, and it is **two
/// sided**:
///
/// * a build that split by **direction** (every read one kind, every write
///   another) fails the `same` half — `Reset`, `TimedOut`, `LocallyClosed`
///   and `EndpointDropped` must map **identically** in both directions;
/// * a build that ignored direction entirely (one shared `impl`, or a
///   `From<ConnectionLost>` both delegate to) fails the `differ` half —
///   `NonceExhausted`, `PeerClosed`, `ProtocolViolation` and `Replaced` are
///   `ConnectionAborted` on read and `BrokenPipe` on write.
///
/// Neither half alone separates the three builds; together they do.
#[test]
fn the_kind_split_is_by_variant_not_by_direction() {
    use io::ErrorKind as K;

    let same = [
        (ConnectionLost::TimedOut, K::TimedOut),
        (ConnectionLost::LocallyClosed, K::NotConnected),
        (ConnectionLost::EndpointDropped, K::NotConnected),
    ];
    for (lost, want) in same {
        let r = io::Error::from(ReadError::from(lost.clone()));
        let w = io::Error::from(WriteError::from(lost.clone()));
        assert_eq!(r.kind(), want, "read {lost:?}");
        assert_eq!(
            w.kind(),
            want,
            "{lost:?} maps identically in both directions — the split is by \
             variant, so a direction split is wrong here"
        );
    }
    // `Reset` carries a code and is not a `ConnectionLost`; same rule.
    assert_eq!(
        io::Error::from(ReadError::Reset(1)).kind(),
        K::ConnectionReset
    );
    assert_eq!(
        io::Error::from(WriteError::Reset(1)).kind(),
        K::ConnectionReset
    );

    let differ = [
        ConnectionLost::NonceExhausted,
        ConnectionLost::PeerClosed {
            code: 3,
            reason: Vec::new(),
        },
        ConnectionLost::ProtocolViolation { code: 4 },
        ConnectionLost::Replaced,
    ];
    for lost in differ {
        let r = io::Error::from(ReadError::from(lost.clone()));
        let w = io::Error::from(WriteError::from(lost.clone()));
        assert_eq!(r.kind(), K::ConnectionAborted, "read {lost:?}");
        assert_eq!(w.kind(), K::BrokenPipe, "write {lost:?}");
        assert_ne!(
            r.kind(),
            w.kind(),
            "{lost:?} must differ by direction — a single shared conversion, or \
             one `From<ConnectionLost>` both arms delegate to, collapses this row"
        );
    }
}

/// Every arm constructs `io::Error::new(kind, err)`, so the original
/// downcasts back out.
///
/// # The broken build this catches
///
/// `io::Error::from(kind)` — the one-liner that satisfies every `ErrorKind`
/// assertion above and returns `None` from `into_inner()`. Under it a stream
/// reset's `u64` **code** is unrecoverable, because the `AsyncRead` surface
/// is the only place it appears, so the requirement that a reset surface as
/// `ConnectionReset` rather than a silent truncation would be met in kind
/// and not in detail. `PeerClosed`'s `code` and `reason` go the same way.
#[test]
fn the_inner_read_error_is_preserved_with_its_payload() {
    for (err, _) in read_table() {
        let io_err = io::Error::from(err.clone());
        let inner = io_err
            .into_inner()
            .unwrap_or_else(|| panic!("{err:?} lost its inner error — `io::Error::new` ?"));
        let recovered = *inner
            .downcast::<ReadError>()
            .unwrap_or_else(|_| panic!("{err:?} did not downcast back to `ReadError`"));
        assert_eq!(recovered, err, "the payload must survive the round trip");
    }

    // Named explicitly because the code is the part only `AsyncRead` can
    // reach, and `u64::MAX` is the value a truncating conversion mangles.
    let io_err = io::Error::from(ReadError::Reset(u64::MAX));
    let inner = *io_err
        .into_inner()
        .expect("inner error")
        .downcast::<ReadError>()
        .expect("downcast");
    assert_eq!(inner, ReadError::Reset(u64::MAX));
}

/// The write half of the same rule, including `Finished` and a full-width code.
#[test]
fn the_inner_write_error_is_preserved_with_its_payload() {
    for (err, _) in write_table() {
        let io_err = io::Error::from(err.clone());
        let inner = io_err
            .into_inner()
            .unwrap_or_else(|| panic!("{err:?} lost its inner error"));
        let recovered = *inner
            .downcast::<WriteError>()
            .unwrap_or_else(|_| panic!("{err:?} did not downcast back to `WriteError`"));
        assert_eq!(recovered, err, "the payload must survive the round trip");
    }

    let io_err = io::Error::from(WriteError::Reset(u64::MAX));
    let inner = *io_err
        .into_inner()
        .expect("inner error")
        .downcast::<WriteError>()
        .expect("downcast");
    assert_eq!(inner, WriteError::Reset(u64::MAX));
}

/// The conversion is **total and non-panicking** over every constructible
/// variant, and the two enums are not confusable at the downcast.
///
/// # The broken build this catches
///
/// A conversion that panics on some arm — and, separately, one that boxes
/// the *wrong* type, so `downcast::<ReadError>()` succeeds on a value that
/// came from a `WriteError`. The second is not hypothetical: both arms are
/// written in the same `impl` block minutes apart.
///
/// # What is *not* reachable from here, and why
///
/// The rule that the `_ =>` arm maps to `Other` and **must not** be
/// `unreachable!()` cannot be observed from any value: the arm exists for
/// a variant `WriteError` does not have yet (a `Stopped` variant is
/// reserved), and no test can construct one. `src/error.rs`'s own fence
/// records the same limitation from the other side — `#[non_exhaustive]` has no
/// effect *within* the defining crate, and full effect here in `tests/`,
/// which is why the matches below are written with wildcards they cannot
/// avoid. [`compat_source_scan`] is the only available instrument.
#[test]
fn the_conversions_are_total_and_not_confusable() {
    for lost in all_connection_lost() {
        let r = io::Error::from(ReadError::from(lost.clone()));
        assert!(
            r.into_inner()
                .expect("inner")
                .downcast::<WriteError>()
                .is_err(),
            "a `ReadError` conversion boxed a `WriteError` for {lost:?}"
        );
        let w = io::Error::from(WriteError::from(lost.clone()));
        assert!(
            w.into_inner()
                .expect("inner")
                .downcast::<ReadError>()
                .is_err(),
            "a `WriteError` conversion boxed a `ReadError` for {lost:?}"
        );
    }
    assert_eq!(
        all_connection_lost().len(),
        7,
        "the table has seven `ConnectionLost` rows"
    );
    assert_eq!(read_table().len(), 8, "the read column has eight rows");
    assert_eq!(write_table().len(), 9, "the write column has nine rows");
}

// ══════════════════════════════════════════════════════════════════════
// 3. `poll_flush` is a no-op returning `Ready`
// ══════════════════════════════════════════════════════════════════════

/// `AsyncWrite::flush` is **not** delivery confirmation: `poll_flush` is
/// `Poll::Ready(Ok(()))`, unconditionally, and touches nothing — not the
/// cell, not the core, not the driver.
///
/// # The broken build this catches
///
/// **`poll_flush` routed to `poll_acked`** — a second, weaker `acked()`, and
/// the single most natural mistake in the impl, because `flush` reads like it
/// should mean something. Here it parks: bytes are written and **no driver
/// turn has run between the write and the flush** (both are synchronous polls,
/// with no `await` between them), so the peer cannot possibly have
/// acknowledged. `Pending` is the separating observation, and a no-op flush
/// cannot produce it.
#[tokio::test(start_paused = true)]
async fn poll_flush_is_ready_with_unacknowledged_bytes_outstanding() {
    local(async {
        let pair = Pair::seeded(0x56);
        let (a, _b) = pair.establish().await;

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");

        let n = match poll_write_once(&mut s, b"unacknowledged") {
            Poll::Ready(Ok(n)) => n,
            other => panic!("poll_write: {other:?}"),
        };
        assert_eq!(n, b"unacknowledged".len());

        match poll_flush_once(&mut s) {
            Poll::Ready(Ok(())) => {}
            Poll::Pending => panic!(
                "`poll_flush` parked with bytes unacknowledged, so it \
                 is a second, weaker `acked()`. `AsyncWrite::flush` is not delivery \
                 confirmation; `SendStream::acked` is the verb that means acknowledged."
            ),
            Poll::Ready(Err(e)) => panic!("`poll_flush` failed: {e}"),
        }
    })
    .await;
}

/// The *"touches nothing"* half of the `poll_flush` rule, made observable.
///
/// # The broken build this catches
///
/// Any `poll_flush` that consults the connection's state at all. On a dead
/// connection the cell is latched, so a flush that reads it answers
/// `Ready(Err(BrokenPipe))` — while the rule is `Ready(Ok(()))`
/// **unconditionally**. This is the assertion that separates
/// "returns `Ready` because there is nothing to do" from "returns `Ready`
/// because it asked and the answer happened to be yes".
///
/// A reading of "unconditionally" as *"unconditionally `Ready`, but `Err`
/// once dead"* is exactly what this test rejects.
#[tokio::test(start_paused = true)]
async fn poll_flush_is_ready_ok_even_after_the_connection_dies() {
    local(async {
        let pair = Pair::seeded(0x561);
        let (a, _b) = pair.establish().await;

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");
        assert!(matches!(
            poll_write_once(&mut s, b"before the end"),
            Poll::Ready(Ok(_))
        ));

        a.close(0, b"").await;
        settle().await;

        match poll_flush_once(&mut s) {
            Poll::Ready(Ok(())) => {}
            Poll::Pending => panic!("`poll_flush` parked on a dead connection"),
            Poll::Ready(Err(e)) => panic!(
                "`poll_flush` is `Ready(Ok(()))` \
                 *unconditionally* and touches neither the cell nor the core, so it \
                 cannot observe the death — got {e} ({:?})",
                e.kind()
            ),
        }
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// 4. `poll_shutdown` is `finish()` *and then* `acked()`
// ══════════════════════════════════════════════════════════════════════

/// `poll_shutdown` finishes the stream and then waits for the acknowledgement.
/// The weaker reading — `finish()` alone — loses its tail at the path's loss
/// rate, silently, through the `AsyncWrite` surface, for an application that
/// never touches `close()`.
///
/// # The broken build this catches
///
/// **`poll_shutdown` = `poll_finish` alone.** `poll_finish` is always `Ready`
/// on the first poll (sealing is synchronous), so that build answers
/// `Ready(Ok(()))` immediately — here, with the payload not yet transmitted,
/// let alone acknowledged, because no driver turn has run since the write.
/// `Pending` is the only answer the correct build can give, so the two are
/// separated exactly.
///
/// The positive half matters as much: a build that parks *for ever* would
/// pass the first assertion. `shutdown()` must then resolve `Ok(())` once
/// the peer has acknowledged.
#[tokio::test(start_paused = true)]
async fn poll_shutdown_waits_for_the_acknowledgement_not_just_the_fin() {
    local(async {
        let pair = Pair::seeded(0x57);
        let (a, b) = pair.establish().await;

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");
        let payload = b"the tail of the transfer";
        assert_eq!(
            match poll_write_once(&mut s, payload) {
                Poll::Ready(Ok(n)) => n,
                other => panic!("poll_write: {other:?}"),
            },
            payload.len()
        );

        // No `await` since the write: the drivers have not run, so nothing
        // is on the wire and nothing can have been acknowledged.
        match poll_shutdown_once(&mut s) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => panic!(
                "`poll_shutdown` resolved before the peer could \
                 acknowledge — it is `finish()` alone. `copy(..).await; shutdown().await` \
                 then loses its tail at the path's loss rate, silently."
            ),
            Poll::Ready(Err(e)) => panic!("poll_shutdown failed early: {e}"),
        }

        // The positive half: it does resolve, and the data really arrives.
        let mut r = within(b.accept_uni(), "accept_uni")
            .await
            .expect("accept_uni");
        within(s.shutdown(), "shutdown")
            .await
            .expect("shutdown resolved Ok");

        let mut got = Vec::new();
        within(r.read_to_end(&mut got), "read_to_end")
            .await
            .expect("read_to_end");
        assert_eq!(
            got.as_slice(),
            payload,
            "the tail must survive the shutdown that waited for it"
        );
    })
    .await;
}

/// The bound on `poll_shutdown`: it cannot hang past the connection's own
/// death; a dying connection resolves the wait in error.
///
/// # The broken build this catches
///
/// A `poll_shutdown` that waits on the acknowledgement **without** the death
/// path — the obvious over-correction from the previous test. It hangs for
/// ever, and `within` turns that into a named failure instead of a dead
/// suite. A fixture that can only lose packets cannot express "the wait never
/// ends", so the bound has to be asserted with an explicit deadline.
///
/// The `ErrorKind` is asserted too, which joins this to the table above: the
/// peer closed, so this is the `ConnectionLost(PeerClosed)` **write** row,
/// `BrokenPipe` — *a peer that went away under a writer*.
#[tokio::test(start_paused = true)]
async fn poll_shutdown_resolves_in_error_when_the_connection_dies() {
    local(async {
        let pair = Pair::seeded(0x571);
        let (a, b) = pair.establish().await;

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");
        assert!(matches!(
            poll_write_once(&mut s, b"never acknowledged"),
            Poll::Ready(Ok(_))
        ));
        assert!(
            matches!(poll_shutdown_once(&mut s), Poll::Pending),
            "precondition: the shutdown is waiting for an acknowledgement"
        );

        b.close(7, b"bye").await;
        settle().await;

        let e = within(s.shutdown(), "shutdown after the connection died")
            .await
            .expect_err("a dying connection must resolve the wait in error");
        assert_eq!(
            e.kind(),
            io::ErrorKind::BrokenPipe,
            "`ConnectionLost(PeerClosed)` on the write side is `BrokenPipe` — \
             a peer that went away under a writer"
        );
    })
    .await;
}

/// `poll_shutdown` needs no stored state: a second `finish()` is `Ok(())`, so
/// there must be no `shutdown_started: bool`.
///
/// # The broken build this catches
///
/// One that re-enters `poll_shutdown` after a `Pending` from `poll_acked`,
/// calls `poll_finish` again, and **propagates** the second call's answer as
/// an error — `WriteError::Finished`, mapped to `BrokenPipe`. Under it a
/// plain `AsyncWriteExt::shutdown()` fails on any stream whose
/// acknowledgement does not arrive on the first poll, which is every stream
/// on a real network. One poll cannot see it; this polls five times before
/// letting the shutdown complete.
#[tokio::test(start_paused = true)]
async fn poll_shutdown_is_idempotent_across_repeated_polls() {
    local(async {
        let pair = Pair::seeded(0x572);
        let (a, b) = pair.establish().await;

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");
        assert!(matches!(
            poll_write_once(&mut s, b"polled repeatedly"),
            Poll::Ready(Ok(_))
        ));

        for i in 0..5 {
            match poll_shutdown_once(&mut s) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => panic!(
                    "poll {i}: resolved before any driver turn — the `acked()` half \
                     is missing"
                ),
                Poll::Ready(Err(e)) => panic!(
                    "poll {i}: re-entering `poll_shutdown` calls \
                     `poll_finish` again *harmlessly*, because a second `finish()` is \
                     `Ok(())`. Got {e} ({:?}).",
                    e.kind()
                ),
            }
        }

        let mut r = within(b.accept_uni(), "accept_uni")
            .await
            .expect("accept_uni");
        within(s.shutdown(), "shutdown")
            .await
            .expect("shutdown resolved Ok");
        let mut got = Vec::new();
        within(r.read_to_end(&mut got), "read_to_end")
            .await
            .expect("read_to_end");
        assert_eq!(got.as_slice(), b"polled repeatedly");
    })
    .await;
}

/// `poll_shutdown` shuts down the send half only. It does not touch, abandon
/// or reset the receive half — a half-closed `BiStream` is the shape
/// `copy_bidirectional` and every request/response protocol relies on.
///
/// # The broken build this catches
///
/// A `BiStream` shutdown that also finishes, drops or resets the **receive**
/// half. Every request/response exchange breaks under it, and it breaks in
/// the direction that looks like a peer problem: the request arrives, the
/// reply is written, and the originator reads zero bytes. `BiStream`'s own
/// rustdoc records the sibling defect — a build that implemented `Drop` and
/// forgot one half *"would pass any test that checked only the other"* — so
/// this test checks the other.
#[tokio::test(start_paused = true)]
async fn bistream_shutdown_closes_only_the_send_half() {
    local(async {
        let pair = Pair::seeded(0x573);
        let (a, b) = pair.establish().await;

        let request = b"GET /".as_slice();
        let response = b"200 OK, after the requester half-closed".as_slice();

        let mut ab = within(a.open_bi(), "open_bi").await.expect("open_bi");
        within(ab.write_all(request), "write request")
            .await
            .expect("write_all");

        let mut ba = within(b.accept_bi(), "accept_bi").await.expect("accept_bi");

        // The requester half-closes: FIN on its send half, receive half live.
        within(ab.shutdown(), "requester shutdown")
            .await
            .expect("shutdown");

        let mut got = Vec::new();
        within(ba.read_to_end(&mut got), "responder read_to_end")
            .await
            .expect("read_to_end");
        assert_eq!(got.as_slice(), request);

        // The reply is written *after* the requester's shutdown.
        within(ba.write_all(response), "write response")
            .await
            .expect("write_all");
        within(ba.shutdown(), "responder shutdown")
            .await
            .expect("shutdown");

        let mut back = Vec::new();
        within(ab.read_to_end(&mut back), "requester read_to_end")
            .await
            .expect(
                "`poll_shutdown` on a `BiStream` shuts down the send half \
                 only; the receive half must survive it",
            );
        assert_eq!(
            back.as_slice(),
            response,
            "the receive half was touched by the send half's shutdown — a half-closed \
             `BiStream` is the shape every request/response protocol relies on"
        );
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// 5. The `Result`-carrying adapters never end
// ══════════════════════════════════════════════════════════════════════

/// Poll a dead face **repeatedly** and require `Some(Err(..))` every time.
///
/// The leading drain exists for `notifications()`: a notification generated
/// before the death is not lost to it, so the first item after a close may
/// legitimately be `Ok`.
fn assert_never_ends<T, S>(s: &mut S, what: &str)
where
    S: Stream<Item = Result<T, ConnectionLost>> + Unpin,
{
    let mut lost: Option<ConnectionLost> = None;
    for _ in 0..8 {
        match poll_stream_once(s) {
            Poll::Ready(Some(Err(e))) => {
                lost = Some(e);
                break;
            }
            Poll::Ready(Some(Ok(_))) => continue,
            Poll::Ready(None) => panic!(
                "{what}: yielded `None`. The `Result`-carrying faces \
                 never end; `None` destroys the death *reason*, which is the only thing a \
                 consumer draining this face ever learns about why it stopped."
            ),
            Poll::Pending => panic!("{what}: parked on a dead connection"),
        }
    }
    let lost = lost.unwrap_or_else(|| panic!("{what}: never reported the death at all"));

    // Repeatedly. The degenerate build — one `bool` per adapter, `Some(Err)`
    // once and then `None` — passes a single-poll assertion, and it is the
    // *better ergonomics* alternative that was declined. So the pin has to
    // be on the second poll onward.
    for i in 0..8 {
        match poll_stream_once(s) {
            Poll::Ready(Some(Err(e))) => assert_eq!(
                e, lost,
                "{what}: poll {i} reported a different death — `ConnectionLost` is `Clone` \
                 so that the same value is re-reported indefinitely"
            ),
            Poll::Ready(None) => panic!(
                "{what}: ended at repeat poll {i}. This is the \
                 `Some(Err(..))`-once-then-`None` build: it passes any single-poll test."
            ),
            Poll::Ready(Some(Ok(_))) => panic!("{what}: yielded an item after the death"),
            Poll::Pending => panic!("{what}: parked at repeat poll {i} on a dead connection"),
        }
    }
}

/// The never-ends rule over four of the five `Result`-carrying faces.
///
/// `incoming_uni()` is deliberately **not** here: drawing from `messages()`
/// and `incoming_uni()` on one connection is documented as a programming
/// error, so it gets its own connection in the next test rather than a
/// shared one.
///
/// # The broken build this catches
///
/// See [`assert_never_ends`]: the one-`bool` build that ends after the first
/// error. It is the *more ergonomic* design — it gives
/// `while let Some(x) = s.next().await` a terminating shape and matches what
/// `Framed` does — which is exactly why the rule needs a pin.
#[tokio::test(start_paused = true)]
async fn the_result_carrying_faces_never_end() {
    local(async {
        let pair = Pair::seeded(0x226);
        let (a, _b) = pair.establish().await;

        a.close(0, b"").await;
        settle().await;

        let mut messages = a.messages();
        assert_never_ends(&mut messages, "messages()");

        let mut datagrams = a.datagrams();
        assert_never_ends(&mut datagrams, "datagrams()");

        let mut incoming_bi = a.incoming_bi();
        assert_never_ends(&mut incoming_bi, "incoming_bi()");

        let mut notifications = a.notifications();
        assert_never_ends(&mut notifications, "notifications()");
    })
    .await;
}

/// The never-ends rule for `incoming_uni()`, on a connection of its own so that
/// the one-face-per-connection rule is not violated by the test suite itself.
#[tokio::test(start_paused = true)]
async fn incoming_uni_never_ends() {
    local(async {
        let pair = Pair::seeded(0x2261);
        let (a, _b) = pair.establish().await;

        a.close(0, b"").await;
        settle().await;

        let mut incoming_uni = a.incoming_uni();
        assert_never_ends(&mut incoming_uni, "incoming_uni()");
    })
    .await;
}

/// The **item types**, pinned at compile time.
///
/// # The broken build this catches
///
/// A build that applied the never-ends rule uniformly and made `Incoming`'s
/// item a `Result` too. `Incoming<'a, I>` yields `Intro<I>`, **not** a
/// `Result`, because `Endpoint::accept()` returns `Option<Intro<I>>` and its
/// `None` means the endpoint is closed. Nothing at run time distinguishes the
/// two on a live endpoint, so the pin has to be on the type; this fails to
/// compile rather than failing to pass.
///
/// It also pins the other five item types against a build that unwrapped the
/// `Result` for ergonomics, which would silently discard the death reason.
#[allow(dead_code)]
mod adapter_item_types {
    use super::*;
    use slither::packet::Handshake;

    fn is_stream_of<I, S: Stream<Item = I>>(_: S) {}

    fn messages<S: Handshake>(m: slither::compat::Messages<'_, S>) {
        is_stream_of::<Result<Vec<u8>, ConnectionLost>, _>(m);
    }
    fn datagrams<S: Handshake>(d: slither::compat::Datagrams<'_, S>) {
        is_stream_of::<Result<Vec<u8>, ConnectionLost>, _>(d);
    }
    fn incoming_bi<S: Handshake>(i: slither::compat::IncomingBi<'_, S>) {
        is_stream_of::<Result<slither::shell::BiStream<S>, ConnectionLost>, _>(i);
    }
    fn incoming_uni<S: Handshake>(i: slither::compat::IncomingUni<'_, S>) {
        is_stream_of::<Result<slither::shell::RecvStream<S>, ConnectionLost>, _>(i);
    }
    fn notifications<S: Handshake>(n: slither::compat::Notifications<'_, S>) {
        is_stream_of::<Result<Notification, ConnectionLost>, _>(n);
    }

    /// The exception, and the reason this module exists.
    fn incoming<I: Identity>(i: slither::compat::Incoming<'_, I>) {
        is_stream_of::<Intro<I>, _>(i);
    }
}

// ══════════════════════════════════════════════════════════════════════
// 6. The empty-buffer rules
// ══════════════════════════════════════════════════════════════════════

/// Set up one unidirectional stream, deliver `data`, and hand back the
/// receive half **drained or not** as asked.
///
/// The sender is returned alive: dropping a `SendStream` resets its stream.
async fn uni_with_data(
    conn_a: &slither::testutil::TestConnection,
    conn_b: &slither::testutil::TestConnection,
    data: &[u8],
) -> (
    slither::testutil::TestSendStream,
    slither::testutil::TestRecvStream,
) {
    let mut s = within(conn_a.open_uni(), "open_uni")
        .await
        .expect("open_uni");
    within(s.write_all(data), "write_all")
        .await
        .expect("write_all");
    let r = within(conn_b.accept_uni(), "accept_uni")
        .await
        .expect("accept_uni");
    for _ in 0..4 {
        settle().await;
    }
    (s, r)
}

/// The adapter short-circuits `buf.remaining() == 0` **itself** and never
/// hands `RecvStream::poll_read` an empty slice.
///
/// # The broken build this catches
///
/// One that forwards the empty slice, gets `Ok(Some(0))` — whose
/// documented meaning is *park* — maps it through a `ReadBuf` that filled
/// nothing, and **latches that as end-of-file**, because at the `AsyncRead`
/// surface a zero fill *is* EOF. The data still queued behind it is then
/// unreachable for ever. `Ok(Some(0))` = park and `Ok(None)` = end of stream
/// is the distinction the rule exists to protect, and it is easy to get
/// backwards.
///
/// The separating assertion is the **second** read: the payload must still
/// be there. A build that returned `Ready` from the empty read and stopped
/// there is indistinguishable from the correct one until you ask for the
/// data.
#[tokio::test(start_paused = true)]
async fn an_empty_read_buf_neither_consumes_nor_latches_end_of_file() {
    local(async {
        let pair = Pair::seeded(0x119);
        let (a, b) = pair.establish().await;
        let payload = b"still here after the empty read".as_slice();
        let (_s, mut r) = uni_with_data(&a, &b, payload).await;

        let mut nothing: [u8; 0] = [];
        let mut empty = ReadBuf::new(&mut nothing);
        match poll_read_once(&mut r, &mut empty) {
            Poll::Ready(Ok(())) => assert_eq!(
                empty.filled().len(),
                0,
                "an empty `ReadBuf` cannot have been filled"
            ),
            Poll::Pending => panic!(
                "an empty `buf` must short-circuit to `Ready`, never park — \
                 no arrival of data can unblock a reader with nowhere to put it"
            ),
            Poll::Ready(Err(e)) => panic!("empty read failed: {e}"),
        }

        let mut store = [0u8; 128];
        match read_into(&mut r, &mut store) {
            Poll::Ready(Ok(0)) => panic!(
                "the empty read was taken for end-of-stream. \
                 `Ok(Some(0))` means *park*; `Ok(None)` means end of stream. Collapsing \
                 them loses every byte still queued, and reports it as a clean EOF."
            ),
            Poll::Ready(Ok(n)) => assert_eq!(
                &store[..n],
                payload,
                "the empty read consumed part of the payload"
            ),
            Poll::Pending => panic!("the payload was delivered; the read must not park"),
            Poll::Ready(Err(e)) => panic!("read failed: {e}"),
        }
    })
    .await;
}

/// The other side of the same collision: an empty read on a stream that
/// is **open but has nothing available** must not make the next real read
/// look like end-of-stream.
///
/// # The broken build this catches
///
/// The same forwarding build as above, caught where it is most damaging: the
/// real read must be **`Pending`**, and a build that answers `Ready` with a
/// zero fill has told `read_to_end` the transfer finished. That is a
/// truncation reported as success, arriving through the `AsyncRead` surface
/// instead of the handle.
///
/// This is the assertion the previous test cannot make: with data queued, a
/// zero fill and a filled read are trivially distinguishable; with the queue
/// empty, `Pending` and `Ready(0)` are the *only* two answers and they mean
/// opposite things.
#[tokio::test(start_paused = true)]
async fn a_drained_but_open_stream_parks_and_does_not_report_end_of_file() {
    local(async {
        let pair = Pair::seeded(0x1191);
        let (a, b) = pair.establish().await;
        let payload = b"drain me".as_slice();
        let (_s, mut r) = uni_with_data(&a, &b, payload).await;

        // Drain it. No `finish()` on the sender, so the stream stays open.
        let mut store = [0u8; 128];
        match read_into(&mut r, &mut store) {
            Poll::Ready(Ok(n)) => assert_eq!(&store[..n], payload),
            other => panic!("first read: {other:?}"),
        }

        let mut nothing: [u8; 0] = [];
        let mut empty = ReadBuf::new(&mut nothing);
        assert!(
            matches!(poll_read_once(&mut r, &mut empty), Poll::Ready(Ok(()))),
            "an empty `buf` short-circuits to `Ready`"
        );

        match read_into(&mut r, &mut store) {
            Poll::Pending => {}
            Poll::Ready(Ok(0)) => panic!(
                "a live, drained stream reported end-of-file. \
                 `read_to_end` returns *successfully* under this build, so a truncated \
                 transfer is presented as a complete one."
            ),
            Poll::Ready(Ok(n)) => panic!("the stream was drained; got {n} more bytes"),
            Poll::Ready(Err(e)) => panic!("read failed: {e}"),
        }
    })
    .await;
}

/// `AsyncRead` requires a sticky end-of-file, so a connection that dies after
/// the FIN would otherwise surface a spurious `io::Error` to `read_to_end`.
/// The latch lives in the handle, ahead of the connection's death latch.
///
/// # The broken build this catches
///
/// Two, and the second is the one the sticky-EOF requirement is about:
///
/// * a non-sticky EOF, where a second read after the FIN errors or blocks —
///   caught by the repeat loop;
/// * an adapter that consults the **connection's** death latch before the
///   **stream's** terminal latch. That build reads a finished stream
///   correctly right up until the connection ends, and then starts answering
///   `Ready(Err(..))` to a stream that was cleanly complete. Killing the
///   connection *after* the FIN has been fully read is what separates it.
#[tokio::test(start_paused = true)]
async fn end_of_stream_is_a_sticky_zero_fill_and_survives_the_connection_death() {
    local(async {
        let pair = Pair::seeded(0x121);
        let (a, b) = pair.establish().await;
        let payload = b"complete transfer".as_slice();

        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");
        within(s.write_all(payload), "write_all")
            .await
            .expect("write_all");
        within(s.finish(), "finish").await.expect("finish");

        let mut r = within(b.accept_uni(), "accept_uni")
            .await
            .expect("accept_uni");
        let mut got = Vec::new();
        within(r.read_to_end(&mut got), "read_to_end")
            .await
            .expect("read_to_end");
        assert_eq!(got.as_slice(), payload);

        let mut store = [0u8; 64];
        for i in 0..4 {
            match read_into(&mut r, &mut store) {
                Poll::Ready(Ok(0)) => {}
                Poll::Ready(Ok(n)) => panic!("read {i}: {n} bytes past end-of-stream"),
                Poll::Pending => panic!(
                    "read {i}: parked past end-of-stream — the EOF latch is not sticky, and \
                     `read_to_end` hangs for ever under this build"
                ),
                Poll::Ready(Err(e)) => panic!("read {i}: end-of-stream reported as {e}"),
            }
        }

        // The connection dies *after* the FIN was read out in full.
        a.close(0, b"").await;
        settle().await;

        match read_into(&mut r, &mut store) {
            Poll::Ready(Ok(0)) => {}
            Poll::Ready(Err(e)) => panic!(
                "the stream's end-of-file latch sits *ahead of* the \
                 connection's death latch, so a connection dying after the FIN must not \
                 surface a spurious `io::Error` to `read_to_end`. Got {e} ({:?}).",
                e.kind()
            ),
            other => panic!("read after death: {other:?}"),
        }
    })
    .await;
}

/// A zero-length write is `Ok(0)`, and **`Ok(0)` never means "blocked"** for a
/// non-empty buffer — a blocked write parks.
///
/// # The broken builds this catches
///
/// Two, from opposite directions, which is why both halves are asserted:
///
/// * a `WriteZero` guard, or a build that parks on an empty write. No
///   `WriteZero` guard is needed or wanted, and `AsyncWrite` is handed empty
///   buffers by ordinary `tokio::io` combinators — under such a build
///   `tokio::io::copy` fails or hangs on an empty chunk.
/// * a build that reports a credit-blocked write as `Ok(0)`. `write_all`
///   turns that into `ErrorKind::WriteZero`, so a transfer that should have
///   waited for a window update fails instead — and it fails only on
///   payloads past `INITIAL_MAX_STREAM_DATA`, which is why a small test
///   never sees it.
///
/// The loop asserts from the side that separates them: not merely that no
/// write returned an error, but that one **parked**, and that none returned
/// `Ok(0)` on the way there.
#[tokio::test(start_paused = true)]
async fn an_empty_write_is_ok_zero_and_a_blocked_write_parks() {
    local(async {
        let pair = Pair::seeded(0x110);
        let (a, _b) = pair.establish().await;
        let mut s = within(a.open_uni(), "open_uni").await.expect("open_uni");

        match poll_write_once(&mut s, &[]) {
            Poll::Ready(Ok(0)) => {}
            Poll::Ready(Ok(n)) => panic!("a zero-length write reported {n} bytes"),
            Poll::Pending => panic!(
                "an empty write parked. No credit arrival can ever \
                 unblock a writer with nothing to send, so this hangs for ever."
            ),
            Poll::Ready(Err(e)) => panic!(
                "an empty write failed with {e} ({:?}). Ordinary \
                 `tokio::io` combinators hand `AsyncWrite` empty buffers.",
                e.kind()
            ),
        }

        // No `await` anywhere in this loop, so no window update can arrive:
        // the initial credit is all there is, and it is finite.
        let chunk = vec![0xA5u8; 1024];
        let rounds = (INITIAL_MAX_STREAM_DATA as usize / chunk.len()) + 64;
        let mut accepted = 0usize;
        let mut parked = false;
        for _ in 0..rounds {
            match poll_write_once(&mut s, &chunk) {
                Poll::Ready(Ok(0)) => panic!(
                    "`Ok(0)` for a **non-empty** buffer. A \
                     blocked write parks; `Ok(0)` here makes `write_all` fail with \
                     `ErrorKind::WriteZero` instead of waiting for credit."
                ),
                Poll::Ready(Ok(n)) => accepted += n,
                Poll::Pending => {
                    parked = true;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("write failed: {e}"),
            }
        }
        assert!(
            parked,
            "the writer never parked after {accepted} B with no driver turn to grant more \
             credit — a build that grants credit for ever passes every upper-bound test"
        );
        assert!(accepted > 0, "no bytes were accepted at all");
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// 7. The sinks
// ══════════════════════════════════════════════════════════════════════

/// `Sink::poll_close` must not close the connection.
///
/// # The broken build this catches
///
/// `poll_close` → `Connection::close(..)`. It is one plausible line, it
/// reads as tidy resource management, and it is *"a `Sink` adapter tearing
/// down a multiplexer because one of its faces was dropped"* — every stream,
/// every datagram and every other message on that connection dies with it.
///
/// The separating assertion is a full message round-trip **after** the sink
/// has been closed and dropped: under the broken build the connection is
/// gone and `send_message` returns `ConnectionLost(LocallyClosed)`.
#[tokio::test(start_paused = true)]
async fn message_sink_poll_close_does_not_close_the_connection() {
    local(async {
        let pair = Pair::seeded(0x44);
        let (a, b) = pair.establish().await;

        {
            let mut sink = a.message_sink();
            assert!(
                matches!(
                    Pin::new(&mut sink).poll_ready(&mut noop_context()),
                    Poll::Ready(Ok(()))
                ),
                "a fresh `MessageSink` has an empty slot, so `poll_ready` is `Ready`"
            );
            Pin::new(&mut sink)
                .start_send(b"through the sink".to_vec())
                .expect("start_send");
            within(
                std::future::poll_fn(|cx| Pin::new(&mut sink).poll_close(cx)),
                "poll_close",
            )
            .await
            .expect("poll_close");
        }
        settle().await;

        let first = within(b.recv_message(), "recv_message")
            .await
            .expect("recv_message");
        assert_eq!(first.as_slice(), b"through the sink");

        within(
            a.send_message(b"the connection is still up"),
            "send_message",
        )
        .await
        .expect(
            "`Sink::poll_close` must not close the connection — \
                 a sink is one face of a multiplexer",
        );
        let second = within(b.recv_message(), "recv_message")
            .await
            .expect("recv_message");
        assert_eq!(second.as_slice(), b"the connection is still up");
    })
    .await;
}

/// `DatagramSink` buffers **nothing** and its `poll_ready` is
/// `Ready(Ok(()))`, **always** — it needs no `WakerSlot` because
/// `send_datagram` is synchronous.
///
/// # The broken builds this catches
///
/// * A `DatagramSink` copied from `MessageSink`, with a one-item slot: its
///   `poll_ready` parks after a `start_send` until something drives the slot
///   empty. `SinkExt::send` then deadlocks against a sink that has no
///   asynchronous work to do.
/// * A `poll_ready` that consults the connection. The rule is *always*, and
///   the dead connection is where "always" and "asks first" come apart —
///   the same shape as the `poll_flush` pin above.
///
/// `start_send` reporting `ConnectionLost` afterwards is the positive
/// control: it establishes that the sink *does* notice the death, so the
/// `poll_ready` assertion is about where the answer belongs rather than
/// about a sink that ignores everything.
#[tokio::test(start_paused = true)]
async fn datagram_sink_buffers_nothing_and_is_always_ready() {
    local(async {
        let pair = Pair::seeded(0x441);
        let (a, b) = pair.establish().await;

        let mut sink = a.datagram_sink();
        assert!(matches!(
            Pin::new(&mut sink).poll_ready(&mut noop_context()),
            Poll::Ready(Ok(()))
        ));
        Pin::new(&mut sink)
            .start_send(b"unbuffered".to_vec())
            .expect("start_send");

        // No flush, no driver turn: a sink that buffers nothing is ready again
        // immediately.
        assert!(
            matches!(
                Pin::new(&mut sink).poll_ready(&mut noop_context()),
                Poll::Ready(Ok(()))
            ),
            "`DatagramSink` buffers nothing, so `poll_ready` is `Ready` \
             immediately after a `start_send` — a one-item slot copied from `MessageSink` \
             parks here"
        );
        assert!(matches!(
            Pin::new(&mut sink).poll_flush(&mut noop_context()),
            Poll::Ready(Ok(()))
        ));

        settle().await;
        let got = within(b.recv_datagram(), "recv_datagram")
            .await
            .expect("recv_datagram");
        assert_eq!(got.as_slice(), b"unbuffered");

        a.close(0, b"").await;
        settle().await;

        assert!(
            matches!(
                Pin::new(&mut sink).poll_ready(&mut noop_context()),
                Poll::Ready(Ok(()))
            ),
            "`poll_ready` is `Ready(Ok(()))` **always** — it ignores its \
             `Context` entirely and never consults the connection"
        );
        let err = Pin::new(&mut sink)
            .start_send(b"after the end".to_vec())
            .expect_err("the death is reported by `start_send`, which is `send_datagram`");
        assert!(
            matches!(err, DatagramError::ConnectionLost(_)),
            "expected `ConnectionLost`, got {err:?}"
        );
    })
    .await;
}

// ══════════════════════════════════════════════════════════════════════
// 8. Source-level obligations with no runtime instrument
// ══════════════════════════════════════════════════════════════════════

/// Every `.rs` file under `src/compat/`, with `//` comments stripped.
///
/// Stripping matters: `src/shell/shared.rs` warns that reaching for a
/// `VecDeque` rebuilds the unbounded intermediate queue, and a comment that
/// quotes that warning back — which is the right thing to do — must not trip
/// this scan.
///
/// Known limitation, stated rather than hidden: `/* … */` block comments and
/// string literals are not stripped. Neither appears in the patterns below
/// in any plausible correct build.
fn compat_sources() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/compat");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
                let code: String = text
                    .lines()
                    .map(|line| match line.find("//") {
                        Some(i) => &line[..i],
                        None => line,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                out.push((path.display().to_string(), code));
            }
        }
    }
    assert!(
        !out.is_empty(),
        "no sources found under src/compat — this suite pins that module"
    );
    out
}

/// Three obligations that no value can express, asserted against the source.
///
/// # Why this test is not a runtime test
///
/// * **The fallback arm:** the `_ =>` arm maps to `Other` and **must not** be
///   `unreachable!()` — a panic on a variant a future minor version adds.
///   The variant does not exist yet (a `Stopped` variant is reserved), so
///   no test can construct one and reach the arm. `unreachable!()` is also
///   banned for the `Ok(Some(0))` row: a panic reachable only through a
///   future refactor is worse than a defensive arm that costs nothing. Two
///   independent prohibitions in one module make a module-wide ban the
///   honest reading.
/// * **No `VecDeque`, no `Vec<Item>`, no `spawn`-ing drainer** — a statement
///   about a struct's **shape**.
///   [`a_stream_adapter_claims_at_most_one_message_per_poll`] catches a
///   prefetcher behaviourally, which is the real pin; this catches a queue
///   that has been added but is not yet filled ahead, i.e. the same defect
///   one commit before it becomes observable.
/// * **No `tokio::spawn`; only `spawn_local`.** A `tokio::spawn` of anything
///   touching a handle does not fail to compile in a test that never runs on
///   a multi-thread runtime; it fails in a consumer's.
///
/// It is here, and not in `src/compat/tests.rs`, because it needs nothing from
/// inside the crate.
#[test]
fn compat_source_scan() {
    const BANNED: &[(&str, &str)] = &[
        (
            "unreachable!",
            "the `#[non_exhaustive]` fallback maps to `ErrorKind::Other`, and the \
             `Ok(Some(0))` row maps to a zero fill. Neither is a panic.",
        ),
        (
            "todo!",
            "an unfinished arm in a shipped conversion is a panic in a consumer's process",
        ),
        (
            "unimplemented!",
            "same as `todo!`: the fallback arm is `ErrorKind::Other`",
        ),
        (
            "VecDeque",
            "no intermediate queue. The single-item \
             `MessageSink` slot is the only buffer permitted in `compat/`, and it exists \
             because `Sink`'s own protocol requires it on the *send* side.",
        ),
        (
            "tokio::spawn",
            "the driver is `!Send` by requirement. `spawn_local` is the \
             substitute.",
        ),
    ];

    let mut findings = Vec::new();
    for (path, code) in compat_sources() {
        for (needle, why) in BANNED {
            if code.contains(needle) {
                findings.push(format!("{path}: `{needle}` — {why}"));
            }
        }
    }
    assert!(
        findings.is_empty(),
        "the `compat` source rules are violated:\n  {}",
        findings.join("\n  ")
    );
}
