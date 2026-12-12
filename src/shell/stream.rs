//! The three stream handles: [`SendStream`], [`RecvStream`], [`BiStream`].
//!
//! Where these sit in the shell, and what they cost, are in [the shell
//! module docs](super); the [`AsyncRead`]/[`AsyncWrite`] impls over them are
//! [`crate::compat::io`].
//!
//! Each verb is written **once**, as `poll_*(&mut self, cx, …) -> Poll<_>`
//! over the connection's shared cell; the public `async fn` is `poll_fn`
//! over it, and `AsyncWrite` is the same function with its error mapped.
//! That is why the waker key is a **field** rather than a per-future
//! `WakerSlot`: `AsyncWrite::poll_write(self: Pin<&mut Self>, cx, buf)` has
//! no argument to carry one.
//!
//! [`SendStream::acked`] resolves on `ConnEvent::StreamFinished`, the send
//! half's `DataRecvd` state: it needs ACK processing, and nothing below that
//! layer can reach it.
//!
//! [`AsyncRead`]: https://docs.rs/tokio/latest/tokio/io/trait.AsyncRead.html
//! [`AsyncWrite`]: https://docs.rs/tokio/latest/tokio/io/trait.AsyncWrite.html

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Context, Poll};

use crate::constants;
use crate::core::{ConnectionId, StreamId, StreamRef};
use crate::error::{ConnectionLost, ReadError, WriteError};
use crate::packet::SessionKeys;

use super::shared::{ConnCell, ShellLink, close_now, now, release_waker_slot, wake_settled};

/// The terminal outcome a [`RecvStream`] latches.
///
/// The core is honest per call and **not** sticky: `Streams::read` retires
/// the receive half *and then* returns `Err(Reset(code))`, so the next
/// `read` on that `StreamRef` finds no half and answers `Ok(None)`, which
/// means "FIN reached, all data delivered". That is false of a reset
/// stream, and an application that logs the reset and retries its loop
/// would read a clean end-of-stream: **data loss presented as success**.
/// The handle latches instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The FIN's final size was reached and every byte was delivered.
    Eof,
    /// The peer sent RESET_STREAM with this code.
    Reset(u64),
}

/// Read the cached wire id, filling the cache from the core on first sight.
///
/// The cache is not an optimisation. `core::Connection::stream_id` is **not
/// monotone**: `Streams::after_half_freed` removes the entry, so an uncached
/// `id()` would answer `None` again once a stream fully closes (a
/// peer-opened uni stream read to EOF, for one). The id keeps answering,
/// like [`Connection::remote_static`].
///
/// [`Connection::remote_static`]: super::Connection::remote_static
fn cached_id<S: SessionKeys>(
    cell: &RefCell<ConnCell<S>>,
    r: StreamRef,
    cache: &Cell<Option<StreamId>>,
) -> Option<StreamId> {
    if let Some(id) = cache.get() {
        return Some(id);
    }
    let id = cell.borrow().core.as_ref()?.stream_id(r)?;
    cache.set(Some(id));
    Some(id)
}

// ═══════════════════════════════════════════════════════════════════════
// SendStream
// ═══════════════════════════════════════════════════════════════════════

/// The send half of a stream: write bytes, then [`finish`](Self::finish) or
/// [`reset`](Self::reset).
///
/// Obtained from [`Connection::open_uni`](super::Connection::open_uni), or
/// as half of a [`BiStream`]. A typical sender:
///
/// ```no_run
/// # async fn example<S: slither::packet::Handshake>(conn: &slither::shell::Connection<S>) -> Result<(), Box<dyn std::error::Error>> {
/// let mut send = conn.open_uni().await?;
/// let mut buf: &[u8] = b"the whole payload";
/// while !buf.is_empty() {
///     let n = send.write(buf).await?; // may accept fewer bytes than offered
///     buf = &buf[n..];
/// }
/// send.finish().await?; // the peer's read ends with Ok(None)
/// send.acked().await?;  // optional: wait until the peer has every byte
/// # Ok(())
/// # }
/// ```
///
/// **Not `Clone`.** Exactly one `SendStream` exists per stream, which makes
/// it the sole owner of its waker-map entries and the only thing that can
/// retire its half.
///
/// # Dropping it resets the stream
///
/// Dropping a `SendStream` **without `finish()`** resets the stream with
/// error code 0: the peer's read fails with `ReadError::Reset(0)` instead
/// of ending cleanly. A handle on which [`finish`](Self::finish) or
/// [`reset`](Self::reset) has already been called drops silently.
///
/// # It keeps the connection alive
///
/// Holding a `SendStream` keeps the driver and the connection alive exactly
/// as holding a [`Connection`](super::Connection) does; the connection's
/// graceful `close(NO_ERROR, "")` happens when the last handle of *any*
/// kind to it is dropped. The reason: a `Drop` that must emit a frame (this
/// one's RESET_STREAM) needs a live driver to emit it. Otherwise dropping
/// the last `Connection` would close underneath a live `SendStream`, and
/// its reset would be lost, in the ordinary shape of a task that owns a
/// stream and has let the connection handle go.
///
/// The last handle of any kind **in the process** still stops the driver
/// and transmits nothing, as described on [`Connection`](super::Connection).
pub struct SendStream<S: SessionKeys> {
    shell: Rc<dyn ShellLink>,
    cell: Rc<RefCell<ConnCell<S>>>,
    conn: ConnectionId,
    r: StreamRef,
    /// This handle's slot in `ConnCell::blocked_writers[r]`.
    key: u64,
    /// This handle's slot in `ConnCell::blocked_ackers[r]`, for
    /// [`acked`](Self::acked).
    ///
    /// A second key rather than a shared one: the two maps are woken by
    /// different events (`StreamWritable` versus `StreamFinished`), and one
    /// key in two maps would make a cancelled `write()` evict a live
    /// `acked()`'s waker.
    ack_key: u64,
    /// This half's terminal state, which answers ahead of the connection's
    /// death latch.
    ///
    /// It distinguishes `Finished` from `Reset` because the two have
    /// *different* terminal answers for `finish()`: a second `finish()` is
    /// idempotent `Ok(())`, while a `finish()` after `reset()` is
    /// `Err(Finished)`. A `bool` would conflate them and force `poll_finish`
    /// to fall through to the core, which answers `ConnectionLost` once the
    /// connection has died: a handle would then report the connection's
    /// fate instead of its own stream's.
    local_end: LocalEnd,
    id: Cell<Option<StreamId>>,
}

/// A send half's own terminal state, which outranks the connection's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LocalEnd {
    /// Neither `finish()` nor `reset()` has been called on this handle.
    Live,
    /// `finish()` succeeded: the FIN is in send state.
    Finished,
    /// `reset()` was called, before or after a `finish()`, with the code it
    /// carried.
    ///
    /// The code is held because [`SendStream::acked`] reports it (it returns
    /// `Reset(code)` if the stream was reset before its data was
    /// acknowledged), and the core cannot supply it afterwards: `SendHalf::take_reset` hands the code to the frame
    /// layer once, and the half is freed outright at `ResetRecvd`.
    Reset(u64),
}

impl<S: SessionKeys> SendStream<S> {
    /// Build a handle over an already-borrowed cell.
    ///
    /// It takes `&mut ConnCell<S>` rather than re-borrowing `cell` because
    /// `core.open()` and `core.accept()` must never run without constructing
    /// the handle in the same step, which requires the core call and this
    /// constructor to run under **one** borrow. A constructor
    /// that took the `RefCell` would panic on the second `borrow_mut`, and
    /// splitting the two would open the window in which an index is spent on
    /// a stream no handle names.
    pub(crate) fn install(
        shell: Rc<dyn ShellLink>,
        cell_rc: Rc<RefCell<ConnCell<S>>>,
        cell: &mut ConnCell<S>,
        conn: ConnectionId,
        r: StreamRef,
    ) -> Self {
        shell.acquire();
        cell.handles += 1;
        let key = cell.blocked_writers.entry(r).or_default().key();
        // Created here and not on first park, exactly like the writers'
        // slot: the entry's presence is what tells the driver a handle
        // exists that could ask about this stream, which is what bounds
        // `ConnCell::finished_senders`.
        let ack_key = cell.blocked_ackers.entry(r).or_default().key();
        Self {
            shell,
            cell: cell_rc,
            conn,
            r,
            key,
            ack_key,
            local_end: LocalEnd::Live,
            // **Filled eagerly, not lazily.** Caching on the first `Some`
            // is too late: an ACK can fully close a locally-opened stream,
            // and `Streams::after_half_freed` then removes the entry, so a
            // handle whose *first* `id()` call happens after that would
            // answer `None` for ever. Every handle is constructed while its
            // stream exists, so this is the one instant at which the answer
            // is guaranteed available.
            id: Cell::new(cell.core.as_ref().and_then(|c| c.stream_id(r))),
        }
    }

    /// This stream's wire id, or `None` before one exists.
    ///
    /// **Cached, and it keeps answering**: after the stream closes and after
    /// the connection ends, like
    /// [`Connection::remote_static`](super::Connection::remote_static).
    ///
    /// In practice an application-held handle's id is **always `Some`**:
    /// there is no `Connection` before the handshake completes, so no handle
    /// exists whose id is not yet fixed. The `Option` is kept so that a
    /// future way to open streams earlier would not be a breaking change.
    pub fn id(&self) -> Option<StreamId> {
        cached_id(&self.cell, self.r, &self.id)
    }

    /// Write as much of `buf` as flow control allows, waiting only while it
    /// allows nothing.
    ///
    /// **This is not `write_all`.** A short write is normal and the caller
    /// must loop:
    ///
    /// * `Ok(n)` with `n >= 1`: `n` bytes (`n <= buf.len()`) were accepted
    ///   into send state and **already sealed** for sending. Those `n` bytes
    ///   are committed; a caller that treats a short return as a failure and
    ///   retries the whole buffer **duplicates data**.
    /// * `Ok(0)`: **exactly one meaning, `buf` was empty.** Never "blocked",
    ///   never end-of-stream.
    /// * `Err(WriteError::Reset(code))`: the peer reset this stream (for
    ///   example `MESSAGE_OVERFLOW`, 6, from a peer reading messages); the
    ///   bytes were discarded.
    /// * `Err(WriteError::Finished)`: [`finish`](Self::finish) or
    ///   [`reset`](Self::reset) has been called on this handle, or the
    ///   stream no longer exists.
    /// * `Err(WriteError::ConnectionLost)`: the connection ended.
    ///
    /// # Back-pressure
    ///
    /// Bytes are accepted only up to the peer's stream and connection
    /// credit (see `docs/spec/10-flow-control.md` FC-1). With `buf`
    /// non-empty and no credit available, the future waits until the peer
    /// grants more (MAX_STREAM_DATA or MAX_DATA), so a slow reader slows
    /// the writer instead of growing a buffer.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has written nothing.** Each poll is
    /// synchronous, and a poll that accepts any bytes returns them as
    /// `Ok(n)` at once; a future can only be dropped while waiting, when
    /// **zero** bytes were accepted. No partly consumed buffer is ever kept
    /// across a poll.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, WriteError> {
        poll_fn(|cx| self.poll_write(cx, buf)).await
    }

    /// The one implementation of [`write`](Self::write).
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, WriteError>> {
        let (outcome, dirty) = {
            let mut cell = self.cell.borrow_mut();

            // The **peer's** reset outranks even our own terminal state: a
            // message-overflow reset means the bytes were discarded, and
            // `Finished` would report that as an orderly close. The core
            // cannot answer this for us: the next ACK frees a peer-reset
            // half, after which it reports `Finished` like any absent half.
            if let Some(code) = cell.peer_resets.get(&self.r).copied() {
                return Poll::Ready(Err(WriteError::Reset(code)));
            }
            // Terminal state next, on this half as on the receive half: a
            // handle reports the fate of *its own stream*, and the
            // connection's fate is `closed()`'s to report. A half that has
            // already finished or reset has nothing left to fail.
            if self.local_end != LocalEnd::Live {
                return Poll::Ready(Err(WriteError::Finished));
            }
            // Then the connection's death.
            if let Some(lost) = cell.closed.clone() {
                return Poll::Ready(Err(WriteError::ConnectionLost(lost)));
            }
            // Then the empty-buffer short-circuit, before the core is
            // touched: the core's own `Ok(0)` means "blocked", and forwarding
            // an empty write would park for ever. It sits below the death
            // latch: a writer has nothing to drain, and `Ok(0)` on a dead
            // connection would report success.
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let Some(core) = cell.core.as_mut() else {
                return Poll::Ready(Err(WriteError::ConnectionLost(no_core())));
            };

            // **The core call is what arms the wakeup.**
            // `ConnEvent::StreamWritable` fires only for a send half whose
            // `blocked` flag is set, and `SendHalf::write` is the only thing
            // that sets it. A shell that read a credit accessor, decided it
            // was blocked and parked without calling the core would never be
            // woken: the core would not know a writer was waiting.
            match core.write(now(), self.r, buf) {
                Ok(0) => {
                    cell.blocked_writers
                        .entry(self.r)
                        .or_default()
                        .park(self.key, cx);
                    cell.dirty = true;
                    (Poll::Pending, true)
                }
                Ok(n) => {
                    cell.dirty = true;
                    (Poll::Ready(Ok(n)), true)
                }
                Err(e) => (Poll::Ready(Err(e)), false),
            }
        };
        if dirty {
            self.shell.mark_dirty(self.conn);
        }
        outcome
    }

    /// End the stream cleanly: no more data, and the peer's read ends with
    /// `Ok(None)` once it has every byte.
    ///
    /// **It resolves on the first poll and never waits** (so it is
    /// cancel-safe). `finish()` does *not* wait for the peer to acknowledge
    /// anything: [`acked`](Self::acked) is the verb that does.
    ///
    /// Idempotent: a second `finish()` is `Ok(())`. After
    /// [`reset`](Self::reset) it is `Err(WriteError::Finished)`, and after a
    /// `finish()` every [`write`](Self::write) is `Err(WriteError::Finished)`.
    /// It returns `Err(WriteError::Reset(code))` if the peer reset the
    /// stream, and `Err(WriteError::ConnectionLost)` if the connection ended
    /// first.
    ///
    /// Finishing also disarms the reset this handle's `Drop` would otherwise
    /// perform.
    pub async fn finish(&mut self) -> Result<(), WriteError> {
        poll_fn(|cx| self.poll_finish(cx)).await
    }

    /// The one implementation of [`finish`](Self::finish).
    ///
    /// Always `Ready` on the first poll: sealing is synchronous inside the
    /// mutating call that triggers it, so `cx` is unused. The poll form
    /// exists because every data-path verb has one, and
    /// `AsyncWrite::poll_shutdown` is this function with its error mapped.
    pub(crate) fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), WriteError>> {
        let (outcome, dirty) = {
            let mut cell = self.cell.borrow_mut();
            // This half's terminal state first. The two terminal answers
            // differ, which is why `local_end` is an enum: `finish()` is
            // idempotent, so a second one is `Ok(())`, while a `finish()`
            // after `reset()` is `Err(Finished)`. Both outrank the
            // connection's death: the FIN was accepted into send state, and
            // the connection dying later does not un-accept it.
            // The peer's reset comes ahead of our own terminal state; see
            // `poll_write`.
            if let Some(code) = cell.peer_resets.get(&self.r).copied() {
                return Poll::Ready(Err(WriteError::Reset(code)));
            }
            match self.local_end {
                LocalEnd::Finished => return Poll::Ready(Ok(())),
                LocalEnd::Reset(_) => return Poll::Ready(Err(WriteError::Finished)),
                LocalEnd::Live => {}
            }
            // Then the connection's death.
            if let Some(lost) = cell.closed.clone() {
                return Poll::Ready(Err(WriteError::ConnectionLost(lost)));
            }
            let Some(core) = cell.core.as_mut() else {
                return Poll::Ready(Err(WriteError::ConnectionLost(no_core())));
            };
            match core.finish(now(), self.r) {
                Ok(()) => {
                    cell.dirty = true;
                    (Ok(()), true)
                }
                Err(e) => (Err(e), false),
            }
        };
        if outcome.is_ok() {
            self.local_end = LocalEnd::Finished;
        }
        if dirty {
            self.shell.mark_dirty(self.conn);
        }
        Poll::Ready(outcome)
    }

    /// Resolve once every byte written to **this** stream *and its FIN* are
    /// acknowledged by the peer's transport.
    ///
    /// Acknowledged means the peer's transport has every byte, not that its
    /// application has read them. It is meant to be called **after**
    /// [`finish`](Self::finish), and never returns [`WriteError::Finished`]
    /// for that reason.
    ///
    /// # Before `finish()` it waits for ever
    ///
    /// It waits for every byte *and the FIN*, and a FIN that was never
    /// queued cannot be acknowledged. So this:
    ///
    /// ```text
    /// stream.write(&data).await?;   // no finish()
    /// stream.acked().await?;        // hangs for ever
    /// ```
    ///
    /// waits for ever on a healthy connection, and it looks exactly like a
    /// transport hang. Call
    /// [`finish`](Self::finish) first; or, if the stream is meant to stay
    /// open, use [`Connection::acked`], whose snapshot is FIN-free.
    ///
    /// # Every outcome
    ///
    /// * `Ok(())`: all bytes and the FIN acknowledged. **This holds even if
    ///   the connection has ended since**: a stream whose bytes were
    ///   acknowledged was delivered, and the connection ending afterwards
    ///   does not undo that.
    /// * `Err(WriteError::Reset(code))`: [`reset`](Self::reset) was called
    ///   on this handle (with that code), or the peer reset the stream before
    ///   its data was acknowledged. A local reset outranks everything,
    ///   including an acknowledgement that preceded it: the handle reports
    ///   what the application last told it to do with the stream.
    /// * `Err(WriteError::ConnectionLost(..))`: the connection ended with
    ///   this half unacknowledged. It returns at once on a dead connection:
    ///   nothing further can be acknowledged.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has claimed nothing.** It observes;
    /// nothing is consumed, and the waker slot is this handle's for its
    /// whole life rather than the future's.
    ///
    /// [`Connection::acked`]: super::Connection::acked
    pub async fn acked(&mut self) -> Result<(), WriteError> {
        poll_fn(|cx| self.poll_acked(cx)).await
    }

    /// The one implementation of [`acked`](Self::acked).
    ///
    /// A pure read: it mutates no core state, so unlike every other verb in
    /// this file it neither marks the cell dirty nor wakes the driver.
    pub(crate) fn poll_acked(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), WriteError>> {
        let mut cell = self.cell.borrow_mut();
        // This half's own terminal state first. Only `Reset` is terminal for
        // *this* verb: `Finished` means the FIN is in send state, which is
        // the beginning of what `acked()` waits for, so it must not answer
        // `WriteError::Finished`.
        if let LocalEnd::Reset(code) = self.local_end {
            return Poll::Ready(Err(WriteError::Reset(code)));
        }
        // Then the acknowledgement, **above** the death latch. The peer's
        // ACK and the peer's CLOSE can arrive in one driver pass and the
        // application is woken after the latch is set, so a latch-first
        // order would report `ConnectionLost` over a transfer that was fully
        // delivered and acknowledged, in a race the sender cannot win.
        // The peer's reset (a message-overflow reset) is `Reset(code)` too,
        // and must precede the `finished_senders` latch, because the ACK
        // that frees a peer-reset half emits `StreamFinished`.
        if let Some(code) = cell.peer_resets.get(&self.r).copied() {
            return Poll::Ready(Err(WriteError::Reset(code)));
        }
        if cell.finished_senders.contains(&self.r) {
            return Poll::Ready(Ok(()));
        }
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(WriteError::ConnectionLost(lost)));
        }
        if cell.core.is_none() {
            return Poll::Ready(Err(WriteError::ConnectionLost(no_core())));
        }
        cell.blocked_ackers
            .entry(self.r)
            .or_default()
            .park(self.ack_key, cx);
        Poll::Pending
    }

    /// Abandon the stream abruptly with `error_code`, which the peer's
    /// read reports as `ReadError::Reset(error_code)`.
    ///
    /// Bytes not yet sent are discarded and nothing is retransmitted; the
    /// peer is told with RESET_STREAM (see `docs/spec/09-streams.md` ST-4).
    /// Synchronous, infallible and **idempotent: the first code wins**.
    /// After it, [`write`](Self::write) and [`finish`](Self::finish) both
    /// answer `Err(WriteError::Finished)`.
    ///
    /// Allowed **after `finish()`**: a reset-after-finish pins the final
    /// size at the highest byte actually transmitted and discards everything
    /// still buffered. That is a deliberate capability, and it is also
    /// exactly why this handle's `Drop` must not reset a stream that was
    /// finished.
    ///
    /// On a connection that has already ended it is a silent no-op.
    ///
    /// After it, [`acked`](Self::acked) reports
    /// `Err(WriteError::Reset(error_code))` — the code recorded here, not
    /// the peer's.
    pub fn reset(&mut self, error_code: u64) {
        let dirty = {
            let mut cell = self.cell.borrow_mut();
            match (cell.closed.is_some(), cell.core.as_mut()) {
                (false, Some(core)) => {
                    core.reset(now(), self.r, error_code);
                    cell.dirty = true;
                    true
                }
                _ => false,
            }
        };
        // Set even when the connection is dead: this handle has been closed
        // locally either way, and `Drop` must not go on to reset it.
        self.local_end = LocalEnd::Reset(error_code);
        if dirty {
            self.shell.mark_dirty(self.conn);
            // An abandoned byte counts as settled, like an acknowledged
            // one, so this can complete a `Connection::acked()` snapshot
            // with no `ConnEvent` behind it: the third row of
            // [`wake_settled`]'s enumeration.
            wake_settled(&self.cell);
        }
    }
}

impl<S: SessionKeys> std::fmt::Debug for SendStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendStream")
            .field("id", &self.id())
            .field("local_end", &self.local_end)
            .finish_non_exhaustive()
    }
}

/// Dropping a `SendStream` **without `finish()`** resets it with error
/// code 0.
///
/// # The `closed_locally` gate is not an optimisation
///
/// `SendHalf::reset` early-returns **only when a reset already exists** — a
/// set FIN does *not* stop it. So "reset unconditionally on drop, the core
/// is idempotent" is wrong: it resets every stream the application
/// **finished**, pinning `final_size` at the highest byte transmitted,
/// discarding everything still buffered, and turning the peer's clean EOF
/// into `ReadError::Reset(0)`. Every byte not yet on the wire is destroyed,
/// and the defect is invisible to any test that reads before the sender
/// drops.
///
/// [`reset`](SendStream::reset) sets the same flag, so a handle already
/// reset is not reset a second time with a different code.
impl<S: SessionKeys> Drop for SendStream<S> {
    fn drop(&mut self) {
        let dirty = {
            let mut cell = self.cell.borrow_mut();
            release_waker_slot(&mut cell.blocked_writers, self.r, self.key);
            // The peer-reset latch is bounded by live handles.
            cell.peer_resets.remove(&self.r);
            // The `acked()` slot and latch go with it. This handle is the
            // sole owner of both (`SendStream` is not `Clone`), so removing
            // the latch here is what bounds `finished_senders` by the
            // number of live handles rather than by the number of streams
            // the connection has ever finished.
            release_waker_slot(&mut cell.blocked_ackers, self.r, self.ack_key);
            cell.finished_senders.remove(&self.r);
            match (self.local_end, cell.core.as_mut()) {
                (LocalEnd::Live, Some(core)) => {
                    core.reset(now(), self.r, constants::NO_ERROR);
                    cell.dirty = true;
                    true
                }
                // Either this handle is already closed locally, or the
                // driver has released the core (for example, the endpoint
                // was dropped). Both are ordinary teardown, not a defect.
                _ => false,
            }
        };
        if dirty {
            self.shell.mark_dirty(self.conn);
            // The reset above abandons every unacknowledged byte, which
            // counts as settled: [`wake_settled`]'s third row again.
            wake_settled(&self.cell);
        }
        release_handle(&self.shell, &self.cell, self.conn);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// RecvStream
// ═══════════════════════════════════════════════════════════════════════

/// The receive half of a stream: read bytes in order until a clean end or
/// a reset.
///
/// Obtained from [`Connection::accept_uni`](super::Connection::accept_uni),
/// or as half of a [`BiStream`]. [`read`](Self::read) tells the three
/// endings apart:
///
/// ```no_run
/// # async fn example<S: slither::packet::Handshake>(conn: &slither::shell::Connection<S>) -> Result<(), Box<dyn std::error::Error>> {
/// let mut recv = conn.accept_uni().await?;
/// let mut buf = [0u8; 4096];
/// loop {
///     match recv.read(&mut buf).await {
///         Ok(Some(n)) => { /* use &buf[..n] */ let _ = &buf[..n]; }
///         Ok(None) => break,                     // clean end: every byte arrived
///         Err(slither::error::ReadError::Reset(code)) => {
///             return Err(format!("stream reset by the peer: {code}").into());
///         }
///         Err(e) => return Err(e.into()),        // the connection ended
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// **Not `Clone`**, for the same reason as [`SendStream`]: uniqueness is
/// what bounds the waker map and makes this handle the only thing that can
/// retire its half.
///
/// # Dropping it abandons the receive half
///
/// Arrivals are discarded, stream-level credit is never again advanced,
/// and the half is **freed at once**, with its bytes counted back to the
/// connection-level credit in the same step. An abandoned stream never
/// wedges the connection window and never starves the peer's stream
/// allowance. The peer is not told; its writes keep succeeding until it
/// finishes or resets.
///
/// Like a [`SendStream`], it keeps the driver and the connection alive.
pub struct RecvStream<S: SessionKeys> {
    shell: Rc<dyn ShellLink>,
    cell: Rc<RefCell<ConnCell<S>>>,
    conn: ConnectionId,
    r: StreamRef,
    /// This handle's slot in `ConnCell::blocked_readers[r]`.
    key: u64,
    /// The terminal outcome, re-reported for ever (see [`Ended`]).
    ended: Option<Ended>,
    id: Cell<Option<StreamId>>,
}

impl<S: SessionKeys> RecvStream<S> {
    /// Build a handle over an already-borrowed cell. See
    /// [`SendStream::install`] for why it takes the borrow rather than the
    /// cell.
    pub(crate) fn install(
        shell: Rc<dyn ShellLink>,
        cell_rc: Rc<RefCell<ConnCell<S>>>,
        cell: &mut ConnCell<S>,
        conn: ConnectionId,
        r: StreamRef,
    ) -> Self {
        shell.acquire();
        cell.handles += 1;
        let key = cell.blocked_readers.entry(r).or_default().key();
        Self {
            shell,
            cell: cell_rc,
            conn,
            r,
            key,
            ended: None,
            // **Filled eagerly, not lazily.** Caching on the first `Some`
            // is too late: an ACK can fully close a locally-opened stream,
            // and `Streams::after_half_freed` then removes the entry, so a
            // handle whose *first* `id()` call happens after that would
            // answer `None` for ever. Every handle is constructed while its
            // stream exists, so this is the one instant at which the answer
            // is guaranteed available.
            id: Cell::new(cell.core.as_ref().and_then(|c| c.stream_id(r))),
        }
    }

    /// This stream's wire id. Cached, and keeps answering: see
    /// [`SendStream::id`].
    pub fn id(&self) -> Option<StreamId> {
        cached_id(&self.cell, self.r, &self.id)
    }

    /// Read the next bytes of the stream, in order, into `buf`, waiting
    /// until at least one is available or the stream ends.
    ///
    /// * `Ok(Some(n))` with `n >= 1`: `n` bytes were read into `buf[..n]`.
    ///   `n <= buf.len()`; a short read is normal.
    /// * `Ok(Some(0))`: **exactly one meaning, `buf` was empty.** It never
    ///   means "no data yet"; that is a wait.
    /// * `Ok(None)`: **clean end of stream**: the sender finished and every
    ///   byte was delivered. **Sticky**: every later read is `Ok(None)`.
    /// * `Err(ReadError::Reset(code))`: the peer reset the stream with
    ///   `code` (dropping a `SendStream` without finishing it sends code 0).
    ///   Data it abandoned was *not* delivered, which is what distinguishes
    ///   this from `Ok(None)`. **Sticky** as well.
    /// * `Err(ReadError::ConnectionLost)`: the connection ended and nothing
    ///   readable is left.
    ///
    /// # Flow control
    ///
    /// Reading frees receive credit, which is granted back to the sender
    /// (MAX_STREAM_DATA, MAX_DATA); a stream that is not read stops its
    /// sender once the stream's window is full (see
    /// `docs/spec/10-flow-control.md` FC-3).
    ///
    /// # After the connection ends you can still drain
    ///
    /// Bytes that arrived **before** the connection ended are still
    /// delivered, and the FIN behind them still surfaces as `Ok(None)`. Only
    /// when nothing is left does this return `ConnectionLost`; it never waits
    /// on a dead connection, because nothing further can arrive. This covers
    /// the ordinary case of a sender that writes, finishes and closes: the
    /// receiver's driver processes the data and the CLOSE in the same pass,
    /// and the stream would otherwise be lost although it arrived in full.
    ///
    /// **The window lasts as long as the connection keeps its stream
    /// state:**
    ///
    /// * after a CLOSE from the peer: the close linger,
    ///   [`CLOSE_LINGER`](crate::constants::CLOSE_LINGER) (5 s);
    /// * after a dead timeout, counter exhaustion, `Replaced`, or the
    ///   endpoint being dropped: **no drain at all**. The state is released
    ///   at once, so the first read reports `ConnectionLost` however many
    ///   bytes had arrived (a path that produced no CLOSE produced no
    ///   finished sender either);
    /// * after a **local** `close()`: currently the linger too. Do not build
    ///   on this: calling `close()` while unread bytes remain is a decision
    ///   to discard them, and the connection may free the state at once.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has read nothing.** It waits only
    /// after zero bytes were consumed, and bytes are copied straight into
    /// the caller's `buf`: there is no intermediate buffer in which a
    /// dropped future could strand data.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ReadError> {
        poll_fn(|cx| self.poll_read(cx, buf)).await
    }

    /// The one implementation of [`read`](Self::read).
    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Option<usize>, ReadError>> {
        let (outcome, dirty) = {
            let mut cell = self.cell.borrow_mut();

            // This handle's own terminal state answers first, ahead of the
            // connection's death latch. A stream that reached EOF
            // *completed*; reporting `ConnectionLost` for it afterwards
            // tells a reader that a finished transfer failed. `AsyncRead`
            // also needs a sticky EOF or `read_to_end` breaks. The core is
            // not sticky and would answer `Ok(None)` to a re-read after a
            // reset, which is why the latch lives here.
            match self.ended {
                Some(Ended::Eof) => return Poll::Ready(Ok(None)),
                Some(Ended::Reset(code)) => return Poll::Ready(Err(ReadError::Reset(code))),
                None => {}
            }
            // Then the empty-buffer short-circuit, before the core is
            // touched: an empty buffer must never reach the core, whose
            // `Ok(Some(0))` means "nothing available". It sits above the
            // death latch (unlike `poll_write`'s) because the latch answers
            // only after the core here; on a dead connection it says what it
            // says on a live one, *you asked for no bytes and got none*,
            // which claims nothing about the connection.
            if buf.is_empty() {
                return Poll::Ready(Ok(Some(0)));
            }

            // Then the **core**, and the death latch only after it. The
            // receive verbs (this, `accept_*`, the message and datagram
            // claims) invert the send verbs' order: received stream state
            // survives the connection's death, so a reader drains the bytes
            // that already arrived and then reaches the FIN's `Ok(None)`.
            // Answering from the latch first would lose data that arrived
            // in full, in a race the receiver cannot win: the data and the
            // CLOSE are processed in one pass and the application is woken
            // afterwards.
            //
            // The drain window is the core's: `CLOSE_LINGER` after a peer
            // CLOSE, and **zero** on the deaths with no linger, where the
            // core is released and the `None` arm below answers.
            let Some(core) = cell.core.as_mut() else {
                return Poll::Ready(match cell.closed.clone() {
                    Some(lost) => Err(ReadError::ConnectionLost(lost)),
                    None => Err(ReadError::ConnectionLost(no_core())),
                });
            };

            match core.read(now(), self.r, buf) {
                // "No data available": the one answer that would park.
                //
                // **The latch is re-checked here, and it has to be**: never
                // park on a dead connection. The core's own `lost` is not the same
                // fact as this cell's `closed`: a peer CLOSE latches
                // `cell.closed` at once (`publish`'s `ConnEvent::Closed`
                // arm) but the core is released only later, by
                // `release_dead`, after the `CLOSE_LINGER` drain — so for
                // that window `cell.core` is still `Some` and still
                // answers `Ok(Some(0))` over a connection `cell.closed`
                // already names as dead. (`Driver::stop` is not this case:
                // it nulls `cell.core` in the same call that latches, so a
                // `poll_read` reaching this line afterwards is already
                // impossible — see the `cell.core.as_mut()` check above.)
                // Trusting the core's guard alone parks a reader that
                // nothing will ever wake, which is the failure this whole
                // rule exists to prevent.
                Ok(Some(0)) => match cell.closed.clone() {
                    Some(lost) => (Poll::Ready(Err(ReadError::ConnectionLost(lost))), false),
                    None => {
                        cell.blocked_readers
                            .entry(self.r)
                            .or_default()
                            .park(self.key, cx);
                        cell.dirty = true;
                        (Poll::Pending, true)
                    }
                },
                Ok(Some(n)) => {
                    cell.dirty = true;
                    (Poll::Ready(Ok(Some(n))), true)
                }
                Ok(None) => {
                    self.ended = Some(Ended::Eof);
                    cell.dirty = true;
                    (Poll::Ready(Ok(None)), true)
                }
                Err(ReadError::Reset(code)) => {
                    self.ended = Some(Ended::Reset(code));
                    cell.dirty = true;
                    (Poll::Ready(Err(ReadError::Reset(code))), true)
                }
                Err(e) => (Poll::Ready(Err(e)), false),
            }
        };
        if dirty {
            self.shell.mark_dirty(self.conn);
        }
        outcome
    }
}

impl<S: SessionKeys> std::fmt::Debug for RecvStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvStream")
            .field("id", &self.id())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

/// Dropping a `RecvStream` abandons the receive half.
///
/// **Unconditional, and that is checked rather than assumed.**
/// `Streams::retire_recv` starts with `entries.get_mut(&r)?` and
/// `stream.recv.take()?`, so a second retirement — after a `read` that
/// already returned `Ok(None)` or `Err(Reset)`, both of which retire — takes
/// the early return. There is no double true-up, which matters: running
/// `recv_window().consume(delta)` twice would grant the peer more window
/// than it is owed, and the per-connection memory bound would fail open.
///
/// The **two** tombstone mechanisms (the per-half discard and the
/// closed-stream watermark) are entirely the core's. This calls one verb
/// and mirrors none of it.
impl<S: SessionKeys> Drop for RecvStream<S> {
    fn drop(&mut self) {
        let dirty = {
            let mut cell = self.cell.borrow_mut();
            release_waker_slot(&mut cell.blocked_readers, self.r, self.key);
            match cell.core.as_mut() {
                Some(core) => {
                    core.abandon_recv(now(), self.r);
                    cell.dirty = true;
                    true
                }
                None => false,
            }
        };
        if dirty {
            self.shell.mark_dirty(self.conn);
        }
        release_handle(&self.shell, &self.cell, self.conn);
    }
}

// ═══════════════════════════════════════════════════════════════════════
// BiStream
// ═══════════════════════════════════════════════════════════════════════

/// Both halves of one bidirectional stream.
///
/// Obtained from [`Connection::open_bi`](super::Connection::open_bi) or
/// [`Connection::accept_bi`](super::Connection::accept_bi). It carries no
/// read or write verbs of its own: [`split`](Self::split) it and use the
/// halves (or, with the `io` feature, use it as `AsyncRead`/`AsyncWrite`
/// through [`crate::compat::io`]). Each direction ends independently:
/// finishing the send half does not stop the receive half.
///
/// ```no_run
/// # async fn example<S: slither::packet::Handshake>(conn: &slither::shell::Connection<S>) -> Result<(), Box<dyn std::error::Error>> {
/// let (mut send, mut recv) = conn.open_bi().await?.split();
/// send.write(b"request").await?; // a real caller loops on short writes
/// send.finish().await?;
/// let mut buf = [0u8; 1024];
/// while let Some(n) = recv.read(&mut buf).await? {
///     let _response = &buf[..n];
/// }
/// # Ok(())
/// # }
/// ```
///
/// # Drop
///
/// Dropping a `BiStream` drops both halves, with each half's rule: the send
/// half resets the stream unless it was finished, and the receive half is
/// abandoned.
///
/// There is **no `Drop` impl of its own**: the two fields' do the work, in
/// declaration order, send half first. Both frames leave in one pump,
/// because the second `Dirty` finds the first still undrained. A `Drop` on
/// `BiStream` itself that forgot one half would pass any test that checked
/// only the other.
pub struct BiStream<S: SessionKeys> {
    send: SendStream<S>,
    recv: RecvStream<S>,
}

impl<S: SessionKeys> BiStream<S> {
    pub(crate) fn new(send: SendStream<S>, recv: RecvStream<S>) -> Self {
        Self { send, recv }
    }

    /// This stream's wire id. Both halves name the same stream, so this is
    /// [`SendStream::id`].
    pub fn id(&self) -> Option<StreamId> {
        self.send.id()
    }

    /// Take the two halves apart.
    ///
    /// The halves are independent from here: each carries its own drop rule,
    /// and dropping one does nothing to the other.
    pub fn split(self) -> (SendStream<S>, RecvStream<S>) {
        (self.send, self.recv)
    }

    /// The send half, for `compat::io`'s `AsyncWrite` delegation.
    ///
    /// **Borrowing, deliberately, rather than `split`ing**: `AsyncWrite for
    /// BiStream` writes through the send half while the receive half stays
    /// attached, because a half-closed `BiStream` is the shape
    /// `copy_bidirectional` and every request/response protocol relies on.
    /// Taking the halves apart would drop one of them.
    pub(crate) fn send_mut(&mut self) -> &mut SendStream<S> {
        &mut self.send
    }

    /// The receive half, for `compat::io`'s `AsyncRead` delegation.
    ///
    /// [`send_mut`](Self::send_mut)'s reason, from the other side.
    pub(crate) fn recv_mut(&mut self) -> &mut RecvStream<S> {
        &mut self.recv
    }

    /// Put two halves back together, the inverse of [`split`](Self::split).
    ///
    /// # Errors
    ///
    /// Both must name the **same stream on the same connection**. On a
    /// mismatch the pair is handed back unchanged, in the order it was
    /// given, rather than panicking: a `BiStream` whose halves were
    /// different streams would report a wrong [`id`](Self::id) and, on
    /// drop, reset a stream the caller never named.
    ///
    /// The check compares the connection's shared state by pointer as well
    /// as its `ConnectionId`: ids are unique only **within one endpoint**,
    /// and two endpoints in one process mint the same ones. Both halves of a
    /// stream are always built from one `Rc`, so this cannot reject a
    /// legitimate pair.
    ///
    /// The `Err` variant is deliberately large: it *is* the two handles,
    /// handed back rather than dropped. Boxing them, as
    /// `clippy::result_large_err` asks, would change the public signature to
    /// save a move on a path taken only after a caller's mistake.
    #[expect(
        clippy::result_large_err,
        reason = "ruling 120 fixes this signature; the `Err` is the returned pair itself"
    )]
    pub fn join(
        send: SendStream<S>,
        recv: RecvStream<S>,
    ) -> Result<Self, (SendStream<S>, RecvStream<S>)> {
        if Rc::ptr_eq(&send.cell, &recv.cell) && send.conn == recv.conn && send.r == recv.r {
            Ok(Self::new(send, recv))
        } else {
            Err((send, recv))
        }
    }
}

impl<S: SessionKeys> std::fmt::Debug for BiStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BiStream")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Shared by both halves
// ═══════════════════════════════════════════════════════════════════════

/// The answer when the cell holds neither a core nor a close reason.
///
/// Unreachable by construction: `Driver::release_dead` only clears a core
/// whose `closed` is already set, and `Driver::stop` latches before it
/// clears. The `debug_assert` is the pin for that, and
/// `ConnectionLost::EndpointDropped` is the honest degraded answer if the
/// invariant is ever broken — hanging would be worse.
fn no_core() -> ConnectionLost {
    debug_assert!(
        false,
        "a connection cell held neither a core nor a close reason (§16.3)"
    );
    ConnectionLost::EndpointDropped
}

/// Release one stream handle: the per-connection count, the process-wide
/// count, and the last-handle `close(NO_ERROR, "")`.
///
/// **This is the same rule `Connection::drop` applies**, with stream handles
/// counted among the connection's handles. The ordinary shape it exists
/// for: a task owns a stream, has let the `Connection` go, and finishes.
/// That drop is the last handle to the connection, and without this the
/// peer would learn nothing until its dead timeout.
///
/// The exception applies unchanged: when this is also the last handle
/// **in the process**, the driver is already stopping and nothing is
/// transmitted.
fn release_handle<S: SessionKeys>(
    shell: &Rc<dyn ShellLink>,
    cell: &Rc<RefCell<ConnCell<S>>>,
    conn: ConnectionId,
) {
    let last_for_connection = {
        let mut borrow = cell.borrow_mut();
        debug_assert!(borrow.handles > 0, "a stream handle was released twice");
        borrow.handles = borrow.handles.saturating_sub(1);
        borrow.handles == 0
    };
    // Before the decision below, because that decision is exactly "was this
    // also the last handle in the process?", and on that answer no CLOSE is
    // sealed.
    let last_in_process = shell.release();
    if last_for_connection && !last_in_process {
        close_now(shell, cell, conn, constants::NO_ERROR, b"");
    }
}
