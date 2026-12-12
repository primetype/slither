//! Byte-stream I/O on the stream handles: `AsyncRead`/`AsyncWrite` on
//! [`SendStream`], [`RecvStream`] and [`BiStream`], and conversions from
//! [`ReadError`] and [`WriteError`] into [`io::Error`]. Always available: no
//! Cargo feature needed.
//!
//! With these, `tokio::io::copy`, `AsyncReadExt::read_to_end`,
//! `AsyncWriteExt::write_all` and `tokio_util::codec` work on a slither
//! stream. See the [module overview](crate::compat) for an example.
//!
//! Nothing here adds state. Every impl is the handle's own `poll_*` verb
//! with its error mapped, so the trait method and the inherent `async`
//! method behave identically:
//!
//! - `poll_write` accepts only what the peer's flow-control credit admits
//!   and returns `Pending` until credit arrives; it may accept less than
//!   the whole buffer.
//! - `poll_flush` returns `Ready` at once and confirms nothing (see
//!   [`SendStream::acked`]).
//! - `poll_shutdown` is `finish()` then `acked()`: it completes when the
//!   peer has acknowledged every byte and the FIN.
//! - `poll_read` returns end of file once the peer's FIN has been read, and
//!   keeps returning it even if the connection dies afterwards.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{ConnectionLost, ReadError, WriteError};
use crate::packet::SessionKeys;
use crate::shell::{BiStream, RecvStream, SendStream};

// ═══════════════════════════════════════════════════════════════════════
// The `io::ErrorKind` mapping
// ═══════════════════════════════════════════════════════════════════════

/// The [`io::ErrorKind`] for a [`ReadError`].
///
/// A connection this side closed or never had is `NotConnected`; a
/// liveness timeout is `TimedOut`; any other death is `ConnectionAborted`.
fn read_kind(err: &ReadError) -> io::ErrorKind {
    match err {
        ReadError::Reset(_) => io::ErrorKind::ConnectionReset,
        ReadError::ConnectionLost(lost) => match lost {
            ConnectionLost::TimedOut => io::ErrorKind::TimedOut,
            ConnectionLost::NonceExhausted => io::ErrorKind::ConnectionAborted,
            ConnectionLost::LocallyClosed => io::ErrorKind::NotConnected,
            ConnectionLost::PeerClosed { .. } => io::ErrorKind::ConnectionAborted,
            ConnectionLost::ProtocolViolation { .. } => io::ErrorKind::ConnectionAborted,
            ConnectionLost::Replaced => io::ErrorKind::ConnectionAborted,
            ConnectionLost::EndpointDropped => io::ErrorKind::NotConnected,
        },
    }
}

/// The [`io::ErrorKind`] for a [`WriteError`].
///
/// The rule: **on the write side, a peer or transport that went away
/// *under a writer* is `BrokenPipe`; a connection *this side* never had or
/// gave up is `NotConnected`.**
///
/// `TimedOut` is kept distinct in both directions because
/// [`io::ErrorKind::TimedOut`] exists and a liveness-timeout death is exactly
/// what it names; collapsing it would make every death look alike to a
/// consumer whose only view is an [`io::Error`].
//
// This match is exhaustive, with no `_ =>` arm. `#[non_exhaustive]` on
// `WriteError` has no effect inside this crate, and this impl can only live
// here (orphan rule), so a new variant is a compile error at this one site
// rather than a silent mapping to `Other`.
fn write_kind(err: &WriteError) -> io::ErrorKind {
    match err {
        WriteError::Reset(_) => io::ErrorKind::ConnectionReset,
        WriteError::Finished => io::ErrorKind::BrokenPipe,
        WriteError::ConnectionLost(lost) => match lost {
            ConnectionLost::TimedOut => io::ErrorKind::TimedOut,
            ConnectionLost::NonceExhausted => io::ErrorKind::BrokenPipe,
            ConnectionLost::LocallyClosed => io::ErrorKind::NotConnected,
            ConnectionLost::PeerClosed { .. } => io::ErrorKind::BrokenPipe,
            ConnectionLost::ProtocolViolation { .. } => io::ErrorKind::BrokenPipe,
            ConnectionLost::Replaced => io::ErrorKind::BrokenPipe,
            ConnectionLost::EndpointDropped => io::ErrorKind::NotConnected,
        },
    }
}

/// Converts a [`ReadError`], keeping it as the inner error.
///
/// | `ReadError` | [`io::ErrorKind`] |
/// |---|---|
/// | `Reset(_)` | `ConnectionReset` |
/// | `ConnectionLost(TimedOut)` | `TimedOut` |
/// | `ConnectionLost(LocallyClosed \| EndpointDropped)` | `NotConnected` |
/// | any other `ConnectionLost` | `ConnectionAborted` |
///
/// **The original error is preserved as the [`io::Error`]'s inner value.**
/// Every arm is `io::Error::new(kind, err)`, never `io::Error::from(kind)`,
/// so a caller recovers what the [`io::ErrorKind`] projection drops —
/// including a reset's `u64` code, which is data only this conversion's
/// consumer can reach:
///
/// ```
/// use slither::error::ReadError;
///
/// let e: std::io::Error = ReadError::Reset(7).into();
/// assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
/// let inner = e.into_inner().expect("the slither error is preserved");
/// assert_eq!(*inner.downcast::<ReadError>().unwrap(), ReadError::Reset(7));
/// ```
impl From<ReadError> for io::Error {
    fn from(err: ReadError) -> Self {
        io::Error::new(read_kind(&err), err)
    }
}

/// Converts a [`WriteError`], keeping it as the inner error.
///
/// | `WriteError` | [`io::ErrorKind`] |
/// |---|---|
/// | `Reset(_)` | `ConnectionReset` |
/// | `Finished` | `BrokenPipe` |
/// | `ConnectionLost(TimedOut)` | `TimedOut` |
/// | `ConnectionLost(LocallyClosed \| EndpointDropped)` | `NotConnected` |
/// | any other `ConnectionLost` | `BrokenPipe` |
///
/// The original error is preserved as the inner value, exactly as for
/// [`ReadError`].
impl From<WriteError> for io::Error {
    fn from(err: WriteError) -> Self {
        io::Error::new(write_kind(&err), err)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The three shared bodies
// ═══════════════════════════════════════════════════════════════════════
//
// `SendStream`/`RecvStream` and the two halves of a `BiStream` run the
// *same* code: the delegating impls below are two lines each, so there is
// no second implementation of anything.

/// [`AsyncWrite::poll_write`] over [`SendStream`]'s verb.
///
/// **No `WriteZero` guard, and none is wanted.** `SendStream::poll_write`
/// returns `Ok(0)` **only** on its `buf.is_empty()` short-circuit; a
/// non-empty write blocked by flow-control credit parks in
/// `blocked_writers` and returns `Poll::Pending`. So this can only answer
/// `Ok(0)` to a caller that passed an empty buffer, which is what
/// `AsyncWrite` asks for.
fn poll_write_half<S: SessionKeys>(
    send: &mut SendStream<S>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    send.poll_write(cx, buf).map(|r| r.map_err(io::Error::from))
}

/// [`AsyncWrite::poll_shutdown`] over [`SendStream`]'s verbs.
///
/// `finish()` **and then** `acked()`. `finish()` alone is not enough: the
/// natural last act of a transfer is `copy(..).await; shutdown().await`
/// followed by dropping the connection, and if shutdown returned before
/// the peer acknowledged the tail, that tail would be lost at the path's
/// loss rate, silently.
///
/// # No `shutdown_started` flag, and that is a fact rather than a shortcut
///
/// [`SendStream::poll_finish`] is *"always `Ready` on the first poll"* —
/// sealing is synchronous inside the mutating call that triggers it — and `finish()` is idempotent, *"a second `finish()` is `Ok(())`"*. So
/// re-entering after a `Pending` from `poll_acked` calls `poll_finish` again
/// harmlessly, and there is no state to store.
///
/// It cannot hang past the connection's own death: a dying connection
/// resolves `poll_acked` in error.
fn poll_shutdown_half<S: SessionKeys>(
    send: &mut SendStream<S>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    ready!(send.poll_finish(cx)).map_err(io::Error::from)?;
    send.poll_acked(cx).map(|r| r.map_err(io::Error::from))
}

/// [`AsyncRead::poll_read`] over [`RecvStream`]'s verb.
///
/// # The empty-buffer short-circuit is load-bearing
///
/// An empty `buf` is answered here, **without touching the handle**.
/// `RecvStream::poll_read` answers `Ok(Some(0))` to an empty slice, whose
/// documented meaning is *park* — and once mapped into a [`ReadBuf`] that
/// filled nothing it is **indistinguishable from EOF**. `Ok(Some(0))` = park
/// and `Ok(None)` = end of stream must stay distinct, and the `AsyncRead`
/// surface is where the two collide, so the collision is removed *before*
/// the call rather than after it.
///
/// # No scratch buffer
///
/// The tail of the caller's `ReadBuf` is filled directly. `RecvStream::read`
/// pins the reason: *"there is no shell-side scratch buffer, so there is
/// nowhere for a dropped future to strand data"* — an impl that read into a
/// `Vec` and copied out would build one.
/// The crate forbids `unsafe`, so the uninitialised tail is reached through
/// [`ReadBuf::initialize_unfilled_to`], which is safe.
///
/// # EOF is sticky, and it is already sticky
///
/// The handle latches `Ended::Eof` / `Ended::Reset(code)` **in itself**,
/// ahead of the connection's death latch. `AsyncRead` requires a sticky
/// end-of-file: without the latch, a connection that dies after the FIN
/// would surface a spurious `io::Error` to `read_to_end`. This function must
/// not re-implement it and must not defeat it.
fn poll_read_half<S: SessionKeys>(
    recv: &mut RecvStream<S>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    let remaining = buf.remaining();
    if remaining == 0 {
        return Poll::Ready(Ok(()));
    }
    let filled = {
        let dst = buf.initialize_unfilled_to(remaining);
        match ready!(recv.poll_read(cx, dst)) {
            Ok(Some(n)) => n,
            // End of stream. `AsyncRead` spells EOF *"returned `Ok` without
            // filling anything"*, so this and the `Ok(Some(0))` that the
            // short-circuit above makes unreachable land on the same line.
            // **Not `unreachable!()`** for the second: a panic reachable
            // only through a future refactor is worse than a defensive arm
            // that costs nothing.
            Ok(None) => 0,
            Err(e) => return Poll::Ready(Err(e.into())),
        }
    };
    buf.advance(filled);
    Poll::Ready(Ok(()))
}

// ═══════════════════════════════════════════════════════════════════════
// The four impls
// ═══════════════════════════════════════════════════════════════════════
//
// All four handles are plain structs of `Rc`s and `Copy` fields, so each is
// `Unpin` and every impl begins `self.get_mut()`. None of them projects a
// pin, and none adds a field, a `Drop` or any state.

impl<S: SessionKeys> AsyncWrite for SendStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        poll_write_half(self.get_mut(), cx, buf)
    }

    /// **A no-op that returns `Ready`, and it is not delivery confirmation.**
    ///
    /// It touches nothing: not the cell, not the core, not the driver.
    ///
    /// **Why it can be a no-op.** Bytes accepted by `poll_write` are already
    /// in send state, and `poll_write` accepts only what flow-control credit
    /// admits, so there is no shell buffer for a flush to push.
    ///
    /// **What to use instead.** [`SendStream::acked`] is the verb that means
    /// *acknowledged*. Promising acknowledgement here would make `flush` a
    /// second, weaker `acked()` and put the two in competition.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// `finish()` **and then** `acked()`: completes when the peer has
    /// acknowledged every byte and the FIN. See
    /// [`SendStream::acked`] for what the second half waits for.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_shutdown_half(self.get_mut(), cx)
    }
}

impl<S: SessionKeys> AsyncRead for RecvStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_half(self.get_mut(), cx, buf)
    }
}

/// Delegates to the **receive** half.
///
/// [`BiStream`] gains **no `Drop`** from this impl: it has no `Drop` of its
/// own, and its two halves' drops do the work, in declaration order.
impl<S: SessionKeys> AsyncRead for BiStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_half(self.get_mut().recv_mut(), cx, buf)
    }
}

/// Delegates to the **send** half.
///
/// [`poll_shutdown`](AsyncWrite::poll_shutdown) shuts down the send half
/// **only**: it does not touch, abandon or reset the receive half. A
/// half-closed `BiStream` is the shape `copy_bidirectional` and every
/// request/response protocol relies on — the request ends with a FIN and the
/// response is still to come.
impl<S: SessionKeys> AsyncWrite for BiStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        poll_write_half(self.get_mut().send_mut(), cx, buf)
    }

    /// A no-op returning `Ready`, for `AsyncWrite for SendStream`'s reason.
    /// **Not delivery confirmation** — see
    /// [`SendStream::acked`].
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// The **send half's** `finish()` then `acked()`. The
    /// receive half is left untouched and readable.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_shutdown_half(self.get_mut().send_mut(), cx)
    }
}
