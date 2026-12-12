//! `futures` [`Stream`]s and [`Sink`]s over a connection's verbs. Requires
//! the `sink` feature.
//!
//! | Constructor | Item | Wraps |
//! |---|---|---|
//! | [`Connection::messages`] | `Result<Vec<u8>, ConnectionLost>` | [`Connection::recv_message`] |
//! | [`Connection::datagrams`] | `Result<Vec<u8>, ConnectionLost>` | [`Connection::recv_datagram`] |
//! | [`Connection::incoming_bi`] | `Result<BiStream<S>, ConnectionLost>` | [`Connection::accept_bi`] |
//! | [`Connection::incoming_uni`] | `Result<RecvStream<S>, ConnectionLost>` | [`Connection::accept_uni`] |
//! | [`Connection::notifications`] | `Result<Notification, ConnectionLost>` | [`Connection::notified`] |
//! | [`Endpoint::incoming`] | `Intro<I>` | [`Endpoint::accept`] |
//! | [`Connection::message_sink`] | `Sink<Vec<u8>>` | [`Connection::send_message`] |
//! | [`Connection::datagram_sink`] | `Sink<Vec<u8>>` | [`Connection::send_datagram`] |
//!
//! ```no_run
//! # async fn demo<S: slither::packet::SessionKeys + 'static>(
//! #     conn: slither::shell::Connection<S>,
//! # ) {
//! use futures_util::StreamExt;
//!
//! let mut msgs = conn.messages().take_while(|r| std::future::ready(r.is_ok()));
//! while let Some(Ok(msg)) = msgs.next().await {
//!     println!("{} bytes", msg.len());
//! }
//! # }
//! ```
//!
//! # Back-pressure: one item, only when polled
//!
//! Every `poll_next` below calls its underlying `poll_*` exactly once and
//! returns what it got. No adapter holds a queue or a receive slot, and
//! none spawns a task. Until you poll, reliable data stays in the
//! connection, where flow control bounds it: a consumer that stops polling
//! stops the peer, instead of growing an unbounded buffer on this side. The
//! one buffer here is [`MessageSink`]'s single pending payload, which
//! `Sink`'s protocol requires on the **send** side.
//!
//! # They never end
//!
//! Every `Result`-carrying face yields `Some(Err(ConnectionLost))` for as
//! long as it is polled after the connection dies, and **never `None`**.
//! That is faithful to the verbs they wrap — the underlying `poll_*`
//! re-report the latched death indefinitely, and [`ConnectionLost`] is
//! `Clone` for exactly that reason — and it keeps the *reason* recoverable,
//! which a `None` destroys. **A bare `while let Some(_) = s.next().await`
//! therefore spins**; stop on the first error, as above.
//!
//! [`Incoming`] is the exception: its item is not a `Result`, and
//! `Endpoint::accept()` already answers `None` for *the endpoint is closed —
//! the driver has stopped*.
//!
//! # They borrow
//!
//! Neither [`Connection`] nor [`Endpoint`] is `Clone`, and dropping a
//! connection's last handle performs `close(NO_ERROR, "")`, so every adapter
//! borrows its handle and carries a lifetime. A borrowed adapter cannot be
//! moved into `spawn_local`: move the handle in and build the adapter inside
//! the task. Each type's documentation shows that shape.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use futures_core::Stream;
use futures_sink::Sink;

use crate::core::Dir;
use crate::error::{ConnectionLost, DatagramError, MessageError};
use crate::identity::Identity;
use crate::packet::SessionKeys;
use crate::shell::{BiStream, Connection, Endpoint, Intro, Notification, RecvStream, WakerSlot};

// ═══════════════════════════════════════════════════════════════════════
// The constructors
// ═══════════════════════════════════════════════════════════════════════
//
// Inherent `impl` blocks on crate-local types, written in this module:
// Rust permits that in any module of the defining crate, so
// `src/shell/connection.rs` and `src/shell/endpoint.rs` need no edit for
// the faces themselves.

// `S: 'static` is required because the
// type-erased slot the adapters hold is a `Box<dyn FnMut(u64)>`, whose
// release closure owns an `Rc` into the connection cell. It restricts nothing
// that can exist — `EndpointBuilder::build` already requires `I: 'static`,
// and a `Connection<S>` is only reachable through an `Endpoint<I>`.
impl<S: SessionKeys + 'static> Connection<S> {
    /// A [`Stream`] over messages — [`recv_message`] as a face.
    ///
    /// # Messages and streams do not mix
    ///
    /// `messages()` and [`incoming_uni()`](Self::incoming_uni) **draw from
    /// the same supply** and must not both be used on one connection.
    /// Messages ride auto-managed unidirectional streams and **the wire
    /// carries no discriminator**, so nothing can tell a "message" from an
    /// application's own uni stream (`docs/spec/09-streams.md` ST-6). Mixing
    /// them is a programming error, not a race you can win by being careful.
    ///
    /// The safe and unsafe shapes look alike at the call site, which is why
    /// this is written down: if you want both objects and streams on one
    /// connection, use `messages()` alongside
    /// [`open_bi`](Self::open_bi)/[`incoming_bi()`](Self::incoming_bi),
    /// which are a separate supply.
    ///
    /// # It never ends
    ///
    /// After the connection dies this yields `Some(Err(..))` for as long as
    /// it is polled, so **`while let Some(_) = msgs.next().await` spins**:
    ///
    /// ```text
    /// let mut msgs = conn.messages().take_while(|r| ready(r.is_ok()));
    /// while let Some(Ok(msg)) = msgs.next().await { /* … */ }
    /// ```
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {   // the `Connection` moves in
    ///     let mut msgs = conn.messages();     // the adapter is built here
    ///     while let Some(Ok(msg)) = msgs.next().await { /* … */ }
    /// });
    /// ```
    ///
    /// [`recv_message`]: Self::recv_message
    pub fn messages(&self) -> Messages<'_, S> {
        Messages {
            conn: self,
            slot: self.message_reader_slot_boxed(),
        }
    }

    /// A [`Stream`] over unreliable datagrams —
    /// [`recv_datagram`](Self::recv_datagram) as a face.
    ///
    /// Datagrams are a separate supply from messages and from streams, so
    /// this composes with any of the others.
    ///
    /// # It never ends
    ///
    /// ```text
    /// let mut dgrams = conn.datagrams().take_while(|r| ready(r.is_ok()));
    /// while let Some(Ok(d)) = dgrams.next().await { /* … */ }
    /// ```
    ///
    /// A bare `while let Some(_) = dgrams.next().await` **spins** once the
    /// connection is dead.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {   // the `Connection` moves in
    ///     let mut dgrams = conn.datagrams();  // the adapter is built here
    ///     while let Some(Ok(d)) = dgrams.next().await { /* … */ }
    /// });
    /// ```
    pub fn datagrams(&self) -> Datagrams<'_, S> {
        Datagrams {
            conn: self,
            slot: self.datagram_reader_slot_boxed(),
        }
    }

    /// A [`Stream`] over peer-opened bidirectional streams —
    /// [`accept_bi`](Self::accept_bi) as a face. FIFO, in open order.
    ///
    /// This is the safe companion to [`messages()`](Self::messages): bidi
    /// streams are a different supply from messages, so the two compose.
    ///
    /// # It never ends
    ///
    /// ```text
    /// let mut streams = conn.incoming_bi().take_while(|r| ready(r.is_ok()));
    /// while let Some(Ok(s)) = streams.next().await { /* … */ }
    /// ```
    ///
    /// A bare `while let Some(_) = streams.next().await` **spins** once the
    /// connection is dead.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {      // the `Connection` moves in
    ///     let mut streams = conn.incoming_bi();  // the adapter is built here
    ///     while let Some(Ok(s)) = streams.next().await { /* … */ }
    /// });
    /// ```
    pub fn incoming_bi(&self) -> IncomingBi<'_, S> {
        IncomingBi {
            conn: self,
            slot: self.acceptor_slot_boxed(Dir::Bi),
        }
    }

    /// A [`Stream`] over peer-opened unidirectional streams —
    /// [`accept_uni`](Self::accept_uni) as a face. FIFO, in open order.
    ///
    /// # Messages and streams do not mix
    ///
    /// `incoming_uni()` and [`messages()`](Self::messages) **draw from the
    /// same supply** and must not both be used on one connection. Messages
    /// *are* auto-managed unidirectional streams and **the wire carries no
    /// discriminator**, so a peer's message and a peer's uni stream are the
    /// same bytes: whichever face claims one first gets it. Mixing them is a
    /// programming error.
    ///
    /// The safe and unsafe shapes look alike at the call site. If you want
    /// both, take objects from `messages()` and streams from
    /// [`incoming_bi()`](Self::incoming_bi).
    ///
    /// # It never ends
    ///
    /// ```text
    /// let mut streams = conn.incoming_uni().take_while(|r| ready(r.is_ok()));
    /// while let Some(Ok(s)) = streams.next().await { /* … */ }
    /// ```
    ///
    /// A bare `while let Some(_) = streams.next().await` **spins** once the
    /// connection is dead.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {       // the `Connection` moves in
    ///     let mut streams = conn.incoming_uni();  // the adapter is built here
    ///     while let Some(Ok(s)) = streams.next().await { /* … */ }
    /// });
    /// ```
    pub fn incoming_uni(&self) -> IncomingUni<'_, S> {
        IncomingUni {
            conn: self,
            slot: self.acceptor_slot_boxed(Dir::Uni),
        }
    }

    /// A [`Stream`] over the connection's [`Notification`]s —
    /// [`notified`](Self::notified) as a face.
    ///
    /// # It never ends
    ///
    /// ```text
    /// let mut events = conn.notifications().take_while(|r| ready(r.is_ok()));
    /// while let Some(Ok(ev)) = events.next().await { /* … */ }
    /// ```
    ///
    /// A bare `while let Some(_) = events.next().await` **spins** once the
    /// connection is dead.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {        // the `Connection` moves in
    ///     let mut events = conn.notifications();   // the adapter is built here
    ///     while let Some(Ok(ev)) = events.next().await { /* … */ }
    /// });
    /// ```
    pub fn notifications(&self) -> Notifications<'_, S> {
        Notifications {
            conn: self,
            slot: self.notification_slot_boxed(),
        }
    }

    /// A [`Sink`] over messages —
    /// [`send_message`](Self::send_message) as a face.
    ///
    /// It holds **at most one** pending `Vec<u8>`, because `Sink`'s protocol
    /// requires it: `start_send` may not block and `send_message` is
    /// `async`. That single slot is the only buffer in the whole of
    /// `compat`, and it is on the **send** side. `poll_ready` returns
    /// `Pending` until the previous payload has been accepted, so a writer
    /// is slowed to the rate the connection admits.
    ///
    /// [`poll_close`](Sink::poll_close) **does not close the connection**;
    /// see its own note.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {   // the `Connection` moves in
    ///     let mut out = conn.message_sink();  // the adapter is built here
    ///     out.send(payload).await?;
    /// });
    /// ```
    pub fn message_sink(&self) -> MessageSink<'_, S> {
        MessageSink {
            conn: self,
            slot: self.message_sender_slot_boxed(),
            pending: None,
        }
    }

    /// A [`Sink`] over unreliable datagrams —
    /// [`send_datagram`](Self::send_datagram) as a face.
    ///
    /// It buffers **nothing**: `send_datagram` is synchronous and never
    /// waits (the send queue is bounded, with a drop-oldest discipline, so
    /// pressure evicts rather than blocking), so
    /// `poll_ready` is always `Ready` and `start_send` does the whole of the
    /// work. There is no waker slot here because there is nothing to park
    /// on.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {    // the `Connection` moves in
    ///     let mut out = conn.datagram_sink();  // the adapter is built here
    ///     out.send(payload).await?;
    /// });
    /// ```
    pub fn datagram_sink(&self) -> DatagramSink<'_, S> {
        DatagramSink { conn: self }
    }
}

impl<I: Identity> Endpoint<I> {
    /// A [`Stream`] over incoming connection attempts ([`Intro`]s) —
    /// [`accept`](Self::accept) as a face.
    ///
    /// # This one *does* end
    ///
    /// Its item is an [`Intro`], not a `Result`, and `accept()` already
    /// answers `None` for *"the endpoint is closed — the driver has
    /// stopped"*. So `while let Some(intro) = incoming.next().await` is the
    /// correct shape here, and does not spin.
    ///
    /// # Dropping it with a request outstanding may reject one attempt silently
    ///
    /// The adapter holds one outstanding request between polls. Dropping it
    /// in the instant the driver handed an introduction over drops that
    /// `Intro` — which is *"the documented meaning of dropping a staged
    /// object, not a loss"*, exactly as for a dropped `accept()` future. An
    /// initiator that got no answer retransmits.
    ///
    /// Costs **0 DH** per item: an `Intro` is msg1's parked bytes and its
    /// source, nothing more.
    ///
    /// # It borrows
    ///
    /// ```text
    /// tokio::task::spawn_local(async move {     // the `Endpoint` moves in
    ///     let mut incoming = endpoint.incoming();
    ///     while let Some(intro) = incoming.next().await { /* … */ }
    /// });
    /// ```
    pub fn incoming(&self) -> Incoming<'_, I> {
        Incoming {
            endpoint: self,
            pending: None,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The five `Result`-carrying streams
// ═══════════════════════════════════════════════════════════════════════

/// The [`Stream`] returned by [`Connection::messages`].
///
/// **Never ends**: after the connection dies it yields
/// `Some(Err(ConnectionLost))` for as long as it is polled, so a bare
/// `while let Some(_) = s.next().await` **spins**. Compose the terminating
/// shape:
///
/// ```text
/// let mut msgs = conn.messages().take_while(|r| ready(r.is_ok()));
/// ```
///
/// **Borrows** its [`Connection`], so it cannot be moved into
/// `spawn_local`; move the `Connection` in and build it inside the task.
pub struct Messages<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    /// Held for the adapter's whole life and released on drop — the whole of
    /// the underlying verb's cancel-safety. The release closure is boxed so
    /// this field's type can be named.
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
}

impl<S: SessionKeys> Stream for Messages<'_, S> {
    type Item = Result<Vec<u8>, ConnectionLost>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // One call, one item, and nothing kept.
        let this = self.get_mut();
        this.conn.poll_recv_message(cx, this.slot.key()).map(Some)
    }
}

/// The [`Stream`] returned by [`Connection::datagrams`].
///
/// **Never ends** — a bare `while let Some(_)` **spins**; use
/// `.take_while(|r| ready(r.is_ok()))`. **Borrows** its [`Connection`]:
/// move the `Connection` into `spawn_local` and build this
/// inside the task.
pub struct Datagrams<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
}

impl<S: SessionKeys> Stream for Datagrams<'_, S> {
    type Item = Result<Vec<u8>, ConnectionLost>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.conn.poll_recv_datagram(cx, this.slot.key()).map(Some)
    }
}

/// The [`Stream`] returned by [`Connection::incoming_bi`].
///
/// **Never ends** — a bare `while let Some(_)` **spins**; use
/// `.take_while(|r| ready(r.is_ok()))`. **Borrows** its [`Connection`]:
/// move the `Connection` into `spawn_local` and build this
/// inside the task.
pub struct IncomingBi<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
}

impl<S: SessionKeys> Stream for IncomingBi<'_, S> {
    type Item = Result<BiStream<S>, ConnectionLost>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.conn.poll_accept_bi(cx, this.slot.key()).map(Some)
    }
}

/// The [`Stream`] returned by [`Connection::incoming_uni`].
///
/// **Never ends** — a bare `while let Some(_)` **spins**; use
/// `.take_while(|r| ready(r.is_ok()))`. **Borrows** its [`Connection`]:
/// move the `Connection` into `spawn_local` and build this
/// inside the task.
///
/// This and [`Connection::messages`] draw from the same
/// supply and must not both be used on one connection.
pub struct IncomingUni<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
}

impl<S: SessionKeys> Stream for IncomingUni<'_, S> {
    type Item = Result<RecvStream<S>, ConnectionLost>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.conn.poll_accept_uni(cx, this.slot.key()).map(Some)
    }
}

/// The [`Stream`] returned by [`Connection::notifications`].
///
/// **Never ends** — a bare `while let Some(_)` **spins**; use
/// `.take_while(|r| ready(r.is_ok()))`. **Borrows** its [`Connection`]:
/// move the `Connection` into `spawn_local` and build this
/// inside the task.
pub struct Notifications<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
}

impl<S: SessionKeys> Stream for Notifications<'_, S> {
    type Item = Result<Notification, ConnectionLost>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.conn.poll_notified(cx, this.slot.key()).map(Some)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The endpoint's face — the one that ends
// ═══════════════════════════════════════════════════════════════════════

/// The [`Stream`] returned by [`Endpoint::incoming`].
///
/// **This one ends.** Its item is an [`Intro`] rather than a `Result`, and
/// `None` means the endpoint is closed — the driver has stopped — so
/// `while let Some(intro) = incoming.next().await` is correct here and does
/// not spin.
///
/// It holds a `oneshot::Receiver` rather than a boxed in-flight future,
/// which keeps it `Unpin` and free of a per-item allocation.
///
/// **Dropping it with a request outstanding may drop one `Intro`** — a
/// silent reject, *"the documented meaning of dropping a staged object, not
/// a loss"*: the initiator retransmits.
///
/// **Borrows** its [`Endpoint`].
pub struct Incoming<'a, I: Identity> {
    endpoint: &'a Endpoint<I>,
    /// The outstanding request, between polls. `Unpin`, so this adapter is.
    pending: Option<tokio::sync::oneshot::Receiver<Intro<I>>>,
}

impl<I: Identity> Stream for Incoming<'_, I> {
    type Item = Intro<I>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // At most one introduction is claimed, and only from inside this
        // call.
        let this = self.get_mut();
        this.endpoint.poll_accept(cx, &mut this.pending)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The two sinks
// ═══════════════════════════════════════════════════════════════════════

/// The [`Sink`] returned by [`Connection::message_sink`].
///
/// Holds **at most one** pending payload — `Sink`'s protocol requires it,
/// because `start_send` may not block while
/// [`Connection::send_message`] is `async`. That slot is the only buffer in
/// `compat`, and it is on the send side.
///
/// **Borrows** its [`Connection`].
pub struct MessageSink<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
    slot: WakerSlot<Box<dyn FnMut(u64)>>,
    /// `Sink`'s single required slot. **Not a queue** — `start_send` is only
    /// permitted after a `poll_ready` that emptied it.
    pending: Option<Vec<u8>>,
}

impl<S: SessionKeys> MessageSink<'_, S> {
    /// Drive the pending payload, if any, to a decision.
    ///
    /// `Ready(Ok(()))` exactly when the slot is empty. The slot is cleared
    /// on an error as well as on success: a `Sink` that reported an error
    /// and then re-drove the same doomed payload on the next `poll_ready`
    /// would never make progress.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), MessageError>> {
        let Some(msg) = self.pending.as_deref() else {
            return Poll::Ready(Ok(()));
        };
        let outcome = ready!(self.conn.poll_send_message(cx, msg, self.slot.key()));
        self.pending = None;
        Poll::Ready(outcome)
    }
}

impl<S: SessionKeys> Sink<Vec<u8>> for MessageSink<'_, S> {
    type Error = MessageError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.get_mut().poll_drain(cx)
    }

    /// Stores the payload. **Never blocks and never touches the core** —
    /// the work happens in `poll_ready`/`poll_flush`.
    fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        let this = self.get_mut();
        debug_assert!(
            this.pending.is_none(),
            "Sink::start_send without a preceding Ready poll_ready overwrites the slot"
        );
        this.pending = Some(item);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.get_mut().poll_drain(cx)
    }

    /// Flushes, and **does not close the connection**.
    ///
    /// A `Sink` adapter that tore down a multiplexer because one of its
    /// faces was dropped would end every stream, every other message reader
    /// and the datagram path with it. [`Connection::close`] is the verb that
    /// means close.
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.get_mut().poll_drain(cx)
    }
}

/// The [`Sink`] returned by [`Connection::datagram_sink`].
///
/// Buffers **nothing**: [`Connection::send_datagram`] is synchronous, so
/// `start_send` does the whole of the work and `poll_ready` is always
/// `Ready`. A datagram is promised nothing beyond entering the send queue —
/// no delivery, no ordering, no retransmission
/// (`docs/spec/11-datagrams.md` DG-1) — and this face promises exactly as
/// much.
///
/// **Borrows** its [`Connection`].
pub struct DatagramSink<'a, S: SessionKeys> {
    conn: &'a Connection<S>,
}

impl<S: SessionKeys> Sink<Vec<u8>> for DatagramSink<'_, S> {
    type Error = DatagramError;

    /// Always `Ready`: there is nothing to wait for.
    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        self.get_mut().conn.send_datagram(&item)
    }

    /// Nothing is buffered, so there is nothing to flush.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    /// **Does not close the connection** — [`MessageSink`]'s reason.
    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

// ═══════════════════════════════════════════════════════════════════════
// `Debug`, for all eight
// ═══════════════════════════════════════════════════════════════════════
//
// Rust API guideline C-DEBUG: every public type is `Debug`. All eight are written by hand rather than
// derived, for two reasons, both of which apply to every one of them.
//
// 1. Most hold a [`WakerSlot`], whose payload here is a
//    `Box<dyn FnMut(u64)>`. A closure is never `Debug`, so a derive does
//    not compile.
// 2. A derive on a generic type emits `impl<S: SessionKeys + Debug>`, so the
//    impl would silently vanish for any suite whose type is not itself
//    `Debug` — and the public surface must be `Debug` for *every* suite.
//
// The output is the shape the rest of the crate already uses (`Endpoint`,
// `SendStream`, `Connection`): the type's name, whatever is cheap and
// non-secret, and `finish_non_exhaustive`. **None of these holds key
// material** — the peer static and the session id live behind the
// `Connection` they borrow, whose own hand-written `Debug` prints neither.

impl<S: SessionKeys> fmt::Debug for Messages<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Messages").finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for Datagrams<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Datagrams").finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for IncomingBi<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingBi").finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for IncomingUni<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingUni").finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for Notifications<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notifications").finish_non_exhaustive()
    }
}

impl<I: Identity> fmt::Debug for Incoming<'_, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Whether a request is outstanding is the one thing worth seeing
        // here: it is what decides whether dropping this adapter may drop
        // an `Intro` (a silent reject).
        f.debug_struct("Incoming")
            .field("request_outstanding", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for MessageSink<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The slot's **occupancy**, never its bytes: a pending payload is
        // application plaintext.
        f.debug_struct("MessageSink")
            .field("pending", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: SessionKeys> fmt::Debug for DatagramSink<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramSink").finish_non_exhaustive()
    }
}
