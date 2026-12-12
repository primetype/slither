//! The [`Connection`] handle.
//!
//! The verb inventory and where the work happens are in [the shell module
//! docs](super); the composability layer that wraps these verbs is
//! [`crate::compat`].
//!
//! Every data-path verb is written **once**, as
//! `poll_*(&self, cx, …) -> Poll<_>` over the connection's shared cell, and
//! the public `async fn` is `poll_fn` over it.

use std::cell::RefCell;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::config::TimingProfile;
use crate::constants;
use crate::core::connection::{AckSnapshot, SendMessage, validate_persistent_keepalive};
use crate::core::{Connection as CoreConnection, ConnectionId, Dir, StreamRef};
use crate::error::{ConfigError, ConnectionLost, DatagramError, MessageError};
use crate::packet::SessionKeys;

use super::shared::{ConnCell, Notification, ShellLink, WakerSlot, close_now, now};
use super::stream::{BiStream, RecvStream, SendStream};

/// The peer's static public key type, as the session reports it: on a DH
/// suite, the curve's public key in its canonical encoding.
type PublicKeyFor<S> = <S as SessionKeys>::RemoteStatic;

/// A live slither connection: one Noise session and the frame layer over it.
///
/// A connection carries three kinds of traffic, all usable at once (see
/// `docs/integrating.md`, "Messages, streams, datagrams"):
///
/// * **messages** ([`send_message`](Self::send_message),
///   [`recv_message`](Self::recv_message)): reliable, unordered, whole
///   payloads up to [`MESSAGE_RECV_MAX`] (262 144 B);
/// * **streams** ([`open_bi`](Self::open_bi), [`open_uni`](Self::open_uni),
///   [`accept_bi`](Self::accept_bi), [`accept_uni`](Self::accept_uni)):
///   reliable, ordered byte streams bounded only by flow control;
/// * **datagrams** ([`send_datagram`](Self::send_datagram),
///   [`recv_datagram`](Self::recv_datagram)): unreliable, at most
///   [`MAX_DATAGRAM_PAYLOAD`] (1 169 B) each.
///
/// **Do not combine messages with unidirectional streams on one
/// connection.** A message *is* a unidirectional stream, and nothing on the
/// wire tells the two apart: [`recv_message`](Self::recv_message) and
/// [`accept_uni`](Self::accept_uni) take from the same incoming streams.
/// Bidirectional streams and datagrams are safe beside messages.
///
/// Every verb takes `&self`. Once the connection has ended, the verbs that
/// can fail report the [`ConnectionLost`] reason it ended with (the receive
/// verbs first hand over what had already arrived), and
/// [`closed`](Self::closed) resolves with it.
///
/// # Dropping: two rules that are not the same rule
///
/// Dropping the **last handle to this connection** performs
/// `close(NO_ERROR, "")`: a graceful close, with a CLOSE frame on the wire.
///
/// Dropping the last handle **in the process** (connections, streams and
/// the [`Endpoint`](super::Endpoint) together) stops the driver, and every
/// connection ends silently: **nothing is transmitted**, and each peer
/// notices only at its own dead timeout (25 s by default).
///
/// Where the two coincide, because this is the last `Connection` *and* the
/// last handle of any kind, the second rule wins and **no CLOSE is sent**:
/// a synchronous `Drop` cannot wait for the driver, which is already
/// stopping. Which rule fires therefore depends on the order your values go
/// out of scope. To make the CLOSE happen, keep the `Endpoint` alive across
/// the drop, or call [`close`](Self::close) explicitly first.
///
/// # A second handle: wrap it in an `Rc`
///
/// `Connection` is deliberately not `Clone`. To hold it from two places,
/// use `let conn = Rc::new(conn);` and clone the `Rc`: every verb takes
/// `&self`, so a `&Connection` reached through an `Rc` can do everything an
/// owned one can. The drop rules above still turn on the *last* handle, and
/// an `Rc` keeps exactly one `Connection` alive however many holders it
/// has, so the close fires when the last `Rc` goes. The handle is `!Send`,
/// like the driver it talks to, so `Rc`, not `Arc`, is the right pointer.
///
/// [`MESSAGE_RECV_MAX`]: crate::constants::MESSAGE_RECV_MAX
/// [`MAX_DATAGRAM_PAYLOAD`]: crate::constants::MAX_DATAGRAM_PAYLOAD
pub struct Connection<S: SessionKeys> {
    shell: Rc<dyn ShellLink>,
    cell: Rc<RefCell<ConnCell<S>>>,
    id: ConnectionId,
    /// Fixed for the connection's life (the handshake proved it before the
    /// connection existed, and nothing changes it), so it is held here
    /// rather than in the cell and keeps answering after the close linger
    /// has dropped the session.
    remote_static: PublicKeyFor<S>,
    /// Fixed for the same reason: one session per connection, and no
    /// transport state ever crosses a handshake.
    session_id: hiss::noise::SessionId,
    /// The connection's immutable timing profile, retained after the core is
    /// released so configuration validation gives the same answer on a dead
    /// connection.
    timing_profile: TimingProfile,
}

impl<S: SessionKeys> Connection<S> {
    /// Infallible on purpose: the caller supplies the profile, read off the
    /// live core the driver already holds. A constructor that borrowed the
    /// cell to fetch it would panic on a released core, and handles can
    /// outlive the core (see [`clone_handle`](Self::clone_handle)). The one
    /// shared `!Send` driver task must have no panic path here.
    pub(crate) fn new(
        shell: Rc<dyn ShellLink>,
        cell: Rc<RefCell<ConnCell<S>>>,
        id: ConnectionId,
        remote_static: PublicKeyFor<S>,
        session_id: hiss::noise::SessionId,
        timing_profile: TimingProfile,
    ) -> Self {
        shell.acquire();
        cell.borrow_mut().handles += 1;
        Self {
            shell,
            cell,
            id,
            remote_static,
            session_id,
            timing_profile,
        }
    }

    /// A second handle to this connection, with the same accounting `new`
    /// performs.
    ///
    /// **Not `Clone`, and deliberately not public**: the last-handle drop
    /// rule (`close(NO_ERROR, "")`) is part of the public contract, and a
    /// public clone would change it.
    ///
    /// It exists so `compat::tower`'s owned `Service` impl can hand its
    /// future a handle rather than a borrow: `Service::call` takes
    /// `&mut self` with an anonymous lifetime that `type Future` cannot name,
    /// so an owned future must own something. The handle is **accounted**
    /// (`shell.acquire()` plus `cell.handles += 1`, mirroring `Drop`), so a
    /// future outliving its caller's handle cannot make `handles` reach zero
    /// early or late.
    ///
    /// `compat::tower` is its only caller, hence the `cfg`: without the
    /// feature this is dead code and `-D warnings` rejects it.
    #[cfg(feature = "tower")]
    pub(crate) fn clone_handle(&self) -> Self {
        Self::new(
            Rc::clone(&self.shell),
            Rc::clone(&self.cell),
            self.id,
            self.remote_static.clone(),
            self.session_id.clone(),
            self.timing_profile,
        )
    }

    // No `id()` accessor: `ConnectionId` is a core type and not part of the
    // handle's surface. Adding a public accessor later is additive; removing
    // one would be breaking.

    /// Close the connection gracefully, sending a CLOSE frame with `code`
    /// and `reason` to the peer.
    ///
    /// Resolves once the CLOSE frame is **sealed** and the connection is
    /// closing: **not** once it has left the wire, and not once the peer
    /// has it. The connection then lingers for [`CLOSE_LINGER`] (5 s),
    /// answering each authenticated, fresh packet from the peer with the same
    /// CLOSE at most once a second, so a lost CLOSE is repeated (see
    /// `docs/spec/13-close.md` CL-1). [`closed`](Self::closed) reports
    /// [`ConnectionLost::LocallyClosed`].
    ///
    /// `reason` is truncated to [`CLOSE_REASON_MAX`] (256) bytes. Data not
    /// yet delivered is not waited for: to make sure the peer has
    /// everything, await [`acked`](Self::acked) first.
    ///
    /// A second `close()`, or one on a connection that has already ended, is
    /// a no-op. Cancel-safe: the work is done on the first poll.
    ///
    /// [`CLOSE_REASON_MAX`]: crate::constants::CLOSE_REASON_MAX
    /// [`CLOSE_LINGER`]: crate::constants::CLOSE_LINGER
    pub async fn close(&self, code: u64, reason: &[u8]) {
        poll_fn(|cx| self.poll_close(cx, code, reason)).await
    }

    /// The one implementation of [`close`](Self::close).
    ///
    /// Always `Ready` on the first poll: sealing is synchronous inside the
    /// mutating call that triggers it, and `close()` resolves at the seal,
    /// so `cx` is unused. The poll form exists because every data-path verb
    /// has one.
    fn poll_close(&self, _cx: &mut Context<'_>, code: u64, reason: &[u8]) -> Poll<()> {
        self.close_now(code, reason);
        Poll::Ready(())
    }

    /// Seal the CLOSE and mark the cell dirty. Shared by
    /// [`poll_close`](Self::poll_close) and the last-handle drop.
    ///
    /// The body lives in [`shared::close_now`] because the stream handles
    /// carry the same last-handle obligation, and two copies would be two
    /// places to get the seal-then-signal order wrong.
    ///
    /// [`shared::close_now`]: super::shared::close_now
    fn close_now(&self, code: u64, reason: &[u8]) {
        close_now(&self.shell, &self.cell, self.id, code, reason);
    }

    /// Resolve when this connection ends, with the reason it ended.
    ///
    /// Every way a connection can end resolves it (see
    /// `docs/spec/13-close.md` CL-4). It is a **latched** signal, not a
    /// queue:
    ///
    /// * **cancel-safe** — a dropped future has consumed nothing and leaves
    ///   the waker map exactly as it found it;
    /// * **concurrent** — any number of tasks may await it and all of them
    ///   resolve;
    /// * **permanent** — after the death it resolves immediately, with the
    ///   same value, for ever, including for a future first awaited *after*
    ///   the death.
    ///
    /// On a healthy connection it never resolves, which is what makes it
    /// the `select!` arm of a long-running loop.
    ///
    /// A `closed()` future is **not a handle**: holding one while dropping
    /// every [`Connection`] still stops the driver and still ends the session
    /// silently.
    pub async fn closed(&self) -> ConnectionLost {
        // The key is minted once, before the first poll, and released by
        // the guard's `Drop` — including on cancellation. This is the whole
        // of the verb's cancel-safety.
        let cell = Rc::clone(&self.cell);
        let key = cell.borrow_mut().closed_wakers.key();
        let slot = WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().closed_wakers.unpark(key)
        });
        poll_fn(|cx| self.poll_closed(cx, slot.key())).await
    }

    /// The one implementation of [`closed`](Self::closed).
    fn poll_closed(&self, cx: &mut Context<'_>, key: u64) -> Poll<ConnectionLost> {
        let mut cell = self.cell.borrow_mut();
        match cell.closed.clone() {
            Some(lost) => Poll::Ready(lost),
            None => {
                cell.closed_wakers.park(key, cx);
                Poll::Pending
            }
        }
    }

    /// Claim **one** [`Notification`] from this connection's event stream:
    /// the peer moved address, or its identity is contested.
    ///
    /// The same pull model as [`accept_bi`](Self::accept_bi),
    /// [`recv_message`](Self::recv_message) and
    /// [`recv_datagram`](Self::recv_datagram): the connection **retains**
    /// what has not been claimed, and this hands over exactly one, so a
    /// notification is never dropped on the floor between an application's
    /// two visits. Retention is **one slot per kind**, never a queue — two
    /// unclaimed roams merge into the net move rather than accumulating.
    ///
    /// Resolves `Err(ConnectionLost)` once the connection has ended **and**
    /// its unclaimed notifications have been drained: a notification
    /// generated before the connection ended is still delivered.
    ///
    /// **Cancel-safe**: a dropped future has claimed nothing, and the next
    /// call yields the same notification.
    ///
    /// ```no_run
    /// use slither::prelude::*;
    ///
    /// # async fn example<S: slither::packet::Handshake>(conn: &Connection<S>) {
    ///
    /// while let Ok(notification) = conn.notified().await {
    ///     match notification {
    ///         Notification::AddressMoved { from, to } => {
    ///             tracing::info!(%from, %to, "the peer moved");
    ///         }
    ///         Notification::Contested => {
    ///             tracing::warn!("someone else claims this peer's identity");
    ///         }
    ///         Notification::ContestCleared => {
    ///             tracing::info!("the peer answered; the connection stands");
    ///         }
    ///         _ => {}
    ///     }
    /// }
    /// # }
    /// ```
    pub async fn notified(&self) -> Result<Notification, ConnectionLost> {
        let slot = self.notification_slot();
        poll_fn(|cx| self.poll_notified(cx, slot.key())).await
    }

    /// The one implementation of [`notified`](Self::notified).
    ///
    /// Precedence, the same as
    /// [`poll_recv_datagram`](Self::poll_recv_datagram)'s:
    ///
    /// 1. a slot has something → `Ready(Ok(notification))`;
    /// 2. the death latch → `Ready(Err(lost))`, **only** once every slot is
    ///    drained;
    /// 3. no core and no latch → `debug_assert!` and `EndpointDropped`;
    /// 4. otherwise park in `notification_wakers`.
    ///
    /// **Never park on a dead connection**: nothing further can arrive, so
    /// step 4 is unreachable past the latch.
    ///
    /// At most one item, and only inside the poll. An adapter that claimed
    /// ahead of its consumer would rebuild an unbounded queue in the shell
    /// while looking like a convenience.
    pub(crate) fn poll_notified(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<Notification, ConnectionLost>> {
        let mut cell = self.cell.borrow_mut();
        if let Some(notification) = cell.notifications.take_oldest() {
            return Poll::Ready(Ok(notification));
        }
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(lost));
        }
        if cell.core.is_none() {
            debug_assert!(
                false,
                "a connection cell held neither a core nor a close reason (§16.3)"
            );
            return Poll::Ready(Err(ConnectionLost::EndpointDropped));
        }
        cell.notification_wakers.park(key, cx);
        Poll::Pending
    }

    /// Mint this future's slot in the notification-waiter set.
    fn notification_slot(&self) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().notification_wakers.key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().notification_wakers.unpark(key)
        })
    }

    /// Set the persistent keepalive (the beacon) interval; `None`, the
    /// default, disables it.
    ///
    /// **This is not what keeps an ordinary connection alive.** The passive
    /// keepalive is automatic for any connection that has carried
    /// traffic and needs no opt-in: one message in one direction is enough
    /// to make a pair self-sustaining indefinitely. The beacon is for a link
    /// that is **mutually idle** — one that must stay open through a NAT
    /// whose binding would otherwise lapse, or through a firewall that reaps
    /// idle flows.
    ///
    /// # The admissible band
    ///
    /// `[1 s, effective dead timeout)` — **1 s inclusive and the ceiling
    /// exclusive**. With [`TimingProfile::default`] that is `[1 s, 25 s)`.
    /// Outside it the call returns [`ConfigError`] and **leaves the current
    /// interval unchanged**: it never panics (which would be undefined
    /// behaviour across an FFI boundary) and it never silently clamps
    /// (which would report success while giving a beacon that does not do
    /// what was asked).
    ///
    /// Below 1 s the beacon is a flood; at or above the effective dead
    /// timeout it cannot keep a connection alive at all, because a beacon at
    /// exactly that interval arrives, at best, simultaneously with the
    /// verdict.
    ///
    /// # A beacon does not defer death
    ///
    /// Both keepalives are **marking** sends, so they *arm* the dead timeout
    /// rather than postponing it (see `docs/spec/07-session.md` SE-5). A connection whose entire output is
    /// beacons and which never hears back still ends at its effective dead
    /// timeout after the last authenticated packet it received. That is the
    /// point: the beacon keeps a *path* open, and the peer's answers are what
    /// keep the *connection* alive.
    ///
    /// Synchronous: it takes effect at once, without a round trip to the
    /// driver. On a connection that has already ended, `None` still succeeds
    /// and a `Some(_)` is still validated, but nothing is stored.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] if `interval` is `Some` and outside the band above.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use slither::prelude::*;
    ///
    /// # fn example<S: slither::packet::Handshake>(conn: &Connection<S>) -> Result<(), slither::error::ConfigError> {
    /// // Keep a NAT binding open across long idle periods.
    /// conn.set_persistent_keepalive(Some(Duration::from_secs(15)))?;
    /// assert_eq!(conn.persistent_keepalive(), Some(Duration::from_secs(15)));
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_persistent_keepalive(&self, interval: Option<Duration>) -> Result<(), ConfigError> {
        // Validated before the cell is touched, so a dead connection gives
        // the same verdict a live one would: the band is a property of the
        // value, not of the connection's state.
        validate_persistent_keepalive(interval, self.timing_profile.dead_timeout())?;
        let applied = {
            let mut cell = self.cell.borrow_mut();
            match cell.core.as_mut() {
                Some(core) => {
                    let result = core.set_persistent_keepalive(now(), interval);
                    debug_assert!(result.is_ok(), "the band was checked immediately above");
                    cell.dirty = true;
                    true
                }
                None => false,
            }
        };
        if applied {
            self.shell.mark_dirty(self.id);
        }
        Ok(())
    }

    /// The configured persistent-keepalive interval, or `None` when the
    /// beacon is off.
    ///
    /// Reads back what [`set_persistent_keepalive`](Self::set_persistent_keepalive)
    /// stored; a rejected call leaves it unchanged. Synchronous, without a
    /// round trip to the driver.
    ///
    /// Once the connection's state has been released (after it ended) this
    /// reports `None`, consistently with the setter, which stores nothing on
    /// a dead connection. The shell keeps **no mirror** of the interval: a
    /// second copy would be a second source of truth for a value the core
    /// already owns.
    pub fn persistent_keepalive(&self) -> Option<Duration> {
        let cell = self.cell.borrow();
        cell.core
            .as_ref()
            .and_then(|core| core.persistent_keepalive())
    }

    /// Resolve once everything handed to this connection **so far** has
    /// been acknowledged by the peer's transport.
    ///
    /// This is the verb behind "send, then close without losing the tail":
    ///
    /// ```no_run
    /// use slither::prelude::*;
    ///
    /// # async fn example<S: slither::packet::Handshake>(conn: &Connection<S>) -> Result<(), Box<dyn std::error::Error>> {
    /// conn.send_message(b"last words").await?;
    /// conn.acked().await?;
    /// conn.close(slither::constants::NO_ERROR, b"").await;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `close()` drops stream, recovery and congestion state at once, so
    /// without `acked()` a write-then-close silently loses its tail at the
    /// path's loss rate. Acknowledged means the peer's transport has the
    /// bytes, not that its application has read them.
    ///
    /// # It is a snapshot, taken at the call
    ///
    /// Every byte handed to the connection at this instant, across **every**
    /// stream, messages included. Bytes written *after* the call do not
    /// extend it, which is what makes it terminate on a live connection even
    /// while a bulk stream is still being written. A byte **abandoned by a
    /// reset** counts as settled: it will never be acknowledged, and waiting
    /// on it would never terminate.
    ///
    /// **The FIN is not part of it.** A snapshot that waited for FINs would
    /// never terminate on a stream the application intends to keep open;
    /// [`SendStream::acked`] is the per-stream verb that includes the FIN.
    ///
    /// # After the connection dies
    ///
    /// A snapshot that is **settled** resolves `Ok(())` even once the
    /// connection has ended. The peer's ACK and the peer's CLOSE can arrive
    /// in one driver pass, and the application is woken after the
    /// connection has ended, so the alternative would report
    /// `ConnectionLost` over a transfer that was fully delivered and
    /// acknowledged, in a race the sender cannot win. An **unsettled**
    /// snapshot reports `Err(ConnectionLost)`: nothing further can be
    /// acknowledged.
    ///
    /// Once the driver has released the core there is no snapshot left to
    /// test and this reports `Err(ConnectionLost)` unconditionally.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has claimed nothing.** It observes;
    /// it consumes no bytes and mutates no core state, and its waker slot
    /// is released by the guard's `Drop`.
    ///
    /// [`SendStream::acked`]: super::SendStream::acked
    pub async fn acked(&self) -> Result<(), ConnectionLost> {
        // **Taken here, in the body, not inside `poll_acked`.** The
        // snapshot is fixed at the instant of the call; re-reading the send
        // offsets on every poll would never terminate under a writer loop.
        // There is no `await` between this and the first poll, so "at the
        // call" and "at the first poll" are the same instant.
        let snapshot = self
            .cell
            .borrow()
            .core
            .as_ref()
            .map(CoreConnection::ack_snapshot);
        let slot = self.settled_slot();
        poll_fn(|cx| self.poll_acked(cx, snapshot.as_ref(), slot.key())).await
    }

    /// The one implementation of [`acked`](Self::acked).
    fn poll_acked(
        &self,
        cx: &mut Context<'_>,
        snapshot: Option<&AckSnapshot>,
        key: u64,
    ) -> Poll<Result<(), ConnectionLost>> {
        let mut cell = self.cell.borrow_mut();
        // The settled snapshot outranks the death latch, as a stream
        // handle's terminal state does: bytes that were acknowledged were
        // delivered, and the connection ending afterwards does not undo
        // that. An empty snapshot (nothing was ever written) is settled
        // vacuously and resolves here on the first poll, live or dead.
        if let Some(snap) = snapshot
            && cell
                .core
                .as_ref()
                .is_some_and(|core| core.snapshot_settled(snap))
        {
            return Poll::Ready(Ok(()));
        }
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(lost));
        }
        if cell.core.is_none() {
            debug_assert!(
                false,
                "a connection cell held neither a core nor a close reason (§16.3)"
            );
            return Poll::Ready(Err(ConnectionLost::EndpointDropped));
        }
        cell.settled_wakers.park(key, cx);
        Poll::Pending
    }

    /// Mint this future's slot in the settled-waiter set, released on drop,
    /// as for [`closed`](Self::closed): any number of `acked()` futures can
    /// coexist on one `&self`.
    fn settled_slot(&self) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().settled_wakers.key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().settled_wakers.unpark(key)
        })
    }

    // ═══════════════════════════════════════════════════════════════════
    // Stream verbs
    // ═══════════════════════════════════════════════════════════════════

    /// Open a bidirectional stream.
    ///
    /// There is no open frame: the peer learns of the stream from its first
    /// frame, and its [`accept_bi`](Self::accept_bi) hands it over then.
    ///
    /// When the peer's stream allowance is exhausted this **waits** for the
    /// peer to grant more (MAX_STREAMS) rather than failing. The peer grants
    /// one stream for each of its streams that is fully closed: a
    /// bidirectional stream only once **both** halves are freed, the send
    /// half on acknowledgement of everything it sent (see
    /// `docs/spec/10-flow-control.md` FC-4). Returns `Err` only when the
    /// connection has ended.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has claimed nothing.** The stream
    /// index and the handle are taken in one synchronous step with no
    /// fallible operation between them, so there is no state in which an
    /// index has been spent on a stream no handle names.
    pub async fn open_bi(&self) -> Result<BiStream<S>, ConnectionLost> {
        let slot = self.opener_slot(Dir::Bi);
        poll_fn(|cx| self.poll_open_bi(cx, slot.key())).await
    }

    /// Open a unidirectional stream: this end sends, the peer receives.
    ///
    /// Waits for the peer's stream allowance as [`open_bi`](Self::open_bi)
    /// does; the peer's unidirectional streams close, and are granted back,
    /// as soon as its receive half is freed. Returns `Err` only when the
    /// connection has ended.
    ///
    /// # Do not mix with [`send_message`](Self::send_message)
    ///
    /// Messages are **unidirectional streams managed for you**: each one
    /// opens, fills and finishes a uni stream of its own, and nothing on the
    /// wire tells a message from a stream. If one connection uses both, the
    /// peer cannot tell which uni streams are messages; a peer reading
    /// messages may reset a large raw stream with `MESSAGE_OVERFLOW`, and
    /// this end's writes then fail with `WriteError::Reset(6)`. Pick one per
    /// connection; bidirectional streams are safe beside messages.
    ///
    /// Cancel-safe, for [`open_bi`](Self::open_bi)'s reason.
    pub async fn open_uni(&self) -> Result<SendStream<S>, ConnectionLost> {
        let slot = self.opener_slot(Dir::Uni);
        poll_fn(|cx| self.poll_open_uni(cx, slot.key())).await
    }

    /// Claim the next peer-opened bidirectional stream, waiting for one.
    ///
    /// **FIFO, in open order.** One frame can open several streams at once;
    /// each becomes claimable separately and each `accept_bi` claims
    /// exactly one.
    ///
    /// # After the connection ends
    ///
    /// Streams the peer opened **before** the connection ended are still
    /// handed over, and the handle they come back on can still read what
    /// arrived (see [`RecvStream::read`]). This covers the ordinary case of
    /// a peer that writes, finishes and closes: this end's driver processes
    /// the data and the CLOSE in one pass, and the application is woken only
    /// after the connection has ended. When nothing is left to claim this
    /// returns `Err(ConnectionLost)` at once.
    ///
    /// The window for this is the close linger, [`CLOSE_LINGER`] (5 s),
    /// after a CLOSE from the peer or a local [`close`](Self::close), and
    /// **zero** for the endings that have no linger: dead timeout, counter
    /// exhaustion, [`ConnectionLost::Replaced`], endpoint dropped.
    ///
    /// Cancel-safe: a dropped future has claimed no stream. The claim and
    /// the handle are one step, so no stream is ever claimed without a
    /// handle (which would leave it unclaimable while the peer's bytes went
    /// on using up receive credit).
    ///
    /// [`RecvStream::read`]: super::RecvStream::read
    /// [`CLOSE_LINGER`]: crate::constants::CLOSE_LINGER
    pub async fn accept_bi(&self) -> Result<BiStream<S>, ConnectionLost> {
        let slot = self.acceptor_slot(Dir::Bi);
        poll_fn(|cx| self.poll_accept_bi(cx, slot.key())).await
    }

    /// Claim the next peer-opened unidirectional stream, waiting for one.
    ///
    /// FIFO, cancel-safe, and draining after the connection ends, exactly as
    /// [`accept_bi`](Self::accept_bi).
    ///
    /// # Do not mix with [`recv_message`](Self::recv_message)
    ///
    /// Both take from the same incoming unidirectional streams, and nothing
    /// on the wire tells a message from a stream: whichever verb claims a
    /// stream decides what it is. While a `recv_message()` call is waiting,
    /// an unclaimed uni stream that fills its initial window without a final
    /// size is reset with `MESSAGE_OVERFLOW`. Pick one per connection;
    /// bidirectional streams are safe beside messages.
    pub async fn accept_uni(&self) -> Result<RecvStream<S>, ConnectionLost> {
        let slot = self.acceptor_slot(Dir::Uni);
        poll_fn(|cx| self.poll_accept_uni(cx, slot.key())).await
    }

    /// The one implementation of [`open_bi`](Self::open_bi).
    pub(crate) fn poll_open_bi(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<BiStream<S>, ConnectionLost>> {
        self.poll_open_with(cx, key, Dir::Bi, install_bi)
    }

    /// The one implementation of [`open_uni`](Self::open_uni).
    pub(crate) fn poll_open_uni(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<SendStream<S>, ConnectionLost>> {
        self.poll_open_with(cx, key, Dir::Uni, SendStream::install)
    }

    /// The one implementation of [`accept_bi`](Self::accept_bi).
    pub(crate) fn poll_accept_bi(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<BiStream<S>, ConnectionLost>> {
        self.poll_accept_with(cx, key, Dir::Bi, install_bi)
    }

    /// The one implementation of [`accept_uni`](Self::accept_uni).
    pub(crate) fn poll_accept_uni(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<RecvStream<S>, ConnectionLost>> {
        self.poll_accept_with(cx, key, Dir::Uni, RecvStream::install)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Messages and datagrams
    // ═══════════════════════════════════════════════════════════════════

    /// Send one reliable, unordered message.
    ///
    /// A message is a unidirectional stream managed for you: the next
    /// outbound uni stream is allocated, the whole payload written, the FIN
    /// set, and the stream freed once all of it is acknowledged. **No stream
    /// handle surfaces**, so [`acked`](Self::acked) is how an application
    /// awaits that acknowledgement: `send_message(m)`, then `acked()`, then
    /// `close()`. Messages may arrive in a different order from the one they
    /// were sent in.
    ///
    /// # Example
    ///
    /// Two endpoints on the loopback. The answerer climbs the staged accept
    /// ladder and claims the message with
    /// [`recv_message`](Self::recv_message); the dialler sends it, waits for
    /// the acknowledgement, and closes.
    ///
    /// ```no_run
    /// # use slither::prelude::*;
    /// # use rand_chacha::ChaCha20Rng;
    /// # use rand_chacha::rand_core::SeedableRng;
    /// # slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }
    /// # fn seeded() -> Result<ChaCha20Rng, Box<dyn std::error::Error>> {
    /// #     let mut seed = [0u8; 32];
    /// #     getrandom::fill(&mut seed)?;
    /// #     Ok(ChaCha20Rng::from_seed(seed))
    /// # }
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let dialler: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(seeded()?)?;
    /// # let answerer: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(seeded()?)?;
    /// block_on(async move {
    /// #     let answerer_key = *answerer.public_static();
    /// #     let dial_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    /// #     let ans_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    /// #     let answerer_addr = ans_sock.local_addr()?;
    ///     let dial_ep = Endpoint::builder()
    ///         .identity(dialler)
    ///         .wire(dial_sock)
    ///         .config(Config::new())
    ///         .build();
    ///     let answer_ep = Endpoint::builder()
    ///         .identity(answerer)
    ///         .wire(ans_sock)
    ///         .config(Config::new())
    ///         .build();
    ///
    ///     // The answerer: one introduction up the ladder, one DH at a
    ///     // time, then the message. A real server loops on `accept()`.
    ///     // (On a KEM suite the ladder is `check_claim` and `answer`: see
    ///     // `Answering`.)
    ///     let answering = tokio::task::spawn_local(async move {
    ///         let intro = answer_ep.accept().await.expect("an introduction");
    ///         let claimed = intro.read_identity().await.expect("+1 DH: es");
    ///         let proven = claimed.authenticate().await.expect("+1 DH: ss");
    ///         let conn = proven.accept().await.expect("+2 DH: ee, se");
    ///
    ///         let msg = conn.recv_message().await.expect("the message");
    ///         assert_eq!(&msg[..], b"hello");
    ///
    ///         // Hold the session open until the dialler closes it. Dropping
    ///         // the connection here would send a CLOSE that can beat the
    ///         // acknowledgement the dialler is waiting on — and `acked()`
    ///         // would then resolve `PeerClosed` instead of `Ok`.
    ///         let _ = conn.closed().await;
    ///     });
    ///
    ///     // The dialler: send, wait for the acknowledgement, close.
    ///     let conn = dial_ep.connect(answerer_addr, answerer_key)?.await?;
    ///     conn.send_message(b"hello").await?;
    ///     conn.acked().await?;
    ///     conn.close(slither::constants::NO_ERROR, b"done").await;
    ///
    ///     answering.await?;
    ///     Ok(())
    /// })
    /// # }
    /// ```
    ///
    /// It resolves as soon as the payload has entered send state: not on
    /// delivery, and not on acknowledgement.
    ///
    /// # Errors
    ///
    /// * [`MessageError::TooLarge`] for a payload above
    ///   [`MESSAGE_RECV_MAX`] (262 144 B), checked before anything else: a
    ///   larger message could stall for ever against a receiver reading
    ///   messages, which never extends a message stream's credit.
    /// * [`MessageError::ConnectionLost`] once the connection has ended.
    ///
    /// # Back-pressure
    ///
    /// It waits for the peer's stream allowance and for enough connection
    /// credit to admit the **whole** payload at once: credit is what bounds
    /// the bytes buffered per connection, so a message is never partly
    /// admitted.
    ///
    /// # Cancel-safety
    ///
    /// **Cancel-safe: a dropped future has sent nothing.** No stream is
    /// opened and no byte buffered until the whole payload is admitted, in
    /// one synchronous step. (Writing the message by hand, as open, write,
    /// finish, would not be: a dropped future would leave a half-written
    /// uni stream with no FIN, which a receiver reading messages resets as
    /// an overflow.) Wrapping it in a timeout is therefore safe.
    ///
    /// [`MESSAGE_RECV_MAX`]: crate::constants::MESSAGE_RECV_MAX
    pub async fn send_message(&self, msg: &[u8]) -> Result<(), MessageError> {
        let slot = self.message_sender_slot();
        poll_fn(|cx| self.poll_send_message(cx, msg, slot.key())).await
    }

    /// Claim the oldest complete unclaimed message, waiting for one.
    ///
    /// Each incoming unidirectional stream is one message; the payload
    /// surfaces only when **every byte and the FIN** have arrived, and the
    /// stream is freed by the claim. *Oldest* is stream open order, but a
    /// complete message behind an incomplete one is handed over first,
    /// because messages are unordered.
    ///
    /// `Ok(payload)` with an empty `Vec` is a delivered **empty message**,
    /// not an absence.
    ///
    /// The worked pair — an answerer claiming what a dialler sent — is the
    /// example on [`send_message`](Self::send_message).
    ///
    /// # Mixing this with `accept_uni()` is a programming error
    ///
    /// Both verbs draw from the same incoming unidirectional streams and the
    /// wire carries **nothing** that tells a message from a stream, so the
    /// verb that claims a stream alone decides what it is, and no
    /// implementation can repair a mixture. While a call to this verb is
    /// waiting, an unclaimed uni stream that fills its initial window
    /// without a final size is **reset** with `MESSAGE_OVERFLOW`, its sender
    /// sees `WriteError::Reset(6)`, and a WARN is logged on
    /// `slither::frames`. Use bidirectional streams alongside messages, or
    /// tag in band.
    ///
    /// # After the connection ends
    ///
    /// Messages that arrived complete **before** the connection ended are
    /// still handed over, and `Err` is returned only once none is left.
    /// This is what makes the sender's `send_message`, `acked`, `close`
    /// reliable: the receiver's driver processes the data and the CLOSE in
    /// one pass, and the receiver cannot win that race by being prompt.
    ///
    /// Cancel-safe: the claim and the return are one expression, so a
    /// dropped future has claimed nothing.
    pub async fn recv_message(&self) -> Result<Vec<u8>, ConnectionLost> {
        let slot = self.message_reader_slot();
        poll_fn(|cx| self.poll_recv_message(cx, slot.key())).await
    }

    /// Queue one unreliable datagram.
    ///
    /// **Not `async`, and it never waits.** The send queue holds
    /// [`DATAGRAM_SEND_QUEUE`] (64) datagrams and drops the *oldest* when
    /// full, rather than blocking the caller or rejecting the new one, so
    /// `Ok(())` promises only that the datagram entered the queue. Nothing
    /// beyond that is promised: no delivery, no ordering, no retransmission,
    /// no identifier (embed your own if you need one). Datagrams are
    /// congestion-controlled and use no flow-control credit (see
    /// `docs/spec/11-datagrams.md` DG-1). An empty payload is a valid
    /// datagram.
    ///
    /// # Errors
    ///
    /// * [`DatagramError::TooLarge`] for a payload above
    ///   [`MAX_DATAGRAM_PAYLOAD`] (1 169 B), checked before any queue:
    ///   nothing is queued and nothing is evicted.
    /// * [`DatagramError::ConnectionLost`] once the connection has ended.
    ///
    /// [`DATAGRAM_SEND_QUEUE`]: crate::constants::DATAGRAM_SEND_QUEUE
    /// [`MAX_DATAGRAM_PAYLOAD`]: crate::constants::MAX_DATAGRAM_PAYLOAD
    pub fn send_datagram(&self, data: &[u8]) -> Result<(), DatagramError> {
        // The size bound is checked at the handle, before the borrow, so the
        // oversize path does not mark the cell dirty for a call that changed
        // nothing.
        if data.len() > constants::MAX_DATAGRAM_PAYLOAD {
            return Err(DatagramError::TooLarge);
        }
        let sent = {
            let mut cell = self.cell.borrow_mut();
            if let Some(lost) = cell.closed.clone() {
                return Err(DatagramError::ConnectionLost(lost));
            }
            let Some(core) = cell.core.as_mut() else {
                debug_assert!(
                    false,
                    "a connection cell held neither a core nor a close reason (§16.3)"
                );
                return Err(DatagramError::ConnectionLost(
                    ConnectionLost::EndpointDropped,
                ));
            };
            let sent = core.send_datagram(now(), data);
            if sent.is_ok() {
                cell.dirty = true;
            }
            sent
        };
        if sent.is_ok() {
            self.shell.mark_dirty(self.id);
        }
        sent
    }

    /// Claim the oldest queued datagram, waiting for one to arrive.
    ///
    /// FIFO over a receive queue of 64 with the same drop-oldest rule: a
    /// datagram not claimed in time can be evicted by a newer arrival, and
    /// nothing reports that to the caller. Drops are counted and logged on
    /// `slither::frames` (rate-limited) for operators, not returned as
    /// errors.
    ///
    /// Datagrams queued before the connection ended are still handed over,
    /// as for [`recv_message`](Self::recv_message); `Err` comes once none is
    /// left. Cancel-safe: a dropped future has claimed nothing.
    pub async fn recv_datagram(&self) -> Result<Vec<u8>, ConnectionLost> {
        let slot = self.datagram_reader_slot();
        poll_fn(|cx| self.poll_recv_datagram(cx, slot.key())).await
    }

    /// The one implementation of [`send_message`](Self::send_message).
    ///
    /// Precedence, in order:
    ///
    /// 1. `msg.len() > MESSAGE_RECV_MAX` → `TooLarge`. The bound is checked
    ///    at the handle; the core re-checks only because its own unit tests
    ///    call it directly;
    /// 2. the death latch → `ConnectionLost`. **Latch first**, unlike the
    ///    claim verbs below: a *send* has nothing buffered to drain;
    /// 3. no core → `debug_assert!` and `EndpointDropped`;
    /// 4. the core admits the payload → `Ok(())`;
    /// 5. the core says *not now* → park in `message_senders`.
    pub(crate) fn poll_send_message(
        &self,
        cx: &mut Context<'_>,
        msg: &[u8],
        key: u64,
    ) -> Poll<Result<(), MessageError>> {
        if msg.len() as u64 > constants::MESSAGE_RECV_MAX {
            return Poll::Ready(Err(MessageError::TooLarge));
        }
        let admitted = {
            let mut cell = self.cell.borrow_mut();
            if let Some(lost) = cell.closed.clone() {
                return Poll::Ready(Err(MessageError::ConnectionLost(lost)));
            }
            let Some(core) = cell.core.as_mut() else {
                debug_assert!(
                    false,
                    "a connection cell held neither a core nor a close reason (§16.3)"
                );
                return Poll::Ready(Err(MessageError::ConnectionLost(
                    ConnectionLost::EndpointDropped,
                )));
            };
            match core.send_message(now(), msg) {
                Err(error) => return Poll::Ready(Err(error)),
                Ok(SendMessage::Blocked) => {
                    // Nothing happened, so parking is the whole of the
                    // retry. Woken by `StreamsAvailable { Uni }` or
                    // `SendCreditAvailable`, and by the death latch.
                    cell.message_senders.park(key, cx);
                    false
                }
                Ok(SendMessage::Sent) => {
                    cell.dirty = true;
                    true
                }
            }
        };
        if !admitted {
            return Poll::Pending;
        }
        self.shell.mark_dirty(self.id);
        Poll::Ready(Ok(()))
    }

    /// The one implementation of [`recv_message`](Self::recv_message).
    ///
    /// Precedence, in order, **the core first**, so that what arrived before
    /// the connection ended is still delivered:
    ///
    /// 1. `core.recv_message(now())` → `Ready(Ok(payload))` on `Some`;
    /// 2. the death latch → `Ready(Err(lost))`, **only** if the core had
    ///    nothing;
    /// 3. no core → `debug_assert!` and `EndpointDropped`;
    /// 4. otherwise park in `message_readers`.
    ///
    /// **Never park on a dead connection**: nothing further can arrive, so
    /// step 4 is unreachable past the latch.
    pub(crate) fn poll_recv_message(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<Vec<u8>, ConnectionLost>> {
        let (outcome, called) = {
            let mut cell = self.cell.borrow_mut();
            // Every call, `Some` or `None`, can have run the message
            // overflow scan and emitted a RESET_STREAM, and a claim retires
            // a half that owes MAX_DATA and MAX_STREAMS. So the cell is
            // dirtied on the strength of the *call*, not of the answer, and
            // left alone when there was no core to call.
            let claimed = cell.core.as_mut().map(|core| core.recv_message(now()));
            let called = claimed.is_some();
            if called {
                cell.dirty = true;
            }
            let outcome = match claimed {
                Some(Some(payload)) => Some(Ok(payload)),
                _ => match cell.closed.clone() {
                    Some(lost) => Some(Err(lost)),
                    None if cell.core.is_none() => {
                        debug_assert!(
                            false,
                            "a connection cell held neither a core nor a close reason (§16.3)"
                        );
                        Some(Err(ConnectionLost::EndpointDropped))
                    }
                    None => {
                        cell.message_readers.park(key, cx);
                        None
                    }
                },
            };
            (outcome, called)
        };
        // Outside the borrow: driving re-enters the cell.
        if called {
            self.shell.mark_dirty(self.id);
        }
        match outcome {
            Some(result) => Poll::Ready(result),
            None => Poll::Pending,
        }
    }

    /// The one implementation of [`recv_datagram`](Self::recv_datagram).
    ///
    /// [`poll_recv_message`](Self::poll_recv_message)'s precedence exactly,
    /// with one difference: **the core call takes no `now` and dirties
    /// nothing**. Claiming a datagram emits no frame (datagrams use no
    /// flow-control credit, so there is nothing to grant back), and marking
    /// the cell dirty for it would wake the driver to discover that nothing
    /// is owed.
    pub(crate) fn poll_recv_datagram(
        &self,
        cx: &mut Context<'_>,
        key: u64,
    ) -> Poll<Result<Vec<u8>, ConnectionLost>> {
        let mut cell = self.cell.borrow_mut();
        if let Some(payload) = cell.core.as_mut().and_then(CoreConnection::recv_datagram) {
            return Poll::Ready(Ok(payload));
        }
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(lost));
        }
        if cell.core.is_none() {
            debug_assert!(
                false,
                "a connection cell held neither a core nor a close reason (§16.3)"
            );
            return Poll::Ready(Err(ConnectionLost::EndpointDropped));
        }
        cell.datagram_readers.park(key, cx);
        Poll::Pending
    }

    /// Mint this future's slot in the message-reader set.
    fn message_reader_slot(&self) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().message_readers.key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().message_readers.unpark(key)
        })
    }

    /// Mint this future's slot in the datagram-reader set.
    fn datagram_reader_slot(&self) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().datagram_readers.key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().datagram_readers.unpark(key)
        })
    }

    /// Mint this future's slot in the message-sender set.
    fn message_sender_slot(&self) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().message_senders.key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().message_senders.unpark(key)
        })
    }

    /// Mint this future's slot in the opener map, released on drop.
    ///
    /// `open_*`/`accept_*` keep the per-future [`WakerSlot`] shape that
    /// `closed()` uses (several `open_bi()` futures can coexist on one
    /// `&self`), whereas the stream handles hold their key in a field,
    /// because `AsyncWrite::poll_write` has no argument to carry one.
    fn opener_slot(&self, dir: Dir) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().stream_openers[dir.slot()].key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().stream_openers[dir.slot()].unpark(key)
        })
    }

    /// Mint this future's slot in the acceptor map.
    fn acceptor_slot(&self, dir: Dir) -> WakerSlot<impl FnMut(u64)> {
        let key = self.cell.borrow_mut().stream_acceptors[dir.slot()].key();
        WakerSlot::new(key, {
            let cell = Rc::clone(&self.cell);
            move |key| cell.borrow_mut().stream_acceptors[dir.slot()].unpark(key)
        })
    }

    /// `open_bi`/`open_uni`, differing only in what they build.
    ///
    /// # `build` runs under the same borrow as `core.open`, deliberately
    ///
    /// `core.open` increments `ever_opened` and spends an index against the
    /// cumulative stream limit. A future dropped **after** the index was
    /// spent and **before** the handle existed would leak it for the
    /// connection's life, with a send half nothing can ever finish and a
    /// contribution pinned in the ledger. That state is unreachable if and
    /// only if the core call and the construction happen in one synchronous
    /// body with no `?`, no early return and nothing fallible between them —
    /// so `build` takes the live `&mut ConnCell` rather than the cell, and
    /// the window is not merely unlikely but unrepresentable.
    fn poll_open_with<T>(
        &self,
        cx: &mut Context<'_>,
        key: u64,
        dir: Dir,
        build: impl FnOnce(
            Rc<dyn ShellLink>,
            Rc<RefCell<ConnCell<S>>>,
            &mut ConnCell<S>,
            ConnectionId,
            StreamRef,
        ) -> T,
    ) -> Poll<Result<T, ConnectionLost>> {
        let mut cell = self.cell.borrow_mut();
        // The latch answers first: nothing can be opened on a dead
        // connection.
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(lost));
        }
        let Some(core) = cell.core.as_mut() else {
            debug_assert!(
                false,
                "a connection cell held neither a core nor a close reason (§16.3)"
            );
            return Poll::Ready(Err(ConnectionLost::EndpointDropped));
        };
        match core.open(dir) {
            Ok(r) => {
                let handle = build(
                    Rc::clone(&self.shell),
                    Rc::clone(&self.cell),
                    &mut cell,
                    self.id,
                    r,
                );
                Poll::Ready(Ok(handle))
            }
            // The shell converts exhaustion into a park, which is why
            // `StreamsExhausted` is `pub(crate)` and never reaches an
            // application.
            Err(_) => {
                cell.stream_openers[dir.slot()].park(key, cx);
                Poll::Pending
            }
        }
    }

    /// `accept_bi`/`accept_uni`, on the same terms as
    /// [`poll_open_with`](Self::poll_open_with) — **except for the death
    /// latch, which is where the two verbs part company.**
    ///
    /// # The core is asked first
    ///
    /// The send-side verbs check the death latch before the core. Here the
    /// order is inverted: `accept(dir)` first, the latch only if it handed
    /// back `None`. A stream the peer opened before the connection ended is
    /// *in the core*, and answering `ConnectionLost` over it would lose data
    /// that arrived in full. `core::Connection::accept` has no `lost` guard,
    /// so this works without a core change.
    ///
    /// **Nothing here may return `Pending` once the latch is set.** No
    /// further stream can ever be opened on a dead connection, so a park
    /// would be permanent.
    ///
    /// The claim is one synchronous step with the handle's construction, so
    /// a `poll_accept` that popped can never be dropped before the handle
    /// exists.
    ///
    /// The park is woken by `ConnEvent::StreamOpened`, emitted **once per
    /// stream**, so a wake is not a promise of a stream: every waiter
    /// re-polls and claims at most one.
    fn poll_accept_with<T>(
        &self,
        cx: &mut Context<'_>,
        key: u64,
        dir: Dir,
        build: impl FnOnce(
            Rc<dyn ShellLink>,
            Rc<RefCell<ConnCell<S>>>,
            &mut ConnCell<S>,
            ConnectionId,
            StreamRef,
        ) -> T,
    ) -> Poll<Result<T, ConnectionLost>> {
        let mut cell = self.cell.borrow_mut();
        // The core first. `None` covers both "nothing
        // unclaimed" and "the driver has released the core", and the latch
        // below answers each of them.
        let claimed = cell.core.as_mut().and_then(|core| core.accept(dir));
        if let Some(r) = claimed {
            let handle = build(
                Rc::clone(&self.shell),
                Rc::clone(&self.cell),
                &mut cell,
                self.id,
                r,
            );
            return Poll::Ready(Ok(handle));
        }
        if let Some(lost) = cell.closed.clone() {
            return Poll::Ready(Err(lost));
        }
        if cell.core.is_none() {
            debug_assert!(
                false,
                "a connection cell held neither a core nor a close reason (§16.3)"
            );
            return Poll::Ready(Err(ConnectionLost::EndpointDropped));
        }
        cell.stream_acceptors[dir.slot()].park(key, cx);
        Poll::Pending
    }

    /// The peer's static public key: **proven** by the handshake, not merely
    /// claimed.
    ///
    /// Synchronous, without a round trip to the driver. It keeps answering
    /// after the connection has ended, so a handle can still say who it was
    /// talking to.
    ///
    /// The type is the suite's [`SessionKeys::RemoteStatic`]: on a DH suite
    /// the curve's public key, on a KEM suite the parameter set's
    /// encapsulation key. On a KEM suite a
    /// `Connection` exists only once the session is confirmed (an
    /// initiator's message 2 opened; an answerer's handle resolved on the
    /// initiator's first record), so the key is proven there too.
    pub fn remote_static(&self) -> PublicKeyFor<S> {
        self.remote_static.clone()
    }

    /// The peer address this connection's packets are sent to.
    ///
    /// Always available: it never panics and is never `Option`, and it keeps
    /// answering after the connection has ended. It changes when the peer
    /// roams to a new address (reported by [`notified`](Self::notified) as
    /// [`Notification::AddressMoved`]; see `docs/spec/07-session.md` SE-6).
    ///
    /// It moves only where **the peer** moved. This end's own interface
    /// change or NAT rebinding does not alter where it sends, so it is
    /// invisible here; the peer sees it as a roam on its side.
    pub fn remote_address(&self) -> SocketAddr {
        self.cell.borrow().remote_address
    }

    /// The session's channel-binding value, identical on both peers.
    ///
    /// This is [`hiss::noise::SessionId`], re-exported — not a slither
    /// type. hiss derives it from the handshake hash, both peers of a
    /// session produce the same value, and it is a *public*
    /// channel-binding value meant for out-of-band comparison: logging it,
    /// or a short-authentication-string check.
    ///
    /// # Its `Eq` is not constant-time
    ///
    /// By hiss's deliberate choice. It carries no secret, and it **must not
    /// be used to compare one** — reaching for it as a token or a session
    /// key comparison is the mistake this paragraph exists to prevent.
    pub fn session_id(&self) -> hiss::noise::SessionId {
        self.session_id.clone()
    }

    /// How many per-`StreamRef` waker-map entries this connection holds, in
    /// `(readers, writers)` order, so tests can pin that the maps stay
    /// bounded.
    ///
    /// Test-only: it is the only way to tell a build that removes its map
    /// entries from one that does not. An upper-bound assertion alone would
    /// pass a build that never inserts.
    #[cfg(test)]
    pub(crate) fn stream_waker_entries(&self) -> (usize, usize) {
        self.cell.borrow().stream_waker_entries()
    }

    /// How many futures are parked in the message and datagram waiter sets,
    /// in `(message readers, datagram readers, message senders)` order.
    ///
    /// Test-only, for [`stream_waker_entries`](Self::stream_waker_entries)'
    /// reason. A separate accessor so that existing tests naming that one's
    /// arity are unaffected.
    #[cfg(test)]
    pub(crate) fn sugar_waker_entries(&self) -> (usize, usize, usize) {
        self.cell.borrow().sugar_waker_entries()
    }

    /// Whether a session is installed.
    ///
    /// `true` for the whole of a live connection's life, and `false` again
    /// once the connection has ended and its state has been released (after
    /// the close linger, where there is one): a real transition an
    /// application can observe on a handle it still holds.
    pub fn is_established(&self) -> bool {
        self.cell.borrow().is_established()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The type-erased mirror of the seven slot minters above
// ═══════════════════════════════════════════════════════════════════════
//
// The `poll_*` verbs are `pub(crate)` so `crate::compat` can reach them, but
// each takes a `key: u64` minted by one of the seven private `fn`s above.
// Without a slot an adapter has no key that is stable for its life and
// released on drop, which is the whole of the verbs' cancel-safety. And
// `WakerSlot<impl FnMut(u64)>` is **unnameable**, so it cannot be an adapter
// struct's field, while a `Stream` adapter must hold its slot for its whole
// life rather than for one poll. Boxing the release closure makes the type
// nameable. The private minters are left as they are, so the `async fn`
// forms pay no allocation for this.
//
// **Why `S: 'static`, and why it restricts nothing.** The bound is the
// `Box<dyn FnMut(u64)>`'s: the release closure owns an
// `Rc<RefCell<ConnCell<S>>>`. The only way to obtain a `Connection<S>` is
// through an `Endpoint<I>`, and `EndpointBuilder::build` already requires
// `I: 'static`, which gives `I::Suite: 'static`. It is the spawned task's
// bound, **not** a `Send` requirement.
//
// **Why the `allow` and not a `cfg` matrix.** The set is the complete mirror
// of seven, while which members are live depends on the enabled features:
// `sink` reaches five, `tower` reaches `opener_slot_boxed`, and
// `settled_slot_boxed` has no adapter at all (`acked()` has no `Stream` or
// `Sink` face). A `cfg` matrix would need revising every time an adapter
// moved between features.
impl<S: SessionKeys + 'static> Connection<S> {
    /// [`notification_slot`](Self::notification_slot), type-erased for
    /// `compat::Notifications`.
    #[allow(dead_code)]
    pub(crate) fn notification_slot_boxed(&self) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().notification_wakers.key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().notification_wakers.unpark(key)
            }),
        )
    }

    /// [`settled_slot`](Self::settled_slot), type-erased.
    #[allow(dead_code)]
    pub(crate) fn settled_slot_boxed(&self) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().settled_wakers.key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().settled_wakers.unpark(key)
            }),
        )
    }

    /// [`message_reader_slot`](Self::message_reader_slot), type-erased for
    /// `compat::Messages`.
    #[allow(dead_code)]
    pub(crate) fn message_reader_slot_boxed(&self) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().message_readers.key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().message_readers.unpark(key)
            }),
        )
    }

    /// [`datagram_reader_slot`](Self::datagram_reader_slot), type-erased for
    /// `compat::Datagrams`.
    #[allow(dead_code)]
    pub(crate) fn datagram_reader_slot_boxed(&self) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().datagram_readers.key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().datagram_readers.unpark(key)
            }),
        )
    }

    /// [`message_sender_slot`](Self::message_sender_slot), type-erased for
    /// `compat::MessageSink`.
    #[allow(dead_code)]
    pub(crate) fn message_sender_slot_boxed(&self) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().message_senders.key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().message_senders.unpark(key)
            }),
        )
    }

    /// [`opener_slot`](Self::opener_slot), type-erased for `compat::tower`'s
    /// `OpenBi`.
    #[allow(dead_code)]
    pub(crate) fn opener_slot_boxed(&self, dir: Dir) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().stream_openers[dir.slot()].key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().stream_openers[dir.slot()].unpark(key)
            }),
        )
    }

    /// [`acceptor_slot`](Self::acceptor_slot), type-erased for
    /// `compat::IncomingBi` and `compat::IncomingUni`.
    #[allow(dead_code)]
    pub(crate) fn acceptor_slot_boxed(&self, dir: Dir) -> WakerSlot<Box<dyn FnMut(u64)>> {
        let key = self.cell.borrow_mut().stream_acceptors[dir.slot()].key();
        WakerSlot::new(
            key,
            Box::new({
                let cell = Rc::clone(&self.cell);
                move |key| cell.borrow_mut().stream_acceptors[dir.slot()].unpark(key)
            }),
        )
    }
}

/// Build both halves of one bidirectional stream under a **single** cell
/// borrow — the `build` argument [`Connection::poll_open_with`] and
/// [`Connection::poll_accept_with`] take for `Dir::Bi`.
fn install_bi<S: SessionKeys>(
    shell: Rc<dyn ShellLink>,
    cell_rc: Rc<RefCell<ConnCell<S>>>,
    cell: &mut ConnCell<S>,
    conn: ConnectionId,
    r: StreamRef,
) -> BiStream<S> {
    let send = SendStream::install(Rc::clone(&shell), Rc::clone(&cell_rc), cell, conn, r);
    let recv = RecvStream::install(shell, cell_rc, cell, conn, r);
    BiStream::new(send, recv)
}

impl<S: SessionKeys> std::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written: the curve's `PublicKey` is not required to be
        // `Debug`, and a peer key is not something to print by default.
        f.debug_struct("Connection")
            .field("id", &self.id)
            .field("remote_address", &self.remote_address())
            .field("established", &self.is_established())
            .finish_non_exhaustive()
    }
}

impl<S: SessionKeys> Drop for Connection<S> {
    fn drop(&mut self) {
        let last_for_connection = {
            let mut cell = self.cell.borrow_mut();
            cell.handles -= 1;
            cell.handles == 0
        };

        // `release` decrements the process-wide handle count and, at zero,
        // tells the driver to stop. It must run **before** the decision
        // below, because that decision is exactly "was this also the last
        // handle in the process?", and on that answer no CLOSE is sealed.
        let last_in_process = self.shell.release();

        if last_for_connection && !last_in_process {
            self.close_now(constants::NO_ERROR, b"");
        }
    }
}
