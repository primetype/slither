//! The KEM responder's accept handle (slice S10; rulings 292 and 296).
//!
//! **Every name a working name.** Ruling 292's first open point leaves the
//! names of the KEM rungs, the final verb and the handle to the API review.
//! [`Answering`] and [`UnconfirmedError`] are re-exported from
//! [`shell`](super); everything else here stays crate-private.
//!
//! On the post-quantum suites the last staged verb writes message 2 and
//! returns this handle at once (ruling 292 item 1). The handle **mirrors
//! `Connecting`**: it is a future, it keeps the driver alive (ruling 62's
//! test: a future that changes protocol state when dropped is a handle),
//! and dropping it while it waits cancels silently — the unconfirmed
//! session is discarded, its place in ruling 296's bound is freed, and
//! nothing is transmitted (ruling 292, decided 2026-12-07); dropped after
//! confirmation, the connection it holds is closed. It resolves to
//! `Ok(Connection)` at confirmation — the first record from the initiator
//! that opens under the session's receive half and is fresh — and to
//! [`UnconfirmedError::NeverConfirmed`] at any of ruling 296 item 5's
//! never-confirmed endings, or when the driver stops. **A `Connection`
//! always means a proven peer** (ruling 292 item 2): none exists before
//! confirmation.
//!
//! The stall this handle can see is bounded by the unconfirmed lifetime
//! (ruling 292 open point 8: a consequence, not a choice; provisional 4 s,
//! `constants::kem::UNCONFIRMED_LIFETIME`). Applications keep calling
//! `accept()` in a loop and `spawn_local` each handle, as diallers already
//! await `Connecting` (ruling 292's accepted residual; the public text is on
//! [`Answering`]).
//!
//! The face is written once, as [`Answering::poll_confirmed`] over a shared
//! slot (ruling 53's split by cost: a cell plus a waker, like
//! `PendingSlot`); `Future` is that function. There is no `Stream` or
//! `AsyncRead` adapter over handles, so ruling 58 has no object here.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use tokio::sync::oneshot;

use crate::core::{ConnectionId, IntroId};
use crate::error::AcceptError;
use crate::identity::Identity;

use super::connection::Connection;
use super::shared::{Command, Shell};

/// What an accept handle resolves to when its session never confirms.
///
/// **One plain case**, as ruling 292 open point 3 recommends ("one plain
/// variant, with no split by cause"); the open point is not yet decided,
/// so this shape is provisional. The core's five causes
/// (`core::endpoint::unconfirmed::NeverConfirmed`) stay
/// crate-private; the driver's stop answers the same value (ruling 292:
/// the handle's error "needs no `EndpointDropped`"). Not a variant of any
/// existing public enum: ruling 61 keeps those closed. A type of its own,
/// beside [`ReadIdentityError`](super::ReadIdentityError). §18.1's list
/// does not name it, and whether it joins that list is not yet ruled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnconfirmedError {
    /// The initiator never confirmed the session; nothing was delivered.
    #[error("the inbound session was never confirmed by its initiator")]
    NeverConfirmed,
}

/// An accept handle's resolution slot.
pub(crate) enum AnsweringOutcome<I: Identity> {
    /// Message 2 is out; the session waits for confirmation.
    Waiting,
    /// Confirmed: the `Connection` the driver built, waiting to be handed over.
    Ready(Connection<I::Suite>),
    /// A never-confirmed ending, or the driver's stop.
    Failed(UnconfirmedError),
}

/// The slot an accept handle and the driver share.
pub(crate) struct AnsweringSlot<I: Identity> {
    pub(crate) outcome: AnsweringOutcome<I>,
    pub(crate) waker: Option<Waker>,
}

impl<I: Identity> AnsweringSlot<I> {
    pub(crate) fn new() -> Self {
        Self {
            outcome: AnsweringOutcome::Waiting,
            waker: None,
        }
    }
}

/// Resolve an accept handle's slot, then wake it, with the borrow released
/// in between (the same order as `shared::resolve_slot`, for the same two
/// reasons: the waker and the previous outcome's drop both run consumer
/// code).
pub(crate) fn resolve_answering<I: Identity>(
    slot: &Rc<RefCell<AnsweringSlot<I>>>,
    outcome: AnsweringOutcome<I>,
) {
    let (previous, waker) = {
        let mut borrow = slot.borrow_mut();
        let previous = std::mem::replace(&mut borrow.outcome, outcome);
        (previous, borrow.waker.take())
    };
    drop(previous);
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// The KEM verbs on their way to the driver (one `Command` variant carries
/// them all, so the classical command match gains one arm).
pub(crate) enum KemCommand<I: Identity> {
    /// The KEM final verb: write message 2 for a chain whose claim was
    /// checked, and hand back the accept handle. Carries no static: the
    /// `Connection`'s static is read at confirmation from the row the
    /// confirmation wrote (rulings 290 and 291; see
    /// `core::endpoint::kem_shell_reads`).
    Answer {
        id: IntroId,
        reply: oneshot::Sender<Result<Answering<I>, AcceptError>>,
    },
    /// An accept handle was dropped while waiting: the core side was
    /// already discarded, synchronously, by the drop; this releases the
    /// driver's own entry.
    Forget(ConnectionId),
}

/// The KEM accept handle (working name): what
/// [`CheckedClaim::answer`](super::CheckedClaim::answer) returns once
/// message 2 is out.
///
/// It **mirrors [`Connecting`](super::Connecting)**: a future that resolves
/// to `Ok(Connection)` when the initiator confirms the session (its first
/// record opens and is fresh; ruling 292 item 1), or to
/// [`UnconfirmedError::NeverConfirmed`] when it never does. That happens
/// at whichever of these comes first (ruling 292 item 1, ruling 296 item
/// 5):
///
/// - the unconfirmed lifetime (4 s, provisional) runs out;
/// - the endpoint's bound on unconfirmed sessions is full when another
///   message 1 is answered, and this session is the oldest;
/// - another session claiming the same static, answered after this one
///   (the initiator's retried message 1), confirms: this handle resolves to
///   `NeverConfirmed` in the same instant as that session's handle resolves
///   to the `Connection`;
/// - message 2 of our own dial to the same static arrives: the connection
///   to that peer then comes through that dial's
///   [`Connecting`](super::Connecting);
/// - the endpoint's driver stops.
///
/// A `Connection` always means a proven peer (ruling 292 item 2).
///
/// **Spawn each handle and keep `accept()` looping.** Awaited inline, one
/// forged or lost initiation stalls the loop for up to that lifetime (ruling
/// 292 open point 8).
///
/// **Dropping it** while it waits cancels the inbound session silently:
/// nothing is transmitted. Dropped after confirmation without being polled,
/// the `Connection` it holds is dropped too, which closes it.
///
/// **A session already confirmed.** When our own dial and the peer's
/// initiation cross, the session kept may be the peer's; if it confirms
/// when no dial of ours to that peer is waiting for it, it comes through
/// [`Endpoint::accept`](super::Endpoint::accept) as an ordinary `Intro`
/// (ruling 294), queued behind the items already waiting. Its ladder runs
/// at once, with no KEM operation and nothing sent: `read_identity()`
/// returns the static the confirmation proved,
/// [`check_claim_with`](super::Claimed::check_claim_with) that static and
/// the timestamp the confirmation recorded, and
/// [`answer`](super::CheckedClaim::answer) this handle, which resolves to
/// the `Connection` on its first poll. **The PSK given to the check rung is
/// not checked**: the session was keyed under the PSK our own dial
/// supplied, so the rung cannot refuse it. Dropping the `Intro`, any later
/// object of its chain or this handle **closes** that connection (the
/// peer's ends [`ConnectionLost::PeerClosed`](crate::error::ConnectionLost::PeerClosed)),
/// where dropping an ordinary chain is a silent refusal. Not taken by the
/// final verb within `INTRO_TTL` (15 s, a provisional lifetime) of its
/// confirmation, it is closed the same way. While it is on offer, as once
/// it is taken, `connect()` to that peer answers
/// [`ConnectError::AlreadyConnected`](crate::error::ConnectError::AlreadyConnected).
///
/// ```no_run
/// use slither::prelude::*;
/// use slither::identity::SoftwareKemIdentity;
/// use slither::shell::UnconfirmedError;
///
/// mod pq {
///     slither::kem_channel_psk! {
///         pub Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
///     }
/// }
/// type Id = SoftwareKemIdentity<pq::Suite>;
///
/// async fn accept_loop(endpoint: Endpoint<Id>, psk_for: impl Fn(&[u8]) -> Option<Psk>) {
///     while let Some(intro) = endpoint.accept().await {
///         let Ok(claimed) = intro.read_identity().await else { continue };
///         // Choose the PSK by the claimed static; no PSK, no answer.
///         let Some(psk) = psk_for(claimed.claimed_static().as_ref()) else { continue };
///         let Ok(checked) = claimed.check_claim_with(psk).await else { continue };
///         // Refuse here, on the claimed key only, by dropping `checked`.
///         let Ok(handle) = checked.answer().await else { continue };
///         tokio::task::spawn_local(async move {
///             match handle.await {
///                 Ok(connection) => drop(connection), // a proven peer: serve it
///                 Err(UnconfirmedError::NeverConfirmed) => {} // nothing to close
///             }
///         });
///     }
/// }
/// ```
#[must_use = "dropping the handle cancels the inbound session silently while it waits, and closes the connection once confirmed"]
pub struct Answering<I: Identity> {
    shell: Shell<I>,
    slot: Rc<RefCell<AnsweringSlot<I>>>,
    /// The connection id the core reserved at message 2. After the re-home
    /// walk (slice S9) it may be a candidate's session rather than the
    /// inspected chain's: the handle follows whatever id the final verb
    /// returned.
    conn: ConnectionId,
    resolved: bool,
}

impl<I: Identity> Answering<I> {
    pub(crate) fn new(
        shell: Shell<I>,
        slot: Rc<RefCell<AnsweringSlot<I>>>,
        conn: ConnectionId,
    ) -> Self {
        shell.acquire();
        Self {
            shell,
            slot,
            conn,
            resolved: false,
        }
    }

    /// Cancel, on the driver task, a handle the driver built but could not
    /// hand over: the session is discarded as `Drop` discards it, but the
    /// endpoint's queued outputs are left to the driver's own drain, which
    /// runs next (§16.4). `Drop`'s drain is the handle side's, and run here
    /// it would pop the output the final verb just queued.
    pub(crate) fn cancel_on_driver(mut self) {
        self.resolved = true;
        let _discarded = self
            .shell
            .state
            .borrow_mut()
            .endpoint
            .discard_unconfirmed(self.conn);
    }

    /// The handle's one face (ruling 53: written once).
    pub(crate) fn poll_confirmed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Connection<I::Suite>, UnconfirmedError>> {
        let mut slot = self.slot.borrow_mut();
        match std::mem::replace(&mut slot.outcome, AnsweringOutcome::Waiting) {
            AnsweringOutcome::Waiting => {
                slot.waker = Some(cx.waker().clone());
                Poll::Pending
            }
            AnsweringOutcome::Ready(connection) => {
                self.resolved = true;
                Poll::Ready(Ok(connection))
            }
            AnsweringOutcome::Failed(error) => {
                self.resolved = true;
                Poll::Ready(Err(error))
            }
        }
    }
}

impl<I: Identity> Future for Answering<I> {
    type Output = Result<Connection<I::Suite>, UnconfirmedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().poll_confirmed(cx)
    }
}

impl<I: Identity> std::fmt::Debug for Answering<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answering").finish_non_exhaustive()
    }
}

impl<I: Identity> Drop for Answering<I> {
    fn drop(&mut self) {
        let in_flight =
            !self.resolved && matches!(self.slot.borrow().outcome, AnsweringOutcome::Waiting);
        if in_flight {
            // Ruling 296 item 5 (d): the session is discarded here, in the
            // instant the handle dies, so its place in the bound is free
            // before any verb issued after the drop. 0 KEM operations, and
            // nothing is transmitted (the core's ending sends nothing).
            {
                let mut state = self.shell.state.borrow_mut();
                let _discarded = state.endpoint.discard_unconfirmed(self.conn);
                // §16.4's drain contract; this call emits nothing through
                // `poll_output` (its outcome goes to the KEM queue, which
                // the driver drains and ignores for a handle that is gone).
                state.drain_endpoint();
            }
            self.shell.send(Command::Kem(KemCommand::Forget(self.conn)));
        }
        self.shell.release();
    }
}
