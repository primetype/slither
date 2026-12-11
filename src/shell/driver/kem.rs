//! The driver's KEM half (slice S10): the three crate-private pulls the
//! endpoint core keeps outside §16.4's `poll_output` drain, drained every
//! turn in the order the cores require, the accept handles they resolve,
//! and the kept sessions ruling 294's RD7 hands to `accept()`.
//!
//! # A kept session, delivered through `accept()` (ruling 294 open point 2)
//!
//! A session answered on §6.6's internal route that confirms when no dial
//! of ours to its static is pending and no accept handle waits on it is
//! installed as an inbound connection (RD7) and offered to the application
//! as an ordinary [`Intro`](super::super::Intro), queued behind the
//! introductions already waiting. Its id is reserved from the core's intro
//! counter, so no parked chain ever shares it; the driver answers every
//! rung for it here, at once, with no KEM operation and no datagram:
//! `read_identity()` the confirmed static, the check rung that static and
//! the confirmed timestamp (the PSK is not used: the session was keyed with
//! our dial's), and the final verb an [`Answering`] already resolved to the
//! `Connection`. Dropping the `Intro` or any later object before the
//! final verb runs closes the connection (a CLOSE to the peer, as a last
//! `Connection` handle's drop sends). A kept session nobody takes within
//! `INTRO_TTL` of its confirmation is closed the same way; one whose
//! connection ends first is forgotten, and its later rungs then reach the
//! core, which answers as for an expired chain.
//!
//! **Entered by a dispatch on the family at the entry of `serve`,
//! `handle_datagram` and `handle_timeout`**; the classical bodies in
//! `driver.rs` are unchanged, and a DH endpoint never reaches this file.
//! The three functions below are copies of their classical twins with the
//! pulls inserted, so a later edit to a twin must be mirrored here.
//!
//! # The pulls and their order (binding: the docs of
//! `core::connection::kem_attempt` and `core::endpoint::kem_dial`)
//!
//! * `Endpoint::take_kem_dial_signal` — `KemDialSignal::Abandon` for a
//!   dial's connection. Delivered **before any further mutating call on
//!   that connection**, `handle_timeout` included: a timer served first
//!   would seal a probe on the abandoned session, which the responder
//!   could still confirm (ruling 297 RD3). So it is drained right after
//!   the endpoint calls of `handle_datagram` and `handle_timeout` (between
//!   the endpoint's and the connections' `handle_timeout`, and between the
//!   endpoint's and the connection's `handle_datagram`), and at the start
//!   of every pass of `serve`, before any connection is served.
//! * `Connection::take_kem_acknowledged` — forwarded to
//!   `Endpoint::kem_acknowledged` **before the next mutating call on the
//!   endpoint**, i.e. right after the connection call that latched it.
//!   The endpoint refuses one unless its attempt is the dial's current
//!   one, which this order guarantees, so a refusal is a driver ordering
//!   bug and is asserted.
//! * `Endpoint::take_kem_outcome` — confirmations and never-confirmed
//!   endings, FIFO. Drained to empty at the same points, and again after
//!   the endpoint step and after each connection step of every `serve`
//!   pass. An endpoint call made in a command arm, or on a handle's side
//!   (a dropped accept handle's discard, a dropped `Connecting`'s
//!   `Retired`), is drained at the start of the next `serve` pass, which
//!   the driver runs before its next call on a connection; several
//!   handle-side calls may queue more than one call's worth before then.
//!
//! No await sits between an endpoint call the driver makes and its drain,
//! so no application code runs in between: a handle can never observe a
//! session the driver has been told about but has not dispatched.
//!
//! # Two parities, documented rather than changed
//!
//! * `is_established` on a KEM dial not yet acknowledged reads `true` from
//!   the attempt's install (the core's `is_established` is
//!   `session.is_some()`). No application handle observes it: the
//!   `Connecting` yields the `Connection` only at `Established`, which on
//!   these suites is the acknowledgement. The driver's one reader is
//!   `release_dead` (`closed.is_some() && !is_established()`), and an
//!   attempt's death latches no `Closed` (`core::connection::kem_attempt`).
//! * A record that opens after the attempt's death clock fell due, but
//!   before that timer ran, still acknowledges the attempt: the driver's
//!   biased `select!` serves every queued datagram before a due deadline
//!   (ruling 271, ratified), on every suite, so a classical connection
//!   behaves the same. Serving timers first would reorder the classical
//!   driver too.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::rc::Rc;

use crate::constants;
use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::{
    Connection as CoreConnection, ConnectionId, Disposition, IntroId, Timestamp, ToEndpoint,
};
use crate::error::AuthError;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::SessionKeys;

use super::super::connection::Connection;
use super::super::kem_accept::{
    Answering, AnsweringOutcome, AnsweringSlot, KemCommand, UnconfirmedError, resolve_answering,
};
use super::super::shared::{Command, ConnCell, close_now, now, wake_settled};
use super::super::wire::Wire;
use super::{ConnRecord, DRAIN_BOUND, Driver, Outgoing, ReadyIntro};

/// Whether the endpoint's suite is of the KEM family (the one dispatch).
pub(super) fn is_kem<I: Identity>() -> bool {
    <<I::Suite as crate::packet::Channel>::Family as crate::packet::FamilyKind>::IS_KEM
}

/// An accept handle's slot. No claim is kept beside it: the `Connection`'s
/// static is read at confirmation from the row the confirmation wrote
/// (`core::endpoint::kem_shell_reads`; rulings 290 and 291).
type Waiter<I> = Rc<RefCell<AnsweringSlot<I>>>;

/// The driver's KEM-only state. Empty, and never touched, on a DH endpoint.
pub(super) struct KemDriverState<I: Identity> {
    /// Accept handles waiting on their session, keyed on the id the final
    /// verb returned.
    answering: BTreeMap<ConnectionId, Waiter<I>>,
    /// Connections ruling 294's RD7 installed with no handle and no dial
    /// waiting, offered to `accept()` under a reserved intro id until the
    /// final verb takes them. Each names a live, unclosed `ConnRecord`
    /// (pruned every pass), so bounded by the LIVE rows (one per static,
    /// RD2), and each lives at most `INTRO_TTL` from its confirmation.
    kept: BTreeMap<IntroId, Kept<I>>,
}

/// A confirmed session waiting for the application (ruling 294's RD7).
struct Kept<I: Identity> {
    /// The connection the confirmation installed.
    conn: ConnectionId,
    /// The static the confirmation proved.
    remote_static: PublicKeyOf<I>,
    /// The timestamp its message 1 carried, which the confirmation recorded.
    timestamp: Timestamp,
    /// The initiator's session index (what `Intro::sender_index` reports).
    sender_index: u32,
    /// Closed, if still untaken, at this instant: confirmation + `INTRO_TTL`.
    expires: std::time::Instant,
}

impl<I: Identity> Default for KemDriverState<I> {
    fn default() -> Self {
        Self {
            answering: BTreeMap::new(),
            kept: BTreeMap::new(),
        }
    }
}

impl<I: Identity> KemDriverState<I> {
    /// The earliest instant at which an untaken kept session is closed.
    pub(super) fn next_deadline(&self) -> Option<std::time::Instant> {
        self.kept.values().map(|kept| kept.expires).min()
    }

    /// The initiator's index for a kept session's intro id.
    pub(super) fn kept_sender_index(&self, id: IntroId) -> Option<u32> {
        self.kept.get(&id).map(|kept| kept.sender_index)
    }

    /// Whether `id` names a kept session still on offer.
    pub(super) fn is_kept(&self, id: IntroId) -> bool {
        self.kept.contains_key(&id)
    }
}

/// The driver's stop, for the accept handles. A field of [`Driver`], so
/// this runs right after `Driver`'s own `Drop` (the one stop path, on an
/// unwind as well), without an edit to `stop()`: every waiting handle
/// resolves rather than parking for ever (ruling 296 item 5 (g)), with
/// the same one never-confirmed case as every other ending.
impl<I: Identity> Drop for KemDriverState<I> {
    fn drop(&mut self) {
        for (_, slot) in std::mem::take(&mut self.answering) {
            resolve_answering(
                &slot,
                AnsweringOutcome::Failed(UnconfirmedError::NeverConfirmed),
            );
        }
    }
}

impl<I: Identity + 'static, W: Wire> Driver<I, W> {
    // ═══════════════════════════════════════════════════════════════════
    // The three entry copies
    // ═══════════════════════════════════════════════════════════════════

    /// `serve`, with the pulls drained at every pass.
    pub(super) fn serve_kem(&mut self) -> Vec<Outgoing> {
        let mut out = Vec::new();
        let mut settled = false;

        for _ in 0..DRAIN_BOUND {
            // What a handle-side call or a command queued since the last
            // pass (a `Connecting` drop's abandon, a final verb's eviction).
            self.kem_pump();
            self.serve_endpoint(&mut out);
            self.kem_pump();

            let dirty: Vec<ConnectionId> = self
                .conns
                .iter()
                .filter(|(_, record)| record.cell.borrow().dirty)
                .map(|(id, _)| *id)
                .collect();
            if dirty.is_empty() {
                settled = true;
                break;
            }
            for id in dirty {
                self.serve_connection(id, &mut out);
                // A `Retired` delivered inside may have queued an abandon.
                self.kem_pump();
            }
        }
        assert!(
            settled,
            "the shell's drain did not settle in {DRAIN_BOUND} passes (§16.4)"
        );

        self.release_dead();
        self.kem_prune_kept();
        self.prune_ready();
        self.prune_waiting();
        self.dispatch_intros();
        out
    }

    /// `handle_datagram`, with the abandon delivered between the endpoint
    /// call and the connection call, and the acknowledgement forwarded
    /// right after the connection call.
    pub(super) fn handle_datagram_kem(&mut self, src: SocketAddr, datagram: &[u8]) {
        let now = now();
        let disposition = self
            .shell
            .state
            .borrow_mut()
            .endpoint
            .handle_datagram(now, src, datagram);
        self.kem_pump();

        match disposition {
            Disposition::ForConnection(id) => {
                let Some(record) = self.conns.get(&id) else {
                    return;
                };
                let cell = Rc::clone(&record.cell);
                {
                    let mut borrow = cell.borrow_mut();
                    if let Some(core) = borrow.core.as_mut() {
                        core.handle_datagram(now, src, datagram);
                    }
                    borrow.dirty = true;
                }
                self.kem_forward_acknowledgement(id);
                wake_settled(&cell);
            }
            Disposition::Done => {}
        }
    }

    /// `handle_timeout`, with every abandon delivered **before** any
    /// connection's timer runs (the classical twin calls them back to
    /// back).
    pub(super) fn handle_timeout_kem(&mut self) {
        let now = now();
        self.last_timeout = Some(now);
        self.shell.state.borrow_mut().endpoint.handle_timeout(now);
        self.kem_pump();
        self.kem_expire_kept(now);
        let ids: Vec<ConnectionId> = self.conns.keys().copied().collect();
        for id in ids {
            if let Some(record) = self.conns.get(&id) {
                let mut cell = record.cell.borrow_mut();
                if let Some(core) = cell.core.as_mut() {
                    core.handle_timeout(now);
                }
                cell.dirty = true;
            }
            self.kem_forward_acknowledgement(id);
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // The pulls
    // ═══════════════════════════════════════════════════════════════════

    /// Drain the dial signals and the outcomes to empty.
    fn kem_pump(&mut self) {
        loop {
            let signal = self
                .shell
                .state
                .borrow_mut()
                .endpoint
                .take_kem_dial_signal();
            if let Some(KemDialSignal::Abandon { conn, our_index }) = signal {
                self.kem_abandon(conn, our_index);
                continue;
            }
            let outcome = self.shell.state.borrow_mut().endpoint.take_kem_outcome();
            match outcome {
                Some(outcome) => self.kem_dispatch(outcome),
                None => return,
            }
        }
    }

    /// Deliver an abandon to the core the driver now holds for `conn`
    /// (a no-op on a born core, which has no dial). A signal naming no
    /// record — a cancelled dial — is dropped.
    fn kem_abandon(&mut self, conn: ConnectionId, our_index: u32) {
        let Some(record) = self.conns.get(&conn) else {
            return;
        };
        {
            let mut cell = record.cell.borrow_mut();
            if let Some(core) = cell.core.as_mut() {
                core.abandon_kem_attempt(our_index);
            }
            cell.dirty = true;
        }
        self.kem_forward_acknowledgement(conn);
    }

    /// Forward a latched acknowledgement to the endpoint (ruling 297 RD1
    /// end (a): the static goes LIVE, the pending ends).
    fn kem_forward_acknowledgement(&mut self, id: ConnectionId) {
        let Some(record) = self.conns.get(&id) else {
            return;
        };
        let latched = record
            .cell
            .borrow_mut()
            .core
            .as_mut()
            .and_then(CoreConnection::take_kem_acknowledged);
        if let Some(our_index) = latched {
            let accepted =
                self.shell
                    .state
                    .borrow_mut()
                    .endpoint
                    .kem_acknowledged(now(), id, our_index);
            debug_assert!(
                accepted,
                "the endpoint refused a latched KEM acknowledgement: a driver ordering bug"
            );
        }
    }

    /// One outcome.
    fn kem_dispatch(&mut self, outcome: KemOutcome<I::Suite>) {
        match outcome {
            KemOutcome::Confirmed(id, born) => self.kem_confirmed(id, *born),
            KemOutcome::NeverConfirmed(id, _cause) => {
                // A handle dropped before this ending (ruling 296 item 5
                // (d)) left nothing to resolve; the cause stays in the core.
                if let Some(slot) = self.kem.answering.remove(&id) {
                    resolve_answering(
                        &slot,
                        AnsweringOutcome::Failed(UnconfirmedError::NeverConfirmed),
                    );
                }
            }
        }
    }

    /// A session confirmed (ruling 292 item 1; ruling 294's RD6/RD7).
    /// Whatever core `id` named before is dropped **undrained**: a
    /// `Retired` from it would remove the born connection's LIVE row and
    /// pin, which now belong to the born session.
    fn kem_confirmed(&mut self, id: ConnectionId, born: CoreConnection<I::Suite>) {
        let Some((anchor, peer_index)) = born
            .session()
            .map(|session| (session.anchor, session.peer_index))
        else {
            debug_assert!(false, "a born connection holds its session");
            return;
        };

        // The internal route's in-place delivery: the dial's record
        // takes the born core. Its queued `Established` then runs the
        // unchanged `establish()`, which resolves the dial's `Connecting`
        // with the dialled static (ruling 292: "our `Connecting` resolves
        // `Ok` with the confirmed connection").
        if let Some(record) = self.conns.get_mut(&id) {
            debug_assert!(
                record.slot.is_some(),
                "a confirmation is delivered in place only into a pending dial"
            );
            record.cell = Rc::new(RefCell::new(ConnCell::new(born, anchor)));
            return;
        }

        // The static the confirmation proved, from the LIVE row it wrote in
        // the endpoint call this drain follows (rulings 290 and 291: a claim
        // becomes the peer's at confirmation and nowhere else).
        let confirmed_static = self.shell.state.borrow().endpoint.kem_confirmed_static(id);
        let answering = self.kem.answering.remove(&id);
        match (confirmed_static, answering) {
            // The staged route: the handle receives the `Connection`.
            (Some(remote_static), Some(slot)) => {
                self.kem_install(id, born, anchor, remote_static);
                if let Some(handle) = self.kem_handle(id) {
                    resolve_answering(&slot, AnsweringOutcome::Ready(handle));
                }
            }
            // RD7: kept as inbound, with no handle and no dial waiting, and
            // offered to `accept()` as an `Intro` behind those already
            // queued (ruling 294 open point 2, option (a)). No handle is
            // built until the final verb runs: a handle built and dropped
            // here would be the last one, and close it.
            (Some(remote_static), None) => {
                let timestamp = self
                    .shell
                    .state
                    .borrow()
                    .endpoint
                    .kem_confirmed_timestamp(id);
                self.kem_install(id, born, anchor, remote_static.clone());
                // The confirmation wrote the row's basis in the call this
                // drain follows, so this is unreachable; were it reached, the
                // session could not be offered whole, and is closed.
                let Some(timestamp) = timestamp else {
                    debug_assert!(false, "a KEM confirmation with no basis");
                    if let Some(record) = self.conns.get(&id) {
                        close_now(&self.link, &record.cell, id, constants::NO_ERROR, b"");
                    }
                    return;
                };
                let intro = self
                    .shell
                    .state
                    .borrow_mut()
                    .endpoint
                    .kem_reserve_intro_id();
                self.kem.kept.insert(
                    intro,
                    Kept {
                        conn: id,
                        remote_static,
                        timestamp,
                        sender_index: peer_index,
                        expires: now() + constants::INTRO_TTL,
                    },
                );
                self.ready.push_back(ReadyIntro {
                    id: intro,
                    source: anchor,
                });
            }
            // No row names it (unreachable by construction): retire the
            // session silently so its route and pin are freed, as a
            // `Retired` from a live connection would; nothing is sent. A
            // waiting handle resolves rather than parking for ever.
            (None, answering) => {
                if let Some(slot) = answering {
                    resolve_answering(
                        &slot,
                        AnsweringOutcome::Failed(UnconfirmedError::NeverConfirmed),
                    );
                }
                let our_index = born.session().map(|session| session.our_index);
                drop(born);
                debug_assert!(false, "a KEM confirmation with no static row");
                if let Some(our_index) = our_index {
                    self.shell
                        .state
                        .borrow_mut()
                        .endpoint
                        .handle_connection_event(now(), id, ToEndpoint::Retired { our_index });
                }
            }
        }
    }

    /// Install a born core as a connection record (slot `None`, as
    /// `command_accept_chain` does). Marked dirty by `ConnCell::new`, so its
    /// `Established` and the reply to the confirming record drain in this
    /// pass.
    fn kem_install(
        &mut self,
        id: ConnectionId,
        born: CoreConnection<I::Suite>,
        anchor: SocketAddr,
        remote_static: PublicKeyOf<I>,
    ) {
        let cell = Rc::new(RefCell::new(ConnCell::new(born, anchor)));
        self.conns.insert(
            id,
            ConnRecord {
                cell,
                remote_static,
                slot: None,
            },
        );
    }

    /// A new handle on a recorded connection whose core holds its session.
    /// The profile and the channel binding are read off the live core
    /// before the constructor runs (ruling 286: `Connection::new` is total).
    fn kem_handle(&self, id: ConnectionId) -> Option<Connection<I::Suite>> {
        let record = self.conns.get(&id)?;
        let (session_id, timing_profile) = {
            let borrow = record.cell.borrow();
            let core = borrow.core.as_ref()?;
            let session = core.session()?;
            (
                <I::Suite as SessionKeys>::session_id(&session.seal).clone(),
                core.timing_profile(),
            )
        };
        Some(Connection::new(
            Rc::clone(&self.link),
            Rc::clone(&record.cell),
            id,
            record.remote_static.clone(),
            session_id,
            timing_profile,
        ))
    }

    /// Forget kept sessions whose connection has ended on its own (the
    /// peer closed it, a newer session replaced it, its idle timer ran): no
    /// rung can deliver a connection that is gone. Their ids leave `ready`
    /// in the same pass (`prune_ready`).
    fn kem_prune_kept(&mut self) {
        if self.kem.kept.is_empty() {
            return;
        }
        let conns = &self.conns;
        self.kem.kept.retain(|_, kept| {
            conns
                .get(&kept.conn)
                .is_some_and(|record| record.cell.borrow().closed.is_none())
        });
    }

    /// Close every kept session still untaken at its expiry (`INTRO_TTL`
    /// from its confirmation), as a dropped `Intro` closes it.
    fn kem_expire_kept(&mut self, now: std::time::Instant) {
        let due: Vec<IntroId> = self
            .kem
            .kept
            .iter()
            .filter(|(_, kept)| kept.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.kem_close_kept(id);
        }
    }

    /// Take a kept session off offer and close its connection: a CLOSE
    /// with `NO_ERROR`, as the last `Connection` handle's drop sends.
    fn kem_close_kept(&mut self, id: IntroId) {
        let Some(kept) = self.kem.kept.remove(&id) else {
            return;
        };
        if let Some(record) = self.conns.get(&kept.conn) {
            close_now(
                &self.link,
                &record.cell,
                kept.conn,
                constants::NO_ERROR,
                b"",
            );
        }
    }

    /// The rungs below the final verb, for a kept session: answered here,
    /// at once, with no KEM operation and nothing sent. Hands the command
    /// back when it does not name a kept session.
    pub(super) fn kem_kept_rung(&mut self, command: Command<I>) -> Option<Command<I>> {
        match command {
            Command::ReadIdentity(id, reply) if self.kem.is_kept(id) => {
                let remote_static = self.kem.kept[&id].remote_static.clone();
                drop(reply.send(Ok(remote_static)));
                None
            }
            // The PSK is not used: the session was keyed, and confirmed,
            // under the PSK our own dial supplied (ruling 280); nothing here
            // can compare another with it.
            Command::Authenticate(id, _psk, reply) if self.kem.is_kept(id) => {
                let kept = &self.kem.kept[&id];
                let answer: Result<_, AuthError> = Ok((kept.remote_static.clone(), kept.timestamp));
                drop(reply.send(answer));
                None
            }
            Command::Reject(id) if self.kem.is_kept(id) => {
                self.kem_close_kept(id);
                None
            }
            other => Some(other),
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Commands
    // ═══════════════════════════════════════════════════════════════════

    pub(super) fn handle_kem_command(&mut self, command: KemCommand<I>) {
        match command {
            KemCommand::Answer { id, reply } if self.kem.is_kept(id) => {
                self.kem_answer_kept(id, reply);
            }
            KemCommand::Answer { id, reply } => {
                // The verb's future was dropped before this command ran (a
                // timeout, a `select!`): the chain is rejected, as dropping
                // the staged object rejects it, and message 2 is neither
                // written nor sent. The staged object's own reject, which
                // follows on the channel, then finds nothing.
                if reply.is_closed() {
                    self.shell.state.borrow_mut().endpoint.reject(now(), id);
                    return;
                }
                let answered = self.shell.state.borrow_mut().endpoint.answer_kem(now(), id);
                match answered {
                    Ok(conn) => {
                        let slot = Rc::new(RefCell::new(AnsweringSlot::new()));
                        self.kem.answering.insert(conn, Rc::clone(&slot));
                        let handle = Answering::new(self.shell.clone(), slot, conn);
                        // Not reachable while the check above holds: no
                        // await sits between it and this send, and the
                        // receiver lives in a `!Send` future. Were it
                        // reached, the handle must not run its own `Drop`
                        // here: that drain is the handle side's, and would
                        // pop the message 2 this call just queued.
                        if let Err(Ok(handle)) = reply.send(Ok(handle)) {
                            self.kem.answering.remove(&conn);
                            handle.cancel_on_driver();
                        }
                    }
                    Err(error) => drop(reply.send(Err(error))),
                }
            }
            KemCommand::Forget(conn) => {
                self.kem.answering.remove(&conn);
            }
        }
    }

    /// The final verb for a kept session: the handle comes back already
    /// resolved to the `Connection`. Its future dropped before this ran,
    /// the session is closed, as dropping the staged object closes it.
    fn kem_answer_kept(
        &mut self,
        id: IntroId,
        reply: tokio::sync::oneshot::Sender<Result<Answering<I>, crate::error::AcceptError>>,
    ) {
        if reply.is_closed() {
            self.kem_close_kept(id);
            return;
        }
        let Some(kept) = self.kem.kept.remove(&id) else {
            return;
        };
        let Some(connection) = self.kem_handle(kept.conn) else {
            // Unreachable while `kem_prune_kept` runs every pass: the
            // record outlives its entry here.
            drop(reply.send(Err(crate::error::AcceptError::Stale)));
            return;
        };
        let slot = Rc::new(RefCell::new(AnsweringSlot::new()));
        slot.borrow_mut().outcome = AnsweringOutcome::Ready(connection);
        let handle = Answering::new(self.shell.clone(), slot, kept.conn);
        // Unsent (unreachable: checked above, no await since), the handle
        // drops holding the `Connection`, whose drop closes it.
        drop(reply.send(Ok(handle)));
    }
}
