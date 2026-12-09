//! The driver's KEM half (slice S10): the three crate-private pulls the
//! endpoint core keeps outside §16.4's `poll_output` drain, drained every
//! turn in the order the cores require, and the accept handles they
//! resolve.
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

// INTEGRATION (S10): reached only by crate-internal KEM suites and by
// this slice's tests until the publication slice.
#![cfg_attr(not(test), allow(dead_code))]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;

use crate::core::endpoint::kem_dial::KemDialSignal;
use crate::core::endpoint::kem_responder::KemOutcome;
use crate::core::{Connection as CoreConnection, ConnectionId, Disposition, ToEndpoint};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::SessionKeys;

use super::super::connection::Connection;
use super::super::kem_accept::{
    Answering, AnsweringOutcome, AnsweringSlot, KemCommand, UnconfirmedError, resolve_answering,
};
use super::super::shared::{ConnCell, now, wake_settled};
use super::super::wire::Wire;
use super::{ConnRecord, DRAIN_BOUND, Driver, Outgoing};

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
    /// waiting, oldest first; each names a live `ConnRecord` (pruned every
    /// pass), so bounded by the LIVE rows (one per static, RD2).
    unclaimed: VecDeque<ConnectionId>,
}

impl<I: Identity> Default for KemDriverState<I> {
    fn default() -> Self {
        Self {
            answering: BTreeMap::new(),
            unclaimed: VecDeque::new(),
        }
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
        self.kem_prune_unclaimed();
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
        let Some(anchor) = born.session().map(|session| session.anchor) else {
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
            // RD7: kept as inbound, with no handle and no dial waiting. Held
            // for the application: the form in which the application
            // receives it is open (ruling 294 open point 2), so this is the
            // holding place only. No handle is built until the application
            // takes it: a handle built and dropped here would be the last
            // one, and close it.
            (Some(remote_static), None) => {
                self.kem_install(id, born, anchor, remote_static);
                self.kem.unclaimed.push_back(id);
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

    /// Keep only unclaimed ids whose record still lives.
    fn kem_prune_unclaimed(&mut self) {
        if self.kem.unclaimed.is_empty() {
            return;
        }
        let conns = &self.conns;
        self.kem.unclaimed.retain(|id| conns.contains_key(id));
    }

    // ═══════════════════════════════════════════════════════════════════
    // Commands
    // ═══════════════════════════════════════════════════════════════════

    pub(super) fn handle_kem_command(&mut self, command: KemCommand<I>) {
        match command {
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
            KemCommand::TakeUnclaimed(reply) => {
                let handle = self.kem_take_unclaimed();
                // Unsent, the handle drops: the last handle closes it.
                drop(reply.send(handle));
            }
        }
    }

    /// One RD7 connection, as a fresh handle.
    fn kem_take_unclaimed(&mut self) -> Option<Connection<I::Suite>> {
        while let Some(id) = self.kem.unclaimed.pop_front() {
            if let Some(handle) = self.kem_handle(id) {
                return Some(handle);
            }
        }
        None
    }
}
