//! The first-contact endpoint over the shell: the builder, the two handles
//! it returns, their errors, and the driver that runs one first-contact core
//! over a [`Wire`] (`docs/spec/16-first-contact.md`).
//!
//! # The driver
//!
//! One `!Send` task, spawned with `tokio::task::spawn_local`, owns the wire,
//! the connection the handshake creates, and the timers. The first-contact
//! core lives in a cell it shares with the [`Listening`] or [`Dialling`]
//! handle, so that [`Dialling::cancel`] can end the dial and report its
//! outcome synchronously. Each turn:
//!
//! 1. **serve**: drain the first-contact core to its terminal `Timeout`
//!    (sending its datagrams, answering a key check, wrapping a connection
//!    it hands over) and drain the connection core, publishing its events,
//!    until neither has anything left;
//! 2. read the earliest deadline of the two cores, then send;
//! 3. stop if the endpoint is finished (below);
//! 4. wait, `biased`, for a wake from a handle, a datagram, or the deadline.
//!
//! A Data datagram whose `receiver_index` is the connection's own index goes
//! to the connection core; every other datagram goes to the first-contact
//! core, which drops what it does not admit (FX-7, FX-8 arrival tables).
//!
//! # Stopping
//!
//! The driver stops once the first-contact core has ended and either no
//! connection exists, the connection core has been released (it closed and
//! its session is gone), or no handle to the connection is left and it has
//! closed. A dropped last [`Connection`] handle closes the connection
//! gracefully first: this endpoint has no endpoint handle, so the last
//! connection handle is never "the last handle in the process" that stops
//! the driver silently.
//!
//! # The borrow rule
//!
//! As in the ordinary driver, no `RefCell` borrow is held across an `await`,
//! and application code (a key check, a waker, a dropped connection) never
//! runs under one.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use hiss::provider::KemProvider;
use hiss::psk::Psk;
use tokio::sync::mpsc;

use crate::config::{Config, TimingProfile};
use crate::constants::{self, first_contact as fx};
use crate::core::first_contact::{
    End, EndReport, FxInitiator, FxOutput, FxResponder, InitiatorEnd, ResponderEnd,
};
use crate::core::{ConnOutput, Connection as CoreConnection, ConnectionId, Transmit};
use crate::error::ConnectionLost;
use crate::first_contact::bound::sealed::{CoreBox, Fits, Start};
use crate::first_contact::{DeferredProvider, FirstContactIdentity, FirstContactSteps};
use crate::identity::Identity;
use crate::packet::first_contact::{ContextError, FxContext};
use crate::packet::{Channel, Inbound, SessionKeys, classify_data};

use super::conn_events;
use super::connection::Connection;
use super::shared::{ConnCell, ShellLink, now, wake_settled};
use super::wire::Wire;

/// A guard against a core that re-emits for ever, as in the ordinary
/// driver: a drain terminates in `Timeout`, and one that does not is a bug.
const DRAIN_BOUND: usize = 100_000;

/// The one connection a first-contact endpoint creates. Nothing routes by
/// it: the driver holds at most this one connection (FX-9(6)).
const CONN_ID: ConnectionId = ConnectionId::from_raw(1);

// ═══════════════════════════════════════════════════════════════════════
// The two cores, behind one face
// ═══════════════════════════════════════════════════════════════════════

/// The sans-io calls the driver makes on a first-contact core, for either
/// role. Object-safe, so the handles need not name the identity type.
pub(crate) trait FxCore<F: SessionKeys> {
    /// A datagram from `src`.
    fn handle_datagram(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]);
    /// The clock reached `now`.
    fn handle_timeout(&mut self, now: Instant);
    /// The application's verdict on a claimed key (initiator only).
    fn key_checked(&mut self, now: Instant, accept: bool);
    /// The installed connection established (initiator only).
    fn connection_established(&mut self, now: Instant);
    /// The application closes the window or cancels the dial.
    fn stop(&mut self, now: Instant);
    /// The next output of the drain.
    fn poll_output(&mut self) -> FxOutput<F>;
    /// The earliest armed deadline; `None` once the core has ended.
    fn next_deadline(&self) -> Option<Instant>;
    /// Whether the window or the dial has ended.
    fn is_ended(&self) -> bool;
    /// Whether the secret has reached the peer's side: the responder sent
    /// message 4 and waits for the confirmation, or the initiator sent
    /// message 3.
    fn spent(&self) -> bool;
}

impl<F, J> FxCore<F> for FxResponder<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    fn handle_datagram(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) {
        FxResponder::handle_datagram(self, now, src, dgram);
    }
    fn handle_timeout(&mut self, now: Instant) {
        FxResponder::handle_timeout(self, now);
    }
    fn key_checked(&mut self, _now: Instant, _accept: bool) {}
    fn connection_established(&mut self, _now: Instant) {}
    fn stop(&mut self, now: Instant) {
        FxResponder::close(self, now);
    }
    fn poll_output(&mut self) -> FxOutput<F> {
        FxResponder::poll_output(self)
    }
    fn next_deadline(&self) -> Option<Instant> {
        FxResponder::next_deadline(self)
    }
    fn is_ended(&self) -> bool {
        FxResponder::is_ended(self)
    }
    fn spent(&self) -> bool {
        FxResponder::is_spent(self)
    }
}

impl<F, J> FxCore<F> for FxInitiator<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    fn handle_datagram(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) {
        FxInitiator::handle_datagram(self, now, src, dgram);
    }
    fn handle_timeout(&mut self, now: Instant) {
        FxInitiator::handle_timeout(self, now);
    }
    fn key_checked(&mut self, now: Instant, accept: bool) {
        FxInitiator::key_checked(self, now, accept);
    }
    fn connection_established(&mut self, now: Instant) {
        FxInitiator::connection_established(self, now);
    }
    fn stop(&mut self, now: Instant) {
        FxInitiator::cancel(self, now);
    }
    fn poll_output(&mut self) -> FxOutput<F> {
        FxInitiator::poll_output(self)
    }
    fn next_deadline(&self) -> Option<Instant> {
        FxInitiator::next_deadline(self)
    }
    fn is_ended(&self) -> bool {
        FxInitiator::is_ended(self)
    }
    fn spent(&self) -> bool {
        FxInitiator::message_3_sent(self)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The cell the driver and the handle share
// ═══════════════════════════════════════════════════════════════════════

/// What the window or the dial came to, as the handle collects it.
enum Outcome<F: SessionKeys> {
    /// Nothing yet.
    Waiting,
    /// The connection, or the report of an end without one.
    Done(Result<Connection<F>, EndReport>),
    /// Collected by the future: the report of the end it resolved with, or
    /// `None` for a connection. Kept so that a later cancel reports it.
    Collected(Option<EndReport>),
    /// Given up by a close or a cancel.
    Taken,
}

/// The first-contact core and the outcome slot, shared by the driver and
/// the [`Listening`] or [`Dialling`] handle.
struct FxShared<F: SessionKeys> {
    /// The core. Its secrets are boxed inside it and erased when it ends.
    core: Box<dyn FxCore<F>>,
    /// Outputs a handle drained from the core (a close or a cancel), for the
    /// driver to act on; nothing a core emits is ever discarded.
    stash: VecDeque<FxOutput<F>>,
    /// The result the handle resolves to.
    outcome: Outcome<F>,
    /// The handle's waker, while it waits.
    waker: Option<Waker>,
}

type Shared<F> = Rc<RefCell<FxShared<F>>>;

/// Close the window or cancel the dial from the handle side.
///
/// The core is stopped and drained here, synchronously: its end report is
/// copied out for the caller and every output, the report included, is
/// kept in the stash for the driver. The outcome slot is emptied and its
/// previous content returned, to be dropped by the caller **after** the
/// borrow ends (a connection nobody collected closes itself on drop).
fn stop_from_handle<F: SessionKeys>(shared: &Shared<F>) -> (Option<EndReport>, Outcome<F>) {
    let Ok(mut state) = shared.try_borrow_mut() else {
        return (None, Outcome::Taken);
    };
    state.core.stop(now());
    let mut report = None;
    for _ in 0..DRAIN_BOUND {
        match state.core.poll_output() {
            FxOutput::Timeout(_) => break,
            output => {
                if let FxOutput::Ended(ended) = &output {
                    report = Some(*ended);
                }
                state.stash.push_back(output);
            }
        }
    }
    let previous = std::mem::replace(&mut state.outcome, Outcome::Taken);
    state.waker = None;
    (report, previous)
}

/// Poll the outcome slot: the handle's one implementation of `Future::poll`.
fn poll_outcome<F: SessionKeys>(
    shared: &Shared<F>,
    cx: &Context<'_>,
) -> Poll<Result<Connection<F>, EndReport>> {
    let mut state = shared.borrow_mut();
    match std::mem::replace(&mut state.outcome, Outcome::Taken) {
        Outcome::Done(result) => {
            state.outcome = Outcome::Collected(result.as_ref().err().copied());
            Poll::Ready(result)
        }
        Outcome::Waiting => {
            state.outcome = Outcome::Waiting;
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
        // Polled again after it resolved: there is nothing more to give.
        collected @ Outcome::Collected(_) => {
            state.outcome = collected;
            Poll::Pending
        }
        Outcome::Taken => Poll::Pending,
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The link a `Connection` keeps
// ═══════════════════════════════════════════════════════════════════════

/// What a [`Connection`] handle needs from this endpoint: a handle count
/// and a way to wake the driver.
struct FxLink {
    /// Live `Connection` and stream handles.
    handles: Cell<usize>,
    /// Wakes the driver.
    wake: mpsc::UnboundedSender<()>,
}

impl FxLink {
    fn wake(&self) {
        // A closed channel means the driver has stopped; nothing to wake.
        let _ = self.wake.send(());
    }
}

impl ShellLink for FxLink {
    /// Never "the last handle in the process": this endpoint has no
    /// endpoint handle, so a dropped last connection handle closes the
    /// connection gracefully, and the driver stops after sending the CLOSE.
    fn release(&self) -> bool {
        self.handles.set(self.handles.get().saturating_sub(1));
        self.wake();
        false
    }

    fn mark_dirty(&self, _id: ConnectionId) {
        self.wake();
    }

    fn acquire(&self) {
        self.handles.set(self.handles.get().saturating_add(1));
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The driver
// ═══════════════════════════════════════════════════════════════════════

/// The application's key check, as `dial_checked` received it.
type KeyCheck<F> = Box<dyn FnMut(&<F as SessionKeys>::RemoteStatic) -> bool>;

/// The driver's key check, in one of three states. "No check was given"
/// and "the check was given and is gone" are kept apart on purpose: the
/// first accepts a claimed key, the second refuses it.
enum KeyCheckSlot<F: SessionKeys> {
    /// `listen`, or a plain `dial`: no check was given, and a claimed key
    /// is accepted (FX-8(6)).
    Plain,
    /// The check `dial_checked` was given, until it can no longer be called.
    Armed(KeyCheck<F>),
    /// The check was given and has been dropped, with everything it
    /// captured: message 3 was sent or the dial ended.
    Retired,
}

/// What woke the loop.
enum Event {
    Wake(bool),
    Received(std::io::Result<(usize, SocketAddr)>),
    Timeout,
}

/// The actor of one first-contact endpoint.
struct FxDriver<F: SessionKeys, W: Wire> {
    wire: W,
    shared: Shared<F>,
    wakes: mpsc::UnboundedReceiver<()>,
    link: Rc<FxLink>,
    /// The key check of `dial_checked`, run on every claimed key until it
    /// can no longer be called.
    check: KeyCheckSlot<F>,
    /// The connection: the responder's, from the confirmation; the
    /// initiator's installed one, from message 4.
    conn: Option<Rc<RefCell<ConnCell<F>>>>,
    /// The initiator's proven responder key, from message 4 until the
    /// connection establishes.
    installed_static: Option<F::RemoteStatic>,
    /// The instant of the last timer firing, if no other event followed:
    /// the spin detector's input, as in the ordinary driver.
    last_timeout: Option<Instant>,
    /// Consecutive turns announcing a deadline at or before that firing.
    overdue_streak: Cell<u32>,
}

impl<F: SessionKeys + 'static, W: Wire> FxDriver<F, W> {
    async fn run(mut self) {
        let mut buf = [0u8; constants::MAX_DATAGRAM];
        loop {
            let outgoing = self.serve();
            let deadline = self.deadline();
            self.transmit(outgoing).await;
            if self.finished() {
                break;
            }

            let event = {
                let Self { wire, wakes, .. } = &mut self;
                tokio::select! {
                    biased;
                    wake = wakes.recv() => Event::Wake(wake.is_some()),
                    received = wire.recv_from(&mut buf) => Event::Received(received),
                    () = sleep_until(deadline), if deadline.is_some() => Event::Timeout,
                }
            };
            if !matches!(event, Event::Timeout) {
                self.last_timeout = None;
                self.overdue_streak.set(0);
            }
            match event {
                Event::Wake(true) => {}
                // Unreachable: the link the driver holds keeps a sender.
                Event::Wake(false) => break,
                Event::Received(Ok((len, src))) => {
                    let len = len.min(buf.len());
                    self.handle_datagram(src, &buf[..len]);
                }
                Event::Received(Err(error)) => {
                    tracing::warn!(
                        target: "slither::io",
                        verb = "recv_from",
                        %error,
                        "Wire::recv_from failed; the first-contact endpoint is untouched",
                    );
                }
                Event::Timeout => self.handle_timeout(),
            }
        }
        // `Drop` runs the stop.
    }

    // ── Serving ─────────────────────────────────────────────────────────

    /// Drain both cores until neither has anything left, and collect the
    /// datagrams to send.
    fn serve(&mut self) -> Vec<Transmit> {
        let mut out = Vec::new();
        for _ in 0..DRAIN_BOUND {
            let fx_worked = self.serve_fx(&mut out);
            let conn_worked = self.serve_conn(&mut out);
            if !fx_worked && !conn_worked {
                self.release_dead();
                return out;
            }
        }
        panic!("the first-contact driver's drain did not settle in {DRAIN_BOUND} passes");
    }

    /// The next first-contact output: one a handle stashed, else the core's.
    fn next_fx_output(&self) -> FxOutput<F> {
        let mut state = self.shared.borrow_mut();
        match state.stash.pop_front() {
            Some(output) => output,
            None => state.core.poll_output(),
        }
    }

    /// Drain the first-contact core. Returns whether it produced anything.
    fn serve_fx(&mut self, out: &mut Vec<Transmit>) -> bool {
        let mut worked = false;
        for _ in 0..DRAIN_BOUND {
            match self.next_fx_output() {
                FxOutput::Timeout(_) => return worked,
                FxOutput::Transmit(transmit) => out.push(transmit),
                FxOutput::CheckKey { claimed } => {
                    // A check that can no longer be called is dropped first:
                    // a dial that has ended is not checked again.
                    self.retire_check_if_over();
                    // The application's check runs with no borrow held, on
                    // every claimed key: a local failure at message 3 starts
                    // a fresh attempt, whose message 2 is checked again
                    // before its message 3 (FX-8(6), FX-8(16)). A plain dial
                    // accepts the claimed key.
                    let accept = match &mut self.check {
                        KeyCheckSlot::Plain => true,
                        KeyCheckSlot::Armed(check) => check(&claimed),
                        // Cannot happen: the check is retired only once
                        // message 3 has been sent or the dial has ended, and
                        // the core asks for no check after either. Should
                        // one come, the key is refused: a dial whose check
                        // is gone must never fall back to a plain dial's
                        // acceptance. On a core that has moved on, the
                        // answer is ignored.
                        KeyCheckSlot::Retired => false,
                    };
                    drop(claimed);
                    self.shared.borrow_mut().core.key_checked(now(), accept);
                    // Message 3 sent, or the dial ended: the check is
                    // dropped now. A fresh attempt after a local failure
                    // keeps it, to check its own message 2 (FX-8(16)).
                    self.retire_check_if_over();
                }
                FxOutput::Connected {
                    core,
                    remote_static,
                } => self.on_connected(*core, remote_static),
                FxOutput::Installed {
                    core,
                    remote_static,
                } => self.on_installed(*core, remote_static),
                FxOutput::Ended(report) => self.on_ended(report),
            }
            worked = true;
        }
        panic!("a first-contact core's drain did not reach Timeout in {DRAIN_BOUND} outputs");
    }

    /// Drain the connection core if it is dirty. Returns whether it was.
    fn serve_conn(&mut self, out: &mut Vec<Transmit>) -> bool {
        let Some(cell) = self.conn.clone() else {
            return false;
        };
        if !cell.borrow().dirty {
            return false;
        }
        for _ in 0..DRAIN_BOUND {
            let output = {
                let mut borrow = cell.borrow_mut();
                borrow.dirty = false;
                match borrow.core.as_mut() {
                    Some(core) => core.poll_output(),
                    None => return true,
                }
            };
            match output {
                ConnOutput::Timeout(_) => return true,
                ConnOutput::Transmit(transmit) => out.push(transmit),
                // No endpoint tables: the one connection retires with the
                // endpoint.
                ConnOutput::ToEndpoint(_) => {}
                ConnOutput::Event(event) => {
                    let shared = &self.shared;
                    conn_events::publish(&cell, event, || {
                        // The initiator's confirmation succeeded; the
                        // responder's connection was born established and
                        // ignores this.
                        shared.borrow_mut().core.connection_established(now());
                    });
                }
            }
        }
        panic!(
            "the first-contact connection's drain did not reach Timeout in {DRAIN_BOUND} outputs"
        );
    }

    /// Responder: the confirmation arrived and the connection is born
    /// established (FX-7(8)); hand it to the [`Listening`] handle.
    fn on_connected(&mut self, core: CoreConnection<F>, remote_static: F::RemoteStatic) {
        let Some(anchor) = core.session().map(|session| session.anchor) else {
            return;
        };
        let timing_profile = core.timing_profile();
        let cell = Rc::new(RefCell::new(ConnCell::new(core, anchor)));
        self.conn = Some(Rc::clone(&cell));
        self.hand_over(cell, remote_static, timing_profile);
    }

    /// Initiator: message 4 is read and the keys are installed into a
    /// connection that confirms them (FX-8(13)). Served from now on; handed
    /// to the [`Dialling`] handle only once it establishes.
    fn on_installed(&mut self, core: CoreConnection<F>, remote_static: F::RemoteStatic) {
        let Some(anchor) = core.session().map(|session| session.anchor) else {
            return;
        };
        self.conn = Some(Rc::new(RefCell::new(ConnCell::new(core, anchor))));
        self.installed_static = Some(remote_static);
    }

    /// The window or the dial ended.
    fn on_ended(&mut self, report: EndReport) {
        match report.end {
            End::Initiator(InitiatorEnd::Established) => {
                let (Some(cell), Some(remote_static)) =
                    (self.conn.clone(), self.installed_static.take())
                else {
                    return;
                };
                let timing_profile = cell.borrow().core.as_ref().map(|c| c.timing_profile());
                if let Some(timing_profile) = timing_profile {
                    self.hand_over(cell, remote_static, timing_profile);
                }
            }
            // Handed over at `Connected`, in the same drain.
            End::Responder(ResponderEnd::Connected) => {}
            End::Initiator(_) => {
                // Any end but "established" erases the session's keys: the
                // installed connection is dropped with them (FX-12(2)).
                self.installed_static = None;
                if let Some(cell) = self.conn.take() {
                    let core = cell.borrow_mut().core.take();
                    drop(core);
                }
                self.resolve(Err(report));
            }
            End::Responder(_) => self.resolve(Err(report)),
        }
    }

    /// Mint the application's [`Connection`] over `cell` and resolve the
    /// handle with it.
    fn hand_over(
        &mut self,
        cell: Rc<RefCell<ConnCell<F>>>,
        remote_static: F::RemoteStatic,
        timing_profile: TimingProfile,
    ) {
        let Some(session_id) = conn_events::session_id_of(&cell) else {
            return;
        };
        let link: Rc<dyn ShellLink> = self.link.clone();
        let connection = Connection::new(
            link,
            cell,
            CONN_ID,
            remote_static,
            session_id,
            timing_profile,
        );
        self.resolve(Ok(connection));
    }

    /// Fill the outcome slot if the handle still waits, and wake it. A
    /// result nobody will collect is dropped outside the borrow: a
    /// connection closes itself.
    ///
    /// The dial or the window is over when its outcome is published, so the
    /// key check is dropped first: the handle never resolves while the
    /// check, or anything it captured, is still held.
    fn resolve(&mut self, result: Result<Connection<F>, EndReport>) {
        self.retire_check();
        let (unwanted, waker) = {
            let mut state = self.shared.borrow_mut();
            if matches!(state.outcome, Outcome::Waiting) {
                state.outcome = Outcome::Done(result);
                (None, state.waker.take())
            } else {
                (Some(result), None)
            }
        };
        drop(unwanted);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Release the connection core once it has closed and its session is
    /// gone, as the ordinary driver does.
    fn release_dead(&mut self) {
        if let Some(cell) = &self.conn {
            let mut borrow = cell.borrow_mut();
            if borrow.closed.is_some() && !borrow.is_established() {
                borrow.core = None;
            }
        }
    }

    /// The stop rule: see the module docs.
    fn finished(&self) -> bool {
        if !self.shared.borrow().core.is_ended() {
            return false;
        }
        let Some(cell) = &self.conn else {
            return true;
        };
        let borrow = cell.borrow();
        borrow.core.is_none() || (self.link.handles.get() == 0 && borrow.closed.is_some())
    }

    // ── I/O ─────────────────────────────────────────────────────────────

    async fn transmit(&mut self, outgoing: Vec<Transmit>) {
        for Transmit { to, data } in outgoing {
            if let Err(error) = self.wire.send_to(&data, to).await {
                tracing::warn!(
                    target: "slither::io",
                    verb = "send_to",
                    to = %to,
                    %error,
                    "Wire::send_to failed; the first-contact endpoint is untouched",
                );
            }
        }
    }

    // ── Inputs ──────────────────────────────────────────────────────────

    fn handle_datagram(&mut self, src: SocketAddr, dgram: &[u8]) {
        let now = now();
        if let Some(cell) = self.conn.clone() {
            let ours = match classify_data(dgram) {
                Some(Inbound::Data { header, .. }) => cell
                    .borrow()
                    .core
                    .as_ref()
                    .and_then(CoreConnection::session)
                    .is_some_and(|session| session.our_index == header.receiver_index),
                _ => false,
            };
            if ours {
                {
                    let mut borrow = cell.borrow_mut();
                    if let Some(core) = borrow.core.as_mut() {
                        core.handle_datagram(now, src, dgram);
                    }
                    borrow.dirty = true;
                }
                wake_settled(&cell);
                return;
            }
        }
        self.shared
            .borrow_mut()
            .core
            .handle_datagram(now, src, dgram);
    }

    fn handle_timeout(&mut self) {
        let now = now();
        self.last_timeout = Some(now);
        // The first-contact core first: at equal deadlines its end decides
        // what happens to the installed connection.
        self.shared.borrow_mut().core.handle_timeout(now);
        if let Some(cell) = &self.conn {
            let mut borrow = cell.borrow_mut();
            if let Some(core) = borrow.core.as_mut() {
                core.handle_timeout(now);
            }
            borrow.dirty = true;
        }
    }

    /// The earliest deadline of the two cores: a pure read.
    ///
    /// A deadline still due at the instant a timer firing just ran, three
    /// turns in a row, is a timer its own firing re-armed in the past; the
    /// task would spin, and this turns that into a named panic, as the
    /// ordinary driver does.
    fn deadline(&self) -> Option<Instant> {
        let fx = self.shared.borrow().core.next_deadline();
        let conn = self
            .conn
            .as_ref()
            .and_then(|cell| cell.borrow().core.as_ref()?.next_deadline());
        let earliest = [fx, conn].into_iter().flatten().min();
        if let (Some(announced), Some(fired_at)) = (earliest, self.last_timeout) {
            if announced <= fired_at {
                let streak = self.overdue_streak.get() + 1;
                self.overdue_streak.set(streak);
                assert!(
                    streak < 3,
                    "a first-contact core announced a deadline in the past three times: the \
                     driver would spin"
                );
            } else {
                self.overdue_streak.set(0);
            }
        }
        earliest
    }
}

impl<F: SessionKeys, W: Wire> FxDriver<F, W> {
    /// Drop the key check if message 3 has been sent or the dial has
    /// ended: it can no longer be called. Never under a borrow, since the
    /// closure's captures are the application's and their `Drop` runs here.
    fn retire_check_if_over(&mut self) {
        if !matches!(self.check, KeyCheckSlot::Armed(_)) {
            return;
        }
        let over = {
            let state = self.shared.borrow();
            state.core.spent() || state.core.is_ended()
        };
        if over {
            self.retire_check();
        }
    }

    /// Drop the key check, if one is armed; no borrow may be held.
    fn retire_check(&mut self) {
        if matches!(self.check, KeyCheckSlot::Armed(_)) {
            let retired = std::mem::replace(&mut self.check, KeyCheckSlot::Retired);
            drop(retired);
        }
    }

    /// The driver has stopped, on the ordinary exit or on an unwind.
    ///
    /// The connection, if one lives, is latched `EndpointDropped` and its
    /// core released so no handle waits for ever. A handle still waiting
    /// for its outcome gets one: the core is stopped as a close or a cancel
    /// would stop it, and its report is marked local. A responder's window
    /// that was spent reports "unconfirmed", never "expired": its static key
    /// reached a holder of the secret (FX-7(14)).
    fn stop(&mut self) {
        self.wakes.close();
        // Before any outcome is published below.
        self.retire_check();
        if let Some(cell) = self.conn.take() {
            conn_events::latch(&cell, ConnectionLost::EndpointDropped);
            let core = cell.borrow_mut().core.take();
            drop(core);
        }
        let waker = {
            let Ok(mut state) = self.shared.try_borrow_mut() else {
                return;
            };
            if !matches!(state.outcome, Outcome::Waiting) {
                return;
            }
            let spent = state.core.spent();
            state.core.stop(now());
            let mut report = None;
            for _ in 0..DRAIN_BOUND {
                match state.core.poll_output() {
                    FxOutput::Timeout(_) => break,
                    FxOutput::Ended(ended) => report = Some(ended),
                    _ => {}
                }
            }
            let end = match report.map(|report| report.end) {
                // The window closed by this stop.
                Some(End::Responder(ResponderEnd::Closed)) if spent => {
                    End::Responder(ResponderEnd::Unconfirmed)
                }
                Some(End::Responder(ResponderEnd::Closed)) => End::Responder(ResponderEnd::Expired),
                Some(end) => end,
                // A core that had already ended without reporting it here.
                // `listen_error` reads the first as "unconfirmed" and the
                // second as "expired"; `dial_error` reads both as "no
                // proof", the side that treats the secret as spent.
                None if spent => End::Responder(ResponderEnd::Unconfirmed),
                None => End::Initiator(InitiatorEnd::NoProof),
            };
            state.outcome = Outcome::Done(Err(EndReport {
                end,
                local: true,
                cancelled: false,
            }));
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<F: SessionKeys, W: Wire> Drop for FxDriver<F, W> {
    fn drop(&mut self) {
        self.stop();
    }
}

/// `tokio::time::sleep_until`, or a future that never completes.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
        None => std::future::pending().await,
    }
}

/// Spawn the driver for `core` on the current `LocalSet`, and return the
/// cell the handle shares with it and the handle's wake sender.
fn spawn<F: SessionKeys + 'static, W: Wire + 'static>(
    core: Box<dyn FxCore<F>>,
    wire: W,
    check: KeyCheckSlot<F>,
) -> (Shared<F>, mpsc::UnboundedSender<()>) {
    let (wake, wakes) = mpsc::unbounded_channel();
    let shared = Rc::new(RefCell::new(FxShared {
        core,
        stash: VecDeque::new(),
        outcome: Outcome::Waiting,
        waker: None,
    }));
    let driver = FxDriver {
        wire,
        shared: Rc::clone(&shared),
        wakes,
        link: Rc::new(FxLink {
            handles: Cell::new(0),
            wake: wake.clone(),
        }),
        check,
        conn: None,
        installed_static: None,
        last_timeout: None,
        overdue_streak: Cell::new(0),
    }
    .run();
    // As `EndpointBuilder::build`: tokio's own panic names no slither
    // symbol, so it is caught and replaced by one that says what to do.
    let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        tokio::task::spawn_local(driver);
    }));
    if spawned.is_err() {
        panic!(
            "slither: FirstContact::listen() or dial() was called outside a \
             `tokio::task::LocalSet`. The driver is a single `!Send` task (an \
             identity and a Wire are not required to be `Send`), so it is \
             spawned with `tokio::task::spawn_local`, which needs a \
             current-thread runtime with a `LocalSet` — `#[tokio::main]` alone \
             is not one. Wrap your code in \
             `slither::prelude::block_on(async {{ … }})`, or call it inside \
             `tokio::task::LocalSet::new().run_until(…)`."
        );
    }
    (shared, wake)
}

// ═══════════════════════════════════════════════════════════════════════
// The public surface
// ═══════════════════════════════════════════════════════════════════════

/// Builds a first-contact endpoint and starts its one window or dial.
///
/// `F` is the first-contact suite, declared with
/// [`first_contact_channel!`](crate::first_contact_channel); `J` is the
/// endpoint's identity, whose static key belongs to the same ML-KEM
/// parameter set as `F` (FX-10(1)), usually an `Rc` around the identity an
/// ordinary KEM endpoint also uses; `W` is the [`Wire`]. Name the suite at
/// the call: `FirstContact::<MyFx, _, _>::builder()`. Code generic over
/// them bounds `F` on [`SessionKeys`], `J` on
/// [`FirstContactIdentity<F>`](FirstContactIdentity) and `W` on [`Wire`].
///
/// [`identity`](Self::identity), [`wire`](Self::wire) and
/// [`secret`](Self::secret) are required, and so is a
/// [`context`](Self::context): 1 to 255 bytes, identical on both sides, that
/// does not contain the secret (FX-2(2), FX-2(3)). Then
/// [`listen`](Self::listen) opens the responder's window, or
/// [`dial`](Self::dial) or [`dial_checked`](Self::dial_checked) starts the
/// initiator's dial. Each checks its arguments first and answers a
/// [`SetupError`] before anything is spawned or sent. The endpoint serves
/// that one window or dial and is then finished (FX-1(5)).
///
/// The builder holds the secret, in one box, until `listen` or `dial`
/// hands that box to the endpoint; dropping the builder erases it. The
/// builder is not `Clone`, and its `Debug` output shows which parts are
/// set, never their bytes.
///
/// See the [module documentation](crate::first_contact) for the
/// application's duties.
pub struct FirstContact<F, J, W> {
    identity: Option<J>,
    wire: Option<W>,
    config: Config,
    secret: Option<Box<Psk>>,
    context: Option<Vec<u8>>,
    rng_seed: Option<[u8; 32]>,
    suite: PhantomData<fn() -> F>,
}

/// Which side a setup is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Responder,
    Initiator,
}

/// What `listen` and `dial` need, once checked: the identity, the wire,
/// and what the core starts from.
struct Setup<J, W> {
    identity: J,
    wire: W,
    start: Start,
}

impl<F, J, W> FirstContact<F, J, W>
where
    F: SessionKeys,
    J: FirstContactIdentity<F>,
    W: Wire,
{
    /// A builder with nothing set and the default [`Config`].
    #[must_use]
    pub fn builder() -> Self {
        Self {
            identity: None,
            wire: None,
            config: Config::new(),
            secret: None,
            context: None,
            rng_seed: None,
            suite: PhantomData,
        }
    }

    /// The endpoint's identity: its static ML-KEM key, of the suite's
    /// parameter set (FX-10(1)). Required.
    ///
    /// To use the key an ordinary KEM endpoint already uses, wrap the
    /// identity in an `Rc` and give each endpoint a clone: an `Rc` of an
    /// identity is an identity. A key whose use can wait on a person, such
    /// as one that asks its owner to approve each use, must not be used
    /// here (FX-10(2)).
    #[must_use]
    pub fn identity(mut self, identity: J) -> Self {
        self.identity = Some(identity);
        self
    }

    /// The datagram substrate the endpoint sends and receives on. Required.
    ///
    /// The responder's window is reached at this wire's address, which the
    /// application carries to the initiator out of band (FX-1(2)).
    #[must_use]
    pub fn wire(mut self, wire: W) -> Self {
        self.wire = Some(wire);
        self
    }

    /// The configuration of the connection the handshake creates, and of
    /// the message-1 token bucket on the responder. Defaults to
    /// [`Config::new`].
    ///
    /// A dial refuses a configuration whose dead timeout is below 6 000 ms
    /// ([`SetupError::DeadTimeoutTooShort`]): the initiator waits up to
    /// 6 000 ms for its confirmation to be acknowledged (FX-8(13)).
    #[must_use]
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// The first-contact secret: 32 bytes from a cryptographically secure
    /// random generator, for one window (FX-2(1)), such as
    /// `Psk::generate` over a generator seeded from the operating system.
    /// Never derive it from a password: anyone who records message 1 can
    /// test a guess offline. Required.
    ///
    /// A secret serves one responder window, and one dial at a time; once a
    /// dial with it may have sent message 3, it is spent (FX-9(8)): see
    /// [`DialError::secret_spent`].
    ///
    /// Takes a [`Psk`] or a `Box<Psk>`. The builder keeps the secret in one
    /// box, and the endpoint takes that box over: from this call on, slither
    /// does not move the secret's bytes again. A `Psk` given by value is
    /// moved into a new box here, so a caller that keeps its secret in a box
    /// already hands it over without a copy on the stack.
    #[must_use]
    pub fn secret(mut self, secret: impl Into<Box<Psk>>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    /// The context: 1 to 255 bytes, identical on both sides, opaque to
    /// slither and never sent (FX-2(2)). In practice it is everything the
    /// application carries out of band except the secret. Required: a
    /// missing or empty context, one longer than 255 bytes, and one that
    /// contains the secret's 32 bytes are refused with a [`SetupError`]
    /// (FX-2(3)). A different context on the two sides fails the handshake
    /// at message 1 (FX-2(5)).
    #[must_use]
    pub fn context(mut self, context: &[u8]) -> Self {
        self.context = Some(context.to_vec());
        self
    }

    /// Seed the endpoint's random number generator explicitly.
    ///
    /// # This is a test-only facility
    ///
    /// The handshake's indices must be unpredictable to an off-path
    /// observer, and the connection's sub-seed is drawn from the same
    /// generator, so a caller-chosen seed is security-relevant. Without it
    /// the endpoint seeds from OS entropy, which is what a production
    /// endpoint must do. It does not seed the static key's operations, the
    /// ephemeral keys or the encapsulations: those run in the identity's
    /// provider.
    #[must_use]
    pub fn rng_seed(mut self, seed: [u8; 32]) -> Self {
        self.rng_seed = Some(seed);
        self
    }

    /// Open the responder's window for `open_for` and listen (FX-7).
    ///
    /// The window's deadline is `open_for` from now, at most 120 s
    /// (FX-11(3)); a zero `open_for` ends the window at once. The returned
    /// [`Listening`] resolves to the [`Connection`] once an initiator holding
    /// the secret has completed the handshake and confirmed it, or to a
    /// [`ListenError`].
    ///
    /// # Errors
    ///
    /// A [`SetupError`] when the identity, the wire or the secret is
    /// missing, when the context is refused (FX-2(3)), or when `open_for`
    /// exceeds 120 s. Nothing is spawned or sent then.
    ///
    /// # Panics
    ///
    /// Outside a `tokio::task::LocalSet`, with slither's own message, as
    /// [`EndpointBuilder::build`](crate::shell::EndpointBuilder::build)
    /// does; and if seeding from OS entropy fails.
    pub fn listen(self, open_for: Duration) -> Result<Listening<F>, SetupError>
    where
        F: 'static,
        J: 'static,
        W: 'static,
    {
        let setup = self.setup(open_for, Role::Responder)?;
        let CoreBox(core) =
            <J::Provider as Fits<F, J::Suite>>::responder(setup.identity, setup.start);
        let (shared, wake) = spawn::<F, W>(core, setup.wire, KeyCheckSlot::Plain);
        Ok(Listening {
            shared,
            wake,
            stopped: false,
        })
    }

    /// Dial the responder at `to`, within `within`, accepting whatever
    /// static key the responder claims (FX-8).
    ///
    /// The dial's deadline is `within` from now, at most 120 s (FX-11(3));
    /// a zero `within` ends the dial at once with
    /// [`DialError::NoAnswer`]. The returned [`Dialling`] resolves to the
    /// [`Connection`] once the responder is proven and the session confirmed,
    /// or to a [`DialError`].
    ///
    /// With no key check, the responder's static key is the intended
    /// peer's only after the session identifiers have been compared out of
    /// band on both sides (FX-9(9)); prefer [`dial_checked`](Self::dial_checked)
    /// when a hash of the responder's key travels with the secret. An
    /// application that keeps the secret across a restart marks it used,
    /// durably, before calling `dial`, and clears the mark only on
    /// [`DialError::NoAnswer`] (FX-9(8)).
    ///
    /// # Errors
    ///
    /// As [`listen`](Self::listen), with `within` in place of `open_for`,
    /// and [`SetupError::DeadTimeoutTooShort`] for a configuration whose
    /// dead timeout is below 6 000 ms.
    ///
    /// # Panics
    ///
    /// As [`listen`](Self::listen).
    pub fn dial(self, to: SocketAddr, within: Duration) -> Result<Dialling<F>, SetupError>
    where
        F: 'static,
        J: 'static,
        W: 'static,
    {
        self.start_dial(to, within, None)
    }

    /// Dial the responder at `to`, within `within`, and check the static
    /// key it claims before message 3 is sent (FX-8(6)).
    ///
    /// `check` is called on the driver task with the claimed key when
    /// message 2 is read, before message 3 is written; `false` refuses it
    /// and the dial ends with [`DialError::Refused`], nothing more sent. It
    /// is called once per message 2 read: usually once, but a local failure
    /// while writing message 3 starts a fresh attempt (FX-8(16)), whose
    /// claimed key is checked again before its message 3. To count as a
    /// key check, it compares at least 128 bits of a cryptographic hash
    /// (such as SHA-256 or BLAKE2b) of the key's encoding, `key.as_ref()`,
    /// with a value obtained out of band (FX-8(6)); then the responder's key
    /// is the intended peer's without a comparison of session identifiers
    /// (FX-9(7)).
    ///
    /// `check` must answer promptly and must not wait on a person: message 3
    /// has to reach the responder within its half-open time (FX-8(6)). It is
    /// the last point before message 3 is sent, so an application that keeps
    /// the secret across a restart marks it used, durably, inside `check`
    /// before returning `true` (FX-9(8)).
    ///
    /// That mark is a precaution against a crash, not the outcome: `true`
    /// does not mean message 3 was sent. The deadline can pass before it is,
    /// or writing it can fail locally and no later attempt reach it; the
    /// dial then ends without a message 3, whatever `check` answered: with
    /// [`DialError::NoAnswer`], or with [`DialError::Refused`] if `check`
    /// refuses a later attempt's key (FX-8(11), FX-8(16)). So, once the dial
    /// reports an outcome, the outcome decides: clear the mark when
    /// [`DialError::secret_spent`] is `false`, and keep it when it is `true`
    /// or when the dial ended with a connection. Keep it too when no outcome
    /// was reported (a crash, a dropped [`Dialling`]): the dial may have
    /// sent message 3 (FX-9(8)). Consult the mark before a dial starts, never
    /// inside `check`: `check` may run again in the same dial, for a fresh
    /// attempt, after the mark was made.
    ///
    /// `check` is dropped, with everything it captured, once message 3 has
    /// been sent or the dial has ended, and before the returned
    /// [`Dialling`] resolves. After [`Dialling::cancel`] or a dropped
    /// `Dialling`, it is dropped when the endpoint's task stops.
    ///
    /// # Errors
    ///
    /// As [`dial`](Self::dial).
    ///
    /// # Panics
    ///
    /// As [`listen`](Self::listen).
    pub fn dial_checked(
        self,
        to: SocketAddr,
        within: Duration,
        check: impl FnMut(&F::RemoteStatic) -> bool + 'static,
    ) -> Result<Dialling<F>, SetupError>
    where
        F: 'static,
        J: 'static,
        W: 'static,
    {
        let check: KeyCheck<F> = Box::new(check);
        self.start_dial(to, within, Some(check))
    }

    fn start_dial(
        self,
        to: SocketAddr,
        within: Duration,
        check: Option<KeyCheck<F>>,
    ) -> Result<Dialling<F>, SetupError>
    where
        F: 'static,
        J: 'static,
        W: 'static,
    {
        let setup = self.setup(within, Role::Initiator)?;
        let CoreBox(core) =
            <J::Provider as Fits<F, J::Suite>>::initiator(setup.identity, setup.start, to);
        let check = match check {
            Some(check) => KeyCheckSlot::Armed(check),
            None => KeyCheckSlot::Plain,
        };
        let (shared, wake) = spawn::<F, W>(core, setup.wire, check);
        Ok(Dialling {
            shared,
            wake,
            stopped: false,
        })
    }

    /// Check everything, in this order: the identity, the wire and the
    /// secret are present; the context (FX-2(3)); the window (FX-11(3));
    /// and, for a dial, the dead timeout (FX-8(13)). Only then is the seed
    /// drawn.
    fn setup(self, window: Duration, role: Role) -> Result<Setup<J, W>, SetupError> {
        let Some(identity) = self.identity else {
            return Err(SetupError::MissingIdentity);
        };
        let Some(wire) = self.wire else {
            return Err(SetupError::MissingWire);
        };
        let Some(secret) = self.secret else {
            return Err(SetupError::MissingSecret);
        };
        let context = match FxContext::new(self.context.as_deref().unwrap_or_default(), &secret) {
            Ok(context) => context,
            Err(ContextError::Empty) => return Err(SetupError::EmptyContext),
            Err(ContextError::TooLong) => return Err(SetupError::ContextTooLong),
            Err(ContextError::ContainsSecret) => return Err(SetupError::ContextContainsSecret),
        };
        if window > Duration::from_secs(fx::FX_WINDOW_MAX_S) {
            return Err(SetupError::WindowTooLong);
        }
        if role == Role::Initiator
            && self.config.timing_profile().dead_timeout()
                < Duration::from_millis(fx::FX_CONFIRM_WAIT_MS)
        {
            return Err(SetupError::DeadTimeoutTooShort);
        }
        let seed = self.rng_seed.unwrap_or_else(|| {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("OS entropy for the first-contact endpoint's RNG");
            seed
        });
        Ok(Setup {
            identity,
            wire,
            start: Start {
                now: now(),
                secret,
                context,
                window,
                config: self.config,
                seed,
            },
        })
    }
}

impl<F, J, W> fmt::Debug for FirstContact<F, J, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstContact")
            .field("identity", &self.identity.is_some())
            .field("wire", &self.wire.is_some())
            .field("secret", &self.secret.is_some())
            .field("context", &self.context.as_ref().map(Vec::len))
            .field("seeded", &self.rng_seed.is_some())
            .finish_non_exhaustive()
    }
}

/// Why [`FirstContact::listen`], [`FirstContact::dial`] or
/// [`FirstContact::dial_checked`] refused to start. Nothing was spawned or
/// sent. The builder was consumed: its wire and its identity were dropped
/// (a socket is closed and its port released), and the secret given to it
/// has been erased.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    /// No [`identity`](FirstContact::identity) was given.
    MissingIdentity,
    /// No [`wire`](FirstContact::wire) was given.
    MissingWire,
    /// No [`secret`](FirstContact::secret) was given.
    MissingSecret,
    /// The context is missing or empty (FX-2(3)).
    EmptyContext,
    /// The context is longer than 255 bytes (FX-2(3)).
    ContextTooLong,
    /// The context contains the secret's 32 bytes as a contiguous run
    /// (FX-2(3)): the context may travel where the secret must not.
    ContextContainsSecret,
    /// The window or the dial would last longer than 120 s (FX-11(3)).
    WindowTooLong,
    /// Dial only: the configuration's dead timeout is below 6 000 ms, the
    /// time the initiator waits for its confirmation to be acknowledged
    /// (FX-8(13)). The bound is this implementation's own: the connection
    /// must outlive that wait. Raise it with the configuration's timing
    /// profile.
    DeadTimeoutTooShort,
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SetupError::MissingIdentity => "first contact needs an identity",
            SetupError::MissingWire => "first contact needs a wire",
            SetupError::MissingSecret => "first contact needs a secret",
            SetupError::EmptyContext => "the first-contact context is missing or empty",
            SetupError::ContextTooLong => "the first-contact context is longer than 255 bytes",
            SetupError::ContextContainsSecret => "the first-contact context contains the secret",
            SetupError::WindowTooLong => "a first-contact window or dial lasts at most 120 s",
            SetupError::DeadTimeoutTooShort => {
                "a first-contact dial needs a dead timeout of at least 6 000 ms"
            }
        })
    }
}

impl std::error::Error for SetupError {}

/// How a responder's window ended without a connection (FX-7(14)).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenError {
    /// "expired": the window ended with nothing spent: its deadline passed
    /// (FX-7(10)), or the endpoint's task stopped abnormally (its
    /// `LocalSet` dropped) before message 4 was sent. No holder of the
    /// secret completed message 3; the secret must still not be given to
    /// another window (FX-9(8)). To try again, open a new window with a new
    /// secret and carry it to the initiator again.
    Expired,
    /// "unconfirmed": message 4 was sent and no confirmation came within
    /// 4 000 ms (FX-7(9)), or the endpoint's task stopped abnormally while
    /// waiting for it. Your static key reached a holder of the secret that
    /// did not confirm the session: report this distinctly from
    /// [`Expired`](Self::Expired). The window is spent; to try again, open a
    /// new window with a new secret.
    Unconfirmed,
}

impl ListenError {
    /// Whether the window was spent: `true` for
    /// [`Unconfirmed`](Self::Unconfirmed), `false` for
    /// [`Expired`](Self::Expired) (FX-7(14)).
    ///
    /// A spent window is one in which a holder of the secret completed
    /// message 3 and message 4 was sent: your static key reached that
    /// party, and the session was not confirmed. Whatever this answers, the
    /// secret is never given to another window, a window reopened after a
    /// restart included (FX-9(8)): to try again, open a new window with a
    /// new secret.
    #[must_use]
    pub fn window_spent(&self) -> bool {
        matches!(self, ListenError::Unconfirmed)
    }
}

impl fmt::Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ListenError::Expired => "the first-contact window expired with nothing spent",
            ListenError::Unconfirmed => {
                "the first-contact window was spent and the initiator never confirmed"
            }
        })
    }
}

impl std::error::Error for ListenError {}

/// How an initiator's dial ended without a connection (FX-8(12)).
///
/// [`secret_spent`](Self::secret_spent) says whether the secret may be used
/// again.
///
/// The enum and its variants with a field are `#[non_exhaustive]`: match a
/// variant with `..` after the field, as in `DialError::NoAnswer { local, .. }`,
/// and keep a wildcard arm; [`secret_spent`](Self::secret_spent) answers
/// for an outcome the arm does not name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialError {
    /// "no answer": the dial ended before any message 3 was sent: its
    /// deadline passed, a failure used up its last attempt (a message 2
    /// that did not open, or a local failure), or it was cancelled then
    /// (FX-8(11), FX-8(15)). The secret is not spent.
    ///
    /// This holds whatever the key check of
    /// [`FirstContact::dial_checked`] answered: after a check that returned
    /// `true`, the deadline can pass before message 3 is sent, or writing
    /// message 3 can fail locally and no later attempt reach it (FX-8(11),
    /// FX-8(16)). Clear a mark made inside the check then.
    #[non_exhaustive]
    NoAnswer {
        /// Whether the failure that used up the last attempt was our own
        /// identity, key store or random generator (FX-8(16)), or the
        /// endpoint's task stopped abnormally before message 3 (see
        /// [`Dialling`]).
        local: bool,
    },
    /// "refused": the key check refused the responder's claimed static key
    /// (FX-8(6)). The secret is not spent. A refusal shows that a party
    /// other than the responder holds the secret, or that the value
    /// compared is wrong.
    Refused,
    /// "no proof": message 3 was sent and the responder was not proven: no
    /// valid message 4 within 2 000 ms, or a cancel after message 3
    /// (FX-8(9), FX-8(10), FX-8(15)). The secret is spent.
    #[non_exhaustive]
    NoProof {
        /// Whether our own identity or key store failed after message 3
        /// was sent (FX-8(16)), or the endpoint's task stopped abnormally
        /// then (see [`Dialling`]).
        local: bool,
    },
    /// "unconfirmed": message 4 was read and the session was not confirmed
    /// within 6 000 ms, or the dial was cancelled then (FX-8(13),
    /// FX-8(15)). The secret is spent.
    ///
    /// A cancel that comes after the dial established but before its
    /// [`Connection`] was collected also reports this: the connection is
    /// closed, and the secret is spent.
    #[non_exhaustive]
    Unconfirmed {
        /// Whether the endpoint itself ended the confirmation (FX-8(16)): in
        /// this version only when its task stopped abnormally (see
        /// [`Dialling`]); the connection reports no failure of its own.
        local: bool,
    },
}

impl DialError {
    /// Whether the secret is spent: `true` once message 3 may have been sent
    /// ([`NoProof`](Self::NoProof) and [`Unconfirmed`](Self::Unconfirmed)),
    /// `false` for [`NoAnswer`](Self::NoAnswer) and
    /// [`Refused`](Self::Refused) (FX-8(12)).
    ///
    /// A spent secret must never be used again, for any dial or window
    /// (FX-9(8)). After a dial that ended unspent, the application may dial
    /// again with the same secret, with a new endpoint, while the
    /// responder's window may still be open (FX-1(5), FX-8(12)).
    ///
    /// This answer is the outcome, and it decides over a mark the
    /// application made inside the key check of
    /// [`FirstContact::dial_checked`]: clear the mark when this is `false`,
    /// keep it when it is `true`. A dial that reported no outcome (a crash,
    /// a dropped [`Dialling`]) may have sent message 3: keep the mark then
    /// (FX-9(8)).
    #[must_use]
    pub fn secret_spent(&self) -> bool {
        // Every variant is named: one added later must be placed on a side
        // here before the crate compiles, never counted unspent by default.
        match self {
            DialError::NoAnswer { .. } | DialError::Refused => false,
            DialError::NoProof { .. } | DialError::Unconfirmed { .. } => true,
        }
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, local) = match self {
            DialError::NoAnswer { local } => ("no answer: no message 3 was sent", *local),
            DialError::Refused => ("refused: the key check refused the claimed key", false),
            DialError::NoProof { local } => (
                "no proof: message 3 was sent and the responder was not proven",
                *local,
            ),
            DialError::Unconfirmed { local } => {
                ("unconfirmed: the session was not confirmed in time", *local)
            }
        };
        f.write_str("the first-contact dial ended with ")?;
        f.write_str(what)?;
        if local {
            f.write_str(" (a local failure)")?;
        }
        Ok(())
    }
}

impl std::error::Error for DialError {}

/// The responder's mapping of an end report to what the application sees.
fn listen_error(report: EndReport) -> ListenError {
    match report.end {
        End::Responder(ResponderEnd::Unconfirmed) => ListenError::Unconfirmed,
        _ => ListenError::Expired,
    }
}

/// The initiator's mapping of an end report to what the application sees.
fn dial_error(report: EndReport) -> DialError {
    let local = report.local;
    match report.end {
        End::Initiator(InitiatorEnd::NoAnswer) => DialError::NoAnswer { local },
        End::Initiator(InitiatorEnd::Refused) => DialError::Refused,
        End::Initiator(InitiatorEnd::Unconfirmed) => DialError::Unconfirmed { local },
        // "no proof", and on the side that treats the secret as spent for
        // a report that names no initiator end.
        _ => DialError::NoProof { local },
    }
}

/// The responder's open window: a future that resolves to the
/// [`Connection`] (FX-7(8)) or to a [`ListenError`].
///
/// [`close`](Self::close) ends the window at once, silently (FX-7(11));
/// dropping the handle does the same. If the connection had already been
/// made and not collected, closing the window closes it.
///
/// The initiator's static key ([`Connection::remote_static`]) is proven
/// when this resolves: the initiator's first record opened under the
/// session (FX-9(1)). It is the intended peer's only after the session
/// identifiers ([`Connection::session_id`]) have been compared out of band
/// on both sides, or after you learned out of band that the intended
/// initiator reached a connection after a key check (FX-9(9)).
///
/// If the endpoint's task stops abnormally (its `LocalSet` dropped while
/// the window is open), the window ends and this resolves with
/// [`ListenError::Unconfirmed`] if message 4 had been sent, and with
/// [`ListenError::Expired`] otherwise.
///
/// `!Send`, like every handle of the shell.
pub struct Listening<F: SessionKeys> {
    shared: Shared<F>,
    wake: mpsc::UnboundedSender<()>,
    stopped: bool,
}

impl<F: SessionKeys> Listening<F> {
    /// Close the window: it ends at once and silently (FX-7(11)), whatever
    /// state it is in. A connection already made and not collected is
    /// closed.
    pub fn close(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let (_, previous) = stop_from_handle(&self.shared);
        let _ = self.wake.send(());
        drop(previous);
    }
}

impl<F: SessionKeys> Future for Listening<F> {
    type Output = Result<Connection<F>, ListenError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        poll_outcome(&self.shared, cx).map(|result| result.map_err(listen_error))
    }
}

impl<F: SessionKeys> Drop for Listening<F> {
    fn drop(&mut self) {
        self.stop();
    }
}

impl<F: SessionKeys> fmt::Debug for Listening<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listening").finish_non_exhaustive()
    }
}

/// The initiator's dial in progress: a future that resolves to the
/// [`Connection`] once the responder is proven and the session confirmed
/// (FX-8(13)), or to a [`DialError`].
///
/// [`cancel`](Self::cancel) ends the dial at once and silently and reports
/// the outcome the cancel produced (FX-8(15)); dropping the handle cancels
/// with nothing reported. A dial dropped after message 3 may have been sent
/// has spent its secret (FX-9(8)).
///
/// The responder's static key ([`Connection::remote_static`]) is proven
/// when this resolves (FX-9(1)). Without a key check
/// ([`FirstContact::dial_checked`]) it is the intended peer's only after
/// the session identifiers ([`Connection::session_id`]) have been compared
/// out of band on both sides (FX-9(9)).
///
/// If the endpoint's task stops abnormally (a panic in the `check` given to
/// [`FirstContact::dial_checked`], or its `LocalSet` dropped), the dial ends
/// as a cancel would end it, and this resolves with that outcome with
/// `local` set.
///
/// `!Send`, like every handle of the shell.
pub struct Dialling<F: SessionKeys> {
    shared: Shared<F>,
    wake: mpsc::UnboundedSender<()>,
    stopped: bool,
}

impl<F: SessionKeys> Dialling<F> {
    /// Cancel the dial: it ends at once and silently, with "no answer"
    /// before message 3, "no proof" after it and "unconfirmed" after
    /// message 4 (FX-8(15)). Returns that outcome;
    /// [`DialError::secret_spent`] tells whether the secret may be used
    /// again.
    ///
    /// On a dial that had already ended without a connection, returns the
    /// outcome it ended with, whether or not this future had already
    /// resolved with it. On one that had already established, returns
    /// [`DialError::Unconfirmed`] (the secret is spent): a [`Connection`]
    /// not yet collected is closed, and one this future already resolved
    /// with is left as it is.
    #[must_use = "the error says whether the secret is spent"]
    pub fn cancel(mut self) -> DialError {
        self.stopped = true;
        let (report, previous) = stop_from_handle(&self.shared);
        let _ = self.wake.send(());
        match (report, previous) {
            (Some(report), previous) => {
                drop(previous);
                dial_error(report)
            }
            (None, Outcome::Done(Err(report)) | Outcome::Collected(Some(report))) => {
                dial_error(report)
            }
            (None, Outcome::Done(Ok(connection))) => {
                drop(connection);
                DialError::Unconfirmed { local: false }
            }
            (None, Outcome::Collected(None)) => DialError::Unconfirmed { local: false },
            // Unreachable in practice: the handle's state could not be read.
            // Answered on the side that treats the secret as spent.
            (None, Outcome::Waiting | Outcome::Taken) => DialError::NoProof { local: false },
        }
    }
}

impl<F: SessionKeys> Future for Dialling<F> {
    type Output = Result<Connection<F>, DialError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        poll_outcome(&self.shared, cx).map(|result| result.map_err(dial_error))
    }
}

impl<F: SessionKeys> Drop for Dialling<F> {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let (_, previous) = stop_from_handle(&self.shared);
        let _ = self.wake.send(());
        drop(previous);
    }
}

impl<F: SessionKeys> fmt::Debug for Dialling<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialling").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod key_check_tests;

#[cfg(test)]
mod outcome_tests;
