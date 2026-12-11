//! A KEM dial's attempt session in the connection core (slice S6; ruling
//! 297 items 1 to 3, ruling 300).
//!
//! The connection a KEM `connect()` returns holds, between message 2 and
//! the acknowledgement, the **current attempt's** session:
//!
//! - its install pins §7.4's death clock exactly as a classical install
//!   does, but emits **no** `Established` (ruling 297 RD1: the dial
//!   resolves at the acknowledgement, not at message 2), and seals the one
//!   bare PING the initiator owes (ruling 300: a `PING` frame alone, sealed
//!   quiet, ack-eliciting). It is sealed through §13.4's probe path, and the
//!   probe timeout resends it: while the attempt awaits establishment the
//!   timer's base interval is `CONFIRM_RESEND_MS` instead of the no-sample
//!   1 024 ms, so the confirmation goes at 0, 250, 750, 1 750 and 3 750 ms
//!   after install, then every 2 s (docs/spec/05-handshake-kem.md HK-4). No
//!   new timer exists, and establishment clears the backoff those resends
//!   built, so the ordinary probe timeout takes over from a clean start;
//! - the first record that opens under the attempt's keys, whatever it
//!   carries, is the acknowledgement: `Established` is emitted then, and
//!   the attempt's index is latched for the endpoint
//!   ([`take_kem_acknowledged`](Connection::take_kem_acknowledged));
//! - with nothing received, the session ends **silently** at its death
//!   clock (install + `D_eff`): no `Closed`, no `Retired`, so the dial
//!   stays pending at the endpoint until its next retry or its end;
//! - the endpoint's abandon signal drops the session the same silent way
//!   (ruling 297 RD3: "neither a CLOSE nor a further probe");
//! - a **loud** death of an unacknowledged attempt (a seal failure, §7.9)
//!   is treated as the silent one: the core is rebuilt, its `Closed` and
//!   `Retired` are discarded, and the dial stays pending. Ruling 297 item 1
//!   lists exactly four ways a dial ends, and an attempt session's death is
//!   none of them.
//!
//! Dropping a session here rebuilds the core from the dial's `ConnSeed`
//! (keeping its RNG), so the attempt's recovery state, timers, queued
//! outputs and windows all go with it and the next attempt installs into a
//! fresh core.
//!
//! The dispatch into this file reads the connection's **state**
//! (`kem_dial`), not the suite's family, so a KEM-suite connection built by
//! hand through `connecting()` keeps the classical install.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::session::Session;
use super::timers::TimerKind;
use super::{ConnEvent, ConnOutput, Connection};
use crate::constants::kem::CONFIRM_RESEND_MS;
use crate::core::{ConnSeed, Install};
use crate::packet::SessionKeys;

/// A KEM dial's connection-side state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KemDialConn {
    /// The seed the dial's core was built from, to rebuild it when an
    /// attempt's session is dropped.
    seed: ConnSeed,
    /// The installed attempt's index while it is unacknowledged.
    awaiting_ack: Option<u32>,
    /// Set once the dial resolved; nothing here acts after it.
    resolved: bool,
    /// The acknowledged attempt's index, until the endpoint takes it.
    ack_signal: Option<u32>,
}

impl<C: SessionKeys> Connection<C> {
    /// The connection a KEM `connect()` returns: as
    /// [`connecting`](Self::connecting), marked as a KEM dial.
    pub(crate) fn connecting_kem(seed: ConnSeed) -> Self {
        let mut conn = Self::connecting(seed);
        conn.kem_dial = Some(KemDialConn {
            seed,
            awaiting_ack: None,
            resolved: false,
            ack_signal: None,
        });
        conn
    }

    /// Whether an installed KEM attempt awaits its acknowledgement.
    pub(super) fn kem_awaits_ack(&self) -> bool {
        self.kem_dial
            .as_ref()
            .is_some_and(|dial| dial.awaiting_ack.is_some())
    }

    /// The probe timeout's base interval while an installed attempt awaits
    /// establishment: `CONFIRM_RESEND_MS`, in place of the estimator's
    /// interval, so the confirmation is resent on HK-4's schedule
    /// (docs/spec/05-handshake-kem.md). `None` otherwise: the ordinary probe
    /// timeout.
    pub(super) fn kem_confirm_resend_base(&self) -> Option<Duration> {
        self.kem_awaits_ack()
            .then_some(Duration::from_millis(CONFIRM_RESEND_MS))
    }

    /// `handle_endpoint_event`'s KEM arm: install the attempt's session
    /// without resolving the dial, and seal the one bare PING.
    ///
    /// Only a dial's own attempt reaches here (`Role::Initiator`). A
    /// confirmed inbound session that completes the dial (ruling 294's RD6
    /// on §6.6's internal route, slice S7) is not an `Install`: the
    /// endpoint builds it as a born connection and hands it out under the
    /// dial's id, because only the endpoint holds the confirming record
    /// that connection's window must mark.
    pub(super) fn install_kem_attempt(&mut self, now: Instant, ev: Install<C>) {
        debug_assert!(
            ev.role == crate::core::Role::Initiator,
            "an Install into a KEM dial's connection is one of its own attempts"
        );
        let Some(dial) = self.kem_dial else {
            return;
        };
        if dial.resolved || !self.lifecycle.is_live() {
            return;
        }
        if self.installed {
            // A new attempt's message 2 implies the old attempt was
            // abandoned (RD3), whatever order the abandon signal and this
            // install were delivered in.
            self.reset_kem_core();
        }
        let our_index = ev.session.our_index;
        self.installed = true;
        self.role = Some(ev.role);
        self.streams.set_role(ev.role);
        self.session = Some(Session::install(now, ev.session));
        // No amplification arming: a dialled anchor starts validated
        // (`anchor_from_msg1` is `false` on this path).
        self.sync_liveness_timer();
        if let Some(dial) = self.kem_dial.as_mut() {
            dial.awaiting_ack = Some(our_index);
        }
        // Ruling 300: the one bare PING, sealed quiet and ack-eliciting,
        // through §13.4's probe path, so no one-shot flag outlives this
        // call.
        self.pump_inner(now, true);
        self.kem_unacknowledged_death();
    }

    /// `handle_datagram`'s KEM arm: the classical body runs unchanged, and
    /// the first record that opened under the attempt's keys resolves the
    /// dial.
    pub(super) fn handle_datagram_kem(&mut self, now: Instant, src: SocketAddr, datagram: &[u8]) {
        let before = self.outputs.len();
        let dial = self.kem_dial.take();
        self.handle_datagram(now, src, datagram);
        self.kem_dial = dial;
        // The classical body armed the ordinary probe timeout; an attempt
        // still awaiting establishment re-arms it on the resend base below.
        // §7.2: a counter is marked only after the AEAD opened and the
        // window admitted it, so "the window holds a counter" is "a record
        // opened under these keys". A Liveness flag is not: a marking send
        // in the same call clears it.
        let opened = self
            .session
            .as_ref()
            .is_some_and(|session| session.replay().greatest().is_some());
        if !opened {
            self.sync_recovery_timers();
            self.kem_unacknowledged_death();
            return;
        }
        let Some(dial) = self.kem_dial.as_mut() else {
            return;
        };
        let Some(our_index) = dial.awaiting_ack.take() else {
            return;
        };
        dial.resolved = true;
        dial.ack_signal = Some(our_index);
        // The confirmation resends' backoff ends with them: from here the
        // ordinary probe timeout runs, from `pto_count = 0`
        // (docs/spec/12-recovery.md RC-6).
        self.recovery.reset_pto_backoff();
        self.sync_recovery_timers();
        // The resolution first, then what the record itself produced.
        let at = before.min(self.outputs.len());
        self.outputs
            .insert(at, ConnOutput::Event(ConnEvent::Established));
    }

    /// `handle_timeout`'s KEM arm: an unacknowledged attempt whose death
    /// clock is due ends silently; otherwise the classical body runs.
    pub(super) fn handle_timeout_kem(&mut self, now: Instant) {
        if self
            .timers
            .get(TimerKind::Liveness)
            .is_some_and(|due| due <= now)
        {
            self.reset_kem_core();
            return;
        }
        let dial = self.kem_dial.take();
        self.handle_timeout(now);
        self.kem_dial = dial;
        // A `Pto` firing above sent the next confirmation; the classical
        // body re-armed the ordinary probe timeout, and the attempt re-arms
        // it on the resend base.
        self.sync_recovery_timers();
        self.kem_unacknowledged_death();
    }

    /// The endpoint's abandon signal for the attempt whose index is
    /// `our_index`: drops that attempt's session silently. A no-op if the
    /// dial resolved, or if another attempt (or none) is installed.
    pub(crate) fn abandon_kem_attempt(&mut self, our_index: u32) {
        let Some(dial) = self.kem_dial else {
            return;
        };
        if dial.resolved {
            return;
        }
        let installed = self
            .session
            .as_ref()
            .map(|session| session.established().our_index);
        if installed == Some(our_index) {
            self.reset_kem_core();
        }
    }

    /// The acknowledged attempt's index, once (slice S10's driver forwards
    /// it to `Endpoint::kem_acknowledged`; the tests do it by hand).
    ///
    /// The connection has already emitted `Established` when this returns
    /// `Some`, so the driver must forward it **before its next mutating
    /// call on the endpoint**: an endpoint retry that runs in between
    /// abandons the attempt the connection just resolved on, and the two
    /// cores then disagree for good. For a like reason the driver delivers
    /// a queued `KemDialSignal::Abandon` before **any** further mutating
    /// call on that connection, `handle_timeout` included, and not only
    /// before its next datagram (in practice: drain
    /// `Endpoint::take_kem_dial_signal` right after every endpoint call). A
    /// timer served first would seal a PTO probe on the abandoned session,
    /// and ruling 297 RD3 sends nothing more on one, "because any sealed
    /// record sent on it could still confirm it at the responder".
    pub(crate) fn take_kem_acknowledged(&mut self) -> Option<u32> {
        self.kem_dial
            .as_mut()
            .and_then(|dial| dial.ack_signal.take())
    }

    /// An unacknowledged attempt whose core died loudly in this call (its
    /// session dropped, `Closed` and `Retired` queued) is rebuilt silently,
    /// exactly as at its death clock: the dial stays pending.
    fn kem_unacknowledged_death(&mut self) {
        if self.kem_dial.is_some_and(|dial| !dial.resolved) && self.lifecycle.is_dead() {
            self.reset_kem_core();
        }
    }

    /// Rebuild the core from the dial's seed, keeping its RNG: every trace
    /// of the dropped session (recovery, timers, queued outputs) goes, and
    /// nothing is emitted.
    fn reset_kem_core(&mut self) {
        let Some(dial) = self.kem_dial else {
            return;
        };
        let rng = ::core::mem::replace(&mut self.rng, ChaCha20Rng::from_seed([0u8; 32]));
        *self = Self::connecting(dial.seed);
        self.rng = rng;
        self.kem_dial = Some(KemDialConn {
            seed: dial.seed,
            awaiting_ack: None,
            resolved: false,
            ack_signal: None,
        });
    }
}
