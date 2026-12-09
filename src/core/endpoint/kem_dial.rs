//! The KEM initiator dial (slice S6; rulings 289, 294, 297, 299, 300).
//!
//! Every function here is a **new function** beside the classical dial in
//! `mod.rs`, reached by a dispatch on the family at the entry of the
//! classical function (`build_attempt`, `drop_pending`) or from the KEM
//! datagram gate's `RESP_FRAG` arm. `mint_pending` still refuses a KEM
//! dial (three tests in `tests_family_seam.rs` pin the refusal), so
//! [`mint_kem_pending`](Endpoint::mint_kem_pending) is reached only from
//! the crate's tests. Nothing in this file runs on a DH suite, and the
//! classical schedule (`RETRANSMIT_BASE`, `HANDSHAKE_GIVEUP`), completion
//! and teardown are untouched.
//!
//! What differs from the classical dial, by ruling:
//!
//! - **Schedule** (ruling 297 item 3): seven fresh whole-message attempts
//!   at 0, 1, 3, 7, 15, 31 and 63 s, each interval plus §5.5's jitter, the
//!   seventh interval 64 s; the give-up is armed when the seventh attempt
//!   is built, at that attempt's retry instant, so ruling 76's existing
//!   order (expiry before retransmit) ends the dial there with no eighth
//!   attempt (ruling 297: "the give-up therefore wins and no eighth
//!   attempt is sent").
//! - **Message 1** goes out as `INIT_FRAG`s (ruling 289), every byte past
//!   the header fresh at every attempt (ruling 289, *Retransmission*: "a
//!   brand-new message 1 ... as a whole new set of fragments"; ruling 297
//!   RD3).
//! - **Message 2** is reassembled from `RESP_FRAG`s in a per-attempt table
//!   ([`RespFragTable`]); the first complete one spends the attempt
//!   (ruling 299 item 2).
//! - **Install at message 2 does not end the dial** (ruling 297 item 1,
//!   RD1): the pending, its deadlines, its PENDING static row and its guard
//!   pin all stay; the attempt's session is installed in the dial's
//!   connection, which owes one bare PING (ruling 300). The dial resolves
//!   when the connection reports that a record opened under the attempt's
//!   keys ([`kem_acknowledged`](Endpoint::kem_acknowledged)).
//! - **A retry abandons the previous attempt completely** (ruling 297 RD3;
//!   **provisional**: the ruling records that RD3 was not put as a rule of
//!   its own): its index route, its session route, its partials, and its
//!   session in the connection, with nothing sent.
//!
//! The two signals between the cores are crate-private **pull queues**, not
//! new `EndpointOutput` / `ToEndpoint` variants, as slice S5's outcome
//! queue is: the endpoint queues [`KemDialSignal::Abandon`], the
//! connection latches its acknowledgement. Slice S10's shell drains both.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand_core::Rng;

use crate::constants;
use crate::core::{
    Connection, ConnectionId, Deadline, Disposition, EndpointOutput, EstablishedSession, Install,
    Role, Transmit,
};
use crate::error::ConnectError;
use crate::identity::{Identity, PskOf, PublicKeyOf};
use crate::packet::fragment::{RespFragHeader, frame_init_frags};
use crate::packet::{Channel, Handshake, HandshakeSteps, Mac1Key};

use super::resp_frag_table::RespFragTable;
use super::tables::{StaticEntry, StaticState};
use super::{Endpoint, Pending, guard};

/// What the endpoint asks of a dial's connection, outside `poll_output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KemDialSignal {
    /// Drop the attempt's session, if one is installed, sending nothing
    /// (ruling 297 RD3: "neither a CLOSE nor a further probe"). Queued at
    /// every retry, the give-up and a cancel of a KEM dial whose attempt
    /// had installed a session; `our_index` names that attempt, so a
    /// signal delivered after the next attempt's install drops nothing.
    Abandon {
        /// The dial's connection.
        conn: ConnectionId,
        /// The abandoned attempt's index.
        our_index: u32,
    },
}

/// A KEM dial's state beside its classical [`Pending`] record.
pub(crate) struct KemDial {
    /// Attempts built so far (0 before the first; at most
    /// `DIAL_ATTEMPTS`). Counted when the interval is armed, so a locally
    /// failed attempt still advances the schedule.
    attempts: usize,
    /// The current attempt's session route, once its message 2 completed.
    installed_index: Option<u32>,
    /// The current attempt's message-2 partials.
    table: RespFragTable,
}

/// The KEM dials and the signal queue (KEM endpoints only; empty on a DH
/// endpoint).
pub(crate) struct KemDials {
    dials: BTreeMap<ConnectionId, KemDial>,
    signals: VecDeque<KemDialSignal>,
}

impl KemDials {
    pub(crate) fn new() -> Self {
        Self {
            dials: BTreeMap::new(),
            signals: VecDeque::new(),
        }
    }
}

impl<I: Identity> Endpoint<I> {
    /// `mint_pending`'s KEM arm: the classical mint with ruling 297's
    /// give-up shape. 0 DH, 0 KEM operations; `AlreadyConnected` from the
    /// same one map (ruling 297 RD2: "a dial is in flight until it ends
    /// under item 1").
    pub(crate) fn mint_kem_pending(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        remote_static: PublicKeyOf<I>,
        psk: PskOf<I>,
    ) -> Result<(ConnectionId, Connection<I::Suite>), ConnectError> {
        let key = remote_static.as_ref().to_vec();
        if self.statics.get(&key).is_some() {
            return Err(ConnectError::AlreadyConnected);
        }

        let conn = self.next_connection_id();
        let sub_seed = self.mint_conn_seed();
        let peer_mac1 = Mac1Key::derive(&key);

        let mut pending = Pending {
            conn,
            remote,
            remote_static,
            remote_static_bytes: key.clone(),
            peer_mac1,
            psk,
            sender_index: None,
            state: None,
            next_retransmit: Deadline::at(now),
            // Armed when the seventh attempt is built, at the instant an
            // eighth would fire. `Unreachable` keeps it logically armed and
            // unannounced until then.
            give_up_at: Deadline::Unreachable,
            attempt_spent: false,
            attempted: false,
            guard_pinned: false,
        };
        self.statics.insert(
            key.clone(),
            StaticEntry {
                conn,
                state: StaticState::Pending,
                dialled: Some(remote),
                replacement_basis: None,
                guard_exempt: false,
            },
        );
        pending.guard_pinned = self.guard.pin(&key, guard::PinKind::KeyHolder);
        self.pendings.insert(conn, pending);
        self.kem_dials.dials.insert(
            conn,
            KemDial {
                attempts: 0,
                installed_index: None,
                table: RespFragTable::new(<I::Suite as Channel>::MSG2_LEN),
            },
        );

        Ok((conn, Connection::connecting_kem(sub_seed)))
    }

    /// Ruling 297 item 3's interval after attempt `k` (0-based), plus
    /// §5.5's jitter drawn exactly as `draw_retransmit_delay` draws it (one
    /// `next_u32`, before the index), so a KEM attempt reads the RNG in the
    /// classical order.
    fn draw_kem_retransmit_delay(&mut self, k: usize) -> Option<Duration> {
        let draw = u128::from(self.rng.next_u32());
        let span = constants::RETRANSMIT_JITTER_MAX.as_nanos().checked_add(1)?;
        let jitter = u64::try_from(draw % span).ok()?;
        let nominal = constants::kem::DIAL_INTERVALS_MS.get(k)?;
        Duration::from_millis(*nominal).checked_add(Duration::from_nanos(jitter))
    }

    /// `build_attempt`'s KEM arm: abandon the previous attempt, arm the
    /// next interval (and, at the seventh attempt, the give-up), and send a
    /// completely fresh message 1 as `INIT_FRAG`s.
    pub(super) fn build_kem_attempt(&mut self, now: Instant, pending: &mut Pending<I>) {
        let conn = pending.conn;
        // RD3: the previous attempt goes whole, whether or not its message
        // 2 arrived.
        if let Some(previous) = pending.sender_index.take() {
            self.indices.remove_pending(previous);
        }
        let Some(dial) = self.kem_dials.dials.get_mut(&conn) else {
            debug_assert!(false, "a KEM pending always has its dial state");
            return;
        };
        dial.table.clear();
        let installed = dial.installed_index.take();
        let k = dial.attempts;
        dial.attempts += 1;
        if let Some(index) = installed {
            self.indices.remove_session(index);
            self.kem_dials.signals.push_back(KemDialSignal::Abandon {
                conn,
                our_index: index,
            });
        }
        pending.state = None;
        pending.attempt_spent = false;
        if k >= constants::kem::DIAL_ATTEMPTS {
            // Unreachable under ruling 76's order: the give-up armed at the
            // seventh attempt fires first at the same instant. Sends nothing.
            pending.next_retransmit = Deadline::Unreachable;
            return;
        }
        pending.next_retransmit = match self.draw_kem_retransmit_delay(k) {
            Some(delay) => Deadline::after(now, delay),
            None => Deadline::Unreachable,
        };
        if k + 1 == constants::kem::DIAL_ATTEMPTS {
            // The dial ends where the eighth attempt would fire (ruling
            // 297: "the dial ends on its bound only at an instant where a
            // retry would otherwise fire").
            pending.give_up_at = pending.next_retransmit;
        }

        let sender_index = self.indices.mint(&mut self.rng);
        let timestamp = self.draw_timestamp();

        let (provider, our_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "connect",
                    stage = "Identity::open",
                    conn = ?conn,
                    %error,
                    "the identity provider failed to open"
                );
                return;
            }
        };
        let state = <I::Suite as HandshakeSteps<I::Provider>>::initiator(
            provider,
            constants::PROLOGUE,
            pending.remote_static.clone(),
        );
        let (msg1, sent) = match <I::Suite as HandshakeSteps<I::Provider>>::write_msg1(
            state,
            our_key,
            &pending.psk,
            &timestamp.encode(),
        ) {
            Ok(written) => written,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "connect",
                    // Not the classical label, which
                    // `no_trace_label_names_the_step_trait`
                    // (tests_family_seam.rs) pins to its one site in
                    // `build_attempt`.
                    stage = "kem write_msg1",
                    conn = ?conn,
                    %error,
                    "msg1 would not write on our static"
                );
                return;
            }
        };
        let Some(frags) = frame_init_frags::<I::Suite>(sender_index, &msg1, &pending.peer_mac1)
        else {
            debug_assert!(false, "hiss's message 1 has the suite's length");
            return;
        };

        pending.attempted = true;
        self.indices.insert_pending(sender_index, conn);
        pending.sender_index = Some(sender_index);
        pending.state = Some(Box::new(sent));
        for data in frags {
            self.emit(EndpointOutput::Transmit(Transmit {
                to: pending.remote,
                data,
            }));
        }
    }

    /// `drop_pending`'s KEM arm: the classical release, plus the attempt's
    /// session route, its partials, and an abandon signal for its session.
    /// Shared by the give-up and the `Retired` arm, which before the
    /// acknowledgement is a cancel (ruling 50): an unacknowledged attempt's
    /// own death is silent and emits no `Retired`.
    pub(super) fn drop_kem_pending(
        &mut self,
        now: Instant,
        conn: ConnectionId,
    ) -> Option<Pending<I>> {
        let pending = self.pendings.remove(&conn)?;
        if let Some(index) = pending.sender_index {
            self.indices.remove_pending(index);
        }
        if let Some(dial) = self.kem_dials.dials.remove(&conn)
            && let Some(index) = dial.installed_index
        {
            self.indices.remove_session(index);
            self.kem_dials.signals.push_back(KemDialSignal::Abandon {
                conn,
                our_index: index,
            });
        }
        let exempt = self
            .statics
            .remove(&pending.remote_static_bytes)
            .is_some_and(|entry| entry.guard_exempt);
        if exempt {
            self.extend_guard_exemption(now, &pending.remote_static_bytes);
        }
        if pending.guard_pinned {
            self.guard
                .unpin(&pending.remote_static_bytes, guard::PinKind::KeyHolder, now);
        }
        Some(pending)
    }

    /// `handle_kem_datagram`'s `RESP_FRAG` arm (ruling 289, *Reassembly at
    /// the initiator*; ruling 299 items 1 and 2). Considered only when its
    /// `receiver_index` names the current, unspent attempt of a live
    /// pending dial; mac1 is verified under **our** static before any
    /// buffer is touched; a partial spends nothing; the first complete
    /// message 2 spends the attempt before the cryptography runs.
    pub(super) fn kem_resp_frag(
        &mut self,
        now: Instant,
        header: RespFragHeader,
        chunk: &[u8],
        preimage: &[u8],
        mac1: &[u8],
    ) -> Disposition {
        let receiver_index = header.receiver_index;
        let Some(conn) = self.indices.pending(receiver_index) else {
            return Disposition::Done;
        };
        match self.pendings.get(&conn) {
            Some(pending)
                if !pending.attempt_spent && pending.sender_index == Some(receiver_index) => {}
            _ => return Disposition::Done,
        }
        if !self.our_mac1.verify(preimage, mac1) {
            return Disposition::Done;
        }
        let Some(dial) = self.kem_dials.dials.get_mut(&conn) else {
            return Disposition::Done;
        };
        let Some(msg2) = dial.table.accept(
            now,
            receiver_index,
            header.sender_index,
            header.frag_index,
            chunk,
        ) else {
            return Disposition::Done;
        };
        // Ruling 299 item 2: partials still held for the attempt are
        // discarded when the attempt completes.
        dial.table.clear();
        self.complete_kem_initiation(conn, receiver_index, header.sender_index, &msg2);
        Disposition::Done
    }

    /// The KEM completion at message 2: spends the attempt, reads message
    /// 2, and installs the attempt's session in the dial's connection
    /// **without** ending the dial (ruling 297 RD1). The pending route
    /// becomes the attempt's session route; the static row stays PENDING.
    fn complete_kem_initiation(
        &mut self,
        conn: ConnectionId,
        our_index: u32,
        peer_index: u32,
        msg2: &[u8],
    ) {
        let (state, anchor) = {
            let Some(pending) = self.pendings.get_mut(&conn) else {
                return;
            };
            pending.attempt_spent = true;
            let Some(state) = pending.state.take() else {
                return;
            };
            (state, pending.remote)
        };
        let Ok(transport) = <I::Suite as HandshakeSteps<I::Provider>>::read_msg2(*state, msg2)
        else {
            // Ruling 293 (the initiator's decapsulation) and §5.5: the
            // attempt stays spent, the dial stays pending, and its next
            // scheduled attempt is a fresh message 1.
            return;
        };
        let (seal, open) = <I::Suite as Handshake>::into_datagram(transport, self.epoch_size());
        let session = EstablishedSession {
            seal,
            open,
            our_index,
            peer_index,
            anchor,
        };
        self.indices.remove_pending(our_index);
        self.indices.insert_session(our_index, conn);
        if let Some(dial) = self.kem_dials.dials.get_mut(&conn) {
            dial.installed_index = Some(our_index);
        }
        // Ruling 294's RD5 (slice S7): our current attempt's message 2 has
        // been read, so every unconfirmed inbound session for this static
        // ends, wherever it was answered. A message 2 that does not read
        // (above) discards nothing.
        if let Some(peer_static) = self
            .pendings
            .get(&conn)
            .map(|pending| pending.remote_static_bytes.clone())
        {
            self.kem_rd5_discard(&peer_static);
        }
        self.emit(EndpointOutput::ToConnection(
            conn,
            Install {
                session,
                role: Role::Initiator,
                anchor_from_msg1: false,
            },
        ));
    }

    /// Ruling 297 RD1 end (a): the dial's connection reports that a record
    /// opened under its current attempt's keys. Ends the pending without
    /// touching the session route, promotes the static to LIVE (§17.4:
    /// `None`, as for a classical dial) and releases the dial state. The
    /// pending's §17.1 key-holder pin is kept, as the classical
    /// completion keeps it for the live connection (`Retired` releases it).
    ///
    /// `false`, changing nothing, unless `our_index` is the current
    /// attempt's installed session (a late acknowledgement of an abandoned
    /// attempt resolves nothing: RD3).
    pub(crate) fn kem_acknowledged(
        &mut self,
        _now: Instant,
        conn: ConnectionId,
        our_index: u32,
    ) -> bool {
        let current = self
            .kem_dials
            .dials
            .get(&conn)
            .and_then(|dial| dial.installed_index);
        if current != Some(our_index) {
            return false;
        }
        let Some(pending) = self.pendings.remove(&conn) else {
            return false;
        };
        self.kem_dials.dials.remove(&conn);
        self.statics.promote(&pending.remote_static_bytes, None);
        true
    }

    /// The next signal for a dial's connection, oldest first (slice S10's
    /// driver drains it; the tests drain it by hand).
    pub(crate) fn take_kem_dial_signal(&mut self) -> Option<KemDialSignal> {
        self.kem_dials.signals.pop_front()
    }

    /// Test-only: attempts built so far for a KEM dial.
    #[cfg(test)]
    pub(crate) fn kem_dial_attempts(&self, conn: ConnectionId) -> Option<usize> {
        self.kem_dials.dials.get(&conn).map(|dial| dial.attempts)
    }

    /// Test-only: set the bound and the lifetime of a KEM dial's message-2
    /// table (both provisional, see [`RespFragTable`]); they hold for every
    /// later attempt of the dial. `false` if `conn` is not a KEM dial.
    #[cfg(test)]
    pub(crate) fn kem_dial_set_partial_limits(
        &mut self,
        conn: ConnectionId,
        cap: usize,
        ttl: Duration,
    ) -> bool {
        match self.kem_dials.dials.get_mut(&conn) {
            Some(dial) => {
                dial.table.set_limits(cap, ttl);
                true
            }
            None => false,
        }
    }

    /// Test-only: message-2 partials held for a KEM dial's attempt.
    #[cfg(test)]
    pub(crate) fn kem_dial_partials(&self, conn: ConnectionId) -> Option<usize> {
        self.kem_dials.dials.get(&conn).map(|dial| dial.table.len())
    }
}
