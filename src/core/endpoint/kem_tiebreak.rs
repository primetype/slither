//! KEM simultaneous open and replacement (slice S7; rulings 293, 294, 296,
//! 298, 299).
//!
//! On the pqIK and pqIKpsk1 suites §6.7's comparison is evaluated over the
//! same ordered pair of statics as on the DH suites, but **every act moves
//! to the inbound session's confirmation** (ruling 294: "Only the instant at
//! which it acts moves"). At the claim the comparison only decides whether
//! we answer (RD4); the cancel of our pending dial, the in-place delivery,
//! the replacement of a LIVE connection and the guard write all happen at
//! the first record that opens under the inbound session (RD6), which is
//! the confirmation value of ruling 291.
//!
//! Every function here is a **new function** beside the classical route in
//! `routing.rs`, reached from the KEM datagram gate's `INIT_FRAG` arm, by a
//! dispatch at the entry of `internal_tiebreak` (§6.5 step 4's
//! interception), from the KEM dial's message 2 (RD5) and from the KEM
//! confirmation (RD6). Nothing in this file runs on a DH suite.
//!
//! | rule | where | what |
//! |---|---|---|
//! | RD4 | [`kem_internal_tiebreak`](Endpoint::kem_internal_tiebreak); `answer_kem` | the winner with a pending dial does not answer; the loser answers and keeps its dial |
//! | RD5 | [`kem_rd5_discard`](Endpoint::kem_rd5_discard) | at our current attempt's message 2, every unconfirmed session for the static ends |
//! | RD6 | [`kem_rd6_clear_row`](Endpoint::kem_rd6_clear_row), [`kem_rd6_discard_answered_before`](Endpoint::kem_rd6_discard_answered_before) | at confirmation: replace, cancel or deliver in place; discard the sessions answered before |
//! | RD7 | (nothing) | a dial's end touches no unconfirmed session |
//! | RD8 | (nothing) | no contested mark, no `Contested` on these suites |
//!
//! Ruling 298 on this route: the guard is **checked** at the claim (as a
//! refusal, before any answer) and **written** only at confirmation; there
//! is no winner-side record and no ruling-37 exemption: nothing here calls
//! `record_tiebreak_timestamp`, `keep_winner_side_record` or
//! `arm_guard_exemption`, so no KEM row ever carries `guard_exempt`.

use std::net::SocketAddr;
use std::time::Instant;

use hiss::noise::HandshakeError;

use crate::constants;
use crate::core::{ConnectionId, EndpointOutput, Timestamp};
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::{ByFamily, Handshake, HandshakeSteps};

use super::Endpoint;
use super::guard::PinKind;
use super::intro_queue::Arrival;
use super::staged::MidState;
use super::tables::StaticState;
use super::unconfirmed::{AnswerRoute, NeverConfirmed};

/// §6.5 step 3's eager read on a KEM suite: ruling 72's three outcomes,
/// plus ruling 293's fourth.
enum KemEagerRead<I: Identity> {
    /// The claim was read: one decapsulation spent.
    Read {
        /// The **claimed** static (ruling 290: for refusal only).
        claimed: PublicKeyOf<I>,
        /// hiss's suspended read.
        mid: Box<MidState<I>>,
    },
    /// Our provider would not open, or the responder machine would not
    /// build: ours, 0 decapsulations, parked uncounted (ruling 72).
    Local,
    /// Our provider failed the decapsulation (ruling 293): parked, and
    /// counted as one more attempt on the bytes the entry holds (its
    /// first, on new bytes).
    DecapFault,
    /// hiss refused the peer's bytes: a silent drop.
    Malformed,
}

impl<I: Identity> Endpoint<I> {
    // ═══════════════════════════════════════════════════════════════════
    // §6.5 steps 2 and 3 on a KEM message 1
    // ═══════════════════════════════════════════════════════════════════

    /// §6.5 steps 2 and 3 for a complete, mac1-valid, charged KEM message
    /// 1: the hint check at 0 decapsulations, then, for a hinted source,
    /// ruling 293's bound ([`kem_eager_bound`](Self::kem_eager_bound): an
    /// arrival whose entry has spent it on these bytes makes no
    /// decapsulation, and the entry and the arrival go), then the eager
    /// read. A claim that names a pending dial goes to §6.6's internal
    /// route; any other claim is demoted to the staged route, as on the DH
    /// suites.
    pub(super) fn kem_route_initiation(
        &mut self,
        now: Instant,
        src: SocketAddr,
        sender_index: u32,
        msg1: &[u8],
    ) {
        if !self.statics.hints().any(|hint| hint == src) {
            self.park_initiation(now, src, sender_index, msg1);
            return;
        }
        let Some(attempt) = self.kem_eager_bound(src, msg1) else {
            return;
        };
        match self.kem_eager_read(msg1, attempt) {
            KemEagerRead::Local => self.park_initiation(now, src, sender_index, msg1),
            KemEagerRead::DecapFault => self.park_eager_decap_fault(now, src, sender_index, msg1),
            KemEagerRead::Malformed => {}
            KemEagerRead::Read { claimed, mid } => {
                match self.pending_outbound_remote(claimed.as_ref()) {
                    Some(dial) => {
                        self.kem_internal_tiebreak(now, src, sender_index, dial, claimed, *mid);
                    }
                    None => self.demote(now, src, sender_index, msg1, claimed, mid),
                }
            }
        }
    }

    /// The eager read: one decapsulation through hiss. The operator labels
    /// are the KEM path's own (`no_trace_label_names_the_step_trait` pins
    /// the classical responder label to its two sites). `attempt` is the
    /// attempt a decapsulation fault here counts as, traced with it.
    fn kem_eager_read(&mut self, msg1: &[u8], attempt: u8) -> KemEagerRead<I> {
        let (provider, our_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "handle_datagram",
                    stage = "Identity::open",
                    %error,
                    "the identity provider failed to open"
                );
                return KemEagerRead::Local;
            }
        };
        let responder = match <I::Suite as HandshakeSteps<I::Provider>>::responder(
            provider,
            constants::PROLOGUE,
            our_key,
        ) {
            Ok(responder) => responder,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "handle_datagram",
                    stage = "kem responder",
                    %error,
                    "the responder machine would not build on our static"
                );
                return KemEagerRead::Local;
            }
        };
        match <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(responder, msg1) {
            Ok((claimed, mid)) => KemEagerRead::Read {
                claimed: <I::Suite as Handshake>::static_view(&claimed).clone(),
                mid: Box::new(mid),
            },
            Err(HandshakeError::Crypto(error)) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "handle_datagram",
                    stage = "read_msg1_intro",
                    attempt,
                    %error,
                    "our provider failed message 1's static-key decapsulation"
                );
                KemEagerRead::DecapFault
            }
            Err(_) => KemEagerRead::Malformed,
        }
    }

    /// Ruling 293: park the message 1 whose eager decapsulation faulted,
    /// surfacing it as `park_initiation` does, and count the fault against
    /// the entry it now is.
    fn park_eager_decap_fault(
        &mut self,
        now: Instant,
        src: SocketAddr,
        sender_index: u32,
        msg1: &[u8],
    ) {
        let outcome = self.intros.arrive(now, src, sender_index, msg1);
        if let Some(evicted) = outcome.evicted {
            self.release_evicted_chain(now, src, evicted);
        }
        let id = match outcome.arrival {
            Arrival::Parked(id) => {
                self.emit(EndpointOutput::IntroReady(id, src));
                id
            }
            // §6.3 rule 5: no second surfacing; the fault counts against
            // the bytes the entry now holds.
            Arrival::Refreshed(id) => id,
            Arrival::Dropped => return,
        };
        self.count_decap_fault(id, msg1);
    }

    // ═══════════════════════════════════════════════════════════════════
    // §6.6 on a KEM suite: RD4 at the claim
    // ═══════════════════════════════════════════════════════════════════

    /// §6.6 on the KEM suites, reached from the hint set or from
    /// `read_identity`'s interception: `complete()` with the dial's PSK
    /// (ruling 280), ruling 298 item 1's guard **check**, then ruling 294's
    /// RD4. The winner drops the message 1 silently and keeps no record;
    /// the loser answers with message 2 and holds the session unconfirmed
    /// on the internal route, **its pending untouched** ("its current
    /// attempt, its retry schedule (RD3) and its hiss initiator state
    /// stay"). Nothing is written on the claim: no guard record, no pin, no
    /// static row, no cancel, no `Install` (rulings 290, 294, 298).
    pub(super) fn kem_internal_tiebreak(
        &mut self,
        now: Instant,
        src: SocketAddr,
        peer_index: u32,
        dial: ConnectionId,
        claimed: PublicKeyOf<I>,
        mid: MidState<I>,
    ) {
        let completed = {
            let Some(pending) = self.pendings.get(&dial) else {
                debug_assert!(false, "the probed set named a dial with no pending");
                tracing::debug!(
                    target: "slither::policy",
                    event = "kem_tiebreak_no_pending",
                    %src,
                    "§6.6 found no pending for the dial its probed set named"
                );
                return;
            };
            <I::Suite as HandshakeSteps<I::Provider>>::complete(mid, &pending.psk)
        };
        // On pqIKpsk1 a tag failure under the dial's PSK is also logged for
        // the responder (ruling 314's instruction; `psk_trace` states what
        // is provisional). The debug event below is unchanged.
        super::psk_trace::trace_psk_tag_failure::<I>(
            matches!(completed, Err(HandshakeError::DecryptionFailed)),
            "internal",
            src,
            claimed.as_ref(),
        );
        let Ok((payload, read)) = completed else {
            tracing::debug!(
                target: "slither::policy",
                event = "kem_tiebreak_tag_death",
                %src,
                "a KEM initiation claiming a pending static failed message 1's tail tag"
            );
            return;
        };
        let timestamp = match <I::Suite as Handshake>::payload_by_family(payload) {
            // Ruling 298 item 1: read through the claim, for refusal only.
            ByFamily::Kem(claimed_payload, _) => Timestamp::decode(claimed_payload.unverified()),
            ByFamily::Dh(..) => {
                debug_assert!(false, "a DH suite never reaches the KEM tie-break");
                return;
            }
        };
        let key = claimed.as_ref().to_vec();

        // Ruling 298 item 1: "This holds ... on §6.6's internal route as its
        // step 2 ... The check is a refusal, and it applies before any rule
        // that answers". A failed check writes nothing.
        if !self.guard.admits(&key, timestamp) {
            tracing::debug!(
                target: "slither::policy",
                event = "kem_tiebreak_replay",
                %src,
                "a claimed KEM initiation for a pending static failed the timestamp guard"
            );
            return;
        }

        // RD4: "A message 1 claiming S is not answered if we are the winner
        // and our dial to S is pending." The dial is pending by the probed
        // set's definition, until its acknowledgement (RD1).
        if self.wins_tiebreak(&key) {
            tracing::debug!(
                target: "slither::policy",
                event = "kem_tiebreak_won",
                %src,
                "our static is the smaller: the crossing KEM initiation is dropped unanswered"
            );
            return;
        }

        // The loser answers (RD4: "In every other case it is answered").
        match self.hold_unconfirmed(
            now,
            src,
            peer_index,
            read,
            claimed,
            timestamp,
            AnswerRoute::Internal,
        ) {
            Some(_) => tracing::debug!(
                target: "slither::policy",
                event = "kem_tiebreak_answered",
                %src,
                "the peer's static is the smaller: message 2 is written and our dial is kept"
            ),
            None => tracing::debug!(
                target: "slither::policy",
                event = "kem_tiebreak_msg2_failed",
                %src,
                "message 2 would not write on a lost KEM tie-break; the pending is untouched"
            ),
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // RD5: at our current attempt's message 2
    // ═══════════════════════════════════════════════════════════════════

    /// Ruling 294's RD5: "When message 2 of our current attempt to S
    /// arrives, we discard every unconfirmed inbound session for S. Winner
    /// and loser both", wherever it was answered, "found by a scan of D6's
    /// bounded set of unconfirmed sessions, not by an index keyed on the
    /// claimed static". Ruling 296 item 5 (e). Sends nothing.
    pub(super) fn kem_rd5_discard(&mut self, peer_static: &[u8]) {
        let doomed: Vec<u32> = self
            .kem
            .unconfirmed
            .iter()
            .filter(|s| s.claimed_static().unverified().as_ref() == peer_static)
            .map(|s| s.our_index())
            .collect();
        for our_index in doomed {
            if let Some(session) = self.kem.unconfirmed.remove(our_index) {
                self.end_unconfirmed(session, NeverConfirmed::DiscardedAtOurMessage2);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // RD6: at the inbound session's confirmation
    // ═══════════════════════════════════════════════════════════════════

    /// Ruling 294's RD6, on the static row: "It replaces any existing
    /// connection to S, dialled or accepted (`ConnectionLost::Replaced` on
    /// the old one); it cancels our pending dial to S". Called by the
    /// confirmation after the guard record and before the new key-holder
    /// pin and the new LIVE row. Reads no timestamp and no basis, so no
    /// confirmed session is ever refused and nothing is `Contested` (RD8).
    ///
    /// Answers the connection id the confirmed session is born under:
    ///
    /// * no row, or a LIVE row: the session's own id, reserved at message 2
    ///   (a LIVE row is retired first and `Replaced` emitted for it);
    /// * a pending dial, session answered on the **staged** route: the
    ///   session's own id (its accept handle's); the dial is cancelled and
    ///   its `Connecting` resolves `AlreadyConnected` (ruling 292's split);
    /// * a pending dial, session answered on the **internal** route: the
    ///   dial's id. The dial ends with no `HandshakeFailed`, and the born
    ///   connection is handed out under that id, for the dial's
    ///   `Connecting` to resolve with it (ruling 292: "our Connecting
    ///   resolves Ok with the confirmed connection"). This also covers a
    ///   later dial minted after message 2 (RD7 into RD6). On pqIKpsk1 the
    ///   session was completed with the PSK of the dial pending at the
    ///   claim (ruling 280), and a later dial's PSK is not compared with
    ///   it: the session is delivered into "that later dial" as ruling 294
    ///   writes, whatever PSK that dial was minted with. Whether a
    ///   different PSK should stop that delivery is not ruled.
    pub(super) fn kem_rd6_clear_row(
        &mut self,
        now: Instant,
        peer_static: &[u8],
        route: AnswerRoute,
        session_conn: ConnectionId,
    ) -> ConnectionId {
        let row = self
            .statics
            .get(peer_static)
            .map(|entry| (entry.state, entry.conn, entry.guard_exempt));
        match row {
            None => session_conn,
            Some((StaticState::Live, old, exempt)) => {
                debug_assert!(!exempt, "no KEM row carries ruling 37's exemption");
                let _retired = self.statics.remove(peer_static);
                // The old connection's key-holder pin (ruling 77), as
                // `Retired` would release it; the new one is taken after.
                self.guard.unpin(peer_static, PinKind::KeyHolder, now);
                self.emit(EndpointOutput::Replaced(old));
                session_conn
            }
            Some((StaticState::Pending, dial, exempt)) => {
                debug_assert!(!exempt, "no KEM row carries ruling 37's exemption");
                match route {
                    AnswerRoute::Staged => {
                        self.cancel_pending_losing_tiebreak(now, dial);
                        session_conn
                    }
                    AnswerRoute::Internal => {
                        let _ended = self.drop_pending(now, dial);
                        dial
                    }
                }
            }
        }
    }

    /// Ruling 294's RD6, on the other sessions: "every unconfirmed inbound
    /// session for S that we answered before it is discarded" (ruling 296
    /// item 5 (f)); a session answered after it survives (ruling 299). A
    /// scan in answer order, by claimed static. Sends nothing.
    pub(super) fn kem_rd6_discard_answered_before(&mut self, peer_static: &[u8], answer_seq: u64) {
        let doomed: Vec<u32> = self
            .kem
            .unconfirmed
            .iter()
            .take_while(|s| s.answer_seq() < answer_seq)
            .filter(|s| s.claimed_static().unverified().as_ref() == peer_static)
            .map(|s| s.our_index())
            .collect();
        for our_index in doomed {
            if let Some(session) = self.kem.unconfirmed.remove(our_index) {
                self.end_unconfirmed(session, NeverConfirmed::DiscardedByLaterConfirmation);
            }
        }
    }
}
