//! The KEM responder's staged ladder, from a parked message 1 to a
//! confirmed, installed connection (slice S5; rulings 290, 291, 292, 293,
//! 294, 296, 298, 301).
//!
//! Every arm here is a **new function** beside the classical ladder in
//! `staged.rs`, reached by a dispatch on the family at the classical verb's
//! entry (or, for the message-1 read, just after the responder machine is
//! built, so the provider-open code and its operator labels stay single).
//! Nothing in this file runs on a DH suite.
//!
//! | rung | verb | DH | KEM (here) |
//! |---|---|---|---|
//! | 1 | `read_identity` | `es`, Claimed pin | one decapsulation, Claimed pin; a provider fault is `Local`, retried within ruling 293's bound |
//! | 2 | `authenticate` | `ss`, guard admits, provisional record, KeyHolder pin | `complete`, the guard **checked** on the claim (ruling 298 item 1), **nothing written** |
//! | 3 | final verb | message 2, static row, record committed, connection | message 2 once as `RESP_FRAG`s, the session held unconfirmed, the Claimed pin released |
//! | 4 | — | — | at the first opened, window-fresh record: the confirmation value, record+commit, KeyHolder pin, LIVE row, the connection born at the confirming source |

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

use hiss::noise::HandshakeError;

use crate::constants;
use crate::core::connection::session::Session;
use crate::core::{
    Connection, ConnectionId, Disposition, EndpointOutput, EstablishedSession, Timestamp, Transmit,
};
use crate::error::{AcceptError, AuthError, IntroError};
use crate::identity::{Identity, PskOf, PublicKeyOf};
use crate::packet::fragment::{frag_count, frame_resp_frags};
use crate::packet::{ByFamily, Channel, Handshake, HandshakeSteps, Mac1Key};

use super::Endpoint;
use super::guard::{ChainPin, PinKind};
use super::kem_rehome::KemWalk;
use super::staged::{ChainState, IntroId, ResponderRead};
use super::tables::{StaticEntry, StaticState};
use super::unconfirmed::{
    AnswerRoute, NeverConfirmed, UnconfirmedSession, UnconfirmedSet, default_cap,
};

/// hiss's responder machine for this identity's suite and provider.
pub(crate) type ResponderOf<I> =
    <<I as Identity>::Suite as Handshake>::Responder<<I as Identity>::Provider>;

/// The KEM chain's rung after `complete()`: the claim checked against the
/// guard, nothing written (ruling 292 item 3: this is **not** `Proven`).
pub(crate) struct KemChecked<I: Identity> {
    /// hiss's read-through responder state; `write_message_2` consumes it.
    pub(crate) read: ResponderRead<I>,
    /// The claimed static, read through hiss's `unverified` view.
    pub(crate) claimed: PublicKeyOf<I>,
    /// The claimed timestamp, read through hiss's `unverified` view.
    pub(crate) timestamp: Timestamp,
    /// The PSK the application passed to `authenticate` for this claim
    /// (ruling 280's per-claim selection), kept for the re-home walk
    /// (slice S9): ruling 295 item 2 runs each candidate's `complete()`
    /// "with the PSK the application selected for that claimed static".
    /// It lives exactly as long as the chain, as the classical chain's
    /// does in `ProvenState`.
    pub(crate) psk: PskOf<I>,
}

/// What a KEM endpoint hands the shell outside the `poll_output` drain.
///
/// A pull queue rather than a new `EndpointOutput` variant: `routing.rs`'s
/// inline test fixture matches `EndpointOutput` exhaustively, so a new
/// variant would mean editing an existing test. Slice S10 wires the shell
/// to it.
pub(crate) enum KemOutcome<C: crate::packet::SessionKeys> {
    /// The session confirmed: here is its connection, born at the
    /// confirmation instant at the confirming source, which has already
    /// processed the confirming record.
    Confirmed(ConnectionId, Box<Connection<C>>),
    /// The session ended without confirmation; nothing was sent.
    NeverConfirmed(ConnectionId, NeverConfirmed),
}

/// The KEM responder's endpoint state (empty on a DH endpoint).
pub(crate) struct KemResponder<I: Identity> {
    /// Ruling 296's set.
    pub(crate) unconfirmed: UnconfirmedSet<I::Suite, PublicKeyOf<I>>,
    /// Ruling 293's per-entry fault count, keyed on the entry and a digest
    /// of the message 1 bytes it counts: a §6.3 replacement by a newer,
    /// distinct message 1 resets it, the same bytes arriving again do not
    /// (ruling 293: "each replacement is a distinct message 1"). A side
    /// table so `IntroEntry` keeps its shape. A row may outlive its entry
    /// (an expiry, a reject or an eviction does not prune it; the next
    /// fault does): it is never applied to another entry, because an
    /// `IntroId` is never reused, and the table holds at most the intro
    /// queue's cap plus one rows.
    decap_faults: HashMap<IntroId, (u64, u8)>,
    /// One item per confirmation and per unconfirmed ending, oldest first.
    /// **Unbounded**, and outside `poll_output`'s drain to `Timeout`: its
    /// only drain is [`take_kem_outcome`](Endpoint::take_kem_outcome). The
    /// shell's driver drains it to empty (`kem_pump`, slice S10) at every
    /// pass of its serve loop, which runs at the top of every driver turn,
    /// and again right after each datagram and timeout it hands the
    /// endpoint core; so behind the shell an item waits at most until the
    /// next turn. A core driven without the shell (the crate's core tests)
    /// grows it by one item per confirmation or unconfirmed ending.
    outcomes: VecDeque<KemOutcome<I::Suite>>,
    scratch: Vec<u8>,
}

impl<I: Identity> KemResponder<I> {
    /// The provisional lifetime and bound (see
    /// [`UNCONFIRMED_LIFETIME`](constants::kem::UNCONFIRMED_LIFETIME) and
    /// [`default_cap`]), the bound derived from the endpoint's bucket
    /// settings.
    pub(crate) fn new(intro_rate: u32, intro_burst: u32) -> Self {
        let lifetime = constants::kem::UNCONFIRMED_LIFETIME;
        Self {
            unconfirmed: UnconfirmedSet::new(
                default_cap(intro_rate, intro_burst, lifetime),
                lifetime,
            ),
            decap_faults: HashMap::new(),
            outcomes: VecDeque::new(),
            scratch: Vec::new(),
        }
    }

    /// The reaper's deadline: a member of the endpoint's `Timeout`.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.unconfirmed.next_deadline()
    }
}

/// The wire bytes of message 1's canonical first copies: one copy of each
/// fragment index (ruling 301 item 2). Every genuine fragment has the exact
/// length its index prescribes (ruling 289's gate), so the total is the
/// suite's.
fn msg1_canonical_wire<C: Channel>() -> u64 {
    let count = frag_count(C::MSG1_LEN, constants::kem::INIT_FRAG_OVERHEAD);
    let total = count
        .saturating_mul(constants::kem::INIT_FRAG_OVERHEAD)
        .saturating_add(C::MSG1_LEN);
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// A digest of a parked message 1's bytes, for ruling 293's reset rule. Not
/// a security function: a collision can only keep a count that should
/// have reset (fewer decapsulations, never more).
fn msg1_digest(msg1: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    msg1.hash(&mut hasher);
    hasher.finish()
}

impl<I: Identity> Endpoint<I> {
    // ═══════════════════════════════════════════════════════════════════
    // Rung 1: the claim (ruling 293)
    // ═══════════════════════════════════════════════════════════════════

    /// The KEM arm of `read_identity_as`, entered once the responder
    /// machine is built: one decapsulation through hiss.
    ///
    /// `Err(HandshakeError::Crypto(_))` is our provider's fault (ruling
    /// 293): `Local`, the entry kept parked and unconsumed, retried within
    /// [`DECAP_ATTEMPTS`](constants::kem::DECAP_ATTEMPTS) decapsulations
    /// per message 1. The attempt that would exceed the bound makes no
    /// decapsulation, discards the entry and answers `Local` (ruling 293:
    /// "Exceeding the bound discards the entry and reports
    /// `IntroError::Local`").
    /// Every other error is the peer's: `Malformed`, discarded. No retry
    /// touches the bucket.
    pub(super) fn read_kem_claim(
        &mut self,
        id: IntroId,
        verb: &'static str,
        responder: ResponderOf<I>,
        msg1: &[u8],
    ) -> Result<PublicKeyOf<I>, IntroError> {
        let digest = msg1_digest(msg1);
        let faults = match self.kem.decap_faults.get(&id) {
            Some(&(seen, n)) if seen == digest => n,
            _ => 0,
        };
        if faults >= constants::kem::DECAP_ATTEMPTS {
            // The attempt past the bound: no decapsulation. A parked entry
            // holds no guard state (see the DH refusal arm in
            // `read_identity_as`).
            self.kem.decap_faults.remove(&id);
            let _discarded = self.intros.remove(id);
            return Err(IntroError::Local);
        }
        match <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(responder, msg1) {
            Ok((claimed, mid)) => {
                self.kem.decap_faults.remove(&id);
                // Ruling 290: read for refusal (the guard pin) and to be
                // shown to the application as a claim, never stored as the
                // peer's.
                let claimed = <I::Suite as Handshake>::static_view(&claimed).clone();
                let key = claimed.as_ref().to_vec();
                self.intros.consume(id);
                let Some(entry) = self.intros.get_mut(id) else {
                    debug_assert!(false, "the chain was present at the top of this verb");
                    return Err(IntroError::Expired);
                };
                // §17.1 / ruling 77: a Claimed pin, which never creates an
                // entry and moves no orphan clock; released at message 2.
                let pinned = self.guard.pin(&key, PinKind::Claimed);
                entry.state = ChainState::Claimed {
                    mid: Box::new(mid),
                    claimed: claimed.clone(),
                };
                if pinned {
                    entry.guard_pin = Some(ChainPin {
                        key,
                        kind: PinKind::Claimed,
                    });
                }
                Ok(claimed)
            }
            Err(HandshakeError::Crypto(error)) => {
                let attempt = faults.saturating_add(1);
                tracing::warn!(
                    target: "slither::io",
                    verb,
                    stage = "read_msg1_intro",
                    attempt,
                    %error,
                    "our provider failed message 1's static-key decapsulation"
                );
                self.kem.decap_faults.insert(id, (digest, attempt));
                let intros = &self.intros;
                self.kem
                    .decap_faults
                    .retain(|id, _| intros.get(*id).is_some());
                Err(IntroError::Local)
            }
            Err(_) => {
                self.kem.decap_faults.remove(&id);
                let _discarded = self.intros.remove(id);
                Err(IntroError::Malformed)
            }
        }
    }

    /// Ruling 293's count, one more for a decapsulation fault on entry `id`
    /// holding the bytes `msg1` now: a row that counts other bytes starts
    /// again at 1. The two paths that count outside the staged read call
    /// it.
    ///
    /// * §6.5's eager hint-set read (slice S7): a decapsulation fault there
    ///   has parked the entry with these bytes, and it counts as that
    ///   entry's first attempt under
    ///   [`DECAP_ATTEMPTS`](constants::kem::DECAP_ATTEMPTS) ("parks the
    ///   entry, as the eager path's other local faults already do, and the
    ///   fault counts as the entry's first attempt"). The same bytes
    ///   arriving again add one rather than reset the count, as the staged
    ///   read's rule does, and an arrival whose count has reached the bound
    ///   makes no decapsulation
    ///   ([`kem_eager_bound`](Self::kem_eager_bound)).
    /// * The re-home walk (slice S9), as a PROVISIONAL working call: ruling
    ///   293's State list names the staged read and the eager hint-set
    ///   read, not the walk. The walk does not decapsulate a candidate
    ///   whose count has reached the bound, and leaves the entry parked
    ///   where ruling 293 discards an entry past its bound (PROVISIONAL
    ///   too).
    pub(super) fn count_decap_fault(&mut self, id: IntroId, msg1: &[u8]) {
        let attempt = self.kem_decap_fault_count(id, msg1).saturating_add(1);
        self.kem
            .decap_faults
            .insert(id, (msg1_digest(msg1), attempt));
        let intros = &self.intros;
        self.kem
            .decap_faults
            .retain(|id, _| intros.get(*id).is_some());
    }

    /// Ruling 293's fault count on entry `id` for the bytes `msg1` it holds
    /// now: 0 when the row counts other bytes, or none exists.
    pub(super) fn kem_decap_fault_count(&self, id: IntroId, msg1: &[u8]) -> u8 {
        match self.kem.decap_faults.get(&id) {
            Some(&(seen, n)) if seen == msg1_digest(msg1) => n,
            _ => 0,
        }
    }

    /// Ruling 293's bound on §6.5's eager hint-set read, checked before the
    /// read opens our provider. The entry a hinted arrival from `src` would
    /// refresh is the unconsumed one parked from `src`; its count is read
    /// for the arriving bytes `msg1`, so a distinct message 1 reads 0.
    ///
    /// Below [`DECAP_ATTEMPTS`](constants::kem::DECAP_ATTEMPTS), or with no
    /// entry parked from `src`, answers `Some(attempt)`: the attempt a
    /// decapsulation fault on this read counts as. At the bound the arrival
    /// makes no decapsulation, as the staged read's attempt past the bound
    /// makes none: the entry is discarded with its fault row (ruling 293:
    /// "Exceeding the bound discards the entry"), the arrival is dropped,
    /// nothing is sent or traced, and this answers `None`. Applying the
    /// bound on this path, dropping the arrival with the entry and tracing
    /// nothing are PROVISIONAL (a working call: no ruling states what
    /// becomes of an arrival at the bound).
    pub(super) fn kem_eager_bound(&mut self, src: SocketAddr, msg1: &[u8]) -> Option<u8> {
        let Some(id) = self.intros.unconsumed_at(src) else {
            return Some(1);
        };
        let faults = self.kem_decap_fault_count(id, msg1);
        if faults < constants::kem::DECAP_ATTEMPTS {
            return Some(faults.saturating_add(1));
        }
        self.kem.decap_faults.remove(&id);
        let discarded = self.intros.remove(id);
        // An unconsumed entry is `Parked`, and a parked entry holds no
        // guard state (see the DH refusal arm in `read_identity_as`).
        debug_assert!(
            discarded
                .as_ref()
                .is_none_or(|e| e.guard_pin.is_none() && e.guard_settled()),
            "a parked chain holds no guard state"
        );
        None
    }

    // ═══════════════════════════════════════════════════════════════════
    // Rung 2: complete, and the guard checked on the claim (ruling 298)
    // ═══════════════════════════════════════════════════════════════════

    /// `authenticate` on a KEM suite: `complete()` with the PSK, then
    /// ruling 298 item 1's check on the claimed timestamp. Writes nothing:
    /// no guard record, no pin promotion (rulings 290, 298).
    ///
    /// Answers the claimed static and the claimed timestamp; the shell's
    /// mapping of these is slice S10's.
    pub(super) fn authenticate_kem(
        &mut self,
        now: Instant,
        id: IntroId,
        psk: PskOf<I>,
    ) -> Result<(PublicKeyOf<I>, Timestamp), AuthError> {
        if matches!(
            self.intros.get(id).map(|entry| &entry.state),
            Some(ChainState::Parked)
        ) {
            // Ruling 75's shape: drive the skipped read here.
            self.read_identity_as(id, "authenticate")
                .map_err(|e| match e {
                    IntroError::Local => AuthError::Local,
                    IntroError::Malformed => AuthError::HandshakeFailed,
                    IntroError::Expired
                    | IntroError::Evicted
                    | IntroError::Internal
                    | IntroError::EndpointDropped => AuthError::Expired,
                })?;
        }

        let (mid, claimed) = {
            let entry = self.intros.get_mut(id).ok_or(AuthError::Expired)?;
            match &entry.state {
                ChainState::KemChecked { state } => {
                    return Ok((state.claimed.clone(), state.timestamp));
                }
                ChainState::Claimed { .. } => {}
                _ => return Err(AuthError::Expired),
            }
            match ::core::mem::replace(&mut entry.state, ChainState::Poisoned) {
                ChainState::Claimed { mid, claimed } => (mid, claimed),
                other => {
                    entry.state = other;
                    return Err(AuthError::Expired);
                }
            }
        };

        let completed = <I::Suite as HandshakeSteps<I::Provider>>::complete(*mid, &psk);
        // On pqIKpsk1 a tag failure under the PSK the application supplied
        // is logged for the responder (ruling 314's instruction;
        // `psk_trace` states what is provisional), before `discard_chain`
        // removes the chain the source address is read from.
        if let (Err(error), Some(src)) = (&completed, self.intro_source(id)) {
            super::psk_trace::trace_psk_tag_failure::<I>(
                matches!(error, HandshakeError::DecryptionFailed),
                "staged",
                src,
                claimed.as_ref(),
            );
        }
        let Ok((payload, read)) = completed else {
            // A tampered tail, or a wrong PSK on pqIKpsk1: the peer's
            // bytes, so the chain ends.
            self.discard_chain(now, id);
            return Err(AuthError::HandshakeFailed);
        };
        let timestamp = match <I::Suite as Handshake>::payload_by_family(payload) {
            // Ruling 298 item 1: read through the claim, for refusal only.
            ByFamily::Kem(claimed_payload, _) => Timestamp::decode(claimed_payload.unverified()),
            ByFamily::Dh(..) => {
                debug_assert!(false, "a DH suite never reaches the KEM ladder");
                self.discard_chain(now, id);
                return Err(AuthError::HandshakeFailed);
            }
        };
        let key = claimed.as_ref().to_vec();
        if !self.guard.admits(&key, timestamp) {
            tracing::debug!(
                target: "slither::policy",
                event = "guard_replay",
                ?id,
                "a claimed initiation failed §17.1's timestamp guard"
            );
            // Nothing was written, so nothing is reverted; the Claimed pin
            // is released with the chain.
            self.discard_chain(now, id);
            return Err(AuthError::Replay);
        }

        let Some(entry) = self.intros.get_mut(id) else {
            return Err(AuthError::Expired);
        };
        entry.state = ChainState::KemChecked {
            state: Box::new(KemChecked {
                read,
                claimed: claimed.clone(),
                timestamp,
                psk,
            }),
        };
        self.intros.mark_read(id);
        Ok((claimed, timestamp))
    }

    // ═══════════════════════════════════════════════════════════════════
    // Rung 3: message 2, and the session held unconfirmed (rulings 290,
    // 292, 296, 301)
    // ═══════════════════════════════════════════════════════════════════

    /// The KEM final verb (its public name is slice S10's: ruling 292's first open point):
    /// write message 2 once, as `RESP_FRAG`s to message 1's source, and
    /// hold the session unconfirmed. Answers the connection id reserved for
    /// it; **no `Connection` exists** until confirmation (ruling 292 item
    /// 2).
    ///
    /// Keyed on the family before anything else and never reaching §5.4's
    /// three-valued rule: no `Replaced`, no `Contested`, no tie-break
    /// action on a claim (rulings 290, 294). Once the chain is taken it
    /// answers `Stale` in four cases: ruling 294's RD4, when we win §6.7's
    /// comparison and our dial to the claimed static is pending; the
    /// re-home walk's exhaustion (below); our own provider failing on a
    /// walk candidate (below); and a message 2 that does not write. Writes
    /// no static row and no guard record.
    /// Every refusal after the chain was taken ends it through
    /// `discard_chain`: stage-0 slot freed, Claimed pin released, nothing
    /// sent.
    ///
    /// §6.4's re-home walk runs here on these suites (slice S9, ruling 295,
    /// [`kem_rehome`](Endpoint::kem_rehome)): when a newer UNREAD message 1
    /// from the chain's source key claims the same static and is admitted,
    /// message 2 answers **it**, at its current source and sender index,
    /// in the chain's place, and the id returned is its session's. When
    /// candidates exist and none is admitted, the verb returns
    /// `AcceptError::Stale` and marks nothing (ruling 295 item 4, as
    /// recorded). When our own provider fails on a candidate, it also
    /// returns `Stale` and ends the chain (PROVISIONAL, a working call; no
    /// ruling decides it). With no candidate it answers the chain's own
    /// initiation.
    pub(crate) fn answer_kem(
        &mut self,
        now: Instant,
        id: IntroId,
    ) -> Result<ConnectionId, AcceptError> {
        let (state, src, peer_index) = {
            let Some(entry) = self.intros.get_mut(id) else {
                return Err(AcceptError::Stale);
            };
            if !matches!(entry.state, ChainState::KemChecked { .. }) {
                // Left exactly as it is, as `accept` leaves a chain that
                // is not `Proven`.
                return Err(AcceptError::Stale);
            }
            let ChainState::KemChecked { state } =
                ::core::mem::replace(&mut entry.state, ChainState::Poisoned)
            else {
                return Err(AcceptError::Stale);
            };
            (state, entry.src, entry.sender_index)
        };
        let KemChecked {
            read,
            claimed,
            timestamp,
            psk,
        } = *state;

        // Ruling 294's RD4 on the staged route (slice S7), evaluated where
        // this verb would write message 2: "If we win and our dial to S is
        // pending, the verb returns AcceptError::Stale, §6.4's case 4 ...;
        // this is the only refusal RD4 makes". A refusal, not a write: no
        // guard record (no winner-side record on these suites, ruling 294
        // item 5), no cancel, the pending untouched (rulings 290, 298).
        if self.pending_outbound_remote(claimed.as_ref()).is_some()
            && self.wins_tiebreak(claimed.as_ref())
        {
            self.discard_chain(now, id);
            return Err(AcceptError::Stale);
        }

        // §6.4's re-home walk on these suites (slice S9, ruling 295), before
        // anything is drawn for message 2. The PSK lives exactly as long as
        // the chain.
        let walk = self.kem_rehome(now, id, claimed.as_ref(), &psk);
        drop(psk);
        let (src, peer_index, read, timestamp, rehomed) = match walk {
            KemWalk::NoCandidate => (src, peer_index, read, timestamp, None),
            KemWalk::Admitted {
                x,
                read: read_x,
                timestamp: t_x,
            } => {
                // Ruling 71: the candidate's CURRENT source and sender
                // index, read live. The chain's own read-through state is
                // dropped unanswered.
                let Some(entry) = self.intros.get(x) else {
                    debug_assert!(false, "the walk leaves its admitted candidate parked");
                    self.discard_chain(now, id);
                    return Err(AcceptError::Stale);
                };
                (entry.src, entry.sender_index, read_x, t_x, Some(x))
            }
            // Ruling 295 item 4, as recorded: "Exhaustion returns
            // `AcceptError::Stale` and marks nothing". Our own provider's
            // fault on a candidate answers the same (PROVISIONAL). The
            // chain ends as every refusal here ends it; nothing is sent or
            // written on a claim.
            KemWalk::Exhausted | KemWalk::Local => {
                self.discard_chain(now, id);
                return Err(AcceptError::Stale);
            }
        };

        let held = self.hold_unconfirmed(
            now,
            src,
            peer_index,
            read,
            claimed,
            timestamp,
            AnswerRoute::Staged,
        );
        // The answered candidate is done too: its slot is freed and an
        // eager-demoted candidate's Claimed pin released at message 2.
        if let Some(x) = rehomed {
            self.discard_chain(now, x);
        }
        // The chain is done: its stage-0 slot is freed and its Claimed pin
        // released "when message 2 is written" (ruling 290); it holds no
        // record to revert. A message 2 that would not write ends it the
        // same way.
        self.discard_chain(now, id);
        held.ok_or(AcceptError::Stale)
    }

    /// Message 2, once, as `RESP_FRAG`s to message 1's source, and the
    /// session held unconfirmed under `route` with the next answer number
    /// (ruling 294: "taken when its message 2 is written, on either
    /// route"). Shared by the staged final verb and §6.6's internal route
    /// (slice S7). `None`, having sent and held nothing, if message 2 would
    /// not write or frame. Writes no static row, no guard record, no pin.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn hold_unconfirmed(
        &mut self,
        now: Instant,
        src: SocketAddr,
        peer_index: u32,
        read: ResponderRead<I>,
        claimed: PublicKeyOf<I>,
        timestamp: Timestamp,
        route: AnswerRoute,
    ) -> Option<ConnectionId> {
        // §16.6: sub-seed before index, as on every birth path.
        let sub_seed = self.mint_conn_seed();
        let our_index = self.indices.mint(&mut self.rng);

        let Ok((msg2, end)) = <I::Suite as HandshakeSteps<I::Provider>>::write_msg2(read) else {
            return None;
        };
        let pending = match <I::Suite as Handshake>::end_by_family(end) {
            ByFamily::Kem(pending, _) => pending,
            ByFamily::Dh(..) => {
                debug_assert!(false, "a DH suite never reaches the KEM ladder");
                return None;
            }
        };
        let (seal, open) =
            <I::Suite as Handshake>::into_unverified_halves(pending, self.epoch_size());

        // Ruling 289: each RESP_FRAG's mac1 is keyed on the recipient's
        // static, which here is the **claimed** one: a use of the claim
        // the protocol itself requires, not a decision on it.
        let claimed_mac1 = Mac1Key::derive(claimed.as_ref());
        let frags = frame_resp_frags::<I::Suite>(our_index, peer_index, &msg2, &claimed_mac1)?;

        let conn = self.next_connection_id();
        // The index is the session's only route, and taking it here keeps
        // it out of `mint`'s reach.
        self.indices.insert_session(our_index, conn);
        let answer_seq = self.kem.unconfirmed.take_answer_seq();

        let msg2_sent = frags
            .iter()
            .map(|f| u64::try_from(f.len()).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        let session = Session::install(
            now,
            EstablishedSession {
                seal,
                open,
                our_index,
                peer_index,
                anchor: src,
            },
        );
        let record = UnconfirmedSession::new(
            conn,
            sub_seed,
            session,
            src,
            claimed,
            timestamp,
            now,
            answer_seq,
            msg1_canonical_wire::<I::Suite>(),
            msg2_sent,
            route,
        );
        if let Some(evicted) = self.kem.unconfirmed.insert(record) {
            self.end_unconfirmed(evicted, NeverConfirmed::Evicted);
        }

        // Message 2, once, to message 1's source: the only bytes this
        // session emits before confirmation (ruling 301 item 1).
        for data in frags {
            self.emit(EndpointOutput::Transmit(Transmit { to: src, data }));
        }
        Some(conn)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Rung 4: confirmation (rulings 290, 291, 294, 296, 298, 300, 301)
    // ═══════════════════════════════════════════════════════════════════

    /// A Data packet addressed to an unconfirmed session. `None` iff
    /// `our_index` names none (the caller then routes as before).
    ///
    /// A record that does not open, or that the window refuses, is dropped
    /// and changes nothing (ruling 290). The first that opens mints the
    /// confirmation value, and with it, in this order: the guard record
    /// written and committed in one step (ruling 298 item 3: the maximum),
    /// ruling 294's RD6 on whatever row the static held (a LIVE connection
    /// replaced, a pending dial cancelled or completed in place), a
    /// key-holder pin, the LIVE row with this timestamp as its basis, and
    /// the connection born **now** at the confirming source with no roam,
    /// to which the confirming datagram is then delivered as an ordinary
    /// receive (ruling 300: install pin first, then the record). RD6's
    /// answer-order discard follows, after the confirmation is queued.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn kem_unconfirmed_data(
        &mut self,
        now: Instant,
        src: SocketAddr,
        our_index: u32,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        datagram: &[u8],
    ) -> Option<Disposition> {
        if !self.kem.unconfirmed.contains(our_index) {
            return None;
        }
        let mut scratch = ::core::mem::take(&mut self.kem.scratch);
        let confirmation = self.kem.unconfirmed.open_confirming(
            now,
            our_index,
            counter,
            ad,
            ciphertext,
            &mut scratch,
        );
        self.kem.scratch = scratch;
        let Some(confirmation) = confirmation else {
            return Some(Disposition::Done);
        };
        let Some(confirmed) = self.kem.unconfirmed.release(confirmation) else {
            debug_assert!(false, "the session the value was minted on is held");
            return Some(Disposition::Done);
        };

        let key = confirmed.peer_static.as_ref().to_vec();

        // Rulings 290 and 298 item 3: record and commit in one step; the
        // entry is created if it was evicted or aged out meanwhile.
        let record = self.guard.record(&key, confirmed.timestamp, now);
        self.guard.commit(record);
        // Ruling 294's RD6 (slice S7): the confirmed session becomes the
        // connection to its static, so whatever row the static holds goes
        // now: a LIVE connection is replaced, a pending dial cancelled, or
        // (internal route) the dial receives this session in place. Its pin
        // is released before the new one is taken: pins are counted, not
        // owned, and a dialled LIVE row may hold none (its dial pinned only
        // an entry that existed at the mint), so releasing after would take
        // the new pin. The record above keeps the entry through the release.
        let conn = self.kem_rd6_clear_row(now, &key, confirmed.route, confirmed.conn);
        // Ruling 290: the key-holder pin is taken after the record exists.
        // `Retired` releases it, as for every LIVE row.
        let _pinned = self.guard.pin(&key, PinKind::KeyHolder);
        if conn != confirmed.conn {
            // The in-place delivery: the index route names the dial's
            // connection from here on.
            self.indices.insert_session(our_index, conn);
        }
        let answer_seq = confirmed.answer_seq;
        self.statics.insert(
            key.clone(),
            StaticEntry {
                conn,
                state: StaticState::Live,
                dialled: None,
                replacement_basis: Some(confirmed.timestamp),
                guard_exempt: false,
            },
        );

        let session = EstablishedSession {
            anchor: src,
            ..confirmed.established
        };
        // Ruling 301: message 1 is credited, and message 2 charged, only
        // when the confirming datagram comes from message 1's source; the
        // confirming datagram itself is credited by the delivery below.
        let (msg1_credit, msg2_sent) = if src == confirmed.msg1_src {
            (confirmed.msg1_credit, confirmed.msg2_sent)
        } else {
            (0, 0)
        };
        let mut born =
            Connection::established_kem(now, confirmed.sub_seed, session, msg1_credit, msg2_sent);
        born.handle_datagram(now, src, datagram);
        self.kem
            .outcomes
            .push_back(KemOutcome::Confirmed(conn, Box::new(born)));
        // RD6's answer-order discard, queued after the confirmation it
        // follows from (ruling 296 item 5 (f); ruling 299: "at that
        // instant").
        self.kem_rd6_discard_answered_before(&key, answer_seq);
        Some(Disposition::Done)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Endings without confirmation (ruling 296 item 5)
    // ═══════════════════════════════════════════════════════════════════

    /// Ruling 296's reaper: a silent step of `handle_timeout`.
    pub(super) fn reap_unconfirmed(&mut self, now: Instant) {
        for session in self.kem.unconfirmed.reap(now) {
            self.end_unconfirmed(session, NeverConfirmed::Reaped);
        }
    }

    /// Ending (d), the application's accept handle dropped (S10 wires it).
    pub(crate) fn discard_unconfirmed(&mut self, conn: ConnectionId) -> bool {
        match self.kem.unconfirmed.remove_by_conn(conn) {
            Some(session) => {
                self.end_unconfirmed(session, NeverConfirmed::Discarded);
                true
            }
            None => false,
        }
    }

    /// Every ending sends nothing (ruling 296 item 4): the route is
    /// dropped and the cause queued for the shell, whose accept handle it
    /// resolves. A session answered on §6.6's internal route has no handle
    /// (ruling 296 item 4: "There the end is a silent drop traced at
    /// slither::policy, and our own pending dial and its Connecting are
    /// unaffected"): its ending is traced and queues nothing.
    pub(super) fn end_unconfirmed(
        &mut self,
        session: UnconfirmedSession<I::Suite, PublicKeyOf<I>>,
        cause: NeverConfirmed,
    ) {
        self.indices.remove_session(session.our_index());
        match session.route() {
            AnswerRoute::Staged => self
                .kem
                .outcomes
                .push_back(KemOutcome::NeverConfirmed(session.conn(), cause)),
            AnswerRoute::Internal => tracing::debug!(
                target: "slither::policy",
                event = "kem_internal_unconfirmed_ended",
                ?cause,
                "a session answered on the internal route ended unconfirmed"
            ),
        }
    }

    /// The next KEM outcome, oldest first (S10 drains it). The queue is
    /// unbounded and is not part of `poll_output`'s drain: a driver that
    /// does not call this leaves every outcome queued.
    pub(crate) fn take_kem_outcome(&mut self) -> Option<KemOutcome<I::Suite>> {
        self.kem.outcomes.pop_front()
    }

    // ═══════════════════════════════════════════════════════════════════
    // Test readers
    // ═══════════════════════════════════════════════════════════════════

    /// Test-only: the unconfirmed set.
    #[cfg(test)]
    pub(crate) fn unconfirmed(&self) -> &UnconfirmedSet<I::Suite, PublicKeyOf<I>> {
        &self.kem.unconfirmed
    }

    /// Test-only: set ruling 296's bound and lifetime.
    #[cfg(test)]
    pub(crate) fn set_unconfirmed_limits(&mut self, cap: usize, lifetime: std::time::Duration) {
        self.kem.unconfirmed.set_limits(cap, lifetime);
    }

    /// Test-only: ruling 293's fault count on the entry's current bytes.
    #[cfg(test)]
    pub(crate) fn kem_decap_faults(&self, id: IntroId) -> u8 {
        let digest = self.intros.get(id).map(|e| msg1_digest(&e.msg1));
        match (self.kem.decap_faults.get(&id), digest) {
            (Some(&(seen, n)), Some(digest)) if seen == digest => n,
            _ => 0,
        }
    }

    /// Test-only: record and commit a guard entry for `key` at `now`, as
    /// a confirmation does, without a handshake (fills the guard's
    /// unpinned tier for the recency test, ruling 298's mitigation (iii)).
    #[cfg(test)]
    pub(crate) fn guard_fill_for_test(&mut self, key: &[u8], ts: Timestamp, now: Instant) {
        let record = self.guard.record(key, ts, now);
        self.guard.commit(record);
    }
}
