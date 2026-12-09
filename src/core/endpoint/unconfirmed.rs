//! Ruling 296's unconfirmed responder sessions, and ruling 291's
//! confirmation value (KEM suites only).
//!
//! On pqIK and pqIKpsk1 the responder answers a message 1 whose static is
//! only *claimed*: message 2 is written to whoever holds the claimed key or
//! to nobody, and the initiator is proven only by its first record that
//! opens under the session's receive half and that §7.2's window marks
//! fresh (ruling 290). Between message 2 and that record the session is
//! **unconfirmed**: it is not Live, no `Connection` exists for it (ruling
//! 292 item 2), and nothing lasting has been written on its claim (ruling
//! 290's D1).
//!
//! This module holds those sessions in **one endpoint-wide set** (ruling
//! 296): bounded, with the oldest by creation evicted when a newcomer
//! arrives at the bound (a newcomer is never refused on the count), and
//! reaped a fixed lifetime after creation. No per-claimed-static and no
//! per-source bound or index exists: a session is reached only through the
//! receiver index slither minted for it.
//!
//! # The confirmation value (ruling 291)
//!
//! [`Confirmation`] can be constructed at exactly one place,
//! [`UnconfirmedSet::open_confirming`], on the first `Some` that
//! `Session::open` returns for an unconfirmed session. Its constructor is
//! private to this module, so the single site is a visibility fact rather
//! than a convention. It is neither `Clone` nor `Copy`, and it is bound to
//! the session it was minted on (that session's answer sequence number and
//! receiver index): [`UnconfirmedSet::release`] takes it by value and
//! releases the claims stored with **that** session only (ruling 291).
//!
//! The values of the bound and the lifetime are provisional: ruling 296
//! lists both under "To be fixed by measurement" (see [`default_cap`] and
//! [`crate::constants::kem::UNCONFIRMED_LIFETIME`]).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::core::connection::session::Session;
use crate::core::{ConnSeed, ConnectionId, EstablishedSession, Timestamp};
use crate::packet::SessionKeys;

/// Ruling 291's confirmation value: proof that a record from the
/// initiator opened, window-fresh, under one unconfirmed session's receive
/// half.
///
/// Crate-private, not `Clone`, not `Copy`, constructed only inside
/// [`UnconfirmedSet::open_confirming`]. Every transition that needs a
/// proven initiator goes through [`UnconfirmedSet::release`], which
/// consumes it.
#[must_use = "a confirmation is spent by `UnconfirmedSet::release`"]
#[derive(Debug)]
pub(crate) struct Confirmation {
    answer_seq: u64,
    our_index: u32,
}

impl Confirmation {
    /// The one constructor. Private: its only caller is
    /// [`UnconfirmedSet::open_confirming`].
    fn mint(answer_seq: u64, our_index: u32) -> Self {
        Self {
            answer_seq,
            our_index,
        }
    }

    /// The receiver index of the session this value was minted on.
    #[allow(dead_code)] // INTEGRATION (S7): read by slice S7's scan (ruling 294's RD5, RD6).
    pub(crate) fn our_index(&self) -> u32 {
        self.our_index
    }
}

/// A claim held by an unconfirmed session: readable for refusal through
/// [`unverified`](Self::unverified), and released as the peer's only by
/// the confirmation value of the session it belongs to.
///
/// Slither's own type, wrapping a bare value the KEM ladder read through
/// hiss's `Claimed::unverified` view: hiss's claim types stay at the seam,
/// and what an unconfirmed session stores is tied to that session's answer
/// sequence number instead.
pub(crate) struct UnconfirmedClaim<T> {
    value: T,
    answer_seq: u64,
}

impl<T> UnconfirmedClaim<T> {
    /// The claimed value, **unproven**: for a refusal only (ruling 290).
    pub(crate) fn unverified(&self) -> &T {
        &self.value
    }

    fn release(self, confirmation: &Confirmation) -> Option<T> {
        (self.answer_seq == confirmation.answer_seq).then_some(self.value)
    }
}

/// Why an unconfirmed session ended without confirmation. Ruling 292 op3's
/// never-confirmed cause, carried crate-private; its public shape is S10's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NeverConfirmed {
    /// Ruling 296 item 5 (b): the bound was full and this was the oldest.
    Evicted,
    /// Ruling 296 item 5 (c): its lifetime ran out.
    Reaped,
    /// Ruling 296 item 5 (d): the application dropped its accept handle.
    Discarded,
    /// Ruling 296 item 5 (e), ruling 294's RD5: message 2 of our own
    /// current attempt to the session's claimed static arrived.
    DiscardedAtOurMessage2,
    /// Ruling 296 item 5 (f), ruling 294's RD6: another unconfirmed session
    /// for the same claimed static, answered after this one, confirmed.
    DiscardedByLaterConfirmation,
}

/// Which route answered an unconfirmed session's message 1 (ruling 294):
/// it decides, at confirmation, what RD6's cancel of a pending dial does,
/// and whether the session's endings have a handle to resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnswerRoute {
    /// The application drove the chain and its final verb answered: an
    /// accept handle (slice S10) waits on the session.
    Staged,
    /// §6.6's internal route answered it while we lost the tie-break: no
    /// handle exists; a pending dial to the static receives it at
    /// confirmation.
    Internal,
}

/// One unconfirmed responder session (ruling 296 item 6's contents).
///
/// No private key and no provider handle; no guard pin; no static-map row.
pub(crate) struct UnconfirmedSession<C: SessionKeys, K> {
    conn: ConnectionId,
    sub_seed: ConnSeed,
    session: Session<C>,
    msg1_src: SocketAddr,
    claimed_static: UnconfirmedClaim<K>,
    claimed_timestamp: UnconfirmedClaim<Timestamp>,
    created_at: Instant,
    answer_seq: u64,
    msg1_credit: u64,
    msg2_sent: u64,
    route: AnswerRoute,
}

/// What [`UnconfirmedSet::release`] hands back: the session's parts, its
/// claims now released as the peer's.
///
/// Its fields are readable crate-wide, but it has one private field, so
/// only this module can build one, and this module builds it only in
/// [`UnconfirmedSet::release`], which consumes a [`Confirmation`]. A
/// transition that takes a `Confirmed` therefore cannot run without the
/// confirmation value having been spent on the same session.
pub(crate) struct Confirmed<C: SessionKeys, K> {
    /// The connection id reserved at message 2.
    pub(crate) conn: ConnectionId,
    /// §16.6's sub-seed, drawn at message 2 before the index.
    pub(crate) sub_seed: ConnSeed,
    /// The session's halves and indices (its anchor is still message 1's
    /// source: the caller sets the confirming source).
    pub(crate) established: EstablishedSession<C>,
    /// Message 1's source.
    pub(crate) msg1_src: SocketAddr,
    /// The static, proven by the confirming record.
    pub(crate) peer_static: K,
    /// §5.2's timestamp, released with the static.
    pub(crate) timestamp: Timestamp,
    /// Message 1's canonical first copies' wire bytes (ruling 301 item 2).
    pub(crate) msg1_credit: u64,
    /// Message 2's wire bytes, sent once to message 1's source.
    pub(crate) msg2_sent: u64,
    /// The route that answered message 1.
    pub(crate) route: AnswerRoute,
    /// The session's answer-order number (ruling 294's RD6 reads it).
    pub(crate) answer_seq: u64,
    /// Private: keeps every construction of a `Confirmed` in this module.
    _released: (),
}

impl<C: SessionKeys, K> UnconfirmedSession<C, K> {
    /// A session answered at `created_at` (message 2's instant).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conn: ConnectionId,
        sub_seed: ConnSeed,
        session: Session<C>,
        msg1_src: SocketAddr,
        claimed_static: K,
        claimed_timestamp: Timestamp,
        created_at: Instant,
        answer_seq: u64,
        msg1_credit: u64,
        msg2_sent: u64,
        route: AnswerRoute,
    ) -> Self {
        Self {
            conn,
            sub_seed,
            session,
            msg1_src,
            claimed_static: UnconfirmedClaim {
                value: claimed_static,
                answer_seq,
            },
            claimed_timestamp: UnconfirmedClaim {
                value: claimed_timestamp,
                answer_seq,
            },
            created_at,
            answer_seq,
            msg1_credit,
            msg2_sent,
            route,
        }
    }

    /// The route that answered message 1.
    pub(crate) fn route(&self) -> AnswerRoute {
        self.route
    }

    /// The connection id reserved for this session at message 2.
    pub(crate) fn conn(&self) -> ConnectionId {
        self.conn
    }

    /// Our receiver index, the session's only route.
    pub(crate) fn our_index(&self) -> u32 {
        self.session.established().our_index
    }

    /// Message 1's source.
    pub(crate) fn msg1_src(&self) -> SocketAddr {
        self.msg1_src
    }

    /// Message 2's instant.
    #[allow(dead_code)] // INTEGRATION (S7): read by slice S7's scan (ruling 294's RD5, RD6).
    pub(crate) fn created_at(&self) -> Instant {
        self.created_at
    }

    /// The endpoint-wide answer-order number taken at message 2 (ruling
    /// 294's RD6 reads it; slice S7).
    pub(crate) fn answer_seq(&self) -> u64 {
        self.answer_seq
    }

    /// The claimed static, for a refusal or for slice S7's scan by claimed
    /// static (ruling 294: "a scan, not an index keyed on the claimed
    /// static").
    pub(crate) fn claimed_static(&self) -> &UnconfirmedClaim<K> {
        &self.claimed_static
    }

    /// The claimed timestamp, for a refusal only.
    pub(crate) fn claimed_timestamp(&self) -> &UnconfirmedClaim<Timestamp> {
        &self.claimed_timestamp
    }

    fn deadline(&self, lifetime: Duration) -> Option<Instant> {
        self.created_at.checked_add(lifetime)
    }

    fn is_bound_to(&self, confirmation: &Confirmation) -> bool {
        self.answer_seq == confirmation.answer_seq && self.our_index() == confirmation.our_index
    }
}

/// Ruling 296's one endpoint-wide set.
///
/// Keyed by our receiver index, the route every Data packet names, so the
/// question a KEM endpoint asks of every Data datagram (does this index
/// name an unconfirmed session?) costs one hash lookup whatever the set
/// holds. Two ordered indexes give the rest without a scan: the oldest by
/// creation (eviction, the next reap instant and the reap itself) and the
/// answer order (`iter`).
pub(crate) struct UnconfirmedSet<C: SessionKeys, K> {
    /// The sessions, keyed by our receiver index.
    sessions: HashMap<u32, UnconfirmedSession<C, K>>,
    /// `(created_at, answer_seq, our_index)` of every session: the first
    /// is the oldest by creation, ties to the earlier answer. Its
    /// `created_at + lifetime` is also the earliest reap instant, since the
    /// lifetime is the same for every session.
    by_creation: BTreeSet<(Instant, u64, u32)>,
    /// `(answer_seq, our_index)` of every session: the answer order (which
    /// is creation order for a monotone clock).
    by_answer: BTreeSet<(u64, u32)>,
    cap: usize,
    lifetime: Duration,
    /// Ruling 294's endpoint-wide answer-order counter, taken when message
    /// 2 is written, on either route (RD6; slice S7 reads it).
    next_answer_seq: u64,
    /// Test-only: confirmation values minted so far.
    #[cfg(test)]
    minted: u64,
}

impl<C: SessionKeys, K> UnconfirmedSet<C, K> {
    /// An empty set holding at most `cap` sessions (at least one: a
    /// newcomer is never refused on the count) for `lifetime` each.
    pub(crate) fn new(cap: usize, lifetime: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            by_creation: BTreeSet::new(),
            by_answer: BTreeSet::new(),
            cap: cap.max(1),
            lifetime,
            next_answer_seq: 0,
            #[cfg(test)]
            minted: 0,
        }
    }

    /// Take the next answer-order number. Strictly increasing over the
    /// endpoint's life until it saturates at `u64::MAX` (unreachable in
    /// practice), after which it repeats.
    pub(crate) fn take_answer_seq(&mut self) -> u64 {
        let seq = self.next_answer_seq;
        self.next_answer_seq = self.next_answer_seq.saturating_add(1);
        seq
    }

    /// Remove the session at `our_index` from the map and both orders.
    fn take(&mut self, our_index: u32) -> Option<UnconfirmedSession<C, K>> {
        let session = self.sessions.remove(&our_index)?;
        self.by_creation
            .remove(&(session.created_at, session.answer_seq, our_index));
        self.by_answer.remove(&(session.answer_seq, our_index));
        Some(session)
    }

    /// Admit `session`. At the bound the oldest by creation (ties: the
    /// earlier answer) is evicted and returned; the newcomer is never
    /// refused (ruling 296 item 1).
    pub(crate) fn insert(
        &mut self,
        session: UnconfirmedSession<C, K>,
    ) -> Option<UnconfirmedSession<C, K>> {
        let our_index = session.our_index();
        // The index table mints each receiver index once, so a held
        // session never shares one with a newcomer.
        debug_assert!(
            !self.sessions.contains_key(&our_index),
            "a receiver index is held by one session"
        );
        let _stale = self.take(our_index);
        let evicted = if self.sessions.len() >= self.cap {
            self.by_creation
                .first()
                .map(|&(_, _, oldest)| oldest)
                .and_then(|oldest| self.take(oldest))
        } else {
            None
        };
        self.by_creation
            .insert((session.created_at, session.answer_seq, our_index));
        self.by_answer.insert((session.answer_seq, our_index));
        self.sessions.insert(our_index, session);
        evicted
    }

    /// Whether `our_index` routes to an unconfirmed session.
    pub(crate) fn contains(&self, our_index: u32) -> bool {
        self.sessions.contains_key(&our_index)
    }

    /// Open one record on the unconfirmed session at `our_index`.
    ///
    /// `None` is a silent drop that moves nothing but the AEAD attempt
    /// (ruling 290: a failed open is not evidence against the peer). On the
    /// first `Some` the confirmation value is minted: **this is its one
    /// constructor call** (ruling 291). The opened plaintext is not
    /// returned: the born connection opens the same record again in its
    /// own window (hiss's `decrypt_at` opens one counter repeatedly).
    pub(crate) fn open_confirming(
        &mut self,
        now: Instant,
        our_index: u32,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        scratch: &mut Vec<u8>,
    ) -> Option<Confirmation> {
        let entry = self.sessions.get_mut(&our_index)?;
        entry
            .session
            .open(now, counter, ad, ciphertext, scratch)
            .map(|_| ())?;
        #[cfg(test)]
        {
            self.minted += 1;
        }
        Some(Confirmation::mint(entry.answer_seq, our_index))
    }

    /// Spend `confirmation`: remove the session it was minted on and
    /// release that session's claims. `None` iff the session is gone, which
    /// nothing between `open_confirming` and this call can cause.
    pub(crate) fn release(&mut self, confirmation: Confirmation) -> Option<Confirmed<C, K>> {
        if !self
            .sessions
            .get(&confirmation.our_index)?
            .is_bound_to(&confirmation)
        {
            return None;
        }
        let session = self.take(confirmation.our_index)?;
        let peer_static = session.claimed_static.release(&confirmation)?;
        let timestamp = session.claimed_timestamp.release(&confirmation)?;
        Some(Confirmed {
            conn: session.conn,
            sub_seed: session.sub_seed,
            established: session.session.into_established(),
            msg1_src: session.msg1_src,
            peer_static,
            timestamp,
            msg1_credit: session.msg1_credit,
            msg2_sent: session.msg2_sent,
            route: session.route,
            answer_seq: session.answer_seq,
            _released: (),
        })
    }

    /// Remove the session at `our_index`, unconfirmed: ruling 294's RD5
    /// and RD6 scans end the sessions they find through this (ruling 296
    /// item 5 (e) and (f)).
    pub(crate) fn remove(&mut self, our_index: u32) -> Option<UnconfirmedSession<C, K>> {
        self.take(our_index)
    }

    /// Remove the session reserved under `conn`, unconfirmed (ruling 296
    /// item 5 (d), the handle drop; slice S10 wires it).
    pub(crate) fn remove_by_conn(
        &mut self,
        conn: ConnectionId,
    ) -> Option<UnconfirmedSession<C, K>> {
        let our_index = self.sessions.values().find(|s| s.conn == conn)?.our_index();
        self.take(our_index)
    }

    /// Remove every session whose lifetime has run out at `now`: reaped at
    /// `created_at + lifetime`, not before (ruling 296 item 2). Oldest by
    /// creation first; touches nothing when no session is due.
    pub(crate) fn reap(&mut self, now: Instant) -> Vec<UnconfirmedSession<C, K>> {
        let mut reaped = Vec::new();
        while let Some(&(_, _, our_index)) = self.by_creation.first() {
            // Every later session was created no earlier, so its deadline
            // is no earlier either (or not representable): stop at the
            // first that is not due.
            let due = self
                .sessions
                .get(&our_index)
                .and_then(|s| s.deadline(self.lifetime))
                .is_some_and(|d| d <= now);
            if !due {
                break;
            }
            match self.take(our_index) {
                Some(session) => reaped.push(session),
                None => {
                    debug_assert!(false, "every ordered index names a held session");
                    break;
                }
            }
        }
        reaped
    }

    /// The earliest reap instant, for the endpoint's `Timeout`.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.by_creation
            .first()
            .and_then(|(_, _, our_index)| self.sessions.get(our_index))
            .and_then(|s| s.deadline(self.lifetime))
    }

    /// The sessions, in answer order: slice S7's scan by claimed static.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &UnconfirmedSession<C, K>> {
        self.by_answer
            .iter()
            .filter_map(|(_, our_index)| self.sessions.get(our_index))
    }

    /// How many sessions are held.
    pub(crate) fn len(&self) -> usize {
        self.sessions.len()
    }

    /// The bound.
    pub(crate) fn cap(&self) -> usize {
        self.cap
    }

    /// The lifetime.
    pub(crate) fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Test-only: replace the bound and the lifetime (ruling 296's values
    /// are provisional; the acceptance tests set their own).
    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, cap: usize, lifetime: Duration) {
        self.cap = cap.max(1);
        self.lifetime = lifetime;
    }

    /// Test-only: confirmation values minted so far.
    #[cfg(test)]
    pub(crate) fn minted(&self) -> u64 {
        self.minted
    }
}

/// Ruling 296's default bound, derived from ruling 302's token bucket as
/// ruling 296's first open point recommends: `burst + rate × lifetime`
/// (216 at 50/s, burst 16 and a 4 s lifetime). Saturating; never below 1.
///
/// **PROVISIONAL, not a decision**: ruling 296 lists the bound's value
/// under "To be fixed by measurement", and its recommendation of this
/// formula awaits the maintainer.
pub(crate) fn default_cap(rate_per_sec: u32, burst: u32, lifetime: Duration) -> usize {
    let per_lifetime = u128::from(rate_per_sec).saturating_mul(lifetime.as_millis()) / 1000;
    let total = per_lifetime.saturating_add(u128::from(burst));
    usize::try_from(total).unwrap_or(usize::MAX).max(1)
}
