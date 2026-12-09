//! §17.1 — the per-remote-static greatest-initiation-timestamp guard.
//!
//! One entry per peer static, holding the greatest initiation timestamp
//! (§5.3) we have ever **recorded** for it. An initiation strictly greater
//! than the entry passes; anything else is a replay. Where we have recorded
//! nothing the check passes vacuously.
//!
//! # Every write site is post-`ss`, or a KEM confirmation
//!
//! On the KEM suites (pqIK, pqIKpsk1) there is no `ss`, and the one write
//! site is the responder's **confirmation**: the first record from the
//! initiator that opens under the session's receive half and is
//! window-fresh (rulings 290, 298; `kem_responder.rs`, slice S5). Nothing
//! is recorded at `complete()` or at message 2, and the write records and
//! commits in one step, so the next section's provisional record does not
//! arise there. The rest of this section is the classical suites'.
//!
//! §17.1 has four write sites and all four sit **after** the proving `ss`,
//! so **only a key-holder can write a guard entry**, and all four are now
//! implemented: `authenticate()` on the staged path — §6.4's **re-homed**
//! candidate is not checked there: `accept()`'s re-home walk
//! (`staged.rs`) checks and records it itself, after the candidate's own
//! `ss`, through the same `prove()` `authenticate()` uses — §6.6 step 4's
//! tie-break admit, and §6.7's winner-side record (by either of §6.6's two
//! routes).
//! `[corrected 2026/08/18 — ruling 264]`
//! [`GuardEntry::exempt_until`] was shaped for the last two from the start,
//! and ruling 91 spent it as predicted — one added call
//! ([`TimestampGuard::extend_exemption`]), no migration.
//!
//! **The initiator path never touches this.** §17.1: for a static we only
//! ever dialled "we hold no entry at all — every §17.1 write site is a
//! post-`ss` read of an *inbound* msg1, and a `connect()` completed by msg2
//! writes nothing".
//!
//! # The write is provisional until `accept()`
//!
//! Mitigation **(i) no-orphan-on-reject**: *"a static authenticated and
//! then rejected without ever being accepted writes no orphan (its record
//! drops with the chain; a pre-existing entry reverts)"*, and the revert
//! applies "whether the rejection is a dropped chain or an `accept()` that
//! returns `AcceptError::Stale`". So `authenticate()` hands the chain a
//! [`ProvisionalRecord`], and every path that ends the chain without
//! accepting reverts it. This is the single most consequential line in the
//! guard: the failure is silent, permanent, and blocks a real peer's next
//! genuine initiation.
//!
//! # Several chains for one static (**PROVISIONAL Q12(a)**)
//!
//! The revert used to restore the **absolute** previous value. With one
//! chain in flight per static that is the same thing as removing the
//! chain's own record; with two it is not — rejecting the older chain wrote
//! back a value from before the newer chain's record, **erasing** a record
//! still held by a live chain, and rejecting the newer one could restore
//! the record of a chain already rejected. The guard now keeps, per static,
//! the greatest **committed** record and the set of **outstanding**
//! provisional ones, and answers
//!
//! > `greatest(key) = max(committed ∪ outstanding)`
//!
//! A provisional record is outstanding from [`record`](TimestampGuard::record)
//! until its [`commit`](TimestampGuard::commit) or
//! [`revert`](TimestampGuard::revert); a committed one leaves only by
//! orphan aging or LRU eviction, as before. With one chain per static this
//! is exactly the old behaviour. (The re-home walk's contract, Part 3, G1.
//! The rejected alternative — "revert only if the current value is still
//! mine" — restores a reverted chain's record in the two-chain case.)
//!
//! # Pinning
//!
//! An entry is pinned — never evicted, never aged — while a live
//! connection, an in-flight outbound pending, **or a staged mid-state**
//! exists for its static. A mid-state exists from `read_identity()`, when
//! the static is still merely *claimed*, which §17.1 addresses directly: a
//! pin **never creates an entry**, it only "flips a bit on an entry a
//! key-holder already wrote". So [`TimestampGuard::pin`] on an absent key
//! is a no-op, not an insert — that is what keeps the bounded exception to
//! §6.1's nothing-durable rule bounded.
//!
//! `pins` is a **count**, not a flag: a static can hold a mid-state and an
//! outbound pending at once (that is §5.4's PENDING row), and a flag would
//! lose the second pin on the first release, unpinning a live entry.
//!
//! **[RATIFIED 2026/08/15 — ruling 77]** Pins come in two kinds
//! ([`PinKind`]). Both bar eviction; only a **key-holder** release starts
//! the aging clock below. A pin taken at `read_identity()` is a *claimed*
//! static's and proves nothing — so an unauthenticated party naming a
//! static that already holds an entry must not be able to move that
//! entry's timer.
//!
//! # The orphan clock starts at release (**ruling 73**)
//!
//! An entry ages from the instant its **last pin is released**, never from
//! its last admission: §17.1 defines an orphan as a *dead-connection*
//! entry, and an entry cannot age as an orphan before it is one. The two
//! clocks are kept apart on the entry — [`GuardEntry::last_admitted`] is
//! mitigation (iii)'s LRU recency and stays admission-only,
//! [`GuardEntry::orphaned_at`] is the aging clock — because collapsing them
//! deletes the guard for the longest-lived connections at exactly the
//! moment a captured initiation becomes replayable.

use std::collections::HashMap;
use std::time::Instant;

use crate::constants;
use crate::core::{Deadline, Timestamp};

/// What a §17.1 pin proves about whoever holds it. **Ruling 77.**
///
/// Both kinds bar eviction — §17.1's bullet is unchanged — but only a
/// [`KeyHolder`](PinKind::KeyHolder) release starts ruling 73's orphan
/// clock. Reaching [`Claimed`](PinKind::Claimed) costs 1 DH and proves
/// **nothing**: §6.1 is explicit that the claimed static is
/// attacker-choosable. So without this split anyone able to send a
/// mac1-valid msg1 naming a static that already holds an entry could
/// restart that entry's clock at will and defer mitigation (ii)
/// indefinitely. §17.1 states the principle: this is §6.1's "nothing
/// durable may be keyed on the claimed static" reaching one step further —
/// not merely no new durable state, but **no control over the lifetime of
/// existing state**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinKind {
    /// A staged chain at §6.1's stage 1. Attacker-choosable.
    Claimed,
    /// A live connection, an in-flight outbound pending, or a `Proven`
    /// chain — every one of which took the peer's key to reach.
    KeyHolder,
}

/// One provisional record still outstanding on a [`GuardEntry`].
/// **PROVISIONAL Q12(a).**
#[derive(Debug, Clone)]
pub(crate) struct Outstanding {
    /// The [`ProvisionalRecord`] this belongs to.
    id: u64,
    /// The recorded candidate.
    timestamp: Timestamp,
    /// [`GuardEntry::last_admitted`] as it was just before this record.
    prev_recency: Instant,
    /// [`GuardEntry::recency_writer`] as it was just before this record.
    prev_writer: Option<u64>,
}

/// One static's guard state.
#[derive(Debug, Clone)]
pub(crate) struct GuardEntry {
    /// The greatest **committed** initiation timestamp for this static: a
    /// record `accept()` made permanent, or one of the tie-break's
    /// permanent-on-the-spot writes.
    ///
    /// `None` together with an empty [`outstanding`](GuardEntry::outstanding)
    /// means **an entry that exists only to hold a pin** (or an
    /// exemption): its record was reverted by mitigation (i) while
    /// something else still pinned it, so the entry cannot be removed but
    /// must not keep the value. §17.1 says the record "drops with the
    /// chain", not merely that an unpinned entry is deleted — so this case
    /// has to be representable, or a second pin turns
    /// authenticate-then-drop back into an orphan mint.
    pub(crate) committed: Option<Timestamp>,
    /// The provisional records still outstanding — one per chain that has
    /// authenticated this static and been neither accepted nor ended.
    /// **PROVISIONAL Q12(a).** At most one element in every flow but
    /// several handles for one peer.
    pub(crate) outstanding: Vec<Outstanding>,
    /// Live connections + in-flight pendings + staged mid-states.
    ///
    /// **All** pins, of either [`PinKind`]: this is the count §17.1's
    /// "never evicted, never aged while pinned" rests on, and ruling 77
    /// left it alone.
    pub(crate) pins: u32,
    /// The subset of [`pins`](GuardEntry::pins) that are
    /// [`PinKind::KeyHolder`]. **Ruling 77.**
    ///
    /// The orphan clock is stamped when *this* reaches zero, not when
    /// `pins` does. A lingering `Claimed` pin therefore still suspends
    /// aging — [`age_deadline`](GuardEntry::age_deadline) tests `pins` —
    /// but the instant the window will be measured from is already fixed,
    /// and the `Claimed` holder cannot move it.
    pub(crate) keyholder_pins: u32,
    /// §6.6/§6.7's `HANDSHAKE_GIVEUP` extension past the connection's
    /// death, written by [`extend_exemption`](TimestampGuard::extend_exemption)
    /// at the instant the entry's last §17.1 pin is released — which is the
    /// instant §17.1 dates the window from, for both of the cases it names.
    /// The outer `Option` distinguishes no exemption from an enabled one;
    /// [`Deadline::Unreachable`] distinguishes an enabled exemption beyond
    /// the platform clock's representable horizon (ruling 284).
    pub(crate) exempt_until: Option<Deadline>,
    /// LRU recency. **Admission only** (mitigation (iii)): it refreshes on
    /// a successful post-`ss` record and never on a failed check, which is
    /// what keeps the write path key-holder-only.
    ///
    /// **[RATIFIED 2026/08/15 — ruling 73]** This is the *recency* key and
    /// nothing else. It used to double as the aging clock; it no longer
    /// does. Mitigation (iii) is untouched — only
    /// [`orphaned_at`](GuardEntry::orphaned_at) moved.
    pub(crate) last_admitted: Instant,
    /// The record whose [`record`](TimestampGuard::record) last wrote
    /// [`last_admitted`](GuardEntry::last_admitted), so a revert can tell
    /// whether the recency it would restore is still its own to restore.
    ///
    /// Contract G4: **a revert never moves `last_admitted` later**, and in
    /// the single-chain case restores the pre-record recency exactly as
    /// before. A revert of a record that is no longer the latest writer
    /// leaves the recency where it is (PROVISIONAL Q22 — Appendix B's
    /// "byte-identical" is not met in that multi-chain case).
    pub(crate) recency_writer: Option<u64>,
    /// When this entry became an **orphan** — the instant its last
    /// **key-holder** pin was released ([`PinKind`], ruling 77). `None`
    /// while a key-holder pin is held.
    /// **[RATIFIED 2026/08/15 — rulings 73 and 77]**
    ///
    /// §17.1 defines an orphan as a *dead-connection* entry, so an entry
    /// cannot age **as an orphan** before it is one. Aging from
    /// [`last_admitted`](GuardEntry::last_admitted) instead deleted the
    /// guard for exactly the connections that held it longest: a session
    /// outliving `TS_GUARD_ORPHAN_TTL` carries `last_admitted` frozen at
    /// accept time, so at retirement the entry is *already* past its
    /// deadline and dies at the next sweep with **no orphan window at
    /// all** — precisely when a captured initiation becomes replayable.
    ///
    /// # It is the real instant
    ///
    /// **[RATIFIED 2026/08/15 — ruling 80]** §16.4 now passes `now` to
    /// `handle_connection_event` and `reject`, the two verbs that release a
    /// pin. Both are *mutating* calls, so the invariant §16.4 states — a
    /// `now` on every mutating call, and the cores never read a clock —
    /// always required it; the block was ratified carrying an invariant it
    /// did not satisfy, and the two verbs that had to know the time were
    /// the two not given it. So this stamp is the release instant, with no
    /// watermark, no approximation and no floor to correct one.
    pub(crate) orphaned_at: Option<Instant>,
}

impl GuardEntry {
    /// The greatest record for this static: **contract G1**,
    /// `max(committed ∪ outstanding)`. `None` for a pin-only entry.
    fn greatest(&self) -> Option<Timestamp> {
        let outstanding = self.outstanding.iter().map(|o| o.timestamp).max();
        self.committed.max(outstanding)
    }

    /// Contract G3: an entry with no committed record, no outstanding
    /// provisional record, no pin and no exemption protects nothing and is
    /// removed — the generalisation of the two removal rules that used to
    /// live separately in `revert` and `unpin`.
    fn is_empty(&self) -> bool {
        self.pins == 0 && self.greatest().is_none() && self.exempt_until.is_none()
    }

    fn pinned(&self, now: Instant) -> bool {
        self.pins > 0 || self.exempt_until.is_some_and(|until| !until.is_due(now))
    }

    /// When this entry becomes eligible for aging out, or `None` while a
    /// live pin holds it.
    ///
    /// The test is on **`pins`, of either [`PinKind`]** — ruling 77 narrowed
    /// which release *starts* the clock, not which pin suspends it. §17.1's
    /// "never evicted, never aged" bullet, which a staged mid-state is
    /// named in, is unchanged.
    ///
    /// The `?` on `orphaned_at` is a belt-and-braces `None`: an entry with
    /// no key-holder pin always carries a stamp. Answering `None` — never
    /// swept, never announced — is the safe direction if that invariant is
    /// ever broken, where a fabricated instant would not be.
    ///
    /// Computed without a `now`, so §16.5's min-deadline scan needs no
    /// clock: a `HANDSHAKE_GIVEUP` exemption (§6.6/§6.7, slice 7) simply
    /// pushes the instant out rather than being tested against the present.
    /// A sum beyond the clock horizon remains `Unreachable`, so it is
    /// retained but neither announced nor swept (ruling 284).
    ///
    /// **The clock runs from `orphaned_at`, not `last_admitted`** (ruling
    /// 73). This is the single source of truth for the aging decision —
    /// [`age_orphans`](TimestampGuard::age_orphans) sweeps by it too, so the
    /// announced deadline and the sweep that honours it cannot drift.
    fn age_deadline(&self) -> Option<Deadline> {
        if self.pins > 0 {
            return None;
        }
        let base = Deadline::after(self.orphaned_at?, constants::TS_GUARD_ORPHAN_TTL);
        Some(match self.exempt_until {
            Some(until) if until > base => until,
            _ => base,
        })
    }
}

/// The §17.1 pin a staged chain holds, and what it proves. **Ruling 77.**
///
/// The kind is carried rather than re-derived at release, because a chain
/// that failed mid-verb is [`Poisoned`](super::staged::ChainState::Poisoned)
/// and no longer says what stage it reached. Re-deriving would misclassify
/// exactly the failure paths, and a `KeyHolder` release misclassified as
/// `Claimed` leaves `keyholder_pins` stuck above zero — an entry that never
/// stamps, and so never ages.
#[derive(Debug, Clone)]
pub(crate) struct ChainPin {
    /// The static this chain pins.
    pub(crate) key: Vec<u8>,
    /// What the pin proves, as of now. Upgraded from
    /// [`PinKind::Claimed`] to [`PinKind::KeyHolder`] when the chain's
    /// `ss` lands (`authenticate()`).
    pub(crate) kind: PinKind,
}

/// A provisional §17.1 record, outstanding until it is
/// [committed](TimestampGuard::commit) or
/// [reverted](TimestampGuard::revert). §17.1 mitigation (i);
/// **PROVISIONAL Q12(a)** for its shape.
///
/// Not `Clone`, and `#[must_use]`: under contract G1 a handle dropped
/// without either call would leave its record outstanding — counted in
/// [`greatest`](TimestampGuard::greatest) — for the entry's whole life.
/// Every site that ends a chain says which of the two it means. (The lint
/// does not reach a handle dropped *inside* a removed `IntroEntry`, which
/// is why every chain-removal site also debug-asserts that its entry holds
/// none.)
#[derive(Debug)]
#[must_use = "a provisional guard record must be committed or reverted"]
pub(crate) struct ProvisionalRecord {
    key: Vec<u8>,
    /// Unique for the guard's life, so a handle whose entry was aged or
    /// evicted and later re-created can never match the new entry.
    id: u64,
}

/// §17.1's guard.
#[derive(Debug, Default)]
pub(crate) struct TimestampGuard {
    entries: HashMap<Vec<u8>, GuardEntry>,
    /// The next [`ProvisionalRecord::id`].
    next_record: u64,
}

impl TimestampGuard {
    /// The recorded greatest timestamp for a static, if any — committed or
    /// still provisional (contract G1).
    pub(crate) fn greatest(&self, key: &[u8]) -> Option<Timestamp> {
        self.entries.get(key).and_then(GuardEntry::greatest)
    }

    /// How many provisional records are outstanding for a static. `0` for
    /// an absent entry. Test-only reading (contract G7).
    pub(crate) fn outstanding(&self, key: &[u8]) -> usize {
        self.entries.get(key).map_or(0, |e| e.outstanding.len())
    }

    /// The live pin count for a static: connections + pendings +
    /// mid-states. `0` for an absent entry.
    pub(crate) fn pins(&self, key: &[u8]) -> u32 {
        self.entries.get(key).map_or(0, |e| e.pins)
    }

    /// Whether `candidate` would pass — **strictly** greater, vacuously
    /// true where nothing is recorded.
    pub(crate) fn admits(&self, key: &[u8], candidate: Timestamp) -> bool {
        match self.entries.get(key) {
            Some(entry) => entry.greatest().is_none_or(|g| candidate > g),
            None => true,
        }
    }

    /// Record a candidate that [`admits`](Self::admits) accepted, returning
    /// the provisional handle the caller must later
    /// [`commit`](Self::commit) or [`revert`](Self::revert).
    ///
    /// Refreshes LRU recency, because this is a *successful* record.
    ///
    /// A candidate below the current greatest (the tie-break's re-record of
    /// a timestamp a chain already holds provisionally) cannot lower it:
    /// [`greatest`](Self::greatest) is a maximum (contract G1).
    pub(crate) fn record(
        &mut self,
        key: &[u8],
        candidate: Timestamp,
        now: Instant,
    ) -> ProvisionalRecord {
        let id = self.next_record;
        self.next_record += 1;
        match self.entries.get_mut(key) {
            Some(entry) => {
                entry.outstanding.push(Outstanding {
                    id,
                    timestamp: candidate,
                    prev_recency: entry.last_admitted,
                    prev_writer: entry.recency_writer,
                });
                entry.last_admitted = now;
                entry.recency_writer = Some(id);
            }
            None => {
                self.entries.insert(
                    key.to_vec(),
                    GuardEntry {
                        committed: None,
                        outstanding: vec![Outstanding {
                            id,
                            timestamp: candidate,
                            // Nothing preceded it: a revert that finds the
                            // entry still pinned leaves the recency at this
                            // record's own instant, as the absolute undo did.
                            prev_recency: now,
                            prev_writer: None,
                        }],
                        pins: 0,
                        keyholder_pins: 0,
                        exempt_until: None,
                        last_admitted: now,
                        recency_writer: Some(id),
                        // Born unpinned, so it is an orphan from this
                        // instant (ruling 73).
                        orphaned_at: Some(now),
                    },
                );
            }
        }
        self.evict_if_over_cap(now);
        ProvisionalRecord {
            key: key.to_vec(),
            id,
        }
    }

    /// Make a provisional record permanent: `accept()`'s install, §6.7's
    /// winner-side record, or a tie-break write that is permanent on the
    /// spot.
    ///
    /// A handle whose entry has since been aged or evicted is a no-op — the
    /// same outcome as the old "drop the undo", which made nothing
    /// permanent that the entry no longer held.
    pub(crate) fn commit(&mut self, record: ProvisionalRecord) {
        let Some(entry) = self.entries.get_mut(&record.key) else {
            return;
        };
        let Some(at) = entry.outstanding.iter().position(|o| o.id == record.id) else {
            return;
        };
        let o = entry.outstanding.swap_remove(at);
        entry.committed = entry.committed.max(Some(o.timestamp));
    }

    /// Undo a provisional record. §17.1 mitigation (i).
    ///
    /// **Only this record goes** (contract G1): every committed record and
    /// every other outstanding one stays, so rejecting one of several
    /// handles for a peer cannot erase another's record nor resurrect a
    /// reverted one. Recency is restored when this record is still the last
    /// to have written it, which is the single-chain case exactly (contract
    /// G4). The entry is removed when nothing is left in it (contract G3);
    /// otherwise — something else still pins it — it stays, with this
    /// record's value gone. Without that, a second pin (another chain for
    /// the same static, or a concurrent dial) makes the
    /// authenticate-then-drop flood mint orphans after all, which is the
    /// exact attack mitigation (i) forbids.
    pub(crate) fn revert(&mut self, record: ProvisionalRecord) {
        let Some(entry) = self.entries.get_mut(&record.key) else {
            return;
        };
        let Some(at) = entry.outstanding.iter().position(|o| o.id == record.id) else {
            return;
        };
        let o = entry.outstanding.swap_remove(at);
        if entry.recency_writer == Some(o.id) {
            entry.last_admitted = o.prev_recency;
            entry.recency_writer = o.prev_writer;
        }
        if entry.is_empty() {
            self.entries.remove(&record.key);
        }
    }

    /// Take a pin. **Never creates an entry** (§17.1).
    ///
    /// A [`PinKind::KeyHolder`] pin **clears the orphan clock** (ruling
    /// 73): the entry is not an orphan while a key-holder holds it, so the
    /// window will be measured from the release still to come.
    ///
    /// A [`PinKind::Claimed`] pin leaves the stamp exactly where it was
    /// (ruling 77). It still suspends aging, because
    /// [`GuardEntry::age_deadline`] tests the total; what it cannot do is
    /// move the instant the window runs from.
    pub(crate) fn pin(&mut self, key: &[u8], kind: PinKind) -> bool {
        match self.entries.get_mut(key) {
            Some(entry) => {
                entry.pins = entry.pins.saturating_add(1);
                if kind == PinKind::KeyHolder {
                    entry.keyholder_pins = entry.keyholder_pins.saturating_add(1);
                    entry.orphaned_at = None;
                }
                true
            }
            None => false,
        }
    }

    /// Upgrade a [`PinKind::Claimed`] pin to [`PinKind::KeyHolder`], where
    /// the chain holding it has since proven possession. **Ruling 77.**
    ///
    /// `read_identity()` pins at stage 1, when the static is merely
    /// *claimed*. When `authenticate()`'s `ss` lands the chain becomes
    /// `Proven` and that same pin is a key-holder's — §17.1 names a
    /// `Proven` chain alongside a live connection. Without this the entry
    /// would keep a stamp the key-holder has superseded.
    ///
    /// Guarded against over-counting: a chain proves once, and
    /// `authenticate()` on an already-`Proven` chain returns before
    /// reaching here.
    pub(crate) fn promote_pin(&mut self, key: &[u8]) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if entry.keyholder_pins >= entry.pins {
            debug_assert!(false, "promoting a pin that was never taken");
            return;
        }
        entry.keyholder_pins += 1;
        entry.orphaned_at = None;
    }

    /// Release a pin taken by [`pin`](Self::pin).
    ///
    /// **Rulings 73 and 77: this is where the orphan clock starts** — but
    /// only when the pin being released is a
    /// [`KeyHolder`](PinKind::KeyHolder) one and it was the last of them. A
    /// [`Claimed`](PinKind::Claimed) release leaves the stamp untouched, so
    /// an unauthenticated party naming someone else's static cannot move
    /// the timer.
    ///
    /// **[RATIFIED 2026/08/15 — ruling 80]** `now` is the release instant
    /// itself. Every verb that reaches this one carries a `now`, including
    /// `handle_connection_event` and `reject`, which §16.4 now passes it to
    /// precisely because ruling 73 made them stamp this field.
    pub(crate) fn unpin(&mut self, key: &[u8], kind: PinKind, now: Instant) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        entry.pins = entry.pins.saturating_sub(1);
        if kind == PinKind::KeyHolder {
            entry.keyholder_pins = entry.keyholder_pins.saturating_sub(1);
        }
        // A pin-only entry (record already reverted) has nothing left to
        // protect once its last pin goes, and leaving it would be an orphan
        // with no record — pure bookkeeping the LRU would then have to age.
        // Contract G3: "no record" means no committed record and no
        // outstanding provisional one.
        if entry.is_empty() {
            self.entries.remove(key);
            return;
        }
        // Note the condition is on `keyholder_pins`, not `pins`: a lingering
        // `Claimed` chain still suspends aging, but the instant the window
        // runs from is fixed here, by the key-holder, and stays fixed.
        if kind == PinKind::KeyHolder && entry.keyholder_pins == 0 {
            entry.orphaned_at = Some(now);
        }
    }

    /// §17.1's `HANDSHAKE_GIVEUP` extension, dated by the caller.
    ///
    /// *"An entry written by the internal tie-break's admit step (§6.6 step
    /// 4) or by a **winner-side record** (§6.7, including §6.4's PENDING
    /// branch when we are the tie-break winner) stays exempt from orphan
    /// aging **and** LRU eviction for `HANDSHAKE_GIVEUP` (90 s) after the
    /// connection it belongs to dies."*
    ///
    /// Both halves of that come for free from
    /// [`exempt_until`](GuardEntry::exempt_until), which was shaped for
    /// this and is read by [`GuardEntry::age_deadline`] (aging) and by
    /// [`GuardEntry::pinned`] (the LRU). This is the call the module docs
    /// promised in place of a migration.
    ///
    /// # The instant is the caller's, and it is a floor
    ///
    /// The endpoint knows when the connection died; the guard does not,
    /// and §17.1 dates the window from that death. An existing exemption
    /// is extended, never shortened — a second tie-break write against a
    /// static whose first connection has already died must not pull the
    /// first one's window in. An unreachable extension consequently wins
    /// over every representable extension — and **latches** (ruling 285):
    /// nothing ever lowers or clears `exempt_until`, so an unreachable
    /// extension pins its entry for the table's life, outside the unpinned
    /// cap, retained by aging and eviction alike, and no bound in code
    /// limits how many entries do this. Priced and accepted: it is
    /// reachable only while `now` sits within `HANDSHAKE_GIVEUP` (90 s) of
    /// the platform clock horizon — where the clock cannot represent the
    /// window's end at all — and before ruling 284 the same input
    /// panicked.
    ///
    /// Absent entries are a no-op: like [`pin`](Self::pin), this **never
    /// creates an entry**. An extension exists to protect a record, and
    /// there is nothing to protect where no key-holder ever wrote one.
    pub(crate) fn extend_exemption(&mut self, key: &[u8], until: Deadline) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if entry.exempt_until.is_none_or(|current| until > current) {
            entry.exempt_until = Some(until);
        }
    }

    /// Mitigation (ii): age unpinned orphans out at
    /// [`TS_GUARD_ORPHAN_TTL`](constants::TS_GUARD_ORPHAN_TTL).
    ///
    /// The constant is ruling 70's — an alias of `INTRO_TTL`, so there is
    /// no second place for 15 s to be written down.
    ///
    /// Sweeps by [`age_deadline`](GuardEntry::age_deadline) — the same
    /// function §16.5's min-deadline scan announces, so the two cannot
    /// disagree. That shared reader is also what makes ruling 76's order
    /// benign: a give-up at step (1) releases a pin and stamps it at this
    /// same `now`, so the aging at step (3) reads a **fresh** window rather
    /// than an expired one.
    pub(crate) fn age_orphans(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            entry
                .age_deadline()
                .is_none_or(|deadline| !deadline.is_due(now))
        });
    }

    /// When the next orphan ages out, if any is unpinned. §16.5's third
    /// deadline family.
    pub(crate) fn next_orphan_deadline(&self) -> Option<Instant> {
        self.entries
            .values()
            .filter_map(GuardEntry::age_deadline)
            .filter_map(Deadline::as_instant)
            .min()
    }

    /// Bounded LRU over the **unpinned** tier only.
    ///
    /// A linear scan, not a heap: the tier is capped at
    /// `TS_GUARD_ORPHAN_CAP` (1024) and eviction runs at most once per
    /// successful admission, which is a key-holder-gated event.
    fn evict_if_over_cap(&mut self, now: Instant) {
        while self
            .entries
            .values()
            .filter(|entry| !entry.pinned(now))
            .count()
            > constants::TS_GUARD_ORPHAN_CAP
        {
            let victim = self
                .entries
                .iter()
                .filter(|(_, entry)| !entry.pinned(now))
                .min_by(|a, b| {
                    a.1.last_admitted
                        .cmp(&b.1.last_admitted)
                        .then_with(|| a.0.cmp(b.0))
                })
                .map(|(key, _)| key.clone());
            match victim {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
    }
}

/// The implementer's own unit tests for the guard-undo fix (contract Part 3,
/// **PROVISIONAL Q12(a)**). The story- and core-level tests of the fix
/// (C-G1, C-G1(b), C-G2) are the blind test author's; these pin the
/// primitive's invariant G1, its removal rule G3 and its recency rule G4
/// directly, where the endpoint cannot reach (recency is private).
#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{PinKind, TimestampGuard};
    use crate::core::Timestamp;

    const P: &[u8] = b"peer-static";

    fn ts(n: u32) -> Timestamp {
        Timestamp::new(1_700_000_000, n)
    }

    fn recency(guard: &TimestampGuard) -> Instant {
        guard.entries[P].last_admitted
    }

    /// G1, two outstanding records, older reverted first. The absolute undo
    /// wrote back `None` here (the older record's "no entry before"), erasing
    /// the newer chain's record while that chain still pinned the entry.
    #[test]
    fn reverting_the_older_of_two_outstanding_records_keeps_the_newer() {
        let now = Instant::now();
        let mut g = TimestampGuard::default();
        let r1 = g.record(P, ts(1), now);
        assert!(g.pin(P, PinKind::KeyHolder));
        let r2 = g.record(P, ts(2), now);
        assert!(g.pin(P, PinKind::KeyHolder));
        assert_eq!(g.outstanding(P), 2);

        g.unpin(P, PinKind::KeyHolder, now);
        g.revert(r1);
        assert_eq!(g.greatest(P), Some(ts(2)), "the newer record survives");
        assert_eq!(g.outstanding(P), 1);

        g.unpin(P, PinKind::KeyHolder, now);
        g.revert(r2);
        assert_eq!(g.greatest(P), None);
        assert!(g.entries.is_empty(), "G3: nothing left, entry removed");
    }

    /// G1 with a committed record beneath (the live-connection case): no
    /// order of reverts may leave a reverted chain's value behind, nor lose
    /// the committed one.
    #[test]
    fn reverts_in_either_order_fall_back_to_the_committed_record() {
        for newer_first in [false, true] {
            let now = Instant::now();
            let mut g = TimestampGuard::default();
            let r0 = g.record(P, ts(0), now);
            g.commit(r0);
            assert!(g.pin(P, PinKind::KeyHolder), "the live connection's pin");
            let r1 = g.record(P, ts(1), now);
            let r2 = g.record(P, ts(2), now);
            assert_eq!(g.greatest(P), Some(ts(2)));
            let (first, second) = if newer_first { (r2, r1) } else { (r1, r2) };
            g.revert(first);
            assert_eq!(
                g.greatest(P),
                Some(if newer_first { ts(1) } else { ts(2) }),
                "only the reverted record goes (newer_first = {newer_first})"
            );
            g.revert(second);
            assert_eq!(
                g.greatest(P),
                Some(ts(0)),
                "no orphan of a reverted chain (newer_first = {newer_first})"
            );
            assert_eq!(g.outstanding(P), 0);
        }
    }

    /// A commit makes its record permanent against every later revert of a
    /// sibling, and a revert cannot pull `greatest` below a commit.
    #[test]
    fn a_committed_record_survives_a_siblings_revert() {
        let now = Instant::now();
        let mut g = TimestampGuard::default();
        let r1 = g.record(P, ts(1), now);
        let r2 = g.record(P, ts(2), now);
        g.commit(r2);
        g.revert(r1);
        assert_eq!(g.greatest(P), Some(ts(2)));
        assert_eq!(g.outstanding(P), 0);
        assert!(!g.entries.is_empty(), "a committed record keeps its entry");
    }

    /// The tie-break's re-record of a timestamp below the current greatest
    /// cannot lower it (the absolute-write shape set `greatest` to it).
    #[test]
    fn a_lower_record_does_not_lower_greatest() {
        let now = Instant::now();
        let mut g = TimestampGuard::default();
        let _r2 = g.record(P, ts(2), now);
        let r1 = g.record(P, ts(1), now);
        g.commit(r1);
        assert_eq!(g.greatest(P), Some(ts(2)));
        assert!(!g.admits(P, ts(2)), "the outstanding t2 still guards");
        // `_r2` deliberately left outstanding: this test ends with it.
    }

    /// G4: in the single-chain case a revert restores the pre-record
    /// recency exactly; in the multi-chain case it never moves it later.
    #[test]
    fn a_revert_restores_recency_exactly_alone_and_never_later_otherwise() {
        let p0 = Instant::now();
        let n1 = p0 + Duration::from_secs(1);
        let n2 = p0 + Duration::from_secs(2);
        let mut g = TimestampGuard::default();
        let r0 = g.record(P, ts(0), p0);
        g.commit(r0);
        assert!(g.pin(P, PinKind::KeyHolder));

        let r1 = g.record(P, ts(1), n1);
        assert_eq!(recency(&g), n1);
        g.revert(r1);
        assert_eq!(recency(&g), p0, "single chain: exact restore");

        // Last-in, first-out: exact all the way down.
        let r1 = g.record(P, ts(1), n1);
        let r2 = g.record(P, ts(2), n2);
        g.revert(r2);
        assert_eq!(recency(&g), n1);
        g.revert(r1);
        assert_eq!(recency(&g), p0);

        // Older first: the older record no longer owns the recency, so it
        // leaves it; the newer then restores to the older's instant, which
        // is not later than it was (PROVISIONAL Q22).
        let r1 = g.record(P, ts(1), n1);
        let r2 = g.record(P, ts(2), n2);
        g.revert(r1);
        assert_eq!(recency(&g), n2);
        g.revert(r2);
        assert_eq!(recency(&g), n1);
        assert!(recency(&g) <= n2);
    }

    /// A handle whose entry was evicted and re-created never touches the new
    /// entry: ids are unique for the guard's life.
    #[test]
    fn a_stale_handle_does_not_touch_a_recreated_entry() {
        let now = Instant::now();
        let mut g = TimestampGuard::default();
        let stale = g.record(P, ts(5), now);
        g.entries.clear();
        let fresh = g.record(P, ts(1), now);
        g.revert(stale);
        assert_eq!(g.greatest(P), Some(ts(1)));
        g.commit(fresh);
        assert_eq!(g.greatest(P), Some(ts(1)));
    }
}
