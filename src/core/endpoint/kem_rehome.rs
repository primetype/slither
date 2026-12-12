//! The re-home walk on the KEM suites (`docs/spec/05-handshake-kem.md`
//! HK-5, HK-6).
//!
//! The KEM final verb ([`answer_kem`](Endpoint::answer_kem)) runs this walk
//! once its chain is taken and the simultaneous-open check has not refused,
//! and before it draws anything for message 2. On these suites no read
//! proves a static before confirmation, so the walk is the classical one
//! with its proof removed: the walk admits only candidates that claim the
//! same static as the inspected chain, newest first, and stops at the first
//! admitted candidate; confirmation does the proving.
//!
//! | step | here | classical (`staged.rs`'s `accept`) |
//! |---|---|---|
//! | candidates | the UNREAD entries of the chain's source key, newer by park order, newest first, at most [`REHOME_WALK_LIMIT`] | the same set and order |
//! | read | one decapsulation per `Parked` candidate; an eager-demoted candidate's claim is cached | `es` per `Parked` candidate |
//! | admission | the same **claimed** static, `complete()` under the chain's PSK, the guard's **check**; no floor over the chain's timestamp | `ss` under the chain's PSK, the guard, and the floor over the chain's timestamp |
//! | at admission | **nothing written** | a provisional guard record and a key-holder pin |
//! | exhaustion | `AcceptError::Stale`, marks nothing | the fall-back to the chain's own initiation |
//!
//! A candidate claiming another static is left parked, one at the
//! decapsulation-fault bound is skipped, and our own provider's fault ends
//! the call.
//!
//! Everything deferred to confirmation (the guard write, the guard pin, the
//! cancel of a crossing pending dial) is the confirmation path's,
//! unchanged: it reads the held session's own claimed timestamp, which for
//! a re-homed answer is the admitted candidate's.
//!
//! Every function here is a **new function**, reached only from the KEM
//! final verb. Nothing in this file runs on a DH suite, and no classical
//! function calls into it.

use std::time::Instant;

use hiss::noise::HandshakeError;

use crate::constants;
use crate::core::Timestamp;
use crate::identity::{Identity, PskOf, PublicKeyOf};
use crate::packet::{ByFamily, Handshake, HandshakeSteps};

use super::Endpoint;
use super::staged::{ChainState, IntroId, MidState, REHOME_WALK_LIMIT, ResponderRead};

/// What the walk decided for the inspected chain.
pub(super) enum KemWalk<I: Identity> {
    /// No candidate exists: the chain's own initiation is answered, exactly
    /// as without a walk (no decapsulation, nothing drawn).
    NoCandidate,
    /// The first admitted candidate, newest first. Message 2 is written for
    /// it, to its current source and sender index.
    Admitted {
        /// The candidate's entry, still parked; the caller discards it once
        /// message 2 is written.
        x: IntroId,
        /// hiss's read-through responder state for the candidate.
        read: ResponderRead<I>,
        /// The candidate's claimed timestamp: the one its session's
        /// confirmation records.
        timestamp: Timestamp,
    },
    /// At least one candidate was examined and none was admitted:
    /// `AcceptError::Stale`, marking nothing. A candidate skipped at the
    /// decapsulation-fault bound, with no decapsulation, counts as
    /// examined.
    Exhausted,
    /// Our provider failed on a candidate (it would not open, the
    /// responder machine would not build, or the decapsulation faulted):
    /// the walk stops and the candidate is left parked. A decapsulation
    /// fault is counted in the entry's fault row; an open or build
    /// failure counts nothing. The final verb answers `Stale` and ends the
    /// chain.
    Local,
}

/// One candidate's verdict.
enum KemCandidate<I: Identity> {
    Admitted {
        read: ResponderRead<I>,
        timestamp: Timestamp,
    },
    /// Not admitted; the walk goes on.
    Passed,
    /// Ours: the walk stops.
    Local,
}

/// The walk's read of a `Parked` candidate: one decapsulation through hiss,
/// nothing consumed, no pin, no READ mark.
enum KemWalkRead<I: Identity> {
    Read {
        /// The **claimed** static, for refusal only.
        claimed: PublicKeyOf<I>,
        mid: Box<MidState<I>>,
    },
    /// Our provider would not open, or the responder machine would not
    /// build: no decapsulation was made.
    Local,
    /// Our provider failed the decapsulation.
    DecapFault,
    /// hiss refused the peer's bytes.
    Malformed,
}

impl<I: Identity> Endpoint<I> {
    /// The walk for the KEM chain `id`, whose state the caller has
    /// already taken (the entry is present and `Poisoned`). `peer` is the
    /// static the chain claimed; `psk` the PSK the application passed for
    /// it (every admitted candidate claims the same static, so it is the
    /// PSK selected for that claim).
    ///
    /// At most [`REHOME_WALK_LIMIT`] candidates are examined, so at most
    /// that many decapsulations are made per call. The bound is the
    /// classical walk's fixed limit, so a raised per-source cap does not
    /// raise it. The candidate set (UNREAD, newer by park order, of the
    /// chain's source key) is the classical walk's, reused.
    ///
    /// On no outcome does it write on a claim: no guard record, no pin, no
    /// static row. It may count a decapsulation fault, and
    /// remove or discard candidates, as `try_kem_candidate` says.
    pub(super) fn kem_rehome(
        &mut self,
        now: Instant,
        id: IntroId,
        peer: &[u8],
        psk: &PskOf<I>,
    ) -> KemWalk<I> {
        let Some((key_c, seq_c)) = self
            .intros
            .get(id)
            .map(|entry| (entry.source_key, entry.park_order()))
        else {
            debug_assert!(false, "the caller holds the chain's entry");
            return KemWalk::NoCandidate;
        };
        let candidates = self
            .intros
            .unread_newer_from(key_c, id, seq_c, REHOME_WALK_LIMIT);
        if candidates.is_empty() {
            return KemWalk::NoCandidate;
        }
        for x in candidates {
            match self.try_kem_candidate(now, x, peer, psk) {
                // The walk stops at the first admitted candidate.
                KemCandidate::Admitted { read, timestamp } => {
                    return KemWalk::Admitted { x, read, timestamp };
                }
                KemCandidate::Passed => {}
                KemCandidate::Local => return KemWalk::Local,
            }
        }
        KemWalk::Exhausted
    }

    /// Examine one candidate: its claimed static equals the static the
    /// inspected chain claimed; `complete()` succeeds, on pqIKpsk1 with the
    /// PSK the application selected for that claimed static; and the
    /// timestamp guard's check admits its claimed timestamp. Nothing is
    /// written on admission: every write is deferred to confirmation. There
    /// is no floor over the chain's timestamp (the classical walk holds the
    /// strict floor `t > t_c`).
    ///
    /// A candidate claiming another static is left exactly as found (one
    /// decapsulation spent), as the classical walk leaves it too. One whose
    /// bytes hiss refuses is removed, as `read_identity` removes it. One
    /// that claims the static and fails `complete()` or the guard is
    /// discarded, as `authenticate` discards it.
    fn try_kem_candidate(
        &mut self,
        now: Instant,
        x: IntroId,
        peer: &[u8],
        psk: &PskOf<I>,
    ) -> KemCandidate<I> {
        let parked_msg1 = {
            let Some(entry) = self.intros.get(x) else {
                debug_assert!(false, "the candidate list names present entries");
                return KemCandidate::Passed;
            };
            debug_assert!(!entry.is_read(), "candidates are UNREAD");
            match &entry.state {
                ChainState::Parked => Some(entry.msg1.clone()),
                // An UNREAD eager-demoted entry: its claim is cached, no
                // decapsulation.
                ChainState::Claimed { claimed, .. } => {
                    if claimed.as_ref() != peer {
                        return KemCandidate::Passed;
                    }
                    None
                }
                // A KEM entry reaches `KemChecked` only through
                // `authenticate`, which marks it READ; a KEM entry is never
                // `Proven`.
                ChainState::KemChecked { .. } | ChainState::Proven { .. } => {
                    debug_assert!(false, "a checked or proven entry is READ");
                    return KemCandidate::Passed;
                }
                ChainState::Poisoned => {
                    debug_assert!(false, "Poisoned is never observable");
                    return KemCandidate::Passed;
                }
            }
        };

        let mid = match parked_msg1 {
            Some(msg1) => {
                // The decapsulation-fault bound, applied on this path: an
                // entry whose current bytes have already cost
                // DECAP_ATTEMPTS faulting decapsulations is not
                // decapsulated again. It is left as found rather than
                // discarded: the walk does not destroy an entry the
                // application has not read.
                if self.kem_decap_fault_count(x, &msg1) >= constants::kem::DECAP_ATTEMPTS {
                    return KemCandidate::Passed;
                }
                match self.kem_walk_read(&msg1) {
                    KemWalkRead::Local => return KemCandidate::Local,
                    KemWalkRead::DecapFault => {
                        self.count_decap_fault(x, &msg1);
                        return KemCandidate::Local;
                    }
                    KemWalkRead::Malformed => {
                        let _discarded = self.intros.remove(x);
                        return KemCandidate::Passed;
                    }
                    KemWalkRead::Read { claimed, .. } if claimed.as_ref() != peer => {
                        return KemCandidate::Passed;
                    }
                    KemWalkRead::Read { mid, .. } => mid,
                }
            }
            None => {
                let Some(entry) = self.intros.get_mut(x) else {
                    debug_assert!(false, "present immediately above");
                    return KemCandidate::Passed;
                };
                match ::core::mem::replace(&mut entry.state, ChainState::Poisoned) {
                    ChainState::Claimed { mid, .. } => mid,
                    other => {
                        entry.state = other;
                        debug_assert!(false, "a Claimed entry immediately above");
                        return KemCandidate::Passed;
                    }
                }
            }
        };

        let Ok((payload, read)) = <I::Suite as HandshakeSteps<I::Provider>>::complete(*mid, psk)
        else {
            // A tampered tail, or a PSK other than the chain's on pqIKpsk1.
            // Logs nothing, where `authenticate`'s tail failure logs on
            // pqIKpsk1 (`psk_trace`): the PSK here is the inspected
            // chain's, supplied for that chain rather than for this
            // candidate, which is passed over rather than refused by name.
            self.discard_chain(now, x);
            return KemCandidate::Passed;
        };
        let timestamp = match <I::Suite as Handshake>::payload_by_family(payload) {
            // Read through the claim, for refusal only.
            ByFamily::Kem(claimed_payload, _) => Timestamp::decode(claimed_payload.unverified()),
            ByFamily::Dh(..) => {
                debug_assert!(false, "a DH suite never reaches the KEM walk");
                self.discard_chain(now, x);
                return KemCandidate::Passed;
            }
        };
        if !self.guard.admits(peer, timestamp) {
            tracing::debug!(
                target: "slither::policy",
                event = "guard_replay",
                id = ?x,
                "a claimed initiation failed §17.1's timestamp guard"
            );
            self.discard_chain(now, x);
            return KemCandidate::Passed;
        }
        KemCandidate::Admitted { read, timestamp }
    }

    /// One decapsulation of a candidate's bytes, labelled for the `accept`
    /// verb (the `slither::io` trace row), as the classical walk
    /// labels its `es`.
    fn kem_walk_read(&mut self, msg1: &[u8]) -> KemWalkRead<I> {
        let (provider, our_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "accept",
                    stage = "Identity::open",
                    %error,
                    "the identity provider failed to open"
                );
                return KemWalkRead::Local;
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
                    verb = "accept",
                    stage = "kem responder",
                    %error,
                    "the responder machine would not build on our static"
                );
                return KemWalkRead::Local;
            }
        };
        match <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(responder, msg1) {
            Ok((claimed, mid)) => KemWalkRead::Read {
                claimed: <I::Suite as Handshake>::static_view(&claimed).clone(),
                mid: Box::new(mid),
            },
            Err(HandshakeError::Crypto(error)) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "accept",
                    stage = "read_msg1_intro",
                    %error,
                    "our provider failed message 1's static-key decapsulation"
                );
                KemWalkRead::DecapFault
            }
            Err(_) => KemWalkRead::Malformed,
        }
    }
}
