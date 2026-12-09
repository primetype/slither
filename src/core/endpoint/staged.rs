//! §6.1's typestate chain, as the endpoint core holds it.
//!
//! The application-facing typestate (`Intro` → `Claimed` → `Proven`) is
//! §6.2's, lives on the shell handles, and is slice 3. What lives here is
//! the **state a parked chain is in**, keyed by [`IntroId`], which is what
//! §16.4's synchronous staged verbs address.
//!
//! | Stage | Cumulative DH | Adds | What is held |
//! |---|---|---|---|
//! | parked | **0** | — | the raw msg1 bytes and nothing else |
//! | [`ChainState::Claimed`] | **1** | `es` | hiss's suspended mid-state, plus the *claimed* static |
//! | [`ChainState::Proven`] | **2** | `ss` | the read-through responder state and the chain's PSK, the proven static, the timestamp |
//! | accepted | **4** | `ee`, `se` | — the chain is gone; a session exists |
//!
//! # The responder machine is built lazily, at `read_identity()`
//!
//! Not at park. Building it at park would call [`Identity::open`] — an
//! enclave round-trip — for **every mac1-valid packet in a flood**: a stage
//! ratified at 0 DH but plainly not at 0 cost. §17.5 corroborates from the
//! other side: each mid-state "holds the endpoint's static provider: for a
//! hardware/enclave static this is up to 1024 concurrent provider handles,
//! an operationally scarce resource". So an unconsumed entry holds **zero**
//! provider handles, and a consumed chain holds exactly one.
//!
//! # Why the states are boxed
//!
//! Appendix A.1 measures the mid-state at ≈ 784 B on P-256. Unboxed, the
//! enum is a `clippy::large_enum_variant` and every queue move memcpys the
//! larger part of a kilobyte.
//!
//! [`Identity::open`]: crate::identity::Identity::open

use std::net::SocketAddr;
use std::time::Instant;

use crate::constants;
use crate::core::endpoint::handshake as framing;
use crate::core::{
    Connection, ConnectionId, EndpointOutput, EstablishedSession, Role, Timestamp, Transmit,
};
use crate::error::{AcceptError, AuthError, IntroError};
use crate::identity::{Identity, PskOf, PublicKeyOf};
use crate::packet::{ByFamily, Handshake, HandshakeSteps, Mac1Key};

use super::Endpoint;
use super::guard::{ChainPin, PinKind};
use super::routing::EagerRead;
use super::tables::{StaticEntry, StaticState};

/// A parked introduction's identity inside one endpoint.
///
/// A **monotone counter**, deliberately: §6.1 forbids anything durable
/// keyed on the source address or on `sender_index`, and a counter is keyed
/// on neither. Never reused within an endpoint's life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntroId(u64);

impl IntroId {
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// hiss's suspended mid-state for this identity's suite and provider.
pub(crate) type MidState<I> =
    <<I as Identity>::Suite as Handshake>::Msg1Intro<<I as Identity>::Provider>;

/// hiss's fully-read responder state, ready to write msg2.
pub(crate) type ResponderRead<I> =
    <<I as Identity>::Suite as Handshake>::ResponderRead<<I as Identity>::Provider>;

/// What a [`ChainState::Proven`] chain keeps behind its one box: hiss's
/// read-through responder state, and the PSK the application supplied at
/// `authenticate()`.
///
/// # Why the PSK is kept (**PROVISIONAL Q8(a)**; re-home walk contract, Part 4)
///
/// §6.4's re-home walk runs `complete()` on newer candidates for the same
/// peer, and on a psk suite `complete()` needs the PSK. `Handshake::Psk` has
/// no bounds — no `Clone`, no `Default` — so code generic over the identity
/// cannot conjure one, and a borrow cannot be stored: the chain keeps the
/// value it was authenticated with. This is ruling 280's per-peer selection
/// carried on the chain the application authenticated — the reasoning
/// ruling 280 gave `internal_tiebreak` — and **not** the endpoint-held PSK
/// ruling 280 rejected: the value lives exactly as long as the chain.
///
/// It sits **inside** the existing box so the inline [`ChainState`] does not
/// grow (a separate `Box<Psk>` would add 8 bytes even for `Psk = ()`).
pub(crate) struct ProvenState<I: Identity> {
    /// hiss's read-through responder state; `write_message_2` consumes it
    /// and pays the remaining `ee`, `se`.
    pub(crate) read: ResponderRead<I>,
    /// The PSK `authenticate()` proved this chain with: lent to the re-home
    /// walk's `ss` (contract K3), dropped with the chain.
    pub(crate) psk: PskOf<I>,
}

/// hiss's post-msg1 initiator state, awaiting msg2.
pub(crate) type InitiatorSent<I> =
    <<I as Identity>::Suite as Handshake>::InitiatorSent<<I as Identity>::Provider>;

/// How far up §6.1's ladder a parked chain has been driven.
pub(crate) enum ChainState<I: Identity> {
    /// **0 DH.** Length-gated, classified, mac1-verified, parked. The msg1
    /// bytes live on the entry, not here, because an unconsumed entry's
    /// bytes are replaceable and its accessors must read the newest at call
    /// time (§6.3).
    Parked,
    /// **1 DH** (`es`). The static is *claimed*, not proven — see
    /// documentation obligation #2: authorise on it, never punish on it.
    Claimed {
        /// hiss's suspended read, holding the unpaid `ss` and msg1's tail.
        mid: Box<MidState<I>>,
        /// The claimed static.
        claimed: PublicKeyOf<I>,
    },
    /// **2 DH** (`+ss`). Possession is proven and the initiation timestamp
    /// is decrypted.
    Proven {
        /// hiss's read-through responder state and the chain's PSK
        /// ([`ProvenState`], PROVISIONAL Q8(a)), behind the one box.
        state: Box<ProvenState<I>>,
        /// The **proven** peer static.
        peer: PublicKeyOf<I>,
        /// §5.2's initiation timestamp, as decrypted by the `ss`.
        timestamp: Timestamp,
    },
    /// **2 KEM** (`complete()` run; slice S5). The claim is checked against
    /// §17.1's guard and **nothing is written**: unlike `Proven`, possession
    /// is not proven here, and no read of a `Proven` chain may count it
    /// (ruling 292 item 3). Reached only on the KEM suites, through
    /// `kem_responder.rs`.
    KemChecked {
        /// hiss's read-through state, the claimed static and the claimed
        /// timestamp, behind one box.
        state: Box<super::kem_responder::KemChecked<I>>,
    },
    /// Never observable. It exists for the instant between the
    /// `mem::replace` that takes an owned, non-`Clone` hiss value out from
    /// behind `&mut self` and the write of its successor. A verb that finds
    /// it is a bug.
    Poisoned,
}

/// §6.4's re-home walk: how many entries one `accept()` may examine —
/// candidates and W2's verifications together (re-home walk contract W3,
/// W13).
///
/// **PROVISIONAL Q10(b).** A fixed bound, **not** wired to
/// [`INTRO_MAX_PER_SOURCE`](constants::INTRO_MAX_PER_SOURCE) or to a
/// configured per-source cap: the walk's DH lands synchronously on the
/// single driver task, and this is what bounds one call at `4 × 2 + 2` =
/// 10 DH independently of the operator's cap. The two coincide only at the
/// default.
pub(crate) const REHOME_WALK_LIMIT: usize = 4;

/// §17.1's `slither::policy` `guard_replay` event — §18.2's "guard
/// rejections" — for an authenticated initiation the guard refused: at
/// `authenticate()`, or for a re-home walk candidate (W5f). One event, so
/// the two routes trace the same verdict the same way.
fn trace_guard_replay(id: IntroId) {
    // §18.2's `slither::policy` row lists **guard rejections** separately
    // from the internal tie-break's outcomes, and this is that item: the
    // ordinary, application-driven refusal of a replayed initiation. Its
    // tie-break sibling (`routing.rs`'s `tiebreak_replay`) has always been
    // visible; this path was not, so the same §17.1 verdict was traced or
    // silent depending on which route the packet took — and the staged
    // route is the common one. Same target, same level, same shape.
    tracing::debug!(
        target: "slither::policy",
        event = "guard_replay",
        ?id,
        "an authenticated initiation failed §17.1's timestamp guard"
    );
}

/// What §6.1's proving `ss` and §17.1's check made of one mid-state
/// ([`Endpoint::prove`]).
enum Proof<I: Identity> {
    /// The tail tag did not verify: a wrong key, a wrong PSK, or rubbish.
    /// `tag` is set only when hiss reported a tag mismatch, not our
    /// provider failing the `ss`.
    TailFailed { tag: bool },
    /// The tail verified and §17.1's guard refused the timestamp.
    Replay,
    /// The guard admitted it, but it is not strictly above the floor
    /// (re-home walk contract W5f's second condition).
    BelowFloor,
    /// Proven, and admitted.
    Admitted {
        /// §5.2's initiation timestamp, decrypted by the `ss`.
        timestamp: Timestamp,
        /// hiss's read-through responder state.
        read: ResponderRead<I>,
    },
}

/// W2's verdict on one READ `Claimed` entry (PROVISIONAL Q13(a)).
enum Verification {
    /// It passed the admission test: a newer introduction **from the
    /// peer**, so the older handle is `Stale`.
    FromPeer,
    /// It did not: not counted.
    NotFromPeer,
    /// Our own provider failed (W5b, PROVISIONAL Q7(a)).
    Local,
}

/// W5's verdict on one candidate.
enum Candidate<I: Identity> {
    /// Admitted, with W6's record and key-holder pin held on its entry.
    Admitted {
        /// The candidate's timestamp, `t_X`.
        timestamp: Timestamp,
        /// Its read-through responder state, for msg2.
        read: ResponderRead<I>,
    },
    /// Skipped (another static, left as found) or removed (malformed, a
    /// failing tail, the guard or the floor). The walk goes on.
    Passed,
    /// Our own provider failed (W5b, PROVISIONAL Q7(a)): the walk stops.
    Local,
}

/// The inputs to [`Endpoint::answer_admitted`] (contract D5): the
/// admitted initiation — the inspected chain's own, or a re-homed
/// candidate's — and, for the latter, the chain it supersedes.
struct Admitted<I: Identity> {
    /// The entry whose provisional record and pin are the admitted ones.
    chain: IntroId,
    /// The inspected chain, when a candidate was admitted in its place.
    superseded: Option<IntroId>,
    /// The proven static.
    peer_key: Vec<u8>,
    /// The admitted initiation's timestamp (`t := t_X`, never `t_c`, W7).
    timestamp: Timestamp,
    /// The admitted initiation's msg1 source — the session anchor (§5.6).
    anchor: SocketAddr,
    /// The admitted initiation's `sender_index`, read live (ruling 71).
    peer_index: u32,
    /// Its read-through responder state.
    read: ResponderRead<I>,
}

// ═══════════════════════════════════════════════════════════════════════
// §16.4's staged verbs, keyed by `IntroId`
// ═══════════════════════════════════════════════════════════════════════

impl<I: Identity> Endpoint<I> {
    /// §16.4's `intro_source` (**ruling 71**).
    ///
    /// Read **live** from the parked entry, never from a value cached when
    /// the introduction surfaced. §6.3 requires that a refreshed entry's
    /// "accessors reflect the newest bytes at call time"; for the source
    /// address this happens to be invariant under replacement — the address
    /// *is* the dedup key — but reading it live is what makes that a
    /// property of the code rather than of a comment.
    pub(crate) fn intro_source(&self, id: IntroId) -> Option<SocketAddr> {
        self.intros.get(id).map(|entry| entry.src)
    }

    /// §16.4's `intro_sender_index` (**ruling 71**).
    ///
    /// Read **live**, and here it is load-bearing: §5.5 mints a **new
    /// random index on every retransmit**, so a value cached when the
    /// introduction surfaced is no longer the one on the wire the moment a
    /// same-source refresh lands.
    pub(crate) fn intro_sender_index(&self, id: IntroId) -> Option<u32> {
        self.intros.get(id).map(|entry| entry.sender_index)
    }

    /// §16.4's `read_identity` — §6.1's stage 1, **1 DH** (`es`).
    ///
    /// Returns the *claimed* static. Documentation obligation #2: this is
    /// an unauthenticated assertion made before any DH proves possession —
    /// **authorise on it, never punish on it**.
    ///
    /// # Cumulative, not incremental
    ///
    /// A chain that already carries a mid-state — §6.5 step 3's
    /// eager-demoted entry — returns its cached result at **0 incremental
    /// DH**, and §6.1 is explicit that the cumulative table is unchanged
    /// either way. Any assertion about cost has to be cumulative to be true
    /// of both. The early returns below are what make §6.5's "and
    /// `read_identity()` on it returns the cached claim at 0 incremental
    /// DH" true.
    ///
    /// # §6.5 step 4 — the interception, and the two things that bound it
    ///
    /// This verb is the hint check's **only** backstop: when a parked
    /// `Intro`'s claim turns out to be a pending outbound remote, the
    /// endpoint runs §6.6's internal tie-break itself
    /// ([`intercept_parked_intro`]) and answers
    /// [`IntroError::Internal`] — "the application learns no identity and
    /// makes no decision". §6.5's false negative, a peer whose source port
    /// a NAT rewrote, self-heals **here and nowhere else**: it does not
    /// self-heal through retransmission, because that peer sends every
    /// retransmit from the same rewritten port.
    ///
    /// **It fires only on a chain that was `Parked` at the top of this
    /// call.** §6.4:1439 is explicit: the interception "fires when a
    /// *parked* `Intro`'s claim turns out to be a pending outbound remote,
    /// [and so] cannot fire on a chain the application already holds". That
    /// is not a nicety — it is the premise §6.4's whole PENDING branch
    /// rests on, and a core that hoisted the test above ruling 74's early
    /// returns would delete the ordering §6.4:1436 exists to close.
    ///
    /// **It does not fire from [`authenticate`](Self::authenticate)'s
    /// ruling-75 drive of the same `es`.** §6.5 names this verb; §18.1
    /// names an `IntroError::Internal` and **no `AuthError::Internal`**,
    /// and that taxonomy is closed. A chain authenticated straight from
    /// `Parked` reaches the identical comparison at `accept()`, by §6.4's
    /// PENDING branch — §6.6 step 2: "a **different route to the same
    /// comparison** … they can never disagree".
    ///
    /// **`now` is [RATIFIED 2026/08/15 — ruling 92].** §6.6 steps 3 and 4
    /// each record a §17.1 entry and [`TimestampGuard::record`] needs the
    /// instant. Ruling 80 gave `reject` and `handle_connection_event` the
    /// same argument for the same reason; this is the third, and §16.4's
    /// invariant — a `now` on every mutating call — always required it.
    /// Ruling 92 records why it survived ruling 80: at slice 2a this verb
    /// genuinely did not need one, and §6.5 step 4 is what changed its role
    /// from entry-**removing** to entry-**recording**.
    ///
    /// [`TimestampGuard::record`]: super::guard::TimestampGuard::record
    /// [`intercept_parked_intro`]: Endpoint::intercept_parked_intro
    ///
    /// # Idempotent (**ruling 74**)
    ///
    /// This verb is keyed by [`IntroId`] and takes `&mut self`, so — unlike
    /// §6.2's `self`-consuming handles — it **can** be called twice. §6.1
    /// resolves that in the direction that cannot perturb the ladder: a
    /// second call on an already `Claimed` or `Proven` chain returns the
    /// revealed static and pays **0 DH**, *opening no provider*. The early
    /// returns below are that rule, not an optimisation — the ladder holds
    /// under any number of calls because [`Identity::open`] is never
    /// reached from a chain that has already left stage 0.
    ///
    /// # Two failure modes, opposite in every way that matters (**ruling 72**)
    ///
    /// A **local** failure — the identity will not open, or the responder
    /// machine will not build on it — has spent **0 DH**, is *our* fault,
    /// and may well be transient (a momentarily locked enclave, which S21
    /// treats as expected). So it reports [`IntroError::Local`] and **the
    /// chain is left parked**: a retry can still succeed.
    ///
    /// A **hiss** failure means msg1 is structurally unreadable: the
    /// *peer's* bytes are at fault, 1 DH is spent, the verdict is
    /// definitive, and the chain is **discarded** with its stage-0 slot
    /// freed. It reports [`IntroError::Malformed`].
    ///
    /// The implementation already drew this distinction — parked versus
    /// discarded — before §18.1 could express it; ruling 72 is what gave
    /// the two outcomes two names. Collapsing them again tells the
    /// application the remote peer sent garbage when our own key hardware
    /// was locked, which is §18.2's recurring shape: the party who can fix
    /// the problem handed evidence pointing elsewhere.
    ///
    /// [`Identity::open`]: crate::identity::Identity::open
    pub(crate) fn read_identity(
        &mut self,
        now: Instant,
        id: IntroId,
    ) -> Result<PublicKeyOf<I>, IntroError> {
        // Read **before** the `es`, because that is the state §6.5 step 4
        // is quantified over: a chain the application already holds is
        // `Claimed` or `Proven` here and takes ruling 74's early return
        // below, having revealed its static once already.
        let was_parked = matches!(
            self.intros.get(id).map(|entry| &entry.state),
            Some(ChainState::Parked)
        );

        let claimed = self.read_identity_as(id, "read_identity")?;

        if !was_parked {
            // Ruling 74's early return — the eager-demoted `Claimed` entry
            // included: its static now reaches the application, so it is
            // READ (contract D2, DECIDED 7.3).
            self.intros.mark_read(id);
            return Ok(claimed);
        }
        // §6.5's probed set: the pending outbound remotes **only**. A LIVE
        // or NONE claim is answered here, which is §6.5's "LIVE- and
        // NONE-state claims are parked or demoted to the staged path".
        let Some(dial) = self.pending_outbound_remote(claimed.as_ref()) else {
            // The success arm: READ (contract D2). Not set before the
            // interception test above, which removes the entry and tells
            // the application nothing.
            self.intros.mark_read(id);
            return Ok(claimed);
        };
        self.intercept_parked_intro(now, id, dial);
        Err(IntroError::Internal)
    }

    /// [`read_identity`](Self::read_identity), told which verb the caller
    /// is so §18.2's trace can name it. **Ruling 79.**
    ///
    /// `authenticate()` may drive this same read (ruling 75) and meet the
    /// same local fault, and §18.2's `slither::io` row asks for "the
    /// provider's own error **and the verb that met it**". A single event
    /// naming the application's verb is more use to an operator than two
    /// events naming an internal call chain, so the name is passed down
    /// rather than emitted twice.
    pub(super) fn read_identity_as(
        &mut self,
        id: IntroId,
        verb: &'static str,
    ) -> Result<PublicKeyOf<I>, IntroError> {
        let msg1 = {
            // **[RATIFIED 2026/08/18 — ruling 261]** The miss itself is
            // ambiguous — an id is absent because it expired, because a cap
            // evicted it, or because its chain was spent — so the answer is
            // taken from the one record that knows: the queue's own
            // eviction note. `was_evicted` is definitive when `true` and
            // says nothing when `false`, which is exactly the shape the
            // default arm needs.
            let entry = self.intros.get(id).ok_or_else(|| {
                if self.intros.was_evicted(id) {
                    IntroError::Evicted
                } else {
                    IntroError::Expired
                }
            })?;
            match &entry.state {
                // Ruling 74: a repeat call is answered from the chain, at 0
                // incremental DH and with no provider opened.
                ChainState::Claimed { claimed, .. } => return Ok(claimed.clone()),
                ChainState::Proven { peer, .. } => return Ok(peer.clone()),
                // The KEM rung after `complete()` (slice S5): the same
                // repeat, answering the claim it was read with.
                ChainState::KemChecked { state } => return Ok(state.claimed.clone()),
                ChainState::Poisoned => {
                    debug_assert!(false, "Poisoned is never observable");
                    return Err(IntroError::Expired);
                }
                ChainState::Parked => entry.msg1.clone(),
            }
        };

        // The responder machine is built HERE, not at park: see the module
        // docs, and §17.5's ceiling on concurrent provider handles.
        //
        // Ruling 72: both of these are *our* provider failing, at 0 DH.
        // `Local`, and the chain stays parked — note the bare `return`,
        // with no `discard_chain`, which is the whole difference from the
        // hiss arm below.
        //
        // Ruling 79: the variant cannot carry the provider's error — the
        // §18.1 types are `Clone + PartialEq + Eq + Send + Sync` and
        // `Identity::Error` is bounded on none of them, deliberately, since
        // an enclave provider is `!Send`. So the audiences split: the
        // application gets the variant it can act on, and the operator gets
        // the detail on §18.2's `slither::io`.
        let (provider, our_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb,
                    stage = "Identity::open",
                    %error,
                    "the identity provider failed to open"
                );
                return Err(IntroError::Local);
            }
        };
        let responder = match <I::Suite as HandshakeSteps<I::Provider>>::responder(
            provider,
            constants::PROLOGUE,
            our_key,
        ) {
            Ok(responder) => responder,
            Err(error) => {
                // Also `Local`, and also ours: this is hiss refusing to
                // build a responder on *our* static, with nothing of the
                // peer's involved yet. `stage` says which of the two it
                // was, so §18.2's row — which names `Identity::open()` —
                // stays legible beside it.
                tracing::warn!(
                    target: "slither::io",
                    verb,
                    // The label is operator-facing and kept as it was when the
                    // steps lived on `Handshake`, whichever trait carries them now.
                    stage = "Handshake::responder",
                    %error,
                    "the responder machine would not build on our static"
                );
                return Err(IntroError::Local);
            }
        };

        // The KEM family's read (slice S5): one decapsulation, whose
        // provider fault is ruling 293's `Local`. Dispatched here rather than
        // at this verb's entry so the provider open and the responder build
        // above, and their operator labels, stay single.
        if <<I::Suite as crate::packet::Channel>::Family as crate::packet::FamilyKind>::IS_KEM {
            return self.read_kem_claim(id, verb, responder, &msg1);
        }
        match <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(responder, &msg1)
            .map(|(claimed, mid)| (<I::Suite as Handshake>::static_by_family(claimed), mid))
        {
            Ok((ByFamily::Dh(claimed, _), mid)) => {
                // §17.1: a staged mid-state pins its static's guard entry,
                // and the pin **never creates** one — for a static no
                // key-holder has ever written, this is a no-op.
                //
                // Ruling 77: `Claimed`, and that is the whole point. The
                // static here is *claimed*, reached for 1 DH and proving
                // nothing (§6.1: attacker-choosable), so this pin bars
                // eviction but must not touch the orphan clock.
                let key = claimed.as_ref().to_vec();
                let pinned = self.guard.pin(&key, PinKind::Claimed);

                self.intros.consume(id);
                let entry = self
                    .intros
                    .get_mut(id)
                    .expect("the chain was present at the top of this verb");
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
            // KEM arm, built by slice SG2; unreached since slice S5.
            // A KEM suite's read dispatches to `read_kem_claim` above,
            // before this `match`, so a KEM claim never arrives here.
            // Kept as the fail-closed refusal: were it reached, the entry
            // is destroyed and the verb answers `Malformed`. Never reached
            // on a DH suite: its `KemOnlyOf` witness is `Never`, read off
            // the sealed family tied to the curve.
            Ok((ByFamily::Kem(..), _)) | Err(_) => {
                // Ruling 72, the other half: the peer's bytes are at fault,
                // 1 DH is spent and the verdict is definitive — so this arm
                // alone destroys the entry and frees its stage-0 slot.
                //
                // Not `discard_chain`, and that is the point: ruling 80
                // left this verb without a `now` on the grounds that it
                // never has guard state to release, and this arm is the
                // only place it removes an entry. The entry reaching here
                // was `Parked` (checked at the top), and a `Parked` entry
                // holds neither a provisional write nor a pin — both are
                // written only at this verb's success arm and at
                // `authenticate()`, and §6.3 never byte-replaces a consumed
                // entry back into `Parked`. So there is nothing to release
                // and no instant to release it at.
                let discarded = self.intros.remove(id);
                debug_assert!(
                    discarded
                        .as_ref()
                        .is_none_or(|e| e.guard_pin.is_none() && e.guard_settled()),
                    "a parked chain holds no guard state"
                );
                Err(IntroError::Malformed)
            }
        }
    }

    /// §16.4's `authenticate` — §6.1's stage 2, **2 DH cumulative**
    /// (`+ss`). The guard admits here, post-`ss`, which is what keeps
    /// §17.1's write path key-holder-only.
    ///
    /// # It advances a still-parked chain (**ruling 75**)
    ///
    /// §6.2's typestate makes `read_identity()` unskippable on the handle
    /// path; the core is keyed by `IntroId` and has no such fence. A chain
    /// still at stage 0 is therefore driven through the skipped `es` here
    /// rather than refused — §6.1 prices this verb at **2 DH cumulative**,
    /// so doing the missing work lands on *exactly* the ratified amount,
    /// and no error variant has to be invented for a case §18.1 does not
    /// name. Like ruling 74 above, this is resolved in the direction that
    /// cannot perturb §6.1's ladder: the permissive answer is the one that
    /// costs what the table already says.
    ///
    /// # The write is provisional
    ///
    /// A successful record hands the chain a
    /// [`ProvisionalRecord`](super::guard::ProvisionalRecord), reverted by
    /// every path that ends the chain without accepting it — §17.1
    /// mitigation (i), which is explicit that this covers a dropped chain
    /// and an `accept()` returning `Stale` alike — and committed by the
    /// install and by §6.7's winner-side record.
    ///
    /// # The PSK is taken by value (**PROVISIONAL Q8(a)**)
    ///
    /// Lent to `complete()`, then kept on the `Proven` chain
    /// ([`ProvenState`]) for §6.4's re-home walk. Every failure arm drops it
    /// with the chain; so does the idempotent repeat on an already-`Proven`
    /// chain, which keeps the PSK it was first proven with.
    pub(crate) fn authenticate(
        &mut self,
        now: Instant,
        id: IntroId,
        psk: crate::identity::PskOf<I>,
    ) -> Result<(PublicKeyOf<I>, Timestamp), AuthError> {
        // The KEM family's rung 2 (slice S5): `complete()` and the guard
        // checked on the claim, nothing written (rulings 290, 298).
        if <<I::Suite as crate::packet::Channel>::Family as crate::packet::FamilyKind>::IS_KEM {
            return self.authenticate_kem(now, id, psk);
        }
        if matches!(
            self.intros.get(id).map(|entry| &entry.state),
            Some(ChainState::Parked)
        ) {
            // Ruling 75's `es`, driven here — so this verb can meet the
            // same local fault `read_identity()` can, which is why §18.1
            // gained `AuthError::Local` (ruling 78). Matched exhaustively:
            // a sixth `IntroError` variant must stop here rather than be
            // swept into a security signal by a `_` arm.
            self.read_identity_as(id, "authenticate")
                .map_err(|e| match e {
                    IntroError::Expired => AuthError::Expired,
                    // **[RATIFIED 2026/08/18 — ruling 261]** The sixth
                    // variant this comment anticipated, and it stops here
                    // as instructed rather than being swept into a security
                    // signal.
                    //
                    // Unreachable *from here*: the arm above this `match`
                    // observed `ChainState::Parked`, so the entry existed
                    // one statement ago and nothing between can evict it —
                    // eviction happens only on an arrival, and an arrival
                    // is a different call. It is answered anyway, because
                    // §18.1 has no `AuthError::Evicted` — the taxonomy is
                    // closed and ruling 261 split `IntroError` only — and
                    // the reachable eviction miss on this verb is the
                    // `ok_or(AuthError::Expired)` below, whose string
                    // ruling 261 corrected to say no more than it knows.
                    IntroError::Evicted => AuthError::Expired,
                    // Ruling 78. Routing *our* locked enclave to
                    // `HandshakeFailed` did not merely misattribute the fault;
                    // it reported the peer as an attacker through the one
                    // variant §18.1 designates a security signal.
                    IntroError::Local => AuthError::Local,
                    // Ruling 72's other half: the peer's bytes really are at
                    // fault, and this is what `HandshakeFailed` is for.
                    IntroError::Malformed => AuthError::HandshakeFailed,
                    // Neither is reachable **from here**, and the reasons
                    // differ.
                    //
                    // `EndpointDropped` is the driver stopping, which the
                    // core cannot report.
                    //
                    // `Internal` is §6.5 step 4's interception, and it is
                    // the **core's**, not the shell's — this comment used
                    // to say otherwise and was wrong twice over. Step 4 is
                    // implemented (ruling 92), and it is still unreachable
                    // *from here*, deliberately: §6.5 attaches the
                    // interception to the `read_identity()` **verb**, not
                    // to ruling 75's drive of the same `es` from this one,
                    // and §18.1 settles which reading is meant — there is
                    // an `IntroError::Internal` and **no
                    // `AuthError::Internal`**, in a taxonomy §18.1 declares
                    // closed. So a chain authenticated straight from
                    // `Parked` is not intercepted; it reaches the identical
                    // comparison at `accept()` by §6.4's PENDING branch,
                    // which §6.6 step 2 requires to agree with the internal
                    // route in every case.
                    //
                    // Either way, answer with the lifecycle variant rather
                    // than the security one.
                    IntroError::Internal | IntroError::EndpointDropped => AuthError::Expired,
                })?;
        }

        let (mid, claimed) = {
            let entry = self.intros.get_mut(id).ok_or(AuthError::Expired)?;
            match &entry.state {
                ChainState::Proven {
                    peer, timestamp, ..
                } => {
                    // Already READ by the authenticate() that proved it —
                    // a chain becomes `Proven` nowhere else (contract D2).
                    debug_assert!(entry.is_read(), "a Proven chain is READ");
                    return Ok((peer.clone(), *timestamp));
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

        // The `ss` and §17.1's check, through the one routine §6.4's re-home
        // walk also uses (contract D5), so the cost ladder is the same code.
        let key = claimed.as_ref().to_vec();
        let (timestamp, read) = match self.prove(*mid, &psk, &key, None) {
            Proof::Admitted { timestamp, read } => (timestamp, read),
            Proof::TailFailed { tag } => {
                // §6.1: a tail-tag failure is `HandshakeFailed`. It is a
                // security signal and carries no detail, deliberately.
                //
                // On a psk suite a **wrong PSK lands here too**, and that is
                // the intended shape rather than a conflation: §18.1 gives
                // the application one undetailed security verdict, and "you
                // are not who you claim" and "you do not hold the pairing
                // secret" are the same answer to the same question. Neither
                // costs more than §6.1's 2 DH, and a stranger who supplies
                // no PSK at all never reaches this line — it drops at 1 DH
                // (ruling 280).
                //
                // The verdict returned stays undetailed; on a psk suite the
                // responder's own log records the tag failure (ruling 314's
                // instruction; `psk_trace` states what is provisional). It
                // goes first: the source address is read from the chain,
                // which `discard_chain` removes.
                if let Some(src) = self.intro_source(id) {
                    super::psk_trace::trace_psk_tag_failure::<I>(tag, "staged", src, &key);
                }
                self.discard_chain(now, id);
                return Err(AuthError::HandshakeFailed);
            }
            Proof::Replay => {
                trace_guard_replay(id);
                // Mitigation (iii): recency refreshes on a successful
                // record, **never** on a failed check. Nothing is written
                // here.
                self.discard_chain(now, id);
                return Err(AuthError::Replay);
            }
            Proof::BelowFloor => {
                debug_assert!(false, "no floor was given");
                self.discard_chain(now, id);
                return Err(AuthError::Replay);
            }
        };

        // The `ss` has proven possession, so the claimed static is now the
        // peer static — and this is the first moment §17.1 permits a write.
        if !self.hold_as_key_holder(now, id, key, timestamp) {
            return Err(AuthError::Expired);
        }
        let entry = self
            .intros
            .get_mut(id)
            .expect("hold_as_key_holder checked presence");
        entry.state = ChainState::Proven {
            state: Box::new(ProvenState { read, psk }),
            peer: claimed.clone(),
            timestamp,
        };

        // The static reaches the application: READ (contract D2, DECIDED
        // 7.3). Set here as well as in `read_identity()` because ruling 75
        // lets this verb drive the `es` itself from `Parked`, and a
        // `Proven` entry the bit missed would be a walk candidate (W5 a0).
        self.intros.mark_read(id);
        Ok((claimed, timestamp))
    }

    /// §16.4's `accept` — §6.1's stage 3, **4 DH cumulative** (`+ee`,
    /// `+se`), and msg2 sent.
    ///
    /// The session anchors at the **msg1 source address** (§5.6), which is
    /// what arms §7.3's amplification budget; the budget itself is slice 7.
    ///
    /// # §5.4's three-valued rule, and where each value goes
    ///
    /// The proven static is looked up in the static map.
    ///
    /// * **NONE** — the ordinary fresh install below.
    /// * **PENDING** — §6.4's PENDING branch, which applies **§6.7's
    ///   comparison over the same ordered pair of statics**. Winner:
    ///   [`AcceptError::Stale`], the pending left in place, and the guard
    ///   record **kept**. Loser: the pending is cancelled, its `Connecting`
    ///   resolves `Err(ConnectError::AlreadyConnected)`, and this call
    ///   proceeds as an ordinary fresh install with this endpoint as
    ///   responder. §6.6 calls this "a **different route to the same
    ///   comparison**", so both halves call the same functions §6.6's
    ///   internal route does — see [`routing`](super::routing).
    /// * **LIVE** — admitted when the candidate's timestamp exceeds the
    ///   row's `replacement_basis` (see `accept()` below); refused as
    ///   [`AcceptError::Stale`] otherwise. §16.1's one-session-per-peer
    ///   invariant holds either way — the basis check is what makes the
    ///   admission sound, not the refusal.
    ///   `[corrected 2026/08/18 — ruling 264]`
    ///
    /// # The guard record, and its one exception
    ///
    /// A `Stale` normally **reverts** the chain's provisional record —
    /// §17.1 mitigation (i) names "an `accept()` that returns
    /// `AcceptError::Stale`" alongside a dropped chain. §6.4 carves out
    /// exactly one case: *"the tie-break-**winner** case of the PENDING
    /// branch below returns `Stale` and **keeps** its record — that record
    /// *is* the point of the branch (§6.7's winner-side record), the write
    /// that denies a later replay of that same initiation the vacuous
    /// guard pass it would otherwise enjoy. **No other `Stale` leaves a
    /// record behind.**"* The LIVE arm and the not-proven arms therefore
    /// still revert, and only the winner arm does not.
    ///
    /// # §6.4's re-home walk (re-home walk contract, Part 1)
    ///
    /// `accept()` commits to the **peer**, never to the initiation the
    /// application inspected: fresh-ephemeral retransmission re-mints the
    /// initiator's index every ~5 s and a msg2 answering a superseded
    /// initiation is ignored (§5.5), so the inspected chain's own initiation
    /// goes stale in about one retransmit interval. In execution order:
    ///
    /// 1. **The newer-read check** (W2, DECIDED 7.3; scope and verification
    ///    PROVISIONAL Q13(a)–(d)). If the application has already *read* a
    ///    newer introduction from the same peer, this older handle answers
    ///    [`AcceptError::Stale`] and the application accepts the newer one.
    ///    A READ `Proven` entry for the peer counts at 0 DH; a READ entry
    ///    that only *claims* the peer counts only after it passes, read-only,
    ///    the same admission test a candidate passes (fresh `es` + `ss` under
    ///    the chain's PSK + §17.1 + strictly above this chain's timestamp) —
    ///    so one datagram claiming the peer cannot deny an accept.
    /// 2. **The candidates** (W3, PROVISIONAL Q10(b)/Q11(a)): the UNREAD
    ///    entries of this chain's source key (DECIDED 7.2), newer by park
    ///    order, newest first, at most [`REHOME_WALK_LIMIT`] examined entries
    ///    per call, step 1's verifications included. None: the **fast
    ///    path**, exactly the ratified 2 DH (W4).
    /// 3. **The walk** (W5): each candidate's claim (`es`, or the cached
    ///    claim of an eager-demoted entry); another static is skipped and
    ///    left exactly as found; the peer's static runs `ss` under the
    ///    chain's PSK and the guard. The first admitted candidate is
    ///    answered in place of this chain (W6–W8, W10); a failing one is
    ///    removed.
    /// 4. **The fall-back** (W9, DECIDED 7.1): nothing admitted, and this
    ///    chain is answered exactly as the fast path answers it.
    ///
    /// Every outcome ends this chain (W12): installed on it with its record
    /// **committed**, or — on every other path — its provisional record
    /// **reverted** and its pin released, as `reject` does. The walk writes
    /// nothing but the one RESP, emits no new output kind, and traces only
    /// the existing `slither::policy` `guard_replay` (a candidate the guard
    /// refuses) and `slither::io` (our own provider failing, `verb =
    /// "accept"`). It reads no clock, and all of it runs here, inside the
    /// one core call the driver makes for `AcceptChain` — §6.2's DH on the
    /// driver task.
    ///
    /// The ceiling per call is `REHOME_WALK_LIMIT × 2 + 2` = **10 DH**
    /// (W13), at any configured per-source cap.
    pub(crate) fn accept(
        &mut self,
        now: Instant,
        id: IntroId,
    ) -> Result<(ConnectionId, Connection<I::Suite>), AcceptError> {
        // W1. No husks exist in slice 1 (contract Part 2 is slice 2), so an
        // absent id is the lookup miss: `Stale`, 0 DH.
        let (peer_key, t_c, src_c, idx_c, seq_c, key_c) = {
            let entry = self.intros.get(id).ok_or(AcceptError::Stale)?;
            match &entry.state {
                ChainState::Proven {
                    peer, timestamp, ..
                } => (
                    peer.as_ref().to_vec(),
                    *timestamp,
                    entry.src,
                    entry.sender_index,
                    entry.park_order(),
                    entry.source_key,
                ),
                // Not proven: §6.2's typestate reaches `accept()` only
                // through `authenticate()`, and `Stale` is the only
                // non-`EndpointDropped` variant §18.1 offers. The chain is
                // left as it is (W1, TODAY).
                _ => return Err(AcceptError::Stale),
            }
        };

        // Every `accept()` ends this chain (W12), so its read-through state
        // and its PSK come out of the box now: the PSK is lent to the walk's
        // `ss` (contract K3), the read is answered on the fall-back.
        let ProvenState {
            read: read_c,
            psk: psk_c,
        } = {
            let entry = self
                .intros
                .get_mut(id)
                .expect("the chain was present immediately above");
            match ::core::mem::replace(&mut entry.state, ChainState::Poisoned) {
                ChainState::Proven { state, .. } => *state,
                other => {
                    entry.state = other;
                    return Err(AcceptError::Stale);
                }
            }
        };

        // ── W2: the newer-read check (DECIDED 7.3) ─────────────────────
        //
        // PROVISIONAL Q13(b): it runs FIRST, before any candidate.
        // PROVISIONAL Q13(c): any source. PROVISIONAL Q13(d): a READ
        // `Proven` entry counts if newer by park order OR carrying a
        // greater timestamp. 0 DH.
        if !self
            .intros
            .read_proven_claiming(&peer_key, id, seq_c, t_c)
            .is_empty()
        {
            self.discard_chain(now, id);
            return Err(AcceptError::Stale);
        }
        // PROVISIONAL Q13(a), verify before deny: a READ entry that only
        // CLAIMS the peer counts only if it passes the admission test,
        // read-only. 2 DH each, counted against the walk's limit.
        let mut examined = 0usize;
        for y in self.intros.read_claimed_claiming(&peer_key, id, seq_c) {
            if examined == REHOME_WALK_LIMIT {
                // A READ `Claimed` entry beyond the limit is not counted
                // (W2; the W3 invariant's named residual).
                break;
            }
            examined += 1;
            match self.verify_read_claim(y, &peer_key, &psk_c, t_c) {
                Verification::FromPeer => {
                    self.discard_chain(now, id);
                    return Err(AcceptError::Stale);
                }
                // W5b applied to W2 (PROVISIONAL Q7(a)): our own provider
                // failed. The entry under verification is untouched either
                // way.
                Verification::Local => {
                    self.discard_chain(now, id);
                    return Err(AcceptError::Stale);
                }
                Verification::NotFromPeer => {}
            }
        }

        // ── W3: the candidate list ─────────────────────────────────────
        let candidates =
            self.intros
                .unread_newer_from(key_c, id, seq_c, REHOME_WALK_LIMIT - examined);
        // W3's invariant, asserted rather than computed: after W2, no READ
        // `Proven` entry for the peer is newer than this chain, so no
        // candidate (all newer than this chain) is older than one.
        debug_assert!(
            self.intros
                .read_proven_claiming(&peer_key, id, seq_c, t_c)
                .is_empty()
                && candidates.iter().all(|x| self
                    .intros
                    .get(*x)
                    .is_some_and(|e| e.park_order() > seq_c && !e.is_read())),
            "W3: every candidate is UNREAD and newer than every READ entry from the peer"
        );

        // ── W5: the walk, newest first ─────────────────────────────────
        let mut admitted = None;
        for x in candidates {
            match self.try_candidate(now, x, &peer_key, &psk_c, t_c) {
                Candidate::Admitted { timestamp, read } => {
                    // W5h: the first admitted candidate ends the walk.
                    admitted = Some((x, timestamp, read));
                    break;
                }
                Candidate::Passed => {}
                // W5b, PROVISIONAL Q7(a): our own provider failed. The
                // candidate is left exactly as found, the walk stops, no
                // fall-back, and this chain goes on the refusal branch.
                Candidate::Local => {
                    self.discard_chain(now, id);
                    return Err(AcceptError::Stale);
                }
            }
        }
        // K3: the PSK lives exactly as long as the chain.
        drop(psk_c);

        match admitted {
            // W6–W8, W10: answer the admitted candidate in place of this
            // chain, which is disposed of whatever the arms decide.
            Some((x, t_x, read_x)) => {
                // W5g: this chain's provider handle goes before the admitted
                // one is spent.
                drop(read_c);
                // W8: X's CURRENT source and sender_index, read live
                // (ruling 71).
                let (anchor, peer_index) = {
                    let entry = self
                        .intros
                        .get(x)
                        .expect("an admitted candidate stays parked until answered");
                    (entry.src, entry.sender_index)
                };
                self.answer_admitted(
                    now,
                    Admitted {
                        chain: x,
                        superseded: Some(id),
                        peer_key,
                        timestamp: t_x,
                        anchor,
                        peer_index,
                        read: read_x,
                    },
                )
            }
            // W4 (no candidate) and W9 (none admitted, DECIDED 7.1): this
            // chain's own initiation, exactly as abeb28d answers it.
            None => self.answer_admitted(
                now,
                Admitted {
                    chain: id,
                    superseded: None,
                    peer_key,
                    timestamp: t_c,
                    anchor: src_c,
                    peer_index: idx_c,
                    read: read_c,
                },
            ),
        }
    }

    /// W2's read-only verification of a READ `Claimed` entry `y` that
    /// claims `peer` (**PROVISIONAL Q13(a)**): a fresh `es` over the bytes
    /// `y` holds, `ss` under the inspected chain's PSK, and §17.1's check
    /// with the strict floor `t_c` — the admission test a walk candidate
    /// passes. **`y` is not touched**: its own mid-state, pin, state and
    /// READ bit stay as they are, nothing is removed, nothing is recorded,
    /// and nothing is traced (contract D5, PROVISIONAL Q16: this refuses
    /// nothing; the application's own `authenticate()` on `y` traces a
    /// refusal if it makes one).
    fn verify_read_claim(
        &mut self,
        y: IntroId,
        peer: &[u8],
        psk: &PskOf<I>,
        t_c: Timestamp,
    ) -> Verification {
        let Some(msg1) = self.intros.get(y).map(|entry| entry.msg1.clone()) else {
            debug_assert!(false, "the query returned a present entry");
            return Verification::NotFromPeer;
        };
        match self.eager_read(&msg1, "accept") {
            EagerRead::Local => Verification::Local,
            // Bytes that read once read again; a READ `Claimed` entry is
            // not malformed. Not counted, and `y` is untouched either way.
            EagerRead::Malformed => Verification::NotFromPeer,
            EagerRead::Read { claimed, mid } => {
                if claimed.as_ref() != peer {
                    return Verification::NotFromPeer;
                }
                match self.prove(*mid, psk, peer, Some(t_c)) {
                    Proof::Admitted { .. } => Verification::FromPeer,
                    Proof::TailFailed { .. } | Proof::Replay | Proof::BelowFloor => {
                        Verification::NotFromPeer
                    }
                }
            }
        }
    }

    /// W5, one candidate `x`: its claim, then — for the peer's static only —
    /// `ss`, §17.1 and the floor; on admission, W6's two writes.
    fn try_candidate(
        &mut self,
        now: Instant,
        x: IntroId,
        peer: &[u8],
        psk: &PskOf<I>,
        t_c: Timestamp,
    ) -> Candidate<I> {
        let parked_msg1 = {
            let Some(entry) = self.intros.get(x) else {
                debug_assert!(false, "the candidate list names present entries");
                return Candidate::Passed;
            };
            debug_assert!(!entry.is_read(), "W3: candidates are UNREAD");
            match &entry.state {
                ChainState::Parked => Some(entry.msg1.clone()),
                // An UNREAD eager-demoted entry: its claim is cached, 0 DH.
                // W5d: another static is skipped and left exactly as found,
                // keeping its own mid-state.
                ChainState::Claimed { claimed, .. } => {
                    if claimed.as_ref() != peer {
                        return Candidate::Passed;
                    }
                    None
                }
                // W5a0: an entry becomes `Proven` only through
                // `authenticate()`, which marks it READ — never a candidate.
                ChainState::Proven { .. } => {
                    debug_assert!(false, "W5a0: a Proven entry is READ");
                    return Candidate::Passed;
                }
                // KEM only (slice S5), and the walk is DH only: never a
                // candidate, left exactly as found.
                ChainState::KemChecked { .. } => return Candidate::Passed,
                ChainState::Poisoned => {
                    debug_assert!(false, "Poisoned is never observable");
                    return Candidate::Passed;
                }
            }
        };

        let mid = match parked_msg1 {
            // W5a: `es` over X's CURRENT bytes through the eager read's
            // calls — no consume, no pin, no READ bit, and no §6.5 step 4
            // interception (that is the `read_identity()` verb's alone).
            Some(msg1) => match self.eager_read(&msg1, "accept") {
                // W5b: ours. X is left exactly as found.
                EagerRead::Local => return Candidate::Local,
                // W5c, PROVISIONAL Q4: removed as `read_identity`'s
                // Malformed arm removes it (ruling 72), emitting nothing.
                EagerRead::Malformed => {
                    let discarded = self.intros.remove(x);
                    debug_assert!(
                        discarded
                            .as_ref()
                            .is_none_or(|e| e.guard_pin.is_none() && e.guard_settled()),
                        "a parked chain holds no guard state"
                    );
                    return Candidate::Passed;
                }
                // W5d, PROVISIONAL Q4(b)/Q9(b): another static — no `ss`;
                // the temporary mid-state is dropped here, before the next
                // candidate is opened (W5g), and X is left exactly as found.
                EagerRead::Read { claimed, .. } if claimed.as_ref() != peer => {
                    return Candidate::Passed;
                }
                EagerRead::Read { mid, .. } => mid,
            },
            // The demoted X claims the peer: its cached mid-state is spent
            // by the `ss` below, and every outcome from here removes X or
            // admits it (W5e, W5f, W6).
            None => {
                let entry = self.intros.get_mut(x).expect("present immediately above");
                match ::core::mem::replace(&mut entry.state, ChainState::Poisoned) {
                    ChainState::Claimed { mid, .. } => mid,
                    other => {
                        entry.state = other;
                        debug_assert!(false, "a Claimed entry immediately above");
                        return Candidate::Passed;
                    }
                }
            }
        };

        // W5e/W5f: `ss` under the chain's PSK, then §17.1 and the floor.
        match self.prove(*mid, psk, peer, Some(t_c)) {
            Proof::Admitted { timestamp, read } => {
                // W6: the same two writes `authenticate()` makes — a
                // provisional record and a key-holder pin (a demoted X's
                // `Claimed` pin promoted). X is not marked READ.
                if self.hold_as_key_holder(now, x, peer.to_vec(), timestamp) {
                    Candidate::Admitted { timestamp, read }
                } else {
                    Candidate::Passed
                }
            }
            // W5e, PROVISIONAL Q4(b): removed, releasing whatever it held.
            // Emits nothing, where `authenticate()`'s tail failure logs on a
            // psk suite (`psk_trace`), and that silence is PROVISIONAL, a
            // working call no ruling makes: the PSK here is the inspected
            // chain's, supplied for that chain rather than for this
            // candidate, and a candidate that fails it is passed over, not
            // refused: the walk goes on, and with none admitted the chain's
            // own initiation is answered.
            Proof::TailFailed { .. } => {
                self.discard_chain(now, x);
                Candidate::Passed
            }
            // W5f: the guard refused. §18.2's existing `guard_replay`
            // event, with X's id (RATIFIED), and X removed.
            Proof::Replay => {
                trace_guard_replay(x);
                self.discard_chain(now, x);
                Candidate::Passed
            }
            // W5f's second condition alone. Normally the guard already
            // counts the chain's outstanding record `t_c`, but not always:
            // `hold_as_key_holder` records before it pins, so a full
            // unpinned tier whose entries share `now` can LRU-evict the
            // entry `authenticate()` just created (the tie on recency is
            // broken by key bytes), leaving the chain `Proven` with no
            // record. The floor then refuses what the guard would have —
            // so this is reachable, and not a panic (review 1, low finding).
            // Removed; no trace (PROVISIONAL Q16).
            Proof::BelowFloor => {
                self.discard_chain(now, x);
                Candidate::Passed
            }
        }
    }

    /// §6.1's proving `ss` and §17.1's check over one mid-state — the one
    /// routine `authenticate()`, the walk's candidates (W5e/W5f) and W2's
    /// verification share (contract D5). **No side effects**: the caller
    /// decides what to remove, record and trace.
    ///
    /// `floor` is W5f's second condition (`t > floor`, strict), stated so
    /// the live and husk paths share one test.
    fn prove(
        &self,
        mid: MidState<I>,
        psk: &PskOf<I>,
        key: &[u8],
        floor: Option<Timestamp>,
    ) -> Proof<I> {
        let (payload, read) = match <I::Suite as HandshakeSteps<I::Provider>>::complete(mid, psk) {
            Ok(completed) => completed,
            Err(error) => {
                return Proof::TailFailed {
                    tag: matches!(error, hiss::noise::HandshakeError::DecryptionFailed),
                };
            }
        };
        let payload = match <I::Suite as Handshake>::payload_by_family(payload) {
            ByFamily::Dh(payload, _) => payload,
            // KEM arm, built by slice SG2; unreached since slice S5.
            // A KEM suite's `authenticate` dispatches to `authenticate_kem`
            // at its entry, so `prove` never runs on one. Kept as the
            // fail-closed refusal: a KEM payload is still the claimed
            // initiator's word (ruling 291), refused as a failed proof.
            // Never reached on a DH suite (the sealed family, tied to the
            // curve, makes `KemOnlyOf` uninhabited there).
            ByFamily::Kem(..) => return Proof::TailFailed { tag: false },
        };
        let timestamp = Timestamp::decode(&payload);
        if !self.guard.admits(key, timestamp) {
            return Proof::Replay;
        }
        if floor.is_some_and(|floor| timestamp <= floor) {
            return Proof::BelowFloor;
        }
        Proof::Admitted { timestamp, read }
    }

    /// §17.1's two writes on admission — `authenticate()`'s, and the walk's
    /// W6: record the timestamp **provisionally** and make the chain's pin a
    /// key-holder's. `false` (the record reverted) if the chain vanished,
    /// which cannot happen inside one verb.
    fn hold_as_key_holder(
        &mut self,
        now: Instant,
        id: IntroId,
        key: Vec<u8>,
        timestamp: Timestamp,
    ) -> bool {
        let record = self.guard.record(&key, timestamp, now);

        // The record may have created the entry the pin could not, so take
        // the mid-state's pin now if `read_identity` found nothing to pin.
        //
        // Ruling 77: either way the pin ends up a **key-holder's** — the
        // `ss` is what proves it, and §17.1 names a `Proven` chain beside a
        // live connection. A pin `read_identity` (or §6.5's demotion)
        // already took was a merely-`Claimed` one and is promoted rather
        // than doubled.
        let pinned = match self.intros.get(id).map(|entry| entry.guard_pin.is_some()) {
            Some(false) => self.guard.pin(&key, PinKind::KeyHolder),
            Some(true) => {
                self.guard.promote_pin(&key);
                false
            }
            // The chain vanished, which the check immediately below turns
            // into a revert. Touch no pin from here.
            None => false,
        };

        let Some(entry) = self.intros.get_mut(id) else {
            debug_assert!(false, "the chain cannot vanish mid-verb");
            self.guard.revert(record);
            return false;
        };
        debug_assert!(entry.guard_settled(), "one provisional record per chain");
        entry.guard_record = Some(record);
        match &mut entry.guard_pin {
            // Promoted above: the chain has proven possession, so its pin is
            // a key-holder's and must be released as one (ruling 77).
            Some(pin) => pin.kind = PinKind::KeyHolder,
            None if pinned => {
                entry.guard_pin = Some(ChainPin {
                    key,
                    kind: PinKind::KeyHolder,
                });
            }
            None => {}
        }
        true
    }

    /// §5.4's three-valued rule at admission, and the install — **one
    /// function for the fast path, the fall-back and a re-homed candidate**
    /// (W7, contract D5): the arms are shared so the three cannot drift.
    ///
    /// `admitted.chain` is the entry whose provisional record and pin are
    /// the admitted one; `admitted.superseded` is the inspected chain when a
    /// candidate was admitted in its place, disposed of on every outcome by
    /// reverting its record and releasing its pin (W8, W10, W12).
    fn answer_admitted(
        &mut self,
        now: Instant,
        admitted: Admitted<I>,
    ) -> Result<(ConnectionId, Connection<I::Suite>), AcceptError> {
        let Admitted {
            chain,
            superseded,
            peer_key,
            timestamp,
            anchor,
            peer_index,
            read,
        } = admitted;

        // §5.4's three-valued rule. `lost_tiebreak` rides through to the
        // install because §17.1's `HANDSHAKE_GIVEUP` extension attaches to
        // the row this call is about to write, not to the one it removed.
        let mut lost_tiebreak = false;
        // §6.4's LIVE branch: the connection this accept replaces, if any.
        // Read here and acted on **after** msg2 is written, so an accept
        // that fails on the ladder destroys nothing.
        let mut replacing = None;
        match self
            .statics
            .get(&peer_key)
            .map(|entry| (entry.state, entry.conn, entry.replacement_basis))
        {
            None => {}
            // §6.4's §16.1 guard, and the whole of §5.4's LIVE row.
            //
            // The candidate is **admitted** — the approved chain reached
            // here through `authenticate()`, and a re-homed candidate
            // through the walk's same three checks, so either proved the
            // same static with a verifying tail tag and passed §17.1's
            // guard. Ruling 177 makes that load-bearing: the mark requires
            // an admitted candidate, so an attacker able to park only
            // mac1-valid rubbish cannot provoke a probe with no key
            // material at all. DECIDED 7.1 (re-home walk contract W9, C15)
            // amends 177's *return value* for an exhausted walk — no longer
            // Stale: it falls back to the approved chain — and keeps its
            // *rule*: on the fall-back the admitted candidate is that chain,
            // so the mark taken here is the one the fast path would have
            // taken without the rubbish. A refusal that reaches no admission
            // at all (nothing parked) still marks nothing.
            Some((StaticState::Live, live, basis)) => match basis {
                // *"only if that connection's replacement basis is `Some(t)`
                // and the candidate's timestamp is **strictly greater** than
                // `t`"*. `Some(t)` means **we responded** to the initiation
                // that established it, so we hold a timestamp of this peer's
                // to measure a replacement against.
                Some(t) if timestamp > t => replacing = Some(live),
                // A candidate not strictly newer than the basis: refused,
                // and it marks **nothing** — *"there the basis can decide,
                // and a genuine reconnect carries a strictly greater
                // timestamp."*
                Some(_) => {
                    self.discard_chain(now, chain);
                    self.dispose_superseded(now, superseded);
                    return Err(AcceptError::Stale);
                }
                // **[ruling 36]** `None` — we **dialled** this connection,
                // so we hold no initiation timestamp of the peer's at all
                // and the basis refuses every candidate, however old. That
                // is what keeps a passively captured msg1 from destroying a
                // connection we dialled — and it is also the case where a
                // *genuine* reconnect is indistinguishable from a replay, so
                // the refusal marks the connection **contested** and §7.5's
                // probe asks the live peer whether it is still there.
                //
                // The mark is delivered to the connection core rather than
                // taken here, because ruling 179's closing/draining
                // carve-out is a fact about the connection's lifecycle and
                // §17.4 keeps a closing connection in this map for its
                // linger. The endpoint cannot tell the two apart; the
                // connection can, and it no-ops.
                None => {
                    self.emit(EndpointOutput::Contested(live));
                    self.discard_chain(now, chain);
                    self.dispose_superseded(now, superseded);
                    return Err(AcceptError::Stale);
                }
            },
            Some((StaticState::Pending, dial, _)) => {
                if self.wins_tiebreak(&peer_key) {
                    // W10: an admitted candidate's record is the one kept as
                    // §6.7's winner-side record, with ITS timestamp.
                    self.keep_winner_side_record(now, chain, dial, &peer_key, timestamp);
                    self.dispose_superseded(now, superseded);
                    return Err(AcceptError::Stale);
                }
                self.cancel_pending_losing_tiebreak(now, dial);
                lost_tiebreak = true;
            }
        }

        // §16.6: the sub-seed is drawn at connection creation, before the
        // index, so the endpoint's draw order is the same shape as
        // `connect()`'s and later connection-side randomness cannot
        // perturb it.
        let sub_seed = self.mint_conn_seed();
        let our_index = self.indices.mint(&mut self.rng);

        let Ok((msg2, transport)) = <I::Suite as HandshakeSteps<I::Provider>>::write_msg2(read)
        else {
            // W8's write failure: ours (PROVISIONAL Q7(w)). No fall-back.
            self.discard_chain(now, chain);
            self.dispose_superseded(now, superseded);
            return Err(AcceptError::Stale);
        };
        let transport = match <I::Suite as Handshake>::end_by_family(transport) {
            ByFamily::Dh(transport, _) => transport,
            // KEM arm, built by slice SG2; unreached since slice S5.
            // A KEM chain is never `Proven` (its final verb is
            // `answer_kem`, and `accept` answers `Stale` on it), so this
            // arm is not reached; no test reaches it. Kept as the
            // fail-closed refusal: a KEM responder ends unconfirmed
            // (ruling 292), refused as W8's write failure is. Never reached
            // on a DH suite (the sealed family, tied to the curve, makes
            // `KemOnlyOf` uninhabited there).
            ByFamily::Kem(..) => {
                self.discard_chain(now, chain);
                self.dispose_superseded(now, superseded);
                return Err(AcceptError::Stale);
            }
        };
        let (seal, open) = <I::Suite as Handshake>::into_datagram(transport, self.epoch_size());

        // mac1 on the response is keyed on the **recipient's** static —
        // the initiator's, which the `ss` has just proven they hold.
        let peer_mac1 = Mac1Key::derive(&peer_key);
        let data = framing::frame_resp(our_index, peer_index, &msg2, &peer_mac1);

        let conn = self.next_connection_id();
        self.indices.insert_session(our_index, conn);

        // §5.4: *"`accept()` of that `Intro` performs the
        // `ConnectionLost::Replaced` teardown **as the act that installs the
        // replacement**"* — so it fires here, after the ladder has
        // succeeded and never before. A withheld or replayed replacement
        // initiation left unaccepted costs one parked `Intro` and nothing
        // else.
        if let Some(old) = replacing {
            self.retire_replaced(now, old, &peer_key);
            // Emitted **before** the accept's msg2, which is generation
            // order and normative (§16.4) — the same ordering
            // `cancel_pending_losing_tiebreak` takes for the tie-break
            // loser's `HandshakeFailed`.
            self.emit(EndpointOutput::Replaced(old));
        }

        self.statics.insert(
            peer_key,
            StaticEntry {
                conn,
                state: StaticState::Live,
                // §17.4: established connections contribute no hints.
                dialled: None,
                // §17.4: `Some(t)` when **we responded**. Written once and
                // never updated; §6.4's admission is its only reader. On a
                // re-home this is the ADMITTED candidate's timestamp (W8).
                replacement_basis: Some(timestamp),
                // §17.1's `HANDSHAKE_GIVEUP` extension — see
                // `keep_winner_side_record` for the reading this rests on.
                // An ordinary NONE-path accept is an ordinary staged
                // admission and gets none.
                guard_exempt: lost_tiebreak,
            },
        );

        // The provisional write becomes permanent and the mid-state's pin
        // becomes the connection's: COMMIT the record, and drop the pin
        // handle WITHOUT unpinning. `Retired` releases the pin at teardown
        // (§16.4). The commit is explicit (contract G2): under G1 a record
        // merely dropped would stay outstanding, never committed. A
        // re-homed candidate's entry goes with no output of its own (W8).
        if let Some(mut entry) = self.intros.remove(chain) {
            if let Some(record) = entry.guard_record.take() {
                self.guard.commit(record);
            }
            entry.guard_pin = None;
            debug_assert!(
                entry.guard_settled(),
                "contract G2: a removed chain's provisional record is committed or reverted"
            );
        }
        // W8: the superseded chain's record is REVERTED and its pin
        // released — harmless, since the admitted candidate's committed
        // record stands strictly above it.
        self.dispose_superseded(now, superseded);

        self.emit(EndpointOutput::Transmit(Transmit { to: anchor, data }));

        let session = EstablishedSession {
            seal,
            open,
            our_index,
            peer_index,
            anchor,
        };
        // `now` is the install instant: §7.4 pins both liveness clocks to
        // it and starts the death deadline already armed, which is what
        // makes "a half-open session is reaped by liveness in 25 s" a fact.
        // We wrote msg2 on the staged-accept ladder: responder (ruling 106).
        Ok((
            conn,
            Connection::established(now, sub_seed, session, Role::Responder),
        ))
    }

    /// W12: the inspected chain, when a candidate was admitted in its place,
    /// goes on the refusal branch — its provisional record reverted, its pin
    /// released.
    fn dispose_superseded(&mut self, now: Instant, superseded: Option<IntroId>) {
        if let Some(c) = superseded {
            self.discard_chain(now, c);
        }
    }

    /// §16.4's `reject`. Infallible, and it **emits nothing**: §6.1 makes
    /// dropping the object at any stage a *silent* reject — no msg2, no
    /// packet, no record kept (ruling 48).
    ///
    /// An unknown or expired `id` is a no-op, which is why §16.4 gives this
    /// verb no `Result`.
    /// `now` is **[RATIFIED 2026/08/15 — ruling 80]**: this verb releases
    /// a §17.1 pin, and ruling 73 measures the orphan TTL from that
    /// release. §16.4's own invariant already required it — a `now` on
    /// every mutating call — so the argument closes a gap rather than
    /// widening the surface.
    pub(crate) fn reject(&mut self, now: Instant, id: IntroId) {
        self.discard_chain(now, id);
    }

    /// Remove a chain and undo everything it provisionally held.
    pub(super) fn discard_chain(&mut self, now: Instant, id: IntroId) {
        if let Some(entry) = self.intros.remove(id) {
            self.release_removed_chain(now, entry);
        }
    }

    /// §6.4's LIVE branch: release the replaced connection's §17.4 row.
    ///
    /// This is the static half of [`handle_connection_event`]'s `Retired`
    /// handling, run **here** rather than waiting for the old connection's
    /// own `Retired`, because the replacement writes a new row at the same
    /// key in the very next statement. By then `remove_by_connection(old)`
    /// finds nothing — the row belongs to the new connection — so the §17.1
    /// pin and the `HANDSHAKE_GIVEUP` extension would both be lost, and the
    /// guard entry would be pinned for the endpoint's life.
    ///
    /// The **index** half is not duplicated: `Retired { our_index }` names a
    /// value only the connection core holds, and dropping that route is
    /// still its event's job. When it arrives, `drop_pending` finds nothing
    /// and `remove_by_connection` finds nothing, so this release is not
    /// performed twice.
    ///
    /// [`handle_connection_event`]: Endpoint::handle_connection_event
    fn retire_replaced(&mut self, now: Instant, old: ConnectionId, peer_key: &[u8]) {
        let Some(entry) = self.statics.remove(peer_key) else {
            debug_assert!(false, "the LIVE row was read at the top of this verb");
            return;
        };
        debug_assert_eq!(
            entry.conn, old,
            "§16.1: one connection per static, and this is the one being replaced"
        );
        // §17.1's extension, dated from this connection's death — the
        // instant the bullet names. Armed before the release, for the reason
        // `drop_pending` states.
        if entry.guard_exempt {
            self.extend_guard_exemption(now, peer_key);
        }
        // A live connection is a key-holder pin (ruling 77): reaching it took
        // the peer's key.
        self.guard.unpin(peer_key, PinKind::KeyHolder, now);
    }

    /// §6.4's PENDING branch, **winner side**: refuse, keep the pending,
    /// and keep the record.
    ///
    /// *"`accept()` returns `AcceptError::Stale`, the pending is **left in
    /// place**, and the candidate's timestamp is **recorded** in the guard
    /// exactly as §6.7's winner-side record does (§17.1) — the candidate
    /// authenticated post-`ss`, so the write is a key-holder write like
    /// every other."*
    ///
    /// # Why this is `discard_chain`'s opposite, and why that is right
    ///
    /// [`discard_chain`](Self::discard_chain) reverts §17.1's provisional
    /// write, which is mitigation (i) and correct for every other refusal.
    /// Here it would be **wrong**, and §17.1 says so from the other side:
    /// the winner's record is one of its four write sites, made precisely
    /// so "a later replay of that same initiation" cannot enjoy "the
    /// vacuous guard pass it would otherwise enjoy against an endpoint
    /// that has admitted nothing from this peer". `authenticate()` already
    /// wrote the candidate's timestamp; **keeping** it — committing the
    /// chain's provisional record rather than reverting it — *is* the
    /// winner-side record. Writing it again would be the same value at the
    /// same instant.
    ///
    /// The chain's **pin** still goes: §17.1 pins an entry while "a staged
    /// mid-state exists for its static", and this call is where that
    /// mid-state stops existing. The record is what stays, not the pin.
    /// The entry survives the release regardless, because the pending
    /// holds a pin of its own — and if it does not yet, this takes it
    /// (see [`record_tiebreak_timestamp`]).
    ///
    /// Ordering against `unpin` is deliberate: the exemption is armed and
    /// the pending's pin secured **before** the chain's pin is released,
    /// so the entry is never momentarily an unpinned, unexempt orphan.
    ///
    /// [`record_tiebreak_timestamp`]: Endpoint::record_tiebreak_timestamp
    fn keep_winner_side_record(
        &mut self,
        now: Instant,
        id: IntroId,
        dial: ConnectionId,
        peer_key: &[u8],
        timestamp: Timestamp,
    ) {
        // The **candidate's** timestamp, which `authenticate()` has already
        // written at this same key — so this is idempotent against that
        // write, and what it adds is §17.1's `HANDSHAKE_GIVEUP` extension
        // and the pin `mint_pending` could not take.
        //
        // `>=`, not `==`: with several chains authenticated for one static
        // (PROVISIONAL Q12(a), contract G1) another chain's newer record may
        // stand above this one, and `greatest` is their maximum.
        debug_assert!(
            self.guard.greatest(peer_key) >= Some(timestamp),
            "§17.1: `authenticate()` recorded this candidate before `accept()` ran"
        );
        self.record_tiebreak_timestamp(now, dial, peer_key, timestamp);

        if let Some(mut entry) = self.intros.remove(id) {
            if let Some(pin) = entry.guard_pin.take() {
                self.guard.unpin(&pin.key, pin.kind, now);
            }
            // **Not** reverted: committed. §6.4: "No other `Stale` leaves a
            // record behind" — this is the other one. Explicit, because
            // under contract G1 a dropped record stays outstanding.
            if let Some(record) = entry.guard_record.take() {
                self.guard.commit(record);
            }
            debug_assert!(
                entry.guard_settled(),
                "contract G2: a removed chain's provisional record is committed or reverted"
            );
        }
    }
}
