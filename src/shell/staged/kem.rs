//! The KEM family's staged rungs after `Claimed` (slice S10; rulings 290,
//! 292, 298). **Every name a working name** (ruling 292 open point 1: the
//! names are settled at the API review, under decided item 3's honesty
//! rule: no name reached before confirmation may assert that the initiator
//! is proven, and what can be read is labelled a claim).
//!
//! The ladder on these suites (provisional: open point 2 recommends, and
//! has not decided, that pqIK gets the same rungs as pqIKpsk1; the
//! PSK-less suite passes `()`):
//!
//! `accept()` → `Intro` → `read_identity()` → `Claimed` →
//! [`check_claim`](Claimed::check_claim) → [`CheckedClaim`] →
//! [`answer`](CheckedClaim::answer) → [`Answering`] (the handle) →
//! `Connection` at confirmation.
//!
//! Each rung is a driver round-trip (§6.2, §16.3). The check rung spends no
//! KEM operation (hiss's `complete()` and §17.1's guard on the **claimed**
//! timestamp, writing nothing: rulings 290, 298); the final verb pays the
//! two encapsulations of message 2 on the driver task. Before confirmation
//! the application may only refuse, and only on the claimed key (ruling
//! 292 item 4): it refuses by dropping the staged object or the handle.
//!
//! The check rung exists only on `Claimed`, and a `Claimed` exists only
//! after a successful read, so the core's "drive the skipped read" branch
//! is unreachable from here.
//!
//! A session ruling 294's RD7 kept comes through the same rungs under an
//! id the core reserved; the driver answers each rung for it at once
//! (`driver/kem.rs`), so nothing in this file tells the two apart.
//!
//! # The accept loop on these suites
//!
//! Compiled as a doctest on [`Answering`] (which renders; this module does
//! not). Spawn each handle: awaiting it inline stalls the accept loop for up
//! to the unconfirmed lifetime per forged or lost initiation (ruling 292
//! open point 8: the stall bound is that lifetime, 4 s provisional).
//!
//! ```text
//! while let Some(intro) = endpoint.accept().await {
//!     let Ok(claimed) = intro.read_identity().await else { continue };
//!     let Ok(checked) = claimed.check_claim_with(psk_for(..)).await else { continue };
//!     if refuse(checked.claimed_static()) { continue; } // drop = silent refusal
//!     let Ok(handle) = checked.answer().await else { continue };
//!     tokio::task::spawn_local(async move {
//!         match handle.await {
//!             Ok(connection) => serve(connection).await, // a proven peer
//!             Err(_never_confirmed) => {}                // nothing to close
//!         }
//!     });
//! }
//! ```

use crate::core::{IntroId, Timestamp};
use crate::error::{AcceptError, AuthError};
use crate::identity::{CurveOf, Identity, PskOf, PublicKeyOf};

use super::super::kem_accept::{Answering, KemCommand};
use super::super::shared::{Command, Shell};
use super::{Claimed, round_trip};

impl<I: Identity> Claimed<I>
where
    CurveOf<I>: hiss::curve::KemCurve,
{
    /// The KEM check rung on a suite with no pre-shared key (working name):
    /// [`check_claim_with`](Self::check_claim_with) with `()`.
    ///
    /// Answers a claim, not a proof: nothing here proves the initiator.
    pub async fn check_claim(self) -> Result<CheckedClaim<I>, AuthError>
    where
        I::Suite: crate::packet::Handshake<Psk = ()>,
    {
        self.check_claim_with(()).await
    }

    /// The KEM check rung, naming the pre-shared key (working name).
    ///
    /// The PSK is selected with the claimed static in hand, as on the
    /// classical ladder (ruling 280). A tampered tail or a wrong PSK is
    /// `AuthError::HandshakeFailed`; a claimed timestamp §17.1's guard
    /// refuses is `AuthError::Replay`. On any error the chain is discarded
    /// and no handle comes back.
    ///
    /// Answers a claim, not a proof: nothing here proves the initiator.
    ///
    /// On a session **already confirmed** (kept from a crossed dial of ours;
    /// see [`Answering`]) this returns the confirmed static and timestamp at
    /// once, and `psk` is not checked: the session was keyed under the PSK
    /// our own dial supplied.
    pub async fn check_claim_with(mut self, psk: PskOf<I>) -> Result<CheckedClaim<I>, AuthError> {
        let shell = self.shell.clone();
        let id = self.id;
        // The driver arm is the classical one: the core's `authenticate`
        // dispatches on the family at its entry (slice S5).
        let result = round_trip(&shell, move |reply| Command::Authenticate(id, psk, reply)).await;
        self.consumed = true;
        match result {
            Some(Ok((claimed_static, claimed_timestamp))) => Ok(CheckedClaim {
                shell,
                id,
                claimed_static,
                claimed_timestamp,
                consumed: false,
            }),
            Some(Err(error)) => {
                shell.send(Command::Reject(id));
                Err(error)
            }
            None => Err(AuthError::EndpointDropped),
        }
    }
}

/// A KEM chain whose claim was checked (working name). Still a claim:
/// nothing is proven until confirmation. Drop is a silent reject.
///
/// The KEM suites' rung in the place `Proven` holds on the classical ones
/// (ruling 292 item 3: no rung before confirmation is named as proven).
/// Before confirmation the application may only refuse, and only on the
/// claimed key (ruling 292 item 4): read
/// [`claimed_static`](Self::claimed_static), then drop this to refuse or
/// call [`answer`](Self::answer).
#[must_use = "dropping a staged accept object silently rejects the inbound \
              connection; call answer(), or drop it deliberately"]
pub struct CheckedClaim<I: Identity> {
    shell: Shell<I>,
    id: IntroId,
    claimed_static: PublicKeyOf<I>,
    claimed_timestamp: Timestamp,
    consumed: bool,
}

impl<I: Identity> CheckedClaim<I> {
    /// The static the initiator **claims**. Not proven.
    pub fn claimed_static(&self) -> &PublicKeyOf<I> {
        &self.claimed_static
    }

    /// The timestamp the initiator **claims**. Not proven.
    pub fn claimed_timestamp(&self) -> Timestamp {
        self.claimed_timestamp
    }

    /// The KEM final verb (working name): message 2, once, as `RESP_FRAG`s
    /// to message 1's source, and the accept handle back at once. No
    /// `Connection` exists yet (ruling 292 item 2).
    ///
    /// **Spawn the handle** (`tokio::task::spawn_local`) and go back to
    /// [`Endpoint::accept`](crate::shell::Endpoint::accept): awaited inline,
    /// a forged or lost initiation stalls the accept loop for up to the
    /// unconfirmed lifetime (4 s, provisional; ruling 292).
    ///
    /// `AcceptError::Stale` is the core's answer unchanged (provisional:
    /// ruling 292 open point 3 leaves the meaning of `Stale` on this verb
    /// open). Every source of it here, each ending the chain with nothing
    /// sent:
    /// * no initiation for the chain is parked any longer (§6.4 case 1);
    /// * ruling 294's RD4: we win §6.7's comparison and our dial to the
    ///   claimed static is pending (§6.4 case 4);
    /// * the re-home walk's exhaustion (§6.4 case 2; ruling 295 item 4);
    /// * **our own side** failing while answering, which §6.4's list,
    ///   stated as complete, does not name: our provider's fault
    ///   decapsulating for a walk candidate (provisional), our provider's
    ///   fault writing message 2, and a message 2 that will not frame.
    ///
    /// §6.4 case 3 (an admitted candidate failing the basis rule) does not
    /// arise on these suites: nothing is marked on a claim (rulings 290,
    /// 294). `AcceptError::EndpointDropped` if the driver stopped under the
    /// verb.
    ///
    /// Cost on the driver task: the two encapsulations of message 2, and
    /// the re-home walk's up to 4 extra static-key decapsulations per call
    /// (about 10.8 ms on an ML-KEM-1024 enclave key, 8.9 ms on ML-KEM-768,
    /// at the per-decapsulation medians ruling 295 records from one
    /// device). After a walk the handle waits on the candidate's session,
    /// whose id the core returns.
    ///
    /// Dropping this future before the driver runs the verb rejects the
    /// chain: message 2 is neither written nor sent, and nothing is spent.
    /// Dropped after the driver ran it, the future drops the handle it was
    /// about to return, with the effect of dropping that handle (see
    /// `Answering`); message 2 is already out by then.
    pub async fn answer(mut self) -> Result<Answering<I>, AcceptError> {
        let shell = self.shell.clone();
        let id = self.id;
        let result = round_trip(&shell, move |reply| {
            Command::Kem(KemCommand::Answer { id, reply })
        })
        .await;
        self.consumed = true;
        match result {
            Some(result) => result,
            None => Err(AcceptError::EndpointDropped),
        }
    }
}

impl<I: Identity> Drop for CheckedClaim<I> {
    fn drop(&mut self) {
        if !self.consumed {
            self.shell.send(Command::Reject(self.id));
        }
    }
}

impl<I: Identity> std::fmt::Debug for CheckedClaim<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedClaim").finish_non_exhaustive()
    }
}
