//! The KEM suites' stages after `Claimed`:
//! [`check_claim`](Claimed::check_claim), [`CheckedClaim`] and
//! [`answer`](CheckedClaim::answer).
//!
//! The staged accept on these suites, with or without a pre-shared key
//! (the PSK-less suite passes `()`):
//!
//! `accept()` → `Intro` → `read_identity()` → `Claimed` →
//! [`check_claim`](Claimed::check_claim) → [`CheckedClaim`] →
//! [`answer`](CheckedClaim::answer) → [`Answering`] (the handle) →
//! `Connection` at confirmation.
//!
//! Each stage is a driver round-trip. The check spends no KEM operation (it
//! completes message 1's processing and runs the timestamp guard on the
//! **claimed** timestamp, recording nothing); the final verb pays the two
//! encapsulations of message 2 on the driver task. No name before
//! confirmation says the initiator is proven, because nothing has proven
//! it: the application may only refuse, on the claimed key, by dropping the
//! staged object or the handle.
//!
//! The check exists only on `Claimed`, and a `Claimed` exists only after a
//! successful read, so the core's "drive the skipped read" branch is
//! unreachable from here.
//!
//! A session kept from a crossed dial comes through the same stages under
//! an id the core reserved; the driver answers each stage for it at once
//! (`driver/kem.rs`), so nothing in this file tells the two apart.
//!
//! # The accept loop on these suites
//!
//! Compiled as a doctest on [`Answering`] (which renders; this module does
//! not). Spawn each handle: awaiting it inline stalls the accept loop for up
//! to the unconfirmed lifetime (4 s) per forged or lost initiation.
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
    /// Check the claim on a KEM suite with no pre-shared key:
    /// [`check_claim_with`](Self::check_claim_with) with `()`.
    ///
    /// Returns a [`CheckedClaim`]. It checks a claim, it does not prove
    /// one: nothing here proves the initiator.
    pub async fn check_claim(self) -> Result<CheckedClaim<I>, AuthError>
    where
        I::Suite: crate::packet::Handshake<Psk = ()>,
    {
        self.check_claim_with(()).await
    }

    /// Check the claim on a KEM suite, naming the pre-shared key: the only
    /// check on a [`kem_channel_psk!`](crate::kem_channel_psk) suite.
    ///
    /// Costs no KEM operation. The PSK is selected with the claimed static
    /// in hand, as on the classical suites, so a stranger you have no key
    /// for is refused by dropping the `Claimed` instead.
    ///
    /// # Errors
    ///
    /// A tampered message or a wrong PSK is [`AuthError::HandshakeFailed`];
    /// a claimed timestamp the replay guard refuses is
    /// [`AuthError::Replay`]. On any error the chain is discarded and no
    /// handle comes back.
    ///
    /// It checks a claim, it does not prove one: nothing here proves the
    /// initiator.
    ///
    /// On a session **already confirmed** (kept from a crossed dial of ours;
    /// see [`Answering`]) this returns the confirmed static and timestamp at
    /// once, and `psk` is not checked: the session was keyed under the PSK
    /// our own dial supplied.
    pub async fn check_claim_with(mut self, psk: PskOf<I>) -> Result<CheckedClaim<I>, AuthError> {
        let shell = self.shell.clone();
        let id = self.id;
        // The driver arm is the classical one: the core's `authenticate`
        // dispatches on the family at its entry.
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

/// A KEM chain whose claim was checked. Still a claim: nothing is proven
/// until confirmation.
///
/// The KEM suites' stage in the place `Proven` holds on the classical
/// ones. Read [`claimed_static`](Self::claimed_static), then drop this to
/// refuse in silence or call [`answer`](Self::answer).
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

    /// Answer the initiator: send message 2 once, as `RESP_FRAG`s to
    /// message 1's source, and return the accept handle at once.
    ///
    /// No `Connection` exists yet: the returned [`Answering`] resolves to
    /// one when the initiator confirms the session.
    ///
    /// **Spawn the handle** (`tokio::task::spawn_local`) and go back to
    /// [`Endpoint::accept`](crate::shell::Endpoint::accept): awaited inline,
    /// a forged or lost initiation stalls the accept loop for up to the
    /// unconfirmed lifetime (4 s).
    ///
    /// # Which initiation is answered
    ///
    /// If newer message 1s from the same source, claiming the same static,
    /// are parked unread, the newest one that passes the check is answered
    /// instead (the re-home walk); the handle then waits on that one's
    /// session. This keeps a peer that retried while you were deciding from
    /// being answered on an initiation it has already abandoned.
    ///
    /// # Errors
    ///
    /// [`AcceptError::Stale`] ends the chain with nothing sent when:
    /// * no initiation for the chain is parked any longer;
    /// * a dial of ours to the claimed static is pending and wins the
    ///   simultaneous-open comparison;
    /// * the re-home walk is exhausted without admitting a candidate;
    /// * **our own side** fails while answering: our identity provider's
    ///   fault decapsulating for a walk candidate or writing message 2, or
    ///   a message 2 that will not frame.
    ///
    /// [`AcceptError::EndpointDropped`] if the driver stopped under the
    /// verb.
    ///
    /// # Cost
    ///
    /// On the driver task: the two encapsulations of message 2, and up to
    /// 4 extra static-key decapsulations per call for the re-home walk
    /// (about 10.8 ms on an ML-KEM-1024 hardware-held key, 8.9 ms on
    /// ML-KEM-768, at per-decapsulation medians measured on one device).
    ///
    /// # Cancel-safety
    ///
    /// Dropping this future before the driver runs the verb refuses the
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
