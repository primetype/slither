//! Crate-private readers the KEM shell driver needs from the endpoint core.
//! Reads, and one id reservation that touches only a counter and emits
//! nothing, so the drain-to-`Timeout` contract has nothing to drain.
//!
//! A claim is read before confirmation for refusal only and is never stored
//! as the peer's identity; the `Connection`'s static comes from the
//! confirmation. `KemOutcome::Confirmed` carries no static and the born
//! connection core holds none, but the confirmation itself writes one: it
//! releases the session's claim with its own value
//! (`UnconfirmedClaim::release`) and keys the LIVE row of the static map on
//! the released static's canonical octets, in the same endpoint call that
//! queues the outcome. The shell drains that outcome right after the call,
//! so it reads the static from that row, here, and from nowhere else. No
//! claim is read, held or stored by the shell for a `Connection`.

use hiss::curve::Curve;

use crate::core::{ConnectionId, IntroId, Timestamp};
use crate::identity::{CurveOf, Identity, PublicKeyOf};

use super::Endpoint;

impl<I: Identity> Endpoint<I> {
    /// The static a **confirmed** KEM session proved, read from the LIVE row
    /// its confirmation keyed on it. `None` when no row names `conn`, or (by
    /// construction never) when the row's octets do not parse back into a
    /// public key. Called by the driver while it drains
    /// `KemOutcome::Confirmed(conn, ..)`, immediately after the endpoint
    /// call that queued it.
    pub(crate) fn kem_confirmed_static(&self, conn: ConnectionId) -> Option<PublicKeyOf<I>> {
        let key = self.statics.key_of_connection(conn)?;
        <CurveOf<I> as Curve>::public_key_from_bytes(key).ok()
    }

    /// The timestamp a **confirmed** KEM session's message 1 carried,
    /// read from the same LIVE row as [`kem_confirmed_static`]
    /// (`replacement_basis`, which the confirmation writes as that
    /// timestamp). `None` when no row names `conn`.
    ///
    /// [`kem_confirmed_static`]: Self::kem_confirmed_static
    pub(crate) fn kem_confirmed_timestamp(&self, conn: ConnectionId) -> Option<Timestamp> {
        let key = self.statics.key_of_connection(conn)?;
        self.statics.get(key)?.replacement_basis
    }

    /// Reserve an `IntroId` with no parked chain behind it (the shell's id
    /// for a confirmed session it hands to `accept()`). Mutates only the id counter, and emits nothing through
    /// `poll_output`.
    pub(crate) fn kem_reserve_intro_id(&mut self) -> IntroId {
        self.intros.reserve_id()
    }

    /// Test-only: the connection ids of the unconfirmed sessions the
    /// internal route of a simultaneous open answered, in answer order. Ids only: no claim leaves
    /// the core through this reader.
    #[cfg(test)]
    pub(crate) fn kem_internal_unconfirmed(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.kem
            .unconfirmed
            .iter()
            .filter(|session| matches!(session.route(), super::unconfirmed::AnswerRoute::Internal))
            .map(|session| session.conn())
    }
}
