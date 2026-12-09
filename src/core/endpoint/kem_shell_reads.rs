//! Crate-private readers the KEM shell driver needs from the endpoint core
//! (slice S10). Reads only: nothing here mutates the endpoint, so §16.4's
//! drain contract does not apply.
//!
//! A provisional shape, not one a ruling fixes: ruling 292's mechanism
//! sentence wants the `Connection`'s static to "come from the confirmation
//! instead (D2's crate-private value)", and ruling 291 lets a claim be read
//! before confirmation "for refusal only" and "never stored as the peer's
//! identity". `KemOutcome::Confirmed` carries no static and the born
//! connection core holds none, but the confirmation itself writes one: it
//! releases the session's claim with its own value
//! (`UnconfirmedClaim::release`) and keys the LIVE row of the static map on
//! the released static's canonical octets, in the same endpoint call that
//! queues the outcome. The shell drains that outcome right after the call,
//! so it reads the static from that row, here, and from nowhere else. No
//! claim is read, held or stored by the shell for a `Connection`.

use hiss::curve::Curve;

use crate::core::ConnectionId;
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

    /// Test-only: the connection ids of the unconfirmed sessions §6.6's
    /// internal route answered, in answer order. Ids only: no claim leaves
    /// the core through this reader.
    #[cfg(test)]
    // INTEGRATION (S10): read only by the acceptance tests, which are
    // declared by the integrator; it removes this allow once they are.
    #[allow(dead_code)]
    pub(crate) fn kem_internal_unconfirmed(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.kem
            .unconfirmed
            .iter()
            .filter(|session| matches!(session.route(), super::unconfirmed::AnswerRoute::Internal))
            .map(|session| session.conn())
    }
}
