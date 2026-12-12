//! The staged accept: the [`Intro`], [`Claimed`] and [`Proven`] types.
//!
//! What each stage costs, why dropping one *is* the refusal, and why a
//! staged object is not a handle are in [the shell module docs](super).
//!
//! Each verb sends a [`Command`] and awaits a [`oneshot`] reply, because the
//! key operations run on the driver task, and each stage consumes its
//! predecessor so a parked chain cannot be forked.

use std::net::SocketAddr;

use tokio::sync::oneshot;

use crate::core::{IntroId, Timestamp};
use crate::error::{AcceptError, AuthError, IntroError};
use crate::identity::{Identity, PublicKeyOf};

use super::connection::Connection;
use super::shared::{Command, Shell};

/// A parked introduction: a peer's message 1, offered by
/// [`Endpoint::accept`](super::Endpoint::accept) at no key-operation cost.
///
/// Nothing has been spent on it: it is message 1's bytes plus the address
/// they came from, and it has passed the length check and mac1 and nothing
/// else. Call [`read_identity`](Self::read_identity) to climb to
/// [`Claimed`], or drop it to refuse in silence: nothing is sent.
///
/// **On the KEM suites, one other kind of item** comes through this type: a
/// session already confirmed, kept from a dial of ours that crossed the
/// peer's and was no longer waiting. Its stages spend nothing and send
/// nothing, and dropping it, or any later object of its chain,
/// **closes** that connection instead of refusing silently: see
/// [`Answering`](super::Answering).
///
/// `#[must_use]` and not `Clone`: an unused staged object is not a no-op,
/// it refuses an inbound peer, and a parked chain cannot be forked.
#[must_use = "dropping a staged accept object silently rejects the inbound \
              connection; call read_identity(), or drop it deliberately"]
pub struct Intro<I: Identity> {
    shell: Shell<I>,
    id: IntroId,
    /// The value at hand-over, used only if the parked entry is gone.
    source: SocketAddr,
    sender_index: u32,
    consumed: bool,
}

impl<I: Identity> Intro<I> {
    pub(crate) fn new(shell: Shell<I>, id: IntroId, source: SocketAddr, sender_index: u32) -> Self {
        Self {
            shell,
            id,
            source,
            sender_index,
            consumed: false,
        }
    }

    /// Where this initiation came from.
    ///
    /// **Attacker-chosen, with no return-routability proof: do not key
    /// durable state on it.** The same holds for the claimed static and the
    /// [`sender_index`](Self::sender_index): no map insertion, no rate-limit
    /// bucket, no unbounded logging keyed on any of the three.
    ///
    /// The address is the **cheaper** of these to abuse, not the safer: a
    /// claimed static requires knowing some real public key, while a source
    /// address costs nothing and can name any host on the internet. Nothing
    /// has answered this address yet (the first reply is message 2), so a
    /// spoofed source is free, and a denylist or rate-limit bucket keyed
    /// here bans whoever the attacker wrote in the packet.
    ///
    /// Use it to **route, log at bounded volume, and decide**: an address
    /// is legitimate input to an authorisation policy. Never use it to
    /// punish, and never let it grow a map.
    ///
    /// Read **live** from the parked entry, which a newer message 1 from
    /// the same source may have replaced. If the entry has expired since
    /// hand-over, the value it had then is returned.
    pub fn source(&self) -> SocketAddr {
        self.shell
            .state
            .borrow()
            .endpoint
            .intro_source(self.id)
            .unwrap_or(self.source)
    }

    /// The `sender_index` on the initiation currently parked here.
    ///
    /// **Attacker-chosen: do not key durable state on it either** (see
    /// [`source`](Self::source) for the rule and the reason). It is not
    /// stable even for a genuine peer: every retry of an initiation carries
    /// a fresh random index, so a map keyed on it grows one entry per retry.
    ///
    /// Read **live**: a retry from the same source replaces the parked
    /// entry *without surfacing a new `Intro`*, so a value cached when this
    /// handle was created is stale the moment the peer retries.
    pub fn sender_index(&self) -> u32 {
        self.shell
            .state
            .borrow()
            .endpoint
            .intro_sender_index(self.id)
            .unwrap_or(self.sender_index)
    }

    /// Test-only: whether this item is a parked chain the core holds, as
    /// opposed to a kept KEM session offered under an id the core reserved
    /// and never parks. Reads the core's live state.
    #[cfg(test)]
    pub(crate) fn is_parked_chain(&self) -> bool {
        self.shell
            .state
            .borrow()
            .endpoint
            .intro_source(self.id)
            .is_some()
    }

    /// Decrypt the peer's **claimed** static key: the first paid stage.
    ///
    /// Costs one DH on a classical suite (`es`) and one decapsulation on a
    /// KEM suite; nothing if this entry has already been read. On success
    /// it returns [`Claimed`], whose next step is
    /// [`authenticate`](Claimed::authenticate) (classical) or
    /// `check_claim` (KEM).
    ///
    /// # Errors, and the handle that survives `Local`
    ///
    /// The error is a [`ReadIdentityError`]: an [`IntroError`] and, when the
    /// entry is still parked, this `Intro` handed back.
    ///
    /// * **[`IntroError::Local`] with the entry still parked**: our own
    ///   identity provider failed and the peer's bytes are not at fault.
    ///   The handle comes back, unconsumed:
    ///   [`ReadIdentityError::into_retry`] returns it, calling
    ///   `read_identity` on it again reads the entry's **newest** bytes (a
    ///   newer message 1 from the same source may have replaced them), and
    ///   dropping it refuses in silence, as for any `Intro`. Where the suite
    ///   bounds its retries, the handle that comes back after the last
    ///   fault the bound allows reads the entry once more, and that read
    ///   decapsulates only if a distinct newer message 1 has replaced the
    ///   entry's bytes (an identical re-arrival does not reset the count);
    ///   otherwise it is the attempt past the bound.
    /// * **Every other error**: the chain is discarded and no handle comes
    ///   back. This includes a `Local` whose entry is gone by the time the
    ///   reply is read: where the suite bounds its retries, the attempt
    ///   past the bound discards the entry and reports `Local`; and on
    ///   every suite, a read made at the very instant the entry expires is
    ///   answered before the entry expires in the same turn, so it can
    ///   report `Local` with the entry already gone.
    ///
    /// Leaving a chain parked **without** handing it back would be worse
    /// than discarding it: a retry from the same source replaces the parked
    /// entry **without surfacing a new `Intro`**, so the peer's next retry
    /// would find the slot held by a chain no application can reach, and
    /// would go unanswered until `INTRO_TTL`. That is why the handle comes
    /// back whenever the entry survives, and why every other error
    /// discards it.
    ///
    /// The handle is this same staged `Intro`: like any staged object it
    /// does not keep the driver alive (see [the module docs](super)).
    ///
    /// # The key this returns is **claimed**, not authenticated
    ///
    /// **Authorise on it, never punish on it. Do not denylist on it.** The
    /// peer has asserted a static public key and *nothing has verified that
    /// it holds the matching private key*. Only [`Claimed::authenticate`]
    /// does that on a classical suite; on a KEM suite the proof is the
    /// initiator's confirmation, after the answer.
    ///
    /// An attacker can therefore claim **any** public key it likes. If a
    /// host bans the key this returns, an attacker bans a third party by
    /// naming them: one unauthenticated packet per victim, no key material,
    /// no session. A denylist keyed here is a denial-of-service primitive
    /// pointed at your own users.
    ///
    /// Rate-limiting, logging and routing on a claimed key are fine — they
    /// cost the claimant something or cost the victim nothing. Anything
    /// that **persists a penalty against the named identity** belongs after
    /// [`authenticate`](Claimed::authenticate), which is the first point at
    /// which the key is the peer's.
    ///
    /// # Cancel-safety
    ///
    /// The `Intro` stays alive across the round-trip and is only marked
    /// consumed once the reply is in hand, so **dropping this future
    /// refuses the chain** in silence and frees its slot at once. Marking
    /// it consumed up front would instead orphan the chain until
    /// `INTRO_TTL`, holding one of the four per-source slots against a peer
    /// for 15 s.
    pub async fn read_identity(self) -> Result<Claimed<I>, ReadIdentityError<I>> {
        self.read_identity_with_handle().await
    }

    /// The mechanism behind [`read_identity`](Self::read_identity), which
    /// returns its result unchanged; the in-crate tests call it by this
    /// name.
    pub(crate) async fn read_identity_with_handle(
        mut self,
    ) -> Result<Claimed<I>, ReadIdentityError<I>> {
        let shell = self.shell.clone();
        let id = self.id;
        let result = round_trip(&shell, |reply| Command::ReadIdentity(id, reply)).await;
        // Reached only if the future was not dropped during the await.
        self.consumed = true;
        match result {
            Some(Ok(claimed)) => Ok(Claimed {
                shell,
                id,
                claimed_static: claimed,
                consumed: false,
            }),
            // The presence rule: the handle comes back exactly when the
            // outcome is `Local` and the entry is still parked now that the
            // reply is in hand. The core keeps it on every `Local` except
            // the attempt past the KEM retry bound, which discards it with
            // no decapsulation. After the last fault the bound allows, the
            // handle still comes back, and its next read decapsulates only
            // if distinct newer bytes replaced the entry's (see
            // `ReadIdentityError`). `intro_source` reads the core's live
            // state, here in one borrow inside the guard, with no await
            // since the reply.
            Some(Err(IntroError::Local))
                if shell.state.borrow().endpoint.intro_source(id).is_some() =>
            {
                // Parked and unconsumed: the handle goes back live, and
                // dropping it is the silent refusal (`Drop`).
                self.consumed = false;
                Err(ReadIdentityError {
                    error: IntroError::Local,
                    retry: Some(self),
                })
            }
            // Every other outcome: the core has already removed the entry
            // (Expired, Evicted, Internal, Malformed, and a `Local` whose
            // entry is gone by the time the reply is read: the attempt past
            // the KEM bound, or, on every suite, an entry the driver expired
            // in the same turn as the read), so this `Reject` is a no-op
            // kept as the backstop it always was.
            Some(Err(error)) => {
                shell.send(Command::Reject(id));
                Err(ReadIdentityError { error, retry: None })
            }
            None => Err(ReadIdentityError {
                error: IntroError::EndpointDropped,
                retry: None,
            }),
        }
    }
}

/// [`Intro::read_identity`]'s error: an [`IntroError`], and on an
/// [`IntroError::Local`] whose entry is still parked the [`Intro`] itself,
/// handed back.
///
/// When our own identity provider fails at the read, the parked entry
/// survives and the handle that still reaches it comes back, on every
/// suite. The handle is present **exactly when the entry is still
/// parked**, so the type tells "entry parked" from "entry gone", which both
/// report `Local`. Every other variant carries no handle.
///
/// Where the suite bounds its retries (its read is a decapsulation), the
/// handle that comes back after the last fault the bound allows reads the
/// entry once more: that read decapsulates only if a distinct newer
/// message 1 has replaced the entry's bytes meanwhile (which resets the
/// count; an identical re-arrival does not); otherwise it is the attempt
/// past the bound, which discards the entry and reports `Local` with no
/// handle.
///
/// Dropping this value drops the handle it carries, which refuses in
/// silence, exactly as dropping the [`Intro`] would.
///
/// Not `Clone` and not `Send`: it may own an [`Intro`], which is neither,
/// so that a parked chain cannot be forked. That is why it is not one of
/// [`crate::error`]'s types, which all derive `Clone`, `PartialEq` and `Eq`
/// and are `Send + Sync`.
pub struct ReadIdentityError<I: Identity> {
    error: IntroError,
    retry: Option<Intro<I>>,
}

impl<I: Identity> ReadIdentityError<I> {
    /// Why the read failed.
    pub fn error(&self) -> &IntroError {
        &self.error
    }

    /// Whether a handle came back: `true` exactly when [`error`](Self::error)
    /// is [`IntroError::Local`] and the entry is still parked. A retry can
    /// then be made; where the suite bounds its retries it may be the
    /// attempt past the bound (see the type's docs).
    pub fn can_retry(&self) -> bool {
        self.retry.is_some()
    }

    /// The error alone. A handle it carried is dropped, which refuses in
    /// silence, the same outcome as dropping the [`Intro`].
    pub fn into_error(self) -> IntroError {
        self.error
    }

    /// The handle, when the entry is still parked. Calling
    /// [`read_identity`](Intro::read_identity) on it reads the entry's
    /// newest bytes (a newer message 1 from the same source may have
    /// replaced them since); dropping it refuses in silence.
    pub fn into_retry(self) -> Option<Intro<I>> {
        self.retry
    }
}

impl<I: Identity> std::fmt::Debug for ReadIdentityError<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadIdentityError")
            .field("error", &self.error)
            .field("retry", &self.retry)
            .finish()
    }
}

impl<I: Identity> std::fmt::Display for ReadIdentityError<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl<I: Identity> std::error::Error for ReadIdentityError<I> {}

impl<I: Identity> Drop for Intro<I> {
    fn drop(&mut self) {
        if !self.consumed {
            self.shell.send(Command::Reject(self.id));
        }
    }
}

impl<I: Identity> std::fmt::Debug for Intro<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Both fields printed here are attacker-chosen, while `Claimed`'s
        // `Debug` below suppresses its claimed static. These stay: an
        // `Intro`'s `Debug` is an operator's only view of an arrival, and
        // the two values are diagnostics rather than an assertion of
        // identity. What must be avoided is *unbounded logging* and durable
        // keying, which is a property of the caller's loop and not of this
        // impl; see `source()` for the warning.
        f.debug_struct("Intro")
            .field("source", &self.source())
            .field("sender_index", &self.sender_index())
            .finish_non_exhaustive()
    }
}

/// A chain whose peer has **claimed** a static key; one key operation
/// spent so far.
///
/// The claim is not proof. Inspect [`claimed_static`](Self::claimed_static)
/// to decide, then call [`authenticate`](Self::authenticate) (classical
/// suites) or `check_claim` (KEM suites), or drop it to refuse in silence.
///
/// `#[must_use]`, as [`Intro`]. This is the stage an application can hold
/// across turns, for instance while a human is asked whether to admit the
/// peer.
#[must_use = "dropping a staged accept object silently rejects the inbound \
              connection; call authenticate(), or drop it deliberately"]
pub struct Claimed<I: Identity> {
    shell: Shell<I>,
    id: IntroId,
    claimed_static: PublicKeyOf<I>,
    consumed: bool,
}

impl<I: Identity> Claimed<I> {
    /// The static the peer **claims**.
    ///
    /// Named `claimed_static`, never `remote_static`, and the name is the
    /// documentation: at this stage possession has not been proven. On a
    /// classical suite the `ss` operation in
    /// [`authenticate`](Self::authenticate) proves it.
    pub fn claimed_static(&self) -> &PublicKeyOf<I> {
        &self.claimed_static
    }

    /// Prove that the peer holds its claimed key: **one more DH** (`ss`),
    /// two in all.
    ///
    /// Possession is proven here, and the timestamp guard (the initiation
    /// must be newer than the last one admitted from this static) admits
    /// the initiation here. Returns [`Proven`]; on any [`AuthError`] the
    /// chain is discarded and no handle comes back. (The fault that hands
    /// a handle back at [`Intro::read_identity`], our own provider failing
    /// at the read, cannot occur here: a `Claimed` exists only after that
    /// read has succeeded.)
    ///
    /// Cancel-safe on the same terms as
    /// [`Intro::read_identity`](Intro::read_identity): a dropped future
    /// refuses the chain rather than orphaning it.
    ///
    /// Defined only where the suite's pattern has no pre-shared key; a
    /// [`channel_psk!`](crate::channel_psk) suite has
    /// [`authenticate_with`](Claimed::authenticate_with) instead.
    ///
    /// This stage is classical: it requires a DH curve
    /// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
    /// initiator at this stage and holds no [`Proven`].
    pub async fn authenticate(self) -> Result<Proven<I>, AuthError>
    where
        I::Suite: crate::packet::Handshake<Psk = ()>,
        crate::identity::CurveOf<I>: hiss::curve::DhCurve,
    {
        self.authenticate_with(()).await
    }

    /// Like [`authenticate`](Claimed::authenticate), naming the pre-shared
    /// key: the only way to authenticate on a
    /// [`channel_psk!`](crate::channel_psk) suite.
    ///
    /// # This is the stage the PSK belongs at, and the reason is the cost
    ///
    /// [`claimed_static`](Claimed::claimed_static) is already in your hand
    /// (one `es`, and nothing else, has been spent), so the key is selected
    /// **with the peer named**. That ordering is why the pattern is
    /// `IKpsk1`: its `psk` token sits after message 1's `s`, so a stranger
    /// you have no key for is refused by *dropping this object*, at
    /// **1 DH**. Choosing the key inside the handshake instead (a lookup at
    /// the `psk` token, after the proving `ss`) would cost **2**.
    ///
    /// This is also why the key is not held by the endpoint: an endpoint
    /// that already knew which PSK to use would have no use for the
    /// identity this stage exists to reveal.
    ///
    /// # A wrong key is [`AuthError::HandshakeFailed`]
    ///
    /// The same undetailed verdict a forged identity gets, and the same
    /// 2 DH. "You are not who you claim" and "you do not hold the pairing
    /// secret" are one answer to one question, and an unauthenticated peer
    /// gets no oracle for telling them apart.
    ///
    /// Cancel-safe on the same terms as
    /// [`authenticate`](Claimed::authenticate).
    ///
    /// This stage is classical: it requires a DH curve
    /// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
    /// initiator at this stage and holds no [`Proven`].
    pub async fn authenticate_with(
        mut self,
        psk: crate::identity::PskOf<I>,
    ) -> Result<Proven<I>, AuthError>
    where
        crate::identity::CurveOf<I>: hiss::curve::DhCurve,
    {
        let shell = self.shell.clone();
        let id = self.id;
        let result = round_trip(&shell, move |reply| Command::Authenticate(id, psk, reply)).await;
        self.consumed = true;
        match result {
            Some(Ok((peer_static, timestamp))) => Ok(Proven {
                shell,
                id,
                peer_static,
                timestamp,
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

impl<I: Identity> Drop for Claimed<I> {
    fn drop(&mut self) {
        if !self.consumed {
            self.shell.send(Command::Reject(self.id));
        }
    }
}

impl<I: Identity> std::fmt::Debug for Claimed<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The claimed static is deliberately not printed: it is an
        // unauthenticated assertion, and a `Debug` that showed it invites
        // exactly the logging `Intro::source` warns about.
        f.debug_struct("Claimed").finish_non_exhaustive()
    }
}

/// A chain whose peer has **proven** possession of its static key; two DH
/// spent so far.
///
/// Decide on [`peer_static`](Self::peer_static), then
/// [`accept`](Self::accept) to answer and get the [`Connection`], or drop
/// it to refuse in silence: an application may prove an identity and
/// still decline it.
///
/// `#[must_use]`, as [`Intro`].
///
/// This stage is classical: it exists only on a DH curve
/// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
/// initiator at this stage and holds no `Proven`.
#[must_use = "dropping a staged accept object silently rejects the inbound \
              connection; call accept(), or drop it deliberately"]
pub struct Proven<I: Identity>
where
    crate::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    shell: Shell<I>,
    id: IntroId,
    peer_static: PublicKeyOf<I>,
    timestamp: Timestamp,
    consumed: bool,
}

impl<I: Identity> Proven<I>
where
    crate::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    /// The peer's static — **proven**, and safe to authorise or deny on.
    pub fn peer_static(&self) -> &PublicKeyOf<I> {
        &self.peer_static
    }

    /// The initiation timestamp, as the peer sent it in message 1.
    ///
    /// The one wall-clock reading in the protocol, carried verbatim: it is
    /// **not** range-checked, because the protocol specifies no such
    /// validation, and rejecting an out-of-range value would add a wire
    /// behaviour the protocol does not have.
    pub fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    /// Answer the peer: **two more DH** (`ee`, `se`), four in all.
    ///
    /// Writes and sends message 2 (once; it is never retransmitted) and
    /// installs the session, returning the established [`Connection`].
    /// [`AcceptError::Stale`] means the initiation may not replace the
    /// connection already held for that static (for instance one this
    /// endpoint dialled).
    ///
    /// # Cancel-safety
    ///
    /// Dropping the future before the reply arrives refuses the chain (a
    /// no-op if the driver has already consumed it). Dropping it *after*
    /// the driver has built the connection drops that `Connection`, the
    /// last handle to it, which closes it with `close(NO_ERROR, "")`. That
    /// is the right answer for a session nobody claimed: the peer is told
    /// at once rather than waiting out its dead timeout.
    pub async fn accept(mut self) -> Result<Connection<I::Suite>, AcceptError> {
        let shell = self.shell.clone();
        let id = self.id;
        let peer_static = self.peer_static.clone();
        let result = round_trip(&shell, move |reply| {
            Command::AcceptChain(id, peer_static, reply)
        })
        .await;
        self.consumed = true;
        match result {
            Some(result) => result,
            None => Err(AcceptError::EndpointDropped),
        }
    }
}

impl<I: Identity> Drop for Proven<I>
where
    crate::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    fn drop(&mut self) {
        if !self.consumed {
            self.shell.send(Command::Reject(self.id));
        }
    }
}

impl<I: Identity> std::fmt::Debug for Proven<I>
where
    crate::identity::CurveOf<I>: hiss::curve::DhCurve,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proven")
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// One driver round-trip: send the command, await the reply.
///
/// `None` means the driver stopped under the verb: the state each staged
/// error type's `EndpointDropped` describes.
///
/// **Cancel-safety** is the *caller's*: dropping the returned future drops
/// the `oneshot` receiver, and each verb above keeps its staged object alive
/// across this await so the drop refuses the chain. Key operations the
/// driver may already have spent are not refunded, which is unavoidable and
/// is why the stages are priced cumulatively.
async fn round_trip<I: Identity, T>(
    shell: &Shell<I>,
    command: impl FnOnce(oneshot::Sender<T>) -> Command<I>,
) -> Option<T> {
    if shell.driver_stopped() {
        return None;
    }
    let (tx, rx) = oneshot::channel();
    shell.send(command(tx));
    rx.await.ok()
}

/// The KEM family's stages after `Claimed`; the stage type is re-exported
/// from [`shell`](super).
mod kem;

pub use self::kem::CheckedClaim;

/// The handle that survives a local fault at `read_identity`, on every
/// suite.
#[cfg(test)]
mod surviving_handle_tests;
