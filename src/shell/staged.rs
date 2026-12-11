//! §6.2's staged accept — the [`Intro`], [`Claimed`] and [`Proven`] types.
//!
//! The reader-facing account of the ladder — what each rung costs, why
//! dropping one *is* the rejection, and why a staged object is not a handle
//! — is in [the shell module docs](super).
//!
//! What is here is the round-trip mechanics: each verb sends a [`Command`]
//! and awaits a [`oneshot`] reply, because §6.2 requires the DH cost to land
//! on the driver task, and each stage consumes its predecessor so a parked
//! chain cannot be forked.

use std::net::SocketAddr;

use tokio::sync::oneshot;

use crate::core::{IntroId, Timestamp};
use crate::error::{AcceptError, AuthError, IntroError};
use crate::identity::{Identity, PublicKeyOf};

use super::connection::Connection;
use super::shared::{Command, Shell};

/// A parked introduction — §6.1's **stage 0**, at **0 DH**.
///
/// Nothing has been spent on it: it is msg1's bytes plus the address they
/// came from, and it has passed §3.1's length gate and mac1 and nothing
/// else. Drop is a silent reject.
///
/// **On the KEM suites, one other kind of item** comes through this type: a
/// session already confirmed, kept from a dial of ours that crossed the
/// peer's and was no longer waiting (ruling 294). Its rungs spend nothing
/// and send nothing, and dropping it, or any later object of its chain,
/// **closes** that connection instead of rejecting silently: see
/// [`Answering`](super::Answering).
///
/// **S8** — `#[must_use]` because dropping this *is* the reject, and a
/// silent one. The attribute is S8's acceptance criterion verbatim —
/// *"it is `#[must_use]` and not `Clone`, so a parked chain cannot be
/// forked"* — and it guards the one mistake this type's own docs describe:
/// an unused staged object is not a no-op, it declines an inbound peer.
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
    /// **Attacker-chosen, at 0 DH, with no return-routability proof — do
    /// not key durable state on it.** §6.1 forbids that in terms, and it
    /// names **three** quantities, not one: *"Nothing durable may be keyed
    /// on the claimed static, the source address, or `sender_index` — no
    /// map insertion, no rate-limit bucket, no unbounded logging."* This is
    /// documentation obligation #2 (see the [crate docs](crate)) at the
    /// rung *below* the claimed static, and the address is the **cheaper**
    /// of the two to abuse, not the safer: a claimed static costs an
    /// attacker one DH and requires knowing some real public key, while a
    /// source address costs nothing and can name any host on the internet.
    /// Nothing has answered from this address at stage 0 — the ladder's
    /// first reply is msg2, which `accept()` sends — so a spoofed source is
    /// free, and a denylist or a rate-limit bucket keyed here bans whoever
    /// the attacker wrote in the packet. Under the flood §6.3 describes,
    /// that is precisely the reflex to expect.
    ///
    /// Use it to **route, log at bounded volume, and decide** — an address
    /// is legitimate input to an authorisation policy. Never use it to
    /// punish, and never let it grow a map.
    ///
    /// Read **live** from the parked entry (ruling 71): §6.3 requires a
    /// refreshed entry's accessors to reflect the newest bytes at call
    /// time. For the source address that happens to be invariant under
    /// replacement — the address *is* §6.3's dedup key — but reading it
    /// live is what makes that a property of the code rather than of a
    /// comment. If the entry has expired since hand-over, the value it had
    /// then is returned; an expired introduction still came from somewhere.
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
    /// **The third of §6.1's three attacker-chosen quantities — do not key
    /// durable state on it either**, and see [`source`](Self::source) for
    /// the rule and the reason. This one carries its own trap: §5.5 mints a
    /// fresh random index on **every retransmit**, so it is not stable even
    /// for a genuine peer, and a map keyed on it grows one entry per
    /// retransmit of one honest initiation.
    ///
    /// Read **live**, and here it is load-bearing (ruling 71): §5.5 mints a
    /// **new random index on every retransmit**, and §6.3's dedup replaces
    /// a same-source entry *without re-surfacing it*, so a value cached
    /// when this handle was created is no longer the one on the wire the
    /// moment the peer retransmits.
    pub fn sender_index(&self) -> u32 {
        self.shell
            .state
            .borrow()
            .endpoint
            .intro_sender_index(self.id)
            .unwrap_or(self.sender_index)
    }

    /// Test-only: whether this item is a parked chain the core holds, as
    /// opposed to a kept KEM session (ruling 294's RD7) offered under an id
    /// the core reserved and never parks. Reads the core's live state.
    #[cfg(test)]
    pub(crate) fn is_parked_chain(&self) -> bool {
        self.shell
            .state
            .borrow()
            .endpoint
            .intro_source(self.id)
            .is_some()
    }

    /// §6.1's stage 1 — **1 DH** (`es`), 0 on a pre-read entry.
    ///
    /// Reveals the peer's **claimed** static: an unauthenticated assertion,
    /// made before any DH proves possession. This is documentation
    /// obligation #2 — **authorise on it, never punish on it**. Denylisting
    /// on a claimed static lets an attacker claim any public key in order
    /// to get its owner banned.
    ///
    /// # Errors, and the handle that survives `Local` — ruling 293
    ///
    /// The error is a [`ReadIdentityError`]: an [`IntroError`] and, when the
    /// entry is still parked, this `Intro` handed back.
    ///
    /// * **[`IntroError::Local`] with the entry still parked** — our own
    ///   provider failed and the peer's bytes are not at fault. On every
    ///   suite (decided 2026-12-07, "Every suite (Recommended)") the handle
    ///   comes back, unconsumed: [`ReadIdentityError::into_retry`] returns
    ///   it, calling `read_identity` on it again reads the entry's
    ///   **newest** bytes (§6.3 may have replaced them meanwhile), and
    ///   dropping it is §6.2's silent reject, as for any `Intro`. Which
    ///   outcomes carry it is the rule built here on ruling 293's open
    ///   point 1. Where the suite bounds its retries, the handle
    ///   that comes back after the last fault the bound allows reads the
    ///   entry once more, and that read decapsulates only if a distinct
    ///   newer message 1 has replaced the entry's bytes (an identical
    ///   re-arrival does not reset the count); otherwise it is the attempt
    ///   past the bound.
    /// * **Every other error** — the chain is discarded and no handle comes
    ///   back. This includes a `Local` whose entry is gone by the time the
    ///   reply is read: where the suite bounds its retries, the attempt
    ///   past the bound discards the entry and reports `Local` (ruling
    ///   293); and on every suite, a read made at the very instant the
    ///   entry expires is answered before the entry expires in the same
    ///   turn, so it can report `Local` with the entry already gone.
    ///
    /// Leaving a chain parked **without** handing it back would be worse
    /// than discarding it: §6.3's dedup replaces a same-source entry
    /// **without re-surfacing it**, so the peer's next retransmit would
    /// find the slot occupied by a chain no application can reach, and
    /// would go unanswered until `INTRO_TTL`. That is why the handle comes
    /// back whenever the entry survives, and why every other error
    /// discards it.
    ///
    /// The handle is this same staged `Intro`: like any staged object it
    /// does not keep the driver alive (see [the module docs](super)).
    ///
    /// # The key this returns is **claimed**, not authenticated — S7
    ///
    /// **Do not denylist on it.** This is stage 0: the peer has asserted a
    /// static public key and *nothing has verified that it holds the
    /// matching private key*. Only [`Claimed::authenticate`] does that.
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
    /// rejects the chain** — §6.2's silent reject, freeing the stage-0 slot
    /// at once. Marking it consumed up front would instead orphan the
    /// chain until `INTRO_TTL`, holding one of §6.3's four per-source slots
    /// against a peer for 15 s.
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
            // The presence rule (ruling 293 leaves the shape open, its open
            // point 1; this is the rule built here): the handle comes back
            // exactly when the outcome is `Local` and the entry is still
            // parked now that the reply is in hand. The core keeps it on
            // every `Local` except the attempt past the KEM retry bound,
            // which discards it with no decapsulation. After the last fault
            // the bound allows, the handle still comes back, and its next
            // read decapsulates only if distinct newer bytes replaced the
            // entry's (see `ReadIdentityError`). `intro_source` reads the
            // core's live state (ruling 71), here in one borrow inside the
            // guard, with no await since the reply.
            Some(Err(IntroError::Local))
                if shell.state.borrow().endpoint.intro_source(id).is_some() =>
            {
                // Parked and unconsumed: the handle goes back live, and
                // dropping it is §6.2's silent reject (`Drop`).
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
/// Ruling 293: after our own provider fails at the read, "the parked entry
/// survives, and the application gets back a handle that still reaches
/// it", on every suite (decided 2026-12-07, "Every suite (Recommended)").
/// Which outcomes carry the handle is the rule built here: it is present
/// **exactly when the entry is still parked**, so the type tells "entry
/// parked" from "entry gone", which both report `Local`. Every other
/// variant carries no handle.
///
/// Where the suite bounds its retries (its read is a decapsulation), the
/// handle that comes back after the last fault the bound allows reads the
/// entry once more: that read decapsulates only if a distinct newer
/// message 1 has replaced the entry's bytes meanwhile (which resets the
/// count; an identical re-arrival does not); otherwise it is the attempt
/// past the bound, which discards the entry and reports `Local` with no
/// handle.
///
/// Dropping this value drops the handle it carries, which is §6.2's silent
/// reject, exactly as dropping the [`Intro`] would be.
///
/// Not `Clone` and not `Send`: it may own an [`Intro`], which is neither
/// (story S8's "not `Clone`, so a parked chain cannot be forked"). That is
/// why it is not one of [`crate::error`]'s types, which all derive `Clone`,
/// `PartialEq` and `Eq` and are asserted `Send + Sync` (ruling 79 states
/// it of [`IntroError`] and its two neighbours, `ConnectError` and
/// `AuthError`), and why [`IntroError`] is unchanged (ruling 61).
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

    /// The error alone. A handle it carried is dropped — §6.2's silent
    /// reject, the same outcome as dropping the [`Intro`].
    pub fn into_error(self) -> IntroError {
        self.error
    }

    /// The handle, when the entry is still parked. Calling
    /// [`read_identity`](Intro::read_identity) on it reads the entry's
    /// newest bytes (§6.3 may have replaced them since); dropping it is
    /// §6.2's silent reject.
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
        // Both fields printed here are §6.1 attacker-chosen quantities, and
        // `Claimed`'s `Debug` below suppresses its one for that reason —
        // so whether this should suppress too is a live question and is
        // **deliberately not answered here**. It stays as it is: an
        // `Intro`'s `Debug` is an operator's only view of a stage-0
        // arrival, and the two values are diagnostics rather than a
        // secret-ish assertion of identity. What §6.1 forbids is *unbounded
        // logging* and durable keying, which is a property of the caller's
        // loop and not of this impl — see `source()` for the warning.
        f.debug_struct("Intro")
            .field("source", &self.source())
            .field("sender_index", &self.sender_index())
            .finish_non_exhaustive()
    }
}

/// A chain whose peer has **claimed** a static — §6.1's stage 1, at 1 DH
/// cumulative.
///
/// The claim is not proof. Drop is a silent reject.
///
/// **S8** — `#[must_use]`, see [`Intro`]. This is the stage S8 names
/// explicitly, the one parked across turns while a human is asked.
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
    /// documentation: at this stage possession has not been proven. §6.1's
    /// `ss` in [`authenticate`](Self::authenticate) is what proves it.
    pub fn claimed_static(&self) -> &PublicKeyOf<I> {
        &self.claimed_static
    }

    /// §6.1's stage 2 — **+1 DH** (`ss`), 2 cumulative.
    ///
    /// Possession is proven here, and §17.1's timestamp guard admits the
    /// initiation here. On any error the chain is discarded and no handle
    /// comes back. The one fault after which ruling 293 hands a handle
    /// back — our own provider failing at the read (see
    /// [`Intro::read_identity`]) — cannot occur here: a `Claimed` exists
    /// only after that read has succeeded (ruling 293: "no shell change is
    /// needed there").
    ///
    /// Cancel-safe on the same terms as
    /// [`Intro::read_identity`](Intro::read_identity): a dropped future
    /// rejects the chain rather than orphaning it.
    ///
    /// Defined only where the suite's pattern has no pre-shared key; a
    /// [`channel_psk!`](crate::channel_psk) suite has
    /// [`authenticate_with`](Claimed::authenticate_with) instead.
    ///
    /// This rung is classical: it requires a DH curve
    /// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
    /// initiator at this stage and holds no [`Proven`] (ruling 292 item 3).
    pub async fn authenticate(self) -> Result<Proven<I>, AuthError>
    where
        I::Suite: crate::packet::Handshake<Psk = ()>,
        crate::identity::CurveOf<I>: hiss::curve::DhCurve,
    {
        self.authenticate_with(()).await
    }

    /// [`authenticate`](Claimed::authenticate), naming the pre-shared key.
    ///
    /// # This is the stage the PSK belongs at, and the reason is the cost
    ///
    /// [`claimed_static`](Claimed::claimed_static) is already in your hand
    /// — one `es`, and nothing else, has been spent — so the key is
    /// selected **with the peer named**. That ordering is the whole reason
    /// the pattern is `IKpsk1` and not a psk0 shape: its `psk` token sits
    /// after msg1's `s`, so a stranger you have no key for is rejected by
    /// *dropping this object*, at **1 DH**. Choosing inside the handshake
    /// instead — hiss's `read_message_1_with` lookup closure, which fires
    /// at the `psk` token and therefore after the proving `ss` — would cost
    /// **2** (ruling 280).
    ///
    /// This is also why the key is not held by the endpoint: an endpoint
    /// that already knew which PSK to use would have no use for the
    /// identity this stage exists to reveal.
    ///
    /// # A wrong key is [`AuthError::HandshakeFailed`]
    ///
    /// The same undetailed verdict a forged identity gets, and the same
    /// 2 DH. "You are not who you claim" and "you do not hold the pairing
    /// secret" are one answer to one question, and §18.1 gives an
    /// unauthenticated peer no oracle for telling them apart.
    ///
    /// Cancel-safe on the same terms as
    /// [`authenticate`](Claimed::authenticate).
    ///
    /// This rung is classical: it requires a DH curve
    /// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
    /// initiator at this stage and holds no [`Proven`] (ruling 292 item 3).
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
        // exactly the logging that documentation obligation #2 warns about.
        f.debug_struct("Claimed").finish_non_exhaustive()
    }
}

/// A chain whose peer has **proven** possession — §6.1's stage 2, at 2 DH
/// cumulative.
///
/// Drop is a silent reject.
///
/// **S8** — `#[must_use]`, see [`Intro`]. S9 is the story that makes this
/// stage's drop meaningful: *prove an identity, then still decline*.
///
/// This rung is classical: it exists only on a DH curve
/// (`CurveOf<I>: DhCurve`), because the KEM responder never proves its
/// initiator at this stage and holds no `Proven` (ruling 292 item 3).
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

    /// §5.2's initiation timestamp, as the peer sent it.
    ///
    /// The one wall-clock reading in the protocol (§5.3), carried verbatim:
    /// it is **not** range-checked, because §5.3 specifies no validation and
    /// a slither that rejected an out-of-range value would have added a wire
    /// behaviour the spec does not have.
    pub fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    /// §6.1's stage 3 — **+2 DH** (`ee`, `se`), 4 cumulative.
    ///
    /// Writes msg2 and installs the session, returning the established
    /// [`Connection`].
    ///
    /// # Cancel-safety
    ///
    /// Dropping the future before the reply arrives rejects the chain (a
    /// no-op if the driver has already consumed it). Dropping it *after*
    /// the driver has built the connection drops that `Connection` — the
    /// last handle to it — which performs §16.2's `close(NO_ERROR, "")`.
    /// That is the right answer for a session nobody claimed: the peer is
    /// told at once rather than waiting out its representable
    /// effective-dead-timeout deadline.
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
/// `None` means the driver stopped under the verb — the state each staged
/// error type's `EndpointDropped` describes (ruling 62).
///
/// **Cancel-safety** is the *caller's*: dropping the returned future drops
/// the `oneshot` receiver, and each verb above keeps its staged object alive
/// across this await so the drop rejects the chain. The DH the driver may
/// already have spent is not refunded, which is unavoidable and is why §6.1
/// prices the ladder cumulatively.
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

/// The KEM family's rungs after `Claimed` (slice S10); the rung type is
/// re-exported from [`shell`](super).
mod kem;

pub use self::kem::CheckedClaim;

/// Ruling 293's surviving handle at the shell, on every suite: acceptance
/// tests written apart from the code they test.
#[cfg(test)]
mod surviving_handle_tests;
