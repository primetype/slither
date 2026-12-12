//! [`Endpoint`], its builder, and [`Connecting`].
//!
//! What an endpoint is, and the `LocalSet` it must be built inside, are in
//! [the shell module docs](super). Here are the handle side of the endpoint
//! verbs, `connect()`'s synchronous half, and the builder that spawns the
//! driver.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use crate::config::Config;
use crate::core::{ConnectionId, Endpoint as CoreEndpoint, ToEndpoint};
use crate::error::ConnectError;
use crate::identity::{Identity, PublicKeyOf};

use super::connection::Connection;
use super::driver::Driver;
use super::shared::{Command, PendingOutcome, PendingSlot, Shell, now};
use super::staged::Intro;
use super::wire::Wire;

/// One endpoint: a [`Wire`], an [`Identity`], and the connections dialled
/// or accepted over them.
///
/// Built with [`Endpoint::builder`]; dial with [`connect`](Self::connect)
/// (or [`connect_with`](Self::connect_with) on a pre-shared-key suite),
/// accept with [`accept`](Self::accept) in a loop.
///
/// # It is a handle
///
/// The driver task runs while any handle lives. An `Endpoint` is one; so
/// is a [`Connecting`] and so is a [`Connection`]. A staged accept object
/// ([`Intro`] and the rungs after it) is **not**, and neither is a
/// `closed()` future.
///
/// Dropping an `Endpoint` while a `Connection` lives does **not** tear
/// anything down: the connection keeps working, and the driver stops when
/// the last handle is gone.
///
/// # One connection per remote static
///
/// [`connect`](Self::connect) to a static that already has a live
/// connection, or an outbound attempt still in flight, returns
/// [`ConnectError::AlreadyConnected`]. **To reconnect, `close()` the old
/// connection, then dial**; calling `connect()` again is not a reconnect.
pub struct Endpoint<I: Identity> {
    shell: Shell<I>,
}

impl<I: Identity> Endpoint<I> {
    /// Start building an endpoint.
    ///
    /// The builder takes the identity, the [`Wire`] (a bound
    /// `tokio::net::UdpSocket`, or your own implementation) and an optional
    /// [`Config`]; [`build`](EndpointBuilder::build) spawns the driver and
    /// must run inside a `tokio::task::LocalSet`.
    pub fn builder<W: Wire>() -> EndpointBuilder<I, W> {
        EndpointBuilder::new()
    }

    /// How many inbound message 1s the endpoint's token bucket has dropped
    /// since it was built.
    ///
    /// Every complete, mac1-valid message 1 a peer sends takes one token
    /// from one endpoint-wide bucket, configured by
    /// [`Config::with_intro_rate`] and [`Config::with_intro_burst`]; when
    /// the bucket is empty the message is dropped silently, before the
    /// introduction queue sees it, and this count is the only trace of it.
    /// It is keyed on nothing — it says *that* the bucket refused, never
    /// whom — and it saturates at `u64::MAX`. A count that keeps rising
    /// under normal load means the bucket is set below the rate at which
    /// this endpoint's peers dial it.
    ///
    /// A synchronous read of the shared cell: it costs no driver round-trip
    /// and works after the driver has stopped.
    pub fn intro_rate_drops(&self) -> u64 {
        self.shell.state.borrow().endpoint.intro_rate_drops()
    }

    /// Wait for the next introduction: a peer's message 1, parked and
    /// offered to you.
    ///
    /// `None` means the endpoint is closed (the driver has stopped). On a
    /// live endpoint this resolves only when a peer initiates.
    ///
    /// It costs **no key operation**: an [`Intro`] is message 1's bytes and
    /// its source address, nothing more. Climb the staged accept from
    /// [`Intro::read_identity`](super::staged::Intro::read_identity), or drop
    /// the `Intro` to refuse in silence.
    ///
    /// # Keep calling it
    ///
    /// **This is a loop for the lifetime of the endpoint, in both roles, not
    /// one call per connection** (`docs/integrating.md` INT-2). Spawn the
    /// work for each `Intro` so one slow peer does not stall the loop. Some
    /// conditions are visible only as a later `Intro`, and nothing else
    /// repairs them.
    ///
    /// A **lost message 2**. The responder never retransmits message 2; the
    /// dialler instead sends a completely fresh message 1 every
    /// `RETRANSMIT_BASE` (about 5 s) until `HANDSHAKE_GIVEUP` (90 s). One
    /// dropped message 2 therefore leaves this endpoint holding a live
    /// connection the peer never completed, while the peer's retries arrive
    /// here as new introductions. **No error announces it**: the earlier
    /// accept *succeeded*, and the connection it produced never carries
    /// anything. A **restarted peer** has the same shape, against an old
    /// connection that keeps running untouched.
    ///
    /// Accepting the fresh introduction **is** the replacement. Against a
    /// connection this endpoint **accepted**, a new initiation with a
    /// strictly greater timestamp replaces it: the old connection's handle
    /// sees [`ConnectionLost::Replaced`](crate::error::ConnectionLost::Replaced)
    /// and the new accept completes. Against one it **dialled**, no
    /// initiation can replace it:
    /// [`AcceptError::Stale`](crate::error::AcceptError::Stale) comes back
    /// and the live connection is untouched.
    ///
    /// # On the KEM suites
    ///
    /// The staged accept ends at an accept handle,
    /// [`Answering`](super::Answering), not at a `Connection`: no connection
    /// exists until the initiator confirms the session. **Spawn each handle
    /// (`tokio::task::spawn_local`) and keep calling `accept()`**; awaited
    /// inline, one forged or lost initiation stalls this loop for up to the
    /// unconfirmed lifetime (4 s). The
    /// lost-message-2 case above takes another shape: no never-confirmed
    /// connection is left behind, and the handle resolves to
    /// [`UnconfirmedError::NeverConfirmed`](super::UnconfirmedError::NeverConfirmed).
    /// When the initiator's retried message 1 has been answered as well,
    /// that happens when the retry's session confirms, in the same instant
    /// as the retry's handle resolves to the `Connection` (the full list of
    /// endings is on [`Answering`](super::Answering)).
    ///
    /// One item here may be a session **already confirmed**: the peer's,
    /// kept from a dial of ours that crossed it and was no longer waiting
    /// when it confirmed. Its staged accept resolves at once and sends
    /// nothing, and dropping any object of its chain closes that connection
    /// rather than refusing it silently; untaken, it is closed `INTRO_TTL`
    /// (15 s) after its confirmation (see [`Answering`](super::Answering)).
    ///
    /// # Cancel-safety
    ///
    /// Dropping the future before it resolves takes nothing: the
    /// introduction is handed to the next caller. If it was handed over in
    /// the same instant the future was dropped, the `Intro` is dropped with
    /// it, which is a silent refusal (the meaning of dropping any staged
    /// object), not a loss.
    pub async fn accept(&self) -> Option<Intro<I>> {
        let mut pending = None;
        poll_fn(|cx| self.poll_accept(cx, &mut pending)).await
    }

    /// The one implementation of [`accept`](Self::accept).
    ///
    /// `accept()` is a command-channel verb (the key operations of the
    /// staged accept run on the driver task), so without this it would have
    /// no `poll_*` form, and a `Stream` adapter built on the `async fn` would
    /// have to box and store an in-flight future. Instead `accept()` is
    /// `poll_fn` over this, and `compat::Incoming` holds the same
    /// `Option<Receiver>` this takes; a `oneshot::Receiver` is `Unpin`, so
    /// the adapter stays `Unpin` too.
    ///
    /// # `pending` is the caller's, and dropping it is a silent refusal
    ///
    /// The slot holds the outstanding request between polls. Dropping it
    /// with a request in flight (dropping the `accept()` future, or the
    /// `Incoming` adapter) may drop one `Intro` that the driver handed over
    /// in that same instant, which refuses that introduction in silence.
    ///
    /// # The slot is cleared before `Ready`
    ///
    /// Not tidiness: `tokio::sync::oneshot::Receiver` **panics** when polled
    /// after it has completed. Clearing it is also what lets a caller poll
    /// again for the *next* introduction, which is what the `Stream` face
    /// does.
    ///
    /// `None` means the endpoint is closed, exactly as [`accept`](Self::accept)
    /// documents, and it stays `None`: a stopped driver is answered on the
    /// first branch, and a driver that stops with a request outstanding
    /// drops the sender, which resolves the receiver in error.
    pub(crate) fn poll_accept(
        &self,
        cx: &mut Context<'_>,
        pending: &mut Option<tokio::sync::oneshot::Receiver<Intro<I>>>,
    ) -> Poll<Option<Intro<I>>> {
        let rx = match pending {
            Some(rx) => rx,
            None => {
                if self.shell.driver_stopped() {
                    return Poll::Ready(None);
                }
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.shell.send(Command::Accept(tx));
                pending.insert(rx)
            }
        };
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                *pending = None;
                Poll::Ready(outcome.ok())
            }
        }
    }
}

/// `connect()`, defined **only where the suite's pattern has no pre-shared
/// key** ([`channel!`](crate::channel) and [`kem_channel!`](crate::kem_channel)
/// suites).
///
/// A PSK suite gets [`connect_with`](Endpoint::connect_with) as its only
/// dial: the bound makes forgetting the key a compile error rather than a
/// silent default.
impl<I: Identity> Endpoint<I>
where
    I::Suite: crate::packet::Handshake<Psk = ()>,
{
    /// Dial the peer whose static key is `remote_static` at the address
    /// `remote`.
    ///
    /// Returns a [`Connecting`] future that resolves to the
    /// [`Connection`], or to a [`ConnectError`] (for instance
    /// [`ConnectError::TimedOut`] when no answer comes before
    /// `HANDSHAKE_GIVEUP`). The call itself is synchronous and can fail
    /// at once with [`ConnectError::AlreadyConnected`].
    ///
    /// # Example
    ///
    /// A first connect, whole: bind a socket, build the endpoint, dial,
    /// send one message, close.
    ///
    /// ```no_run
    /// # use slither::prelude::*;
    /// # use rand_chacha::ChaCha20Rng;
    /// # use rand_chacha::rand_core::SeedableRng;
    /// # slither::channel! { pub MySuite<P256, ChaChaPoly, Blake2b>; }
    /// # fn seeded() -> Result<ChaCha20Rng, Box<dyn std::error::Error>> {
    /// #     let mut seed = [0u8; 32];
    /// #     getrandom::fill(&mut seed)?;
    /// #     Ok(ChaCha20Rng::from_seed(seed))
    /// # }
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let identity: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(seeded()?)?;
    /// # let peer: SoftwareIdentity<MySuite> = SoftwareIdentity::generate(seeded()?)?;
    /// // The peer's `public_static()` reached you out of band; `peer_addr`
    /// // is where to send. slither never learns a static key from the wire.
    /// # let peer_key = *peer.public_static();
    /// # let peer_addr: std::net::SocketAddr = "203.0.113.7:9000".parse()?;
    /// block_on(async move {
    ///     // A `tokio::net::UdpSocket` is a `Wire` out of the box, and
    ///     // `block_on` is the current-thread runtime plus the `LocalSet`
    ///     // the `!Send` driver needs.
    ///     let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    ///     let endpoint = Endpoint::builder()
    ///         .identity(identity)
    ///         .wire(socket)
    ///         .config(Config::new())
    ///         .build();
    ///
    ///     // Synchronous: this registers the dial and answers
    ///     // `AlreadyConnected` here, before any await. Awaiting the
    ///     // `Connecting` is what runs the handshake.
    ///     let conn = endpoint.connect(peer_addr, peer_key)?.await?;
    ///
    ///     conn.send_message(b"hello").await?;
    ///     conn.acked().await?;
    ///     conn.close(slither::constants::NO_ERROR, b"done").await;
    ///     Ok(())
    /// })
    /// # }
    /// ```
    ///
    /// # Synchronous, then awaited
    ///
    /// The call is **not `async`**. It performs no key operation: it only
    /// registers the attempt in the endpoint's map of remote statics, and
    /// the handshake's key operations run on the driver when message 1 is
    /// built. So [`ConnectError::AlreadyConnected`] arrives **before any
    /// await**, from the same map that enforces one connection per static.
    ///
    /// Dropping the [`Connecting`] removes the attempt from that map in the
    /// same instant, so
    ///
    /// ```text
    /// drop(connecting);                    // cancels
    /// let retry = endpoint.connect(a, k)?; // succeeds, on the very next line
    /// ```
    ///
    /// works **with no advance of the clock between them**, which is what a
    /// dial wrapped in `tokio::time::timeout` and retried needs.
    ///
    /// # A connection you are not using dies
    ///
    /// **Do not connect ahead of need.** slither has no idle state: a
    /// session over which neither side sends dies at its dead timeout
    /// (`DEAD_TIMEOUT`, 25 s by default). Dialling at start-up so the path is
    /// "warm" for a request several minutes later gets you a dead connection
    /// and an error at the moment you first try to use it.
    ///
    /// Two shapes work. **Dial when you need it**: the handshake is one
    /// round trip. Or enable
    /// [`Connection::set_persistent_keepalive`](super::Connection::set_persistent_keepalive)
    /// for a mutually idle path that must remain open. Once ordinary traffic
    /// has started, keepalives are automatic; no application heartbeat is
    /// required.
    ///
    /// On a [`kem_channel!`](crate::kem_channel) suite the dial resolves one
    /// round trip later, and a crossed dial may deliver the peer's session
    /// through [`accept`](Endpoint::accept) instead: see
    /// [`connect_with`](Endpoint::connect_with)'s "On the KEM suites".
    pub fn connect(
        &self,
        remote: SocketAddr,
        remote_static: PublicKeyOf<I>,
    ) -> Result<Connecting<I>, ConnectError> {
        self.connect_with(remote, remote_static, ())
    }
}

impl<I: Identity> Endpoint<I> {
    /// Dial like [`connect`](Endpoint::connect), naming the pre-shared key.
    ///
    /// Available on **every** suite; on a suite without a PSK the key is
    /// `()` and `connect` is the same call with it elided. On a
    /// [`channel_psk!`](crate::channel_psk) or
    /// [`kem_channel_psk!`](crate::kem_channel_psk) suite this is the *only*
    /// dial, so there is no PSK-less default to fall into.
    ///
    /// Everything on [`connect`](Endpoint::connect) applies unchanged,
    /// including the two that matter most: **a connection you are not using
    /// dies**, and a `Connecting` dropped before it resolves cancels the
    /// dial synchronously.
    ///
    /// # The key is held for the dial's whole life
    ///
    /// Every retry rebuilds message 1 on a **fresh ephemeral key**, so the
    /// PSK is mixed in again each time; it is released when the attempt
    /// ends, on success, give-up or cancel. It is also the key used if this
    /// peer's own initiation crosses ours and the endpoint completes the
    /// crossing internally: no application is asked on that path, and the
    /// key this call named is the right one.
    ///
    /// # A wrong key is not a distinguishable outcome
    ///
    /// The peer answers a bad PSK the way it answers a bad identity: message
    /// 1 fails to open and nothing is sent. From here that is silence, and
    /// the dial ends at [`ConnectError::TimedOut`] like any unanswered
    /// handshake. There is no "wrong PSK" error, deliberately: an
    /// unauthenticated peer gets no oracle.
    ///
    /// So on a PSK suite ([`channel_psk!`](crate::channel_psk) or
    /// [`kem_channel_psk!`](crate::kem_channel_psk)) a dial that ends
    /// [`ConnectError::TimedOut`] may be a pre-shared-key mismatch: the
    /// responder cannot open the first message and sends nothing, so the
    /// dialler cannot tell it from an unreachable peer. The responder's log
    /// records it: one WARN event on the `slither::policy` target,
    /// `event = "psk_tag_failure"`, with the fields `route`, `src` and
    /// `claimed` (a prefix of the static the message claims), whenever the
    /// responder supplied a PSK for that static, through
    /// `authenticate_with` or `check_claim_with` or through its own pending
    /// dial to it.
    ///
    /// # On the KEM suites
    ///
    /// On a [`kem_channel!`](crate::kem_channel) or
    /// [`kem_channel_psk!`](crate::kem_channel_psk) suite the same two verbs
    /// dial, and the `Connecting` resolves **one round trip later** than on
    /// a classical suite: after message 2 the connection sends one PING that
    /// confirms the session to the responder, and the dial resolves when a
    /// record from the responder opens under the new keys. The retry
    /// schedule is the KEM one: seven whole-message attempts, starting at 0,
    /// 1, 3, 7, 15, 31 and 63 s, giving up at about 127 s.
    ///
    /// **A crossed dial.** When this dial and the peer's own initiation
    /// cross, the session kept may be the peer's. If it confirms while a
    /// dial of ours to that peer is waiting, that dial's `Connecting`
    /// returns it. If it confirms when none is (this `Connecting` was
    /// dropped or has ended), it comes through [`accept`](Endpoint::accept)
    /// as an `Intro` whose ladder resolves at once (see
    /// [`Answering`](super::Answering)); a `Connection` this dial already
    /// returned can close as [`ConnectionLost::Replaced`](crate::error::ConnectionLost::Replaced),
    /// its successor coming through `accept()`. Untaken, that session is
    /// closed `INTRO_TTL` (15 s) after its confirmation. While it is on offer, as once it is taken, `connect()`
    /// to that peer answers [`ConnectError::AlreadyConnected`].
    pub fn connect_with(
        &self,
        remote: SocketAddr,
        remote_static: PublicKeyOf<I>,
        psk: crate::identity::PskOf<I>,
    ) -> Result<Connecting<I>, ConnectError> {
        let (id, core) = {
            let mut state = self.shell.state.borrow_mut();
            if state.driver_stopped {
                // Unreachable while this `Endpoint` lives: it is a handle,
                // and the driver runs while any handle does. `ConnectError`
                // deliberately has no `EndpointDropped`; a local fault with
                // no key operation spent is what `Local` names.
                return Err(ConnectError::Local);
            }
            let minted = state
                .endpoint
                .mint_pending(now(), remote, remote_static.clone(), psk)?;
            // Every mutating core call is followed by a drain. This one
            // emits nothing; see `ShellState::drain_endpoint`.
            state.drain_endpoint();
            minted
        };

        let slot = Rc::new(RefCell::new(PendingSlot::new()));
        self.shell.send(Command::Connect {
            id,
            core: Box::new(core),
            remote,
            remote_static,
            slot: Rc::clone(&slot),
        });

        Ok(Connecting::new(self.shell.clone(), slot, id))
    }
}

impl<I: Identity> std::fmt::Debug for Endpoint<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

impl<I: Identity> Drop for Endpoint<I> {
    fn drop(&mut self) {
        self.shell.release();
    }
}

/// An outbound attempt in flight: the future [`Endpoint::connect`] and
/// [`Endpoint::connect_with`] return.
///
/// Await it for the [`Connection`] or a [`ConnectError`]; the example on
/// [`Endpoint::connect`] is the whole shape.
///
/// # It is a handle, and dropping it cancels
///
/// A `Connecting` owns an in-flight attempt: its index and its retry
/// schedule. The driver runs while one lives, and dropping it before it
/// resolves **cancels the attempt immediately**: the retries stop, the
/// index is freed, and the remote static is free to dial again.
///
/// **Nothing is transmitted.** An attempt that never completed has no
/// session to close and no wire signal to send. If the peer already
/// answered and holds a half-open session, it is *not* told; it drops that
/// session in silence at its dead timeout (25 s by default).
///
/// The cancellation is ordered **ahead of any endpoint call made after the
/// drop returns**, so an immediate redial never sees
/// [`ConnectError::AlreadyConnected`] from the cancelled attempt.
pub struct Connecting<I: Identity> {
    shell: Shell<I>,
    slot: Rc<RefCell<PendingSlot<I>>>,
    /// Minted synchronously by `mint_pending`, so it exists from the instant
    /// this handle does, which is what lets `Drop` retire the pending in the
    /// core rather than ask the driver to.
    id: ConnectionId,
    /// Set once this future has handed its result out, so `Drop` knows the
    /// attempt is no longer in flight.
    resolved: bool,
}

impl<I: Identity> Connecting<I> {
    fn new(shell: Shell<I>, slot: Rc<RefCell<PendingSlot<I>>>, id: ConnectionId) -> Self {
        shell.acquire();
        Self {
            shell,
            slot,
            id,
            resolved: false,
        }
    }
}

impl<I: Identity> Future for Connecting<I> {
    type Output = Result<Connection<I::Suite>, ConnectError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut slot = this.slot.borrow_mut();
        match std::mem::replace(&mut slot.outcome, PendingOutcome::Waiting) {
            PendingOutcome::Waiting => {
                slot.waker = Some(cx.waker().clone());
                Poll::Pending
            }
            PendingOutcome::Ready(connection) => {
                this.resolved = true;
                Poll::Ready(Ok(connection))
            }
            PendingOutcome::Failed(error) => {
                this.resolved = true;
                Poll::Ready(Err(error))
            }
        }
    }
}

impl<I: Identity> std::fmt::Debug for Connecting<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connecting").finish_non_exhaustive()
    }
}

impl<I: Identity> Drop for Connecting<I> {
    fn drop(&mut self) {
        // Only a *waiting* attempt is in flight. One that already resolved
        // — including one resolved into the slot and never polled — is not,
        // and cancelling it would free a static its live `Connection` still
        // holds. An unpolled `Ready` drops its `Connection` with the slot,
        // which is the ordinary last-handle drop.
        let in_flight =
            !self.resolved && matches!(self.slot.borrow().outcome, PendingOutcome::Waiting);

        if in_flight {
            // Cancellation must be ordered ahead of any later endpoint call,
            // so it is done in the **core's own map**, synchronously, here.
            //
            // The core has no cancel verb; `Retired` is the event whose
            // effects are exactly cancellation's: it stops the retry
            // schedule, frees the pending index, takes the dialled address
            // out of the address-hint set, releases the static's pin, and
            // **returns the static to NONE**. It costs no key operation,
            // which is why a handle may call it: key operations belong on
            // the driver, and there is none here.
            //
            // `our_index: 0` is provably safe: `IndexTables::mint` draws a
            // random **nonzero** `u32`, so no live route is ever keyed on
            // it, and a `connect()` that never installed a session has no
            // session index to name.
            //
            // Doing it here rather than on the driver is what makes the
            // ordering **structural**: an immediate redial calls
            // `mint_pending` on the very map this line just released, with
            // no clock advance and no driver turn in between. A version
            // that only queued the command would answer that redial
            // `AlreadyConnected`.
            {
                let mut state = self.shell.state.borrow_mut();
                state.endpoint.handle_connection_event(
                    now(),
                    self.id,
                    ToEndpoint::Retired { our_index: 0 },
                );
                // Every mutating core call is drained; this one emits nothing.
                state.drain_endpoint();
            }
            // What is left for the driver is its own bookkeeping: the
            // `ConnRecord`, and the wake that lets it recompute deadlines.
            self.shell.send(Command::Cancel(self.id));
        }

        self.shell.release();
    }
}

/// Builds an [`Endpoint`] and spawns its driver.
///
/// Get one from [`Endpoint::builder`]; [`identity`](Self::identity) and
/// [`wire`](Self::wire) are required, [`config`](Self::config) is optional.
///
/// # A `LocalSet` is required
///
/// [`build`](Self::build) calls `tokio::task::spawn_local`, which **panics
/// outside a `LocalSet`**, with slither's own message naming
/// [`block_on`](crate::compat::block_on) and `LocalSet::run_until` (see
/// [`build`](Self::build)'s panics section). The driver is a single `!Send`
/// task because an identity's key operations need not be `Send` (a
/// hardware-backed static key is the motivating case), and a `Wire` need
/// not be `Send` either.
///
/// ```no_run
/// # use slither::prelude::*;
/// # async fn doc<I, W>(identity: I, wire: W)
/// # where
/// #     I: Identity + 'static,
/// #     W: Wire + 'static,
/// # {
/// let local = tokio::task::LocalSet::new();
/// local
///     .run_until(async move {
///         let endpoint = Endpoint::builder()
///             .identity(identity)
///             .wire(wire)
///             .build();
///         // … dial and accept through `endpoint` …
///         drop(endpoint);
///     })
///     .await;
/// # }
/// ```
pub struct EndpointBuilder<I: Identity, W: Wire> {
    identity: Option<I>,
    wire: Option<W>,
    config: Config,
    rng_seed: Option<[u8; 32]>,
}

impl<I: Identity, W: Wire> EndpointBuilder<I, W> {
    fn new() -> Self {
        Self {
            identity: None,
            wire: None,
            config: Config::new(),
            rng_seed: None,
        }
    }

    /// The endpoint's identity: its static key pair, or a provider that
    /// performs the key operations for it. Required.
    #[must_use]
    pub fn identity(mut self, identity: I) -> Self {
        self.identity = Some(identity);
        self
    }

    /// The datagram substrate the endpoint sends and receives on. Required.
    ///
    /// A bound `tokio::net::UdpSocket` is a [`Wire`] out of the box; so is
    /// `testutil::FlakyWire` (feature `test-util`), an in-memory network
    /// for tests on tokio's paused clock.
    #[must_use]
    pub fn wire(mut self, wire: W) -> Self {
        self.wire = Some(wire);
        self
    }

    /// Endpoint configuration. Defaults to [`Config::new`].
    #[must_use]
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Seed the endpoint's random number generator explicitly.
    ///
    /// # This is a test-only facility
    ///
    /// Session and pending indices must be unpredictable to an off-path
    /// observer; the handshake's and the closing linger's defences against
    /// off-path injection rely on it. A caller-chosen seed is
    /// therefore **security-relevant**: one root seed reproduces every
    /// index, every jitter draw and every connection sub-seed. Without it
    /// the endpoint seeds from OS entropy, which is what a production
    /// endpoint must do.
    #[must_use]
    pub fn rng_seed(mut self, seed: [u8; 32]) -> Self {
        self.rng_seed = Some(seed);
        self
    }

    /// Spawn the driver and return the endpoint.
    ///
    /// Named `build` for the builder convention, but note what it does:
    /// **it spawns a task**. The driver is the endpoint; there is no
    /// separate `run()` for a caller to forget.
    ///
    /// # Panics
    ///
    /// If [`identity`](Self::identity) or [`wire`](Self::wire) was not
    /// supplied, or if this is called outside a `tokio::task::LocalSet` —
    /// both are programming errors rather than runtime conditions, and
    /// neither is recoverable at the call site.
    ///
    /// The `LocalSet` case panics with **slither's own message**, which
    /// names [`block_on`](crate::compat::block_on) and
    /// `tokio::task::LocalSet::run_until` as the two fixes (under
    /// `#[tokio::main]` alone there is no `LocalSet`). Under
    /// `panic = "abort"` the guard cannot intercept, since `catch_unwind`
    /// does not catch an aborting panic, so that profile shows tokio's own
    /// *"`spawn_local` called from outside of a `task::LocalSet`"*.
    ///
    /// It also panics if seeding from OS entropy fails: continuing with a
    /// predictable seed would make the endpoint's indices predictable.
    ///
    /// The `'static` bounds are the spawned task's, not a `Send`
    /// requirement: `spawn_local` needs the future to outlive any borrow,
    /// and **no `Send` bound appears anywhere on this path**.
    #[must_use]
    pub fn build(self) -> Endpoint<I>
    where
        I: 'static,
        W: 'static,
    {
        let identity = self
            .identity
            .expect("Endpoint::builder() requires an identity");
        let wire = self.wire.expect("Endpoint::builder() requires a wire");
        let rng_seed = self.rng_seed.unwrap_or_else(|| {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("OS entropy for the endpoint RNG (§16.6)");
            seed
        });

        let core = CoreEndpoint::new(super::shared::now(), self.config, identity, rng_seed);
        let (shell, commands) = Shell::new(core);
        let endpoint = Endpoint {
            shell: shell.clone(),
        };
        // The `Endpoint` is the first handle; count it before the driver
        // can observe a zero.
        endpoint.shell.acquire();

        // `spawn_local`'s own panic names tokio and no slither symbol, so
        // the consumer who has just written `#[tokio::main]` is told nothing
        // about what to do. There is no public tokio predicate for "am I
        // inside a `LocalSet`" (a `LocalSet` can run on a multi-thread
        // runtime via `run_until`, so a runtime-flavour check would falsely
        // panic on a valid configuration), which leaves catching the panic
        // as the only way to answer the question.
        let driver = Driver::new(wire, shell, commands).run();
        let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            tokio::task::spawn_local(driver);
        }));
        if spawned.is_err() {
            panic!(
                "slither: Endpoint::builder()…build() was called outside a \
                 `tokio::task::LocalSet`. The driver is a single `!Send` task \
                 (a DH provider and a Wire are not required to be `Send`), so \
                 it is spawned with `tokio::task::spawn_local`, which needs a \
                 current-thread runtime with a `LocalSet` — `#[tokio::main]` \
                 alone is not one. Wrap your code in \
                 `slither::prelude::block_on(async {{ … }})`, or build the \
                 endpoint inside \
                 `tokio::task::LocalSet::new().run_until(…)`."
            );
        }
        endpoint
    }
}

impl<I: Identity, W: Wire> Default for EndpointBuilder<I, W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Identity, W: Wire> std::fmt::Debug for EndpointBuilder<I, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointBuilder")
            .field("identity", &self.identity.is_some())
            .field("wire", &self.wire.is_some())
            .field("seeded", &self.rng_seed.is_some())
            .finish_non_exhaustive()
    }
}

/// The KEM accept handle and the KEM final staged verb.
#[cfg(test)]
mod kem_accept_shell_tests;
/// The KEM dial's resolution at acknowledgement.
#[cfg(test)]
mod kem_dial_shell_tests;
/// A session kept from a crossed dial, offered through `accept()`.
#[cfg(test)]
mod kem_rd7_accept_tests;

#[cfg(test)]
mod tests {
    //! The `LocalSet` guard's pin.
    //!
    //! Not a protocol test: it asserts that the *diagnostic* a consumer
    //! meets on the first mistake they can make is slither's own, and names
    //! the two ways out.

    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    use super::Endpoint;
    use crate::identity::SoftwareIdentity;
    use crate::packet::ReferenceSuite;

    /// `build()` on a plain current-thread runtime — a runtime, but no
    /// `LocalSet`, which is exactly what `#[tokio::main]` hands a consumer —
    /// panics with **slither's** message rather than tokio's.
    ///
    /// The three `contains` assertions are what separate the guard from its
    /// absence: tokio's own text is *"`spawn_local` called from outside of a
    /// `task::LocalSet` or `runtime::LocalRuntime`"*, which contains none of
    /// the three strings below. Deleting the guard, or dropping any of
    /// `slither::prelude::block_on` / `tokio::task::LocalSet` /
    /// `Endpoint::builder` from its wording, turns this red.
    #[test]
    fn build_outside_a_localset_panics_with_slithers_own_message() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime");

        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt.block_on(async {
                let identity: SoftwareIdentity<ReferenceSuite> =
                    SoftwareIdentity::generate(ChaCha20Rng::from_seed([0x44; 32]))
                        .expect("generate an identity");
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .expect("bind a socket");
                let _endpoint = Endpoint::builder().identity(identity).wire(socket).build();
            });
        }))
        .expect_err("build() outside a LocalSet must panic");

        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&'static str>().copied())
            .expect("a string panic payload");

        assert!(
            message.contains("slither::prelude::block_on"),
            "the guard must name the fix; got: {message}"
        );
        assert!(
            message.contains("tokio::task::LocalSet"),
            "the guard must name what is missing; got: {message}"
        );
        assert!(
            message.contains("Endpoint::builder"),
            "the guard must name the call site; got: {message}"
        );
    }
}
