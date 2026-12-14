//! The two sans-io cores and the poll contract.
//!
//! `Endpoint<I>` and `Connection<C>` are pure state machines. **`now:
//! Instant` is an argument on every mutating call and neither core ever
//! reads a clock**, so every behaviour in this module is drivable by
//! arithmetic on an `Instant` — no runtime, no paused clock, no `LocalSet`.
//!
//! # The poll contract
//!
//! Every mutating call is followed by draining `poll_output()` to the
//! terminal `Timeout(Option<Instant>)`, which is simultaneously the drain
//! sentinel and the next-deadline announcement, so a driver cannot forget to
//! drain. `Timeout(None)` means drained with no representable deadline to
//! announce; logically enabled state may still lie beyond the platform clock
//! horizon. `Timeout(Some(d))` means drained, next representable deadline
//! `d`. **Output ordering within one drain preserves generation order** and
//! is normative: a transmit and the event it caused come out in that order.
//!
//! The endpoint core owns the handshake, admission, routing and restart
//! logic. [`Connection`] owns an established session; [`connection`]'s module
//! docs bound its surface.

// The cores are sans-io: many accessors exist so that a paused-clock test can
// observe state the shell has no reason to read (`Closing::until`,
// `ReplayWindow::would_accept`, the capacity accounting). Under `cfg(test)`
// every one of them has a caller; without it none does. Deleting them would
// delete the observability the test strategy rests on, so the allow is scoped
// to exactly the build in which it is honest: in the test build the lint is
// live, and anything it names there is dead for real.
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) mod connection;
pub(crate) mod endpoint;
// The first-contact cores, behind their feature. In the test build the
// lint stays allowed for this subtree while its cores land.
#[cfg(feature = "first-contact")]
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod first_contact;

#[cfg(test)]
mod tests;

/// The handshake ladder over `IKpsk1`. Its own module because the harness in
/// [`tests`] is monomorphic in `ReferenceSuite`.
#[cfg(test)]
mod psk_tests;

/// The re-home walk at the core level: acceptance tests.
#[cfg(test)]
mod rehome_tests;

/// The KEM responder, from a parked message 1 to a confirmed connection:
/// acceptance tests.
#[cfg(test)]
mod kem_responder_tests;

/// The KEM credit at confirmation: acceptance tests.
#[cfg(test)]
mod kem_responder_credit_tests;

/// The KEM initiator dial, from the first attempt to the acknowledgement:
/// acceptance tests.
#[cfg(test)]
mod kem_dial_tests;

/// A KEM `connect()` through `mint_pending` reaches the KEM dial.
#[cfg(test)]
mod kem_dial_connect_tests;

/// A stale acknowledgement of a KEM dial resolves nothing while a newer
/// attempt is installed.
#[cfg(test)]
mod kem_dial_stale_ack_tests;

/// KEM simultaneous open and replacement at confirmation: acceptance tests.
#[cfg(test)]
mod kem_tiebreak_tests;

/// The KEM re-home walk at the final verb: acceptance tests.
#[cfg(test)]
mod kem_rehome_tests;

/// The responder's PSK-mismatch log line: acceptance tests.
#[cfg(test)]
mod psklog_tests;

/// The bound on the eager hint-set read: acceptance tests.
#[cfg(test)]
mod kem_eager_bound_tests;

/// A read that fails on our own provider leaves its entry unread:
/// acceptance tests.
#[cfg(test)]
mod local_read_unread_tests;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::config::TimingProfile;
use crate::constants;
use crate::error::ConnectError;
use crate::packet::{Msg1Payload, SessionKeys};

// `IntroId` is named across the crate (the `Intro` handle's private field,
// the driver's `pub(crate)` seams) but it is *not* publicly reachable: no
// crate-root re-export exists and no public signature names it. `pub` here
// is reach within the `pub(crate)` core, not public API.
pub use self::endpoint::IntroId;

// The driver that consumes these lives in the shell.
#[allow(unused_imports)]
pub(crate) use self::connection::{ConnEvent, ConnOutput, Connection, StreamRef, StreamsExhausted};
// The advertised flow-control windows, which [`ConnSeed`] carries from the
// endpoint that minted a connection to the connection itself.
pub(crate) use self::connection::flow::FlowWindows;
// The two public stream types. They live in the `pub(crate)` core and are
// re-exported from `lib.rs` beside `Timestamp`.
pub use self::connection::{Dir, StreamId};
// The named timers. Re-exported because the driver arms nothing itself (it
// only announces `Timeout(next)`) but names them in its trace and in its
// tests, and a second path to the same enum is a second place to get the
// timer order wrong.
#[allow(unused_imports)]
pub(crate) use self::connection::timers::TimerKind;
#[allow(unused_imports)]
pub(crate) use self::endpoint::Endpoint;

/// A logically enabled monotonic deadline, including one beyond this
/// platform clock's representable horizon.
///
/// Arithmetic overflow is never turned into a panic, a wrapped instant, or an
/// invented earlier timeout. `Unreachable` therefore keeps the protocol state
/// honest while [`as_instant`](Self::as_instant) omits the deadline from the
/// announcement table. A later state transition derives the deadline again
/// from its new anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Deadline {
    /// The deadline is representable and may be announced.
    At(Instant),
    /// The deadline lies beyond the platform clock's horizon.
    Unreachable,
}

impl Deadline {
    /// Preserve a deadline that has already been derived safely.
    pub(crate) const fn at(at: Instant) -> Self {
        Self::At(at)
    }

    /// Derive `anchor + delay` without panicking or fabricating a timeout.
    pub(crate) fn after(anchor: Instant, delay: Duration) -> Self {
        match anchor.checked_add(delay) {
            Some(at) => Self::At(at),
            None => Self::Unreachable,
        }
    }

    /// The instant the timer table can announce, if it is representable.
    pub(crate) const fn as_instant(self) -> Option<Instant> {
        match self {
            Self::At(at) => Some(at),
            Self::Unreachable => None,
        }
    }

    /// Whether this logical deadline is due at `now`.
    pub(crate) fn is_due(self, now: Instant) -> bool {
        match self {
            Self::At(at) => at <= now,
            Self::Unreachable => false,
        }
    }
}

/// A connection's identity inside one endpoint. Monotone, never reused.
///
/// Opaque on purpose: nothing in the protocol is keyed on its value, and it
/// never appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// The initiation timestamp: seconds and nanoseconds since the Unix epoch,
/// the one wall-clock reading in the protocol.
///
/// # The derived ordering is the wire ordering
///
/// The wire encoding is `secs: u64 ‖ nanos: u32`, **big-endian** — the
/// crate's one big-endian integer pair. Declaring `secs` before `nanos` and
/// deriving `Ord` therefore gives an ordering that is byte-for-byte the
/// lexicographic order of those 12 octets, for **every** input including a
/// `nanos` at or above 1 000 000 000.
///
/// That is load-bearing twice over. The replay guard compares "strictly
/// greater" and needs no normalisation, and **no validation gate may be
/// invented here**: the protocol specifies none, so a slither that rejected
/// an out-of-range `nanos` would have added a wire behaviour the protocol
/// does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    secs: u64,
    nanos: u32,
}

impl Timestamp {
    /// A timestamp from its two wire fields.
    pub const fn new(secs: u64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// Seconds since the Unix epoch.
    pub const fn secs(self) -> u64 {
        self.secs
    }

    /// The nanosecond field, verbatim — **not** range-checked.
    pub const fn nanos(self) -> u32 {
        self.nanos
    }

    /// The next representable timestamp: **+1 nanosecond, carrying into
    /// seconds**.
    ///
    /// Each outbound initiation is forced strictly greater than the last this
    /// endpoint emitted, and the increment is not a choice: the nanosecond is
    /// the only unit the 12-byte encoding has, so the smallest
    /// strictly-greater value is one nanosecond on. Anything coarser would
    /// skip representable timestamps for no reason.
    pub(crate) const fn succ(self) -> Self {
        if self.nanos >= 999_999_999 {
            Self {
                secs: self.secs.saturating_add(1),
                nanos: 0,
            }
        } else {
            Self {
                secs: self.secs,
                nanos: self.nanos + 1,
            }
        }
    }

    /// The 12 big-endian octets, as msg1's payload.
    pub(crate) fn encode(self) -> [u8; constants::MSG1_PAYLOAD_LEN] {
        Msg1Payload::new(self.secs, self.nanos).encode()
    }

    /// The inverse. Total: every 12-octet string is a timestamp (the protocol
    /// specifies no validation, so none is performed).
    pub(crate) fn decode(bytes: &[u8; constants::MSG1_PAYLOAD_LEN]) -> Self {
        let p = Msg1Payload::decode(bytes);
        Self {
            secs: p.secs,
            nanos: p.nanos,
        }
    }
}

/// What the endpoint core wants sent, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// The destination address.
    pub to: SocketAddr,
    /// The complete datagram — header ‖ Noise message ‖ mac1.
    pub data: Vec<u8>,
}

/// What an endpoint hands a connection at birth.
///
/// Three things, and they travel together on purpose: the per-connection
/// CSPRNG sub-seed, the advertised receive windows and the liveness profile.
/// The last two are endpoint policy. A connection is born on **two** paths:
/// `connect()`'s pending ([`Endpoint::mint_pending`]) and `accept()`'s
/// established (`endpoint::staged`'s `accept`). A policy that has to be
/// threaded to both call sites is a policy two call sites can disagree
/// about; minting the set in one place makes the agreement structural.
///
/// [`Endpoint::mint_pending`]: endpoint::Endpoint::mint_pending
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnSeed {
    /// The per-connection CSPRNG seed.
    pub(crate) sub_seed: [u8; 32],
    /// The two advertised receive windows.
    pub(crate) windows: FlowWindows,
    /// The validated established-session liveness policy.
    pub(crate) timing_profile: TimingProfile,
}

/// Test-fixture convenience: a bare seed carries the default windows and the
/// v1 liveness profile.
///
/// **`#[cfg(test)]` on purpose.** Both production birth paths go through
/// [`Endpoint::mint_conn_seed`], which answers the policy questions this
/// struct exists to centralise from the endpoint's `Config`. Left available
/// to production code, this conversion would be a third, untyped birth path:
/// a future in-crate caller written against `[u8; 32]` would compile cleanly
/// and mint the v1 defaults on an endpoint configured otherwise, surfacing
/// only as an asymmetric liveness verdict on the wire. Gated, it cannot.
///
/// Every core-level unit test that uses it runs the v1 defaults; a fixture
/// that wants a non-default profile or windows spells the `ConnSeed`
/// literally.
///
/// [`Endpoint::mint_conn_seed`]: endpoint::Endpoint::mint_conn_seed
#[cfg(test)]
impl From<[u8; 32]> for ConnSeed {
    fn from(sub_seed: [u8; 32]) -> Self {
        Self {
            sub_seed,
            windows: FlowWindows::default(),
            timing_profile: TimingProfile::default(),
        }
    }
}

/// The completed session an [`Install`] carries.
pub struct EstablishedSession<C: SessionKeys> {
    /// The sealing half of hiss's datagram pair.
    pub seal: C::Seal,
    /// The opening half. **Stateful** — `into_datagram_with_epoch` gives a
    /// The opening half. **Stateful**: `into_datagram_with_epoch` gives a
    /// `DatagramRecv` that tracks the epoch, so opening takes `&mut`. What it
    /// does *not* track is order: `decrypt_at` enforces neither monotonicity
    /// nor uniqueness and will open one counter repeatedly, by design,
    /// because replay rejection is slither's duty, not the AEAD's.
    pub open: C::Open,
    /// Our session index: the value peers put in a Data header's
    /// `receiver_index` to route to us.
    pub our_index: u32,
    /// The peer's session index: what we put in a Data header.
    pub peer_index: u32,
    /// The path anchor: the msg1 source for an accepted session, the dialled
    /// address for one we completed. The amplification budget is armed on it.
    pub anchor: SocketAddr,
}

/// Which end of the handshake this connection turned out to be.
///
/// Fixed at establishment and for the connection's life; stream-ID parity
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// We wrote msg1 and completed on msg2.
    Initiator,
    /// We wrote msg2, including the simultaneous-open case where we had dialled.
    Responder,
}

/// The one endpoint-to-connection event.
///
/// There is exactly one install per connection, so no discriminator
/// distinguishes them and none is carried.
pub struct Install<C: SessionKeys> {
    /// The completed session.
    pub session: EstablishedSession<C>,
    /// The role, which the connection core cannot derive.
    ///
    /// A simultaneous open admits a peer that **dialled** as the *responder*,
    /// so a core inferring "I was created by `connect()`, therefore I am the
    /// initiator" is wrong on exactly that path, and silently: both ends
    /// still agree on every stream they open themselves, and disagree only
    /// on stream-ID parity. It cannot be recovered afterwards from hiss,
    /// since [`SessionKeys::Seal`](crate::packet::SessionKeys::Seal) is an
    /// associated type with no bounds. The endpoint is the only party that
    /// knows the tie-break's outcome, so the endpoint states it.
    pub role: Role,
    /// Whether this session's anchor is a **msg1 source**, a peer-supplied
    /// address with no return-routability proof, and therefore whether the
    /// anti-amplification budget arms.
    ///
    /// Stated by the endpoint for the same reason [`role`](Self::role) is,
    /// and the same path forces it: the tie-break **loser dialled**, lost,
    /// and installs here as `Role::Responder` with the msg1 source as its
    /// anchor (`endpoint/routing.rs`). So neither "I was created by
    /// `connect()`" nor the role alone answers the question: a dialler can
    /// end up anchored at an address it did not choose, which is exactly the
    /// case the budget exists for.
    ///
    /// Inferring it from `Role::Responder` would conflate the role label with
    /// the anchoring event: a core installed as a responder without an
    /// anchoring msg1, which is what a fixture synthesises, would be capped
    /// for a reason that never happened.
    pub anchor_from_msg1: bool,
}

/// The one connection-to-endpoint event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToEndpoint {
    /// Teardown. **A MUST**: the shell delivers this before releasing the
    /// connection's bookkeeping, or the index route and the guard-entry pin
    /// leak for the endpoint's life.
    Retired {
        /// The connection's own session index, to drop from the routing
        /// tables.
        our_index: u32,
    },
}

/// Where `handle_datagram` decided a datagram belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Route the datagram to this connection core next.
    ForConnection(ConnectionId),
    /// The endpoint consumed it, or dropped it. Nothing further to do.
    ///
    /// A drop is silent: no error, no trace, no counter. It is
    /// indistinguishable here from a datagram the endpoint handled itself,
    /// which is deliberate.
    Done,
}

/// One item of the endpoint core's drain.
pub enum EndpointOutput<C: SessionKeys> {
    /// Send this datagram: msg1, a retransmit, or msg2.
    Transmit(Transmit),
    /// A stage-0 introduction is parked and awaiting the application's
    /// decision. **0 DH has been spent on it.**
    IntroReady(IntroId, SocketAddr),
    /// Install the completed session into a `connect()`-created
    /// connection. Emitted **exactly once** per such connection, and never
    /// for one `accept()` returned (which is already established).
    ToConnection(ConnectionId, Install<C>),
    /// A dial gave up at `HANDSHAKE_GIVEUP`. Shell-only: it never reaches a
    /// connection core, which is simply dropped.
    HandshakeFailed(ConnectionId, ConnectError),
    /// A live connection was replaced by a fresh handshake from the same
    /// peer: tear it down with
    /// [`ConnectionLost::Replaced`](crate::error::ConnectionLost::Replaced).
    ///
    /// # Why the endpoint core cannot do this itself
    ///
    /// The replacing `accept()` fires the teardown as the act that installs
    /// the replacement, and the refusal against a `None` basis marks that
    /// connection contested. Both act on a **connection** the endpoint core
    /// cannot reach: `ToConnection` carries `Install` only, and the
    /// connection's verb list has nothing a replacement or a mark could
    /// arrive through. So these two travel as shell-only outputs, on
    /// [`HandshakeFailed`](EndpointOutput::HandshakeFailed)'s terms exactly,
    /// and the shell hands each to the named connection core. This is a
    /// crate-internal seam, not a wire or an API change.
    Replaced(ConnectionId),
    /// A replacement candidate was refused against a `None` basis: mark this
    /// connection **contested**.
    ///
    /// Shell-only, for [`Replaced`](EndpointOutput::Replaced)'s reason. The
    /// core it names decides whether the mark is taken at all: it is a no-op
    /// on a closing or draining connection, and only the connection knows
    /// its lifecycle.
    Contested(ConnectionId),
    /// **Terminal.** The drain is empty; the next armed deadline follows,
    /// or `None` if nothing is armed.
    Timeout(Option<Instant>),
}

impl<C: SessionKeys> std::fmt::Debug for EndpointOutput<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written because `Install` holds hiss cipher states, which
        // are not `Debug` and must not become printable.
        match self {
            EndpointOutput::Transmit(t) => f.debug_tuple("Transmit").field(t).finish(),
            EndpointOutput::IntroReady(id, src) => {
                f.debug_tuple("IntroReady").field(id).field(src).finish()
            }
            EndpointOutput::ToConnection(id, _) => f
                .debug_tuple("ToConnection")
                .field(id)
                .field(&format_args!("Install {{ .. }}"))
                .finish(),
            EndpointOutput::HandshakeFailed(id, e) => {
                f.debug_tuple("HandshakeFailed").field(id).field(e).finish()
            }
            EndpointOutput::Replaced(id) => f.debug_tuple("Replaced").field(id).finish(),
            EndpointOutput::Contested(id) => f.debug_tuple("Contested").field(id).finish(),
            EndpointOutput::Timeout(d) => f.debug_tuple("Timeout").field(d).finish(),
        }
    }
}
