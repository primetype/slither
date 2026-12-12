//! Endpoint configuration: [`Config`], the liveness [`TimingProfile`],
//! and the injected [`WallClock`].
//!
//! Build a [`Config`] with [`Config::new`], adjust it with the `with_*`
//! methods, and pass it to the endpoint builder. Every knob has a default
//! that suits most deployments; each method below says when to change it.
//!
//! ```
//! use std::time::Duration;
//! use slither::config::TimingProfile;
//! use slither::prelude::*;
//!
//! // Detect a dead peer in 5 s instead of 25 s. Both peers should use the
//! // same profile: it is not negotiated.
//! let profile = TimingProfile::try_new(Duration::from_secs(2), Duration::from_secs(5))
//!     .expect("a coherent profile");
//! let config = Config::new().with_timing_profile(profile);
//! # let _ = config;
//! ```
//!
//! The protocol reads wall-clock time once per handshake, for the
//! initiation timestamp, and that reading goes through [`WallClock`].
//! Everything else uses the monotonic clock.
//!
//! # `Rc`, not `Arc`
//!
//! [`Config`] holds `Rc<dyn WallClock>` on purpose. An
//! `Arc<dyn WallClock + Send + Sync>` would make `Config: Send` something
//! consumers come to depend on, on the driver path that is kept free of
//! `Send` so that a hardware-backed static key (which is not `Send`) can
//! drive it.

use std::fmt;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::constants;
use crate::core::Timestamp;
use crate::error::ConfigError;

/// An endpoint's established-session liveness policy: how often an idle
/// connection sends a passive keepalive, and how long a silent one lives.
///
/// The default, [`TimingProfile::V1`], is a 10 s keepalive and a 25 s dead
/// timeout. Choose a shorter pair to detect a dead peer sooner (at the cost
/// of more keepalive traffic), or a longer one to tolerate long outages. The
/// profile applies to every connection born from the endpoint. Nothing is
/// negotiated on the wire: a deployment that relies on a custom profile
/// configures its peers to match, out of band.
///
/// It covers only these two coupled clocks. Handshake retransmission and
/// give-up, introduction retention, ACK and probe-timeout recovery, close
/// linger and the driver's lateness allowance stay at their fixed values
/// (see [`constants`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingProfile {
    passive_keepalive: Duration,
    dead_timeout: Duration,
}

impl TimingProfile {
    /// The default liveness profile: 10 s passive keepalive, 25 s dead
    /// timeout.
    pub const V1: Self = Self {
        passive_keepalive: constants::KEEPALIVE_TIMEOUT,
        dead_timeout: constants::DEAD_TIMEOUT,
    };

    /// Build a validated liveness profile from a passive keepalive interval
    /// and a dead timeout.
    ///
    /// No peer sees these values: mismatched peers stay wire-compatible but
    /// may make different liveness decisions.
    ///
    /// # Errors
    ///
    /// - [`TimingProfileError::KeepaliveTooShort`] if `passive_keepalive`
    ///   is below
    ///   [`PERSISTENT_KEEPALIVE_MIN`](crate::constants::PERSISTENT_KEEPALIVE_MIN)
    ///   (1 s): below that, keepalives become a load generator.
    /// - [`TimingProfileError::DeadTimeoutTooShort`] unless `dead_timeout`
    ///   is **strictly greater** than two keepalive intervals plus the
    ///   initial RTT estimate
    ///   ([`K_INITIAL_RTT`](crate::constants::K_INITIAL_RTT), 333 ms) plus
    ///   twice the driver's lateness allowance
    ///   ([`SHELL_LATENESS_BOUND`](crate::constants::SHELL_LATENESS_BOUND),
    ///   250 ms): `2 × keepalive + 833 ms`. That leaves room for one lost
    ///   keepalive even when two successive firings are each late (a firing
    ///   re-anchors the next deadline from its actual send instant), and
    ///   keeps an arrival at the deadline from depending on timer order.
    /// - [`TimingProfileError::ArithmeticOverflow`] if that sum overflows,
    ///   or `dead_timeout` cannot be added to the current monotonic instant.
    ///   Deadlines derived later are checked too: one past the platform
    ///   clock's horizon stays armed but is never replaced by an earlier,
    ///   invented instant.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use slither::config::{TimingProfile, TimingProfileError};
    ///
    /// let fast = TimingProfile::try_new(Duration::from_secs(2), Duration::from_secs(5));
    /// assert!(fast.is_ok());
    /// // 2 × 10 s + 833 ms is more than 20 s.
    /// assert_eq!(
    ///     TimingProfile::try_new(Duration::from_secs(10), Duration::from_secs(20)),
    ///     Err(TimingProfileError::DeadTimeoutTooShort),
    /// );
    /// ```
    pub fn try_new(
        passive_keepalive: Duration,
        dead_timeout: Duration,
    ) -> Result<Self, TimingProfileError> {
        if passive_keepalive < constants::PERSISTENT_KEEPALIVE_MIN {
            return Err(TimingProfileError::KeepaliveTooShort);
        }

        let minimum_dead = passive_keepalive
            .checked_mul(2)
            .and_then(|twice| twice.checked_add(constants::K_INITIAL_RTT))
            .and_then(|with_rtt| with_rtt.checked_add(constants::SHELL_LATENESS_BOUND))
            .and_then(|with_first_lateness| {
                with_first_lateness.checked_add(constants::SHELL_LATENESS_BOUND)
            })
            .ok_or(TimingProfileError::ArithmeticOverflow)?;
        if dead_timeout <= minimum_dead {
            return Err(TimingProfileError::DeadTimeoutTooShort);
        }
        if Instant::now().checked_add(dead_timeout).is_none() {
            return Err(TimingProfileError::ArithmeticOverflow);
        }

        Ok(Self {
            passive_keepalive,
            dead_timeout,
        })
    }

    /// The passive keepalive interval: how often an idle connection that has
    /// carried traffic sends a keepalive.
    pub const fn passive_keepalive(&self) -> Duration {
        self.passive_keepalive
    }

    /// The dead timeout: a connection ends this long after the last
    /// authenticated packet it received.
    pub const fn dead_timeout(&self) -> Duration {
        self.dead_timeout
    }
}

impl Default for TimingProfile {
    fn default() -> Self {
        Self::V1
    }
}

/// Why [`TimingProfile::try_new`] refused a pair of durations.
///
/// Each variant is a caller mistake: fix the values and try again.
/// Non-exhaustive, so validation can tighten in a minor release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TimingProfileError {
    /// The passive interval is below the 1 s load floor.
    #[error("the passive-keepalive interval is below the 1 s floor")]
    KeepaliveTooShort,
    /// The dead timeout is not more than `2 × keepalive + 833 ms`, so one
    /// lost keepalive could end a healthy connection.
    #[error(
        "the dead timeout is too short for two keepalives, initial RTT, and two shell-lateness allowances"
    )]
    DeadTimeoutTooShort,
    /// The durations are too large to add up, or to add to the monotonic
    /// clock.
    #[error("the timing profile overflows duration or monotonic-instant arithmetic")]
    ArithmeticOverflow,
}

/// The source of the one wall-clock reading the protocol performs: the
/// timestamp in each handshake initiation (`docs/spec/03-noise.md` NZ-8).
///
/// The default is [`SystemClock`]. Supply your own with
/// [`Config::with_clock`] when the host has a better time source (an
/// embedded target), or in tests that need a fixed timestamp. The value
/// need not be accurate, but a peer's timestamps should not go backwards
/// across restarts: a responder refuses a timestamp not greater than the
/// one it holds for that static key. Within one process slither
/// forces each timestamp strictly above the previous one even if the clock
/// does not advance. Nothing else in slither reads wall-clock time.
pub trait WallClock {
    /// The current wall-clock time, as seconds and nanoseconds since the
    /// Unix epoch.
    fn now(&self) -> Timestamp;
}

/// [`WallClock`] over `std::time::SystemTime`, the default.
///
/// A system clock set before the Unix epoch reads as zero; slither's
/// forcing still makes each initiation's timestamp strictly increase.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl WallClock for SystemClock {
    fn now(&self) -> Timestamp {
        // A clock before the epoch is not a protocol condition and has no
        // error path: the timestamp is not validated, and the forcing to a
        // strictly greater value makes even a zero reading usable.
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Timestamp::new(d.as_secs(), d.subsec_nanos()),
            Err(_) => Timestamp::new(0, 0),
        }
    }
}

/// An endpoint's configuration.
///
/// [`Config::new`] gives the defaults; each `with_*` method overrides one
/// knob:
///
/// | Knob | Default | Method |
/// |---|---|---|
/// | introduction queue cap | 1024 parked message 1s | [`with_intro_queue_cap`](Self::with_intro_queue_cap) |
/// | per-source cap | 4 parked message 1s per source IP (per /64 on IPv6) | [`with_intro_max_per_source`](Self::with_intro_max_per_source) |
/// | message-1 rate | 50 per second | [`with_intro_rate`](Self::with_intro_rate) |
/// | message-1 burst | 16 | [`with_intro_burst`](Self::with_intro_burst) |
/// | receive windows | 256 KiB per stream, 1 MiB per connection | [`with_flow_windows`](Self::with_flow_windows) |
/// | liveness | 10 s keepalive, 25 s dead timeout | [`with_timing_profile`](Self::with_timing_profile) |
/// | wall clock | [`SystemClock`] | [`with_clock`](Self::with_clock) |
/// | rekey epoch (tests only) | 65 536 messages | [`with_epoch_size`](Self::with_epoch_size) |
///
/// How long a parked message 1 waits for `accept()`
/// ([`INTRO_TTL`](crate::constants::INTRO_TTL), 15 s) is not configurable.
#[derive(Clone)]
pub struct Config {
    intro_queue_cap: usize,
    intro_max_per_source: usize,
    intro_rate: u32,
    intro_burst: u32,
    epoch_size: NonZeroU64,
    stream_window: u64,
    connection_window: u64,
    timing_profile: TimingProfile,
    clock: Rc<dyn WallClock>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("intro_queue_cap", &self.intro_queue_cap)
            .field("intro_max_per_source", &self.intro_max_per_source)
            .field("intro_rate", &self.intro_rate)
            .field("intro_burst", &self.intro_burst)
            .field("epoch_size", &self.epoch_size)
            .field("stream_window", &self.stream_window)
            .field("connection_window", &self.connection_window)
            .field("timing_profile", &self.timing_profile)
            .finish_non_exhaustive()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            intro_queue_cap: constants::INTRO_QUEUE_CAP,
            intro_max_per_source: constants::INTRO_MAX_PER_SOURCE,
            intro_rate: Config::DEFAULT_INTRO_RATE,
            intro_burst: Config::DEFAULT_INTRO_BURST,
            epoch_size: Config::DEFAULT_EPOCH_SIZE,
            stream_window: Config::DEFAULT_STREAM_WINDOW,
            connection_window: Config::DEFAULT_CONNECTION_WINDOW,
            timing_profile: TimingProfile::default(),
            clock: Rc::new(SystemClock),
        }
    }
}

impl Config {
    /// The default rekey epoch size:
    /// [`REKEY_EPOCH_MSGS`](crate::constants::REKEY_EPOCH_MSGS) (65 536)
    /// messages per epoch. Deployments always use this value.
    pub const DEFAULT_EPOCH_SIZE: NonZeroU64 = match NonZeroU64::new(constants::REKEY_EPOCH_MSGS) {
        Some(n) => n,
        None => panic!("REKEY_EPOCH_MSGS is nonzero"),
    };

    /// The default per-stream receive window:
    /// [`INITIAL_MAX_STREAM_DATA`](crate::constants::INITIAL_MAX_STREAM_DATA)
    /// (262 144 B), unless [`with_flow_windows`](Self::with_flow_windows)
    /// raises it.
    pub const DEFAULT_STREAM_WINDOW: u64 = constants::INITIAL_MAX_STREAM_DATA;

    /// The default connection-level receive window:
    /// [`INITIAL_MAX_DATA`](crate::constants::INITIAL_MAX_DATA)
    /// (1 048 576 B), unless [`with_flow_windows`](Self::with_flow_windows)
    /// raises it.
    pub const DEFAULT_CONNECTION_WINDOW: u64 = constants::INITIAL_MAX_DATA;

    /// The default refill rate of the message-1 rate limit: 50 tokens per
    /// second.
    ///
    /// Chosen with the ML-KEM suites on a hardware-backed key in mind, not
    /// measured for the classical suites, and it may change in a later
    /// release. Override it with [`with_intro_rate`](Self::with_intro_rate).
    pub const DEFAULT_INTRO_RATE: u32 = 50;

    /// The default capacity of the message-1 rate limit: 16 tokens.
    ///
    /// Like [`DEFAULT_INTRO_RATE`](Self::DEFAULT_INTRO_RATE), it may change
    /// in a later release. Override it with
    /// [`with_intro_burst`](Self::with_intro_burst).
    pub const DEFAULT_INTRO_BURST: u32 = 16;

    /// The defaults, as listed on [`Config`]. Same as `Config::default()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set how many inbound message 1s the endpoint parks, across all
    /// sources, while they wait for `accept()`.
    ///
    /// The default is [`INTRO_QUEUE_CAP`](crate::constants::INTRO_QUEUE_CAP)
    /// (1024). When the queue is full a new arrival evicts an older entry
    /// (`docs/spec/06-admission.md` AD-3). This value is **not validated**:
    ///
    /// - **`0` disables every inbound accept, permanently and silently.**
    ///   An arrival finds `entries.len() >= cap` with nothing evictable, so
    ///   it is dropped; no introduction is ever surfaced, `accept()` never
    ///   resolves, and there is no error, no event and no trace to say why.
    ///   Outbound `connect()` still works, which is what makes the
    ///   misconfiguration look like a peer problem.
    /// - **It sets how many sources an attacker needs to fill the queue**:
    ///   this value divided by
    ///   [`with_intro_max_per_source`](Self::with_intro_max_per_source),
    ///   256 by default. Lowering one without the other lowers that number.
    ///   Keeping the queue full costs an attacker about `cap / INTRO_TTL`
    ///   message 1s per second (≈ 68 by default), so a larger cap costs an
    ///   attacker proportionally more bandwidth, and this endpoint
    ///   proportionally more memory (roughly 0.5 to 1 KB per parked entry).
    #[must_use]
    pub fn with_intro_queue_cap(mut self, cap: usize) -> Self {
        self.intro_queue_cap = cap;
        self
    }

    /// Set how many inbound message 1s the endpoint parks per source IP
    /// address (per /64 on IPv6).
    ///
    /// The default is
    /// [`INTRO_MAX_PER_SOURCE`](crate::constants::INTRO_MAX_PER_SOURCE)
    /// (4). This cap is the protocol's only defence against one party
    /// occupying the introduction queue (there are no cookies). This value
    /// is **not validated**:
    ///
    /// - **`0` disables every inbound accept**, exactly as
    ///   [`with_intro_queue_cap(0)`](Self::with_intro_queue_cap) does and
    ///   for the same reason — the per-source check fires on the first
    ///   arrival and finds nothing to evict.
    /// - **Any value `>= intro_queue_cap` deletes the bound entirely.** The
    ///   per-source check can then never fire before the global one, so a
    ///   **single** source — one IP, one port, no spoofing capability,
    ///   since mac1's key is public data — can hold every slot in the
    ///   queue. The number of sources needed to fill it is `cap /
    ///   max_per_source`, and at parity that number is 1.
    ///   [`constants`] pins
    ///   `INTRO_MAX_PER_SOURCE <= INTRO_QUEUE_CAP` as a compile-time
    ///   assertion for the **defaults**; nothing pins it for these two
    ///   builders.
    ///
    /// **When to raise it.** Queue entries are told apart by full source
    /// address, so distinct initiators behind one NAT (distinct ports) each
    /// get their own entry, but this cap counts per IP address. Every
    /// client behind one NAT therefore shares one allowance of 4, and a
    /// server with many clients behind one NAT has a real reason to raise
    /// it. Doing so trades occupancy resistance for reachability; raising
    /// it to or past the queue cap removes the defence.
    #[must_use]
    pub fn with_intro_max_per_source(mut self, cap: usize) -> Self {
        self.intro_max_per_source = cap;
        self
    }

    /// Set the refill rate of the endpoint-wide message-1 rate limit, in
    /// tokens per second.
    ///
    /// Every endpoint, on every suite, holds one token bucket for the whole
    /// endpoint. Each complete, mac1-valid inbound message 1 takes one token
    /// **before** it is queued or read; when the bucket is empty the message
    /// is dropped silently — no reply, no error, no queue entry, nothing
    /// recorded about its source — and counted by
    /// [`Endpoint::intro_rate_drops`](crate::shell::Endpoint::intro_rate_drops).
    /// The bucket is keyed on nothing: a flood from any source takes the
    /// same tokens a genuine initiator needs, so above the rate a genuine
    /// message 1 is admitted only with probability about `rate / arrivals`
    /// per attempt, and its retransmits are its further tries. Refill is
    /// computed from the time each message arrives, so the bucket arms no
    /// timer. Outbound dials, and every established connection, are not
    /// charged.
    ///
    /// The default is [`DEFAULT_INTRO_RATE`](Self::DEFAULT_INTRO_RATE)
    /// (50). This value is **not validated**:
    ///
    /// - **`0` never refills.** The endpoint admits
    ///   [`with_intro_burst`](Self::with_intro_burst)'s count of message 1s
    ///   in its lifetime, then drops every later one.
    /// - **`u32::MAX` together with a `u32::MAX` burst admits every message
    ///   1 in practice**, which is how to say "do not limit".
    #[must_use]
    pub fn with_intro_rate(mut self, per_second: u32) -> Self {
        self.intro_rate = per_second;
        self
    }

    /// Set the capacity of the endpoint-wide message-1 rate limit: how many
    /// message 1s it admits at one instant, and its level when the endpoint
    /// is built. See [`with_intro_rate`](Self::with_intro_rate) for how the
    /// limit works.
    ///
    /// The default is [`DEFAULT_INTRO_BURST`](Self::DEFAULT_INTRO_BURST)
    /// (16). This value is **not validated**:
    ///
    /// - **`0` disables every inbound accept, permanently and silently**,
    ///   as [`with_intro_queue_cap(0)`](Self::with_intro_queue_cap) does:
    ///   every message 1 is dropped before the queue. Only the drop count
    ///   says why. Outbound `connect()` still works, with one exception
    ///   the queue cap does not have: the bucket also charges the crossing
    ///   message 1 of a simultaneous open. When the peer dials this
    ///   endpoint at the same time and wins the tie-break, its message 1 is
    ///   dropped here, it waits for a message 2 this endpoint never sends,
    ///   and neither dial completes.
    /// - At any burst, a crossing message 1 that finds the bucket empty is
    ///   dropped like any other, so a simultaneous open the peer wins waits
    ///   until one of its retransmits finds a token.
    /// - An application that expects more than this many initiations at one
    ///   moment — a server restarting under its clients' redials — raises
    ///   it knowingly: a larger burst admits more message 1s, and so more
    ///   static-key reads, at one instant, flood included.
    #[must_use]
    pub fn with_intro_burst(mut self, burst: u32) -> Self {
        self.intro_burst = burst;
        self
    }

    /// Set the rekey epoch size. **For tests only.**
    ///
    /// The key ratchet's schedule is a pure function of the packet counter
    /// (`docs/spec/07-session.md` SE-1), so **both peers must use the same
    /// value** or they disagree about which key opens which packet.
    /// Deployments use [`REKEY_EPOCH_MSGS`](crate::constants::REKEY_EPOCH_MSGS),
    /// which [`Config::default`] supplies; this exists so a test can reach an
    /// epoch boundary without sealing 65 536 packets. Nothing in slither
    /// calls it outside tests, and a deployment that does has changed a
    /// security parameter of the protocol.
    #[must_use]
    pub fn with_epoch_size(mut self, epoch_size: NonZeroU64) -> Self {
        self.epoch_size = epoch_size;
        self
    }

    /// Raise the per-stream and per-connection receive windows this endpoint
    /// advertises. **It raises, never lowers.**
    ///
    /// The defaults are [`DEFAULT_STREAM_WINDOW`](Self::DEFAULT_STREAM_WINDOW)
    /// (256 KiB) and
    /// [`DEFAULT_CONNECTION_WINDOW`](Self::DEFAULT_CONNECTION_WINDOW)
    /// (1 MiB). They cap one stream at about `stream_window / (2 × RTT)`,
    /// because credit is re-granted when half the window is consumed: about
    /// 1.4 MiB/s at a 100 ms RTT. Raise them when one stream must go faster
    /// over a long path.
    ///
    /// # What changes, and what does not
    ///
    /// **Nothing on the wire changes shape.** The initial windows are
    /// protocol constants that are never sent; MAX_DATA and MAX_STREAM_DATA
    /// frames carry whatever the receiver decides to advertise, so a raised
    /// window is announced through the credit frames already sent
    /// (`docs/spec/10-flow-control.md` FC-3).
    ///
    /// Three things this does **not** change:
    ///
    /// - **The peer's limits.** A connection still assumes the *peer*
    ///   advertises the default windows until a credit frame says otherwise.
    ///   The knob is one endpoint's receive policy; it is not negotiated
    ///   and the peer needs no matching build.
    /// - **[`MESSAGE_RECV_MAX`](crate::constants::MESSAGE_RECV_MAX).**
    ///   The message size bound is a contract between peers, checked on the
    ///   **send** side, and a sender cannot know what its receiver
    ///   configured; raising it locally would make `send_message` emit a
    ///   payload a default peer resets with `MESSAGE_OVERFLOW`. It stays
    ///   equal to
    ///   [`INITIAL_MAX_STREAM_DATA`](crate::constants::INITIAL_MAX_STREAM_DATA):
    ///   messages stay bounded at 256 KiB however wide this endpoint's
    ///   streams are, and larger transfers use streams.
    /// - **What memory costs.** The receive commitment per
    ///   connection is the *connection* window, so raising it is a
    ///   deliberate purchase of memory: `connection_window` bytes per live
    ///   connection, plus reassembly metadata. Raise the pair, not one of
    ///   them, and size it against how many connections this endpoint
    ///   expects.
    ///
    /// # Errors
    ///
    /// - [`ConfigError::WindowTooSmall`] if either value is below its
    ///   default. The memory bound and the message bound rest on the
    ///   defaults, so lowering is refused rather than clamped.
    /// - [`ConfigError::WindowTooLarge`] if either value exceeds `2^62 - 1`,
    ///   the largest offset a varint carries.
    /// - [`ConfigError::StreamWindowAboveConnection`] if `stream` exceeds
    ///   `connection`, the relation the defaults also satisfy.
    ///
    /// # Example
    ///
    /// ```
    /// use slither::prelude::*;
    ///
    /// // 2 MiB per stream, 8 MiB per connection: about 9 MiB/s measured on
    /// // one stream at a 100 ms RTT. Size a window at about 2 × RTT × the
    /// // target rate, and not larger: past that, a bigger window buys
    /// // acknowledgement work, not throughput.
    /// let config = Config::new()
    ///     .with_flow_windows(2 * 1024 * 1024, 8 * 1024 * 1024)
    ///     .expect("a raise within the varint bound");
    /// assert_eq!(config.stream_window(), 2 * 1024 * 1024);
    /// ```
    pub fn with_flow_windows(mut self, stream: u64, connection: u64) -> Result<Self, ConfigError> {
        if stream < Self::DEFAULT_STREAM_WINDOW || connection < Self::DEFAULT_CONNECTION_WINDOW {
            return Err(ConfigError::WindowTooSmall);
        }
        if stream > crate::varint::VarInt::MAX_VALUE
            || connection > crate::varint::VarInt::MAX_VALUE
        {
            return Err(ConfigError::WindowTooLarge);
        }
        if stream > connection {
            return Err(ConfigError::StreamWindowAboveConnection);
        }
        self.stream_window = stream;
        self.connection_window = connection;
        Ok(self)
    }

    /// Set the liveness profile (keepalive interval and dead timeout) for
    /// every connection this endpoint makes, through `connect()` or
    /// `accept()`.
    ///
    /// Infallible: [`TimingProfile::try_new`] has already validated it.
    /// Peers do not negotiate it, so configure both sides alike.
    #[must_use]
    pub fn with_timing_profile(mut self, timing_profile: TimingProfile) -> Self {
        self.timing_profile = timing_profile;
        self
    }

    /// Replace the wall clock used for handshake timestamps (default
    /// [`SystemClock`]). See [`WallClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: Rc<dyn WallClock>) -> Self {
        self.clock = clock;
        self
    }

    /// The introduction queue cap.
    pub fn intro_queue_cap(&self) -> usize {
        self.intro_queue_cap
    }

    /// The per-source introduction cap.
    pub fn intro_max_per_source(&self) -> usize {
        self.intro_max_per_source
    }

    /// The message-1 rate limit's refill rate, in tokens per second.
    pub fn intro_rate(&self) -> u32 {
        self.intro_rate
    }

    /// The message-1 rate limit's capacity.
    pub fn intro_burst(&self) -> u32 {
        self.intro_burst
    }

    /// The rekey epoch size, in messages.
    pub fn epoch_size(&self) -> NonZeroU64 {
        self.epoch_size
    }

    /// The per-stream receive window this endpoint advertises, in bytes.
    pub fn stream_window(&self) -> u64 {
        self.stream_window
    }

    /// The connection-level receive window this endpoint advertises, in
    /// bytes.
    pub fn connection_window(&self) -> u64 {
        self.connection_window
    }

    /// The liveness profile.
    pub fn timing_profile(&self) -> TimingProfile {
        self.timing_profile
    }

    /// The injected wall clock.
    pub fn clock(&self) -> &dyn WallClock {
        &*self.clock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `V1` (and `Default`) is built directly from the constants and never
    /// routed through `try_new`, so nothing else checks the default pair
    /// against `try_new`'s relation: a constants edit could ship a default
    /// profile `try_new` would reject. The default must pass its own
    /// validation.
    #[test]
    fn the_default_profile_satisfies_its_own_validation() {
        assert_eq!(
            TimingProfile::try_new(constants::KEEPALIVE_TIMEOUT, constants::DEAD_TIMEOUT),
            Ok(TimingProfile::V1)
        );
    }

    /// The epoch size is overridable, so the default needs its own pin: a
    /// `Config` nobody configured ratchets on the protocol's schedule.
    #[test]
    fn the_default_epoch_size_is_rekey_epoch_msgs() {
        assert_eq!(
            Config::new().epoch_size().get(),
            constants::REKEY_EPOCH_MSGS
        );
        assert_eq!(
            Config::DEFAULT_EPOCH_SIZE.get(),
            constants::REKEY_EPOCH_MSGS
        );
    }

    #[test]
    fn the_epoch_size_override_takes_effect() {
        let config = Config::new().with_epoch_size(NonZeroU64::new(8).unwrap());
        assert_eq!(config.epoch_size().get(), 8);
    }

    /// The window knob's premise: the protocol constants stay the
    /// defaults. A `Config` nobody configured advertises those two values.
    #[test]
    fn the_default_windows_are_the_ratified_constants() {
        let config = Config::new();
        assert_eq!(config.stream_window(), constants::INITIAL_MAX_STREAM_DATA);
        assert_eq!(config.connection_window(), constants::INITIAL_MAX_DATA);
        assert_eq!(
            Config::DEFAULT_STREAM_WINDOW,
            constants::INITIAL_MAX_STREAM_DATA
        );
        assert_eq!(
            Config::DEFAULT_CONNECTION_WINDOW,
            constants::INITIAL_MAX_DATA
        );
    }

    #[test]
    fn the_window_override_takes_effect() {
        let config = Config::new()
            .with_flow_windows(1 << 20, 1 << 23)
            .expect("a raise");
        assert_eq!(config.stream_window(), 1 << 20);
        assert_eq!(config.connection_window(), 1 << 23);
    }

    /// The knob raises, never lowers — on **either** value independently,
    /// and at the boundary the defaults themselves are accepted (a no-op
    /// raise), so the refusal is `< default`, not `<= default`.
    #[test]
    fn a_window_below_its_ratified_default_is_refused() {
        assert_eq!(
            Config::new()
                .with_flow_windows(
                    constants::INITIAL_MAX_STREAM_DATA - 1,
                    constants::INITIAL_MAX_DATA,
                )
                .unwrap_err(),
            ConfigError::WindowTooSmall,
        );
        assert_eq!(
            Config::new()
                .with_flow_windows(
                    constants::INITIAL_MAX_STREAM_DATA,
                    constants::INITIAL_MAX_DATA - 1,
                )
                .unwrap_err(),
            ConfigError::WindowTooSmall,
        );
        let at_the_defaults = Config::new()
            .with_flow_windows(
                constants::INITIAL_MAX_STREAM_DATA,
                constants::INITIAL_MAX_DATA,
            )
            .expect("the defaults restated are a legal no-op raise");
        assert_eq!(
            at_the_defaults.stream_window(),
            constants::INITIAL_MAX_STREAM_DATA
        );
    }

    /// The varint ceiling, from both sides of the boundary: the
    /// largest encodable offset is accepted and one more is refused.
    #[test]
    fn a_window_past_the_varint_bound_is_refused() {
        let max = crate::varint::VarInt::MAX_VALUE;
        assert_eq!(
            Config::new()
                .with_flow_windows(max, max)
                .unwrap()
                .stream_window(),
            max,
            "the largest encodable absolute offset is admissible",
        );
        assert_eq!(
            Config::new()
                .with_flow_windows(max + 1, max + 1)
                .unwrap_err(),
            ConfigError::WindowTooLarge,
        );
        assert_eq!(
            Config::new().with_flow_windows(max, max + 1).unwrap_err(),
            ConfigError::WindowTooLarge,
            "the connection window is checked on its own, not only via the pair",
        );
    }

    #[test]
    fn the_stream_window_may_not_exceed_the_connection_window() {
        assert_eq!(
            Config::new()
                .with_flow_windows(1 << 23, 1 << 20)
                .unwrap_err(),
            ConfigError::StreamWindowAboveConnection,
        );
    }
}
