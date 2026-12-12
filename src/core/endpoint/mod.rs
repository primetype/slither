//! The sans-io endpoint core, `core::Endpoint<I: Identity>`.
//!
//! One socket's worth of protocol state: the stage-0 introduction queue,
//! the timestamp guard, the index and static tables, every in-flight
//! outbound initiation, and, on a KEM endpoint, the message-1 reassembly
//! table ([`frag_table`]). It reads no clock, performs no I/O, and spawns
//! nothing.
//!
//! # The drain contract
//!
//! Every mutating call is followed by draining [`poll_output`] to the
//! terminal `Timeout(Option<Instant>)`, which is both the drain sentinel
//! and the next-deadline announcement. **Output order within one drain is
//! generation order** and is part of the contract.
//!
//! # What arrives where
//!
//! * A `PKT_HANDSHAKE_INIT` that passes the exact-length gate and mac1 is
//!   charged to the endpoint-wide [`bucket`] (an empty bucket is a silent
//!   drop), then offered to the queue at **0 DH** and surfaces as
//!   `IntroReady`.
//! * A `PKT_HANDSHAKE_RESP` is matched **by index, never by address**, and
//!   completes the pending it belongs to.
//! * A `PKT_DATA` routes by `receiver_index` to a live session, or is
//!   dropped. A datagram that routes by index but fails to open touches
//!   nothing; that is the connection core's to keep, and the endpoint's part
//!   is that a miss changes nothing here.
//!
//! Those three are a DH endpoint's. A KEM endpoint admits `INIT_FRAG`,
//! `RESP_FRAG` and `PKT_DATA` instead: an `INIT_FRAG` that passes the KEM
//! gate and mac1 goes to [`frag_table`], and the message 1 it completes is
//! charged to the same bucket, then meets the hint check and, from a hinted
//! source, the KEM eager read (`kem_tiebreak.rs`), or is offered to the same
//! queue; a `RESP_FRAG` goes to the KEM dial's message-2 reassembly
//! (`kem_dial.rs`); a `PKT_DATA` is offered first to the unconfirmed session
//! it names, if any, and otherwise routes as above.
//!
//! # The post-`ss` responder rule
//!
//! The responder's rule once the static is known is three-valued: **LIVE** /
//! **PENDING** / **NONE** (`docs/spec/06-admission.md` AD-5). [`routing`]
//! holds the PENDING routing and the internal tie-break, and the PENDING
//! branch is in [`staged`]'s `accept()`.
//!
//! **LIVE is [`staged`]'s `accept()` too**, and it is the basis check, not
//! a blanket refusal, that keeps **one session per peer static**: a
//! candidate whose timestamp is strictly greater than the row's
//! `replacement_basis` is admitted and the old connection is retired with
//! `EndpointOutput::Replaced`; one that is not is refused; and a row with
//! **no** basis (a connection we dialled, so we hold no timestamp of this
//! peer's) refuses and emits `EndpointOutput::Contested`, which probes the
//! live peer to ask whether it is still there.
//!
//! [`poll_output`]: Endpoint::poll_output

pub(crate) mod bucket;
pub(crate) mod frag_table;
pub(crate) mod guard;

pub(crate) mod handshake;
pub(crate) mod intro_queue;
pub(crate) mod kem_dial;
mod kem_rehome;
pub(crate) mod kem_responder;
mod kem_shell_reads;
mod kem_tiebreak;
mod psk_trace;
pub(crate) mod resp_frag_table;
pub(crate) mod routing;
pub(crate) mod staged;
pub(crate) mod tables;
#[cfg(test)]
mod tests;
pub(crate) mod unconfirmed;

// Clock-horizon tests.
#[cfg(test)]
mod tests_safe_arithmetic;

#[cfg(test)]
mod tests_family_seam;

// Intro-bucket tests.
#[cfg(test)]
mod tests_bucket;

// Responder-reassembly tests.
#[cfg(test)]
mod tests_frag;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::config::Config;
use crate::constants;
use crate::core::{
    ConnSeed, Connection, ConnectionId, Deadline, Disposition, EndpointOutput, EstablishedSession,
    FlowWindows, Install, Role, Timestamp, ToEndpoint, Transmit,
};
use crate::error::ConnectError;
use crate::identity::{Identity, PublicKeyOf};
use crate::packet::kem_gate::{KemInbound, classify_kem};
use crate::packet::{
    Channel, FamilyKind, Handshake, HandshakeSteps, Inbound, Mac1Key, classify, fragment,
};

use self::bucket::IntroBucket;
use self::frag_table::FragTable;
use self::guard::TimestampGuard;
use self::intro_queue::{Arrival, IntroEntry, IntroQueue};
use self::staged::InitiatorSent;
use self::tables::{IndexTables, StaticEntry, StaticMap, StaticState};

pub use self::staged::IntroId;

/// An outbound initiation, from `connect()` until it completes, gives up,
/// or is cancelled.
///
/// **Every field marked "fresh every attempt" is exactly that**: every
/// retransmit is a completely fresh initiation, with a new ephemeral, a new
/// random index and a new strictly-greater timestamp.
struct Pending<I: Identity> {
    conn: ConnectionId,
    remote: SocketAddr,
    remote_static: PublicKeyOf<I>,
    remote_static_bytes: Vec<u8>,
    /// Derived once from the peer's static: mac1 on an outbound msg1 is
    /// keyed on the **recipient's** key.
    peer_mac1: Mac1Key,
    /// The current attempt's index — fresh every attempt. Held apart from
    /// [`state`](Pending::state) because `read_msg2` consumes the state
    /// whether it succeeds or fails, and the route must still be
    /// retirable afterwards.
    sender_index: Option<u32>,
    /// hiss's post-msg1 initiator state — fresh every attempt. `None` when
    /// this interval's attempt could not be built, or once a completion has
    /// consumed it.
    state: Option<Box<InitiatorSent<I>>>,
    /// Armed at `RETRANSMIT_BASE + U[0, RETRANSMIT_JITTER_MAX]` on a DH
    /// suite: **fixed, not exponential**; the exponential probe timeout
    /// governs the data path alone. A KEM dial's doubling schedule is
    /// `kem_dial.rs`'s. `Unreachable` keeps an interval beyond the platform
    /// clock's horizon logically armed without announcing or firing it.
    next_retransmit: Deadline,
    /// `HANDSHAKE_GIVEUP` after the **first** attempt, never re-based by a
    /// retransmit, on a DH suite; a KEM dial arms it when its seventh
    /// attempt is built (`kem_dial.rs`). It remains logically
    /// armed as `Unreachable` if that sum is outside the platform clock's
    /// horizon.
    give_up_at: Deadline,
    /// One completion attempt per retransmit interval.
    attempt_spent: bool,
    /// Whether **any** attempt has reached the wire.
    ///
    /// `false` means every interval so far failed *locally* — the identity
    /// would not open, or msg1 would not write on it — so not one msg1
    /// exists for the peer to have ignored. A give-up in that state is
    /// [`ConnectError::Local`], not [`ConnectError::TimedOut`]; see
    /// [`build_attempt`](Endpoint::build_attempt).
    attempted: bool,
    /// The pre-shared key this dial was asked for; `()` on an `IK` suite.
    ///
    /// Held for the pending's whole life rather than consumed by the
    /// first attempt, because **every retransmit rebuilds msg1** on a
    /// fresh ephemeral and therefore re-mixes it. It is also what the
    /// internal tie-break reads: that path completes an inbound
    /// initiation from the very peer this dial names, with no application
    /// in the loop to be asked.
    psk: crate::identity::PskOf<I>,
    /// Whether this pending actually took a timestamp-guard pin.
    ///
    /// A pin **never creates an entry**, so a dial to a static nobody has
    /// recorded takes none. Releasing unconditionally would then decrement
    /// a pin somebody else took later: on the PENDING row that is a staged
    /// mid-state's pin, and stripping it breaks the rule that an entry is
    /// never evicted while a staged mid-state exists, aging it out at
    /// `TS_GUARD_ORPHAN_TTL`. Pin and release must agree, so the answer is
    /// carried rather than assumed. (The staged path does the same via
    /// `guard_pin: Option<Vec<u8>>`.)
    guard_pinned: bool,
}

/// The endpoint core.
pub(crate) struct Endpoint<I: Identity> {
    config: Config,
    identity: I,
    /// Our static's canonical octets, cached: mac1 keying and every
    /// table read want them, and `public_static()` promises to be cheap.
    our_static_bytes: Vec<u8>,
    /// mac1 keyed on **our** static — the key an inbound packet is verified
    /// against, because we are its recipient.
    our_mac1: Mac1Key,
    /// The one seeded endpoint RNG: every index, every jitter draw and
    /// every connection sub-seed comes from it.
    rng: ChaCha20Rng,
    outputs: VecDeque<EndpointOutput<I::Suite>>,
    intros: IntroQueue<I>,
    /// The one endpoint-wide token bucket, charged by
    /// [`charge_message1`](Endpoint::charge_message1) and nothing else.
    bucket: IntroBucket,
    /// The responder reassembly table: KEM message-1 partials,
    /// apart from [`intros`](Endpoint::intros) until they complete.
    ///
    /// Used on a KEM endpoint only. On a DH endpoint it stays empty: no
    /// fragment is ever given to it, so its only calls are
    /// [`deadline`](Endpoint::deadline)'s scan, which finds nothing, and
    /// [`handle_timeout`](Endpoint::handle_timeout)'s sweep, which removes
    /// nothing.
    frags: FragTable,
    /// mac1 verifications run on `INIT_FRAG`s since construction, counted
    /// just before each verification, so a test can tell a fragment the
    /// gate dropped from one that failed mac1.
    #[cfg(test)]
    kem_mac1_checks: u64,
    /// The KEM responder's state: the unconfirmed set, the fault counts,
    /// and the outcomes the shell drains (KEM endpoints only; empty on a DH
    /// endpoint).
    kem: self::kem_responder::KemResponder<I>,
    /// The KEM initiator's dials beside their [`Pending`] records, and the
    /// signals the shell drains (KEM endpoints only; empty on a DH
    /// endpoint).
    kem_dials: self::kem_dial::KemDials,
    guard: TimestampGuard,
    indices: IndexTables,
    statics: StaticMap,
    /// Keyed order, so a drain over several pendings is deterministic:
    /// generation order is part of the contract and a `HashMap` would make
    /// it a coin toss.
    pendings: BTreeMap<ConnectionId, Pending<I>>,
    /// Endpoint-global monotonic forcing of initiation timestamps. Survives across
    /// connection generations, so close-and-reconnect still emits strictly
    /// greater.
    last_init_timestamp: Option<Timestamp>,
    next_connection: u64,
}

impl<I: Identity> Endpoint<I> {
    /// The constructor.
    ///
    /// `rng_seed` seeds the **one** endpoint RNG. A build that lets a caller
    /// choose it is security-relevant: indices must be unpredictable
    /// off-path, which is what the on-path-only completion spend rests on.
    /// That is why this core is crate-internal.
    ///
    /// `now` is the instant the intro bucket starts full at.
    pub(crate) fn new(now: Instant, config: Config, identity: I, rng_seed: [u8; 32]) -> Self {
        let our_static_bytes = identity.public_static().as_ref().to_vec();
        let our_mac1 = Mac1Key::derive(&our_static_bytes);
        let intros = IntroQueue::new(config.intro_queue_cap(), config.intro_max_per_source());
        let bucket = IntroBucket::new(now, config.intro_rate(), config.intro_burst());
        let kem = self::kem_responder::KemResponder::new(config.intro_rate(), config.intro_burst());
        // Sized from the suite's message 1. On a DH suite the table is
        // built the same way, allocates nothing, and is never given a
        // fragment.
        let msg1_len = <I::Suite as Channel>::MSG1_LEN;
        let frags = FragTable::new(
            constants::kem::FRAG_TABLE_CAP,
            msg1_len,
            fragment::frag_count(msg1_len, constants::kem::INIT_FRAG_OVERHEAD),
        );
        Self {
            config,
            identity,
            our_static_bytes,
            our_mac1,
            rng: ChaCha20Rng::from_seed(rng_seed),
            outputs: VecDeque::new(),
            intros,
            bucket,
            frags,
            #[cfg(test)]
            kem_mac1_checks: 0,
            kem,
            kem_dials: self::kem_dial::KemDials::new(),
            guard: TimestampGuard::default(),
            indices: IndexTables::default(),
            statics: StaticMap::default(),
            pendings: BTreeMap::new(),
            last_init_timestamp: None,
            next_connection: 0,
        }
    }

    /// Our static's canonical octets.
    pub(crate) fn our_static(&self) -> &[u8] {
        &self.our_static_bytes
    }

    /// Message 1s the intro bucket has dropped since this endpoint was
    /// built: one endpoint-wide count, keyed on nothing, saturating at
    /// `u64::MAX`. It is readable at any time, and it is the only record of
    /// a drop: there is no trace event per drop.
    pub(crate) fn intro_rate_drops(&self) -> u64 {
        self.bucket.dropped()
    }

    /// The **one charge function**: take a token from the
    /// endpoint-wide bucket for one complete, mac1-valid inbound message 1.
    ///
    /// `true`: the message proceeds unchanged. `false`: the bucket is empty;
    /// the drop is counted ([`intro_rate_drops`](Self::intro_rate_drops))
    /// and the caller drops the message **silently** — no reply, no error,
    /// no queue entry, no trace, nothing about its source.
    ///
    /// Called exactly once per message 1, **before** it is queued or read,
    /// with no branch on the suite: on the DH family from
    /// [`handle_datagram`](Self::handle_datagram)'s `Init` arm, between mac1
    /// and [`route_initiation`](Self::route_initiation); on the KEM family
    /// from [`handle_kem_datagram`](Self::handle_kem_datagram), when a
    /// fragment completes a message 1 in the reassembly table, before the
    /// message is parked (`docs/spec/06-admission.md` AD-2). Never for a
    /// retry of a parked entry (retries are counted per entry and
    /// uncharged), never for the
    /// initiator's message 2, and never a second time for a message already
    /// charged.
    pub(crate) fn charge_message1(&mut self, now: Instant) -> bool {
        self.bucket.try_take(now)
    }

    /// The recorded greatest initiation timestamp for a peer static.
    ///
    /// `None` covers both "no entry" and "an entry holding no record", a
    /// pin-only entry left behind by a reverted provisional write. The two
    /// are deliberately indistinguishable here because they are
    /// indistinguishable to the protocol: neither refuses any timestamp.
    pub(crate) fn greatest(&self, peer_static: &[u8]) -> Option<Timestamp> {
        self.guard.greatest(peer_static)
    }

    /// The live timestamp-guard pin count for a peer static.
    ///
    /// Exists for one reason, stated plainly: the pin **count** is otherwise
    /// unobservable, and an over-release — a pending releasing a pin it
    /// never took — has no other consequence a test can reach. Its one
    /// visible effect is early aging, and an alias of two constants masks that:
    /// `TS_GUARD_ORPHAN_TTL == INTRO_TTL`, so the only pin holder that can
    /// coexist with a cancelled dial for the same static is a staged
    /// mid-state, whose expiry reverts its provisional record at exactly
    /// the instant the wrongly-unpinned entry would have aged out. A
    /// correct core and a broken one answer identically at every otherwise
    /// observable moment.
    ///
    /// So this is not convenience: without it that regression cannot be
    /// written at all.
    pub(crate) fn guard_pins(&self, peer_static: &[u8]) -> u32 {
        self.guard.pins(peer_static)
    }

    /// The number of provisional guard records outstanding for a peer
    /// static: one per chain that authenticated it and has been neither
    /// accepted nor ended. `0` for an absent entry.
    ///
    /// Test-only reading, no behaviour. Like [`guard_pins`](Self::guard_pins) it exists because
    /// the quantity is otherwise unobservable: a record left outstanding
    /// below another, greater one changes no [`greatest`](Self::greatest).
    pub(crate) fn guard_outstanding(&self, peer_static: &[u8]) -> usize {
        self.guard.outstanding(peer_static)
    }

    /// The `replacement_basis` for a peer static.
    ///
    /// `None` — this endpoint holds no connection for that static.
    /// `Some(None)` — **we dialled** it, and won or was never raced.
    /// `Some(Some(t))` — **we responded** to it, at initiation timestamp `t`
    /// — including a dial that **lost** the tie-break and installed as
    /// responder.
    ///
    /// [`staged`]'s `accept()` reads `replacement_basis` off the static row
    /// directly; this accessor is for **observation** only. Every caller is
    /// a test, which is why it stays `pub(crate)`.
    pub(crate) fn replacement_basis(&self, peer_static: &[u8]) -> Option<Option<Timestamp>> {
        self.statics
            .get(peer_static)
            .map(|entry| entry.replacement_basis)
    }

    /// The hint set: **the pending tables' dialled addresses alone**.
    ///
    /// A projection over the static map rather than a stored set: the hint
    /// set is defined as being those addresses, so deriving it makes
    /// "established connections contribute no hints" true by construction.
    ///
    /// The hint check consults the same projection through
    /// [`is_hinted`](Self::is_hinted); this accessor is the *observable*
    /// form of it, sorted so a test can compare a set without depending on
    /// `HashMap` iteration order.
    pub(crate) fn hints(&self) -> Vec<SocketAddr> {
        let mut hints: Vec<SocketAddr> = self.statics.hints().collect();
        hints.sort_unstable();
        hints
    }

    // ═══════════════════════════════════════════════════════════════════
    // The drain
    // ═══════════════════════════════════════════════════════════════════

    /// Drain one output. Terminates in `Timeout`, which announces the next
    /// deadline.
    pub(crate) fn poll_output(&mut self) -> EndpointOutput<I::Suite> {
        match self.outputs.pop_front() {
            Some(output) => output,
            None => EndpointOutput::Timeout(self.deadline()),
        }
    }

    /// The next deadline, read **without** popping.
    ///
    /// The connection core has the same accessor: this is exactly the value
    /// [`poll_output`](Self::poll_output)'s terminal `Timeout` carries, and
    /// [`deadline`](Self::deadline) is already a `&self` scan over the three
    /// timer families (five on a KEM endpoint). Reading it
    /// here costs a caller nothing and, unlike `poll_output`, cannot consume
    /// an output the caller was not asked to handle.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.deadline()
    }

    /// The endpoint core's deadline is the min over its pendings'
    /// retransmit and give-up deadlines, the parked intros' expiries, and
    /// the timestamp-guard orphan aging.
    ///
    /// On a DH endpoint that is the complete list of endpoint-core timers,
    /// so this is a scan over exactly three families. A timer wheel buys
    /// nothing at these cardinalities.
    ///
    /// On a KEM endpoint two more families join the scan: the message-1
    /// partials, each removed [`FRAG_PARTIAL_TTL`] after its first fragment,
    /// and the unconfirmed responder sessions, each reaped
    /// [`UNCONFIRMED_LIFETIME`] after its message 2. A DH endpoint's partial
    /// table and unconfirmed set are always empty, so there both members are
    /// `None`.
    ///
    /// [`FRAG_PARTIAL_TTL`]: constants::kem::FRAG_PARTIAL_TTL
    /// [`UNCONFIRMED_LIFETIME`]: constants::kem::UNCONFIRMED_LIFETIME
    ///
    /// The guard's own deadline needs no clock at all: an orphan is stamped
    /// with the instant its last **key-holder** pin was released, and every
    /// releasing verb takes a `now` to stamp with, so the deadline is a
    /// stored value plus a constant. The announced minimum covers
    /// representable sums only; unreachable logical timers remain in their
    /// owning state.
    fn deadline(&self) -> Option<Instant> {
        let pendings = self
            .pendings
            .values()
            .flat_map(|p| [p.next_retransmit, p.give_up_at])
            .filter_map(Deadline::as_instant)
            .min();
        let intros = self.intros.next_deadline();
        let orphans = self.guard.next_orphan_deadline();
        // KEM endpoints only (`None` on a DH endpoint, whose table is
        // empty): the earliest message-1 partial expiry.
        let frags = self.frags.next_deadline();
        // KEM endpoints only (empty on a DH endpoint): the reap of
        // unconfirmed responder sessions.
        let unconfirmed = self.kem.next_deadline();

        [pendings, intros, orphans, frags, unconfirmed]
            .into_iter()
            .flatten()
            .min()
    }

    fn emit(&mut self, output: EndpointOutput<I::Suite>) {
        self.outputs.push_back(output);
    }

    // ═══════════════════════════════════════════════════════════════════
    // The seeded RNG
    // ═══════════════════════════════════════════════════════════════════

    /// The per-connection sub-seed, **drawn even while unused**, with the
    /// advertised flow-control windows and the liveness profile stamped on
    /// it.
    ///
    /// The draw is made even when the connection core uses no randomness:
    /// omitting it would shift every seeded test's index and jitter sequence
    /// when the core starts using it.
    ///
    /// The windows ride here because this is the **one** place both birth
    /// paths pass through (`mint_pending`'s `connect()` and `staged`'s
    /// `accept()`), so the two cannot advertise different policy, and the
    /// draw order is untouched: the windows are a `Copy` read off the
    /// config.
    fn mint_conn_seed(&mut self) -> ConnSeed {
        let mut sub_seed = [0u8; 32];
        self.rng.fill_bytes(&mut sub_seed);
        ConnSeed {
            sub_seed,
            windows: FlowWindows {
                stream: self.config.stream_window(),
                connection: self.config.connection_window(),
            },
            timing_profile: self.config.timing_profile(),
        }
    }

    /// `RETRANSMIT_BASE + U[0, RETRANSMIT_JITTER_MAX]`.
    ///
    /// A modulo draw. The bias against a 333 ms bound from a 32-bit draw is
    /// on the order of 2⁻²⁴ and this is scheduling jitter, not key
    /// material; the unpredictability requirement is on **indices**.
    fn draw_retransmit_delay(&mut self) -> Option<Duration> {
        // Draw before deriving the interval so the ordinary seeded stream is
        // unchanged. The checked conversions keep even a future, enlarged
        // constant from making timer arithmetic wrap or panic.
        let draw = u128::from(self.rng.next_u32());
        let span = constants::RETRANSMIT_JITTER_MAX.as_nanos().checked_add(1)?;
        let jitter = u64::try_from(draw % span).ok()?;
        constants::RETRANSMIT_BASE.checked_add(Duration::from_nanos(jitter))
    }

    fn next_connection_id(&mut self) -> ConnectionId {
        let id = ConnectionId::from_raw(self.next_connection);
        self.next_connection += 1;
        id
    }

    // ═══════════════════════════════════════════════════════════════════
    // The outbound timestamp
    // ═══════════════════════════════════════════════════════════════════

    /// The initiation timestamp: the wall clock, **forced strictly
    /// greater** than the last this endpoint emitted.
    ///
    /// Endpoint-global, so a retransmit stays admissible when a
    /// coarse clock has not advanced and close-and-reconnect still emits
    /// strictly greater. The forcing step is one nanosecond because that is
    /// the only unit the 12-byte encoding has.
    fn draw_timestamp(&mut self) -> Timestamp {
        let wall = self.config.clock().now();
        let forced = match self.last_init_timestamp {
            Some(previous) if wall <= previous => previous.succ(),
            _ => wall,
        };
        self.last_init_timestamp = Some(forced);
        forced
    }

    // ═══════════════════════════════════════════════════════════════════
    // Outbound initiation
    // ═══════════════════════════════════════════════════════════════════

    /// The first half of a dial: mint the pending without any DH.
    ///
    /// Refuses a static that already has a connection, live or still
    /// dialling. `AlreadyConnected` for a live one means reconnecting is
    /// `close()` then dial; for a *pending* one it is forced by the
    /// one-connection-per-static rule (`docs/spec/06-admission.md` AD-5),
    /// since admitting a second dial would let both complete and leave two
    /// sessions on one static.
    ///
    /// # It costs **0 DH**, and that is the whole point
    ///
    /// Nothing here opens the identity or touches hiss: it draws an id, a
    /// sub-seed and the peer's mac1 key, writes the PENDING row and takes
    /// the guard pin. The two initiator DH are
    /// [`start_attempt`](Self::start_attempt)'s, which runs on the driver
    /// task.
    ///
    /// That split is what lets the non-`async` `connect()` answer the
    /// NONE/PENDING/LIVE test **from this map**, at the instant of the call,
    /// instead of from a shell-side mirror of it, which would be a second
    /// record of a security invariant.
    ///
    /// # The pending exists before its first attempt does
    ///
    /// Between this call and the first [`start_attempt`](Self::start_attempt)
    /// the pending is real — it holds the static, the pin and the give-up
    /// deadline — but `attempted` is `false`, no index is minted and no msg1
    /// exists. `next_retransmit` is `now`, so the retransmit pass builds
    /// the first attempt if nothing else does, and a give-up reached in that
    /// state reports [`ConnectError::Local`], which is the
    /// truthful verdict for a dial no peer was ever told about.
    pub(crate) fn mint_pending(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        remote_static: PublicKeyOf<I>,
        psk: crate::identity::PskOf<I>,
    ) -> Result<(ConnectionId, Connection<I::Suite>), ConnectError> {
        // KEM arm, built by slice S6 (the KEM initiator dial). A KEM
        // message 1 does not fit one datagram (ruling 288) and is sent as
        // fragments on ruling 297's schedule: the whole dial is
        // `kem_dial.rs`'s, reached from here before any state is touched.
        if <<I::Suite as crate::packet::Channel>::Family as crate::packet::FamilyKind>::IS_KEM {
            return self.mint_kem_pending(now, remote, remote_static, psk);
        }
        let key = remote_static.as_ref().to_vec();
        if self.statics.get(&key).is_some() {
            return Err(ConnectError::AlreadyConnected);
        }

        let conn = self.next_connection_id();
        let sub_seed = self.mint_conn_seed();
        let peer_mac1 = Mac1Key::derive(&key);

        let mut pending = Pending {
            conn,
            remote,
            remote_static,
            remote_static_bytes: key.clone(),
            peer_mac1,
            psk,
            sender_index: None,
            state: None,
            next_retransmit: Deadline::at(now),
            give_up_at: Deadline::after(now, constants::HANDSHAKE_GIVEUP),
            attempt_spent: false,
            attempted: false,
            guard_pinned: false,
        };

        self.statics.insert(
            key.clone(),
            StaticEntry {
                conn,
                state: StaticState::Pending,
                dialled: Some(remote),
                // `None` while this is merely a dial. The install writes
                // the real answer: `None` again for a msg2 completion,
                // `Some(t)` for an admission through the tie-break.
                replacement_basis: None,
                // No tie-break has written this static's guard entry.
                guard_exempt: false,
            },
        );
        // An in-flight outbound pending pins its static's guard entry, and
        // a pin never creates one, so for a static we have only ever dialled
        // this is a no-op: we hold no entry at all.
        //
        // An in-flight outbound pending is a key-holder pin: it exists
        // because *this* application asked for it, and no remote party can
        // mint one.
        pending.guard_pinned = self.guard.pin(&key, guard::PinKind::KeyHolder);

        self.pendings.insert(conn, pending);

        Ok((conn, Connection::connecting(sub_seed)))
    }

    /// The second half of a dial, and where the **2 initiator DH** are
    /// spent.
    ///
    /// A no-op for an unknown `conn`, and that is a live case rather than
    /// defensive decoration: a cancel retires the pending
    /// **synchronously**, in the same instant the `Connecting` is dropped,
    /// so a `connect()` cancelled before the driver ran finds nothing to
    /// attempt here — and spends nothing, and puts no msg1 on the wire.
    pub(crate) fn start_attempt(&mut self, now: Instant, conn: ConnectionId) {
        let Some(mut pending) = self.pendings.remove(&conn) else {
            return;
        };
        self.build_attempt(now, &mut pending);
        self.pendings.insert(conn, pending);
    }

    /// Build and send one attempt, and arm the next retransmit.
    ///
    /// The same function serves the first send and every retransmit, which
    /// is what makes "every retransmit is a completely fresh initiation"
    /// true by construction rather than by discipline.
    fn build_attempt(&mut self, now: Instant, pending: &mut Pending<I>) {
        // A KEM dial's attempts are `kem_dial.rs`'s.
        if <<I::Suite as Channel>::Family as FamilyKind>::IS_KEM {
            return self.build_kem_attempt(now, pending);
        }
        // Retire the previous attempt's route first: a completion must
        // match the *current* attempt's index, so a msg2 for
        // a superseded attempt must stop routing.
        if let Some(previous) = pending.sender_index.take() {
            self.indices.remove_pending(previous);
        }
        pending.state = None;
        pending.attempt_spent = false;
        pending.next_retransmit = match self.draw_retransmit_delay() {
            Some(delay) => Deadline::after(now, delay),
            None => Deadline::Unreachable,
        };

        let sender_index = self.indices.mint(&mut self.rng);
        let timestamp = self.draw_timestamp();

        // A local provider failure — an enclave that is locked, a key
        // handle that will not open — does **not** end the dial here.
        // A local fault is *ours* and **transient** (a momentarily locked
        // enclave is expected); killing a dial on one bad interval would
        // convert the transient into a terminal. So the attempt is simply
        // not built and the train continues: the next retransmit tries
        // again, on a fresh `open()`.
        //
        // What this does buy is the verdict at the end of the train:
        // `attempted` stays `false` while no msg1 has reached the
        // wire, and a give-up in that state reports `ConnectError::Local`
        // rather than blaming a peer that was never sent anything. See
        // `expire_pendings`.
        //
        // The detail the variant cannot carry rides the `slither::io`
        // trace target instead: the provider's own error and the verb that
        // met it. The verb is `connect`: all retransmits belong to the one
        // dial the application asked for.
        let (provider, our_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "connect",
                    stage = "Identity::open",
                    conn = ?pending.conn,
                    %error,
                    "the identity provider failed to open"
                );
                return;
            }
        };
        let state = <I::Suite as HandshakeSteps<I::Provider>>::initiator(
            provider,
            constants::PROLOGUE,
            pending.remote_static.clone(),
        );
        // Also local: this is our own static's DH under hiss, not anything
        // the peer contributed — nothing has been received at this point.
        let (msg1, sent) = match <I::Suite as HandshakeSteps<I::Provider>>::write_msg1(
            state,
            our_key,
            &pending.psk,
            &timestamp.encode(),
        ) {
            Ok(written) => written,
            Err(error) => {
                tracing::warn!(
                    target: "slither::io",
                    verb = "connect",
                    // The label is operator-facing and stays stable whichever
                    // trait carries the step.
                    stage = "Handshake::write_msg1",
                    conn = ?pending.conn,
                    %error,
                    "msg1 would not write on our static"
                );
                return;
            }
        };

        let data = handshake::frame_init(sender_index, &msg1, &pending.peer_mac1);
        pending.attempted = true;
        self.indices.insert_pending(sender_index, pending.conn);
        pending.sender_index = Some(sender_index);
        pending.state = Some(Box::new(sent));
        self.emit(EndpointOutput::Transmit(Transmit {
            to: pending.remote,
            data,
        }));
    }

    /// Release every trace of a pending. Shared by give-up, cancel, and
    /// the PENDING branch on the loser side.
    ///
    /// **The `HANDSHAKE_GIVEUP` guard extension is armed here**, before the
    /// unpin, when the row says a tie-break wrote this static's guard
    /// entry. That window is dated from the connection's death, and for a
    /// pending this *is* the death: the give-up expiry (an outbound that
    /// never completed), or a cancellation. Arming before releasing also keeps `unpin` from deleting the entry
    /// outright when the record is the only thing on it.
    fn drop_pending(&mut self, now: Instant, conn: ConnectionId) -> Option<Pending<I>> {
        // A KEM dial also holds an attempt's session route and partials.
        if <<I::Suite as Channel>::Family as FamilyKind>::IS_KEM {
            return self.drop_kem_pending(now, conn);
        }
        let pending = self.pendings.remove(&conn)?;
        if let Some(index) = pending.sender_index {
            self.indices.remove_pending(index);
        }
        let exempt = self
            .statics
            .remove(&pending.remote_static_bytes)
            .is_some_and(|entry| entry.guard_exempt);
        if exempt {
            self.extend_guard_exemption(now, &pending.remote_static_bytes);
        }
        if pending.guard_pinned {
            self.guard
                .unpin(&pending.remote_static_bytes, guard::PinKind::KeyHolder, now);
        }
        Some(pending)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Inbound datagrams
    // ═══════════════════════════════════════════════════════════════════

    /// Handle one inbound datagram.
    pub(crate) fn handle_datagram(
        &mut self,
        now: Instant,
        src: SocketAddr,
        datagram: &[u8],
    ) -> Disposition {
        // A KEM endpoint has its own gate; the DH path
        // below is the DH family's alone.
        if <<I::Suite as Channel>::Family as FamilyKind>::IS_KEM {
            return self.handle_kem_datagram(now, src, datagram);
        }
        // The exact-length gate: `None` **is** the drop — no error, no trace, no
        // counter, and nothing that distinguishes it from a datagram the
        // endpoint handled itself.
        let Some(inbound) = classify::<I::Suite>(datagram) else {
            return Disposition::Done;
        };

        match inbound {
            Inbound::Init {
                header,
                msg1,
                preimage,
                mac1,
            } => {
                // Admission step 1 ends here: length gate, classify, mac1;
                // one keyed hash, 0 DH, and a failure is the silent drop.
                if !self.our_mac1.verify(preimage, mac1) {
                    return Disposition::Done;
                }
                // One token per complete, mac1-valid message 1, before it
                // is queued or read: the dedup, the hint check and the eager
                // read all come after. An empty bucket is a
                // silent drop of well-formed traffic, counted and nothing
                // else.
                if !self.charge_message1(now) {
                    return Disposition::Done;
                }
                // Hint check and queueing. **Still 0 DH unless `src` is a hint**,
                // which is the whole design of the hint check: an endpoint
                // with no dial in flight reaches `park_initiation` having
                // spent nothing.
                self.route_initiation(now, src, header.sender_index, msg1);
                Disposition::Done
            }

            Inbound::Resp {
                header,
                msg2,
                preimage,
                mac1,
            } => {
                self.complete_initiation(
                    header.receiver_index,
                    header.sender_index,
                    msg2,
                    preimage,
                    mac1,
                );
                Disposition::Done
            }

            Inbound::Data { header, .. } => match self.indices.session(header.receiver_index) {
                Some(conn) => Disposition::ForConnection(conn),
                None => Disposition::Done,
            },
        }
    }

    /// [`handle_datagram`](Self::handle_datagram) on a KEM endpoint:
    /// the KEM length gate, mac1 on every fragment, reassembly, the one
    /// bucket charge, and the park.
    ///
    /// Every drop here is silent: no output, no error, no trace. One drop is
    /// counted: a complete message 1 whose charge is refused, which the
    /// bucket counts ([`intro_rate_drops`](Self::intro_rate_drops)). No
    /// other drop on this path is counted; the test build's count of mac1
    /// verifications counts checks, not drops.
    ///
    /// * The gate admits only
    ///   `INIT_FRAG`, `RESP_FRAG` and `DATA`, each fragment at the exact
    ///   length its parameter set and `frag_index` prescribe. A DH `INIT`
    ///   dies at its type byte, a fragment of the other parameter set on its
    ///   length, and a fragment whose index is at or above the count on its
    ///   index: all before mac1.
    /// * **mac1 is verified on every `INIT_FRAG`, against our static, before
    ///   the fragment is buffered**, so the table holds nothing
    ///   from anyone who does not know our public key.
    /// * The fragment then goes to the [reassembly table](frag_table). **A
    ///   partial elicits nothing**: no reply and no output until a message 1
    ///   is complete.
    /// * A complete message 1 is charged to the bucket exactly once, before
    ///   it is queued or read. It has already left the table, so a refused
    ///   charge drops it and leaves
    ///   nothing behind; no token is returned.
    /// * A charged message 1 then meets the hint check and, from a hinted
    ///   source, the eager read
    ///   ([`kem_route_initiation`](Self::kem_route_initiation)): a claim
    ///   naming a pending dial goes to the KEM internal tie-break route; a
    ///   hinted message 1 whose eager read hiss refuses as malformed is
    ///   dropped silently; a hinted message 1 whose entry parked from the
    ///   same source has spent its per-entry retry bound on the same bytes
    ///   is dropped silently with no decapsulation, and the entry
    ///   discarded; anything else is offered to the intro queue as an
    ///   `Intro`, exactly as
    ///   a DH `INIT` is (parked, or refreshing the source's parked entry, or
    ///   dropped, by the queue's rules), and the queue stores the
    ///   reassembled Noise message.
    ///
    /// A `RESP_FRAG` goes to the KEM dial's message-2 reassembly
    /// ([`kem_resp_frag`](Self::kem_resp_frag)). A `DATA` packet
    /// routes by `receiver_index` exactly as on the DH path.
    fn handle_kem_datagram(
        &mut self,
        now: Instant,
        src: SocketAddr,
        datagram: &[u8],
    ) -> Disposition {
        let Some(inbound) = classify_kem::<I::Suite>(datagram) else {
            return Disposition::Done;
        };
        match inbound {
            KemInbound::InitFrag {
                header,
                chunk,
                preimage,
                mac1,
            } => {
                #[cfg(test)]
                {
                    self.kem_mac1_checks += 1;
                }
                if !self.our_mac1.verify(preimage, mac1) {
                    return Disposition::Done;
                }
                let Some(msg1) =
                    self.frags
                        .accept(now, src, header.sender_index, header.frag_index, chunk)
                else {
                    return Disposition::Done;
                };
                if !self.charge_message1(now) {
                    return Disposition::Done;
                }
                self.kem_route_initiation(now, src, header.sender_index, &msg1);
                Disposition::Done
            }
            // The initiator's message-2 reassembly.
            KemInbound::RespFrag {
                header,
                chunk,
                preimage,
                mac1,
            } => self.kem_resp_frag(now, header, chunk, preimage, mac1),
            KemInbound::Data {
                header,
                ad,
                ciphertext,
            } => {
                // An unconfirmed session's route is reserved in
                // the index table from message 2, so the set is asked first;
                // no connection exists behind that route yet.
                if let Some(done) = self.kem_unconfirmed_data(
                    now,
                    src,
                    header.receiver_index,
                    header.counter,
                    ad,
                    ciphertext,
                    datagram,
                ) {
                    return done;
                }
                match self.indices.session(header.receiver_index) {
                    Some(conn) => Disposition::ForConnection(conn),
                    None => Disposition::Done,
                }
            }
        }
    }

    /// mac1 verifications run on `INIT_FRAG`s since construction.
    #[cfg(test)]
    pub(crate) fn kem_mac1_checks(&self) -> u64 {
        self.kem_mac1_checks
    }

    /// Message-1 partials stored now, expired ones not yet removed
    /// included.
    #[cfg(test)]
    pub(crate) fn frag_partials_len(&self) -> usize {
        self.frags.len()
    }

    /// Fragments held by the partial at (`src`, `sender_index`), expired or
    /// not; `None` when no partial has that key.
    #[cfg(test)]
    pub(crate) fn frag_partial_held(&self, src: SocketAddr, sender_index: u32) -> Option<u8> {
        self.frags.held(src, sender_index)
    }

    /// Message bytes reserved by every stored partial: the sum of their
    /// buffers' lengths.
    #[cfg(test)]
    pub(crate) fn frag_table_heap_bytes(&self) -> usize {
        self.frags.heap_bytes()
    }

    /// Offer an arrival to the intro queue, and surface the `IntroReady` it
    /// may produce.
    fn park_initiation(&mut self, now: Instant, src: SocketAddr, sender_index: u32, msg1: &[u8]) {
        let outcome = self.intros.arrive(now, src, sender_index, msg1);
        if let Some(evicted) = outcome.evicted {
            // Traced, then released.
            self.release_evicted_chain(now, src, evicted);
        }
        match outcome.arrival {
            Arrival::Parked(id) => self.emit(EndpointOutput::IntroReady(id, src)),
            // A replacement is transparent: same `IntroId`,
            // newest bytes, and **no second surfacing**.
            Arrival::Refreshed(_) | Arrival::Dropped => {}
        }
    }

    /// Complete a pending from its msg2.
    ///
    /// The order is what makes it true that a guessed-index or mac1-invalid
    /// msg2 can never spend anything:
    ///
    /// 1. exact length (already done by the length gate);
    /// 2. **index** match against the current attempt, and **the source
    ///    address is deliberately ignored**, because the initiator anchors
    ///    at the address it dialled and the peer roams in later;
    /// 3. mac1, against **our** key, since we are the recipient;
    /// 4. the interval's attempt, if already spent, drops;
    /// 5. the attempt is spent **before** the crypto runs, so a failed
    ///    completion costs the interval and the next retransmit refreshes
    ///    it.
    fn complete_initiation(
        &mut self,
        receiver_index: u32,
        peer_index: u32,
        msg2: &[u8],
        preimage: &[u8],
        mac1: &[u8],
    ) {
        let Some(conn) = self.indices.pending(receiver_index) else {
            return;
        };
        if !self.our_mac1.verify(preimage, mac1) {
            return;
        }

        // Take the attempt's state, spending the interval, before any
        // crypto runs. Everything the completion needs is copied out here
        // so the pending's borrow ends before the endpoint's tables move.
        let (state, our_index, anchor, key) = {
            let Some(pending) = self.pendings.get_mut(&conn) else {
                return;
            };
            if pending.attempt_spent || pending.sender_index != Some(receiver_index) {
                return;
            }
            pending.attempt_spent = true;
            let Some(state) = pending.state.take() else {
                return;
            };
            (
                state,
                receiver_index,
                pending.remote,
                pending.remote_static_bytes.clone(),
            )
        };

        let Ok(transport) = <I::Suite as HandshakeSteps<I::Provider>>::read_msg2(*state, msg2)
        else {
            // The attempt stays spent and the state is gone — `read_msg2`
            // consumes it either way. Not fatal: the next scheduled
            // retransmit builds a completely fresh initiation, and the
            // train still ends at `HANDSHAKE_GIVEUP`.
            return;
        };

        let (seal, open) = <I::Suite as Handshake>::into_datagram(transport, self.epoch_size());

        // Our receiver index is our own `sender_index`; the peer's is the
        // response's. The anchor is the address we **dialled**, not wherever
        // the msg2 came from.
        let session = EstablishedSession {
            seal,
            open,
            our_index,
            peer_index,
            anchor,
        };

        self.pendings.remove(&conn);
        self.indices.remove_pending(our_index);
        self.indices.insert_session(our_index, conn);
        // The static stays claimed by this connection. The basis is `None`
        // when we dialled: a `connect()` completed by msg2 teaches us no
        // timestamp of the peer's, because msg2 carries no payload. The
        // tie-break admission is the other way a dialled row installs, and
        // it is the one that writes `Some(t)`.
        self.statics.promote(&key, None);

        // msg2 completed a dial we initiated.
        self.emit(EndpointOutput::ToConnection(
            conn,
            Install {
                session,
                role: Role::Initiator,
                // We dialled and msg2 completed it, so the anchor is the
                // address `connect()` was given. Validated.
                anchor_from_msg1: false,
            },
        ));
    }

    /// The rekey epoch size, for hiss's ratcheting datagram split.
    ///
    /// Config-supplied, defaulting to `REKEY_EPOCH_MSGS`. The override is a
    /// **test-only** facility, as
    /// [`Config::with_epoch_size`](crate::config::Config::with_epoch_size)
    /// says; the ratchet itself is hiss's, and nothing in this crate
    /// inspects or drives an epoch.
    fn epoch_size(&self) -> NonZeroU64 {
        self.config.epoch_size()
    }

    // ═══════════════════════════════════════════════════════════════════
    // Timers
    // ═══════════════════════════════════════════════════════════════════

    /// Fire every due timer. **Idempotent**: every due deadline is
    /// disarmed or advanced before its logic runs, so calling twice at one
    /// instant is a no-op the second time.
    ///
    /// # Equal-deadline order, exhaustive
    ///
    /// The four endpoint deadline families run in this order and no other:
    ///
    /// 1. **handshake give-up**: [`expire_pendings`](Self::expire_pendings)
    /// 2. **intro expiry**
    /// 3. **guard-orphan aging**
    /// 4. **retransmit**: [`retransmit_pendings`](Self::retransmit_pendings)
    ///
    /// A KEM endpoint has two more families, each with a step between (2)
    /// and (3): the message-1 partials, whose age-out runs as step **(2a)**,
    /// and the unconfirmed responder sessions, whose reap runs as step
    /// **(2b)**, after (2a). Neither rank changes an outcome. Step (2a)
    /// removes silently from a table no other step reads and touches no
    /// other family's state. Step (2b) removes sessions that hold no guard
    /// pin, so (3) has nothing of theirs to age; it drops only each reaped
    /// session's own route and queues its ending for the shell, and it
    /// emits no output. As removals, both run before the one step that
    /// transmits. On a DH endpoint both are empty and the steps remove
    /// nothing.
    ///
    /// The governing principle, from which all four follow: **a terminal
    /// outcome precedes a routine one, and state removal precedes
    /// emission.** Give-up beating a same-instant retransmit is an instance
    /// of it, not a special case, which is why the give-up sweep is a phase
    /// of its own rather than an arm inside the retransmit loop. Generation
    /// order is part of the contract, so an unordered pair here would make
    /// that hollow exactly where two timers collide.
    ///
    /// A give-up releases its pin, and orphan aging runs from that release,
    /// so step (3) grants the entry a **fresh** window instead of finding an
    /// expired one.
    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        // (1) Terminal, and it removes state before anything else emits.
        self.expire_pendings(now);

        // (2) Silent eviction, emitting nothing, but a
        // consumed chain's provisional guard write must still be reverted,
        // or a real peer is left blocked by a record they never got to use.
        // Before (3), because it releases guard pins that (3) then ages.
        for expired in self.intros.expire(now) {
            self.release_removed_chain(now, expired);
        }

        // (2a) KEM endpoints only: every message-1 partial whose first
        // fragment arrived `FRAG_PARTIAL_TTL` ago is removed, emitting
        // nothing. No other step reads the table.
        self.frags.expire(now);

        // (2b) KEM endpoints only: the reap of unconfirmed responder
        // sessions. Silent: it removes state, drops each session's route,
        // sends nothing.
        self.reap_unconfirmed(now);

        // (3) Guard-orphan aging.
        self.guard.age_orphans(now);

        // (4) Routine, and the only step of the four that transmits.
        self.retransmit_pendings(now);
    }

    /// Step (1): the handshake give-up, which is terminal.
    ///
    /// Runs as a complete phase before any retransmit is built, so a
    /// give-up cannot be interleaved behind another pending's routine
    /// send.
    fn expire_pendings(&mut self, now: Instant) {
        let due: Vec<ConnectionId> = self
            .pendings
            .iter()
            // Normative: **give-up beats a same-instant retransmit**. The
            // comparison is `<=`, so an equality is a give-up and the
            // pending is gone before step (4) can look at it.
            .filter(|(_, p)| p.give_up_at.is_due(now))
            .map(|(id, _)| *id)
            .collect();

        for conn in due {
            // A train that never got one msg1 onto the wire failed
            // *locally*: there is no peer to have timed out. A
            // train that transmitted and was not answered is a genuine
            // `TimedOut`, whatever happened on the intervals in between.
            let attempted = self.pendings.get(&conn).is_some_and(|p| p.attempted);
            let _ = self.drop_pending(now, conn);
            let why = if attempted {
                ConnectError::TimedOut
            } else {
                ConnectError::Local
            };
            self.emit(EndpointOutput::HandshakeFailed(conn, why));
        }
    }

    /// Step (4): the routine retransmit.
    ///
    /// Every pending still here has already survived step (1), so no
    /// give-up check is needed — that is what makes the order a property of
    /// the code rather than of a comment.
    fn retransmit_pendings(&mut self, now: Instant) {
        let due: Vec<ConnectionId> = self
            .pendings
            .iter()
            .filter(|(_, p)| p.next_retransmit.is_due(now))
            .map(|(id, _)| *id)
            .collect();

        for conn in due {
            let Some(mut pending) = self.pendings.remove(&conn) else {
                continue;
            };
            self.build_attempt(now, &mut pending);
            self.pendings.insert(conn, pending);
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Connection events
    // ═══════════════════════════════════════════════════════════════════

    /// Handle an event from a connection core.
    ///
    /// `Retired` is a MUST on teardown: it drops the index route **and**
    /// releases the guard-entry pin, and without it both leak for the
    /// endpoint's life.
    ///
    /// It is also **the cancellation path**. There is no cancel verb, and
    /// `Retired`'s documented effects are exactly cancellation's, so the
    /// shell uses this: dropping a `Connecting` retires the connection, which here stops the
    /// retransmit train, frees the index and releases the static so the
    /// very next `connect()` to it succeeds instead of returning
    /// `AlreadyConnected`. It emits **nothing** — the `Connecting` is
    /// already resolved by its own drop, and a `HandshakeFailed` would be a
    /// second resolution.
    pub(crate) fn handle_connection_event(
        &mut self,
        now: Instant,
        id: ConnectionId,
        ev: ToEndpoint,
    ) {
        match ev {
            ToEndpoint::Retired { our_index } => {
                self.indices.remove_session(our_index);
                self.indices.remove_pending(our_index);
                // This is the release that starts the orphan clock, which is
                // why this verb takes a `now` to stamp it with.
                if self.drop_pending(now, id).is_none()
                    && let Some((key, entry)) = self.statics.remove_by_connection(id)
                {
                    // The guard extension, dated from this connection's death.
                    // Armed before the release, for the reason
                    // `drop_pending` states.
                    if entry.guard_exempt {
                        self.extend_guard_exemption(now, &key);
                    }
                    // A live connection is a key-holder pin: reaching it took
                    // the peer's key, and this release is the one that starts
                    // the orphan clock.
                    self.guard.unpin(&key, guard::PinKind::KeyHolder, now);
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Shared teardown
    // ═══════════════════════════════════════════════════════════════════

    /// Undo the provisional guard write and release the mid-state pin.
    ///
    /// Every path that ends a chain **without** accepting it runs this:
    /// `reject()`, expiry, eviction, a failed `authenticate()`, and an
    /// `accept()` that returns `Stale`. The revert applies to all of them.
    ///
    /// **The pin is released first, and the order is load-bearing.** A
    /// chain that authenticated a static nobody had recorded before *both*
    /// created the entry and pinned it, so reverting first would find the
    /// chain's own pin still held, decline to remove the entry it had just
    /// created, and leave precisely the orphan the revert exists to
    /// prevent, silently, and only for the authenticate-then-reject path.
    ///
    /// With the guard's committed-plus-outstanding shape this order is no
    /// longer load-bearing, since `revert` itself removes an entry left
    /// with nothing in it, and it is kept anyway.
    fn release_chain_guard_state(
        &mut self,
        now: Instant,
        record: Option<guard::ProvisionalRecord>,
        pin: Option<guard::ChainPin>,
    ) {
        if let Some(pin) = pin {
            // The kind travels on the pin. A chain refused at
            // `authenticate()` — including a `Replay` — never reached
            // `Proven`, so its pin is still `Claimed` and its release moves
            // no timer.
            self.guard.unpin(&pin.key, pin.kind, now);
        }
        if let Some(record) = record {
            self.guard.revert(record);
        }
    }

    /// [`release_chain_guard_state`](Self::release_chain_guard_state) for
    /// a chain already removed from the queue, taking both handles out of
    /// it so the entry is dropped holding no provisional record (checked by
    /// a debug assertion at every chain-removal site).
    fn release_removed_chain(&mut self, now: Instant, mut entry: IntroEntry<I>) {
        let record = entry.guard_record.take();
        let pin = entry.guard_pin.take();
        self.release_chain_guard_state(now, record, pin);
        debug_assert!(
            entry.guard_settled(),
            "contract G2: a removed chain's provisional record is committed or reverted"
        );
    }

    /// Dispose of an entry the intro-queue caps displaced: trace it under
    /// `slither::policy`, then release whatever endpoint state it held.
    ///
    /// # Why the trace, when the error already says `Evicted`
    ///
    /// The two answer different people and only one of them is
    /// unconditional. `IntroError::Evicted` reaches the **application**, and
    /// only if an application happens to hold that `Intro` and happens to
    /// call a staged verb on it; most evictions are of chains nobody ever
    /// asks about. This event is the **operator's**, it fires on every
    /// eviction, and a *rate* of it is the thing worth alerting on: it says
    /// the endpoint is at its intro-queue cap, which is a fact about load
    /// and the single most useful thing to know during a flood.
    ///
    /// # Overflow is traced; expiry is silent
    ///
    /// **Expiry** is silent eviction at `INTRO_TTL`; overflow is not. So the
    /// trace lives here, on the overflow path, and `IntroQueue::expire`
    /// emits nothing.
    ///
    /// The `slither::policy` target also carries guard rejections, tie-break
    /// outcomes and the probe's events; eviction is an admission outcome of
    /// the same kind.
    fn release_evicted_chain(
        &mut self,
        now: Instant,
        arriving: SocketAddr,
        evicted: IntroEntry<I>,
    ) {
        tracing::debug!(
            target: "slither::policy",
            event = "intro_evicted",
            id = ?evicted.id,
            evicted = %evicted.src,
            %arriving,
            "an intro-queue cap displaced a parked introduction before its TTL"
        );
        // Only unconsumed entries are evictable, and an unconsumed entry has
        // neither a provisional guard write nor a pin — but release both
        // anyway rather than assert, because a leak here is a permanent,
        // silent denial for a real peer.
        self.release_removed_chain(now, evicted);
    }
}
